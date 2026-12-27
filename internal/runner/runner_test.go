package runner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/datvo2k/fingerprint-chromium/internal/config"
	"github.com/datvo2k/fingerprint-chromium/internal/endpoint"
	"github.com/datvo2k/fingerprint-chromium/internal/identity"
	"github.com/datvo2k/fingerprint-chromium/internal/nethelper"
	"github.com/datvo2k/fingerprint-chromium/internal/persona"
)

const (
	hostIP     = "198.51.100.9"
	endpointID = "0a1b2c3d"
)

// setup returns a runner whose helper is a shell script. The script logs each
// call and reports the given exit IP and handshake time.
func setup(t *testing.T, exitIP string, handshake int64, downFails bool) (r *Runner, id string, calls func() string) {
	t.Helper()
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, hostIP)
	}))
	t.Cleanup(srv.Close)

	browser := filepath.Join(dir, "browser")
	writeScript(t, browser, `echo "Chromium 150.0.7871.186"`)
	log := filepath.Join(dir, "calls")
	down := "exit 0"
	if downFails {
		down = "echo broken >&2; exit 1"
	}
	helper := filepath.Join(dir, "helper")
	writeScript(t, helper, fmt.Sprintf(`echo "$1" >> %s
case "$1 $#" in
"status 1") echo '{"browser":"%s","namespaces":[]}' ;;
"status 2") echo '{"id":"%s","latest_handshake":%d}' ;;
"probe "*) echo '{"exit_ip":"%s","latency_ms":5}' ;;
"down 2") %s ;;
esac`, log, browser, endpointID, handshake, exitIP, down))

	store, err := endpoint.Open(t.Context(), filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Add(t.Context(), endpointID, "test", "", "key"); err != nil {
		t.Fatal(err)
	}
	p, err := persona.Load("linux-desktop-01")
	if err != nil {
		t.Fatal(err)
	}
	ids := identity.Store{Root: filepath.Join(dir, "identities")}
	i, err := ids.Create(p, "", "", endpointID)
	if err != nil {
		t.Fatal(err)
	}
	r = &Runner{
		Config:    config.Config{ExitIPURL: srv.URL, DNSCheckName: "x.test", MaxConcurrentPerKey: 1, CheckParallelism: 1},
		Endpoints: store, Identities: ids, Helper: nethelper.Client{Path: helper}, Log: io.Discard,
	}
	return r, i.ID, func() string {
		data, _ := os.ReadFile(log)
		return strings.Join(strings.Fields(string(data)), " ")
	}
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func leases(t *testing.T, r *Runner) int {
	t.Helper()
	l, err := r.Endpoints.Leases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(l)
}

func TestRunHappyPath(t *testing.T) {
	r, id, calls := setup(t, "203.0.113.5", time.Now().Unix(), false)
	if err := r.Run(t.Context(), id, nil); err != nil {
		t.Fatal(err)
	}
	if got := calls(); got != "status up probe status exec down" {
		t.Fatalf("calls: %s", got)
	}
	if leases(t, r) != 0 {
		t.Fatal("lease was not released")
	}
	if i, err := r.Identities.Load(id); err != nil || i.ChromiumVersion != "150.0.7871.186" || i.LastUsedAt.IsZero() {
		t.Fatalf("identity was not updated: %+v %v", i, err)
	}
}

func TestRunFailsClosed(t *testing.T) {
	now := time.Now().Unix()
	for name, c := range map[string]struct {
		exitIP    string
		handshake int64
		want      string
	}{
		"exit IP is the real IP": {hostIP, now, "equals the real IP"},
		"no handshake":           {"203.0.113.5", 0, "handshake"},
		"stale handshake":        {"203.0.113.5", now - 3600, "handshake"},
	} {
		t.Run(name, func(t *testing.T) {
			r, id, calls := setup(t, c.exitIP, c.handshake, false)
			err := r.Run(t.Context(), id, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v", err)
			}
			if got := calls(); strings.Contains(got, "exec") || !strings.HasSuffix(got, "down") {
				t.Fatalf("browser started or namespace left behind: %s", got)
			}
			if e, err := r.Endpoints.Get(t.Context(), endpointID); err != nil || e.Status != "cooldown" || e.LeasedBy != "" {
				t.Fatalf("endpoint state: %+v %v", e, err)
			}
		})
	}
}

func TestDowngradeIsRefusedBeforeAnyNetworkSetup(t *testing.T) {
	r, id, calls := setup(t, "203.0.113.5", time.Now().Unix(), false)
	i, err := r.Identities.Load(id)
	if err != nil {
		t.Fatal(err)
	}
	i.ChromiumVersion = "159.0.0.0"
	if err := r.Identities.Save(i); err != nil {
		t.Fatal(err)
	}
	if err := r.Run(t.Context(), id, nil); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("got %v", err)
	}
	if got := calls(); got != "status" {
		t.Fatalf("calls: %s", got)
	}
}

func TestLeaseIsKeptWhenNamespaceCannotBeRemoved(t *testing.T) {
	r, id, _ := setup(t, "203.0.113.5", time.Now().Unix(), true)
	if err := r.Run(t.Context(), id, nil); err == nil || !strings.Contains(err.Error(), "cleanup") {
		t.Fatalf("got %v", err)
	}
	if leases(t, r) != 1 {
		t.Fatal("lease must stay until cleanup succeeds")
	}
}
