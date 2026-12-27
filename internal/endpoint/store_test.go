package endpoint

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/datvo2k/fingerprint-chromium/internal/procid"
)

var proc = procid.Proc{PID: 42, Start: 7}

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func add(t *testing.T, s *Store, id, country, key string) {
	t.Helper()
	if _, err := s.Add(t.Context(), id, "label-"+id, country, key); err != nil {
		t.Fatal(err)
	}
}

func TestLeaseIsExclusiveAcrossConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	add(t, open(t, path), "aaaaaaaa", "VN", "k1")
	var won atomic.Int32
	var wg sync.WaitGroup
	for i := range 10 {
		s := open(t, path) // own connection, like a separate process
		wg.Go(func() {
			err := s.Lease(t.Context(), "aaaaaaaa", fmt.Sprintf("id%d", i), proc, 1)
			if err == nil {
				won.Add(1)
			} else if !errors.Is(err, ErrLeased) {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d owners got the lease", won.Load())
	}
}

func TestLeaseRules(t *testing.T) {
	ctx := t.Context()
	s := open(t, filepath.Join(t.TempDir(), "state.db"))
	add(t, s, "aaaaaaaa", "", "shared")
	add(t, s, "bbbbbbbb", "", "shared")
	add(t, s, "cccccccc", "", "other")
	if err := s.Lease(ctx, "aaaaaaaa", "A", proc, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.Lease(ctx, "bbbbbbbb", "B", proc, 1); !errors.Is(err, ErrKeyBusy) {
		t.Fatalf("shared key: %v", err)
	}
	if err := s.Lease(ctx, "bbbbbbbb", "B", proc, 2); err != nil {
		t.Fatalf("limit 2: %v", err)
	}
	if err := s.Release(ctx, "aaaaaaaa", "B"); err != nil {
		t.Fatal(err)
	}
	leases, err := s.Leases(ctx)
	if err != nil || len(leases) != 2 || leases[0].Proc != proc {
		t.Fatalf("a foreign release must not work: %+v %v", leases, err)
	}
	if err := s.Release(ctx, "aaaaaaaa", "A"); err != nil {
		t.Fatal(err)
	}
	if err := s.Lease(ctx, "aaaaaaaa", "C", proc, 2); err != nil {
		t.Fatalf("lease after release: %v", err)
	}
	if err := s.Disable(ctx, "cccccccc"); err != nil {
		t.Fatal(err)
	}
	if err := s.Lease(ctx, "cccccccc", "C", proc, 1); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	if err := s.Lease(ctx, "dddddddd", "D", proc, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func TestCooldownSteps(t *testing.T) {
	ctx := t.Context()
	s := open(t, filepath.Join(t.TempDir(), "state.db"))
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	add(t, s, "aaaaaaaa", "", "k")
	for _, want := range append(cooldowns, 24*time.Hour) {
		if err := s.RecordFail(ctx, "aaaaaaaa"); err != nil {
			t.Fatal(err)
		}
		e, err := s.Get(ctx, "aaaaaaaa")
		if err != nil || e.Status != "cooldown" || e.CooldownUntil.Sub(now) != want {
			t.Fatalf("want %v, got %v (%s) %v", want, e.CooldownUntil.Sub(now), e.Status, err)
		}
	}
	if _, err := s.Pick(ctx, "", nil); !errors.Is(err, ErrNoneFree) {
		t.Fatalf("picked an endpoint in cooldown: %v", err)
	}
	if err := s.RecordOK(ctx, "aaaaaaaa", "203.0.113.1", 20); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.Get(ctx, "aaaaaaaa"); e.Status != "healthy" || e.FailCount != 0 {
		t.Fatalf("not reset: %+v", e)
	}
}

func TestPick(t *testing.T) {
	ctx := t.Context()
	s := open(t, filepath.Join(t.TempDir(), "state.db"))
	for i, id := range []string{"aaaaaaaa", "bbbbbbbb", "cccccccc"} {
		add(t, s, id, "VN", fmt.Sprint("k", i))
	}
	add(t, s, "dddddddd", "US", "k9")
	for id, ip := range map[string]string{"aaaaaaaa": "203.0.113.1", "bbbbbbbb": "203.0.113.1", "cccccccc": "203.0.113.2"} {
		if err := s.RecordOK(ctx, id, ip, 1); err != nil {
			t.Fatal(err)
		}
	}
	bound := map[string]bool{"aaaaaaaa": true}
	for range 20 {
		if e, err := s.Pick(ctx, "VN", bound); err != nil || e.ID != "cccccccc" {
			t.Fatalf("want the endpoint with an unused exit IP, got %s %v", e.ID, err)
		}
	}
	bound["cccccccc"] = true
	if e, err := s.Pick(ctx, "VN", bound); err != nil || e.ID != "bbbbbbbb" {
		t.Fatalf("want the shared-IP fallback, got %s %v", e.ID, err)
	}
	if _, err := s.Pick(ctx, "JP", nil); !errors.Is(err, ErrNoneFree) {
		t.Fatalf("wrong country: %v", err)
	}
}
