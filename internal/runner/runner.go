// Package runner opens a browser for an identity and cleans up afterwards.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/datvo2k/fingerprint-chromium/internal/config"
	"github.com/datvo2k/fingerprint-chromium/internal/endpoint"
	"github.com/datvo2k/fingerprint-chromium/internal/identity"
	"github.com/datvo2k/fingerprint-chromium/internal/nethelper"
	"github.com/datvo2k/fingerprint-chromium/internal/probe"
	"github.com/datvo2k/fingerprint-chromium/internal/procid"
)

const (
	probeTimeout    = 15 * time.Second
	maxHandshakeAge = 3 * time.Minute
	stopTimeout     = 15 * time.Second // time for the browser to flush cookies
)

var versionRE = regexp.MustCompile(`\b\d+\.\d+\.\d+\.\d+\b`)

// Runner ties the stores and the helper together.
type Runner struct {
	Config     config.Config
	Endpoints  *endpoint.Store
	Identities identity.Store
	Helper     nethelper.Client
	Log        io.Writer
}

func (r *Runner) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(r.Log, format+"\n", args...)
}

// Run opens the browser and blocks until it exits or ctx is cancelled.
// Any failed check returns before the browser is started.
func (r *Runner) Run(ctx context.Context, id string, extraArgs []string) (err error) {
	i, err := r.Identities.Load(id)
	if err != nil {
		return err
	}
	unlock, err := r.Identities.Lock(id)
	if err != nil {
		return err
	}
	defer unlock()
	version, err := r.browserVersion(ctx)
	if err != nil {
		return err
	}
	if err := i.CheckVersion(version); err != nil {
		return err
	}

	release, err := r.connect(ctx, i.EndpointID, id)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	hostIP, err := r.hostIP(ctx)
	if err != nil {
		return err
	}
	res, err := r.verify(ctx, i.EndpointID, hostIP)
	if err != nil {
		return err
	}
	r.logf("identity %s: tunnel %s is up, exit IP %s", id, i.EndpointID, res.ExitIP)

	i.ChromiumVersion = version
	i.LastUsedAt = time.Now().UTC().Truncate(time.Second)
	if err := r.Identities.Save(i); err != nil {
		return err
	}
	args := append(i.Persona.Args(i.Seed),
		"--user-data-dir="+r.Identities.DataDir(id),
		"--password-store="+i.PasswordStore,
		"--no-first-run",
		"--no-default-browser-check",
	)
	cmd := r.Helper.BrowserCmd(i.EndpointID, append(args, extraArgs...))
	cmd.Env = append(os.Environ(), "TZ="+i.Persona.Locale.Timezone)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	// Own process group: Ctrl-C reaches only us, and we stop the browser cleanly.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return r.supervise(ctx, cmd)
}

func (r *Runner) supervise(ctx context.Context, cmd *exec.Cmd) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("browser: %w", err)
		}
		return nil
	case <-ctx.Done():
	}
	r.logf("stopping the browser")
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			r.logf("browser: %v", err)
		}
	case <-time.After(stopTimeout):
		r.logf("the browser did not exit in time, killing it")
	}
	return nil // whatever is left is killed together with the namespace
}

// connect leases the endpoint and brings its namespace up. The returned function
// undoes both; if the namespace cannot be removed, the lease is kept so that
// cleanup can find it.
func (r *Runner) connect(ctx context.Context, endpointID, owner string) (func() error, error) {
	self, err := procid.Self()
	if err != nil {
		return nil, err
	}
	if err := r.Endpoints.Lease(ctx, endpointID, owner, self, r.Config.MaxConcurrentPerKey); err != nil {
		return nil, fmt.Errorf("lease endpoint %s: %w", endpointID, err)
	}
	// Setup and teardown must finish even if the user is already stopping us.
	bg := context.WithoutCancel(ctx)
	release := func() error {
		if err := r.Helper.Down(bg, endpointID); err != nil {
			return fmt.Errorf("remove namespace %s (run `browserctl cleanup`): %w", endpointID, err)
		}
		return r.Endpoints.Release(bg, endpointID, owner)
	}
	if err := r.Helper.Up(bg, endpointID); err != nil {
		return nil, errors.Join(err, release())
	}
	return release, nil
}

func (r *Runner) hostIP(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	ip, _, err := probe.ExitIP(ctx, r.Config.ExitIPURL)
	if err != nil {
		return "", fmt.Errorf("cannot determine the real IP to compare with: %w", err)
	}
	return ip.String(), nil
}

// verify proves that the tunnel works and records the result.
func (r *Runner) verify(ctx context.Context, endpointID, hostIP string) (probe.Result, error) {
	res, err := r.probeTunnel(ctx, endpointID, hostIP)
	if ctx.Err() != nil {
		return res, ctx.Err() // interrupted: says nothing about the endpoint
	}
	if err != nil {
		return res, errors.Join(fmt.Errorf("endpoint %s failed its check: %w", endpointID, err),
			r.Endpoints.RecordFail(ctx, endpointID))
	}
	return res, r.Endpoints.RecordOK(ctx, endpointID, res.ExitIP, res.LatencyMS)
}

func (r *Runner) probeTunnel(ctx context.Context, endpointID, hostIP string) (probe.Result, error) {
	// The first request triggers the handshake.
	res, err := r.Helper.Probe(ctx, endpointID, r.Config.ExitIPURL, r.Config.DNSCheckName, probeTimeout)
	if err != nil {
		return res, err
	}
	st, err := r.Helper.Status(ctx, endpointID)
	if err != nil {
		return res, err
	}
	if st.LatestHandshake == 0 || time.Since(time.Unix(st.LatestHandshake, 0)) > maxHandshakeAge {
		return res, errors.New("no recent WireGuard handshake")
	}
	if res.ExitIP == hostIP {
		return res, errors.New("exit IP equals the real IP")
	}
	return res, nil
}

func (r *Runner) browserVersion(ctx context.Context) (string, error) {
	info, err := r.Helper.Info(ctx)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, info.Browser, "--version").Output()
	if err != nil {
		return "", fmt.Errorf("%s --version: %w", info.Browser, err)
	}
	v := versionRE.FindString(string(out))
	if v == "" {
		return "", fmt.Errorf("cannot read the version of %s", info.Browser)
	}
	return v, nil
}

// CheckResult is the outcome for one endpoint.
type CheckResult struct {
	Endpoint endpoint.Endpoint
	ExitIP   string
	Skipped  bool // in use, so not touched
	Err      error
}

// Check tests endpoints, at most Config.CheckParallelism at a time. Endpoints
// sharing a key are tested one after another, since providers usually count
// them as one device.
func (r *Runner) Check(ctx context.Context, list []endpoint.Endpoint, report func(CheckResult)) error {
	hostIP, err := r.hostIP(ctx)
	if err != nil {
		return err
	}
	groups := map[string][]endpoint.Endpoint{}
	for _, e := range list {
		groups[e.KeyFingerprint] = append(groups[e.KeyFingerprint], e)
	}
	sem := make(chan struct{}, r.Config.CheckParallelism)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, group := range groups {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			for _, e := range group {
				if ctx.Err() != nil {
					return
				}
				res := r.checkOne(ctx, e, hostIP)
				mu.Lock()
				report(res)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return ctx.Err()
}

func (r *Runner) checkOne(ctx context.Context, e endpoint.Endpoint, hostIP string) CheckResult {
	out := CheckResult{Endpoint: e}
	release, err := r.connect(ctx, e.ID, fmt.Sprintf("check-%d", os.Getpid()))
	if err != nil {
		out.Err = err
		out.Skipped = errors.Is(err, endpoint.ErrLeased) || errors.Is(err, endpoint.ErrKeyBusy) || errors.Is(err, endpoint.ErrDisabled)
		return out
	}
	res, err := r.verify(ctx, e.ID, hostIP)
	out.ExitIP, out.Err = res.ExitIP, errors.Join(err, release())
	return out
}

// Stop asks the launcher that runs an identity to stop, and waits for it.
func (r *Runner) Stop(ctx context.Context, id string) error {
	i, err := r.Identities.Load(id)
	if err != nil {
		return err
	}
	signalled := false
	deadline := time.Now().Add(stopTimeout + 15*time.Second)
	for time.Now().Before(deadline) {
		lease, err := r.findLease(ctx, i.EndpointID, id)
		if err != nil {
			return err
		}
		if lease == nil {
			if !signalled {
				return fmt.Errorf("identity %s is not running", id)
			}
			return nil
		}
		if !lease.Proc.Alive() {
			// It may have released the lease and exited since we read it.
			if lease, err = r.findLease(ctx, i.EndpointID, id); err != nil {
				return err
			}
			if lease == nil && signalled {
				return nil
			}
			return errors.New("its launcher is gone, run `browserctl cleanup`")
		}
		if !signalled {
			if err := syscall.Kill(lease.Proc.PID, syscall.SIGTERM); err != nil {
				return err
			}
			signalled = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("timed out waiting for the launcher to stop")
}

func (r *Runner) findLease(ctx context.Context, endpointID, owner string) (*endpoint.Lease, error) {
	leases, err := r.Endpoints.Leases(ctx)
	if err != nil {
		return nil, err
	}
	for _, l := range leases {
		if l.EndpointID == endpointID && l.Owner == owner {
			return &l, nil
		}
	}
	return nil, nil
}

// Cleanup removes namespaces and leases whose launcher is gone, including any
// browser still running in them. It never touches data-dirs.
func (r *Runner) Cleanup(ctx context.Context) error {
	// Namespaces first: one created after this point has a live lease below.
	info, err := r.Helper.Info(ctx)
	if err != nil {
		return err
	}
	leases, err := r.Endpoints.Leases(ctx)
	if err != nil {
		return err
	}
	var errs []error
	live := map[string]bool{}
	for _, l := range leases {
		live[l.EndpointID] = l.Proc.Alive()
	}
	failed := map[string]bool{}
	for _, ns := range info.Namespaces {
		if live[ns.ID] {
			continue
		}
		if err := r.Helper.Down(ctx, ns.ID); err != nil {
			errs = append(errs, err)
			failed[ns.ID] = true
			continue
		}
		r.logf("removed namespace %s", ns.ID)
	}
	for _, l := range leases {
		if live[l.EndpointID] || failed[l.EndpointID] {
			continue
		}
		if err := r.Endpoints.Release(ctx, l.EndpointID, l.Owner); err != nil {
			errs = append(errs, err)
			continue
		}
		r.logf("released endpoint %s", l.EndpointID)
	}
	return errors.Join(errs...)
}
