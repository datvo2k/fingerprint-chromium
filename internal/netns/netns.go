//go:build linux

// Package netns is the privileged side of the launcher: it stores WireGuard
// configs and manages one network namespace per endpoint.
//
// Every function here runs as root on behalf of an unprivileged caller. Callers
// only ever supply an endpoint ID; paths and commands are fixed.
package netns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/datvo2k/fingerprint-chromium/internal/wireguard"
)

const (
	confDir  = "/var/lib/custom-browser/wg"
	runDir   = "/run/custom-browser"
	etcNetns = "/etc/netns"

	cmdTimeout = 20 * time.Second
)

var idRE = regexp.MustCompile(`^[0-9a-f]{8}$`)

// owner records which user brought a namespace up.
type owner struct {
	UID int `json:"uid"`
}

// Namespace is one managed namespace.
type Namespace struct {
	ID              string `json:"id"`
	LatestHandshake int64  `json:"latest_handshake,omitempty"` // Unix time, 0 if none
}

// Manager acts for the user with the given real UID.
type Manager struct{ UID int }

// ValidID reports whether id may be used in names and paths.
func ValidID(id string) bool { return idRE.MatchString(id) }

func ifName(id string) string { return "wg-" + id }

// Import stores an already validated config, readable by root only.
func (m Manager) Import(c *wireguard.Config) (string, error) {
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		return "", err
	}
	id := c.ID()
	path := filepath.Join(confDir, id+".conf")
	if old, err := loadConf(id); err == nil {
		if old.Render() != c.Render() {
			return "", fmt.Errorf("endpoint %s is already stored with different settings", id)
		}
		return id, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("stored endpoint %s is unreadable: %w", id, err)
	}
	return id, writeFile(path, c.Render(), 0o600)
}

func loadConf(id string) (*wireguard.Config, error) {
	f, err := os.Open(filepath.Join(confDir, id+".conf"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return wireguard.Parse(f)
}

// Up creates the namespace. On failure everything is torn down again.
func (m Manager) Up(ctx context.Context, id string) (err error) {
	unlock, err := lock(id)
	if err != nil {
		return err
	}
	defer unlock()
	c, err := loadConf(id)
	if err != nil {
		return fmt.Errorf("load endpoint %s: %w", id, err)
	}
	if _, err := os.Stat(ownerPath(id)); err == nil {
		return fmt.Errorf("namespace %s already exists, run cleanup first", id)
	}
	if exists(filepath.Join("/run/netns", id)) || exists(filepath.Join("/sys/class/net", ifName(id))) {
		return fmt.Errorf("%s is already in use by something else", id)
	}
	// glibc asks nscd over a filesystem socket, which a network namespace does
	// not isolate, so lookups would leave through the host.
	if exists("/run/nscd/socket") || exists("/var/run/nscd/socket") {
		return errors.New("nscd is running on the host and would leak DNS: stop it first")
	}

	data, err := json.Marshal(owner(m))
	if err != nil {
		return err
	}
	if err := writeFile(ownerPath(id), string(data), 0o600); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, teardown(context.WithoutCancel(ctx), id))
		}
	}()

	// 1. Private /etc files, bind-mounted by `ip netns exec`.
	dir := filepath.Join(etcNetns, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var resolv strings.Builder
	for _, d := range c.DNS {
		fmt.Fprintf(&resolv, "nameserver %s\n", d)
	}
	if err := writeFile(filepath.Join(dir, "resolv.conf"), resolv.String(), 0o644); err != nil {
		return err
	}
	const nsswitch = "passwd: files\ngroup: files\nhosts: files dns\n"
	if err := writeFile(filepath.Join(dir, "nsswitch.conf"), nsswitch, 0o644); err != nil {
		return err
	}

	// 2. Create the interface in the host namespace so that its encrypted UDP
	// socket stays there, configure it, then move it.
	dev := ifName(id)
	if err := run(ctx, "ip", "netns", "add", id); err != nil {
		return err
	}
	if err := run(ctx, "ip", "link", "add", dev, "type", "wireguard"); err != nil {
		return err
	}
	if err := setConf(ctx, dev, c); err != nil {
		return err
	}
	if err := run(ctx, "ip", "link", "set", dev, "netns", id); err != nil {
		return err
	}

	// 3. Addresses and routes, inside the namespace only.
	for _, a := range c.Addresses {
		if err := run(ctx, "ip", "-n", id, "addr", "add", a.String(), "dev", dev); err != nil {
			return err
		}
	}
	if err := run(ctx, "ip", "-n", id, "link", "set", "lo", "up"); err != nil {
		return err
	}
	if err := run(ctx, "ip", "-n", id, "link", "set", dev, "mtu", strconv.Itoa(c.MTU), "up"); err != nil {
		return err
	}
	if err := run(ctx, "ip", "-n", id, "-4", "route", "add", "default", "dev", dev); err != nil {
		return err
	}
	if c.HasIPv6() {
		return run(ctx, "ip", "-n", id, "-6", "route", "add", "default", "dev", dev)
	}
	return nil
}

// Down kills everything in the namespace and removes it. It is a no-op if the
// namespace does not exist.
func (m Manager) Down(ctx context.Context, id string) error {
	unlock, err := lock(id)
	if err != nil {
		return err
	}
	defer unlock()
	if err := m.checkOwner(id); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return teardown(ctx, id)
}

func teardown(ctx context.Context, id string) error {
	var errs []error
	nsPath := filepath.Join("/run/netns", id)
	dev := ifName(id)
	if exists(nsPath) {
		errs = append(errs, killAll(ctx, id))
		// Delete the interface explicitly: a surviving process would keep the
		// namespace alive, but without the interface it has no network.
		if run(ctx, "ip", "-n", id, "link", "show", "dev", dev) == nil {
			errs = append(errs, run(ctx, "ip", "-n", id, "link", "del", dev))
		}
		errs = append(errs, run(ctx, "ip", "netns", "del", id))
	}
	// Left in the host namespace if Up failed before moving it.
	if exists(filepath.Join("/sys/class/net", dev)) {
		errs = append(errs, run(ctx, "ip", "link", "del", dev))
	}
	errs = append(errs, os.RemoveAll(filepath.Join(etcNetns, id)))
	if err := errors.Join(errs...); err != nil {
		return err // keep the owner file so that cleanup can retry
	}
	return os.Remove(ownerPath(id))
}

func killAll(ctx context.Context, id string) error {
	for _, step := range []struct {
		sig  syscall.Signal
		wait time.Duration
	}{{syscall.SIGTERM, 3 * time.Second}, {syscall.SIGKILL, 5 * time.Second}} {
		deadline := time.Now().Add(step.wait)
		for first := true; ; first = false {
			pids, err := pidsIn(ctx, id)
			if err != nil {
				return err
			}
			if len(pids) == 0 {
				return nil
			}
			if first || step.sig == syscall.SIGKILL {
				for _, pid := range pids {
					_ = syscall.Kill(pid, step.sig)
				}
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return fmt.Errorf("processes in namespace %s survived SIGKILL", id)
}

func pidsIn(ctx context.Context, id string) ([]int, error) {
	out, err := output(ctx, "ip", "netns", "pids", id)
	if err != nil {
		return nil, err
	}
	var pids []int
	for f := range strings.FieldsSeq(out) {
		pid, err := strconv.Atoi(f)
		if err != nil || pid <= 1 {
			return nil, errors.New("unexpected output from ip netns pids")
		}
		pids = append(pids, pid)
	}
	return pids, nil
}

// List returns the caller's namespaces, without handshake data.
func (m Manager) List() ([]Namespace, error) {
	files, err := filepath.Glob(filepath.Join(runDir, "*.json"))
	if err != nil {
		return nil, err
	}
	list := []Namespace{}
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".json")
		if ValidID(id) && m.checkOwner(id) == nil {
			list = append(list, Namespace{ID: id})
		}
	}
	return list, nil
}

// Status returns one namespace with its latest handshake.
func (m Manager) Status(ctx context.Context, id string) (Namespace, error) {
	ns := Namespace{ID: id}
	if err := m.checkOwner(id); err != nil {
		return ns, err
	}
	// Not `wg show dump`: that prints the private key.
	out, err := output(ctx, "ip", "netns", "exec", id, "wg", "show", ifName(id), "latest-handshakes")
	if err != nil {
		return ns, err
	}
	f := strings.Fields(out)
	if len(f) != 2 {
		return ns, errors.New("unexpected output from wg show")
	}
	ns.LatestHandshake, err = strconv.ParseInt(f[1], 10, 64)
	return ns, err
}

// Exec replaces the current process with program, running inside the namespace
// as the given user. It only returns on error.
func (m Manager) Exec(id string, gid int, env []string, program string, args []string) error {
	if m.UID == 0 {
		return errors.New("refusing to run as root")
	}
	if err := m.checkOwner(id); err != nil {
		return err
	}
	if !filepath.IsAbs(program) {
		return errors.New("program path must be absolute")
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		return err
	}
	// no-new-privs is deliberately not set: it would break the setuid
	// chrome-sandbox that Chromium needs where user namespaces are restricted.
	argv := []string{
		"ip", "netns", "exec", id,
		"setpriv", "--reuid=" + strconv.Itoa(m.UID), "--regid=" + strconv.Itoa(gid),
		"--init-groups", "--inh-caps=-all", "--", program,
	}
	return syscall.Exec(ip, append(argv, args...), env)
}

func (m Manager) checkOwner(id string) error {
	data, err := os.ReadFile(ownerPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("namespace %s is not up: %w", id, fs.ErrNotExist)
	} else if err != nil {
		return err
	}
	var o owner
	if err := json.Unmarshal(data, &o); err != nil {
		return err
	}
	if o.UID != m.UID && m.UID != 0 {
		return fmt.Errorf("namespace %s belongs to another user", id)
	}
	return nil
}

func ownerPath(id string) string { return filepath.Join(runDir, id+".json") }

func lock(id string) (func(), error) {
	if !ValidID(id) {
		return nil, errors.New("invalid endpoint ID")
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(runDir, id+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func setConf(ctx context.Context, dev string, c *wireguard.Config) error {
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "wg", "setconf", dev, "/dev/stdin")
	cmd.Stdin = strings.NewReader(c.SetConf())
	if err := cmd.Run(); err != nil {
		// wg quotes offending input in its messages, so do not repeat them.
		return errors.New("wg setconf failed (does the endpoint host name resolve?)")
	}
	return nil
}

func run(ctx context.Context, name string, args ...string) error {
	_, err := output(ctx, name, args...)
	return err
}

func output(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// writeFile writes atomically with exact permissions.
func writeFile(path, data string, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.WriteString(data)
	err = errors.Join(err, f.Chmod(mode), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
