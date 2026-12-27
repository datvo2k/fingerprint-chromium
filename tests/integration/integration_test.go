//go:build integration

// Package integration runs the installed binaries against a real WireGuard
// server. It needs root and must only run inside the container built from the
// "integration" target of the Dockerfile.
//
//	host namespace (the container)          srv namespace
//	veth0 192.0.2.1  <------------------->  veth1 192.0.2.2
//	                                        wg0   10.66.0.1 (DNS)
//	                                        lo    198.51.100.1 (exit IP service)
package integration

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	hostIP   = "192.0.2.1"
	home     = "/home/app"
	dataRoot = home + "/.local/share/custom-browser/identities"
	uid      = 1000
	serverIn = "CB_TEST_SERVER"

	// All IPv4 traffic except WireGuard itself, loopback and the port
	// unreachable replies of the server once its tunnel is down.
	leakFilter = "ip and not (udp and port 51820) and not net 127.0.0.0/8 and not (icmp and src host 192.0.2.2)"
)

func TestMain(m *testing.M) {
	if os.Getenv(serverIn) != "" {
		err := http.ListenAndServe(":80", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			_, _ = fmt.Fprintln(w, ip)
		}))
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func sh(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("sh", "-ec", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%s\n%v\n%s", script, err, out)
	}
	return strings.TrimSpace(string(out))
}

// ctl prepares browserctl as the unprivileged user.
func ctl(args ...string) *exec.Cmd {
	cmd := exec.Command("browserctl", args...)
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "SECRET_FROM_SHELL=1", "LD_PRELOAD="}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{uid, 990}}}
	return cmd
}

func mustCtl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := ctl(args...).CombinedOutput()
	if err != nil {
		t.Fatalf("browserctl %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func failCtl(t *testing.T, want string, args ...string) {
	t.Helper()
	out, err := ctl(args...).CombinedOutput()
	if err == nil || !strings.Contains(string(out), want) {
		t.Fatalf("browserctl %v: want failure with %q, got %v\n%s", args, want, err, out)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func read(id, name string) string {
	data, _ := os.ReadFile(filepath.Join(dataRoot, id, "data", name))
	return strings.TrimSpace(string(data))
}

func requests(id string) []string { return strings.Fields(read(id, "requests")) }

func last(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[len(s)-1]
}

// launch starts an identity and waits until its browser has made a request.
func launch(t *testing.T, id string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	_ = os.Remove(filepath.Join(dataRoot, id, "data", "requests"))
	var out bytes.Buffer
	cmd := ctl("run", id)
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = time.Second // a surviving browser keeps the pipe open
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() { // do not let one failure break the following tests
			t.Logf("launcher output:\n%s", out.String())
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = ctl("cleanup").Run()
		}
	})
	eventually(t, "browser of "+id+" to load a page", func() bool { return len(requests(id)) > 1 })
	return cmd, &out
}

// assertClean checks that no namespace, interface, config or lease is left.
func assertClean(t *testing.T) {
	t.Helper()
	if out := sh(t, `ip netns list | grep -v '^srv' || true`); out != "" {
		t.Errorf("leftover namespaces: %s", out)
	}
	if out := sh(t, `ip -o link show type wireguard`); out != "" {
		t.Errorf("leftover interfaces: %s", out)
	}
	if out := sh(t, `ls /etc/netns /run/custom-browser/*.json 2>/dev/null | grep -E '[0-9a-f]{8}' || true`); out != "" {
		t.Errorf("leftover state: %s", out)
	}
	if out := sh(t, `pgrep -af '/opt/browser/[c]hrome' || true`); out != "" {
		t.Errorf("leftover browser processes: %s", out)
	}
	for _, line := range strings.Split(mustCtl(t, "endpoint", "list"), "\n")[1:] {
		if !strings.HasSuffix(strings.TrimSpace(line), "-") {
			t.Errorf("leftover lease: %s", line)
		}
	}
}

func setupNetwork(t *testing.T) (serverPub string) {
	t.Helper()
	serverPub = sh(t, `
umask 077
ip netns add srv
ip link add veth0 type veth peer name veth1 netns srv
ip addr add 192.0.2.1/30 dev veth0
ip link set veth0 up
ip -n srv link set lo up
ip -n srv addr add 192.0.2.2/30 dev veth1
ip -n srv link set veth1 up
ip -n srv addr add 198.51.100.1/32 dev lo
ip route add 198.51.100.0/24 via 192.0.2.2
wg genkey > /tmp/server.key
ip -n srv link add wg0 type wireguard
ip netns exec srv wg set wg0 listen-port 51820 private-key /tmp/server.key
ip -n srv addr add 10.66.0.1/16 dev wg0
ip -n srv link set wg0 up
wg pubkey < /tmp/server.key`)

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	echo := exec.Command("ip", "netns", "exec", "srv", self)
	echo.Env = append(os.Environ(), serverIn+"=1")
	dns := exec.Command("ip", "netns", "exec", "srv", "dnsmasq", "--keep-in-foreground", "--no-resolv", "--no-hosts",
		"--listen-address=10.66.0.1", "--bind-interfaces", "--address=/echo.test/198.51.100.1", "--user=root", "--conf-file=/dev/null")
	for _, c := range []*exec.Cmd{echo, dns} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	}
	eventually(t, "test server", func() bool {
		return exec.Command("curl", "-sf", "-m", "1", "http://198.51.100.1/").Run() == nil
	})
	return serverPub
}

func clientConf(priv, serverPub string, n int) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.66.%d.%d/32\nDNS = 10.66.0.1\n\n"+
		"[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.2:51820\n", priv, n/250, n%250+2, serverPub)
}

func writeConf(t *testing.T, dir, name, data string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// workingConfigs registers two clients with the server and returns a directory
// with their configs.
func workingConfigs(t *testing.T, serverPub string) string {
	t.Helper()
	dir := t.TempDir()
	sh(t, "chmod 755 "+dir+" "+filepath.Dir(dir))
	for n := range 2 {
		priv := sh(t, "wg genkey")
		sh(t, fmt.Sprintf("ip netns exec srv wg set wg0 peer $(echo %s | wg pubkey) allowed-ips 10.66.0.%d/32", priv, n+2))
		writeConf(t, dir, fmt.Sprintf("good-%d.conf", n), clientConf(priv, serverPub, n))
	}
	return dir
}

// TestRealBrowser proves that Chromium starts with its sandbox enabled after the
// helper has dropped privileges, and that its traffic uses the tunnel.
func TestRealBrowser(t *testing.T) {
	browser := os.Getenv("CB_REAL_BROWSER")
	if browser == "" {
		t.Skip("CB_REAL_BROWSER is not set")
	}
	sh(t, "sed -i 's#/opt/browser/chrome#"+browser+"#' /etc/custom-browser/helper.json")
	good := workingConfigs(t, setupNetwork(t))
	mustCtl(t, "endpoint", "import", good)
	id := mustCtl(t, "identity", "create")

	// By name, so that Chromium's own DNS lookup is covered too.
	out, err := ctl("run", id, "--", "--headless", "--disable-gpu", "--dump-dom", "http://echo.test/").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "<pre") || !strings.Contains(string(out), ">10.66.0.") {
		t.Fatalf("page was not loaded through the tunnel: %v\n%s", err, out)
	}

	cmd := ctl("run", id, "--", "--headless", "--disable-gpu", "--remote-debugging-port=0", "http://echo.test/")
	cmd.WaitDelay = time.Second
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Seccomp mode 2 (filter) on a renderer means that its sandbox is active.
	const renderer = `pid=$(pgrep -f -- '[-]-type=renderer' | head -1); [ -n "$pid" ] && grep -q '^Seccomp:.*2' /proc/$pid/status`
	deadline := time.Now().Add(20 * time.Second)
	for exec.Command("sh", "-c", renderer).Run() != nil {
		if time.Now().After(deadline) {
			t.Errorf("no sandboxed renderer\n%s\n%s", sh(t, "ps -eo pid,user,args | cut -c1-200"), log.String())
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if out := sh(t, "pgrep -af -- '[-]-no-sandbox' || true"); out != "" {
		t.Errorf("sandbox is disabled: %s", out)
	}
	mustCtl(t, "stop", id)
	_ = cmd.Wait()
	assertClean(t)
}

func TestM1(t *testing.T) {
	serverPub := setupNetwork(t)

	good := workingConfigs(t, serverPub)
	mustCtl(t, "endpoint", "import", good, "--country", "VN")
	a := mustCtl(t, "identity", "create", "--country", "VN", "--label", "A")
	b := mustCtl(t, "identity", "create", "--country", "VN", "--label", "B")
	failCtl(t, "no suitable endpoint", "identity", "create", "--country", "VN")
	assertClean(t)

	t.Run("files are private", func(t *testing.T) {
		if out := sh(t, `find /var/lib/custom-browser/wg -type f ! \( -user root -perm 600 \)`); out != "" {
			t.Errorf("wrong permissions: %s", out)
		}
		for _, f := range []string{"good-0.conf", "good-1.conf"} {
			priv := sh(t, "awk '/PrivateKey/ {print $3}' "+filepath.Join(good, f))
			if out := sh(t, "grep -rlF '"+priv+"' "+home+" || true"); out != "" {
				t.Errorf("private key found in user files: %s", out)
			}
		}
	})

	t.Run("two identities in parallel", func(t *testing.T) {
		ca, outA := launch(t, a)
		cb, _ := launch(t, b)
		ipA, ipB := last(requests(a)), last(requests(b))
		if !strings.HasPrefix(ipA, "10.66.") || !strings.HasPrefix(ipB, "10.66.") || ipA == ipB {
			t.Errorf("exit IPs: A=%s B=%s", ipA, ipB)
		}

		if got := read(a, "links"); !strings.Contains(got, "wg-") || len(strings.Fields(got)) != 2 {
			t.Errorf("namespace must only have lo and wg: %q", got)
		}
		if got := read(a, "id"); !strings.HasPrefix(got, "uid=1000(app) gid=1000(app)") {
			t.Errorf("browser runs as %s", got)
		}
		for _, line := range strings.Split(read(a, "caps"), "\n") {
			if !strings.HasSuffix(line, "0000000000000000") {
				t.Errorf("browser has capabilities: %s", line)
			}
		}
		if got := read(a, "nsswitch.conf"); !strings.Contains(got, "hosts: files dns") {
			t.Errorf("nsswitch.conf: %s", got)
		}
		if got := read(a, "resolv.conf"); got != "nameserver 10.66.0.1" {
			t.Errorf("resolv.conf: %s", got)
		}
		if got := read(a, "dns"); !strings.Contains(got, "198.51.100.1") {
			t.Errorf("glibc did not resolve through the tunnel: %q", got)
		}
		env := read(a, "env")
		if strings.Contains(env, "SECRET_FROM_SHELL") || !strings.Contains(env, "TZ=Asia/Ho_Chi_Minh") {
			t.Errorf("environment: %s", env)
		}
		if got := read(a, "args"); !strings.Contains(got, "--fingerprint=") || !strings.Contains(got, "--fingerprint-platform=linux") {
			t.Errorf("args: %s", got)
		}

		failCtl(t, "already running", "run", a)
		failCtl(t, "already running", "identity", "delete", a)

		mustCtl(t, "stop", b)
		if err := cb.Wait(); err != nil {
			t.Errorf("launcher B: %v", err)
		}
		if n := len(requests(a)); n == 0 || last(requests(a)) == "FAIL" {
			t.Error("stopping B broke A")
		}
		mustCtl(t, "stop", a)
		if err := ca.Wait(); err != nil {
			t.Errorf("launcher A: %v\n%s", err, outA)
		}
		if read(a, "clean-exit") != "ok" {
			t.Error("browser was killed instead of being asked to exit")
		}
		assertClean(t)
	})

	t.Run("one endpoint has one user", func(t *testing.T) {
		pathB := filepath.Join(dataRoot, b, "identity.json")
		orig, err := os.ReadFile(pathB)
		if err != nil {
			t.Fatal(err)
		}
		epA := sh(t, "sed -n 's/.*\"endpoint_id\": \"\\(.*\\)\".*/\\1/p' "+filepath.Join(dataRoot, a, "identity.json"))
		sh(t, "sed -i 's/\"endpoint_id\": \".*\"/\"endpoint_id\": \""+epA+"\"/' "+pathB)
		defer func() { _ = os.WriteFile(pathB, orig, 0o600) }()
		cmd, _ := launch(t, a)
		failCtl(t, "in use by "+a, "run", b)
		mustCtl(t, "stop", a)
		_ = cmd.Wait()
		assertClean(t)
	})

	t.Run("tunnel loss does not leak", func(t *testing.T) {
		cmd, _ := launch(t, a)
		// Everything IPv4 leaving the host namespace except WireGuard itself.
		dump := exec.Command("tcpdump", "-lnn", "-i", "any", leakFilter)
		var pkts, log bytes.Buffer
		dump.Stdout, dump.Stderr = &pkts, &log
		if err := dump.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		before := len(requests(a))
		sh(t, "ip -n srv link set wg0 down")
		eventually(t, "requests to fail", func() bool {
			r := requests(a)
			return len(r) >= before+4 && last(r) == "FAIL" && r[len(r)-2] == "FAIL"
		})
		for _, r := range requests(a) {
			if r != "FAIL" && !strings.HasPrefix(r, "10.66.") {
				t.Errorf("request left outside of the tunnel with IP %s", r)
			}
		}
		_ = dump.Process.Signal(syscall.SIGINT)
		_ = dump.Wait()
		if strings.TrimSpace(pkts.String()) != "" {
			t.Errorf("traffic outside of the tunnel:\n%s", pkts.String())
		}
		if !strings.Contains(log.String(), "0 packets captured") {
			t.Errorf("tcpdump: %s", log.String())
		}
		mustCtl(t, "stop", a)
		_ = cmd.Wait()

		failCtl(t, "failed its check", "run", a)
		sh(t, "ip -n srv link set wg0 up")
		assertClean(t)
	})

	t.Run("the leak capture can see leaks", func(t *testing.T) {
		out := sh(t, "timeout 5 tcpdump -lnn -c 1 -i any '"+leakFilter+"' 2>/dev/null & "+
			"sleep 1; curl -s -m 2 http://198.51.100.1/ >/dev/null; wait")
		if !strings.Contains(out, "198.51.100.1") {
			t.Errorf("control request was not captured: %q", out)
		}
	})

	t.Run("cleanup after the launcher is killed", func(t *testing.T) {
		cmd, _ := launch(t, a)
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		if out := mustCtl(t, "identity", "list"); !strings.Contains(out, "stale") {
			t.Errorf("identity list: %s", out)
		}
		failCtl(t, "in use", "run", a) // must not start a second browser
		mustCtl(t, "cleanup")
		assertClean(t)
		if read(a, "cookies") != "keep" {
			t.Error("cleanup touched the data-dir")
		}
	})

	t.Run("cleanup leaves running identities alone", func(t *testing.T) {
		cmd, _ := launch(t, a)
		mustCtl(t, "cleanup")
		n := len(requests(a))
		eventually(t, "more requests", func() bool { r := requests(a); return len(r) > n+2 && last(r) != "FAIL" })
		mustCtl(t, "stop", a)
		_ = cmd.Wait()
		assertClean(t)
	})

	t.Run("helper rejects bad input", func(t *testing.T) {
		for _, c := range []struct{ want, args string }{
			{"valid endpoint ID", "up ../../etc"},
			{"valid endpoint ID", "down srv"},
			{"load endpoint", "up 00000000"},
			{"not up", "exec 00000000 --x"},
			{"--no-sandbox", "exec 00000000 --no-sandbox"},
			{"too many", "up 00000000 x"},
		} {
			cmd := exec.Command("browser-nethelper", strings.Fields(c.args)...)
			cmd.SysProcAttr = ctl().SysProcAttr
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), c.want) {
				t.Errorf("%s: want %q, got %v %s", c.args, c.want, err, out)
			}
		}
		// Outside of the custombrowser group the helper cannot be executed at all.
		cmd := exec.Command("browser-nethelper", "status")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		if err := cmd.Run(); err == nil {
			t.Error("helper ran for a user outside of the group")
		}
	})

	t.Run("import 200 configs", func(t *testing.T) {
		dir := t.TempDir()
		sh(t, "chmod 755 "+dir+" "+filepath.Dir(dir))
		for n := range 200 {
			writeConf(t, dir, fmt.Sprintf("ep-%03d.conf", n), clientConf(sh(t, "wg genkey"), serverPub, n+10))
		}
		hook := strings.Replace(clientConf(sh(t, "wg genkey"), serverPub, 1), "DNS", "PostUp = touch /tmp/pwned\nDNS", 1)
		writeConf(t, dir, "hook.conf", hook)
		writeConf(t, dir, "broken.conf", "nonsense")
		out, err := ctl("endpoint", "import", dir, "--country", "US").CombinedOutput()
		if err == nil {
			t.Error("a partial import must exit non-zero")
		}
		for _, want := range []string{"imported 200, already known 0, failed 2", "hook.conf: ", "postup is not allowed", "broken.conf: "} {
			if !strings.Contains(string(out), want) {
				t.Errorf("missing %q in:\n%s", want, out)
			}
		}
		if _, err := os.Stat("/tmp/pwned"); err == nil {
			t.Error("PostUp was executed")
		}
		if out, _ := ctl("endpoint", "import", dir, "--country", "US").CombinedOutput(); !strings.Contains(string(out), "imported 0, already known 200") {
			t.Errorf("second import is not idempotent:\n%s", out)
		}
	})

	t.Run("endpoint check", func(t *testing.T) {
		list := mustCtl(t, "endpoint", "list")
		var ids []string
		for _, line := range strings.Split(list, "\n") {
			if f := strings.Fields(line); strings.HasPrefix(f[1], "good-") || f[1] == "ep-000" {
				ids = append(ids, f[0])
			}
		}
		out, err := ctl(append([]string{"endpoint", "check"}, ids...)...).CombinedOutput()
		if err == nil || strings.Count(string(out), "  ok  ") != 2 || strings.Count(string(out), "FAILED") != 1 {
			t.Errorf("want 2 ok and 1 failure: %v\n%s", err, out)
		}
		if out := mustCtl(t, "endpoint", "list", "--healthy"); strings.Count(out, "\n") != 2 {
			t.Errorf("healthy list:\n%s", out)
		}
		assertClean(t)
	})

	t.Run("identity delete", func(t *testing.T) {
		cmd := ctl("identity", "delete", b)
		cmd.Stdin = strings.NewReader("yes\n")
		if err := cmd.Run(); err == nil || read(b, "cookies") != "keep" {
			t.Error("deleted without the ID being typed")
		}
		cmd = ctl("identity", "delete", b)
		cmd.Stdin = strings.NewReader(b + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v %s", err, out)
		}
		if _, err := os.Stat(filepath.Join(dataRoot, b)); err == nil {
			t.Error("identity still exists")
		}
	})
}
