//go:build linux

// Command browser-nethelper is the setuid-root part of the launcher.
//
// Install it root:custombrowser 4750. It takes endpoint IDs, never paths: the
// programs it can start are listed in a root-owned file.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/datvo2k/fingerprint-chromium/internal/netns"
	"github.com/datvo2k/fingerprint-chromium/internal/wireguard"
)

const configPath = "/etc/custom-browser/helper.json"

// allowedEnv is everything the browser inherits from the caller.
var allowedEnv = []string{
	"DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
	"DBUS_SESSION_BUS_ADDRESS", "HOME", "TZ", "LANG",
}

type config struct {
	Browser string `json:"browser"`
	Probe   string `json:"probe"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "browser-nethelper:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	uid, gid := os.Getuid(), os.Getgid()
	if os.Geteuid() != 0 {
		return errors.New("must be installed setuid root")
	}
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	for _, k := range allowedEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	// Nothing from the caller's environment reaches the root commands.
	os.Clearenv()
	if err := os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"); err != nil {
		return err
	}
	syscall.Umask(0o022)
	if err := syscall.Setresgid(0, 0, 0); err != nil {
		return err
	}
	if err := syscall.Setresuid(0, 0, 0); err != nil {
		return err
	}

	if len(args) == 0 {
		return errors.New("usage: browser-nethelper import | up ID | down ID | status [ID] | probe ID [ARG...] | exec ID [ARG...]")
	}
	cmd, args := args[0], args[1:]
	m := netns.Manager{UID: uid}
	ctx := context.Background()

	if cmd == "import" && len(args) == 0 {
		c, err := wireguard.Parse(os.Stdin)
		if err != nil {
			return err
		}
		id, err := m.Import(c)
		if err != nil {
			return err
		}
		return printJSON(map[string]string{"id": id, "key_fingerprint": c.KeyFingerprint()})
	}
	if cmd == "status" && len(args) == 0 {
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		list, err := m.List()
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"browser": cfg.Browser, "namespaces": list})
	}

	if len(args) == 0 || !netns.ValidID(args[0]) {
		return fmt.Errorf("%s needs a valid endpoint ID", cmd)
	}
	id, rest := args[0], args[1:]
	if len(rest) > 0 && cmd != "exec" && cmd != "probe" {
		return errors.New("too many arguments")
	}
	switch cmd {
	case "up":
		return m.Up(ctx, id)
	case "down":
		return m.Down(ctx, id)
	case "status":
		ns, err := m.Status(ctx, id)
		if err != nil {
			return err
		}
		return printJSON(ns)
	case "exec", "probe":
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		if cmd == "probe" {
			return m.Exec(id, gid, env, cfg.Probe, rest)
		}
		for _, a := range rest {
			if strings.HasPrefix(strings.TrimLeft(a, "-"), "no-sandbox") {
				return errors.New("--no-sandbox is not allowed")
			}
		}
		return m.Exec(id, gid, env, cfg.Browser, rest)
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func loadConfig() (config, error) {
	var c config
	f, err := os.Open(configPath)
	if err != nil {
		return c, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return c, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		return c, fmt.Errorf("%s must be owned by root and not writable by others", configPath)
	}
	dec := json.NewDecoder(io.LimitReader(f, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", configPath, err)
	}
	if !filepath.IsAbs(c.Browser) || !filepath.IsAbs(c.Probe) {
		return c, fmt.Errorf("%s: browser and probe must be absolute paths", configPath)
	}
	return c, nil
}

func printJSON(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }
