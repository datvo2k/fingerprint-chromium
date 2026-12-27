// Package config holds the launcher settings and paths.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
)

// Config is read from ~/.config/custom-browser/config.json. All fields are optional.
type Config struct {
	HelperPath string `json:"helper_path"`
	// ExitIPURL returns the caller's IPv4 address as plain text. It is asked
	// both through the tunnel and directly, to prove that the two differ.
	ExitIPURL string `json:"exit_ip_url"`
	// DNSCheckName is resolved through the tunnel's DNS server.
	DNSCheckName        string `json:"dns_check_name"`
	MaxConcurrentPerKey int    `json:"max_concurrent_per_key"`
	CheckParallelism    int    `json:"check_parallelism"`
}

// DataDir is where state.db and the identities live.
func DataDir() (string, error) {
	if d := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "custom-browser"), nil
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".local/share/custom-browser"), err
}

// Load reads the config file, or returns the defaults if there is none.
func Load() (Config, error) {
	c := Config{
		HelperPath:          "/usr/local/bin/browser-nethelper",
		ExitIPURL:           "https://api.ipify.org",
		DNSCheckName:        "example.com",
		MaxConcurrentPerKey: 1,
		CheckParallelism:    5,
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return c, err
	}
	path := filepath.Join(dir, "custom-browser/config.json")
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	} else if err != nil {
		return c, err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	u, err := url.Parse(c.ExitIPURL)
	switch {
	case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "":
		return c, fmt.Errorf("%s: exit_ip_url is invalid", path)
	case !filepath.IsAbs(c.HelperPath):
		return c, fmt.Errorf("%s: helper_path must be absolute", path)
	case c.DNSCheckName == "":
		return c, fmt.Errorf("%s: dns_check_name is empty", path)
	case c.MaxConcurrentPerKey < 1:
		return c, fmt.Errorf("%s: max_concurrent_per_key must be at least 1", path)
	case c.CheckParallelism < 1 || c.CheckParallelism > 5:
		return c, fmt.Errorf("%s: check_parallelism must be between 1 and 5", path)
	}
	return c, nil
}
