// Package wireguard parses and validates WireGuard client configs.
//
// Only the keys needed to bring up a full-tunnel client are accepted. Everything
// else is rejected, in particular the wg-quick hooks, which are shell commands
// that would run as root.
package wireguard

import (
	"bufio"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// MaxConfigSize bounds how much input Parse reads.
const MaxConfigSize = 64 << 10

const defaultMTU = 1420

// Key is a base64 WireGuard key. It never prints its value.
type Key string

// String hides the key from fmt.
func (Key) String() string { return "(redacted)" }

// GoString hides the key from %#v.
func (Key) GoString() string { return "(redacted)" }

// Config is a validated client config with exactly one peer.
type Config struct {
	PrivateKey   Key
	Addresses    []netip.Prefix
	DNS          []netip.Addr
	MTU          int
	PublicKey    string // peer
	PresharedKey Key
	AllowedIPs   []netip.Prefix
	Endpoint     string // host:port
	Keepalive    int
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// Parse reads and validates a config. Error messages never contain values,
// because a malformed line may hold key material.
func Parse(r io.Reader) (*Config, error) {
	limited := &io.LimitedReader{R: r, N: MaxConfigSize + 1}
	c := &Config{MTU: defaultMTU}
	section := ""
	seen := map[string]bool{}
	sc := bufio.NewScanner(limited)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			if section != "[interface]" && section != "[peer]" {
				return nil, fmt.Errorf("line %d: unknown section", n)
			}
			if seen[section] {
				return nil, fmt.Errorf("line %d: duplicate section %s (exactly one peer is supported)", n, section)
			}
			seen[section] = true
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", n)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if section == "" {
			return nil, fmt.Errorf("line %d: key outside of a section", n)
		}
		switch key {
		case "preup", "postup", "predown", "postdown":
			return nil, fmt.Errorf("line %d: %s is not allowed: it runs shell commands as root", n, key)
		}
		// Address, DNS and AllowedIPs may legally repeat; the rest may not.
		id := section + key
		if seen[id] && key != "address" && key != "dns" && key != "allowedips" {
			return nil, fmt.Errorf("line %d: duplicate key %s", n, printable(key))
		}
		seen[id] = true
		if err := c.set(section, key, value); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if limited.N <= 0 {
		return nil, errors.New("config is too large")
	}
	return c, c.validate()
}

func printable(s string) string {
	if regexp.MustCompile(`^[a-z]{1,32}$`).MatchString(s) {
		return s
	}
	return "(unprintable)"
}

func (c *Config) set(section, key, value string) error {
	switch section + key {
	case "[interface]privatekey":
		if !validKey(value) {
			return errors.New("PrivateKey is not a valid key")
		}
		c.PrivateKey = Key(value)
	case "[interface]address":
		for _, s := range splitList(value) {
			p, err := parsePrefix(s)
			if err != nil {
				return errors.New("invalid Address: expected an IP or prefix")
			}
			c.Addresses = append(c.Addresses, p)
		}
	case "[interface]dns":
		for _, s := range splitList(value) {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return errors.New("DNS must be a list of IP addresses")
			}
			c.DNS = append(c.DNS, a)
		}
	case "[interface]mtu":
		v, err := strconv.Atoi(value)
		if err != nil || v < 1280 || v > 9000 {
			return errors.New("MTU must be between 1280 and 9000")
		}
		c.MTU = v
	case "[peer]publickey":
		if !validKey(value) {
			return errors.New("PublicKey is not a valid key")
		}
		c.PublicKey = value
	case "[peer]presharedkey":
		if !validKey(value) {
			return errors.New("PresharedKey is not a valid key")
		}
		c.PresharedKey = Key(value)
	case "[peer]allowedips":
		for _, s := range splitList(value) {
			p, err := parsePrefix(s)
			if err != nil {
				return errors.New("AllowedIPs is not a valid list of prefixes")
			}
			c.AllowedIPs = append(c.AllowedIPs, p.Masked())
		}
	case "[peer]endpoint":
		host, port, err := net.SplitHostPort(value)
		if err != nil {
			return errors.New("invalid Endpoint: expected host:port")
		}
		if _, err := netip.ParseAddr(host); err != nil && !hostRE.MatchString(host) {
			return errors.New("invalid Endpoint host")
		}
		if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
			return errors.New("invalid Endpoint port")
		}
		c.Endpoint = value
	case "[peer]persistentkeepalive":
		if strings.EqualFold(value, "off") {
			return nil
		}
		v, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return errors.New("PersistentKeepalive must be between 0 and 65535")
		}
		c.Keepalive = int(v)
	default:
		return fmt.Errorf("key %s is not allowed in %s", printable(key), section)
	}
	return nil
}

func (c *Config) validate() error {
	switch {
	case c.PrivateKey == "":
		return errors.New("missing PrivateKey")
	case len(c.Addresses) == 0:
		return errors.New("missing Address")
	case len(c.DNS) == 0:
		return errors.New("missing DNS: without it lookups could leave the tunnel")
	case c.PublicKey == "":
		return errors.New("missing peer PublicKey")
	case c.Endpoint == "":
		return errors.New("missing peer Endpoint")
	}
	hasV4 := false
	for _, a := range c.Addresses {
		hasV4 = hasV4 || a.Addr().Is4()
	}
	if !hasV4 {
		return errors.New("an IPv4 Address is required")
	}
	for _, p := range c.AllowedIPs {
		if p.Addr().Is4() && p.Bits() == 0 {
			return nil
		}
	}
	return errors.New("AllowedIPs must contain 0.0.0.0/0")
}

// HasIPv6 reports whether the tunnel has an IPv6 address.
func (c *Config) HasIPv6() bool {
	for _, a := range c.Addresses {
		if a.Addr().Is6() {
			return true
		}
	}
	return false
}

// SetConf renders the subset of the config understood by `wg setconf`.
// The result contains the private key: only ever pipe it to wg.
func (c *Config) SetConf() string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\n", string(c.PrivateKey), c.PublicKey)
	if c.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", string(c.PresharedKey))
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\nEndpoint = %s\n", join(c.AllowedIPs), c.Endpoint)
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.Keepalive)
	}
	return b.String()
}

// Render writes the complete normalized config, including secrets.
func (c *Config) Render() string {
	iface, peer, _ := strings.Cut(c.SetConf(), "\n\n")
	return fmt.Sprintf("%s\nAddress = %s\nDNS = %s\nMTU = %d\n\n%s", iface, join(c.Addresses), join(c.DNS), c.MTU, peer)
}

// ID is a stable 8 hex digit identifier: importing the same config twice
// gives the same ID.
func (c *Config) ID() string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s", c.KeyFingerprint(), c.PublicKey, c.Endpoint, join(c.Addresses))
	return hex.EncodeToString(h.Sum(nil))[:8]
}

// KeyFingerprint is a hash of the client public key. Configs that share a key
// share a fingerprint.
func (c *Config) KeyFingerprint() string {
	raw, err := base64.StdEncoding.DecodeString(string(c.PrivateKey))
	if err != nil {
		return ""
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(priv.PublicKey().Bytes())
	return hex.EncodeToString(sum[:])
}

func validKey(s string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == 32
}

func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, errors.New("invalid address")
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.ParsePrefix(s)
}

func splitList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func join[T fmt.Stringer](items []T) string {
	s := make([]string, len(items))
	for i, it := range items {
		s[i] = it.String()
	}
	return strings.Join(s, ", ")
}
