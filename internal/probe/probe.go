// Package probe checks connectivity from whatever network namespace it runs in.
package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Result is what a probe inside the tunnel reports.
type Result struct {
	ExitIP    string   `json:"exit_ip"`
	LatencyMS int64    `json:"latency_ms"`
	DNS       []string `json:"dns"`
}

// ExitIP asks url, which must answer with a plain IP address, how it sees us.
// IPv4 only, and proxy environment variables are ignored on purpose.
func ExitIP(ctx context.Context, url string) (netip.Addr, time.Duration, error) {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	start := time.Now()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, 0, fmt.Errorf("exit IP service returned %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return netip.Addr{}, 0, err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil {
		return netip.Addr{}, 0, errors.New("exit IP service did not return a plain IP address")
	}
	return ip.Unmap(), time.Since(start), nil
}

// Run resolves dnsName with the servers in /etc/resolv.conf and then gets the
// exit IP. Build with CGO_ENABLED=0 so that the Go resolver is used.
func Run(ctx context.Context, url, dnsName string) (Result, error) {
	addrs, err := (&net.Resolver{PreferGo: true}).LookupHost(ctx, dnsName)
	if err != nil {
		return Result{}, fmt.Errorf("DNS: %w", err)
	}
	ip, latency, err := ExitIP(ctx, url)
	if err != nil {
		return Result{}, fmt.Errorf("exit IP: %w", err)
	}
	return Result{ExitIP: ip.String(), LatencyMS: latency.Milliseconds(), DNS: addrs}, nil
}
