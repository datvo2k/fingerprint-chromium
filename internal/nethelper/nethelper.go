// Package nethelper calls the privileged browser-nethelper binary.
package nethelper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/datvo2k/fingerprint-chromium/internal/probe"
)

// Client runs the helper at Path.
type Client struct{ Path string }

// Imported describes a stored endpoint.
type Imported struct {
	ID             string `json:"id"`
	KeyFingerprint string `json:"key_fingerprint"`
}

// Namespace is one namespace owned by the current user.
type Namespace struct {
	ID              string `json:"id"`
	LatestHandshake int64  `json:"latest_handshake"`
}

// Info is the helper's overall state.
type Info struct {
	Browser    string      `json:"browser"`
	Namespaces []Namespace `json:"namespaces"`
}

// Import validates and stores a config.
func (c Client) Import(ctx context.Context, conf io.Reader) (r Imported, err error) {
	return r, c.call(ctx, conf, &r, "import")
}

// Up creates the namespace of an endpoint.
func (c Client) Up(ctx context.Context, id string) error { return c.call(ctx, nil, nil, "up", id) }

// Down removes the namespace of an endpoint and kills what runs in it.
func (c Client) Down(ctx context.Context, id string) error { return c.call(ctx, nil, nil, "down", id) }

// Info lists namespaces and the configured browser.
func (c Client) Info(ctx context.Context) (r Info, err error) {
	return r, c.call(ctx, nil, &r, "status")
}

// Status returns one namespace including its latest handshake.
func (c Client) Status(ctx context.Context, id string) (r Namespace, err error) {
	return r, c.call(ctx, nil, &r, "status", id)
}

// Probe checks DNS and the exit IP from inside the namespace.
func (c Client) Probe(ctx context.Context, id, url, dnsName string, timeout time.Duration) (r probe.Result, err error) {
	return r, c.call(ctx, nil, &r, "probe", id, "-url", url, "-dns", dnsName, "-timeout", timeout.String())
}

// BrowserCmd prepares the browser. The helper replaces itself with the browser,
// so the command's PID is the browser's PID.
func (c Client) BrowserCmd(id string, args []string) *exec.Cmd {
	return exec.Command(c.Path, append([]string{"exec", id}, args...)...)
}

func (c Client) call(ctx context.Context, stdin io.Reader, out any, args ...string) error {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, c.Path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &stdout, &stderr
	// The setuid helper cannot be signalled by us, so never wait forever.
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return fmt.Errorf("%s", msg)
		}
		return fmt.Errorf("browser-nethelper %s: %w", args[0], err)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(stdout.Bytes(), out)
}
