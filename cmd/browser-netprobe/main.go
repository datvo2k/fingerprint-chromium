// Command browser-netprobe checks DNS and the exit IP from inside a tunnel
// namespace. browser-nethelper starts it as the calling user.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/datvo2k/fingerprint-chromium/internal/probe"
)

func main() {
	url := flag.String("url", "", "URL that returns the caller's IP as plain text")
	dns := flag.String("dns", "", "name to resolve")
	timeout := flag.Duration("timeout", 15*time.Second, "overall timeout")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	res, err := probe.Run(ctx, *url, *dns)
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(res)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "browser-netprobe:", err)
		os.Exit(1)
	}
}
