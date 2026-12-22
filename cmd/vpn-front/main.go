// Command vpn-front is the proxy the machine talks to: the http and socks
// ports the clients are pointed at, with a failover to the VPN target for a
// destination the direct path does not serve. It runs as long as the router
// and writes nothing in the live directory.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/front"
)

func main() { os.Exit(run()) }

func run() int {
	flag.Parse()
	paths, err := appdir.New()
	if err != nil {
		return fail(err)
	}
	// launchd appends to this log: the file must be the owner's before.
	appdir.TouchLog(paths.FrontLog)
	// A SIGTERM (launchctl bootout, kill) stops the listeners; the
	// connections in flight end with the process.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := front.New(front.Live(paths)).ListenAndServe(ctx); err != nil {
		return fail(err)
	}
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "vpn-front:", err)
	return 1
}
