// Command vpn-sense probes destinations outside the hosts list and flips the
// restricted ones to the VPN: directly they must fail (or answer >= 400, or
// answer with a body that stalls) while the router answers and moves its body.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/plugins"
	"vpn-agent/internal/sense"
)

func main() { os.Exit(run()) }

// run returns the exit code so that the deferred lock release executes.
func run() int {
	if err := plugins.RegisterAll(); err != nil {
		return fail(err)
	}
	dryRun := flag.Bool("dry-run", false, "probe and report the verdicts, but change nothing")
	maxProbes := flag.Int("max-probes", config.Get().Sense.DefaultMaxProbes, "how many domains one run may probe")
	flag.Parse()
	if appdir.NeedRoot(*dryRun) {
		if err := appdir.Elevate(); err != nil {
			return fail(err)
		}
	}

	// A SIGTERM (launchctl bootout, kill) must not cut the run short of its
	// deferred cleanup: a sweep in flight owns a private xray and a config
	// with credentials in $TMPDIR. The signal cancels the run instead, and
	// the sweep stops and removes both on the way out.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	paths, err := appdir.New()
	if err != nil {
		return fail(err)
	}
	if !*dryRun {
		appdir.TouchLog(paths.SenseLog)
	}
	release, err := paths.Lock()
	if err != nil {
		return fail(err)
	}
	defer release()
	if err := sense.Run(ctx, paths, sense.Options{DryRun: *dryRun, MaxProbes: *maxProbes}, os.Stdout, os.Stderr); err != nil {
		return fail(err)
	}
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "vpn-sense:", err)
	return 1
}
