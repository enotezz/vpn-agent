// Command vpn-sense probes destinations outside the hosts list and flips the
// restricted ones to the VPN: the direct request must fail while the router
// answers.
package main

import (
	"flag"
	"fmt"
	"os"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/sense"
)

func main() { os.Exit(run()) }

// run returns the exit code so that the deferred lock release executes.
func run() int {
	dryRun := flag.Bool("dry-run", false, "probe and report the verdicts, but change nothing")
	maxProbes := flag.Int("max-probes", sense.DefaultMaxProbes, "how many domains one run may probe")
	flag.Parse()

	paths, err := appdir.New()
	if err != nil {
		return fail(err)
	}
	release, err := paths.Lock()
	if err != nil {
		return fail(err)
	}
	defer release()
	if err := sense.Run(paths, sense.Options{DryRun: *dryRun, MaxProbes: *maxProbes}, os.Stdout, os.Stderr); err != nil {
		return fail(err)
	}
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "vpn-sense:", err)
	return 1
}
