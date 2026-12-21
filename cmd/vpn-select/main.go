// Command vpn-select picks the active VPN server with Jev and pins it.
package main

import (
	"flag"
	"fmt"
	"os"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/selector"
)

func main() { os.Exit(run()) }

// run returns the exit code so that the deferred lock release executes.
func run() int {
	dryRun := flag.Bool("dry-run", false, "ask Jev and print the decision, but change nothing")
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
	if err := selector.Run(paths, selector.Options{DryRun: *dryRun}, os.Stdout, os.Stderr); err != nil {
		return fail(err)
	}
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "vpn-select:", err)
	return 1
}
