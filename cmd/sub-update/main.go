// Command sub-update refreshes the server list from the subscription and
// applies it through the router rebuild.
package main

import (
	"flag"
	"fmt"
	"os"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/subscription"
)

func main() { os.Exit(run()) }

// run returns the exit code so that the deferred lock release executes.
func run() int {
	dryRun := flag.Bool("dry-run", false, "fetch and stage the server list, but replace nothing and restart nothing")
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
	if err := subscription.Update(paths, subscription.Options{DryRun: *dryRun}, os.Stdout, os.Stderr); err != nil {
		return fail(err)
	}
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "sub-update:", err)
	return 1
}
