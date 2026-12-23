// Command vpn-select picks the active VPN server with Jev and pins it.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/plugins"
	"vpn-agent/internal/selector"
)

func main() { os.Exit(run()) }

// run returns the exit code so that the deferred lock release executes.
func run() int {
	if err := plugins.RegisterAll(); err != nil {
		return fail(err)
	}
	dryRun := flag.Bool("dry-run", false, "ask Jev and print the decision, but change nothing")
	flag.Parse()
	if appdir.NeedRoot(*dryRun) {
		if err := appdir.Elevate(); err != nil {
			return fail(err)
		}
	}

	paths, err := appdir.New()
	if err != nil {
		return fail(err)
	}
	if !*dryRun {
		appdir.TouchLog(paths.SelectLog)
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

// fail prints the error, unless the selector already printed it with its
// context: the same line twice in the log is noise people grep through.
func fail(err error) int {
	var reported *selector.Reported
	if !errors.As(err, &reported) {
		fmt.Fprintln(os.Stderr, "vpn-select:", err)
	}
	return 1
}
