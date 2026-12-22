// Command vpn-slice rebuilds the xray config from the hosts list and the
// server list, and bounces the router.
package main

import (
	"flag"
	"fmt"
	"os"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/slice"
)

func main() {
	dryRun := flag.Bool("dry-run", false, "build and validate the config, but leave the live config and the router untouched")
	flag.Parse()
	if appdir.NeedRoot(*dryRun) {
		if err := appdir.Elevate(); err != nil {
			fmt.Fprintln(os.Stderr, "vpn-slice:", err)
			os.Exit(1)
		}
	}
	if err := slice.Rebuild(slice.Options{DryRun: *dryRun}, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "vpn-slice:", err)
		os.Exit(1)
	}
}
