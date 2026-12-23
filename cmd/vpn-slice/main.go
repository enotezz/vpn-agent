// Command vpn-slice rebuilds the xray config from the hosts list and the
// server list, and bounces the router; with --capture it only turns the RTC
// capture on for the config the router runs.
package main

import (
	"flag"
	"fmt"
	"os"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/plugins"
	"vpn-agent/internal/slice"
)

func main() {
	if err := plugins.RegisterAll(); err != nil {
		fmt.Fprintln(os.Stderr, "vpn-slice:", err)
		os.Exit(1)
	}
	dryRun := flag.Bool("dry-run", false, "build and validate the config, but leave the live config and the router untouched")
	capture := flag.Bool("capture", false, "only turn the RTC capture on: wait for the router's device and load the pf rule the ports build; nothing is rebuilt or restarted")
	flag.Parse()
	if *capture && *dryRun {
		fmt.Fprintln(os.Stderr, "vpn-slice: --dry-run и --capture не сочетаются")
		os.Exit(1)
	}
	if appdir.NeedRoot(*dryRun) {
		if err := appdir.Elevate(); err != nil {
			fmt.Fprintln(os.Stderr, "vpn-slice:", err)
			os.Exit(1)
		}
	}
	var err error
	if *capture {
		err = slice.EnableCapture(os.Stderr)
	} else {
		err = slice.Rebuild(slice.Options{DryRun: *dryRun}, os.Stdout, os.Stderr)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vpn-slice:", err)
		os.Exit(1)
	}
}
