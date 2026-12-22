// Package slice rebuilds the xray config from the hosts list and the server
// list, and bounces the router.
package slice

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/router"
	"vpn-agent/internal/shop"
	"vpn-agent/internal/xrayconfig"
)

// External effects of Apply; tests replace them.
var (
	findXray    = router.FindXray
	xrayTest    = router.Test
	xrayRestart = router.Restart
	xrayWaitUp  = router.WaitUp
)

type Options struct {
	// DryRun validates the candidate and leaves it on disk, but keeps the live
	// config and the router untouched.
	DryRun bool
}

// Rebuild locks the live directory and runs Apply.
func Rebuild(o Options, stdout, stderr io.Writer) error {
	paths, err := appdir.New()
	if err != nil {
		return err
	}
	release, err := paths.Lock()
	if err != nil {
		return err
	}
	defer release()
	return Apply(paths, o, stdout, stderr)
}

// Apply builds the config from the hosts list and the server list, lets xray
// validate it, and only then replaces the live config and restarts the router.
// The caller holds the lock of paths.
func Apply(paths *appdir.Paths, o Options, stdout, stderr io.Writer) error {
	xray, err := findXray()
	if err != nil {
		return err
	}
	entries, err := hosts.Read(paths.Hosts)
	if err != nil {
		return err
	}
	domains, ips, err := hosts.Classify(entries)
	if err != nil {
		return err
	}
	servers, err := outbound.Load(paths.Servers)
	if err != nil {
		return err
	}

	pinned := ""
	if state, err := pin.Load(paths.Pin); err != nil {
		fmt.Fprintf(stderr, "vpn-slice: %v, сервер выбирает leastPing\n", err)
	} else if state.Tag != "" && !outbound.HasTag(servers, state.Tag) {
		fmt.Fprintf(stderr, "vpn-slice: закреплённый сервер %s исчез из списка, сервер выбирает leastPing\n", state.Tag)
	} else {
		pinned = state.Tag
	}

	domainPins := map[string]string{}
	if state, err := shop.Load(paths.DomainPins); err != nil {
		fmt.Fprintf(stderr, "vpn-slice: %v, домены идут через общий таргет\n", err)
	} else {
		for domain, tag := range state.Map() {
			// Tag identities do not survive a subscription renumber; a pin to
			// a server that is gone falls back to the shared target, the same
			// way a stale selected.json does.
			if !outbound.HasTag(servers, tag) {
				fmt.Fprintf(stderr, "vpn-slice: сервер %s домена %s исчез из списка, домен идёт через общий таргет\n", tag, domain)
				continue
			}
			domainPins[domain] = tag
		}
	}

	cfg, err := xrayconfig.Build(servers, domains, ips, pinned, domainPins)
	if err != nil {
		return err
	}
	// The candidate carries credentials: the live config does too.
	if err := appdir.WriteAtomic(paths.Candidate, cfg, 0o600); err != nil {
		return err
	}
	// The candidate replaces the live config only after xray accepts it: a bad
	// config.json on disk turns the next restart (crash, reboot) into a
	// launchd respawn loop.
	if out, err := xrayTest(xray, paths.Candidate); err != nil {
		fmt.Fprintln(stderr, "vpn-slice: generated config is invalid, service left untouched")
		for _, line := range tail(out, 5) {
			fmt.Fprintln(stderr, line)
		}
		os.Remove(paths.Candidate)
		return err
	}
	target := xrayconfig.TargetTag(servers, pinned)
	if o.DryRun {
		fmt.Fprintf(stdout, "vpn-slice: config valid (%d entries, target %s), candidate left at %s\n", len(entries), target, paths.Candidate)
		return nil
	}
	if err := os.Rename(paths.Candidate, paths.Config); err != nil {
		return err
	}
	if err := router.RotateLog(paths.Log); err != nil {
		return err
	}
	if err := xrayRestart(appdir.AgentRouter); err != nil {
		return err
	}
	if !xrayWaitUp() {
		fmt.Fprintln(stderr, "vpn-slice: router did not come up, see "+paths.Log)
		return errors.New("router did not come up")
	}
	fmt.Fprintf(stdout, "vpn-slice: router up on 10800/10801 (%d entries)\n", len(entries))
	return nil
}

// tail returns the last n lines of s.
func tail(s string, n int) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}
