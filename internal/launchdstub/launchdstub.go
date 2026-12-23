// Package launchdstub is the launchctl of the tests: a stub first in PATH
// that logs its arguments, the answers it gives to `launchctl print`, and a
// plist under a sandbox's HOME. Only tests import it.
package launchdstub

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"vpn-agent/internal/config"
)

// Label is the launchd label of the agent, as the settings in effect give it.
func Label(name string) string { return config.Get().Agent(name).Label }

// Launchctl puts a fake launchctl in PATH that logs its arguments and runs
// the given shell behavior; the test runs as a sandbox, so the domain is the
// user's and the plists live in its own HOME. It returns the log's path: the
// file appears with the first call.
func Launchctl(t *testing.T, behavior string) string {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	dir := t.TempDir()
	log := filepath.Join(t.TempDir(), "launchctl.log")
	script := "#!/bin/sh\necho \"$*\" >> \"" + log + "\"\n" + behavior + "\n"
	if err := os.WriteFile(filepath.Join(dir, "launchctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return log
}

// PrintOK answers `launchctl print` with output, everything else with exit 0.
func PrintOK(t *testing.T, output string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "print.out")
	if err := os.WriteFile(f, []byte(output), 0o644); err != nil {
		t.Fatal(err)
	}
	// PATH стаба — только его каталог: печать идёт билтинами, cat недоступен.
	return "case \"$1\" in print) while IFS= read -r line; do printf '%s\\n' \"$line\"; done < \"" + f + "\"; exit 0;; esac\nexit 0"
}

// PrintFails answers `launchctl print` with a failure: launchd holds nothing.
const PrintFails = "case \"$1\" in print) exit 1;; esac\nexit 0"

// Plist runs the test as a sandbox and puts an agent plist into its
// ~/Library/LaunchAgents: a sandbox bootstraps from there, and the real
// /Library/LaunchDaemons stays untouched. It returns the plist's path.
func Plist(t *testing.T, label string) string {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	plist := filepath.Join(dir, label+".plist")
	if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	return plist
}

// Calls are the arguments of every launchctl call the stub saw, in order.
func Calls(t *testing.T, log string) []string {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

// Domain is the launchd domain of a sandbox: the user's.
func Domain() string {
	return "gui/" + strconv.Itoa(os.Geteuid())
}

// RunningOutput is what the real launchctl print says of a loaded, running
// service — with the nested blocks whose own «state = active» must not pass
// for the service's.
const RunningOutput = `system/com.enotezz.vpn-slice = {
	active count = 1
	path = /Library/LaunchDaemons/com.enotezz.vpn-slice.plist
	state = running
	pid = 123

	last exit code = 0
	endpoints = {
		http = {
			state = active
			listen fd = 17
		}
		socks = {
			state = active
			listen fd = 18
		}
	}
}
`
