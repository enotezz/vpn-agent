// Command vpnctl manages the launchd agents of the installation: their
// list, state, start, stop, restart, the logs, and the hosts list (add).
// Reading needs neither root nor the lock; start, stop, restart and add
// re-exec through sudo — only root drives the system domain's daemons and
// applies the config — and start and add take the lock like every writer of
// the live directory; stop and restart cut a running tick instead of
// waiting for it. Every command belongs to a plugin (internal/plugins) and
// the kernel (internal/plugin) runs it by name.
package main

import (
	"fmt"
	"os"

	"vpn-agent/internal/plugin"
	"vpn-agent/internal/plugins"
)

func main() {
	if err := plugins.RegisterAll(); err != nil {
		fmt.Fprintln(os.Stderr, "vpnctl:", err)
		os.Exit(1)
	}
	os.Exit(plugin.Dispatch(os.Args[1:], os.Stdout, os.Stderr))
}
