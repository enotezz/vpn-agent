package plugin

import (
	"fmt"
	"os"
	"time"

	"vpn-agent/internal/appdir"
)

// The kinds of event the system emits: what the names say, with tags,
// counts and verdicts in the detail.
const (
	EvConfigRejected   = "config.rejected"
	EvRulesApplied     = "rules.applied"
	EvRouterRestarted  = "router.restarted"
	EvRouterRolledBack = "router.rolled_back"
	EvServersChanged   = "servers.changed"
	EvPinChanged       = "pin.changed"
	EvPinKept          = "pin.kept"
	EvPinLost          = "pin.lost"
	EvHostsChanged     = "hosts.changed"
	EvPluginEnabled    = "plugin.enabled"
	EvPluginDisabled   = "plugin.disabled"
)

// Emit hands an event to the events plugin the live directory runs; without
// one it is dropped. Whatever goes wrong is said once on stderr: an event
// is a record of what happened, never a reason for what happened to fail.
// The caller holds the lock of the live directory.
func Emit(paths *appdir.Paths, kind, source, detail string) {
	m, ok := ReadActive(paths, nil).Of(KindEvents)
	if !ok {
		return
	}
	sink, ok := m.Impl.(Sink)
	if !ok {
		return
	}
	if err := sink.Emit(Event{At: time.Now(), Kind: kind, Source: source, Detail: detail}); err != nil {
		say(os.Stderr, fmt.Sprintf("событие %s не записано: %v", kind, err))
	}
}
