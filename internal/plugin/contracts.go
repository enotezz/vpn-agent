package plugin

import (
	"io"
	"time"

	"vpn-agent/internal/appdir"
)

// Event is one thing that happened to the installation — a config applied,
// a pin changed, a plugin turned on — as the journal of the events plugin
// records it: tags, counts and verdicts, never a destination or a secret.
// The sink numbers events as it records them.
type Event struct {
	Seq    int       `json:"seq"`
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Source string    `json:"source"`
	Detail string    `json:"detail"`
}

// Sink takes the events the rest of the system emits; the plugin of the kind
// events carries it. An event it could not record comes back as an error:
// Emit says it once on stderr, and what emitted the event goes on.
type Sink interface{ Emit(Event) error }

// Helper is what the plugin of the kind help does with the texts of the
// registry: the usage of vpnctl, of one command, of one plugin.
type Helper interface {
	Usage(w io.Writer)                     // `vpnctl` without arguments
	Command(w io.Writer, name string) bool // `vpnctl help <command>`
	Plugin(w io.Writer, name string) bool  // `vpnctl plugins help <name>`
}

// Supervisor is what the plugin of the kind lifecycle does to the agents.
// The caller holds the lock of the live directory — the lock does not nest —
// and an empty list of agents is nothing to do.
type Supervisor interface {
	Start(paths *appdir.Paths, w io.Writer, agents ...string) error
	Stop(w io.Writer, agents ...string) error
	Restart(w io.Writer, agents ...string) error
}

// Reporter is what the plugin of the kind observability prints of the
// installation by numbers.
type Reporter interface {
	Metrics(paths *appdir.Paths, w io.Writer) error
}
