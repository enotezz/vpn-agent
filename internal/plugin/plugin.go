// Package plugin is the kernel of the plugin system: the registry of the
// plugins the build carries, the commands they own, the file of the live
// directory that says which implementation of a kind is active, and the
// contracts such an implementation fulfils. It imports nothing of the VPN
// but the live directory and the settings: a contract that mentions a server
// or a measurement lives next to its consumer.
package plugin

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"vpn-agent/internal/appdir"
)

// Kind is what a plugin provides; one implementation of a kind is active.
type Kind string

const (
	KindHelp        Kind = "help"
	KindLifecycle   Kind = "lifecycle"
	KindEvents      Kind = "events"
	KindDecider     Kind = "select-server"
	KindSource      Kind = "subscription"
	KindObservatory Kind = "observatory"
	KindReport      Kind = "observability"
	KindJob         Kind = "job"
)

// Context is what a command gets: the arguments after its name and where it
// prints.
type Context struct {
	Args           []string
	Stdout, Stderr io.Writer
}

// Command is a subcommand of vpnctl its plugin owns.
type Command struct {
	Name  string
	Usage string // what `vpnctl help <name>` and the flag parsing print
	Run   func(Context) int
}

// Manifest describes one plugin: a plugin of a kind carries its
// implementation in Impl, a plugin that owns commands lists them.
type Manifest struct {
	Name       string
	Kind       Kind
	Summary    string                     // one line, for `vpnctl plugins`
	Help       string                     // `vpnctl plugins help <name>`
	Default    bool                       // what the kind falls back to
	Uses       []Kind                     // the kinds whose active implementation it asks for
	Agent      string                     // KindJob: the [agents.*] entry that runs it
	SecretFile func(*appdir.Paths) string // the plugin's key file; nil — it needs no key
	Impl       any
	Commands   []Command
}

var (
	ErrDuplicateName = errors.New("plugin: два плагина с одним именем")
	ErrSecondDefault = errors.New("plugin: два плагина по умолчанию одного вида")
)

var (
	mu      sync.RWMutex
	plugins []Manifest
)

// Add registers a plugin. Names are unique, and a kind has one default:
// both are mistakes of the build, found at start-up rather than at a tick.
func Add(m Manifest) error {
	mu.Lock()
	defer mu.Unlock()
	for _, p := range plugins {
		switch {
		case p.Name == m.Name:
			return fmt.Errorf("%w: %s", ErrDuplicateName, m.Name)
		case m.Default && p.Default && p.Kind == m.Kind:
			return fmt.Errorf("%w: %s и %s (%s)", ErrSecondDefault, p.Name, m.Name, m.Kind)
		}
	}
	plugins = append(plugins, m)
	return nil
}

// Override makes the registry exactly these plugins until restore runs: a
// test names its own plugins the way it names its own settings.
func Override(manifests ...Manifest) (restore func()) {
	mu.Lock()
	old := plugins
	plugins = slices.Clone(manifests)
	mu.Unlock()
	return func() {
		mu.Lock()
		plugins = old
		mu.Unlock()
	}
}

// Lookup returns the plugin of that name.
func Lookup(name string) (Manifest, bool) {
	mu.RLock()
	defer mu.RUnlock()
	for _, p := range plugins {
		if p.Name == name {
			return p, true
		}
	}
	return Manifest{}, false
}

// OfKind returns the plugins of the kind, by name.
func OfKind(k Kind) []Manifest {
	mu.RLock()
	var out []Manifest
	for _, p := range plugins {
		if p.Kind == k {
			out = append(out, p)
		}
	}
	mu.RUnlock()
	slices.SortFunc(out, func(a, b Manifest) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Commands returns every command the registry carries, by name.
func Commands() []Command {
	mu.RLock()
	var out []Command
	for _, p := range plugins {
		out = append(out, p.Commands...)
	}
	mu.RUnlock()
	slices.SortStableFunc(out, func(a, b Command) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// FindCommand returns the command of that name.
func FindCommand(name string) (Command, bool) {
	for _, c := range Commands() {
		if c.Name == name {
			return c, true
		}
	}
	return Command{}, false
}

// Consumers returns the jobs that ask for the active implementation of the
// kind, by name.
func Consumers(k Kind) []Manifest {
	mu.RLock()
	var out []Manifest
	for _, p := range plugins {
		if p.Kind == KindJob && slices.Contains(p.Uses, k) {
			out = append(out, p)
		}
	}
	mu.RUnlock()
	slices.SortFunc(out, func(a, b Manifest) int { return strings.Compare(a.Name, b.Name) })
	return out
}
