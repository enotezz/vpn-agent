package plugin

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"vpn-agent/internal/appdir"
)

// Active is plugins.json of the live directory: the implementation of each
// kind the owner turned on with `vpnctl plugins use`. A kind absent from it
// runs its default.
type Active struct {
	Version int               `json:"version"`
	Choices map[string]string `json:"active"` // kind → plugin name
}

// ReadActive reads plugins.json. Whatever it cannot use — a file that does
// not parse, a name the build does not carry, a name of another kind — comes
// back as the default of the kind and is said once on stderr, so that a tick
// never fails over it. stderr may be nil.
func ReadActive(paths *appdir.Paths, stderr io.Writer) Active {
	a := Active{}
	found, err := appdir.ReadJSON(paths.Plugins, &a)
	if err != nil {
		say(stderr, fmt.Sprintf("plugins.json не читается (%v) — работают плагины по умолчанию", err))
		return Active{}
	}
	if !found {
		a.Choices = map[string]string{}
		return a
	}
	if a.Choices == nil {
		a.Choices = map[string]string{}
	}
	for kind, name := range a.Choices {
		if m, ok := Lookup(name); !ok || m.Kind != Kind(kind) {
			delete(a.Choices, kind)
			line := fmt.Sprintf("plugin %q (%s) отсутствует в этой сборке", name, kind)
			if d, ok := defaultOf(Kind(kind)); ok {
				line += " — работает " + d.Name
			} else {
				line += " — плагинов этого вида нет"
			}
			say(stderr, line)
		}
	}
	return a
}

// Of returns the plugin active for the kind: the owner's choice, else the
// kind's default, else none.
func (a Active) Of(k Kind) (Manifest, bool) {
	if name, ok := a.Choices[string(k)]; ok {
		if m, ok := Lookup(name); ok && m.Kind == k {
			return m, true
		}
	}
	return defaultOf(k)
}

// Choice reports what the owner chose for the kind.
func (a Active) Choice(k Kind) (name string, chosen bool) {
	name, chosen = a.Choices[string(k)]
	return name, chosen
}

// SaveActive writes plugins.json atomically: 0644 and the owner's, like
// everything a root process writes into the live directory — it carries no
// secret. Only the lifecycle plugin writes it: the kernel reads the file to
// know its own plugins, so it cannot ask a plugin to write it.
func SaveActive(paths *appdir.Paths, a Active) error {
	if a.Version == 0 {
		a.Version = 1
	}
	return appdir.WriteJSON(paths.Plugins, a, 0o644)
}

func defaultOf(k Kind) (Manifest, bool) {
	for _, m := range OfKind(k) {
		if m.Default {
			return m, true
		}
	}
	return Manifest{}, false
}

// say prints one line under the name of the running program.
func say(w io.Writer, line string) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, "%s: %s\n", filepath.Base(os.Args[0]), line)
}
