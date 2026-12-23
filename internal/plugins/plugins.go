// Package plugins is the set of plugins this build carries. Every main
// registers it before it does anything else: a command looks its plugin up
// in the registry, and a tick asks the registry which implementation of a
// kind the owner turned on.
package plugins

import (
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/plugins/events"
	"vpn-agent/internal/plugins/help"
)

// RegisterAll puts the built-in plugins into the registry. It fails only on
// a mistake of the build — two plugins named alike, two defaults of a kind —
// which is why a main reports the error and stops.
func RegisterAll() error {
	for _, add := range []func() plugin.Manifest{help.Manifest, events.Manifest, builtinManifest} {
		if err := plugin.Add(add()); err != nil {
			return err
		}
	}
	return nil
}
