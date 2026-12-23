package plugins

import (
	"strings"
	"testing"

	"vpn-agent/internal/config"
	"vpn-agent/internal/plugin"
)

func builtIn(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir()) // the embedded settings, not the machine's config.toml
	t.Cleanup(plugin.Override(plugin.Core()))
	if err := RegisterAll(); err != nil {
		t.Fatal(err)
	}
}

func TestJobManifestsNameInstalledAgents(t *testing.T) {
	// A job is what `vpnctl plugins use` starts for a kind and what
	// `vpnctl plugins` lists with launchd's state: its agent must be one the
	// installer registers, one job to an agent, and the kinds it asks for
	// must be kinds a plugin can be chosen for.
	builtIn(t)
	jobs := plugin.OfKind(plugin.KindJob)
	if len(jobs) != 3 {
		t.Fatalf("%d jobs registered, want sub-update, select and sense", len(jobs))
	}
	seen := map[string]bool{}
	for _, m := range jobs {
		if _, ok := config.Get().Agents.ByName[m.Agent]; !ok {
			t.Errorf("job %s names agent %q, which [agents] does not carry", m.Name, m.Agent)
		}
		if seen[m.Agent] {
			t.Errorf("two jobs run agent %q", m.Agent)
		}
		seen[m.Agent] = true
		if len(m.Uses) == 0 {
			t.Errorf("job %s asks for no kind: plugins use could never start it", m.Name)
		}
		for _, k := range m.Uses {
			var found bool
			for _, p := range plugin.OfKind(k) {
				found = found || p.Default
			}
			if !found {
				t.Errorf("job %s asks for kind %q, which has no default plugin to fall back to", m.Name, k)
			}
		}
	}
}

func TestJevPluginNamesTheDeciderTheInstallerEnables(t *testing.T) {
	// The installer reads the name from the configuration and enables it
	// when it finds the key and the endpoint: it must be the Jev decider —
	// of the kind select-server, not the default, with a key file to write.
	builtIn(t)
	m, ok := plugin.Lookup(config.Get().Selector.JevPlugin)
	if !ok || m.Kind != plugin.KindDecider || m.Default || m.SecretFile == nil {
		t.Fatalf("selector.jev_plugin = %q: found %v, kind %q, default %v, key file %v; want the Jev decider",
			config.Get().Selector.JevPlugin, ok, m.Kind, m.Default, m.SecretFile != nil)
	}
}

func TestBuiltinNamesStartWithTheirKind(t *testing.T) {
	// `vpnctl plugins` lists the kind and the plugin side by side; a name
	// that starts with its kind reads as one word: select-server-typesafe-jev.
	builtIn(t)
	for _, k := range []plugin.Kind{plugin.KindHelp, plugin.KindLifecycle, plugin.KindEvents, plugin.KindDecider, plugin.KindSource, plugin.KindObservatory, plugin.KindReport} {
		for _, m := range plugin.OfKind(k) {
			if !strings.HasPrefix(m.Name, string(k)) {
				t.Errorf("plugin %q of kind %q does not start with its kind", m.Name, k)
			}
		}
	}
}
