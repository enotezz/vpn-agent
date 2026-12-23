package help_test

import (
	"bytes"
	"strings"
	"testing"

	"vpn-agent/internal/plugin"
	"vpn-agent/internal/plugins"
	"vpn-agent/internal/plugins/help"
)

// builtIn makes the registry the one every main gets — the kernel's own
// manifest and the built-in plugins — for the test only.
func builtIn(t *testing.T) {
	t.Helper()
	t.Cleanup(plugin.Override(plugin.Core()))
	if err := plugins.RegisterAll(); err != nil {
		t.Fatal(err)
	}
}

func TestHelpUsagePrintsCommands(t *testing.T) {
	var buf bytes.Buffer
	var h help.Help
	h.Usage(&buf)
	for _, want := range []string{"vpnctl — управление агентами vpn-slice", "config [ключ]", "help [команда]"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("usage misses %q:\n%s", want, buf.String())
		}
	}
}

func TestHelpCommandPrintsUsage(t *testing.T) {
	builtIn(t)
	var buf bytes.Buffer
	var h help.Help
	if !h.Command(&buf, "list") {
		t.Fatal("Command(list) found no command")
	}
	if want := "vpnctl list — агенты установки и их расписание\n"; buf.String() != want {
		t.Fatalf("Command(list) printed %q, want %q", buf.String(), want)
	}
}

func TestHelpCommandOfTheKernel(t *testing.T) {
	builtIn(t)
	var buf bytes.Buffer
	var h help.Help
	if !h.Command(&buf, "config") || !strings.HasPrefix(buf.String(), "vpnctl config [ключ] — конфигурация") {
		t.Fatalf("Command(config) = %q, want the kernel's text", buf.String())
	}
}

func TestHelpUnknownCommandIsFalse(t *testing.T) {
	builtIn(t)
	var buf bytes.Buffer
	var h help.Help
	if h.Command(&buf, "nosuch") || buf.Len() != 0 {
		t.Fatalf("Command(nosuch) found a command and printed %q", buf.String())
	}
}

func TestHelpCommandOfHelpIsItsUsage(t *testing.T) {
	builtIn(t)
	var buf bytes.Buffer
	var h help.Help
	if !h.Command(&buf, "help") {
		t.Fatal("Command(help) found no command")
	}
	if want := "vpnctl help [команда] — эта справка или справка команды\n"; buf.String() != want {
		t.Fatalf("Command(help) printed %q, want %q", buf.String(), want)
	}
}

func TestHelpPluginPrintsManifestHelp(t *testing.T) {
	t.Cleanup(plugin.Override(
		help.Manifest(),
		plugin.Manifest{Name: "with-text", Kind: plugin.KindDecider, Summary: "one line", Help: "the long text\n"},
		plugin.Manifest{Name: "one-line", Kind: plugin.KindSource, Summary: "only a summary"},
	))
	var buf bytes.Buffer
	var h help.Help
	if !h.Plugin(&buf, "with-text") || buf.String() != "the long text\n" {
		t.Fatalf("Plugin(with-text) printed %q, want the manifest's help", buf.String())
	}
	buf.Reset()
	if !h.Plugin(&buf, "one-line") || buf.String() != "only a summary\n" {
		t.Fatalf("Plugin(one-line) printed %q, want the summary", buf.String())
	}
	buf.Reset()
	if h.Plugin(&buf, "nosuch") || buf.Len() != 0 {
		t.Fatalf("Plugin(nosuch) found a plugin and printed %q", buf.String())
	}
}

func TestHelpCommandIsDispatched(t *testing.T) {
	builtIn(t)
	var out, stderr bytes.Buffer
	if code := plugin.Dispatch([]string{"help", "list"}, &out, &stderr); code != 0 || !strings.HasPrefix(out.String(), "vpnctl list — агенты установки") {
		t.Fatalf("vpnctl help list = %d, %q; want 0 and the usage of list", code, out.String())
	}
	out.Reset()
	if code := plugin.Dispatch([]string{"help"}, &out, &stderr); code != 0 || !strings.HasPrefix(out.String(), "vpnctl — управление агентами vpn-slice") {
		t.Fatalf("vpnctl help = %d, %q; want 0 and the usage", code, out.String())
	}
	out.Reset()
	if code := plugin.Dispatch([]string{"help", "nosuch"}, &out, &stderr); code != 2 || stderr.String() != "vpnctl: нет команды \"nosuch\"\n" {
		t.Fatalf("vpnctl help nosuch = %d, %q; want 2 and the line", code, stderr.String())
	}
}
