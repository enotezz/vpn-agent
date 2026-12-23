package plugin

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

// fakeHelper is a helper plugin of the test's: it prints its text and knows
// no command and no plugin.
type fakeHelper struct{ usage string }

func (h fakeHelper) Usage(w io.Writer)                   { fmt.Fprint(w, h.usage) }
func (fakeHelper) Command(w io.Writer, name string) bool { return false }
func (fakeHelper) Plugin(w io.Writer, name string) bool  { return false }

func TestDispatchRunsARegisteredCommand(t *testing.T) {
	var out, stderr bytes.Buffer
	t.Cleanup(Override(Core(), Manifest{Name: "test", Commands: []Command{{
		Name: "poke", Usage: "poke — команда теста",
		Run: func(c Context) int {
			fmt.Fprintf(c.Stdout, "args=%v\n", c.Args)
			fmt.Fprintln(c.Stderr, "to stderr")
			return 3
		},
	}}}))
	if code := Dispatch([]string{"poke", "a", "b"}, &out, &stderr); code != 3 {
		t.Fatalf("Dispatch = %d, want the command's 3", code)
	}
	if out.String() != "args=[a b]\n" || stderr.String() != "to stderr\n" {
		t.Fatalf("the command printed %q and %q", out.String(), stderr.String())
	}
}

func TestDispatchConfigPrintsAKey(t *testing.T) {
	liveSettings(t)
	var out, stderr bytes.Buffer
	if code := Dispatch([]string{"config", "files.hosts"}, &out, &stderr); code != 0 {
		t.Fatalf("config files.hosts = %d, stderr %q", code, stderr.String())
	}
	if out.String() != "hosts\n" {
		t.Fatalf("config files.hosts printed %q, want hosts", out.String())
	}
}

func TestDispatchUnknownCommandListsTheRegistry(t *testing.T) {
	liveSettings(t)
	var out, stderr bytes.Buffer
	t.Cleanup(Override(Manifest{Name: "test", Commands: []Command{{Name: "list"}}}))
	if code := Dispatch([]string{"nosuch"}, &out, &stderr); code != 2 {
		t.Fatalf("Dispatch of an unknown command = %d, want 2", code)
	}
	if s := stderr.String(); !strings.Contains(s, "; команды:") || !strings.Contains(s, "list") {
		t.Fatalf("stderr = %q, want the line and the registry's commands", s)
	}
	if out.Len() != 0 {
		t.Fatalf("an unknown command printed %q to stdout", out.String())
	}
}

func TestDispatchEmptyArgsListCommands(t *testing.T) {
	liveSettings(t)
	var out, stderr bytes.Buffer
	t.Cleanup(Override(Manifest{Name: "test", Commands: []Command{{Name: "list"}}}))
	if code := Dispatch(nil, &out, &stderr); code != 0 {
		t.Fatalf("Dispatch without arguments = %d, want 0", code)
	}
	if s := out.String(); !strings.Contains(s, "Команды:") || !strings.Contains(s, "list") {
		t.Fatalf("stdout = %q, want the registry's commands", s)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want silence", stderr.String())
	}
}

func TestDispatchUnknownWithHelperKeepsWording(t *testing.T) {
	liveSettings(t)
	var out, stderr bytes.Buffer
	t.Cleanup(Override(Manifest{Name: "help", Kind: KindHelp, Default: true, Impl: fakeHelper{}}))
	if code := Dispatch([]string{"nosuch"}, &out, &stderr); code != 2 {
		t.Fatalf("Dispatch of an unknown command = %d, want 2", code)
	}
	if want := "vpnctl: нет команды \"nosuch\" (см. vpnctl help)\n"; stderr.String() != want {
		t.Fatalf("stderr = %q, want %q", stderr.String(), want)
	}
	if out.Len() != 0 {
		t.Fatalf("an unknown command printed %q to stdout", out.String())
	}
}

func TestDispatchEmptyArgsAskTheHelper(t *testing.T) {
	liveSettings(t)
	var out, stderr bytes.Buffer
	t.Cleanup(Override(Manifest{Name: "help", Kind: KindHelp, Default: true, Impl: fakeHelper{usage: "the helper's usage"}}))
	if code := Dispatch(nil, &out, &stderr); code != 0 || out.String() != "the helper's usage" {
		t.Fatalf("Dispatch without arguments = %d, %q; want 0 and the helper's usage", code, out.String())
	}
}

func TestDispatchHelpAliasesRunTheHelpCommand(t *testing.T) {
	liveSettings(t)
	var ran string
	t.Cleanup(Override(
		Manifest{Name: "help", Kind: KindHelp, Default: true, Impl: fakeHelper{}},
		Manifest{Name: "test", Commands: []Command{{Name: "help", Run: func(c Context) int {
			ran = strings.Join(c.Args, ",")
			return 0
		}}}},
	))
	for _, alias := range []string{"help", "-h", "--help"} {
		var out, stderr bytes.Buffer
		if code := Dispatch([]string{alias, "list"}, &out, &stderr); code != 0 || ran != "list" {
			t.Fatalf("vpnctl %s list = %d, ran %q; want 0 and the help command with list", alias, code, ran)
		}
	}
}

func TestFlagSetPrintsItsUsageToTheCommand(t *testing.T) {
	var stderr bytes.Buffer
	fs := FlagSet(Context{Stderr: &stderr}, "poke", "poke — usage\n")
	fs.Usage()
	if stderr.String() != "poke — usage\n" {
		t.Fatalf("usage = %q", stderr.String())
	}
}
