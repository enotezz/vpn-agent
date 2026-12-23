package selector

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/plugins/events"
	"vpn-agent/internal/probe"
)

// journalled registers the events plugin for the test.
func journalled(t *testing.T) {
	t.Helper()
	t.Cleanup(plugin.Override(plugin.Core(), events.Manifest()))
}

func journalOf(t *testing.T, paths *appdir.Paths) []string {
	t.Helper()
	data, err := os.ReadFile(paths.Events)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func TestRunEmitsPinKept(t *testing.T) {
	journalled(t)
	f := newFixture(t, "sova-de")
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	lines := journalOf(t, f.paths)
	if len(lines) != 1 || !strings.Contains(lines[0], `"kind":"pin.kept","source":"select","detail":"sova-de"`) {
		t.Fatalf("journal = %q, want one pin.kept naming the pin", lines)
	}
}

func TestRunEmitsPinChanged(t *testing.T) {
	journalled(t)
	f := newFixture(t, "")
	if _, _, err := f.run(t, Options{}); err != nil {
		t.Fatal(err)
	}
	lines := journalOf(t, f.paths)
	if len(lines) != 1 || !strings.Contains(lines[0], `"kind":"pin.changed","source":"select","detail":"sova-de"`) {
		t.Fatalf("journal = %q, want one pin.changed naming the new pin", lines)
	}
}

func TestRunEmitsPinLost(t *testing.T) {
	journalled(t)
	f := newFixture(t, "sova-de")
	f.e2e = probe.E2E{OK: false}
	f.decider.err = errors.New("HTTP 502")
	if _, _, err := f.run(t, Options{}); err == nil {
		t.Fatal("a failed Jev on an unhealthy pin must be an error")
	}
	lines := journalOf(t, f.paths)
	if len(lines) != 1 || !strings.Contains(lines[0], `"kind":"pin.lost","source":"select","detail":"sova-de"`) {
		t.Fatalf("journal = %q, want one pin.lost naming the released pin", lines)
	}
}
