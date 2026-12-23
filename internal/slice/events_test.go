package slice

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/plugins/events"
)

// journalled registers the events plugin for the test: the events of Apply
// land in the live directory's events.jsonl.
func journalled(t *testing.T) {
	t.Helper()
	t.Cleanup(plugin.Override(plugin.Core(), events.Manifest()))
}

// journalOf is the journal of the live directory, a line an event.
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

func TestApplyEmitsRouterRestarted(t *testing.T) {
	journalled(t)
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	lines := journalOf(t, paths)
	if len(lines) != 1 || !strings.Contains(lines[0], `"kind":"router.restarted","source":"vpn-slice","detail":"entries=1"`) {
		t.Fatalf("journal = %q, want one router.restarted with one entry", lines)
	}
}

func TestApplyEmitsRulesApplied(t *testing.T) {
	journalled(t)
	_, paths := hotSetup(t)
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nyoutube.com\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	lines := journalOf(t, paths)
	if len(lines) != 2 || !strings.Contains(lines[0], `"kind":"router.restarted"`) || !strings.Contains(lines[1], `"kind":"rules.applied","source":"vpn-slice","detail":"entries=2"`) {
		t.Fatalf("journal = %q, want the restart of the setup and then rules.applied with two entries", lines)
	}
}

func TestApplyEmitsRolledBack(t *testing.T) {
	journalled(t)
	stub(t, nil, false)
	waits := 0
	xrayWaitUp = func(int) bool { waits++; return waits > 1 } // the new config never comes up, the old one does
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.Config, []byte("live"), 0o600)
	if _, _, err := run(t, paths, Options{}); !errors.Is(err, ErrNotApplied) {
		t.Fatalf("err = %v, want ErrNotApplied", err)
	}
	lines := journalOf(t, paths)
	if len(lines) != 1 || !strings.Contains(lines[0], `"kind":"router.rolled_back","source":"vpn-slice","detail":""`) {
		t.Fatalf("journal = %q, want one router.rolled_back", lines)
	}
}

func TestApplyEmitsConfigRejected(t *testing.T) {
	journalled(t)
	stub(t, errors.New("xray run -test failed"), true)
	paths := setup(t, "typesafe.ai\n", "")
	if _, _, err := run(t, paths, Options{}); !errors.Is(err, ErrRejected) {
		t.Fatalf("err = %v, want ErrRejected", err)
	}
	lines := journalOf(t, paths)
	if len(lines) != 1 || !strings.Contains(lines[0], `"kind":"config.rejected","source":"vpn-slice"`) {
		t.Fatalf("journal = %q, want one config.rejected", lines)
	}
}

func TestApplyUnchangedWhenTheJournalIsUnwritable(t *testing.T) {
	journalled(t)
	_, paths := hotSetup(t)
	// A directory where the journal should be: the setup's apply wrote the
	// file, so it goes first.
	if err := os.Remove(paths.Events); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(paths.Events, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nyoutube.com\n"), 0o644)
	const want = "vpn-slice: правила применены без перезапуска (2 entries)\n"
	out, errOut, err := run(t, paths, Options{})
	if err != nil || out != want || errOut != "" {
		t.Fatalf("out = %q, errOut = %q, err = %v; want the transaction exactly as with a journal", out, errOut, err)
	}
	if exists(paths.Candidate) || exists(paths.ConfigPrev) {
		t.Error("the transaction did not run to its end")
	}
}

func TestEventsCarryNoDestinations(t *testing.T) {
	const marker = "marker.example.com"
	journalled(t)
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n"+marker+"\n", "")
	os.WriteFile(paths.APIKey, []byte("TOPSECRET-TOKEN-123\n"), 0o600)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	lines := journalOf(t, paths)
	if len(lines) != 1 {
		t.Fatalf("journal = %q, want one event", lines)
	}
	for _, secret := range []string{marker, "TOPSECRET-TOKEN-123", secretID} {
		if strings.Contains(lines[0], secret) {
			t.Errorf("the journal carries %q: %s", secret, lines[0])
		}
	}
}
