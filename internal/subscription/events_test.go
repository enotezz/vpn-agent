package subscription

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

// journalled registers the events plugin for the test.
func journalled(t *testing.T) {
	t.Helper()
	t.Cleanup(plugin.Override(plugin.Core(), events.Manifest()))
}

func journalOf(t *testing.T, paths *appdir.Paths) string {
	t.Helper()
	data, err := os.ReadFile(paths.Events)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestUpdateEmitsServersChanged(t *testing.T) {
	journalled(t)
	h := newHarness(t)
	h.body = subscriptionBody("a.example")
	if _, _, err := h.run(t, false); err != nil {
		t.Fatal(err)
	}
	got := journalOf(t, h.paths)
	want := `","kind":"servers.changed","source":"sub-update","detail":"список изменён servers=1"}` + "\n"
	if !strings.HasPrefix(got, `{"seq":1,"at":"`) || !strings.HasSuffix(got, want) || strings.Count(got, "\n") != 1 {
		t.Fatalf("journal = %q, want one servers.changed with the verdict and the count", got)
	}
}

func TestUpdateEmitsNothingWhenNothingChanged(t *testing.T) {
	journalled(t)
	h := newHarness(t)
	h.setCurrent(t, subscriptionBody("a.example"), 0)
	h.body = subscriptionBody("a.example")
	if _, _, err := h.run(t, false); err != nil {
		t.Fatal(err)
	}
	if got := journalOf(t, h.paths); got != "" {
		t.Fatalf("an unchanged list left %q in the journal", got)
	}
}
