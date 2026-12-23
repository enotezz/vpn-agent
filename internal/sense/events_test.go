package sense

import (
	"net/http"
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

func eventsOf(t *testing.T, paths *appdir.Paths) string {
	t.Helper()
	data, err := os.ReadFile(paths.Events)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestFlipEmitsHostsChanged(t *testing.T) {
	journalled(t)
	paths := livePaths(t, manualHosts, journal("target.example.com", 5))
	os.WriteFile(paths.Servers, []byte(twoServers), 0o600)
	proxy := fakeRouter(t, http.StatusBadRequest)
	useRestrictedURL(t)

	var calls int
	for range 3 { // flips on the third restricted tick
		if _, _, err := run(t, paths, seams{proxy: proxy, apply: countApply(&calls, false)}, false); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("Apply ran %d times, want the one of the flip", calls)
	}
	got := eventsOf(t, paths)
	want := `,"kind":"hosts.changed","source":"sense","detail":"auto=1"}` + "\n"
	if !strings.HasPrefix(got, `{"seq":1,"at":"`) || !strings.HasSuffix(got, want) || strings.Count(got, "\n") != 1 {
		t.Fatalf("journal = %q, want one hosts.changed with one line of the section", got)
	}
}
