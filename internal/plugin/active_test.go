package plugin

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"vpn-agent/internal/appdir"
)

// sandbox is a live directory of the test's own.
func sandbox(t *testing.T) *appdir.Paths {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("VPN_SLICE_HOME", dir)
	return appdir.At(dir)
}

func writeActive(t *testing.T, paths *appdir.Paths, text string) {
	t.Helper()
	if err := os.WriteFile(paths.Plugins, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadActiveAbsentFileGivesDefaults(t *testing.T) {
	paths := sandbox(t)
	t.Cleanup(Override(decider("by-parameters", true), decider("jev", false)))
	var stderr bytes.Buffer
	a := ReadActive(paths, &stderr)
	if m, ok := a.Of(KindDecider); !ok || m.Name != "by-parameters" {
		t.Fatalf("Of(select-server) = %q, %v without plugins.json, want the default", m.Name, ok)
	}
	if _, ok := a.Of(KindSource); ok {
		t.Fatal("a kind without plugins has an active plugin")
	}
	if _, chosen := a.Choice(KindDecider); chosen {
		t.Fatal("without plugins.json nothing is chosen by the owner")
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want silence", stderr.String())
	}
}

func TestReadActiveChosen(t *testing.T) {
	paths := sandbox(t)
	t.Cleanup(Override(decider("by-parameters", true), decider("jev", false)))
	writeActive(t, paths, `{"version":1,"active":{"select-server":"jev"}}`)
	var stderr bytes.Buffer
	a := ReadActive(paths, &stderr)
	if m, ok := a.Of(KindDecider); !ok || m.Name != "jev" {
		t.Fatalf("Of(select-server) = %q, %v, want the chosen jev", m.Name, ok)
	}
	if name, chosen := a.Choice(KindDecider); !chosen || name != "jev" {
		t.Fatalf("Choice(select-server) = %q, %v, want jev chosen", name, chosen)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want silence", stderr.String())
	}
}

func TestReadActiveUnknownFallsBack(t *testing.T) {
	paths := sandbox(t)
	t.Cleanup(Override(decider("by-parameters", true)))
	writeActive(t, paths, `{"active":{"select-server":"gone"}}`)
	var stderr bytes.Buffer
	if m, ok := ReadActive(paths, &stderr).Of(KindDecider); !ok || m.Name != "by-parameters" {
		t.Fatalf("Of(select-server) = %q, %v for a plugin the build lacks, want the default", m.Name, ok)
	}
	if n := strings.Count(stderr.String(), "\n"); n != 1 {
		t.Fatalf("stderr has %d lines, want one: %q", n, stderr.String())
	}
	for _, want := range []string{`отсутствует в этой сборке`, `"gone"`} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr %q does not name %q", stderr.String(), want)
		}
	}
}

func TestReadActiveWrongKindFallsBack(t *testing.T) {
	paths := sandbox(t)
	t.Cleanup(Override(decider("by-parameters", true), Manifest{Name: "helper", Kind: KindHelp, Default: true}))
	writeActive(t, paths, `{"active":{"select-server":"helper"}}`)
	var stderr bytes.Buffer
	if m, ok := ReadActive(paths, &stderr).Of(KindDecider); !ok || m.Name != "by-parameters" {
		t.Fatalf("Of(select-server) = %q, %v for a choice of another kind, want the default", m.Name, ok)
	}
	if n := strings.Count(stderr.String(), "\n"); n != 1 || !strings.Contains(stderr.String(), `"helper"`) {
		t.Fatalf("stderr = %q, want one line naming helper", stderr.String())
	}
}

func TestBrokenActiveFileGivesDefaults(t *testing.T) {
	paths := sandbox(t)
	t.Cleanup(Override(decider("by-parameters", true), decider("jev", false)))
	writeActive(t, paths, `{not json`)
	var stderr bytes.Buffer
	if m, ok := ReadActive(paths, &stderr).Of(KindDecider); !ok || m.Name != "by-parameters" {
		t.Fatalf("Of(select-server) = %q, %v over a broken file, want the default", m.Name, ok)
	}
	if n := strings.Count(stderr.String(), "\n"); n != 1 || !strings.Contains(stderr.String(), `не читается`) {
		t.Fatalf("stderr = %q, want one line saying the file cannot be read", stderr.String())
	}
}

func TestSaveActiveRoundTrip(t *testing.T) {
	paths := sandbox(t)
	t.Cleanup(Override(decider("by-parameters", true), decider("jev", false)))
	if err := SaveActive(paths, Active{Choices: map[string]string{"select-server": "jev"}}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(paths.Plugins)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("plugins.json mode = %o, want 644", info.Mode().Perm())
	}
	var stderr bytes.Buffer
	if m, ok := ReadActive(paths, &stderr).Of(KindDecider); !ok || m.Name != "jev" {
		t.Fatalf("Of(select-server) = %q, %v after SaveActive, want jev", m.Name, ok)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want silence", stderr.String())
	}
}
