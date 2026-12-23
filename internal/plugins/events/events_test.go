package events

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/plugin"
)

// sandbox is a live directory of the test's own.
func sandbox(t *testing.T) *appdir.Paths {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("VPN_SLICE_HOME", dir)
	return appdir.At(dir)
}

// journalled is a live directory whose registry carries the events plugin.
func journalled(t *testing.T) *appdir.Paths {
	t.Helper()
	t.Cleanup(plugin.Override(plugin.Core(), Manifest()))
	return sandbox(t)
}

// stderrOf redirects os.Stderr for the test and returns what was written
// once the returned function is called.
func stderrOf(t *testing.T) (text func() string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	var (
		once sync.Once
		said string
	)
	return func() string {
		once.Do(func() {
			os.Stderr = old
			w.Close()
			said = <-done
		})
		return said
	}
}

// locked is a writer two goroutines may use; the race detector is watching.
type locked struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *locked) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *locked) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestEventsAppendAndSince(t *testing.T) {
	paths := journalled(t)
	for i := 1; i <= 3; i++ {
		plugin.Emit(paths, plugin.EvPinKept, "select", fmt.Sprintf("tag-%d", i))
	}
	got, err := read(paths.Events)
	if err != nil || len(got) != 3 {
		t.Fatalf("read = %d events, %v; want 3", len(got), err)
	}
	for i, e := range got {
		if e.Seq != i+1 || e.Kind != plugin.EvPinKept || e.Source != "select" || e.Detail != fmt.Sprintf("tag-%d", i+1) {
			t.Errorf("event %d = %+v", i, e)
		}
	}
}

func TestEventsTrimmedToKeep(t *testing.T) {
	paths := journalled(t)
	t.Cleanup(config.Override("events.keep = 4"))
	for i := 1; i <= 5; i++ {
		plugin.Emit(paths, plugin.EvPinKept, "select", fmt.Sprintf("tag-%d", i))
	}
	got, err := read(paths.Events)
	if err != nil || len(got) != 4 {
		t.Fatalf("after five events with keep = 4: %d events, %v; want four", len(got), err)
	}
	if got[0].Seq != 2 || got[3].Seq != 5 {
		t.Fatalf("after five events with keep = 4 the sequences are %d..%d; want 2..5", got[0].Seq, got[3].Seq)
	}
}

func TestEventsToleratesTornLastLine(t *testing.T) {
	paths := sandbox(t)
	whole := `{"seq":1,"at":"2026-12-23T13:20:05+03:00","kind":"pin.kept","source":"select","detail":"sova-eu-19"}` + "\n"
	if err := os.WriteFile(paths.Events, []byte(whole+`{"seq":2,"at":"2026-12-2`), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := read(paths.Events)
	if err != nil || len(got) != 1 || got[0].Detail != "sova-eu-19" {
		t.Fatalf("read = %+v, %v; want the one whole line", got, err)
	}
}

func TestEventsCommandWithoutJournal(t *testing.T) {
	journalled(t)
	var out, stderr bytes.Buffer
	if code := plugin.Dispatch([]string{"events"}, &out, &stderr); code != 0 || out.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("vpnctl events without a journal = %d, %q, %q; want 0 and silence", code, out.String(), stderr.String())
	}
}

func TestEventsCommandPrintsLastN(t *testing.T) {
	paths := journalled(t)
	for i := 1; i <= 3; i++ {
		plugin.Emit(paths, plugin.EvRulesApplied, "sub-update", fmt.Sprintf("entries=%d", i))
	}
	var out, stderr bytes.Buffer
	if code := plugin.Dispatch([]string{"events", "-n", "2"}, &out, &stderr); code != 0 {
		t.Fatalf("vpnctl events -n 2 = %d, %q", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[1], "  rules.applied     sub-update  entries=3") {
		t.Fatalf("vpnctl events -n 2 printed %q", out.String())
	}
	if !strings.HasPrefix(lines[0], "20") || len(lines[0]) < 19 || lines[0][4] != '-' {
		t.Errorf("a line does not start with the time: %q", lines[0])
	}
	out.Reset()
	if code := plugin.Dispatch([]string{"events", "-n", "0"}, &out, &stderr); code != 1 || !strings.Contains(stderr.String(), "-n должно быть >= 1") {
		t.Fatalf("vpnctl events -n 0 = %d, %q; want 1 and the message", code, stderr.String())
	}
}

func TestEmitWithoutSinkIsNoop(t *testing.T) {
	paths := sandbox(t)
	t.Cleanup(plugin.Override())
	plugin.Emit(paths, plugin.EvPinKept, "select", "tag")
	if _, err := os.Stat(paths.Events); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("without an events plugin Emit left %v, want no file", err)
	}
}

func TestEmitWritesALine(t *testing.T) {
	paths := journalled(t)
	plugin.Emit(paths, plugin.EvRulesApplied, "sub-update", "entries=87")
	info, err := os.Stat(paths.Events)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("events.jsonl mode = %o, want 644", info.Mode().Perm())
	}
	data, err := os.ReadFile(paths.Events)
	if err != nil || !strings.HasPrefix(string(data), `{"seq":1,"at":"`) || !strings.HasSuffix(string(data), `,"kind":"rules.applied","source":"sub-update","detail":"entries=87"}`+"\n") {
		t.Fatalf("journal = %q, %v", data, err)
	}
}

func TestEmitSurvivesAnUnwritableJournal(t *testing.T) {
	paths := journalled(t)
	if err := os.Mkdir(paths.Events, 0o755); err != nil { // a directory where the journal should be
		t.Fatal(err)
	}
	text := stderrOf(t)
	t.Cleanup(func() { text() })
	plugin.Emit(paths, plugin.EvRulesApplied, "sub-update", "entries=87")
	if said := text(); strings.Count(said, "\n") != 1 || !strings.Contains(said, "не записано") {
		t.Fatalf("stderr = %q, want one line saying the event was not written", said)
	}
}

func TestEventsFollowPrintsNewEvents(t *testing.T) {
	paths := journalled(t)
	t.Cleanup(config.Override(`control.follow_pause = "20ms"`))
	plugin.Emit(paths, plugin.EvPinKept, "select", "sova-eu-19")
	var out locked
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- follow(ctx, paths, &out, 1) }()
	// A re-read of the same file prints nothing twice.
	time.Sleep(60 * time.Millisecond)
	if got := out.String(); got != "" {
		t.Fatalf("follow printed an event it had already printed: %q", got)
	}
	plugin.Emit(paths, plugin.EvPinChanged, "select", "sova-de-2")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(out.String(), "pin.changed") {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "sova-de-2") {
		t.Fatalf("follow printed %q, want the one new event", got)
	}
}

func TestEventsCommandIsRegistered(t *testing.T) {
	t.Cleanup(plugin.Override(plugin.Core(), Manifest()))
	cmd, ok := plugin.FindCommand("events")
	if !ok || cmd.Name != "events" {
		t.Fatal("the events plugin does not own the events command")
	}
	if !strings.Contains(cmd.Usage, "vpnctl events [-n N] [-f]") {
		t.Fatalf("usage = %q", cmd.Usage)
	}
}
