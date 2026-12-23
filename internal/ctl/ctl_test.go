package ctl

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
)

// label is the launchd label of the agent, as the settings in effect give it.
func label(name string) string { return config.Get().Agent(name).Label }

// stubLaunchctl puts a fake launchctl in PATH that logs its arguments and
// runs the given shell behavior; the test runs as a sandbox, so the domain
// is the user's and the plists live in its own HOME.
func stubLaunchctl(t *testing.T, behavior string) string {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	dir := t.TempDir()
	log := filepath.Join(t.TempDir(), "launchctl.log")
	script := "#!/bin/sh\necho \"$*\" >> \"" + log + "\"\n" + behavior + "\n"
	if err := os.WriteFile(filepath.Join(dir, "launchctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return log
}

// printOK answers `launchctl print` with output, everything else with exit 0.
func printOK(t *testing.T, output string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "print.out")
	if err := os.WriteFile(f, []byte(output), 0o644); err != nil {
		t.Fatal(err)
	}
	// PATH стаба — только его каталог: печать идёт билтинами, cat недоступен.
	return "case \"$1\" in print) while IFS= read -r line; do printf '%s\\n' \"$line\"; done < \"" + f + "\"; exit 0;; esac\nexit 0"
}

const printFails = "case \"$1\" in print) exit 1;; esac\nexit 0"

// stubPlist runs the test as a sandbox and puts an agent plist into its
// ~/Library/LaunchAgents: a sandbox bootstraps from there, and the real
// /Library/LaunchDaemons stays untouched.
func stubPlist(t *testing.T, label string) string {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	plist := filepath.Join(dir, label+".plist")
	if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	return plist
}

func calls(t *testing.T, log string) []string {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

func domain() string {
	return "gui/" + strconv.Itoa(os.Geteuid())
}

// runningOutput is what the real launchctl print says of a loaded, running
// service — with the nested blocks whose own «state = active» must not pass
// for the service's.
const runningOutput = `system/com.enotezz.vpn-slice = {
	active count = 1
	path = /Library/LaunchDaemons/com.enotezz.vpn-slice.plist
	state = running
	pid = 123

	last exit code = 0
	endpoints = {
		http = {
			state = active
			listen fd = 17
		}
		socks = {
			state = active
			listen fd = 18
		}
	}
}
`

func TestResolveExpandsAllAliasesAndLabels(t *testing.T) {
	all, err := Resolve(nil)
	if err != nil || len(all) != len(Agents()) {
		t.Fatalf("Resolve(nil) = %d agents, %v; want all", len(all), err)
	}
	for _, names := range [][]string{{"all"}, {"router", "front", "sub-update", "select", "sense"}} {
		got, err := Resolve(names)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(Agents()) {
			t.Fatalf("Resolve(%v) = %d agents, want %d", names, len(got), len(Agents()))
		}
		for i, a := range got {
			agents := Agents()
			if a.Name != agents[i].Name {
				t.Errorf("Resolve(%v)[%d] = %v, want %v", names, i, a.Name, agents[i].Name)
			}
		}
	}
	// Полная метка launchd и дубликаты: один агент из многих имён.
	got, err := Resolve([]string{"com.enotezz.vpn-slice-front", "router", "front", "all"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(Agents()) || got[0].Name != "front" || got[1].Name != "router" {
		t.Fatalf("Resolve by label with duplicates = %v, want front first, then every agent once", names(got))
	}
}

func names(agents []Agent) []string {
	out := make([]string, 0, len(agents))
	for _, a := range agents {
		out = append(out, a.Name)
	}
	return out
}

func TestResolveReportsTheValidNames(t *testing.T) {
	_, err := Resolve([]string{"nope"})
	if err == nil || !strings.Contains(err.Error(), "нет агента \"nope\"") || !strings.Contains(err.Error(), "subupdate") {
		t.Fatalf("err = %v, want the unknown name and the valid ones", err)
	}
}

func stubProbes(t *testing.T, answer bool) {
	t.Helper()
	old := probeTCP
	probeTCP = func(string) bool { return answer }
	t.Cleanup(func() { probeTCP = old })
}

func TestStatusOfARunningAgent(t *testing.T) {
	stubLaunchctl(t, printOK(t, runningOutput))
	stubPlist(t, label("router"))
	stubProbes(t, true)
	var buf bytes.Buffer
	if err := Status(&buf, []string{"router"}); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	for _, want := range []string{"router", label("router"), "работает (pid 123)", "порты 10810/10811 отвечают"} {
		if !strings.Contains(line, want) {
			t.Errorf("status = %q, want it to name %q", line, want)
		}
	}
	if strings.Contains(line, "каждые") || strings.Contains(line, "демон") {
		t.Errorf("a loaded agent carries no schedule note: %q", line)
	}
}

func TestStatusOfADaemonThatNeverExited(t *testing.T) {
	// «(never exited)» — не код выхода; печатать «последний выход (never
	// exited)» было бы шумом.
	stubLaunchctl(t, printOK(t, "system/com.enotezz.vpn-slice-front = {\n\tstate = running\n\tpid = 80889\n\tlast exit code = (never exited)\n}\n"))
	stubPlist(t, label("front"))
	stubProbes(t, true)
	var buf bytes.Buffer
	if err := Status(&buf, []string{"front"}); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	if !strings.Contains(line, "работает (pid 80889)") {
		t.Fatalf("status = %q, want the running pid", line)
	}
	if strings.Contains(line, "последний выход") {
		t.Errorf("status = %q, «(never exited)» is not an exit", line)
	}
}

func TestStatusOfAStoppedAgentNamesItsLastExit(t *testing.T) {
	stubLaunchctl(t, printOK(t, "system/com.enotezz.vpn-slice = {\n\tstate = not running\n\tlast exit code = 78\n}\n"))
	stubPlist(t, label("router"))
	stubProbes(t, false)
	var buf bytes.Buffer
	if err := Status(&buf, []string{"router"}); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	for _, want := range []string{"не запущен (последний выход 78)", "порт 10810 не отвечает"} {
		if !strings.Contains(line, want) {
			t.Errorf("status = %q, want it to name %q", line, want)
		}
	}
}

func TestStatusOfANotInstalledAgent(t *testing.T) {
	stubLaunchctl(t, printFails)
	var buf bytes.Buffer
	if err := Status(&buf, []string{"select"}); err != nil {
		t.Fatal(err)
	}
	if line := buf.String(); !strings.Contains(line, "не установлен") || !strings.Contains(line, "каждые 10 мин") {
		t.Fatalf("status = %q, want «не установлен» and the schedule", line)
	}
}

func TestStatusOfANotLoadedAgentWithPlist(t *testing.T) {
	stubLaunchctl(t, printFails)
	stubPlist(t, label("sense"))
	var buf bytes.Buffer
	if err := Status(&buf, []string{"sense"}); err != nil {
		t.Fatal(err)
	}
	if line := buf.String(); !strings.Contains(line, "не загружен") || strings.Contains(line, "не установлен") {
		t.Fatalf("status = %q, want «не загружен», not «не установлен»", line)
	}
}

func TestStatusWithoutNamesIsEveryAgent(t *testing.T) {
	stubLaunchctl(t, printFails)
	var buf bytes.Buffer
	if err := Status(&buf, nil); err != nil {
		t.Fatal(err)
	}
	for _, a := range Agents() {
		if !strings.Contains(buf.String(), a.Name) {
			t.Errorf("status without names misses %s:\n%s", a.Name, buf.String())
		}
	}
}

func TestStartBootstrapsANotLoadedAgent(t *testing.T) {
	log := stubLaunchctl(t, printFails)
	plist := stubPlist(t, label("select"))
	paths, _ := appdir.New()
	var buf bytes.Buffer
	if err := Start(paths, &buf, []string{"select"}); err != nil {
		t.Fatal(err)
	}
	want := []string{"print " + domain() + "/" + label("select"), "bootstrap " + domain() + " " + plist}
	if got := calls(t, log); !reflect.DeepEqual(got, want) {
		t.Fatalf("launchctl got %q, want %q", got, want)
	}
	if out := buf.String(); !strings.Contains(out, "select: загружен") {
		t.Errorf("output = %q, want the load reported", out)
	}
}

func TestStartKickstartsALoadedAgent(t *testing.T) {
	log := stubLaunchctl(t, printOK(t, ""))
	stubPlist(t, label("select"))
	paths, _ := appdir.New()
	var buf bytes.Buffer
	if err := Start(paths, &buf, []string{"select"}); err != nil {
		t.Fatal(err)
	}
	want := "print " + domain() + "/" + label("select") + "\nkickstart " + domain() + "/" + label("select")
	if got := strings.Join(calls(t, log), "\n"); got != want {
		t.Fatalf("launchctl got %q, want %q", got, want)
	}
	if out := buf.String(); !strings.Contains(out, "select: запущен") {
		t.Errorf("output = %q, want the start reported", out)
	}
}

func TestStartOfAMissingPlist(t *testing.T) {
	stubLaunchctl(t, printFails)
	paths, _ := appdir.New()
	if err := Start(paths, &bytes.Buffer{}, []string{"sense"}); err == nil || !strings.Contains(err.Error(), "не установлен") {
		t.Fatalf("err = %v, want the missing plist reported", err)
	}
}

func TestStartReleasesTheLock(t *testing.T) {
	stubLaunchctl(t, printFails)
	stubPlist(t, label("select"))
	paths, _ := appdir.New()
	if err := Start(paths, &bytes.Buffer{}, []string{"select"}); err != nil {
		t.Fatal(err)
	}
	release, err := paths.Lock()
	if err != nil {
		t.Fatalf("the lock did not survive the command: %v", err)
	}
	release()
}

func TestStopBootoutsALoadedAgent(t *testing.T) {
	log := stubLaunchctl(t, printOK(t, ""))
	stubPlist(t, label("sense"))
	var buf bytes.Buffer
	if err := Stop(&buf, []string{"sense"}); err != nil {
		t.Fatal(err)
	}
	want := "print " + domain() + "/" + label("sense") + "\nbootout " + domain() + "/" + label("sense")
	if got := strings.Join(calls(t, log), "\n"); got != want {
		t.Fatalf("launchctl got %q, want %q", got, want)
	}
	if out := buf.String(); !strings.Contains(out, "sense: выгружен") {
		t.Errorf("output = %q, want the stop reported", out)
	}
}

func TestStopOfANotLoadedAgentIsNotAnError(t *testing.T) {
	log := stubLaunchctl(t, printFails)
	var buf bytes.Buffer
	if err := Stop(&buf, []string{"sense"}); err != nil {
		t.Fatalf("Stop of a not-loaded agent failed: %v", err)
	}
	if got := calls(t, log); len(got) != 1 || !strings.HasPrefix(got[0], "print ") {
		t.Fatalf("launchctl got %q, want only the print", got)
	}
	if out := buf.String(); !strings.Contains(out, "sense: не загружен") {
		t.Errorf("output = %q, want the state reported", out)
	}
}

func TestRestartKickstartsAndReportsThePid(t *testing.T) {
	log := stubLaunchctl(t, "case \"$1\" in kickstart) echo 424242: \"$4\"; exit 0;; esac\nexit 0")
	stubPlist(t, label("router"))
	var buf bytes.Buffer
	if err := Restart(&buf, []string{"router"}); err != nil {
		t.Fatal(err)
	}
	want := "kickstart -kp " + domain() + "/" + label("router")
	if got := calls(t, log); !reflect.DeepEqual(got, []string{want}) {
		t.Fatalf("launchctl got %q, want %q", got, want)
	}
	if out := buf.String(); !strings.Contains(out, "router: перезапущен (pid 424242)") {
		t.Errorf("output = %q, want the pid reported", out)
	}
}

func TestRestartOfAFailingKickstartReportsIt(t *testing.T) {
	stubLaunchctl(t, "case \"$1\" in kickstart) echo boom >&2; exit 3;; esac\nexit 0")
	stubPlist(t, label("router"))
	if err := Restart(&bytes.Buffer{}, []string{"router"}); err == nil || !strings.Contains(err.Error(), "router:") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v, want the kickstart failure with its stderr", err)
	}
}

// Stop and Restart cut a tick in flight instead of waiting for it: neither
// takes the lock of the live directory, so both answer while another
// command holds it — with the lock taken first, Restart would wait out the
// very tick it is called to kill.
func TestStopAndRestartTakeNoLock(t *testing.T) {
	target := domain() + "/" + label("sense")
	for _, tc := range []struct {
		name string
		run  func(io.Writer) error
		want []string
	}{
		{"stop", func(w io.Writer) error { return Stop(w, []string{"sense"}) },
			[]string{"print " + target, "bootout " + target}},
		{"restart", func(w io.Writer) error { return Restart(w, []string{"sense"}) },
			[]string{"kickstart -kp " + target}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := stubLaunchctl(t, printOK(t, ""))
			stubPlist(t, label("sense"))
			// Another command holds the lock: this process stands in for it.
			paths, _ := appdir.New()
			release, err := paths.Lock()
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			done := make(chan error, 1)
			go func() { done <- tc.run(&bytes.Buffer{}) }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				release()
				<-done
				t.Fatal("the command waited for the lock of the live directory")
			}
			if got := calls(t, log); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("launchctl got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTailLinesTakeTheLastN(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.log")
	var content strings.Builder
	for i := 1; i <= 200; i++ {
		content.WriteString(strconv.Itoa(i) + "\n")
	}
	if err := os.WriteFile(path, []byte(content.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, err := tailLines(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 10 || lines[0] != "191" || lines[9] != "200" {
		t.Fatalf("tail = %v…%v (%d lines), want 191…200", lines[0], lines[len(lines)-1], len(lines))
	}
	lines, err = tailLines(path, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 200 || lines[0] != "1" {
		t.Fatalf("tail of a shorter file = %d lines from %q, want all 200 from \"1\"", len(lines), lines[0])
	}
}

func TestTailLinesOfAnEmptyAndMissingLog(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.log")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if lines, err := tailLines(empty, 5); err != nil || len(lines) != 0 {
		t.Fatalf("tail of an empty log = %v, %v; want nothing", lines, err)
	}
	if _, err := tailLines(filepath.Join(t.TempDir(), "missing.log"), 5); err == nil || !strings.Contains(err.Error(), "ещё не создан") {
		t.Fatalf("err = %v, want the missing log named", err)
	}
}

func TestTailLinesSurviveALineLongerThanAChunk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.log")
	long := strings.Repeat("x", 3*config.Get().Control.TailChunk) // 24 КБ одной строкой
	if err := os.WriteFile(path, []byte(long+"\nlast\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, err := tailLines(path, 1)
	if err != nil || len(lines) != 1 || lines[0] != "last" {
		t.Fatalf("tail = %v, %v; want [last]", lines, err)
	}
	lines, err = tailLines(path, 2)
	if err != nil || len(lines) != 2 || len(lines[0]) != len(long) {
		t.Fatalf("tail lost the long line: %d chars of %d, %v", len(lines[0]), len(long), err)
	}
}

// syncWriter is a writer a following goroutine and the test share.
type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func waitFor(t *testing.T, w *syncWriter, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(w.String(), want) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("follow never printed %q; it printed %q", want, w.String())
}

func TestLogsFollowSeesAppendsAndRotation(t *testing.T) {
	t.Cleanup(config.Override("control.follow_pause = \"10ms\""))
	dir := t.TempDir()
	path := filepath.Join(dir, "t.log")
	if err := os.WriteFile(path, []byte("one\ntwo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	paths := appdir.At(dir)
	agent := Agent{Name: "t", Log: func(*appdir.Paths) string { return path }}
	var sw syncWriter
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Logs(ctx, paths, &sw, agent, 1, true) }()
	waitFor(t, &sw, "two\n")
	if strings.Contains(sw.String(), "one\n") {
		t.Errorf("the tail of n=1 printed earlier lines: %q", sw.String())
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("three\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	waitFor(t, &sw, "three\n")
	// Ротация: прежний файл уходит в .1, launchd начинает новый на пути.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fresh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, &sw, "fresh\n")
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("follow ended with %v", err)
	}
}

func TestLogsOfAMissingLog(t *testing.T) {
	paths := appdir.At(t.TempDir())
	agent := Agent{Name: "t", Log: func(p *appdir.Paths) string { return p.Log }}
	err := Logs(context.Background(), paths, &bytes.Buffer{}, agent, 5, false)
	if err == nil || !strings.Contains(err.Error(), "ещё не создан") {
		t.Fatalf("err = %v, want the missing log named", err)
	}
}

func TestLaunchctlCallsRunUnderATimeout(t *testing.T) {
	// launchctl, который не отвечает, не вешает команду: ctx с
	// CommandContext убивает его по cmdTimeout (ужатому тестом).
	t.Cleanup(config.Override("control.cmd_timeout = \"300ms\""))
	dir := t.TempDir()
	script := "#!/bin/sh\nwhile :; do :; done\n"
	if err := os.WriteFile(filepath.Join(dir, "launchctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	t.Setenv("PATH", dir)
	if _, err := launchctl("print", "x"); err == nil {
		t.Fatal("a hanging launchctl did not fail")
	} else {
		var exit *exec.ExitError
		_ = exit // ошибка любого рода — таймаут или отказ exec; главное, что call вернулся
	}
}
