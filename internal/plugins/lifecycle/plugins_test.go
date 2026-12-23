package lifecycle

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/launchdstub"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/plugins/events"
	"vpn-agent/internal/plugins/help"
)

// pluginsOf is the registry of the tests of `vpnctl plugins`: the kernel,
// the plugins that carry no choice, a second events sink — a plugin of a
// kind no job asks for — and, with a choice, a default decider, a decider
// that needs a key, and the job that asks for a decider.
func pluginsOf(t *testing.T, withChoice bool) *appdir.Paths {
	t.Helper()
	all := []plugin.Manifest{plugin.Core(), help.Manifest(), events.Manifest(), Manifest(),
		plugin.Manifest{Name: "events-socket", Kind: plugin.KindEvents, Summary: "a sink of the tests"}}
	if withChoice {
		all = append(all,
			plugin.Manifest{Name: "select-server-default", Kind: plugin.KindDecider, Default: true},
			plugin.Manifest{Name: "select-server-jev", Kind: plugin.KindDecider, Summary: "the decider of the tests", Help: "A decider that needs a key.\n",
				SecretFile: func(p *appdir.Paths) string { return p.APIKey }},
			plugin.Manifest{Name: "select", Kind: plugin.KindJob, Agent: "select", Uses: []plugin.Kind{plugin.KindDecider}},
		)
	}
	t.Cleanup(plugin.Override(all...))
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

// row is a line of `vpnctl plugins` as its columns are laid out.
func row(kind, name, state string) string {
	return fmt.Sprintf("%-18s %-30s %s", kind, name, state)
}

func dispatch(args ...string) (code int, out, stderr string) {
	var o, e bytes.Buffer
	code = plugin.Dispatch(args, &o, &e)
	return code, o.String(), e.String()
}

func keyFile(t *testing.T, paths *appdir.Paths) string {
	t.Helper()
	data, err := os.ReadFile(paths.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func noLaunchctlCalls(t *testing.T, log string) {
	t.Helper()
	if _, err := os.Stat(log); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("launchctl was called:\n%s", strings.Join(launchdstub.Calls(t, log), "\n"))
	}
}

// watchStderr redirects os.Stderr for the test: lines is what was written so
// far, stop restores the stream and returns the whole of it.
func watchStderr(t *testing.T) (lines func() string, stop func() string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = old })
	var mu sync.Mutex
	var b bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		in := bufio.NewReader(r)
		for {
			line, err := in.ReadString('\n')
			mu.Lock()
			b.WriteString(line)
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	lines = func() string {
		mu.Lock()
		defer mu.Unlock()
		return b.String()
	}
	stop = func() string {
		os.Stderr = old
		w.Close()
		<-done
		return lines()
	}
	return lines, stop
}

func TestPluginsListPrintsKindsAndState(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	pluginsOf(t, true)
	code, out, stderr := dispatch("plugins")
	if code != 0 || stderr != "" {
		t.Fatalf("vpnctl plugins = %d, %q", code, stderr)
	}
	want := []string{
		row("вид", "плагин", "состояние"),
		row("help", "help", "по умолчанию"),
		row("lifecycle", "lifecycle-launchd", "по умолчанию"),
		row("events", "events-journal", "по умолчанию"),
		row("events", "events-socket", "выключен"),
		row("select-server", "select-server-default", "по умолчанию"),
		row("select-server", "select-server-jev", "выключен"),
		row("задание", "select", "не установлен, каждые 10 мин"),
	}
	if got := strings.Split(strings.TrimSuffix(out, "\n"), "\n"); !reflect.DeepEqual(got, want) {
		t.Fatalf("vpnctl plugins =\n%s\nwant\n%s", out, strings.Join(want, "\n"))
	}
}

func TestPluginsListNamesAPluginTheBuildLacks(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	if err := os.WriteFile(paths.Plugins, []byte(`{"active":{"select-server":"gone"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := dispatch("plugins")
	if code != 0 || !strings.Contains(out, row("select-server", "gone", "нет в сборке")) || !strings.Contains(stderr, "отсутствует в этой сборке") {
		t.Fatalf("vpnctl plugins = %d,\n%s\nstderr %q", code, out, stderr)
	}
}

func TestPluginsUseWritesChoiceAndKey(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	code, out, stderr := dispatch("plugins", "use", "select-server-jev", "--token", "S3cr3t")
	if code != 1 || !strings.Contains(stderr, "select: не установлен") {
		t.Fatalf("use = %d, %q, %q; want the consumer's missing plist to fail the command with 1", code, out, stderr)
	}
	if name, chosen := plugin.ReadActive(paths, nil).Choice(plugin.KindDecider); !chosen || name != "select-server-jev" {
		t.Errorf("choice = %q, %v; want select-server-jev", name, chosen)
	}
	if key := keyFile(t, paths); key != "S3cr3t\n" {
		t.Errorf("key file = %q", key)
	}
	if info, err := os.Stat(paths.APIKey); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode: %v, %v; want 0600", info, err)
	}
	if strings.Contains(out+stderr, "S3cr3t") {
		t.Error("the key reached the output")
	}
}

func TestPluginsUseReadsEnvKey(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	t.Setenv("TYPESAFE_API_KEY", "ENV-KEY")
	if code, _, stderr := dispatch("plugins", "use", "select-server-jev", "--no-start"); code != 0 {
		t.Fatalf("use = %d, %q", code, stderr)
	}
	if key := keyFile(t, paths); key != "ENV-KEY\n" {
		t.Errorf("key file = %q, want the variable's key", key)
	}
}

func TestPluginsUseRotatesTheKey(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	os.WriteFile(paths.APIKey, []byte("OLD\n"), 0o600)
	if code, _, stderr := dispatch("plugins", "use", "select-server-jev", "--no-start", "--token", "NEW"); code != 0 {
		t.Fatalf("use = %d, %q", code, stderr)
	}
	if key := keyFile(t, paths); key != "NEW\n" {
		t.Errorf("key file = %q, want the new key", key)
	}
}

func TestPluginsUseKeepsAnExistingKey(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	t.Setenv("TYPESAFE_API_KEY", "")
	os.WriteFile(paths.APIKey, []byte("OLD\n"), 0o600)
	if code, _, stderr := dispatch("plugins", "use", "select-server-jev", "--no-start"); code != 0 {
		t.Fatalf("use = %d, %q", code, stderr)
	}
	if key := keyFile(t, paths); key != "OLD\n" {
		t.Errorf("key file = %q, want the old key kept", key)
	}
}

func TestPluginsUseWithoutKeyFails(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	t.Setenv("TYPESAFE_API_KEY", "")
	code, _, stderr := dispatch("plugins", "use", "select-server-jev", "--no-start")
	if code != 2 || stderr != "vpnctl: нужен ключ: --token или TYPESAFE_API_KEY\n" {
		t.Fatalf("use without a key = %d, %q; want 2 and the line", code, stderr)
	}
	for _, gone := range []string{paths.Plugins, paths.APIKey} {
		if _, err := os.Stat(gone); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("use without a key left %s", gone)
		}
	}
}

func TestPluginsUseUnknownPlugin(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	pluginsOf(t, true)
	if code, _, stderr := dispatch("plugins", "use", "nope"); code != 2 || stderr != "vpnctl: нет плагина \"nope\"\n" {
		t.Fatalf("use of an unknown plugin = %d, %q; want 2 and the line", code, stderr)
	}
}

func TestPluginsUseRestartsConsumersUnderTheCallersLock(t *testing.T) {
	// The command takes the lock once and starts the consumers inside it: a
	// second lock of the same process would wait for the first forever.
	log := launchdstub.Launchctl(t, launchdstub.PrintOK(t, launchdstub.RunningOutput))
	pluginsOf(t, true)
	var out, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- plugin.Dispatch([]string{"plugins", "use", "select-server-jev", "--token", "K"}, &out, &stderr)
	}()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("use = %d, %q", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("plugins use did not finish: a nested lock")
	}
	if out.String() != "select-server-jev: включён, вид select-server\nselect: запущен\n" {
		t.Errorf("stdout = %q", out.String())
	}
	got := launchdstub.Calls(t, log)
	if len(got) != 2 {
		t.Fatalf("launchctl was called %d times: %v; want print and kickstart of the consumer", len(got), got)
	}
	for _, call := range got {
		if !strings.Contains(call, launchdstub.Label("select")) {
			t.Errorf("launchctl %q does not name the consumer alone", call)
		}
	}
}

func TestPluginsUseWaitsForALockedDirectory(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	holder, err := os.OpenFile(paths.LockFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	lines, stop := watchStderr(t)
	t.Cleanup(func() { stop() })
	done := make(chan int, 1)
	// The key is the test's own: without one the command refuses before the
	// lock, and a shell that exports TYPESAFE_API_KEY must not be what makes
	// this pass.
	go func() {
		done <- dispatchOne("plugins", "use", "select-server-jev", "--no-start", "--token", "K")
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(lines(), "жду блокировку") {
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case code := <-done:
		t.Fatalf("use finished with %d while another holder had the lock", code)
	default:
	}
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("use = %d after the lock was released; stderr %q", code, stop())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("use did not take the released lock")
	}
	if name, chosen := plugin.ReadActive(paths, nil).Choice(plugin.KindDecider); !chosen || name != "select-server-jev" {
		t.Errorf("choice = %q, %v", name, chosen)
	}
}

func TestPluginsUseWithoutConsumersStartsNothing(t *testing.T) {
	log := launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	code, out, stderr := dispatch("plugins", "use", "events-socket")
	if code != 0 || out != "events-socket: включён, вид events\n" {
		t.Fatalf("use = %d, %q, %q", code, out, stderr)
	}
	noLaunchctlCalls(t, log)
	if name, chosen := plugin.ReadActive(paths, nil).Choice(plugin.KindEvents); !chosen || name != "events-socket" {
		t.Errorf("choice = %q, %v", name, chosen)
	}
}

func TestPluginsUseNoStartRecordsOnly(t *testing.T) {
	log := launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	code, out, stderr := dispatch("plugins", "use", "select-server-jev", "--no-start", "--token", "K")
	if code != 0 || out != "select-server-jev: включён, вид select-server\n" {
		t.Fatalf("use --no-start = %d, %q, %q", code, out, stderr)
	}
	noLaunchctlCalls(t, log)
	if name, chosen := plugin.ReadActive(paths, nil).Choice(plugin.KindDecider); !chosen || name != "select-server-jev" {
		t.Errorf("choice = %q, %v", name, chosen)
	}
}

func TestPluginsUseDefaultOnlyKindIsNoop(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	code, out, stderr := dispatch("plugins", "use", "help")
	if code != 0 || out != "help: уже по умолчанию\n" || stderr != "" {
		t.Fatalf("use of the default = %d, %q, %q", code, out, stderr)
	}
	if _, err := os.Stat(paths.Plugins); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("use of the default wrote %s", paths.Plugins)
	}
}

func TestPluginsUseTokenBeforeElevate(t *testing.T) {
	// Live mode, as the user: the key is read and written before the command
	// asks for root, and what crosses into sudo carries no key.
	t.Setenv("VPN_SLICE_HOME", "")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TYPESAFE_API_KEY", "")
	paths := pluginsOf(t, true)
	if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var got []string
	old := elevate
	elevate = func(args []string) error { got = args; return errors.New("stopped before sudo") }
	t.Cleanup(func() { elevate = old })
	code, _, stderr := dispatch("plugins", "use", "select-server-jev", "--token", "S3cr3t")
	if code != 1 {
		t.Fatalf("use = %d, %q; want the stopped elevation to fail it", code, stderr)
	}
	if !reflect.DeepEqual(got, []string{"plugins", "use", "select-server-jev"}) {
		t.Errorf("sudo was asked for %q; want the command without the key", got)
	}
	if key := keyFile(t, paths); key != "S3cr3t\n" {
		t.Errorf("key file = %q; want the key written before the elevation", key)
	}
}

func TestPluginsForgetRestoresDefault(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	paths := pluginsOf(t, true)
	plugin.SaveActive(paths, plugin.Active{Choices: map[string]string{"select-server": "select-server-jev"}})
	os.WriteFile(paths.APIKey, []byte("K\n"), 0o600)
	code, out, stderr := dispatch("plugins", "forget", "select-server", "--no-start")
	if code != 0 || out != "select-server: по умолчанию, select-server-default\n" {
		t.Fatalf("forget = %d, %q, %q", code, out, stderr)
	}
	if name, chosen := plugin.ReadActive(paths, nil).Choice(plugin.KindDecider); chosen {
		t.Errorf("choice = %q; want the default back", name)
	}
	if key := keyFile(t, paths); key != "K\n" {
		t.Errorf("forget touched the key file: %q", key)
	}
}

func TestPluginsForgetOfADefaultKindIsNoop(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	pluginsOf(t, true)
	if code, out, stderr := dispatch("plugins", "forget", "select-server"); code != 0 || out != "select-server: уже по умолчанию\n" {
		t.Fatalf("forget of a default kind = %d, %q, %q", code, out, stderr)
	}
}

func TestPluginsHelpPrintsTheManifest(t *testing.T) {
	launchdstub.Launchctl(t, launchdstub.PrintFails)
	pluginsOf(t, true)
	if code, out, stderr := dispatch("plugins", "help", "select-server-jev"); code != 0 || out != "A decider that needs a key.\n" {
		t.Fatalf("plugins help = %d, %q, %q", code, out, stderr)
	}
	if code, _, stderr := dispatch("plugins", "help", "nope"); code != 2 || stderr != "vpnctl: нет плагина \"nope\"\n" {
		t.Fatalf("plugins help of the unknown = %d, %q; want 2 and the line", code, stderr)
	}
}

func TestSupervisorStartEmptyIsNothing(t *testing.T) {
	log := launchdstub.Launchctl(t, launchdstub.PrintFails)
	pluginsOf(t, false)
	var out bytes.Buffer
	var s Supervisor
	if err := s.Start(nil, &out); err != nil || out.Len() != 0 {
		t.Errorf("Start without agents = %v, %q; want nothing", err, out.String())
	}
	if err := s.Stop(&out); err != nil {
		t.Errorf("Stop without agents = %v; want nothing", err)
	}
	if err := s.Restart(&out); err != nil {
		t.Errorf("Restart without agents = %v; want nothing", err)
	}
	noLaunchctlCalls(t, log)
}

func dispatchOne(args ...string) int {
	var o, e bytes.Buffer
	return plugin.Dispatch(args, &o, &e)
}
