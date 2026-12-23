package router

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/rtc"
)

// stubLaunchctl puts a fake launchctl in PATH that logs its arguments and
// answers the subcommands with the given exit codes: print stands for "is the
// service loaded"; a kickstart that succeeds prints a pid, as the real one
// does with -p. The test runs as a sandbox: the user's launchd domain.
func stubLaunchctl(t *testing.T, kickstartExit, bootstrapExit, printExit int) string {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	dir := t.TempDir()
	log := filepath.Join(t.TempDir(), "launchctl.log")
	script := "#!/bin/sh\necho \"$*\" >> \"" + log + "\"\n" +
		"case \"$1\" in kickstart) [ " + strconv.Itoa(kickstartExit) + " = 0 ] && echo " + strconv.Itoa(stubPID) + ": \"$4\"; echo 'kickstart stderr' >&2; exit " + strconv.Itoa(kickstartExit) +
		";; bootstrap) exit " + strconv.Itoa(bootstrapExit) + ";; print) exit " + strconv.Itoa(printExit) + ";; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "launchctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return log
}

const stubPID = 424242

// stubPlist runs the test as a sandbox — the home directory in a temp dir —
// and puts an agent plist there: a sandbox bootstraps from
// ~/Library/LaunchAgents, and the real /Library/LaunchDaemons stays untouched.
func stubPlist(t *testing.T, label string) string {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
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

func TestRestartKickstartsAndReturnsThePID(t *testing.T) {
	log := stubLaunchctl(t, 0, 0, 0)
	pid, err := Restart("lbl")
	if err != nil {
		t.Fatal(err)
	}
	want := "kickstart -kp gui/" + strconv.Itoa(os.Geteuid()) + "/lbl"
	if got := calls(t, log); !reflect.DeepEqual(got, []string{want}) {
		t.Fatalf("launchctl got %q, want %q", got, want)
	}
	if pid != stubPID {
		t.Errorf("pid = %d, want the one kickstart -p printed (%d)", pid, stubPID)
	}
}

func TestRestartBootstrapsWhenNotLoaded(t *testing.T) {
	log := stubLaunchctl(t, 1, 0, 1)
	plist := stubPlist(t, "lbl")
	pid, err := Restart("lbl")
	if err != nil || pid != 0 {
		t.Fatal("first run: ", err, "pid", pid)
	}
	target := "gui/" + strconv.Itoa(os.Geteuid()) + "/lbl"
	want := []string{"kickstart -kp " + target, "print " + target, "bootstrap gui/" + strconv.Itoa(os.Geteuid()) + " " + plist}
	if got := calls(t, log); !reflect.DeepEqual(got, want) {
		t.Fatalf("launchctl got %q, want %q", got, want)
	}
}

func TestRestartReportsBootstrapFailure(t *testing.T) {
	stubLaunchctl(t, 1, 1, 1)
	stubPlist(t, "lbl")
	if _, err := Restart("lbl"); err == nil {
		t.Fatal("Restart succeeded with both launchctl calls failing")
	}
}

func TestRestartOfALoadedAgentReportsTheKickstartError(t *testing.T) {
	// A loaded service whose kickstart fails gets the kickstart's own
	// diagnosis; bootstrapping it again would only hide the cause.
	log := stubLaunchctl(t, 1, 0, 0)
	stubPlist(t, "lbl")
	_, err := Restart("lbl")
	if err == nil || !strings.Contains(err.Error(), "launchctl kickstart") || !strings.Contains(err.Error(), "kickstart stderr") {
		t.Fatalf("err = %v, want the kickstart error with its stderr", err)
	}
	if got := calls(t, log); !reflect.DeepEqual(got, []string{"kickstart -kp gui/" + strconv.Itoa(os.Geteuid()) + "/lbl", "print gui/" + strconv.Itoa(os.Geteuid()) + "/lbl"}) {
		t.Errorf("bootstrap ran for a loaded agent: %q", got)
	}
}

func TestRestartOfAMissingPlist(t *testing.T) {
	stubLaunchctl(t, 1, 0, 1)
	_, err := Restart("no-such-agent-at-all")
	if err == nil || !strings.Contains(err.Error(), "is not installed") {
		t.Fatalf("err = %v, want the missing plist named", err)
	}
}

func TestRestartOfTheLiveInstallationTargetsTheSystemDomain(t *testing.T) {
	log := stubLaunchctl(t, 0, 0, 0)
	t.Setenv("VPN_SLICE_HOME", "") // the live directory: root daemons
	if _, err := Restart(config.Get().Agent("router").Label); err != nil {
		t.Fatal(err)
	}
	if got := calls(t, log); !reflect.DeepEqual(got, []string{"kickstart -kp system/" + config.Get().Agent("router").Label}) {
		t.Errorf("launchctl got %q, want a kickstart in the system domain", got)
	}
}

// stubPfctl puts a fake pfctl in PATH: pf starts off and the anchors are
// empty, -e turns pf on, -a loads and flushes an anchor, and a marker makes
// every rule fail the syntax check. An anchor nothing was loaded into answers
// -sr the way the real pfctl does: a notice on stderr, "Anchor '…' not
// found.", and exit 0. The stub restores the system PATH for its own cp and
// touch: PATH holds nothing but the stub.
func stubPfctl(t *testing.T) (state, log string) {
	t.Helper()
	state = t.TempDir()
	log = filepath.Join(t.TempDir(), "pfctl.log")
	dir := t.TempDir()
	script := "#!/bin/sh\nPATH=/usr/bin:/bin\nexport PATH\necho \"$*\" >> \"" + log + "\"\ncase \"$1\" in\n" +
		"  -s) if [ -f \"" + state + "/on\" ]; then echo 'Status: Enabled for 0 days'; else echo 'Status: Disabled'; fi ;;\n" +
		"  -e) touch \"" + state + "/on\" ;;\n" +
		"  -nf) if [ -f \"" + state + "/reject\" ]; then echo 'syntax error' >&2; exit 1; fi ;;\n" +
		"  -a) case \"$3\" in -sr) if [ -f \"" + state + "/anchor\" ]; then cat \"" + state + "/anchor\"; else echo \"pfctl: Anchor '$2' not found.\" >&2; fi ;; -f) cp \"$4\" \"" + state + "/anchor\" ;; -F) rm -f \"" + state + "/anchor\" ;; esac ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "pfctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return state, log
}

var captureRule = rtc.Ports{{First: 3478, Last: 3479}, {First: 8801, Last: 8810}}.Rule()

// anchor is the pf anchor of the capture, as the settings in effect name it.
func anchor() string { return config.Get().Anchor() }

// pfCalls are the pfctl invocations the stub saw, with the temporary rule
// file named <file>.
func pfCalls(t *testing.T, log string) []string {
	t.Helper()
	var out []string
	for _, c := range calls(t, log) {
		f := strings.Fields(c)
		for i, w := range f {
			if strings.HasPrefix(w, "/") {
				f[i] = "<file>"
			}
		}
		out = append(out, strings.Join(f, " "))
	}
	return out
}

func TestFindXrayAsRootRunsOnlyTheInstallersXray(t *testing.T) {
	// Живой каталог — пользователя: root-демон не запускает тот xray, который
	// пользователь может подменить, — только из каталога установщика.
	euid = func() int { return 0 }
	t.Cleanup(func() { euid = os.Geteuid })
	trustedDir := t.TempDir()
	t.Cleanup(config.Override("[install]\nbin_dir = " + strconv.Quote(trustedDir)))
	t.Setenv("VPN_SLICE_HOME", "")
	t.Setenv("PATH", t.TempDir()) // nothing to find there
	paths := appdir.At(t.TempDir())
	if _, err := FindXray(paths); err == nil || !strings.Contains(err.Error(), trustedDir) {
		t.Errorf("without xray-path a root run points at the installer: %v", err)
	}
	fake := filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(paths.Xray, []byte(fake+"\n"), 0o600)
	if _, err := FindXray(paths); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Errorf("a binary anywhere else must be refused: %v", err)
	}
	ours := filepath.Join(trustedDir, "xray")
	if err := os.WriteFile(ours, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(paths.Xray, []byte(ours+"\n"), 0o600)
	if got, err := FindXray(paths); err != nil || got != ours {
		t.Errorf("the installer's xray: %q, %v", got, err)
	}
	// Песочница — забота самого пользователя: там путь какой угодно.
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	os.WriteFile(paths.Xray, []byte(fake+"\n"), 0o600)
	if got, err := FindXray(paths); err != nil || got != fake {
		t.Errorf("a sandbox takes any path: %q, %v", got, err)
	}
}

func TestLoadAnchorTurnsPFOnAndLoadsTheRule(t *testing.T) {
	_, log := stubPfctl(t)
	if on, loaded, err := CaptureState(anchor()); err != nil || on || loaded {
		t.Fatalf("pf starts off with empty anchors: on=%v loaded=%v err=%v", on, loaded, err)
	}
	if err := LoadAnchor(anchor(), captureRule); err != nil {
		t.Fatal(err)
	}
	if on, loaded, err := CaptureState(anchor()); err != nil || !on || !loaded {
		t.Fatalf("after LoadAnchor: on=%v loaded=%v err=%v", on, loaded, err)
	}
	want := []string{"-s info", "-a " + anchor() + " -sr", "-nf <file>", "-a " + anchor() + " -f <file>", "-s info", "-e", "-s info", "-a " + anchor() + " -sr"}
	if got := pfCalls(t, log); !reflect.DeepEqual(got, want) {
		t.Errorf("pfctl got %q, want %q", got, want)
	}
}

func TestLoadAnchorLeavesPFAloneOnABadRule(t *testing.T) {
	state, log := stubPfctl(t)
	if err := os.WriteFile(filepath.Join(state, "reject"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := LoadAnchor(anchor(), captureRule); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("a bad rule must be refused with pf's words: %v", err)
	}
	if on, loaded, err := CaptureState(anchor()); err != nil || on || loaded {
		t.Fatalf("a refused rule changed pf: on=%v loaded=%v err=%v", on, loaded, err)
	}
	if got := pfCalls(t, log); !reflect.DeepEqual(got, []string{"-nf <file>", "-s info", "-a " + anchor() + " -sr"}) {
		t.Errorf("pfctl got %q: nothing but the syntax test and the checks", got)
	}
}

func TestCaptureStateOfAnAnchorNothingWasLoadedInto(t *testing.T) {
	// pf включён, а в якорь ещё ничего не грузили (новое пространство имён,
	// первая установка): настоящий pfctl отвечает на -sr замечанием на stderr
	// и нулевым выходом. Прочитанное как правило, оно сходило за включённый
	// перехват — при отметке rtc.rule, равной правилу, правило не грузилось бы
	// никогда.
	state, log := stubPfctl(t)
	if err := os.WriteFile(filepath.Join(state, "on"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if on, loaded, err := CaptureState(anchor()); err != nil || !on || loaded {
		t.Fatalf("an anchor nothing was loaded into: on=%v loaded=%v err=%v; want pf on and no rules", on, loaded, err)
	}
	if got := pfCalls(t, log); !reflect.DeepEqual(got, []string{"-s info", "-a " + anchor() + " -sr"}) {
		t.Errorf("pfctl got %q, want the two reads", got)
	}
	if err := LoadAnchor(anchor(), captureRule); err != nil {
		t.Fatal(err)
	}
	if on, loaded, err := CaptureState(anchor()); err != nil || !on || !loaded {
		t.Fatalf("after LoadAnchor: on=%v loaded=%v err=%v", on, loaded, err)
	}
}

func TestDropAnchorEmptiesItAndLeavesPFOn(t *testing.T) {
	state, log := stubPfctl(t)
	if err := LoadAnchor(anchor(), captureRule); err != nil {
		t.Fatal(err)
	}
	if err := DropAnchor(anchor()); err != nil {
		t.Fatal(err)
	}
	if c := pfCalls(t, log); c[len(c)-1] != "-a "+anchor()+" -F all" {
		t.Errorf("last pfctl call = %q, want the flush", c[len(c)-1])
	}
	if on, loaded, err := CaptureState(anchor()); err != nil || !on || loaded {
		t.Fatalf("after DropAnchor: on=%v loaded=%v err=%v", on, loaded, err)
	}
	if _, err := os.Stat(filepath.Join(state, "anchor")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the anchor still has its rule: %v", err)
	}
}

func TestCaptureFunctionsReportAMissingPfctl(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if _, _, err := CaptureState(anchor()); err == nil {
		t.Error("CaptureState without pfctl must fail")
	}
	if err := LoadAnchor(anchor(), captureRule); err == nil {
		t.Error("LoadAnchor without pfctl must fail")
	}
}

func TestInstalled(t *testing.T) {
	plist := stubPlist(t, "lbl")
	if !Installed("lbl") {
		t.Errorf("%s is not reported installed", plist)
	}
	if Installed("no-such-agent-at-all") {
		t.Error("a missing plist counts as installed")
	}
}

func TestFindXray(t *testing.T) {
	dir := t.TempDir()
	xray := filepath.Join(dir, "xray")
	if err := os.WriteFile(xray, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(config.Override("router.xray_candidates = [" + strconv.Quote(filepath.Join(dir, "missing")) + "]"))
	t.Setenv("PATH", dir)
	if got, err := FindXray(nil); err != nil || got != xray {
		t.Errorf("PATH fallback: %q, %v; want %q", got, err, xray)
	}

	t.Cleanup(config.Override("router.xray_candidates = [" + strconv.Quote(xray) + "]"))
	if got, err := FindXray(nil); err != nil || got != xray {
		t.Errorf("explicit candidate: %q, %v; want %q", got, err, xray)
	}

	// The recorded path wins: it is the binary the router's plist runs, so
	// validation and the router agree wherever the shell's PATH points.
	recorded := &appdir.Paths{Xray: filepath.Join(dir, "xray-path")}
	os.WriteFile(recorded.Xray, []byte(xray+"\n"), 0o600)
	other := filepath.Join(dir, "other-xray")
	os.WriteFile(other, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	t.Cleanup(config.Override("router.xray_candidates = [" + strconv.Quote(other) + "]"))
	if got, err := FindXray(recorded); err != nil || got != xray {
		t.Errorf("recorded path: %q, %v; want %q", got, err, xray)
	}
	// A stale record (the binary moved) falls back to the usual places.
	os.WriteFile(recorded.Xray, []byte(filepath.Join(dir, "gone")), 0o600)
	if got, err := FindXray(recorded); err != nil || got != other {
		t.Errorf("stale record: %q, %v; want %q", got, err, other)
	}
	os.Remove(recorded.Xray)

	t.Cleanup(config.Override("router.xray_candidates = []"))
	t.Setenv("PATH", t.TempDir())
	if _, err := FindXray(nil); err == nil || err.Error() != "xray not found: brew install xray" {
		t.Errorf("nothing installed: %v", err)
	}
}

func TestUpAndWaitUp(t *testing.T) {
	t.Cleanup(config.Override("router.up_attempts = 2\nrouter.up_pause = \"1ms\""))
	routerPorts := func(t *testing.T, httpPort, socksPort string) {
		t.Helper()
		t.Cleanup(config.Override("ports.router_http = " + httpPort + "\nports.router_socks = " + socksPort))
	}
	port := func(ln net.Listener) string { return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port) }

	// A port that listened a moment ago and is closed now is reliably closed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := port(ln)
	routerPorts(t, closed, closed)
	ln.Close()
	if Up() || WaitUp(0) {
		t.Fatal("router reported up with nothing listening")
	}
	// A pid that is gone is a xray that died: no waiting for its ports.
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if WaitUp(dead.Process.Pid) || time.Since(start) > 500*time.Millisecond {
		t.Fatal("WaitUp waited for the ports of a dead process")
	}

	ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	routerPorts(t, closed, port(ln))
	if Up() || WaitUp(0) {
		t.Fatal("router reported up with one of the client ports closed")
	}
	second, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	routerPorts(t, port(ln), port(second))
	if !Up() || !WaitUp(0) || !WaitUp(os.Getpid()) {
		t.Fatal("router reported down with the ports listening")
	}
}

func TestGivesUpOnAHungXray(t *testing.T) {
	dir := t.TempDir()
	xray := filepath.Join(dir, "xray")
	os.WriteFile(xray, []byte("#!/bin/sh\nsleep 5\n"), 0o755)
	t.Cleanup(config.Override("router.test_timeout = \"50ms\""))

	start := time.Now()
	_, err := ValidateConfig(xray, filepath.Join(dir, "config.json"))
	if !errors.Is(err, ErrTestTimeout) || time.Since(start) > 2*time.Second {
		t.Fatalf("Test on a hung xray = %v after %v; want ErrTestTimeout after the timeout", err, time.Since(start))
	}
}

// fakeAPI is an xray whose `api` command records its arguments and what it
// read on stdin; a marker makes it refuse, another one hang.
func fakeAPI(t *testing.T) (xray, dir string) {
	t.Helper()
	dir = t.TempDir()
	xray = filepath.Join(dir, "xray")
	script := "#!/bin/sh\nPATH=/usr/bin:/bin\nexport PATH\necho \"$*\" > \"" + dir + "/args\"\ncat > \"" + dir + "/stdin\"\n" +
		"[ -f \"" + dir + "/hang\" ] && exec sleep 10\n" +
		"[ -f \"" + dir + "/refuse\" ] && { echo 'failed to perform AddRule: rpc error: code = Unknown desc = app/router: balancer nope not found' >&2; exit 1; }\n" +
		"echo '{}'\n"
	if err := os.WriteFile(xray, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return xray, dir
}

func TestHotRules(t *testing.T) {
	xray, dir := fakeAPI(t)
	payload := []byte(`{"routing":{"rules":[],"balancers":[]}}`)

	// The call: adrules on the loopback port, the routing on stdin and no
	// file for it — the rules list where the machine goes.
	if err := HotRules(xray, 38003, payload); err != nil {
		t.Fatal(err)
	}
	if args, _ := os.ReadFile(filepath.Join(dir, "args")); string(args) != "api adrules -s 127.0.0.1:38003\n" {
		t.Errorf("xray got %q", args)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "stdin")); string(got) != string(payload) {
		t.Errorf("xray read %q on stdin, want the payload", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 { // xray, args, stdin
		t.Errorf("the call left a file behind: %v", entries)
	}

	// A refusal comes back with xray's diagnosis and its exit status.
	os.WriteFile(filepath.Join(dir, "refuse"), nil, 0o644)
	err := HotRules(xray, 38003, payload)
	if want := "xray api adrules failed: exit status 1: failed to perform AddRule: rpc error: code = Unknown desc = app/router: balancer nope not found"; err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}

	// A hang is told apart from a refusal: the rules may or may not be in.
	os.Remove(filepath.Join(dir, "refuse"))
	os.WriteFile(filepath.Join(dir, "hang"), nil, 0o644)
	t.Cleanup(config.Override("router.api_timeout = \"300ms\""))
	if err := HotRules(xray, 38003, payload); !errors.Is(err, ErrAPITimeout) {
		t.Errorf("a hung xray = %v, want ErrAPITimeout", err)
	}
}

func TestTestIgnoresXrayLocationEnv(t *testing.T) {
	// XRAY_LOCATION_* from the shell must not steer the validation: the
	// binary under test sees them removed.
	dir := t.TempDir()
	script := "#!/bin/sh\nenv | grep -c '^XRAY_LOCATION_' >&2\nexit 1\n"
	xray := filepath.Join(dir, "xray")
	os.WriteFile(xray, []byte(script), 0o755)
	t.Setenv("XRAY_LOCATION_CONFIG", "/elsewhere/config.json")
	out, err := ValidateConfig(xray, filepath.Join(dir, "config.json"))
	if err == nil || strings.TrimSpace(out) != "0" {
		t.Errorf("xray saw the variable: out = %q, err = %v", out, err)
	}
	if !strings.Contains(strings.Join(os.Environ(), "\n"), "XRAY_LOCATION_CONFIG=") {
		t.Error("the test's own environment lost the variable")
	}
}

func TestRedact(t *testing.T) {
	got := Redact(`failed to build outbound: invalid UUID: 6ba7b810-9dad-11d1-80b4-00c04fd430ca (xray)`, []string{"6ba7b810-9dad-11d1-80b4-00c04fd430ca", ""})
	if strings.Contains(got, "6ba7b810") || !strings.Contains(got, "invalid UUID: ***") {
		t.Errorf("Redact = %q", got)
	}
	if Redact("plain", nil) != "plain" {
		t.Error("Redact without secrets changed the text")
	}
}

func TestRotateLogAndDropRotated(t *testing.T) {
	t.Cleanup(config.Override("router.log_rotate_bytes = 10"))

	dir := t.TempDir()
	small, big := filepath.Join(dir, "small.log"), filepath.Join(dir, "big.log")
	os.WriteFile(small, []byte("0123456789"), 0o644)
	os.WriteFile(big, []byte("0123456789!"), 0o644)

	if Oversized(small) || Oversized(filepath.Join(dir, "absent.log")) || !Oversized(big) {
		t.Fatal("Oversized misjudges 10, 11 and missing bytes against a threshold of 10")
	}
	if err := RotateLog(small); err != nil {
		t.Fatal(err)
	}
	if err := RotateLog(big); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(small); err != nil {
		t.Error("small log was rotated:", err)
	}
	if _, err := os.Stat(big); !os.IsNotExist(err) {
		t.Error("big log not rotated")
	}
	if _, err := os.Stat(big + ".1"); err != nil {
		t.Error("rotated log missing:", err)
	}
	// Once the router runs on a fresh log, the old one is gone for good.
	DropRotated(big)
	if _, err := os.Stat(big + ".1"); !os.IsNotExist(err) {
		t.Error("the rotated log outlived the restart:", err)
	}
	DropRotated(filepath.Join(dir, "never-rotated")) // nothing to drop is not an error
}

func TestPidOf(t *testing.T) {
	for out, want := range map[string]int{"4242: com.enotezz.vpn-slice\n": 4242, "17\n": 17, "\n": 0, "oops: x\n": 0, "0\n": 0} {
		if got := pidOf(out); got != want {
			t.Errorf("pidOf(%q) = %d, want %d", out, got, want)
		}
	}
}

func TestWithoutXrayEnv(t *testing.T) {
	got := withoutXrayEnv([]string{"A=1", "XRAY_LOCATION_CONFIG=/x", "XRAY_LOCATION_ASSET=/y", "B=2"})
	if !reflect.DeepEqual(got, []string{"A=1", "B=2"}) {
		t.Errorf("withoutXrayEnv = %q", got)
	}
}
