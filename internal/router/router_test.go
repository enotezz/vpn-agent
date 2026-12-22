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
)

// stubLaunchctl puts a fake launchctl in PATH that logs its arguments and
// answers the subcommands with the given exit codes: print stands for "is the
// service loaded"; a kickstart that succeeds prints a pid, as the real one
// does with -p.
func stubLaunchctl(t *testing.T, kickstartExit, bootstrapExit, printExit int) string {
	t.Helper()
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

// stubPlist moves the home directory of the test into a temp dir and puts an
// agent plist there: Restart bootstraps from ~/Library/LaunchAgents, and the
// real one must stay untouched.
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
	saved := xrayCandidates
	t.Cleanup(func() { xrayCandidates = saved })

	xrayCandidates = []string{filepath.Join(dir, "missing")}
	t.Setenv("PATH", dir)
	if got, err := FindXray(nil); err != nil || got != xray {
		t.Errorf("PATH fallback: %q, %v; want %q", got, err, xray)
	}

	xrayCandidates = []string{xray}
	if got, err := FindXray(nil); err != nil || got != xray {
		t.Errorf("explicit candidate: %q, %v; want %q", got, err, xray)
	}

	// The recorded path wins: it is the binary the router's plist runs, so
	// validation and the router agree wherever the shell's PATH points.
	recorded := &appdir.Paths{Xray: filepath.Join(dir, "xray-path")}
	os.WriteFile(recorded.Xray, []byte(xray+"\n"), 0o600)
	other := filepath.Join(dir, "other-xray")
	os.WriteFile(other, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	xrayCandidates = []string{other}
	if got, err := FindXray(recorded); err != nil || got != xray {
		t.Errorf("recorded path: %q, %v; want %q", got, err, xray)
	}
	// A stale record (the binary moved) falls back to the usual places.
	os.WriteFile(recorded.Xray, []byte(filepath.Join(dir, "gone")), 0o600)
	if got, err := FindXray(recorded); err != nil || got != other {
		t.Errorf("stale record: %q, %v; want %q", got, err, other)
	}
	os.Remove(recorded.Xray)

	xrayCandidates = nil
	t.Setenv("PATH", t.TempDir())
	if _, err := FindXray(nil); err == nil || err.Error() != "xray not found: brew install xray" {
		t.Errorf("nothing installed: %v", err)
	}
}

func TestUpAndWaitUp(t *testing.T) {
	savedAttempts, savedPause, savedAddresses := upAttempts, upPause, UpAddresses
	t.Cleanup(func() { upAttempts, upPause, UpAddresses = savedAttempts, savedPause, savedAddresses })
	upAttempts, upPause = 2, time.Millisecond

	// A port that listened a moment ago and is closed now is reliably closed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	UpAddresses = []string{closed}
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
	UpAddresses = []string{closed, ln.Addr().String()}
	if Up() || WaitUp(0) {
		t.Fatal("router reported up with one of the client ports closed")
	}
	second, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	UpAddresses = []string{ln.Addr().String(), second.Addr().String()}
	if !Up() || !WaitUp(0) || !WaitUp(os.Getpid()) {
		t.Fatal("router reported down with the ports listening")
	}
}

func TestGivesUpOnAHungXray(t *testing.T) {
	dir := t.TempDir()
	xray := filepath.Join(dir, "xray")
	os.WriteFile(xray, []byte("#!/bin/sh\nsleep 5\n"), 0o755)
	saved := testTimeout
	t.Cleanup(func() { testTimeout = saved })
	testTimeout = 50 * time.Millisecond

	start := time.Now()
	_, err := ValidateConfig(xray, filepath.Join(dir, "config.json"))
	if !errors.Is(err, ErrTestTimeout) || time.Since(start) > 2*time.Second {
		t.Fatalf("Test on a hung xray = %v after %v; want ErrTestTimeout after the timeout", err, time.Since(start))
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
	saved := RotateThreshold
	t.Cleanup(func() { RotateThreshold = saved })
	RotateThreshold = 10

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
