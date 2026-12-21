package router

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
)

// stubLaunchctl puts a fake launchctl in PATH that logs its arguments and
// answers the two subcommands with the given exit codes.
func stubLaunchctl(t *testing.T, kickstartExit, bootstrapExit int) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(t.TempDir(), "launchctl.log")
	script := "#!/bin/sh\necho \"$*\" >> \"" + log + "\"\n" +
		"case \"$1\" in kickstart) exit " + strconv.Itoa(kickstartExit) +
		";; bootstrap) exit " + strconv.Itoa(bootstrapExit) + ";; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "launchctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return log
}

func TestRestartKickstarts(t *testing.T) {
	log := stubLaunchctl(t, 0, 0)
	if err := Restart("lbl"); err != nil {
		t.Fatal(err)
	}
	want := "kickstart -k gui/" + strconv.Itoa(os.Geteuid()) + "/lbl\n"
	if got, _ := os.ReadFile(log); string(got) != want {
		t.Fatalf("launchctl got %q, want %q", got, want)
	}
}

func TestRestartBootstrapsWhenNotLoaded(t *testing.T) {
	log := stubLaunchctl(t, 1, 0)
	if err := Restart("lbl"); err != nil {
		t.Fatal(err)
	}
	plist, err := appdir.Plist("lbl")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"kickstart -k gui/" + strconv.Itoa(os.Geteuid()) + "/lbl", "bootstrap gui/" + strconv.Itoa(os.Geteuid()) + " " + plist}
	got := strings.Split(strings.TrimRight(readFile(t, log), "\n"), "\n")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("launchctl got %q, want %q", got, want)
	}
}

func TestRestartReportsBootstrapFailure(t *testing.T) {
	stubLaunchctl(t, 1, 1)
	if err := Restart("lbl"); err == nil {
		t.Fatal("Restart succeeded with both launchctl calls failing")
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
	if got, err := FindXray(); err != nil || got != xray {
		t.Errorf("PATH fallback: %q, %v; want %q", got, err, xray)
	}

	xrayCandidates = []string{xray}
	if got, err := FindXray(); err != nil || got != xray {
		t.Errorf("explicit candidate: %q, %v; want %q", got, err, xray)
	}

	xrayCandidates = nil
	t.Setenv("PATH", t.TempDir())
	if _, err := FindXray(); err == nil || err.Error() != "xray not found: brew install xray" {
		t.Errorf("nothing installed: %v", err)
	}
}

func TestUpAndWaitUp(t *testing.T) {
	savedAttempts, savedPause, savedAddress := upAttempts, upPause, upAddress
	t.Cleanup(func() { upAttempts, upPause, upAddress = savedAttempts, savedPause, savedAddress })
	upAttempts, upPause = 2, time.Millisecond

	// A port that listened a moment ago and is closed now is reliably closed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upAddress = ln.Addr().String()
	ln.Close()
	if Up() || WaitUp() {
		t.Fatal("router reported up with nothing listening")
	}

	ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	upAddress = ln.Addr().String()
	if !Up() || !WaitUp() {
		t.Fatal("router reported down with the port listening")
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
	_, err := Test(xray, filepath.Join(dir, "config.json"))
	if err == nil || err.Error() != "xray run -test failed" || time.Since(start) > 2*time.Second {
		t.Fatalf("Test on a hung xray = %v after %v; want the failure after the timeout", err, time.Since(start))
	}
}

func TestRotateLog(t *testing.T) {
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
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
