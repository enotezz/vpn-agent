// Package router drives the xray launchd daemon and the pf rule of the RTC
// capture; xray itself validates configs.
package router

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"vpn-agent/internal/appdir"
)

// RotateThreshold is the size past which slice.log is moved aside.
var RotateThreshold int64 = 20_000_000

// launchd PATH has neither /opt/homebrew nor /usr/local, so xray is looked up
// explicitly.
var xrayCandidates = []string{"/opt/homebrew/bin/xray", "/usr/local/bin/xray"}

// UpAddresses are xray's own inbounds, behind the front, the ones WaitUp
// polls: the front answers its client ports whether or not xray runs. A
// variable so tests point it at their own ports, never at the live router's.
var UpAddresses = []string{appdir.RouterHTTPAddress(), appdir.RouterSocksAddress()}

var (
	// upAttempts and upPause budget WaitUp: twenty seconds, past launchd's
	// ThrottleInterval, so an instance that is slow to start gets its time.
	upAttempts  = 40
	upPause     = 500 * time.Millisecond
	dialTimeout = time.Second

	// testTimeout bounds `xray run -test`: it runs under the live directory's
	// lock, so a hang would hold every other command.
	testTimeout = 30 * time.Second

	// cmdTimeout bounds launchctl: it runs under the same lock.
	cmdTimeout = 30 * time.Second

	// apiTimeout caps `xray api`: the command gives up on its own after
	// three seconds when the router does not answer.
	apiTimeout = 10 * time.Second
)

// ErrTestTimeout is a `xray run -test` that did not finish in time: no
// verdict either way, unlike a rejection.
var ErrTestTimeout = errors.New("xray run -test timed out")

// ErrAPITimeout is `xray api` that did not finish in time: the router may
// or may not have taken the rules.
var ErrAPITimeout = errors.New("xray api timed out")

// euid and trustedDir stand in for the root of a live run in the tests.
var (
	euid       = os.Geteuid
	trustedDir = appdir.BinDir // the installer's: a root daemon runs no xray from anywhere else
)

// FindXray returns the xray binary: the one the installer recorded in the
// live directory first — it is the binary launchd puts in the router's
// plist, so validation and the router agree — then the usual places. A root
// process of the live installation takes xray-path on trust from nowhere
// but the installer's directory: the live directory is the user's, and what
// the user can write is root for the asking. There nothing is looked up in
// PATH either.
func FindXray(paths *appdir.Paths) (string, error) {
	trusted := euid() == 0 && !appdir.Sandbox()
	if paths != nil {
		if data, err := os.ReadFile(paths.Xray); err == nil {
			if p := strings.TrimSpace(string(data)); p != "" {
				if trusted && !inTrustedDir(p) {
					return "", fmt.Errorf("xray-path names a binary outside %s: root runs only the installer's xray (sudo ./install.sh)", trustedDir)
				}
				if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
					return p, nil
				}
			}
		}
	}
	if trusted {
		return "", fmt.Errorf("xray not found in %s: run sudo ./install.sh", trustedDir)
	}
	for _, c := range xrayCandidates {
		if path, err := exec.LookPath(c); err == nil {
			return path, nil
		}
	}
	if path, err := exec.LookPath("xray"); err == nil {
		return path, nil
	}
	return "", errors.New("xray not found: brew install xray")
}

// inTrustedDir reports whether path is a file inside trustedDir, not the
// directory itself.
func inTrustedDir(path string) bool {
	rel, err := filepath.Rel(trustedDir, filepath.Clean(path))
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// ValidateConfig asks xray to validate a config (`xray run -test`). The
// returned output is xray's own diagnosis of the rejection, raw: it may quote
// credentials from the config, so callers print it through Redact.
func ValidateConfig(xray, config string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, xray, "run", "-test", "-config", config)
	// XRAY_LOCATION_* from the caller's shell would point xray at another
	// config or asset directory than the one under test.
	cmd.Env = withoutXrayEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return string(out), ErrTestTimeout
	case err != nil:
		return string(out), fmt.Errorf("xray run -test failed: %w", err)
	}
	return "", nil
}

// HotRules replaces the routing of the running router through its API.
// payload is what xrayconfig.Routing makes of a config — the rules with the
// balancers they name — and xray takes all of it or none of it: a rule it
// refuses leaves the router on the rules it ran. The connections already
// routed stay on their outbound, new ones take the new rules at once. A
// router that is down, or one built before the API existed, fails here; the
// caller restarts it.
func HotRules(xray string, port int, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), apiTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, xray, "api", "adrules", "-s", "127.0.0.1:"+strconv.Itoa(port))
	cmd.Env = withoutXrayEnv(os.Environ())
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.CombinedOutput()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return ErrAPITimeout
	case err != nil:
		return fmt.Errorf("xray api adrules failed: %w: %s", err, oneLine(string(out)))
	}
	return nil
}

func withoutXrayEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, "XRAY_LOCATION_") {
			out = append(out, kv)
		}
	}
	return out
}

// Redact replaces every secret in s with ***: xray's diagnosis of a rejected
// config quotes the values it choked on, user ids included.
func Redact(s string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "***")
		}
	}
	return s
}

// Oversized reports whether the log is past RotateThreshold.
func Oversized(log string) bool {
	info, err := os.Stat(log)
	return err == nil && info.Size() > RotateThreshold
}

// RotateLog moves an oversized slice.log aside. launchd keeps the fd open, so
// the rotation lands with the restart that follows it.
func RotateLog(log string) error {
	if !Oversized(log) {
		return nil
	}
	return os.Rename(log, log+".1")
}

// DropRotated removes the rotated slice.log.1 once the router runs on a
// fresh log: it is twenty megabytes of where the machine went, and nothing
// reads it.
func DropRotated(log string) {
	os.Remove(log + ".1")
}

// Up reports whether the router accepts connections on its http port.
func Up() bool {
	return listening(UpAddresses[:1])
}

// WaitUp polls both of xray's ports until the router pid serves them. pid is
// the process launchd just started, 0 when unknown: an old instance that is
// still shutting down may hold the ports for a moment, and must not pass
// for the new one. A pid that is already gone is a xray that died on the
// new config: no point waiting for its ports, the caller rolls back at once.
func WaitUp(pid int) bool {
	for i := range upAttempts {
		if pid > 0 && !alive(pid) {
			return false
		}
		if listening(UpAddresses) && (pid == 0 || alive(pid)) {
			return true
		}
		if i < upAttempts-1 {
			time.Sleep(upPause)
		}
	}
	return false
}

func listening(addresses []string) bool {
	for _, addr := range addresses {
		conn, err := net.DialTimeout("tcp", addr, dialTimeout)
		if err != nil {
			return false
		}
		conn.Close()
	}
	return true
}

func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// CaptureState reports whether pf is on, and whether the anchor carries rules
// of its own: the capture is on only when both hold. pf forgets both at a
// reboot, and a flush takes the anchor alone.
func CaptureState(anchor string) (on, loaded bool, err error) {
	if on, err = pfOn(); err != nil {
		return false, false, err
	}
	out, err := pf("-a", anchor, "-sr")
	if err != nil {
		return false, false, err
	}
	return on, strings.TrimSpace(out) != "", nil
}

// LoadAnchor makes rule the only rule of the anchor, and turns pf on when it
// is off. The rule is syntax-checked before anything changes: a bad one
// leaves pf and the anchor as they were.
func LoadAnchor(anchor, rule string) error {
	f, err := os.CreateTemp("", "vpn-slice-anchor-*.conf")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	_, werr := io.WriteString(f, rule)
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		return err
	}
	if out, err := pf("-nf", name); err != nil {
		return fmt.Errorf("pf rejected the rule: %s", oneLine(out))
	}
	if out, err := pf("-a", anchor, "-f", name); err != nil {
		return fmt.Errorf("pfctl -a %s -f: %w: %s", anchor, err, oneLine(out))
	}
	on, err := pfOn()
	if err != nil {
		return err
	}
	if !on {
		if out, err := pf("-e"); err != nil {
			return fmt.Errorf("pfctl -e: %w: %s", err, oneLine(out))
		}
	}
	return nil
}

// DropAnchor empties the anchor: the packets it diverted take their normal
// path again. pf stays on; turning it off is not the router's call.
func DropAnchor(anchor string) error {
	if out, err := pf("-a", anchor, "-F", "all"); err != nil {
		return fmt.Errorf("pfctl -a %s -F all: %w: %s", anchor, err, oneLine(out))
	}
	return nil
}

func pfOn() (bool, error) {
	out, err := pf("-s", "info")
	if err != nil {
		return false, err
	}
	return strings.Contains(out, "Status: Enabled"), nil
}

// pf runs pfctl and returns what it printed. Not every sandbox has it: the
// caller reports the failure and the router stays up.
func pf(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "pfctl", args...).CombinedOutput()
	return string(out), err
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Installed reports whether the agent's plist is in place.
func Installed(label string) bool {
	plist, err := appdir.Plist(label)
	return err == nil && appdir.FileExists(plist)
}

// Restart kickstarts the agent and returns the pid of the process it runs
// now; a not-yet-loaded agent is bootstrapped instead (pid 0). A loaded
// agent whose kickstart fails gets its own error back: the bootstrap would
// only hide it.
func Restart(label string) (int, error) {
	domain := appdir.LaunchdDomain()
	target := domain + "/" + label
	// A not-yet-loaded agent is the normal first-run case, so the kickstart's
	// own failure is reported only when the agent turns out to be loaded.
	var out, errOut bytes.Buffer
	err := run(&out, &errOut, "launchctl", "kickstart", "-kp", target)
	if err == nil {
		return pidOf(out.String()), nil
	}
	plist, perror := appdir.Plist(label)
	if perror != nil {
		return 0, perror
	}
	if _, serr := os.Stat(plist); serr != nil {
		return 0, fmt.Errorf("%s is not installed (launchctl kickstart: %w)", plist, err)
	}
	if run(nil, nil, "launchctl", "print", target) == nil {
		if detail := strings.TrimSpace(errOut.String()); detail != "" {
			return 0, fmt.Errorf("launchctl kickstart: %w: %s", err, detail)
		}
		return 0, fmt.Errorf("launchctl kickstart: %w", err)
	}
	if berr := run(nil, os.Stderr, "launchctl", "bootstrap", domain, plist); berr != nil {
		return 0, errors.Join(err, berr)
	}
	return 0, nil
}

// pidOf reads the pid launchctl kickstart -p printed: a number, optionally
// followed by ": label".
func pidOf(out string) int {
	s := strings.TrimSpace(out)
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	pid, err := strconv.Atoi(s[:end])
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

// run executes name within cmdTimeout, stdout and stderr wired to the
// writers that are not nil.
func run(stdout, stderr io.Writer, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}
