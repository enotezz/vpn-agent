// Package router drives the xray launchd agent; xray itself validates configs.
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
)

// ErrTestTimeout is a `xray run -test` that did not finish in time: no
// verdict either way, unlike a rejection.
var ErrTestTimeout = errors.New("xray run -test timed out")

// FindXray returns the xray binary: the one the installer recorded in the
// live directory first — it is the binary launchd puts in the router's
// plist, so validation and the router agree — then the usual places.
func FindXray(paths *appdir.Paths) (string, error) {
	if paths != nil {
		if data, err := os.ReadFile(paths.Xray); err == nil {
			if p := strings.TrimSpace(string(data)); p != "" {
				if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
					return p, nil
				}
			}
		}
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
	uid := os.Geteuid()
	// A not-yet-loaded agent is the normal first-run case, so the kickstart's
	// own failure is reported only when the agent turns out to be loaded.
	var out, errOut bytes.Buffer
	err := run(&out, &errOut, "launchctl", "kickstart", "-kp", fmt.Sprintf("gui/%d/%s", uid, label))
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
	if run(nil, nil, "launchctl", "print", fmt.Sprintf("gui/%d/%s", uid, label)) == nil {
		if detail := strings.TrimSpace(errOut.String()); detail != "" {
			return 0, fmt.Errorf("launchctl kickstart: %w: %s", err, detail)
		}
		return 0, fmt.Errorf("launchctl kickstart: %w", err)
	}
	if berr := run(nil, os.Stderr, "launchctl", "bootstrap", fmt.Sprintf("gui/%d", uid), plist); berr != nil {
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
