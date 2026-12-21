// Package router drives the xray launchd agent; xray itself validates configs.
package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"time"

	"vpn-agent/internal/appdir"
)

// RotateThreshold is the size past which slice.log is moved aside.
var RotateThreshold int64 = 20_000_000

// launchd PATH has neither /opt/homebrew nor /usr/local, so xray is looked up
// explicitly.
var xrayCandidates = []string{"/opt/homebrew/bin/xray", "/usr/local/bin/xray"}

var (
	upAttempts  = 6
	upPause     = 500 * time.Millisecond
	upAddress   = "127.0.0.1:" + strconv.Itoa(appdir.HTTPPort)
	dialTimeout = time.Second

	// testTimeout bounds `xray run -test`: it runs under the live directory's
	// lock, so a hang would hold every other command.
	testTimeout = 30 * time.Second
)

// FindXray returns the xray binary.
func FindXray() (string, error) {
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

// Test asks xray to validate a config. The returned output is xray's own
// diagnosis of the rejection.
func Test(xray, config string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, xray, "run", "-test", "-config", config).CombinedOutput()
	if err != nil {
		return string(out), errors.New("xray run -test failed")
	}
	return "", nil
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

// Up reports whether the router accepts connections on its http port.
func Up() bool {
	conn, err := net.DialTimeout("tcp", upAddress, dialTimeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// WaitUp polls Up up to six times, half a second apart.
func WaitUp() bool {
	for i := range upAttempts {
		if Up() {
			return true
		}
		if i < upAttempts-1 {
			time.Sleep(upPause)
		}
	}
	return false
}

// Restart kickstarts the agent, bootstrapping it on the first run.
func Restart(label string) error {
	uid := os.Geteuid()
	// A not-yet-loaded agent is the normal first-run case, so the kickstart's
	// stderr stays hidden; the bootstrap that follows reports its own.
	if err := run(nil, "launchctl", "kickstart", "-k", fmt.Sprintf("gui/%d/%s", uid, label)); err == nil {
		return nil
	}
	plist, err := appdir.Plist(label)
	if err != nil {
		return err
	}
	return run(os.Stderr, "launchctl", "bootstrap", fmt.Sprintf("gui/%d", uid), plist)
}

// run executes name with its stderr wired to errw; nil discards it.
func run(errw io.Writer, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if errw != nil {
		cmd.Stderr = errw
	}
	return cmd.Run()
}
