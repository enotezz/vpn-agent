// Package slice rebuilds the xray config from the hosts list and the server
// list, and bounces the router.
package slice

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/router"
	"vpn-agent/internal/warp"
	"vpn-agent/internal/xrayconfig"
)

// External effects of Apply; tests replace them.
var (
	xrayTest    = router.ValidateConfig
	xrayRestart = router.Restart
	xrayWaitUp  = router.WaitUp
	dropRotated = router.DropRotated
)

// ErrRejected: xray refused the candidate. The live config and the router
// are untouched; whatever was staged for it may be rolled back.
var ErrRejected = errors.New("config rejected by xray")

// ErrNotApplied: the candidate replaced config.json, but the router could
// not be restarted on it. Apply put the previous config back and restarted
// the router on it, so the live directory and the router agree again.
var ErrNotApplied = errors.New("router not restarted on the new config")

// Options are the user's knobs of Apply and Rebuild.
type Options struct {
	// DryRun validates the candidate and leaves it on disk, but keeps the live
	// config and the router untouched.
	DryRun bool
}

// Rebuild locks the live directory and runs Apply.
func Rebuild(o Options, stdout, stderr io.Writer) error {
	paths, err := appdir.New()
	if err != nil {
		return err
	}
	release, err := paths.Lock()
	if err != nil {
		return err
	}
	defer release()
	return Apply(paths, o, stdout, stderr)
}

// candidate is the config the files of the live directory add up to.
type candidate struct {
	cfg     []byte
	servers []outbound.Server // the list: xray's diagnosis of a rejection is redacted with their secrets
	warp    *warp.Profile     // the WARP device, nil without one: its keys are redacted the same way
	entries int
	target  string // where the listed hosts go, the tag Apply names in its report
}

// secrets are the credential values xray's diagnosis of a rejection may
// quote: the subscription's and the WARP device's.
func (c candidate) secrets() []string {
	var out []string
	for _, s := range c.servers {
		out = append(out, outbound.Secrets(s)...)
	}
	if c.warp != nil {
		out = append(out, c.warp.Secrets()...)
	}
	return out
}

// build renders the config the hosts list, the server list and the pins on
// disk add up to, dealing with their flaws the way Apply always did: a bad
// line is reported and skipped, a pin whose server left the list is left
// out. Nothing is written.
func build(paths *appdir.Paths, stderr io.Writer) (candidate, error) {
	entries, err := hosts.Read(paths.Hosts)
	if err != nil {
		return candidate{}, err
	}
	domains, ips, rejected := hosts.Classify(entries)
	for _, r := range rejected {
		fmt.Fprintf(stderr, "vpn-slice: %s — запись пропущена\n", r)
	}
	servers, err := outbound.Load(paths.Servers)
	if err != nil {
		return candidate{}, err
	}

	pinned := ""
	if state, err := pin.Load(paths.Pin); err != nil {
		fmt.Fprintf(stderr, "vpn-slice: %v, сервер выбирает leastPing\n", err)
	} else if state.Tag != "" && state.Target(servers) == "" {
		fmt.Fprintf(stderr, "vpn-slice: закреплённый сервер %s исчез из списка, сервер выбирает leastPing\n", state.Tag)
	} else {
		pinned = state.Tag
	}

	domainPins := map[string]string{}
	if state, err := domainpin.Load(paths.DomainPins); err != nil {
		fmt.Fprintf(stderr, "vpn-slice: %v, домены идут через общий таргет\n", err)
	} else {
		var dropped []string
		domainPins, dropped = state.Routed(servers)
		for _, domain := range dropped {
			// Tag identities do not survive a subscription renumber; a pin to
			// a server that is gone falls back to the shared target, the same
			// way a stale selected.json does.
			fmt.Fprintf(stderr, "vpn-slice: сервер %s домена %s исчез из списка, домен идёт через общий таргет\n", state.Domains[domain].Tag, domain)
		}
	}

	// The WARP exit is optional: a profile that cannot be read only means
	// the domains pinned to it ride the shared target.
	w, err := warp.Load(paths.Warp)
	if err != nil {
		fmt.Fprintf(stderr, "vpn-slice: %v, без выхода через WARP\n", err)
	} else if w != nil && xrayconfig.TargetTag(servers, pinned) == xrayconfig.BalancerTag {
		fmt.Fprintf(stderr, "vpn-slice: warp.json есть, но сервер не закреплён: туннель WARP не строится, его домены идут через общий таргет\n")
	}

	cfg, err := xrayconfig.Build(servers, domains, ips, pinned, domainPins, w)
	if err != nil {
		return candidate{}, err
	}
	return candidate{cfg: cfg, servers: servers, warp: w, entries: len(entries), target: xrayconfig.TargetTag(servers, pinned)}, nil
}

// Apply builds the config from the hosts list and the server list, lets xray
// validate it, and only then replaces the live config and restarts the router.
// The replace is a transaction: the previous config is kept until the router
// runs on the new one and put back, with a second restart, when it does not.
// The caller holds the lock of paths.
func Apply(paths *appdir.Paths, o Options, stdout, stderr io.Writer) error {
	xray, err := router.FindXray(paths)
	if err != nil {
		return err
	}
	c, err := build(paths, stderr)
	if err != nil {
		return err
	}
	// The candidate carries credentials: the live config does too.
	if err := appdir.WriteAtomic(paths.Candidate, c.cfg, 0o600); err != nil {
		return err
	}
	// The candidate replaces the live config only after xray accepts it: a bad
	// config.json on disk turns the next restart (crash, reboot) into a
	// launchd respawn loop.
	if out, err := xrayTest(xray, paths.Candidate); err != nil {
		if errors.Is(err, router.ErrTestTimeout) {
			fmt.Fprintln(stderr, "vpn-slice: generated config is invalid: xray run -test timed out, service left untouched")
		} else {
			fmt.Fprintln(stderr, "vpn-slice: generated config is invalid, service left untouched")
		}
		for _, line := range tail(router.Redact(out, c.secrets()), 5) {
			fmt.Fprintln(stderr, line)
		}
		os.Remove(paths.Candidate)
		return fmt.Errorf("%w: %w", ErrRejected, err)
	}
	if o.DryRun {
		fmt.Fprintf(stdout, "vpn-slice: config valid (%d entries, target %s), candidate left at %s\n", c.entries, c.target, paths.Candidate)
		return nil
	}
	return replace(paths, c.entries, stdout, stderr)
}

// OutOfDate reports whether the live config is not the one the files of the
// live directory build now. Every writer saves its own file before it calls
// Apply — Apply builds from the files — so a process killed between the two
// leaves a pin or a hosts section the router never saw, and nothing applies
// it later: a healthy pin is kept, an adopted domain is no candidate. The
// agents ask this at the start of a tick and apply first when it says so.
// Nothing is written and xray is not run; the flaws of the files are for
// Apply to report. The caller holds the lock of paths.
func OutOfDate(paths *appdir.Paths) (bool, error) {
	c, err := build(paths, io.Discard)
	if err != nil {
		return false, err
	}
	live, err := os.ReadFile(paths.Config)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return !bytes.Equal(c.cfg, live), nil
}

// replace swaps the live config for the candidate and restarts the router on
// it. The old config stays linked as config.json.prev until the router is
// up on the new one; a restart that does not get there puts it back.
func replace(paths *appdir.Paths, entries int, stdout, stderr io.Writer) error {
	os.Remove(paths.ConfigPrev)
	hadPrev := appdir.FileExists(paths.Config)
	if hadPrev {
		if err := os.Link(paths.Config, paths.ConfigPrev); err != nil {
			return err
		}
	}
	if err := os.Rename(paths.Candidate, paths.Config); err != nil {
		return err
	}
	if err := router.RotateLog(paths.Log); err != nil {
		fmt.Fprintf(stderr, "vpn-slice: лог не ротирован: %v\n", err)
	}
	pid, err := xrayRestart(appdir.AgentRouter)
	if err == nil && !xrayWaitUp(pid) {
		err = errors.New("router did not come up")
	}
	if err == nil {
		os.Remove(paths.ConfigPrev)
		dropRotated(paths.Log)
		fmt.Fprintf(stdout, "vpn-slice: router up on 10800/10801 (%d entries)\n", entries)
		return nil
	}

	fmt.Fprintf(stderr, "vpn-slice: config.json заменён, роутер не перезапущен: %v\n", err)
	if !hadPrev {
		return fmt.Errorf("%w: %w", ErrNotApplied, err)
	}
	if rollback := os.Rename(paths.ConfigPrev, paths.Config); rollback != nil {
		fmt.Fprintf(stderr, "vpn-slice: прежний конфиг вернуть не удалось, config.json остался новым: %v\n", rollback)
		return fmt.Errorf("%w: %w; прежний конфиг вернуть не удалось, config.json остался новым: %w", ErrNotApplied, err, rollback)
	}
	var rollback error
	if pid, rerr := xrayRestart(appdir.AgentRouter); rerr != nil {
		rollback = rerr
	} else if !xrayWaitUp(pid) {
		rollback = errors.New("router did not come up")
	}
	if rollback != nil {
		return fmt.Errorf("%w: %w; прежний конфиг возвращён, но роутер не поднялся на нём: %w", ErrNotApplied, err, rollback)
	}
	fmt.Fprintln(stderr, "vpn-slice: config.json заменён, роутер не перезапущен, конфиг возвращён")
	return fmt.Errorf("%w: %w", ErrNotApplied, err)
}

// tail returns the last n lines of s.
func tail(s string, n int) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}
