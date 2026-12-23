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
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/router"
	"vpn-agent/internal/rtc"
	"vpn-agent/internal/xrayconfig"
)

// External effects of Apply; tests replace them.
var (
	xrayTest     = router.ValidateConfig
	xrayRestart  = router.Restart
	xrayWaitUp   = router.WaitUp
	routerUp     = router.Up
	rulesHot     = router.HotRules
	dropRotated  = router.DropRotated
	captureState = router.CaptureState
	captureLoad  = router.LoadAnchor
	captureDrop  = router.DropAnchor
	deviceUp     = rtc.DeviceUp
	euid         = os.Geteuid
	sandboxed    = config.Sandbox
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

// EnableCapture locks the live directory and runs Capture: what
// `vpn-slice --capture` does.
func EnableCapture(stderr io.Writer) error {
	paths, err := appdir.New()
	if err != nil {
		return err
	}
	release, err := paths.Lock()
	if err != nil {
		return err
	}
	defer release()
	return Capture(paths, stderr)
}

// candidate is the config the files of the live directory add up to.
type candidate struct {
	cfg     []byte
	servers []outbound.Server // the list: xray's diagnosis of a rejection is redacted with their secrets
	entries int
	target  string    // where the listed hosts go, the tag Apply names in its report
	ports   rtc.Ports // the captured ports; with any, the config carries the tun device
}

// secrets are the credential values xray's diagnosis of a rejection may
// quote: the subscription's.
func (c candidate) secrets() []string {
	var out []string
	for _, s := range c.servers {
		out = append(out, outbound.Secrets(s)...)
	}
	return out
}

// build renders the config the hosts list, the server list and the pins on
// disk add up to, dealing with their flaws the way Apply always did: a bad
// line is reported and skipped, a pin whose server left the list is left
// out. Nothing is written.
func build(paths *appdir.Paths, stderr io.Writer) (candidate, error) {
	ports, badPorts, err := rtc.Read(paths.RTC)
	if err != nil {
		return candidate{}, err
	}
	for _, r := range badPorts {
		fmt.Fprintf(stderr, "vpn-slice: %s — запись пропущена\n", r)
	}
	return buildWith(paths, ports, stderr)
}

// buildWith is build for ports already read: OutOfDate reads them itself and
// goes on without them when they cannot be read — a tick must not stop over
// the capture; Apply reports the error when it applies.
func buildWith(paths *appdir.Paths, ports rtc.Ports, stderr io.Writer) (candidate, error) {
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

	observatory := ""
	if pinned == "" {
		// The balancer needs its probe URL; with a pin there is no balancer
		// and the file may be absent. A link, so it never lands in git —
		// etc/observatory-url.example is the shape of it.
		observatory, err = appdir.ReadTrimmed(paths.Observatory)
		if err != nil {
			return candidate{}, fmt.Errorf("нет адреса observatory (файл %s): %w — скопируйте туда etc/observatory-url.example и впишите URL", paths.Observatory, err)
		}
	}
	cfg, err := xrayconfig.Build(servers, domains, ips, pinned, domainPins, ports.Enabled(), observatory)
	if err != nil {
		return candidate{}, err
	}
	return candidate{cfg: cfg, servers: servers, entries: len(entries), target: xrayconfig.TargetTag(servers, pinned), ports: ports}, nil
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
		for _, line := range tail(router.Redact(out, c.secrets()), config.Get().Slice.DiagnosisLines) {
			fmt.Fprintln(stderr, line)
		}
		plugin.Emit(paths, plugin.EvConfigRejected, "vpn-slice", "")
		os.Remove(paths.Candidate)
		return fmt.Errorf("%w: %w", ErrRejected, err)
	}
	if o.DryRun {
		fmt.Fprintf(stdout, "vpn-slice: config valid (%d entries, target %s), candidate left at %s\n", c.entries, c.target, paths.Candidate)
		return nil
	}
	return replace(paths, xray, c, stdout, stderr)
}

// OutOfDate reports whether the live config is not the one the files of the
// live directory build now. Every writer saves its own file before it calls
// Apply — Apply builds from the files — so a process killed between the two
// leaves a pin or a hosts section the router never saw, and nothing applies
// it later: a healthy pin is kept, an adopted domain is no candidate. The
// agents ask this at the start of a tick and apply first when it says so.
// Nothing is written and xray is not run; the flaws of the files are for
// Apply to report — but an rtc that cannot be read is said here, and the
// comparison goes on without the capture rather than stopping the tick.
//
// A leftover ConfigPrev is a replace that did not run to its end — cut
// between putting the candidate in place and restarting the router, or
// left by a rollback that could not put the old config back. The router is
// then not on the file, whatever the file says: that is out of date too, or
// the candidate would equal the live config byte for byte and pass for
// current.
//
// The caller holds the lock of paths.
func OutOfDate(paths *appdir.Paths) (bool, error) {
	if appdir.FileExists(paths.ConfigPrev) {
		return true, nil
	}
	ports, _, err := rtc.Read(paths.RTC)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vpn-slice:", err)
	}
	c, err := buildWith(paths, ports, io.Discard)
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

// replace puts the candidate in place of the live config. One that differs
// in the routing rules alone is switched in through the router's API, with
// no restart — a flip of vpn-sense, a pin, a server chosen anew; anything
// else restarts the router on it. The old config stays linked as
// config.json.prev until the router is up on the new one; a restart that
// does not get there puts it back. A leftover link is a replace that was cut
// short (OutOfDate says so): the router was never restarted on the file, so
// the rules alone are not what is behind it — the link takes the restart,
// whatever the candidate and the live config share.
func replace(paths *appdir.Paths, xray string, c candidate, stdout, stderr io.Writer) error {
	if !appdir.FileExists(paths.ConfigPrev) {
		if port, ok := appdir.RouterAPIPort(); ok && routerUp() {
			if live, err := os.ReadFile(paths.Config); err == nil && xrayconfig.SameButRules(live, c.cfg) {
				if err := hotRules(paths, xray, port, c, live, stdout, stderr); err == nil {
					return nil
				}
				// Said on stderr: the router still runs its old rules, and
				// the transaction below restarts it on the candidate.
			}
		}
	}
	if c.ports.Enabled() && euid() != 0 {
		// Only root creates the device: xray would not start, and the tick
		// would end in a rollback that says nothing of the reason.
		fmt.Fprintln(stderr, "vpn-slice: перехват RTC требует root: роутер не поднимется с устройством, конфиг не тронут")
		return errors.New("перехват RTC требует root")
	}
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
	// launchd appends to the log the router left; the file must be there
	// already, private, so it is the user's and not launchd's own.
	if err := appdir.Touch(paths.Log, 0o600); err != nil {
		fmt.Fprintf(stderr, "vpn-slice: новый лог не создан: %v\n", err)
	}
	pid, err := xrayRestart(config.Get().Agent("router").Label)
	if err == nil && !xrayWaitUp(pid) {
		err = errors.New("router did not come up")
	}
	if err == nil && c.ports.Enabled() && !waitDevice() {
		err = errors.New("router did not bring up " + config.Get().RTC.TunName)
	}
	if err == nil {
		os.Remove(paths.ConfigPrev)
		dropRotated(paths.Log)
		syncCapture(paths, c.ports, stderr)
		fmt.Fprintf(stdout, "vpn-slice: router up on %d/%d (%d entries)\n", appdir.RouterHTTPPort(), appdir.RouterSocksPort(), c.entries)
		plugin.Emit(paths, plugin.EvRouterRestarted, "vpn-slice", fmt.Sprintf("entries=%d", c.entries))
		return nil
	}

	fmt.Fprintf(stderr, "vpn-slice: config.json заменён, роутер не перезапущен: %v\n", err)
	plugin.Emit(paths, plugin.EvRouterRolledBack, "vpn-slice", "")
	if !hadPrev {
		return fmt.Errorf("%w: %w", ErrNotApplied, err)
	}
	if rollback := os.Rename(paths.ConfigPrev, paths.Config); rollback != nil {
		fmt.Fprintf(stderr, "vpn-slice: прежний конфиг вернуть не удалось, config.json остался новым: %v\n", rollback)
		return fmt.Errorf("%w: %w; прежний конфиг вернуть не удалось, config.json остался новым: %w", ErrNotApplied, err, rollback)
	}
	var rollback error
	if pid, rerr := xrayRestart(config.Get().Agent("router").Label); rerr != nil {
		rollback = rerr
	} else if !xrayWaitUp(pid) {
		rollback = errors.New("router did not come up")
	}
	if rollback != nil {
		return fmt.Errorf("%w: %w; прежний конфиг возвращён, но роутер не поднялся на нём: %w", ErrNotApplied, err, rollback)
	}
	fmt.Fprintln(stderr, "vpn-slice: config.json заменён, роутер не перезапущен, конфиг возвращён")
	syncCapture(paths, c.ports, stderr)
	return fmt.Errorf("%w: %w", ErrNotApplied, err)
}

// hotRules switches the running router to the candidate's rules and only
// then makes the candidate the live config. The router comes first on
// purpose: a process killed in between leaves the router ahead of its file,
// which the next tick reads as out of date and applies again, whereas the
// other order would leave a config.json the router never got, with nothing
// to say so. A file that cannot be replaced puts the old rules back.
func hotRules(paths *appdir.Paths, xray string, port int, c candidate, live []byte, stdout, stderr io.Writer) error {
	payload, err := xrayconfig.Routing(c.cfg)
	if err != nil {
		return err
	}
	if err := rulesHot(xray, port, payload); err != nil {
		fmt.Fprintf(stderr, "vpn-slice: правила без перезапуска не применены (%v), роутер будет перезапущен\n", err)
		return err
	}
	if err := os.Rename(paths.Candidate, paths.Config); err != nil {
		var back error
		if old, rerr := xrayconfig.Routing(live); rerr != nil {
			back = rerr
		} else {
			back = rulesHot(xray, port, old)
		}
		if back == nil {
			fmt.Fprintf(stderr, "vpn-slice: config.json не заменён (%v), роутер возвращён на прежние правила\n", err)
			return err
		}
		fmt.Fprintf(stderr, "vpn-slice: config.json не заменён (%v), прежние правила не возвращены (%v)\n", err, back)
		return errors.Join(err, back)
	}
	// The router process and its device are the same, the anchor is checked
	// the way a tick checks it: a ports edit applied by hand loads its rule
	// at once instead of waiting for the next tick.
	syncCapture(paths, c.ports, stderr)
	fmt.Fprintf(stdout, "vpn-slice: правила применены без перезапуска (%d entries)\n", c.entries)
	plugin.Emit(paths, plugin.EvRulesApplied, "vpn-slice", fmt.Sprintf("entries=%d", c.entries))
	return nil
}

// syncCapture leaves pf as the config the router runs says: the anchor with
// the rule the ports build while the router has the tun device, nothing when
// it has not. It runs after every restart that landed and at the start of
// every tick: pf forgets its rules at a reboot, and the anchor outlives a
// router crash only because the device keeps its name. A failure is reported
// and nothing else: the router is up, only the capture is missing. A sandbox
// never touches pf: its anchor would be the live one's.
func syncCapture(paths *appdir.Paths, ports rtc.Ports, stderr io.Writer) {
	live, err := os.ReadFile(paths.Config)
	if err != nil {
		fmt.Fprintf(stderr, "vpn-slice: перехват RTC не проверен: %v\n", err)
		return
	}
	if sandboxed() {
		if xrayconfig.HasCapture(live) {
			fmt.Fprintln(stderr, "vpn-slice: перехват RTC в песочнице не включается: pf принадлежит живой установке")
		}
		return
	}
	if !xrayconfig.HasCapture(live) {
		if _, loaded, err := captureState(config.Get().Anchor()); err == nil && loaded {
			if err := captureDrop(config.Get().Anchor()); err != nil {
				fmt.Fprintf(stderr, "vpn-slice: перехват RTC не снят: %v\n", err)
			}
		}
		return
	}
	if !ports.Enabled() {
		// The ports file is gone or empty; the config follows at the next apply.
		return
	}
	rule := ports.Rule()
	stamp, _ := os.ReadFile(paths.RTCRule)
	if on, loaded, err := captureState(config.Get().Anchor()); err == nil && on && loaded && string(stamp) == rule {
		return
	}
	// A rule without the device drops what it diverts: the device is asked
	// for first, and the stamp stays untouched so the next tick loads it.
	if !deviceUp() {
		fmt.Fprintf(stderr, "vpn-slice: перехват RTC не включён: устройство %s не поднялось\n", config.Get().RTC.TunName)
		return
	}
	if err := captureLoad(config.Get().Anchor(), rule); err != nil {
		fmt.Fprintf(stderr, "vpn-slice: перехват RTC не включён: %v\n", err)
		return
	}
	if err := appdir.WriteAtomic(paths.RTCRule, []byte(rule), 0o644); err != nil {
		fmt.Fprintf(stderr, "vpn-slice: %v\n", err)
	}
}

// waitDevice waits for the tun device of the capture once the router's ports
// answer: without the device the router is not up on this config.
func waitDevice() bool {
	// The tun device is the last of xray's inbounds to come up: it gets
	// slice.device_wait once the ports answer, polled every slice.retry_pause.
	s := config.Get().Slice
	deadline := time.Now().Add(s.DeviceWait)
	for {
		if deviceUp() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(s.RetryPause)
	}
}

// SyncCapture is syncCapture for the start of an agent's tick: the ports come
// from the file, the device from the config the router runs. The caller
// holds the lock of paths.
func SyncCapture(paths *appdir.Paths, stderr io.Writer) {
	ports, rejected, err := rtc.Read(paths.RTC)
	if err != nil {
		fmt.Fprintf(stderr, "vpn-slice: %v\n", err)
		return
	}
	for _, r := range rejected {
		fmt.Fprintf(stderr, "vpn-slice: %s — запись пропущена\n", r)
	}
	syncCapture(paths, ports, stderr)
}

// Capture turns the capture on for the config the router runs, and is the
// installer's last step before it loads the timer agents: nothing is applied
// there, and no tick holds the lock yet — the installer unloads the timer
// agents before its first lock and loads them after this one, so a kicked
// vpn-sense is not waited for. It waits for what the rule needs, the
// router's ports and then its device, asks pf, and says so when the rule is
// not in place afterwards. Nothing is rebuilt and nothing is restarted; a
// config without the device only takes the rule off, and a sandbox touches
// no pf at all. The caller holds the lock of paths.
func Capture(paths *appdir.Paths, stderr io.Writer) error {
	live, err := os.ReadFile(paths.Config)
	if err != nil {
		return err
	}
	if sandboxed() || !xrayconfig.HasCapture(live) {
		SyncCapture(paths, stderr)
		return nil
	}
	if !xrayWaitUp(0) {
		return errors.New("router did not come up")
	}
	if !waitDevice() {
		return errors.New("router did not bring up " + config.Get().RTC.TunName)
	}
	SyncCapture(paths, stderr)
	on, loaded, err := captureState(config.Get().Anchor())
	if err != nil {
		return fmt.Errorf("перехват RTC не проверен: %w", err)
	}
	if !on || !loaded {
		return errors.New("перехват RTC не включён: правило pf не загружено")
	}
	return nil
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
