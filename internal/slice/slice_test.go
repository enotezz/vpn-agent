package slice

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/router"
	"vpn-agent/internal/rtc"
	"vpn-agent/internal/xrayconfig"
)

// secretID is the credential of the fixture list: it must never reach a log.
const secretID = "6ba7b810-9dad-11d1-80b4-00c04fd430ca"

// testObservatory is the observatory URL the tests build with: a placeholder,
// the real one lives in the live observatory-url file.
const testObservatory = "https://observatory.example.com/generate_204"

type calls struct {
	test, restart, dropped int
	hot                    int      // calls of the router's API
	hotErr                 error    // what the API answers
	payloads               [][]byte // what went into it, in order
	ports                  []int    // and on which port
	pf                     pf
}

// pf counts the pf calls the stubs saw and holds the state they report.
type pf struct {
	state, load, drop int
	on, loaded        bool
	err               error
	rule              string
}

// stub replaces the external effects of Apply; the xray lookup is left
// alone: it is production code, and the fixture puts a real file behind it.
func stub(t *testing.T, reject error, up bool) *calls {
	t.Helper()
	c := &calls{}
	xrayTest = func(_, _ string) (string, error) {
		c.test++
		if reject != nil {
			return "xray: boom\nline 2\nline 3\nline 4\nFailed to start: infra/conf: failed to build outbound config > common/uuid: invalid UUID: " + secretID, reject
		}
		return "", nil
	}
	xrayRestart = func(string) (int, error) { c.restart++; return 0, nil }
	xrayWaitUp = func(int) bool { return up }
	routerUp = func() bool { return up }
	rulesHot = func(_ string, port int, payload []byte) error {
		c.hot, c.ports = c.hot+1, append(c.ports, port)
		c.payloads = append(c.payloads, bytes.Clone(payload))
		return c.hotErr
	}
	dropRotated = func(string) { c.dropped++ }
	captureState = func(string) (bool, bool, error) { c.pf.state++; return c.pf.on, c.pf.loaded, c.pf.err }
	captureLoad = func(_, rule string) error {
		c.pf.load++
		c.pf.rule, c.pf.on, c.pf.loaded = rule, true, true
		return nil
	}
	captureDrop = func(string) error { c.pf.drop++; c.pf.loaded = false; return nil }
	// The tests apply the capture as root would, on a machine with the device.
	deviceUp = func() bool { return true }
	euid = func() int { return 0 }
	sandboxed = func() bool { return false }
	t.Cleanup(func() {
		xrayTest, xrayRestart, xrayWaitUp, routerUp, rulesHot = router.ValidateConfig, router.Restart, router.WaitUp, router.Up, router.HotRules
		dropRotated = router.DropRotated
		captureState, captureLoad, captureDrop = router.CaptureState, router.LoadAnchor, router.DropAnchor
		deviceUp, euid, sandboxed = rtc.DeviceUp, os.Geteuid, config.Sandbox
	})
	return c
}

func setup(t *testing.T, hostsText, pinned string) *appdir.Paths {
	t.Helper()
	t.Setenv("VPN_SLICE_HOME", t.TempDir())
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	// The installer's record points at a fake binary: Apply finds xray
	// through it, the way the agents do.
	dir := t.TempDir()
	xray := filepath.Join(dir, "xray")
	os.WriteFile(xray, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	os.WriteFile(paths.Xray, []byte(xrow(xray)), 0o600)
	os.WriteFile(paths.Hosts, []byte(hostsText), 0o644)
	os.WriteFile(paths.Observatory, []byte(testObservatory+"\n"), 0o600)
	os.WriteFile(paths.Servers, []byte(`[{"tag":"sova-de","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443,"users":[{"id":"`+secretID+`"}]}]}},{"tag":"sova-nl","protocol":"vless","settings":{"vnext":[{"address":"nl.example","port":443,"users":[{"id":"`+secretID+`"}]}]}}]`), 0o600)
	if pinned != "" {
		os.WriteFile(paths.Pin, []byte(`{"tag":"`+pinned+`","history":{}}`), 0o600)
	}
	return paths
}

func xrow(path string) string { return path + "\n" }

func run(t *testing.T, paths *appdir.Paths, o Options) (out, errOut string, err error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err = Apply(paths, o, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestApplyReplacesConfigAndRestarts(t *testing.T) {
	c := stub(t, nil, true)
	paths := setup(t, "# hosts\ntypesafe.ai\n", "")
	os.WriteFile(paths.Log+config.Get().Files.RotatedSuffix, []byte("old"), 0o644)

	out, _, err := run(t, paths, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := "vpn-slice: router up on 10810/10811 (1 entries)\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if c.test != 1 || c.restart != 1 || c.dropped != 1 {
		t.Errorf("xray test ran %d times, restart %d times, rotated log dropped %d times; want 1, 1 and 1", c.test, c.restart, c.dropped)
	}
	if exists(paths.Candidate) || exists(paths.ConfigPrev) {
		t.Error("candidate or previous config left behind")
	}
	if cfg := read(t, paths.Config); !strings.Contains(cfg, `"balancerTag": "sova-bal"`) || !strings.Contains(cfg, `"domain:typesafe.ai"`) {
		t.Errorf("live config lacks the hosts rule and the balancer:\n%s", cfg)
	}
	if info, _ := os.Stat(paths.Config); info.Mode().Perm() != 0o600 {
		t.Errorf("live config mode = %v, want 0600: it carries credentials", info.Mode().Perm())
	}
	// launchd appends to the log the router left: the file must be there
	// already, private, so it is the user's and not launchd's own.
	if info, err := os.Stat(paths.Log); err != nil || info.Mode().Perm() != 0o600 || info.Size() != 0 {
		t.Errorf("the fresh log must be there, empty and 0600: %v", err)
	}
}

func TestOutOfDate(t *testing.T) {
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	if stale, err := OutOfDate(paths); err != nil || !stale {
		t.Fatalf("without a live config: stale = %v, err = %v; want stale", stale, err)
	}
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	if stale, err := OutOfDate(paths); err != nil || stale {
		t.Errorf("after Apply: stale = %v, err = %v; want the live config to be the built one", stale, err)
	}
	// A pin saved for an Apply that never ran: the router does not run it.
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-nl","history":{}}`), 0o600)
	if stale, err := OutOfDate(paths); err != nil || !stale {
		t.Errorf("pin changed behind the router's back: stale = %v, err = %v; want stale", stale, err)
	}
	// Flaws Apply shrugs off build the same config: a pin whose server left
	// the list, a bad hosts line.
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-gone","history":{}}`), 0o600)
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\n*typo\n"), 0o644)
	if stale, err := OutOfDate(paths); err != nil || stale {
		t.Errorf("stale = %v, err = %v; want the balancer config these files build to be the live one", stale, err)
	}
	// Unreadable inputs are an error, not a verdict.
	os.Remove(paths.Hosts)
	if _, err := OutOfDate(paths); err == nil {
		t.Error("a missing hosts list is no config to compare")
	}
	if c.test != 1 || c.restart != 1 {
		t.Errorf("xray test ran %d times, restart %d times; want 1 and 1: OutOfDate runs neither", c.test, c.restart)
	}
}

// A replace cut between putting the candidate in place and restarting the
// router leaves its link behind: the file is what the files build, the
// router is on what ran before. OutOfDate says so — the comparison alone
// would call the file current — and the apply that follows is a restart,
// not a hot switch: the router has not read the file.
func TestOutOfDateSeesARestartTheRouterNeverGot(t *testing.T) {
	// Роутер на одном домене, файлы строят два: кандидат собран, но не применён.
	c, paths := hotSetup(t)
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nyoutube.com\n"), 0o644)
	if _, _, err := run(t, paths, Options{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	// replace связал прежний конфиг, поставил кандидат на место — и оборвался
	// до рестарта: с этого мгновения файл равен сборке.
	os.Link(paths.Config, paths.ConfigPrev)
	os.Rename(paths.Candidate, paths.Config)
	if stale, err := OutOfDate(paths); err != nil || !stale {
		t.Fatalf("a replace cut before the restart: stale = %v, err = %v; want stale", stale, err)
	}

	out, errOut, err := run(t, paths, Options{})
	if err != nil || out != "vpn-slice: router up on 10810/10811 (2 entries)\n" || errOut != "" {
		t.Fatalf("out = %q, errOut = %q, err = %v; want the restart transaction", out, errOut, err)
	}
	if c.hot != 0 || c.restart != 2 {
		t.Errorf("API %d, restart %d; want no API call and a restart", c.hot, c.restart)
	}
	if exists(paths.Candidate) || exists(paths.ConfigPrev) {
		t.Error("candidate or previous config left behind")
	}
	if stale, err := OutOfDate(paths); err != nil || stale {
		t.Errorf("after the restart: stale = %v, err = %v; want the router and the files to agree", stale, err)
	}
}

func TestApplyDryRunLeavesLiveConfigAlone(t *testing.T) {
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")

	out, _, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "vpn-slice: config valid (1 entries, target sova-bal), candidate left at "+paths.Candidate) {
		t.Errorf("stdout = %q", out)
	}
	if exists(paths.Config) || !exists(paths.Candidate) || c.restart != 0 {
		t.Error("dry run touched the live config or the router")
	}
}

// hotSetup is a live directory on a router that came up on a pin, with the
// API named the way a sandbox names it: the next rules-only change has
// everything a hot apply needs.
func hotSetup(t *testing.T) (*calls, *appdir.Paths) {
	t.Helper()
	c := stub(t, nil, true)
	t.Setenv("VPN_SLICE_ROUTER_API_PORT", "38003")
	paths := setup(t, "typesafe.ai\n", "sova-nl")
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	return c, paths
}

func TestApplySwitchesTheRulesWithoutARestart(t *testing.T) {
	// Конфиг, отличающийся одними правилами, входит через API роутера:
	// переворот vpn-sense или смена пина не перезапускают роутер.
	c, paths := hotSetup(t)
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nyoutube.com\n"), 0o644)
	const want = "vpn-slice: правила применены без перезапуска (2 entries)\n"

	out, errOut, err := run(t, paths, Options{})
	if err != nil || out != want || errOut != "" {
		t.Fatalf("out = %q, errOut = %q, err = %v; want %q", out, errOut, err, want)
	}
	if c.hot != 1 || c.restart != 1 || len(c.ports) != 1 || c.ports[0] != 38003 {
		t.Errorf("API called %d times on %v, restart %d times; want one call on 38003 and only the first start", c.hot, c.ports, c.restart)
	}
	// The payload is the candidate's routing, rules and balancers both, and
	// nothing of the servers: the API would print it back on a refusal.
	if got := string(c.payloads[0]); !strings.HasPrefix(got, `{"routing":{`) || !strings.Contains(got, `"domain:youtube.com"`) || !strings.Contains(got, `"outboundTag": "sova-nl"`) || !strings.Contains(got, `"balancers": []`) || strings.Contains(got, secretID) {
		t.Errorf("payload = %s", got)
	}
	live := read(t, paths.Config)
	if !strings.Contains(live, `"domain:youtube.com"`) || !strings.Contains(live, `"listen": "127.0.0.1:38003"`) {
		t.Errorf("the live config is not the candidate:\n%s", live)
	}
	if exists(paths.Candidate) || exists(paths.ConfigPrev) {
		t.Error("candidate or previous config left behind")
	}
	if stale, err := OutOfDate(paths); err != nil || stale {
		t.Errorf("after the hot apply: stale = %v, err = %v; want the files and the config to agree", stale, err)
	}

	// The pin moved: still the rules alone.
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-de","history":{}}`), 0o600)
	if out, _, err := run(t, paths, Options{}); err != nil || out != want || c.hot != 2 || c.restart != 1 {
		t.Errorf("a moved pin: out = %q, err = %v, API %d, restart %d; want the hot path again", out, err, c.hot, c.restart)
	}
	if !strings.Contains(string(c.payloads[1]), `"outboundTag": "sova-de"`) {
		t.Errorf("payload = %s", c.payloads[1])
	}
	// The same config once more: nothing to restart for either.
	if out, _, err := run(t, paths, Options{}); err != nil || out != want || c.hot != 3 || c.restart != 1 {
		t.Errorf("the same config: out = %q, err = %v, API %d, restart %d", out, err, c.hot, c.restart)
	}
	// Beyond the rules — the pin gone, the balancer back — the router restarts.
	os.Remove(paths.Pin)
	if out, _, err := run(t, paths, Options{}); err != nil || out != "vpn-slice: router up on 10810/10811 (2 entries)\n" || c.hot != 3 || c.restart != 2 {
		t.Errorf("the balancer: out = %q, err = %v, API %d, restart %d; want a restart and no API call", out, err, c.hot, c.restart)
	}
}

func TestApplyRestartsWhenTheAPITakesNoRules(t *testing.T) {
	// API отказало — роутер остаётся на прежних правилах, и конфиг входит
	// рестартом, как раньше.
	c, paths := hotSetup(t)
	c.hotErr = errors.New("xray api adrules failed: exit status 1: failed to perform AddRule: rpc error: code = Unknown desc = app/router: balancer nope not found")
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nyoutube.com\n"), 0o644)

	out, errOut, err := run(t, paths, Options{})
	if err != nil || out != "vpn-slice: router up on 10810/10811 (2 entries)\n" {
		t.Fatalf("out = %q, err = %v; want the restart transaction", out, err)
	}
	if want := "vpn-slice: правила без перезапуска не применены (" + c.hotErr.Error() + "), роутер будет перезапущен\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if c.hot != 1 || c.restart != 2 || !strings.Contains(read(t, paths.Config), `"domain:youtube.com"`) {
		t.Errorf("API %d, restart %d; want the refusal and then the restart on the candidate", c.hot, c.restart)
	}
}

func TestApplyRestartsARouterThatIsDownOrHasNoAPI(t *testing.T) {
	// Роутер внизу — API зывать нечего; роутер без API — конфиг собран до него.
	c, paths := hotSetup(t)
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nyoutube.com\n"), 0o644)
	routerUp = func() bool { return false }
	if out, _, err := run(t, paths, Options{}); err != nil || !strings.HasPrefix(out, "vpn-slice: router up on") || c.hot != 0 || c.restart != 2 {
		t.Errorf("router down: out = %q, err = %v, API %d, restart %d; want no API call and a restart", out, err, c.hot, c.restart)
	}

	// A live config from before the API existed differs in more than rules.
	c, paths = hotSetup(t)
	var before map[string]any
	json.Unmarshal([]byte(read(t, paths.Config)), &before)
	delete(before, "api")
	old, _ := json.MarshalIndent(before, "", "  ")
	os.WriteFile(paths.Config, old, 0o600)
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nyoutube.com\n"), 0o644)
	if out, _, err := run(t, paths, Options{}); err != nil || !strings.HasPrefix(out, "vpn-slice: router up on") || c.hot != 0 || c.restart != 2 {
		t.Errorf("no API in the live config: out = %q, err = %v, API %d, restart %d; want a restart", out, err, c.hot, c.restart)
	}
	if !strings.Contains(read(t, paths.Config), `"listen": "127.0.0.1:38003"`) {
		t.Error("the restart did not bring the API in")
	}
}

func TestApplyPutsTheOldRulesBackWhenTheFileStays(t *testing.T) {
	// Роутер уже на новых правилах, а config.json на месте не поменялся:
	// прежние правила возвращаются, чтобы файл и роутер не разошлись.
	c, paths := hotSetup(t)
	before := read(t, paths.Config)
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nyoutube.com\n"), 0o644)
	inner := rulesHot
	rulesHot = func(x string, port int, payload []byte) error {
		os.Remove(paths.Candidate) // the API call takes the candidate with it: the rename finds nothing
		return inner(x, port, payload)
	}

	_, errOut, err := run(t, paths, Options{})
	if err == nil || !strings.HasPrefix(err.Error(), "rename ") {
		t.Fatalf("err = %v, want the rename's error", err)
	}
	if want := "vpn-slice: config.json не заменён (" + err.Error() + "), роутер возвращён на прежние правила\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if c.hot != 2 || c.restart != 1 || read(t, paths.Config) != before {
		t.Errorf("API %d times, restart %d; want the new rules, then the old ones back, the file untouched", c.hot, c.restart)
	}
	if first, second := string(c.payloads[0]), string(c.payloads[1]); !strings.Contains(first, "youtube.com") || strings.Contains(second, "youtube.com") {
		t.Errorf("payloads:\n%s\n%s", first, second)
	}
}

func TestApplyKeepsServiceWhenXrayRejects(t *testing.T) {
	c := stub(t, errors.New("xray run -test failed"), true)
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.Config, []byte("live"), 0o600)

	_, errOut, err := run(t, paths, Options{})
	if !errors.Is(err, ErrRejected) {
		t.Fatalf("err = %v, want ErrRejected", err)
	}
	want := "vpn-slice: generated config is invalid, service left untouched\nxray: boom\nline 2\nline 3\nline 4\nFailed to start: infra/conf: failed to build outbound config > common/uuid: invalid UUID: ***\n"
	if errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if strings.Contains(errOut, secretID) {
		t.Error("the credential from xray's diagnosis reached the log")
	}
	if exists(paths.Candidate) || c.restart != 0 || read(t, paths.Config) != "live" {
		t.Error("a rejected config touched the service")
	}
}

func TestApplyTellsATimeoutFromARejection(t *testing.T) {
	stub(t, router.ErrTestTimeout, true)
	paths := setup(t, "typesafe.ai\n", "")

	_, errOut, err := run(t, paths, Options{})
	if !errors.Is(err, ErrRejected) || !errors.Is(err, router.ErrTestTimeout) {
		t.Fatalf("err = %v, want ErrRejected wrapping ErrTestTimeout", err)
	}
	if want := "vpn-slice: generated config is invalid: xray run -test timed out, service left untouched\n"; !strings.HasPrefix(errOut, want) {
		t.Errorf("stderr = %q, want it to start with %q", errOut, want)
	}
}

func TestApplyRestoresPreviousConfigWhenRouterDoesNotComeUp(t *testing.T) {
	// The replace is a transaction: a config the router cannot be restarted
	// on goes back to what ran before, with a second restart, so the router
	// and the live directory keep agreeing.
	c := stub(t, nil, false)
	waits := 0
	xrayWaitUp = func(int) bool { waits++; return waits > 1 } // the new config never comes up, the old one does
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.Config, []byte("live"), 0o600)

	_, errOut, err := run(t, paths, Options{})
	if !errors.Is(err, ErrNotApplied) {
		t.Fatalf("err = %v, want ErrNotApplied", err)
	}
	want := "vpn-slice: config.json заменён, роутер не перезапущен: router did not come up\n" +
		"vpn-slice: config.json заменён, роутер не перезапущен, конфиг возвращён\n"
	if errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if c.restart != 2 {
		t.Errorf("restarts = %d, want 2: the new config, then the old one", c.restart)
	}
	if read(t, paths.Config) != "live" || exists(paths.ConfigPrev) || c.dropped != 0 {
		t.Error("the previous config did not come back, or leftovers stayed")
	}
}

func TestApplyReportsARollbackThatFailedToo(t *testing.T) {
	c := stub(t, nil, false)
	xrayTest = func(_, _ string) (string, error) { c.test++; return "", nil }
	xrayRestart = func(string) (int, error) {
		c.restart++
		if c.restart == 2 {
			return 0, errors.New("launchctl: boom")
		}
		return 0, nil
	}
	xrayWaitUp = func(int) bool { return false }
	t.Cleanup(func() { xrayTest, xrayRestart, xrayWaitUp = router.ValidateConfig, router.Restart, router.WaitUp })
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.Config, []byte("live"), 0o600)

	_, errOut, err := run(t, paths, Options{})
	if !errors.Is(err, ErrNotApplied) || !strings.Contains(err.Error(), "launchctl: boom") {
		t.Fatalf("err = %v, want ErrNotApplied carrying the rollback failure", err)
	}
	if read(t, paths.Config) != "live" {
		t.Error("the previous config did not come back")
	}
	if !strings.Contains(err.Error(), "прежний конфиг возвращён, но роутер не поднялся на нём") || !strings.Contains(errOut, "config.json заменён, роутер не перезапущен: router did not come up") {
		t.Errorf("err = %v, stderr = %q; want both the rollback failure and the first line", err, errOut)
	}
}

func TestApplySaysWhenTheRollbackCannotPutTheConfigBack(t *testing.T) {
	// The backup vanishing between the link and the rollback is rare; the
	// error must then say that the new config stayed, not that it went back.
	c := stub(t, nil, false)
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.Config, []byte("live"), 0o600)
	xrayTest = func(_, _ string) (string, error) { c.test++; return "", nil }
	xrayRestart = func(string) (int, error) { c.restart++; return 0, nil }
	waits := 0
	xrayWaitUp = func(int) bool {
		waits++
		if waits == 1 {
			os.Remove(paths.ConfigPrev) // the backup is gone just before the rollback needs it
			return false
		}
		return true
	}
	t.Cleanup(func() { xrayTest, xrayRestart, xrayWaitUp = router.ValidateConfig, router.Restart, router.WaitUp })

	_, errOut, err := run(t, paths, Options{})
	if !errors.Is(err, ErrNotApplied) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want ErrNotApplied carrying the rollback failure", err)
	}
	if !strings.Contains(err.Error(), "прежний конфиг вернуть не удалось, config.json остался новым") || !strings.Contains(errOut, "vpn-slice: прежний конфиг вернуть не удалось, config.json остался новым") {
		t.Errorf("err = %v, stderr = %q", err, errOut)
	}
	if strings.Contains(err.Error(), "конфиг возвращён") || read(t, paths.Config) == "live" {
		t.Error("the message or the disk claims a rollback that did not happen")
	}
}

func TestApplyRotationFailureIsNotFatal(t *testing.T) {
	// The log rotation is a courtesy: when it cannot happen, the config is
	// still replaced and the router restarted, with a line about the log.
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	t.Cleanup(config.Override("router.log_rotate_bytes = 10"))
	rotated := paths.Log + config.Get().Files.RotatedSuffix
	os.WriteFile(paths.Log, []byte("0123456789!"), 0o644)
	if err := os.Mkdir(rotated, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(rotated, "stuck"), nil, 0o600) // a non-empty directory cannot be renamed over

	_, errOut, err := run(t, paths, Options{})
	if err != nil || !exists(paths.Config) {
		t.Fatalf("err = %v: a failed rotation must not stop the apply", err)
	}
	if !strings.Contains(errOut, "vpn-slice: лог не ротирован: ") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestApplyReportsRouterThatDidNotComeUp(t *testing.T) {
	// First install: there is no previous config to go back to.
	c := stub(t, nil, false)
	paths := setup(t, "typesafe.ai\n", "")

	out, errOut, err := run(t, paths, Options{})
	if !errors.Is(err, ErrNotApplied) || !strings.Contains(err.Error(), "router did not come up") {
		t.Fatalf("err = %v, want ErrNotApplied: router did not come up", err)
	}
	if want := "vpn-slice: config.json заменён, роутер не перезапущен: router did not come up\n"; errOut != want || out != "" {
		t.Errorf("stdout = %q, stderr = %q", out, errOut)
	}
	if c.restart != 1 || !exists(paths.Config) {
		t.Error("the restart did not happen with the new config in place")
	}
}

func TestApplyRoutesToPinnedServer(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "sova-nl")

	if _, _, err := run(t, paths, Options{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	cfg := read(t, paths.Candidate)
	if !strings.Contains(cfg, `"outboundTag": "sova-nl"`) || strings.Contains(cfg, `"observatory"`) {
		t.Errorf("pinned config does not route to sova-nl alone:\n%s", cfg)
	}
}

func TestApplyIgnoresStalePin(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "sova-gone")

	_, errOut, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := "vpn-slice: закреплённый сервер sova-gone исчез из списка, сервер выбирает leastPing\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if cfg := read(t, paths.Candidate); !strings.Contains(cfg, `"balancerTag": "sova-bal"`) {
		t.Error("a stale pin did not fall back to the balancer")
	}
}

func TestApplyIgnoresARenumberedPin(t *testing.T) {
	// sova-nl now names another server than the one vpn-select pinned.
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "sova-nl")
	os.WriteFile(paths.Pin, []byte(`{"tag":"sova-nl","identity":"somebody-else","history":{}}`), 0o600)

	_, errOut, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := "vpn-slice: закреплённый сервер sova-nl исчез из списка, сервер выбирает leastPing\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if cfg := read(t, paths.Candidate); !strings.Contains(cfg, `"balancerTag": "sova-bal"`) {
		t.Error("a renumbered pin did not fall back to the balancer")
	}
}

func TestApplyRoutesPinnedDomainToItsServer(t *testing.T) {
	// domain-pins.json уточняет hosts-правило: netflix.com едет через
	// закреплённый сервер, остальной список — через общий таргет.
	stub(t, nil, true)
	paths := setup(t, "netflix.com\ntypesafe.ai\n", "sova-de")
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"netflix.com":{"tag":"sova-nl","since":"2026-12-22T00:00:00Z"}}}`), 0o644)

	if _, _, err := run(t, paths, Options{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	cfg := read(t, paths.Candidate)
	if !strings.Contains(cfg, `"outboundTag": "sova-nl"`) {
		t.Errorf("конфиг без правила закреплённого домена:\n%s", cfg)
	}
	// "domain:netflix.com" впервые встречается в правиле пина, hosts-правило
	// идёт вторым: порядок в файле и есть порядок правил.
	pinRule := strings.Index(cfg, "domain:netflix.com")
	hostsRule := strings.Index(cfg, "domain:typesafe.ai")
	if pinRule < 0 || hostsRule < 0 || pinRule > hostsRule {
		t.Errorf("правило пина должно идти раньше hosts-правила (pin %d, hosts %d)", pinRule, hostsRule)
	}
}

func TestApplyDropsPinsWithVanishedServers(t *testing.T) {
	// Тег из подписки исчез — закрепление откатывается к общему таргету,
	// как устаревший selected.json.
	stub(t, nil, true)
	paths := setup(t, "netflix.com\n", "")
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"netflix.com":{"tag":"sova-gone"}}}`), 0o644)

	_, errOut, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := "vpn-slice: сервер sova-gone домена netflix.com исчез из списка, домен идёт через общий таргет\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	cfg := read(t, paths.Candidate)
	if strings.Contains(cfg, "sova-gone") {
		t.Errorf("исчезнувший тег попал в конфиг:\n%s", cfg)
	}
}

func TestApplyDropsARenumberedDomainPin(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "netflix.com\n", "")
	os.WriteFile(paths.DomainPins, []byte(`{"domains":{"netflix.com":{"tag":"sova-nl","identity":"somebody-else"}}}`), 0o644)

	_, errOut, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := "vpn-slice: сервер sova-nl домена netflix.com исчез из списка, домен идёт через общий таргет\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if strings.Contains(read(t, paths.Candidate), `"outboundTag": "sova-nl"`) {
		t.Error("a pin onto a renumbered tag reached the config")
	}
}

func TestApplyToleratesBrokenPins(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "netflix.com\n", "")
	os.WriteFile(paths.DomainPins, []byte("{oops"), 0o644)

	_, errOut, err := run(t, paths, Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut, "домены идут через общий таргет") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestApplySkipsBadHostsAndSaysSo(t *testing.T) {
	// One typo must not stop the rebuild every agent depends on; it is
	// skipped with a line on stderr, and the rest of the list applies.
	c := stub(t, nil, true)
	paths := setup(t, "https://bad.entry\ntypesafe.ai\n", "")

	out, errOut, err := run(t, paths, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(errOut, "vpn-slice: bad IP entry: https://bad.entry (") || !strings.HasSuffix(errOut, ") — запись пропущена\n") {
		t.Errorf("stderr = %q, want the rejected entry and its reason", errOut)
	}
	if c.test != 1 || !exists(paths.Config) {
		t.Error("the good entries never reached xray")
	}
	if !strings.Contains(read(t, paths.Config), `"domain:typesafe.ai"`) || strings.Contains(read(t, paths.Config), "bad.entry") {
		t.Error("the config does not carry the good entries alone")
	}
	if !strings.Contains(out, "router up on 10810/10811 (2 entries)") {
		t.Errorf("stdout = %q", out)
	}
}

func TestApplyNeedsServers(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	os.Remove(paths.Servers)

	_, _, err := run(t, paths, Options{})
	if err == nil || !strings.HasPrefix(err.Error(), "cannot read "+paths.Servers) {
		t.Fatalf("err = %v", err)
	}
}

func TestApplyNeedsHosts(t *testing.T) {
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	os.Remove(paths.Hosts)

	_, _, err := run(t, paths, Options{})
	if err == nil || !strings.HasPrefix(err.Error(), "cannot read "+paths.Hosts) {
		t.Fatalf("err = %v", err)
	}
}

func TestApplyEnablesTheCapture(t *testing.T) {
	// Порты из rtc приходят в конфиг устройством с правилом сразу после
	// пробника, а после подъёма роутера — в pf: роутер без правила ничего не
	// получает, правило без роутера заворачивает пакеты в пустоту.
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "sova-nl")
	os.WriteFile(paths.RTC, []byte("3478\nbogus\n8801-8810\n"), 0o644)

	out, errOut, err := run(t, paths, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := "vpn-slice: bad port entry: bogus (not a port) — запись пропущена\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	if want := "vpn-slice: router up on 10810/10811 (1 entries)\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	var built struct {
		Inbounds []struct {
			Tag, Protocol string
		} `json:"inbounds"`
		Routing struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal([]byte(read(t, paths.Config)), &built); err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, i := range built.Inbounds {
		tags = append(tags, i.Tag+":"+i.Protocol)
	}
	if want := []string{"http-in:http", "socks-in:socks", "probe-in:http", "tun-in:tun"}; !reflect.DeepEqual(tags, want) {
		t.Errorf("inbounds = %v, want %v", tags, want)
	}
	if want := map[string]any{"type": "field", "inboundTag": []any{"tun-in"}, "outboundTag": "sova-nl"}; !reflect.DeepEqual(built.Routing.Rules[1], want) {
		t.Errorf("rule 1 = %v, want %v", built.Routing.Rules[1], want)
	}
	rule := rtc.Ports{{First: 3478, Last: 3478}, {First: 8801, Last: 8810}}.Rule()
	if c.pf.load != 1 || c.pf.rule != rule || c.pf.drop != 0 {
		t.Errorf("pf loads = %d, drops = %d, rule %q; want one load of the ports' rule", c.pf.load, c.pf.drop, c.pf.rule)
	}
	if got := read(t, paths.RTCRule); got != rule {
		t.Errorf("stamp = %q, want the loaded rule %q", got, rule)
	}
}

func TestApplyDropsTheCaptureWithThePorts(t *testing.T) {
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); err != nil || c.pf.load != 1 {
		t.Fatalf("first apply: err = %v, loads = %d; want the capture loaded", err, c.pf.load)
	}
	os.Remove(paths.RTC)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	if xrayconfig.HasCapture([]byte(read(t, paths.Config))) || c.pf.drop != 1 {
		t.Errorf("the config still has the device or the anchor kept its rule: drop = %d", c.pf.drop)
	}
	if _, _, err := run(t, paths, Options{}); err != nil || c.pf.drop != 1 {
		t.Errorf("a second apply without the capture: err = %v, drops = %d; want nothing more to drop", err, c.pf.drop)
	}
}

func TestApplyKeepsTheAnchorThroughARollback(t *testing.T) {
	// Роутер вернулся на конфиг с устройством: правило остаётся, перечитывать
	// нечего.
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	waits := 0
	xrayWaitUp = func(int) bool { waits++; return waits > 1 }
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nx.com\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); !errors.Is(err, ErrNotApplied) {
		t.Fatalf("err = %v, want ErrNotApplied", err)
	}
	if c.pf.load != 1 || c.pf.drop != 0 || !c.pf.loaded {
		t.Errorf("loads = %d, drops = %d, loaded = %v; want the anchor untouched", c.pf.load, c.pf.drop, c.pf.loaded)
	}
}

func TestOutOfDateSeesTheDeviceNotThePorts(t *testing.T) {
	// Появление и исчезновение устройства меняют конфиг; одни порты — нет,
	// их SyncCapture доносит до pf без перезапуска.
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	if stale, err := OutOfDate(paths); err != nil || !stale {
		t.Fatalf("the ports appeared: stale = %v, err = %v; want stale", stale, err)
	}
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(paths.RTC, []byte("8088\n"), 0o644)
	if stale, err := OutOfDate(paths); err != nil || stale {
		t.Errorf("ports alone changed: stale = %v, err = %v; want the live config to be the built one", stale, err)
	}
	if c.restart != 2 {
		t.Errorf("restarts = %d, want 2", c.restart)
	}
}

func TestSyncCaptureReloadsOnlyWhatChanged(t *testing.T) {
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	rule := rtc.Ports{{First: 3478, Last: 3478}}.Rule()
	var stderr bytes.Buffer
	SyncCapture(paths, &stderr)
	if c.pf.load != 1 || stderr.Len() != 0 {
		t.Fatalf("nothing changed: loads = %d, stderr = %q; want no reload", c.pf.load, stderr.String())
	}
	c.pf.loaded = false // pf forgot the anchor: a reboot, a flush
	SyncCapture(paths, &stderr)
	if c.pf.load != 2 || c.pf.rule != rule {
		t.Errorf("after a flush: loads = %d, rule %q; want the same rule loaded again", c.pf.load, c.pf.rule)
	}
	c.pf.on = false // pf itself is off
	SyncCapture(paths, &stderr)
	if c.pf.load != 3 {
		t.Errorf("pf off: loads = %d, want the rule loaded and pf turned back on", c.pf.load)
	}
	// Устройства нет — правило не загружается: без устройства оно выбрасывало
	// бы всё, что перехватило. Причина сообщается, отметка не трогается.
	deviceUp = func() bool { return false }
	c.pf.loaded = false
	stderr.Reset()
	SyncCapture(paths, &stderr)
	if c.pf.load != 3 || !strings.Contains(stderr.String(), config.Get().RTC.TunName) {
		t.Errorf("without the device: loads = %d, stderr = %q; want no load and the device named", c.pf.load, stderr.String())
	}
	deviceUp = func() bool { return true }
	// Состояние pf неизвестно (нет прав, нет pfctl): правило загружается, а
	// не считается стоящим.
	c.pf.err = errors.New("pfctl: Permission denied")
	stderr.Reset()
	SyncCapture(paths, &stderr)
	if c.pf.load != 4 || stderr.Len() != 0 {
		t.Errorf("state unknown: loads = %d, stderr = %q; want the rule loaded all the same", c.pf.load, stderr.String())
	}
	c.pf.err = nil
	os.WriteFile(paths.RTC, []byte("3478\n8088\n"), 0o644)
	SyncCapture(paths, &stderr)
	loaded := rtc.Ports{{First: 3478, Last: 3478}, {First: 8088, Last: 8088}}.Rule()
	if c.pf.load != 5 || c.pf.rule != loaded || read(t, paths.RTCRule) != loaded {
		t.Errorf("the ports changed: loads = %d, rule %q; want %q", c.pf.load, c.pf.rule, loaded)
	}
	// Неудача загрузки сообщается и не трогает отметку: следующему такту
	// есть с чем сравнивать.
	captureLoad = func(_, _ string) error { return errors.New("pfctl: boom") }
	os.WriteFile(paths.RTC, []byte("3479\n"), 0o644)
	stderr.Reset()
	SyncCapture(paths, &stderr)
	if want := "vpn-slice: перехват RTC не включён: pfctl: boom\n"; stderr.String() != want || read(t, paths.RTCRule) != loaded {
		t.Errorf("stderr = %q, stamp = %q; want the failure reported and the stamp kept", stderr.String(), read(t, paths.RTCRule))
	}
}

func TestSyncCaptureWithoutTheCaptureIsSilent(t *testing.T) {
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	state := c.pf.state // the apply's own check of the anchor
	var stderr bytes.Buffer
	SyncCapture(paths, &stderr)
	if stderr.Len() != 0 || c.pf.state != state+1 || c.pf.load != 0 || c.pf.drop != 0 {
		t.Errorf("no ports, no device: stderr = %q, pf calls = state %d, load %d, drop %d; want one check and nothing else", stderr.String(), c.pf.state-state, c.pf.load, c.pf.drop)
	}
	os.Remove(paths.Config)
	SyncCapture(paths, &stderr)
	if want := "vpn-slice: перехват RTC не проверен: "; !strings.HasPrefix(stderr.String(), want) {
		t.Errorf("no config to read: stderr = %q, want it to start with %q", stderr.String(), want)
	}
	if err := os.Mkdir(paths.RTC, 0o700); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	SyncCapture(paths, &stderr)
	if !strings.HasPrefix(stderr.String(), "vpn-slice: cannot read ") {
		t.Errorf("an unreadable ports file: stderr = %q", stderr.String())
	}
}

func TestCaptureTurnsTheRuleOnForTheRunningConfig(t *testing.T) {
	// Последний шаг установщика: ничего не применяется, роутер уже работает
	// на живом конфиге с устройством, а правила в якоре нет — новая установка,
	// перезагрузка. --capture ждёт роутер и грузит правило сам; такт vpn-sense
	// до правила ждал бы блокировку за первыми тактами остальных агентов.
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	rule := rtc.Ports{{First: 3478, Last: 3478}}.Rule()
	c.pf.on, c.pf.loaded = false, false // pf forgot both at a reboot
	var stderr bytes.Buffer
	if err := Capture(paths, &stderr); err != nil || stderr.Len() != 0 {
		t.Fatalf("Capture = %v, stderr = %q; want the rule loaded in silence", err, stderr.String())
	}
	if c.pf.load != 2 || !c.pf.on || !c.pf.loaded || c.pf.rule != rule || read(t, paths.RTCRule) != rule {
		t.Errorf("loads = %d, on = %v, loaded = %v; want the rule loaded once more, pf on", c.pf.load, c.pf.on, c.pf.loaded)
	}
	if err := Capture(paths, &stderr); err != nil || c.pf.load != 2 {
		t.Errorf("again, nothing changed: err = %v, loads = %d; want no reload", err, c.pf.load)
	}
}

func TestCaptureReportsWhatKeepsTheRuleOut(t *testing.T) {
	// Роутер не поднят — правила не грузить; устройства нет — то же; pf не
	// принял правило — причина на stderr, а --capture отвечает неудачей, как
	// и когда состояние pf неизвестно.
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	c.pf.loaded = false
	xrayWaitUp = func(int) bool { return false }
	if err := Capture(paths, &stderr); err == nil || err.Error() != "router did not come up" || c.pf.load != 1 {
		t.Fatalf("router down: err = %v, loads = %d; want no load", err, c.pf.load)
	}
	xrayWaitUp = func(int) bool { return true }
	deviceUp = func() bool { return false }
	t.Cleanup(config.Override("[slice]\ndevice_wait = \"10ms\"\n"))
	if err := Capture(paths, &stderr); err == nil || !strings.Contains(err.Error(), config.Get().RTC.TunName) || c.pf.load != 1 {
		t.Fatalf("no device: err = %v, loads = %d; want the device named and no load", err, c.pf.load)
	}
	deviceUp = func() bool { return true }
	captureLoad = func(_, _ string) error { return errors.New("pfctl: boom") }
	want := "перехват RTC не включён: правило pf не загружено"
	if err := Capture(paths, &stderr); err == nil || err.Error() != want {
		t.Fatalf("a refused load: err = %v, want %q", err, want)
	}
	if reason := "vpn-slice: перехват RTC не включён: pfctl: boom\n"; stderr.String() != reason {
		t.Errorf("stderr = %q, want the reason there: %q", stderr.String(), reason)
	}
	c.pf.err = errors.New("pfctl: Permission denied")
	if err := Capture(paths, &stderr); err == nil || !strings.Contains(err.Error(), "перехват RTC не проверен: pfctl: Permission denied") {
		t.Errorf("pf unknown: err = %v, want it said", err)
	}
	os.Remove(paths.Config)
	if err := Capture(paths, &stderr); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no config to read: err = %v, want the file's error", err)
	}
}

func TestCaptureWithoutTheCaptureWaitsForNothing(t *testing.T) {
	// Конфига с устройством нет: роутера не ждут, правило лишь снимается.
	// Песочница pf не трогает и неудачей не отвечает.
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	c.pf.loaded = true // a rule left from before the ports went away
	xrayWaitUp = func(int) bool {
		t.Error("a config without the device waits for no router")
		return false
	}
	var stderr bytes.Buffer
	if err := Capture(paths, &stderr); err != nil || stderr.Len() != 0 || c.pf.drop != 1 || c.pf.load != 0 {
		t.Fatalf("Capture = %v, stderr = %q, drops = %d, loads = %d; want the stale rule dropped in silence", err, stderr.String(), c.pf.drop, c.pf.load)
	}
	sandboxed = func() bool { return true }
	xrayWaitUp = func(int) bool { return true }
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	calls := c.pf.state + c.pf.load + c.pf.drop
	stderr.Reset()
	if err := Capture(paths, &stderr); err != nil || !strings.Contains(stderr.String(), "в песочнице не включается") {
		t.Errorf("a sandbox: err = %v, stderr = %q; want why the capture is off there", err, stderr.String())
	}
	if after := c.pf.state + c.pf.load + c.pf.drop; after != calls {
		t.Errorf("a sandbox made %d pf calls", after-calls)
	}
}

func TestApplyRestoresTheAnchorThroughARollback(t *testing.T) {
	// pf забыл anchor (перезагрузка), а новый конфиг роутер не принял: на
	// возвращённом конфиге с устройством правило возвращается сразу, а не
	// следующим тактом.
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	c.pf.loaded = false
	waits := 0
	xrayWaitUp = func(int) bool { waits++; return waits > 1 }
	os.WriteFile(paths.Hosts, []byte("typesafe.ai\nx.com\n"), 0o644)
	if _, _, err := run(t, paths, Options{}); !errors.Is(err, ErrNotApplied) {
		t.Fatalf("err = %v, want ErrNotApplied", err)
	}
	if c.pf.load != 2 || !c.pf.loaded || c.pf.drop != 0 {
		t.Errorf("loads = %d, drops = %d, loaded = %v; want the anchor loaded again on the rolled-back config", c.pf.load, c.pf.drop, c.pf.loaded)
	}
}

func TestApplyRollsBackWhenTheDeviceIsMissing(t *testing.T) {
	// Порты открылись, устройства нет: на таком конфиге роутер не поднят —
	// конфиг возвращается, правило не загружается.
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	deviceUp = func() bool { return false }
	t.Cleanup(config.Override("[slice]\ndevice_wait = \"10ms\"\n"))
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	_, _, err := run(t, paths, Options{})
	if !errors.Is(err, ErrNotApplied) || !strings.Contains(err.Error(), config.Get().RTC.TunName) {
		t.Fatalf("err = %v, want ErrNotApplied naming the device", err)
	}
	if xrayconfig.HasCapture([]byte(read(t, paths.Config))) || c.pf.load != 0 {
		t.Errorf("the device stayed in the live config or the rule was loaded: loads = %d", c.pf.load)
	}
}

func TestApplyRefusesTheCaptureWithoutRoot(t *testing.T) {
	// Устройство создаёт только root: без него xray не стартует, и такт
	// кончился бы откатом без причины. Отказ до любого живого файла.
	c := stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	before := read(t, paths.Config)
	restarts := c.restart
	euid = func() int { return 501 }
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	_, errOut, err := run(t, paths, Options{})
	if err == nil || !strings.Contains(err.Error(), "требует root") || c.restart != restarts {
		t.Fatalf("err = %v, restarts = %d; want the refusal and no restart", err, c.restart-restarts)
	}
	if read(t, paths.Config) != before || c.pf.load != 0 {
		t.Error("a refused candidate touched the live files")
	}
	if want := "vpn-slice: перехват RTC требует root: роутер не поднимется с устройством, конфиг не тронут\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
}

func TestASandboxNeverTouchesPF(t *testing.T) {
	// Anchor у песочницы тот же, что у живой установки: она не трогает pf —
	// ни загрузкой, ни сбросом правила живого роутера.
	c := stub(t, nil, true)
	sandboxed = func() bool { return true }
	paths := setup(t, "typesafe.ai\n", "")
	os.WriteFile(paths.RTC, []byte("3478\n"), 0o644)
	_, errOut, err := run(t, paths, Options{})
	if err != nil || !xrayconfig.HasCapture([]byte(read(t, paths.Config))) {
		t.Fatalf("err = %v: a root sandbox builds the device into the config", err)
	}
	if !strings.Contains(errOut, "в песочнице не включается") {
		t.Errorf("stderr = %q, want the sandbox to say why the capture is off", errOut)
	}
	var stderr bytes.Buffer
	SyncCapture(paths, &stderr)
	os.Remove(paths.RTC)
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	SyncCapture(paths, &stderr)
	if stderr.Len() != 0 {
		t.Errorf("without the device a sandbox is silent: %q", stderr.String())
	}
	if c.pf.state+c.pf.load+c.pf.drop != 0 {
		t.Errorf("pf calls from a sandbox: state %d, load %d, drop %d", c.pf.state, c.pf.load, c.pf.drop)
	}
}

func TestOutOfDateSurvivesAnUnreadableRTC(t *testing.T) {
	// Нечитаемый rtc не останавливает такт: сравнение идёт без перехвата, а
	// Apply сообщит ошибку, когда возьмётся применять.
	stub(t, nil, true)
	paths := setup(t, "typesafe.ai\n", "")
	if _, _, err := run(t, paths, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(paths.RTC, 0o700); err != nil {
		t.Fatal(err)
	}
	if stale, err := OutOfDate(paths); err != nil || stale {
		t.Errorf("stale = %v, err = %v; want the comparison to go on without the capture", stale, err)
	}
}

func TestRebuildWaitsForTheLock(t *testing.T) {
	// Инвариант 7: Rebuild берёт лок живого каталога и ждёт, пока он занят.
	home := t.TempDir()
	t.Setenv("VPN_SLICE_HOME", home)
	stub(t, nil, true)
	paths, err := appdir.New()
	if err != nil {
		t.Fatal(err)
	}
	// The wait is announced on stderr, so it does not look like a hang.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = stderr; w.Close() })

	release, err := paths.Lock()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Rebuild(Options{DryRun: true}, &bytes.Buffer{}, &bytes.Buffer{}) }()
	select {
	case err := <-done:
		release()
		t.Fatalf("Rebuild did not wait for the lock: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Rebuild never got the lock")
	}
	os.Stderr = stderr // restored before the write end closes: the drain below must return
	w.Close()
	notice, _ := io.ReadAll(r)
	if string(notice) != "жду блокировку live-каталога: другая команда vpn-slice ещё работает\n" {
		t.Errorf("stderr during the wait = %q", notice)
	}
}

func TestTail(t *testing.T) {
	if got := tail("", 5); got != nil {
		t.Errorf("tail(\"\") = %q, want nil", got)
	}
	if got := tail("a\nb\nc\nd\ne\nf\n", 2); len(got) != 2 || got[0] != "e" || got[1] != "f" {
		t.Errorf("tail = %q, want [e f]", got)
	}
}
