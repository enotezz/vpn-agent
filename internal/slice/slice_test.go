package slice

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/router"
)

// secretID is the credential of the fixture list: it must never reach a log.
const secretID = "6ba7b810-9dad-11d1-80b4-00c04fd430ca"

type calls struct {
	test, restart, dropped int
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
	dropRotated = func(string) { c.dropped++ }
	t.Cleanup(func() {
		xrayTest, xrayRestart, xrayWaitUp, dropRotated = router.ValidateConfig, router.Restart, router.WaitUp, router.DropRotated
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
	os.WriteFile(paths.Log+".1", []byte("old"), 0o644)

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
	c := &calls{}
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
	c := &calls{}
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
	saved := router.RotateThreshold
	t.Cleanup(func() { router.RotateThreshold = saved })
	router.RotateThreshold = 10
	os.WriteFile(paths.Log, []byte("0123456789!"), 0o644)
	if err := os.Mkdir(paths.Log+".1", 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(paths.Log+".1", "stuck"), nil, 0o600) // a non-empty directory cannot be renamed over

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
