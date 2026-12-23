package e2e

import (
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"vpn-agent/internal/config"
	"vpn-agent/internal/sense"
)

// pinnedTo is a sandbox where vpn-sense finds the machine: the servers
// listed, the hosts list, and the router up on the first of them.
func pinnedTo(t *testing.T, s *sandbox, servers ...*server) int {
	t.Helper()
	s.writeList(servers...)
	s.writeHosts("listed.example.com")
	s.pin(servers[0].tag)
	routerUp(s, s.apply(), 1)
	return s.routerPID()
}

// tick is one run of vpn-sense.
func (s *sandbox) tick(args ...string) result {
	return s.ok(s.run("vpn-sense", args...))
}

// hostOf is the host a watch URL flips.
func hostOf(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}

// flipped runs the ticks a watch URL needs to flip into the hosts list.
func flipped(t *testing.T, s *sandbox, rawURL string) {
	t.Helper()
	writeFile(t, s.live.Watch, rawURL+"\n")
	for range config.Get().Sense.RestrictedTicks - 1 {
		s.tick()
	}
	want(t, "vpn-sense stdout", s.tick().stdout, "vpn-sense: в hosts добавлено: "+hostOf(t, rawURL))
}

// state is sense-state.json as the tick left it.
func (s *sandbox) state(t *testing.T) *sense.State {
	t.Helper()
	st, err := sense.Load(s.live.Sense)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// D1. The router's own journal names the candidates: a host asked for three
// times through the ordinary inbound and answered nowhere directly is one; one
// asked for a single time is noise.
func TestSenseTakesItsCandidatesFromTheRouterJournal(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	pinnedTo(t, s, a)
	for range 3 {
		get(s.http, "https://asked.example.com/") // the name resolves nowhere: the router closes the tunnel
	}
	get(s.http, "https://once.example.com/")
	want(t, "slice.log", s.journal(), "accepted //asked.example.com:443 [http-in -> direct]")
	before := readBytes(t, s.live.Hosts)

	r := s.tick("--dry-run")
	want(t, "vpn-sense stdout", r.stdout,
		"vpn-sense: кандидатов: 1 (0 из watch, 1 из журнала)",
		"vpn-sense: asked.example.com: ни один из 1 серверов не ответил",
		"vpn-sense: asked.example.com: через VPN ответа нет (", ", вывода нет")
	wantNot(t, "vpn-sense stdout", r.stdout, "once.example.com", "записал бы")
	if got := readBytes(t, s.live.Hosts); string(got) != string(before) || exists(s.live.DomainPins) || exists(s.live.Sense) {
		t.Error("the rehearsal wrote a live file")
	}
}

// D2. A watch URL flips after three restricted ticks: directly it does not
// answer, through the router it does. The flip carries its pin — the domain
// to the server that answered, with the URL it was measured with — and the
// router runs the new hosts section.
func TestSenseFlipsAWatchURLAfterThreeRestrictedTicks(t *testing.T) {
	const watched = "http://blocked.example.com/artifact"
	needNXDOMAIN(t, hostOf(t, watched))
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	pinnedTo(t, s, a)
	writeFile(t, s.live.Watch, watched+"\n")
	before := readBytes(t, s.live.Hosts)

	r := s.tick()
	want(t, "vpn-sense stdout", r.stdout,
		"vpn-sense: кандидатов: 1 (1 из watch, 0 из журнала)",
		"vpn-sense: blocked.example.com: напрямую не отвечает (", "через VPN 200 — ограничен, тик 1/3")
	if e := s.state(t).Domains["blocked.example.com"]; e == nil || e.Ticks != 1 || e.Flipped {
		t.Errorf("state after the first tick = %+v", e)
	}
	r = s.tick()
	want(t, "vpn-sense stdout", r.stdout, "ограничен, тик 2/3")
	if got := readBytes(t, s.live.Hosts); string(got) != string(before) || exists(s.live.DomainPins) {
		t.Fatal("two restricted ticks already changed the live files")
	}

	pid := s.routerPID()
	r = s.tick()
	want(t, "vpn-sense stdout", r.stdout, "ограничен, тик 3/3", "vpn-sense: в hosts добавлено: blocked.example.com")
	want(t, "hosts", readFile(t, s.live.Hosts), "# --- auto: vpn-sense ---", "blocked.example.com # с ")
	if e := s.state(t).Domains["blocked.example.com"]; e == nil || !e.Flipped || e.Ticks != 0 {
		t.Errorf("state after the flip = %+v", e)
	}
	if e := s.domainPins().Domains["blocked.example.com"]; e == nil || e.Tag != a.tag || e.URL != watched {
		t.Errorf("domain-pins.json carries %+v, want %s on %s", e, watched, a.tag)
	}
	// The flip changes the rules alone: the same router, the new rule at once.
	want(t, "vpn-sense stdout", r.stdout, "vpn-slice: правила применены без перезапуска (2 entries)")
	if s.routerPID() != pid {
		t.Error("the router was restarted for the flip")
	}
	cameFrom(s, watched, "A")
}

// D2b. A rehearsal reports the flip and the pin it would write, and writes
// nothing: the ticks stay in its report.
func TestSenseDryRunReportsTheFlipAndWritesNothing(t *testing.T) {
	const watched = "http://blocked.example.com/artifact"
	needNXDOMAIN(t, hostOf(t, watched))
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	pinnedTo(t, s, a)
	writeFile(t, s.live.Watch, watched+"\n")
	before := readBytes(t, s.live.Hosts)
	s.tick()
	s.tick()
	pid := s.routerPID()

	r := s.tick("--dry-run")
	want(t, "vpn-sense stdout", r.stdout,
		"vpn-sense: --dry-run: записал бы blocked.example.com в hosts",
		"vpn-sense: --dry-run: закрепил бы blocked.example.com за "+a.tag)
	if got := readBytes(t, s.live.Hosts); string(got) != string(before) || exists(s.live.DomainPins) || s.routerPID() != pid {
		t.Error("the rehearsal changed a live file or the router")
	}
	if e := s.state(t).Domains["blocked.example.com"]; e == nil || e.Ticks != 2 || e.Flipped {
		t.Errorf("the rehearsal saved its tick: %+v", e)
	}
}

// D3. The pinned server's exit is refused the site, another server's is not:
// a sweep of the servers finds the one that answers, and the domain flips at
// once, pinned to it.
func TestSenseSweepsTheServersWhenTheTargetCannotServe(t *testing.T) {
	const watched = "http://blocked.example.com/forbidden"
	needNXDOMAIN(t, hostOf(t, watched))
	s := newSandbox(t)
	a, _, origA := aStandIn(t, s, "A", flagAD)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	origA.refusePath("/forbidden", 403)
	pinnedTo(t, s, a, b)
	writeFile(t, s.live.Watch, watched+"\n")

	r := s.tick()
	want(t, "vpn-sense stdout", r.stdout,
		"vpn-sense: blocked.example.com: перебор: 1 из 2 серверов отвечают, лучший "+b.tag,
		"vpn-sense: blocked.example.com: сервер "+b.tag+" отвечает — переворачиваю и закрепляю",
		"vpn-sense: в hosts добавлено: blocked.example.com")
	if e := s.domainPins().Domains["blocked.example.com"]; e == nil || e.Tag != b.tag {
		t.Errorf("domain-pins.json carries %+v, want %s", e, b.tag)
	}
	cameFrom(s, watched, "B")
}

// D4. A "-domain" line in watch takes the domain off the VPN for good: out
// of the hosts section and out of the pins, in one tick.
func TestSenseTakesADomainOffTheVpnWhenWatchExcludesIt(t *testing.T) {
	const watched = "http://blocked.example.com/artifact"
	needNXDOMAIN(t, hostOf(t, watched))
	s := newSandbox(t)
	a, exitA, _ := aStandIn(t, s, "A", flagAD)
	pinnedTo(t, s, a)
	flipped(t, s, watched)
	asked := len(exitA.snapshot())

	writeFile(t, s.live.Watch, "-blocked.example.com\n")
	r := s.tick()
	want(t, "vpn-sense stdout", r.stdout,
		"vpn-sense: blocked.example.com: исключён в watch, возвращаю на прямой доступ",
		"vpn-sense: blocked.example.com: исключён в watch, закрепление удалено")
	wantNot(t, "hosts", readFile(t, s.live.Hosts), "blocked.example.com # с ")
	if e := s.domainPins().Domains["blocked.example.com"]; e != nil {
		t.Errorf("the pin survived the exclusion: %+v", e)
	}
	if e := s.state(t).Domains["blocked.example.com"]; e == nil || e.Flipped {
		t.Errorf("state still carries the domain as flipped: %+v", e)
	}
	get(s.http, watched) // direct now: the name resolves nowhere
	if len(exitA.snapshot()) != asked {
		t.Error("the domain still travels through the VPN")
	}
}

// D5. The target's exit refuses the site and there is no other server: no
// evidence, no flip.
func TestSenseLeavesADomainAloneWhenEveryExitRefusesIt(t *testing.T) {
	needNXDOMAIN(t, "blocked.example.com")
	s := newSandbox(t)
	a, _, origA := aStandIn(t, s, "A", flagAD)
	origA.refusePath("/", 403)
	pinnedTo(t, s, a)
	writeFile(t, s.live.Watch, "http://blocked.example.com/\n")
	before := readBytes(t, s.live.Hosts)

	r := s.tick()
	want(t, "vpn-sense stdout", r.stdout,
		"vpn-sense: blocked.example.com: через VPN ответа нет (status 403), вывода нет",
		"vpn-sense: blocked.example.com: ни один из 1 серверов не ответил")
	wantNot(t, "vpn-sense stdout", r.stdout, "в hosts добавлено")
	if got := readBytes(t, s.live.Hosts); string(got) != string(before) || exists(s.live.DomainPins) {
		t.Error("a refused site changed the live files")
	}
}

// D6. The flip is written and the router does not come up on it: hosts go
// back from the snapshot, the pin with them, the tick's ticks stay unsaved —
// and the router answers on the old config again.
func TestSensePutsHostsBackWhenTheRouterDoesNotComeUp(t *testing.T) {
	const watched = "http://blocked.example.com/artifact"
	needNXDOMAIN(t, hostOf(t, watched))
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	pinnedTo(t, s, a)
	writeFile(t, s.live.Watch, watched+"\n")
	s.tick()
	s.tick() // the third would flip
	before, stateBefore := readBytes(t, s.live.Hosts), readBytes(t, s.live.Sense)
	pid := s.routerPID()
	s.fault("api-refused") // the flip takes the restart, and the router dies on it
	s.fault("router-dies-once")

	r := s.run("vpn-sense")
	if r.code != 1 {
		t.Fatalf("vpn-sense exited %d, want 1:\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	want(t, "vpn-sense stderr", r.stderr, "vpn-sense: роутер не поднялся на новом конфиге, hosts откачен: ")
	if got := readBytes(t, s.live.Hosts); string(got) != string(before) {
		t.Error("hosts was not put back")
	}
	if got := readBytes(t, s.live.Sense); string(got) != string(stateBefore) {
		t.Error("the ticks of the failed flip were saved")
	}
	if exists(s.live.Hosts+".bak") || exists(s.live.DomainPins) {
		t.Error("a file of the flip was left behind")
	}
	if s.routerPID() == pid {
		t.Error("the router was not restarted on the old config")
	}
	cameFrom(s, "http://listed.example.com/", "A")
}

// D7. A line added by hand below the marker is the user's: the next flip
// moves it above the marker instead of erasing it with the section.
func TestSenseMovesAHandWrittenLineBelowTheMarkerUp(t *testing.T) {
	needNXDOMAIN(t, "blocked.example.com", "second.example.com")
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	pinnedTo(t, s, a)
	flipped(t, s, "http://blocked.example.com/artifact")

	// A second domain, two restricted ticks in.
	writeFile(t, s.live.Watch, "http://second.example.com/artifact\n")
	s.tick()
	s.tick()
	hosts := append(readBytes(t, s.live.Hosts), "manual.example.com\n"...) // appended the way an editor does
	if err := os.WriteFile(s.live.Hosts, hosts, 0o600); err != nil {
		t.Fatal(err)
	}

	r := s.tick()
	want(t, "vpn-sense stdout", r.stdout,
		"vpn-sense: записи ниже маркера, написанные вручную, перенесены в ручную часть: manual.example.com",
		"vpn-sense: в hosts добавлено: second.example.com")
	l := lines(readFile(t, s.live.Hosts))
	marker, manual := index(l, "# --- auto: vpn-sense ---"), index(l, "manual.example.com")
	if marker < 0 || manual < 0 || manual > marker || count(l, "manual.example.com") != 1 {
		t.Errorf("hosts = %q: the hand-written line must sit once, above the marker", l)
	}
	want(t, "hosts", readFile(t, s.live.Hosts), "blocked.example.com # с ", "second.example.com # с ")
	cameFrom(s, "http://manual.example.com/", "A")
}

func index(lines []string, line string) int {
	for i, l := range lines {
		if l == line {
			return i
		}
	}
	return -1
}

func count(lines []string, line string) int {
	n := 0
	for _, l := range lines {
		if l == line {
			n++
		}
	}
	return n
}

// D8. Without the router there is no control group: the tick is skipped,
// changed nothing, and the command exits 0.
func TestSenseSkipsTheTickWithoutARouter(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	s.writeList(a)
	s.writeHosts("listed.example.com")
	writeFile(t, s.live.Watch, "http://blocked.example.com/\n")
	for _, args := range [][]string{{"--dry-run"}, {}} {
		r := s.ok(s.run("vpn-sense", args...))
		want(t, "vpn-sense stdout", r.stdout, "vpn-sense: роутер не запущен, такт пропущен")
		if r.stderr != "" || exists(s.live.Sense) || exists(s.live.Config) {
			t.Errorf("vpn-sense %v wrote or complained without a router: %q", args, r.stderr)
		}
	}
}

// D9. SIGTERM while a server sweep waits on a server that never answers: the
// tick stops at once, and the sweep takes its private xray and its config
// with the credentials in TMPDIR with it. The lock of the live directory is
// free for the next command.
func TestASIGTERMDuringASweepLeavesNothingBehind(t *testing.T) {
	needNXDOMAIN(t, "stuck.example.com")
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	hole := s.startHole(flagBE)
	pinnedTo(t, s, a, hole)
	writeFile(t, s.live.Watch, "stuck.example.com\n")

	st := s.start("vpn-sense")
	// The sweep is under way once its private xray listens: one inbound per
	// server, from the sweep's first port up.
	base := config.Get().Shop.BasePort
	if !listenWithin(base, 20*time.Second) || !listenWithin(base+1, 5*time.Second) {
		st.cmd.Process.Kill()
		r := s.wait(st)
		t.Fatalf("the sweep never started:\n%s\n%s", r.stdout, r.stderr)
	}
	time.Sleep(500 * time.Millisecond) // past xray's settle: the servers are being asked
	started := time.Now()
	if err := st.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	r := s.wait(st)
	took := time.Since(started)
	t.Logf("SIGTERM during the sweep: exit %d after %v", r.code, took)
	if r.timedOut || took > 8*time.Second {
		t.Errorf("vpn-sense took %v to stop", took)
	}
	want(t, "vpn-sense stderr", r.stderr, "vpn-sense: перебор stuck.example.com не удался: ")

	if entries, _ := os.ReadDir(s.tmp); len(entries) != 0 {
		t.Errorf("%s still holds %v", s.tmp, entries)
	}
	for _, cmdline := range processes(t) {
		if strings.Contains(cmdline, "vpn-shop") {
			t.Errorf("the sweep's xray is still running: %q", cmdline)
		}
	}
	f, err := os.OpenFile(s.live.LockFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Errorf("the lock of the live directory is still held: %v", err)
	}
}

// processes lists the command lines of every process around: the container's.
func processes(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue // gone meanwhile
		}
		out = append(out, strings.ReplaceAll(string(data), "\x00", " "))
	}
	return out
}

// D10. A pin on disk that the router never ran — its tick died between the
// save and the Apply — is applied before anything is measured through the
// router.
func TestSenseAppliesTheConfigTheFilesOutgrew(t *testing.T) {
	s := newSandbox(t)
	a, _, _ := aStandIn(t, s, "A", flagAD)
	b, _, _ := aStandIn(t, s, "B", flagBE)
	s.writeList(a, b)
	s.writeHosts("listed.example.com")
	routerUp(s, s.apply(), 1) // the balancer: no pin yet
	pid := s.routerPID()
	s.pin(a.tag) // saved by a tick that died before its Apply

	r := s.tick("--dry-run")
	want(t, "vpn-sense stdout", r.stdout, "vpn-sense: --dry-run: config.json не соответствует hosts и закреплениям, применил бы его")
	if s.routerPID() != pid {
		t.Error("the rehearsal restarted the router")
	}

	r = s.tick()
	want(t, "vpn-sense stdout", r.stdout,
		"vpn-sense: config.json не соответствует hosts и закреплениям, применяю",
		s.upOn(1),
		"vpn-sense: кандидатов нет")
	cfg := s.liveConfig()
	if s.routerPID() == pid || cfg.hasBalancer() {
		t.Error("the router was not switched to the pin on disk")
	}
}
