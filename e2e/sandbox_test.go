package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/subscription"
)

// The launchctl of a sandbox. It never reaches launchd. A kickstart of the
// router does what launchd would — stops the xray that runs, starts one on
// the config of the sandbox's live directory — and prints "pid: label", the
// shape router.Restart reads; the other agents are logged and nothing more.
// The state directory holds the pidfile, the log of the calls and the fault
// markers the tests set.
const launchctlStub = `#!/bin/sh
state='%s'
live='%s'
front='%s'
if [ "$1" = kickstart ] && [ "${3##*/}" = com.enotezz.vpn-slice-front ]; then
	# The front runs for as long as the sandbox does: started once with the
	# sandbox, not by a scenario — so not in the call log either.
	[ -f "$state/front.pid" ] && exit 0
	pid=$("$state/supervise" "$state/front.pid" "$live/front.log" "$E2E_OWNER" "$front")
	echo "$pid: $3"
	exit 0
fi
echo "$*" >> "$state/launchctl.log"
case "$1" in
kickstart)
	label=${3##*/}
	if [ "$label" != com.enotezz.vpn-slice ]; then
		exit 0
	fi
	if [ -f "$state/kickstart-refused" ]; then
		exit 1
	fi
	if [ -f "$state/router.pid" ]; then
		old=$(/bin/cat "$state/router.pid")
		/bin/kill "$old" 2>/dev/null
		while /bin/kill -0 "$old" 2>/dev/null; do /bin/sleep 0.05; done
		/bin/rm -f "$state/router.pid"
	fi
	if [ -f "$state/router-dies-once" ]; then
		# An xray that died on the new config: gone before its ports opened.
		/bin/rm -f "$state/router-dies-once"
		/bin/sleep 1.2 >/dev/null 2>&1 &
		echo "$!: $label"
		exit 0
	fi
	pid=$("$state/supervise" "$state/router.pid" "$live/slice.log" "$E2E_OWNER" "$(/bin/cat "$live/xray-path")" run -c "$live/config.json")
	echo "$pid: $label"
	;;
print)
	[ -f "$HOME/Library/LaunchAgents/${2##*/}.plist" ]
	;;
bootstrap)
	;;
*)
	exit 1
	;;
esac
`

// supervise <pidfile> <logfile> <owner pid> <command> [args...]: run command
// with its output on logfile, print its pid, and stop it once its owner —
// the test process — is gone. A run cut short (Ctrl-C, a killed test binary)
// leaves no xray behind.
const superviseStub = `#!/bin/sh
pidfile=$1
log=$2
owner=$3
shift 3
"$@" >> "$log" 2>&1 &
pid=$!
echo "$pid" > "$pidfile"
echo "$pid"
(
	while /bin/kill -0 "$owner" 2>/dev/null && /bin/kill -0 "$pid" 2>/dev/null; do
		/bin/sleep 1
	done
	/bin/kill "$pid" 2>/dev/null
	[ "$(/bin/cat "$pidfile" 2>/dev/null)" = "$pid" ] && /bin/rm -f "$pidfile"
) >/dev/null 2>&1 &
exit 0
`

// sandbox is one throwaway installation of the commands: a live directory of
// its own under VPN_SLICE_HOME, a HOME of its own (only Library/LaunchAgents
// is read there), a TMPDIR of its own (the server sweep writes there) and a
// PATH of its own — the stub launchctl and nothing else. The front and the
// router listen on free ports, never on the live ones: every request a test
// makes goes through the front, the way the machine's do.
type sandbox struct {
	t           *testing.T
	root        string
	live        *appdir.Paths
	tmp         string
	stub        string
	env         []string
	trans       strings.Builder // everything every command printed
	jev         *fakeJev
	secret      []string // what must never reach an output or a log
	supervised  []string // the processes started for it, by pidfile name
	http        int      // the front's client inbounds
	socks       int
	router      int // xray's own, behind the front
	routerSocks int
	probe       int // probe-in: everything through it rides the VPN target
	api         int // the router's xray API: a rules-only change goes in through it
}

func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	if binDir == "" {
		t.Skip("the end-to-end tests run in a container, with VPN_AGENT_E2E=1: e2e/run.sh")
	}
	root, err := os.MkdirTemp("", "vpn-agent-e2e.")
	if err != nil {
		t.Fatal(err)
	}
	s := &sandbox{t: t, root: root, live: appdir.At(filepath.Join(root, "live")),
		tmp: filepath.Join(root, "tmp"), stub: filepath.Join(root, "stub")}
	t.Cleanup(s.close)
	home := filepath.Join(root, "user")
	for _, dir := range []string{s.live.Dir, s.tmp, s.stub, filepath.Join(root, "bin"), filepath.Join(home, "Library", "LaunchAgents")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s.http, s.socks, s.probe = freePort(t), freePort(t), freePort(t)
	s.router, s.routerSocks = freePort(t), freePort(t)
	s.api = freePort(t)
	writeExecutable(t, filepath.Join(root, "bin", "launchctl"),
		fmt.Sprintf(launchctlStub, s.stub, s.live.Dir, filepath.Join(binDir, "vpn-front")))
	writeExecutable(t, filepath.Join(s.stub, "supervise"), superviseStub)
	s.env = []string{
		"PATH=" + filepath.Join(root, "bin"),
		"HOME=" + home,
		"TMPDIR=" + s.tmp,
		"VPN_SLICE_HOME=" + s.live.Dir,
		"VPN_SLICE_HTTP_PORT=" + strconv.Itoa(s.http),
		"VPN_SLICE_SOCKS_PORT=" + strconv.Itoa(s.socks),
		"VPN_SLICE_ROUTER_HTTP_PORT=" + strconv.Itoa(s.router),
		"VPN_SLICE_ROUTER_SOCKS_PORT=" + strconv.Itoa(s.routerSocks),
		"VPN_SLICE_PROBE_PORT=" + strconv.Itoa(s.probe),
		"VPN_SLICE_ROUTER_API_PORT=" + strconv.Itoa(s.api),
		"E2E_OWNER=" + strconv.Itoa(os.Getpid()),
	}
	writeFile(t, s.live.Xray, xray+"\n")
	// The observatory URL of the sandbox: https to an unreachable host, so a
	// probe through a stand-in server fails the way it fails on the machine
	// (https through a tunnel to a plain origin never answers). The value is
	// a placeholder — the real link never lands in git.
	writeFile(t, s.live.Observatory, "https://observatory.example.com/generate_204\n")
	s.installAgent(label("router")) // installed on the user's machine: a refused kickstart reads as a loaded agent
	s.installAgent(label("front"))
	s.startFront()
	return s
}

// startFront runs the front of the sandbox the way the stub launchctl would
// on a kickstart of its agent, and waits for its client ports.
func (s *sandbox) startFront() {
	s.t.Helper()
	cmd := exec.Command(filepath.Join(s.root, "bin", "launchctl"), "kickstart", "-kp",
		fmt.Sprintf("gui/%d/%s", os.Geteuid(), label("front")))
	cmd.Env, cmd.Dir = s.env, s.root
	if out, err := cmd.CombinedOutput(); err != nil {
		s.t.Fatalf("the front did not start: %v\n%s", err, out)
	}
	for _, port := range []int{s.http, s.socks} {
		if !listenWithin(port, 10*time.Second) {
			s.t.Fatalf("the front did not come up:\n%s", readBytes(s.t, filepath.Join(s.live.Dir, "front.log")))
		}
	}
}

func writeExecutable(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
}

// result is one finished command.
type result struct {
	name           string
	code           int
	stdout, stderr string
	timedOut       bool
}

// started is a command in flight: its output is read while it runs.
type started struct {
	cmd            *exec.Cmd
	ctx            context.Context
	cancel         context.CancelFunc
	name           string
	stdout, stderr *liveBuffer
}

// liveBuffer is an output buffer that may be read while it is written.
type liveBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *liveBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *liveBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// within polls for text in the output until it shows up.
func (l *liveBuffer) within(text string, within time.Duration) bool {
	for deadline := time.Now().Add(within); time.Now().Before(deadline); {
		if strings.Contains(l.String(), text) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return strings.Contains(l.String(), text)
}

// start launches a command of the sandbox and returns without waiting.
func (s *sandbox) start(name string, args ...string) *started {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	cmd := exec.CommandContext(ctx, filepath.Join(binDir, name), args...)
	cmd.Env, cmd.Dir = s.env, s.root
	cmd.WaitDelay = 3 * time.Second
	out, errb := &liveBuffer{}, &liveBuffer{}
	cmd.Stdout, cmd.Stderr = out, errb
	if err := cmd.Start(); err != nil {
		cancel()
		s.t.Fatalf("%s: %v", name, err)
	}
	return &started{cmd: cmd, ctx: ctx, cancel: cancel, name: name, stdout: out, stderr: errb}
}

// wait finishes a started command and takes its output into the transcript.
func (s *sandbox) wait(st *started) result {
	s.t.Helper()
	err := st.cmd.Wait()
	st.cancel()
	r := result{name: st.name, code: 0, stdout: st.stdout.String(), stderr: st.stderr.String()}
	if err != nil {
		r.code = -1
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			r.code = exit.ExitCode()
		}
	}
	if errors.Is(st.ctx.Err(), context.DeadlineExceeded) {
		r.timedOut = true
	}
	s.record(r, st.cmd.Args[1:])
	return r
}

// run runs a command of the sandbox to the end.
func (s *sandbox) run(name string, args ...string) result {
	return s.wait(s.start(name, args...))
}

func (s *sandbox) record(r result, args []string) {
	fmt.Fprintf(&s.trans, "$ %s %s\n[exit %d]\n%s--- stderr\n%s\n", r.name, strings.Join(args, " "), r.code, r.stdout, r.stderr)
}

// ok fails the test unless the command succeeded, and returns its output.
func (s *sandbox) ok(r result) result {
	s.t.Helper()
	if r.code != 0 {
		s.t.Fatalf("%s exited %d:\n%s\n%s", r.name, r.code, r.stdout, r.stderr)
	}
	return r
}

// apply is vpn-slice: rebuild the config and restart the router on it.
func (s *sandbox) apply() result {
	return s.ok(s.run("vpn-slice"))
}

// routerPID is the xray the stub launchctl runs now, 0 when none does.
func (s *sandbox) routerPID() int {
	return s.pidOf("router")
}

func (s *sandbox) pidOf(name string) int {
	data, err := os.ReadFile(filepath.Join(s.stub, name+".pid"))
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0
	}
	return pid
}

// journal is the router's log, slice.log: xray's access lines included.
func (s *sandbox) journal() string {
	return readFile(s.t, s.live.Log)
}

// launchctlCalls are the launchctl invocations the stub saw, in order.
func (s *sandbox) launchctlCalls() []string {
	data, err := os.ReadFile(filepath.Join(s.stub, "launchctl.log"))
	if err != nil {
		return nil
	}
	var calls []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "" {
			calls = append(calls, line)
		}
	}
	return calls
}

// fault sets a marker the stub launchctl acts on: "router-dies-once" (the
// next kickstart starts a router that is gone before its ports open),
// "kickstart-refused" (every kickstart of the router fails, as with a
// launchd that cannot run it) or "api-refused": from then on the sandbox's
// xray-path names a wrapper around the real xray that fails every `api`
// call while the marker is there, so a rules-only change cannot go in
// through the API and takes the restart like any other.
func (s *sandbox) fault(marker string) {
	s.t.Helper()
	writeFile(s.t, filepath.Join(s.stub, marker), "")
	if marker == "api-refused" {
		wrapper := filepath.Join(s.stub, "xray")
		writeExecutable(s.t, wrapper, "#!/bin/sh\n"+
			"if [ \"$1\" = api ] && [ -f \""+filepath.Join(s.stub, marker)+"\" ]; then\n"+
			"  echo \"failed to dial $4\" >&2\n  exit 1\nfi\n"+
			"exec \""+xray+"\" \"$@\"\n")
		writeFile(s.t, s.live.Xray, wrapper+"\n")
	}
}

// installAgent puts an agent's plist in place: from then on sub-update
// restarts it after a new list, as on the user's machine.
func (s *sandbox) installAgent(label string) {
	s.t.Helper()
	plist := filepath.Join(s.root, "user", "Library", "LaunchAgents", label+".plist")
	if err := os.WriteFile(plist, []byte("<?xml version=\"1.0\"?>\n"), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

// writeHosts replaces the hosts list.
func (s *sandbox) writeHosts(lines ...string) {
	s.t.Helper()
	writeFile(s.t, s.live.Hosts, strings.Join(lines, "\n")+"\n")
}

// list is server.json as the commands read it.
func (s *sandbox) list() []outbound.Server {
	s.t.Helper()
	list, err := outbound.Load(s.live.Servers)
	if err != nil {
		s.t.Fatal(err)
	}
	return list
}

// writeList stores the servers the way sub-update would: parsed from a
// subscription, tagged the same.
func (s *sandbox) writeList(servers ...*server) {
	s.t.Helper()
	list := s.tagOf(servers...)
	if err := subscription.WriteServers(s.live.Servers, list); err != nil {
		s.t.Fatal(err)
	}
}

// tagOf numbers the servers the way the subscription parser does — for the
// ones the test only puts in front of the panel — and returns the list.
func (s *sandbox) tagOf(servers ...*server) []outbound.Server {
	s.t.Helper()
	list, err := subscription.Parse(body(servers...))
	if err != nil {
		s.t.Fatal(err)
	}
	for _, srv := range servers {
		for _, o := range list {
			if addr, port := o.Endpoint(); addr == srv.address && port == srv.port {
				srv.tag = o.Tag()
			}
		}
	}
	return list
}

// pin makes tag the pinned server: a selected.json as vpn-select writes it.
func (s *sandbox) pin(tag string) {
	s.t.Helper()
	st := &pin.State{History: map[string]*pin.Stats{}}
	st.Pin(tag, outbound.Identity(outbound.ByTag(s.list(), tag)), 0.9, map[string]float64{tag: 0.9})
	if err := st.Save(s.live.Pin); err != nil {
		s.t.Fatal(err)
	}
}

// pinned is selected.json, read back.
func (s *sandbox) pinned() *pin.State {
	s.t.Helper()
	st, err := pin.Load(s.live.Pin)
	if err != nil && exists(s.live.Pin) {
		s.t.Fatal(err)
	}
	return st
}

// pinDomain pins one domain to one server: domain-pins.json as vpn-sense
// writes it after a flip.
func (s *sandbox) pinDomain(domain, tag, rawURL string) {
	s.t.Helper()
	pins, err := domainpin.Load(s.live.DomainPins)
	if err != nil {
		s.t.Fatal(err)
	}
	pins.Pin(domain, tag, rawURL, outbound.Identity(outbound.ByTag(s.list(), tag)), time.Now())
	if err := pins.Save(s.live.DomainPins); err != nil {
		s.t.Fatal(err)
	}
}

// domainPins is domain-pins.json, read back: an empty set when there is none.
func (s *sandbox) domainPins() *domainpin.Pins {
	s.t.Helper()
	pins, err := domainpin.Load(s.live.DomainPins)
	if err != nil {
		s.t.Fatal(err)
	}
	return pins
}

// useJev gives the sandbox a Jev of its own, the key that opens it and the
// owner's choice of it — what the installer does when it finds both.
func (s *sandbox) useJev() *fakeJev {
	s.t.Helper()
	s.jev = newFakeJev(s.t)
	s.env = append(s.env, "VPN_SLICE_JEV_URL="+s.jev.srv.URL)
	key := "e2e-key-" + newUUID(s.t)
	writeFile(s.t, s.live.APIKey, key+"\n")
	s.secret = append(s.secret, key)
	s.choose("select-server-typesafe-jev")
	return s.jev
}

// choose turns a decider on, as `vpnctl plugins use` records it.
func (s *sandbox) choose(name string) {
	s.t.Helper()
	if err := plugin.SaveActive(s.live, plugin.Active{Choices: map[string]string{
		string(plugin.KindDecider): name,
	}}); err != nil {
		s.t.Fatal(err)
	}
}

// apiKey is the key useJev gave the sandbox.
func (s *sandbox) apiKey() string {
	s.t.Helper()
	return strings.TrimSpace(readFile(s.t, s.live.APIKey))
}

// usePanel gives the sandbox a subscription panel of its own and points
// sub-url at it: the path carries the token a real one does.
func (s *sandbox) usePanel(list []byte) *panel {
	s.t.Helper()
	p := newPanel(s.t, list)
	p.path = "/sub/token-" + newUUID(s.t)
	writeFile(s.t, s.live.SubURL, p.srv.URL+p.path+"\n")
	s.secret = append(s.secret, p.path[1:])
	return p
}

// close stops what runs for the sandbox and checks what every scenario must
// hold: the files with credentials are 0600, and no secret reached the
// output of a command or a log of the machine's own (slice.log, the
// launchctl log). The stand-ins' logs are the providers' side of the wire —
// xray prints there a user id it is asked for and rejects — and are not
// looked at. The root goes only when the test passed: a failure keeps it
// for looking into.
func (s *sandbox) close() {
	s.t.Helper()
	for _, name := range append([]string{"router", "front"}, s.supervised...) {
		s.stop(name)
	}
	for _, path := range []string{s.live.Servers, s.live.Config, s.live.Pin, s.live.DomainPins, s.live.Candidate, s.live.ServersNew} {
		if info, err := os.Stat(path); err == nil && info.Mode().Perm() != 0o600 {
			s.t.Errorf("%s is %v, want 0600", filepath.Base(path), info.Mode().Perm())
		}
	}
	type source struct{ name, text string }
	sources := []source{
		{"the output of a command", s.trans.String()},
		{"slice.log", string(readBytes(s.t, s.live.Log))},
		{"front.log", string(readBytes(s.t, filepath.Join(s.live.Dir, "front.log")))},
		{"the launchctl log", string(readBytes(s.t, filepath.Join(s.stub, "launchctl.log")))},
	}
	for _, secret := range s.secret {
		for _, src := range sources {
			if at := strings.Index(src.text, secret); at >= 0 {
				s.t.Errorf("a secret (%s…) reached %s: %s", secret[:8], src.name, strings.ReplaceAll(line(src.text, at), secret, "***"))
				break
			}
		}
	}
	if s.t.Failed() {
		s.t.Logf("sandbox left at %s", s.root)
		return
	}
	os.RemoveAll(s.root)
}

// line is the line of text around the offset at.
func line(text string, at int) string {
	start := strings.LastIndex(text[:at], "\n") + 1
	end := len(text)
	if next := strings.Index(text[at:], "\n"); next >= 0 {
		end = at + next
	}
	if end-start > 300 {
		end = start + 300
	}
	return strings.TrimSpace(text[start:end])
}

// stop ends a supervised process of the sandbox; only a process whose
// command line names the sandbox is signalled, a reused pid never is.
func (s *sandbox) stop(name string) {
	pidfile := filepath.Join(s.stub, name+".pid")
	data, err := os.ReadFile(pidfile)
	if err != nil {
		return
	}
	os.Remove(pidfile)
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 || !s.owns(pid) {
		return
	}
	syscall.Kill(pid, syscall.SIGTERM)
	if !goneWithin(pid, 3*time.Second) {
		syscall.Kill(pid, syscall.SIGKILL)
		goneWithin(pid, 3*time.Second)
	}
}

// owns reports whether pid runs a process of this sandbox: its command line,
// as Linux shows it, names the sandbox's directory — or, for a command that
// takes no path of its own, the front, its environment carries the sandbox's
// live directory.
func (s *sandbox) owns(pid int) bool {
	out, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err == nil && strings.Contains(strings.ReplaceAll(string(out), "\x00", " "), s.root) {
		return true
	}
	env, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
	return err == nil && strings.Contains(string(env), "VPN_SLICE_HOME="+s.live.Dir+"\x00")
}

func goneWithin(pid int, within time.Duration) bool {
	for deadline := time.Now().Add(within); time.Now().Before(deadline); {
		if err := syscall.Kill(pid, 0); err != nil {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// supervise starts a long-running process of the sandbox under the owner
// watchdog: its pid lands in <stub>/<name>.pid, its output in logfile.
func (s *sandbox) supervise(name, logfile string, command string, args ...string) {
	s.t.Helper()
	cmd := exec.Command(filepath.Join(s.stub, "supervise"),
		append([]string{filepath.Join(s.stub, name+".pid"), logfile, strconv.Itoa(os.Getpid()), command}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		s.t.Fatalf("supervise %s: %v", name, err)
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(out))); err != nil || pid <= 0 {
		s.t.Fatalf("supervise %s printed %q", name, out)
	}
	s.supervised = append(s.supervised, name)
}
