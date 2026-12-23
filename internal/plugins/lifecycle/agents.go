// Package lifecycle is the lifecycle plugin: it drives the launchd agents of
// the installation from the command line — the list, their state, start,
// stop, restart, the logs — and writes plugins.json for the plugins command.
// The reading commands (List, Status, Logs) need neither root nor the lock.
// Of the mutating ones, Start takes the lock of the live directory like every
// writer; Stop and Restart write nothing there and take none — a tick in
// flight is cut, not waited for, and the tick a restart starts takes the lock
// itself. The caller runs them all through appdir.NeedRoot and
// appdir.Elevate. Supervisor is the plugin's hold on the agents for a caller
// that holds the lock already.
package lifecycle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/router"
)

// Agent is one launchd agent of the installation.
type Agent struct {
	Name     string   // the name the command line uses
	Aliases  []string // accepted besides Name
	Label    string   // the launchd label
	Schedule string   // «каждые 10 мин» for a timer, «демон (KeepAlive)» for a daemon
	Desc     string   // one line of what the agent is for
	Log      func(*appdir.Paths) string
}

// known is what stays in Go about an agent, keyed by its name: the names
// the command line takes besides it, what it is for and where its log is.
// The label and the schedule come from the config.
var known = map[string]Agent{
	"router": {Desc: "xray: роутер и перехват RTC", Log: func(p *appdir.Paths) string { return p.Log }},
	"front":  {Desc: "прокси клиентов, фейловер на VPN", Log: func(p *appdir.Paths) string { return p.FrontLog }},
	"subupdate": {Aliases: []string{"sub-update"}, Desc: "обновление подписки",
		Log: func(p *appdir.Paths) string { return p.SubLog }},
	"select": {Desc: "выбор сервера (Jev) и закрепление", Log: func(p *appdir.Paths) string { return p.SelectLog }},
	"sense":  {Desc: "автопробник: ограниченные домены — в hosts", Log: func(p *appdir.Paths) string { return p.SenseLog }},
}

// Agents are the agents the installer registers, in the order they are
// printed (config's agents.order): the router and the front run for as long
// as the machine, the other three come and go on their StartInterval. Read
// from config at each call, so that the settings in effect are the ones
// listed. Only the names known above are listed: the rest of the config
// has nothing to print of them, no log above all.
func Agents() []Agent {
	s := config.Get()
	agents := make([]Agent, 0, len(s.Agents.Order))
	for _, name := range s.Agents.Order {
		a, ok := known[name]
		if !ok {
			continue
		}
		a.Name, a.Label, a.Schedule = name, s.Agent(name).Label, schedule(s.Agent(name).Interval)
		agents = append(agents, a)
	}
	return agents
}

// schedule is the agent's schedule as list prints it: a daemon runs for as
// long as the machine, a timer every interval.
func schedule(interval time.Duration) string {
	switch {
	case interval <= 0:
		return "демон (KeepAlive)"
	case interval%time.Hour == 0:
		return "каждые " + strconv.Itoa(int(interval/time.Hour)) + " ч"
	}
	return "каждые " + strconv.Itoa(int(interval/time.Minute)) + " мин"
}

// probeTCP reports whether a loopback address answers. A variable: the tests
// name their own answers, never the live ports.
var probeTCP = func(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, config.Get().Control.DialTimeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// Resolve turns the names of the command line — the short names, their
// aliases, the full launchd labels, «all» — into agents, in the order the
// names came, without duplicates. No names, or «all», is every agent.
func Resolve(names []string) ([]Agent, error) {
	if len(names) == 0 {
		names = []string{"all"}
	}
	agents := Agents()
	var out []Agent
	seen := map[string]bool{}
	add := func(a Agent) {
		if !seen[a.Name] {
			seen[a.Name] = true
			out = append(out, a)
		}
	}
	for _, name := range names {
		switch {
		case name == "all":
			for _, a := range agents {
				add(a)
			}
		default:
			a, ok := byName(agents, name)
			if ok {
				add(a)
				break
			}
			a, ok = byLabel(agents, name)
			if ok {
				add(a)
				break
			}
			return nil, fmt.Errorf("нет агента %q (агенты: %s; «all» — все)", name, nameList())
		}
	}
	return out, nil
}

func byName(agents []Agent, name string) (Agent, bool) {
	for _, a := range agents {
		if a.Name == name {
			return a, true
		}
		for _, alias := range a.Aliases {
			if alias == name {
				return a, true
			}
		}
	}
	return Agent{}, false
}

func byLabel(agents []Agent, label string) (Agent, bool) {
	for _, a := range agents {
		if a.Label == label {
			return a, true
		}
	}
	return Agent{}, false
}

func nameList() string {
	agents := Agents()
	names := make([]string, 0, len(agents))
	for _, a := range agents {
		names = append(names, a.Name)
	}
	return strings.Join(names, ", ")
}

// launchctl runs launchctl within Control.CmdTimeout and returns what it
// printed.
func launchctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), config.Get().Control.CmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "launchctl", args...).CombinedOutput()
	return string(out), err
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// State is what launchd says of a service: state = running, not running or
// spawning, the pid of a running one, the last exit code of a stopped one.
type State struct {
	Loaded   bool
	State    string // as launchd names it
	Pid      int
	LastExit string // «0», «78», «(never)» — as launchd printed it
}

// stateLine parses the lines of `launchctl print` that name the state,
// the pid and the last exit code. The keys of the service itself sit under
// one tab; the nested blocks (per-endpoint states, events) indent deeper,
// and their «state = active» is not the service's. Compiled once, at the
// package's init: the pattern is of an external format, launchctl's output,
// and is not a value a test overrides — so a read of the config at init
// freezes nothing the tests need to change.
var stateLine = regexp.MustCompile(config.Get().Control.StatePattern)

// serviceState asks launchd about the agent. A service launchd does not know
// is Loaded == false; everything else it says comes along.
func serviceState(label string) State {
	out, err := launchctl("print", appdir.LaunchdDomain()+"/"+label)
	if err != nil {
		return State{}
	}
	st := State{Loaded: true, State: "unknown"}
	for _, m := range stateLine.FindAllStringSubmatch(out, -1) {
		switch m[1] {
		case "state":
			st.State = m[2]
		case "pid":
			st.Pid, _ = strconv.Atoi(m[2])
		case "last exit code":
			st.LastExit = m[2]
		}
	}
	return st
}

// port is one loopback port whose answering is part of an agent's health.
type port struct {
	num  int
	addr string
}

// ports are the ports an agent owns: the router's own inbounds behind the
// front, the front's client inbounds. The timers own none.
func (a Agent) ports() []port {
	switch a.Name {
	case "router":
		return []port{
			{appdir.RouterHTTPPort(), appdir.RouterHTTPAddress()},
			{appdir.RouterSocksPort(), appdir.RouterSocksAddress()},
		}
	case "front":
		return []port{
			{appdir.HTTPPort(), appdir.HTTPAddress()},
			{appdir.SocksPort(), appdir.SocksAddress()},
		}
	}
	return nil
}

// portNote probes the agent's ports: all answering, or the one that is not.
func (a Agent) portNote() string {
	ports := a.ports()
	if len(ports) == 0 {
		return ""
	}
	nums := make([]string, 0, len(ports))
	dead := ""
	for _, p := range ports {
		nums = append(nums, strconv.Itoa(p.num))
		if dead == "" && !probeTCP(p.addr) {
			dead = strconv.Itoa(p.num)
		}
	}
	if dead == "" {
		return "порты " + strings.Join(nums, "/") + " отвечают"
	}
	return "порт " + dead + " не отвечает"
}

// note is the human part of a status line: what launchd holds, what the
// ports answer, and the schedule of a timer that is not loaded.
func (a Agent) note(st State, installed bool) string {
	var parts []string
	switch {
	case !installed && !st.Loaded:
		parts = append(parts, "не установлен")
	case !st.Loaded:
		parts = append(parts, "не загружен")
	default:
		s := st.State
		switch st.State {
		case "running", "active":
			s = "работает"
		case "not running":
			s = "не запущен"
		case "spawning":
			s = "перезапускается (crash-loop?)"
		}
		if st.Pid > 0 {
			s += fmt.Sprintf(" (pid %d)", st.Pid)
		}
		// «(never exited)» — не выход, а его отсутствие.
		if st.LastExit != "" && st.LastExit != "0" && !strings.HasPrefix(st.LastExit, "(") {
			s += fmt.Sprintf(" (последний выход %s)", st.LastExit)
		}
		parts = append(parts, s)
	}
	if p := a.portNote(); p != "" {
		parts = append(parts, p)
	}
	if !st.Loaded {
		parts = append(parts, a.Schedule)
	}
	return strings.Join(parts, ", ")
}

// List prints the agents and their schedule.
func List(w io.Writer) error {
	for _, a := range Agents() {
		fmt.Fprintf(w, "%-9s %-30s %-17s %s\n", a.Name, a.Label, a.Schedule, a.Desc)
	}
	return nil
}

// Status prints one line per agent: what launchd holds of it (a missing
// plist is «не установлен»), whether its ports answer, and the schedule of
// a timer that is not loaded. Reading needs neither root nor the lock.
func Status(w io.Writer, names []string) error {
	agents, err := Resolve(names)
	if err != nil {
		return err
	}
	for _, a := range agents {
		plist, err := appdir.Plist(a.Label)
		if err != nil {
			return err
		}
		st := serviceState(a.Label)
		fmt.Fprintf(w, "%-9s %-30s %s\n", a.Name, a.Label, a.note(st, appdir.FileExists(plist)))
	}
	return nil
}

// Start loads the agents that are not loaded yet and kickstarts the rest:
// for a timer that is one tick right now, for a daemon that is the start of
// one that launchd does not hold. It takes the lock of the live directory.
func Start(paths *appdir.Paths, w io.Writer, names []string) error {
	if _, err := Resolve(names); err != nil {
		return err
	}
	release, err := paths.Lock()
	if err != nil {
		return err
	}
	defer release()
	return start(paths, w, names)
}

// Supervisor is the lifecycle plugin's hold on the agents — launchd — for a
// caller that holds the lock of the live directory already: the lock does
// not nest, so Start takes none here, and an empty list is nothing to do.
type Supervisor struct{}

// Start is Start under the caller's lock.
func (Supervisor) Start(paths *appdir.Paths, w io.Writer, agents ...string) error {
	if len(agents) == 0 {
		return nil
	}
	return start(paths, w, agents)
}

// Stop is Stop; an empty list is nothing to do.
func (Supervisor) Stop(w io.Writer, agents ...string) error {
	if len(agents) == 0 {
		return nil
	}
	return Stop(w, agents)
}

// Restart is Restart; an empty list is nothing to do.
func (Supervisor) Restart(w io.Writer, agents ...string) error {
	if len(agents) == 0 {
		return nil
	}
	return Restart(w, agents)
}

// start is the work of Start, for a caller that holds the lock.
func start(paths *appdir.Paths, w io.Writer, names []string) error {
	agents, err := Resolve(names)
	if err != nil {
		return err
	}
	domain := appdir.LaunchdDomain()
	for _, a := range agents {
		target := domain + "/" + a.Label
		plist, err := appdir.Plist(a.Label)
		if err != nil {
			return err
		}
		if _, err := launchctl("print", target); err != nil {
			if !appdir.FileExists(plist) {
				return fmt.Errorf("%s: не установлен (%s отсутствует)", a.Name, plist)
			}
			out, berr := launchctl("bootstrap", domain, plist)
			if berr != nil {
				return fmt.Errorf("bootstrap %s: %w: %s", a.Name, berr, oneLine(out))
			}
			fmt.Fprintf(w, "%s: загружен (%s)\n", a.Name, plist)
			continue
		}
		out, err := launchctl("kickstart", target)
		if err != nil {
			return fmt.Errorf("kickstart %s: %w: %s", a.Name, err, oneLine(out))
		}
		fmt.Fprintf(w, "%s: запущен\n", a.Name)
	}
	return nil
}

// Stop bootouts the agents: launchd forgets them until a bootstrap — a
// reboot, or the next config change that restarts the router. A not-loaded
// agent is not an error: «stop» is asked for the state it already has. The
// lock is not taken: the bootout cuts a tick in flight — what it saved
// without applying, the next tick applies first (slice.OutOfDate) — and
// waiting for the tick would be waiting for what the command is there to end.
func Stop(w io.Writer, names []string) error {
	agents, err := Resolve(names)
	if err != nil {
		return err
	}
	domain := appdir.LaunchdDomain()
	for _, a := range agents {
		target := domain + "/" + a.Label
		if _, err := launchctl("print", target); err != nil {
			fmt.Fprintf(w, "%s: не загружен\n", a.Name)
			continue
		}
		out, err := launchctl("bootout", target)
		if err != nil {
			return fmt.Errorf("bootout %s: %w: %s", a.Name, err, oneLine(out))
		}
		fmt.Fprintf(w, "%s: выгружен\n", a.Name)
	}
	return nil
}

// Restart kickstarts every agent, bootstrapping the one launchd does not
// hold; the pid it reports is the one launchd started now. kickstart -kp
// kills the process that runs — a timer agent's tick — so the lock is not
// taken first: waiting for the tick would leave the kill nothing to kill,
// and the tick it starts takes the lock itself.
func Restart(w io.Writer, names []string) error {
	agents, err := Resolve(names)
	if err != nil {
		return err
	}
	for _, a := range agents {
		pid, err := router.Restart(a.Label)
		if err != nil {
			return fmt.Errorf("%s: %w", a.Name, err)
		}
		if pid > 0 {
			fmt.Fprintf(w, "%s: перезапущен (pid %d)\n", a.Name, pid)
		} else {
			fmt.Fprintf(w, "%s: загружен заново\n", a.Name)
		}
	}
	return nil
}

// Logs prints the last n lines of the agent's log; follow keeps looking
// into the file until ctx is done. A rotation — launchd appends to a fresh
// file on the same path after slice.log moved aside — is seen as a changed
// inode and opened anew, from the start.
func Logs(ctx context.Context, paths *appdir.Paths, w io.Writer, agent Agent, n int, follow bool) error {
	if n < 1 {
		n = 1
	}
	lines, err := tailLines(agent.Log(paths), n)
	if err != nil {
		return err
	}
	for _, line := range lines {
		fmt.Fprintln(w, line)
	}
	if !follow {
		return nil
	}
	return followLog(ctx, agent.Log(paths), w)
}

// tailLines reads the last n lines of the file backwards, a chunk at a
// time (Control.TailChunk: the last lines of a twenty-megabyte slice.log
// are found without reading the twenty megabytes, and a line longer than a
// chunk still survives whole), until it holds n newlines or runs out of file.
func tailLines(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("лог %s ещё не создан", path)
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	if size == 0 {
		return nil, nil
	}
	// One more newline than lines: a file ending in \n would otherwise make
	// its last line the empty string after it.
	need := n + 1
	end := size
	var chunks [][]byte
	for need > 0 && end > 0 {
		step := int64(config.Get().Control.TailChunk)
		if end < step {
			step = end
		}
		chunk := make([]byte, step)
		if _, err := f.ReadAt(chunk, end-step); err != nil {
			return nil, err
		}
		chunks = append(chunks, chunk)
		need -= bytes.Count(chunk, []byte{'\n'})
		end -= step
	}
	total := 0
	for _, c := range chunks {
		total += len(c)
	}
	data := make([]byte, 0, total)
	for i := len(chunks) - 1; i >= 0; i-- {
		data = append(data, chunks[i]...)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, nil
}

// followLog prints what is appended to the file after the tail, until ctx
// is done. The file is compared by identity: the moved-aside slice.log and
// the fresh file launchd opened on its path differ, and the fresh one is
// read from its start.
func followLog(ctx context.Context, path string, w io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			f, err = os.Create(path)
		}
		if err != nil {
			return err
		}
	} else {
		defer f.Close()
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	offset, current := info.Size(), info
	buf := make([]byte, config.Get().Control.FollowChunk)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(config.Get().Control.FollowPause):
		}
		fresh, err := os.Stat(path)
		if err == nil && !os.SameFile(fresh, current) {
			// Ротация: launchd начал новый файл на том же пути.
			f.Close()
			f, err = os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			if info, err := f.Stat(); err == nil {
				offset, current = 0, info
				continue
			}
		}
		if info, err := f.Stat(); err == nil && info.Size() > offset {
			if _, err := f.ReadAt(buf, offset); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			end := min(offset+int64(len(buf)), info.Size())
			chunk := buf[:end-offset]
			if _, err := w.Write(chunk); err != nil {
				return err
			}
			offset = end
		}
	}
}
