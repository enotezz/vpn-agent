// Package appdir locates the live files of the router. Everything lives in one
// directory, ~/.config/vpn-slice by default, overridable through VPN_SLICE_HOME.
//
// The override moves the files only: launchctl still targets the agents of
// the user's domain. Point a command at another directory together with
// --dry-run, or with a stub launchctl first in PATH, never on its own. Such a
// run may move the router's ports and the Jev endpoint too (SandboxValue),
// the way an end-to-end run keeps clear of the live router's ports.
package appdir

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// The launchd agents: the router runs xray itself and the front is the proxy
// the machine talks to, the other three are timers around them. The live
// installation loads them as root daemons — the router needs root for the tun
// device of the RTC capture.
const (
	AgentRouter    = "com.enotezz.vpn-slice"
	AgentFront     = "com.enotezz.vpn-slice-front"
	AgentSubUpdate = "com.enotezz.vpn-slice-subupdate"
	AgentSelect    = "com.enotezz.vpn-slice-select"
	AgentSense     = "com.enotezz.vpn-slice-sense"
)

// The ports of the live machine: the front's client inbounds, the xray
// inbounds behind it, probe-in and the router's API. A sandbox that names no
// valid port of its own gets them — except the API's.
const (
	liveHTTPPort  = 10800
	liveSocksPort = 10801
	liveProbePort = 10802
	liveAPIPort   = 10803
)

// HTTPPort and SocksPort are the client inbounds the machine talks to, the
// front's. RouterHTTPPort and RouterSocksPort are xray's ordinary inbounds
// behind the front, the ones the commands probe through; they follow the
// client ports at a distance of ten, so a sandbox that moves the latter
// moves the former with them, and may name them separately. ProbePort is the
// internal http inbound that routes everything to the VPN target regardless of
// the hosts list: vpn-sense's VPN-path probe for domains that are not listed
// (yet), and the front's fallback. Not for clients. Asked for at every call:
// a sandbox overrides them through the environment (SandboxValue).
func HTTPPort() int       { return sandboxPort("VPN_SLICE_HTTP_PORT", liveHTTPPort) }
func SocksPort() int      { return sandboxPort("VPN_SLICE_SOCKS_PORT", liveSocksPort) }
func ProbePort() int      { return sandboxPort("VPN_SLICE_PROBE_PORT", liveProbePort) }
func RouterHTTPPort() int { return sandboxPort("VPN_SLICE_ROUTER_HTTP_PORT", HTTPPort()+10) }
func RouterSocksPort() int {
	return sandboxPort("VPN_SLICE_ROUTER_SOCKS_PORT", SocksPort()+10)
}

// RouterAPIPort is where xray serves its API, on loopback: a config that
// differs from the live one in its routing rules alone is switched in
// through it, with no restart. The live installation always has one. A
// sandbox names its own or has none, never the live one: it would otherwise
// replace the rules of the live router with its own.
func RouterAPIPort() (int, bool) {
	if !Sandbox() {
		return liveAPIPort, true
	}
	value, ok := SandboxValue("VPN_SLICE_ROUTER_API_PORT")
	port, err := strconv.Atoi(value)
	if !ok || err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

// sandboxPort is the port a sandbox named in the environment, when it is a
// port at all; anything else leaves the live one in place.
func sandboxPort(name string, live int) int {
	value, ok := SandboxValue(name)
	port, err := strconv.Atoi(value)
	if !ok || err != nil || port < 1 || port > 65535 {
		return live
	}
	return port
}

// Sandbox reports whether the command runs on a sandbox: VPN_SLICE_HOME moved
// its files, and with them the launchd domain, the plists and the pf rules
// of the live installation. The one place the mode is read.
func Sandbox() bool { return os.Getenv("VPN_SLICE_HOME") != "" }

// SandboxValue returns a setting a sandbox gave the command through the
// environment: the ports of the inbounds (VPN_SLICE_*_PORT) and the Jev
// endpoint (VPN_SLICE_JEV_URL). The live directory ignores them: they are read
// only when VPN_SLICE_HOME moves the files too, so a stray variable in a shell
// cannot move the user's router, and launchd — no environment at all — never
// sees them.
func SandboxValue(name string) (string, bool) {
	if !Sandbox() {
		return "", false
	}
	return os.LookupEnv(name)
}

// Paths are the files of the live directory.
type Paths struct {
	Dir string

	Hosts      string // targets that go through the VPN
	Config     string // live xray config
	Candidate  string // config under validation; xray picks the loader by extension, so it ends in .json
	ConfigPrev string // the config Apply replaces, kept until the router runs on the new one
	Servers    string // server.json: the vless outbounds

	ServersNew  string // staging of Servers while sub-update replaces it
	ServersPrev string // backup of Servers while sub-update replaces it; left behind means an interrupted replace

	SubURL     string // subscription URL: a personal token, never in git
	APIKey     string // TypeSafe AI key for vpn-select
	Policy     string // optional selection priorities for vpn-select
	Pin        string // selected.json: the server pinned by vpn-select
	Watch      string // watch: extra domains vpn-sense checks on every run, and the ones it must never flip
	Sense      string // sense-state.json: the probe ticks vpn-sense keeps per domain
	DomainPins string // domain-pins.json: hosts domains pinned to one server each
	RTC        string // rtc: the UDP ports pf sends into the router's tun device; absent, nothing is captured
	RTCRule    string // rtc.rule: the pf rule loaded last
	Xray       string // xray-path: the xray binary the installer put into the router's plist
	Log        string // slice.log, held open by launchd
	SubLog     string // sub-update.log
	FrontLog   string // front.log
	SelectLog  string // select.log
	SenseLog   string // sense.log
	LockFile   string
}

// New resolves the live directory.
func New() (*Paths, error) {
	dir := os.Getenv("VPN_SLICE_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(home, ".config", "vpn-slice")
	}
	return At(dir), nil
}

// At is the live directory at dir.
func At(dir string) *Paths {
	file := func(name string) string { return filepath.Join(dir, name) }
	return &Paths{
		Dir:         dir,
		Hosts:       file("hosts"),
		Config:      file("config.json"),
		Candidate:   file("config.new.json"),
		ConfigPrev:  file("config.json.prev"),
		Servers:     file("server.json"),
		ServersNew:  file("server.json.new"),
		ServersPrev: file("server.json.prev"),
		SubURL:      file("sub-url"),
		APIKey:      file("typesafe-api-key"),
		Policy:      file("select-policy"),
		Pin:         file("selected.json"),
		Watch:       file("watch"),
		Sense:       file("sense-state.json"),
		DomainPins:  file("domain-pins.json"),
		RTC:         file("rtc"),
		RTCRule:     file("rtc.rule"),
		Xray:        file("xray-path"),
		Log:         file("slice.log"),
		SubLog:      file("sub-update.log"),
		FrontLog:    file("front.log"),
		SelectLog:   file("select.log"),
		SenseLog:    file("sense.log"),
		LockFile:    file("lock"),
	}
}

// HTTPAddress and SocksAddress are the front's client inbounds;
// RouterHTTPAddress and RouterSocksAddress are xray's own, behind the front.
func HTTPAddress() string       { return "127.0.0.1:" + strconv.Itoa(HTTPPort()) }
func SocksAddress() string      { return "127.0.0.1:" + strconv.Itoa(SocksPort()) }
func ProbeAddress() string      { return "127.0.0.1:" + strconv.Itoa(ProbePort()) }
func RouterHTTPAddress() string { return "127.0.0.1:" + strconv.Itoa(RouterHTTPPort()) }
func RouterSocksAddress() string {
	return "127.0.0.1:" + strconv.Itoa(RouterSocksPort())
}

// RouterHTTPProxyURL is xray's ordinary http inbound: the path the listed
// hosts take, the one the commands measure through.
func RouterHTTPProxyURL() string { return "http://" + RouterHTTPAddress() }

// ProbeProxyURL is the probe-in inbound: everything through it rides the VPN
// target, hosts list or not.
func ProbeProxyURL() string { return "http://127.0.0.1:" + strconv.Itoa(ProbePort()) }

// Lock takes the exclusive advisory lock of the live directory. The router
// config is rebuilt from several places (hosts edits, sub-update, vpn-select,
// vpn-sense); the lock keeps their read-build-replace sequences from
// interleaving. A held lock is waited for, with a line on stderr so the wait
// does not look like a hang. Never nest: a second Lock of the same process
// waits for its own first one forever.
func (p *Paths) Lock() (release func(), err error) {
	f, err := os.OpenFile(p.LockFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := ownLike(p.LockFile, p.Dir); err != nil {
		f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		return func() { f.Close() }, nil
	}
	fmt.Fprintln(os.Stderr, "жду блокировку live-каталога: другая команда vpn-slice ещё работает")
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// BinDir is where the installer puts the binaries and its copy of xray:
// root's, so that the daemons run what the user cannot replace.
const BinDir = "/Library/Application Support/vpn-slice"

// LaunchdDomain is the launchd domain of the agents. The live installation is
// root daemons of the system domain; a sandbox (VPN_SLICE_HOME) is an
// unprivileged run and stays in the user's domain, with its own plists.
func LaunchdDomain() string {
	if !Sandbox() {
		return "system"
	}
	return "gui/" + strconv.Itoa(os.Geteuid())
}

// Plist is the launchd definition file of an agent: a daemon's in the live
// installation, the user's own in a sandbox.
func Plist(label string) (string, error) {
	if !Sandbox() {
		return "/Library/LaunchDaemons/" + label + ".plist", nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", label+".plist"), nil
}

// NeedRoot reports whether a command about to run needs root first: it writes
// the live directory and restarts the router, a daemon. A sandbox
// (VPN_SLICE_HOME) and a dry run are the user's own.
func NeedRoot(dryRun bool) bool {
	return !dryRun && !Sandbox() && os.Geteuid() != 0
}

// Elevate re-runs the command through sudo, and returns only when it cannot:
// only root restarts the router and writes the files its agents own. sudo
// hands over a reset environment, so HOME — the way to the live directory —
// travels explicitly.
func Elevate() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "нужен root: перезапускаю через sudo")
	return syscall.Exec("/usr/bin/sudo", append([]string{"sudo", "/usr/bin/env", "HOME=" + home, self}, os.Args[1:]...), os.Environ())
}

// ownLike makes path belong to the owner of dir, when the writer is root: the
// agents write into the user's live directory, and a root-owned hosts, lock
// or log would stop being the user's to edit and to read.
func ownLike(path, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return os.Chown(path, int(owner.Uid), int(owner.Gid))
}

// TouchLog makes the log of a daemon the owner's before launchd appends to
// it. A log the user deleted would come back as launchd makes it — root's,
// readable by every account though it lists the machine's destinations — so
// every daemon calls this at the start of a tick.
func TouchLog(path string) {
	if err := Touch(path, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(os.Args[0]), err)
	}
}

// Touch creates path empty when it is missing, owned like its directory: the
// router's log after a rotation, which launchd would otherwise create as root.
func Touch(path string, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := errors.Join(f.Close(), ownLike(path, filepath.Dir(path))); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// FileExists reports whether path is there.
func FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// WriteAtomic replaces path with data through a temporary file next to it.
// The temporary file is synced before the rename and the directory after, so
// a power loss leaves either the old file or the new one, never an empty one.
// A symlink is followed: its target is replaced, the link stays. The mode is
// perm on creation and never wider than the mode the file already had.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			// A dangling link has no target to replace; renaming over it
			// would turn the link into a plain file.
			return fmt.Errorf("cannot write through the dangling symlink %s: %w", path, err)
		}
		path = resolved
	}
	if info, err := os.Stat(path); err == nil {
		perm &= info.Mode().Perm()
	}
	tmp := path + ".tmp"
	// Незакрытый .tmp прошлой аварии написан с чужими правами; поэтому
	// сначала убираем его и создаём заново с нужными.
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if err := errors.Join(werr, cerr, ownLike(tmp, filepath.Dir(path))); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// ReadJSON reads path into v. A missing file is found == false and no error.
func ReadJSON(path string, v any) (found bool, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false, err
	}
	return true, nil
}

// WriteJSON stores v indented through WriteAtomic.
func WriteJSON(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(path, data, perm)
}

// Snapshot is a live file as it was before a transaction touched it.
type Snapshot struct {
	path    string
	data    []byte
	perm    os.FileMode
	modTime time.Time
	existed bool
}

// Take remembers path for a rollback: content, mode and modification time.
// A missing file is remembered too: restoring it removes what appeared.
func Take(path string) (*Snapshot, error) {
	s := &Snapshot{path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	s.data, s.perm, s.modTime, s.existed = data, info.Mode().Perm(), info.ModTime(), true
	return s, nil
}

// Existed reports whether the file was there when it was taken.
func (s *Snapshot) Existed() bool { return s.existed }

// Data is the content the file had, nil when it did not exist.
func (s *Snapshot) Data() []byte { return s.data }

// Restore puts the file back the way Take saw it, through WriteAtomic: an
// empty or half-written file is never the result.
func (s *Snapshot) Restore() error {
	if !s.existed {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := WriteAtomic(s.path, s.data, s.perm); err != nil {
		return err
	}
	return os.Chtimes(s.path, s.modTime, s.modTime)
}
