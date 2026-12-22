// Package appdir locates the live files of the router. Everything lives in one
// directory, ~/.config/vpn-slice by default, overridable through VPN_SLICE_HOME.
//
// The override moves the files only: launchctl and the router's port still
// target the real agents. Point a command at another directory together with
// --dry-run, or with a stub launchctl first in PATH, never on its own.
package appdir

import (
	"os"
	"path/filepath"
	"syscall"
)

// The launchd agents: the router runs xray itself, the other two are timers around it.
const (
	AgentRouter    = "com.enotezz.vpn-slice"
	AgentSubUpdate = "com.enotezz.vpn-slice-subupdate"
	AgentSelect    = "com.enotezz.vpn-slice-select"
	AgentSense     = "com.enotezz.vpn-slice-sense"
)

// Local ports of the xray inbounds.
const (
	HTTPPort  = 10800
	SocksPort = 10801

	// ProbePort is the internal http inbound that routes everything to the
	// VPN target regardless of the hosts list: vpn-sense's VPN-path probe
	// for domains that are not listed (yet). Not for clients.
	ProbePort = 10802
)

// Paths are the files of the live directory.
type Paths struct {
	Dir string

	Hosts     string // targets that go through the VPN
	Config    string // live xray config
	Candidate string // config under validation; xray picks the loader by extension, so it ends in .json
	Servers   string // server.json: the vless outbounds

	ServersNew  string // staging of Servers while sub-update replaces it
	ServersPrev string // backup of Servers while sub-update replaces it

	SubURL     string // subscription URL: a personal token, never in git
	APIKey     string // TypeSafe AI key for vpn-select
	Policy     string // optional selection priorities for vpn-select
	Pin        string // selected.json: the server pinned by vpn-select
	Watch      string // watch: extra domains vpn-sense checks on every run
	Sense      string // sense-state.json: the probe ticks vpn-sense keeps per domain
	DomainPins string // domain-pins.json: hosts domains pinned to one server each
	Log        string // slice.log, held open by launchd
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
	file := func(name string) string { return filepath.Join(dir, name) }
	return &Paths{
		Dir:         dir,
		Hosts:       file("hosts"),
		Config:      file("config.json"),
		Candidate:   file("config.new.json"),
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
		Log:         file("slice.log"),
		LockFile:    file("lock"),
	}, nil
}

// Lock takes the exclusive advisory lock of the live directory. The router
// config is rebuilt from several places (hosts edits, sub-update, vpn-select);
// the lock keeps their read-build-replace sequences from interleaving.
func (p *Paths) Lock() (release func(), err error) {
	f, err := os.OpenFile(p.LockFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// Plist is the launchd definition file of an agent.
func Plist(label string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", label+".plist"), nil
}

// WriteAtomic replaces path with data through a temporary file next to it.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	// Незакрытый .tmp прошлой аварии написан с чужими правами; os.WriteFile
	// применяет perm только при создании, поэтому сначала убираем его.
	os.Remove(tmp)
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
