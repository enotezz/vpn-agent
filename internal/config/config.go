// Package config holds every constant of the installation, in TOML: the
// embedded defaults.toml — the tunables, the names and the paths the
// commands work by — and links.toml — what points out of the repository:
// addresses, versions, the identity a request carries. The live directory
// overrides them through its config.toml, a sandbox through the VPN_SLICE_*
// variables of its environment, a test through Override.
//
// Nothing else holds a constant: a command asks Get for the settings in
// effect and takes the value from there. The package is also the one place
// the live directory is located and the one place a sandbox is recognised.
package config

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vpn-agent/internal/toml"
)

//go:embed defaults.toml
var defaultsSrc string

//go:embed links.toml
var linksSrc string

// Settings is every constant, by the section it belongs to. The field tags
// are the keys of defaults.toml and of config.toml.
type Settings struct {
	Install      Install      `toml:"install"`
	Files        Files        `toml:"files"`
	Agents       Agents       `toml:"agents"`
	Ports        Ports        `toml:"ports"`
	Sandbox      SandboxEnv   `toml:"sandbox"`
	Commands     Commands     `toml:"commands"`
	Hosts        Hosts        `toml:"hosts"`
	Router       Router       `toml:"router"`
	Xray         Xray         `toml:"xray"`
	RTC          RTC          `toml:"rtc"`
	Probe        Probe        `toml:"probe"`
	Front        Front        `toml:"front"`
	Sense        Sense        `toml:"sense"`
	Selector     Selector     `toml:"selector"`
	DomainPins   DomainPins   `toml:"domain_pins"`
	Pin          Pin          `toml:"pin"`
	Subscription Subscription `toml:"subscription"`
	Shop         Shop         `toml:"shop"`
	Slice        Slice        `toml:"slice"`
	Control      Control      `toml:"control"`
	Events       Events       `toml:"events"`
	Links        Links        `toml:"links"`
}

// Install is where the installation lives and how it is run.
type Install struct {
	Namespace     string   `toml:"namespace"`
	Name          string   `toml:"name"`
	EnvHome       string   `toml:"env_home"`
	LiveParent    string   `toml:"live_parent"`
	BinDir        string   `toml:"bin_dir"`
	DaemonsDir    string   `toml:"daemons_dir"`
	AgentsDir     string   `toml:"agents_dir"`
	DaemonDomain  string   `toml:"daemon_domain"`
	SandboxDomain string   `toml:"sandbox_domain"`
	Sudo          string   `toml:"sudo"`
	EnvBin        string   `toml:"env_bin"`
	CtlLink       string   `toml:"ctl_link"`
	GoCandidates  []string `toml:"go_candidates"`
	ProxyServices []string `toml:"proxy_services"`
}

// Files are the names in the live directory.
type Files struct {
	Settings       string `toml:"settings"`
	Plugins        string `toml:"plugins"`
	Events         string `toml:"events"`
	Hosts          string `toml:"hosts"`
	Config         string `toml:"config"`
	Candidate      string `toml:"candidate"`
	ConfigPrev     string `toml:"config_prev"`
	Servers        string `toml:"servers"`
	ServersNew     string `toml:"servers_new"`
	ServersPrev    string `toml:"servers_prev"`
	SubURL         string `toml:"sub_url"`
	APIKey         string `toml:"api_key"`
	Policy         string `toml:"policy"`
	Pin            string `toml:"pin"`
	Watch          string `toml:"watch"`
	SenseState     string `toml:"sense_state"`
	DomainPins     string `toml:"domain_pins"`
	JevURL         string `toml:"jev_url"`
	ObservatoryURL string `toml:"observatory_url"`
	RTC            string `toml:"rtc"`
	RTCRule        string `toml:"rtc_rule"`
	Xray           string `toml:"xray_path"`
	Lock           string `toml:"lock"`
	HostsMode      int    `toml:"hosts_mode"`
	TmpSuffix      string `toml:"tmp_suffix"`
	BackupSuffix   string `toml:"backup_suffix"`
	RotatedSuffix  string `toml:"rotated_suffix"`
}

// Agents are the launchd agents, in the order they are listed and installed.
type Agents struct {
	Order  []string         `toml:"order"`
	ByName map[string]Agent `toml:"*"`
}

// Agent is one launchd agent.
type Agent struct {
	Suffix   string        `toml:"suffix"`
	Interval time.Duration `toml:"interval"`
	Log      string        `toml:"log"`
	Label    string        `toml:"-"` // derived: the namespace, the name, a hyphen and the suffix
}

// Ports are the ports of the machine. The router's own sit RouterOffset
// above the front's unless named.
type Ports struct {
	Listen       string `toml:"listen"`
	FrontHTTP    int    `toml:"front_http"`
	FrontSocks   int    `toml:"front_socks"`
	Probe        int    `toml:"probe"`
	API          int    `toml:"api"`
	RouterOffset int    `toml:"router_offset"`
	RouterHTTP   int    `toml:"router_http"`
	RouterSocks  int    `toml:"router_socks"`
}

// SandboxEnv is what a sandbox names in its environment: a port key and
// the variable that carries it.
type SandboxEnv struct {
	Env map[string]string `toml:"env"`
}

// Commands are the programs the commands run, by name in PATH.
type Commands struct {
	Xray      string `toml:"xray"`
	Launchctl string `toml:"launchctl"`
	Pfctl     string `toml:"pfctl"`
	Ioreg     string `toml:"ioreg"`
}

// Hosts is what the commands write into the hosts file.
type Hosts struct {
	Marker  string `toml:"marker"`
	Note    string `toml:"note"`
	Recipe  string `toml:"recipe"`
	Rescued string `toml:"rescued"`
	AddedBy string `toml:"added_by"`
	MaxLine int    `toml:"max_line"`
}

// Router bounds the calls that drive xray and the capture.
type Router struct {
	RotateBytes    int64         `toml:"log_rotate_bytes"`
	XrayCandidates []string      `toml:"xray_candidates"`
	UpAttempts     int           `toml:"up_attempts"`
	UpPause        time.Duration `toml:"up_pause"`
	DialTimeout    time.Duration `toml:"dial_timeout"`
	TestTimeout    time.Duration `toml:"test_timeout"`
	CmdTimeout     time.Duration `toml:"cmd_timeout"`
	APITimeout     time.Duration `toml:"api_timeout"`
	AnchorTemp     string        `toml:"anchor_temp"`
}

// Xray is the config builder's: the tags of the config and its knobs.
type Xray struct {
	ServerTagPrefix string   `toml:"server_tag_prefix"`
	BalancerTag     string   `toml:"balancer_tag"`
	BlockTag        string   `toml:"block_tag"`
	ProbeInboundTag string   `toml:"probe_inbound_tag"`
	TunInboundTag   string   `toml:"tun_inbound_tag"`
	APITag          string   `toml:"api_tag"`
	HTTPInboundTag  string   `toml:"http_inbound_tag"`
	SocksInboundTag string   `toml:"socks_inbound_tag"`
	DirectTag       string   `toml:"direct_tag"`
	ProbeInterval   string   `toml:"probe_interval"`
	LogLevel        string   `toml:"log_level"`
	Sniff           []string `toml:"sniff"`
}

// RTC is the capture: the tun device, the pf anchor and the LAN it leaves alone.
type RTC struct {
	TunName      string   `toml:"tun_name"`
	TunGateway   string   `toml:"tun_gateway"`
	TunPeer      string   `toml:"tun_peer"`
	LanTable     string   `toml:"lan_table"`
	Lan          []string `toml:"lan"`
	AnchorParent string   `toml:"anchor_parent"`
	AnchorSuffix string   `toml:"anchor_suffix"`
	MaxLine      int      `toml:"max_line"`
	Anchor       string   `toml:"-"` // derived: anchor_parent, a slash, and the label of anchor_suffix
}

// Probe is the end-to-end probe's budget.
type Probe struct {
	BodyLimit int    `toml:"body_limit"`
	ReadChunk int    `toml:"read_chunk"`
	BodyHead  int    `toml:"body_head"`
	Scheme    string `toml:"scheme"`
}

// Front is the proxy the machine talks to.
type Front struct {
	MaxBlocked  int           `toml:"max_blocked"`
	MaxJoins    int           `toml:"max_joins"`
	ReplayCap   int           `toml:"replay_cap"`
	HeadCap     int           `toml:"head_cap"`
	Chunk       int           `toml:"chunk"`
	ListenWait  time.Duration `toml:"listen_wait"`
	ListenPause time.Duration `toml:"listen_pause"`
	RetryPause  time.Duration `toml:"retry_pause"`
	BlockedTTL  time.Duration `toml:"blocked_ttl"`
	Dial        time.Duration `toml:"dial"`
	FirstByte   time.Duration `toml:"first_byte"`
	Client      time.Duration `toml:"client"`
	Flight      time.Duration `toml:"flight"`
}

// Sense is the auto-prober.
type Sense struct {
	RestrictedTicks    int           `toml:"restricted_ticks"`
	MinHits            int           `toml:"min_hits"`
	DefaultMaxProbes   int           `toml:"default_max_probes"`
	HealthyCooldown    time.Duration `toml:"healthy_cooldown"`
	SilentCooldown     time.Duration `toml:"silent_cooldown"`
	TimeoutCooldown    time.Duration `toml:"timeout_cooldown"`
	ShopBudget         int           `toml:"shop_budget"`
	FailsToSweep       int           `toml:"fails_to_sweep"`
	ShopTimeout        time.Duration `toml:"shop_timeout"`
	ProbeTimeout       time.Duration `toml:"probe_timeout"`
	MaxLine            int           `toml:"max_line"`
	PrivateTLDs        []string      `toml:"private_tlds"`
	JournalPattern     string        `toml:"journal_pattern"`
	ShellScriptPattern string        `toml:"shell_script_pattern"`
	ShellStylePattern  string        `toml:"shell_style_pattern"`
}

// Selector is the decision flow of vpn-select, Jev aside.
type Selector struct {
	ConnectSamples  int           `toml:"connect_samples"`
	ConnectTimeout  time.Duration `toml:"connect_timeout"`
	ConnectWorkers  int           `toml:"connect_workers"`
	E2EAttempts     int           `toml:"e2e_attempts"`
	E2ETimeout      time.Duration `toml:"e2e_timeout"`
	E2EPriorTicks   int           `toml:"e2e_prior_ticks"`
	KeptLeading     int           `toml:"kept_leading"`
	ShortlistSize   int           `toml:"shortlist_size"`
	ObservatoryHost string        `toml:"observatory_host"`
	JevPlugin       string        `toml:"jev_plugin"`
}

// DomainPins are the verification clocks of a domain pin.
type DomainPins struct {
	CheckEvery time.Duration `toml:"check_every"`
	RetryEvery time.Duration `toml:"retry_every"`
}

// Pin is the history of selected.json.
type Pin struct {
	TCPSmoothing float64 `toml:"tcp_smoothing"`
}

// Subscription is the fetch and the filters of sub-update.
type Subscription struct {
	FetchTimeout      time.Duration `toml:"fetch_timeout"`
	MaxBody           int64         `toml:"max_body"`
	RotationAge       time.Duration `toml:"rotation_age"`
	LivenessSamples   int           `toml:"liveness_samples"`
	LivenessTimeout   time.Duration `toml:"liveness_timeout"`
	LivenessWorkers   int           `toml:"liveness_workers"`
	HWIDTimeout       time.Duration `toml:"hwid_timeout"`
	MaxRedirects      int           `toml:"max_redirects"`
	ExcludedCountries []string      `toml:"excluded_countries"`
	RemarkSkip        string        `toml:"remark_skip"`
	FlagPattern       string        `toml:"flag_pattern"`
	HWIDPattern       string        `toml:"hwid_pattern"`
}

// Shop is the private-xray sweep.
type Shop struct {
	BasePort        int           `toml:"base_port"`
	Timeout         time.Duration `toml:"timeout"`
	Attempts        int           `toml:"attempts"`
	Workers         int           `toml:"workers"`
	StartBudget     time.Duration `toml:"start_budget"`
	PollPause       time.Duration `toml:"poll_pause"`
	PortDialTimeout time.Duration `toml:"port_dial_timeout"`
	Settle          time.Duration `toml:"settle"`
	TermGrace       time.Duration `toml:"term_grace"`
	StderrTail      int           `toml:"stderr_tail"`
	TempPrefix      string        `toml:"temp_prefix"`
	InboundPrefix   string        `toml:"inbound_prefix"`
}

// Slice is the apply.
type Slice struct {
	DeviceWait     time.Duration `toml:"device_wait"`
	RetryPause     time.Duration `toml:"retry_pause"`
	DiagnosisLines int           `toml:"diagnosis_lines"`
}

// Control is vpnctl.
type Control struct {
	CmdTimeout   time.Duration `toml:"cmd_timeout"`
	DialTimeout  time.Duration `toml:"dial_timeout"`
	FollowPause  time.Duration `toml:"follow_pause"`
	TailChunk    int           `toml:"tail_chunk"`
	FollowChunk  int           `toml:"follow_chunk"`
	LogLines     int           `toml:"log_lines"`
	StatePattern string        `toml:"state_pattern"`
}

// Events is the journal of system events.
type Events struct {
	Keep int `toml:"keep"`
}

// Links are what points out of the repository.
type Links struct {
	GoDownload     string `toml:"go_download"`
	XrayRelease    string `toml:"xray_release"`
	E2EXrayVersion string `toml:"e2e_xray_version"`
	E2EBaseImage   string `toml:"e2e_base_image"`
	UserAgent      string `toml:"user_agent"`
	HWIDHeader     string `toml:"hwid_header"`
}

// portKeys are the keys [ports] a sandbox variable may name.
var portKeys = []string{"front_http", "front_socks", "probe", "router_http", "router_socks", "api"}

// embedded is the embedded defaults with the links over them, parsed once:
// they ship with the binary, and their parse is the tests' to keep honest.
var embedded = sync.OnceValue(func() toml.Document {
	defaults, err := toml.Parse([]byte(defaultsSrc), "defaults.toml")
	if err != nil {
		panic("config: " + err.Error())
	}
	links, err := toml.Parse([]byte(linksSrc), "links.toml")
	if err != nil {
		panic("config: " + err.Error())
	}
	return toml.Merge(defaults, links)
})

func envHome() string {
	return embedded()["install"].(toml.Document)["env_home"].(string)
}

// snapshot is a loaded Settings with the fingerprint it was loaded for.
type snapshot struct {
	key string
	s   *Settings
}

var (
	live atomic.Pointer[snapshot]
	mu   sync.Mutex
)

// Get returns the settings in effect: the embedded defaults, what config.toml
// of the live directory overrides, what a sandbox named in its environment
// and — in a test — what Override laid over them, in that order. Asked for at
// every use: the ports follow the environment of a sandbox from one call to
// the next, and a config.toml that changed is read again. A config.toml that
// cannot be read — a syntax error, a key the settings do not carry, a value
// that does not fit — is said once on stderr and left out whole: the
// commands run on the defaults, never on a half-read file.
func Get() *Settings {
	if sn := live.Load(); sn != nil && sn.key == fingerprint(sn.s) {
		return sn.s
	}
	return load()
}

// fingerprint names everything a reload can come from: whether this is a
// sandbox, the generation of the overrides, the port variables of a sandbox
// and the config.toml of the live directory — its size and its time.
func fingerprint(s *Settings) string {
	parts := []string{os.Getenv(envHome()), strconv.FormatUint(generation.Load(), 10)}
	for _, name := range slices.Sorted(maps.Values(s.Sandbox.Env)) {
		parts = append(parts, os.Getenv(name))
	}
	if info, err := os.Stat(settingsPath()); err == nil {
		parts = append(parts, strconv.FormatInt(info.Size(), 10)+"@"+strconv.FormatInt(info.ModTime().UnixNano(), 10))
	} else {
		parts = append(parts, "-")
	}
	return strings.Join(parts, "\x00")
}

func load() *Settings {
	mu.Lock()
	defer mu.Unlock()
	if sn := live.Load(); sn != nil && sn.key == fingerprint(sn.s) {
		return sn.s // filled in by the caller that got there first
	}
	tree := embedded()
	s, err := build(tree, overlay(), overrides())
	if err != nil {
		report(err)
		if s, err = build(tree, nil, overrides()); err != nil {
			panic("config: " + err.Error()) // only an Override can fail here: a bug of the test
		}
	}
	live.Store(&snapshot{key: fingerprint(s), s: s})
	return s
}

// build is the settings the tree adds up to: the sandbox's ports, then the
// overrides of a test, laid over it, and everything derived and checked.
func build(tree, overlay toml.Document, test []*toml.Document) (*Settings, error) {
	if overlay != nil {
		tree = toml.Merge(tree, overlay)
	}
	if Sandbox() {
		// A sandbox names its ports in the environment, the API's included —
		// or has no API at all: the default would point it at the live router.
		tree = toml.Merge(without(tree, "ports", "api"), envPorts(tree))
	}
	for _, doc := range test {
		tree = toml.Merge(tree, *doc)
	}
	var s Settings
	if err := toml.Decode(tree, &s); err != nil {
		return nil, err
	}
	s.finish()
	return &s, s.validate()
}

// overlay is config.toml of the live directory; nil without one.
func overlay() toml.Document {
	data, err := os.ReadFile(settingsPath())
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			report(err)
		}
		return nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	doc, err := toml.Parse(data, settingsPath())
	if err != nil {
		report(err)
		return nil
	}
	// The live directory is the user's, and what root runs comes from these
	// two tables: where the installer's binaries are, the programs by name.
	// A file the user can write must not point a root daemon at a binary.
	for _, table := range installerOwned {
		if _, ok := doc[table]; ok {
			report(fmt.Errorf("[%s]: таблица установщика, из config.toml не перекрывается", table))
			return nil
		}
	}
	return doc
}

// installerOwned are the tables config.toml cannot override.
var installerOwned = []string{"install", "commands"}

// without is tree without one key of one of its tables; tree stays as it is.
func without(tree toml.Document, table, key string) toml.Document {
	kept := toml.Document{}
	for k, v := range tree[table].(toml.Document) {
		if k != key {
			kept[k] = v
		}
	}
	out := toml.Merge(tree, nil)
	out[table] = kept
	return out
}

// envPorts is what a sandbox named in its environment: a port per variable.
// A variable that is not a port is passed over, the default stands.
func envPorts(tree toml.Document) toml.Document {
	ports := toml.Document{}
	names, _ := tree["sandbox"].(toml.Document)
	if names != nil {
		for key, v := range names["env"].(toml.Document) {
			name, _ := v.(string)
			value, _ := os.LookupEnv(name)
			if n, err := strconv.Atoi(value); err == nil && n >= 1 && n <= 65535 {
				ports[key] = int64(n)
			}
		}
	}
	return toml.Document{"ports": ports}
}

// finish derives what the files do not carry: the router's ports behind the
// front's, and the label of every agent.
func (s *Settings) finish() {
	if s.Ports.RouterHTTP == 0 {
		s.Ports.RouterHTTP = s.Ports.FrontHTTP + s.Ports.RouterOffset
	}
	if s.Ports.RouterSocks == 0 {
		s.Ports.RouterSocks = s.Ports.FrontSocks + s.Ports.RouterOffset
	}
	for name, a := range s.Agents.ByName {
		a.Label = s.Label(a.Suffix)
		s.Agents.ByName[name] = a
	}
	s.RTC.Anchor = s.RTC.AnchorParent + "/" + s.Label(s.RTC.AnchorSuffix)
}

// validate refuses what cannot work: a port that is not one, an agent the
// order names and the tables do not, a sandbox variable naming no port, a
// pattern that does not compile.
func (s *Settings) validate() error {
	ports := map[string]int{"front_http": s.Ports.FrontHTTP, "front_socks": s.Ports.FrontSocks, "probe": s.Ports.Probe,
		"router_http": s.Ports.RouterHTTP, "router_socks": s.Ports.RouterSocks, "api": s.Ports.API}
	for _, key := range portKeys {
		port := ports[key]
		if key == "api" && port == 0 {
			continue // a sandbox has no API until it names one
		}
		if port < 1 || port > 65535 {
			return fmt.Errorf("ports.%s: %d is not a port", key, port)
		}
	}
	for _, name := range s.Agents.Order {
		if _, ok := s.Agents.ByName[name]; !ok {
			return fmt.Errorf("agents.order: no agent %s", name)
		}
	}
	for key := range s.Sandbox.Env {
		if !slices.Contains(portKeys, key) {
			return fmt.Errorf("sandbox.env: %s names no port", key)
		}
	}
	for _, pattern := range []string{s.Sense.JournalPattern, s.Sense.ShellScriptPattern, s.Sense.ShellStylePattern,
		s.Subscription.RemarkSkip, s.Subscription.FlagPattern, s.Subscription.HWIDPattern, s.Control.StatePattern} {
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("%s: %w", pattern, err)
		}
	}
	return nil
}

var reported atomic.Pointer[string]

// report says once why config.toml is not read.
func report(err error) {
	msg := err.Error()
	if last := reported.Swap(&msg); last != nil && *last == msg {
		return
	}
	fmt.Fprintf(os.Stderr, "%s: %s не читается, работаю на умолчаниях: %v\n", filepath.Base(os.Args[0]), settingsPath(), err)
}

var (
	overrideMu   sync.Mutex
	overrideDocs []*toml.Document
	generation   atomic.Uint64
)

// Override lays src — TOML — over the settings, on top of everything else,
// and returns what takes it off again: t.Cleanup(config.Override(`…`)). It is
// for the tests: a test that needs another timeout, or a port of its own,
// says so here, where the code it tests reads it. A src that does not parse,
// names a key the settings do not carry or gives a value that does not fit
// panics: the test is wrong, and it is wrong now, not where it reads.
func Override(src string) (restore func()) {
	doc, err := toml.Parse([]byte(src), "override")
	if err != nil {
		panic("config: Override: " + err.Error())
	}
	// Checked before it is stacked, over the defaults alone: a bad one must
	// not stay on the stack of every test that follows.
	if _, err := build(embedded(), nil, []*toml.Document{&doc}); err != nil {
		panic("config: Override: " + err.Error())
	}
	overrideMu.Lock()
	overrideDocs = append(overrideDocs, &doc)
	overrideMu.Unlock()
	generation.Add(1)
	Get()
	return func() {
		overrideMu.Lock()
		defer overrideMu.Unlock()
		if i := slices.Index(overrideDocs, &doc); i >= 0 {
			overrideDocs = slices.Delete(overrideDocs, i, i+1)
		}
		generation.Add(1)
	}
}

func overrides() []*toml.Document {
	overrideMu.Lock()
	defer overrideMu.Unlock()
	return slices.Clone(overrideDocs)
}

// Sandbox reports whether the command runs on a sandbox: VPN_SLICE_HOME moved
// its files, and with them the launchd domain, the plists and the ports —
// named in the environment — while pf is never touched. The one place the
// mode is read.
func Sandbox() bool { return os.Getenv(envHome()) != "" }

// SandboxValue returns a setting a sandbox gave the command through the
// environment. The live directory ignores it: a variable is read only when
// VPN_SLICE_HOME moved the files too, so a stray one in a shell cannot move
// the user's router, and launchd — no environment at all — never sees one.
func SandboxValue(name string) (string, bool) {
	if !Sandbox() {
		return "", false
	}
	return os.LookupEnv(name)
}

// LiveDir is the live directory: VPN_SLICE_HOME, else $HOME/.config/vpn-slice
// — the embedded install values, not what config.toml says of them: the file
// cannot say where it is.
func LiveDir() (string, error) {
	if dir := os.Getenv(envHome()); dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	install := embedded()["install"].(toml.Document)
	return filepath.Join(home, install["live_parent"].(string), install["name"].(string)), nil
}

func settingsPath() string {
	dir, err := LiveDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, embedded()["files"].(toml.Document)["settings"].(string))
}

// Label is the launchd label of an agent: the namespace, the name of the
// installation and the agent's suffix, a hyphen between.
func (s *Settings) Label(suffix string) string {
	label := s.Install.Namespace + "." + s.Install.Name
	if suffix != "" {
		label += "-" + suffix
	}
	return label
}

// Agent is the agent by name.
func (s *Settings) Agent(name string) Agent { return s.Agents.ByName[name] }

// Anchor is the pf ruleset the capture rule lives in.
func (s *Settings) Anchor() string { return s.RTC.Anchor }

// Walk calls fn for every value of the settings, with its dotted key — the
// way `vpnctl config` names them — in the order of the files; the derived
// values are included.
func Walk(s *Settings, fn func(key string, value any)) {
	walk(reflect.ValueOf(s).Elem(), "", fn)
}

func walk(v reflect.Value, path string, fn func(string, any)) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name := f.Tag.Get("toml")
		if name == "-" {
			name = strings.ToLower(f.Name) // a derived value: listed under its field
		}
		fv := v.Field(i)
		switch {
		case fv.Kind() == reflect.Map:
			// Every entry on its own: an agent under the table it is an
			// entry of, a sandbox variable under sandbox.env.
			base := path
			if name != "*" {
				base = join(path, name)
			}
			keys := fv.MapKeys()
			slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(a.String(), b.String()) })
			for _, key := range keys {
				elem := fv.MapIndex(key)
				if elem.Kind() == reflect.Struct {
					walk(elem, join(base, key.String()), fn)
					continue
				}
				fn(join(base, key.String()), elem.Interface())
			}
		case fv.Kind() == reflect.Struct:
			walk(fv, join(path, name), fn)
		default:
			fn(join(path, name), fv.Interface())
		}
	}
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}
