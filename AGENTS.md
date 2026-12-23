# AGENTS.md

Guidance for coding agents working in this repository. README.md (Russian) is the
user-facing documentation and must stay in sync with behaviour.

## What this is

A local split-tunnel VPN router for macOS. The machine talks to `vpn-front` on
`127.0.0.1:10800` (http) and `127.0.0.1:10801` (socks); behind it an `xray`
process listens on `127.0.0.1:10810` and `10811` and does the routing —
targets listed in `hosts` go through SOVA vless servers, everything else goes
direct — plus the internal `probe-in` on `127.0.0.1:10802` that routes
everything to the VPN target: `vpn-sense` measures through it, and the front
asks again through it for a destination the direct path did not serve. The
router serves its xray API on `127.0.0.1:10803`: a config that differs in
the routing rules alone is switched in through it, with no restart. The
RTC capture is the one way UDP reaches the router: a pf rule sends outbound
UDP to the ports of `rtc` into a tun device of the same xray (`tun-in`), and
nothing else is diverted. The router is a root daemon — only root creates the
device — and so are the front and the agents. Five Go commands drive it, all
stdlib-only (module `vpn-agent`, no third-party dependencies). Every constant
they work by lives in TOML — `internal/config/defaults.toml` and `links.toml`,
embedded — not in the code:

|Command|Job|Runs as|
|---|---|---|
|`vpn-front`|the proxy the clients are pointed at; a destination outside `hosts` that the direct path does not serve is asked again through the VPN target in the same request|launchd daemon, for as long as the router|
|`vpn-slice`|rebuild `config.json` from `hosts` + `server.json` + `rtc`, validate, apply — the rules alone through the router's API, anything else with a restart — and sync the pf anchor; `--capture` does the sync alone, waiting for the router and its device (`slice.Capture`: the installer's last step before it loads the timer agents)|on demand, and from the other three|
|`vpnctl`|manage the launchd agents: `list`, `status` (state, pid, last exit, ports), `start` (bootstrap or one tick now), `stop` (bootout), `restart`, `logs` (tail, `-f`), `add` (domains into `hosts` above the marker, then the apply — the rules hot or a restart), `config` (the settings in effect: all of them, or one value by key — the installer and the e2e runner read their constants through it), `plugins` (the kinds with the plugin on of each and the jobs with launchd's state; `use <name> [--token KEY] [--no-start]`, `forget <kind|name> [--no-start]`, `help <name>`), `events` (the journal of system events) and `metrics` (the installation by numbers); the mutations re-exec through sudo — `add`, `start` and `plugins use|forget` take the lock like every writer, `stop` and `restart` take none and cut a running tick instead of waiting for it|on demand|
| `sub-update` | fetch the subscription, rebuild `server.json`, apply it | launchd daemon, every 6 h |
| `vpn-select` | probe servers, ask the decider the owner turned on — Jev (TypeSafe AI) where `plugins.json` names it, the parameters otherwise — and pin one | launchd daemon, every 10 min |
|`vpn-sense`|probe non-hosts domains, flip the restricted ones into `hosts`; sweep the servers for domains the target itself cannot serve and pin the answering one|launchd daemon, every 10 min|

The live directory is `~/.config/vpn-slice/` (`VPN_SLICE_HOME` overrides it),
the user's own: `hosts`, `rtc`, `rtc.rule`, `server.json`, `config.json`,
`selected.json`, `domain-pins.json`, `sense-state.json`, `watch`,
`select-policy`, `xray-path`, `sub-url`, `typesafe-api-key`,
`config.toml` (what the live directory overrides the embedded defaults with,
key by key), `jev-url` and `observatory-url` (the two links of the machine: they never
land in git — `etc/jev-url.example` and `etc/observatory-url.example` are
their shapes; a sandbox names the Jev endpoint through `VPN_SLICE_JEV_URL`
as before), logs
(`slice.log` of the router, `front.log` of the front, one per command),
`lock`, and the transaction files that come and go (`config.new.json`,
`config.json.prev`, `server.json.new`, `server.json.prev`, `hosts.bak`,
`*.tmp`). The binaries and a copy of xray live in
`/Library/Application Support/vpn-slice/` — root's, the daemons run them — and
the LaunchDaemons in `/Library/LaunchDaemons/`.

## Layout

```
cmd/{vpn-slice,sub-update,vpn-select,vpn-sense}/main.go   flags, the lock (except vpn-slice: slice.Rebuild takes it), exit codes
cmd/vpn-front/main.go  the client-facing proxy, until SIGTERM; no lock: it writes nothing
cmd/vpnctl/main.go     the entry of the kernel: registers the built-in plugins and dispatches the command by name
internal/toml          the TOML reader (standard library only): Parse into a tree of tables, Decode into structs by `toml:"key"` tags (an unknown key is an error), Merge
internal/plugin        the kernel of the plugins: the registry (a Manifest of a Kind with its Commands and its Impl), `plugins.json` — which implementation of a kind is on, the default of the kind as the fallback — the dispatcher, the contracts of the infrastructure kinds (Sink, Helper, Supervisor, Reporter) and Emit; it imports nothing of the VPN but `appdir` and `config`: a contract that mentions a server or a measurement lives next to its consumer
internal/plugins       the built-in plugins — help, events-journal, lifecycle-launchd, add, observability — and the manifests of the kinds' defaults and overrides (`select-server-default`, `select-server-typesafe-jev`, `subscription-sova`, `observatory-tcp`) and of the jobs (sub-update, select, sense); `RegisterAll` is every main's first call
internal/launchdstub   the launchctl of the tests: a stub first in PATH that logs its calls, the answers to `launchctl print`, a plist under a sandbox's HOME
internal/config        every constant in Settings: defaults.toml and links.toml embedded, Get (defaults ← config.toml of the live directory ← a sandbox's environment ← a test's Override), Sandbox, LiveDir, the launchd labels and the pf anchor derived from the namespace
internal/appdir        live paths, the ports and addresses (read from config), the flock, fsynced atomic writes, JSON load/save, snapshots
internal/front         the proxy: the failover per request, one chain per host, the verdicts, the hosts/watch snapshot
internal/hosts         hosts list parsing and classification, the boundary of the managed section (bad lines are reported, not fatal)
internal/plugins/lifecycle  the lifecycle plugin: the agents of launchd behind the Supervisor contract (resolve, the launchd state of an agent, start, stop, restart, the log tail and follow) and the plugins command, the only writer of plugins.json
internal/rtc           the RTC capture: the ports of rtc, the pf rule, the tun device and the anchor
internal/outbound      the vless outbound shape of server.json, Identity, Secrets
internal/xrayconfig    the xray config builder, with the commander of the API; SameButRules and Routing for the hot path
internal/router        xray lookup (the installer's copy only when root runs the live directory), `xray run -test`, `xray api adrules`, launchctl restart in the domain of the mode, the pf anchor of the capture, port wait, log rotation
internal/slice         Apply: build → validate → hot-apply the rules, or replace → restart → roll back (shared by all four); OutOfDate: the live config against what the files build
internal/subscription  fetch, filters, tags, verdicts, the list transaction
internal/probe         TCP handshake metrics, the one judgement of an end-to-end transfer (E2E.Answered)
internal/shop          the private-xray sweep of every server for one URL
internal/domainpin     domain-pins.json: per-domain pins, their verification clocks
internal/jev           TypeSafe AI System One client (Choice)
internal/pin           selected.json: the pin, its identity and history
internal/selector      the decision flow of vpn-select
internal/sense         the auto-prober: sense.go (Run), candidates.go, probe.go (ticks, flip), maintain.go (pins, sweeps), section.go (hosts section), state.go, log.go
etc/                   hosts and rtc templates; one plist template per agent (router, front, subupdate, select, sense: @LABEL@, @HOME@, @BIN@, @XRAY@, @CONFIG@, @LOG@, @INTERVAL@); examples
install.sh             builds the binaries into the root-owned directory, copies xray (the binary behind brew's wrapper), symlinks vpnctl into /usr/local/bin, installs the daemons — the timer agents (an interval other than zero: subupdate, select, sense) unloaded before the installer's first lock and loaded after the capture, since a tick holds the lock for minutes; `launchctl bootout` returns before a tick that traps SIGTERM has died (vpn-sense takes seconds to remove its sweep), so the installer waits there until launchd has forgotten the agent, and its own locks find none of their ticks —, unloads the same product installed under another namespace (labels not this installation's), and — when it does not finish — returns to the scheme that ran, that namespace included: its plists are backed up like the rest, its daemons are bootstrapped again, its pf rule is loaded from the stamp; at the end prints the manual steps that are missing and nothing else — the terminal's proxy block in the owner's zsh startup files, the system proxy of `install.proxy_services` (networksetup), the aliases of the hand-run commands — each with the lines to run, or that there is nothing left to do by hand; holds no constant of its own — everything comes from the built `vpnctl config`; run with sudo
e2e/                   the end-to-end tests (a sandbox per test on a real xray) and run.sh, their container runner
```

## Commands

```bash
go build ./... && go vet ./... && go test -race ./...   # the whole verification, ~10 s
gofmt -l .                                              # must print nothing
bash -n install.sh e2e/run.sh                           # the scripts
for p in etc/*.plist; do sed 's/@INTERVAL@/600/' "$p" | plutil -lint -; done   # the agent templates, their interval rendered
e2e/run.sh                                              # the end-to-end tests, in a Docker container: ~1 min
```

Safe manual checks (never against the real live directory, see below):

```bash
T=$(mktemp -d); cp ~/.config/vpn-slice/{hosts,server.json,sub-url,xray-path} "$T"/ 2>/dev/null
mkdir -p /tmp/vpn-agent-bin && go build -o /tmp/vpn-agent-bin/ ./cmd/...   # -o needs an existing dir for several packages
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpn-slice --dry-run
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/sub-update --dry-run   # needs $T/sub-url
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpn-select --dry-run    # needs a running router; asks Jev only where $T/plugins.json names it
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpn-sense --dry-run     # needs a running router; candidates: a synthetic $T/watch
VPN_SLICE_HOME="$T" VPN_SLICE_HTTP_PORT=20800 VPN_SLICE_SOCKS_PORT=20801 VPN_SLICE_PROBE_PORT=20802 /tmp/vpn-agent-bin/vpn-front   # the front in the foreground; without the port variables it takes the live ones
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpnctl list     # the agents and their schedule
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpnctl status   # what launchd holds of each; a stub launchctl first in PATH for start/stop/restart
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpnctl config   # the settings in effect; `config sense.restricted_ticks` — one value
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpnctl plugins  # the kinds with the plugin on of each, the jobs with launchd's state
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpnctl metrics  # the installation by numbers: neither root nor the lock
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpnctl events   # the journal of system events
# never: go run ./cmd/vpn-slice --dry-run    (without VPN_SLICE_HOME that is the live directory)
```

## Configuration

Nothing holds a constant but `internal/config`: a command asks `config.Get()`
for the settings in effect and takes the value from there, at the use site —
no package variable initialised from config, which would freeze the value
against a test. `defaults.toml` carries the tunables, the names and the paths;
`links.toml` the addresses, the versions and the identity a request carries.
What stays in code: printed messages, the formats of files and protocols,
xray's own vocabulary, the security invariants (the 0600 modes,
`outbound.secretKeys`, the `***` of `router.Redact`), and Jev.

The plugin machinery has its keys there too: `files.plugins` and `files.events`
(the two files it adds to the live directory), `events.keep`, and
`selector.jev_plugin` — the decider the installer turns on when it finds the
key and the endpoint of Jev. A plugin's name is a code name everywhere but
there: the installer is a script, so the one it enables is read from the TOML.

The live directory overrides any value through `config.toml`, key by key:
tables merge, scalars and arrays replace whole — but never `[install]` or
`[commands]`: the installer's directories and the programs root runs are the
embedded ones, since the live directory is the user's and must not point a
root daemon at a binary (`config.installerOwned`). A key the settings do not
carry, a value that does not fit, a syntax error — the file is left out
whole, said once on stderr, and the defaults stand. A sandbox names its ports
in the environment (`[sandbox.env]`): the API port only there, so a sandbox
without `VPN_SLICE_ROUTER_API_PORT` has no API. A test lays its own values
over everything with `t.Cleanup(config.Override("sense.probe_timeout = \"50ms\""))`;
a test in live mode sets `HOME` to a temp dir, so no test reads the user's
`config.toml`.

The launchd namespace is `install.namespace`: an agent's label is
`<namespace>.<name>[-suffix]` (`Settings.Agent(name).Label`), and the pf anchor
is `com.apple/` with the label of suffix `rtc` (`Settings.Anchor()`). The
installer renders `etc/<agent>.plist` with these values and takes every
constant of its own — directories, candidates, ports, the names of the live
files — from the built `vpnctl config`, so the TOML is parsed in one place;
the two values it needs before the build (where to look for Go, what to say
without it) it greps out of the embedded files. `e2e/run.sh` reads its links
the same way. When a constant is added: it goes into `defaults.toml` or
`links.toml` and into `Settings` — `TestNoDefaultIsZero` and
`TestWalkCoversTheFiles` fail on a key without a value or a field without a
key — and the code reads it through `config.Get()`.

A command run by hand on the live directory (no `VPN_SLICE_HOME`) without
`--dry-run` re-execs itself through `sudo`: only root restarts the daemon or
writes the files its agents own (`appdir.NeedRoot`, `appdir.Elevate`).

`--dry-run` does everything except replacing live files and restarting the router;
`vpn-slice` and `sub-update` leave the candidate behind as `*.new` for
inspection, `vpn-select` and `vpn-sense` leave nothing. `vpn-select` and
`vpn-sense` skip the tick without a running router (exit 0). The lock is
blocking: a command waits for the agents with a line on stderr — `vpnctl stop`
and `restart` excepted: they cut the tick instead.

## Invariants

1. **Validate before replace, and the replace is a transaction.** A candidate
   config is written as `config.new.json`, accepted only after `xray run -test`
   succeeds, and only then applied. A candidate that differs from the live
   config in `routing.rules` alone (`xrayconfig.SameButRules`: everything else
   compared as JSON) needs no restart — every outbound its rules name is
   running — and is switched in through the router's API: `router.HotRules`
   runs `xray api adrules` with the candidate's routing (`xrayconfig.Routing`:
   the rules with the balancers they name, the call replacing both whole or
   none). `config.json` is replaced only after the router took the rules, so a
   process killed in between leaves the router ahead of its file, which
   `slice.OutOfDate` sees on the next tick — never a file the router never
   got; a file that cannot be replaced puts the old rules back. A router that
   is down, one built before the API, or an API that refuses sends the
   candidate down the restart: it is renamed over `config.json` and the
   router restarted.
   Until the router is up on it the previous config stays linked as
   `config.json.prev`; a restart that does not get there puts it back and
   restarts again (`slice.ErrNotApplied`), a rejected candidate never touches
   the live files (`slice.ErrRejected`). Callers keep disk and router agreeing:
   `sub-update` restores `server.json.prev` on any apply failure, `vpn-select`
   restores the previous `selected.json`, `vpn-sense` the previous `hosts` and
   `domain-pins.json`. A process killed between its own save and its Apply
   leaves the router on a config the files no longer describe, so `vpn-select`
   and `vpn-sense` ask `slice.OutOfDate` — the live config against what the
   files build — at the start of a tick and apply first when they differ. A
   `replace` cut between its rename and the router's restart leaves
   `config.json.prev` behind with the router on the config it ran — a file the
   comparison would call current: while the link is there `OutOfDate` says out
   of date, and `replace` then takes the restart, never the hot path.
   Never write `config.json` directly.
2. **Tags are identities — with a record of the server.** `subscription.Parse`
   tags outbounds `sova-<cc>[-n]` after sorting by (address, port as text,
   network, identity). The sort key and the numbering rule must not change: a
   renumbered server is a different outbound, which restarts the router. Because
   the subscription can still renumber (a new server with a smaller address
   shifts the suffixes), every pin keeps `outbound.Identity` of its server (the
   outbound without address and tag): `pin.State.Target` and
   `domainpin.Pins.Routed` treat a tag that now names another server as gone.
   A rotation that only reorders servers is still `Rotated` (compared as a set
   of identities): it must not restart the router.
3. **Pinned or balanced.** With a valid `selected.json` the hosts rule targets the
   pinned `outboundTag` and there is no observatory. Without a pin (or a stale one
   whose tag left the list) the leastPing balancer over every server is generated,
   exactly as before `vpn-select` existed — with a `blackhole` outbound as its
   `fallbackTag`: while the observatory knows no live server, listed traffic is
   blocked, never sent direct. A `domain-pins.json` entry refines one listed
   domain to its own server: its rule precedes the hosts rule, only listed
   domains are pinned, and a pin whose tag left the server list falls back to the
   shared target.
4. **Selection must not thrash.** The decider is a plugin of the kind
   select-server — `jev.Decider` where `plugins.json` names it, the parameters
   (`selector.DefaultDecider`) otherwise — resolved through
   `plugin.ReadActive` at every tick and held in no package variable; the
   same goes for the source of the server list (`subscription.Source`,
   `subscription-sova` by default) and the way servers and paths are measured
   (`probe.Observer`, `observatory-tcp` by default). Jev is asked only about
   the shortlist of the best-measured alive servers, never the whole list: on
   ~30 near-identical servers it names a different leader on every call. A
   healthy pin is never replaced, inside the shortlist or out of it — every
   switch is another exit address under whatever rides the tunnel — and Jev is
   not asked about one at all, not in a rehearsal either; only a measured
   failure moves it, at once, and a Jev failure then never drops it silently.
   The shortlist ranks by latency first; a failure history only breaks ties,
   since a history that outranked latency would pin a clean server forever and
   ban one
   that failed once.
5. **Probes go through the router.** The end-to-end probe requests a host from
   the hosts list via the router's proxy, never directly (a direct request
   would pass with a dead tunnel), and so does the Jev client.
6. **Nothing secret leaves the machine except to its destination.** `server.json`,
   `config.json`, candidates, `sub-url` and `typesafe-api-key` carry credentials
   and tokens: create them 0600, never print or log them, never put them in a
   Jev request. `domain-pins.json` is 0600 too (it carries probe URLs).
   `plugins.json` and `events.jsonl` carry no secret and no destination —
   tags, counts and verdicts only (`TestEventsCarryNoDestinations`,
   `TestMetricsCarryNoDestinations`); a key given to `vpnctl plugins use
   --token` is written to its 0600 file before the command asks for sudo and
   is left out of the arguments it hands to sudo (`appdir.ElevateArgs`).
   Errors that reach a log carry neither: `subscription.Fetch` unwraps
   `*url.Error`, `jev.HTTPError` hides the key, `slice.Apply` prints xray's
   diagnosis through
   `router.Redact` with `outbound.Secrets`. The Jev payload is built in
   `selector.buildState` and `selector.buildCriteria`: tags, numbers, the user's
   `select-policy` text, and transport/security names off a fixed list
   (`other` otherwise); keep it an allowlist — `TestCriteriaAreAnAllowlist`
   pins the key set.
7. **One writer at a time.** Every command takes `Paths.Lock()` (flock) before
   touching the live directory; `slice.Apply` and `subscription.Update` assume the
   caller holds it. New entry points must do the same. The two that write nothing
   of the live directory take none: the lifecycle plugin's `Stop` and
   `Restart` cut a tick in flight rather than wait for it, and the tick a
   restart starts takes the lock itself. What a cut tick saved without
   applying, the next one applies first
   (`slice.OutOfDate`); a tick takes the lock for its whole run, probes and sweeps
   included, which is why the installer loads the timer agents last. `vpnctl
   plugins use` and `forget` take the lock once and start the consumers of the
   kind inside it through the Supervisor contract, which takes none: the lock
   does not nest.
8. **launchd has no shell, and the daemons are root.** Agents see neither
   `/opt/homebrew` nor `/usr/local` in PATH and no environment variables:
   `install.sh` records the xray it copies into the root-owned directory in
   `xray-path`, the API key comes from a file, and the Jev client goes through
   the router's proxy (the Jev endpoint answers 451 outside its regions). The
   plists carry the owner's `HOME`: that is how root finds the user's live
   directory (`appdir.New`). What root runs must be root's: a root process of
   the live directory runs an xray only from `install.bin_dir` of the
   configuration — `router.FindXray` refuses any other `xray-path` and looks nothing up in
   PATH — because the live directory is the user's. What root writes there
   goes back to the owner (`appdir.ownLike`: `WriteAtomic`, the lock file,
   `appdir.Touch`), so `hosts` and the logs stay the user's to edit and read;
   every daemon makes its own log the owner's at the start of a tick
   (`appdir.TouchLog`), since a log launchd creates is root's and 0644. A
   sandbox (`VPN_SLICE_HOME`) is unprivileged and read in one place
   (`config.Sandbox`): the user's launchd domain and plists
   (`appdir.LaunchdDomain`, `appdir.Plist`), the sandbox variables
   (`config.SandboxValue`) read only there, and pf never touched.
9. **Messages are part of the contract.** The Russian and English strings printed
   by the commands appear in logs people grep; keep the wording when refactoring
   and mirror changes in README.md. The usage of a command is the `Usage` of
   its manifest: `vpnctl help <command>` prints it, and the plugin that owns
   the command keeps it.
10. **Sense flips on evidence only.** `vpn-sense` adds a domain to `hosts`
    only after `RestrictedTicks` consecutive ticks in which the direct request
    failed (or answered >= 400, or answered honestly but its body stalled —
   shields shape traffic while leaving the status clean) while the same
   request through the router answered and moved its body (answered: a
   website-like status, or the host's own refusal of a bare root request —
   400, 401, 404, all a CDN or an API host gives at `/`; a 403 is no answer,
   block pages and WAFs give it). The request is the one the browser makes
   of the root, and when the root is a single-page app's shell — a small page
   naming a same-origin script, else a stylesheet — it is that file instead
   (`shellAsset`): the shell of a few hundred bytes passes under a shield,
   the bundle that renders it stalls, and the pin carries the bundle's URL;
   a config xray
    rejects, or one the router cannot be restarted on, rolls the managed hosts
    section back. One exception, deliberate: when the direct path is restricted
    and the router cannot serve the domain at all, a sweep of the servers that
    finds one that does flips the domain at once — the sweep's answer is the
    evidence; a transport error on either path gets one repeat first. Without
    a running router the tick is skipped. The section spans from the auto
    marker (a line of its own) to the end of `hosts`, `sense-state.json` is
    its source of truth, its dated lines missing from the state are adopted
    rather than dropped, and a line appended by hand below the marker (it
    carries no date) is moved above it instead of being erased. `-domain`
    lines in `watch` are exclusions: a flipped or pinned one is released
    (out of the section and the pins) and never a candidate again. Every
    flipped domain is pinned to the server that answered it
    (domain-pins.json), with the URL it was measured with: one site, one
    exit address, changed only on measured failure; a pin whose domain has
    no rule of its own (it left the hosts list, or only a broader manual
    rule covers it) is dropped; when the global pin changes, all pins are
    verified that tick and a pin whose server died re-points to the global
    target with one probe before any sweep. A sweep is at most one per tick,
    a domain whose last sweep was empty waits `sweepCooldown` (twice
    `SilentCooldown`, so the clock outlasts the silent one) before it takes
    the budget again, and a broken sweep is reported on stderr. A domain that
    answers directly is «доступен» whatever the router answered: its counter
    resets and it waits out `HealthyCooldown`.
11. **The front fails over per request, xray decides.** `vpn-front` owns the
    client ports and speaks only proxy protocol to xray: a destination goes to
    the ordinary inbound first and is asked again through `probe-in` only
    when the direct path did not serve it — the dial failed, or the tunnel
    died or stayed silent after the client spoke — with everything the client
    sent replayed; a request that must not be sent twice (a POST over plain
    http) is not replayed, only its verdict kept — and judged by a tunnel
    that dies alone, never by silence: a server still reading the body is
    no failure of the path. A plain http connection carries one request —
    the server gets `Connection: close` and the `Host` of the request-target
    — so a reused proxy connection never carries a request to another
    request's origin, and the front and xray decide by the same name. A
    listed host and a
    `-domain` exclusion of `watch` are xray's alone: a fallback would ride
    around a domain pin, or the user's exclusion. One chain at a time per
    host: requests that arrive while the first is being proved wait for its
    verdict and follow it. A host the direct path failed rides the target for
    15 minutes without a new attempt; an IP literal is never remembered (xray
    routes it by the name it sniffs). The journal counts the front's
    `probe-in` lines like any other: a host that rides the target leaves no
    other line, and its visits must still gather into a candidate. The front
    writes nothing and takes no lock: it reads `hosts` and `watch`, which
    every writer replaces by rename (or an editor rewrites in place: the size
    and the time are compared too).
12. **The TUN catches RTC packets only.** No application sends UDP through a
    system proxy, so a pf rule — `rtc.Ports.Rule`, anchor `com.apple/*` where
    the system's main ruleset already looks — routes outbound IPv4 UDP to the
    ports of `rtc` into the router's `tun-in`, and the config sends everything
    arriving there to the same target as the probe. Nothing else is touched:
    no route, no resolver, no default route change, and no private,
    link-local, loopback or multicast destination (`lan_table` and `lan` of `[rtc]`); a dead
    router costs RTC its VPN and nothing else. The device is in the config
    exactly while `rtc` has a port (so its arrival and departure restart the
    router like any config change), and the anchor follows the config the
    router runs: `slice.syncCapture` loads the rule after every restart that
    landed — a rollback included — drops it when the config has no device, and
    `slice.SyncCapture` does the same at the start of every tick without a
    restart (pf forgets its rules at a reboot; a ports-only edit changes the
    rule, not the config), and `slice.Capture` — `vpn-slice --capture`, the
    installer's last step before it loads the timer agents — does it waiting
    for nothing but the lock (free: no timer agent is loaded yet), the
    router's ports and the device. The rule loads only with
    the device up (`rtc.DeviceUp`; Apply waits for it after the ports, and a
    router that never brings it is rolled back). `rtc.rule` is the rule loaded
    last: equal to what the ports build, with the anchor in place and pf on,
    nothing is reloaded. The anchor is read from pfctl's stdout alone
    (`router.CaptureState`): an anchor nothing was loaded into yet gets "Anchor
    '…' not found." on stderr and exit 0, and a notice read as a rule passed
    for a loaded capture — with the stamp equal to the rule, none ever loaded.
    Only root creates the device: an apply with the device by anyone
    else is refused before a live file is touched, and a sandbox never touches
    pf at all — its anchor would be the live one's. A pf failure is reported
    and never fails the apply: the router is up, only the capture is missing.

## Working without touching the live router

The user's machine runs these agents for real. While developing:

- point commands at a throwaway directory with `VPN_SLICE_HOME`, copy only
  `hosts` / `server.json` / `sub-url` there, and delete it afterwards — not
  `rtc`: a sandbox never touches pf, and an apply with `rtc` without root is
  refused (a `--dry-run` with `rtc` still builds the device into the
  candidate, the way to `xray run -test` it). `install.sh` unsets
  `VPN_SLICE_HOME` on purpose — it always installs into the owner's home and
  needs root (`sudo ./install.sh`);
- such a run may also move the ports and the Jev endpoint — the front's
  `VPN_SLICE_HTTP_PORT`, `VPN_SLICE_SOCKS_PORT`, xray's own
  `VPN_SLICE_ROUTER_HTTP_PORT`, `VPN_SLICE_ROUTER_SOCKS_PORT` (ten above the
   front's unless named), `VPN_SLICE_PROBE_PORT`, and `VPN_SLICE_JEV_URL`, read
   through `config.SandboxValue` only when `VPN_SLICE_HOME` is set, so the live
  directory never sees them; `VPN_SLICE_ROUTER_API_PORT` is read the same way
  but has no live fallback: a sandbox that names none has no API at all, since
  it would otherwise replace the rules of the live router. Name them
  all for `vpn-front`: it takes the live ports otherwise, and fronts the
  live xray with the sandbox's `hosts`. They still restart real agents: a
  stub `launchctl` first in `PATH` stays mandatory;
- the end-to-end tests never run on the machine: `e2e/run.sh` cross-compiles
  the commands and the test binary and runs them in an Alpine container
  without a network, xray mounted read-only — `TestMain` refuses the host.
  Nothing they start, write or listen on reaches the machine;
- use `--dry-run` for anything that would otherwise rename or restart;
- to exercise a full apply path, put a stub `launchctl` (a script that logs its
  arguments and exits 0) first in `PATH` so no real agent is restarted; pf is
  never reached from a sandbox, the anchor functions are the router tests'
  (`stubPfctl`);
- never run `install.sh` or `launchctl` as part of a test; `install.sh` is the
  cutover and is run deliberately, once, at the end;
- do not read `~/.config/vpn-slice/slice.log` or `front.log`: they list the
  user's destinations.

## When changing the config builder or the subscription parser

Prove equivalence on real data rather than trusting the unit tests. Build the
previous version outside the tree (`git archive <rev> | tar -x -C /tmp/old`),
give each version its own throwaway copy of the live directory (both write
`config.new.json`, so one directory would overwrite the other result), run both
`vpn-slice --dry-run` with a stubbed `launchctl` first in `PATH`, then compare
`jq -S . old/config.new.json | shasum` with `jq -S . new/config.new.json | shasum`.
Outbound objects may differ in key order; they must not differ in content.
Delete both directories afterwards.

Validate a builder change against the real xray too: `xray run -test -config`
on a synthetic config (fake UUIDs, no credentials) in a temp directory is safe
and is the only check that the installed xray accepts a new field.

## Tests

Each package has table-driven tests next to the code; they use no network beyond
`httptest` and a loopback listener, and never the real live directory, key or
subscription — nor the live router's ports: a test that needs `router.Up`
moves the router's ports to its own loopback port with
`config.Override("ports.router_http = …")` (xray's own, not the front's:
the front answers whether or not xray runs), a test that needs `FindXray`
writes a fake binary and records it in `paths.Xray`, a test that reaches
`router.Restart` puts a stub `launchctl` first in `PATH`, a test of the pf
anchor a stub `pfctl` (`stubPfctl` in the router tests — it answers an anchor
nothing was loaded into with the real one's notice on stderr and exit 0). The
launchd domain and the plist path follow the mode: the tests stub plists under
a sandbox's `HOME`.

The registry is state a test names too: `t.Cleanup(plugin.Override(…))` makes
it exactly the manifests of the test — `plugin.Core()` among them keeps the
kernel's own `config` command — and `plugins.RegisterAll()` under that Override
gives the built-in set; `internal/launchdstub` is the launchctl stub (a log of
its calls, the answers to `print`, a plist under a sandbox's HOME). A kind's
contract is exercised through a fake of the test's own (`fakeDecider`,
`fakeSource`, `silentObserver`); a test that needs the real plugin set lives
in an external test package (`selector_test`), since a package cannot import
what imports it.

The capture's apply paths run in the slice tests as root would on a machine
with the device: the stub sets `euid`, `sandboxed` and `deviceUp`, and a test
of the trusted xray sets `euid` and overrides `install.bin_dir` in the router
tests. A test of the hot path names `VPN_SLICE_ROUTER_API_PORT` and stubs `routerUp` and
`rulesHot` (the slice tests); `router.HotRules` itself runs against a fake
xray (`fakeAPI` in the router tests). No test pokes a package variable to
change a constant: the constants are the configuration, and a test changes
them with `config.Override`. A test that runs in live mode puts the live
directory under a `HOME` of its own (see `ownHome` in the appdir tests), so
no test reads the user's `config.toml`. Tests that build a config without a pin write a placeholder
`observatory-url` into their sandbox, and a test of the Jev call writes
`jev-url` (or, in a sandbox, names `VPN_SLICE_JEV_URL`).
`.invalid` names go to the system resolver: use `127.0.0.1` and a closed port
for failures. Sense
refuses reserved TLDs (`invalid`, `example`, `test`, ...), so test domains are
`*.example.com`. Add a test for every new edge case (missing file, bad JSON,
HTTP error, rejected config, Jev failure) and keep `go test -race` green: the
selector and the probe pool run concurrently. Tests of a verdict compare files
before and after, not a substring the fixture happens to contain.

The end-to-end tests (`e2e/`, run by `e2e/run.sh`) are the next layer: the
real binaries of the four commands and a real xray — the version `brew`
installs, downloaded once and checked against the release's checksum — in a
container without a network. Each test gets a sandbox: its own live directory,
`HOME`, `TMPDIR` and `PATH` (a stub `launchctl` and nothing else, so the real
one is unreachable), the router's ports and its API moved through the sandbox
variables. The stub does what launchd would — stops the running xray, starts
one on `config.json`, prints its pid — with fault markers for a router that
dies on the new config, for a refused kickstart, and for an API that refuses
(`api-refused`: xray-path names a wrapper around the real xray that fails
every `api` call, so a rules-only change takes the restart). A hot apply is
asserted with `rulesApplied`: the line, the same pid, no kickstart. The "VPN
servers" are stand-ins,
an xray that takes vless and hands the connection to an exit of the test, so
a test sees which server carried a domain; the subscription panel and Jev are
`httptest` servers. The stub runs the front of a sandbox too, on the sandbox's
client ports: every request a test makes goes through it, the way the
machine's do, and what it logs goes through the same search for secrets. Every
sandbox checks on its way out that the files with
credentials are 0600 and that no secret (user ids, the API key, the
subscription token) reached a command's output, `slice.log` or the launchctl
log. Run them after a change to the builder, the transactions, the selector's
or sense's flow — anything the unit tests only stub. What they do not carry:
the race detector (a cross-compiled binary has no cgo), the macOS `ioreg` (the
container has a fixed one), and a healthy pinned server (https through a
tunnel to a plain origin always fails there), so a healthy pin outside the
shortlist stays the unit tests' to cover. Nor do they carry pf or a tun device
(the container has neither, and its sandboxes carry no `rtc`): the capture is
the unit tests' and the machine's to prove, like the root paths — the chown of
`ownLike`, the real `sudo` of `Elevate`.
