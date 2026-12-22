# AGENTS.md

Guidance for coding agents working in this repository. README.md (Russian) is the
user-facing documentation and must stay in sync with behaviour.

## What this is

A local split-tunnel VPN router for macOS. An `xray` process listens on
`127.0.0.1:10800` (http) and `127.0.0.1:10801` (socks); targets listed in `hosts`
go through SOVA vless servers, everything else goes direct. Four Go commands
drive it, all stdlib-only (module `vpn-agent`, no third-party dependencies):

| Command | Job | Runs as |
|---|---|---|
|`vpn-slice`|rebuild `config.json` from `hosts` + `server.json`, validate, restart the router|on demand, and from the other three|
| `sub-update` | fetch the subscription, rebuild `server.json`, apply it | launchd, every 6 h |
| `vpn-select` | probe servers, let Jev (TypeSafe AI) pick one, pin it | launchd, every 10 min |
|`vpn-sense`|probe non-hosts domains, flip the restricted ones into `hosts`; sweep the servers for domains the target itself cannot serve and pin the answering one|launchd, every 30 min|

The live directory is `~/.config/vpn-slice/` (`VPN_SLICE_HOME` overrides it):
`hosts`, `server.json`, `config.json`, `selected.json`, `domain-pins.json`,
`sub-url`, `typesafe-api-key`, logs, `lock`. LaunchAgents live in
`~/Library/LaunchAgents/`.

## Layout

```
cmd/{vpn-slice,sub-update,vpn-select,vpn-sense}/main.go   flag parsing and exit codes only
internal/appdir        live paths, the flock, atomic write
internal/hosts         hosts list parsing and validation
internal/outbound      the vless outbound shape of server.json
internal/xrayconfig    the xray config builder
internal/router        xray lookup, `xray run -test`, launchctl restart, port wait, log rotation
internal/slice         Apply: build → validate → replace → restart (shared by all four)
internal/subscription  fetch, filters, tags, verdicts, rollback
internal/probe         TCP handshake metrics, end-to-end request through the router
internal/shop          private-xray sweep of every server for one URL; domain-pins.json
internal/jev           TypeSafe AI System One client (Choice)
internal/pin           selected.json: the pin, its history, the out-of-list counter
internal/selector      the decision flow of vpn-select
internal/sense         the auto-prober: journal+watch candidates, probe ticks, the managed hosts section
etc/                   hosts template, plist templates (@HOME@, @XRAY@), examples
install.sh             builds the binaries into the live dir and installs the agents
```

## Commands

```bash
go build ./... && go vet ./... && go test -race ./...   # the whole verification, ~3 s
gofmt -l .                                              # must print nothing
bash -n install.sh && plutil -lint etc/*.plist          # installer and agents
```

Safe manual checks (never against the real live directory, see below):

```bash
T=$(mktemp -d); cp ~/.config/vpn-slice/{hosts,server.json} "$T"/
go build -o /tmp/vpn-agent-bin ./cmd/...          # or: go run ./cmd/vpn-slice --dry-run
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpn-slice --dry-run
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/sub-update --dry-run   # needs $T/sub-url
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpn-select --dry-run    # needs TYPESAFE_API_KEY
VPN_SLICE_HOME="$T" /tmp/vpn-agent-bin/vpn-sense --dry-run     # probes $T/slice.log candidates
```

`--dry-run` does everything except replacing live files and restarting the router;
the candidate stays behind as `*.new` for inspection.

## Invariants

1. **Validate before replace.** A candidate config is written as `config.new.json`,
   accepted only after `xray run -test` succeeds, and only then renamed over
   `config.json` and the router restarted. `sub-update` keeps `server.json.prev`
   and restores it when the apply fails. Never write `config.json` directly.
2. **Tags are identities.** `subscription.Parse` tags outbounds `sova-<cc>[-n]`
   after sorting by (address, port as text, network). The sort key and the
   numbering rule must not change: a renumbered server is a different outbound,
   which restarts the router and invalidates `selected.json`.
3. **Pinned or balanced.** With a valid `selected.json` the hosts rule targets the
   pinned `outboundTag` and there is no observatory. Without a pin (or a stale one
   whose tag left the list) the leastPing balancer over every server is generated,
   exactly as before `vpn-select` existed. A `domain-pins.json` entry refines one
   listed domain to its own server: its rule precedes the hosts rule, only listed
   domains are pinned, and a pin whose tag left the server list falls back to the
   shared target.
4. **Selection must not thrash.** Jev is asked only about the shortlist of the
   best-measured alive servers, never the whole list: on ~30 near-identical
   servers it names a different leader on every call. A healthy pin is replaced
   only after `outOfListTicks` consecutive ticks outside the shortlist; an
   unhealthy one at once; a Jev failure never drops a healthy pin. The
   shortlist ranks by latency first; a failure history only breaks ties, since
   a history that outranked latency would pin a clean server forever and ban one
   that failed once.
5. **Probes go through the router.** The end-to-end probe requests a host from
   the hosts list via the router's proxy, never directly (a direct request
   would pass with a dead tunnel), and so does the Jev client.
6. **Nothing secret leaves the machine except to its destination.** `server.json`,
   `config.json`, candidates, `sub-url` and `typesafe-api-key` carry credentials
   and tokens: create them 0600, never print or log them, never put them in a
   Jev request. The Jev payload is built in `selector.buildState` and
   `selector.buildCriteria` from tags and numbers only; keep it an allowlist.
7. **One writer at a time.** Every command takes `Paths.Lock()` (flock) before
   touching the live directory; `slice.Apply` and `subscription.Update` assume the
   caller holds it. New entry points must do the same.
8. **launchd has no shell.** Agents see neither `/opt/homebrew` nor `/usr/local` in
   PATH and no environment variables: xray is looked up by absolute path, the API
   key comes from a file, and the Jev client goes through the router's proxy
   (api.jev.example.com answers 451 outside its regions).
9. **Messages are part of the contract.** The Russian and English strings printed
   by the commands appear in logs people grep; keep the wording when refactoring
   and mirror changes in README.md.
10. **Sense flips on evidence only.** `vpn-sense` adds a domain to `hosts`
    only after `RestrictedTicks` consecutive ticks in which the direct request
    failed (or answered >= 400, or answered honestly but its body stalled —
    shields shape traffic while leaving the status clean) while the same
    request through the router answered and moved its body; a config xray
    rejects rolls the managed hosts section back. The section spans from the
    auto marker to the end of `hosts`, and `sense-state.json` is its source
    of truth. Every flipped domain is pinned to the server that answered it
    (domain-pins.json): one site, one exit address, changed only on measured
    failure; when the global pin changes, all pins are verified that tick and
    a pin whose server died re-points to the global target with one probe
    before any sweep.

## Working without touching the live router

The user's machine runs these agents for real. While developing:

- point commands at a throwaway directory with `VPN_SLICE_HOME`, copy only
  `hosts` / `server.json` / `sub-url` there, and delete it afterwards;
- use `--dry-run` for anything that would otherwise rename or restart;
- to exercise a full apply path, put a stub `launchctl` (a script that logs its
  arguments and exits 0) first in `PATH` so no real agent is restarted;
- never run `install.sh` or `launchctl` as part of a test; `install.sh` is the
  cutover and is run deliberately, once, at the end;
- do not read `~/.config/vpn-slice/slice.log`: it lists the user's destinations.

## When changing the config builder or the subscription parser

Prove equivalence on real data rather than trusting the unit tests: run the
previous version (from `git`, with `VPN_SLICE_HOME`/`HOME` pointing at a copy of
the live directory and a stubbed `launchctl`) and the new `--dry-run`, then
compare `jq -S . old.json | shasum` with `jq -S . new.json | shasum`. Outbound
objects may differ in key order; they must not differ in content.

## Tests

Each package has table-driven tests next to the code; they use no network beyond
`httptest` and a loopback listener, and never the real live directory, key or
subscription. Add a test for every new edge case (missing file, bad JSON, HTTP
error, rejected config, Jev failure) and keep `go test -race` green: the selector
and the probe pool run concurrently.
