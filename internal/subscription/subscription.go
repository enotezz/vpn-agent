// Package subscription refreshes server.json from the SOVA subscription.
package subscription

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/router"
	"vpn-agent/internal/slice"
)

// The patterns of the panel's own formats are compiled once: no test
// overrides them, so a package-level compile cannot freeze a stale value.
var (
	// Entries the panel marks as unusable for this client.
	skipRemarks = regexp.MustCompile(config.Get().Subscription.RemarkSkip)

	hwidValue = regexp.MustCompile(config.Get().Subscription.HWIDPattern)

	// A regional-indicator pair in the remarks names the exit country.
	flagPair = regexp.MustCompile(config.Get().Subscription.FlagPattern)
)

// Verdict compares the fetched list with the live one.
type Verdict int

const (
	Changed   Verdict = iota // other servers
	Unchanged                // the same list
	Rotated                  // the same servers behind other addresses
)

// String is the Russian name of the verdict, as sub-update prints it.
func (v Verdict) String() string {
	switch v {
	case Unchanged:
		return "без изменений"
	case Rotated:
		return "только ротация адресов"
	default:
		return "список изменён"
	}
}

// Options are the user's knobs of Update; the rest are test seams.
type Options struct {
	// DryRun fetches and stages the list but replaces nothing and restarts nothing.
	DryRun bool

	// Force takes an address rotation at once, whatever the age of the list.
	Force bool

	// Source is where the list comes from; nil is the plugin of the kind
	// subscription the owner turned on — SOVA unless. A test names its own.
	Source Source

	apply func(*appdir.Paths, io.Writer, io.Writer) error // defaults to slice.Apply
	alive func([]outbound.Server) bool                    // defaults to one handshake per server
}

// Update fetches the server list from the source and, when the list changed,
// installs it and rebuilds the router. The caller holds the lock of paths.
func Update(paths *appdir.Paths, o Options, stdout, stderr io.Writer) error {
	apply := o.apply
	if apply == nil {
		apply = func(p *appdir.Paths, so, se io.Writer) error { return slice.Apply(p, slice.Options{}, so, se) }
	}
	source := o.Source
	if source == nil {
		source = SourceFor(paths, stderr)
	}
	alive := o.alive
	if alive == nil {
		sub := config.Get().Subscription
		alive = func(servers []outbound.Server) bool {
			// The liveness check bounds one handshake to every current server.
			results := probe.ObserverFor(paths, io.Discard).ConnectAll(servers, sub.LivenessSamples, sub.LivenessTimeout, sub.LivenessWorkers)
			return slices.ContainsFunc(servers, func(s outbound.Server) bool { return results[s.Tag()].Alive() })
		}
	}

	// A backup left behind means the last run died between replacing the list
	// and applying it: the router may still run on the old one. The list goes
	// back to the last applied state; the fetch below brings the new one
	// again. A rehearsal renames nothing: it only says so, and reads the
	// backup as the live list, the way the real run would.
	interrupted := appdir.FileExists(paths.ServersPrev)
	switch {
	case interrupted && o.DryRun:
		fmt.Fprintln(stderr, "sub-update: dry run: прошлый запуск оборвался на замене списка, настоящий прогон вернул бы прежний список")
	case interrupted:
		if err := os.Rename(paths.ServersPrev, paths.Servers); err != nil {
			return fmt.Errorf("прошлый запуск оборвался на замене списка, вернуть прежний %s не удалось: %w", paths.Servers, err)
		}
		fmt.Fprintln(stderr, "sub-update: прошлый запуск оборвался на замене списка, прежний список возвращён")
	}

	body, err := source.Fetch(context.Background(), paths)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return errors.New("пустой ответ")
	}
	servers, err := source.Parse(body)
	if err != nil {
		return err
	}
	if err := WriteServers(paths.ServersNew, servers); err != nil {
		return err
	}
	liveList := paths.Servers
	if interrupted && o.DryRun {
		liveList = paths.ServersPrev
	}
	current, _ := outbound.Load(liveList) // unreadable or empty: no list to compare against
	if current != nil && !isList(liveList) {
		current = nil // a hand-written single object: the fetched list replaces it and takes shape
	}

	skipped := false
	switch VerdictOf(current, servers) {
	case Unchanged:
		skipped = true
		fmt.Fprintln(stdout, "sub-update: без изменений")
	case Rotated:
		// A rotation waits for the weekly window while the current addresses
		// still answer. A provider that moved, or addresses that stopped
		// answering, cannot wait: the hosts list would ride dead servers
		// for days behind a benign "без изменений". A source that does not
		// rotate — the owner's own list — is a change like any other.
		if !source.Rotates() || o.Force || rotationStale(modTime(paths.Servers)) || (current != nil && !alive(current)) {
			break
		}
		skipped = true
		fmt.Fprintln(stdout, "sub-update: без изменений (в подписке только ротация адресов)")
	}
	if skipped {
		os.Remove(paths.ServersNew)
		// launchd holds the router's log fd: an oversized slice.log is rotated
		// through a rebuild, which restarts the router anyway. A list that is
		// about to be applied rotates it on the way; only a skipped list needs
		// a rebuild of its own.
		if router.Oversized(paths.Log) && !o.DryRun {
			return apply(paths, stdout, stderr)
		}
		return nil
	}
	if o.DryRun {
		fmt.Fprintf(stdout, "sub-update: dry run: %s, кандидат оставлен в %s\n", VerdictOf(current, servers), paths.ServersNew)
		return nil
	}

	// The new list replaces the old one only if the router ends up running on
	// it (vpn-slice validates before touching anything, and puts the old
	// config back when the router cannot restart); otherwise the previous
	// list is restored, so the list and the router keep describing the same
	// servers.
	hadPrev := appdir.FileExists(paths.Servers)
	if hadPrev {
		if err := copyFile(paths.Servers, paths.ServersPrev); err != nil {
			return err
		}
	}
	if err := os.Rename(paths.ServersNew, paths.Servers); err != nil {
		return err
	}
	if err := apply(paths, stdout, stderr); err != nil {
		var restore error
		note := "списка до этого не было, файл удалён"
		if hadPrev {
			note = "прежний список оставлен"
			if restore = os.Rename(paths.ServersPrev, paths.Servers); restore != nil {
				note = "прежний список вернуть не удалось: " + paths.ServersPrev
			}
		} else {
			restore = os.Remove(paths.Servers)
		}
		fmt.Fprintf(stderr, "sub-update: %s, %s\n", verdictOn(err), note)
		if restore != nil {
			return errors.Join(err, fmt.Errorf("откат списка не удался: %w", restore))
		}
		return err
	}
	os.Remove(paths.ServersPrev)
	fmt.Fprintln(stdout, "sub-update: список серверов обновлён и применён")
	plugin.Emit(paths, plugin.EvServersChanged, "sub-update", fmt.Sprintf("%s servers=%d", VerdictOf(current, servers), len(servers)))
	return nil
}

// verdictOn names why the router does not run on the new list.
func verdictOn(err error) string {
	switch {
	case errors.Is(err, slice.ErrRejected):
		return "новый список серверов отвергнут"
	case errors.Is(err, slice.ErrNotApplied):
		return "роутер не поднялся на новом списке"
	default:
		return "новый список не применён"
	}
}

// rotationStale reports whether the list is old enough for a rotation: the
// panel resolves some hostnames to a rotating pool, so back-to-back fetches
// differ in "address" only, which is no reason to drop the router's
// connections, and subscription.rotation_age is how long the old addresses
// ride — unless they stop working, see Update. A modification time in the
// future (a clock that jumped) counts as stale: it must not keep the old
// addresses for another week.
func rotationStale(modified time.Time) bool {
	return time.Since(modified) >= config.Get().Subscription.RotationAge || modified.After(time.Now())
}

// ReadSubURL returns the subscription URL: the one non-empty line of the
// file, BOM aside. It must be an https URL; plain http is accepted to a
// panel on this machine only. The URL is a personal token, so the errors
// name the file, never the content.
func ReadSubURL(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("нет %s (URL подписки, см. README)", path)
		}
		return "", err
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\uFEFF"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		return "", fmt.Errorf("%s: нужна одна строка с URL подписки, в файле строк %d", path, len(lines))
	}
	sub := lines[0]
	u, err := url.Parse(sub)
	loopback := err == nil && (u.Hostname() == "localhost" || func() bool {
		addr, perr := netip.ParseAddr(u.Hostname())
		return perr == nil && addr.IsLoopback()
	}())
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && loopback)) {
		// The token and the machine's HWID travel with every request: in the
		// clear only to a panel on this machine.
		return "", fmt.Errorf("%s: URL подписки должен начинаться с https://", path)
	}
	return sub, nil
}

// HardwareID returns IOPlatformUUID: the panel only serves the real list to a
// request carrying it.
func HardwareID() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), config.Get().Subscription.HWIDTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, config.Get().Commands.Ioreg, "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return "", fmt.Errorf("ioreg: %w", err)
	}
	if id := parseHWID(out); id != "" {
		return id, nil
	}
	return "", errors.New("IOPlatformUUID не найден")
}

func parseHWID(out []byte) string {
	if m := hwidValue.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

// Fetch downloads the subscription. The URL is a personal token, so it never
// appears in the returned error: net/http wraps it into a *url.Error verbatim,
// and the error ends up in a world-readable log. A redirect is followed only
// within the subscription's host: X-HWID is this machine's name, and it goes
// to the panel and nowhere else.
func Fetch(sub, hwid string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, sub, nil)
	if err != nil {
		return nil, errors.New("неверный URL в sub-url")
	}
	cfg := config.Get()
	req.Header.Set("User-Agent", cfg.Links.UserAgent)
	req.Header.Set(cfg.Links.HWIDHeader, hwid)
	client := &http.Client{
		Timeout: cfg.Subscription.FetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			switch {
			case len(via) >= cfg.Subscription.MaxRedirects:
				return errors.New("слишком много редиректов")
			case !sameHost(via[0].URL, req.URL):
				return errors.New("редирект за пределы хоста подписки не выполняется")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return nil, uerr.Err
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// The cap is far above the real list, a few tens of kilobytes.
	return io.ReadAll(io.LimitReader(resp.Body, cfg.Subscription.MaxBody))
}

func sameHost(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && a.Host == b.Host
}

type subscriptionEntry struct {
	Remarks   string            `json:"remarks"`
	Outbounds []outbound.Server `json:"outbounds"`
}

type candidate struct {
	slug     string
	server   outbound.Server
	identity string // what the server is regardless of address and tag
	addr     string
	port     string
	network  string
}

// Parse turns the subscription into the outbounds of server.json.
func Parse(data []byte) ([]outbound.Server, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // numbers stay as written
	var entries []subscriptionEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("ответ не JSON: %w", err)
	}
	var list []candidate
	excluded := config.Get().Subscription.ExcludedCountries
	for _, e := range entries {
		if skipRemarks.MatchString(e.Remarks) {
			continue
		}
		vl, ok := firstVless(e.Outbounds)
		if !ok {
			continue
		}
		addr, port := vl.Endpoint()
		if addr == "" || addr == "0.0.0.0" {
			continue
		}
		// An excluded exit (RU by default) would win leastPing as the
		// nearest, and it breaks Discord.
		if s := slug(e.Remarks); slices.Contains(excluded, s) {
			continue
		}
		list = append(list, candidate{
			slug: slug(e.Remarks), server: vl, identity: outbound.Identity(vl), addr: addr, port: port, network: vl.Network(),
		})
	}
	// Tags are numbered in endpoint order, not subscription order: a reorder
	// upstream must not renumber servers, which would needlessly restart the
	// router. Two servers behind one endpoint are told apart by what they
	// are, so the order upstream still does not matter.
	slices.SortStableFunc(list, func(a, b candidate) int {
		return cmp.Or(
			strings.Compare(a.addr, b.addr),
			strings.Compare(a.port, b.port), // as text, like the Python it replaces: "443" < "80"
			strings.Compare(a.network, b.network),
			strings.Compare(a.identity, b.identity),
		)
	})
	prefix := config.Get().Xray.ServerTagPrefix
	seen := map[string]int{}
	servers := make([]outbound.Server, 0, len(list))
	for _, c := range list {
		seen[c.slug]++
		tag := prefix + "-" + c.slug
		if seen[c.slug] > 1 {
			tag += "-" + strconv.Itoa(seen[c.slug])
		}
		c.server["tag"] = tag
		servers = append(servers, c.server)
	}
	if len(servers) == 0 {
		return nil, errors.New("в подписке нет валидных серверов")
	}
	return servers, nil
}

func firstVless(outbounds []outbound.Server) (outbound.Server, bool) {
	for _, o := range outbounds {
		if o["protocol"] == "vless" {
			return o, true
		}
	}
	return nil, false
}

// slug is the exit country: the regional-indicator pair of the remarks as two
// letters, "xx" without one.
func slug(remarks string) string {
	flag := flagPair.FindString(remarks)
	if flag == "" {
		return "xx"
	}
	var s []rune
	for _, r := range flag {
		s = append(s, r-0x1F1E6+'a')
	}
	return string(s)
}

// WriteServers stores the list the way later runs read it: one indent space,
// numbers as written, readable by the owner only. Atomic: a candidate left
// behind by a dry run is rewritten with fresh credentials and 0600, whatever
// mode a chmod or an editor gave the old file.
func WriteServers(path string, servers []outbound.Server) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(servers); err != nil {
		return err
	}
	return appdir.WriteAtomic(path, bytes.TrimRight(buf.Bytes(), "\n"), 0o600)
}

// VerdictOf compares the live list with the fetched one. A live list that
// cannot be read counts as no list at all. Rotated means the same servers in
// any order and under any tags: a rotation that renumbers must not restart
// the router; whether a renumbered tag still names the pinned server is
// decided by the identity the pins keep.
func VerdictOf(current, next []outbound.Server) Verdict {
	switch {
	case current == nil:
		return Changed
	case reflect.DeepEqual(plains(current), plains(next)):
		return Unchanged
	case slices.Equal(identities(current), identities(next)):
		return Rotated
	default:
		return Changed
	}
}

// plains converts a list to generic JSON values (numbers as float64, key order
// gone).
func plains(servers []outbound.Server) []any {
	data, err := json.Marshal(servers)
	if err != nil {
		return nil
	}
	var list []any
	if err := json.Unmarshal(data, &list); err != nil {
		return nil
	}
	return list
}

// identities lists what every server is regardless of address and tag, sorted.
func identities(servers []outbound.Server) []string {
	out := make([]string, len(servers))
	for i, s := range servers {
		out[i] = outbound.Identity(s)
	}
	slices.Sort(out)
	return out
}

// isList reports whether server.json holds a JSON array rather than a single
// outbound: both shapes build a config, only the list is canonical.
func isList(path string) bool {
	data, err := os.ReadFile(path)
	return err == nil && bytes.HasPrefix(bytes.TrimSpace(data), []byte("["))
}

// copyFile copies src onto dst with its mode and modification time: the age of
// server.json is what the rotation window reads, and a rollback must not
// reset it. Atomic, and 0600 at most: the copy carries the same credentials.
func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := appdir.WriteAtomic(dst, data, info.Mode().Perm()&0o600); err != nil {
		return err
	}
	return os.Chtimes(dst, info.ModTime(), info.ModTime())
}

func modTime(path string) time.Time {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{} // older than any rotation age
	}
	return info.ModTime()
}
