// Package subscription refreshes server.json from the SOVA subscription.
package subscription

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/router"
	"vpn-agent/internal/slice"
)

const (
	// The panel serves the subscription to the desktop client's User-Agent.
	userAgent = "Happ/4.8.3/266/darwin/arm64"

	fetchTimeout = 80 * time.Second

	// maxBody caps the download; the real list is a few tens of kilobytes.
	maxBody = 16 << 20

	// The panel resolves some hostnames to a rotating pool, so back-to-back
	// fetches differ in "address" only: not a reason to drop the router's
	// connections. Rotated addresses are picked up at most this often.
	rotationAge = 7 * 24 * time.Hour
)

var (
	// Entries the panel marks as unusable for this client.
	skipRemarks = regexp.MustCompile(`(?i)не поддерж|HWID`)

	hwidValue = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]*)"`)

	// A regional-indicator pair in the remarks names the exit country.
	flagPair = regexp.MustCompile(`[\x{1F1E6}-\x{1F1FF}]{2}`)
)

// Verdict compares the fetched list with the live one.
type Verdict int

const (
	Changed   Verdict = iota // other servers
	Unchanged                // the same list
	Rotated                  // the same servers behind other addresses
)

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

type Options struct {
	// DryRun fetches and stages the list but replaces nothing and restarts nothing.
	DryRun bool

	apply      func(stdout, stderr io.Writer) error // defaults to slice.Apply
	hardwareID func() (string, error)               // defaults to HardwareID
}

// Update fetches the subscription and, when the list changed, installs it and
// rebuilds the router. The caller holds the lock of paths.
func Update(paths *appdir.Paths, o Options, stdout, stderr io.Writer) error {
	apply := o.apply
	if apply == nil {
		apply = func(so, se io.Writer) error { return slice.Apply(paths, slice.Options{}, so, se) }
	}
	hardwareID := o.hardwareID
	if hardwareID == nil {
		hardwareID = HardwareID
	}

	sub, err := ReadSubURL(paths.SubURL)
	if err != nil {
		return err
	}
	hwid, err := hardwareID()
	if err != nil {
		return err
	}
	// launchd holds the router's log fd: an oversized slice.log is rotated
	// through a rebuild, which restarts the router anyway.
	if router.Oversized(paths.Log) && !o.DryRun {
		if err := apply(stdout, stderr); err != nil {
			return err
		}
	}

	body, err := Fetch(sub, hwid)
	if err != nil {
		return fmt.Errorf("запрос подписки не удался: %w", err)
	}
	if len(body) == 0 {
		return errors.New("пустой ответ")
	}
	servers, err := Parse(body)
	if err != nil {
		return err
	}
	if err := WriteServers(paths.ServersNew, servers); err != nil {
		return err
	}
	current, _ := outbound.Load(paths.Servers) // unreadable or empty: no list to compare against
	if current != nil && !isList(paths.Servers) {
		current = nil // a hand-written single object: the fetched list replaces it and takes shape
	}

	switch VerdictOf(current, servers) {
	case Unchanged:
		os.Remove(paths.ServersNew)
		fmt.Fprintln(stdout, "sub-update: без изменений")
		return nil
	case Rotated:
		if time.Since(modTime(paths.Servers)) < rotationAge {
			os.Remove(paths.ServersNew)
			fmt.Fprintln(stdout, "sub-update: без изменений (в подписке только ротация адресов)")
			return nil
		}
	}
	if o.DryRun {
		fmt.Fprintf(stdout, "sub-update: dry run: %s, кандидат оставлен в %s\n", VerdictOf(current, servers), paths.ServersNew)
		return nil
	}

	// The new list replaces the old one only if xray accepts the config built
	// from it (vpn-slice validates before touching anything); otherwise the
	// previous list is restored.
	hadPrev := fileExists(paths.Servers)
	if hadPrev {
		if err := copyFile(paths.Servers, paths.ServersPrev); err != nil {
			return err
		}
	}
	if err := os.Rename(paths.ServersNew, paths.Servers); err != nil {
		return err
	}
	if err := apply(stdout, stderr); err != nil {
		note := "списка до этого не было, файл удалён"
		if hadPrev {
			os.Rename(paths.ServersPrev, paths.Servers)
			note = "прежний список оставлен"
		} else {
			os.Remove(paths.Servers)
		}
		fmt.Fprintf(stderr, "sub-update: новый список серверов отвергнут, %s\n", note)
		return err
	}
	os.Remove(paths.ServersPrev)
	fmt.Fprintln(stdout, "sub-update: список серверов обновлён и применён")
	return nil
}

// ReadSubURL returns the subscription URL, whitespace stripped.
func ReadSubURL(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("нет %s (URL подписки, см. README)", path)
		}
		return "", err
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, string(data)), nil
}

// HardwareID returns IOPlatformUUID: the panel only serves the real list to a
// request carrying it.
func HardwareID() (string, error) {
	out, _ := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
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
// and the error ends up in a world-readable log.
func Fetch(sub, hwid string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, sub, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("X-HWID", hwid)
	resp, err := (&http.Client{Timeout: fetchTimeout}).Do(req)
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
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
}

type subscriptionEntry struct {
	Remarks   string            `json:"remarks"`
	Outbounds []outbound.Server `json:"outbounds"`
}

type candidate struct {
	slug                string
	server              outbound.Server
	addr, port, network string
}

// Parse turns the subscription into the outbounds of server.json.
func Parse(data []byte) ([]outbound.Server, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // numbers stay as written
	var entries []subscriptionEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("ответ не JSON: %v", err)
	}
	var list []candidate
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
		// An RU exit would win leastPing as the nearest, and it breaks Discord.
		if slug := slug(e.Remarks); slug == "ru" {
			continue
		}
		list = append(list, candidate{slug: slug(e.Remarks), server: vl, addr: addr, port: port, network: vl.Network()})
	}
	// Tags are numbered in endpoint order, not subscription order: a reorder
	// upstream must not renumber servers, which would needlessly restart the router.
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.addr != b.addr {
			return a.addr < b.addr
		}
		if a.port != b.port {
			return a.port < b.port // as text, like the Python it replaces: "443" < "80"
		}
		return a.network < b.network
	})
	seen := map[string]int{}
	servers := make([]outbound.Server, 0, len(list))
	for _, c := range list {
		seen[c.slug]++
		tag := "sova-" + c.slug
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
// numbers as written, readable by the owner only.
func WriteServers(path string, servers []outbound.Server) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(servers); err != nil {
		return err
	}
	return os.WriteFile(path, bytes.TrimRight(buf.Bytes(), "\n"), 0o600)
}

// VerdictOf compares the live list with the fetched one. A live list that
// cannot be read counts as no list at all.
func VerdictOf(current, next []outbound.Server) Verdict {
	switch {
	case current == nil:
		return Changed
	case same(current, next, false):
		return Unchanged
	case same(current, next, true):
		return Rotated
	default:
		return Changed
	}
}

// same compares two lists as parsed JSON, optionally ignoring the addresses.
func same(a, b []outbound.Server, ignoreAddress bool) bool {
	return reflect.DeepEqual(plains(a, ignoreAddress), plains(b, ignoreAddress))
}

// plains converts a list to generic JSON values (numbers as float64, key order
// gone), optionally dropping every vnext address.
func plains(servers []outbound.Server, dropAddress bool) []any {
	data, err := json.Marshal(servers)
	if err != nil {
		return nil
	}
	var list []any
	if err := json.Unmarshal(data, &list); err != nil {
		return nil
	}
	if dropAddress {
		for _, s := range list {
			m, _ := s.(map[string]any)
			vnext, _ := outbound.ValueAt(m, "settings", "vnext").([]any)
			for _, v := range vnext {
				if m, ok := v.(map[string]any); ok {
					delete(m, "address")
				}
			}
		}
	}
	return list
}

// isList reports whether server.json holds a JSON array rather than a single
// outbound: both shapes build a config, only the list is canonical.
func isList(path string) bool {
	data, err := os.ReadFile(path)
	return err == nil && bytes.HasPrefix(bytes.TrimSpace(data), []byte("["))
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// copyFile copies src onto dst with its mode and modification time: the age of
// server.json is what the rotation window reads, and a rollback must not
// reset it.
func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, info.Mode().Perm()); err != nil {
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
