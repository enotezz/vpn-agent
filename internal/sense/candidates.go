package sense

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"vpn-agent/internal/config"
	"vpn-agent/internal/hosts"
)

// candidates merges the watch file and the journal into the domains of this
// tick: watch first (explicit intent), then the journal by hits. never are
// the domains watch excludes. Domains the hosts list already covers, flipped
// ones, private names, and domains that were probed or swept recently are
// not candidates.
func candidates(manual, never []string, watch []candidate, journal map[string]int, st *State, max int, now time.Time) []candidate {
	s := config.Get().Sense
	seen := map[string]bool{}
	admit := func(host string) bool {
		host = normalHost(host)
		if host == "" || seen[host] || private(host, s.PrivateTLDs) || hosts.Covers(never, host) {
			return false
		}
		// Журнал пропускает любой хост без ":[] " внутри; к делу идут только
		// те, что hosts примет за домен, — иначе мусор навсегда съедал бы
		// слот пробы и валил бы флип всей пачки.
		if !hosts.IsDomain(host) || hosts.Covers(manual, host) {
			return false
		}
		e := st.Domains[host]
		if e != nil && e.Flipped {
			return false
		}
		// Поддомен уже перевернутого домена не кандидат: секция и так гоняет
		// его через VPN, а дубль www.* только разрастает hosts.
		if hosts.Covers(st.flipped(), host) {
			return false
		}
		cooldown := s.HealthyCooldown
		switch {
		case e != nil && e.Verdict == verdictSilent:
			cooldown = s.SilentCooldown
		case e != nil && e.Verdict == verdictTimeout:
			cooldown = s.TimeoutCooldown
		}
		if e.cooling(now, cooldown) {
			return false
		}
		return !e.recentlySwept(now, sweepCooldown())
	}

	var out []candidate
	for _, c := range watch {
		if len(out) >= max {
			break // watch важнее журнала, но бюджет проб один на прогон
		}
		c.host = normalHost(c.host) // watch-файл читают люди: регистр и точка на совести пишущего
		if admit(c.host) {
			seen[c.host] = true
			out = append(out, c)
		}
	}
	type logged struct {
		host string
		hits int
	}
	var js []logged
	for host, hits := range journal {
		if hits >= s.MinHits && admit(host) {
			js = append(js, logged{host, hits})
		}
	}
	slices.SortStableFunc(js, func(a, b logged) int {
		if a.hits != b.hits {
			return b.hits - a.hits
		}
		return strings.Compare(a.host, b.host)
	})
	for _, c := range js {
		if len(out) >= max {
			break
		}
		seen[c.host] = true
		out = append(out, candidate{host: c.host, hits: c.hits})
	}
	return out
}

// readWatch returns the watch candidates, the domains the file excludes and
// the entries it skipped. An entry is a bare domain (probed at its https
// root), a full URL — for CDN hosts whose root answers 403 on every path
// while the restriction sits in the artifact path; a URL flips its host — or
// "-domain", which takes the domain off the VPN for good: it is never a
// candidate, and a flipped or pinned one is released. A missing file is not
// an error: watch is optional.
func readWatch(path string) (watch []candidate, never, skipped []string, err error) {
	f, err := openOptional(path)
	if err != nil || f == nil {
		return nil, nil, nil, err
	}
	defer f.Close()
	entries, err := hosts.Parse(f)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	for _, raw := range entries {
		// Credentials in a URL never reach the log, whatever the scheme: a
		// non-http URL or a bare user:pass@host is skipped like any bad entry.
		if _, host, found := strings.Cut(raw, "@"); found {
			skipped = append(skipped, "…@"+host+" (учётные данные в записи)")
			continue
		}
		if rest, ok := strings.CutPrefix(raw, "-"); ok {
			if d, _, rejected := hosts.Classify([]string{rest}); len(rejected) == 0 && len(d) == 1 {
				never = append(never, d[0])
			} else {
				skipped = append(skipped, raw)
			}
			continue
		}
		if host, ok := watchURLHost(raw); ok {
			watch = append(watch, candidate{host: host, url: raw, hits: watchHits})
			continue
		}
		e := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(raw, "*."), "."))
		d, ips, rejected := hosts.Classify([]string{e})
		switch {
		case len(rejected) > 0:
			skipped = append(skipped, raw)
		case len(ips) > 0:
			skipped = append(skipped, e+" (IP — sense проверяет только домены)")
		default:
			for _, host := range d {
				watch = append(watch, candidate{host: host, hits: watchHits})
			}
		}
	}
	slices.SortStableFunc(watch, func(a, b candidate) int { return strings.Compare(a.host, b.host) })
	slices.Sort(never)
	return watch, never, skipped, nil
}

// watchURLHost accepts a full http(s) URL as a watch entry and returns its
// host, if the host is a plain domain the hosts list can carry. Credentials
// in the URL were refused earlier, whatever the scheme.
func watchURLHost(raw string) (host string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", false
	}
	host = normalHost(u.Hostname())
	if host == "" || !hosts.IsDomain(host) {
		return "", false
	}
	return host, true
}

// openOptional opens a live file that may legitimately be absent.
func openOptional(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	return file, nil
}
