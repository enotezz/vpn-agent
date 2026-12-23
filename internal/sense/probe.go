package sense

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/slice"
)

// probeURL is the request both probes make for a bare host: the plain
// origin of the probe scheme, redirects not followed. Tests re-point it at a
// local origin; the pins' fallback goes through the same function, so a
// verification repeats the request the flip was measured with.
var probeURL = func(host string) string { return config.Get().Probe.Scheme + "://" + host + "/" }

// shellAsset is what a page asks instead of its root: when the root answers
// with a page that names a same-origin script — else a stylesheet — the URL
// of that file, "" otherwise. A single-page app's root is a shell of a few
// hundred bytes: it passes under a shield, which lets a burst through before
// the transfer stops, while the bundle that renders it, a megabyte, stalls
// — measured at "/" the host reads as available, and the page never loads.
// Every bundler names its entry first, so the first script is the one
// measured; a file on another origin is somebody else's to judge, and a
// page the path already refused is a verdict, not a shell. What the page
// names is found with two patterns of the configuration,
// sense.shell_script_pattern and sense.shell_style_pattern: the src of its
// script elements and the href of its stylesheet links, quoted either way,
// as every bundler writes them.
func shellAsset(root string, page probe.E2E) string {
	if !page.Answered() || len(page.Body) == 0 {
		return ""
	}
	base, err := url.Parse(root)
	if err != nil {
		return ""
	}
	for _, pattern := range []string{config.Get().Sense.ShellScriptPattern, config.Get().Sense.ShellStylePattern} {
		for _, m := range regexp.MustCompile(pattern).FindAllSubmatch(page.Body, -1) {
			ref, err := url.Parse(string(m[1]))
			if err != nil || ref.Path == "" {
				continue // a fragment or an empty src: nothing to measure
			}
			if u := base.ResolveReference(ref); u.Scheme == base.Scheme && u.Host == base.Host {
				return u.String()
			}
		}
	}
	return ""
}

// pathOf is a URL without its query: a discovered asset may carry one, and
// the log repeats no query.
func pathOf(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil {
		return u.Path
	}
	return ""
}

// reachable accepts an answer that says the direct path is fine: any
// website-like status. A 4xx on the direct path is a block page as often as
// the host's own answer, and counts as a restriction.
func reachable(status int) bool { return status < 400 }

// served accepts an answer that proves the VPN path reaches the host: a
// website-like status, or the host's own refusal of a bare root request —
// 400, 401, 404. A CDN or an API host gives nothing else at "/" while its
// real paths are served; reading that refusal as "no answer" kept the static
// hosts of a flipped page on the direct path for good. A 403 is no answer:
// block pages and WAFs give it, and from this exit the site may not work at
// all.
func served(status int) bool {
	return status < 400 || status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusNotFound
}

// throughVPN measures the VPN path of rawURL through probe-in. Anti-VPN
// shields of large services (Netflix and the like) drop a fraction of
// handshakes from datacenter IPs: a transport error gets one repeat, so one
// drop does not turn the tick silent.
func (t *tick) throughVPN(proxyAddr, rawURL string) probe.E2E {
	timeout := config.Get().Sense.ProbeTimeout
	r := t.observer.ThroughRouter(proxyAddr, rawURL, timeout, served)
	if r.Err != nil {
		r = t.observer.ThroughRouter(proxyAddr, rawURL, timeout, served)
	}
	return r
}

// direct measures the plain path, with the same repeat: one transient error
// is no restriction either.
func (t *tick) direct(rawURL string) probe.E2E {
	timeout := config.Get().Sense.ProbeTimeout
	r := t.observer.Direct(rawURL, timeout, reachable)
	if r.Err != nil {
		r = t.observer.Direct(rawURL, timeout, reachable)
	}
	return r
}

// probeAll probes every candidate twice — direct and through the router —
// and folds the verdicts into the state. It returns the domains that reached
// their flip this tick, each with the URL it was measured with and the server
// a sweep found for it, if one ran.
func (t *tick) probeAll(st *State, cands []candidate) []flip {
	var flips []flip
	restrictedTicks := config.Get().Sense.RestrictedTicks
	last := t.now.UTC().Format(time.RFC3339)
	for _, c := range cands {
		e := st.entry(c.host)
		url, flipURL := c.targetURL(), c.url
		plain := t.direct(url)
		if c.url == "" {
			// Оболочка одностраничного приложения: корень — несколько сотен
			// байт, они проходят под шилдом; бандл, который его рисует, —
			// мегабайты, и он встаёт. Меряем бандл, им же и закрепляем.
			if asset := shellAsset(url, plain); asset != "" {
				fmt.Fprintf(t.stdout, "vpn-sense: %s: корень — оболочка, меряю %s\n", c.host, pathOf(asset))
				url, flipURL = asset, asset
				plain = t.direct(url)
			}
		}
		router := t.throughVPN(t.o.proxy, url)
		if !router.Answered() {
			// The router side is the control group: without it there is no
			// evidence — the site may be down for everyone. A dropped
			// connection and an HTTP-but-not-a-website answer cool down on
			// different clocks: a drop is likely transient. But a restricted
			// direct path with a target that cannot serve the domain points
			// at the target's exit address — shields refuse addresses one by
			// one — so the domain looks for a server that answers it. The
			// verdicts below are for a domain the direct path restricts: one
			// that answers directly is available whatever the router did.
			if plain.Restricted() && !e.recentlySwept(t.now, sweepCooldown()) {
				tag, ran, err := t.sw.sweep(c.host, url, "")
				switch {
				case err != nil || !ran:
					// A broken sweep cools the whole tick; a spent budget
					// is no verdict about this domain: nothing is recorded.
				case tag != "" && t.pins == nil:
					// The answer cannot be recorded, and the domain rides
					// the shared target that just refused it: no flip until
					// the pins file is readable again.
					fmt.Fprintf(t.stderr, "vpn-sense: %s: сервер %s отвечает, но domain-pins.json не читается — закрепить нельзя, домен ждёт\n", c.host, tag)
					e.Shopped = last
				case tag != "":
					e.Verdict, e.Last, e.Shopped = verdictRestricted, last, last
					flips = append(flips, flip{host: c.host, url: flipURL, tag: tag})
					fmt.Fprintf(t.stdout, "vpn-sense: %s: сервер %s отвечает — переворачиваю и закрепляю\n", c.host, tag)
					continue
				default:
					e.Shopped = last // an empty sweep is a verdict too: this domain waits before it takes the budget again
				}
			}
			if plain.Answered() {
				// It needs no VPN, its counter resets, and it waits out the
				// healthy clock like any available domain: a silent router
				// must not bring it back in half an hour.
				reset := ""
				if e.Ticks > 0 {
					reset = ", счётчик сброшен"
				}
				fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую %d, через VPN ответа нет (%s) — доступен%s\n",
					c.host, plain.Status, router.Reason(), reset)
				e.Ticks, e.Verdict, e.Last = 0, verdictOK, last
				continue
			}
			switch {
			case router.Err != nil:
				e.Verdict, e.Last = verdictTimeout, last
			case router.Throttled():
				// Душёная передача через VPN — тоже «нет ответа», и тоже
				// короткий кулдаун: часто это шилд, а не свойство сервера.
				e.Verdict, e.Last = verdictTimeout, last
			default:
				e.Verdict, e.Last = verdictSilent, last
			}
			// A verdict like the others, not a failure: stdout (launchd merges both into sense.log).
			fmt.Fprintf(t.stdout, "vpn-sense: %s: через VPN ответа нет (%s), вывода нет\n", c.host, router.Reason())
			continue
		}
		switch {
		case plain.Err != nil:
			e.Ticks++
			e.Verdict = verdictRestricted
			fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую не отвечает (%s), через VPN %d — ограничен, тик %d/%d\n",
				c.host, plain.Reason(), router.Status, e.Ticks, restrictedTicks)
		case plain.Status >= 400:
			e.Ticks++
			e.Verdict = verdictRestricted
			fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую %d, через VPN %d — ограничен, тик %d/%d\n",
				c.host, plain.Status, router.Status, e.Ticks, restrictedTicks)
		case plain.Throttled():
			// linear.app класс: заголовки честные, тело не едет. Меряем
			// байты, а не только коды.
			e.Ticks++
			e.Verdict = verdictRestricted
			fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую 200, но передача встала на %d КБ, через VPN %d КБ — ограничен, тик %d/%d\n",
				c.host, plain.Bytes/1024, router.Bytes/1024, e.Ticks, restrictedTicks)
		default:
			reset := ""
			if e.Ticks > 0 {
				reset = ", счётчик сброшен"
			}
			fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую %d, через VPN %d — доступен%s\n",
				c.host, plain.Status, router.Status, reset)
			e.Ticks, e.Verdict = 0, verdictOK
		}
		e.Last = last
		if e.Ticks >= restrictedTicks {
			flips = append(flips, flip{host: c.host, url: flipURL})
		}
	}
	return flips
}

// flip rewrites the managed hosts section, saves the pins, and applies the
// new config. A config that does not take effect — rejected, or one the
// router could not be restarted on — puts both files back: the working
// router must not inherit a hosts list or a pin xray does not run. Run
// returns the error before saving the state, so the ticks of this tick stay
// unsaved and the next restricted tick flips again.
func (t *tick) flip(st *State, flips []flip, pinsChanged bool) error {
	// The backup of hosts — the copy that stays on disk while the section is
	// being changed: the list is the user's own, and a crash between the
	// rewrite and the save of the state must not cost a line of it.
	hostsBackup := config.Get().Files.BackupSuffix
	// The section carries the flipped domains the user did not list by hand
	// above the marker: a second rule for one of those would be a duplicate.
	var lines, fresh []string
	for _, host := range st.flipped() {
		if hosts.Covers(t.manual, host) {
			continue
		}
		lines = append(lines, host+" # с "+lineDate(st.entry(host).Since, t.now))
	}
	for _, f := range flips {
		if !hosts.Covers(t.manual, f.host) {
			fresh = append(fresh, f.host)
		}
	}

	hostsBefore, err := appdir.Take(t.paths.Hosts)
	if err != nil {
		return err
	}
	var pinsBefore *appdir.Snapshot
	if pinsChanged && t.pins != nil {
		if pinsBefore, err = appdir.Take(t.paths.DomainPins); err != nil {
			return err
		}
	}
	sectionDirty := len(flips) > 0 || len(t.released) > 0
	// undo puts back what this flip wrote, and only that; both failure paths
	// below go through it.
	undo := func() error {
		var rollback error
		if sectionDirty {
			os.Remove(t.paths.Hosts + hostsBackup)
			if restore := hostsBefore.Restore(); restore != nil {
				rollback = errors.Join(rollback, fmt.Errorf("к тому же не удалось откатить %s: %w", t.paths.Hosts, restore))
			}
		}
		if pinsBefore != nil {
			if restore := pinsBefore.Restore(); restore != nil {
				rollback = errors.Join(rollback, fmt.Errorf("к тому же не удалось откатить %s: %w", t.paths.DomainPins, restore))
			}
		}
		return rollback
	}
	if sectionDirty {
		if hostsBefore.Existed() {
			if err := appdir.WriteAtomic(t.paths.Hosts+hostsBackup, hostsBefore.Data(), 0o600); err != nil {
				return err
			}
		}
		rescued, err := updateAutoSection(t.paths.Hosts, lines, t.released)
		if err != nil {
			return errors.Join(err, undo()) // the rewrite may have landed before the failure: hosts goes back from the snapshot
		}
		if len(rescued) > 0 {
			fmt.Fprintf(t.stdout, "vpn-sense: записи ниже маркера, написанные вручную, перенесены в ручную часть: %s\n", strings.Join(rescued, ", "))
		}
	}
	if pinsChanged && t.pins != nil {
		if err := t.pins.Save(t.paths.DomainPins); err != nil {
			return errors.Join(err, undo())
		}
	}
	if err := t.o.apply(t.paths, t.stdout, t.stderr); err != nil {
		rollback := undo()
		note := "конфиг не принят, hosts откачен"
		switch {
		case errors.Is(err, slice.ErrNotApplied):
			note = "роутер не поднялся на новом конфиге, hosts откачен"
		case !errors.Is(err, slice.ErrRejected):
			note = "конфиг не применён, hosts откачен"
		}
		if rollback != nil {
			return fmt.Errorf("%s: %w", note, errors.Join(err, rollback))
		}
		return fmt.Errorf("%s: %w", note, err)
	}
	if sectionDirty {
		os.Remove(t.paths.Hosts + hostsBackup)
		plugin.Emit(t.paths, plugin.EvHostsChanged, "sense", fmt.Sprintf("auto=%d", len(lines)))
	}
	if len(fresh) > 0 {
		fmt.Fprintf(t.stdout, "vpn-sense: в hosts добавлено: %s\n", strings.Join(fresh, ", "))
	}
	return nil
}
