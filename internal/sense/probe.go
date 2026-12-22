package sense

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/slice"
	"vpn-agent/internal/warp"
)

// probeURL is the request both probes make for a bare host: the plain https
// origin, redirects not followed. Tests re-point it at a local origin; the
// pins' fallback goes through the same function, so a verification repeats
// the request the flip was measured with.
var probeURL = func(host string) string { return "https://" + host + "/" }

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
func throughVPN(proxyAddr, rawURL string) probe.E2E {
	r := probe.ThroughRouter(proxyAddr, rawURL, probeTimeout, served)
	if r.Err != nil {
		r = probe.ThroughRouter(proxyAddr, rawURL, probeTimeout, served)
	}
	return r
}

// direct measures the plain path, with the same repeat: one transient error
// is no restriction either.
func direct(rawURL string) probe.E2E {
	r := probe.Direct(rawURL, probeTimeout, reachable)
	if r.Err != nil {
		r = probe.Direct(rawURL, probeTimeout, reachable)
	}
	return r
}

// askWarp measures the WARP path of rawURL through probe-warp-in, with the
// same repeat on a transport error as the other paths. ok is the tunnel's
// verdict on the host: it answers like a website, or Cloudflare offers a
// managed challenge instead of refusing the address. The probe cannot run
// the challenge, a browser can — and through WARP it passes where the same
// browser on a VPN address faces it again and again (medium.com: the probe
// sees a challenge, Chrome none at all). For a server of the subscription a
// challenge stays no answer: there the user's browser would face it too.
// Skipped means the tunnel is not in the config: no verdict either way.
func (t *tick) askWarp(rawURL string) (r probe.E2E, ok bool) {
	if !t.warpOn() || t.o.warpProxy == "" {
		return probe.E2E{Skipped: true}, false
	}
	r = probe.ThroughRouter(t.o.warpProxy, rawURL, probeTimeout, served)
	if r.Err != nil {
		r = probe.ThroughRouter(t.o.warpProxy, rawURL, probeTimeout, served)
	}
	return r, r.Answered() || (r.Challenge && !r.Throttled())
}

// warpAnswer names what the tunnel answered: a status, or the challenge.
func warpAnswer(r probe.E2E) string {
	if r.Answered() {
		return strconv.Itoa(r.Status)
	}
	return "челленджем Cloudflare, не блок — браузер его проходит"
}

// probeAll probes every candidate twice — direct and through the router —
// and folds the verdicts into the state. It returns the domains that reached
// their flip this tick, each with the URL it was measured with and the server
// a sweep found for it, if one ran.
func (t *tick) probeAll(st *State, cands []candidate) []flip {
	var flips []flip
	last := t.now.UTC().Format(time.RFC3339)
	for _, c := range cands {
		e := st.entry(c.host)
		router := throughVPN(t.o.proxy, c.targetURL())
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
			direct := direct(c.targetURL())
			if direct.Restricted() && !e.recentlySwept(t.now, sweepCooldown) {
				tag, ran, err := t.sw.sweep(c.host, c.targetURL(), "")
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
					flips = append(flips, flip{host: c.host, url: c.url, tag: tag})
					fmt.Fprintf(t.stdout, "vpn-sense: %s: сервер %s отвечает — переворачиваю и закрепляю\n", c.host, tag)
					continue
				default:
					e.Shopped = last // an empty sweep is a verdict too: this domain waits before it takes the budget again
				}
			}
			// Last resort, in the order of trust: the servers first, the
			// WARP tunnel after them. Only a domain the direct path
			// restricts asks, and only one that can record the answer.
			if direct.Restricted() && t.pins != nil && !e.recentlyWarped(t.now, sweepCooldown) {
				if r, ok := t.askWarp(c.targetURL()); ok {
					e.Verdict, e.Last, e.Warped = verdictRestricted, last, last
					flips = append(flips, flip{host: c.host, url: c.url, tag: warp.Tag})
					fmt.Fprintf(t.stdout, "vpn-sense: %s: через WARP %s — переворачиваю и закрепляю за WARP\n", c.host, warpAnswer(r))
					continue
				} else if !r.Skipped {
					e.Warped = last // a silent tunnel is a verdict too: this domain waits before it asks again
					fmt.Fprintf(t.stdout, "vpn-sense: %s: через WARP ответа нет (%s)\n", c.host, r.Reason())
				}
			}
			if direct.Answered() {
				// It needs no VPN, its counter resets, and it waits out the
				// healthy clock like any available domain: a silent router
				// must not bring it back in half an hour.
				reset := ""
				if e.Ticks > 0 {
					reset = ", счётчик сброшен"
				}
				fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую %d, через VPN ответа нет (%s) — доступен%s\n",
					c.host, direct.Status, router.Reason(), reset)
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
		direct := direct(c.targetURL())
		switch {
		case direct.Err != nil:
			e.Ticks++
			e.Verdict = verdictRestricted
			fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую не отвечает (%s), через VPN %d — ограничен, тик %d/%d\n",
				c.host, direct.Reason(), router.Status, e.Ticks, RestrictedTicks)
		case direct.Status >= 400:
			e.Ticks++
			e.Verdict = verdictRestricted
			fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую %d, через VPN %d — ограничен, тик %d/%d\n",
				c.host, direct.Status, router.Status, e.Ticks, RestrictedTicks)
		case direct.Throttled():
			// linear.app класс: заголовки честные, тело не едет. Меряем
			// байты, а не только коды.
			e.Ticks++
			e.Verdict = verdictRestricted
			fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую 200, но передача встала на %d КБ, через VPN %d КБ — ограничен, тик %d/%d\n",
				c.host, direct.Bytes/1024, router.Bytes/1024, e.Ticks, RestrictedTicks)
		default:
			reset := ""
			if e.Ticks > 0 {
				reset = ", счётчик сброшен"
			}
			fmt.Fprintf(t.stdout, "vpn-sense: %s: напрямую %d, через VPN %d — доступен%s\n",
				c.host, direct.Status, router.Status, reset)
			e.Ticks, e.Verdict = 0, verdictOK
		}
		e.Last = last
		if e.Ticks >= RestrictedTicks {
			flips = append(flips, flip{host: c.host, url: c.url})
		}
	}
	return flips
}

// hostsBackup is the copy of the hosts file that stays on disk while the
// section is being changed: the list is the user's own, and a crash between
// the rewrite and the save of the state must not cost a line of it.
const hostsBackup = ".bak"

// flip rewrites the managed hosts section, saves the pins, and applies the
// new config. A config that does not take effect — rejected, or one the
// router could not be restarted on — puts both files back: the working
// router must not inherit a hosts list or a pin xray does not run. Run
// returns the error before saving the state, so the ticks of this tick stay
// unsaved and the next restricted tick flips again.
func (t *tick) flip(st *State, flips []flip, pinsChanged bool) error {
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
	}
	if len(fresh) > 0 {
		fmt.Fprintf(t.stdout, "vpn-sense: в hosts добавлено: %s\n", strings.Join(fresh, ", "))
	}
	return nil
}
