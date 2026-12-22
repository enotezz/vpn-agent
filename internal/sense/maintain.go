package sense

import (
	"fmt"
	"slices"

	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/outbound"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/router"
	"vpn-agent/internal/shop"
	"vpn-agent/internal/warp"
)

// maintain re-verifies every due pin through the ordinary inbound — the same
// rules the user's requests take — and re-sweeps the pins whose server
// stopped answering failsToSweep times in a row. A pin whose domain has no
// rule of its own in the config is dropped first: the builder routes a pin
// only for a domain the hosts list names exactly, and such a pin would be
// verified through a path it does not control, fail, and re-pin into a
// restart for a config that did not change. It returns whether anything
// changed in the pins, and whether a re-pin needs a config rebuild.
func (t *tick) maintain(st *State, pins *domainpin.Pins, force bool) (touched, repinned bool) {
	mark := t.mark()
	// The routable names are exactly the config builder's: the manual rules
	// and the section lines. A flipped domain under a manual rule has no
	// line of its own and no rule in the config, whatever Covers says.
	routable := slices.Clone(t.manual)
	for _, host := range st.flipped() {
		if !hosts.Covers(t.manual, host) {
			routable = append(routable, host)
		}
	}
	for _, domain := range pins.Sorted() {
		if slices.Contains(routable, domain) {
			continue
		}
		fmt.Fprintf(t.stdout, "vpn-sense: %s%s: домена больше нет в hosts, закрепление за %s удалено\n", mark, domain, pins.Domains[domain].Tag)
		delete(pins.Domains, domain)
		touched = true
	}
	domains := pins.Sorted()
	if len(domains) == 0 {
		return touched, false
	}
	var failing []string
	for _, domain := range domains {
		if !force && !pins.Due(domain, t.now) {
			continue
		}
		e := pins.Domains[domain]
		if e.Tag == warp.Tag && !t.warpOn() {
			// Without a server to ride, the config carries no tunnel and the
			// domain rides the shared target: a check would fail the pin for
			// a path it does not own.
			fmt.Fprintf(t.stdout, "vpn-sense: %s%s: туннеля WARP сейчас нет, закрепление не проверяется\n", mark, domain)
			continue
		}
		answer := probe.ThroughRouter(t.o.liveProxy, e.Target(domain, probeURL), probeTimeout, served)
		// A WARP pin also stands on Cloudflare's managed challenge: the
		// browser passes it there, as askWarp explains.
		if answer.Answered() || (e.Tag == warp.Tag && answer.Challenge && !answer.Throttled()) {
			pins.Verified(domain, t.now, true)
			touched = true
			continue
		}
		pins.Verified(domain, t.now, false)
		touched = true
		fmt.Fprintf(t.stdout, "vpn-sense: %s: закреплённый сервер %s не ответил (%s), попытка %d из %d\n",
			domain, e.Tag, answer.Reason(), e.Fails, failsToSweep)
		if e.Fails >= failsToSweep {
			failing = append(failing, domain)
		}
	}
	for _, domain := range failing {
		e := pins.Domains[domain]
		target := e.Target(domain, probeURL)
		// Сначала дешёвый путь: если глобальный таргет отвечает за домен,
		// пин перекладывается на него одним запросом — так сайты мигрируют
		// вслед за глобальным пином без перебора.
		if t.globalTag != "" && t.globalTag != e.Tag {
			if answer := throughVPN(t.o.proxy, target); answer.Answered() {
				pins.Pin(domain, t.globalTag, target, t.identity(t.globalTag), t.now)
				repinned = true
				fmt.Fprintf(t.stdout, "vpn-sense: %s%s: глобальный таргет %s отвечает, перекладываю с %s\n", mark, domain, t.globalTag, e.Tag)
				continue
			}
		}
		if t.sw.left <= 0 {
			break // бюджет перебора съели кандидаты, домен ждёт следующего тика
		}
		if pins.RecentlySwept(domain, t.now, sweepCooldown) {
			fmt.Fprintf(t.stdout, "vpn-sense: %s: перебор недавно не нашёл сервера, ждём\n", domain)
			continue
		}
		tag, ran, err := t.sw.sweep(domain, target, e.Tag)
		if err != nil {
			break // перебор сломался до конца тика
		}
		if !ran {
			break // бюджет перебора кончился, домен ждёт следующего тика
		}
		pins.Swept(domain, t.now)
		touched = true
		switch {
		case tag == "":
			// No server serves it any more: the WARP tunnel is asked before
			// the pin stays where it is — the same last resort as for a
			// candidate, and for a pin already on WARP there is nobody left.
			if e.Tag != warp.Tag {
				if r, ok := t.askWarp(target); ok {
					pins.Pin(domain, warp.Tag, target, t.identity(warp.Tag), t.now)
					repinned = true
					fmt.Fprintf(t.stdout, "vpn-sense: %s%s: ни один сервер не отвечает, через WARP %s — закрепляю за WARP\n", mark, domain, warpAnswer(r))
					continue
				}
			}
			fmt.Fprintf(t.stdout, "vpn-sense: %s: ни один сервер не ответил, закрепление за %s остаётся\n", domain, e.Tag)
		case tag == e.Tag:
			pins.Verified(domain, t.now, true)
			fmt.Fprintf(t.stdout, "vpn-sense: %s: сервер %s подтвердился при переборе, остаётся\n", domain, tag)
		default:
			pins.Pin(domain, tag, target, t.identity(tag), t.now)
			repinned = true
			fmt.Fprintf(t.stdout, "vpn-sense: %s%s: сервер %s перестал отвечать, закрепляю %s\n", mark, domain, e.Tag, tag)
		}
	}
	return touched, repinned
}

// sweeper runs the server sweeps of one tick and bounds them.
type sweeper struct {
	tick     *tick
	left     int
	disabled bool
}

// sweep shops one URL across the servers: the tag of a server whose exit
// answers it, keeping current while it still answers. ran is false when no
// request was made — the budget is gone or shopping is disabled for the
// tick — and the caller records nothing. An error is reported and breaks the
// sweeps of the tick: a broken xray or server list stays broken within it.
// A tag of "" with ran set just means nobody answered.
func (s *sweeper) sweep(host, rawURL, current string) (tag string, ran bool, err error) {
	if s.left <= 0 || s.disabled {
		return "", false, nil
	}
	s.left--
	tag, err = s.sweepNow(host, rawURL, current)
	if err != nil {
		s.disabled = true
		fmt.Fprintf(s.tick.stderr, "vpn-sense: перебор %s не удался: %v\n", host, router.Redact(err.Error(), s.tick.secrets()))
	}
	return tag, true, err
}

// sweepNow is one sweep: the injected sweep, or the real thing — a private
// xray asked through every server of the list.
func (s *sweeper) sweepNow(host, rawURL, current string) (string, error) {
	t := s.tick
	if t.o.sweep != nil {
		return t.o.sweep(host, rawURL, current)
	}
	xray, err := t.o.findXray(t.paths)
	if err != nil {
		return "", err
	}
	results, err := shop.Probe(t.ctx, xray, t.servers, rawURL, shop.Options{Timeout: shopTimeout, Accept: served})
	if err != nil {
		return "", err
	}
	tag, ok := shop.Pick(results, current)
	if !ok {
		fmt.Fprintf(t.stdout, "vpn-sense: %s: ни один из %d серверов не ответил\n", host, len(results))
		return "", nil
	}
	good := 0
	for _, r := range results {
		if r.OK {
			good++
		}
	}
	fmt.Fprintf(t.stdout, "vpn-sense: %s: перебор: %d из %d серверов отвечают, лучший %s\n", host, good, len(results), tag)
	return tag, nil
}

// secrets are the credential values of the subscription: what must not reach
// a log when xray's own diagnosis quotes them.
func (t *tick) secrets() []string {
	var out []string
	for _, s := range t.servers {
		out = append(out, outbound.Secrets(s)...)
	}
	if t.warp != nil {
		out = append(out, t.warp.Secrets()...)
	}
	return out
}
