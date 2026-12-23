// Package observability is the observability plugin: `vpnctl metrics`, the
// installation by numbers — the pin, what earlier ticks measured of the
// servers, how much the hosts list and the domain pins hold, and which
// plugins of each kind are on. Numbers and tags only: the router's journal
// lists the machine's destinations, and this output must not.
package observability

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/domainpin"
	"vpn-agent/internal/hosts"
	"vpn-agent/internal/pin"
	"vpn-agent/internal/plugin"
)

const metricsUsage = `vpnctl metrics — установка в числах

Закрепление; статистика серверов из selected.json — сколько тактов отвечали
рукопожатием, сглаженное время handshake, время и сбои сквозной пробы, сколько
тактов сервер был закреплён — по возрастанию времени; сколько доменов и
адресов в hosts и сколько закреплений доменов; какие плагины видов включены.
Теги и числа, без доменов, адресов и ключей. Чтение: ни root, ни блокировка
не нужны.
`

const helpText = `Установка в числах: закрепление, статистика серверов из selected.json, счётчики
hosts и закреплений доменов, включённые плагины видов. Читает файлы живого
каталога — без root и без блокировки — и печатает только теги и числа.
Замените плагин, чтобы выдавать метрики иначе — в другом формате, наружу.
`

// Status prints the installation by numbers from the files of the live
// directory.
type Status struct{}

// Manifest is the observability plugin: the default of its kind, owner of
// `metrics`.
func Manifest() plugin.Manifest {
	return plugin.Manifest{
		Name:    "observability-status",
		Kind:    plugin.KindReport,
		Summary: "vpnctl metrics: установка в числах",
		Help:    helpText,
		Default: true,
		Impl:    Status{},
		Commands: []plugin.Command{{
			Name:  "metrics",
			Usage: metricsUsage,
			Run:   metricsCommand,
		}},
	}
}

func metricsCommand(c plugin.Context) int {
	fs := plugin.FlagSet(c, "metrics", metricsUsage)
	fs.Parse(c.Args)
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	paths, err := appdir.New()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	if err := (Status{}).Metrics(paths, c.Stdout); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	return 0
}

// Metrics prints the pin, the servers by smoothed handshake time, the
// counts of the hosts list and the domain pins, and the plugin of each kind
// that is on.
func (Status) Metrics(paths *appdir.Paths, w io.Writer) error {
	st, err := pin.Load(paths.Pin)
	switch {
	case err != nil:
		fmt.Fprintf(w, "закрепление не читается: %v\n", err)
	case st.Tag != "":
		fmt.Fprintf(w, "закреплён %s с %s\n", st.Tag, st.Since)
	default:
		fmt.Fprintln(w, "закрепления нет")
	}
	// A history entry left empty in the file reads as a server never measured.
	stat := func(tag string) *pin.Stats {
		if h := st.History[tag]; h != nil {
			return h
		}
		return &pin.Stats{}
	}
	byTime := slices.SortedFunc(maps.Keys(st.History), func(a, b string) int {
		if c := cmp.Compare(stat(a).TCPMSAvg, stat(b).TCPMSAvg); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	fmt.Fprintf(w, "%-12s %6s %7s %7s %10s %19s\n", "сервер", "tcp мс", "тактов", "e2e мс", "e2e сбоев", "закреплён тактов")
	for _, tag := range byTime {
		h := stat(tag)
		fmt.Fprintf(w, "%-12s %6.1f %7d %7.1f %10d %19d\n", tag, h.TCPMSAvg, h.TCPTicks, h.E2EMSAvg, h.E2EFailures, h.PinnedRuns)
	}
	entries, err := hosts.Read(paths.Hosts)
	if err != nil {
		return err
	}
	domains, ips, _ := hosts.Classify(entries)
	pins, err := domainpin.Load(paths.DomainPins)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "hosts: доменов %d, адресов %d; закреплений доменов %d\n", len(domains), len(ips), len(pins.Sorted()))
	fmt.Fprintf(w, "плагины: %s\n", strings.Join(kindsOn(paths), " "))
	return nil
}

// kindsOn names the plugin on for every kind but the jobs, in the order of
// the plugins command.
func kindsOn(paths *appdir.Paths) []string {
	active := plugin.ReadActive(paths, nil) // a broken file is said where it is read for a decision
	var on []string
	for _, k := range []plugin.Kind{
		plugin.KindHelp, plugin.KindLifecycle, plugin.KindEvents,
		plugin.KindDecider, plugin.KindSource, plugin.KindObservatory, plugin.KindReport,
	} {
		if m, ok := active.Of(k); ok {
			on = append(on, string(k)+"="+m.Name)
		}
	}
	return on
}
