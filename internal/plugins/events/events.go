// Package events is the events plugin: the journal of what happened to the
// installation, events.jsonl of the live directory — the last events.keep
// events, with tags, counts and verdicts, never a destination or a secret.
package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/plugin"
)

const eventsUsage = `vpnctl events [-n N] [-f] — последние N системных событий

N — сколько последних событий печатать (по умолчанию %s), -f — досматривать
журнал, пока не прервут (Ctrl-C). Журнал хранит последние events.keep
событий: что применено, что сменилось, что включено — теги, счётчики и
вердикты, без доменов и секретов. Чтение: ни root, ни блокировка не нужны.
`

const helpText = `Журнал системных событий: events.jsonl в живом каталоге хранит последние
events.keep событий — что применено, что сменилось, что включено. Пишут его
те же процессы, что меняют установку; читает vpnctl events без root и без
блокировки. Замените плагин, чтобы события уходили в другой приёмник —
сокет, уведомление, — не трогая ни ядро, ни команды, которые их испускают.
`

// Journal records every event in events.jsonl.
type Journal struct{}

// Emit appends the event to the journal, keeping the last events.keep of
// them. The whole file is rewritten atomically on every event, so a reader
// never sees half a line — and a place in the file means nothing to a
// reader that follows: the sequence does.
func (Journal) Emit(e plugin.Event) error {
	paths, err := appdir.New()
	if err != nil {
		return err
	}
	events, err := read(paths.Events)
	if err != nil {
		return err
	}
	e.Seq = 1
	if len(events) > 0 {
		e.Seq = events[len(events)-1].Seq + 1
	}
	events = append(events, e)
	if keep := config.Get().Events.Keep; len(events) > keep {
		events = events[len(events)-keep:]
	}
	return appdir.WriteAtomic(paths.Events, encode(events), 0o644)
}

// Manifest is the events plugin: the default of its kind, owner of `events`.
func Manifest() plugin.Manifest {
	return plugin.Manifest{
		Name:    "events-journal",
		Kind:    plugin.KindEvents,
		Summary: "журнал системных событий",
		Help:    helpText,
		Default: true,
		Impl:    Journal{},
		Commands: []plugin.Command{{
			Name:  "events",
			Usage: fmt.Sprintf(eventsUsage, strconv.Itoa(config.Get().Control.LogLines)),
			Run:   eventsCommand,
		}},
	}
}

// eventsCommand is `vpnctl events [-n N] [-f]`.
func eventsCommand(c plugin.Context) int {
	fs := plugin.FlagSet(c, "events", fmt.Sprintf(eventsUsage, strconv.Itoa(config.Get().Control.LogLines)))
	n := fs.Int("n", config.Get().Control.LogLines, "сколько последних событий напечатать")
	following := fs.Bool("f", false, "досматривать журнал, пока не прервут")
	fs.Parse(c.Args)
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if *n < 1 {
		return plugin.Fail(c.Stderr, fmt.Errorf("-n должно быть >= 1"))
	}
	paths, err := appdir.New()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	events, err := read(paths.Events)
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	if len(events) > *n {
		events = events[len(events)-*n:]
	}
	last := 0
	for _, e := range events {
		printEvent(c.Stdout, e)
		last = e.Seq
	}
	if !*following {
		return 0
	}
	// Ctrl-C ends the follow without failing the command.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := follow(ctx, paths, c.Stdout, last); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	return 0
}

// follow re-reads the journal every control.follow_pause and prints what
// came after the last event printed.
func follow(ctx context.Context, paths *appdir.Paths, w io.Writer, last int) error {
	pause := config.Get().Control.FollowPause
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pause):
		}
		events, err := read(paths.Events)
		if err != nil {
			continue
		}
		for _, e := range events {
			if e.Seq > last {
				printEvent(w, e)
				last = e.Seq
			}
		}
	}
}

// read returns the events of the journal, oldest first. A line that does
// not parse — half a line of a crash — is left out; no journal is no events.
func read(path string) ([]plugin.Event, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []plugin.Event
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e plugin.Event
		if json.Unmarshal(line, &e) == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

func encode(events []plugin.Event) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, e := range events {
		enc.Encode(e) // a line each, the newline included
	}
	return b.Bytes()
}

func printEvent(w io.Writer, e plugin.Event) {
	line := fmt.Sprintf("%s  %-16s  %-10s  %s", e.At.Local().Format("2006-01-02 15:04:05"), e.Kind, e.Source, e.Detail)
	fmt.Fprintln(w, strings.TrimRight(line, " "))
}
