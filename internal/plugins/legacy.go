package plugins

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/ctl"
	"vpn-agent/internal/plugin"
)

// legacy holds the commands of vpnctl as they were before they became
// plugins: the help texts written by hand and the calls into internal/ctl,
// moved here unchanged from cmd/vpnctl/main.go. The help plugin takes the
// texts over next, then the lifecycle and add plugins take the commands; what
// is left of this file goes with them.

const usageText = `vpnctl — управление агентами vpn-slice

Использование: vpnctl <команда> [аргументы]

Команды:
  list                список агентов и их расписание
  status [агент…]     состояние агентов launchd и их портов (по умолчанию все)
  start <агент…>      загрузить и запустить; у агентов с расписанием — такт сразу
  stop <агент…>       выгрузить (bootout), до перезагрузки или ближайшего start
  restart <агент…>    перезапустить
  add [--dry-run] <домен…>
                      добавить домены в hosts и применить конфиг
  logs [-n N] [-f] <агент>
                      последние N строк лога агента (по умолчанию %s), -f — досматривать
  help [команда]      эта справка или справка команды

  config [ключ]       все настройки в действии или одно значение по ключу

Агенты: router, front, subupdate, select, sense; «all» — все пять.
start, stop, restart и add сами запрашивают sudo (add --dry-run — нет);
VPN_SLICE_HOME переносит команду в песочницу — её launchd-домен и её plist'ы.
`

const listUsage = `vpnctl list — агенты установки и их расписание
`

const statusUsage = `vpnctl status [агент…] — состояние агентов launchd и их портов

Без аргументов — все пять. Принимаются короткие имена (router, front,
subupdate, select, sense), их псевдонимы (sub-update), полные метки
launchd и «all». Чтение: ни root, ни блокировка не нужны.
`

const startUsage = `vpnctl start <агент…> — загрузить агента и запустить

Незагруженный агент берётся из его plist (bootstrap). У агентов с
расписанием (select, sense, subupdate) kickstart — такт прямо сейчас,
не дожидаясь интервала. «all» — все пять. Запрашивает sudo.
`

const stopUsage = `vpnctl stop <агент…> — выгрузить агента (bootout)

launchd забывает агента до перезагрузки, явного start или ближайшего
применения конфига (sub-update при ротации, vpn-slice). Идущий такт
обрывается, а не пережидается. Уже не загруженный агент — не ошибка.
«all» — все пять. Запрашивает sudo.
`

const restartUsage = `vpnctl restart <агент…> — перезапустить агента

kickstart -kp: launchd убивает работающий процесс (идущий такт не
пережидается) и ставит новый; не загруженный агент берётся из plist.
Печатает pid нового процесса. «all» — все пять. Запрашивает sudo.
`

const addUsage = `vpnctl add [--dry-run] <домен…> — добавить домены в hosts и применить конфиг

Домены дописываются выше авто-секции vpn-sense с пометкой «vpnctl» и датой.
Конфиг перестраивается из файлов и применяется: если изменились только
правила — роутер подхватывает их через API без рестарта, иначе рестарт.
Уже внесённый домен (рукой или vpn-sense) не дублируется; hosts откатывается,
если конфиг применить не удалось. --dry-run показывает, что будет
добавлено, ничего не записывая. Запрашивает sudo, --dry-run — нет.
`

const logsUsage = `vpnctl logs [-n N] [-f] <агент> — последние N строк лога агента

N — сколько последних строк (по умолчанию %s), -f — досматривать файл,
пока не прервут (Ctrl-C); ротация лога замечается и чтение начинается
заново. Лог одного агента за раз.
`

const helpUsage = `vpnctl help [команда] — эта справка или справка команды
`

// subUsage is the text `vpnctl help <команда>` prints, by command.
var subUsage = map[string]string{
	"list":    listUsage,
	"status":  statusUsage,
	"start":   startUsage,
	"stop":    stopUsage,
	"restart": restartUsage,
	"add":     addUsage,
	"logs":    logsUsage,
}

// legacyHelper is the help as it was: the texts written by hand, not yet
// read from the manifests.
type legacyHelper struct{}

func (legacyHelper) Usage(w io.Writer) {
	fmt.Fprintf(w, usageText, strconv.Itoa(config.Get().Control.LogLines))
}

func (legacyHelper) Command(w io.Writer, name string) bool {
	text, ok := subUsage[name]
	// A command the kernel owns, config above all, carries its text in the
	// registry; `help help` stays what it was — no such command.
	if !ok && name != "help" {
		if cmd, found := plugin.FindCommand(name); found {
			text, ok = cmd.Usage, true
		}
	}
	if !ok {
		return false
	}
	fmt.Fprint(w, text)
	return true
}

func (legacyHelper) Plugin(w io.Writer, name string) bool { return false }

func helpManifest() plugin.Manifest {
	return plugin.Manifest{
		Name:    "help",
		Kind:    plugin.KindHelp,
		Summary: "справка команд vpnctl",
		Default: true,
		Impl:    legacyHelper{},
		Commands: []plugin.Command{{
			Name:  "help",
			Usage: helpUsage,
			Run:   helpCommand,
		}},
	}
}

func helpCommand(c plugin.Context) int {
	h := legacyHelper{}
	if len(c.Args) == 0 {
		h.Usage(c.Stdout)
		return 0
	}
	if h.Command(c.Stdout, c.Args[0]) {
		return 0
	}
	fmt.Fprintf(c.Stderr, "vpnctl: нет команды %q\n", c.Args[0])
	return 2
}

// builtinManifest owns the commands that are not plugins yet: the agents and
// the hosts list.
func builtinManifest() plugin.Manifest {
	return plugin.Manifest{
		Name:    "builtin",
		Summary: "управление агентами и hosts",
		Commands: []plugin.Command{
			{Name: "list", Usage: listUsage, Run: listCommand},
			{Name: "status", Usage: statusUsage, Run: statusCommand},
			{Name: "start", Usage: startUsage, Run: agentCommand("start")},
			{Name: "stop", Usage: stopUsage, Run: agentCommand("stop")},
			{Name: "restart", Usage: restartUsage, Run: agentCommand("restart")},
			{Name: "add", Usage: addUsage, Run: addCommand},
			{Name: "logs", Usage: fmt.Sprintf(logsUsage, strconv.Itoa(config.Get().Control.LogLines)), Run: logsCommand},
		},
	}
}

func listCommand(c plugin.Context) int {
	if err := ctl.List(c.Stdout); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	return 0
}

func statusCommand(c plugin.Context) int {
	fs := plugin.FlagSet(c, "status", statusUsage)
	fs.Parse(c.Args)
	if err := ctl.Status(c.Stdout, fs.Args()); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	return 0
}

// agentCommand is start, stop and restart: only root drives the daemons of
// the system domain — a sandbox and a dry run are the user's own.
func agentCommand(name string) func(plugin.Context) int {
	return func(c plugin.Context) int {
		if appdir.NeedRoot(false) {
			if err := appdir.Elevate(); err != nil {
				return plugin.Fail(c.Stderr, err)
			}
		}
		paths, err := appdir.New()
		if err != nil {
			return plugin.Fail(c.Stderr, err)
		}
		fs := plugin.FlagSet(c, name, subUsage[name])
		fs.Parse(c.Args)
		if len(fs.Args()) == 0 {
			fs.Usage()
			return 2
		}
		switch name {
		case "start":
			err = ctl.Start(paths, c.Stdout, fs.Args())
		case "stop":
			err = ctl.Stop(c.Stdout, fs.Args())
		case "restart":
			err = ctl.Restart(c.Stdout, fs.Args())
		}
		if err != nil {
			return plugin.Fail(c.Stderr, err)
		}
		return 0
	}
}

// addCommand adds domains to hosts and applies the config; only root edits
// hosts and applies the config — a sandbox and a dry run are the user's own.
func addCommand(c plugin.Context) int {
	fs := plugin.FlagSet(c, "add", addUsage)
	dryRun := fs.Bool("dry-run", false, "показать, что будет добавлено, ничего не записывая")
	fs.Parse(c.Args)
	if appdir.NeedRoot(*dryRun) {
		if err := appdir.Elevate(); err != nil {
			return plugin.Fail(c.Stderr, err)
		}
	}
	paths, err := appdir.New()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	if len(fs.Args()) == 0 {
		fs.Usage()
		return 2
	}
	if err := ctl.AddHosts(paths, c.Stdout, fs.Args(), *dryRun); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	return 0
}

// logsCommand prints the tail of an agent's log; Ctrl-C ends a follow
// without failing the command.
func logsCommand(c plugin.Context) int {
	fs := plugin.FlagSet(c, "logs", fmt.Sprintf(logsUsage, strconv.Itoa(config.Get().Control.LogLines)))
	n := fs.Int("n", config.Get().Control.LogLines, "сколько последних строк напечатать")
	follow := fs.Bool("f", false, "досматривать лог, пока не прервут")
	fs.Parse(c.Args)
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if *n < 1 {
		return plugin.Fail(c.Stderr, fmt.Errorf("-n должно быть >= 1"))
	}
	agents, err := ctl.Resolve(fs.Args())
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	if len(agents) != 1 {
		return plugin.Fail(c.Stderr, fmt.Errorf("logs берёт одного агента"))
	}
	paths, err := appdir.New()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := ctl.Logs(ctx, paths, c.Stdout, agents[0], *n, *follow); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	return 0
}
