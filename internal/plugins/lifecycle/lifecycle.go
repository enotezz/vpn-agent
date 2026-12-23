package lifecycle

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/plugin"
)

const helpText = `Управление агентами launchd: список, состояние, запуск, остановка, перезапуск,
логи — и запись plugins.json для команды plugins. Сам плагин — способ держать
агентов: замените его, чтобы командовать ими иначе, не трогая команды,
которые применяют конфиг.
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

const logsUsage = `vpnctl logs [-n N] [-f] <агент> — последние N строк лога агента

N — сколько последних строк (по умолчанию %s), -f — досматривать файл,
пока не прервут (Ctrl-C); ротация лога замечается и чтение начинается
заново. Лог одного агента за раз.
`

// Manifest is the lifecycle plugin: the default of its kind, owner of the
// agent commands and of `plugins`.
func Manifest() plugin.Manifest {
	return plugin.Manifest{
		Name:    "lifecycle-launchd",
		Kind:    plugin.KindLifecycle,
		Summary: "агенты launchd и plugins.json",
		Help:    helpText,
		Default: true,
		Impl:    Supervisor{},
		Commands: []plugin.Command{
			{Name: "list", Usage: listUsage, Run: listCommand},
			{Name: "status", Usage: statusUsage, Run: statusCommand},
			{Name: "start", Usage: startUsage, Run: agentCommand("start")},
			{Name: "stop", Usage: stopUsage, Run: agentCommand("stop")},
			{Name: "restart", Usage: restartUsage, Run: agentCommand("restart")},
			{Name: "logs", Usage: fmt.Sprintf(logsUsage, strconv.Itoa(config.Get().Control.LogLines)), Run: logsCommand},
			{Name: "plugins", Usage: pluginsUsage, Run: pluginsCommand},
		},
	}
}

func listCommand(c plugin.Context) int {
	if err := List(c.Stdout); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	return 0
}

func statusCommand(c plugin.Context) int {
	fs := plugin.FlagSet(c, "status", statusUsage)
	fs.Parse(c.Args)
	if err := Status(c.Stdout, fs.Args()); err != nil {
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
		fs := plugin.FlagSet(c, name, map[string]string{"start": startUsage, "stop": stopUsage, "restart": restartUsage}[name])
		fs.Parse(c.Args)
		if len(fs.Args()) == 0 {
			fs.Usage()
			return 2
		}
		switch name {
		case "start":
			err = Start(paths, c.Stdout, fs.Args())
		case "stop":
			err = Stop(c.Stdout, fs.Args())
		case "restart":
			err = Restart(c.Stdout, fs.Args())
		}
		if err != nil {
			return plugin.Fail(c.Stderr, err)
		}
		return 0
	}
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
	agents, err := Resolve(fs.Args())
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
	if err := Logs(ctx, paths, c.Stdout, agents[0], *n, *follow); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	return 0
}
