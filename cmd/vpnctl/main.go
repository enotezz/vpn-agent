// Command vpnctl manages the launchd agents of the installation: their
// list, state, start, stop, restart, the logs, and the hosts list (add).
// Reading needs neither root nor the lock; start, stop, restart and add
// re-exec through sudo — only root drives the system domain's daemons and
// applies the config — and start and add take the lock like every writer of
// the live directory; stop and restart cut a running tick instead of
// waiting for it.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/config"
	"vpn-agent/internal/ctl"
)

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

var configUsage = `vpnctl config [ключ] — конфигурация, по которой работают команды

Без ключа — вся: строки «ключ = значение», как их пишет TOML, включая
выведенные (метки агентов, anchor). С ключом — одно значение: строка как
есть, длительность в секундах, массив — по элементу в строке. Установщик
(install.sh) и e2e/run.sh берут отсюда свои константы. Чтение: ни root,
ни блокировка не нужны.
`

var subUsage = map[string]string{
	"config":  configUsage,
	"list":    listUsage,
	"status":  statusUsage,
	"start":   startUsage,
	"stop":    stopUsage,
	"restart": restartUsage,
	"add":     addUsage,
	"logs":    logsUsage,
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Printf(usageText, strconv.Itoa(config.Get().Control.LogLines))
		return 0
	}
	switch name, rest := args[0], args[1:]; name {
	case "help", "-h", "--help":
		if len(rest) == 0 {
			fmt.Printf(usageText, strconv.Itoa(config.Get().Control.LogLines))
			return 0
		}
		if text, ok := subUsage[rest[0]]; ok {
			fmt.Print(text)
			return 0
		}
		fmt.Fprintf(os.Stderr, "vpnctl: нет команды %q\n", rest[0])
		return 2
	case "config":
		fs := newFlagSet(name, configUsage)
		fs.Parse(rest)
		if len(fs.Args()) > 1 {
			fs.Usage()
			return 2
		}
		key := ""
		if len(fs.Args()) == 1 {
			key = fs.Args()[0]
		}
		if err := ctl.Config(os.Stdout, key); err != nil {
			return fail(err)
		}
		return 0
	case "list":
		fs := newFlagSet(name, listUsage)
		fs.Parse(rest)
		if err := ctl.List(os.Stdout); err != nil {
			return fail(err)
		}
		return 0
	case "status":
		fs := newFlagSet(name, statusUsage)
		fs.Parse(rest)
		if err := ctl.Status(os.Stdout, fs.Args()); err != nil {
			return fail(err)
		}
		return 0
	case "start", "stop", "restart":
		// Только root управляет демонами системного домена; песочница и
		// сухой прогон — свои.
		if appdir.NeedRoot(false) {
			if err := appdir.Elevate(); err != nil {
				return fail(err)
			}
		}
		paths, err := appdir.New()
		if err != nil {
			return fail(err)
		}
		fs := newFlagSet(name, subUsage[name])
		fs.Parse(rest)
		if len(fs.Args()) == 0 {
			fs.Usage()
			return 2
		}
		switch name {
		case "start":
			err = ctl.Start(paths, os.Stdout, fs.Args())
		case "stop":
			err = ctl.Stop(os.Stdout, fs.Args())
		case "restart":
			err = ctl.Restart(os.Stdout, fs.Args())
		}
		if err != nil {
			return fail(err)
		}
		return 0
	case "add":
		fs := newFlagSet(name, addUsage)
		dryRun := fs.Bool("dry-run", false, "показать, что будет добавлено, ничего не записывая")
		fs.Parse(rest)
		// Только root правит hosts и применяет конфиг; песочница и сухой
		// прогон — свои.
		if appdir.NeedRoot(*dryRun) {
			if err := appdir.Elevate(); err != nil {
				return fail(err)
			}
		}
		paths, err := appdir.New()
		if err != nil {
			return fail(err)
		}
		if len(fs.Args()) == 0 {
			fs.Usage()
			return 2
		}
		if err := ctl.AddHosts(paths, os.Stdout, fs.Args(), *dryRun); err != nil {
			return fail(err)
		}
		return 0
	case "logs":
		fs := newFlagSet(name, fmt.Sprintf(logsUsage, strconv.Itoa(config.Get().Control.LogLines)))
		n := fs.Int("n", config.Get().Control.LogLines, "сколько последних строк напечатать")
		follow := fs.Bool("f", false, "досматривать лог, пока не прервут")
		fs.Parse(rest)
		if fs.NArg() != 1 {
			fs.Usage()
			return 2
		}
		if *n < 1 {
			return fail(fmt.Errorf("-n должно быть >= 1"))
		}
		agents, err := ctl.Resolve(fs.Args())
		if err != nil {
			return fail(err)
		}
		if len(agents) != 1 {
			return fail(fmt.Errorf("logs берёт одного агента"))
		}
		paths, err := appdir.New()
		if err != nil {
			return fail(err)
		}
		// Ctrl-C заканчивает досмотр, не роняя команду.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := ctl.Logs(ctx, paths, os.Stdout, agents[0], *n, *follow); err != nil {
			return fail(err)
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "vpnctl: нет команды %q (см. vpnctl help)\n", name)
		return 2
	}
}

// newFlagSet makes the flag set of a subcommand, whose usage is its text.
func newFlagSet(name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	return fs
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "vpnctl:", err)
	return 1
}
