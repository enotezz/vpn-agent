// Package help is the help plugin: it prints what the registry knows — the
// usage of vpnctl, of one command, of one plugin — so that a command's text
// lives with the plugin that owns it.
package help

import (
	"fmt"
	"io"
	"strconv"

	"vpn-agent/internal/config"
	"vpn-agent/internal/plugin"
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
  events [-n N] [-f]  последние N системных событий, -f — досматривать
  plugins             виды плагинов и что включено; use, forget, help — подкоманды
  metrics             установка в числах: закрепление, статистика серверов, счётчики

  config [ключ]       все настройки в действии или одно значение по ключу

Агенты: router, front, subupdate, select, sense; «all» — все пять.
start, stop, restart и add сами запрашивают sudo (add --dry-run — нет);
VPN_SLICE_HOME переносит команду в песочницу — её launchd-домен и её plist'ы.
`

const helpUsage = `vpnctl help [команда] — эта справка или справка команды
`

const helpText = `Справка читает реестр плагинов: ` + "`vpnctl help <команда>`" + ` печатает текст
команды, ` + "`vpnctl plugins help <имя>`" + ` — описание плагина. Сама команда ` + "`help`" + ` —
плагин: замените его, чтобы менять формат справки, не трогая ядро.
`

// Help prints the texts the registry carries.
type Help struct{}

// Usage is what `vpnctl` without arguments prints.
func (Help) Usage(w io.Writer) {
	fmt.Fprintf(w, usageText, strconv.Itoa(config.Get().Control.LogLines))
}

// Command prints the usage of the command and says whether there is one.
func (Help) Command(w io.Writer, name string) bool {
	cmd, ok := plugin.FindCommand(name)
	if !ok {
		return false
	}
	fmt.Fprint(w, cmd.Usage)
	return true
}

// Plugin prints what a plugin says of itself: its help, else its summary.
func (Help) Plugin(w io.Writer, name string) bool {
	m, ok := plugin.Lookup(name)
	if !ok {
		return false
	}
	if m.Help != "" {
		fmt.Fprint(w, m.Help)
	} else {
		fmt.Fprintln(w, m.Summary)
	}
	return true
}

// Manifest is the help plugin: the default of its kind, owner of `help`.
func Manifest() plugin.Manifest {
	return plugin.Manifest{
		Name:    "help",
		Kind:    plugin.KindHelp,
		Summary: "справка команд и плагинов",
		Help:    helpText,
		Default: true,
		Impl:    Help{},
		Commands: []plugin.Command{{
			Name:  "help",
			Usage: helpUsage,
			Run:   helpCommand,
		}},
	}
}

// helpCommand is `vpnctl help [команда]`: the usage, or one command's.
func helpCommand(c plugin.Context) int {
	var h Help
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
