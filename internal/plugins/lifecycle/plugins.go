package lifecycle

import (
	"fmt"
	"os"
	"strings"

	"vpn-agent/internal/appdir"
	"vpn-agent/internal/plugin"
)

const pluginsUsage = `vpnctl plugins — плагины установки: виды, что включено, задания

Без аргументов — виды с их плагинами: по умолчанию, включён командой use,
выключен или отсутствует в этой сборке; задания — с состоянием launchd.
Подкоманды:
  use <имя> [--token КЛЮЧ] [--no-start]   включить плагин — вид переходит к нему
  forget <вид|имя> [--no-start]           вернуть виду плагин по умолчанию
  help <имя>                              что делает плагин, какие файлы читает
Чтение списка: ни root, ни блокировка не нужны.
`

const useUsage = `vpnctl plugins use <имя> [--token КЛЮЧ] [--no-start] — включить плагин

Плагин становится активной реализацией своего вида: с этого момента его
спрашивают потребители вида — задания, чей манифест называет вид, — и они
запускаются сразу, тактом (kickstart). Плагину, которому нужен ключ, ключ
берётся из --token, иначе из переменной окружения TYPESAFE_API_KEY, иначе
остаётся прежний файл ключа; нет ни того, ни другого, ни файла — команда
объясняет это и ничего не записывает. --token виден в ps: надёжнее
переменная. Ключ пишется файлом 0600 от пользователя, до sudo. --no-start
записывает выбор, потребителей не запуская: его возьмут ближайшим тактом —
так делает установщик. Заблокированный каталог ждёт, как всякий писатель.
Запрашивает sudo, когда есть кого запускать.
`

const forgetUsage = `vpnctl plugins forget <вид|имя> [--no-start] — вернуть виду плагин по умолчанию

Выбор вида убирается из plugins.json, и вид работает со своим плагином по
умолчанию; потребители вида запускаются тактом сразу, если не --no-start.
Файл ключа выключенного плагина не трогается. Запрашивает sudo, когда есть
кого запускать.
`

const pluginsHelpUsage = `vpnctl plugins help <имя> — что делает плагин

Печатает описание плагина из его манифеста: что он делает, какие файлы
читает и что меняет.
`

// kinds is the order `vpnctl plugins` lists the kinds in; jobs come last.
var kinds = []plugin.Kind{
	plugin.KindHelp, plugin.KindLifecycle, plugin.KindEvents,
	plugin.KindDecider, plugin.KindSource, plugin.KindObservatory, plugin.KindReport,
}

// elevate re-runs the command through sudo; a test keeps it from doing so.
var elevate = appdir.ElevateArgs

// pluginsCommand is `vpnctl plugins [use|forget|help …]`.
func pluginsCommand(c plugin.Context) int {
	switch {
	case len(c.Args) == 0:
		return listPlugins(c)
	case c.Args[0] == "use":
		return useCommand(c, c.Args[1:])
	case c.Args[0] == "forget":
		return forgetCommand(c, c.Args[1:])
	case c.Args[0] == "help":
		return pluginHelpCommand(c, c.Args[1:])
	}
	fmt.Fprintf(c.Stderr, "vpnctl: нет команды %q\n", c.Args[0])
	return 2
}

// listPlugins prints the kinds with their plugins and state, then the jobs
// with what launchd holds of them. A name chosen but absent from the build is
// listed too: the owner must see that the choice has nothing behind it.
func listPlugins(c plugin.Context) int {
	paths, err := appdir.New()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	// The choices as written, not as ReadActive trimmed them.
	plugin.ReadActive(paths, c.Stderr)
	raw := plugin.Active{}
	if found, err := appdir.ReadJSON(paths.Plugins, &raw); err != nil || !found {
		raw = plugin.Active{}
	}
	fmt.Fprintf(c.Stdout, "%-18s %-30s %s\n", "вид", "плагин", "состояние")
	for _, k := range kinds {
		choice, chosen := raw.Choices[string(k)]
		for _, m := range plugin.OfKind(k) {
			state := "выключен"
			switch {
			case chosen && m.Name == choice:
				state = "включён"
			case m.Default:
				state = "по умолчанию"
			}
			fmt.Fprintf(c.Stdout, "%-18s %-30s %s\n", k, m.Name, state)
		}
		if chosen {
			if _, ok := plugin.Lookup(choice); !ok {
				fmt.Fprintf(c.Stdout, "%-18s %-30s %s\n", k, choice, "нет в сборке")
			}
		}
	}
	for _, m := range plugin.OfKind(plugin.KindJob) {
		a, ok := agentNamed(m.Agent)
		if !ok {
			continue
		}
		plist, err := appdir.Plist(a.Label)
		if err != nil {
			return plugin.Fail(c.Stderr, err)
		}
		fmt.Fprintf(c.Stdout, "%-18s %-30s %s\n", "задание", m.Name, a.note(serviceState(a.Label), appdir.FileExists(plist)))
	}
	return 0
}

func agentNamed(name string) (Agent, bool) {
	for _, a := range Agents() {
		if a.Name == name {
			return a, true
		}
	}
	return Agent{}, false
}

// useCommand is `vpnctl plugins use <имя> [--token КЛЮЧ] [--no-start]`. The
// key is read and written as the user, before the command asks for root;
// then, under one lock, the choice is saved and the consumers are started —
// the lock does not nest, so the start goes through the Supervisor, which
// takes none.
func useCommand(c plugin.Context, args []string) int {
	name, args := leadingName(args)
	fs := plugin.FlagSet(c, "plugins use", useUsage)
	token := fs.String("token", "", "ключ плагина; надёжнее переменная окружения TYPESAFE_API_KEY")
	noStart := fs.Bool("no-start", false, "записать выбор, потребителей не запускать: возьмут ближайшим тактом")
	fs.Parse(args)
	if name == "" {
		if fs.NArg() != 1 {
			fs.Usage()
			return 2
		}
		name = fs.Arg(0) // the flags came first
	} else if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	m, ok := plugin.Lookup(name)
	if !ok || !switchable(m) {
		fmt.Fprintf(c.Stderr, "vpnctl: нет плагина %q\n", name)
		return 2
	}
	paths, err := appdir.New()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	active := plugin.ReadActive(paths, c.Stderr)
	if m.Default {
		fmt.Fprintf(c.Stdout, "%s: уже по умолчанию\n", m.Name)
		return 0
	}
	key, ok := keyOf(paths, m, *token)
	if !ok {
		fmt.Fprintln(c.Stderr, "vpnctl: нужен ключ: --token или TYPESAFE_API_KEY")
		return 2
	}
	if key != "" {
		if err := appdir.WriteAtomic(m.SecretFile(paths), []byte(key+"\n"), 0o600); err != nil {
			return plugin.Fail(c.Stderr, err)
		}
	}
	consumers := plugin.Consumers(m.Kind)
	if !*noStart && len(consumers) > 0 && appdir.NeedRoot(false) {
		if err := elevate([]string{"plugins", "use", m.Name}); err != nil {
			return plugin.Fail(c.Stderr, err)
		}
	}
	release, err := paths.Lock()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	defer release()
	active.Choices[string(m.Kind)] = m.Name
	if err := plugin.SaveActive(paths, active); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	fmt.Fprintf(c.Stdout, "%s: включён, вид %s\n", m.Name, m.Kind)
	plugin.Emit(paths, plugin.EvPluginEnabled, "vpnctl", m.Name)
	if !*noStart {
		if err := (Supervisor{}).Start(paths, c.Stdout, namesOf(consumers)...); err != nil {
			return plugin.Fail(c.Stderr, err)
		}
	}
	return 0
}

// forgetCommand is `vpnctl plugins forget <вид|имя> [--no-start]`: the kind
// goes back to its default plugin; the forgotten plugin's key file stays.
func forgetCommand(c plugin.Context, args []string) int {
	name, args := leadingName(args)
	fs := plugin.FlagSet(c, "plugins forget", forgetUsage)
	noStart := fs.Bool("no-start", false, "записать выбор, потребителей не запускать: возьмут ближайшим тактом")
	fs.Parse(args)
	if name == "" {
		if fs.NArg() != 1 {
			fs.Usage()
			return 2
		}
		name = fs.Arg(0) // the flags came first
	} else if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	kind := plugin.Kind(name)
	if m, ok := plugin.Lookup(name); ok {
		kind = m.Kind
	}
	if !switchableKind(kind) {
		fmt.Fprintf(c.Stderr, "vpnctl: %q не вид и не плагин\n", name)
		return 2
	}
	paths, err := appdir.New()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	active := plugin.ReadActive(paths, c.Stderr)
	if _, chosen := active.Choice(kind); !chosen {
		fmt.Fprintf(c.Stdout, "%s: уже по умолчанию\n", kind)
		return 0
	}
	consumers := plugin.Consumers(kind)
	if !*noStart && len(consumers) > 0 && appdir.NeedRoot(false) {
		if err := elevate([]string{"plugins", "forget", string(kind)}); err != nil {
			return plugin.Fail(c.Stderr, err)
		}
	}
	release, err := paths.Lock()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	defer release()
	delete(active.Choices, string(kind))
	if err := plugin.SaveActive(paths, active); err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	dflt, _ := active.Of(kind)
	fmt.Fprintf(c.Stdout, "%s: по умолчанию, %s\n", kind, dflt.Name)
	plugin.Emit(paths, plugin.EvPluginDisabled, "vpnctl", string(kind))
	if !*noStart {
		if err := (Supervisor{}).Start(paths, c.Stdout, namesOf(consumers)...); err != nil {
			return plugin.Fail(c.Stderr, err)
		}
	}
	return 0
}

// pluginHelpCommand is `vpnctl plugins help <имя>`: the help plugin's text of
// the plugin, or the manifest's own where there is no helper.
func pluginHelpCommand(c plugin.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprint(c.Stderr, pluginsHelpUsage)
		return 2
	}
	paths, err := appdir.New()
	if err != nil {
		return plugin.Fail(c.Stderr, err)
	}
	if m, ok := plugin.ReadActive(paths, c.Stderr).Of(plugin.KindHelp); ok {
		if h, ok := m.Impl.(plugin.Helper); ok && h.Plugin(c.Stdout, args[0]) {
			return 0
		}
	}
	m, ok := plugin.Lookup(args[0])
	if !ok {
		fmt.Fprintf(c.Stderr, "vpnctl: нет плагина %q\n", args[0])
		return 2
	}
	if m.Help != "" {
		fmt.Fprint(c.Stdout, m.Help)
	} else {
		fmt.Fprintln(c.Stdout, m.Summary)
	}
	return 0
}

// keyOf returns the key the plugin is enabled with — the flag's, else the
// variable's, else the one already in its file — and whether there is one
// when the plugin needs it.
func keyOf(paths *appdir.Paths, m plugin.Manifest, token string) (string, bool) {
	if m.SecretFile == nil {
		return "", true
	}
	if key := strings.TrimSpace(token); key != "" {
		return key, true
	}
	if key := strings.TrimSpace(os.Getenv("TYPESAFE_API_KEY")); key != "" {
		return key, true
	}
	if appdir.FileExists(m.SecretFile(paths)) {
		return "", true
	}
	return "", false
}

// leadingName takes the argument that names the plugin off the front of the
// command — the command is written `use <имя> [--token …]`, and the flag
// parser stops at the first argument that is no flag.
func leadingName(args []string) (name string, rest []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func namesOf(manifests []plugin.Manifest) []string {
	names := make([]string, len(manifests))
	for i, m := range manifests {
		names[i] = m.Name
	}
	return names
}

// switchable says whether a plugin can be turned on and off: one of a kind,
// and no job.
func switchable(m plugin.Manifest) bool {
	return m.Kind != "" && m.Kind != plugin.KindJob
}

// switchableKind says whether a kind has plugins to choose between.
func switchableKind(k plugin.Kind) bool {
	return k != "" && k != plugin.KindJob && len(plugin.OfKind(k)) > 0
}
