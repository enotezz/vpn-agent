package plugin

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"vpn-agent/internal/config"
)

const configUsage = `vpnctl config [ключ] — конфигурация, по которой работают команды

Без ключа — вся: строки «ключ = значение», как их пишет TOML, включая
выведенные (метки агентов, anchor). С ключом — одно значение: строка как
есть, длительность в секундах, массив — по элементу в строке. Установщик
(install.sh) и e2e/run.sh берут отсюда свои константы. Чтение: ни root,
ни блокировка не нужны.
`

// Core is the kernel's own manifest: the command that prints the settings in
// effect. The installer and the end-to-end runner read their constants
// through it before any plugin is asked for, so it belongs to no plugin.
func Core() Manifest {
	return Manifest{
		Name:     "core",
		Commands: []Command{{Name: "config", Usage: configUsage, Run: configCommand}},
	}
}

func init() { Add(Core()) }

// configCommand is `vpnctl config [ключ]`.
func configCommand(c Context) int {
	fs := FlagSet(c, "config", configUsage)
	fs.Parse(c.Args)
	if len(fs.Args()) > 1 {
		fs.Usage()
		return 2
	}
	key := ""
	if len(fs.Args()) == 1 {
		key = fs.Args()[0]
	}
	if err := printConfig(c.Stdout, key); err != nil {
		return Fail(c.Stderr, err)
	}
	return 0
}

// printConfig prints the settings in effect: every value with its key, or
// one. Without a key the output is lines of `key = value`, strings quoted,
// arrays and tables as TOML writes them — the whole of what the commands run
// by, the derived values (the labels, the anchor) included. With a key, one
// value alone: a string as it is, a duration in whole seconds, an array one
// element a line. The installer and the end-to-end runner take their
// constants from here, so the TOML is read in one place. Reading needs
// neither root nor the lock.
func printConfig(w io.Writer, key string) error {
	values := map[string]any{}
	var keys []string
	config.Walk(config.Get(), func(k string, v any) {
		values[k] = v
		keys = append(keys, k)
	})
	if key != "" {
		value, ok := values[key]
		if !ok {
			return fmt.Errorf("нет ключа %q (vpnctl config — все ключи)", key)
		}
		_, err := fmt.Fprint(w, plain(value))
		return err
	}
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s = %s\n", k, quoted(values[k]))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// plain is one value for a script: a duration in whole seconds, an array a
// line an element, a table a `name value` line an entry.
func plain(value any) string {
	switch v := value.(type) {
	case string:
		return v + "\n"
	case time.Duration:
		return strconv.FormatInt(int64(v/time.Second), 10) + "\n"
	case []string:
		return strings.Join(v, "\n") + "\n"
	case map[string]string:
		var lines []string
		for _, name := range slices.Sorted(maps.Keys(v)) {
			lines = append(lines, name+" "+v[name])
		}
		return strings.Join(lines, "\n") + "\n"
	}
	return quoted(value) + "\n"
}

// quoted is a value the way TOML writes it.
func quoted(value any) string {
	switch v := value.(type) {
	case string:
		return strconv.Quote(v)
	case time.Duration:
		return strconv.Quote(v.String())
	case []string:
		parts := make([]string, len(v))
		for i, s := range v {
			parts[i] = strconv.Quote(s)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case map[string]string:
		var parts []string
		for _, name := range slices.Sorted(maps.Keys(v)) {
			parts = append(parts, strconv.Quote(name)+" = "+strconv.Quote(v[name]))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
	return fmt.Sprint(value)
}
