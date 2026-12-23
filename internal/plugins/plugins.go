// Package plugins is the set of plugins this build carries. Every main
// registers it before it does anything else: a command looks its plugin up
// in the registry, and a tick asks the registry which implementation of a
// kind the owner turned on.
package plugins

import (
	"vpn-agent/internal/appdir"
	"vpn-agent/internal/jev"
	"vpn-agent/internal/plugin"
	"vpn-agent/internal/plugins/add"
	"vpn-agent/internal/plugins/events"
	"vpn-agent/internal/plugins/help"
	"vpn-agent/internal/plugins/lifecycle"
	"vpn-agent/internal/plugins/observability"
	"vpn-agent/internal/probe"
	"vpn-agent/internal/selector"
	"vpn-agent/internal/subscription"
)

const defaultDeciderHelp = `Выбор сервера по параметрам: закрепляется лидер шорт-листа — лучших по замерам
рукопожатия, истории сбоев и сквозной проверке. Ничего не читает, никуда не
ходит и не ломается. Плагин по умолчанию вида select-server: работает, пока
владелец не включил другой (vpnctl plugins use).
`

const jevDeciderHelp = `Выбор сервера через TypeSafe AI Jev: модели отдаётся шорт-лист лучших по замерам
серверов — теги, страны, транспорты и числа, без адресов и учётных данных —
и политика из select-policy. Читает ключ (файл typesafe-api-key, иначе
переменная TYPESAFE_API_KEY) и адрес (jev-url) в момент решения и ходит к
модели через роутер. Включается командой
vpnctl plugins use select-server-typesafe-jev --token КЛЮЧ.
Здоровое закрепление Jev не спрашивают — его двигает только измеренный сбой.
`

// RegisterAll puts the built-in plugins into the registry. It fails only on
// a mistake of the build — two plugins named alike, two defaults of a kind —
// which is why a main reports the error and stops.
func RegisterAll() error {
	manifests := []plugin.Manifest{
		help.Manifest(), events.Manifest(), lifecycle.Manifest(), add.Manifest(),
		{
			Name:    "select-server-default",
			Kind:    plugin.KindDecider,
			Summary: "выбор сервера по параметрам",
			Help:    defaultDeciderHelp,
			Default: true,
			Impl:    selector.DefaultDecider{},
		},
		{
			Name:    "select-server-typesafe-jev",
			Kind:    plugin.KindDecider,
			Summary: "выбор сервера через TypeSafe AI Jev",
			Help:    jevDeciderHelp,
			// The key the command writes before it asks for root.
			SecretFile: func(p *appdir.Paths) string { return p.APIKey },
			Impl:       jev.Decider{},
		},
		{
			Name:    "subscription-sova",
			Kind:    plugin.KindSource,
			Summary: "подписка SOVA: панель за sub-url",
			Help: `Список серверов с панели SOVA: адрес в sub-url, запрос с именем машины (IOPlatformUUID),
vless-ссылки становятся выходами xray. Серверы сортируются по адресу, порту,
транспорту и отпечатку, теги — sova-<страна>[-n]: перестановка upstream не
перенумеровывает их. Ротация адресов применяется раз в неделю, пока текущие
отвечают. Плагин по умолчанию вида subscription; другой источник — список
«IP + creds» — включается командой plugins use, когда появится в сборке.`,
			Default: true,
			Impl:    subscription.SOVA{},
		},
		{
			Name:    "observatory-tcp",
			Kind:    plugin.KindObservatory,
			Summary: "замеры: рукопожатие TCP и запрос через роутер",
			Help: `Как измеряются серверы и пути: три TCP-рукопожатия к адресу сервера; сквозная
проба — HTTP-запрос через роутер (probe-in) или напрямую. Замеры через роутер
идут только через его инбаунды: мимо него мёртвый туннель сошёл бы за живой.
Плагин по умолчанию вида observatory.`,
			Default: true,
			Impl:    probe.TCPObserver{},
		},
		observability.Manifest(),
		// The jobs: what a `plugins use` of a kind starts at once, and what
		// `vpnctl plugins` lists with launchd's state of them. The agent of a
		// job is its entry of [agents], where its interval and log live.
		{Name: "sub-update", Kind: plugin.KindJob, Agent: "subupdate", Summary: "обновление подписки", Uses: []plugin.Kind{plugin.KindSource}},
		{Name: "select", Kind: plugin.KindJob, Agent: "select", Summary: "выбор сервера и закрепление", Uses: []plugin.Kind{plugin.KindDecider, plugin.KindObservatory}},
		{Name: "sense", Kind: plugin.KindJob, Agent: "sense", Summary: "автопробник: ограниченные домены — в hosts", Uses: []plugin.Kind{plugin.KindObservatory}},
	}
	for _, m := range manifests {
		if err := plugin.Add(m); err != nil {
			return err
		}
	}
	return nil
}
