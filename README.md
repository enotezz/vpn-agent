# vpn-agent

Локальный split-tunnel роутер на xray: хосты из списка ходят через VPN (SOVA),
всё остальное — напрямую. Выбор сервера автоматический (leastPing), подписка
обновляется сама.

## Схема

```
терминал (env :10800) ─────────┐
GUI-приложения (систем. прокси)─┤
                                ▼
                     роутер xray :10800 http / :10801 socks
                     hosts-список ──► vless ──► SOVA-сервер
                     всё остальное ──► direct (напрямую)
```

`happ` в цепочке не участвует: его встроенные правила роутинга урезаны
(ломали `discordapp.net`) и не отключаются. Роутер держит собственное
vless-соединение с сервером провайдера.

## Файлы

| Файл | Назначение |
|---|---|
| `bin/vpn-slice` | генератор конфига роутера из `hosts` + управление сервисом |
| `bin/sub-update` | обновление подписки (fetch + парсинг 41 сервера) |
| `etc/hosts` | список хостов через VPN (суффикс-матч) и IP/CIDR |
| `etc/server.json` | массив vless-outbound'ов (генерируется `sub-update` из подписки) |
| `etc/com.enotezz.vpn-slice.plist` | LaunchAgent роутера (KeepAlive, порт 10800/10801) |
| `etc/com.enotezz.vpn-slice-subupdate.plist` | таймер обновления подписки (6ч + при загрузке) |

Живые копии лежат в `~/.config/vpn-slice/`, LaunchAgents — в
`~/Library/LaunchAgents/`. Правки вносятся в этот репозиторий, затем
`install.sh` (или вручную) раскладывает их на места.

## Установка

```bash
./install.sh
```

Скрипт копирует скрипты и конфиги в `~/.config/vpn-slice/`, ставит оба
LaunchAgent'а и печатает оставшиеся шаги (zshrc, системный прокси):

```bash
# ~/.zshrc — терминал через роутер (с проверкой живости):
if nc -z -w 1 127.0.0.1 10800 2>/dev/null; then
  export HTTPS_PROXY=http://127.0.0.1:10800 HTTP_PROXY=http://127.0.0.1:10800
  export https_proxy=http://127.0.0.1:10800 http_proxy=http://127.0.0.1:10800
  export NO_PROXY="localhost,127.0.0.1,::1,0.0.0.0" no_proxy="$NO_PROXY"
fi
alias vpn-slice="$HOME/.config/vpn-slice/vpn-slice"

# системный прокси для GUI-приложений (Discord/Telegram/Chrome):
networksetup -setwebproxy "Wi-Fi" 127.0.0.1 10800
networksetup -setsecurewebproxy "Wi-Fi" 127.0.0.1 10800
networksetup -setsocksfirewallproxy "Wi-Fi" 127.0.0.1 10801
```

Требуется `xray` (`brew install xray`) — сервис запускает
`xray run -config ~/.config/vpn-slice/config.json`.

## Формат hosts

```
typesafe.ai          # суффикс-матч: покрывает api.jev.example.com и поддомены
1.2.3.4              # IP
10.0.0.0/8           # CIDR
# строки с # — комментарии
```

После правки: `vpn-slice` — пересобирает `config.json`, валидирует его
(`xray run -test`) и только затем перезапускает сервис. Битая запись
не уронит работающий роутер.

## Автовыбор сервера

Когда в `server.json` больше одного сервера, генератор включает:

- **observatory** — проба каждого сервера раз в 5 минут реальным запросом
  (`generate_204`) через его туннель;
- **балансер leastPing** — трафик списка уходит через самый быстрый сервер;
  при смерти сервера трафик автоматически переезжает на живой, без рестарта.

Конфиг подписки привязан к устройству: панель отдаёт реальный список только
с заголовком `X-HWID: <IOPlatformUUID>` (иначе — заглушки `0.0.0.0:1`).
Поэтому `bin/sub-update` подписывается UUID'ом этой машины. Сервер
с российским выходом (`sova-ru-*`) исключён: leastPing выбрал бы его как
ближайший, а он не открывает заблокированные ресурсы.

## Диагностика

```bash
tail -f ~/.config/vpn-slice/slice.log        # каждый хост и его маршрут [-> sova-xx | -> direct]
tail -f ~/.config/vpn-slice/sub-update.log   # обновления подписки
nc -z 127.0.0.1 10800 && echo router up
launchctl print "gui/$(id -u)/com.enotezz.vpn-slice" | grep state
vpn-slice                                     # пересобрать + перезапустить
```

## Известные ограничения

- **UDP не проксируется** (голос в Discord/Telegram) — HTTP-прокси и socks
  inbound без UDP-ассоциаций. Для голоса включай TUN в happ.
- Подписка HWID-привязана: `server.json` валиден только на этой машине.
- **Личное**: `etc/server.json` содержит ключ подписки, а URL ниже —
  персональный токен. Не публиковать репозиторий.

Подписка SOVA: <https://subs.thesova.click/8HC9TZ7BJ4PW9Ztm>
