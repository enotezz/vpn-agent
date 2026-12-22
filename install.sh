#!/bin/bash
# Установка vpn-slice: собирает бинарники, раскладывает конфиги из репозитория
# на рабочие места и регистрирует LaunchAgents.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
cfg="$HOME/.config/vpn-slice"
la="$HOME/Library/LaunchAgents"
u=$(id -u)
agents="com.enotezz.vpn-slice com.enotezz.vpn-slice-subupdate com.enotezz.vpn-slice-sense"

command -v go >/dev/null || { echo "!!! нужен Go (https://go.dev/dl)" >&2; exit 1; }

# launchd PATH не содержит /opt/homebrew и /usr/local — xray ищем явно.
xray=""
for c in /opt/homebrew/bin/xray /usr/local/bin/xray "$(command -v xray || true)"; do
  [ -n "$c" ] && [ -x "$c" ] && { xray="$c"; break; }
done
[ -n "$xray" ] || { echo "!!! нужен xray: brew install xray" >&2; exit 1; }
[ -f "$dir/etc/sub-url" ] || [ -f "$cfg/sub-url" ] || {
  echo "!!! нет etc/sub-url (URL подписки, одна строка; в git не лежит)" >&2; exit 1; }

mkdir -p "$cfg" "$la"

# Бинарники становятся на пути прежних скриптов (alias в ~/.zshrc не меняется),
# но сначала собираются во временную папку: go не пишет поверх не-бинарников, а
# рабочие инструменты не должны пропадать до успешной сборки. Недописанные
# шаблоны и папка сборки не должны пережить прерванную установку.
stage=$(mktemp -d "$cfg/stage.XXXXXX")
trap 'rm -rf "$stage"; rm -f "$la"/*.plist.new' EXIT
(cd "$dir" && go build -trimpath -ldflags='-s -w' -o "$stage" ./cmd/vpn-slice ./cmd/sub-update ./cmd/vpn-select ./cmd/vpn-sense)
mv -f "$stage"/* "$cfg/"
rmdir "$stage"

# персональные файлы (вне git); живые hosts/server.json/sub-url не перетираем
for f in sub-url server.json hosts select-policy typesafe-api-key; do
  [ -f "$cfg/$f" ] || [ ! -f "$dir/etc/$f" ] || cp "$dir/etc/$f" "$cfg/$f"
done
chmod 600 "$cfg/sub-url" "$cfg/server.json" "$cfg/typesafe-api-key" 2>/dev/null || true

# Ключ TypeSafe AI для vpn-select: launchd не видит окружения оболочки, поэтому
# ключ живёт личным файлом. Если его нет ни в etc/, ни в живой папке — при
# установке берём из TYPESAFE_API_KEY.
if [ ! -s "$cfg/typesafe-api-key" ] && [ -n "${TYPESAFE_API_KEY:-}" ]; then
  (umask 077; printf '%s\n' "$TYPESAFE_API_KEY" > "$cfg/typesafe-api-key")
fi
if [ -s "$cfg/typesafe-api-key" ]; then
  agents="$agents com.enotezz.vpn-slice-select"
else
  echo "!!! нет ключа TypeSafe AI (etc/typesafe-api-key или TYPESAFE_API_KEY) — выбор сервера через Jev не устанавливается (остаётся leastPing)" >&2
fi

# plist — шаблоны (@HOME@, @XRAY@). Незагруженные агенты ставим сразу: vpn-slice при
# первом запуске сам делает bootstrap агента роутера и ждёт порт.
for p in $agents; do
  sed -e "s|@HOME@|$HOME|g" -e "s|@XRAY@|$xray|g" "$dir/etc/$p.plist" > "$la/$p.plist.new"
  launchctl print "gui/$u/$p" >/dev/null 2>&1 || mv -f "$la/$p.plist.new" "$la/$p.plist"
done

# config.json собрать и провалидировать ДО старта сервиса: иначе launchd крутит
# xray на отсутствующем конфиге (KeepAlive). При переустановке достаточно
# валидации: рабочие hosts, server.json и selected.json не менялись, а рестарт
# рвал бы соединения. Кандидат валидации несёт те же ключи, что живой конфиг —
# не оставляем его в живой папке.
[ -f "$cfg/server.json" ] || "$cfg/sub-update"
if [ -f "$cfg/config.json" ]; then
  "$cfg/vpn-slice" --dry-run
  rm -f "$cfg/config.new.json"
else
  "$cfg/vpn-slice"
fi

# Загруженные агенты перезагружаем, только если plist изменился: kickstart не
# перечитывает определение с диска.
for p in $agents; do
  if [ -f "$la/$p.plist.new" ]; then
    if [ -f "$la/$p.plist" ] && cmp -s "$la/$p.plist.new" "$la/$p.plist"; then
      rm -f "$la/$p.plist.new"
      continue
    fi
    launchctl bootout "gui/$u/$p" 2>/dev/null || true
    mv -f "$la/$p.plist.new" "$la/$p.plist"
  fi
  launchctl print "gui/$u/$p" >/dev/null 2>&1 || launchctl bootstrap "gui/$u" "$la/$p.plist"
done

for _ in 1 2 3 4 5 6; do nc -z 127.0.0.1 10800 2>/dev/null && break; sleep 0.5; done

echo "Сервисы установлены. Осталось руками (см. README):"
echo "  1. блок proxy-export в ~/.zshrc"
echo "  2. networksetup: web/secureweb -> 10800, socks -> 10801"
