#!/bin/bash
# Установка vpn-slice: раскладывает скрипты и конфиги из репозитория
# на рабочие места и регистрирует LaunchAgents.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
cfg="$HOME/.config/vpn-slice"
la="$HOME/Library/LaunchAgents"
u=$(id -u)
agents="com.enotezz.vpn-slice com.enotezz.vpn-slice-subupdate"

# launchd PATH не содержит /opt/homebrew и /usr/local — xray ищем явно.
xray=""
for c in /opt/homebrew/bin/xray /usr/local/bin/xray "$(command -v xray || true)"; do
  [ -n "$c" ] && [ -x "$c" ] && { xray="$c"; break; }
done
[ -n "$xray" ] || { echo "!!! нужен xray: brew install xray" >&2; exit 1; }
[ -f "$dir/etc/sub-url" ] || [ -f "$cfg/sub-url" ] || {
  echo "!!! нет etc/sub-url (URL подписки, одна строка; в git не лежит)" >&2; exit 1; }

mkdir -p "$cfg" "$la"
trap 'rm -f "$la"/*.plist.new' EXIT   # недописанные шаблоны не должны пережить прерванную установку
cp "$dir"/bin/vpn-slice "$dir"/bin/sub-update "$cfg"/
chmod +x "$cfg"/vpn-slice "$cfg"/sub-update

# персональные файлы (вне git); живые hosts/server.json/sub-url не перетираем
for f in sub-url server.json hosts; do
  [ -f "$cfg/$f" ] || [ ! -f "$dir/etc/$f" ] || cp "$dir/etc/$f" "$cfg/$f"
done
chmod 600 "$cfg/sub-url" "$cfg/server.json" 2>/dev/null || true

# plist — шаблоны (@HOME@, @XRAY@). Незагруженные агенты ставим сразу: vpn-slice при
# первом запуске сам делает bootstrap агента роутера и ждёт порт.
for p in $agents; do
  sed -e "s|@HOME@|$HOME|g" -e "s|@XRAY@|$xray|g" "$dir/etc/$p.plist" > "$la/$p.plist.new"
  launchctl print "gui/$u/$p" >/dev/null 2>&1 || mv -f "$la/$p.plist.new" "$la/$p.plist"
done

# config.json собрать и провалидировать ДО старта сервиса: иначе launchd крутит
# xray на отсутствующем конфиге (KeepAlive).
[ -f "$cfg/server.json" ] || "$cfg/sub-update"
"$cfg/vpn-slice"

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
