#!/bin/bash
# Установка vpn-slice: раскладывает скрипты и конфиги из репозитория
# на рабочие места и регистрирует LaunchAgents.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
cfg="$HOME/.config/vpn-slice"
la="$HOME/Library/LaunchAgents"

mkdir -p "$cfg"
cp "$dir"/bin/vpn-slice "$dir"/bin/sub-update "$cfg"/
chmod +x "$cfg"/vpn-slice "$cfg"/sub-update

# не перетираем живые hosts/server.json, если уже есть
[ -f "$cfg/hosts" ]      || cp "$dir/etc/hosts" "$cfg/hosts"
[ -f "$cfg/server.json" ] || cp "$dir/etc/server.json" "$cfg/server.json"

for p in com.enotezz.vpn-slice com.enotezz.vpn-slice-subupdate; do
  cp "$dir/etc/$p.plist" "$la/"
  launchctl bootstrap "gui/$(id -u)" "$la/$p.plist" 2>/dev/null \
    || launchctl kickstart -k "gui/$(id -u)/$p"
done

command -v xray >/dev/null || echo "!!! нужен xray: brew install xray"

echo "Сервисы установлены. Осталось руками (см. README):"
echo "  1. блок proxy-export в ~/.zshrc"
echo "  2. networksetup: web/secureweb -> 10800, socks -> 10801"
