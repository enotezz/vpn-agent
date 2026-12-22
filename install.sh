#!/bin/bash
# Установка vpn-slice: собирает бинарники, раскладывает конфиги из репозитория
# на рабочие места и регистрирует LaunchDaemons. Роутеру нужен root — tun для
# RTC-пакетов создаёт только он, — поэтому запуск от своего пользователя:
# sudo ./install.sh. Живой каталог остаётся в его доме и его же владением.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" = 0 ] || { echo "!!! нужен root: sudo ./install.sh" >&2; exit 1; }
owner="${SUDO_USER:-}"
[ -n "$owner" ] || { echo "!!! запускайте от своего пользователя: sudo ./install.sh" >&2; exit 1; }
u=$(id -u "$owner"); g=$(id -g "$owner")
home=$(eval echo "~$owner")
cfg="$home/.config/vpn-slice"
bin="/Library/Application Support/vpn-slice"
ld="/Library/LaunchDaemons"
la="$home/Library/LaunchAgents"   # прежние LaunchAgents: их снимаем
anchor="com.apple/com.enotezz.vpn-slice-rtc"
all_agents="com.enotezz.vpn-slice com.enotezz.vpn-slice-front com.enotezz.vpn-slice-subupdate com.enotezz.vpn-slice-sense com.enotezz.vpn-slice-select"
# Фронт слушает клиентские порты (10800/10801) и отдаёт запросы xray на его
# собственных; ставится вместе с роутером и не зависит ни от ключа, ни от подписки.
agents="com.enotezz.vpn-slice com.enotezz.vpn-slice-front com.enotezz.vpn-slice-subupdate com.enotezz.vpn-slice-sense"
# Пути скрипт считает по дому владельца, а бинарники читают $HOME и
# VPN_SLICE_HOME: чужая папка не должна пройти валидацию под видом этой.
unset VPN_SLICE_HOME
# Под sudo у root свой PATH и свой кэш go (сборка ниже идёт с HOME root'а):
# ничего из кэша владельца не переписывается root'ом.
go_bin=""
for c in "$(command -v go || true)" /opt/homebrew/bin/go /usr/local/bin/go /usr/local/go/bin/go; do
  [ -n "$c" ] && [ -x "$c" ] && { go_bin="$c"; break; }
done
[ -n "$go_bin" ] || { echo "!!! нужен Go (https://go.dev/dl)" >&2; exit 1; }

# launchd PATH не содержит /opt/homebrew и /usr/local — xray ищем явно; ниже
# он копируется в каталог программ, и именно эта копия попадает в plist.
# Записанный прежде путь — последний кандидат: копия переживает brew uninstall xray.
xray=""
for c in /opt/homebrew/bin/xray /usr/local/bin/xray "$(command -v xray || true)" "$(cat "$cfg/xray-path" 2>/dev/null || true)"; do
  [ -n "$c" ] && [ -x "$c" ] && { xray="$c"; break; }
done
[ -n "$xray" ] || { echo "!!! нужен xray: brew install xray" >&2; exit 1; }
[ -f "$dir/etc/sub-url" ] || [ -f "$cfg/sub-url" ] || {
  echo "!!! нет etc/sub-url (URL подписки, одна строка; в git не лежит)" >&2; exit 1; }
# Оба пути попадают в plist через sed: символы, особые для sed или XML,
# дали бы битый путь в валидном файле.
if printf '%s' "$home$xray$bin" | LC_ALL=C grep -q '[&|\\<>]'; then
  echo "!!! в пути к домашнему каталогу, к xray или к каталогу программ есть символ &, |, \\, < или >" >&2
  exit 1
fi

# Живой каталог — только владельцу: slice.log перечисляет каждое направление
# машины. Логи получают 0600: launchd дописывает в существующий файл и не
# меняет его режим. Каталоги создаёт root — и сразу возвращает владельцу:
# ~/.config, созданный root с umask 077, закрыл бы пользователю путь к hosts.
if [ ! -d "$home/.config" ]; then
  (umask 077; mkdir "$home/.config")
  chown "$u:$g" "$home/.config"
fi
(umask 077; mkdir -p "$cfg")
chown "$u:$g" "$cfg"
chmod 700 "$cfg"
(umask 077; for f in slice.log front.log sub-update.log select.log sense.log; do
  [ -f "$cfg/$f" ] || : > "$cfg/$f"
  chmod 600 "$cfg/$f"
done)

# Что работало до установки: к этому машина возвращается, если установка не
# дойдёт до конца. old_loaded — пользовательские агенты прежней схемы,
# was_loaded — демоны нынешней.
old_loaded=""
was_loaded=""
for p in $all_agents; do
  launchctl print "gui/$u/$p" >/dev/null 2>&1 && old_loaded="$old_loaded $p"
  launchctl print "system/$p" >/dev/null 2>&1 && was_loaded="$was_loaded $p"
done

# Бинарники становятся в каталог, принадлежащий root: их запускают демоны, и
# файл, который может переписать пользователь, выдал бы root без пароля.
# Сначала сборка во временную папку: рабочие бинарники не должны пропадать до
# успешной сборки. Недописанные plist'ы этой попытки не должны пережить
# прерванную установку: демон, поставленный до валидации конфига, поднял бы
# xray без конфига при следующей загрузке.
stage=""
placed=""
prev=""
finished=""
# Всё, что скрипт пишет в живой каталог от root, возвращается владельцу — и
# при неудаче тоже: root-файл 0600 пользователь не прочтёт и не удалит.
chown_back() {
  find "$cfg" -maxdepth 1 -user root -exec chown "$u:$g" {} + 2>/dev/null || true
}
cleanup() {
  [ -n "$stage" ] && rm -rf "$stage"
  for p in $placed; do rm -f "$ld/$p.plist"; done
  rm -f "$ld"/*.plist.new
  if [ -n "$prev" ] && [ -z "$finished" ]; then
    echo "!!! установка не завершена: машина возвращается на схему, что работала" >&2
    # Новые демоны выгружаются — и перезагруженные с новым plist.
    for p in $all_agents; do launchctl bootout "system/$p" 2>/dev/null || true; done
    cp -p "$prev"/bin/* "$bin"/ 2>/dev/null || true
    for f in "$bin"/*; do
      [ -f "$f" ] && [ ! -e "$prev/bin/$(basename "$f")" ] && rm -f "$f"
    done
    cp -p "$prev"/plist/* "$ld"/ 2>/dev/null || true
    for p in $all_agents; do
      [ ! -e "$prev/plist/$p.plist" ] && rm -f "$ld/$p.plist"
    done
    if [ -f "$prev/bin/vpn-slice" ]; then
      # Схема демонов: прежний билдер возвращает прежний конфиг и поднимает
      # роутера, остальные демоны загружаются снова.
      if [ -f "$cfg/config.json" ]; then
        "$bin/vpn-slice" --dry-run
        cmp -s "$cfg/config.new.json" "$cfg/config.json" || "$bin/vpn-slice"
      fi
      for p in $was_loaded; do
        launchctl print "system/$p" >/dev/null 2>&1 || launchctl bootstrap system "$ld/$p.plist"
      done
    else
      # Прежняя схема — пользовательские агенты: их бинарники и plist'ы ещё на
      # месте. Прежний билдер считает домен launchd по своему uid, поэтому
      # работает от владельца, а не от root.
      if [ -f "$cfg/config.json" ] && [ -x "$cfg/vpn-slice" ]; then
        sudo -u "$owner" /usr/bin/env HOME="$home" "$cfg/vpn-slice" --dry-run
        cmp -s "$cfg/config.new.json" "$cfg/config.json" || sudo -u "$owner" /usr/bin/env HOME="$home" "$cfg/vpn-slice"
      fi
      for p in $old_loaded; do
        launchctl print "gui/$u/$p" >/dev/null 2>&1 || launchctl bootstrap "gui/$u" "$la/$p.plist"
      done
    fi
  fi
  [ -z "$prev" ] || rm -rf "$prev"
  [ -d "$cfg" ] && chown_back
}
trap cleanup EXIT
# Ctrl-C не запускает EXIT-ловушку сам по себе (bash 3.2): без этого
# прерванная установка оставила бы недопроверенные plist'ы в /Library/LaunchDaemons.
trap 'exit 130' INT
trap 'exit 143' TERM
prev=$(mktemp -d)
mkdir "$prev/bin" "$prev/plist"
for f in "$bin"/*; do [ -f "$f" ] && cp -p "$f" "$prev/bin/"; done
for p in $all_agents; do [ -f "$ld/$p.plist" ] && cp -p "$ld/$p.plist" "$prev/plist/"; done
stage=$(mktemp -d)
# Сборка идёт с HOME root'а: sudo -E оставил бы HOME владельца, и go писал бы
# в его кэш от root.
(cd "$dir" && HOME=/var/root "$go_bin" build -trimpath -ldflags='-s -w' -o "$stage" ./cmd/vpn-slice ./cmd/vpn-front ./cmd/sub-update ./cmd/vpn-select ./cmd/vpn-sense ./cmd/vpnctl)
(umask 022; mkdir -p "$bin")
chmod 755 "$bin"; chown root:wheel "$bin"
for f in "$stage"/*; do
  n=$(basename "$f")
  mv -f "$f" "$bin/$n.new" || exit 1
  mv -f "$bin/$n.new" "$bin/$n"
done
rmdir "$stage" && stage=""
# vpnctl — команда ручного управления: симлинк в PATH по умолчанию, чтобы
# не набирать путь целиком. Не часть установки: полный путь работает и без
# симлинка, поэтому его неудача — предупреждение, а не срыв.
if { [ -d /usr/local/bin ] || mkdir -p /usr/local/bin; } && ln -sf "$bin/vpnctl" /usr/local/bin/vpnctl; then
  :
else
  echo "!!! симлинк /usr/local/bin/vpnctl не создан: запускайте \"$bin/vpnctl\" по полному пути" >&2
fi
# xray — копия найденного: тот же бинарник валидирует конфиги и работает
# роутером, и brew upgrade не меняет роутер под руками.
cp -f "$xray" "$bin/xray.new"
mv -f "$bin/xray.new" "$bin/xray"
chmod 755 "$bin"/*; chown root:wheel "$bin"/*
xray="$bin/xray"
(umask 077; printf '%s\n' "$xray" > "$cfg/xray-path")

# персональные файлы (вне git); живые hosts/server.json/select-policy/rtc не
# перетираем. Новый etc/sub-url или etc/typesafe-api-key — решение
# пользователя: отозванный токен не должен пережить переустановку.
for f in hosts server.json select-policy rtc; do
  [ -f "$cfg/$f" ] || [ ! -f "$dir/etc/$f" ] || (umask 077; cp "$dir/etc/$f" "$cfg/$f")
done
for f in sub-url typesafe-api-key; do
  if [ -f "$dir/etc/$f" ] && ! cmp -s "$dir/etc/$f" "$cfg/$f"; then
    (umask 077; cp "$dir/etc/$f" "$cfg/$f")
  fi
done
chmod 600 "$cfg/sub-url" "$cfg/server.json" "$cfg/typesafe-api-key" "$cfg/select-policy" "$cfg/rtc" 2>/dev/null || true

# Ключ TypeSafe AI для vpn-select: launchd не видит окружения оболочки, поэтому
# ключ живёт личным файлом. Заданная TYPESAFE_API_KEY важнее файлов — так
# ротация ключа через окружение доезжает до живого каталога.
if [ -n "${TYPESAFE_API_KEY:-}" ]; then
  (umask 077; printf '%s\n' "$TYPESAFE_API_KEY" > "$cfg/typesafe-api-key")
fi
if [ -s "$cfg/typesafe-api-key" ]; then
  agents="$agents com.enotezz.vpn-slice-select"
else
  echo "!!! нет ключа TypeSafe AI (etc/typesafe-api-key или TYPESAFE_API_KEY) — выбор сервера через Jev не устанавливается (остаётся leastPing)" >&2
fi

# plist — шаблоны (@HOME@, @BIN@, @XRAY@). Незагруженные демоны ставим сразу:
# vpn-slice при первом запуске сам делает bootstrap демона роутера и ждёт
# порт. Сгенерированный файл проверяется: путь с символом, недопустимым в XML,
# иначе всплыл бы только на bootstrap.
for p in $agents; do
  sed -e "s|@HOME@|$home|g" -e "s|@BIN@|$bin|g" -e "s|@XRAY@|$xray|g" "$dir/etc/$p.plist" > "$ld/$p.plist.new"
  plutil -lint "$ld/$p.plist.new" >/dev/null || { echo "!!! plist $p не прошёл проверку: путь к домашнему каталогу, к программам или к xray содержит недопустимый символ" >&2; exit 1; }
  if launchctl print "system/$p" >/dev/null 2>&1; then
    continue # загружен: новое определение сравнивается с прежним ниже
  fi
  if [ ! -f "$ld/$p.plist" ]; then
    placed="$placed $p" # может быть убран, если установка оборвётся до валидации
  fi
  mv -f "$ld/$p.plist.new" "$ld/$p.plist"
done

# Бинарники ищут живой каталог по $HOME — дому владельца, не root.
export HOME="$home"
[ -f "$cfg/server.json" ] || "$bin/sub-update"
# config.json провалидировать ДО загрузки сервисов и до того, как прежний
# роутер снят: иначе launchd крутит xray на отсутствующем конфиге (KeepAlive),
# а плохой конфиг оставлял бы машину без роутера. При переустановке живой
# конфиг сравнивается с тем, что собрал бы новый билдер: отличие (новая
# версия билдера) применяется сразу, а не при первом попавшемся событии.
if [ -f "$cfg/config.json" ]; then
  "$bin/vpn-slice" --dry-run
fi

# Прежние LaunchAgents (пользовательские) снимаются: роутер теперь демон, и
# пока старый xray держит порты, новый на них не встанет. Их plist'ы и
# бинарники остаются на месте до конца установки: к ним вернётся неудачная.
for p in $all_agents; do
  launchctl bootout "gui/$u/$p" >/dev/null 2>&1 || true
done

if [ -f "$cfg/config.json" ] && cmp -s "$cfg/config.new.json" "$cfg/config.json"; then
  rm -f "$cfg/config.new.json" # кандидат несёт те же ключи, что живой конфиг
else
  "$bin/vpn-slice" # при первом запуске сам делает bootstrap демона роутера
fi
# Конфиг применён и проверен: plist'ы этой попытки остаются, что бы ни
# случилось дальше — демон роутера уже загружен на валидном конфиге.
placed=""

# Загруженные демоны перезагружаем, только если plist изменился: kickstart не
# перечитывает определение с диска. Новый definition ждёт в .plist.new только
# у загруженного демона, так что неудачный bootout — настоящая ошибка: без
# него launchd продолжает старое определение, а новое лежит на диске впустую.
for p in $agents; do
  if [ -f "$ld/$p.plist.new" ]; then
    if [ -f "$ld/$p.plist" ] && cmp -s "$ld/$p.plist.new" "$ld/$p.plist"; then
      rm -f "$ld/$p.plist.new"
    else
      if ! out=$(launchctl bootout "system/$p" 2>&1); then
        echo "!!! демон $p не выгружен, новое определение не применено: $out" >&2
        exit 1
      fi
      mv -f "$ld/$p.plist.new" "$ld/$p.plist"
    fi
  fi
  launchctl print "system/$p" >/dev/null 2>&1 || launchctl bootstrap system "$ld/$p.plist"
done

# Демон, которого в этой установке нет (удалили ключ TypeSafe AI),
# выгружается и убирается: иначе он остаётся загруженным и падает каждые
# 10 минут.
for p in $all_agents; do
  case " $agents " in *" $p "*) continue ;; esac
  if launchctl print "system/$p" >/dev/null 2>&1; then
    launchctl bootout "system/$p" && echo "   демон $p выгружен: в этой установке его нет" >&2
  fi
  rm -f "$ld/$p.plist"
done

# Всё, что скрипт написал в живой каталог от root, возвращается владельцу:
# hosts, rtc и логи остаются его руками правимыми и читаемыми.
chown_back

# Оба порта фронта: http он берёт первым, socks может ждать занятый порт минуту.
up=1
for _ in 1 2 3 4 5 6; do
  if nc -z 127.0.0.1 10800 2>/dev/null && nc -z 127.0.0.1 10801 2>/dev/null; then up=0; break; fi
  sleep 0.5
done
if [ "$up" != 0 ]; then
  echo "!!! фронт не поднялся на 127.0.0.1:10800/10801 — см. $cfg/front.log и $cfg/slice.log" >&2
  exit 1
fi

# Правило перехвата RTC загружает vpn-slice после рестарта; при установке без
# рестарта (и после перезагрузки, когда pf пуст) — первый же такт vpn-sense,
# его установщик и запускает. Условие — устройство в живом конфиге, а не файл
# rtc: пустой или битый rtc не строит ни устройства, ни правила.
if grep -q '"tag": "tun-in"' "$cfg/config.json"; then
  [ -n "$(pfctl -a "$anchor" -sr 2>/dev/null || true)" ] || launchctl kickstart "system/com.enotezz.vpn-slice-sense" >/dev/null 2>&1 || true
  captured=1
  for _ in $(seq 1 40); do
    info=$(pfctl -s info 2>/dev/null || true)
    rules=$(pfctl -a "$anchor" -sr 2>/dev/null || true)
    case "$info" in *"Status: Enabled"*) [ -n "$rules" ] && { captured=0; break; } ;; esac
    sleep 0.5
  done
  if [ "$captured" != 0 ]; then
    echo "!!! перехват RTC не включён: правило pf не загружено — см. $cfg/sense.log" >&2
    exit 1
  fi
fi

# Всё встало: прежняя схема — пользовательские LaunchAgents и бинарники в
# живом каталоге — убирается. Alias на старый путь должен сломаться открыто, а
# не молча запускать код, который ничего не знает о демонах.
for p in $all_agents; do rm -f "$la/$p.plist"; done
rm -f "$cfg/vpn-slice" "$cfg/vpn-front" "$cfg/sub-update" "$cfg/vpn-select" "$cfg/vpn-sense"
finished=1

echo "Сервисы установлены (LaunchDaemons, root). Осталось руками (см. README):"
echo "  1. блок proxy-export в ~/.zshrc"
echo "  2. networksetup: web/secureweb -> 10800, socks -> 10801"
echo "  3. alias'ы на \"$bin\" — бинарники переехали из ~/.config/vpn-slice"
