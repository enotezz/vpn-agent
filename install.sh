#!/bin/bash
# Установка vpn-slice: собирает бинарники, раскладывает конфиги из репозитория
# на рабочие места и регистрирует LaunchAgents.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
cfg="$HOME/.config/vpn-slice"
la="$HOME/Library/LaunchAgents"
u=$(id -u)
all_agents="com.enotezz.vpn-slice com.enotezz.vpn-slice-front com.enotezz.vpn-slice-subupdate com.enotezz.vpn-slice-sense com.enotezz.vpn-slice-select"
# Фронт слушает клиентские порты (10800/10801) и отдаёт запросы xray на его
# собственных; ставится вместе с роутером и не зависит ни от ключа, ни от подписки.
agents="com.enotezz.vpn-slice com.enotezz.vpn-slice-front com.enotezz.vpn-slice-subupdate com.enotezz.vpn-slice-sense"
# Пути скрипт считает по $HOME, а бинарники читают VPN_SLICE_HOME: чужая папка
# не должна пройти валидацию под видом этой.
unset VPN_SLICE_HOME

command -v go >/dev/null || { echo "!!! нужен Go (https://go.dev/dl)" >&2; exit 1; }

# launchd PATH не содержит /opt/homebrew и /usr/local — xray ищем явно и
# записываем найденный путь в живой каталог: валидация и роутер запускают
# один и тот же бинарник, где бы он ни стоял.
xray=""
for c in /opt/homebrew/bin/xray /usr/local/bin/xray "$(command -v xray || true)"; do
  [ -n "$c" ] && [ -x "$c" ] && { xray="$c"; break; }
done
[ -n "$xray" ] || { echo "!!! нужен xray: brew install xray" >&2; exit 1; }
[ -f "$dir/etc/sub-url" ] || [ -f "$cfg/sub-url" ] || {
  echo "!!! нет etc/sub-url (URL подписки, одна строка; в git не лежит)" >&2; exit 1; }
# Оба пути попадают в plist через sed: символы, особые для sed или XML,
# дали бы битый путь в валидном файле.
if printf '%s' "$HOME$xray" | LC_ALL=C grep -q '[&|\\<>]'; then
  echo "!!! в пути к домашнему каталогу или к xray есть символ &, |, \\, < или >: $HOME, $xray" >&2
  exit 1
fi

# Живой каталог — только владельцу: slice.log перечисляет каждое направление
# машины. Логи получают 0600 и при переустановке: launchd дописывает в
# существующий файл и не меняет его режим.
(umask 077; mkdir -p "$cfg" "$la")
chmod 700 "$cfg"
(umask 077; for f in slice.log front.log sub-update.log select.log sense.log; do
  [ -f "$cfg/$f" ] || : > "$cfg/$f"
  chmod 600 "$cfg/$f"
done)

# Бинарники становятся на пути прежних скриптов (alias в ~/.zshrc не меняется),
# но сначала собираются во временную папку: go не пишет поверх не-бинарников, а
# рабочие инструменты не должны пропадать до успешной сборки. Недописанные
# шаблоны, папка сборки и plist'ы этой попытки не должны пережить прерванную
# установку: агент, поставленный до валидации конфига, поднял бы xray без
# конфига при следующем входе.
stage=""
placed=""
prev=""      # копии прежних бинарников: возвращаются, если установка не дошла до конца
loaded=""    # агенты, загруженные этой попыткой: выгружаются вместе с ними
finished=""  # установка дошла до конца: возвращать нечего
# rebuild_config применяет конфиг, собранный новым билдером. config.json
# собрать и провалидировать ДО загрузки сервисов: иначе launchd крутит xray на
# отсутствующем конфиге (KeepAlive). При переустановке живой конфиг
# сравнивается с тем, что собрал бы новый билдер: отличие (новая версия
# билдера) применяется сразу, а не при первом попавшемся событии.
rebuild_config() {
  if [ -f "$cfg/config.json" ]; then
    "$cfg/vpn-slice" --dry-run
    if cmp -s "$cfg/config.new.json" "$cfg/config.json"; then
      rm -f "$cfg/config.new.json" # кандидат несёт те же ключи, что живой конфиг
      return
    fi
  fi
  "$cfg/vpn-slice"
}
cleanup() {
  [ -n "$stage" ] && rm -rf "$stage"
  for p in $placed; do rm -f "$la/$p.plist"; done
  rm -f "$la"/*.plist.new
  # Установка не дошла до конца — машина возвращается на схему, что работала:
  # новые бинарники строят xray на 10810/10811 за фронтом, которого нет, и
  # клиентские порты остались бы пустыми до следующей установки.
  if [ -n "$prev" ] && [ -z "$finished" ]; then
    echo "!!! установка не завершена: прежние бинарники и конфиг возвращаются на место" >&2
    for p in $loaded; do launchctl bootout "gui/$u/$p" 2>/dev/null || true; done
    mv -f "$prev"/* "$cfg"/ || echo "!!! прежние бинарники не возвращены: запусти install.sh ещё раз" >&2
    if [ -f "$cfg/config.json" ] && ! rebuild_config; then
      echo "!!! роутер не вернулся на прежний конфиг: запусти install.sh ещё раз" >&2
    fi
  fi
  [ -z "$prev" ] || rm -rf "$prev"
}
trap cleanup EXIT
stage=$(mktemp -d "$cfg/stage.XXXXXX")
(cd "$dir" && go build -trimpath -ldflags='-s -w' -o "$stage" ./cmd/vpn-slice ./cmd/vpn-front ./cmd/sub-update ./cmd/vpn-select ./cmd/vpn-sense)
for b in vpn-slice sub-update vpn-select vpn-sense; do
  if [ -f "$cfg/$b" ]; then
    [ -n "$prev" ] || prev=$(mktemp -d "$cfg/prev.XXXXXX")
    cp -p "$cfg/$b" "$prev/$b"
  fi
done
mv -f "$stage"/* "$cfg/"
rmdir "$stage" && stage=""
printf '%s\n' "$xray" > "$cfg/xray-path"
chmod 600 "$cfg/xray-path"

# персональные файлы (вне git); живые hosts/server.json/select-policy не
# перетираем. Новый etc/sub-url или etc/typesafe-api-key — решение
# пользователя: отозванный токен не должен пережить переустановку.
for f in hosts server.json select-policy; do
  [ -f "$cfg/$f" ] || [ ! -f "$dir/etc/$f" ] || (umask 077; cp "$dir/etc/$f" "$cfg/$f")
done
for f in sub-url typesafe-api-key; do
  if [ -f "$dir/etc/$f" ] && ! cmp -s "$dir/etc/$f" "$cfg/$f"; then
    (umask 077; cp "$dir/etc/$f" "$cfg/$f")
  fi
done
chmod 600 "$cfg/sub-url" "$cfg/server.json" "$cfg/typesafe-api-key" "$cfg/select-policy" 2>/dev/null || true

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

# plist — шаблоны (@HOME@, @XRAY@). Незагруженные агенты ставим сразу: vpn-slice
# при первом запуске сам делает bootstrap агента роутера и ждёт порт.
# Сгенерированный файл проверяется: путь с символом, недопустимым в XML,
# иначе всплыл бы только на bootstrap.
for p in $agents; do
  sed -e "s|@HOME@|$HOME|g" -e "s|@XRAY@|$xray|g" "$dir/etc/$p.plist" > "$la/$p.plist.new"
  plutil -lint "$la/$p.plist.new" >/dev/null || { echo "!!! plist $p не прошёл проверку: путь к домашнему каталогу или к xray содержит недопустимый символ" >&2; exit 1; }
  if launchctl print "gui/$u/$p" >/dev/null 2>&1; then
    continue # загружен: новое определение сравнивается с прежним ниже
  fi
  if [ ! -f "$la/$p.plist" ]; then
    placed="$placed $p" # может быть убран, если установка оборвётся до валидации
  fi
  mv -f "$la/$p.plist.new" "$la/$p.plist"
done

[ -f "$cfg/server.json" ] || "$cfg/sub-update"
rebuild_config

# Загруженные агенты перезагружаем, только если plist изменился: kickstart не
# перечитывает определение с диска. Новый definition ждёт в .plist.new только
# у загруженного агента, так что неудачный bootout — настоящая ошибка: без
# него launchd продолжает старое определение, а новое лежит на диске впустую.
for p in $agents; do
  if [ -f "$la/$p.plist.new" ]; then
    if [ -f "$la/$p.plist" ] && cmp -s "$la/$p.plist.new" "$la/$p.plist"; then
      rm -f "$la/$p.plist.new"
    else
      if ! out=$(launchctl bootout "gui/$u/$p" 2>&1); then
        echo "!!! агент $p не выгружен, новое определение не применено: $out" >&2
        exit 1
      fi
      mv -f "$la/$p.plist.new" "$la/$p.plist"
    fi
  fi
  if ! launchctl print "gui/$u/$p" >/dev/null 2>&1; then
    launchctl bootstrap "gui/$u" "$la/$p.plist"
    loaded="$loaded $p"
  fi
done
# Всё проверено и загружено: plist'ы этой попытки остаются.
placed=""

# Агент, которого в этой установке нет (удалили ключ TypeSafe AI), выгружается
# и убирается: иначе он остаётся загруженным и падает каждые 10 минут.
for p in $all_agents; do
  case " $agents " in *" $p "*) continue ;; esac
  if launchctl print "gui/$u/$p" >/dev/null 2>&1; then
    launchctl bootout "gui/$u/$p" && echo "   агент $p выгружен: в этой установке его нет" >&2
  fi
  rm -f "$la/$p.plist"
done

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
finished=1

echo "Сервисы установлены. Осталось руками (см. README):"
echo "  1. блок proxy-export в ~/.zshrc"
echo "  2. networksetup: web/secureweb -> 10800, socks -> 10801"
