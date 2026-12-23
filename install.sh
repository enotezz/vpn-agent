#!/bin/bash
# Установка vpn-slice: собирает бинарники, раскладывает конфиги из репозитория
# на рабочие места и регистрирует LaunchDaemons. Роутеру нужен root — tun для
# RTC-пакетов создаёт только он, — поэтому запуск от своего пользователя:
# sudo ./install.sh. Живой каталог остаётся в его доме и его же владением.
#
# Констант здесь нет: каталоги, метки агентов, их такты и логи, порты, якорь
# pf, кандидаты xray читаются у собранного vpnctl (`vpnctl config КЛЮЧ`,
# internal/config/defaults.toml) — TOML разбирается в одном месте. Два
# значения нужны до сборки (где искать Go и что подсказать без него): они
# вычитываются из встроенных файлов конфигурации напрямую.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" = 0 ] || { echo "!!! нужен root: sudo ./install.sh" >&2; exit 1; }
owner="${SUDO_USER:-}"
[ -n "$owner" ] || { echo "!!! запускайте от своего пользователя: sudo ./install.sh" >&2; exit 1; }
u=$(id -u "$owner"); g=$(id -g "$owner")
home=$(eval echo "~$owner")
# Пути скрипт считает по дому владельца, а бинарники читают $HOME и
# VPN_SLICE_HOME: чужая папка не должна пройти валидацию под видом этой.
unset VPN_SLICE_HOME
# Под sudo у root свой PATH и свой кэш go (сборка ниже идёт с HOME root'а):
# ничего из кэша владельца не переписывается root'ом.
go_bin=""
for c in "$(command -v go || true)" $(sed -n 's/^go_candidates = \[\(.*\)\]$/\1/p' "$dir/internal/config/defaults.toml" | tr -d '",'); do
  [ -n "$c" ] && [ -x "$c" ] && { go_bin="$c"; break; }
done
[ -n "$go_bin" ] || { echo "!!! нужен Go ($(sed -n 's/^go_download = "\(.*\)"$/\1/p' "$dir/internal/config/links.toml"))" >&2; exit 1; }

# Что работало до установки, восстанавливается из этих копий: бинарники и
# plist'ы на местах. Недописанные plist'ы этой попытки не должны пережить
# прерванную установку: демон, поставленный до валидации конфига, поднял бы
# xray без конфига при следующей загрузке.
prev=""
stage=""
finished=""
# Всё, что скрипт пишет в живой каталог от root, возвращается владельцу — и
# при неудаче тоже: root-файл 0600 пользователь не прочтёт и не удалит.
live=""
bin=""
ld=""
la=""
all_agents=""
placed=""
others=""        # установка того же продукта под иным пространством имён
other_anchor=""  # и правило pf её роутера
others_gone=""   # её демоны сняты этой попыткой — откат возвращает и их
cleanup() {
  [ -n "$stage" ] && rm -rf "$stage"
  [ -n "$live" ] && chown_back
  for p in $placed; do [ -n "$ld" ] && rm -f "$ld/$p.plist"; done
  [ -n "$ld" ] && rm -f "$ld"/*.plist.new
  if [ -n "$prev" ] && [ -z "$finished" ]; then
    echo "!!! установка не завершена: машина возвращается на схему, что работала" >&2
    # Новые демоны выгружаются — и перезагруженные с новым plist; снятые в
    # начале таймерные агенты возвращаются ниже вместе с тем, что работало.
    for p in $all_agents; do launchctl bootout "system/$p" 2>/dev/null || true; done
    cp -p "$prev"/bin/* "$bin"/ 2>/dev/null || true
    for f in "$bin"/*; do
      [ -f "$f" ] && [ ! -e "$prev/bin/$(basename "$f")" ] && rm -f "$f"
    done
    # Всё, что стояло в plist'ах: этой установки и прежнего пространства имён.
    cp -p "$prev"/plist/* "$ld"/ 2>/dev/null || true
    for p in $all_agents; do
      [ ! -e "$prev/plist/$p.plist" ] && rm -f "$ld/$p.plist"
    done
    # Откат спрашивает конфигурацию у vpnctl этой сборки: восстановленный
    # прежний может не знать команды config (установка через смену
    # пространства имён) — и остановил бы откат на полпути, без демонов.
    ctl="$prev/vpnctl.new"
    if [ -f "$prev/bin/vpn-slice" ]; then
      # Схема демонов: прежний билдер возвращает прежний конфиг и поднимает
      # роутера, остальные демоны загружаются снова — и демоны прежнего
      # пространства имён. Конфиг здесь для xray, а не для билдера: не
      # переприменился — прежние агенты применят свой на ближайшем такте,
      # демоны поднимаются всё равно.
      if [ -f "$live/$(cfg files.config)" ]; then
        "$bin/vpn-slice" --dry-run && { cmp -s "$live/$(cfg files.candidate)" "$live/$(cfg files.config)" || "$bin/vpn-slice"; } ||
          echo "!!! прежний конфиг не переприменён: прежние агенты применят свой на ближайшем такте" >&2
      fi
      for p in $was_loaded; do
        launchctl print "system/$p" >/dev/null 2>&1 || launchctl bootstrap system "$ld/$p.plist"
      done
      # Демоны и правило перехвата прежнего пространства имён сняты вместе с
      # ним: возвращаются без ожидания такта — текст правила остался в отметке,
      # а грузится оно, как всегда, только с поднятым устройством.
      if [ -n "$other_anchor" ] && [ -n "$others_gone" ] && [ -f "$live/$(cfg files.rtc_rule)" ] && grep -q "\"tag\": \"$tun_tag\"" "$live/$(cfg files.config)"; then
        for _ in $(seq 1 40); do
          ifconfig "$(cfg rtc.tun_name)" >/dev/null 2>&1 && break
          sleep 0.5
        done
        ifconfig "$(cfg rtc.tun_name)" >/dev/null 2>&1 && { pfctl -a "$other_anchor" -f "$live/$(cfg files.rtc_rule)" >/dev/null 2>&1 || true; }
      fi
    else
      # Прежняя схема — пользовательские агенты: их бинарники и plist'ы ещё на
      # месте. Прежний билдер считает домен launchd по своему uid, поэтому
      # работает от владельца, а не от root.
      if [ -f "$live/$(cfg files.config)" ] && [ -x "$live/vpn-slice" ]; then
        sudo -u "$owner" $(cfg install.env_bin) HOME="$home" "$live/vpn-slice" --dry-run
        cmp -s "$live/$(cfg files.candidate)" "$live/$(cfg files.config)" || sudo -u "$owner" $(cfg install.env_bin) HOME="$home" "$live/vpn-slice"
      fi
      for p in $old_loaded; do
        launchctl print "gui/$u/$p" >/dev/null 2>&1 || launchctl bootstrap "gui/$u" "$la/$p.plist"
      done
    fi
  fi
  [ -z "$prev" ] || rm -rf "$prev"
  [ -n "$live" ] && chown_back
}
chown_back() {
  find "$live" -maxdepth 1 -user root -exec chown "$u:$g" {} + 2>/dev/null || true
}
trap cleanup EXIT
# Ctrl-C не запускает EXIT-ловушку сам по себе (bash 3.2): без этого
# прерванная установка оставила бы недопроверенные plist'ы в /Library/LaunchDaemons.
trap 'exit 130' INT
trap 'exit 143' TERM

# Сборка идёт с HOME root'а: sudo -E оставил бы HOME владельца, и go писал бы
# в его кэш от root. Сначала во временную папку: рабочие бинарники не должны
# пропадать до успешной сборки.
stage=$(mktemp -d)
(cd "$dir" && HOME=/var/root "$go_bin" build -trimpath -ldflags='-s -w' -o "$stage" ./cmd/vpn-slice ./cmd/vpn-front ./cmd/sub-update ./cmd/vpn-select ./cmd/vpn-sense ./cmd/vpnctl)
# cfg КЛЮЧ — значение эффективной конфигурации (вшитые defaults.toml и
# links.toml, поверх — config.toml живого каталога): строка как есть,
# длительность в секундах, массив — по строке на элемент. Бинарник читает
# живой каталог по $HOME владельца.
ctl="$stage/vpnctl"
cfg() { HOME="$home" "$ctl" config "$1"; }
bin=$(cfg install.bin_dir)
ld=$(cfg install.daemons_dir)
la="$home/$(cfg install.agents_dir)"
live="$home/$(cfg install.live_parent)/$(cfg install.name)"
tun_tag=$(cfg xray.tun_inbound_tag)
order=$(cfg agents.order)
all_agents=""
agent_names=""   # ставятся в этой установке: все
for a in $order; do
  all_agents="$all_agents $(cfg "agents.$a.label")"
  agent_names="$agent_names $a"
done

# launchd PATH не содержит /opt/homebrew и /usr/local — xray ищем явно; ниже
# он копируется в каталог программ, и именно эта копия попадает в plist.
# Записанный прежде путь — последний кандидат: копия переживает brew uninstall xray.
xray=""
for c in $(cfg router.xray_candidates) "$(command -v xray || true)" "$(cat "$live/$(cfg files.xray_path)" 2>/dev/null || true)"; do
  [ -n "$c" ] && [ -x "$c" ] && { xray="$c"; break; }
done
[ -n "$xray" ] || { echo "!!! нужен xray: brew install xray" >&2; exit 1; }
[ -f "$dir/etc/$(cfg files.sub_url)" ] || [ -f "$live/$(cfg files.sub_url)" ] || {
  echo "!!! нет etc/$(cfg files.sub_url) (URL подписки, одна строка; в git не лежит)" >&2; exit 1; }
# Пути попадают в plist через sed: символы, особые для sed или XML, дали бы
# битый путь в валидном файле.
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
(umask 077; mkdir -p "$live")
chown "$u:$g" "$live"
chmod 700 "$live"
for a in $order; do
  f="$live/$(cfg "agents.$a.log")"
  (umask 077; [ -f "$f" ] || : > "$f")
  chmod 600 "$f"
done

# Что работало до установки: к этому машина возвращается, если установка не
# дойдёт до конца. old_loaded — пользовательские агенты прежней схемы,
# was_loaded — демоны нынешней и те, что стоят под иным пространством имён
# (others): их установщик снимает ниже, их plist'ы — в запасе вместе с
# остальными, и неудачная установка возвращает и их.
old_loaded=""
was_loaded=""
for f in "$ld"/*."$(cfg install.name)".plist "$ld"/*."$(cfg install.name)"-*.plist; do
  [ -f "$f" ] || continue
  p=$(basename "$f" .plist)
  case " $all_agents " in *" $p "*) continue ;; esac
  others="$others $p"
  case "$p" in *."$(cfg install.name)") other_anchor="$(cfg rtc.anchor_parent)/$p-$(cfg rtc.anchor_suffix)" ;; esac
done
for p in $all_agents; do
  launchctl print "gui/$u/$p" >/dev/null 2>&1 && old_loaded="$old_loaded $p"
done
for p in $all_agents $others; do
  launchctl print "system/$p" >/dev/null 2>&1 && was_loaded="$was_loaded $p"
done

# Бинарники становятся в каталог, принадлежащий root: их запускают демоны, и
# файл, который может переписать пользователь, выдал бы root без пароля.
prev=$(mktemp -d)
mkdir "$prev/bin" "$prev/plist"
for f in "$bin"/*; do [ -f "$f" ] && cp -p "$f" "$prev/bin/"; done
for p in $all_agents $others; do [ -f "$ld/$p.plist" ] && cp -p "$ld/$p.plist" "$prev/plist/"; done
cp -p "$stage/vpnctl" "$prev/vpnctl.new"
(umask 022; mkdir -p "$bin")
chmod 755 "$bin"; chown root:wheel "$bin"
for f in "$stage"/*; do
  n=$(basename "$f")
  mv -f "$f" "$bin/$n.new" || exit 1
  mv -f "$bin/$n.new" "$bin/$n"
done
rmdir "$stage" && stage=""
ctl="$bin/vpnctl"
# vpnctl — команда ручного управления: симлинк в PATH по умолчанию, чтобы
# не набирать путь целиком. Не часть установки: полный путь работает и без
# симлинка, поэтому его неудача — предупреждение, а не срыв.
ctl_link=$(cfg install.ctl_link)
if { [ -d "$(dirname "$ctl_link")" ] || mkdir -p "$(dirname "$ctl_link")"; } && ln -sf "$bin/vpnctl" "$ctl_link"; then
  :
else
  echo "!!! симлинк $ctl_link не создан: запускайте \"$bin/vpnctl\" по полному пути" >&2
fi
# xray — копия найденного: тот же бинарник валидирует конфиги и работает
# роутером, и brew upgrade не меняет роутер под руками. Homebrew ставит не
# бинарник, а обёртку — bash-скрипт, который exec'ом зовёт xray из своей
# Cellar по абсолютному пути: копия обёртки дожила бы ровно до brew upgrade,
# ушедшая версия забрала бы с собой и роутер, и валидацию. За обёрткой
# берётся сам бинарник (конфиг ни geoip, ни geosite не правилит, ассеты xray
# не нужны); не найден — копируется как есть.
case "$(file -b "$xray")" in
  *Mach-O*) ;;
  *)
    real=$(sed -n 's/.*exec[[:space:]]\{1,\}"\{0,1\}\(\/[^" ]*\)"\{0,1\}.*/\1/p' "$xray" 2>/dev/null | tail -n 1)
    case "$(file -b "${real:-/nonexistent}" 2>/dev/null)" in
      *Mach-O*) xray="$real" ;;
      *) echo "!!! xray в $xray — скрипт, а не бинарник: его копия переживёт brew upgrade только вместе с ним" >&2 ;;
    esac
    ;;
esac
cp -f "$xray" "$bin/xray.new"
mv -f "$bin/xray.new" "$bin/xray"
chmod 755 "$bin"/*; chown root:wheel "$bin"/*
xray="$bin/xray"
(umask 077; printf '%s\n' "$xray" > "$live/$(cfg files.xray_path)")

# персональные файлы (вне git); живые hosts/server.json/select-policy/rtc не
# перетираем. Новый etc/sub-url или etc/typesafe-api-key — решение
# пользователя: отозванный токен не должен пережить переустановку.
for f in $(cfg files.hosts) $(cfg files.servers) $(cfg files.policy) $(cfg files.rtc); do
  [ -f "$live/$f" ] || [ ! -f "$dir/etc/$f" ] || (umask 077; cp "$dir/etc/$f" "$live/$f")
done
# Ссылки (Jev endpoint, URL observatory) живут только в неотслеживаемых
# файлах: etc/jev-url и т.п. лежат в .gitignore, реальное значение — в живом
# каталоге. Без них ставится заглушка из .example, и установщик напоминает о
# ней на каждой установке, пока она стоит.
for f in $(cfg files.jev_url) $(cfg files.observatory_url); do
  if [ ! -s "$live/$f" ]; then
    if [ -f "$dir/etc/$f" ]; then
      (umask 077; cp "$dir/etc/$f" "$live/$f")
    else
      (umask 077; cp "$dir/etc/$f.example" "$live/$f")
    fi
  fi
  # Заглушка напоминает о себе на каждой установке, не только на той, что её
  # поставила: вторая проходила молча, а адрес в файле так и не настоящий.
  if cmp -s "$dir/etc/$f.example" "$live/$f"; then
    echo "!!! заполните $live/$f — сейчас там заглушка из etc/$f.example" >&2
  fi
done
for f in $(cfg files.sub_url) $(cfg files.api_key); do
  if [ -f "$dir/etc/$f" ] && ! cmp -s "$dir/etc/$f" "$live/$f"; then
    (umask 077; cp "$dir/etc/$f" "$live/$f")
  fi
done
# Персональные файлы — только владельцу: токены, учётные данные, адреса.
for f in $(cfg files.sub_url) $(cfg files.servers) $(cfg files.api_key) $(cfg files.policy) $(cfg files.rtc) $(cfg files.jev_url) $(cfg files.observatory_url) $(cfg files.settings); do
  chmod 600 "$live/$f" 2>/dev/null || true
done

# Ключ TypeSafe AI для vpn-select: launchd не видит окружения оболочки, поэтому
# ключ живёт личным файлом. Заданная TYPESAFE_API_KEY важнее файлов — так
# ротация ключа через окружение доезжает до живого каталога.
if [ -n "${TYPESAFE_API_KEY:-}" ]; then
  (umask 077; printf '%s\n' "$TYPESAFE_API_KEY" > "$live/$(cfg files.api_key)")
fi

# Таймерные агенты — те, у кого есть такт (interval не ноль: subupdate,
# select, sense) — приходят по StartInterval, и такт держит блокировку живого
# каталога от начала до конца, минутами. Установка их не ждёт: выгружает до
# своей первой блокировки (sub-update, --dry-run) и загружает последним
# шагом — первые такты (RunAtLoad) начинаются, когда она уже ничего не ждёт.
# Такт старого бинарника к тому же не пишет live-файлы под новым билдером.
# Оборванный такт ничего не теряет: сохранённое без применения дочитает
# ближайший такт (slice.OutOfDate). Неудача выгрузки — как у демона с новым
# plist: launchd держал бы старое определение при новом файле на диске.
timers=""
for a in $agent_names; do
  if [ "$(cfg "agents.$a.interval")" != 0 ]; then timers="$timers $(cfg "agents.$a.label")"; fi
done
for p in $timers; do
  if launchctl print "system/$p" >/dev/null 2>&1; then
    if ! out=$(launchctl bootout "system/$p" 2>&1); then
      echo "!!! агент $p не выгружен, его такт держал бы блокировку живого каталога: $out" >&2
      exit 1
    fi
    # bootout возвращается раньше, чем умрёт такт: vpn-sense ловит SIGTERM и
    # секунд пять убирает свой свип (частный xray и конфиг с ключами). Пока
    # процесс жив, launchd помнит агента, а блокировка занята — первая же
    # блокировка установки ждала бы его снова, со своей строкой. Не
    # отозвавшегося launchd убивает сам через ExitTimeOut (20 с по умолчанию,
    # plist'ы его не меняют): дольше здесь не ждём.
    for _ in $(seq 1 60); do
      launchctl print "system/$p" >/dev/null 2>&1 || break
      sleep 0.5
    done
    if launchctl print "system/$p" >/dev/null 2>&1; then
      echo "!!! агент $p не завершился после выгрузки, его такт держит блокировку живого каталога" >&2
      exit 1
    fi
  fi
done

# Срез сохраняет то, что работало. Демон выбора сервера ставится всегда; каким
# плагином он выбирает, решает владелец (plugins.json, vpnctl plugins use). Пока
# выбора нет (файла нет), а ключ и адрес Jev на месте — как было до плагинов,
# — установщик включает Jev сам, без запуска потребителей: таймерные агенты
# он загружает последними. Имя плагина — в конфигурации. Блокировка свободна:
# таймерные агенты только что выгружены.
if [ ! -f "$live/$(cfg files.plugins)" ] && [ -s "$live/$(cfg files.api_key)" ] && [ -s "$live/$(cfg files.jev_url)" ]; then
  HOME="$home" "$ctl" plugins use "$(cfg selector.jev_plugin)" --no-start ||
    { echo "!!! не удалось включить $(cfg selector.jev_plugin): без команды владельца выбор сервера остался бы по параметрам" >&2; exit 1; }
fi

# plist — шаблоны по агенту (etc/<агент>.plist): установщик подставляет метку,
# пути и такт из конфигурации (@LABEL@, @HOME@, @BIN@, @XRAY@, @CONFIG@,
# @LOG@, @INTERVAL@). Незагруженные демоны ставим сразу — таймерные агенты
# теперь все такие: vpn-slice при первом запуске сам делает bootstrap демона
# роутера и ждёт порт. Сгенерированный файл проверяется: путь с символом,
# недопустимым в XML, иначе всплыл бы только на bootstrap.
for a in $agent_names; do
  p=$(cfg "agents.$a.label")
  interval=$(cfg "agents.$a.interval")
  sed -e "s|@LABEL@|$p|g" -e "s|@HOME@|$home|g" -e "s|@BIN@|$bin|g" -e "s|@XRAY@|$xray|g" \
      -e "s|@CONFIG@|$live/$(cfg files.config)|g" -e "s|@LOG@|$live/$(cfg "agents.$a.log")|g" \
      -e "s|@INTERVAL@|$interval|g" "$dir/etc/$a.plist" > "$ld/$p.plist.new"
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
[ -f "$live/$(cfg files.servers)" ] || "$bin/sub-update"
# config.json провалидировать ДО загрузки сервисов и до того, как прежний
# роутер снят: иначе launchd крутит xray на отсутствующем конфиге (KeepAlive),
# а плохой конфиг оставлял бы машину без роутера. При переустановке живой
# конфиг сравнивается с тем, что собрал бы новый билдер: отличие (новая
# версия билдера) применяется сразу, а не при первом попавшемся событии.
if [ -f "$live/$(cfg files.config)" ]; then
  "$bin/vpn-slice" --dry-run
fi

# Прежние LaunchAgents (пользовательские) снимаются: роутер теперь демон, и
# пока старый xray держит порты, новый на них не встанет. Их plist'ы и
# бинарники остаются на месте до конца установки: к ним вернётся неудачная.
for p in $all_agents; do
  launchctl bootout "gui/$u/$p" >/dev/null 2>&1 || true
done

# Установка того же продукта под другим пространством имён снимается: её
# фронт и роутер держат те же порты, а её правило pf — то же устройство.
# Конфиг к этому моменту проверен, так что окно невелико. Неудачная установка
# возвращает и её: plist'ы и демоны — из запаса, правило — из его отметки.
others_gone=1
for p in $others; do
  launchctl bootout "system/$p" >/dev/null 2>&1 || true
  pfctl -a "$(cfg rtc.anchor_parent)/$p-$(cfg rtc.anchor_suffix)" -F all >/dev/null 2>&1 || true
  rm -f "$ld/$p.plist"
  echo "   демон $p выгружен: прежнее пространство имён" >&2
done

# Остаток config.json.prev — replace, оборванный между переименованием и
# рестартом: файл уже новый, роутер на прежнем. Такой конфиг применяется,
# каким бы ни вышел на сравнении — так его видят и такты (slice.OutOfDate).
if [ -f "$live/$(cfg files.config)" ] && [ ! -f "$live/$(cfg files.config_prev)" ] &&
   cmp -s "$live/$(cfg files.candidate)" "$live/$(cfg files.config)"; then
  rm -f "$live/$(cfg files.candidate)" # кандидат несёт те же ключи, что живой конфиг
else
  "$bin/vpn-slice" # при первом запуске сам делает bootstrap демона роутера
fi
# Конфиг применён и проверен: plist'ы этой попытки остаются, что бы ни
# случилось дальше — демон роутера уже загружен на валидном конфиге.
placed=""

agents=""
for a in $agent_names; do agents="$agents $(cfg "agents.$a.label")"; done
# Загруженные демоны перезагружаем, только если plist изменился: kickstart не
# перечитывает определение с диска. Новое определение ждёт в .plist.new только
# у загруженного демона, так что неудачный bootout — настоящая ошибка: без
# него launchd продолжает старое определение, а новое лежит на диске впустую.
# Таймерные агенты здесь не загружаются: их загружает последний шаг.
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
  case " $timers " in *" $p "*) continue ;; esac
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

# Порты фронта: как их видят бинарники — живой config.toml поверх умолчаний;
# ни одно число порта в этом скрипте не захардкожено.
listen=$(cfg ports.listen)
front_http=$(cfg ports.front_http); front_socks=$(cfg ports.front_socks)
up=1
for _ in 1 2 3 4 5 6; do
  if nc -z "$listen" "$front_http" 2>/dev/null && nc -z "$listen" "$front_socks" 2>/dev/null; then up=0; break; fi
  sleep 0.5
done
if [ "$up" != 0 ]; then
  echo "!!! фронт не поднялся на $listen:$front_http/$front_socks — см. $live/$(cfg agents.front.log) и $live/$(cfg agents.router.log)" >&2
  exit 1
fi

# Правило перехвата RTC загружает vpn-slice после рестарта; при установке без
# рестарта (и после перезагрузки, когда pf пуст) — он же по --capture: ждёт
# роутер с устройством и сам грузит правило. Блокировка живого каталога ему
# достаётся свободной: таймерные агенты ещё не загружены. Такт vpn-sense на
# это не годился: к правилу он идёт только после блокировки. Условие —
# устройство в живом конфиге, а не файл rtc: пустой или битый rtc не строит
# ни устройства, ни правила.
if grep -q "\"tag\": \"$tun_tag\"" "$live/$(cfg files.config)"; then
  "$bin/vpn-slice" --capture ||
    { echo "!!! перехват RTC не включён: правило pf не загружено — причина в строке vpn-slice выше" >&2; exit 1; }
fi

# Таймерные агенты загружаются последними: их первые такты (RunAtLoad)
# начинаются, когда установка уже ничего не ждёт.
for p in $timers; do
  launchctl print "system/$p" >/dev/null 2>&1 || launchctl bootstrap system "$ld/$p.plist"
done

# Всё встало: прежняя схема — пользовательские LaunchAgents и бинарники в
# живом каталоге — убирается. Alias на старый путь должен сломаться открыто, а
# не молча запускать код, который ничего не знает о демонах.
for p in $all_agents; do rm -f "$la/$p.plist"; done
rm -f "$live"/vpn-slice "$live"/vpn-front "$live"/sub-update "$live"/vpn-select "$live"/vpn-sense
finished=1

# Ручные шаги установщик проверяет, а не перечисляет: печатаются только те,
# которых ещё нет, и ровно недостающее в них. Терминал — блок прокси фронта в
# стартовых файлах zsh владельца: присваивание http(s)_proxy или all_proxy
# адресу фронта (строка алиаса с --env https_proxy=… тем не считается);
# системный прокси — службы install.proxy_services, через networksetup; алиасы —
# команды, что запускают руками, на каталог программ, либо сам каталог в PATH.
rc_files="$home/.zshenv $home/.zprofile $home/.zshrc"
hand="vpn-slice sub-update vpn-select vpn-sense"
# ere_escape СТРОКА — строка буквами регулярного выражения.
ere_escape() { printf '%s' "$1" | sed 's/[][\\.*^$()+?{}|]/\\&/g'; }
# rc_match РЕГВЫР — есть ли в стартовых файлах zsh строка под выражение, без учёта регистра.
rc_match() {
  local f
  for f in $rc_files; do
    if [ -f "$f" ] && grep -Eqi -- "$1" "$f"; then return 0; fi
  done
  return 1
}
# proxy_set СЛУЖБА ВИД ПОРТ — стоит ли службе прокси этого вида (слова
# networksetup: webproxy, securewebproxy, socksfirewallproxy) на фронте.
proxy_set() {
  local out
  out=$(networksetup -get"$2" "$1" 2>/dev/null) || return 1
  grep -q '^Enabled: Yes$' <<<"$out" && grep -q "^Server: $listen\$" <<<"$out" && grep -q "^Port: $3\$" <<<"$out"
}

zshrc=""
rc_match "^[[:space:]]*(export[[:space:]]+)?(https?|all)_proxy=[\"']?http://[^/\"'[:space:]]+:$front_http([^0-9]|\$)" || zshrc="блок proxy-export в ~/.zshrc (см. README)"
system_proxy=""
for s in $(cfg install.proxy_services); do
  proxy_set "$s" webproxy "$front_http" || system_proxy="${system_proxy}      networksetup -setwebproxy \"$s\" $listen $front_http
"
  proxy_set "$s" securewebproxy "$front_http" || system_proxy="${system_proxy}      networksetup -setsecurewebproxy \"$s\" $listen $front_http
"
  proxy_set "$s" socksfirewallproxy "$front_socks" || system_proxy="${system_proxy}      networksetup -setsocksfirewallproxy \"$s\" $listen $front_socks
"
done
if [ -n "$system_proxy" ]; then
  system_proxy="системный прокси для GUI-приложений (networksetup):
$system_proxy"
fi
aliases=""
bin_re=$(ere_escape "$bin")
if ! rc_match "^[[:space:]]*(export[[:space:]]+)?PATH=.*$bin_re([:\"'[:space:]]|\$)"; then
  for c in $hand; do
    rc_match "^[[:space:]]*alias[[:space:]]+$c=.*$bin_re/$c" || aliases="${aliases}  alias $c='\"$bin/$c\"'
"
  done
fi
if [ -n "$aliases" ]; then
  aliases="alias'ы на \"$bin\" — бинарники переехали из $live:
$aliases"
fi

echo "Сервисы установлены (LaunchDaemons, root)."
step=0
for text in "$zshrc" "$system_proxy" "$aliases"; do
  if [ -n "$text" ]; then
    step=$((step + 1))
    printf '  %s. %s\n' "$step" "${text%$'\n'}"
  fi
done
if [ "$step" = 0 ]; then
  echo "Руками делать нечего: терминал, системный прокси и алиасы на месте."
fi
