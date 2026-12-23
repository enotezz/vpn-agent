# Дизайн: vpn-agent на плагинах

Утверждён владельцем 23.12.2026; решения по открытым вопросам — раздел 11.
Отправные точки: AGENTS.md (инварианты 1–12), README.md (пользовательская
документация, русский).

## 1. Назначение

Сегодня выбор сервера, источник списка серверов, управление агентами и
справка зашиты в код пяти команд: Jev — единственный способ выбрать сервер
(`internal/selector`), панель SOVA — единственный источник списка
(`internal/subscription`), управление агентами и справка — `switch` в
`cmd/vpnctl/main.go`.

Цель — перевернуть схему: ядро остаётся менеджером плагинов, всё остальное
подключается плагинами. Вариант поведения — Jev или выбор по параметрам,
панель подписки или список «IP + creds», способ замера серверов, формат
справки, супервизор агентов, приёмник событий — выбирается одной командой, а
не правкой потока.

Формулировка владельца: ядро — plugin manager system; `help`, `lifecycle` и
`events` — тоже плагины; примеры плагинов — Jev как override дефолтной
функции выбора сервера, subscription update, observability и сама подписка,
потому что варианты подписки бывают разные, включая VPN по IP + creds.

## 2. Цели, не-цели, анти-цели

Цели:

- Ядро = реестр плагинов + диспетчер команд + контракты. Ничего больше.
- `help`, `lifecycle`, `events` — плагины; виды `select-server`,
  `subscription`, `observatory`, `observability`; задания `sub-update`,
  `select`, `sense` описаны манифестами.
- Команды `vpnctl plugins` (`list`, `use`, `forget`, `help`),
  `vpnctl events`, `vpnctl metrics`.
- Jev — включаемый override; по умолчанию сервер выбирается по параметрам.
- Инварианты 1–12 из AGENTS.md сохранены; сообщения существующих команд —
  прежние, слово в слово.

Не-цели:

- Резидентный демон-ядро, IPC, собственный планировщик тактов.
- Внешние плагины-бинарники, пакет `plugin`, WASM.
- Нативные интерфейсы WireGuard/OpenVPN вне xray.
- Статический источник «IP + creds» и его протокол: первым источником
  остаётся подписка SOVA (решение владельца, раздел 11).
- Переезд пакетов SDK ради чистоты, переименование бинарников.
- Превращение `vpn-front`, роутера (xray + `config.json`) и транзакции
  `slice.Apply` в плагины.
- Смена модели «один launchd-агент на задание».

Анти-цели — провал, даже если всё работает:

- Срез, после которого живая машина меняет действующий сервер или теряет
  Jev без команды владельца.
- Токен, ключ или домен в журнале событий, выводе команды или логе.
- Тест, переписанный чтобы пройти; сообщение, сменившее wording.
- Второй способ сделать то, что уже есть: второй реестр, второй файл
  состояния, второй источник расписания агентов.

## 3. Ограничения — сверено с кодом

- Только стандартная библиотека, модуль `vpn-agent`.
- launchd без shell и окружения: `etc/select.plist` запускает `@BIN@/vpn-select`
  с одной переменной `HOME`; все демоны — root; бинарники — в `install.bin_dir`.
- `appdir.Elevate` (`internal/appdir/appdir.go:234`) выполняет
  `sudo /usr/bin/env HOME=<home> <self> <args…>`: окружение сбрасывается,
  аргументы командной строки проходят.
- Диспетчер — функция `run` в `cmd/vpnctl/main.go`: `switch` по `help`,
  `config`, `list`, `status`, `start|stop|restart`, `add`, `logs`. Коды выхода
  0 / 1 (`vpnctl: <ошибка>`) / 2 (употребление, нет команды). Тексты справки —
  `usageText`, константы `*Usage`, карта `subUsage`.
- `ctl.Start` (`internal/ctl/ctl.go:330`) берёт lock живого каталога и делает
  `bootstrap` либо `kickstart` — «такт сразу». `Stop` (`:373`) — bootout без
  lock. `Restart` (`:399`) — `router.Restart`, kickstart -kp, без lock.
- Установщик (`install.sh:281-289`): агент `select` ставится только при
  наличии ключа и `jev-url`; иначе остаётся leastPing и печатается
  предупреждение. Таймерные агенты он загружает последним шагом: такт держит
  lock всё время работы, и установка не ждёт ни одного такта.
- Сервер — `outbound.Server map[string]any`, outbound xray целиком. `Load`
  требует `protocol` у каждого и уникальный тег. `Endpoint` (`:75`) читает
  `settings.vnext[0]` — форма vless и vmess. `Identity` (`:104`) вычищает тег
  и адреса `vnext`. `Secrets` (`:144`) идёт по ключам `secretKeys` независимо
  от протокола. `xrayconfig.Build` вставляет объекты как есть
  (`internal/xrayconfig/config.go:181`).
- Подписка: `subscription.Parse` (`internal/subscription/subscription.go:356`)
  читает JSON панели, берёт первый vless-outbound записи, сортирует по
  (адрес, порт как текст, сеть, идентичность) и нумерует теги
  `<xray.server_tag_prefix>-<страна>[-n]`.
- Выбор: `selector.run` (`internal/selector/selector.go:183`): шортлист
  (`:244`), проверка здорового пина (`:251-266`), `d.jev.Choose` (`:287`) —
  интерфейс уже есть в `deps` (`:79`), — `pinAndApply` (`:338`). Ключ читает
  `apiKey` (`:422`): переменная `TYPESAFE_API_KEY`, иначе файл.
- Агенты описаны таблицей `[agents]` в `defaults.toml`: `order`, `suffix`,
  `interval`, `log`. Структуры настроек — `Settings`, `Files`, `Agents`
  (`internal/config/config.go:42-118`).
- Прошлой работы над плагинами в репозитории нет: ни в ветках, ни в stash, ни
  среди недостижимых коммитов.

## 4. Подходы

### 4.1 Как существует плагин

| | (I) Пакет в той же сборке | (II) Резидентное ядро-демон | (III) Отдельная программа |
|---|---|---|---|
| Плагин | Go-пакет, включается по имени | Go-пакет внутри демона, свой планировщик | Чужой бинарник, JSON по stdio |
| События | журнал в живом каталоге, реакция следующим тактом | внутри процесса, сразу | через протокол |
| Цена | сторонний плагин — только PR; реакция не раньше такта | IPC и права на сокет, изоляция зависших тактов, переделка `ctl`, e2e и установщика; сбой ядра роняет всех агентов | протокол с версиями, секреты между процессами, root исполняет чужой код (инвариант 8) |

Выбрано (I) — решение исполнителя, владелец может опровергнуть. (II) и (III)
позже — другие реализации видов `lifecycle` и `events`, а не смена API.

### 4.2 Где лежат контракты

- (a) Все в ядре — циклы импорта: контракт вида упоминает типы SDK.
- (b) Контракт вида — рядом с потребителем (`selector.Decider`,
  `subscription.Source`, `probe.Observer`); ядро хранит реализацию как
  `any`. Контракты `Sink`, `Helper`, `Supervisor` — в ядре: их вызывает ядро,
  типов SDK кроме `appdir.Paths` им не нужно.

Выбрано (b). Ядро импортирует только `appdir` и `config`.

### 4.3 Где хранится «что включено»

- (a) `config.toml`, таблица `[plugins]` — файл пользователя, правится
  руками; скриптовая правка TOML хрупка; битый файл молча снимает override.
- (b) `plugins.json` — состояние менеджера; пишет только `plugins use` и
  `plugins forget` через `appdir.WriteJSON`.

Выбрано (b).

### 4.4 События между процессами

- (a) Журнал `events.jsonl` и приёмник `Emit`.
- (b) Ничего нового: файлы-состояния, как сегодня.

Выбрано (a): владелец назвал системные события частью ядра, а в модели
launchd между тактами нет ничего, кроме файлов. Реакция на событие —
следующим тактом, как сегодня; журнал — запись, безопасная для чтения, и
место для другого приёмника.

## 5. Архитектура

### 5.1 Ядро — `internal/plugin`

```go
type Kind string
const (
	KindHelp        Kind = "help"
	KindLifecycle   Kind = "lifecycle"
	KindEvents      Kind = "events"
	KindDecider     Kind = "select-server"
	KindSource      Kind = "subscription"
	KindObservatory Kind = "observatory"
	KindReport      Kind = "observability"
	KindJob         Kind = "job"
)

type Command struct {
	Name  string
	Usage string          // текст `vpnctl help <имя>`
	Run   func(c Context) int
}
type Context struct {
	Args          []string
	Stdout, Stderr io.Writer
}

type Manifest struct {
	Name     string   // уникально, начинается с имени вида
	Kind     Kind
	Summary  string   // строка для `vpnctl plugins` и `vpnctl help`
	Help     string   // `vpnctl plugins help <имя>`
	Default  bool     // к чему вид откатывается, если активного нет
	Uses     []Kind   // чьи активные реализации плагин запрашивает
	Agent    string   // для KindJob: запись [agents.*], которая его запускает
	Impl     any      // реализация контракта вида
	Commands []Command
}
```

- `Add`, `Lookup`, `OfKind`, `Commands` — реестр.
- `Active(kind)` — активная реализация вида: `plugins.json`, иначе `Default`.
- `SaveActive` — запись `plugins.json`; единственный вызывающий —
  `lifecycle`.
- `Emit(event)` — активному `Sink` либо в никуда.
- `Dispatch(args, stdout, stderr) int` — команду из реестра; ядро само
  владеет только `config`.
- `internal/plugins.RegisterAll()` — набор встроенных; первый вызов каждого
  `main`.

Неотдаваемое ядру:

- строка `vpnctl: нет команды %q` (инвариант 9); без активного `help` ядро
  дописывает к ней список команд реестра;
- no-op приёмник событий, пока вид `events` не активен;
- чтение `plugins.json`: ядру нужен плагин, чтобы узнать свои плагины,
  поэтому пишет его только `lifecycle`.

Правило загрузки: ровно один `Default` на вид; `RegisterAll` падает при
дубликате имени или второго `Default` — ошибка сборки, а не такта.

### 5.2 SDK

Пакет, нужный больше чем одному плагину, — общая библиотека: не ядро и не
плагин. Пакет с одним потребителем уходит плагину, когда тот обособляется;
в первом проходе пакеты не переезжают, кроме `internal/ctl`.

Остаются SDK: `appdir`, `config`, `toml`, `hosts`, `outbound`, `xrayconfig`,
`router`, `rtc`, `slice`, `probe`, `pin`, `domainpin`, `selector`, `sense`,
`shop`, `jev`, `front`.

### 5.3 Плагины

| Плагин | Вид | Даёт | Default |
|---|---|---|---|
| `help` | `help` | `vpnctl`, `vpnctl help`, `vpnctl help <команда>`, `vpnctl plugins help <имя>`; тексты из манифестов | да |
| `events-journal` | `events` | `events.jsonl`, `vpnctl events`, приёмник `Emit` | да |
| `lifecycle-launchd` | `lifecycle` | `list`, `status`, `start`, `stop`, `restart`, `logs`, `plugins`; запись `plugins.json`; launchd за контрактом `Supervisor` | да |
| `add` | — | `add [--dry-run] <домен…>`: `ctl.AddHosts` | — |
| `select-server-default` | `select-server` | выбор по параметрам: лидер шортлиста | да |
| `select-server-typesafe-jev` | `select-server` | override: `internal/jev` по контракту `Decider` | нет |
| `subscription-sova` | `subscription` | сегодняшняя панель: `Fetch`, `Parse` | да |
| `observatory-tcp` | `observatory` | сегодняшние `probe.Connect`, `ThroughRouter`, `Direct` | да |
| `observability-status` | `observability` | `vpnctl metrics`: закрепление, статистика серверов из `selected.json`, счётчики hosts и закреплений доменов, активные плагины | да |
| `sub-update`, `select`, `sense` | `job` | манифесты: описание, запись `[agents.*]`, используемые виды | — |

«Плагин» значит заменяемый, не необязательный: встроенные собраны в
бинарник и активны с первого запуска.

Имя вида `add` не имеет: это команда без контракта, `Default` и `Impl`.

### 5.4 `plugins.json`

```json
{"version": 1, "active": {"select-server": "select-server-typesafe-jev"}}
```

- Вид, отсутствующий в `active`, работает со своим `Default`.
- Имя из `active`, которого нет в сборке или чей вид другой, — `Default` и
  одна строка в stderr процесса.
- Битый файл — все `Default` и одна строка в stderr; такт выходит с кодом 0.
- Права 0644, владелец — пользователь (`appdir.ownLike`): секретов в нём нет.
- Имя файла — `files.plugins` в `defaults.toml`.

### 5.5 `events.jsonl`

Строка: `{"seq":42,"at":"…","kind":"rules.applied","source":"sub-update","detail":"entries=87"}`.

- Пишется тем, кто держит lock живого каталога; `vpnctl events` читает без
  lock и терпит оборванную последнюю строку.
- `detail` собирается из тегов, счётчиков и вердиктов — никогда из доменов,
  URL, токенов и ключей.
- Обрезается до `events.keep` строк (`[events]` в `defaults.toml`).
- Права 0644, владелец — пользователь.

| Событие | Где рождается (сегодня — строка сообщения) |
|---|---|
| `config.rejected` | `slice.go:203` — `generated config is invalid` |
| `rules.applied` | `slice.go:373` — `правила применены без перезапуска` |
| `router.restarted` | `slice.go:314` — `router up` |
| `router.rolled_back` | `slice.go:318-335` — конфиг не применён, возвращён |
| `servers.changed` | `subscription.go:212` — `список серверов обновлён и применён`; detail — `Verdict` |
| `pin.changed`, `pin.kept`, `pin.lost` | `pinAndApply`, `сохранён`, `Unpin` в `selector.run` |
| `hosts.changed` | сохранение секции `sense`, `ctl/add.go:73` — `добавлено`; detail — счётчик |
| `plugin.enabled`, `plugin.disabled` | `plugins use`, `plugins forget` |

### 5.6 `plugins use` и `plugins forget`

```
vpnctl plugins use <имя> [--token КЛЮЧ] [--no-start]
1  плагин есть в реестре, иначе «vpnctl: нет плагина %q», код 2, ничего не записано
2  плагину нужен ключ (его манифест называет файл ключа): КЛЮЧ из --token,
   иначе из TYPESAFE_API_KEY, иначе действует существующий файл; нет ни того,
   ни другого, ни файла — «vpnctl: нужен ключ: --token или TYPESAFE_API_KEY»,
   код 2, ничего не записано. Файл пишется атомарно, 0600, от пользователя
3  есть потребители и нет --no-start — нужен root: Elevate; аргументы без
   --token, файл уже записан
4  под одним lock: SaveActive, Emit(plugin.enabled), запуск потребителей
vpnctl plugins forget <вид|имя> [--no-start]
   вид убирается из active → Default; Emit(plugin.disabled); запуск потребителей.
   Файл ключа не трогается.
```

- Потребители вида — задания, чей `Uses` называет этот вид: `select-server`
  → `select`; `subscription` → `sub-update`; `observatory` → `select`, `sense`.
- «Перезапуск VPN» = такт потребителей сразу: kickstart. Роутер
  перезапускается, только если применение не горячее — как в любом такте.
- Один lock на команду. `appdir.Lock` не вкладывается: второй захват тем же
  процессом ждёт себя вечно (`internal/appdir/appdir.go:179`). За контрактом
  `Supervisor` стоит безлоковая сердцевина сегодняшнего `ctl.Start`:
  команда `start` — lock и сердцевина, `plugins use` — lock, запись, событие
  и та же сердцевина. Второго способа запустить агента нет.
- Пустой список потребителей (`help`, `events`, `lifecycle`, `add` их не
  имеют) — ничего не запускается и root не нужен. «all» подставляет разбор
  аргументов команды `start`, а не сердцевина.
- `--no-start` — записать и не запускать: потребители возьмут настройку
  ближайшим тактом. Для установщика (5.9).
- Ошибка запуска потребителя (агент не установлен) печатается после
  сохранённого состояния, код 1: решение владельца не теряется.
- Заблокированный lock ждёт, как всякий писатель.

### 5.7 Контракты видов

```go
// internal/selector
type Decider interface {
	Name() string                                       // «Jev», «по параметрам»
	Decide(ctx context.Context, r Request) (Decision, error)
}
type Request struct {
	Paths    *appdir.Paths // живой каталог: файлы плагина
	Current  string
	E2E      probe.E2E
	Policy   string
	Options  []outbound.Server                          // шортлист без нездорового текущего
	Metrics  map[string]probe.TCP
	State    *pin.State
}
type Decision struct {
	Tag            string
	Confidence     float64
	Probabilities  map[string]float64
}

// internal/subscription
type Source interface {
	Fetch(ctx context.Context, paths *appdir.Paths) ([]byte, error)
	Parse(data []byte) ([]outbound.Server, error)
	Rotates() bool // панель ротирует адреса — список ждёт недельное окно; рука владельца — нет
}

// internal/probe
type Observer interface {
	Connect(s outbound.Server, samples int, timeout time.Duration) TCP
	ConnectAll(servers []outbound.Server, samples int, timeout time.Duration, workers int) map[string]TCP
	ThroughRouter(proxyAddr, rawURL string, timeout time.Duration, accept func(status int) bool) E2E
	Direct(rawURL string, timeout time.Duration, accept func(status int) bool) E2E
}

// internal/plugin
type Event struct { At time.Time; Kind, Source, Detail string }
type Sink interface { Emit(Event) }
type Helper interface {
	Usage(w io.Writer)                      // «vpnctl» без аргументов
	Command(w io.Writer, name string) bool  // «vpnctl help <команда>»
	Plugin(w io.Writer, name string) bool   // «vpnctl plugins help <имя>»
}
type Supervisor interface {
	// Вызывающий держит lock живого каталога; пустой список — ничего.
	Start(paths *appdir.Paths, w io.Writer, agents ...string) error
	Stop(w io.Writer, agents ...string) error
	Restart(w io.Writer, agents ...string) error
}
type Reporter interface {
	Metrics(paths *appdir.Paths, w io.Writer) error
}
```

`select-server-default` возвращает первый элемент `Options` с пустыми
`Confidence` и `Probabilities`; ошибок не даёт.

`select-server-typesafe-jev` строит payload экспортируемыми
`selector.Criteria` (сегодня `buildState`, `buildCriteria`) и зовёт
`jev.Client.Choose`. Пакет `selector` перестаёт импортировать `jev`.

Ключ и адрес Jev читает сам decider в момент решения — `paths.APIKey`,
`paths.JevURL`, прокси роутера (инвариант 5). Поэтому `selector.Run` больше
не требует ни ключа, ни `jev-url`: с активным default агент `select`
работает без них. Отсутствующий файл — ошибка decider'а с сегодняшним
текстом (`selector.go:432`) в строке о его сбое; проверка при включении — за
`plugins use` и установщиком.

Поток `selector.run` не меняется: здоровый пин не спрашивает ни один
decider; decider спрашивается только о шортлисте; сбайтивший decider
не роняет пин молча — пути ошибок Jev (`:290-316`) остаются прежними.

Строка `выбор Jev` (`:259`) становится `выбор %s` с `Decider.Name()`:
для Jev — та же строка, для default — `выбор по параметрам`. Строки с `p`
(`распределение`, `dry run: … p %.2f`) печатает только Jev.

Первый и пока единственный источник — `subscription-sova`: `Fetch` —
сегодняшние `ReadSubURL`, `HardwareID`, `Fetch`; `Parse` — сегодняшний
`Parse`; `Rotates` — истина: недельное ожидание ротации
(`subscription.Update`, ветка `Rotated`) остаётся. Транзакцию списка ведёт
тот же `Update`.

Статический источник «IP + creds» в этот раунд не входит (раздел 11).
Контракт рассчитан на него: `Fetch` без сети, `Rotates` — ложь, чтобы правка
файла владельца применялась ближайшим тактом. Когда протокол назван,
потребуются `outbound.Endpoint` и `outbound.Identity` по протоколу (адрес и
порт лежат не только в `vnext`) — `xrayconfig` менять нечего: outbound уже
объект xray, а `Secrets` не зависит от протокола.

### 5.8 Задания

Задание — манифест вида `job`: `Agent` называет запись `[agents.*]`
(интервал, лог, порядок берутся оттуда — второго источника расписания нет),
`Uses` — виды, которые оно запрашивает. Бинарник задания (`vpn-select` и
прочие) вызывает `plugins.RegisterAll()` первым делом и дальше работает как
сегодня. В `vpnctl plugins` задания печатаются с состоянием launchd.

### 5.9 Установщик

- `select` ставится всегда: без Jev он закрепляет сервер по параметрам.
- Срез сохраняет действующую схему. Пока `plugins.json` не существует и в
  живом каталоге есть ключ и `jev-url`, установщик выполняет
  `vpnctl plugins use <имя> --no-start` до загрузки таймерных агентов: те
  загружаются последними, и первый такт `select` уже видит Jev.
  Существующий `plugins.json` не трогается — `forget` владельца переживает
  переустановку.
- Имя плагина установщик берёт у `vpnctl config selector.jev_plugin`, как
  остальные константы. Предупреждение `!!! нет ключа TypeSafe AI…` уходит.
- `install.sh` по-прежнему не держит собственных констант.

## 6. Что видит пользователь

```
$ vpnctl plugins
вид                плагин                        состояние
help               help                          по умолчанию
lifecycle          lifecycle-launchd             по умолчанию
events             events-journal                по умолчанию
select-server      select-server-default         по умолчанию
select-server      select-server-typesafe-jev    выключен
subscription       subscription-sova             по умолчанию
observatory        observatory-tcp               по умолчанию
задание            sub-update                    загружен, каждые 6 ч
задание            select                        загружен, каждые 10 мин
задание            sense                         загружен, каждые 10 мин

$ vpnctl events -n 5
2026-12-23 13:20:05  rules.applied     sub-update  entries=87
2026-12-23 13:30:11  pin.kept          select      sova-eu-19

$ vpnctl metrics
закреплён sova-eu-19 с 2026-12-22T13:20:05+03:00
сервер       tcp мс  тактов  e2e мс  e2e сбоев  закреплён тактов
sova-eu-19   38.2    142     410.5   1          142
hosts: доменов 84, адресов 0; закреплений доменов 12
плагины: select-server=select-server-default subscription=subscription-sova observatory=observatory-tcp

`metrics` — чтение: ни root, ни блокировка не нужны; доменов в выводе нет.
```

Состояния: `по умолчанию` (Default), `включён` (выбран командой), `выключен`
(в сборке, не активен), `нет в сборке` (named в `plugins.json`, отсутствует).

## 7. Решения

Владельца, из разговора:

- Ядро — менеджер плагинов; `help`, `lifecycle`, `events` — плагины.
- Jev — override дефолтной функции выбора сервера; включается только
  `vpnctl plugins use select-server-typesafe-jev --token <токен>`; включение
  перезапускает VPN.
- Подписка — плагин с вариантами, включая «IP + creds»; обновление подписки
  и observability — плагины.
- Дизайн утверждён целиком 23.12.2026 (раздел 11).

Исполнителя, проверить при чтении:

- Плагин — Go-пакет в той же сборке (4.1, I).
- Контракты видов — рядом с потребителем (4.2, b).
- Состояние — `plugins.json` (4.3, b).
- События — журнал без доменов и секретов (4.4, a).
- `config` — команда ядра: установщик и e2e читают через неё константы до
  всяких плагинов.
- `add` — маленький плагин, не жизненный цикл.
- `vpn-front`, роутер и `slice.Apply` остаются SDK.
- «Перезапуск VPN» — такт потребителей сразу.
- Переменная ключа — `TYPESAFE_API_KEY`: её уже читают `selector.apiKey` и
  `install.sh`.
- Срез с ключом и `jev-url` оставляет Jev включённым — только пока
  `plugins.json` ещё нет, и через `--no-start`.
- `forget` не стирает файл ключа.
- Один lock на команду: безлоковая сердцевина за `Supervisor`.
- `use` без потребителей ничего не запускает и не просит root.
- `selector.Run` больше не требует ключ и `jev-url`: их читает Jev-decider.
- `vpnctl metrics` читает `selected.json` и считает hosts и закрепления
  доменов; доменов в выводе нет.

## 8. Порядок работ

Каждый шаг оставляет пять агентов работающими; на живую машину всё попадает
одним `install.sh`, который запускает владелец.

1. **Ядро.** `internal/plugin`: реестр, `Active`, `Dispatch`, контракты,
   строка «нет команды». `cmd/vpnctl/main.go` ходит через реестр; нынешние
   `ctl.*` и тексты справки зарегистрированы как команды — снаружи без
   изменений. `files.plugins`, `files.events`, `[events]` в `defaults.toml`,
   `Settings`, `appdir.Paths`.
   Проверка: `go build ./... && go vet ./... && go test -race ./...` — ok;
   `diff` вывода `vpnctl`, `vpnctl help` и `vpnctl help <команда>` до и после
   пуст; `gofmt -l .` пуст.
2. **`help`.** Справка — плагин; тексты команд уходят из `cmd/vpnctl/main.go`
   в манифесты.
   Проверка: та же `diff`; без активного `help` — строка ядра со списком
   команд.
3. **`events-journal`.** Приёмник, журнал, `vpnctl events`, точки emit по
   таблице 5.5.
   Проверка: тесты пакетов с точками emit; `TestEventsCarryNoDestinations`:
   sandbox с доменом-маркером и токеном-маркером, полный такт, в
   `events.jsonl` нет ни того, ни другого; без активного вида — no-op.
4. **`lifecycle-launchd` и `add`.** `internal/ctl` расходится: команды
   жизненного цикла — в плагин за контрактом `Supervisor` с безлоковой
   сердцевиной, `Config` — ядру, `AddHosts` — плагину `add`. Появляются
   `plugins list/use/forget/help` и `--no-start`.
   Проверка: `go test -race ./internal/plugins/...` — ok, в том числе
   `TestPluginsUseRestartsConsumers` (один lock, идёт до конца) и
   `TestPluginsUseWithoutConsumersStartsNothing`. Sandbox со stub
   `launchctl`: `vpnctl plugins use select-server-typesafe-jev --token S3cr3t`
   → `plugins.json` именует Jev, `stat -f %Lp typesafe-api-key` = `600`,
   `grep -rc S3cr3t` по выводу и логам sandbox = 0, в логе stub — kickstart
   одного `select`; `forget` → default; `--no-start` → состояние записано,
   лог stub пуст.
5. **Вид `select-server`.** Первое изменение поведения: сегодня без Jev пина
   нет и работает балансер (инвариант 3), после — пин по параметрам.
   `selector.Run` перестаёт требовать ключ и `jev-url`; их читает
   Jev-decider (5.7).
   Проверка: `go test -race ./internal/selector/ ./internal/jev/
   ./internal/pin/` — ok, `TestCriteriaAreAnAllowlist` на месте, новые
   `TestDefaultDeciderPicksShortlistLeader`, `TestDeciderSwitchKeepsHealthyPin`,
   `TestDeciderFailureKeepsPin`. e2e: `forget` → пин по параметрам, Jev не
   спрошен; `use` → спрошен.
6. **Вид `subscription`.** `Source` с `Rotates`; `subscription-sova` —
   сегодняшний разбор без изменения сортировки и тегов (инвариант 2);
   `Update` берёт активный источник.
   Проверка: `go test -race ./internal/subscription/` — ok. Старая и новая
   сборки на двух одноразовых копиях `hosts`/`server.json`/`sub-url`/
   `xray-path`: `jq -S . config.new.json | shasum` совпадает.
   `e2e/run.sh` — все pass.
7. **Вид `observatory` и вид `observability`.** `Observer`, `observatory-tcp`;
   `selector` и `sense` берут замеры через вид; замеры только через роутер
   (инвариант 5). `Reporter`, `observability-status` с командой `metrics`.
   Проверка: `go test -race ./internal/probe/ ./internal/selector/
   ./internal/sense/ ./internal/plugins/...` — ok;
   `TestMetricsCarryNoDestinations`: sandbox с доменами-маркерами в `hosts`,
   `watch` и `domain-pins.json` — в выводе `metrics` их нет.
8. **Задания и установщик.** Манифесты `job` на таблице `[agents]`; `select`
   ставится всегда; срез включает Jev при наличии ключа и `jev-url`
   (`--no-start`, пока `plugins.json` нет; `selector.jev_plugin` в TOML);
   e2e-тест `plugins use/forget` с проверкой секретов.
   Проверка: `bash -n install.sh e2e/run.sh`; `for p in etc/*.plist; do sed
   's/@INTERVAL@/600/' "$p" | plutil -lint -; done` — `OK` на каждый;
   `e2e/run.sh` — все pass.
9. **Документация и полная проверка.** README.md: команды `plugins` и
   `events`, новые сообщения, раздел о плагинах. AGENTS.md: таблица команд,
   `internal/plugin`, инварианты 6, 7, 8, 9 с учётом плагинов.
   Проверка: `go build ./... && go vet ./... && go test -race ./...` — ok;
   `gofmt -l .` пусто.

Тесты, чьё поведение меняется намеренно (Jev спрошен по умолчанию → только
при включённом плагине), переписываются под новое поведение явно; остальные
идут как есть.

## 9. Риски и проверки

| Риск | Проверка → ожидание |
|---|---|
| Живой каталог или живые демоны задеты при разработке | всё в `VPN_SLICE_HOME=$(mktemp -d)` со stub `launchctl` первым в PATH; `install.sh` не запускается; `git status --short` пуст |
| Цикл импорта ядро ↔ SDK | `go build ./...`; правило: `internal/plugin` импортирует только `appdir`, `config` — проверяется тестом списка импортов пакета |
| Справка или сообщения изменились | `diff` вывода каждой команды до и после шагов 1–2 пуст; существующие тесты `internal/ctl` идут как есть |
| Включение Jev роняет здоровый пин | `TestDeciderSwitchKeepsHealthyPin`; e2e `plugins use` → `pin.kept` |
| Токен утёк | `use --token S3cr3t`: `grep -rc S3cr3t` по sandbox, кроме файла ключа — 0; режим ключа `600` |
| `sudo` сбросил переменную с ключом | ключ читается и пишется до `Elevate`; в argv после `Elevate` ключа нет — `TestPluginsUseTokenBeforeElevate` |
| Активного плагина нет в сборке; `plugins.json` бит или отсутствует | `TestActiveUnknownFallsBack`, `TestBrokenActiveFile` → `Default`, одна строка в stderr, код 0 |
| Журнал разносит домены или ключи (инвариант 6) | `TestEventsCarryNoDestinations` |
| Разбор подписки сместил теги или порядок (инвариант 2) | хэши `config.new.json` старой и новой сборки равны |
| `metrics` назвала домен | `TestMetricsCarryNoDestinations` |
| Два писателя (инвариант 7) | `use`/`forget` берут lock до записи и такта; тест с занятым lock ждёт |
| Вложенный lock в `plugins use` вешает команду | `TestPluginsUseRestartsConsumers` идёт до конца под `go test -timeout`; lock захвачен один раз |
| Пустой список потребителей перезапустил все агенты | `TestPluginsUseWithoutConsumersStartsNothing`: лог stub launchctl пуст |
| Root исполняет чужой код (инвариант 8) | плагины только в сборке; новых бинарников и записей PATH нет |
| Константа вне TOML | `TestNoDefaultIsZero`, `TestWalkCoversTheFiles` |
| Срез сменил действующий сервер | установщик включает Jev при наличии ключа и `jev-url`; здоровый пин не спрашивает decider |
| Сообщения разошлись с README (инвариант 9) | каждая новая строка `vpnctl` находится `rg` в README.md |

## 10. Оставлено строителю

- Точные сигнатуры `Context`, `Manifest`, `Dispatch`.
- Кэшируется ли `plugins.json` на процесс или читается при каждом `Active`.
- Механика обрезки журнала и её атомарность.
- Как `Elevate` получает argv без `--token` (обёртка в `appdir` или фильтрация
  `os.Args`).
- Раскладка пакетов внутри `internal/plugins`.
- Имена тестов, кроме названных в разделе 8.

## 11. Решения по открытым вопросам

Владелец, 23.12.2026:

1. **Дизайн утверждён целиком**, начиная с шага 2.
2. **«VPN по IP + creds».** «Изначально должно работать с подпиской SOVA
   VPN»: первый источник — `subscription-sova`; статический источник и его
   протокол — отдельным раундом, когда протокол назван. Исполнитель исходит
   из того, что это будет outbound, который умеет xray (socks или http с
   логином, shadowsocks, trojan, vmess, vless по адресу, wireguard);
   нативные интерфейсы — вне рамок.
3. **«Observability» — оба смысла.** Observatory (замеры серверов: жив,
   задержка, отвечает) — вид `observatory`; метрики и статус — вид
   `observability` с командой `vpnctl metrics`. Логи остаются командой
   `logs` жизненного цикла, события — журналом вида `events`; второго
   способа читать их нет.
