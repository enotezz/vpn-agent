#!/bin/bash
# Сквозные тесты vpn-slice — в контейнере, никогда на самой машине: тесты
# запускают процессы xray и слушают порты роутера, а рядом работает настоящий.
#
# Команды и сам тест кросс-компилируются здесь, под архитектуру демона Docker:
# контейнеру нужны только BusyBox и xray. Сеть у него отключена, а всё, что он
# видит снаружи, смонтировано только для чтения — ничего из теста не может
# выйти наружу или остаться на машине.
#
#   e2e/run.sh                      # всё
#   e2e/run.sh -run TestSelect      # то, что принимает go test -run
#
#   VPN_AGENT_E2E_BASE          образ на базе Alpine (по умолчанию — links.e2e_base_image
#                               из internal/config/links.toml);
#                               если Docker Hub недоступен, подойдёт любой
#                               альпийский образ, уже скачанный на машине
#   VPN_AGENT_E2E_XRAY_VERSION  версия xray (по умолчанию — links.e2e_xray_version
#                               из links.toml, как ставит brew);
#                               бинарник скачивается один раз и проверяется
#                               по контрольной сумме релиза
set -euo pipefail
dir="$(cd "$(dirname "$0")/.." && pwd)"
base="${VPN_AGENT_E2E_BASE:-}"
xray_version="${VPN_AGENT_E2E_XRAY_VERSION:-}"

case "$(docker info --format '{{.Architecture}}')" in
	aarch64) goarch=arm64; xrayarch=arm64-v8a ;;
	x86_64) goarch=amd64; xrayarch=64 ;;
	*) echo "e2e: Docker работает на неизвестной архитектуре" >&2; exit 1 ;;
esac

work="$(mktemp -d "${TMPDIR:-/tmp}/vpn-agent-e2e.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/home"
# Адреса и версии e2e — в конфигурации (internal/config/links.toml); читает
# их родной vpnctl, собранный под эту машину: TOML разбирается в одном месте.
# Дом у него свой, пустой: живой каталог машины тест не читает.
CGO_ENABLED=0 go build -o "$work/bin/vpnctl" ./cmd/vpnctl
cfg() { HOME="$work/home" "$work/bin/vpnctl" config "$1"; }
[ -n "$base" ] || base=$(cfg links.e2e_base_image)
[ -n "$xray_version" ] || xray_version=$(cfg links.e2e_xray_version)

# xray — тот, что стоит на машине: он валидирует конфиги и маршрутизирует в тестах.
cache="${XDG_CACHE_HOME:-$HOME/.cache}/vpn-agent-e2e/xray/$xray_version/$xrayarch"
mkdir -p "$cache"
if [ ! -x "$cache/xray" ]; then
	url="$(cfg links.xray_release)/v$xray_version/Xray-linux-$xrayarch.zip"
	# Релиз лежит на GitHub: соединение туда обрывается, поэтому качаем с повторами.
	curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -C - -o "$work/xray.zip" "$url"
	curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o "$work/xray.dgst" "$url.dgst"
	expected="$(sed -n 's/^SHA2-256=[[:space:]]*//p' "$work/xray.dgst" | tr -d '[:space:]' | tr 'A-F' 'a-f')"
	actual="$(shasum -a 256 "$work/xray.zip" | cut -d' ' -f1)"
	if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
		echo "e2e: контрольная сумма Xray-linux-$xrayarch.zip v$xray_version не сошлась с контрольной суммой релиза" >&2
		exit 1
	fi
	unzip -p "$work/xray.zip" xray > "$cache/xray"
	chmod 755 "$cache/xray"
fi

# Панель подписки отдаёт список только запросу с именем машины — IOPlatformUUID,
# его печатает ioreg, которого в Linux нет. Контейнер носит имя постоянное.
printf '%s\n' '#!/bin/sh' 'echo "\"IOPlatformUUID\" = \"E2E-HWID-0000\""' > "$work/ioreg"
chmod 755 "$work/ioreg"

# Детектор гонок здесь не нужен: команды — отдельные процессы, их внутреннюю
# работу он не видит; а без cgo кросс-компиляция его не собирает.
cd "$dir"
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -o "$work/bin/" ./cmd/...
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go test -c -o "$work/bin/e2e.test" ./e2e

# Флаги — как у go test: -run X превращается в -test.run X.
args=()
for arg in "$@"; do
	case "$arg" in
		-test.*) args+=("$arg") ;;
		-*) args+=("-test.${arg#-}") ;;
		*) args+=("$arg") ;;
	esac
done

docker run --rm --init --network none \
	--volume "$work/bin:/e2e:ro" \
	--volume "$cache/xray:/usr/local/bin/xray:ro" \
	--volume "$work/ioreg:/usr/sbin/ioreg:ro" \
	--env VPN_AGENT_E2E_BIN=/e2e --env VPN_AGENT_E2E=1 \
	"$base" /e2e/e2e.test -test.v -test.timeout=20m ${args[@]+"${args[@]}"}
