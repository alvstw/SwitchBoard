#!/bin/bash
# Runs inside the container, as root. Lays SwitchBoard out the way the installer does on a Mac, with the same
# owners and modes, starts each program as the account it is meant to run as, and then checks two things: that
# everything works, and that each account can reach exactly what it should and nothing more.
set -u

P="/Library/Application Support/SwitchBoard"
LOGS="/Library/Logs/SwitchBoard"
SOCKET="$P/run/engine/mihomo.sock"
failures=0

section() { echo "$1:"; }
check() { # check "<claim>" <command...>   passes when the command succeeds
  local claim="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  ok      $claim"; else echo "  FAILED  $claim"; failures=$((failures + 1)); fi
}
refuses() { # refuses "<claim>" <command...>   passes when the command fails
  local claim="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  FAILED  $claim"; failures=$((failures + 1)); else echo "  ok      $claim"; fi
}
as() { local user="$1"; shift; runuser -u "$user" -- "$@"; }
eventually() { for _ in $(seq 1 60); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
api() { curl -s -m 5 "$@"; }
status_of() { curl -s -m 5 -o /dev/null -w '%{http_code}' "$@"; }
is() { [ "$1" = "$2" ]; }

section "Accounts and layout, as the installer makes them"
groupadd -r _switchboard && useradd -r -g _switchboard -s /usr/sbin/nologin -d /nonexistent _switchboard
groupadd -r _switchboard_web && useradd -r -g _switchboard_web -s /usr/sbin/nologin -d /nonexistent _switchboard_web
install -d -o root -g root -m 755 "$P" "$P/releases" "$P/releases/test" "$P/engine" "$P/engine/versions" "$P/engine/versions/test" "$P/run" "$P/state" "$LOGS"
install -d -o root -g root -m 700 "$P/config" "$P/config/engine" "$P/engine-home"
install -d -o root -g _switchboard -m 750 "$P/run/engine"
install -d -o _switchboard -g _switchboard -m 700 "$P/data"
cp -R /payload/daemon /payload/cli /payload/web /payload/dashboard "$P/releases/test/"
chown -R root:root "$P/releases" && chmod -R go-w "$P/releases"
chmod 755 "$P/releases/test/daemon/SwitchBoard.Daemon" "$P/releases/test/cli/switchboard" "$P/releases/test/web/SwitchBoard.WebGateway"
ln -s releases/test "$P/current"
install -o root -g root -m 755 /opt/engine/mihomo "$P/engine/versions/test/mihomo"
ln -s versions/test "$P/engine/current"
cat > "$P/config/engine/config.yaml" <<'CONFIG'
mixed-port: 7890
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: warning
ipv6: false
# [switchboard: controller closed] external-controller: 127.0.0.1:9090
tun:
  enable: true
  stack: gvisor
  auto-route: true
  auto-detect-interface: true
profile:
  store-selected: true
proxies: []
proxy-groups:
  - name: Exit
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - MATCH,Exit
CONFIG
chmod 600 "$P/config/engine/config.yaml"
check "the socket's directory is root's, and the daemon's account may only enter it" is "$(stat -c '%U:%G %a' "$P/run/engine")" "root:_switchboard 750"
check "the database's directory is the daemon's account's alone" is "$(stat -c '%U:%G %a' "$P/data")" "_switchboard:_switchboard 700"

section "The engine, as root, with a tunnel"
links_before=$(ip -o link | wc -l)
"$P/engine/current/mihomo" -d "$P/engine-home" -f "$P/config/engine/config.yaml" -ext-ctl-unix "$SOCKET" > "$LOGS/engine.log" 2>&1 &
engine=$!
check "it answers on its Unix socket" eventually curl -s -m 2 --unix-socket "$SOCKET" http://engine/version
check "it runs as root" is "$(ps -o user= -p $engine | tr -d ' ')" "root"
check "it created its tunnel device" eventually test "$(ip -o link | wc -l)" -gt "$links_before"
refuses "it opened no control port" curl -s -m 2 http://127.0.0.1:9090/version

section "The daemon, as its own account"
( cd "$P/current/daemon" && exec runuser -u _switchboard -- env DOTNET_ROOT=/usr/share/dotnet ASPNETCORE_ENVIRONMENT=Production DOTNET_EnableDiagnostics=0 \
    App__Port=7780 Storage__DataDirectory="$P/data" Mihomo__Controller="unix:$SOCKET" Mihomo__WatchedTcpControllers__0=http://127.0.0.1:9090 \
    EngineUi__Enabled=true EngineUi__Port=9090 ./SwitchBoard.Daemon ) > "$LOGS/daemon.log" 2>&1 &
check "it answers its health check" eventually curl -s -f -m 2 http://127.0.0.1:7780/health
# Asked for by account: the process that belongs to _switchboard, not the root process that started it.
daemon=$(pgrep -u _switchboard -f 'SwitchBoard.Daemon' | head -1)
check "it runs as _switchboard, and nothing of it as root" test -n "$daemon" -a -z "$(pgrep -u root -x SwitchBoard.Daemon)"

TOKEN=$(as _switchboard env DOTNET_ROOT=/usr/share/dotnet "$P/current/cli/switchboard" --data-dir "$P/data" token issue --name container --permission Observe --permission Control --permission Administer --expires-in-days 1 2>/dev/null | grep '^sb_')
check "its account issues a token with the installed command" test -n "$TOKEN"
status=$(api -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7780/v1/engine)
check "it reaches the engine through the socket and reports that nothing else can" grep -q '"transport":"UnixSocket","exposure":"Closed","isExclusive":true' <<<"$status"
check "it reports the tunnel the engine made" grep -q '"tunnel":{"enabled":true' <<<"$status"
check "it changes which proxy a group uses" is "$(status_of -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"proxy":"REJECT"}' http://127.0.0.1:7780/v1/routing/proxy-groups/Exit/selection)" 200
check "and the engine itself says so" grep -q '"now":"REJECT"' <(curl -s -m 2 --unix-socket "$SOCKET" http://engine/proxies/Exit)
check "without a token it refuses" is "$(status_of http://127.0.0.1:7780/v1/engine)" 401

section "The web gateway, as its own account"
( cd "$P/current/web" && exec runuser -u _switchboard_web -- env DOTNET_ROOT=/usr/share/dotnet ASPNETCORE_ENVIRONMENT=Production DOTNET_EnableDiagnostics=0 \
    Web__Port=7781 Web__DaemonPort=7780 Web__DashboardDirectory="$P/current/dashboard" ./SwitchBoard.WebGateway ) > "$LOGS/web.log" 2>&1 &
check "it serves the dashboard" eventually curl -s -f -m 2 http://127.0.0.1:7781/
web=$(pgrep -u _switchboard_web -f 'SwitchBoard.WebGateway' | head -1)
check "it runs as _switchboard_web, and nothing of it as root or as the daemon's account" test -n "$web" -a -z "$(pgrep -u root -x SwitchBoard.WebGateway)" -a -z "$(pgrep -u _switchboard -f SwitchBoard.WebGateway)"
check "the API answers through it with the caller's token" is "$(status_of -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7781/v1/engine)" 200
check "and refuses through it without one" is "$(status_of http://127.0.0.1:7781/v1/engine)" 401

section "What each account can reach, enforced by the system and not by SwitchBoard"
check   "the daemon's account can enter the socket's directory" as _switchboard test -S "$SOCKET"
refuses "but cannot create or replace anything in it" as _switchboard touch "$P/run/engine/planted"
refuses "the daemon's account cannot read the engine's configuration, which holds keys" as _switchboard cat "$P/config/engine/config.yaml"
refuses "nor the engine's own state" as _switchboard ls "$P/engine-home"
refuses "nor change the programs that are run" as _switchboard touch "$P/releases/test/daemon/planted"
refuses "the web gateway's account cannot enter the socket's directory" as _switchboard_web ls "$P/run/engine"
refuses "nor talk to the engine" as _switchboard_web curl -s -f -m 2 --unix-socket "$SOCKET" http://engine/version
refuses "nor read the database of tokens" as _switchboard_web cat "$P/data/switchboard.db"
refuses "nor list its directory" as _switchboard_web ls "$P/data"
refuses "nor read the engine's configuration" as _switchboard_web cat "$P/config/engine/config.yaml"
refuses "an unrelated account cannot enter the socket's directory" as nobody ls "$P/run/engine"
refuses "nor read the database" as nobody cat "$P/data/switchboard.db"
check   "an unrelated account can still use the API with a token" as nobody curl -s -f -m 5 -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7780/v1/engine

section "None of them will run as root"
refuses "the daemon refuses" env DOTNET_ROOT=/usr/share/dotnet App__Port=7790 Storage__DataDirectory=/tmp/as-root "$P/current/daemon/SwitchBoard.Daemon"
refuses "the web gateway refuses" env DOTNET_ROOT=/usr/share/dotnet Web__Port=7791 Web__DashboardDirectory="$P/current/dashboard" "$P/current/web/SwitchBoard.WebGateway"
refuses "the operator command refuses" env DOTNET_ROOT=/usr/share/dotnet "$P/current/cli/switchboard" --data-dir /tmp/as-root token list

section "Where everything listens"
listening=$(ss -ltnH | awk '{print $4}')
refuses "the daemon and the web gateway listen on nothing but this machine's own address" grep -E '(^|[^0-9])(0\.0\.0\.0|\*|\[::\]):(7780|7781)$' <<<"$listening"
check "and they do listen there" grep -qE '127\.0\.0\.1:7780$' <<<"$listening"

kill "$web" "$daemon" "$engine" 2>/dev/null
echo
if [ "$failures" -eq 0 ]; then echo "VERIFIED: every check passed."; else echo "NOT VERIFIED: $failures check(s) failed."; echo "--- engine"; tail -5 "$LOGS/engine.log"; echo "--- daemon"; tail -5 "$LOGS/daemon.log"; echo "--- web"; tail -5 "$LOGS/web.log"; fi
exit "$failures"
