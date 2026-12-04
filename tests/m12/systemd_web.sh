#!/usr/bin/env bash
# M12.2 live-systemd checks: disabled service, bind/TLS, isolation, CLI accounts
# and failure isolation from the proxy.
set -euo pipefail
source "$(dirname -- "$0")/../m08/common.sh"

require_root
BIN=${M08_BIN:-/usr/local/bin/angara}
[ -x "$BIN" ] || fail "installed binary is missing: $BIN"
UNIT=angara-web.service
WEB_USER=angara-web
WEB_DIR=/etc/angara-web
TLS_DIR=$WEB_DIR/tls
CONFIG=$WEB_DIR/web.toml
ACCOUNTS=$WEB_DIR/accounts.toml
PRIVATE=/run/angara/control-read.sock
PASSWORD='M12-synthetic-password-71'
NEW_PASSWORD='M12-synthetic-password-72'
START_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)
TMP=$(mktemp -d)
DUMMY=m12dummy
DUMMY_ADDR=10.203.0.1
MISSING_ADDR=10.203.0.2
HTTP_PID=
PROXY_ORIGIN_PID=
REINSTALL_DIR=
EDGE_REPORT=${M12_EDGE_REPORT:-}
EDGE_SCENARIO=installed
if [ -n "$EDGE_REPORT" ]; then
    mkdir -p "$(dirname "$EDGE_REPORT")"
    printf 'scenario\tresult\n' >"$EDGE_REPORT"
fi

edge_result() {
    [ -z "$EDGE_REPORT" ] || printf '%s\t%s\n' "$1" "$2" >>"$EDGE_REPORT"
}

cleanup() {
    [ -z "$HTTP_PID" ] || kill "$HTTP_PID" 2>/dev/null || true
    [ -z "$PROXY_ORIGIN_PID" ] || kill "$PROXY_ORIGIN_PID" 2>/dev/null || true
    systemctl stop "$UNIT" >/dev/null 2>&1 || true
    systemctl disable "$UNIT" >/dev/null 2>&1 || true
    systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
    ip link del "$DUMMY" >/dev/null 2>&1 || true
    rm -rf "$TMP"
    [ -z "$REINSTALL_DIR" ] || rm -rf "$REINSTALL_DIR"
}
trap 'rc=$?; if [ "$rc" -ne 0 ]; then edge_result "${EDGE_SCENARIO}" fail; journalctl -o cat -u "$UNIT" -n 120 --no-pager >&2 2>&1 || true; systemctl status "$UNIT" --no-pager >&2 2>&1 || true; fi; cleanup' EXIT HUP INT TERM

web_active() {
    systemctl is-active --quiet "$UNIT"
}

wait_web_active() {
    local i
    for i in $(seq 1 200); do
        web_active && return 0
        sleep 0.1
    done
    fail "$UNIT did not become active"
}

wait_web_gone() {
    local i
    for i in $(seq 1 200); do
        web_active || return 0
        sleep 0.1
    done
    fail "$UNIT did not stop"
}

expect_web_start_failure() {
    local reason=$1 i state
    systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
    systemctl start "$UNIT" >/dev/null 2>&1 || true
    for i in $(seq 1 100); do
        state=$(systemctl show -p ActiveState --value "$UNIT" 2>/dev/null || true)
        if [ "$state" = "failed" ] || [ "$state" = "inactive" ]; then
            systemctl stop "$UNIT" >/dev/null 2>&1 || true
            systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
            return 0
        fi
        sleep 0.1
    done
    fail "$UNIT started with $reason"
}

write_web_config() {
    local bind=$1 temp
    temp=$(mktemp "$WEB_DIR/.web.XXXXXX")
    cat >"$temp" <<EOF
schema_version = 1

[server]
bind = "$bind"

[tls]
cert_chain_file = "$TLS_DIR/chain.pem"
private_key_file = "$TLS_DIR/key.pem"
EOF
    chown root:"$WEB_USER" "$temp"
    chmod 0640 "$temp"
    mv -f "$temp" "$CONFIG"
    chown root:"$WEB_USER" "$CONFIG"
}

generate_tls() {
    local ip=$1
    rm -rf "$TLS_DIR"
    install -d -m 0750 -o root -g "$WEB_USER" "$TLS_DIR"
    python3 "$REPO_DIR/tests/fixtures/m12_pki.py" --dir "$TLS_DIR" \
        --ip "$ip" --dns localhost >/dev/null
    chown root:"$WEB_USER" "$TLS_DIR/chain.pem" "$TLS_DIR/key.pem"
    chmod 0640 "$TLS_DIR/chain.pem" "$TLS_DIR/key.pem"
    cp "$TLS_DIR/ca.pem" "$TMP/ca.pem"
    chmod 0644 "$TMP/ca.pem"
}

curl_web() {
    curl --silent --show-error --cacert "$TMP/ca.pem" --connect-timeout 2 \
        --max-time 5 "$@"
}

wait_web_http() {
    local i code
    for i in $(seq 1 100); do
        code=$(curl_web -o /dev/null -w '%{http_code}' https://127.0.0.1:7029/login 2>/dev/null || true)
        [ "$code" = "200" ] && return 0
        sleep 0.1
    done
    fail "web login page did not return 200 (last $code)"
}

check_staging_state() {
    [ -f "/etc/systemd/system/$UNIT" ] || fail "web unit is not installed"
    grep -q '^# Managed by Angara package' "/etc/systemd/system/$UNIT" \
        || fail "web unit is not managed"
    assert_eq "$(systemctl is-enabled "$UNIT" 2>/dev/null || true)" "disabled" \
        "web unit enabled state after install"
    if (exec 3<>/dev/tcp/127.0.0.1/7029) 2>/dev/null; then
        exec 3>&- 3<&-
        fail "port 7029 is open before enable"
    fi
    getent passwd "$WEB_USER" >/dev/null || fail "web user is missing"
    local uid shell groups
    uid=$(getent passwd "$WEB_USER" | cut -d: -f3)
    shell=$(getent passwd "$WEB_USER" | cut -d: -f7)
    [ "$uid" -ne 0 ] || fail "web user is UID 0"
    case "$shell" in
        */nologin|*/false) ;;
        *) fail "web user has an interactive shell: $shell" ;;
    esac
    groups=$(id -nG "$WEB_USER" | tr ' ' '\n' | sort | paste -sd' ' -)
    assert_eq "$groups" "angara angara-admin angara-web" "web user groups"
    assert_eq "$(stat -c '%a' "$WEB_DIR")" "750" "web config directory mode"
    assert_eq "$(stat -c '%a' "$TLS_DIR")" "750" "web TLS directory mode"
    assert_eq "$(stat -c '%U:%G' "$WEB_DIR")" "root:angara-web" "web config owner"
}

check_unit_isolation() {
    assert_eq "$(systemctl show -p User --value "$UNIT")" "angara-web" "unit user"
    assert_eq "$(systemctl show -p Group --value "$UNIT")" "angara-web" "unit group"
    assert_eq "$(systemctl show -p InaccessiblePaths --value "$UNIT")" "/etc/angara" \
        "unit inaccessible path"
    assert_eq "$(systemctl show -p NoNewPrivileges --value "$UNIT")" "yes" \
        "unit no-new-privileges"
    assert_eq "$(systemctl show -p CapabilityBoundingSet --value "$UNIT")" "" \
        "unit capability set"
}

check_web_user_isolation() {
    local pid
    pid=$(systemctl show -p MainPID --value "$UNIT")
    [ -n "$pid" ] && [ "$pid" != "0" ] || fail "web service has no MainPID"
    if nsenter -t "$pid" -m -- runuser -u "$WEB_USER" -- \
        test -r /etc/angara/angara.toml; then
        fail "running web service can read /etc/angara"
    fi
    nsenter -t "$pid" -m -- runuser -u "$WEB_USER" -- test -r "$ACCOUNTS" \
        || fail "running web service cannot read its accounts file"
    runuser -u "$WEB_USER" -- python3 - "$PRIVATE" <<'PY'
import socket
import sys
sock = socket.socket(socket.AF_UNIX)
try:
    sock.connect(sys.argv[1])
except PermissionError:
    print("eacces")
    raise SystemExit(0)
print("connected")
raise SystemExit(1)
PY
}

csrf_from_page() {
    python3 - "$1" <<'PY'
import re
import sys
body = open(sys.argv[1], "rb").read()
match = re.search(rb'name="csrf" value="([^"]+)"', body)
if not match:
    raise SystemExit(1)
print(match.group(1).decode())
PY
}

login_web() {
    local jar=$1 page=$2
    curl_web -c "$jar" -o "$page" https://127.0.0.1:7029/login
    local csrf
    csrf=$(csrf_from_page "$page")
    local code
    code=$(curl_web -b "$jar" -c "$jar" -o /dev/null -w '%{http_code}' \
        -H 'Origin: https://127.0.0.1:7029' \
        -H 'Content-Type: application/x-www-form-urlencoded' \
        --data-urlencode "csrf=$csrf" \
        --data-urlencode 'username=operator' \
        --data-urlencode "password=$PASSWORD" \
        https://127.0.0.1:7029/login)
    assert_eq "$code" "303" "web login status"
}

check_login_and_rotation() {
    local jar=$TMP/jar page=$TMP/page.html status
    login_web "$jar" "$page"
    grep -q 'href="/static/app.css?v=' "$page" \
        || fail "login page does not use a versioned static CSS URL"
    status=$(curl_web -b "$jar" -o "$TMP/session.json" -w '%{http_code}' \
        https://127.0.0.1:7029/api/session)
    assert_eq "$status" "200" "authenticated session"
    grep -q '"username":"operator"' "$TMP/session.json" \
        || fail "session JSON does not name the web login"

    status=$(curl_web -b "$jar" -o "$TMP/status.json" -w '%{http_code}' \
        https://127.0.0.1:7029/api/status)
    assert_eq "$status" "200" "web reads the real writer status"
    grep -q '"generation"' "$TMP/status.json" \
        || fail "web status has no writer generation"
    for _ in $(seq 1 100); do
        curl_web -b "$jar" -o "$TMP/overview.html" https://127.0.0.1:7029/overview
        grep -q 'Writer</dt><dd>подключён' "$TMP/overview.html" && break
        sleep 0.1
    done
    grep -q 'Writer</dt><dd>подключён' "$TMP/overview.html" \
        || fail "web overview is not connected to the real writer subscription"
    grep -q 'src="/static/app.js?v=' "$TMP/overview.html" \
        || fail "overview page does not use a versioned static JS URL"
    status=$(curl_web -b "$jar" -o "$TMP/snapshot.json" -w '%{http_code}' \
        https://127.0.0.1:7029/api/snapshot)
    assert_eq "$status" "200" "web reads the real snapshot"
    grep -q '"event_cursor"' "$TMP/snapshot.json" \
        || fail "web snapshot has no event cursor"
    status=$(curl_web -b "$jar" -o "$TMP/connections.json" -w '%{http_code}' \
        'https://127.0.0.1:7029/api/connections?limit=100')
    assert_eq "$status" "200" "web connections page"
    status=$(curl_web -b "$jar" -o "$TMP/events.html" -w '%{http_code}' \
        https://127.0.0.1:7029/events)
    assert_eq "$status" "200" "web events page"
    grep -q 'id="events"' "$TMP/events.html" || fail "web events page has no feed"

    printf '%s\n' "$NEW_PASSWORD" | "$BIN" web user passwd \
        --username operator --password-stdin >/dev/null
    for _ in $(seq 1 100); do
        status=$(curl_web -b "$jar" -o /dev/null -w '%{http_code}' \
            https://127.0.0.1:7029/api/session 2>/dev/null || true)
        [ "$status" = "401" ] && break
        sleep 0.1
    done
    assert_eq "$status" "401" "old session after password change"
    PASSWORD=$NEW_PASSWORD
    login_web "$TMP/jar2" "$TMP/page2.html"
    status=$(curl_web -b "$TMP/jar2" -o /dev/null -w '%{http_code}' \
        https://127.0.0.1:7029/api/session)
    assert_eq "$status" "200" "new session after password change"
}

# --- install state ---------------------------------------------------------
check_staging_state
[ -d "$WEB_DIR" ] || install -d -m 0750 -o root -g "$WEB_USER" "$WEB_DIR"
[ -d "$TLS_DIR" ] || install -d -m 0750 -o root -g "$WEB_USER" "$TLS_DIR"

# The activation path used by angaractl creates the web user and directories.
RELEASE_INSTALL=$(readlink -f /opt/angara/current)/install.sh
[ -x "$RELEASE_INSTALL" ] || fail "installed release has no executable install.sh"
"$RELEASE_INSTALL" --ensure-web-runtime | grep -qx 'web_runtime=ready' \
    || fail "install.sh --ensure-web-runtime did not report readiness"
getent passwd "$WEB_USER" >/dev/null || fail "ensure-web-runtime did not create the web user"

# The proxy and writer are independent of the disabled web unit.
systemctl reset-failed angara.service angara-control.service >/dev/null 2>&1 || true
systemctl start angara.service angara-control.service
for _ in $(seq 1 200); do
    systemctl is-active --quiet angara.service \
        && systemctl is-active --quiet angara-control.service \
        && [ -S /run/angara/control.sock ] && [ -S "$PRIVATE" ] && break
    sleep 0.1
done
systemctl is-active --quiet angara.service || fail "proxy did not start"
systemctl is-active --quiet angara-control.service || fail "writer did not start"
[ -S "$PRIVATE" ] || fail "control-read.sock is missing"

generate_tls 127.0.0.1
write_web_config "127.0.0.1:7029"
rm -f "$ACCOUNTS"

# An empty store must fail closed: the page says the login is not configured
# and credentials are rejected.  Then the CLI creates the first admin.
EDGE_SCENARIO=empty_store
systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
systemctl start "$UNIT"
wait_web_active
wait_web_http
curl_web -c "$TMP/empty.jar" -o "$TMP/empty.html" \
    https://127.0.0.1:7029/login
grep -q 'Вход не настроен' "$TMP/empty.html" \
    || fail "empty web store does not report an unconfigured login"
EMPTY_CSRF=$(csrf_from_page "$TMP/empty.html")
EMPTY_CODE=$(curl_web -b "$TMP/empty.jar" -c "$TMP/empty.jar" \
    -o /dev/null -w '%{http_code}' \
    -H 'Origin: https://127.0.0.1:7029' \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode "csrf=$EMPTY_CSRF" \
    --data-urlencode 'username=operator' \
    --data-urlencode "password=$PASSWORD" \
    https://127.0.0.1:7029/login)
assert_eq "$EMPTY_CODE" "401" "empty web store login"
systemctl stop "$UNIT"
wait_web_gone

printf '%s\n' "$PASSWORD" | "$BIN" web user add --username operator --role admin \
    --password-stdin >/dev/null
assert_eq "$(stat -c '%a' "$ACCOUNTS")" "640" "web accounts mode"
assert_eq "$(stat -c '%U:%G' "$ACCOUNTS")" "root:angara-web" "web accounts owner"
"$BIN" web user list | grep -qx 'operator admin' || fail "web user list is wrong"
if "$BIN" web user list 2>/dev/null | grep -q 'argon2id'; then
    fail "web user list exposed a PHC"
fi

systemctl enable "$UNIT" >/dev/null
systemctl start "$UNIT"
wait_web_active
wait_web_http
ANGARACTL=${ANGARACTL:-/usr/local/sbin/angaractl}
if [ -x "$ANGARACTL" ]; then
    "$ANGARACTL" status >"$TMP/status.txt"
    grep -q '^web_service=angara-web.service$' "$TMP/status.txt" \
        || fail "angaractl status has no web service"
    grep -q '^web_active_state=active$' "$TMP/status.txt" \
        || fail "angaractl status has the wrong web active state"
    grep -q '^web_unit_state=enabled$' "$TMP/status.txt" \
        || fail "angaractl status has the wrong web unit state"
    grep -q '^web_logs=journalctl -u angara-web.service$' "$TMP/status.txt" \
        || fail "angaractl status has no web log hint"
fi
check_unit_isolation
check_web_user_isolation

# Only TLS is accepted on the port.
if curl --silent --show-error --connect-timeout 2 --max-time 3 \
    -o /dev/null http://127.0.0.1:7029/login 2>/dev/null; then
    fail "plain HTTP received a response"
fi
local_listeners=$(ss -ltnp 2>/dev/null | grep ':7029 ' || true)
printf '%s\n' "$local_listeners" | grep -q '127.0.0.1:7029' \
    || fail "web is not listening on 127.0.0.1:7029"
! printf '%s\n' "$local_listeners" | grep -q '0.0.0.0:7029' \
    || fail "web bound a wildcard address"

check_login_and_rotation
edge_result empty_store pass

# A stopped writer is a safe unavailable state, and the proxy stays up.
EDGE_SCENARIO=writer_stop_start
login_web "$TMP/writer.jar" "$TMP/writer.html"
systemctl stop angara-control.service
for _ in $(seq 1 100); do
    systemctl is-active --quiet angara-control.service || break
    sleep 0.1
done
! systemctl is-active --quiet angara-control.service \
    || fail "writer did not stop for the edge test"
WRITER_CODE=$(curl_web -b "$TMP/writer.jar" -o "$TMP/writer.json" \
    -w '%{http_code}' https://127.0.0.1:7029/api/users)
assert_eq "$WRITER_CODE" "503" "users API with stopped writer"
grep -q '"code":"unavailable"' "$TMP/writer.json" \
    || fail "stopped writer did not return unavailable"
curl_web -b "$TMP/writer.jar" -o "$TMP/writer.html" \
    https://127.0.0.1:7029/overview
grep -Eq 'Данные устарели|Writer недоступен' "$TMP/writer.html" \
    || fail "overview does not mark a stopped writer as stale"
systemctl is-active --quiet angara.service \
    || fail "proxy stopped together with the writer"
if [ "${M12_EDGE_PROXY_CHECK:-0}" = 1 ]; then
    python3 -m http.server 18080 --bind 127.0.0.1 \
        >"$TMP/proxy-origin.log" 2>&1 &
    PROXY_ORIGIN_PID=$!
    wait_port 127.0.0.1 18080
    PROXY_CODE=$(curl --noproxy '' --proxy http://127.0.0.1:3128 \
        --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
        http://127.0.0.1:18080/ 2>/dev/null || true)
    kill "$PROXY_ORIGIN_PID" 2>/dev/null || true
    wait "$PROXY_ORIGIN_PID" 2>/dev/null || true
    PROXY_ORIGIN_PID=
    assert_eq "$PROXY_CODE" "200" "proxy request with stopped writer"
    edge_result proxy_alive pass
fi
systemctl start angara-control.service
for _ in $(seq 1 100); do
    systemctl is-active --quiet angara-control.service && break
    sleep 0.1
done
systemctl is-active --quiet angara-control.service \
    || fail "writer did not restart"
for _ in $(seq 1 100); do
    CODE=$(curl_web -b "$TMP/writer.jar" -o /dev/null -w '%{http_code}' \
        https://127.0.0.1:7029/api/users 2>/dev/null || true)
    [ "$CODE" = "200" ] && break
    sleep 0.1
done
assert_eq "$CODE" "200" "users API after writer restart"
edge_result writer_stop_start pass

EDGE_SCENARIO=installed
# B07: a TUI/writer change followed by a stale panel write is a conflict,
# and the applied-to-SSE delivery is bounded.  B11: a short installed-system
# smoke of sessions, SSE, API latency and web RSS/FD; the full load profile is
# run by tests/m12_web_load.sh on the acceptance stand.
if [ "${M12_EDGE_MODE:-0}" != 1 ]; then
for load_user in load-a load-b; do
    if ! printf '%s\n' "$NEW_PASSWORD" |
        "$BIN" web user add --username "$load_user" --role observer \
        --password-stdin >/dev/null 2>&1; then
        printf '%s\n' "$NEW_PASSWORD" |
            "$BIN" web user passwd --username "$load_user" \
            --password-stdin >/dev/null
    fi
done
python3 "$REPO_DIR/tests/m12/web_acceptance.py" load \
    --base-url "https://127.0.0.1:7029" --ca "$TMP/ca.pem" \
    --account "operator:$NEW_PASSWORD" \
    --account "load-a:$NEW_PASSWORD" --account "load-b:$NEW_PASSWORD" \
    --sessions 6 --api-clients 2 --duration "${M12_LOAD_SECONDS:-5}" \
    --report "$TMP/web-load.json" \
    || fail "B11 installed web load smoke failed"
CONFLICT_TARGET=$(python3 "$REPO_DIR/tests/m12/web_acceptance.py" first-user \
    --base-url "https://127.0.0.1:7029" --ca "$TMP/ca.pem" \
    --username operator --password "$NEW_PASSWORD") \
    || fail "B07 no active proxy user is available"
[ -n "$CONFLICT_TARGET" ] || fail "B07 selected an empty proxy user"
python3 "$REPO_DIR/tests/m12/web_acceptance.py" conflict \
    --base-url "https://127.0.0.1:7029" --ca "$TMP/ca.pem" \
    --username operator --password "$NEW_PASSWORD" \
    --control-socket /run/angara/control.sock --target "$CONFLICT_TARGET" \
    --samples 20 --report "$TMP/conflict.json" \
    || fail "B07 web/TUI conflict and sync check failed"
if [ -n "${M12_REPORT_DIR:-}" ]; then
    mkdir -p "$M12_REPORT_DIR"
    cp "$TMP/web-load.json" "$TMP/conflict.json" "$M12_REPORT_DIR/"
fi
fi

# No synthetic secret or PHC in the journal.
if journalctl -u "$UNIT" --since "$START_TIME" -o cat --no-pager 2>/dev/null \
    | grep -Eq 'argon2id|M12-synthetic-password-7[12]'; then
    fail "web journal contains a password or PHC"
fi

# --- non-loopback bind -----------------------------------------------------
EDGE_SCENARIO=nonloopback
systemctl stop "$UNIT"
wait_web_gone
ip link add "$DUMMY" type veth peer name "${DUMMY}peer"
ip addr add "$DUMMY_ADDR/32" dev "$DUMMY"
ip link set "$DUMMY" up
ip link set "${DUMMY}peer" up
generate_tls "$DUMMY_ADDR"
write_web_config "$DUMMY_ADDR:7029"
systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
systemctl start "$UNIT"
wait_web_active
for _ in $(seq 1 100); do
    ss -ltnp 2>/dev/null | grep -q "$DUMMY_ADDR:7029" && break
    sleep 0.1
done
ss -ltnp 2>/dev/null | grep -q "$DUMMY_ADDR:7029" \
    || fail "web did not bind the configured non-loopback address"
! ss -ltnp 2>/dev/null | grep -q '127.0.0.1:7029' \
    || fail "web also bound loopback on a non-loopback config"
code=$(curl_web -o /dev/null -w '%{http_code}' "https://$DUMMY_ADDR:7029/login")
assert_eq "$code" "200" "non-loopback TLS page"
ip link del "$DUMMY"
edge_result nonloopback pass
EDGE_SCENARIO=installed

# --- missing address and port conflict fail closed -------------------------
systemctl stop "$UNIT"
wait_web_gone
generate_tls "$MISSING_ADDR"
write_web_config "$MISSING_ADDR:7029"
expect_web_start_failure "an unassigned bind address"
systemctl is-active --quiet angara.service || fail "proxy stopped after web bind failure"

python3 -m http.server 7029 --bind 127.0.0.1 >"$TMP/http.log" 2>&1 &
HTTP_PID=$!
wait_port 127.0.0.1 7029
generate_tls 127.0.0.1
write_web_config "127.0.0.1:7029"
expect_web_start_failure "an occupied port"
kill "$HTTP_PID" 2>/dev/null || true
HTTP_PID=
systemctl is-active --quiet angara.service || fail "proxy stopped after web port conflict"

# Restore a working loopback panel.
systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
systemctl start "$UNIT"
wait_web_active
wait_web_http

# Reinstall must not enable or start a stopped/disabled unit.
systemctl disable "$UNIT" >/dev/null 2>&1 || true
systemctl stop "$UNIT"
wait_web_gone
if [ -n "${M12_ARCHIVE:-}" ]; then
    REINSTALL_DIR=$(mktemp -d)
    tar -xzf "$M12_ARCHIVE" -C "$REINSTALL_DIR" --no-same-owner --same-permissions
    REINSTALL_TOP=$(find "$REINSTALL_DIR" -mindepth 1 -maxdepth 1 -type d -printf '%p\n')
    "$REINSTALL_TOP/install.sh" --archive "$M12_ARCHIVE" \
        --sha256 "${M12_ARCHIVE_SHA:?}" >/dev/null
    assert_eq "$(systemctl is-enabled "$UNIT" 2>/dev/null || true)" "disabled" \
        "repeat install enabled state"
    if systemctl is-active --quiet "$UNIT"; then
        fail "repeat install started the web unit"
    fi

    # Enabled state and web data survive a full repeat install.  The angaractl
    # upgrade/rollback path is covered by tests/m08/upgrade.sh.
    systemctl enable "$UNIT" >/dev/null
    systemctl start "$UNIT"
    wait_web_active
    wait_web_http
    CONFIG_SHA=$(sha256sum "$CONFIG" | awk '{print $1}')
    ACCOUNTS_SHA=$(sha256sum "$ACCOUNTS" | awk '{print $1}')
    CHAIN_SHA=$(sha256sum "$TLS_DIR/chain.pem" | awk '{print $1}')
    KEY_SHA=$(sha256sum "$TLS_DIR/key.pem" | awk '{print $1}')
    "$REINSTALL_TOP/install.sh" --archive "$M12_ARCHIVE" \
        --sha256 "${M12_ARCHIVE_SHA:?}" >/dev/null
    assert_eq "$(systemctl is-enabled "$UNIT" 2>/dev/null || true)" "enabled" \
        "repeat install preserved enabled state"
    web_active || fail "repeat install stopped the enabled web unit"
    assert_eq "$(sha256sum "$CONFIG" | awk '{print $1}')" "$CONFIG_SHA" \
        "web config preserved by repeat install"
    assert_eq "$(sha256sum "$ACCOUNTS" | awk '{print $1}')" "$ACCOUNTS_SHA" \
        "web accounts preserved by repeat install"
    assert_eq "$(sha256sum "$TLS_DIR/chain.pem" | awk '{print $1}')" "$CHAIN_SHA" \
        "web TLS chain preserved by repeat install"
    assert_eq "$(sha256sum "$TLS_DIR/key.pem" | awk '{print $1}')" "$KEY_SHA" \
        "web TLS key preserved by repeat install"
fi

edge_result installed pass
log "M12 systemd checks passed"
