#!/usr/bin/env bash
# M12.8 edge acceptance on an installed release.
#
# This script prepares a minimal proxy configuration with one synthetic user,
# then runs the installed-system web checks.  It is meant for a disposable
# GitHub runner or an isolated VM; it rewrites /etc/angara and the web test
# configuration.
set -euo pipefail
source "$(dirname -- "$0")/../m08/common.sh"

require_root
[ "${M12_EDGE_DESTRUCTIVE:-0}" = 1 ] \
    || fail "set M12_EDGE_DESTRUCTIVE=1 to rewrite /etc/angara and web test state"
BIN=${M08_BIN:-/usr/local/bin/angara}
[ -x "$BIN" ] || fail "installed binary is missing: $BIN"

TMP=$(mktemp -d)
cleanup() {
    systemctl stop angara-web.service angara-control.service angara.service \
        >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM

umask 077
install -d -m 0750 -o root -g angara /etc/angara

PHC=$(printf '%s\n' 'M12-edge-proxy-password' |
    "$BIN" users hash --password-stdin)
{
    printf 'version = 1\n\n[[users]]\nusername = "alice"\n'
    printf 'password_hash = "%s"\ndisabled = false\n' "$PHC"
} >"$TMP/users.toml"
chown root:angara "$TMP/users.toml"
chmod 0640 "$TMP/users.toml"
install -m 0640 -o root -g angara "$TMP/users.toml" /etc/angara/users.toml

{
    cat "$REPO_DIR/examples/m03-http-local.toml"
    cat <<'EOF'

[auth]
users_file = "/etc/angara/users.toml"
max_verifying = 16
verify_timeout_ms = 2000
EOF
} >"$TMP/angara.toml"
chown root:angara "$TMP/angara.toml"
chmod 0640 "$TMP/angara.toml"
install -m 0640 -o root -g angara "$TMP/angara.toml" /etc/angara/angara.toml

REPORT_DIR=${M12_REPORT_DIR:-"$PWD/m12-reports/edge"}
mkdir -p "$REPORT_DIR"

M12_REPORT_DIR="$REPORT_DIR" \
M12_EDGE_REPORT="$REPORT_DIR/installed.tsv" \
M12_EDGE_PROXY_CHECK=1 \
M12_EDGE_MODE=1 \
    bash "$REPO_DIR/tests/m12/systemd_web.sh"

log "M12.8 installed edge checks passed"
