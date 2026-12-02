#!/usr/bin/env bash
# M12.7 B11: bounded web sessions/SSE/API and web-process resource evidence.
#
# The stand must already have an installed and configured angara-web.service.
# The script never changes proxy/web configuration.  Accounts are supplied as
# whitespace-separated USER:PASSWORD pairs in M12_WEB_ACCOUNTS; use several
# accounts when more than max_sessions_per_account sessions are needed.
set -euo pipefail
source "$(dirname -- "$0")/m08/common.sh"

require_root
REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPORT_DIR=${M12_REPORT_DIR:-"$PWD/m12-reports"}
mkdir -p "$REPORT_DIR"

BASE_URL=${M12_WEB_URL:-https://127.0.0.1:7029}
CA=${M12_WEB_CA:-/etc/angara-web/tls/ca.pem}
UNIT=${M12_WEB_UNIT:-angara-web.service}
DURATION=${M12_LOAD_SECONDS:-30}
SESSIONS=${M12_LOAD_SESSIONS:-16}
API_CLIENTS=${M12_LOAD_API_CLIENTS:-4}
ACCOUNTS=${M12_WEB_ACCOUNTS:-}

[ -r "$CA" ] || fail "web CA is not readable: $CA"
systemctl is-active --quiet angara-control.service \
    || fail "angara-control.service is not active; start the writer before B11"
[ -S /run/angara/control.sock ] \
    || fail "writer public socket is missing: /run/angara/control.sock"
[ "$SESSIONS" -gt 0 ] || fail "M12_LOAD_SESSIONS must be positive"
[ "$API_CLIENTS" -gt 0 ] || fail "M12_LOAD_API_CLIENTS must be positive"

args=(load --base-url "$BASE_URL" --ca "$CA" --unit "$UNIT"
    --sessions "$SESSIONS" --api-clients "$API_CLIENTS" --duration "$DURATION"
    --report "$REPORT_DIR/web-load.json")
if [ -n "$ACCOUNTS" ]; then
    for account in $ACCOUNTS; do
        args+=(--account "$account")
    done
elif [ -n "${M12_WEB_PASSWORD:-}" ]; then
    args+=(--password "$M12_WEB_PASSWORD")
else
    fail "set M12_WEB_ACCOUNTS=USER:PASSWORD... or M12_WEB_PASSWORD"
fi

python3 "$REPO_DIR/tests/m12/web_acceptance.py" "${args[@]}"

if [ -n "${M12_PROXY_BASELINE_REPORTS:-}" ] \
    && [ -n "${M12_PROXY_LOADED_REPORTS:-}" ]; then
    compare=(compare --report "$REPORT_DIR/proxy-compare.json")
    for report in $M12_PROXY_BASELINE_REPORTS; do
        compare+=(--baseline-report "$report")
    done
    for report in $M12_PROXY_LOADED_REPORTS; do
        compare+=(--loaded-report "$report")
    done
    python3 "$REPO_DIR/tests/m12/web_acceptance.py" "${compare[@]}"
    log "proxy comparison passed: $REPORT_DIR/proxy-compare.json"
fi
log "web load checks passed: $REPORT_DIR/web-load.json"
