#!/usr/bin/env bash
# M12.8 unit-level edge scenarios and explicit PASS/FAIL report.
set -euo pipefail
REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
REPORT_DIR=${M12_REPORT_DIR:-"$PWD/m12-reports/edge/unit"}
REPORT=$REPORT_DIR/unit.tsv
mkdir -p "$REPORT_DIR"
printf 'scenario\tresult\n' >"$REPORT"
cd "$REPO_DIR"
export CARGO_TERM_COLOR=never

failed=0

run_case() {
    local name=$1 expected=$2
    shift 2
    local log=$REPORT_DIR/$name.log
    local count=0
    if "$@" >"$log" 2>&1; then
        count=$(sed -n 's/^test result: ok\. \([0-9][0-9]*\) passed;.*/\1/p' "$log" |
            awk '{sum += $1} END {print sum + 0}')
    fi
    if [ "$count" -eq "$expected" ]; then
        printf '%s\tpass\n' "$name" >>"$REPORT"
        printf 'PASS %s (%s tests)\n' "$name" "$count"
    else
        printf '%s\tfail\n' "$name" >>"$REPORT"
        printf 'FAIL %s (expected %s tests, got %s)\n' "$name" "$expected" "$count" >&2
        tail -40 "$log" >&2 || true
        failed=1
    fi
}

run_slow_sse() {
    cargo test --locked --test m12_web_sse \
        m12_web_sse05_slow_session_is_closed -- --exact --nocapture &&
        cargo test --locked --test m12_web_sse \
        m12_web_sse07_heartbeat_queue_closes_slow_session -- --exact --nocapture &&
        cargo test --locked --test m12_web_sse \
        m12_web_sse08_catch_up_overflow_resyncs -- --exact --nocapture &&
        cargo test --locked --test m12_web_sse \
        m12_web_sse09_slow_session_does_not_stop_fast_session -- --exact --nocapture
}

run_case empty_store 1 \
    cargo test --locked --test m12_web_auth \
    m12_web_auth01_empty_store_and_proxy_user_are_rejected -- --exact --nocapture
run_case writer_restart_resync 1 \
    cargo test --locked --test m12_web_sse \
    m12_web_sse04_writer_restart_marks_sessions_stale_and_reconnects -- --exact --nocapture
run_case slow_sse 4 run_slow_sse
run_case wildcard_rejected 1 \
    cargo test --locked --test m12_web_auth \
    m12_web_auth05_config_rejects_wildcard_and_low_port -- --exact --nocapture
run_case control_client_timeout 3 \
    cargo test --locked --lib web::control::tests -- --nocapture

printf 'report=%s\n' "$REPORT"
exit "$failed"
