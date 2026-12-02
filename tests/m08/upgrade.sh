#!/usr/bin/env bash
# A -> B -> A with distinguishable A metadata, real allowed traffic, preflight
# failures, post-switch failure/recovery and foreign-listener readiness.
set -euo pipefail
source "$(dirname -- "$0")/common.sh"

require_root
ARCHIVE_A=${M08_ARCHIVE_A:-}
SHA_A=${M08_SHA256_A:-}
ARCHIVE_B=${M08_ARCHIVE_B:-}
SHA_B=${M08_SHA256_B:-}
[ -n "$ARCHIVE_A" ] || fail "M08_ARCHIVE_A is not set"
[ -n "$ARCHIVE_B" ] || fail "M08_ARCHIVE_B is not set"
[ -f "$ARCHIVE_A" ] || fail "A archive missing: $ARCHIVE_A"
[ -f "$ARCHIVE_B" ] || fail "B archive missing: $ARCHIVE_B"
[ -n "$SHA_A" ] || SHA_A=$(sha256sum "$ARCHIVE_A" | awk '{print $1}')
[ -n "$SHA_B" ] || SHA_B=$(sha256sum "$ARCHIVE_B" | awk '{print $1}')
printf '%s  %s\n' "$SHA_A" "$ARCHIVE_A" | sha256sum -c - >/dev/null
printf '%s  %s\n' "$SHA_B" "$ARCHIVE_B" | sha256sum -c - >/dev/null

ANGARACTL=/usr/local/sbin/angaractl
TMP=$(mktemp -d)
PIDS=
FOREIGN_PID=
cleanup() {
    [ -z "$FOREIGN_PID" ] || kill "$FOREIGN_PID" 2>/dev/null || true
    for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
    systemctl stop angara.service 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM
umask 077

mkdir -p "$TMP/b"
tar -xzf "$ARCHIVE_B" -C "$TMP/b" --no-same-owner --same-permissions
B_TOP=$(find "$TMP/b" -mindepth 1 -maxdepth 1 -type d -printf '%p\n')
[ -n "$B_TOP" ] || fail "B archive has no top-level directory"
python3 "$B_TOP/verify_manifest.py" --root "$B_TOP" >"$TMP/b-manifest.txt"

mkdir -p "$TMP/a"
tar -xzf "$ARCHIVE_A" -C "$TMP/a" --no-same-owner --same-permissions
A_ORIGINAL_TOP=$(find "$TMP/a" -mindepth 1 -maxdepth 1 -type d -printf '%p\n')
[ -n "$A_ORIGINAL_TOP" ] || fail "A archive has no top-level directory"
python3 "$A_ORIGINAL_TOP/verify_manifest.py" --root "$A_ORIGINAL_TOP" \
    >"$TMP/a-manifest.txt"
A_SOURCE=$(sed -n 's/^source_sha=//p' "$TMP/a-manifest.txt")
A_CANDIDATE=$(sed -n 's/^candidate_id=//p' "$TMP/a-manifest.txt")
B_SOURCE=$(sed -n 's/^source_sha=//p' "$TMP/b-manifest.txt")
B_CANDIDATE=$(sed -n 's/^candidate_id=//p' "$TMP/b-manifest.txt")
[ "$A_SOURCE" != "$B_SOURCE" ] || fail "A and B source SHAs are identical"

# Build a test A with distinguishable unit/helper metadata and no web unit;
# the source and binary stay the accepted M07 release.  Removing the unit
# reproduces a genuine pre-M12 rollback target even though the current
# build-release helper always includes it.
mkdir -p "$TMP/a-variant"
A_VARIANT_TOP="$TMP/a-variant/$(basename "$A_ORIGINAL_TOP")"
# Preserve modes: this test must differ from the accepted A only in the two
# deliberately modified metadata files and the deliberately absent web unit,
# not because umask rewrote the tree.
cp -a "$A_ORIGINAL_TOP" "$A_VARIANT_TOP"
printf '\n# A variant marker\n' >>"$A_VARIANT_TOP/systemd/angara.service"
printf '# A variant marker\n' >>"$A_VARIANT_TOP/angaractl"
rm -f "$A_VARIANT_TOP/systemd/angara-web.service"
python3 - "$A_VARIANT_TOP/manifest.json" "$A_VARIANT_TOP" <<'PY'
import hashlib, json, os, stat, sys
manifest_path, root = sys.argv[1], sys.argv[2]
with open(manifest_path, "r", encoding="utf-8") as handle:
    data = json.load(handle)
data["files"] = [
    entry for entry in data["files"]
    if entry["path"] != "systemd/angara-web.service"
]
for entry in data["files"]:
    relative = entry["path"]
    if relative not in ("systemd/angara.service", "angaractl"):
        continue
    path = os.path.join(root, relative)
    entry["size"] = os.path.getsize(path)
    entry["mode"] = f"{stat.S_IMODE(os.stat(path).st_mode):04o}"
    entry["sha256"] = hashlib.sha256(open(path, "rb").read()).hexdigest()
with open(manifest_path, "w", encoding="utf-8") as handle:
    json.dump(data, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
python3 - "$A_ORIGINAL_TOP/manifest.json" "$A_VARIANT_TOP/manifest.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    original = json.load(handle)
with open(sys.argv[2], "r", encoding="utf-8") as handle:
    variant = json.load(handle)

changed = {"systemd/angara.service", "angaractl"}
left = {entry["path"]: entry for entry in original["files"]}
right = {entry["path"]: entry for entry in variant["files"]}
if set(left) - {"systemd/angara-web.service"} != set(right):
    raise SystemExit("A variant file set differs from original A")
for path in sorted(right):
    if path in changed:
        if left[path]["mode"] != right[path]["mode"]:
            raise SystemExit(f"A variant mode changed for {path}")
        continue
    if left[path] != right[path]:
        raise SystemExit(f"A variant changed an unintended file: {path}")
PY
A_VARIANT="$TMP/angara-a-variant.tar.gz"
tar -czf "$A_VARIANT" -C "$TMP/a-variant" "$(basename "$A_VARIANT_TOP")"
SHA_A=$(sha256sum "$A_VARIANT" | awk '{print $1}')
python3 "$A_VARIANT_TOP/verify_manifest.py" --root "$A_VARIANT_TOP" --quiet

# Origins and a real TLS/Basic/ACL configuration.
python3 "$M08_DIR/pki.py" --dir "$TMP/pki"
"$M08_DIR/make_users.sh" "$B_TOP/bin/angara" "$TMP/users.toml" \
    'M08-UPGRADE-SYNTHETIC'
python3 "$M08_DIR/origin.py" --host 127.0.0.1 --port 18080 \
    --log "$TMP/origin.log" --accept-log "$TMP/accept.log" \
    >"$TMP/http.out" 2>"$TMP/http.err" &
PIDS="$PIDS $!"
python3 "$M08_DIR/origin.py" --host 127.0.0.1 --port 18443 \
    --cert "$TMP/pki/site_chain.pem" --key "$TMP/pki/site_key.pem" \
    --log "$TMP/site.log" >"$TMP/site.out" 2>"$TMP/site.err" &
PIDS="$PIDS $!"
wait_port 127.0.0.1 18080
wait_port 127.0.0.1 18443

python3 "$M08_DIR/make_config.py" --output "$TMP/angara.toml" --mode functional \
    --http-port 3128 --https-port 3129 --https2-port 0 --site-port 18443 \
    --extra-port 0 --users-file /etc/angara/users.toml \
    --tls-cert /etc/angara/tls/proxy-chain.pem \
    --tls-key /etc/angara/tls/proxy-key.pem \
    --workers 2 --https-users alice --shutdown-ms 5000 --reload-ms 5000 \
    --idle-ms 60000 --metrics-interval 1000
cat >"$TMP/https.conf" <<EOF
silent
show-error
noproxy = ""
proxy = "https://127.0.0.1:3129"
proxy-cacert = "$TMP/pki/proxy_ca.pem"
proxy-user = "alice:M08-UPGRADE-SYNTHETIC"
cacert = "$TMP/pki/site_ca.pem"
EOF

log "upgrade stage: install A"
"$B_TOP/install.sh" --archive "$A_VARIANT" --sha256 "$SHA_A" \
    --expected-source-sha "$A_SOURCE" >"$TMP/install-a.txt"
install -d -m 0750 -o root -g angara /etc/angara/tls
install -m 0640 -o root -g angara "$TMP/users.toml" /etc/angara/users.toml
install -m 0640 -o root -g angara "$TMP/pki/proxy_chain.pem" \
    /etc/angara/tls/proxy-chain.pem
install -m 0640 -o root -g angara "$TMP/pki/proxy_key.pem" \
    /etc/angara/tls/proxy-key.pem
install -m 0640 -o root -g angara "$TMP/angara.toml" /etc/angara/angara.toml
runuser -u angara -- /opt/angara/current/bin/angara check \
    --config /etc/angara/angara.toml >/dev/null
systemctl reset-failed angara.service >/dev/null 2>&1 || true
systemctl start angara.service
wait_service_active
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
A_PID=$(systemctl show -p MainPID --value angara.service)
A_EXE=$(readlink -f "/proc/$A_PID/exe")
case "$A_EXE" in *"/releases/$A_CANDIDATE/"*) ;; *) fail "A exe is not in A release: $A_EXE" ;; esac
grep -q 'A variant marker' /etc/systemd/system/angara.service \
    || fail "A unit variant is not active"
grep -q 'A variant marker' /usr/local/sbin/angaractl \
    || fail "A helper variant is not active"
A_CONFIG_HASH=$(find /etc/angara -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
ACCEPT_BEFORE=$(line_count "$TMP/accept.log")
printf 'A candidate=%s source=%s exe=%s\n' "$A_CANDIDATE" "$A_SOURCE" "$A_EXE"

# Preflight failure must not touch A, its unit/helper or allowed traffic.
log "upgrade stage: preflight failure"
cp /etc/angara/angara.toml "$TMP/angara.saved"
chmod 0600 /etc/angara/users.toml
chown root:root /etc/angara/users.toml
set +e
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/preflight.out" 2>"$TMP/preflight.err"
PREFLIGHT_CODE=$?
set -e
[ "$PREFLIGHT_CODE" -ne 0 ] || fail "unreadable users file did not fail preflight"
assert_eq "$(systemctl show -p MainPID --value angara.service)" "$A_PID" "preflight PID"
grep -q 'A variant marker' /etc/systemd/system/angara.service \
    || fail "preflight changed A unit"
grep -q 'A variant marker' /usr/local/sbin/angaractl \
    || fail "preflight changed A helper"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
chown root:angara /etc/angara/users.toml
chmod 0640 /etc/angara/users.toml

# Corrupt archive / wrong hash fail before A stops.
cp "$ARCHIVE_B" "$TMP/corrupt.tar.gz"
printf 'x' >>"$TMP/corrupt.tar.gz"
set +e
"$ANGARACTL" upgrade --archive "$TMP/corrupt.tar.gz" \
    --sha256 "$(sha256sum "$TMP/corrupt.tar.gz" | awk '{print $1}')" --confirm \
    >"$TMP/corrupt.out" 2>"$TMP/corrupt.err"
CORRUPT_CODE=$?
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" \
    --sha256 "0000000000000000000000000000000000000000000000000000000000000000" --confirm \
    >"$TMP/wrong-sha.out" 2>"$TMP/wrong-sha.err"
WRONG_SHA_CODE=$?
set -e
[ "$CORRUPT_CODE" -ne 0 ] || fail "corrupt archive was accepted"
[ "$WRONG_SHA_CODE" -ne 0 ] || fail "wrong archive SHA was accepted"
assert_eq "$(systemctl show -p MainPID --value angara.service)" "$A_PID" "rejected archive PID"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

# A -> B: distinguishable metadata, allowed traffic and preserved config.
log "upgrade stage: A -> B"
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/upgrade.out" 2>"$TMP/upgrade.err"
cat "$TMP/upgrade.out"
wait_service_active
B_PID=$(systemctl show -p MainPID --value angara.service)
[ "$B_PID" != "$A_PID" ] || fail "upgrade did not replace the process"
B_EXE=$(readlink -f "/proc/$B_PID/exe")
case "$B_EXE" in *"/releases/$B_CANDIDATE/"*) ;; *) fail "B exe is not in B release: $B_EXE" ;; esac
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$B_CANDIDATE" "B current"
assert_eq "$(readlink /opt/angara/previous)" "/opt/angara/releases/$A_CANDIDATE" "B previous"
if grep -q 'A variant marker' /etc/systemd/system/angara.service; then
    fail "B unit still contains A variant"
fi
if grep -q 'A variant marker' /usr/local/sbin/angaractl; then
    fail "B helper still contains A variant"
fi
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
ACCEPT_AFTER=$(line_count "$TMP/accept.log")
[ "$ACCEPT_AFTER" -gt "$ACCEPT_BEFORE" ] || fail "allowed A->B traffic did not reach origin"
B_CONFIG_HASH=$(find /etc/angara -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
assert_eq "$B_CONFIG_HASH" "$A_CONFIG_HASH" "config hashes after A->B"
printf 'B candidate=%s source=%s exe=%s\n' "$B_CANDIDATE" "$B_SOURCE" "$B_EXE"

# B -> A rollback restores the distinguishable A metadata.
log "upgrade stage: B -> A"
"$ANGARACTL" rollback --confirm >"$TMP/rollback.out" 2>"$TMP/rollback.err"
cat "$TMP/rollback.out"
wait_service_active
A2_PID=$(systemctl show -p MainPID --value angara.service)
A2_EXE=$(readlink -f "/proc/$A2_PID/exe")
case "$A2_EXE" in *"/releases/$A_CANDIDATE/"*) ;; *) fail "rollback exe is not A: $A2_EXE" ;; esac
grep -q 'A variant marker' /etc/systemd/system/angara.service \
    || fail "rollback did not restore A unit"
grep -q 'A variant marker' /usr/local/sbin/angaractl \
    || fail "rollback did not restore A helper"
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" "A current after rollback"
assert_eq "$(readlink /opt/angara/previous)" "/opt/angara/releases/$B_CANDIDATE" "B previous after rollback"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
A2_CONFIG_HASH=$(find /etc/angara -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
assert_eq "$A2_CONFIG_HASH" "$A_CONFIG_HASH" "config hashes after B->A"

# Post-switch failure: B check passes, start fails, and A is recovered after
# restoring the consistent functional config.
log "upgrade stage: post-switch failure"
python3 "$M08_DIR/make_config.py" --output "$TMP/unbindable.toml" --mode unbindable \
    --http-port 3128 --https-port 0 --extra-port 0 --workers auto
install -m 0640 -o root -g angara "$TMP/unbindable.toml" /etc/angara/angara.toml
set +e
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/post-switch.out" 2>"$TMP/post-switch.err"
POST_SWITCH_CODE=$?
set -e
[ "$POST_SWITCH_CODE" -ne 0 ] || fail "unbindable post-switch start was accepted"
if grep -Fq "readiness=ok candidate=$B_CANDIDATE" "$TMP/post-switch.out"; then
    fail "post-switch failure reported readiness for B"
fi
if grep -q 'rollback_command=angaractl rollback' "$TMP/post-switch.err"; then
    fail "post-switch failure suggested the wrong rollback direction"
fi
cp "$TMP/angara.saved" /etc/angara/angara.toml
chown root:angara /etc/angara/angara.toml
chmod 0640 /etc/angara/angara.toml
systemctl reset-failed angara.service >/dev/null 2>&1 || true
log "upgrade stage: recover"
"$ANGARACTL" recover >"$TMP/recover.out" 2>"$TMP/recover.err"
cat "$TMP/recover.out"
wait_service_active
grep -q 'A variant marker' /etc/systemd/system/angara.service \
    || fail "recover did not restore A unit"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" "recovered current"

# A foreign server on a second address with the same port must not satisfy the
# readiness check for the probe endpoint.
log "upgrade stage: foreign address readiness"
cat >"$TMP/foreign-address.py" <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(407)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *args):
        pass
HTTPServer(("127.0.0.2", 3128), Handler).serve_forever()
PY
python3 "$TMP/foreign-address.py" >"$TMP/foreign-address.out" 2>"$TMP/foreign-address.err" &
FOREIGN_PID=$!
wait_port 127.0.0.2 3128
set +e
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    --probe-proxy http://127.0.0.2:3128 \
    >"$TMP/foreign-address-upgrade.out" 2>"$TMP/foreign-address-upgrade.err"
FOREIGN_ADDRESS_CODE=$?
set -e
[ "$FOREIGN_ADDRESS_CODE" -ne 0 ] || fail "foreign address passed readiness"
if grep -Fq "readiness=ok candidate=$B_CANDIDATE" "$TMP/foreign-address-upgrade.out"; then
    fail "foreign address confirmed readiness for B"
fi
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" \
    "foreign-address-restored current"
wait_service_active
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
grep -q 'A variant marker' /etc/systemd/system/angara.service \
    || fail "foreign address failure did not restore A unit"
kill "$FOREIGN_PID" 2>/dev/null || true
wait "$FOREIGN_PID" 2>/dev/null || true
FOREIGN_PID=

# A hostname with both IPv4 and IPv6 addresses must not let a foreign IPv6
# listener satisfy readiness while curl uses a different address.
log "upgrade stage: multi-address hostname readiness"
if ! getent ahosts localhost | awk '{print $1}' | grep -qx '::1'; then
    fail "localhost does not resolve to ::1 for the multi-address test"
fi
if ! getent ahosts localhost | awk '{print $1}' | grep -qx '127.0.0.1'; then
    fail "localhost does not resolve to 127.0.0.1 for the multi-address test"
fi
cat >"$TMP/foreign-v6-3128.py" <<'PY'
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
class Server6(HTTPServer):
    address_family = socket.AF_INET6
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(407)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *args):
        pass
Server6(("::1", 3128), Handler).serve_forever()
PY
python3 "$TMP/foreign-v6-3128.py" >"$TMP/foreign-v6-3128.out" 2>"$TMP/foreign-v6-3128.err" &
FOREIGN_PID=$!
for _ in $(seq 1 100); do
    python3 - <<'PY' >/dev/null 2>&1 && break
import socket
sock = socket.create_connection(("::1", 3128), timeout=1)
sock.close()
PY
    sleep 0.1
done
python3 - <<'PY' >/dev/null 2>&1 \
    || fail "IPv6 localhost foreign listener did not start"
import socket
sock = socket.create_connection(("::1", 3128), timeout=1)
sock.close()
PY
set +e
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    --probe-proxy http://localhost:3128 \
    >"$TMP/multi-address.out" 2>"$TMP/multi-address.err"
MULTI_ADDRESS_CODE=$?
set -e
[ "$MULTI_ADDRESS_CODE" -ne 0 ] || fail "multi-address foreign listener passed readiness"
if grep -Fq "readiness=ok candidate=$B_CANDIDATE" "$TMP/multi-address.out"; then
    fail "multi-address probe confirmed readiness for B"
fi
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" \
    "multi-address-failure restored A"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
kill "$FOREIGN_PID" 2>/dev/null || true
wait "$FOREIGN_PID" 2>/dev/null || true
FOREIGN_PID=

# An IPv4 wildcard listener does not serve an IPv6-only foreign listener on
# the same port.  Use a real dual-family endpoint pair and require the probe
# to match the MainPID of the selected release.
log "upgrade stage: wildcard family readiness"
cat >"$TMP/foreign-v6.py" <<'PY'
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
class Server6(HTTPServer):
    address_family = socket.AF_INET6
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(407)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *args):
        pass
Server6(("::1", 31897), Handler).serve_forever()
PY
python3 "$TMP/foreign-v6.py" >"$TMP/foreign-v6.out" 2>"$TMP/foreign-v6.err" &
FOREIGN_PID=$!
for _ in $(seq 1 100); do
    python3 - <<'PY' >/dev/null 2>&1 && break
import socket
sock = socket.create_connection(("::1", 31897), timeout=1)
sock.close()
PY
    sleep 0.1
done
python3 - <<'PY' >/dev/null 2>&1 \
    || fail "IPv6 foreign listener did not start"
import socket
sock = socket.create_connection(("::1", 31897), timeout=1)
sock.close()
PY
python3 "$M08_DIR/make_config.py" --output "$TMP/wildcard.toml" --mode functional \
    --http-bind 0.0.0.0 --http-port 31897 --https-port 0 --https2-port 0 \
    --site-port 18443 --extra-port 0 --workers 2 --shutdown-ms 5000 \
    --reload-ms 5000 --idle-ms 60000 --metrics-interval 1000
install -m 0640 -o root -g angara "$TMP/wildcard.toml" /etc/angara/angara.toml
systemctl restart angara.service
wait_service_active
set +e
"$ANGARACTL" activate --candidate "$B_CANDIDATE" --confirm \
    --probe-proxy 'http://[::1]:31897' \
    >"$TMP/wildcard.out" 2>"$TMP/wildcard.err"
WILDCARD_CODE=$?
set -e
[ "$WILDCARD_CODE" -ne 0 ] || fail "IPv6 foreign listener passed wildcard readiness"
if grep -Fq "readiness=ok candidate=$B_CANDIDATE" "$TMP/wildcard.out"; then
    fail "IPv6 foreign listener confirmed readiness for B"
fi
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" \
    "wildcard-failure restored A"
# A binds the IPv4 wildcard; the default probe uses 127.0.0.1 and must pass.
wait_http_code http://127.0.0.1:31897 http://127.0.0.1:18080/ 200
kill "$FOREIGN_PID" 2>/dev/null || true
wait "$FOREIGN_PID" 2>/dev/null || true
FOREIGN_PID=
install -m 0640 -o root -g angara "$TMP/angara.toml" /etc/angara/angara.toml
systemctl restart angara.service
wait_service_active
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

# A forced daemon-reload failure after the switch must restore A and the
# retry command printed by the failure path must be executable.
log "upgrade stage: daemon-reload failure"
REAL_SYSTEMCTL=$(command -v systemctl)
SYSTEMCTL_FAKE="$TMP/fake-systemctl"
mkdir -p "$SYSTEMCTL_FAKE"
cat >"$SYSTEMCTL_FAKE/systemctl" <<EOF
#!/bin/sh
if [ "\$1" = "daemon-reload" ] && [ ! -e "$TMP/reload-failed-once" ]; then
    : >"$TMP/reload-failed-once"
    exit 1
fi
exec "$REAL_SYSTEMCTL" "\$@"
EOF
chmod 0755 "$SYSTEMCTL_FAKE/systemctl"
set +e
PATH="$SYSTEMCTL_FAKE:$PATH" "$ANGARACTL" upgrade \
    --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/reload-failure.out" 2>"$TMP/reload-failure.err"
RELOAD_FAILURE_CODE=$?
set -e
[ "$RELOAD_FAILURE_CODE" -ne 0 ] || fail "reload failure was accepted"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" \
    "reload-failure-restored current"
grep -q 'A variant marker' /etc/systemd/system/angara.service \
    || fail "reload failure did not restore A unit"
grep -q 'A variant marker' /usr/local/sbin/angaractl \
    || fail "reload failure did not restore A helper"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
RETRY_COMMAND=$(sed -n 's/^retry_command=//p' "$TMP/reload-failure.err" | tail -n1)
[ -n "$RETRY_COMMAND" ] || fail "reload failure did not print a retry command"
case "$RETRY_COMMAND" in
    *"activate --candidate "*"--confirm"*) ;;
    *) fail "retry command has the wrong CLI shape: $RETRY_COMMAND" ;;
esac
RETRY_COMMAND=${RETRY_COMMAND/angaractl/$ANGARACTL}
eval "$RETRY_COMMAND" >"$TMP/retry.out" 2>"$TMP/retry.err"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$B_CANDIDATE" \
    "retry command activated B"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
"$ANGARACTL" rollback --confirm >"$TMP/retry-rollback.out" 2>"$TMP/retry-rollback.err"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" \
    "retry rollback restored A"

# Metadata writes must fail explicitly even though activate_candidate calls
# install_release_metadata from an `if` condition where set -e is suppressed.
log "upgrade stage: unit metadata copy failure"
REAL_INSTALL=$(command -v install)
REAL_MV=$(command -v mv)
FAKE_INSTALL="$TMP/fake-install"
FAKE_MV="$TMP/fake-mv"
mkdir -p "$FAKE_INSTALL" "$FAKE_MV"
cat >"$FAKE_INSTALL/install" <<EOF
#!/bin/sh
target=
for last in "\$@"; do target=\$last; done
if [ "\$target" = "\${M08_FAIL_INSTALL_ALWAYS_TARGET:-}" ]; then
    exit 1
fi
if [ "\$target" = "\${M08_FAIL_INSTALL_TARGET:-}" ] \
    && [ ! -e "$TMP/install-failed-once" ]; then
    : >"$TMP/install-failed-once"
    exit 1
fi
exec "$REAL_INSTALL" "\$@"
EOF
cat >"$FAKE_MV/mv" <<EOF
#!/bin/sh
target=
for last in "\$@"; do target=\$last; done
if [ "\$target" = "\${M08_FAIL_MV_TARGET:-}" ] \
    && [ ! -e "$TMP/mv-failed-once" ]; then
    : >"$TMP/mv-failed-once"
    exit 1
fi
exec "$REAL_MV" "\$@"
EOF
chmod 0755 "$FAKE_INSTALL/install" "$FAKE_MV/mv"
set +e
PATH="$FAKE_INSTALL:$PATH" \
    M08_FAIL_INSTALL_TARGET=/etc/systemd/system/angara.service.new \
    "$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/unit-copy.out" 2>"$TMP/unit-copy.err"
UNIT_COPY_CODE=$?
set -e
[ "$UNIT_COPY_CODE" -ne 0 ] || fail "unit metadata copy failure was accepted"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" \
    "unit-copy-failure restored A"
grep -q 'A variant marker' /etc/systemd/system/angara.service \
    || fail "unit copy failure did not restore A unit"
grep -q 'A variant marker' /usr/local/sbin/angaractl \
    || fail "unit copy failure did not restore A helper"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

log "upgrade stage: helper metadata rename failure"
set +e
PATH="$FAKE_MV:$PATH" M08_FAIL_MV_TARGET=/usr/local/sbin/angaractl \
    "$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/helper-mv.out" 2>"$TMP/helper-mv.err"
HELPER_MV_CODE=$?
set -e
[ "$HELPER_MV_CODE" -ne 0 ] || fail "helper metadata rename failure was accepted"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" \
    "helper-mv-failure restored A"
grep -q 'A variant marker' /etc/systemd/system/angara.service \
    || fail "helper rename failure did not restore A unit"
grep -q 'A variant marker' /usr/local/sbin/angaractl \
    || fail "helper rename failure did not restore A helper"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

log "upgrade stage: persistent metadata restore failure"
set +e
PATH="$FAKE_INSTALL:$PATH" \
    M08_FAIL_INSTALL_ALWAYS_TARGET=/etc/systemd/system/angara.service.new \
    "$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/persistent-metadata.out" 2>"$TMP/persistent-metadata.err"
PERSISTENT_METADATA_CODE=$?
set -e
[ "$PERSISTENT_METADATA_CODE" -ne 0 ] \
    || fail "persistent metadata failure was accepted"
if grep -q 'rollback=restored' "$TMP/persistent-metadata.err"; then
    fail "persistent metadata failure falsely reported restored A"
fi
grep -q 'rollback=FAILED' "$TMP/persistent-metadata.err" \
    || fail "persistent metadata failure did not report rollback=FAILED"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" \
    "persistent-metadata-failure restored current A"
grep -q 'A variant marker' /etc/systemd/system/angara.service \
    || fail "persistent metadata failure changed A unit"
grep -q 'A variant marker' /usr/local/sbin/angaractl \
    || fail "persistent metadata failure changed A helper"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

# Missing curl must be rejected before stopping A.
log "upgrade stage: missing readiness tool"
NO_CURL_BIN="$TMP/no-curl"
mkdir -p "$NO_CURL_BIN"
ln -s "$(command -v id)" "$NO_CURL_BIN/id"
set +e
PATH="$NO_CURL_BIN" /bin/bash "$ANGARACTL" upgrade \
    --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/no-curl.out" 2>"$TMP/no-curl.err"
NO_CURL_CODE=$?
set -e
[ "$NO_CURL_CODE" -ne 0 ] || fail "upgrade without curl was accepted"
grep -q 'curl is required' "$TMP/no-curl.err" \
    || fail "missing curl did not produce a clear error"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" \
    "missing-curl check left A current"
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

# Foreign listener returning an accepted readiness code must not make B ready.
log "upgrade stage: foreign readiness"
systemctl stop angara.service
wait_service_inactive 20
cat >"$TMP/foreign.py" <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(407)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *args):
        pass
HTTPServer(("127.0.0.1", 3128), Handler).serve_forever()
PY
python3 "$TMP/foreign.py" >"$TMP/foreign.out" 2>"$TMP/foreign.err" &
FOREIGN_PID=$!
wait_port 127.0.0.1 3128
set +e
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/foreign-upgrade.out" 2>"$TMP/foreign-upgrade.err"
FOREIGN_CODE=$?
set -e
[ "$FOREIGN_CODE" -ne 0 ] || fail "upgrade accepted a foreign readiness server"
if grep -Fq "readiness=ok candidate=$B_CANDIDATE" "$TMP/foreign-upgrade.out"; then
    fail "foreign server confirmed readiness for B"
fi
kill "$FOREIGN_PID" 2>/dev/null || true
wait "$FOREIGN_PID" 2>/dev/null || true
FOREIGN_PID=
systemctl reset-failed angara.service >/dev/null 2>&1 || true
"$ANGARACTL" recover >"$TMP/foreign-recover.out" 2>"$TMP/foreign-recover.err"
wait_service_active
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$A_CANDIDATE" "foreign-recovered current"

# Repeat upgrade after recovery works.
log "upgrade stage: repeat upgrade"
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/upgrade-again.out" 2>"$TMP/upgrade-again.err"
wait_service_active
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$B_CANDIDATE" "second upgrade current"

# --- web packaging state across update and rollback -------------------------
WEB_UNIT=angara-web.service
WEB_DIR=/etc/angara-web
WEB_TLS=$WEB_DIR/tls
WEB_CONFIG=$WEB_DIR/web.toml
WEB_ACCOUNTS=$WEB_DIR/accounts.toml
WEB_PASSWORD='M12-upgrade-synthetic-71'
CONTROL_CLIENT=$REPO_DIR/tests/m11/control_client.py

web_active() {
    systemctl is-active --quiet "$WEB_UNIT"
}

wait_web_active() {
    local i
    for i in $(seq 1 200); do
        web_active && return 0
        sleep 0.1
    done
    fail "$WEB_UNIT did not become active"
}

wait_web_http() {
    local i code
    for i in $(seq 1 200); do
        code=$(curl --silent --show-error --cacert "$WEB_TLS/ca.pem" \
            --connect-timeout 2 --max-time 5 -o /dev/null -w '%{http_code}' \
            https://127.0.0.1:7029/login 2>/dev/null || true)
        [ "$code" = "200" ] && return 0
        sleep 0.1
    done
    fail "web login page did not return 200 (last $code)"
}

web_pid() {
    systemctl show -p MainPID --value "$WEB_UNIT" 2>/dev/null || true
}

wait_web_release() {
    local expected=$1 old_pid=$2 i pid exe
    pid=
    exe=
    for i in $(seq 1 200); do
        pid=$(web_pid)
        if [ -n "$pid" ] && [ "$pid" != "0" ] && [ "$pid" != "$old_pid" ] \
            && [ -d "/proc/$pid" ]; then
            exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
            case "$exe" in
                *"/releases/$expected/"*) return 0 ;;
            esac
        fi
        sleep 0.1
    done
    fail "web did not restart into $expected (pid=$pid exe=$exe)"
}

web_tree_hash() {
    find "$WEB_DIR" -type f -print0 | sort -z |
        xargs -0 sha256sum | sha256sum | awk '{print $1}'
}

config_tree_hash() {
    find /etc/angara -type f -print0 | sort -z |
        xargs -0 sha256sum | sha256sum | awk '{print $1}'
}

wait_control_snapshot() {
    local i output
    for i in $(seq 1 200); do
        output=$(printf '' | python3 "$CONTROL_CLIENT" \
            --socket /run/angara/control.sock --op snapshot 2>/dev/null || true)
        if printf '%s' "$output" | grep -Eq '"ok": ?true'; then
            return 0
        fi
        sleep 0.1
    done
    fail "writer/TUI control snapshot did not become available"
}

# Copy a verified archive and give it a distinct candidate id.  A variant with
# remove_web=1 omits the M12 unit so it can stand in for a pre-M12 release.
make_release_variant() {
    local source_archive=$1 name=$2 source_sha=$3 remove_web=${4:-0}
    local dir="$TMP/$name" top
    rm -rf "$dir"
    mkdir -p "$dir"
    tar -xzf "$source_archive" -C "$dir" --no-same-owner --same-permissions
    top=$(find "$dir" -mindepth 1 -maxdepth 1 -type d -printf '%p\n')
    [ -n "$top" ] || fail "variant $name has no top-level directory"
    if [ "$remove_web" -eq 1 ]; then
        rm -f "$top/systemd/$WEB_UNIT"
    fi
    VARIANT_CANDIDATE=$(python3 - "$top/manifest.json" "$source_sha" "$remove_web" <<'PY'
import json
import sys

path, source_sha, remove_web = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
with open(path, "r", encoding="utf-8") as handle:
    data = json.load(handle)
data["source_sha"] = source_sha
data["candidate_id"] = f'{data["package_version"]}-{source_sha[:12]}'
if remove_web:
    data["files"] = [
        entry for entry in data["files"]
        if entry["path"] != "systemd/angara-web.service"
    ]
with open(path, "w", encoding="utf-8") as handle:
    json.dump(data, handle, indent=2, sort_keys=True)
    handle.write("\n")
print(data["candidate_id"])
PY
)
    [ -n "$VARIANT_CANDIDATE" ] || fail "variant $name has no candidate id"
    python3 "$top/verify_manifest.py" --root "$top" --quiet
    VARIANT_ARCHIVE="$TMP/$name.tar.gz"
    tar -czf "$VARIANT_ARCHIVE" -C "$dir" "$(basename "$top")"
    VARIANT_SHA=$(sha256sum "$VARIANT_ARCHIVE" | awk '{print $1}')
}

write_web_state() {
    install -d -m 0750 -o root -g angara-web "$WEB_DIR" "$WEB_TLS"
    rm -f "$WEB_TLS"/* "$WEB_CONFIG" "$WEB_ACCOUNTS"
    python3 "$REPO_DIR/tests/fixtures/m12_pki.py" --dir "$WEB_TLS" \
        --ip 127.0.0.1 --dns localhost >/dev/null
    chown root:angara-web "$WEB_TLS"/*
    chmod 0640 "$WEB_TLS"/*
    cat >"$TMP/web.toml" <<EOF
schema_version = 1

[server]
bind = "127.0.0.1:7029"

[tls]
cert_chain_file = "$WEB_TLS/chain.pem"
private_key_file = "$WEB_TLS/key.pem"
EOF
    install -m 0640 -o root -g angara-web "$TMP/web.toml" "$WEB_CONFIG"
    printf '%s\n' "$WEB_PASSWORD" |
        "$B_TOP/bin/angara" web user add --username operator --role admin \
        --password-stdin >/dev/null
}

start_web() {
    systemctl enable "$WEB_UNIT" >/dev/null
    systemctl reset-failed "$WEB_UNIT" >/dev/null 2>&1 || true
    systemctl start "$WEB_UNIT"
    wait_web_active
    wait_web_http
}

log "upgrade stage: web panel state and pre-M12 rollback"
[ -f "/etc/systemd/system/$WEB_UNIT" ] \
    || fail "web unit is not installed before the web scenario"
write_web_state
start_web
WEB_STATE_HASH=$(web_tree_hash)
M11_STATE_HASH=$(config_tree_hash)
assert_eq "$(systemctl is-enabled "$WEB_UNIT" 2>/dev/null || true)" "enabled" \
    "web enabled before pre-M12 update"
wait_control_snapshot
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

PRE_SOURCE=$(printf 'pre-web %s' "$B_CANDIDATE" | sha256sum | cut -c1-40)
make_release_variant "$ARCHIVE_B" pre-web "$PRE_SOURCE" 1
PRE_ARCHIVE=$VARIANT_ARCHIVE
PRE_SHA=$VARIANT_SHA
PRE_CANDIDATE=$VARIANT_CANDIDATE

# Upgrade to the pre-M12 release: the web unit disappears, web data stays.
"$ANGARACTL" upgrade --archive "$PRE_ARCHIVE" --sha256 "$PRE_SHA" --confirm \
    >"$TMP/pre-web.out" 2>"$TMP/pre-web.err"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$PRE_CANDIDATE" \
    "pre-web update current"
if web_active; then
    fail "web stayed active after updating to a release without its unit"
fi
[ ! -e "/etc/systemd/system/$WEB_UNIT" ] \
    || fail "pre-web update left the web unit installed"
assert_eq "$(web_tree_hash)" "$WEB_STATE_HASH" "web state after pre-web update"
assert_eq "$(config_tree_hash)" "$M11_STATE_HASH" "M11 config after pre-web update"
wait_control_snapshot
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

# Return to B: the unit is installed disabled; the operator must enable it.
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/web-return.out" 2>"$TMP/web-return.err"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$B_CANDIDATE" \
    "web return current"
[ -f "/etc/systemd/system/$WEB_UNIT" ] || fail "web unit was not restored"
assert_eq "$(systemctl is-enabled "$WEB_UNIT" 2>/dev/null || true)" "disabled" \
    "web unit after returning from pre-M12"
if web_active; then
    fail "web started without an explicit enable after returning from pre-M12"
fi
assert_eq "$(web_tree_hash)" "$WEB_STATE_HASH" "web state after returning to B"
assert_eq "$(config_tree_hash)" "$M11_STATE_HASH" "M11 config after returning to B"
wait_control_snapshot
start_web

# Rollback to the pre-M12 release: stop, disable and remove the unit only.
"$ANGARACTL" rollback --confirm >"$TMP/pre-web-rollback.out" \
    2>"$TMP/pre-web-rollback.err"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$PRE_CANDIDATE" \
    "pre-web rollback current"
if web_active; then
    fail "web stayed active after rollback to a release without its unit"
fi
[ ! -e "/etc/systemd/system/$WEB_UNIT" ] \
    || fail "pre-web rollback left the web unit installed"
assert_eq "$(web_tree_hash)" "$WEB_STATE_HASH" "web state after pre-web rollback"
assert_eq "$(config_tree_hash)" "$M11_STATE_HASH" "M11 config after pre-web rollback"
wait_control_snapshot
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

# Return to B once more for the M12-to-M12 update/rollback checks.
"$ANGARACTL" upgrade --archive "$ARCHIVE_B" --sha256 "$SHA_B" --confirm \
    >"$TMP/web-return-2.out" 2>"$TMP/web-return-2.err"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$B_CANDIDATE" \
    "second web return current"
[ -f "/etc/systemd/system/$WEB_UNIT" ] || fail "web unit was not restored again"
assert_eq "$(systemctl is-enabled "$WEB_UNIT" 2>/dev/null || true)" "disabled" \
    "web unit after second return from pre-M12"
assert_eq "$(web_tree_hash)" "$WEB_STATE_HASH" "web state after second return to B"
assert_eq "$(config_tree_hash)" "$M11_STATE_HASH" "M11 config after second return to B"
wait_control_snapshot
start_web
WEB_PID_B=$(web_pid)

# M12 -> M12 update: the active panel must restart into the new release.
B2_SOURCE=$(printf 'web-update %s' "$B_CANDIDATE" | sha256sum | cut -c1-40)
make_release_variant "$ARCHIVE_B" web-update "$B2_SOURCE" 0
B2_ARCHIVE=$VARIANT_ARCHIVE
B2_SHA=$VARIANT_SHA
B2_CANDIDATE=$VARIANT_CANDIDATE
"$ANGARACTL" upgrade --archive "$B2_ARCHIVE" --sha256 "$B2_SHA" --confirm \
    >"$TMP/web-update.out" 2>"$TMP/web-update.err"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$B2_CANDIDATE" \
    "web update current"
grep -q '^web=restarted$' "$TMP/web-update.out" \
    || fail "web update did not report a restart"
wait_web_release "$B2_CANDIDATE" "$WEB_PID_B"
wait_web_http
assert_eq "$(web_tree_hash)" "$WEB_STATE_HASH" "web state after M12 update"
assert_eq "$(config_tree_hash)" "$M11_STATE_HASH" "M11 config after M12 update"
wait_control_snapshot
WEB_PID_B2=$(web_pid)

# M12 -> M12 rollback: the active panel must restart into the old release.
"$ANGARACTL" rollback --confirm >"$TMP/web-rollback.out" \
    2>"$TMP/web-rollback.err"
wait_service_active
assert_eq "$(readlink /opt/angara/current)" "/opt/angara/releases/$B_CANDIDATE" \
    "web rollback current"
grep -q '^web=restarted$' "$TMP/web-rollback.out" \
    || fail "web rollback did not report a restart"
wait_web_release "$B_CANDIDATE" "$WEB_PID_B2"
wait_web_http
assert_eq "$(web_tree_hash)" "$WEB_STATE_HASH" "web state after M12 rollback"
assert_eq "$(config_tree_hash)" "$M11_STATE_HASH" "M11 config after M12 rollback"
wait_control_snapshot
wait_http_code https://127.0.0.1:3129 http://127.0.0.1:18080/ 200 \
    --config "$TMP/https.conf"

log "upgrade checks passed A=$A_CANDIDATE B=$B_CANDIDATE sha256_A=$SHA_A sha256_B=$SHA_B"
