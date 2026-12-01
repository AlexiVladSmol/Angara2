#!/usr/bin/env bash
# M12.2 staging-install checks: web unit, directories and disabled state.
set -euo pipefail
source "$(dirname -- "$0")/../m08/common.sh"

ARCHIVE=${M08_ARCHIVE:-}
ARCHIVE_SHA=${M08_SHA256:-}
[ -n "$ARCHIVE" ] || fail "M08_ARCHIVE is not set"
[ -f "$ARCHIVE" ] || fail "archive does not exist: $ARCHIVE"
if [ -z "$ARCHIVE_SHA" ]; then
    ARCHIVE_SHA=$(sha256sum "$ARCHIVE" | awk '{print $1}')
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
umask 077
mkdir -p "$TMP/root"
tar -xzf "$ARCHIVE" -C "$TMP/root" \
    --no-same-owner --same-permissions --delay-directory-restore
TOP=$(find "$TMP/root" -mindepth 1 -maxdepth 1 -type d -printf '%p\n')
[ -n "$TOP" ] || fail "archive has no top-level directory"

UNIT="$TOP/systemd/angara-web.service"
[ -f "$UNIT" ] || fail "archive has no angara-web.service"
grep -q '^# Managed by Angara package' "$UNIT" || fail "web unit is not managed"
grep -q -- '--ensure-web-runtime' "$TOP/install.sh" \
    || fail "installer has no web runtime activation path"
grep -q -- '--ensure-web-runtime' "$TOP/angaractl" \
    || fail "angaractl does not use the web runtime activation path"
grep -q '^User=angara-web$' "$UNIT" || fail "web unit has no dedicated user"
grep -q '^InaccessiblePaths=/etc/angara$' "$UNIT" || fail "web unit does not hide /etc/angara"
grep -q '^WantedBy=multi-user.target$' "$UNIT" || fail "web unit has no install target"
! grep -q '^Requires=angara.service' "$UNIT" || fail "web unit hard-depends on proxy"
grep -q '^RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6$' "$UNIT" \
    || fail "web unit has the wrong address families"
! grep -q '^ReadWritePaths=' "$UNIT" || fail "web unit must not have writable paths"

DEST="$TMP/stage"
"$TOP/install.sh" --archive "$ARCHIVE" --sha256 "$ARCHIVE_SHA" \
    --destdir "$DEST" --no-systemd >"$TMP/install.txt"
grep -q '^staged_under=' "$TMP/install.txt" || fail "installer did not report staging"
grep -q '^unit_changed=1$' "$TMP/install.txt" || fail "installer did not install units"

[ -f "$DEST/etc/systemd/system/angara-web.service" ] || fail "staged web unit is missing"
STATIC_CSS=$(find "$DEST/opt/angara/releases" -path '*/share/angara-web/static/app.css' -print -quit)
STATIC_JS=$(find "$DEST/opt/angara/releases" -path '*/share/angara-web/static/app.js' -print -quit)
[ -f "$STATIC_CSS" ] || fail "staged static app.css is missing"
[ -f "$STATIC_JS" ] || fail "staged static app.js is missing"
[ ! -L "$STATIC_CSS" ] && [ ! -L "$STATIC_JS" ] || fail "staged static assets are symlinks"
assert_eq "$(stat -c '%a' "$STATIC_CSS")" "644" "static CSS mode"
assert_eq "$(stat -c '%a' "$STATIC_JS")" "644" "static JS mode"
MANIFEST=$(find "$DEST/opt/angara/releases" -name manifest.json -print -quit)
[ -f "$MANIFEST" ] || fail "staged manifest is missing"
grep -q 'share/angara-web/static/app.css' "$MANIFEST" \
    || fail "manifest does not include static CSS"
grep -q 'share/angara-web/static/app.js' "$MANIFEST" \
    || fail "manifest does not include static JS"
[ -d "$DEST/etc/angara-web" ] || fail "staged web config directory is missing"
[ -d "$DEST/etc/angara-web/tls" ] || fail "staged web TLS directory is missing"
[ ! -e "$DEST/etc/angara-web/accounts.toml" ] || fail "installer created web accounts"
[ ! -e "$DEST/etc/angara-web/web.toml" ] || fail "installer created web config"
[ ! -e "$DEST/etc/systemd/system/multi-user.target.wants/angara-web.service" ] \
    || fail "installer enabled the web service"

assert_eq "$(stat -c '%a' "$DEST/etc/angara-web")" "750" "web config directory mode"
assert_eq "$(stat -c '%a' "$DEST/etc/angara-web/tls")" "750" "web TLS directory mode"
assert_eq "$(stat -c '%a' "$DEST/etc/systemd/system/angara-web.service")" "644" \
    "web unit mode"

# Repeat staging keeps the disabled state and does not invent a config.
"$TOP/install.sh" --archive "$ARCHIVE" --sha256 "$ARCHIVE_SHA" \
    --destdir "$DEST" --no-systemd >/dev/null
[ ! -e "$DEST/etc/systemd/system/multi-user.target.wants/angara-web.service" ] \
    || fail "repeat install enabled the web service"

log "M12 staging install checks passed"
