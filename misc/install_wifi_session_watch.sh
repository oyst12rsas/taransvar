#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: sudo bash $0" >&2
    exit 1
fi

SESSION_CONFIG=/etc/tarasec/hotspot-session.conf
install -d -o root -g root -m 0755 /etc/tarasec
if [ ! -e "$SESSION_CONFIG" ]; then
    cat > "$SESSION_CONFIG" <<'EOF'
# Keep a hotspot subscriber login across Wi-Fi disconnects by default.
# Set to 1 only when local policy requires a fresh login after every disconnect.
TARASEC_LOGOUT_ON_DISCONNECT=0
# Remember the authorization for 24 hours after the device disconnects (1..720).
TARASEC_RECONNECT_GRACE_HOURS=24
EOF
fi
if [ -L "$SESSION_CONFIG" ] || [ "$(stat -c '%u' "$SESSION_CONFIG" 2>/dev/null || echo -1)" != 0 ]; then
    echo "ERROR: $SESSION_CONFIG must be a regular root-owned configuration file." >&2
    exit 1
fi
chown root:root "$SESSION_CONFIG"
chmod 0644 "$SESSION_CONFIG"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
WATCH_SRC="$REPO_ROOT/hotspot/opennds/tarasec-wifi-session-watch"
LOGOUT_SRC="$REPO_ROOT/hotspot/opennds/tarasec-subscriber-logout"
ACCOUNTING_SRC="$REPO_ROOT/hotspot/opennds/tarasec-hotspot-accounting"
USERS_SRC="$REPO_ROOT/misc/tarasec-users.pl"

if [ ! -f "$WATCH_SRC" ]; then
    echo "ERROR: missing $WATCH_SRC" >&2
    exit 1
fi
for required in "$LOGOUT_SRC" "$ACCOUNTING_SRC" "$USERS_SRC"; do
    if [ ! -f "$required" ]; then
        echo "ERROR: missing $required" >&2
        exit 1
    fi
done

if ! command -v iw >/dev/null 2>&1; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y iw
fi

# Accounting depends on both the usage checkpoint and roaming support tables.
# Apply these idempotent migrations here so fresh and standalone hotspot setup
# paths prepare the database before the worker starts.
for migration in \
    "$REPO_ROOT/db/migrate_hotspot_pricing.sql" \
    "$REPO_ROOT/db/migrate_hotspot_earnings.sql" \
    "$REPO_ROOT/db/migrate_hotspot_device_sessions.sql"
do
    if [ -s "$migration" ]; then
        echo "Applying $(basename "$migration")..."
        mysql taransvar < "$migration"
    fi
done

# Fail during installation rather than leaving an active watcher whose
# accounting helper cannot load its runtime modules or read the usage table.
if ! perl -MDBI -MJSON::PP -e '1' >/dev/null 2>&1; then
    echo "ERROR: Perl DBI and JSON::PP are required by hotspot accounting." >&2
    exit 1
fi
if ! mysql taransvar --batch --skip-column-names -e "SELECT 1 FROM userusage LIMIT 0" >/dev/null; then
    echo "ERROR: the TaraSec userusage table is not available to local root." >&2
    exit 1
fi
if ! mysql taransvar --batch --skip-column-names -e "SELECT COUNT(*)=3 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN ('hotspotRoamingBinding','hotspotEarningConfig','hotspotEarning')" | grep -qx 1; then
    echo "ERROR: the hotspot roaming/accounting migrations did not create all required tables." >&2
    exit 1
fi

# Determine the active hotspot interface now and pass it explicitly to systemd.
HOTSPOT_IF="${TARASEC_HOTSPOT_IF:-}"
if [ -z "$HOTSPOT_IF" ] && [ -r /etc/config/opennds ]; then
    HOTSPOT_IF="$(sed -n "s/^[[:space:]]*option[[:space:]]\+gatewayinterface[[:space:]]*['\"]\?\([^'\"[:space:]]*\)['\"]\?.*/\1/p" /etc/config/opennds | head -1)"
fi
if [ -z "$HOTSPOT_IF" ] && command -v ndsctl >/dev/null 2>&1; then
    HOTSPOT_IF="$(ndsctl status 2>/dev/null | sed -n 's/^Managed interface:[[:space:]]*//p' | head -1 | tr -d '[][:space:]')"
fi
if [ -z "$HOTSPOT_IF" ] || ! ip link show "$HOTSPOT_IF" >/dev/null 2>&1; then
    echo "ERROR: could not determine active TaraSec hotspot interface." >&2
    echo "Set it explicitly, for example: sudo TARASEC_HOTSPOT_IF=wlp5s0 bash $0" >&2
    exit 1
fi
NDS_JSON="$(mktemp /run/tarasec-opennds-json.XXXXXX)"
NDS_JSON_VALID=0
for _ in $(seq 1 40); do
    if ndsctl json >"$NDS_JSON" 2>/dev/null && \
       perl -MJSON::PP -e 'local $/; my $d=decode_json(<>); die unless ref($d->{clients}) eq "HASH"' <"$NDS_JSON" >/dev/null 2>&1; then
        NDS_JSON_VALID=1
        break
    fi
    # ndsctl has one request slot. The running session watcher and access
    # reconciler can briefly occupy it, so retry transient "thread is busy".
    sleep 0.25
done
rm -f "$NDS_JSON"
if [ "$NDS_JSON_VALID" -ne 1 ]; then
    echo "ERROR: openNDS is not returning valid client accounting data." >&2
    exit 1
fi

# Repository files do not need their executable bit preserved by GitHub.
# install(1) sets the required runtime mode explicitly here.
install -m 0755 "$WATCH_SRC" /usr/local/sbin/tarasec-wifi-session-watch
install -m 0755 "$LOGOUT_SRC" /usr/local/sbin/tarasec-subscriber-logout
install -m 0755 "$ACCOUNTING_SRC" /usr/local/sbin/tarasec-hotspot-accounting
install -m 0755 "$USERS_SRC" /usr/local/sbin/tarasec-users
if [[ "${TARASEC_GUARDED_GATEWAY:-}" != 1 ]]; then
    /usr/local/sbin/tarasec-users --ensure-schema
fi

cat > /etc/systemd/system/tarasec-wifi-session-watch.service <<EOF
[Unit]
Description=TaraSec hotspot Wi-Fi session disconnect watcher
After=network-online.target opennds.service
Wants=network-online.target

[Service]
Type=simple
Environment=TARASEC_HOTSPOT_IF=$HOTSPOT_IF
ExecStart=/usr/local/sbin/tarasec-wifi-session-watch
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable tarasec-wifi-session-watch.service >/dev/null
systemctl restart tarasec-wifi-session-watch.service
sleep 1
if ! systemctl is-active --quiet tarasec-wifi-session-watch.service; then
    echo "ERROR: TaraSec Wi-Fi session watcher did not stay active." >&2
    systemctl status tarasec-wifi-session-watch.service --no-pager >&2 || true
    journalctl -u tarasec-wifi-session-watch.service -n 50 --no-pager >&2 || true
    exit 1
fi
if ! systemctl is-enabled --quiet tarasec-wifi-session-watch.service; then
    echo "ERROR: TaraSec Wi-Fi session watcher is active but not enabled for boot." >&2
    exit 1
fi

echo "TaraSec Wi-Fi session watcher installed and active on $HOTSPOT_IF."
