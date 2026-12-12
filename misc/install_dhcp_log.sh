#!/usr/bin/env bash
# Install the DHCP log sender. It stays off until the owner sets ENABLED=1.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root: sudo bash misc/install_dhcp_log.sh' >&2; exit 1; }
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if ! command -v mariadb >/dev/null || ! mariadb -NBe 'SELECT 1 FROM taransvar.dhcpEvent LIMIT 1' >/dev/null 2>&1; then
    echo 'DHCP log sender skipped: no local DHCP table is reachable.'; exit 0
fi
install -d -m 0700 /var/lib/tarasec-dhcp-log
install -d -m 0755 /usr/local/lib/tarasec-dhcp-log
install -m 0755 "$root/misc/dhcp_log_sender.py" /usr/local/lib/tarasec-dhcp-log/
[[ -e /etc/tarasec-dhcp-log.conf ]] || install -m 0600 "$root/misc/dhcp-log.conf.example" /etc/tarasec-dhcp-log.conf
cat > /etc/systemd/system/tarasec-dhcp-log.service <<'UNIT'
[Unit]
Description=Send TaraSec DHCP assignments to the log server
Wants=network-online.target
After=network-online.target mariadb.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/lib/tarasec-dhcp-log/dhcp_log_sender.py
TimeoutStartSec=15min
Nice=10
UMask=0077
UNIT
cat > /etc/systemd/system/tarasec-dhcp-log.timer <<'UNIT'
[Unit]
Description=Send TaraSec DHCP assignments every 15 minutes
[Timer]
OnBootSec=5min
OnUnitInactiveSec=15min
Unit=tarasec-dhcp-log.service
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
if grep -qE '^ENABLED=1[[:space:]]*$' /etc/tarasec-dhcp-log.conf; then
    systemctl enable --now tarasec-dhcp-log.timer
    echo 'DHCP log sender is on.'
else
    systemctl disable --now tarasec-dhcp-log.timer >/dev/null 2>&1 || true
    echo 'DHCP log sender installed but off. See docs/DHCP_LOG_SERVER.md.'
fi
