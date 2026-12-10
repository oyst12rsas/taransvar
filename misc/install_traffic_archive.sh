#!/usr/bin/env bash
# Install or update the optional traffic archive job. Set up /etc/tarasec-traffic-archive.conf first.
set -euo pipefail
(( EUID == 0 )) || { echo 'Run as root: sudo bash misc/install_traffic_archive.sh' >&2; exit 1; }
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
conf=/etc/tarasec-traffic-archive.conf
if [[ ! -e $conf ]] || ! grep -qE '^ARCHIVE_TARGET=[^[:space:]]+@[^[:space:]]+' "$conf"; then
    echo "Nothing changed. Set ARCHIVE_TARGET=user@host in $conf first; see misc/traffic-archive.conf.example." >&2
    exit 1
fi
bash -n "$repo_root/misc/tarasec-traffic-archive"
install -m 0755 "$repo_root/misc/tarasec-traffic-archive" /usr/local/sbin/tarasec-traffic-archive
cat > /etc/systemd/system/tarasec-traffic-archive.service <<'EOF'
[Unit]
Description=Archive and prune old TaraSec traffic
Wants=network-online.target
After=network-online.target mariadb.service

[Service]
Type=oneshot
EnvironmentFile=/etc/tarasec-traffic-archive.conf
ExecStart=/usr/local/sbin/tarasec-traffic-archive
TimeoutStartSec=10min
Nice=10
IOSchedulingClass=idle
UMask=0077
EOF
cat > /etc/systemd/system/tarasec-traffic-archive.timer <<'EOF'
[Unit]
Description=Run TaraSec traffic archival every 15 minutes

[Timer]
OnActiveSec=15min
OnUnitInactiveSec=15min
AccuracySec=1min
Unit=tarasec-traffic-archive.service

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now tarasec-traffic-archive.timer
echo 'Traffic archive installed. Inspect: journalctl -u tarasec-traffic-archive.service -n 50 --no-pager'
