#!/bin/bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: sudo bash misc/install_hotspot_maintenance_worker.sh" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
install -d -m 0755 /root/wifi/perl /var/www/html/temp
install -o root -g root -m 0644 "$REPO_ROOT/hotspot/perl/maintenance_worker.pl" /root/wifi/perl/maintenance_worker.pl
install -o root -g root -m 0644 "$REPO_ROOT/misc/setup_network.pl" /root/wifi/perl/setup_network.pl
chown www-data:www-data /var/www/html/temp
cat > /etc/systemd/system/tarasec-hotspot-maintenance.service <<'EOF'
[Unit]
Description=Process one queued TaraSec hotspot maintenance request
After=mariadb.service mysql.service

[Service]
Type=oneshot
ExecStart=/usr/bin/perl /root/wifi/perl/maintenance_worker.pl
EOF
cat > /etc/systemd/system/tarasec-hotspot-maintenance.timer <<'EOF'
[Unit]
Description=Poll TaraSec hotspot maintenance requests

[Timer]
OnBootSec=15s
OnUnitActiveSec=10s
AccuracySec=1s
Unit=tarasec-hotspot-maintenance.service

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now tarasec-hotspot-maintenance.timer
echo "Hotspot maintenance request timer is enabled."
