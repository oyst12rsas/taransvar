#!/usr/bin/env bash
set -euo pipefail
if (( EUID != 0 )); then
    echo 'Run as root: sudo bash misc/install_retention.sh' >&2
    exit 1
fi
# --automatic is used by install and upgrade. It never overrides an owner's choice.
automatic=0
case "${1:-}" in
    '') ;;
    --automatic) automatic=1 ;;
    *) echo 'Usage: install_retention.sh [--automatic]' >&2; exit 2 ;;
esac
if (( automatic )); then
    unit_dir="${TARASEC_UNIT_DIR:-/etc/systemd/system}"
    conf_dir="${TARASEC_CONF_DIR:-/etc}"
    if ! command -v mariadb >/dev/null || ! mariadb -NBe 'USE taransvar' >/dev/null 2>&1; then
        echo 'Automatic cleanup skipped: no local TaraSec database is reachable.'; exit 0
    fi
    for conf in "$conf_dir"/tarasec-{traffic,statuslog}-archive.conf; do
        if [[ -e $conf ]] && ! grep -qE '^ENABLED=0[[:space:]]*$' "$conf"; then
            echo 'Automatic cleanup skipped: this machine archives old records first.'; exit 0
        fi
    done
    if [[ -e $unit_dir/tarasec-retention.timer ]] && ! systemctl is-enabled --quiet tarasec-retention.timer; then
        echo 'Automatic cleanup stays off: its timer was disabled on this machine.'; exit 0
    fi
fi
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
for command in perl logrotate systemctl; do
    command -v "$command" >/dev/null || { echo "Missing command: $command" >&2; exit 1; }
done
perl -MDBI -MDBD::mysql -e 1
perl -I "$repo_root/misc" -c "$repo_root/misc/db_retention.pl"
install -d -m 0750 /usr/local/lib/tarasec-retention /var/lib/tarasec-retention
install -m 0644 "$repo_root/misc/"{db_retention.pl,lib_retention.pm,func.pm} /usr/local/lib/tarasec-retention/
if [[ ! -e /etc/tarasec-retention.conf ]]; then
    install -m 0600 "$repo_root/misc/retention.conf.example" /etc/tarasec-retention.conf
else
    . "$repo_root/misc/archive_job_lib.sh"
    lower_old_default /etc/tarasec-retention.conf STATUS_LOG_DAYS 7 3 status-log-default-3-days
fi
install -m 0644 "$repo_root/misc/retention.logrotate" /etc/tarasec-retention.logrotate
logrotate --debug /etc/tarasec-retention.logrotate

# Validate DB connectivity and the local policy without deleting rows before enabling.
perl /usr/local/lib/tarasec-retention/db_retention.pl
cat > /etc/systemd/system/tarasec-retention.service <<'EOF'
[Unit]
Description=Retain recent TaraSec telemetry and rotate diagnostic logs
After=mariadb.service mysql.service

[Service]
Type=oneshot
UMask=0077
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=90
ExecStart=/usr/sbin/logrotate --state /var/lib/tarasec-retention/logrotate.state /etc/tarasec-retention.logrotate
ExecStart=/usr/bin/perl /usr/local/lib/tarasec-retention/db_retention.pl --apply
EOF
cat > /etc/systemd/system/tarasec-retention.timer <<'EOF'
[Unit]
Description=Clean old TaraSec telemetry every 15 minutes

[Timer]
OnBootSec=5min
OnUnitInactiveSec=15min
RandomizedDelaySec=60
Unit=tarasec-retention.service

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now tarasec-retention.timer
echo 'Retention installed. Preview passed; first cleanup runs through the timer.'
echo 'Policy: /etc/tarasec-retention.conf'
echo 'Inspect: journalctl -u tarasec-retention.service --no-pager -n 50'
