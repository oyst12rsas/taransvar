#!/usr/bin/env bash
# Install or update the optional status-log archive job. Set up /etc/tarasec-statuslog-archive.conf first.
# --automatic (install and upgrade): do nothing on machines without an archive job, and
# bring a job installed before the repo had it up to date, keeping its archive server.
set -euo pipefail
(( EUID == 0 )) || { echo 'Run as root: sudo bash misc/install_statuslog_archive.sh' >&2; exit 1; }
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
. "$repo_root/misc/archive_job_lib.sh"
conf_dir=${TARASEC_CONF_DIR:-/etc}
unit_dir=${TARASEC_UNIT_DIR:-/etc/systemd/system}
bin_dir=${TARASEC_BIN_DIR:-/usr/local/sbin}
conf=$conf_dir/tarasec-statuslog-archive.conf
automatic=0
case "${1:-}" in
    '') ;;
    --automatic) automatic=1 ;;
    *) echo 'Usage: install_statuslog_archive.sh [--automatic]' >&2; exit 2 ;;
esac
if (( automatic )); then
    [[ -e $conf ]] || exit 0
    if grep -qE '^ENABLED=0[[:space:]]*$' "$conf"; then
        echo 'Status-log archive stays off: ENABLED=0.'; exit 0
    fi
    adopt_archive_conf "$conf" "$bin_dir/tarasec-statuslog-archive" 30 3 \
        "$conf_dir/tarasec-statuslog-archive.conf"
    lower_old_default "$conf" RETENTION_DAYS 7 3 status-log-default-3-days
fi
if [[ ! -e $conf ]] || ! grep -qE '^ARCHIVE_TARGET=[^[:space:]]+@[^[:space:]]+' "$conf"; then
    echo "Nothing changed. Set ARCHIVE_TARGET=user@host in $conf first; see misc/statuslog-archive.conf.example." >&2
    exit 1
fi
bash -n "$repo_root/misc/tarasec-statuslog-archive"
install -m 0755 "$repo_root/misc/tarasec-statuslog-archive" "$bin_dir/tarasec-statuslog-archive"
cat > "$unit_dir/tarasec-statuslog-archive.service" <<UNIT
[Unit]
Description=Archive and prune old TaraSec status logs
Wants=network-online.target
After=network-online.target mariadb.service

[Service]
Type=oneshot
EnvironmentFile=$conf
ExecStart=$bin_dir/tarasec-statuslog-archive
TimeoutStartSec=10min
Nice=10
IOSchedulingClass=idle
UMask=0077
UNIT
cat > "$unit_dir/tarasec-statuslog-archive.timer" <<'UNIT'
[Unit]
Description=Run TaraSec status-log archival every 15 minutes

[Timer]
OnActiveSec=15min
OnUnitInactiveSec=15min
AccuracySec=1min
Unit=tarasec-statuslog-archive.service

[Install]
WantedBy=timers.target
UNIT
[[ -n ${TARASEC_UNIT_DIR:-} ]] && exit 0
systemctl daemon-reload
systemctl enable --now tarasec-statuslog-archive.timer
echo 'Status-log archive installed. Inspect: journalctl -u tarasec-statuslog-archive.service -n 50 --no-pager'
