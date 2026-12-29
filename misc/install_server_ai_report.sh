#!/usr/bin/env bash
# Install or update the hourly server report to the AI dispatcher (tarasec-server-ai-report).
# The client and its evidence module come from install_operations_agent.sh; this adds the
# wrapper, service and timer. The node must already be enrolled:
# /etc/tarasec/server-ai-report.env (SERVER_AI_URL, SERVER_AI_NODE_ID) and
# /etc/tarasec/server-ai-node.token.
#   sudo bash misc/install_server_ai_report.sh               # install and enable
#   sudo bash misc/install_server_ai_report.sh --automatic   # upgrade: update only where installed
set -euo pipefail
(( EUID == 0 )) || { echo 'Run as root: sudo bash misc/install_server_ai_report.sh' >&2; exit 1; }
automatic=0
case "${1:-}" in
    '') ;;
    --automatic) automatic=1 ;;
    *) echo 'Usage: install_server_ai_report.sh [--automatic]' >&2; exit 2 ;;
esac
unit_dir=${TARASEC_UNIT_DIR:-/etc/systemd/system}
lib=${TARASEC_OPERATIONS_LIB:-/usr/local/lib/tarasec-operations}
evidence=${TARASEC_REPORT_EVIDENCE:-/var/lib/tarasec-operations/report-evidence}
if (( automatic )) && [[ ! -e $unit_dir/tarasec-server-ai-report.service ]]; then
    exit 0
fi
[[ -f $lib/server_ai_report_client.py ]] || {
    echo "Missing $lib/server_ai_report_client.py; run misc/install_operations_agent.sh first." >&2; exit 1; }
install -d -m 0700 "$evidence"
cat > "$lib/run-server-ai-report.new" <<'WRAPPER'
#!/bin/sh
set -eu
: "${SERVER_AI_URL:?Dispatcher URL is required}"
: "${SERVER_AI_NODE_ID:?Dispatcher node ID is required}"
SERVER_AI_NODE_TOKEN="$(cat /etc/tarasec/server-ai-node.token)"
export SERVER_AI_NODE_TOKEN
exec /usr/bin/python3 /usr/local/lib/tarasec-operations/server_ai_report_client.py \
    --url "$SERVER_AI_URL" --node "$SERVER_AI_NODE_ID" --local
WRAPPER
chmod 0755 "$lib/run-server-ai-report.new"
mv -f "$lib/run-server-ai-report.new" "$lib/run-server-ai-report"
# ProtectSystem=strict makes everything read-only; the client keeps its report
# evidence and results under $evidence, so that one folder must stay writable.
cat > "$unit_dir/tarasec-server-ai-report.service" <<UNIT
[Unit]
Description=Submit TaraSec disk and memory report for advisory analysis
Wants=network-online.target
After=network-online.target
ConditionPathExists=/etc/tarasec/server-ai-report.env
ConditionPathExists=/etc/tarasec/server-ai-node.token

[Service]
Type=oneshot
EnvironmentFile=/etc/tarasec/server-ai-report.env
ExecStart=$lib/run-server-ai-report
TimeoutStartSec=6min
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$evidence
PrivateTmp=true
UNIT
cat > "$unit_dir/tarasec-server-ai-report.timer" <<'UNIT'
[Unit]
Description=Schedule TaraSec disk and memory reports

[Timer]
OnCalendar=hourly
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
[[ -n ${TARASEC_UNIT_DIR:-} ]] && exit 0
systemctl daemon-reload
# A failed run stays "failed" until it is reset; the next timer run decides afresh.
systemctl reset-failed tarasec-server-ai-report.service 2>/dev/null || true
if (( ! automatic )); then
    systemctl enable --now tarasec-server-ai-report.timer
fi
echo 'Server AI report updated. Inspect: journalctl -u tarasec-server-ai-report.service -n 20 --no-pager'
