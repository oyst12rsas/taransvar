#!/usr/bin/env bash
# Install the NetBird input guard: it replaces "-A INPUT -i <WAN_INTERFACE> -j ACCEPT"
# with a chain that accepts established flows and the configured local services only.
# Upgrade runs this on every machine with /etc/tarasecfw.conf. To keep a machine's VPN
# input open, set VPN_INPUT_GUARD=off there (the finding then stays visible).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
conf="${TARASEC_FIREWALL_CONFIG:-/etc/tarasecfw.conf}"
if [[ -r "$conf" ]] && grep -qiE '^[[:space:]]*VPN_INPUT_GUARD=["'\'']?(off|0|no|false)' "$conf"; then
    systemctl disable --now tarasec-vpn-input-guard.timer 2>/dev/null || true
    echo "NetBird input guard is off on this machine (VPN_INPUT_GUARD in $conf)."
    exit 0
fi
install -o root -g root -m 0755 "$repo_root/misc/tarasec-vpn-input-guard.sh" /usr/local/sbin/tarasec-vpn-input-guard
install -o root -g root -m 0644 "$repo_root/misc/systemd/tarasec-vpn-input-guard.service" /etc/systemd/system/
install -o root -g root -m 0644 "$repo_root/misc/systemd/tarasec-vpn-input-guard.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now tarasec-vpn-input-guard.timer
/usr/local/sbin/tarasec-vpn-input-guard
echo "NetBird input guard is installed and active."
