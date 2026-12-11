#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
install -o root -g root -m 0755 "$repo_root/misc/tarasec-vpn-input-guard.sh" /usr/local/sbin/tarasec-vpn-input-guard
install -o root -g root -m 0644 "$repo_root/misc/systemd/tarasec-vpn-input-guard.service" /etc/systemd/system/
install -o root -g root -m 0644 "$repo_root/misc/systemd/tarasec-vpn-input-guard.timer" /etc/systemd/system/
systemctl daemon-reload
/usr/local/sbin/tarasec-vpn-input-guard
systemctl enable --now tarasec-vpn-input-guard.timer
echo "NetBird input guard is installed and active."
