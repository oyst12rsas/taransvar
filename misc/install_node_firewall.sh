#!/usr/bin/env bash
# Keep the role-specific node firewall present after NetBird refreshes.
#   sudo bash misc/install_node_firewall.sh            install and start the two-minute timer
#   sudo bash misc/install_node_firewall.sh --refresh  upgrade: update the installed copy only
#
# The timer runs as root, so it runs a root-owned copy in $dest, never the checkout:
# a checkout in a user's home is writable by that user, and managed upgrades do not
# update it. Upgrades refresh the copy with --refresh.
set -euo pipefail
refresh=0
case "${1:-}" in
    '') ;;
    --refresh) refresh=1 ;;
    *) echo 'Usage: install_node_firewall.sh [--refresh]' >&2; exit 2 ;;
esac
if (( EUID != 0 )); then
    echo "Run as root: sudo bash misc/install_node_firewall.sh" >&2
    exit 1
fi
src="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
conf="${TARASEC_FIREWALL_CONFIG:-/etc/tarasecfw.conf}"
dest="${TARASEC_NODE_FIREWALL_DIR:-/usr/local/lib/tarasec/node-firewall}"
units="${TARASEC_SYSTEMD_DIR:-/etc/systemd/system}"
if (( refresh )) && [[ ! -f $units/tarasec-node-firewall.service ]]; then
    exit 0  # not a node with the timer installed: nothing to refresh
fi
test -r "$conf" || { echo "Missing $conf" >&2; exit 1; }
# The role decides whether a node service belongs here at all.
is_gateway=$(sed -nE 's/^[[:space:]]*IS_GATEWAY[[:space:]]*=[[:space:]]*["'\'']?([0-9]*).*$/\1/p' "$conf" | tail -n 1)
[[ "$is_gateway" == "0" ]] || { echo "Set IS_GATEWAY=0 for this node" >&2; exit 1; }

# firewall.sh finds its helpers next to itself, so the copy keeps the misc/ layout.
files=(firewall.sh firewall_interfaces.sh firewall_ipv6.sh install_vpn_input_guard.sh
       tarasec-vpn-input-guard.sh setup_backoffice_ai.sh rsyslog/30-tarasec-forward.conf.example
       systemd/tarasec-vpn-input-guard.service systemd/tarasec-vpn-input-guard.timer)
for f in "${files[@]}"; do [[ -r $src/$f ]] || { echo "Missing $src/$f" >&2; exit 1; }; done
staging=$(mktemp -d "$(dirname -- "$dest")/.node-firewall.XXXXXX" 2>/dev/null || { mkdir -p "$(dirname -- "$dest")"; mktemp -d "$(dirname -- "$dest")/.node-firewall.XXXXXX"; })
trap 'rm -rf "$staging"' EXIT
for f in "${files[@]}"; do
    install -D -o root -g root -m "$([[ $f == *.sh ]] && echo 0755 || echo 0644)" "$src/$f" "$staging/misc/$f"
done
chmod 0755 "$staging"
rm -rf "$dest.old"; [[ -e $dest ]] && mv "$dest" "$dest.old"
mv "$staging" "$dest"; rm -rf "$dest.old"
trap - EXIT

cat > "$units/tarasec-node-firewall.service" <<EOF
[Unit]
Description=TaraSec node firewall (control-path guard and log forwarding)
Wants=netbird.service
After=netbird.service network-online.target
ConditionPathExists=$conf

[Service]
Type=oneshot
ExecStart=/bin/bash $dest/misc/firewall.sh $conf
EOF
cat > "$units/tarasec-node-firewall.timer" <<'EOF'
[Unit]
Description=Reapply TaraSec node firewall after NetBird changes

[Timer]
OnBootSec=1min
OnUnitInactiveSec=2min
Unit=tarasec-node-firewall.service

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
if (( refresh )); then
    systemctl reset-failed tarasec-node-firewall.service 2>/dev/null || true
    echo "Node firewall copy refreshed in $dest; the timer runs it within two minutes."
    exit 0
fi
systemctl enable --now tarasec-node-firewall.timer
systemctl start tarasec-node-firewall.service
echo "Node firewall installed in $dest without flushing NetBird rules."
