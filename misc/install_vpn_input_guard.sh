#!/usr/bin/env bash
# Install the control-route input guard: it replaces "-A INPUT -i <CONTROL_INTERFACE> -j ACCEPT"
# with a chain that accepts established flows and the configured local services only.
#   sudo bash misc/install_vpn_input_guard.sh               # by hand (and firewall.sh): install
#   sudo bash misc/install_vpn_input_guard.sh --automatic   # upgrade: only if allowed
# Upgrade may change the firewall only where /etc/tarasecfw.conf allows automatic
# firewall fixes: AUTO_FIREWALL_FIXES=yes|no. Not set: yes on demo machines
# (/etc/tarasec-deployment-mode), no in production or when the mode is not set.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Files sit next to this script: misc/ in the repository, perl/ in a deployed runtime.
self="$here/install_vpn_input_guard.sh"
conf="${TARASEC_FIREWALL_CONFIG:-/etc/tarasecfw.conf}"
mode_file="${TARASEC_DEPLOYMENT_MODE_FILE:-/etc/tarasec-deployment-mode}"
case "${1:-}" in
    '') automatic=0 ;;
    --automatic) automatic=1 ;;
    *) echo 'Usage: install_vpn_input_guard.sh [--automatic]' >&2; exit 2 ;;
esac

# yes or no for AUTO_FIREWALL_FIXES on this machine.
automatic_fixes() {
    local value mode
    value=$(sed -nE 's/^[[:space:]]*AUTO_FIREWALL_FIXES[[:space:]]*=[[:space:]]*["'\'']?([A-Za-z0-9]*).*$/\1/p' "$conf" 2>/dev/null | tail -n 1)
    case "${value,,}" in
        yes|1|on|true) echo yes; return ;;
        no|0|off|false) echo no; return ;;
    esac
    mode=$(tr -d '[:space:]' 2>/dev/null < "$mode_file" || true)
    [[ $mode == demo ]] && echo yes || echo no
}

if (( automatic )) && [[ $(automatic_fixes) != yes ]]; then
    echo "Automatic firewall fixes are off on this machine (AUTO_FIREWALL_FIXES in $conf;" \
         "not set: on for demo, off otherwise). Install the NetBird input guard by hand:" \
         "sudo bash $self"
    exit 0
fi
for f in tarasec-vpn-input-guard.sh firewall_interfaces.sh systemd/tarasec-vpn-input-guard.service systemd/tarasec-vpn-input-guard.timer; do
    [[ -r "$here/$f" ]] || { echo "Missing $here/$f" >&2; exit 1; }
done
[[ -n ${TARASEC_GUARD_DRY_RUN:-} ]] && { echo "would install"; exit 0; }
install -o root -g root -m 0644 "$here/firewall_interfaces.sh" /usr/local/sbin/firewall_interfaces.sh
install -o root -g root -m 0755 "$here/tarasec-vpn-input-guard.sh" /usr/local/sbin/tarasec-vpn-input-guard
install -o root -g root -m 0644 "$here/systemd/tarasec-vpn-input-guard.service" /etc/systemd/system/
install -o root -g root -m 0644 "$here/systemd/tarasec-vpn-input-guard.timer" /etc/systemd/system/
systemctl daemon-reload
# Apply once before starting the one-minute timer: a guard that fails here
# stops the install instead of failing again every minute.
/usr/local/sbin/tarasec-vpn-input-guard
systemctl enable --now tarasec-vpn-input-guard.timer
echo "NetBird input guard is installed and active."
