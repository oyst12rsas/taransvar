#!/usr/bin/env bash
# Ensure gateway firewall rules are current and restored on boot.
# The firewall itself is applied by misc/firewall.sh; netfilter-persistent
# owns saving/restoring the resulting rules across reboot.
set -euo pipefail
automatic=0
case "${1:-}" in
    '') ;;
    --automatic) automatic=1 ;;
    *) echo 'Usage: install_gateway_firewall.sh [--automatic]' >&2; exit 2 ;;
esac
[[ $EUID -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
conf="${TARASEC_FIREWALL_CONFIG:-/etc/tarasecfw.conf}"
[[ -r $conf ]] || { echo "Missing $conf; gateway firewall not configured." >&2; exit 1; }
read_setting() {
    sed -nE "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*[^[:alnum:]]*([[:alnum:]]+).*/\\1/p" "$conf" | tail -n 1
}
is_gateway=$(read_setting IS_GATEWAY)
[[ $is_gateway == 1 ]] || { echo 'Not a configured TaraSec gateway; no changes made.'; exit 0; }

needs_apply=0
rules=/etc/iptables/rules.v4
if [[ ! -s $rules || $conf -nt $rules ]]; then needs_apply=1; fi
installed=$(dpkg-query -W -f='${Status}' netfilter-persistent 2>/dev/null || true)
if [[ $installed != *'install ok installed'* ]]; then needs_apply=1; fi
installed=$(dpkg-query -W -f='${Status}' iptables-persistent 2>/dev/null || true)
if [[ $installed != *'install ok installed'* ]]; then needs_apply=1; fi

# File dates miss drift in the live rules: look at those too.
drift=0
if (( ! needs_apply )); then
    python3 "$here/gateway_firewall_drift.py" --check "$conf" || drift=$?
    (( drift == 0 || drift == 3 )) || { echo 'Could not check the live gateway firewall rules.' >&2; exit 1; }
fi

if (( automatic && drift )) && [[ ${TARASEC_UPGRADE_COHORT:-} != canary ]]; then
    # It narrows SSH access: test units first, other gateways only by hand for now.
    echo 'Live firewall drift found; automatic repair runs on test units only. Repair by hand: sudo bash misc/install_gateway_firewall.sh'
    drift=0
fi

if (( automatic && (needs_apply || drift) )); then
    allowed=$(read_setting AUTO_FIREWALL_FIXES)
    mode=''
    [[ ! -r /etc/tarasec-deployment-mode ]] || mode=$(tr -d '[:space:]' < /etc/tarasec-deployment-mode)
    case "${allowed,,}" in
        yes|1|on|true) ;;
        no|0|off|false) echo 'Gateway firewall repair requires operator authorization (AUTO_FIREWALL_FIXES is off).'; exit 0 ;;
        *) [[ $mode == demo ]] || { echo 'Gateway firewall repair requires operator authorization (mode is not demo).'; exit 0; } ;;
    esac
fi

if (( needs_apply )); then
    echo 'Applying configured TaraSec gateway firewall and saving boot rules.'
    bash "$here/firewall.sh" "$conf"
elif (( drift )); then
    guard=()
    if (( automatic )); then guard=(--protect-logins); fi
    python3 "$here/gateway_firewall_drift.py" "${guard[@]}" "$conf"
fi

systemctl enable netfilter-persistent.service
if ! systemctl is-active --quiet netfilter-persistent.service; then
    systemctl start netfilter-persistent.service
fi
systemctl is-enabled --quiet netfilter-persistent.service
[[ -s $rules ]] || { echo "Firewall rules were not saved to $rules." >&2; exit 1; }
echo 'Gateway firewall rules are saved and netfilter-persistent is enabled.'
