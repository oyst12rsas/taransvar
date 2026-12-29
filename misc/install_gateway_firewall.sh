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
rules="${TARASEC_SAVED_RULES:-/etc/iptables/rules.v4}"
if [[ ! -s $rules || $conf -nt $rules ]]; then needs_apply=1; fi
installed=$(dpkg-query -W -f='${Status}' netfilter-persistent 2>/dev/null || true)
if [[ $installed != *'install ok installed'* ]]; then needs_apply=1; fi
installed=$(dpkg-query -W -f='${Status}' iptables-persistent 2>/dev/null || true)
if [[ $installed != *'install ok installed'* ]]; then needs_apply=1; fi

# A gateway whose live IPv4 INPUT policy is no longer DROP has lost its firewall
# since boot (the saved rules say DROP): rebuild it from the configuration.
iptables_cmd="${TARASEC_IPTABLES:-iptables}"
if ! "$iptables_cmd" -w -S INPUT 2>/dev/null | grep -qx -- '-P INPUT DROP'; then
    echo 'Live IPv4 INPUT policy is not DROP: the gateway firewall will be rebuilt.'
    needs_apply=1
fi

# Older gateways ran a hand-copied firewall script from tarasec-gateway.service,
# with a hand-written SSH guard that asserts old SSH_PORT/SSH_ALLOWED_SOURCES
# values and fails as soon as the configuration changes. firewall.sh plus
# netfilter-persistent replace both. They are moved aside, never deleted.
sbin="${TARASEC_SBIN_DIR:-/usr/local/sbin}"
units="${TARASEC_SYSTEMD_DIR:-/etc/systemd/system}"
retired="${TARASEC_FIREWALL_RETIRED_DIR:-/var/lib/tarasec/gateway-firewall/retired}"
legacy_unit="$units/tarasec-gateway.service"
legacy=()
if [[ -f $legacy_unit ]] && grep -q -- "$sbin/tarasec-firewall.sh" "$legacy_unit"; then
    legacy+=("$legacy_unit")
fi
for f in "$sbin/tarasec-ssh-source-guard.sh" "$sbin/tarasec-firewall.sh"; do
    [[ -e $f ]] && legacy+=("$f")
done
if (( ${#legacy[@]} )); then needs_apply=1; fi

# File dates miss drift in the live rules: look at those too.
drift=0
if (( ! needs_apply )); then
    python3 "$here/gateway_firewall_drift.py" --check "$conf" || drift=$?
    (( drift == 0 || drift == 3 )) || { echo 'Could not check the live gateway firewall rules.' >&2; exit 1; }
fi

# Firewall repair always runs, on every gateway, unless the owner's conf says no.
if (( automatic && (needs_apply || drift) )); then
    allowed=$(read_setting AUTO_FIREWALL_FIXES)
    case "${allowed,,}" in
        no|0|off|false) echo "Gateway firewall NOT repaired: AUTO_FIREWALL_FIXES is off in $conf."; exit 0 ;;
    esac
fi

if (( ${#legacy[@]} )); then
    dest="$retired/$(date -u +%Y%m%dT%H%M%SZ)"
    install -d -m 0700 "$dest"
    if [[ " ${legacy[*]} " == *" $legacy_unit "* ]]; then
        systemctl disable tarasec-gateway.service 2>/dev/null || true
        systemctl reset-failed tarasec-gateway.service 2>/dev/null || true
    fi
    for f in "${legacy[@]}"; do mv -- "$f" "$dest/"; done
    systemctl daemon-reload
    echo "Retired the hand-copied gateway firewall files to $dest: ${legacy[*]##*/}"
fi

if (( needs_apply )); then
    echo 'Applying configured TaraSec gateway firewall and saving boot rules.'
    bash "$here/firewall.sh" "$conf"
elif (( drift )); then
    kept=0
    python3 "$here/gateway_firewall_drift.py" --protect-logins "$conf" || kept=$?
    (( kept == 0 || kept == 4 )) || exit "$kept"
fi

systemctl enable netfilter-persistent.service
if ! systemctl is-active --quiet netfilter-persistent.service; then
    systemctl start netfilter-persistent.service
fi
systemctl is-enabled --quiet netfilter-persistent.service
[[ -s $rules ]] || { echo "Firewall rules were not saved to $rules." >&2; exit 1; }
echo 'Gateway firewall rules are saved and netfilter-persistent is enabled.'
