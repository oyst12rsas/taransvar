#!/usr/bin/env bash
set -euo pipefail

CONF="${TARASEC_FIREWALL_CONFIG:-/etc/tarasecfw.conf}"
MANAGER_CONF="${TARASEC_MANAGER_CONFIG:-/etc/tarasec-server-manager.conf}"
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
# One run at a time: the installer runs the guard while its new timer may start
# it too, and two runs flushing and refilling the chain interleave their rules.
exec 9>"${TARASEC_GUARD_LOCK:-/run/tarasec-vpn-input-guard.lock}"
flock -w 30 9 || { echo "Another guard run is still active" >&2; exit 1; }
[[ -r "$CONF" ]] || { echo "Missing $CONF" >&2; exit 1; }
# shellcheck disable=SC1090
source "$CONF"
source "$(dirname -- "${BASH_SOURCE[0]}")/firewall_interfaces.sh"
tarasec_resolve_firewall_interfaces

CONTROL_INTERFACE="${CONTROL_INTERFACE:-wt0}"
SSH_PORT="${SSH_PORT:-22}"
ALLOW_WEB="${ALLOW_WEB:-1}"
ALLOW_SSH="${ALLOW_SSH:-1}"
SSH_HONEYPOT="${SSH_HONEYPOT:-off}"
SSH_HONEYPOT_PORTS="${SSH_HONEYPOT_PORTS:-${SSH_HONEYPOT_PORT:-22}}"
SSH_HONEYPOT_DEMO_PORT="${SSH_HONEYPOT_DEMO_PORT:-0}"
# The honeypot's listening port; ssh_honeypot_route.py redirects decoy ports to it.
SSH_HONEYPOT_BACKEND="${SSH_HONEYPOT_PORT:-22}"
TCP_PORTS="${TCP_PORTS:-}"
# Same default as firewall.sh: taralink (5551, 5552) and syslog (514) arrive over the VPN.
UDP_PORTS="${UDP_PORTS:-5551,5552,514}"
MAX_LOGS_PER_MIN="${MAX_LOGS_PER_MIN:-10}"
MAX_BURSTS="${MAX_BURSTS:-20}"
ETC_ROOT="${TARASEC_ETC_ROOT:-/etc}"

# TaraSec services installed on this machine bring their own VPN ports, so a
# machine is never cut off from a service it runs:
# - central syslog receiver: forwarders send TCP 514, remote gateways TCP 5514;
# - central hotspot registration listener: hotspot gateways use TCP 8091.
if [[ -e "$ETC_ROOT/rsyslog.d/30-tarasec-db-receiver.conf" ]]; then
    TCP_PORTS="${TCP_PORTS:+$TCP_PORTS,}514,5514"
fi
if [[ -e "$ETC_ROOT/apache2/conf-enabled/tarasec-hotspot-registration.conf" ]]; then
    TCP_PORTS="${TCP_PORTS:+$TCP_PORTS,}8091"
fi
ALLOW_PING="${ALLOW_PING:-1}"
CHAIN="TARASEC_VPN_INPUT"

[[ "$CONTROL_INTERFACE" =~ ^[a-zA-Z0-9_.:-]+$ ]] || { echo "Invalid CONTROL_INTERFACE" >&2; exit 1; }
[[ "$SSH_PORT" =~ ^[0-9]+$ ]] && (( SSH_PORT >= 1 && SSH_PORT <= 65535 )) || { echo "Invalid SSH_PORT" >&2; exit 1; }
[[ "$MAX_LOGS_PER_MIN" =~ ^[1-9][0-9]*$ && "$MAX_BURSTS" =~ ^[1-9][0-9]*$ ]] || {
    echo "Logging limits must be positive integers" >&2; exit 1;
}
ip link show "$CONTROL_INTERFACE" >/dev/null 2>&1 || { echo "control interface $CONTROL_INTERFACE is missing" >&2; exit 1; }

manager_setting() {
    local key="$1"
    [[ -r "$MANAGER_CONF" ]] || return 1
    sed -nE "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*['\"]?([^'\"#[:space:]]+).*$/\1/p" "$MANAGER_CONF" | tail -n 1
}

ssh_google_value="$(manager_setting SSH_GOOGLE_REOPEN_ENABLED || true)"
ssh_google_enabled=0
case "${ssh_google_value,,}" in
    1|yes|true|on) ssh_google_enabled=1 ;;
esac

valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
add_port_rules() {
    local family="$1" protocol="$2" list="$3" item lo hi port
    local -a entries
    IFS=',' read -ra entries <<< "$list"
    for item in "${entries[@]}"; do
        item="${item//[[:space:]]/}"
        [[ -z "$item" ]] && continue
        if [[ "$item" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            # Copy the bounds first: valid_port runs its own =~ and replaces BASH_REMATCH.
            lo="${BASH_REMATCH[1]}" hi="${BASH_REMATCH[2]}"
            valid_port "$lo" && valid_port "$hi" && (( 10#$lo <= 10#$hi )) || {
                echo "Invalid $protocol port range: $item" >&2; exit 1;
            }
            # iptables writes a port range as lo:hi, not lo-hi.
            port="$((10#$lo)):$((10#$hi))"
        elif valid_port "$item"; then
            port="$((10#$item))"
        else
            echo "Invalid $protocol port: $item" >&2; exit 1
        fi
        "$family" -A "$CHAIN" -p "$protocol" --dport "$port" -j ACCEPT
    done
}

for family in iptables ip6tables; do
    command -v "$family" >/dev/null 2>&1 || { echo "$family is required" >&2; exit 1; }
    if [[ "$ssh_google_enabled" == 1 ]] &&
       ! "$family" -C INPUT -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW -j TARASEC_SSH_GOOGLE 2>/dev/null; then
        echo "Google SSH policy is enabled but its $family INPUT gate is missing; refusing to change this firewall." >&2
        exit 1
    fi
    "$family" -N "$CHAIN" 2>/dev/null || true
    "$family" -F "$CHAIN"
    "$family" -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    "$family" -A "$CHAIN" -m conntrack --ctstate INVALID -j DROP

    # The Google SSH gate is already an earlier INPUT rule. Keep its policy in
    # front of this chain; this port rule only handles traffic that passed it.
    if [[ "$ssh_google_enabled" == 1 || "$ALLOW_SSH" == 1 ]]; then
        "$family" -A "$CHAIN" -p tcp --dport "$SSH_PORT" -j ACCEPT
    fi
    if [[ "${ALLOW_WEB,,}" == 1 || "${ALLOW_WEB,,}" == yes || "${ALLOW_WEB,,}" == true || "${ALLOW_WEB,,}" == on ]]; then
        "$family" -A "$CHAIN" -p tcp --dport 80 -j ACCEPT
        "$family" -A "$CHAIN" -p tcp --dport 443 -j ACCEPT
    fi
    add_port_rules "$family" tcp "$TCP_PORTS"
    add_port_rules "$family" udp "$UDP_PORTS"
    case "${SSH_HONEYPOT,,}" in
        1|yes|true|on)
            add_port_rules "$family" tcp "$SSH_HONEYPOT_PORTS"
            # Decoy ports (and the closed SSH port) are redirected in nat PREROUTING,
            # so this filter chain sees the honeypot's own listening port. Accept only
            # redirected connections to it; a direct connection is still denied here.
            valid_port "$SSH_HONEYPOT_BACKEND" || { echo "Invalid honeypot backend port" >&2; exit 1; }
            "$family" -A "$CHAIN" -p tcp --dport "$((10#$SSH_HONEYPOT_BACKEND))" -m conntrack --ctstate DNAT -j ACCEPT
            if [[ "$SSH_HONEYPOT_DEMO_PORT" != 0 ]]; then
                valid_port "$SSH_HONEYPOT_DEMO_PORT" || { echo "Invalid honeypot demo port" >&2; exit 1; }
                "$family" -A "$CHAIN" -p tcp --dport "$SSH_HONEYPOT_DEMO_PORT" -j ACCEPT
            fi
            ;;
    esac
    case "${ALLOW_PING,,}" in
        1|yes|true|on)
            if [[ "$family" == iptables ]]; then
                "$family" -A "$CHAIN" -p icmp --icmp-type echo-request -j ACCEPT
            else
                "$family" -A "$CHAIN" -p ipv6-icmp --icmpv6-type echo-request -j ACCEPT
            fi
            ;;
    esac
    # Log only traffic denied by this scoped control-route guard, with a rate limit.
    # Accepted VPN services and hotspot/WAN forwarding never traverse this rule.
    "$family" -A "$CHAIN" -m limit --limit "${MAX_LOGS_PER_MIN}/min" \
        --limit-burst "$MAX_BURSTS" -j LOG --log-prefix "TARASEC_CONTROL_DENIED: " --log-level 5
    "$family" -A "$CHAIN" -j DROP

    # Place the guard after the existing SSH-window jump and before any
    # interface-wide accept. It is scoped only to the control interface.
    if ! "$family" -C INPUT -i "$CONTROL_INTERFACE" -j "$CHAIN" 2>/dev/null; then
        # awk reads the whole listing: an early exit can cut "-S" off mid-output,
        # and with pipefail that aborts the guard on machines with long rule lists.
        position=$("$family" -S INPUT | awk -v iface="$CONTROL_INTERFACE" '
            !position && ($0 == "-A INPUT -i " iface " -j ACCEPT" ||
                $0 == "-A INPUT -i " iface " -j DROP") { position = NR - 1 }
            END { if (position) print position; else if (NR < 2) print 1 }')
        [[ "$position" =~ ^[0-9]+$ ]] || position=2
        (( position < 2 )) && position=2
        "$family" -I INPUT "$position" -i "$CONTROL_INTERFACE" -j "$CHAIN"
    fi

    while "$family" -C INPUT -i "$CONTROL_INTERFACE" -j ACCEPT 2>/dev/null; do
        "$family" -D INPUT -i "$CONTROL_INTERFACE" -j ACCEPT
        echo "Removed broad $family INPUT acceptance on $CONTROL_INTERFACE."
    done
done

# On a gateway, put the NAT chain back if something rewrote the nat table.
nat_status=0
tarasec_apply_gateway_nat || nat_status=$?
case "$nat_status" in
    0) ;;
    10) echo "Gateway NAT (TARASEC_GATEWAY_NAT) was missing or changed and has been restored." ;;
    *) exit 1 ;;
esac

echo "Control-path INPUT is limited to established flows and configured local services on $CONTROL_INTERFACE."
