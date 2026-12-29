#!/bin/bash

# TaraSec firewall configuration.
# All firewall and SSH policy is kept in /etc/tarasecfw.conf.

set -e

IPV6_ONLY=0
if [[ "${1:-}" == "--ipv6-only" ]]; then
    IPV6_ONLY=1
    CONF="${2:-/etc/tarasecfw.conf}"
else
    CONF="${1:-/etc/tarasecfw.conf}"
fi

if [ ! -f "$CONF" ]; then
    echo "Missing config: $CONF"
    exit 1
fi

# shellcheck disable=SC1090
source "$CONF"
source "$(dirname -- "${BASH_SOURCE[0]}")/firewall_interfaces.sh"
tarasec_resolve_firewall_interfaces

SSH_PORT="${SSH_PORT:-22}"
SSH_HONEYPOT="${SSH_HONEYPOT:-off}"
SSH_HONEYPOT_PORT="${SSH_HONEYPOT_PORT:-22}"
SSH_HONEYPOT_PORTS="${SSH_HONEYPOT_PORTS:-$SSH_HONEYPOT_PORT}"
SSH_HONEYPOT_DEMO_PORT="${SSH_HONEYPOT_DEMO_PORT:-0}"
SSH_ALLOWED_SOURCES="${SSH_ALLOWED_SOURCES:-}"
SSH_RECOVERY_PROTECT="${SSH_RECOVERY_PROTECT:-on}"
SSH_RECOVERY_SOURCES="${SSH_RECOVERY_SOURCES:-}"
ALLOW_WEB="${ALLOW_WEB:-1}"
TCP_PORTS="${TCP_PORTS:-}"
UDP_PORTS="${UDP_PORTS:-5551,5552,514}"
MAX_LOGS_PER_MIN="${MAX_LOGS_PER_MIN:-10}"
MAX_BURSTS="${MAX_BURSTS:-20}"

if [ -z "$NODE_NAME" ]; then NODE="$(hostname)"; else NODE="$NODE_NAME"; fi

is_on() {
    case "${1,,}" in 1|yes|true|on) return 0 ;; *) return 1 ;; esac
}

valid_port() {
    [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

add_source_rules() {
    local sources="$1"
    local port="$2"
    local src
    [ -z "$sources" ] && return 0
    IFS=',' read -ra LIST <<< "$sources"
    for src in "${LIST[@]}"; do
        src="${src//[[:space:]]/}"
        [ -z "$src" ] && continue
        iptables -A INPUT -p tcp -s "$src" --dport "$port" -j ACCEPT
    done
}

if ! valid_port "$SSH_PORT"; then echo "Invalid SSH_PORT=$SSH_PORT" >&2; exit 1; fi
if ! valid_port "$SSH_HONEYPOT_PORT"; then echo "Invalid SSH_HONEYPOT_PORT=$SSH_HONEYPOT_PORT" >&2; exit 1; fi

parse_honeypot_ports() {
    local spec="${SSH_HONEYPOT_PORTS// /,}" item first last port
    local -A seen_specs=()
    SSH_HONEYPOT_PORT_SPECS=()
    IFS=',' read -ra items <<< "$spec"
    for item in "${items[@]}"; do
        [ -z "$item" ] && continue
        if [[ "$item" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            first=$((10#${BASH_REMATCH[1]})); last=$((10#${BASH_REMATCH[2]}))
            [ "$first" -le "$last" ] || { echo "Descending honeypot range: $item" >&2; exit 1; }
            valid_port "$first" && valid_port "$last" || { echo "Invalid honeypot range: $item" >&2; exit 1; }
            if (( SSH_PORT >= first && SSH_PORT <= last )) && ! is_on "${SSH_CLOSED_HONEYPOT:-no}"; then
                echo "Overlapping SSH/honeypot ports require SSH_CLOSED_HONEYPOT=yes" >&2; exit 1
            fi
            item="$first-$last"
        elif [[ "$item" =~ ^[0-9]+$ ]]; then
            port=$((10#$item))
            valid_port "$port" || { echo "Invalid honeypot port: $item" >&2; exit 1; }
            if [ "$port" = "$SSH_PORT" ] && ! is_on "${SSH_CLOSED_HONEYPOT:-no}"; then
                echo "Overlapping SSH/honeypot ports require SSH_CLOSED_HONEYPOT=yes" >&2; exit 1
            fi
            item="$port"
        else
            echo "Invalid SSH_HONEYPOT_PORTS entry: $item" >&2; exit 1
        fi
        if [ -z "${seen_specs[$item]:-}" ]; then
            seen_specs[$item]=1
            SSH_HONEYPOT_PORT_SPECS+=("$item")
        fi
        [ "${#SSH_HONEYPOT_PORT_SPECS[@]}" -le 64 ] || { echo "At most 64 honeypot port entries are allowed" >&2; exit 1; }
    done
    [ "${#SSH_HONEYPOT_PORT_SPECS[@]}" -gt 0 ] || { echo "No honeypot ports configured" >&2; exit 1; }
}
if is_on "$SSH_HONEYPOT"; then
    parse_honeypot_ports
fi

# Forward TaraSec firewall and honeypot records to DBSERVER from this config.
# The helper owns only /etc/rsyslog.d/30-tarasec-forward.conf and validates the
# complete rsyslog configuration before restarting rsyslog.
configure_log_forwarding() {
    [[ "$IPV6_ONLY" == 1 ]] && return 0
    local global helper db1
    global=$(mysql -N -s taransvar -e "SELECT CAST(isGlobalDbServer AS UNSIGNED) FROM setup LIMIT 1" 2>/dev/null || true)
    if [[ "$global" == 1 ]]; then
        echo "Central DB server: no outbound rsyslog forwarding."
        return 0
    fi
    if [[ -z "${DBSERVER:-}" ]]; then
        echo "WARNING: DBSERVER is not set in $CONF; logs are not forwarded to the central DB server." >&2
        return 0
    fi
    python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$DBSERVER" 2>/dev/null || {
        echo "DBSERVER=$DBSERVER in $CONF is not an IPv4 address" >&2; exit 1;
    }
    db1=$(mysql -N -s taransvar -e "SELECT INET_NTOA(globalDb1ip) FROM setup LIMIT 1" 2>/dev/null || true)
    if [[ -n "$db1" && "$db1" != "0.0.0.0" && "$db1" != "$DBSERVER" ]]; then
        echo "WARNING: DBSERVER=$DBSERVER in $CONF differs from Global DB 1 ($db1) in the local setup;" \
             "the status check expects forwarding to Global DB 1." >&2
    fi
    # The node timer re-runs this every two minutes: install only when the rendered
    # forwarding config differs from the installed one or rsyslog is not running.
    local here template installed rendered
    here="$(dirname -- "${BASH_SOURCE[0]}")"
    template="$here/rsyslog/30-tarasec-forward.conf.example"
    installed="${TARASEC_RSYSLOG_FORWARD_CONF:-/etc/rsyslog.d/30-tarasec-forward.conf}"
    [[ -r "$template" ]] || { echo "Missing $template" >&2; exit 1; }
    rendered=$(sed "s/DB_SERVER/${DBSERVER//\//\\/}/g" "$template")
    if [[ -f "$installed" && "$(cat "$installed")" == "$rendered" ]] && systemctl is-active --quiet rsyslog; then
        return 0
    fi
    helper="${TARASEC_LOG_FORWARD_HELPER:-$here/setup_backoffice_ai.sh}"
    [[ -r "$helper" ]] || { echo "Missing $helper" >&2; exit 1; }
    bash "$helper" sensor "$DBSERVER"
}

# A node coexists with the host's control-route firewall (NetBird). The scoped input
# guard replaces its blanket interface ACCEPT and logs the traffic it denies
# (TARASEC_CONTROL_DENIED) just before its own DROP, so no separate log jump is needed.
IS_GATEWAY="${IS_GATEWAY:-}"
if [[ "$IS_GATEWAY" == "0" ]]; then
    [[ "$CONTROL_INTERFACE" =~ ^[a-zA-Z0-9_.:-]+$ ]] || { echo "Invalid CONTROL_INTERFACE" >&2; exit 1; }
    [[ "$MAX_LOGS_PER_MIN" =~ ^[1-9][0-9]*$ && "$MAX_BURSTS" =~ ^[1-9][0-9]*$ ]] || {
        echo "Logging limits must be positive integers" >&2; exit 1;
    }
    for family in iptables ip6tables; do
        command -v "$family" >/dev/null || { echo "$family is required" >&2; exit 1; }
        # NetBird keeps its ACL either in iptables (older releases: NETBIRD-ACL-INPUT)
        # or in its own nftables table (newer releases, e.g. 0.85: "table ip netbird").
        [[ $family == iptables ]] && nft_family=ip || nft_family=ip6
        if "$family" -S NETBIRD-ACL-INPUT >/dev/null 2>&1; then
            :
        elif nft list table "$nft_family" netbird >/dev/null 2>&1; then
            # nftables NetBird filters in its own table; iptables INPUT has no NetBird
            # rule on the control interface, and the guard adds its own.
            continue
        else
            echo "No NetBird ACL in $family (no NETBIRD-ACL-INPUT chain, no nftables $nft_family netbird table); refusing to change firewall" >&2
            exit 1
        fi
        # The control interface must already end in NetBird's DROP or ACCEPT, or in the
        # guard installed by an earlier run, so that a re-run works on a guarded node.
        "$family" -S INPUT | awk -v iface="$CONTROL_INTERFACE" '
            $0 == "-A INPUT -i " iface " -j DROP" || $0 == "-A INPUT -i " iface " -j ACCEPT" ||
            $0 == "-A INPUT -i " iface " -j TARASEC_VPN_INPUT" { found=1 }
            END { exit !found }' || {
            echo "No control-route rule for $CONTROL_INTERFACE in $family; refusing to change firewall" >&2; exit 1;
        }
    done
    for family in iptables ip6tables; do
        # Earlier releases added a log jump that ended up behind the guard's DROP (dead)
        # or in front of it (logging accepted traffic too). Remove it and its chain.
        while "$family" -C INPUT -i "$CONTROL_INTERFACE" -j TARASEC_NODE_LOG 2>/dev/null; do
            "$family" -D INPUT -i "$CONTROL_INTERFACE" -j TARASEC_NODE_LOG
        done
        "$family" -F TARASEC_NODE_LOG 2>/dev/null && "$family" -X TARASEC_NODE_LOG 2>/dev/null || true
    done
    bash "${TARASEC_GUARD_INSTALLER:-$(dirname -- "${BASH_SOURCE[0]}")/install_vpn_input_guard.sh}"
    configure_log_forwarding
    echo "Node firewall: scoped control-route guard installed (IPv4 and IPv6); log forwarding configured from $CONF."
    exit 0
fi
if [[ "$IS_GATEWAY" != "1" ]]; then
    echo "Set IS_GATEWAY=0 or IS_GATEWAY=1 explicitly in $CONF" >&2
    exit 1
fi
[[ -n "$WAN_INTERFACE" && "$WAN_INTERFACE" =~ ^[a-zA-Z0-9_.:-]+$ ]] || { echo "Set WAN_INTERFACE to the physical WAN interface" >&2; exit 1; }
ip link show "$WAN_INTERFACE" >/dev/null 2>&1 || { echo "Physical WAN interface $WAN_INTERFACE is missing" >&2; exit 1; }

# A full firewall rebuild removes every INPUT jump, including the Google-
# controlled temporary SSH gate. Validate the installed reconciler first and
# hold its lock until the new firewall has been rebuilt and the gate restored.
SSH_MANAGER_CONFIG="${TARASEC_MANAGER_CONFIG:-/etc/tarasec-server-manager.conf}"
SSH_GOOGLE_REOPEN_ENABLED="$(python3 - "$SSH_MANAGER_CONFIG" <<'READ_SSH_POLICY'
import re, sys
try:
    lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
except OSError:
    lines = []
for line in lines:
    match = re.match(r"^\s*SSH_GOOGLE_REOPEN_ENABLED\s*=\s*[\"']?([A-Za-z0-9]+)", line)
    if match:
        print(match.group(1))
READ_SSH_POLICY
)"
SSH_POLICY_RECONCILE=0
if is_on "$SSH_GOOGLE_REOPEN_ENABLED"; then
    [[ "$CONF" == /etc/tarasecfw.conf ]] || { echo 'Google-controlled SSH requires the live firewall configuration' >&2; exit 1; }
    [[ -r /usr/local/lib/tarasec/ssh_google_window.py && -r /usr/local/lib/tarasec/local_manager_policy.py ]] || {
        echo 'Google-controlled SSH is enabled but its installed policy reconciler is missing; refusing to rebuild the firewall.' >&2; exit 1;
    }
    python3 - <<'CHECK_SSH_POLICY'
import sys
sys.path.insert(0, '/usr/local/lib/tarasec')
import ssh_google_window
ssh_google_window.configuration()
CHECK_SSH_POLICY
    SSH_POLICY_RECONCILE=1
fi

if is_on "${SSH_CLOSED_HONEYPOT:-no}"; then
    [[ "$CONF" == /etc/tarasecfw.conf ]] || { echo 'Closed-port decoys require the live system configuration' >&2; exit 1; }
    [[ -f /usr/local/lib/tarasec/ssh_honeypot_route.py ]] || { echo 'Install the SSH port policy bundle first' >&2; exit 1; }
    SSH_POLICY_RECONCILE=1
fi
if [[ "$SSH_POLICY_RECONCILE" == 1 ]]; then
    mkdir -p /run/tarasec
    exec 9>/run/tarasec/ssh-google-window.lock
    flock -x 9
fi

# Validate/build IPv6 before the existing IPv4 setup changes any live rules.
# Keep the companion file beside this script when deploying misc/.
source "$(dirname -- "${BASH_SOURCE[0]}")/firewall_ipv6.sh"
tarasec_ipv6_prepare
trap 'rm -f "${TARASEC_IPV6_RULE_FILE:-}"' EXIT

if [[ "$IPV6_ONLY" == 1 ]]; then
    tarasec_ipv6_apply
    echo 'IPv6-only update complete. IPv4 and saved rules were not changed.'
    echo 'Verify connectivity before persisting the IPv6 rules.'
    exit 0
fi

if is_on "${SSH_CLOSED_HONEYPOT:-no}"; then
    iptables -P INPUT DROP
fi
iptables -F
iptables -X
iptables -P INPUT DROP
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
if is_on "${SSH_CLOSED_HONEYPOT:-no}"; then
    iptables -N TARASEC_SSH_GOOGLE
    iptables -A TARASEC_SSH_GOOGLE -p tcp -j REJECT --reject-with tcp-reset
    iptables -I INPUT 1 -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW -j TARASEC_SSH_GOOGLE
fi

IS_GATEWAY="${IS_GATEWAY:-0}"
LAN_INTERFACE="${LAN_INTERFACE:-wg0}"
CONTROL_INTERFACE="${CONTROL_INTERFACE:-wt0}"
CONTROL_CIDR="${CONTROL_CIDR:-${NETBIRD_CIDR:-100.68.0.0/16}}"
HOTSPOT_ALLOWED_CONTROL_NODES="${HOTSPOT_ALLOWED_CONTROL_NODES:-${HOTSPOT_ALLOWED_NETBIRD_NODES:-}}"
HOTSPOT_ALLOWED_CONTROL_TCP_PORTS="${HOTSPOT_ALLOWED_CONTROL_TCP_PORTS:-${HOTSPOT_ALLOWED_NETBIRD_TCP_PORTS:-80,443}}"
DEMO_NODE="${DEMO_NODE:-0}"
DEMO_NODES="${DEMO_NODES:-$HOTSPOT_ALLOWED_CONTROL_NODES}"

if [ "$IS_GATEWAY" = "1" ]; then
    # A FORWARD policy and forwarding rules are ineffective while the kernel
    # forwarding switch is disabled. Enable it immediately for this gateway.
    sysctl -w net.ipv4.ip_forward=1 >/dev/null
    # Internet NAT, and NAT to the control network for LAN_CONTROL_SOURCES, in
    # TARASEC_GATEWAY_NAT (firewall_interfaces.sh). The VPN input guard keeps it.
    while iptables -t nat -D POSTROUTING -o "$WAN_INTERFACE" -j MASQUERADE 2>/dev/null; do :; done
    nat_status=0
    tarasec_apply_gateway_nat || nat_status=$?
    (( nat_status == 0 || nat_status == 10 )) || exit 1
    iptables -A FORWARD -i "$LAN_INTERFACE" -o "$WAN_INTERFACE" -j ACCEPT
    iptables -A FORWARD -i "$WAN_INTERFACE" -o "$LAN_INTERFACE" \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
fi

iptables -A INPUT -i lo -j ACCEPT

# If the TaraSec hotspot is installed, its local captive services must remain
# reachable even when the TaraSec host firewall has a default DROP policy.
# Restrict these openings to the configured hotspot interface only.
HOTSPOT_IF=""
HOTSPOT_IP=""
if [ -r /etc/tarasec/hotspot-dns.conf ]; then
    # shellcheck disable=SC1091
    source /etc/tarasec/hotspot-dns.conf
fi
if [ -n "${HOTSPOT_IF:-}" ] && ip link show "$HOTSPOT_IF" >/dev/null 2>&1; then
    iptables -A INPUT -i "$HOTSPOT_IF" -p udp --dport 53 -j ACCEPT
    iptables -A INPUT -i "$HOTSPOT_IF" -p tcp --dport 53 -j ACCEPT
    iptables -A INPUT -i "$HOTSPOT_IF" -p udp --dport 67 -j ACCEPT
    iptables -A INPUT -i "$HOTSPOT_IF" -p tcp --dport 2050 -j ACCEPT
    iptables -A INPUT -i "$HOTSPOT_IF" -p tcp --dport 8080 -j ACCEPT
fi

# Hotspot clients keep ordinary Internet forwarding over WAN_INTERFACE, but
# may reach control-network partners through CONTROL_INTERFACE only on the
# explicitly approved demo nodes/ports.
if [ -n "${HOTSPOT_IF:-}" ] &&
   ip link show "$HOTSPOT_IF" >/dev/null 2>&1 &&
   ip link show "$CONTROL_INTERFACE" >/dev/null 2>&1; then
    IFS=',' read -ra DEMO_NODE_LIST <<< "$DEMO_NODES"
    IFS=',' read -ra DEMO_TCP_PORTS <<< "$HOTSPOT_ALLOWED_CONTROL_TCP_PORTS"

    # The existing DBSERVER setting is the app's central HTTP API/control
    # service.  Permit those web requests without advertising the server as a
    # demo receiver and without opening the database port itself.
    if [ -n "${DBSERVER:-}" ]; then
        for PORT in "${DEMO_TCP_PORTS[@]}"; do
            PORT="${PORT//[[:space:]]/}"
            [ -z "$PORT" ] && continue
            if ! valid_port "$PORT"; then
                echo "Invalid HOTSPOT_ALLOWED_CONTROL_TCP_PORTS entry: $PORT" >&2
                exit 1
            fi
            iptables -A FORWARD -i "$HOTSPOT_IF" -o "$CONTROL_INTERFACE" \
                -d "$DBSERVER" -p tcp --dport "$PORT" -j ACCEPT
        done
    fi

    for NODE_IP in "${DEMO_NODE_LIST[@]}"; do
        NODE_IP="${NODE_IP//[[:space:]]/}"
        [ -z "$NODE_IP" ] && continue
        for PORT in "${DEMO_TCP_PORTS[@]}"; do
            PORT="${PORT//[[:space:]]/}"
            [ -z "$PORT" ] && continue
            if ! valid_port "$PORT"; then
                echo "Invalid HOTSPOT_ALLOWED_CONTROL_TCP_PORTS entry: $PORT" >&2
                exit 1
            fi
            iptables -A FORWARD -i "$HOTSPOT_IF" -o "$CONTROL_INTERFACE" \
                -d "$NODE_IP" -p tcp --dport "$PORT" -j ACCEPT
        done
    done

    iptables -A FORWARD -i "$HOTSPOT_IF" -o "$CONTROL_INTERFACE" \
        -d "$CONTROL_CIDR" \
        -m limit --limit "${MAX_LOGS_PER_MIN}/min" --limit-burst "$MAX_BURSTS" \
        -j LOG --log-prefix "TARASEC_HS_CONTROL_DENIED: " --log-level 5
    iptables -A FORWARD -i "$HOTSPOT_IF" -o "$CONTROL_INTERFACE" \
        -d "$CONTROL_CIDR" -j DROP
fi

if is_on "$SSH_RECOVERY_PROTECT" && [ -n "$SSH_RECOVERY_SOURCES" ]; then
    add_source_rules "$SSH_RECOVERY_SOURCES" "$SSH_PORT"
fi

if [ "${ALLOW_SSH:-1}" = "1" ]; then
    if [ -n "$SSH_ALLOWED_SOURCES" ]; then
        add_source_rules "$SSH_ALLOWED_SOURCES" "$SSH_PORT"
        iptables -A INPUT -p tcp --dport "$SSH_PORT" \
            -m limit --limit "${MAX_LOGS_PER_MIN}/min" --limit-burst "$MAX_BURSTS" \
            -j LOG --log-prefix "TARASEC_SSH_DENIED_${NODE}: " --log-level 4
        iptables -A INPUT -p tcp --dport "$SSH_PORT" -j REJECT --reject-with tcp-reset
    else
        iptables -A INPUT -p tcp --dport "$SSH_PORT" -j ACCEPT
    fi
else
    iptables -A INPUT -p tcp --dport "$SSH_PORT" \
        -m limit --limit "${MAX_LOGS_PER_MIN}/min" --limit-burst "$MAX_BURSTS" \
        -j LOG --log-prefix "TARASEC_SSH_DISABLED_${NODE}: " --log-level 4
    iptables -A INPUT -p tcp --dport "$SSH_PORT" -j REJECT --reject-with tcp-reset
fi

if is_on "${SSH_CLOSED_HONEYPOT:-no}"; then
    : # The MFA-aware route module reconciles NAT after both filter policies exist.
elif is_on "$SSH_HONEYPOT"; then
    # Redirect only connections addressed to this machine. Forwarded/NAT
    # traffic is excluded by --dst-type LOCAL.
    iptables -t nat -N TARASEC_SSH_HONEYPOT 2>/dev/null || iptables -t nat -F TARASEC_SSH_HONEYPOT
    while iptables -t nat -D PREROUTING -p tcp -m addrtype --dst-type LOCAL -j TARASEC_SSH_HONEYPOT 2>/dev/null; do :; done
    iptables -t nat -A PREROUTING -p tcp -m addrtype --dst-type LOCAL -j TARASEC_SSH_HONEYPOT
    iptables -t nat -A TARASEC_SSH_HONEYPOT -p tcp --dport "$SSH_HONEYPOT_PORT" -j RETURN
    if [ "$SSH_HONEYPOT_DEMO_PORT" != "0" ] && [ "$SSH_HONEYPOT_DEMO_PORT" != "$SSH_HONEYPOT_PORT" ]; then
        iptables -t nat -A TARASEC_SSH_HONEYPOT -p tcp --dport "$SSH_HONEYPOT_DEMO_PORT" -j RETURN
    fi
    for PORT_SPEC in "${SSH_HONEYPOT_PORT_SPECS[@]}"; do
        [ "$PORT_SPEC" = "$SSH_HONEYPOT_PORT" ] && continue
        [ "$SSH_HONEYPOT_DEMO_PORT" != "0" ] && [ "$PORT_SPEC" = "$SSH_HONEYPOT_DEMO_PORT" ] && continue
        iptables -t nat -A TARASEC_SSH_HONEYPOT -p tcp --dport "${PORT_SPEC/-/:}" \
            -j REDIRECT --to-ports "$SSH_HONEYPOT_PORT"
    done
    iptables -A INPUT -p tcp --dport "$SSH_HONEYPOT_PORT" -j ACCEPT
    if [ "$SSH_HONEYPOT_DEMO_PORT" != "0" ] && [ "$SSH_HONEYPOT_DEMO_PORT" != "$SSH_HONEYPOT_PORT" ]; then
        iptables -A INPUT -p tcp --dport "$SSH_HONEYPOT_DEMO_PORT" -j ACCEPT
    fi
else
    while iptables -t nat -D PREROUTING -p tcp -m addrtype --dst-type LOCAL -j TARASEC_SSH_HONEYPOT 2>/dev/null; do :; done
    iptables -t nat -F TARASEC_SSH_HONEYPOT 2>/dev/null || true
    iptables -t nat -X TARASEC_SSH_HONEYPOT 2>/dev/null || true
fi

iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

if [ "$ALLOW_WEB" = "1" ]; then
    iptables -A INPUT -p tcp --dport 80 -j ACCEPT
    iptables -A INPUT -p tcp --dport 443 -j ACCEPT
fi

IFS=',' read -ra PORTS <<< "$TCP_PORTS"
for PORT in "${PORTS[@]}"; do
    PORT="${PORT//[[:space:]]/}"
    # The general service list must not bypass the separate SSH policy.
    [[ -z "$PORT" || "$PORT" == "$SSH_PORT" ]] && continue
    iptables -A INPUT -p tcp --dport "$PORT" -j ACCEPT
done
IFS=',' read -ra PORTS <<< "$UDP_PORTS"
for PORT in "${PORTS[@]}"; do [ -n "$PORT" ] && iptables -A INPUT -p udp --dport "$PORT" -j ACCEPT; done

if [ "${ALLOW_PING:-1}" = "1" ]; then
    iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT
fi

iptables -A INPUT \
    -m limit --limit "${MAX_LOGS_PER_MIN}/min" \
    --limit-burst "$MAX_BURSTS" \
    -j LOG --log-prefix "TARASEC_${NODE}: " --log-level 5
iptables -A INPUT -j DROP

tarasec_ipv6_apply

if [[ "$SSH_POLICY_RECONCILE" == 1 ]]; then
    # The parent holds the window lock; do not acquire it a second time.
    python3 - <<'RECONCILE_DECOYS'
import sys
sys.path.insert(0, '/usr/local/lib/tarasec')
import ssh_google_window
ssh_google_window.reconcile()
RECONCILE_DECOYS
fi

if ! dpkg-query -W -f='${Status}' netfilter-persistent 2>/dev/null | grep -q "install ok installed" \
    || ! dpkg-query -W -f='${Status}' iptables-persistent 2>/dev/null | grep -q "install ok installed"; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y netfilter-persistent iptables-persistent
fi
netfilter-persistent save
if [ ! -s /etc/iptables/rules.v4 ]; then
    echo "netfilter-persistent did not save IPv4 firewall rules to /etc/iptables/rules.v4; install iptables-persistent and inspect the save output." >&2
    exit 1
fi

# Keep a scoped guard in front of NetBird's broad local-input rule after both
# gateway and node firewall setup. The guard does not flush existing rules.
bash "$(dirname -- "${BASH_SOURCE[0]}")/install_vpn_input_guard.sh"
configure_log_forwarding

