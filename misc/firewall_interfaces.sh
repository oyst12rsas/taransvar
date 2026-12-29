# Resolve the ordinary Internet uplink separately from the control route.
# Source after /etc/tarasecfw.conf; wt0-only WAN_INTERFACE is an old config.
tarasec_resolve_firewall_interfaces() {
    local default_wan=""
    if command -v ip >/dev/null 2>&1; then
        default_wan=$(ip -4 route show default 2>/dev/null | awk 'NR==1 {print $5}')
    fi
    if [[ -z "${CONTROL_INTERFACE:-}" ]]; then
        if [[ "${WAN_INTERFACE:-}" =~ ^(wt[0-9]+|netbird[0-9]*)$ ]]; then
            CONTROL_INTERFACE="$WAN_INTERFACE"
            [[ -z "$default_wan" || "$default_wan" =~ ^(wt[0-9]+|netbird[0-9]*)$ ]] || WAN_INTERFACE="$default_wan"
        else
            CONTROL_INTERFACE=wt0
        fi
    fi
    WAN_INTERFACE="${WAN_INTERFACE:-$default_wan}"
}

# Gateway NAT lives in its own chain so it can be checked and put back without
# touching anything else: firewall.sh applies it, and the one-minute VPN input
# guard puts it back when something has rewritten the nat table after boot.
#   - LAN clients reach the Internet through WAN_INTERFACE.
#   - LAN_CONTROL_SOURCES (comma-separated IPv4 addresses/CIDRs, empty by default)
#     may also reach the control network (CONTROL_CIDR) through CONTROL_INTERFACE.
#     Control peers only answer their own addresses, so these are masqueraded.
# Source after /etc/tarasecfw.conf and tarasec_resolve_firewall_interfaces.
# Returns 0 when nothing had to change, 10 when the chain or its hook was
# (re)written, and 1 on an invalid setting.
tarasec_apply_gateway_nat() {
    [[ "${IS_GATEWAY:-}" == 1 ]] || return 0
    local chain=TARASEC_GATEWAY_NAT control_cidr="${CONTROL_CIDR:-${NETBIRD_CIDR:-100.68.0.0/16}}"
    local cidr_re='^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$'
    local -a desired=() sources=()
    local src current wanted changed=0
    if [[ -n "${WAN_INTERFACE:-}" ]]; then
        [[ "$WAN_INTERFACE" =~ ^[a-zA-Z0-9_.:-]+$ ]] || { echo "Invalid WAN_INTERFACE" >&2; return 1; }
        desired+=("-A $chain -o $WAN_INTERFACE -j MASQUERADE")
    fi
    if [[ -n "${LAN_CONTROL_SOURCES:-}" && "${CONTROL_INTERFACE:-}" != "${WAN_INTERFACE:-}" ]]; then
        [[ "${CONTROL_INTERFACE:-}" =~ ^[a-zA-Z0-9_.:-]+$ ]] || { echo "Invalid CONTROL_INTERFACE" >&2; return 1; }
        [[ "$control_cidr" =~ $cidr_re ]] || { echo "Invalid CONTROL_CIDR=$control_cidr" >&2; return 1; }
        IFS=',' read -ra sources <<< "$LAN_CONTROL_SOURCES"
        for src in "${sources[@]}"; do
            src="${src//[[:space:]]/}"
            [[ -z "$src" ]] && continue
            [[ "$src" =~ $cidr_re ]] || { echo "Invalid LAN_CONTROL_SOURCES entry: $src" >&2; return 1; }
            [[ "$src" == */* ]] || src="$src/32"
            desired+=("-A $chain -s $src -d $control_cidr -o $CONTROL_INTERFACE -j MASQUERADE")
        done
    fi
    iptables -w -t nat -N "$chain" 2>/dev/null || true
    current=$(iptables -w -t nat -S "$chain" | grep -- "^-A $chain " || true)
    wanted=$( ((${#desired[@]})) && printf '%s\n' "${desired[@]}" || true)
    if [[ "$current" != "${wanted%$'\n'}" ]]; then
        { echo '*nat'; echo "-F $chain"; ((${#desired[@]})) && printf '%s\n' "${desired[@]}"; echo COMMIT; } |
            iptables-restore -w --noflush
        changed=1
    fi
    if ! iptables -w -t nat -C POSTROUTING -j "$chain" 2>/dev/null; then
        iptables -w -t nat -I POSTROUTING 1 -j "$chain"
        changed=1
    fi
    (( changed )) && return 10
    return 0
}
