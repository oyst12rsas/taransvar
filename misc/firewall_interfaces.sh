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
