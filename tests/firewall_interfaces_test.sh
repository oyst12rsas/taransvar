#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"
cat >"$t/bin/ip" <<'SH'
#!/usr/bin/env bash
if [[ "$1 $2 $3" == "-4 route show" ]]; then
    printf 'default via 192.0.2.1 dev %s\n' "${DEFAULT_WAN:-enp3s0}"
fi
SH
chmod +x "$t/bin/ip"
export PATH="$t/bin:$PATH"
check() {
    local config="$1" expected_wan="$2" expected_control="$3" result
    result=$(bash -c 'source "$1"; source "$2/misc/firewall_interfaces.sh"; tarasec_resolve_firewall_interfaces; printf "%s %s" "$WAN_INTERFACE" "$CONTROL_INTERFACE"' _ "$config" "$root")
    [[ "$result" == "$expected_wan $expected_control" ]] || {
        echo "FAIL: $config resolved to $result, expected $expected_wan $expected_control" >&2; exit 1;
    }
    echo "ok - $config => WAN $expected_wan, Control $expected_control"
}
printf 'WAN_INTERFACE="wt0"\n' >"$t/legacy.conf"
check "$t/legacy.conf" enp3s0 wt0
printf 'WAN_INTERFACE="eno2"\nCONTROL_INTERFACE="wt1"\n' >"$t/current.conf"
check "$t/current.conf" eno2 wt1
printf 'CONTROL_INTERFACE="wt2"\n' >"$t/control-only.conf"
check "$t/control-only.conf" enp3s0 wt2
