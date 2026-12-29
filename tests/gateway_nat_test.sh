#!/usr/bin/env bash
# tarasec_apply_gateway_nat against a stand-in iptables that keeps the nat table in a file.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"
cat >"$t/bin/iptables" <<'STUB'
#!/bin/bash
# nat table only; rules stored as lines "chain<TAB>rule".
db="$FAKE_DIR/nat.rules"; touch "$db"
args=(); while (($#)); do case $1 in -w) shift ;; -t) shift 2 ;; *) args+=("$1"); shift ;; esac; done
set -- "${args[@]}"
op=$1; chain=$2; shift 2
case $op in
  -N) grep -q "^:$chain$" "$db" && exit 1; echo ":$chain" >>"$db" ;;
  -A) printf '%s\t%s\n' "$chain" "$*" >>"$db" ;;
  -I) shift; printf '%s\t%s\n' "$chain" "$*" | cat - "$db" >"$db.t"; mv "$db.t" "$db" ;;
  -C) grep -qxF "$chain	$*" "$db" ;;
  -D) line=$(grep -nxF "$chain	$*" "$db" | head -1 | cut -d: -f1); [[ -n $line ]] || exit 1; sed -i "${line}d" "$db" ;;
  -S) grep -q "^:$chain$" "$db" || exit 1; echo "-N $chain"; awk -F'\t' -v c="$chain" '$1==c {print "-A " c " " $2}' "$db" ;;
esac
STUB
cat >"$t/bin/iptables-restore" <<'STUB'
#!/bin/bash
# Accepts only "*nat / -F <chain> / -A <chain> ... / COMMIT" with --noflush.
[[ " $* " == *" --noflush "* ]] || { echo "restore without --noflush" >&2; exit 1; }
db="$FAKE_DIR/nat.rules"; touch "$db"; echo restore >>"$FAKE_DIR/calls"
while read -r op chain rest; do
  case $op in
    -F) grep -v "^$chain	" "$db" >"$db.t" || true; mv "$db.t" "$db" ;;
    -A) printf '%s\t%s\n' "$chain" "$rest" >>"$db" ;;
  esac
done
STUB
chmod +x "$t/bin/iptables" "$t/bin/iptables-restore"
export FAKE_DIR="$t" PATH="$t/bin:$PATH"
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got '$2', expected '$3'"; exit 1; }; }
apply() {   # prints the helper's return code
    bash -c 'set -euo pipefail; source "$1"; source "$2/misc/firewall_interfaces.sh"
             rc=0; tarasec_apply_gateway_nat || rc=$?; echo "$rc"' _ "$t/fw.conf" "$root" 2>"$t/err"
}
chain() { awk -F'\t' '$1=="TARASEC_GATEWAY_NAT" {print $2}' "$t/nat.rules" | paste -sd'|'; }

printf 'IS_GATEWAY=0\nWAN_INTERFACE=enp1s0\nLAN_CONTROL_SOURCES=10.100.0.0/16\n' >"$t/fw.conf"
is 'a node gets no gateway NAT' "$(apply)" 0
is 'nothing written on a node' "$( [[ -s $t/nat.rules ]] && echo written || echo none)" none

cat >"$t/fw.conf" <<'EOF'
IS_GATEWAY=1
WAN_INTERFACE=enp1s0
CONTROL_INTERFACE=wt0
LAN_CONTROL_SOURCES="10.100.0.0/16, 10.47.0.9"
EOF
is 'first run writes the chain' "$(apply)" 10
is 'Internet NAT and control NAT for each listed source' "$(chain)" \
    '-o enp1s0 -j MASQUERADE|-s 10.100.0.0/16 -d 100.68.0.0/16 -o wt0 -j MASQUERADE|-s 10.47.0.9/32 -d 100.68.0.0/16 -o wt0 -j MASQUERADE'
is 'hooked into POSTROUTING' "$(grep -c $'^POSTROUTING\t-j TARASEC_GATEWAY_NAT$' "$t/nat.rules")" 1

rm -f "$t/calls"
is 'an unchanged chain is left alone' "$(apply)" 0
is 'no rewrite when current' "$( [[ -e $t/calls ]] && echo rewritten || echo untouched)" untouched

# Something flushed the nat table after boot (the reason the guard re-checks).
: >"$t/nat.rules"
is 'a wiped nat table is restored' "$(apply)" 10
is 'restored chain is complete' "$(chain | tr '|' '\n' | wc -l | tr -d ' ')" 3
is 'hook restored once' "$(grep -c $'^POSTROUTING\t-j TARASEC_GATEWAY_NAT$' "$t/nat.rules")" 1

sed -i '/LAN_CONTROL_SOURCES/d' "$t/fw.conf"
is 'removing the setting rewrites the chain' "$(apply)" 10
is 'without LAN_CONTROL_SOURCES only Internet NAT stays' "$(chain)" '-o enp1s0 -j MASQUERADE'

printf 'IS_GATEWAY=1\nWAN_INTERFACE=enp1s0\nCONTROL_INTERFACE=wt0\nLAN_CONTROL_SOURCES="10.100.0.0/16;reboot"\n' >"$t/fw.conf"
is 'an invalid source is refused' "$(apply)" 1
grep -q 'Invalid LAN_CONTROL_SOURCES entry' "$t/err" && echo 'ok - the refusal names the setting' ||
    { echo 'FAIL - no error message'; exit 1; }
