#!/usr/bin/env bash
# firewall.sh on a node (IS_GATEWAY=0), with stand-in iptables, mysql, guard installer
# and log-forwarding helper. Nothing on this machine is changed.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"
cat >"$t/bin/fakeipt" <<'STUB'
#!/bin/bash
# Minimal iptables: -N -F -X -A -I -C -D -S on chains stored as lines "chain<TAB>rule".
db="$FAKE_DIR/$(basename "$0").rules"; touch "$db"
op=$1; chain=$2; shift 2
case $op in
  -N) grep -q "^:$chain$" "$db" && exit 1; echo ":$chain" >>"$db" ;;
  -F) grep -q "^:$chain$" "$db" || exit 1; grep -v "^$chain	" "$db" >"$db.t" || true; mv "$db.t" "$db" ;;
  -X) grep -q "^:$chain$" "$db" || exit 1; grep -v "^:$chain$" "$db" >"$db.t" || true; mv "$db.t" "$db" ;;
  -A) printf '%s\t%s\n' "$chain" "$*" >>"$db" ;;
  -C) grep -qxF "$chain	$*" "$db" ;;
  -D) line=$(grep -nxF "$chain	$*" "$db" | head -1 | cut -d: -f1); [[ -n $line ]] || exit 1; sed -i "${line}d" "$db" ;;
  -S) [[ $chain == INPUT ]] || grep -q "^:$chain$" "$db" || exit 1
      echo "-P $chain ACCEPT"; awk -F'\t' -v c="$chain" '$1==c {print "-A " c " " $2}' "$db" ;;
esac
STUB
chmod +x "$t/bin/fakeipt"; ln -s fakeipt "$t/bin/iptables"; ln -s fakeipt "$t/bin/ip6tables"
printf '#!/bin/bash\nexit 0\n' >"$t/bin/ip"
# nft: "list table <family> netbird" succeeds only for families listed in FAKE_NFT_NETBIRD.
printf '#!/bin/bash\n[[ " ${FAKE_NFT_NETBIRD:-} " == *" $3 "* && $4 == netbird ]]\n' >"$t/bin/nft"
printf '#!/bin/bash\n[[ "$*" == *is-active* ]] && exit "${FAKE_RSYSLOG_DOWN:-0}"; exit 0\n' >"$t/bin/systemctl"
cat >"$t/bin/mysql" <<'STUB'
#!/bin/bash
case "$*" in
  *isGlobalDbServer*) echo "${FAKE_GLOBAL:-0}" ;;
  *globalDb1ip*) echo "${FAKE_DB1:-100.68.126.0}" ;;
esac
STUB
printf '#!/bin/bash\necho "$@" >>"$FAKE_DIR/forward"\n' >"$t/forward.sh"
printf '#!/bin/bash\necho guard >>"$FAKE_DIR/guard"\n' >"$t/guard.sh"
chmod +x "$t/bin/"* "$t/forward.sh" "$t/guard.sh"
export FAKE_DIR="$t" PATH="$t/bin:$PATH" TARASEC_LOG_FORWARD_HELPER="$t/forward.sh" TARASEC_GUARD_INSTALLER="$t/guard.sh" \
    TARASEC_RSYSLOG_FORWARD_CONF="$t/30-tarasec-forward.conf"
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got '$2', expected '$3'"; exit 1; }; }

fresh() {  # $1: last control-route rule on wt0 in each family
    rm -f "$t"/*.rules "$t/forward" "$t/guard" "$t/30-tarasec-forward.conf"
    for f in iptables ip6tables; do
        printf ':NETBIRD-ACL-INPUT\nINPUT\t-i wt0 -j NETBIRD-ACL-INPUT\n' >"$t/$f.rules"
        printf 'INPUT\t-i wt0 -j %s\n' "$1" >>"$t/$f.rules"
    done
}
run() { bash "$root/misc/firewall.sh" "$t/fw.conf" >"$t/out" 2>"$t/err"; }
printf 'IS_GATEWAY=0\nCONTROL_INTERFACE=wt0\nDBSERVER=100.68.126.0\nSSH_PORT=4563\n' >"$t/fw.conf"

fresh DROP; run
is 'first run on NetBird DROP succeeds' "$(cat "$t/guard")" guard
is 'logs are forwarded to DBSERVER from the config' "$(cat "$t/forward")" 'sensor 100.68.126.0'

# The node timer re-runs firewall.sh every two minutes: an unchanged config is left alone.
sed 's/DB_SERVER/100.68.126.0/g' "$root/misc/rsyslog/30-tarasec-forward.conf.example" >"$t/30-tarasec-forward.conf"
rm -f "$t/forward"; run
is 'unchanged forwarding is not reinstalled (no rsyslog restart)' "$(cat "$t/forward" 2>/dev/null || true)" ''
FAKE_RSYSLOG_DOWN=3 run
is 'forwarding is reinstalled when rsyslog is not running' "$(cat "$t/forward")" 'sensor 100.68.126.0'
sed 's/DB_SERVER/100.68.9.9/g' "$root/misc/rsyslog/30-tarasec-forward.conf.example" >"$t/30-tarasec-forward.conf"
rm -f "$t/forward"; run
is 'forwarding to another server is replaced' "$(cat "$t/forward")" 'sensor 100.68.126.0'

# A guarded node (tomato): the earlier release left a dead log jump behind the guard.
fresh TARASEC_VPN_INPUT
for f in iptables ip6tables; do printf ':TARASEC_NODE_LOG\nTARASEC_NODE_LOG\t-j RETURN\nINPUT\t-i wt0 -j TARASEC_NODE_LOG\n' >>"$t/$f.rules"; done
run || { echo "FAIL - re-run on a guarded node: $(cat "$t/err")"; exit 1; }
echo "ok - re-run on a guarded node succeeds"
is 'old log jump removed' "$(cat "$t/iptables.rules" "$t/ip6tables.rules" | grep -c NODE_LOG || true)" 0

fresh ACCEPT; run; is 'NetBird ACCEPT (IPv6 default) is accepted' "$(cat "$t/guard")" guard

fresh NETBIRD-ACL-INPUT; sed -i '$d' "$t/iptables.rules"
if run; then echo "FAIL - a node without a control-route rule must be refused"; exit 1; fi
echo "ok - refuses without a control-route rule"

# NetBird 0.85 on nftables (roquefort): no iptables NetBird chain, guard already in place.
rm -f "$t"/*.rules "$t/forward" "$t/guard" "$t/30-tarasec-forward.conf"
for f in iptables ip6tables; do printf ':TARASEC_NODE_LOG\nINPUT\t-i wt0 -j TARASEC_VPN_INPUT\nINPUT\t-i wt0 -j TARASEC_NODE_LOG\n' >"$t/$f.rules"; done
FAKE_NFT_NETBIRD="ip ip6" run || { echo "FAIL - nftables NetBird node: $(cat "$t/err")"; exit 1; }
echo "ok - nftables NetBird (no iptables chain) is accepted"
is 'nftables node: old log jump removed' "$(cat "$t/iptables.rules" "$t/ip6tables.rules" | grep -c NODE_LOG || true)" 0
is 'nftables node: logs forwarded' "$(cat "$t/forward")" 'sensor 100.68.126.0'
rm -f "$t"/*.rules; for f in iptables ip6tables; do printf 'INPUT\t-i wt0 -j ACCEPT\n' >"$t/$f.rules"; done
if FAKE_NFT_NETBIRD="ip" run; then echo "FAIL - NetBird missing in one family must be refused"; exit 1; fi
echo "ok - refuses when one family has no NetBird ACL"

fresh DROP; FAKE_GLOBAL=1 run
is 'central DB server does not forward to itself' "$(cat "$t/forward" 2>/dev/null || true)" ''

fresh DROP; FAKE_DB1=100.68.1.1 run
is 'a DBSERVER different from Global DB 1 is reported' "$(grep -c 'differs from Global DB 1' "$t/err")" 1

printf 'IS_GATEWAY=0\nCONTROL_INTERFACE=wt0\nSSH_PORT=4563\n' >"$t/fw.conf"
fresh DROP; run
is 'missing DBSERVER is a warning, not a failure' "$(grep -c 'DBSERVER is not set' "$t/err")" 1

printf 'IS_GATEWAY=0\nCONTROL_INTERFACE=wt0\nDBSERVER=db.example\nSSH_PORT=4563\n' >"$t/fw.conf"
fresh DROP
if run; then echo "FAIL - a non-IPv4 DBSERVER must be refused"; exit 1; fi
echo "ok - a non-IPv4 DBSERVER is refused"
echo "All node firewall checks passed."
