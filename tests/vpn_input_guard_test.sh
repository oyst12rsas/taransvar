#!/usr/bin/env bash
# The NetBird input guard against stand-in iptables/ip6tables that keep rules in files.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin" "$t/etc/rsyslog.d" "$t/etc/apache2/conf-enabled"
cat >"$t/bin/fakeipt" <<'STUB'
#!/bin/bash
# Minimal iptables: -N -F -A -I -C -D -S on chains stored as lines "chain<TAB>rule".
db="$FAKE_DIR/$(basename "$0").rules"; touch "$db"
op=$1; chain=$2; shift 2
case $op in
  -N) grep -q "^:$chain$" "$db" && exit 1; echo ":$chain" >>"$db" ;;
  -F) grep -v "^$chain	" "$db" >"$db.t" || true; mv "$db.t" "$db" ;;
  -A) printf '%s\t%s\n' "$chain" "$*" >>"$db" ;;
  -I) pos=$1; shift; rule="$*"; awk -F'\t' -v c="$chain" -v p="$pos" -v r="$rule" '
        $1==c {n++; if (n==p && !done) {print c "\t" r; done=1}} {print}
        END {if (!done) print c "\t" r}' "$db" >"$db.t"; mv "$db.t" "$db" ;;
  -C) grep -qxF "$chain	$*" "$db" ;;
  -D) line=$(grep -nxF "$chain	$*" "$db" | head -1 | cut -d: -f1); [[ -n $line ]] || exit 1; sed -i "${line}d" "$db" ;;
  -S) echo "-P $chain DROP"; awk -F'\t' -v c="$chain" '$1==c {print "-A " c " " $2}' "$db" ;;
esac
STUB
chmod +x "$t/bin/fakeipt"; ln -s fakeipt "$t/bin/iptables"; ln -s fakeipt "$t/bin/ip6tables"
printf '#!/bin/bash\nexit 0\n' >"$t/bin/ip"; chmod +x "$t/bin/ip"
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got '$2', expected '$3'"; exit 1; }; }
export FAKE_DIR="$t" PATH="$t/bin:$PATH" TARASEC_ETC_ROOT="$t/etc" TARASEC_GUARD_LOCK="$t/lock" \
    TARASEC_FIREWALL_CONFIG="$t/fw.conf" TARASEC_MANAGER_CONFIG="$t/none"
guard() { bash "$root/misc/tarasec-vpn-input-guard.sh" >/dev/null; }
accepts() { awk -F'\t' '$1=="TARASEC_VPN_INPUT" && /ACCEPT/ && /dport/ {print}' "$t/$1.rules" \
    | grep -oE -- '-p (tcp|udp) --dport [0-9:]+' | awk '{print $2 "/" $4}' | sort -t/ -k1,1 -k2n | paste -sd' '; }
has_denied_log() { grep -qF $'TARASEC_VPN_INPUT\t-m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix TARASEC_CONTROL_DENIED:  --log-level 5' "$t/$1.rules"; }
fresh() { rm -f "$t"/*.rules; for f in iptables ip6tables; do
    printf 'INPUT\t-p tcp -m tcp --dport 4810 -j TARASEC_SSH_GOOGLE\nINPUT\t-i wt0 -j ACCEPT\nINPUT\t-i lo -j ACCEPT\n' >"$t/$f.rules"; done; }

printf 'SSH_PORT=4810\n' >"$t/fw.conf"
fresh; guard
is 'broad IPv4 acceptance removed' "$(grep -c $'^INPUT\t-i wt0 -j ACCEPT$' "$t/iptables.rules" || true)" 0
is 'broad IPv6 acceptance removed' "$(grep -c $'^INPUT\t-i wt0 -j ACCEPT$' "$t/ip6tables.rules" || true)" 0
is 'guard sits after the SSH gate' "$(awk -F'\t' '$1=="INPUT"{print $2}' "$t/iptables.rules" | sed -n 2p)" '-i wt0 -j TARASEC_VPN_INPUT'
is 'node default: SSH, web, taralink and syslog UDP' "$(accepts iptables)" 'tcp/80 tcp/443 tcp/4810 udp/514 udp/5551 udp/5552'
is 'rate-limited IPv4 log precedes the deny drop' "$(awk -F'\t' '$1=="TARASEC_VPN_INPUT" {print $2}' "$t/iptables.rules" | tail -n 2 | paste -sd'|')" \
    '-m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix TARASEC_CONTROL_DENIED:  --log-level 5|-j DROP'
if has_denied_log ip6tables; then echo 'ok - rate-limited IPv6 denied traffic is logged'; else echo 'FAIL - IPv6 denied traffic is not logged'; exit 1; fi

touch "$t/etc/rsyslog.d/30-tarasec-db-receiver.conf" "$t/etc/apache2/conf-enabled/tarasec-hotspot-registration.conf"
fresh; guard
is 'central server: syslog receiver and hotspot listener ports too' "$(accepts iptables)" \
    'tcp/80 tcp/443 tcp/514 tcp/4810 tcp/5514 tcp/8091 udp/514 udp/5551 udp/5552'
is 'same ports for IPv6' "$(accepts ip6tables)" "$(accepts iptables)"

printf 'SSH_PORT=4810\nUDP_PORTS=9999\n' >"$t/fw.conf"
fresh; guard
is 'an explicit UDP_PORTS replaces the default' "$(accepts iptables | grep -o 'udp/[0-9]*' | paste -sd' ')" 'udp/9999'

# A port range used to crash the guard (valid_port replaced BASH_REMATCH under set -u)
# and was passed to iptables as lo-hi; iptables needs lo:hi.
printf 'SSH_PORT=4810\nTCP_PORTS=6000-6010\nSSH_HONEYPOT=on\nSSH_HONEYPOT_PORTS=22,2222-2224\n' >"$t/fw.conf"
fresh
if bash "$root/misc/tarasec-vpn-input-guard.sh" >/dev/null 2>"$t/err"; then
    echo "ok - port ranges do not crash the guard"
else
    echo "FAIL - port ranges crash the guard: $(cat "$t/err")"; exit 1
fi
is 'port ranges use the iptables lo:hi form' "$(accepts iptables | grep -oE 'tcp/[0-9]+:[0-9]+' | paste -sd' ')" 'tcp/2222:2224 tcp/6000:6010'
is 'broad acceptance removed with ranges configured' "$(grep -c $'^INPUT\t-i wt0 -j ACCEPT$' "$t/ip6tables.rules" || true)" 0
printf 'SSH_PORT=4810\nTCP_PORTS=7000-6000\n' >"$t/fw.conf"
fresh
is 'a reversed range is refused' "$(bash "$root/misc/tarasec-vpn-input-guard.sh" 2>&1 >/dev/null | grep -c 'Invalid tcp port range' || true)" 1
printf 'SSH_PORT=4810\n' >"$t/fw.conf"

# Decoy ports and the closed SSH port are redirected in nat PREROUTING to the honeypot,
# so the filter chain sees the honeypot's listening port. Without an accept for it, a
# redirected connection over NetBird was dropped and the client hung.
dnat() { awk -F'\t' '$1=="TARASEC_VPN_INPUT" && /--ctstate DNAT/ {print $2}' "$t/$1.rules" | paste -sd'|'; }
printf 'SSH_PORT=4810\nSSH_HONEYPOT=on\nSSH_HONEYPOT_PORTS=1000-5000\n' >"$t/fw.conf"
fresh; guard
is 'redirected connections reach the honeypot on its default port' "$(dnat iptables)" '-p tcp --dport 22 -m conntrack --ctstate DNAT -j ACCEPT'
is 'same for IPv6' "$(dnat ip6tables)" "$(dnat iptables)"
is 'a direct connection to the honeypot port is not opened' \
    "$(awk -F'\t' '$1=="TARASEC_VPN_INPUT" && /--dport 22 / && !/--ctstate DNAT/' "$t/iptables.rules" | wc -l)" 0
printf 'SSH_PORT=4810\nSSH_HONEYPOT=on\nSSH_HONEYPOT_PORT=2022\nSSH_HONEYPOT_PORTS=1000-5000\n' >"$t/fw.conf"
fresh; guard
is 'a configured honeypot port is used' "$(dnat iptables)" '-p tcp --dport 2022 -m conntrack --ctstate DNAT -j ACCEPT'
printf 'SSH_PORT=4810\nSSH_HONEYPOT=off\n' >"$t/fw.conf"
fresh; guard
is 'no honeypot, no redirected accept' "$(dnat iptables)" ''
printf 'SSH_PORT=4810\n' >"$t/fw.conf"

# A long INPUT listing after the wt0 accept: an awk that exits at the first match
# cut "-S" off mid-output, and pipefail then aborted the guard.
fresh
for f in iptables ip6tables; do
    for i in $(seq 1 3000); do printf 'INPUT\t-p ipv6-icmp -m icmp6 --icmpv6-type 128 -m comment --comment pad%s -j ACCEPT\n' "$i"; done >>"$t/$f.rules"
done
if bash "$root/misc/tarasec-vpn-input-guard.sh" >/dev/null 2>"$t/err"; then
    echo "ok - a long INPUT listing does not abort the guard"
else
    echo "FAIL - a long INPUT listing aborts the guard: $(head -c 300 "$t/err")"; exit 1
fi
is 'guard placed before the wt0 accept it replaces' "$(awk -F'\t' '$1=="INPUT"{print $2}' "$t/ip6tables.rules" | sed -n 2p)" '-i wt0 -j TARASEC_VPN_INPUT'
is 'broad acceptance removed with a long listing' "$(grep -c $'^INPUT\t-i wt0 -j ACCEPT$' "$t/ip6tables.rules" || true)" 0

fresh; guard & guard & guard; wait
is 'runs at the same time do not interleave the chain' \
    "$(awk -F'\t' '$1=="TARASEC_VPN_INPUT"{print $2}' "$t/iptables.rules" | sort | uniq -d | wc -l)" 0

fresh; guard; guard
is 'running again changes nothing' "$(grep -c $'^INPUT\t-i wt0 -j TARASEC_VPN_INPUT$' "$t/iptables.rules")" 1

# Upgrade (--automatic) installs the guard only where automatic firewall fixes are allowed.
decide() { TARASEC_GUARD_DRY_RUN=1 TARASEC_DEPLOYMENT_MODE_FILE="$t/mode" \
    bash "$root/misc/install_vpn_input_guard.sh" "$@" | grep -c 'would install' || true; }
rm -f "$t/mode"; printf 'SSH_PORT=4810\n' >"$t/fw.conf"
is 'mode not set, setting not set: no automatic fix' "$(decide --automatic)" 0
echo production >"$t/mode"
is 'production, setting not set: no automatic fix' "$(decide --automatic)" 0
echo demo >"$t/mode"
is 'demo, setting not set: automatic fix' "$(decide --automatic)" 1
printf 'AUTO_FIREWALL_FIXES=no\n' >>"$t/fw.conf"
is 'demo with AUTO_FIREWALL_FIXES=no: no automatic fix' "$(decide --automatic)" 0
echo production >"$t/mode"; printf 'SSH_PORT=4810\nAUTO_FIREWALL_FIXES="yes"\n' >"$t/fw.conf"
is 'production with AUTO_FIREWALL_FIXES=yes: automatic fix' "$(decide --automatic)" 1
printf 'SSH_PORT=4810\nAUTO_FIREWALL_FIXES=no\n' >"$t/fw.conf"
is 'by hand, the owner installs regardless' "$(decide)" 1
