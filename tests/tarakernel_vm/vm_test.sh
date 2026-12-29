#!/bin/bash
# tarakernel runtime test. Run INSIDE a disposable Linux VM, as root:
#
#   sudo ./vm_test.sh <path-to-tarakernel-source> [label]
#
# Builds the module from the given source, routes traffic between two network
# namespaces through this host (so PRE_ROUTING, FORWARD and POST_ROUTING all
# see it), and checks: netlink sender privilege, malformed/fuzzed packets,
# kernel memory per forwarded packet, normal traffic and load/unload cycles.
#
# A failing check prints FAIL and the script exits 1. The module is loaded
# into the running kernel: never run this on a router or any machine you need.
# See README.md.

set -u
SRC=${1:?usage: sudo ./vm_test.sh <tarakernel-source-dir> [label]}
LABEL=${2:-$(basename "$(cd "$SRC/.." && pwd)")}
HERE=$(cd "$(dirname "$0")" && pwd)
BUILD=/tmp/tarakernel-vm-test-$$
NL="python3 $HERE/nlsend.py"
LEAK_LIMIT_BYTES=8      # kernel memory growth allowed per forwarded packet
FAILS=0

pass() { echo "   PASS  $*"; }
fail() { echo "   FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { if [ "$1" = 1 ]; then pass "$2"; else fail "$2"; fi; }

# Kernel-log patterns that mean the kernel detected a bug.
OOPS='BUG:|Oops|general protection|WARNING:|Call Trace|refcount_t|list_del corruption|double free|use-after-free|kernel NULL'
kernel_clean() {
    local n; n=$(dmesg | grep -Ec "$OOPS")
    check $(( n == 0 )) "$1: no kernel errors in log (found $n)"
    [ "$n" -gt 0 ] && dmesg | grep -E -m5 -A4 "$OOPS" | sed 's/^/         /'
}
sunreclaim_kb() { awk '/SUnreclaim/ {print $2}' /proc/meminfo; }
forwarded() { awk '/^Ip:/ {getline; print $7}' /proc/net/snmp; }
dmesg_count() { dmesg | grep -c "$1"; }

# Taralink-format configuration (see taralink/module_send_configuration.c).
# SETUP: myIP^internalIP^netmask^blockLevel^sshThreshold^adminSshPort^showBits^dontDmesgIPs^
CFG_PLAIN="CONFIG 1|SETUP|0A010001^0A010001^FFFFFF00^5^5^0016^00^127.0.0.2^|EOF"
# Same, plus 10.2.0.2 as partner and doTagging|doReportTraffic (0x1800).
CFG_PARTNER="CONFIG 2|SETUP|0A010001^0A010001^FFFFFF00^5^5^0016^1800^127.0.0.2^|PARTNER|0A020002:FFFFFFFF^|EOF"

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 2; }
for tool in make gcc python3 hping3 iperf3 ip; do
    command -v $tool >/dev/null || { echo "missing $tool. Install with:"
        echo "  apt-get install -y build-essential linux-headers-\$(uname -r) python3-scapy iperf3 hping3"; exit 2; }
done
python3 -c 'import scapy' 2>/dev/null || { echo "missing python3-scapy"; exit 2; }
[ -d /lib/modules/$(uname -r)/build ] || { echo "missing kernel headers: apt-get install -y linux-headers-$(uname -r)"; exit 2; }
lsmod | grep -q '^tarakernel' && { echo "tarakernel is already loaded; unload it first"; exit 2; }

echo "################ tarakernel VM test: $LABEL ################"
echo "kernel $(uname -r)"

echo "== build"
rm -rf "$BUILD"; cp -r "$SRC" "$BUILD"
sed -i 's/\r$//' "$BUILD"/*.c "$BUILD"/*.h "$BUILD"/Makefile   # tolerate CRLF checkouts
if make -C /lib/modules/$(uname -r)/build M="$BUILD" modules > "$BUILD/build.log" 2>&1; then
    pass "build ($(grep -c 'warning:' "$BUILD/build.log") warnings)"
else
    fail "build"; grep -m10 'error' "$BUILD/build.log"; exit 1
fi
KO=$BUILD/tarakernel.ko

# insmod does not load dependencies; on a router the firewall rules load it.
modprobe nf_conntrack
dmesg -C

# ns1 (10.1.0.2) <-> host <-> ns2 (10.2.0.2): traffic between them is forwarded.
for i in 1 2; do
    ip netns del tkns$i 2>/dev/null; ip link del tkveth$i 2>/dev/null
    ip netns add tkns$i
    ip link add tkveth$i type veth peer name eth0 netns tkns$i
    ip addr add 10.$i.0.1/24 dev tkveth$i; ip link set tkveth$i up
    ip -n tkns$i addr add 10.$i.0.2/24 dev eth0
    ip -n tkns$i link set eth0 up; ip -n tkns$i link set lo up
    ip -n tkns$i route add default via 10.$i.0.1
done
sysctl -qw net.ipv4.ip_forward=1
cleanup() {
    pkill -f 'iperf3 -s' 2>/dev/null
    lsmod | grep -q '^tarakernel' && rmmod tarakernel
    for i in 1 2; do ip netns del tkns$i 2>/dev/null; done
    rm -rf "$BUILD"
}
trap cleanup EXIT

echo "== T1 load"
if insmod "$KO"; then pass "module loads"; else fail "module loads"; exit 1; fi
sleep 1

echo "== T2 netlink control channel"
# The unprivileged sender needs a copy it can read (home directories may not be).
install -m 0755 "$HERE/nlsend.py" "$BUILD/nlsend.py"
chmod 0755 "$BUILD"
if sudo -u nobody python3 "$BUILD/nlsend.py" "$CFG_PLAIN" >/dev/null; then
    sleep 1
    check $(( $(dmesg_count 'Configuration received set to: Received') == 0 )) \
        "CONFIG from an unprivileged user is not applied"
else
    fail "CONFIG from an unprivileged user: could not send the test message"
fi
$NL "$CFG_PLAIN" align4 >/dev/null; sleep 1
check $(( $(dmesg_count 'Configuration received set to: Received') >= 1 )) \
    "CONFIG from root is applied, also with strlen%4==0 and no NUL (as taralink sends)"
$NL "request_tarakernel_status" >/dev/null; $NL "x" >/dev/null
before=$(dmesg_count 'Configuration received set to')
$NL "CONFIG 9|$(head -c 70000 /dev/zero | tr '\0' A)|EOF" >/dev/null; sleep 1
check $(( $(dmesg_count 'Configuration received set to') == before )) \
    "70 KB netlink payload is rejected, not parsed"
kernel_clean "T2"

echo "== T3 malformed and fuzzed packets, to the host and through it"
ip netns exec tkns1 python3 "$HERE/fuzz.py" 10.1.0.1 10.2.0.2 | sed 's/^/   /'
sleep 1
kernel_clean "T3"

echo "== T4 kernel memory per forwarded packet (15 s floods)"
$NL "$CFG_PLAIN" >/dev/null; sleep 1
for proto in "-S -p 80" "--udp -p 53" "--icmp"; do
    m0=$(sunreclaim_kb); f0=$(forwarded)
    ip netns exec tkns1 timeout 15 hping3 --flood $proto 10.2.0.2 >/dev/null 2>&1
    sleep 2
    df=$(( $(forwarded) - f0 )); dm=$(( $(sunreclaim_kb) - m0 ))
    per=$(awk -v m=$dm -v f=$df 'BEGIN { printf "%.1f", (f > 0 ? m * 1024 / f : 0) }')
    ok=$(awk -v p=$per -v l=$LEAK_LIMIT_BYTES -v f=$df 'BEGIN { print (f > 100000 && p < l) ? 1 : 0 }')
    check $ok "hping3 $proto: $df packets forwarded, SUnreclaim +${dm} kB = $per bytes/packet (limit $LEAK_LIMIT_BYTES)"
done
kernel_clean "T4"

echo "== T5 normal traffic with a partner and tagging/reporting enabled"
$NL "$CFG_PARTNER" >/dev/null; sleep 1
loss=$(ip netns exec tkns1 ping -c 5 -i 0.2 -q 10.2.0.2 | grep -o '[0-9]*% packet loss')
check $([ "$loss" = "0% packet loss" ] && echo 1 || echo 0) "forwarded ping to partner: $loss"
ip netns exec tkns2 iperf3 -s -1 -D; sleep 1
rate=$(ip netns exec tkns1 iperf3 -c 10.2.0.2 -t 5 2>&1 | awk '/receiver/ {print $7, $8}')
check $([ -n "$rate" ] && echo 1 || echo 0) "TCP to partner (iperf3, 5 s): ${rate:-failed}"
loss=$(ip netns exec tkns1 ping -c 5 -i 0.2 -q 10.1.0.1 | grep -o '[0-9]*% packet loss')
check $([ "$loss" = "0% packet loss" ] && echo 1 || echo 0) "ping to the host itself: $loss"
kernel_clean "T5"

echo "== T7 protected ports against an infected LAN unit"
"$HERE/protected_ports.sh"; FAILS=$((FAILS + $?))
kernel_clean "T7"

echo "== T6 unload and 20 load/unload cycles"
rmmod tarakernel && pass "unload" || fail "unload"
ok=0
for i in $(seq 20); do insmod "$KO" && sleep 0.3 && rmmod tarakernel && ok=$((ok + 1)); done
check $(( ok == 20 )) "load/unload cycles: $ok/20"
kernel_clean "T6"

echo "################ $LABEL: $FAILS failed check(s) ################"
[ "$FAILS" = 0 ]
