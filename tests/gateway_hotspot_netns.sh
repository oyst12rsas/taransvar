#!/bin/bash
# Every network operation runs in a private namespace. No physical interfaces.
set -euo pipefail
cd "$(dirname "$0")/.."
unshare --net bash -seu <<'LAB'
set -o pipefail
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
}
trap cleanup EXIT
ip link set lo up
sysctl -q -w net.ipv4.ip_forward=1
declare -A peers
link() {
    local nic=$1 subnet=$2 pid
    unshare --net sleep 90 &
    pid=$!
    pids+=("$pid")
    for i in {1..100}; do
        [[ /proc/$$/ns/net -ef /proc/$pid/ns/net ]] || break
        sleep .02
    done
    [[ ! /proc/$$/ns/net -ef /proc/$pid/ns/net ]]
    peers[$nic]=$pid
    ip link add "$nic" type veth peer name testpeer
    ip link set testpeer netns "$pid"
    ip addr add "$subnet.1/24" dev "$nic"
    ip link set "$nic" up
    nsenter -t "$pid" -n ip addr add "$subnet.2/24" dev testpeer
    nsenter -t "$pid" -n ip link set testpeer up
    nsenter -t "$pid" -n ip route add default via "$subnet.1"
}
wifi=wlx088af12de289
link "$wifi" 192.168.50
link wg0 10.100.1
link wt0 100.68.187
link enp1s0 192.168.122
# Documentation address for a public destination on the simulated WAN.
nsenter -t "${peers[enp1s0]}" -n ip addr add 203.0.113.9/32 dev testpeer
ip route add 203.0.113.9/32 via 192.168.122.2
nsenter -t "${peers[wt0]}" -n ip addr add 100.68.187.10/32 dev testpeer
server='import socket, time
listeners=[]
for port in (80,443,8080,4810):
    s=socket.socket()
    s.bind(("0.0.0.0",port))
    s.listen(64)
    listeners.append(s)
time.sleep(85)'
for nic in enp1s0 wg0 wt0; do
    nsenter -t "${peers[$nic]}" -n python3 -c "$server" &
    pids+=("$!")
done
python3 -c "$server" &
pids+=("$!")
sleep .4
probe() {
    nsenter -t "${peers[$1]}" -n python3 - "$@" <<'PY'
import socket, sys
_, src, dest, port, expected = sys.argv
with socket.socket() as sock:
    sock.settimeout(1)
    try:
        sock.connect((dest, int(port)))
        actual = "allow"
    except socket.timeout:
        actual = "drop"
if actual != expected:
    sys.exit(f"{src} -> {dest}:{port} expected {expected}, got {actual}")
print(f"PASS {src} -> {dest}:{port} {actual}")
PY
}
# Prove every endpoint works before interpreting timeouts as isolation.
for endpoint in 203.0.113.9:443 192.168.122.2:443 10.100.1.2:443 100.68.187.2:443 100.68.187.10:4810 192.168.50.1:4810; do
    probe "$wifi" "${endpoint%:*}" "${endpoint#*:}" allow
done
policy=$(python3 misc/gateway_hotspot.py plan --wifi "$wifi" --wan enp1s0 --demo 100.68.187.10)
nft add table inet existing_vpn
nft -f - <<< "$policy"
nft -f - <<< "$policy"
probe "$wifi" 203.0.113.9 443 drop
probe wg0 203.0.113.9 443 allow
nft add element inet tarasec_guest ready '{ "wlx088af12de289" }'
probe "$wifi" 203.0.113.9 443 allow
probe "$wifi" 192.168.50.1 8080 allow
probe "$wifi" 100.68.187.10 80 allow
probe "$wifi" 100.68.187.10 443 allow
probe "$wifi" 100.68.187.10 4810 drop
probe "$wifi" 100.68.187.2 443 drop
probe "$wifi" 10.100.1.2 443 drop
probe "$wifi" 192.168.122.2 443 drop
probe "$wifi" 192.168.50.1 4810 drop
probe "$wifi" 203.0.113.9 443 allow
nft flush set inet tarasec_guest ready
probe "$wifi" 203.0.113.9 443 drop
probe wg0 203.0.113.9 443 allow
nft list table inet existing_vpn
echo "Guest forwarding tests passed"
LAB
