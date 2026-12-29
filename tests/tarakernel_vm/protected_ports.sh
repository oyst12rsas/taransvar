#!/bin/bash
# T7 of vm_test.sh: SSH_PORT and PROTECTED_PORTS against an infected LAN unit.
# Needs tarakernel loaded and vm_test.sh's namespaces: tkns1 (10.1.0.2, the
# LAN unit) and tkns2 (10.2.0.2). Exits with the number of failed checks.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
FAILS=0
PORTS="22 80 5822 8005 9000"

# SETUP: ...^blockLevel^sshThreshold^adminSshPort(hex)^showBits^dontDmesgIPs^protectedPorts^
config() {  # threshold sshport-hex protected-ports-field
    python3 "$HERE/nlsend.py" "CONFIG 0|SETUP|0A010001^0A010001^FFFFFF00^5^$1^$2^00^127.0.0.2^$3|EOF" >/dev/null
    sleep 1
}
listen='
import select, socket, sys
s = [socket.create_server(("", int(p))) for p in sys.argv[1:]]
while True:
    for ready in select.select(s, [], [])[0]: ready.accept()[0].close()'
expect() {  # open|blocked namespace address port description
    local got=blocked
    ip netns exec "$2" python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 2)' "$3" "$4" 2>/dev/null && got=open
    if [ "$got" = "$1" ]; then echo "   PASS  $5: $3:$4 $got"; else echo "   FAIL  $5: $3:$4 $got, expected $1"; FAILS=$((FAILS + 1)); fi
}
# shellcheck disable=SC2086
python3 -c "$listen" $PORTS & L1=$!
# shellcheck disable=SC2086
ip netns exec tkns2 python3 -c "$listen" $PORTS & L2=$!
F1="PREROUTING -d 10.1.0.1 -p tcp --dport 2222 -j DNAT --to-destination 10.2.0.2:8005"
F2="PREROUTING -d 10.1.0.1 -p tcp --dport 8001 -j DNAT --to-destination 10.2.0.2:80"
F3="PREROUTING -d 10.1.0.1 -p tcp --dport 7000 -j DNAT --to-destination 10.2.0.2:80"
for rule in "$F1" "$F2" "$F3"; do iptables -t nat -A $rule; done
trap 'kill $L1 $L2 2>/dev/null; for rule in "$F1" "$F2" "$F3"; do iptables -t nat -D $rule; done' EXIT
sleep 1

config 5 16BE "8000-8010,9000-9000^"
expect open tkns1 10.1.0.1 5822 "not infected"
python3 "$HERE/nlsend.py" "CONFIG 0|INFECTION|10.1.0.2:255.255.255.255-1-NULL-5-7-0-test^|EOF" >/dev/null; sleep 1
expect blocked tkns1 10.1.0.1 5822 "infected, SSH to the gateway's LAN address"
expect blocked tkns1 10.1.0.1 8005 "infected, protected range on the gateway"
expect blocked tkns1 10.1.0.1 9000 "infected, second protected entry"
expect open    tkns1 10.1.0.1 22   "infected, unprotected port"
expect blocked tkns1 10.2.0.2 5822 "infected, SSH through the gateway"
expect blocked tkns1 10.2.0.2 8005 "infected, protected port through the gateway"
expect open    tkns1 10.2.0.2 22   "infected, unprotected port through the gateway"
expect open    tkns2 10.2.0.1 5822 "another, clean unit"
expect blocked tkns1 10.1.0.1 2222 "port forward, inside port protected"
expect blocked tkns1 10.1.0.1 8001 "port forward, outside port protected"
expect open    tkns1 10.1.0.1 7000 "port forward, neither port protected"
config 7 16BE "8000-8010^"
expect open    tkns1 10.1.0.1 5822 "severity equal to the threshold"
config 5 0016 "^"
expect blocked tkns1 10.1.0.1 22   "SSH port changed at runtime, new port"
expect open    tkns1 10.1.0.1 5822 "SSH port changed at runtime, old port"
expect open    tkns1 10.1.0.1 8005 "protected ports removed at runtime"
config 5 16BE "8000-8010^"; config 5 16BE ""
expect blocked tkns1 10.1.0.1 5822 "setup from an older taralink"
expect open    tkns1 10.1.0.1 8005 "setup from an older taralink"
exit $FAILS
