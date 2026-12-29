#!/usr/bin/env bash
# install_node_firewall.sh into temporary folders with a stand-in systemctl. Needs root
# (the installer refuses otherwise and sets root ownership); CI runs it with sudo.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin" "$t/units" "$t/lib"
printf '#!/bin/bash\necho "$*" >>"%s/systemctl.log"\n' "$t" >"$t/bin/systemctl"; chmod +x "$t/bin/systemctl"
export PATH="$t/bin:$PATH" TARASEC_FIREWALL_CONFIG="$t/fw.conf" \
    TARASEC_NODE_FIREWALL_DIR="$t/lib/node-firewall" TARASEC_SYSTEMD_DIR="$t/units"
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got '$2', expected '$3'"; exit 1; }; }
install() { bash "$root/misc/install_node_firewall.sh" "$@" >"$t/out" 2>&1; }

printf 'IS_GATEWAY=0\nDBSERVER="100.68.126.0"\n' >"$t/fw.conf"
is 'refresh on a machine without the timer does nothing' "$(install --refresh; ls "$t/units" | wc -l)" 0

install
exec_line=$(grep '^ExecStart=' "$t/units/tarasec-node-firewall.service")
is 'the timer runs the root-owned copy, not the checkout' "$exec_line" \
    "ExecStart=/bin/bash $t/lib/node-firewall/misc/firewall.sh $t/fw.conf"
is 'firewall.sh copied' "$(cmp -s "$root/misc/firewall.sh" "$t/lib/node-firewall/misc/firewall.sh" && echo same)" same
for f in firewall_interfaces.sh firewall_ipv6.sh install_vpn_input_guard.sh tarasec-vpn-input-guard.sh \
         setup_backoffice_ai.sh rsyslog/30-tarasec-forward.conf.example systemd/tarasec-vpn-input-guard.timer; do
    [[ -r $t/lib/node-firewall/misc/$f ]] || { echo "FAIL - helper $f not copied"; exit 1; }
done
echo "ok - helpers copied in the misc/ layout"
is 'copy is owned by root' "$(stat -c %U "$t/lib/node-firewall/misc/firewall.sh")" root
is 'copy is not writable by others' "$(find "$t/lib/node-firewall" -perm /022 | wc -l)" 0
grep -q 'enable --now tarasec-node-firewall.timer' "$t/systemctl.log" && echo "ok - timer enabled on install"

echo '# changed' >>"$t/lib/node-firewall/misc/firewall.sh"; : >"$t/systemctl.log"
install --refresh
is 'refresh restores the current firewall.sh' "$(cmp -s "$root/misc/firewall.sh" "$t/lib/node-firewall/misc/firewall.sh" && echo same)" same
is 'refresh does not start the service itself' "$(grep -c '^start ' "$t/systemctl.log" || true)" 0

printf 'IS_GATEWAY=1\n' >"$t/fw.conf"
if install; then echo "FAIL - a gateway must be refused"; exit 1; fi
echo "ok - a gateway is refused"
echo "All node firewall installer checks passed."
