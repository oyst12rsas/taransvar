#!/usr/bin/env bash
# install_gateway_firewall.sh: retire the hand-copied firewall and rebuild an opened one.
# Runs the installer from a copy whose firewall.sh and drift check are stand-ins.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin" "$t/misc" "$t/sbin" "$t/units" "$t/iptables"
cp "$root/misc/install_gateway_firewall.sh" "$t/misc/"
printf '#!/bin/bash\necho applied >>"%s/applied"\n' "$t" >"$t/misc/firewall.sh"
printf 'import sys\nsys.exit(0)\n' >"$t/misc/gateway_firewall_drift.py"
printf '#!/bin/bash\necho "$*" >>"%s/systemctl"\nexit 0\n' "$t" >"$t/bin/systemctl"
printf '#!/bin/bash\necho "install ok installed"\n' >"$t/bin/dpkg-query"
printf '#!/bin/bash\necho "-P INPUT ${FAKE_POLICY:-DROP}"\n' >"$t/bin/iptables"
chmod +x "$t/bin/"* "$t/misc/firewall.sh"
export PATH="$t/bin:$PATH" TARASEC_FIREWALL_CONFIG="$t/fw.conf" TARASEC_SBIN_DIR="$t/sbin" \
    TARASEC_SYSTEMD_DIR="$t/units" TARASEC_FIREWALL_RETIRED_DIR="$t/retired" \
    TARASEC_SAVED_RULES="$t/iptables/rules.v4"
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got '$2', expected '$3'"; exit 1; }; }
run() { rm -f "$t/applied"; bash "$t/misc/install_gateway_firewall.sh" --automatic >"$t/out" 2>&1; }
applied() { [[ -e $t/applied ]] && echo yes || echo no; }

printf 'IS_GATEWAY=1\nSSH_PORT="4563"\n' >"$t/fw.conf"
touch -d '2 days ago' "$t/fw.conf"; echo '*filter' >"$t/iptables/rules.v4"

run
is 'a current gateway is left alone' "$(applied)" no

FAKE_POLICY=ACCEPT run
is 'an opened INPUT policy rebuilds the firewall' "$(applied)" yes

printf '[Service]\nExecStart=%s/tarasec-firewall.sh\n' "$t/sbin" >"$t/units/tarasec-gateway.service"
printf 'test "${SSH_PORT:-}" = 5822\n' >"$t/sbin/tarasec-ssh-source-guard.sh"
echo '# old copy' >"$t/sbin/tarasec-firewall.sh"
run
is 'the hand-copied files trigger a rebuild' "$(applied)" yes
is 'nothing hand-copied is left in place' "$(ls "$t/sbin" "$t/units" | grep -c tarasec || true)" 0
is 'all three are kept in the retired folder' "$(ls "$t"/retired/*/ | sort | paste -sd' ')" \
    'tarasec-firewall.sh tarasec-gateway.service tarasec-ssh-source-guard.sh'
grep -q '^disable tarasec-gateway.service' "$t/systemctl" && echo 'ok - the old unit is disabled' ||
    { echo 'FAIL - old unit not disabled'; exit 1; }

printf '[Service]\nExecStart=/usr/local/lib/other.sh\n' >"$t/units/tarasec-gateway.service"
run
is 'a unit that runs something else is not touched' "$(ls "$t/units")" tarasec-gateway.service

printf 'IS_GATEWAY=1\nAUTO_FIREWALL_FIXES=no\n' >"$t/fw.conf"; touch -d '2 days ago' "$t/fw.conf"
echo '# old copy' >"$t/sbin/tarasec-firewall.sh"
run
is 'AUTO_FIREWALL_FIXES=no: no rebuild' "$(applied)" no
is 'AUTO_FIREWALL_FIXES=no: files stay' "$(ls "$t/sbin")" tarasec-firewall.sh
echo 'All gateway firewall install checks passed.'
