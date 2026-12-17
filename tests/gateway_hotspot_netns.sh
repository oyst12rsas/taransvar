#!/bin/bash
# Run the rules only in a fresh disposable network namespace.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 misc/gateway_hotspot.py plan --wifi wlx088af12de289 --wan enp1s0 --demo 100.68.187.10 |
unshare --net bash -ec '
    policy=$(cat)
    nft add table inet existing_vpn
    nft -f - <<< "$policy"
    nft -f - <<< "$policy"
    nft add element inet tarasec_guest ready "{ \"wlx088af12de289\" }"
    nft list set inet tarasec_guest ready | grep -F wlx088af12de289
    nft flush set inet tarasec_guest ready
    nft list table inet existing_vpn
'
