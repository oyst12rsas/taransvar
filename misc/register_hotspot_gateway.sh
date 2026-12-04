#!/bin/bash
set -euo pipefail

# This root-owned file already drives the installed firewall and demo policy.
source /etc/tarasecfw.conf
if [[ ${IS_GATEWAY:-0} != 1 ]]; then
    echo 'Hotspot gateway registration requires IS_GATEWAY=1.' >&2
    exit 1
fi
server=${DBSERVER:-}
if [[ ! "$server" =~ ^100\.68\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    echo 'Hotspot gateway registration requires the central NetBird IP in DBSERVER.' >&2
    exit 1
fi

# Never send registration requests over a default WAN route.
route=$(ip -4 -o route get "$server")
if [[ ! "$route" =~ [[:space:]]dev[[:space:]](wt[0-9]+)[[:space:]] ]]; then
    echo 'Connect NetBird before registering this hotspot gateway.' >&2
    exit 1
fi
device=${BASH_REMATCH[1]}
response=$(curl --silent --show-error --max-time 15 --noproxy '*' \
    --interface "$device" --request POST "http://$server:8091/script/hotspotGatewayRegister.php")
python3 -c '
import json, sys
try:
    result = json.load(sys.stdin)
except ValueError:
    sys.exit("Central hotspot registration did not return JSON. Check endpoint deployment.")
if result.get("ok") is not True:
    sys.exit("Central hotspot registration failed: " + result.get("error", "unknown error"))
print("Central hotspot gateway registration: " + result["registration"])
' <<< "$response"
