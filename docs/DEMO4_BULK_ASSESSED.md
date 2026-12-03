# ISP_routing — Demo 4 design and assessment preflight

**ISP_routing** is the routing concept. **Demo 4** tests and demonstrates it on a controlled segment. The earlier selective tagged NetBird demonstration remains available as **Legacy Demo 4**.

## Current Demo 4 routing model

- SSIDs or wired VLANs separate the clean and test segments.
- Clean traffic uses the ordinary route. The gateway also uses that route for test traffic to non-partner destinations and approved bulk exceptions.
- Test traffic to enrolled partner destinations outside the bulk exceptions uses the assessed route. If that route is unavailable, the gateway contains eligible partner traffic.
- The lab can use NetBird as the transport to its assessment router. A deployment can use another configured transport.

The [current gateway setup and acceptance checks](https://github.com/oyst12rsas/taransvar/pull/427) document this policy. The model and preflight below describe the earlier assessment prototype on this branch.

## Earlier assessment prototype

- **Bulk route:** reviewed high-volume destinations use the customer's ordinary high-capacity route. Selection means economical/high-volume, not trusted or safe.
- **Assessed route:** all other customer traffic is intended to use a separately configured customer-to-ISP/SOC VPN.
- **NetBird:** carries threat metadata, readiness and control acknowledgements only. It is not the customer traffic tunnel.

## Mandatory server preflight

Each participating **managed workload server** runs a bounded, read-only assessment before the demo. The collector reads that server's existing TaraSec `traffic` table and ranks public destinations by accumulated observation count and recency. It includes destination ports as review evidence, excludes private/link-local/multicast and NetBird CGNAT addresses, and emits a versioned policy candidate. The current table has no byte counter, so the tool must not claim to rank by bytes. A human must review it with `--approve`. Do not build the policy from the standard gateway: it has no representative Internet workload.

Read-only example:

```bash
clear
python3 misc/demo4_bulk_assess.py > /tmp/demo4-assessment.json
```

Review the JSON, then deliberately create the approved version:

```bash
clear
python3 misc/demo4_bulk_assess.py --approve > /tmp/demo4-assessment-approved.json
```

Neither command changes routes, VPNs or firewall rules.

## Readiness rule

A server is ready only when the database has a fresh approved assessment and all three independently verified flags are true: customer VPN ready, fail-closed policy ready, and NetBird control plane ready. The API returns the missing conditions. The initial milestone does not activate a default route or kill switch; that requires a real ISP/VPN endpoint and a separate explicit local action.

The table is created by database version 102 in `misc/install.sql`. Run and submit the report **on the managed server** after that server is registered and has recently checked in to TaraSec:

```bash
clear
sudo python3 misc/demo4_bulk_assess.py --approve \
  --submit-url https://DB-SERVER/script/appDemo4Bulk.php
```

Add `--vpn-ready`, `--fail-closed-ready`, and `--control-ready` only after each condition is actually verified. The API derives unit identity and name from the registered source server; it does not trust caller-supplied identity. The standard gateway and app only read the combined readiness result. Do not include raw packets, credentials, hostnames containing secrets, or internal destination lists beyond the reviewed candidates.
