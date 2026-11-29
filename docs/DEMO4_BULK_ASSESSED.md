# Demo 4 — Bulk and Assessed Routing

This is a new demo. The earlier selective tagged NetBird route remains available as **Legacy Demo 4** and its API, tables and scripts are unchanged.

## Model

- **Bulk route:** reviewed high-volume destinations use the customer's ordinary high-capacity route. Selection means economical/high-volume, not trusted or safe.
- **Assessed route:** all other customer traffic is intended to use a separately configured customer-to-ISP/SOC VPN.
- **NetBird:** carries threat metadata, readiness and control acknowledgements only. It is not the customer traffic tunnel.

## Mandatory server preflight

Each participating server runs a bounded, read-only assessment before the demo. The collector ranks public destinations by observed bytes and flows, excludes private/link-local/multicast and NetBird CGNAT addresses, and emits a versioned policy candidate. A human must review it with `--approve`.

Read-only example:

```bash
clear
python3 misc/demo4_bulk_assess.py --server-id "$(cat /etc/machine-id)" --server-name "$(hostname)" > /tmp/demo4-assessment.json
```

Review the JSON, then deliberately create the approved version:

```bash
clear
python3 misc/demo4_bulk_assess.py --server-id "$(cat /etc/machine-id)" --server-name "$(hostname)" --approve > /tmp/demo4-assessment-approved.json
```

Neither command changes routes, VPNs or firewall rules.

## Readiness rule

A server is ready only when the database has a fresh approved assessment and all three independently verified flags are true: customer VPN ready, fail-closed policy ready, and NetBird control plane ready. The API returns the missing conditions. The initial milestone does not activate a default route or kill switch; that requires a real ISP/VPN endpoint and a separate explicit local action.

Install `misc/demo4_bulk_assessed.sql` on the DB, then POST the approved document plus the three readiness flags to `html/script/appDemo4Bulk.php` from a registered gateway. Do not include raw packets, credentials, hostnames containing secrets, or internal destination lists beyond the reviewed candidates.
