# Node firewall logging

`WAN_INTERFACE` identifies the physical interface carrying ordinary Internet/WAN traffic. `CONTROL_INTERFACE` identifies the routed control path to the central DB server and partner services (commonly `wt0`). Control traffic is separate from WAN traffic.

Fresh hotspot installs set `WAN_INTERFACE` from the physical default route and set `CONTROL_INTERFACE=wt0`. Existing configurations that only set `WAN_INTERFACE=wt0` remain compatible: firewall scripts treat that value as the legacy control interface and use the physical default route for WAN forwarding. Set both fields explicitly when reviewing an existing installation.

Set `IS_GATEWAY=0` explicitly in `/etc/tarasecfw.conf` on nodes. Node mode in `misc/firewall.sh` applies everything from that file:

- **Control-path guard.** It requires NetBird's ACL for both IPv4 and IPv6: either the iptables `NETBIRD-ACL-INPUT` chain (older NetBird) with a final rule on `CONTROL_INTERFACE` (NetBird's `DROP` or `ACCEPT`, or the guard from an earlier run), or NetBird's own nftables table (`table ip netbird` / `table ip6 netbird`, NetBird 0.85 and later). It installs the scoped input guard, which replaces the blanket `-i <CONTROL_INTERFACE> -j ACCEPT` with explicit service rules and logs the traffic it denies (`TARASEC_CONTROL_DENIED`, rate-limited) before its own `DROP`. The separate `TARASEC_NODE_LOG` jump of earlier releases is removed: it sat behind the guard (never reached) or in front of it (logging accepted traffic too).
- **Log forwarding.** It forwards TaraSec firewall and honeypot records to `DBSERVER` (`/etc/rsyslog.d/30-tarasec-forward.conf`, TCP 5514 and UDP 514), on gateways too. It reinstalls only when the config differs or rsyslog is not running, so the two-minute timer does not restart rsyslog. It skips the central DB server, warns when `DBSERVER` is unset, and warns when `DBSERVER` differs from Global DB 1 in the local setup, which the status check compares against.

Established sessions, the SSH access gate, control-route ACL chains, routing, and other firewall chains remain in place.

After reviewing the node's `/etc/tarasecfw.conf`, run **on that node**:

```sh
clear
cd ~/taransvar
git pull --ff-only
sudo bash misc/install_node_firewall.sh
sudo iptables -S INPUT
sudo ip6tables -S INPUT
systemctl status tarasec-node-firewall.service --no-pager
```

`install_node_firewall.sh` copies `firewall.sh` and its helpers to the root-owned `/usr/local/lib/tarasec/node-firewall/`, and the timer runs that copy, never the checkout: a checkout in a user's home is writable by that user and is not updated by managed upgrades. Each upgrade refreshes the copy (`install_node_firewall.sh --refresh`). Re-run the installer once on nodes installed before this change, so the timer stops running the checkout.

The timer reruns the idempotent node path every two minutes, including after
boot, because the control-route manager can rebuild its INPUT rules. If the control path has no
final rule in either family, the script fails without changing firewall rules.
Earlier ACL rules that drop packets do not produce TaraSec log lines. The
control-path input guard uses its own one-minute timer and recreates its service
chain if NetBird recreates the blanket interface ACCEPT.

## Control-path input guard: ports and upgrade

The guard accepts, on `CONTROL_INTERFACE`: established flows, `SSH_PORT` (behind
the Google SSH gate when that is on), TCP 80 and 443 (`ALLOW_WEB`), `TCP_PORTS`,
`UDP_PORTS` (default `5551,5552,514`: taralink and syslog, as in `firewall.sh`),
the SSH honeypot ports and ping. TaraSec services installed on the machine add
their own ports: the central syslog receiver
(`/etc/rsyslog.d/30-tarasec-db-receiver.conf`) TCP 514 and 5514, and the central
hotspot registration listener (`apache2/conf-enabled/tarasec-hotspot-registration.conf`)
TCP 8091. Everything else from the control path is dropped.

### Gateway NAT and VPN clients on the control network

On a gateway, NAT lives in its own chain, `TARASEC_GATEWAY_NAT`. `firewall.sh`
writes it, and the one-minute input guard puts it back when something has
rewritten the nat table after boot. It holds:

- Internet NAT for the LAN through `WAN_INTERFACE`.
- NAT to the control network (`CONTROL_CIDR`, default `100.68.0.0/16`) through
  `CONTROL_INTERFACE`, only for the sources listed in `LAN_CONTROL_SOURCES`:

```sh
LAN_CONTROL_SOURCES="10.100.0.0/16"   # comma-separated IPv4 addresses or CIDRs; empty by default
```

List the WireGuard/VPN clients that must reach Gatekeeper pages, the DB server or
other nodes over the control network, for example the owner's phone. Control
peers only answer their own addresses, so without this entry those connections
get no reply. Older configs set `WAN_INTERFACE=wt0` and got this NAT for
everything; `firewall_interfaces.sh` now treats `wt0` as the control interface,
so such gateways need `LAN_CONTROL_SOURCES` to keep VPN access.

### Retired hand-copied gateway firewall

Older gateways ran `/usr/local/sbin/tarasec-firewall.sh` from
`tarasec-gateway.service`, with a hand-written
`/usr/local/sbin/tarasec-ssh-source-guard.sh` that asserted old `SSH_PORT` and
`SSH_ALLOWED_SOURCES` values. The upgrade (`install_gateway_firewall.sh`, subject to
`AUTO_FIREWALL_FIXES`) disables that unit, moves the three files to
`/var/lib/tarasec/gateway-firewall/retired/<time>/` and rebuilds the firewall
with `firewall.sh`. It also rebuilds it when the live IPv4 INPUT policy is no
longer DROP. `netfilter-persistent` restores the saved rules at boot.

### Ports closed to infected units

tarakernel drops TCP packets from a unit in `internalInfections` whose severity is
above **SSH threshold** (Gatekeeper setup page) when they go to `SSH_PORT`, or to a
port in `PROTECTED_PORTS` in `/etc/tarasecfw.conf`:

```sh
SSH_PORT=5822
PROTECTED_PORTS="22,3389,8000-8010"   # optional; single ports and ranges, at most 32
```

- `SSH_PORT` is always included. When it is missing, 22 is used, as in `firewall.sh`.
- It applies to the gateway itself, its LAN address included, and to traffic the
  gateway routes. It does not see traffic switched directly between two LAN units.
- taralink reads the file on every timer tick and resends changed ports; no restart.
- A port forward is matched on both sides: list either the outside or the inside port.
- Only units in the local infection list are matched. Internet and partner senders are
  not; tagged partner traffic is governed by **Tagging threshold**.
- Infected units can then no longer reach an SSH honeypot through this gateway if its
  port is listed. Leave 22 out on gateways used for the SSH demos.
- Do not list ports from 32768 up in wide ranges: replies to clients use those ports.
- The rule ignores `SSH_ALLOWED_SOURCES` and `SSH_RECOVERY_SOURCES`: an administrator's
  computer that is marked infected is shut out too. Keep console access or another
  machine, or raise the threshold. With threshold 0, a unit whose infection was
  deactivated stays shut out, because tarakernel keeps it at severity 1.

To see drops: `sudo dmesg -w | grep 'to protected'`.

### Automatic firewall fixes

**Gateway firewall repair** comes first in every upgrade and always runs, unless
`/etc/tarasecfw.conf` says `AUTO_FIREWALL_FIXES=no`. The operations agent also runs the
known repairs as soon as it sees the fault. A rule is left alone only when the repair
would shut out an address that logged in over SSH during the last 14 days; add that
address to `SSH_ALLOWED_SOURCES`.

A hand-written `/usr/local/sbin/tarasec-ssh-source-guard.sh` that checks an old
`SSH_PORT` or source list stops at that check and guards nothing. The repair replaces
it by a guard that reads the port and sources from `/etc/tarasecfw.conf` on every run,
keeps the old one as `tarasec-ssh-source-guard.sh.bak-<UTC time>`, runs it, and updates
its chain and hook in the saved rules. It leaves the guard alone, and the case goes to
the owner with the reason, when nothing listens on the configured `SSH_PORT`.

The rest of this section is about the input guard.

Upgrade changes a machine's firewall on its own only where `/etc/tarasecfw.conf`
allows it:

```sh
AUTO_FIREWALL_FIXES=yes   # or no
```

When it is not set, the deployment mode decides (`/etc/tarasec-deployment-mode`):
**yes** on demo machines, **no** in production or when the mode is not set. With
`yes`, upgrade installs the guard; with `no`, upgrade leaves the firewall alone and
prints the command to install the guard by hand, and the broad-acceptance finding
stays visible. Running `sudo bash misc/install_vpn_input_guard.sh` (or
`firewall.sh`) by hand installs it regardless. A machine that serves something
else over the control path adds it to `TCP_PORTS` or `UDP_PORTS` first.

`IS_GATEWAY=1` retains the gateway firewall path, including physical WAN NAT and forwarding. Do not use the gateway path on a node.
