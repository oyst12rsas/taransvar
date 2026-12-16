# Node firewall logging with NetBird

In `/etc/tarasecfw.conf`, `WAN_INTERFACE` is a legacy name for the NetBird
interface (normally `wt0`), not the computer's Internet uplink. The hotspot
installer detects the real Internet uplink from the default route and keeps
that route on the physical/network-managed interface. Do not change
`WAN_INTERFACE` to the Wi-Fi or Ethernet Internet interface: TaraSec uses it
for NetBird access, gateway routes and the scoped VPN firewall guard.

Set `IS_GATEWAY=0` explicitly in `/etc/tarasecfw.conf` on nodes. The
configured `WAN_INTERFACE` defaults to `wt0`. Node mode in
`misc/firewall.sh` requires an existing NetBird ACL and final DROP on that
interface for both IPv4 and IPv6. It adds a rate-limited `TARASEC_` LOG
chain immediately before those final DROP rules. The scoped VPN input guard
replaces the exact blanket `-i <WAN_INTERFACE> -j ACCEPT` rule with explicit
service rules. Established sessions, the Google SSH gate, NetBird ACL chains,
routing, and other firewall chains remain in place.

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

The timer reruns the idempotent node path every two minutes, including after
boot, because NetBird can rebuild its own INPUT rules. If either NetBird
terminal DROP is missing, the script fails without changing firewall rules.
This hook logs packets reaching the final NetBird DROP; NetBird ACL rules that
drop packets earlier will not produce TaraSec log lines. The VPN input guard
uses its own one-minute timer and recreates its service chain if NetBird
recreates the blanket interface ACCEPT. Rsyslog forwarding must be configured
independently.

## VPN input guard: ports and upgrade

The guard accepts, on the VPN interface: established flows, `SSH_PORT` (behind
the Google SSH gate when that is on), TCP 80 and 443 (`ALLOW_WEB`), `TCP_PORTS`,
`UDP_PORTS` (default `5551,5552,514`: taralink and syslog, as in `firewall.sh`),
the SSH honeypot ports and ping. TaraSec services installed on the machine add
their own ports: the central syslog receiver
(`/etc/rsyslog.d/30-tarasec-db-receiver.conf`) TCP 514 and 5514, and the central
hotspot registration listener (`apache2/conf-enabled/tarasec-hotspot-registration.conf`)
TCP 8091. Everything else from the VPN is dropped.

### Automatic firewall fixes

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
else over the VPN adds it to `TCP_PORTS` or `UDP_PORTS` first.

`IS_GATEWAY=1` retains the existing gateway firewall path, which has
different NAT and forwarding behavior. Do not use the gateway path on a node.
