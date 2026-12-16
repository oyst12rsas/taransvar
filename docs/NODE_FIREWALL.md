# Node firewall logging

`WAN_INTERFACE` identifies the physical interface carrying ordinary Internet/WAN traffic. `CONTROL_INTERFACE` identifies the routed control path to the central DB server and partner services (commonly `wt0`). Control traffic is separate from WAN traffic.

Fresh hotspot installs set `WAN_INTERFACE` from the physical default route and set `CONTROL_INTERFACE=wt0`. Existing configurations that only set `WAN_INTERFACE=wt0` remain compatible: firewall scripts treat that value as the legacy control interface and use the physical default route for WAN forwarding. Set both fields explicitly when reviewing an existing installation.

Set `IS_GATEWAY=0` explicitly in `/etc/tarasecfw.conf` on nodes. Node mode in `misc/firewall.sh` requires an existing control-path ACL and final DROP on `CONTROL_INTERFACE` for both IPv4 and IPv6. It adds a rate-limited `TARASEC_` LOG
chain immediately before those final DROP rules. The scoped input guard
replaces the exact blanket `-i <CONTROL_INTERFACE> -j ACCEPT` rule with explicit
service rules. Established sessions, the SSH access gate, control-route ACL chains, routing, and other firewall chains remain in place.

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
boot, because the control-route manager can rebuild its INPUT rules. If either control-path
terminal DROP is missing, the script fails without changing firewall rules.
This hook logs packets reaching the final control-path DROP; earlier ACL rules that
drop packets will not produce TaraSec log lines. The control-path input guard
uses its own one-minute timer and recreates its service chain if NetBird
recreates the blanket interface ACCEPT. Rsyslog forwarding must be configured
independently.

## Control-path input guard: ports and upgrade

The guard accepts, on `CONTROL_INTERFACE`: established flows, `SSH_PORT` (behind
the Google SSH gate when that is on), TCP 80 and 443 (`ALLOW_WEB`), `TCP_PORTS`,
`UDP_PORTS` (default `5551,5552,514`: taralink and syslog, as in `firewall.sh`),
the SSH honeypot ports and ping. TaraSec services installed on the machine add
their own ports: the central syslog receiver
(`/etc/rsyslog.d/30-tarasec-db-receiver.conf`) TCP 514 and 5514, and the central
hotspot registration listener (`apache2/conf-enabled/tarasec-hotspot-registration.conf`)
TCP 8091. Everything else from the control path is dropped.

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
else over the control path adds it to `TCP_PORTS` or `UDP_PORTS` first.

`IS_GATEWAY=1` retains the gateway firewall path, including physical WAN NAT and forwarding. Do not use the gateway path on a node.
