# Demo 4 gateway setup

SOC/ISP routing is the operating model. The pilot is its first implementation and Demo 4 is the controlled demonstration. This procedure adds an IPv4 policy to an existing Linux TaraSec gateway. The legacy Demo 4 hotspot and tagged-partner scripts remain available.

## Topology and prerequisites

- **Sending gateway.** Keep its current uplink, main routing table and management access. Prepare a dedicated Layer 3 interface or bridge for the test segment. Map the `dirtyLan` SSID, a wired access VLAN, or both into that segment. Use a separate subnet and DHCP scope. Keep `cleanLan` on its existing segment. Configure SSIDs, VLANs, DHCP and local-service access with the gateway's normal tooling. If the AP uses one radio, confirm it supports two concurrent AP interfaces.
- **Assessed exit.** Prepare a tunnel with an egress peer authorized to forward the selected test traffic to the Internet, and verify its return path and egress NAT. Plain WireGuard requires a peer whose AllowedIPs cover those destinations. With NetBird, publish only the agreed partner destinations to the test peers. Use a dedicated simulator address when the public receiver address also serves NetBird management or other ordinary traffic. The routing script does not create or enroll a tunnel.
- **Receiver.** Use the VPS2 simulator for a controlled SSH test, or a partner receiver with an approved test service. Register the exit-point source IP at the receiver. In the current lab the VM can serve as the exit, with the VPS1 host providing its outer NAT. The receiver's service and evidence setup is independent of the sending gateway.
- Install Python 3, iproute2 and nftables. Enable IPv4 forwarding using the gateway's standard configuration. Keep independent admin access and keep test clients disconnected until the policy has passed verification.

## Configure and start

Create root-owned `/etc/tarasec/demo4-routing.json`. The interface names, gateways and prefixes below are examples. Use the actual L3 interface names seen by `ip -br addr`. List **every** clean, management and internal subnet to protect. List the enrolled partner prefixes in `partner_destinations` and the approved standard-route exceptions in `bulk_destinations`. An empty bulk list sends all matching partner IPv4 traffic through assessment.

```json
{
  "dirty_interface": "br-dirty",
  "dirty_subnet": "192.168.40.0/24",
  "protected_subnets": ["192.168.1.0/24", "192.168.30.0/24", "100.68.0.0/16"],
  "standard_interface": "enp4s0",
  "standard_gateway": "192.168.1.1",
  "assessed_interface": "wg-demo4",
  "assessed_gateway": null,
  "partner_destinations": ["198.18.0.22/32", "203.0.113.0/24"],
  "bulk_destinations": ["203.0.113.20/32"]
}
```

Replace the example prefixes with authorized destinations. The example illustrates a dedicated pilot address and a bulk exception inside a partner prefix. Use `null` on point-to-point tunnels with no explicit next hop. Supply the peer's IPv4 next hop for a transport that needs one. Verify tunnel reachability before applying.

On the **sending TaraSec gateway**, from the repository checkout:

```bash
clear
hostname
sudo python3 misc/demo4_gateway.py check &&
sudo python3 misc/demo4_gateway.py apply &&
sudo python3 misc/demo4_gateway.py status
```

The script reserves routing table **4044**, rule priority **10444** and nftables table **inet tarasec_demo4**. Non-partner traffic and approved bulk exceptions use the standard gateway. Only the effective partner list goes to the assessed path. Bulk exceptions take precedence even when they are broader than a partner prefix. Per-prefix unreachable routes and a forwarding guard prevent eligible partner traffic from falling back to the standard uplink. The script masquerades only the configured test subnet on its two egress interfaces. Existing firewall rules still apply. Adjust the site's scoped forwarding permissions if they discard the intended traffic. The policy routes IPv4 TCP and UDP alike. Forwarded IPv6 from the test interface is dropped for this pilot until comparable IPv6 routing is configured. The script leaves the main routing table and local input policy in place.

## Acceptance checks

1. From a clean client and the gateway itself, confirm the existing default route still works.
2. From a dirty client, send one connection to an approved bulk destination, one to a non-partner destination and one to the simulator. Check the rule counters with `sudo python3 misc/demo4_gateway.py status`. Confirm that the first two appear on the standard uplink and the simulator appears on the assessed tunnel. Record the source address and result at the receiver. A test from the gateway's own shell does not exercise test-segment ingress.
3. On a disposable test gateway or with recovery access, withdraw the assessed path. Confirm the eligible partner connection fails and does not appear on the standard uplink. Confirm the bulk, non-partner and clean paths still work.
4. Confirm a dirty client cannot reach protected subnets or forward IPv6. Verify the receiving simulator records an observation rather than tagging a participating exit point.

## Stop or change the test

Disconnect or disable the test SSID/VLAN first, then run `sudo python3 misc/demo4_gateway.py remove` on the sending gateway. Use `check` and `apply` again after reviewing any edited configuration. The installer owns only its dedicated runtime policy and does not install a boot service. After a reboot or a host firewall rebuild, confirm the policy is active before reconnecting the test segment. Production use needs startup ordering, capacity tests, failure monitoring and a separately tested IPv6 policy.

Public overview: [SOC/ISP routing](https://tarasec.org/isp/routing/).
