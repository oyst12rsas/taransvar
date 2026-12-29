# Adding a hotspot to an existing WireGuard gateway

This opt-in path is for a first hotspot on an enrolled Linux gateway with a dedicated, disconnected NetworkManager Wi-Fi adapter. Leave the WireGuard, NetBird and Ethernet interfaces unmanaged by NetworkManager. The normal full installer is separate. Do not run it or reload firewall.sh as part of this trial.

The example assumes the Internet default route uses enp1s0, NetBird uses wt0, the site has approved TCP ports 80 and 443 to 100.68.187.10, and 192.168.50.0/24 is unused. Omit --demo for no exception. The portal uses the IP in /etc/tarasec/hotspot-dns.conf. Legacy sites without that file retain setup.internalIP. The gateway trial does not rewrite that column or the saved WAN.

## Before changing a gateway

Test first on a disposable gateway with console recovery. Back up the database, Apache configuration and web tree, NetworkManager configuration and firewall. Keep a management session open. Verify independent console login and Google sign-in with Authenticator. Install nftables, iptables, iw and dnsmasq-base in advance. The existing subscriber, device, session, access and user tables are required. Provision a low-privilege test subscriber separately. The trial creates no login or default password.

Run these checks at the repository root. The network namespace is discarded when the test ends.

```sh
python3 tests/gateway_hotspot_test.py
php tests/gateway_portal_test.php
sudo bash tests/gateway_hotspot_netns.sh
python3 misc/gateway_hotspot.py plan --wifi wlx088af12de289 --wan enp1s0 --demo 100.68.187.10
```

## Trial and acceptance

The AP is open on channel 1. Use a controlled lab. The existing portal uses HTTP, so never use a real account password on it. The installer can install packages, run the Wi-Fi watcher migrations, copy portal assets and restart Apache. A trial is a real installation. Rollback stops the guest network only.

```sh
sudo python3 misc/gateway_hotspot.py trial --wifi wlx088af12de289 --wan enp1s0 \
    --control wt0 --demo 100.68.187.10 --ssid audi --peer "${SSH_CONNECTION%% *}"
```

During installation guest forwarding is closed. Once checks pass the supervisor renews a 15-second forwarding lease every four seconds. Guest packets must still pass openNDS. If the portal is slow or restarting, guest forwarding closes and the Wi-Fi stays up; the hotspot is switched off only when the fault lasts two minutes. Loss of the monitor or portal can leave a brief window until shutdown or expiry. Never flush the entire nftables ruleset. The guard permits DHCP, local DNS and portal traffic and blocks direct forwarding to private ranges, VPNs and guest IPv6. The explicit demo exception is still subject to openNDS and other firewall rules.

Within five minutes of the completion message, verify a second SSH login and continued WireGuard Internet access. On a phone with mobile data and VPN disabled, check DHCP, status.client resolution, captive login, authenticated Internet and logout. Verify that management pages, WireGuard peers, private VM addresses and other NetBird hosts remain unreachable from Wi-Fi. If any test fails, let the timer expire or run the rollback command. Confirm from the new session only after success.

```sh
sudo tarasec-gateway-hotspot confirm
```

Confirmation enables the service for boot. A hotspot started outside a trial (`sudo systemctl start tarasec-gateway-hotspot`) also enables itself once its health check passes, so every hotspot in use survives a reboot. Only `rollback`, or disabling the service, keeps it off. The normal upgrade updates the installed tool. The first time, it also switches a hotspot back on that was in use after its trial and was lost in a reboot. The profile itself never autoconnects. Verify a controlled reboot with console access before relying on it. The guard starts the AP before openNDS. If the adapter is missing or startup fails, troubleshoot from the console.

## Stop guest access

```sh
sudo tarasec-gateway-hotspot rollback
sudo journalctl -u tarasec-gateway-hotspot -u opennds -n 80 --no-pager
```

Rollback also keeps the hotspot and its DNS service off after a reboot. The stop path closes forwarding, takes down the named Wi-Fi profile and removes the two tagged INPUT exceptions. The closed nftables guard, profile, portal services, database updates, configuration and packages remain for inspection. It does not restore the host firewall or undo Apache or database changes. Do not manually activate the profile. Resolve errors and review retained state before retrying.
