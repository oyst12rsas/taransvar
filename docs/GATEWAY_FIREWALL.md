# Gateway firewall

A gateway runs the shared `firewall.sh`. Only `/etc/tarasecfw.conf` is specific
to a machine: set the SSH port with `SSH_PORT`, never in a script. Standard
upgrades refresh the script at `/root/taransvar/perl/firewall.sh`.

To replace a hand-made gateway firewall, have console access ready, then:

```sh
cd /root/taransvar/perl
sudo bash install_gateway_firewall.sh check    # changes no rules
sudo bash install_gateway_firewall.sh try      # new rules, 10-minute trial
# Keep this session open and test a NEW login.
sudo bash install_gateway_firewall.sh confirm  # keep them
```

Without `confirm`, the previous rules return after 10 minutes. `rollback`
restores them at once. A reboot during the trial starts the previous firewall.
Custom rules that are not expressed in the conf file are not carried over.

On a new gateway, `install.sh` offers this setup. It keeps the rules only after
someone confirms a new login. It changes nothing without a terminal, when a
gateway firewall service exists, or while the hotspot portal is running.
If there is no conf file it asks for the interfaces and writes one.
