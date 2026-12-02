# Send DHCP assignments to a log server

A DHCP assignment shows which device was given which address, and when. Internet
providers may have to keep these records. This feature copies them to a separate
log server. **It is off until you turn it on.**

These records are personal data. Ask your telecom regulator or a lawyer what you
must keep, and for how long. TaraSec does not choose a legal limit for you.

## What is sent

Time (UTC), network interface, device MAC address, assigned IP, source IP, DHCP
message type, machine name and record number. Device names and raw packets are
not sent. Only assignments, releases, declines and unknown types are sent.

## Set it up

1. On the log server, make an SFTP-only account with a writable upload folder.
   Limit who can read it.
2. On the TaraSec machine, make a key and add its public part to that account:

   ```sh
   sudo ssh-keygen -t ed25519 -N '' -f /root/.ssh/tarasec_dhcp_ed25519
   ```

3. Connect once with `sudo sftp` and compare the server's fingerprint with one you
   read on the server itself. Unknown servers are refused after that.
4. Edit `/etc/tarasec-dhcp-log.conf`: set `SERVER` and `ENABLED=1`.
5. Run `sudo bash misc/install_dhcp_log.sh` from the TaraSec folder.

## Check it

```sh
sudo systemctl start tarasec-dhcp-log.service
sudo journalctl -u tarasec-dhcp-log.service -n 30 --no-pager
```

Each copy is read back and compared before it counts as sent. If the server is
down, records stay on the machine and are tried again every 15 minutes. A warning
appears when the oldest unsent record is 24 hours old. A lost connection can leave
a file ending in `.part`, or send a record twice. Use the machine name and record
number to find duplicates.

## Delete local records

`DELETE_LOCAL=0` keeps everything on the machine. With `DELETE_LOCAL=1`, handled
records older than `LOCAL_DAYS` are deleted, but only after a checked copy. Old
packets that do not assign an address, such as discovery requests, are deleted
without being sent. **Unsent assignments are never deleted.**

## On the log server

TaraSec does not delete records there. Set up deletion for the time you decided on,
and keep a backup if you must. The log server can't prove that a record was never
changed by someone with access to it.

## Limits

- Lease length and lease expiry are not recorded, so the end of an assignment
  may be unknown unless the device released it.
- Private addresses are not enough when customers share a public address. You may
  also need public address, port and time records, which this does not collect.
- `tshark` sees only traffic on the watched interface.
