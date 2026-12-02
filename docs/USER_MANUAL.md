# TaraSec user manual

This manual is for the owner of a machine that runs TaraSec. It explains what
TaraSec does by itself and how to change it. It will grow as features are added.

## Automatic cleanup of old records

TaraSec saves records of network traffic and system events. Without cleanup they
can fill the disk, and then the database can't save anything new. TaraSec
therefore removes old records every 15 minutes.

> **Deleted records are gone for good** unless you have a backup. Read "Keep old
> records" below if you need them.

### What is deleted

| Records | Kept for | Never deleted while |
| --- | --- | --- |
| Network traffic | 7 days | the connection was seen in the last 7 days |
| Status reports from other routers | 7 days | |
| System log (`syslog`) | 30 days | linked to a threat or other evidence |
| Threat records | 90 days | not handled yet, or used in a demo or as evidence |
| Kernel messages, AI answers, login attempts | 30 days | |

**DHCP records are never deleted by this cleanup.** They show which device was
given which address. See "If you run an internet service" below.

Records that other database tables formally depend on are also kept. Accounts,
permissions, infections, hack reports, help requests and payment records are not
deleted by this cleanup.

### When it is turned on

Installing or upgrading TaraSec turns it on. It stays off if:

- the machine has no local TaraSec database
- the machine copies old records to an archive server
- you turned the cleanup timer off

### Check it

```sh
systemctl status tarasec-retention.timer
sudo journalctl -u tarasec-retention.service -n 50 --no-pager
```

To preview without deleting anything:

```sh
sudo perl /usr/local/lib/tarasec-retention/db_retention.pl
```

The preview looks at only part of the database, so its numbers are not totals.

### Change how long records are kept

Edit `/etc/tarasec-retention.conf`. The change applies at the next run.

```ini
TRAFFIC_DAYS=7
STATUS_LOG_DAYS=7
TELEMETRY_DAYS=30
THREAT_DAYS=90
```

`TELEMETRY_DAYS` covers `syslog` and the other logs. `THREAT_DAYS` can't be lower
than `TELEMETRY_DAYS`. Upgrades keep your settings. If your file is older and has
no `TRAFFIC_DAYS` or `STATUS_LOG_DAYS`, your `TELEMETRY_DAYS` value is used.

### Keep old records

Set `ENABLED=0` in `/etc/tarasec-retention.conf` to stop deleting records. To stop
the whole job, which also limits the size of some log files:

```sh
sudo systemctl disable --now tarasec-retention.timer
```

Upgrades leave it off. Watch your disk space, because the database will grow.

### If you run an internet service

The default limits are not legal advice and may not suit an internet provider.
Some countries require providers to keep certain records for a set time, and
privacy law can also require you to delete records when that time is over.
Before you use TaraSec as a provider:

- Ask your telecom regulator or a lawyer what you must keep, and for how long.
- If you must keep any records on this machine, set `ENABLED=0` until you have a
  solution for them.
- Do not count on DHCP records alone. They usually show private addresses. When
  customers share a public address, you may also need port and time records.

TaraSec can send DHCP assignments to a log server. This is off until you turn it on.
See [DHCP log server](DHCP_LOG_SERVER.md).

### The disk is still full after cleanup

This is normal. The database reuses the freed space for new records, but its
files do not get smaller by themselves. Run `df -h /` to see free space. There is
no automatic file shrinking yet. Shrinking needs spare disk space, so ask for help
if the disk is nearly full.

More technical details: [misc/RETENTION.md](../misc/RETENTION.md).
