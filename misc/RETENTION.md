# Database and diagnostic-log retention

Owners should start with the [user manual](../docs/USER_MANUAL.md). Install and
upgrade run `install_retention.sh --automatic`, which skips machines without a
local database, machines that archive, and machines where the timer was disabled.

Install on each TaraSec gateway/node and the DB server, where its local
`taransvar` database resides. Do not install on a VM host merely because it
hosts those guests. This is independent of the packet-processing cron loop.

```sh
sudo apt-get install -y libdbi-perl libdbd-mysql-perl logrotate
sudo bash misc/install_retention.sh
```

The installer previews eligible rows before enabling a 15-minute systemd timer.
It copies its dependencies into `/usr/local/lib/tarasec-retention`, so moving the
checkout does not break the job. Re-run the installer after pulling an update.
An existing `/etc/tarasec-retention.conf` is preserved.

Default policy:

| Data | Keep | Conditions |
| --- | --- | --- |
| traffic | 1 day (`TRAFFIC_DAYS`) | Both created and lastSeen must be old |
| syslogThreat | 90 days | Handled; no SSH demo or evidence references |
| syslog | 30 days | No remaining threat or local observation evidence reference |
| dhcpEvent | Not deleted | An ISP may have to keep address assignments |
| partnerRouterStatusLog | 3 days (`STATUS_LOG_DAYS`) | Timestamp must be old |
| dmesg, aiResponse, loginAttempt | 30 days | Timestamp must be old |

`syslog.handled` is not a processing queue in the current code; pending processing
is represented by `syslogThreat.handled`, and raw rows referenced by those threats
are preserved. Accounts, credentials, permissions, unit/client state, infections,
hack reports, incident/demo records, assistance, delivery queues, payments and
usage accounting are not deleted. Declared foreign-key references, including
owner-added cascade relationships, also protect parent rows. Missing optional
tables are skipped; a malformed known evidence table stops cleanup.

The task scans primary-key windows of at most 1,000 rows, round-robin across the
eligible tables, with at most 60 windows per table and a 45-second run budget.
Persistent cursors eventually revisit retained rows. Preview always starts from
the beginning, changes no rows or progress, and reports only the scanned windows,
not the full backlog. No additional indexes, schema upgrades or table rebuilds
are required. MariaDB statements have a five-second timeout; MySQL uses lock
timeouts and the service's overall timeout. Errors fail the service and are
visible in its journal. The next run can safely repeat a partially completed scan.

```sh
sudo perl /usr/local/lib/tarasec-retention/db_retention.pl
sudo systemctl start tarasec-retention.service
sudo journalctl -u tarasec-retention.service --no-pager -n 50
sudo systemctl list-timers tarasec-retention.timer
```

A policy file that sets TELEMETRY_DAYS but not the two newer settings keeps its
older value for traffic and status logs. Edit the policy to change retention; `ENABLED=0` disables DB deletions. Disable
the timer to stop both database cleanup and log rotation:

```sh
sudo systemctl disable --now tarasec-retention.timer
```

The explicit diagnostic files in `retention.logrotate` rotate daily or above
20 MiB when checked, keeping seven compressed rotations. Persistent writers use
copytruncate: a small amount of diagnostic output can be lost during rotation.
This is not a strict instantaneous size limit. Ingestion captures, unprocessed
files, SSH credentials and system-managed logs are not touched. Old DHCP capture
archives and other paths outside the list are not removed.

Deleting old database rows normally makes InnoDB pages reusable; it does not
guarantee a smaller database file or immediate extra space in `df`. When the
disk stays above the automatic maintenance threshold after log rotation, the
package cache and old upgrade dumps, the operations agent rebuilds one TaraSec
table per run (`OPTIMIZE TABLE`, an online rebuild) to give that empty space
back. It only picks tables with their own file (`innodb_file_per_table`) and at
least 256 MiB of empty space, largest first, and only when free disk covers
twice the table's live data plus 512 MiB, since the rebuild first writes a
fresh copy. Space in the shared `ibdata1` cannot be returned this way; that
needs a dump and reload.

This task deletes historical telemetry rather than archiving it. If history must
be retained remotely (for example on barracuda), configure and verify an export
and upload workflow before enabling deletion. No remote archive is implied by
installing this task. Existing backups are the recovery path for deleted rows.

## Optional: archive traffic and status logs before deleting them

`misc/tarasec-traffic-archive` copies old `traffic` rows (default 1 day) and
`misc/tarasec-statuslog-archive` old `partnerRouterStatusLog` rows (default 3 days)
to another server over SFTP, restore and check the copy, and only then delete the
rows here. Copy `misc/traffic-archive.conf.example` to `/etc/tarasec-traffic-archive.conf`
and `misc/statuslog-archive.conf.example` to `/etc/tarasec-statuslog-archive.conf`, set
`ARCHIVE_TARGET`, then run `sudo bash misc/install_traffic_archive.sh` and
`sudo bash misc/install_statuslog_archive.sh`. The two jobs share one lock. The automatic
cleanup above skips machines that archive. An unfinished batch stops all later runs
of that job until someone has looked at it.

Upgrade updates an archive job only where its configuration file exists and does not
say `ENABLED=0`. Jobs copied onto machines before the repo had them named the archive
server inside the script and refused retention below 7 days (traffic) or 30 days
(status logs). Upgrade copies that server into `ARCHIVE_TARGET`, and a `RETENTION_DAYS`
equal to that old minimum becomes the policy above; any other value is kept.

Status logs were kept 7 days until the default became 3. Upgrade lowers a status-log
setting that still says 7 (`STATUS_LOG_DAYS` in `/etc/tarasec-retention.conf`,
`RETENTION_DAYS` in `/etc/tarasec-statuslog-archive.conf`) to 3 once, and marks the file
with `# status-log-default-3-days`. After that the file is the owner's: 7 set again is kept.

## Upgrade backups

Every upgrade writes a backup folder under `/var/lib/tarasec/upgrade/backups`
(changed files, and a database dump when the schema changes). Upgrade deletes old
folders while it runs and once more when it has finished, by the disk level the
disk dot shows (used/total; yellow from the operations agent's
`resource_protection.disk_used_percent`, default 85%, red from
`disk_critical_percent`, default 90%):

| Disk | Kept |
| --- | --- |
| green | every folder the upgrade state names (the backups a rollback would use), the 10 newest, and everything younger than 7 days |
| yellow | only the newest folder |
| red | none |

The folder of the upgrade that is still running stays until it finishes. A folder
holding a restore script written in the last hour is always kept, because an
armed rollback (SSH policy: ten minutes) may still run it. Under disk pressure the
operations agent also removes older completed database dumps.
