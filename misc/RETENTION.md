# Database and diagnostic-log retention

Owners should start with the [user manual](../docs/USER_MANUAL.md). Install and
upgrade run `install_retention.sh --automatic`, which skips machines without a
local database, machines that archive, and machines where the timer was disabled.
The standalone core upgrade runs this installer during the runtime update even
when deployment mode is unconfigured. Installation requires a successful policy
preview and the local Perl/DBI, Python, logrotate and systemd dependencies.
The timer does not depend on the Operations Agent or its model connection.
The first scheduled run is due five minutes from boot (or soon after enabling
on an already-booted host), with subsequent runs about 15 minutes after the job
last finished. Both have up to one minute of jitter.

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
| partnerRouterStatusLog | 7 days (`STATUS_LOG_DAYS`) | Timestamp must be old |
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

The scheduled service measures root filesystem bytes available immediately
before and after the retention job. It publishes the latest measurement and
step results in the journal and in
`/var/lib/tarasec-retention/disk-report.json` for the minute reporter. At 85%
usage or higher it also samples the largest common categories on the root
filesystem, including the standard MariaDB data directory, logs, and upgrade
backups. Gatekeeper keeps its disk issue open while current root utilization
meets or exceeds the threshold and shows the last cleanup measurements when available.

Deleting old database rows normally makes InnoDB pages reusable. A successful
retention run can leave filesystem free space unchanged. Table
rebuilds (`OPTIMIZE TABLE`) are deliberately not automatic: they can require
substantial spare disk space and affect live queries. Inspect actual table sizes,
backups and `innodb_file_per_table` before planning that separate operation.

This task deletes historical telemetry rather than archiving it. If history must
be retained remotely (for example on barracuda), configure and verify an export
and upload workflow before enabling deletion. No remote archive is implied by
installing this task. Existing backups are the recovery path for deleted rows.

## Optional: archive traffic before deleting it

`misc/tarasec-traffic-archive` copies old `traffic` rows to another server over SFTP,
restores and checks the copy, and only then deletes the rows here. Copy
`misc/traffic-archive.conf.example` to `/etc/tarasec-traffic-archive.conf`, set
`ARCHIVE_TARGET`, then run `sudo bash misc/install_traffic_archive.sh`. The automatic
cleanup above skips machines that archive. An unfinished batch stops all later runs
until someone has looked at it. Install and upgrade do not change this job.

The retention service samples database storage once daily after a successful
collection. The minute reporter reads the cached sample, and administrators can
see it in Gatekeeper's unit details. It shows allocated disk space in the
TaraSec schema directory, its mount, configured traffic retention, and the five
largest tables with data, index, and estimated row counts. Shared tablespaces,
server logs, and files stored outside the schema directory are outside that
directory total. Row counts are estimates of retained rows.
