# Automatic tarakernel rebuilds for Ubuntu kernel updates

DKMS compiles tarakernel for newly installed kernels using their matching
headers. Fresh Ubuntu installations install DKMS and generic headers and
register the current source automatically. The daily upgrade keeps it current:
when a release changes the module source, the managed adapter registers the new
version and builds/verifies it for the current and newest installed kernels,
without loading the new module or rebooting. The new build is used from the next
reboot. The installer does not start taralink or run `compile.pl`; it
also runs reviewed local database migrations. Ubuntu recommends
DKMS for modules maintained outside the kernel tree.

On each Ubuntu machine with a generic kernel:

```bash
clear
cd /path/to/taransvar
sudo apt-get install -y dkms build-essential linux-headers-generic
sudo bash misc/install_tarakernel_dkms.sh
dkms status -m tarakernel
modinfo -n tarakernel
```

Run commands on the node being prepared, not on the virtualization host.
For a different kernel flavour, install its matching header metapackage.
Check that the new kernel's headers are available before a reboot. DKMS
automatically builds registered modules when Ubuntu installs a new kernel;
the installer also builds for the newest installed boot kernel if that kernel
was installed before DKMS registration. The installed `AUTOINSTALL=yes` configuration also supports its boot-time
autoinstaller. The taralink systemd unit loads the module at startup.

The installer applies reviewed, compatible local database migrations from
version 89 through 98 in order. It also installs a timer that retries after
boot and every five minutes. Each migration updates `setup.dbVersion` only
after its SQL statements succeed. A failure is reported and retried; it does
not stop the separately managed `taralink.service`. No fields or tables are
deleted by these reviewed migrations. Future migrations must be reviewed and
added to the allowed range before they run automatically.

A machine that already installed DKMS before this migration feature can
enable the database updater separately:

```bash
clear
cd /path/to/taransvar
git pull --ff-only
sudo bash misc/install_db_migrations.sh
systemctl status tarasec-db-migrate.service --no-pager
```

The existing read-only version check still runs when `taralink.service`
starts. Run `sudo perl misc/check_db_version.pl` manually to inspect a
mismatch. Inspect migration failures with
`journalctl -u tarasec-db-migrate.service -b`.

The DKMS version is derived from the module source: `src-` followed by 12 hex
digits of a hash over `tarakernel/` (build products and dkms.conf's
`PACKAGE_VERSION` line excluded). `bash misc/install_tarakernel_dkms.sh
--print-version` prints it for a checkout. A source change is therefore a new
version in `/usr/src/tarakernel-<version>`; an existing directory is reused only
when its source has that same hash. Installing a new version first uninstalls the
old one for each kernel (DKMS keeps one per kernel) and restores it if the new
build fails. The previous version stays registered for rollback; older versions
that are not installed anywhere are removed. Units still on the original `1.0`
registration move to the source-derived version on their next daily upgrade.
Missing DKMS, build tools or headers exit with code 3, which the daily upgrade
reports as a pending prerequisite instead of a failure. Building a module for a new kernel does
not fix a kernel bug in the module or a module-signing requirement such as
Secure Boot. After reboot, check `systemctl status taralink`,
`lsmod | grep tarakernel`, and `journalctl -u taralink -b`.
