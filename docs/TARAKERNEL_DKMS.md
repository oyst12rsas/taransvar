# Automatic tarakernel rebuilds for Ubuntu kernel updates

DKMS compiles tarakernel for newly installed kernels using their matching
headers. Fresh Ubuntu installations install DKMS and generic headers and
register the current source automatically. Existing nodes can prepare a pending
kernel with the owner-requested `sudo tarasec upgrade`; the managed adapter
builds/verifies the current and newest installed kernels without loading the new
module or rebooting. The task remains held from nightly fleet upgrades pending
local testing. The installer does not start taralink or run `compile.pl`; it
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

Each distinct module source is its own DKMS version, `1.0+<digest>`: the
`PACKAGE_VERSION` from `tarakernel/dkms.conf` plus the first 12 hex digits of a
SHA-256 over the source files. The registered copy in
`/usr/src/tarakernel-<version>` is the repository source with only
`PACKAGE_VERSION` rewritten. An unchanged source maps to the same version, and
the installer only verifies it. When the source changes, the installer:

1. registers the new version and builds it for the running and the newest
   installed kernel; if a build fails nothing installed changes;
2. for each kernel, uninstalls the previous version and installs the new one,
   reinstalling the previous one if that fails;
3. verifies both kernels, then unregisters older versions (with
   `AUTOINSTALL=yes`, two registered versions would compete at the next kernel
   update) and keeps their source under
   `/var/lib/tarasec/upgrade/backups/dkms-<time>/source/` for rollback.

Nodes registered with the old fixed `1.0` version migrate the same way on their
next run. The installer refuses a `/usr/src/tarakernel-<version>` that differs
from the source it is named after. The module on disk changes; the loaded
module does not. Load the new module deliberately, after Taralink is updated if
the kernel report format changed (for example #422): reboot, or stop
`taralink.service`, `rmmod tarakernel` and start `taralink.service` again (its
`modprobe` does nothing while the old module is loaded).

Building a module for a new kernel does not fix a kernel bug in the module or a
module-signing requirement such as Secure Boot. After reboot, check
`systemctl status taralink`, `lsmod | grep tarakernel`,
`dkms status -m tarakernel` and `journalctl -u taralink -b`.
