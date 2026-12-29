#!/usr/bin/env python3
"""Memory baseline for small nodes (under 2 GiB RAM), applied at install and upgrade.

A 1 GiB node without swap and with default database buffers runs at the edge of
its memory: page cache is evicted and re-read (IO stalls), and the operations
agent sees memory pressure most of the day. This script, run as root:

1. Adds swap when the node has none and the owner configured none: a swapfile
   when the root disk has headroom, otherwise compressed RAM swap (zram), so a
   nearly full disk is not pushed over its pressure threshold.
2. Writes a small-RAM database profile unless the owner already set those
   options, validates it with the server binary, and lowers the dynamic values
   at once so no database restart is needed.

Everything is idempotent and never overrides an explicit owner choice. Use
--report to see the decision without changing anything.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

KiB, MiB, GiB = 1 << 10, 1 << 20, 1 << 30
SMALL_RAM = 2 * GiB
SWAPFILE = Path('/tarasec.swap')
ZRAM_UNIT = Path('/etc/systemd/system/tarasec-zram-swap.service')
SYSCTL = Path('/etc/sysctl.d/60-tarasec-small-node.conf')
DB_NAME = '60-tarasec-small-node.cnf'
DB_KEYS = ('innodb_buffer_pool_size', 'innodb_log_buffer_size', 'key_buffer_size',
           'aria_pagecache_buffer_size', 'tmp_table_size', 'max_heap_table_size',
           'performance_schema')
DYNAMIC = ('innodb_buffer_pool_size', 'key_buffer_size', 'tmp_table_size', 'max_heap_table_size')


def mem_total(meminfo_text):
    for line in meminfo_text.splitlines():
        if line.startswith('MemTotal:'):
            return int(line.split()[1]) * KiB
    raise ValueError('MemTotal missing from /proc/meminfo')


def swap_active(proc_swaps_text):
    return len([line for line in proc_swaps_text.splitlines()[1:] if line.strip()]) > 0


def fstab_swap(fstab_text):
    for line in fstab_text.splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) >= 3 and fields[2] == 'swap':
            return True
    return False


def swap_plan(memory, swap_on, fstab_has, disk_used, disk_available, disk_limit, zram_ok):
    """Return ((kind, bytes) or None, reason). Disk figures as in the agent's pressure()."""
    if memory >= SMALL_RAM:
        return None, 'RAM is 2 GiB or more'
    if swap_on:
        return None, 'swap already active'
    if fstab_has:
        return None, 'owner swap configured in /etc/fstab'
    size = max(512 * MiB, min(2 * GiB, -(-memory // (256 * MiB)) * 256 * MiB))
    total = max(1, disk_used + disk_available)
    after = 100 * (disk_used + size) / total
    if after <= disk_limit - 5 and disk_available - size >= GiB:
        return ('swapfile', size), 'disk has headroom (%.0f%% used after a %d MiB swapfile)' % (after, size // MiB)
    if zram_ok:
        zram = max(256 * MiB, memory // 2 // MiB * MiB)
        return ('zram', zram), 'no disk headroom (a swapfile would leave %.0f%% used); using compressed RAM swap' % after
    # How much must go before the same swapfile fits under both limits.
    needed = max(disk_used + size - (disk_limit - 5) * total / 100, size + GiB - disk_available)
    return None, ('no disk headroom and zram unavailable; free about %.1f GiB on / and rerun '
                  '(a %d MiB swapfile must leave the disk at most %.0f%% used and 1 GiB free)'
                  % (-(-needed // (100 * MiB)) / 10, size // MiB, disk_limit - 5))


def db_profile(flavor, memory):
    pool = '64M' if memory < 1280 * MiB else '128M'
    lines = ['# Written by TaraSec misc/configure_small_node_memory.py for nodes under 2 GiB RAM.',
             '# To change them, edit this file or set your own values in a later file; upgrades',
             '# then leave both alone. Empty this file to go back to the server defaults.',
             '[mysqld]',
             'innodb_buffer_pool_size = ' + pool,
             'innodb_log_buffer_size = 8M']
    if flavor == 'mariadb':
        # Ubuntu's MySQL package sets its own small key_buffer_size, in a file read after this one.
        lines += ['key_buffer_size = 8M', 'aria_pagecache_buffer_size = 16M']
    lines += ['tmp_table_size = 16M', 'max_heap_table_size = 16M', 'performance_schema = OFF']
    return '\n'.join(lines) + '\n'


def owner_db_settings(print_defaults_text):
    """Options from my_print_defaults that this profile would otherwise set."""
    found = set()
    for line in print_defaults_text.splitlines():
        name = line.strip().lstrip('-').split('=', 1)[0].replace('-', '_')
        if name in DB_KEYS:
            found.add(name)
    return sorted(found)


def effective(print_defaults_text):
    """The value each profile option ends up with: the last file that sets it wins."""
    values = {}
    for line in print_defaults_text.splitlines():
        name, _, value = line.strip().lstrip('-').partition('=')
        if name.replace('-', '_') in DB_KEYS:
            values[name.replace('-', '_')] = value.strip()
    return values


def profile_values(profile_text):
    return dict(line.split(' = ', 1) for line in profile_text.splitlines() if ' = ' in line)


def size_bytes(text):
    text = str(text).strip().upper()
    factor = {'K': KiB, 'M': MiB, 'G': GiB}.get(text[-1:], 1)
    return int(text[:-1] if factor > 1 else text) * factor


def lowered(profile_text, current):
    """SET GLOBAL statements that only ever lower a running value."""
    wanted = profile_values(profile_text)
    result = []
    for name in DYNAMIC:
        if name in wanted and name in current and int(current[name]) > size_bytes(wanted[name]):
            result.append('SET GLOBAL %s = %d' % (name, size_bytes(wanted[name])))
    return result


def disk_limit():
    try:
        config = json.loads(Path('/etc/tarasec/operations-agent.json').read_text())
        value = float(config.get('resource_protection', {}).get('disk_used_percent', 85))
        return value if 50 <= value <= 99 else 85.0
    except (OSError, ValueError, AttributeError):
        return 85.0


def run(argv, **kwargs):
    return subprocess.run([str(a) for a in argv], text=True, capture_output=True, **kwargs)


def zram_available():
    return (shutil.which('zramctl') is not None and Path('/run/systemd/system').exists()
            and run(['modprobe', '-n', '-q', 'zram']).returncode == 0)


def db_flavor():
    if Path('/etc/mysql/mariadb.conf.d').is_dir():
        return 'mariadb', Path('/etc/mysql/mariadb.conf.d'), shutil.which('mariadbd') or '/usr/sbin/mysqld', shutil.which('mariadb') or shutil.which('mysql')
    if Path('/etc/mysql/mysql.conf.d').is_dir():
        return 'mysql', Path('/etc/mysql/mysql.conf.d'), '/usr/sbin/mysqld', shutil.which('mysql')
    return None, None, None, None


def write(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name('.' + path.name + '.tarasec-new')
    temporary.write_text(text)
    temporary.chmod(mode)
    temporary.replace(path)


def make_swapfile(size):
    SWAPFILE.touch(mode=0o600)
    SWAPFILE.chmod(0o600)
    created = run(['fallocate', '-l', str(size), SWAPFILE]).returncode == 0
    if not created or run(['mkswap', SWAPFILE]).returncode or run(['swapon', SWAPFILE]).returncode:
        # Some filesystems reject swap on fallocated extents; write real blocks.
        run(['swapoff', SWAPFILE])
        if run(['dd', 'if=/dev/zero', 'of=' + str(SWAPFILE), 'bs=1M', 'count=' + str(size // MiB)]).returncode \
                or run(['mkswap', SWAPFILE]).returncode or run(['swapon', SWAPFILE]).returncode:
            SWAPFILE.unlink(missing_ok=True)
            raise RuntimeError('could not create ' + str(SWAPFILE))
    fstab = Path('/etc/fstab')
    text = fstab.read_text()
    if str(SWAPFILE) not in text:
        write(fstab, text.rstrip('\n') + '\n# TaraSec small-node swap\n' + str(SWAPFILE) + ' none swap sw 0 0\n')


def zram_unit(size):
    megabytes = '%dM' % (size // MiB)
    start = ('modprobe zram && dev=$(zramctl --find --size %s --algorithm zstd 2>/dev/null || zramctl --find --size %s)'
             ' && mkswap "$dev" && swapon -p 100 "$dev" && echo "$dev" > /run/tarasec-zram-swap') % (megabytes, megabytes)
    stop = 'dev=$(cat /run/tarasec-zram-swap) && swapoff "$dev" && zramctl --reset "$dev"; rm -f /run/tarasec-zram-swap'
    # systemd expands $NAME in Exec lines itself; $$ passes a literal $ to the shell.
    start, stop = start.replace('$', '$$'), stop.replace('$', '$$')
    return '\n'.join([
        '[Unit]', 'Description=TaraSec compressed RAM swap for small nodes', 'DefaultDependencies=no',
        'Before=swap.target shutdown.target', 'Conflicts=shutdown.target', '',
        '[Service]', 'Type=oneshot', 'RemainAfterExit=yes',
        "ExecStart=/bin/sh -c '%s'" % start, "ExecStop=/bin/sh -c '%s'" % stop, '',
        '[Install]', 'WantedBy=swap.target', ''])


def make_zram(size):
    write(ZRAM_UNIT, zram_unit(size))
    run(['systemctl', 'daemon-reload'])
    result = run(['systemctl', 'enable', '--now', 'tarasec-zram-swap.service'])
    if result.returncode:
        raise RuntimeError('tarasec-zram-swap.service failed: ' + (result.stderr or result.stdout).strip()[-300:])


def swap_not_ours():
    """Why swap must be left alone, or None."""
    if run(['systemd-detect-virt', '--container', '--quiet']).returncode == 0:
        return 'a container uses the swap of its host'
    if SYSCTL.exists() and not ZRAM_UNIT.exists() and not swap_active(Path('/proc/swaps').read_text()):
        return 'the swap added earlier was removed since; leaving it off'
    return None


def configure_swap(memory, report_only):
    reason = swap_not_ours() if memory < SMALL_RAM else None
    if reason:
        print('Swap: no change (' + reason + ')')
        return
    stat = os.statvfs('/')
    plan, reason = swap_plan(memory, swap_active(Path('/proc/swaps').read_text()),
                             fstab_swap(Path('/etc/fstab').read_text()) or ZRAM_UNIT.exists(),
                             (stat.f_blocks - stat.f_bfree) * stat.f_frsize, stat.f_bavail * stat.f_frsize,
                             disk_limit(), zram_available())
    print('Swap: ' + (('%s %d MiB' % (plan[0], plan[1] // MiB)) if plan else 'no change') + ' (' + reason + ')')
    if plan is None or report_only:
        return
    (make_swapfile if plan[0] == 'swapfile' else make_zram)(plan[1])
    write(SYSCTL, '# TaraSec small-node swap preference\nvm.swappiness = %d\n' % (10 if plan[0] == 'swapfile' else 100))
    run(['sysctl', '-q', '-p', SYSCTL])


def configure_database(memory, report_only):
    flavor, directory, server, client = db_flavor()
    if memory >= SMALL_RAM or flavor is None:
        print('Database: no change (' + ('RAM is 2 GiB or more' if flavor else 'no MariaDB/MySQL configuration directory') + ')')
        return
    target = directory / DB_NAME
    profile = db_profile(flavor, memory)
    # Only MariaDB's tool knows --mysqld; MySQL's wants the group names the server reads.
    defaults = run(['my_print_defaults'] + (['--mysqld'] if flavor == 'mariadb' else ['mysqld', 'server']))
    if defaults.returncode:
        print('Database: no change (could not read the effective configuration)')
        return
    if target.exists():
        if target.read_text() != profile:
            print('Database: no change (' + str(target) + ' was edited)')
            return
        wanted, now = profile_values(profile), effective(defaults.stdout)
        owner = sorted(name for name in wanted if now.get(name) != wanted[name])
    else:
        owner = [name for name in owner_db_settings(defaults.stdout) if name in profile_values(profile)]
    if owner:
        print('Database: no change (owner sets ' + ', '.join(owner) + ')')
        return
    print('Database: ' + flavor + ' small-RAM profile in ' + str(target))
    if report_only:
        return
    existed = target.exists()
    write(target, profile)
    # The server rejects unknown or invalid options here; never leave a file
    # that would stop the database at its next restart.
    # MySQL's --help accepts unknown options, so it needs its own check.
    check = ['--help', '--verbose'] if flavor == 'mariadb' else ['--validate-config', '--user=mysql']
    if Path(server).exists() and run([server, *check], timeout=60).returncode:
        if not existed:
            target.unlink()
        print('Database: profile rejected by ' + str(server) + '; left unchanged')
        return
    if client:
        query = run([client, '-NBe', 'SELECT ' + ', '.join('@@' + name for name in DYNAMIC)], timeout=30)
        if query.returncode == 0 and query.stdout.split():
            current = dict(zip(DYNAMIC, query.stdout.split()))
            for statement in lowered(profile, current):
                print('Database: ' + statement + (' (ok)' if run([client, '-e', statement], timeout=120).returncode == 0 else ' (failed; applies at next restart)'))
    print('Database: performance_schema and log buffer settings apply at the next database restart')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('--report', action='store_true', help='show the decision without changing anything')
    args = parser.parse_args(argv)
    if os.geteuid() != 0 and not args.report:
        raise SystemExit('Run as root (or use --report)')
    memory = mem_total(Path('/proc/meminfo').read_text())
    print('Small-node memory baseline: %d MiB RAM' % (memory // MiB))
    failures = 0
    for step in (configure_swap, configure_database):
        try:
            step(memory, args.report)
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
            failures += 1
            print(step.__name__ + ' failed: ' + str(error))
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
