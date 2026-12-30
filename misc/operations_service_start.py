#!/usr/bin/env python3
"""Start one TaraSec service that failed or stopped, and check that it stays up.

The issue catalog's "service_start" handler: the operations agent runs it with the
issue key (service:<unit>) before any AI is asked. Exit 0 means the unit works,
4 that only a person can clear what is in the way, 75 that nothing was started
because an upgrade is already running, and 76 that a long run was started: the
agent judges that one by how it ends.
"""
import fcntl
import re
import subprocess
import sys
import time
from pathlib import Path

UNIT = re.compile(r'(?:tarasec-[A-Za-z0-9@_.:-]{1,100}|taralink|worker_[a-z0-9_]{1,60})\.service')
SETTLE_SECONDS = 15
NEEDS_PERSON = 4  # operations_issue_catalog.NEEDS_PERSON
BUSY = 75         # operations_issue_catalog.BUSY
STARTED = 76      # operations_issue_catalog.STARTED
# Runs for up to 35 minutes, and makes its own rollout, freeze and quiet-time checks.
UPGRADE = 'tarasec-managed-upgrade.service'
UPGRADE_LOCKS = tuple(Path('/var/lib/tarasec/upgrade') / name for name in ('daily.lock', 'upgrade.lock'))
HOTSPOT_DNS = 'tarasec-hotspot-dns.service'
HOTSPOT_CONF = Path('/etc/tarasec/hotspot-dns.conf')


def systemctl(*args, timeout=90):
    done = subprocess.run(['/usr/bin/systemctl', *args], capture_output=True, text=True, timeout=timeout)
    return done.returncode, done.stdout


def properties(unit, call=systemctl):
    _, output = call('show', unit, '--no-pager', '--property=LoadState,ActiveState,Type,Result,UnitFileState,NRestarts')
    return dict(line.split('=', 1) for line in output.splitlines() if '=' in line)


def command(*argv):
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    return done.returncode, done.stdout


def hotspot_ready(call=command, sleep=time.sleep, conf=HOTSPOT_CONF, net=Path('/sys/class/net')):
    """Bring the Wi-Fi hotspot up if it is down. Returns what stops it, or None.

    Only a hotspot profile that is set to start by itself is started: one with
    autoconnect off is kept down on purpose, or belongs to the guarded hotspot.
    """
    text = conf.read_text()
    values = dict(re.findall(r'^(HOTSPOT_IF|HOTSPOT_IP)=([A-Za-z0-9_.:-]+)$', text, re.M))
    nic, address = values.get('HOTSPOT_IF'), values.get('HOTSPOT_IP')
    if not nic or not address:
        return 'The hotspot interface or address is missing from ' + str(conf)
    if not (net / nic).exists():
        return 'The hotspot Wi-Fi adapter ' + nic + ' is not connected to this machine'

    def up():
        return ' inet ' + address + '/' in ' '.join(call('/usr/sbin/ip', '-4', 'addr', 'show', 'dev', nic)[1].split())
    if up():
        return None
    _, names = call('/usr/bin/nmcli', '-g', 'UUID,TYPE', 'connection', 'show')
    for line in names.splitlines():
        uuid, _, kind = line.partition(':')
        if kind != '802-11-wireless':
            continue
        _, shown = call('/usr/bin/nmcli', '-g', 'connection.interface-name,802-11-wireless.mode,connection.autoconnect',
                        'connection', 'show', uuid)
        if shown.split() != [nic, 'ap', 'yes']:
            continue
        call('/usr/bin/nmcli', '--wait', '40', 'connection', 'up', uuid)
        for _ in range(10):
            if up():
                sleep(3)  # NetworkManager starts its DNS server just after the address.
                return None
            sleep(1)
        return 'The Wi-Fi hotspot on ' + nic + ' did not come up'
    return 'No Wi-Fi hotspot that starts by itself is set up on ' + nic


def upgrade_running(locks=UPGRADE_LOCKS):
    """Whether any upgrade, also one started by hand, holds its lock."""
    for path in locks:
        try:
            with path.open() as lock:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except FileNotFoundError:
            continue
        except BlockingIOError:
            return True
    return False


def start_upgrade(before, call, running):
    if before.get('ActiveState') in ('activating', 'active', 'reloading', 'deactivating') or running():
        return BUSY, 'An upgrade is already running'
    call('reset-failed', UPGRADE)
    code, _ = call('start', '--no-block', UPGRADE)
    return (1, UPGRADE + ' did not start') if code else (STARTED, UPGRADE + ' was started')


def start(key, call=systemctl, sleep=time.sleep, hotspot=hotspot_ready, running=upgrade_running):
    unit = key.partition(':')[2] if key.startswith('service:') else ''
    if not UNIT.fullmatch(unit):
        return 2, 'Not a TaraSec service'
    before = properties(unit, call)
    if before.get('LoadState') != 'loaded' or before.get('UnitFileState') in ('disabled', 'masked'):
        return 2, unit + ' is not installed, or switched off by the owner'
    if unit == UPGRADE:
        return start_upgrade(before, call, running)
    if unit == HOTSPOT_DNS:
        problem = hotspot(sleep=sleep)
        if problem:
            return (1 if problem.endswith('did not come up') else NEEDS_PERSON), problem
    call('reset-failed', unit)
    code, _ = call('start', unit)
    if code:
        return 1, unit + ' did not start'
    if before.get('Type') == 'oneshot':
        after = properties(unit, call)
        return (0, unit + ' ran') if after.get('Result') == 'success' else (1, unit + ' ran and failed')
    first = properties(unit, call).get('NRestarts')
    sleep(SETTLE_SECONDS)  # A service that starts and crashes at once is not repaired.
    after = properties(unit, call)
    if after.get('ActiveState') == 'active' and after.get('NRestarts') == first:
        return 0, unit + ' is running'
    return 1, unit + ' started but did not stay up'


if __name__ == '__main__':
    try:
        status, message = start(sys.argv[1] if len(sys.argv) == 2 else '')
    except (OSError, subprocess.SubprocessError) as error:
        status, message = 1, type(error).__name__
    print(message)
    sys.exit(status)
