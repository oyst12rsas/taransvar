#!/usr/bin/env python3
"""Start one TaraSec service that failed or stopped, and check that it stays up.

The issue catalog's "service_start" handler: the operations agent runs it with the
issue key (service:<unit>) before any AI is asked. Exit 0 means the unit works.
"""
import re
import subprocess
import sys
import time

UNIT = re.compile(r'(?:tarasec-[A-Za-z0-9@_.:-]{1,100}|taralink|worker_[a-z0-9_]{1,60})\.service')
SETTLE_SECONDS = 15


def systemctl(*args, timeout=90):
    done = subprocess.run(['/usr/bin/systemctl', *args], capture_output=True, text=True, timeout=timeout)
    return done.returncode, done.stdout


def properties(unit, call=systemctl):
    _, output = call('show', unit, '--no-pager', '--property=LoadState,ActiveState,Type,Result,UnitFileState,NRestarts')
    return dict(line.split('=', 1) for line in output.splitlines() if '=' in line)


def start(key, call=systemctl, sleep=time.sleep):
    unit = key.partition(':')[2] if key.startswith('service:') else ''
    if not UNIT.fullmatch(unit):
        return 2, 'Not a TaraSec service'
    before = properties(unit, call)
    if before.get('LoadState') != 'loaded' or before.get('UnitFileState') in ('disabled', 'masked'):
        return 2, unit + ' is not installed, or switched off by the owner'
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
