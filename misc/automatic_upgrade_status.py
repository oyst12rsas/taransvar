#!/usr/bin/env python3
"""Read-only, credential-free evidence for the automatic-maintenance dot."""
import json
import os
import tempfile
import subprocess
import time
from pathlib import Path


def collect(root=Path('/'), probe=None, now=None):
    now = time.time() if now is None else now
    def systemd(unit, property):
        try:
            return subprocess.run(['systemctl', 'show', unit, '--property='+property, '--value'],
                                  capture_output=True, text=True, timeout=2, check=True).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return 'unknown'
    probe = probe or systemd
    enrolled = (root/'etc/tarasec/managed-upgrade.json').is_file()
    result = dict(enrolled=enrolled, checked_at=int(now))
    if not enrolled:
        return result
    timer = 'tarasec-managed-upgrade.timer'
    service = 'tarasec-managed-upgrade.service'
    result.update(timer_enabled=probe(timer, 'UnitFileState'),
                  timer_active=probe(timer, 'ActiveState'),
                  service_active=probe(service, 'ActiveState'),
                  service_result=probe(service, 'Result'))
    try:
        ended = int(probe(service, 'ExecMainExitTimestampMonotonic')) / 1_000_000
        if ended > 0:
            result['last_run_age_seconds'] = max(0, int(time.monotonic() - ended))
    except (ValueError, TypeError):
        pass
    if 'last_run_age_seconds' not in result:
        # systemd forgets the service exit time on reboot. The persistent
        # timer's stamp file keeps the last trigger, so a run before the
        # reboot still counts instead of reporting "no completed run".
        try:
            triggered = (root/'var/lib/systemd/timers'/('stamp-'+timer)).stat().st_mtime
            if 0 < triggered <= now + 60:
                result['last_run_age_seconds'] = max(0, int(now - triggered))
        except OSError:
            pass
    try:
        state = json.loads((root/'var/lib/tarasec/upgrade/state.json').read_text())
        managed = state.get('managed_upgrade', {})
        scheduler = managed.get('scheduler', {})
        result['scheduler_status'] = scheduler.get('status', 'unknown')
        result['last_check_at'] = scheduler.get('checked_at')
        # A later verified upgrade (a manual run, for example) supersedes an
        # earlier failed or blocked nightly run: that failure is no longer current.
        verified = managed.get('verified_at') if managed.get('status') == 'verified' else None
        if isinstance(verified, (int, float)) and not isinstance(verified, bool) and verified <= now + 60:
            age = result.get('last_run_age_seconds')
            service_ended = now - age if isinstance(age, int) else None
            if result['service_result'] not in ('', 'success', 'unknown') and (service_ended is None or verified >= service_ended):
                result.update(service_result='success', superseded_at=int(verified))
                if result['service_active'] == 'failed': result['service_active'] = 'inactive'
            checked = scheduler.get('checked_at')
            if result['scheduler_status'] == 'blocked' and (not isinstance(checked, (int, float)) or verified >= checked):
                result.update(scheduler_status='superseded', superseded_at=int(verified))
    except (OSError, ValueError, AttributeError):
        result['scheduler_status'] = 'unknown'
    return result


if __name__ == '__main__':
    import sys
    result = collect()
    if sys.argv[1:] == ['--write']:
        destination = Path('/var/lib/tarasec/upgrade/automatic-status.json')
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix='automatic-', dir=destination.parent)
        try:
            with os.fdopen(fd, 'w') as target:
                os.fchmod(target.fileno(), 0o644)
                json.dump(result, target)
                target.write('\n')
            os.replace(temporary, destination)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    elif not sys.argv[1:]:
        print(json.dumps(result))
    else:
        raise SystemExit('Usage: automatic_upgrade_status.py [--write]')
