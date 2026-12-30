"""Owner-configured demo commands and typed production resource protection."""
import os
import fcntl
from pathlib import Path
import re
import stat
from operations_policy import maintenance_enabled, experimental_enabled


def validate_command(decision, policy):
    if not experimental_enabled(policy):
        raise ValueError('Experimental commands require explicit demo authorization')
    argv = decision.get('argv')
    if (not isinstance(argv, list) or not 1 <= len(argv) <= 64
            or any(not isinstance(x, str) or not x or '\x00' in x or len(x) > 4096 for x in argv)
            or not argv[0].startswith('/')):
        raise ValueError('Command must be a bounded argv array with an absolute executable')
    # This is explicit root authority, not a sandbox: scripts/interpreters can do more.
    if argv[0] in ('/sbin/reboot', '/sbin/shutdown', '/usr/sbin/reboot', '/usr/sbin/shutdown'):
        raise ValueError('Use the separately governed reboot action')
    if Path(argv[0]).name == 'systemctl' and any(x in argv for x in ('reboot', 'poweroff', 'halt', 'kexec')):
        raise ValueError('Use the separately governed reboot action')
    for field in ('reason', 'expected_result', 'recovery_plan'):
        if not isinstance(decision.get(field), str) or not decision[field].strip():
            raise ValueError('Command requires reason, expected result and recovery plan')
    return argv



def read_only_command(argv, results):
    """Only fixed syntax inspection of the observed gateway file skips quiet gating."""
    executable = results.get('gateway_startup', {}).get('result', {}).get('properties', {}).get('executable', {})
    path = executable.get('path')
    return (isinstance(path, str) and path.startswith('/') and executable.get('regular_file') is True
            and argv in (['/usr/bin/bash', '-n', path], ['/bin/bash', '-n', path]))


_BIN_DIRS = ('/usr/sbin/', '/usr/bin/', '/sbin/', '/bin/')
_SYSTEMCTL_READ = {'status', 'is-active', 'is-enabled', 'is-failed', 'show', 'cat',
                   'list-units', 'list-timers', 'list-unit-files'}
_JOURNAL_WRITES = ('--vacuum', '--rotate', '--flush', '--sync', '--setup-keys', '--relinquish',
                   '--smart-relinquish', '--update-catalog', '--output-fields')
_IPTABLES_READ = {'-S', '-L', '-n', '-v', '-x', '-w', '-t', '--line-numbers', '--list',
                  '--list-rules', '--numeric', '--verbose', '--exact'}


def inspection_only(argv):
    """Fixed inspection commands whose interruption cannot leave partial changes.

    Used only to reconcile an interrupted command marker, not to widen what the
    model may execute. Anything not recognised stays with the owner.
    """
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
        return False
    head, args = argv[0], argv[1:]
    if not head.startswith(_BIN_DIRS) or '/' in head[len(next(d for d in _BIN_DIRS if head.startswith(d))):]:
        return False
    name = Path(head).name
    if name in ('uptime', 'uname', 'df', 'free', 'lsmod', 'id', 'ps', 'who', 'w', 'lsblk', 'findmnt'):
        return True
    if name == 'ss':
        return all(re.fullmatch(r'-[ltunapeimHxsw46orbOE]+', x) for x in args)
    if name == 'systemctl':
        verbs = [x for x in args if not x.startswith('-')]
        return bool(verbs) and verbs[0] in _SYSTEMCTL_READ and all(
            x in ('--no-pager', '--all', '-a', '--full', '-l', '--no-legend', '--plain', '--failed')
            or x.startswith(('-p', '--property', '--value', '--type', '--state'))
            or not x.startswith('-') for x in args)
    if name == 'journalctl':
        return not any(x.startswith(_JOURNAL_WRITES) for x in args)
    if name in ('iptables', 'ip6tables'):
        flags = [x for x in args if x.startswith('-')]
        return any(x in ('-S', '-L', '--list', '--list-rules') for x in flags) and all(x in _IPTABLES_READ for x in flags)
    if name == 'ip':
        words = [x for x in args if not x.startswith('-')]
        return bool(words) and words[0] in ('a', 'addr', 'address', 'l', 'link', 'r', 'route', 'rule', 'n', 'neigh') \
            and (len(words) == 1 or words[1] in ('show', 'list', 'ls', 'get')) and len(words) <= 4
    return False


def reconcile_interrupted(state, boot_id):
    """Clear a stale command marker when that is provably safe.

    The marker is set before dispatch and removed after completion, so a marker
    seen by a later run means the worker died mid-command. Inspection commands
    changed nothing and are cleared. A changing command stays blocked until the
    owner runs --reconcile, even after a reboot, because it may be half applied.
    Returns the cleared marker or None.
    """
    pending = state.get('command_pending')
    if not isinstance(pending, dict):
        return None
    if inspection_only(pending.get('argv')):
        state.pop('command_pending', None)
        return dict(pending, reconciled='inspection_only', reconciled_boot=boot_id)
    return None


def pressure(config):
    disk = os.statvfs('/')
    used = 100 * (disk.f_blocks - disk.f_bfree) / max(1, disk.f_blocks - disk.f_bfree + disk.f_bavail)
    memory = dict((line.split(':')[0], int(line.split()[1]))
                  for line in Path('/proc/meminfo').read_text().splitlines())
    available = 100 * memory['MemAvailable'] / max(1, memory['MemTotal'])
    load = os.getloadavg()[0] / max(1, os.cpu_count() or 1)
    values = {'disk_used_bytes': (disk.f_blocks - disk.f_bfree) * disk.f_frsize,
              'disk_available_bytes': disk.f_bavail * disk.f_frsize, 'disk_used_percent': round(used, 2), 'memory_available_percent': round(available, 2),
              'load_per_cpu': round(load, 2)}
    values['disk_threshold_percent'] = float(config.get('disk_used_percent', 85))
    values['triggered'] = (used >= float(config.get('disk_used_percent', 85))
        or available <= float(config.get('memory_available_percent', 10))
        or load >= float(config.get('load_per_cpu', 2)))
    return values


GATE_DEFAULTS = dict(pressure_trigger_samples=3, disk_clear_margin_percent=3,
                     memory_clear_margin_percent=5, load_clear_ratio=0.8)


def gate_settings(config):
    result = {}
    for name, default in GATE_DEFAULTS.items():
        value = config.get(name, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            value = default
        result[name] = value
    result['pressure_trigger_samples'] = max(1, min(60, int(result['pressure_trigger_samples'])))
    result['load_clear_ratio'] = min(1.0, float(result['load_clear_ratio']))
    return result


def gate_pressure(state, values, config, now):
    """Debounce and hysteresis between raw measurements and the issue lifecycle.

    The raw check runs every minute against one threshold. A value hovering at
    the threshold (memory near 10% on a small node, disk near 85%) would open and
    solve the resource issue on alternate ticks, each flip a new event and a new
    'threshold crossed' model trigger. Pressure therefore counts only after
    pressure_trigger_samples consecutive raw triggers, and clears only once every
    value is back past its threshold by a margin. A re-measurement within the same
    tick (after housekeeping) can clear pressure but never adds a sample.

    Memory has its own gate: it is another problem than a full disk or a busy CPU,
    with its own issue and evidence.
    """
    cfg = gate_settings(config)
    memory = values.get('memory_available_percent', 100)
    disk, load = values.get('disk_used_percent', 0), values.get('load_per_cpu', 0)
    memory_limit = float(config.get('memory_available_percent', 10))
    disk_limit, load_limit = float(config.get('disk_used_percent', 85)), float(config.get('load_per_cpu', 2))
    checks = {  # part: (over its threshold, back past it by the margin)
        'memory': (memory <= memory_limit, memory > memory_limit + cfg['memory_clear_margin_percent']),
        'disk_or_load': (disk >= disk_limit or load >= load_limit,
                         disk < disk_limit - cfg['disk_clear_margin_percent'] and load < load_limit * cfg['load_clear_ratio'])}
    gate = state.get('resource_pressure_gate')
    if not isinstance(gate, dict):
        # First run after an upgrade: keep an already-triggered condition open
        # instead of solving it and rediscovering it a few ticks later.
        previous = state.get('resource_pressure')
        active = isinstance(previous, dict) and previous.get('triggered') is True
        gate = dict(active=active, streak=cfg['pressure_trigger_samples'] if active else 0, at=None)
    parts = gate.get('parts') if isinstance(gate.get('parts'), dict) else {}
    result = {}
    for name, (raw, clear) in checks.items():
        # Before the split one gate covered everything: each part that has not cleared inherits it.
        old = parts.get(name) if isinstance(parts.get(name), dict) else dict(
            active=gate.get('active') is True and not clear, streak=gate.get('streak', 0))
        streak = old.get('streak') if isinstance(old.get('streak'), int) else 0
        if gate.get('at') != now:
            streak = streak + 1 if raw else 0
        active = old.get('active') is True
        if not active and raw and streak >= cfg['pressure_trigger_samples']:
            active = True
        elif active and not raw and clear:
            active = False
        result[name] = dict(active=active, streak=min(streak, 1000))
    active = any(part['active'] for part in result.values())
    state['resource_pressure_gate'] = dict(active=active, streak=max(part['streak'] for part in result.values()),
                                           at=now, parts=result)
    return dict(values, raw_triggered=values.get('triggered') is True, triggered=active,
                memory_pressure=result['memory']['active'], disk_or_load_pressure=result['disk_or_load']['active'])


def validate_resource(decision, policy, evidence):
    config = policy.get('resource_protection', {})
    if not maintenance_enabled(policy) or evidence.get('triggered') is not True:
        raise ValueError('Resource action requires Demo or Production mode and measured pressure')
    operation = decision.get('operation')
    target = decision.get('target')
    if operation == 'delete_log':
        if target not in config.get('disposable_logs', []):
            raise ValueError('Log is not explicitly disposable')
        path = Path(target)
        if not path.is_absolute() or '..' in path.parts or not str(path).startswith('/var/log/'):
            raise ValueError('Disposable logs must be explicit paths under /var/log')
        for part in [path, *path.parents]:
            if part.is_symlink():
                raise ValueError('Symlink log paths are prohibited')
        if not stat.S_ISREG(path.stat().st_mode):
            raise ValueError('Disposable log must be a regular file')
    elif operation == 'stop_service':
        protected = {'ssh.service', 'sshd.service', 'rsyslog.service', 'systemd-journald.service',
                     'netbird.service', 'tarasec-gateway.service', 'taralink.service',
                     'tarasec-operations-agent.service', 'tarasec-operations-activity.service'}
        protected.update(config.get('protected_services', []))
        if target not in config.get('stoppable_services', []) or target in protected:
            raise ValueError('Service is not designated nonessential')
        if not re.fullmatch(r'[A-Za-z0-9_.@-]+\.service', target):
            raise ValueError('Invalid service name')
    elif operation == 'request_assistance':
        if config.get('allow_request_assistance') is not True or not config.get('assistance_executable'):
            raise ValueError('Assistance adapter not configured')
    else:
        raise ValueError('Unknown resource operation')
    return config


def perform_resource(decision, config, run, trusted):
    operation, target = decision['operation'], decision.get('target')
    if operation == 'delete_log':
        # Truncate the authorized disposable file: writers retain their inode.
        fd = os.open(target, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError('Log changed type')
            before = os.fstat(fd).st_size
            os.ftruncate(fd, 0)
            os.fsync(fd)
            return {'exit_code': 0, 'before_bytes': before, 'after_bytes': os.fstat(fd).st_size,
                    'method': 'truncate authorized disposable log'}
        finally:
            os.close(fd)
    if operation == 'stop_service':
        result = run(['/usr/bin/systemctl', 'stop', target], 30)
        check = run(['/usr/bin/systemctl', 'show', target, '--property=ActiveState', '--value'], 10)
        result['verification'] = check
        if check['output'].strip() not in ('inactive', 'failed'):
            result['exit_code'] = 1
        return result
    return run([str(trusted(config['assistance_executable']))], 30)


# Standard upgrades name backup folders by UTC time; managed (daily) upgrades
# by epoch seconds. Both hold database/taransvar.sql.
UPGRADE_BACKUP_NAME = re.compile(r'(?:[0-9]{8}T[0-9]{6}\.[0-9]{6}Z|daily-[0-9]{1,12})')


def prune_upgrade_dumps(directory=Path('/var/lib/tarasec/upgrade'), keep=2):
    """Retain the newest `keep` completed SQL dumps; never touch other recovery files."""
    keep = max(1, int(keep))
    result = {'removed': 0, 'freed_bytes': 0, 'status': 'unchanged', 'kept_newest': keep}
    try:
        if not directory.exists():
            return result
        if directory.resolve() != directory.absolute():
            return dict(result, status='unsafe_path')
        if (directory / 'upgrade.lock').is_symlink():
            return dict(result, status='unsafe_path')
        with (directory / 'upgrade.lock').open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return dict(result, status='upgrade_busy')
            complete = []
            for path in sorted((directory / 'backups').glob('*/database/taransvar.sql')):
                if (not UPGRADE_BACKUP_NAME.fullmatch(path.parent.parent.name)
                        or path.resolve() != path.absolute()
                        or not stat.S_ISREG(path.lstat().st_mode)):
                    continue
                with path.open('rb') as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    stream.seek(max(0, info.st_size - 8192))
                    if b'-- Dump completed on' in stream.read():
                        complete.append((path, info))
            # Newest by when the dump was written, across both naming styles.
            complete.sort(key=lambda item: (item[1].st_mtime_ns, item[0].parent.parent.name))
            for path, info in complete[:-keep]:
                current = path.lstat()
                if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (
                        info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns):
                    continue
                path.unlink()
                result['removed'] += 1
                result['freed_bytes'] += info.st_size
            result['status'] = 'completed'
    except OSError:
        result['status'] = 'filesystem_error'
    return result


RECLAIM_MIN_FREE_BYTES = 256 * 1024 * 1024
RECLAIM_MARGIN_BYTES = 512 * 1024 * 1024
RECLAIM_TIMEOUT_SECONDS = 1800
# Tables with their own .ibd file (SPACE <> 0): rebuilding one in the shared
# ibdata1 would free nothing on disk.
RECLAIM_QUERY = (
    "SELECT t.table_name, t.data_length + t.index_length, t.data_free "
    "FROM information_schema.tables t "
    "JOIN information_schema.INNODB_SYS_TABLES s ON s.NAME = CONCAT(t.table_schema, '/', t.table_name) "
    "WHERE t.table_schema = 'taransvar' AND t.engine = 'InnoDB' AND s.SPACE <> 0 "
    "AND t.data_free >= " + str(RECLAIM_MIN_FREE_BYTES) + " ORDER BY t.data_free DESC LIMIT 5")


def reclaim_table_space(run, available_bytes, mariadb='/usr/bin/mariadb'):
    """Rebuild at most one TaraSec table whose file is mostly empty space after deletions.

    Deleting rows (retention) makes InnoDB pages reusable but never shrinks the file;
    OPTIMIZE TABLE (an online rebuild) does. It writes a fresh copy of the live rows
    first, so a table is only chosen when free disk covers twice its live size plus a
    margin. One table per call keeps each run bounded; the caller repeats while the
    disk stays above its threshold.
    """
    result = {'status': 'nothing_to_reclaim', 'table': None}
    listing = run([mariadb, '-N', '-B', '-e', RECLAIM_QUERY], 60)
    if listing.get('exit_code') != 0:
        return dict(result, status='database_unavailable')
    candidates = []
    for line in (listing.get('output') or '').splitlines():
        fields = line.split('\t')
        if len(fields) != 3 or not re.fullmatch(r'[A-Za-z0-9_]{1,64}', fields[0]):
            continue
        try:
            used, free = int(fields[1]), int(fields[2])
        except ValueError:
            continue
        candidates.append((fields[0], used, free))
    for table, used, free in candidates:
        needed = 2 * used + RECLAIM_MARGIN_BYTES
        if available_bytes < needed:
            result = dict(result, status='insufficient_disk_for_rebuild', table=table,
                          live_bytes=used, reclaimable_bytes=free, needed_bytes=needed)
            continue
        rebuilt = run([mariadb, '-N', '-B', 'taransvar', '-e', 'OPTIMIZE TABLE `' + table + '`'],
                      RECLAIM_TIMEOUT_SECONDS)
        output = rebuilt.get('output') or ''
        ok = rebuilt.get('exit_code') == 0 and re.search(r'\tstatus\tOK\s*$', output, re.M) is not None
        return {'status': 'rebuilt' if ok else 'rebuild_failed', 'table': table,
                'live_bytes': used, 'reclaimable_bytes': free, 'exit_code': rebuilt.get('exit_code')}
    return result


def automatic_log_rotation(policy, evidence, state, now, run, save, record):
    """Apply installed retention rules before any model scheduling or budget check."""
    config = policy.get('resource_protection', {})
    if (not maintenance_enabled(policy)
            or evidence.get('disk_used_percent', 0) < float(config.get('disk_used_percent', 85))
            or now - state.get('last_log_rotation_at', -900) < 900):
        return False
    # Persist before starting so failures/timeouts cannot cause a retry every tick.
    state['last_log_rotation_at'] = now
    save()
    record({'automatic_log_rotation_start': True})
    result = run(['/usr/sbin/logrotate', '/etc/logrotate.conf'], 120)
    after = pressure(config)
    cache_result = None
    if after['disk_used_percent'] >= float(config.get('disk_used_percent', 85)):
        # Package downloads are reproducible; installed packages, databases and
        # recovery configuration files remain outside this housekeeping operation.
        cache_result = run(['/usr/bin/apt-get', 'clean'], 120)
        after = pressure(config)
    backup_result = None
    if after['disk_used_percent'] >= float(config.get('disk_used_percent', 85)):
        # At critical usage keep only the newest completed dump; otherwise two.
        critical = after['disk_used_percent'] >= float(config.get('disk_critical_percent', 90))
        backup_result = prune_upgrade_dumps(keep=1 if critical else 2)
        after = pressure(config)
    reclaim_result = None
    if after['disk_used_percent'] >= float(config.get('disk_used_percent', 85)):
        # Rows deleted by retention leave empty space inside table files; rebuild one.
        reclaim_result = reclaim_table_space(run, after.get('disk_available_bytes', 0))
        after = pressure(config)
    state['last_log_rotation'] = {
        'checked_at': now, 'exit_code': result['exit_code'],
        'upgrade_backup_cleanup': backup_result,
        'table_space_reclaim': reclaim_result,
        'disk_used_percent_before': evidence['disk_used_percent'],
        'disk_used_percent_after': after['disk_used_percent'],
        'package_cache_exit_code': cache_result['exit_code'] if cache_result is not None else None,
    }
    state['resource_pressure'] = after
    save()
    record({'automatic_log_rotation_result': state['last_log_rotation']})
    return True
