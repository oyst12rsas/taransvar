"""Owner-configured demo commands and typed production resource protection."""
import os
from pathlib import Path
import re
import stat
from operations_disk import DEFAULT_DISK_THRESHOLD, housekeeping_evidence, root_disk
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
    disk = root_disk()
    memory = dict((line.split(':')[0], int(line.split()[1]))
                  for line in Path('/proc/meminfo').read_text().splitlines())
    available = 100 * memory['MemAvailable'] / max(1, memory['MemTotal'])
    load = os.getloadavg()[0] / max(1, os.cpu_count() or 1)
    values = dict(disk, memory_available_percent=round(available, 2), load_per_cpu=round(load, 2))
    values['disk_threshold_percent'] = float(config.get('disk_used_percent', DEFAULT_DISK_THRESHOLD))
    values['triggered'] = (disk['disk_used_percent'] >= values['disk_threshold_percent']
        or available <= float(config.get('memory_available_percent', 10))
        or load >= float(config.get('load_per_cpu', 2)))
    return values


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


def automatic_log_rotation(policy, evidence, state, now, run, save, record):
    """Apply installed retention rules before any model scheduling or budget check."""
    config = policy.get('resource_protection', {})
    threshold = float(config.get('disk_used_percent', DEFAULT_DISK_THRESHOLD))
    if (not maintenance_enabled(policy)
            or evidence.get('disk_used_percent', 0) < threshold
            or now - state.get('last_log_rotation_at', -900) < 900):
        return False
    # Persist before starting so failures/timeouts cannot cause a retry every tick.
    state['last_log_rotation_at'] = now
    save()
    record({'automatic_log_rotation_start': True})
    before = root_disk()
    steps = {}
    result = run_housekeeping(['/usr/sbin/logrotate', '/etc/logrotate.conf'], run)
    steps['system_logrotate'] = {'exit_code': result}
    after = pressure(config)
    if after['disk_used_percent'] >= threshold:
        result = run_housekeeping(['/usr/bin/apt-get', 'clean'], run)
        steps['package_cache'] = {'exit_code': result}
        after = pressure(config)
    state['last_log_rotation'] = dict(housekeeping_evidence(before, after, threshold, steps),
        exit_code=steps['system_logrotate']['exit_code'],
        package_cache_exit_code=steps.get('package_cache', {}).get('exit_code'))
    state['resource_pressure'] = after
    save()
    record({'automatic_log_rotation_result': state['last_log_rotation']})
    return True


def run_housekeeping(argv, run):
    try:
        return run(argv, 120)['exit_code']
    except OSError:
        return 127
