"""Fixed read-only diagnostics. No model-supplied paths, commands or arguments."""
import os
from pathlib import Path
import re
import stat
import time

CATALOG = {
    'deployment_status': 'Inspect actual cron reporter fields, agent components, enrollment presence and timers; never read credentials.',
    'logging_policy': 'Read effective journald limits, journal usage, rsyslog rotation rules and timer state; no credentials.',
    'large_logs': 'Find the 20 largest regular log files; metadata only, no contents.',
    'storage_summary': 'Measure allocated space under /var/log and /var/lib.',
    'gateway_startup': 'Inspect gateway service execution metadata and executable accessibility.',
    'ssh_access': 'Read SSH listening/authentication settings, TCP listeners, IPv4/IPv6 filter rules and the app SSH window set. No changes, credentials or command execution from report text.',
    'sql_connections': 'Count local database connections by user, database, command and state, with the longest idle time, against max_connections and wait_timeout. No query text or credentials.',
    'firewall_input': 'Read IPv4/IPv6 INPUT rules with packet counters, TCP/UDP listeners and the configured VPN interface, to plan a narrower VPN allow-list. No changes.',
}


def large_logs(root=Path('/var/log'), seconds=10, maximum=20000):
    deadline = time.monotonic() + seconds
    device = root.stat().st_dev
    largest, errors, scanned, complete = [], 0, 0, True
    def failed(error):
        nonlocal errors
        errors += 1
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=failed):
        kept = []
        for name in dirs:
            try:
                info = (Path(directory) / name).lstat()
                if stat.S_ISDIR(info.st_mode) and info.st_dev == device:
                    kept.append(name)
            except OSError:
                errors += 1
        dirs[:] = kept
        for name in files:
            if time.monotonic() >= deadline or scanned >= maximum:
                complete = False
                break
            scanned += 1
            path = Path(directory) / name
            try:
                info = path.lstat()
                if stat.S_ISREG(info.st_mode) and info.st_dev == device:
                    largest.append({'path': str(path), 'bytes': info.st_size,
                                    'allocated_bytes': info.st_blocks * 512})
                    largest.sort(key=lambda item: item['allocated_bytes'], reverse=True)
                    del largest[20:]
            except OSError:
                errors += 1
        if not complete:
            break
    return {'files': largest, 'scanned': scanned, 'complete': complete and not errors,
            'errors': errors}


def gateway_startup(run):
    result = run(['systemctl', 'show', 'tarasec-gateway.service', '--no-pager',
                  '--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,FragmentPath,ExecStart'], 10)
    # Never submit full ExecStart arguments, which can contain credentials.
    fields = {}
    for line in result['output'].splitlines():
        key, _, value = line.partition('=')
        if key == 'ExecStart':
            match = re.search(r'\bpath=([^ ;]+)', value)
            if match:
                executable = Path(match.group(1))
                details = {'path': str(executable), 'exists': executable.exists(),
                           'executable_by_root': os.access(executable, os.X_OK)}
                try:
                    info = executable.stat()
                    details.update(mode=oct(stat.S_IMODE(info.st_mode)), uid=info.st_uid,
                                   regular_file=stat.S_ISREG(info.st_mode),
                                   file_identity=dict(device=info.st_dev,inode=info.st_ino,
                                       mtime_ns=info.st_mtime_ns,size=info.st_size))
                except OSError:
                    pass
                fields['executable'] = details
        elif key in ('LoadState', 'ActiveState', 'SubState', 'Result', 'ExecMainStatus', 'FragmentPath'):
            fields[key] = value
    return {'exit_code': result['exit_code'], 'properties': fields}


def ssh_access(run):
    """Fixed read-only commands; base SSH settings do not resolve Match rules."""
    def collect(argv):
        try:
            result = run(argv, 10)
            output = result.get('output', '')
            return {'exit_code': result['exit_code'], 'output': output[:8000],
                    'truncated': len(output) > 8000}
        except OSError:
            return {'exit_code': 127, 'output': 'Diagnostic executable unavailable.', 'truncated': False}
    sshd = collect(['/usr/sbin/sshd', '-T'])
    allowed = {'port', 'listenaddress', 'passwordauthentication', 'pubkeyauthentication',
               'authenticationmethods', 'permitrootlogin', 'usepam', 'kbdinteractiveauthentication'}
    settings = {}
    for line in sshd['output'].splitlines():
        key, _, value = line.partition(' ')
        if key in allowed:
            settings.setdefault(key, []).append(value)
    return {'sshd_base': {'exit_code': sshd['exit_code'], 'settings': settings,
                         'note': 'Base settings only; user/source-specific Match rules and new-connection behaviour need separate verification.'},
            'listeners': collect(['/usr/bin/ss', '-lnt']),
            'ipv4_filter': collect(['/usr/sbin/iptables', '-S']),
            'ipv6_filter': collect(['/usr/sbin/ip6tables', '-S']),
            'app_window_set': collect(['/usr/sbin/ipset', 'list', 'tarasec_app_ssh']),
            'note': 'Existing SSH sessions can survive closure. These observations do not prove a new connection is rejected, nor authorize changes to access.'}


def firewall_input(run, conf=Path('/etc/tarasecfw.conf')):
    """Evidence for replacing a broad VPN INPUT accept with explicit rules. Read-only."""
    def collect(argv):
        try:
            result = run(argv, 10)
            # ss and iptables -L pad columns with runs of spaces; they carry no
            # information and made this evidence too large for the model request.
            output = re.sub(r'[ \t]+', ' ', result.get('output', ''))
            return {'exit_code': result['exit_code'], 'output': output[:8000],
                    'truncated': len(output) > 8000}
        except OSError:
            return {'exit_code': 127, 'output': 'Diagnostic executable unavailable.', 'truncated': False}
    interface, ssh_port = 'wt0', '22'
    try:
        for line in conf.read_text(errors='replace').splitlines():
            key, _, value = line.strip().partition('=')
            value = value.strip().strip('"\'')
            if key == 'WAN_INTERFACE' and re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', value):
                interface = value
            elif key == 'SSH_PORT' and re.fullmatch(r'[0-9]{1,5}', value):
                ssh_port = value
    except OSError:
        pass
    return {'vpn_interface': interface, 'ssh_port': ssh_port,
            'ipv4_input': collect(['/usr/sbin/iptables', '-L', 'INPUT', '-v', '-n', '-x', '--line-numbers']),
            'ipv6_input': collect(['/usr/sbin/ip6tables', '-L', 'INPUT', '-v', '-n', '-x', '--line-numbers']),
            'ipv4_rules': collect(['/usr/sbin/iptables', '-S', 'INPUT']),
            'ipv6_rules': collect(['/usr/sbin/ip6tables', '-S', 'INPUT']),
            'listeners': collect(['/usr/bin/ss', '-lntupH']),
            'note': ('Counters show traffic since the rules were loaded. A listener bound to 0.0.0.0, [::] '
                     'or the VPN address is reachable over the VPN interface. SSH_PORT is governed by the '
                     'SSH gate chains; do not add rules that bypass them.')}


SQL_CONNECTIONS = (
    "SELECT user, IFNULL(db, ''), command, IFNULL(state, ''), COUNT(*), MAX(time)"
    " FROM information_schema.processlist GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC LIMIT 25;"
    " SELECT 'max_connections', @@max_connections; SELECT 'wait_timeout', @@wait_timeout;"
    " SELECT 'max_used_connections', VARIABLE_VALUE FROM information_schema.global_status"
    " WHERE VARIABLE_NAME = 'MAX_USED_CONNECTIONS'")


def sql_connections(run):
    """Who holds the local database connections and for how long. Read-only."""
    import shutil
    client = shutil.which('mariadb') or shutil.which('mysql')
    if not client:
        return {'exit_code': 127, 'output': 'No mariadb/mysql client.'}
    result = run([client, '--batch', '--skip-column-names', '-e', SQL_CONNECTIONS], 15)
    groups, settings = [], {}
    for line in result.get('output', '').splitlines():
        cells = line.split('\t')
        if len(cells) == 6:
            groups.append(dict(zip(('user', 'db', 'command', 'state', 'connections', 'longest_seconds'),
                                   [cell[:64] for cell in cells])))
        elif len(cells) == 2:
            settings[cells[0][:40]] = cells[1][:20]
    return {'exit_code': result.get('exit_code'), 'groups': groups[:25], 'settings': settings,
            'note': ('Many Sleep connections with a long idle time point to a program that opens '
                     'connections and does not close them; wait_timeout closes idle ones after that many seconds.')}


def diagnose(name, run):
    if name not in CATALOG:
        raise ValueError('Unknown read-only diagnostic')
    if name == 'ssh_access':
        return ssh_access(run)
    if name == 'firewall_input':
        return firewall_input(run)
    if name == 'sql_connections':
        return sql_connections(run)
    if name == 'deployment_status':
        from operations_deployment import deployment_inventory
        return deployment_inventory(run)
    if name == 'logging_policy':
        commands = {
            'journald_effective': ['systemd-analyze', 'cat-config', 'systemd/journald.conf'],
            'journal_usage': ['journalctl', '--disk-usage'],
            'rotation_rules': ['cat', '/etc/logrotate.d/rsyslog'],
            'timers': ['systemctl', 'show', 'logrotate.timer', 'tarasec-gateway-ai.timer',
                       'tarasec-manager-requests.timer', '--no-pager',
                       '--property=Id,ActiveState,SubState,NextElapseUSecRealtime,LastTriggerUSec'],
        }
        return {key: run(argv, 10) for key, argv in commands.items()}
    if name == 'large_logs':
        return large_logs()
    if name == 'gateway_startup':
        return gateway_startup(run)
    return run(['du', '-x', '-h', '--max-depth=1', '/var/log', '/var/lib'], 20)
