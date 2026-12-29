"""Fixed read-only diagnostics. No model-supplied paths, commands or arguments."""
import json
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
    'gateway_app_service': 'Inspect the hosted account-link poller service, timer and executable metadata without reading credentials or logs.',
    'ssh_access': 'Read SSH listening/authentication settings, TCP listeners, IPv4/IPv6 filter rules and the app SSH window set. No changes, credentials or command execution from report text.',
    'top_processes': 'List the 15 processes using the most CPU, with user, CPU and memory share, run time and program name. No command lines or arguments.',
    'memory_usage': 'List the programs using the most memory, swap, database memory settings and programs killed for lack of memory in 7 days. No arguments.',
    'sql_connections': 'Count local database connections by user, database, command and state, with the longest idle time, against max_connections and wait_timeout. No query text or credentials.',
    'firewall_input': 'Read IPv4/IPv6 INPUT rules with packet counters, TCP/UDP listeners and the configured VPN interface, to plan a narrower VPN allow-list. No changes.',
    'package_updates': 'Read the package manager simulation and package cache freshness to identify pending updates and safe upgrade effects. No packages are changed.',
    'firmware_updates': 'Read available firmware names and versions without device identifiers or serial numbers. Never install firmware.',
    'firewall_logging': 'Read IPv4/IPv6 filter LOG rules in all chains, rsyslog service state and sanitized forwarding destinations. No firewall or logging changes.',
    'firewall_config': 'Read the firewall settings in /etc/tarasecfw.conf (SSH and interface fields only), the hand-written SSH source guard and the files that call it, the firewall services with their last journal lines, and the saved rule files. No changes.',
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


def gateway_app_service(run):
    """Inspect the service named by the issue, not the unrelated gateway API."""
    def show(unit):
        try:
            result = run(['systemctl', 'show', unit, '--no-pager',
                          '--property=LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,FragmentPath,ExecStart'], 10)
        except OSError:
            return {'exit_code': 127, 'properties': {}}
        properties = {}
        for line in result.get('output', '').splitlines():
            key, _, value = line.partition('=')
            if key == 'ExecStart':
                match = re.search(r'\bpath=([^ ;]+)', value)
                if match:
                    executable = Path(match.group(1))
                    properties['executable'] = {
                        'path': str(executable), 'exists': executable.exists(),
                        'executable_by_root': os.access(executable, os.X_OK)}
            elif key in ('LoadState', 'ActiveState', 'SubState', 'Result', 'ExecMainCode',
                         'ExecMainStatus', 'FragmentPath'):
                properties[key] = value
        return {'exit_code': result.get('exit_code'), 'properties': properties}
    try:
        journal = run(['/usr/bin/journalctl', '-u', 'tarasec-gateway-app.service',
                       '-n', '20', '--no-pager', '-o', 'cat'], 10)
        # The worker emits a fixed-format stage plus a bounded failure reason.
        # Discard all other journal text because PHP/library errors may contain
        # secrets. Only safe punctuation and words survive this allow-list.
        safe_errors = []
        for line in journal.get('output', '').splitlines()[-20:]:
            match = re.fullmatch(
                r"Hosted app collection unavailable at stage: ([a-z_]{1,40})\. "
                r"(Hosted app collection failed(?:\. [A-Za-z0-9_.,:()' -]{1,300}"
                r"|: [A-Za-z0-9_\\]+; check configuration and schema\.))",
                line.strip())
            if match:
                safe_errors.append((match.group(1) + ': ' + match.group(2))[:400])
        journal_evidence = {'exit_code': journal.get('exit_code'),
                            'safe_failure_stages': safe_errors[-5:]}
    except OSError:
        journal_evidence = {'exit_code': 127, 'safe_failure_stages': []}
    return {'service': show('tarasec-gateway-app.service'),
            'timer': show('tarasec-gateway-app.timer'),
            'recent_safe_failure_stages': journal_evidence}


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
    interface, legacy_interface, ssh_port = 'wt0', None, '22'
    try:
        for line in conf.read_text(errors='replace').splitlines():
            key, _, value = line.strip().partition('=')
            value = value.strip().strip('"\'')
            if key in ('CONTROL_INTERFACE', 'WAN_INTERFACE') and re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', value):
                if key == 'CONTROL_INTERFACE':
                    interface = value
                elif key == 'WAN_INTERFACE':
                    legacy_interface = value
            elif key == 'SSH_PORT' and re.fullmatch(r'[0-9]{1,5}', value):
                ssh_port = value
    except OSError:
        pass
    if interface == 'wt0' and legacy_interface and re.fullmatch(r'(?:wt[0-9]+|netbird[0-9]*)', legacy_interface):
        interface = legacy_interface
    return {'control_interface': interface, 'vpn_interface': interface, 'ssh_port': ssh_port,
            'ipv4_input': collect(['/usr/sbin/iptables', '-L', 'INPUT', '-v', '-n', '-x', '--line-numbers']),
            'ipv6_input': collect(['/usr/sbin/ip6tables', '-L', 'INPUT', '-v', '-n', '-x', '--line-numbers']),
            'ipv4_rules': collect(['/usr/sbin/iptables', '-S', 'INPUT']),
            'ipv6_rules': collect(['/usr/sbin/ip6tables', '-S', 'INPUT']),
            'listeners': collect(['/usr/bin/ss', '-lntupH']),
            'note': ('Counters show traffic since the rules were loaded. A listener bound to 0.0.0.0, [::] '
                     'or the VPN address is reachable over the VPN interface. SSH_PORT is governed by the '
                     'SSH gate chains; do not add rules that bypass them.')}


FIREWALL_FIELDS = ('IS_GATEWAY', 'SSH_PORT', 'SSH_ALLOWED_SOURCES', 'CONTROL_INTERFACE',
                   'WAN_INTERFACE', 'LAN_INTERFACE', 'SSH_CLOSED_HONEYPOT')
FIREWALL_UNITS = ('netfilter-persistent.service', 'tarasec-gateway.service')
# Where a hand-written guard can be called from. Bounded, no symlinks followed.
GUARD_CALLERS = ('etc/systemd/system', 'usr/local/sbin', 'usr/local/bin', 'etc/network/if-pre-up.d',
                 'etc/network/if-up.d', 'usr/share/netfilter-persistent/plugins.d', 'etc/rc.local')


def firewall_config(run, root=Path('/')):
    """Evidence for repairing gateway firewall drift (deployment firewall_* findings). Read-only."""
    from operations_deployment import FIREWALL_CONFIG, SSH_GUARD, read_firewall_config
    root = Path(root)
    local = lambda path: root / path.lstrip('/')
    def collect(argv, limit=3000):
        try:
            result = run(argv, 10)
        except OSError:
            return {'exit_code': 127, 'output': 'Diagnostic executable unavailable.'}
        output = result.get('output', '')
        return {'exit_code': result['exit_code'], 'output': output[-limit:], 'truncated': len(output) > limit}
    def stamp(path):
        try:
            return int(path.stat().st_mtime)
        except OSError:
            return None
    try:
        config = read_firewall_config(local(FIREWALL_CONFIG))
    except OSError:
        config = {}
    fields = {name: config[name][:300] for name in FIREWALL_FIELDS if name in config}
    guard_path = local(SSH_GUARD)
    guard = {'path': SSH_GUARD, 'exists': guard_path.is_file() and not guard_path.is_symlink()}
    if guard['exists']:
        text = guard_path.read_text(errors='replace')
        guard['text'] = text[:2000]
        guard['truncated'] = len(text) > 2000
        guard['assertions'] = [
            {'name': name, 'asserted': expected[:300], 'config': config.get(name, '')[:300],
             'matches_config': config.get(name, '') == expected}
            for name, expected in re.findall(r'test\s+"\$\{([A-Z_]+):-\}"\s*=\s*"?([^\s"]+)"?', text)][:10]
        guard['backup_copies'] = sorted(p.name for p in guard_path.parent.glob(guard_path.name + '*')
                                        if p != guard_path)[:5]
        callers, scanned = [], 0
        name = guard_path.name
        for base in GUARD_CALLERS:
            start = local(base)
            paths = [start] if start.is_file() else (
                sorted(start.rglob('*'))[:400] if start.is_dir() and not start.is_symlink() else [])
            for path in paths:
                if scanned >= 800 or len(callers) >= 10:
                    break
                if path.is_symlink() or not path.is_file() or path == guard_path:
                    continue
                scanned += 1
                try:
                    if path.stat().st_size > 65536:
                        continue
                    lines = [line.strip()[:300] for line in path.read_text(errors='replace').splitlines()
                             if name in line]
                except OSError:
                    continue
                if lines:
                    callers.append({'path': '/' + str(path.relative_to(root)), 'lines': lines[:3]})
        guard['called_from'] = callers
    units = {}
    for unit in FIREWALL_UNITS:
        shown = collect(['/usr/bin/systemctl', 'show', unit, '--no-pager', '--property='
                         'LoadState,ActiveState,SubState,UnitFileState,Result,ExecMainStatus,FragmentPath,DropInPaths'])
        units[unit] = {key: value for line in shown['output'].splitlines()
                       for key, _, value in [line.partition('=')] if key}
        if units[unit].get('LoadState') not in (None, 'not-found'):
            units[unit]['journal'] = collect(['/usr/bin/journalctl', '-u', unit, '-n', '25',
                                              '--no-pager', '-o', 'short-iso'], 2500)
    return {'config_fields': fields, 'config_changed_at': stamp(local(FIREWALL_CONFIG)),
            'ssh_guard': guard, 'units': units,
            'saved_rules': {path: stamp(local(path)) for path in ('/etc/iptables/rules.v4', '/etc/iptables/rules.v6')},
            'note': ('/etc/tarasecfw.conf holds the owner\'s current settings: repair the firewall and the '
                     'guard to match it, never the other way round. Use firewall_input for the live rules.')}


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


MEMORY_FIELDS = {'MemTotal': 'total_mb', 'MemAvailable': 'available_mb', 'SwapTotal': 'swap_total_mb',
                 'SwapFree': 'swap_free_mb', 'Shmem': 'shared_mb', 'SUnreclaim': 'kernel_unreclaimable_mb'}
DATABASE_MEMORY = ('innodb_buffer_pool_size', 'key_buffer_size', 'performance_schema', 'max_connections')


def memory_usage(run, meminfo=Path('/proc/meminfo')):
    """What holds the memory. Program names only: arguments can hold secrets."""
    import shutil
    memory = {}
    try:
        for line in meminfo.read_text().splitlines():
            name, _, value = line.partition(':')
            if name in MEMORY_FIELDS:
                memory[MEMORY_FIELDS[name]] = int(value.split()[0]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    # One line per program: a web server or database worker is many small processes.
    # Only the largest 200 processes: the worker keeps a bounded part of the output.
    listed = run(['/usr/bin/ps', '-eo', 'rss=,comm=', '--sort=-rss'], 10)
    programs = {}
    for line in listed.get('output', '').splitlines()[:200]:
        cells = line.split(None, 1)
        if len(cells) == 2 and cells[0].isdigit() and int(cells[0]):
            entry = programs.setdefault(cells[1][:32], [0, 0])
            entry[0] += int(cells[0])
            entry[1] += 1
    largest = sorted(programs.items(), key=lambda item: -item[1][0])[:10]
    # The journal, not only this boot: a kill may be why the machine was restarted.
    killed = run(['/usr/bin/journalctl', '_TRANSPORT=kernel', '--since=-7d', '--no-pager', '-n', '20',
                  '-o', 'short-iso', '--grep=Killed process'], 15)
    kills = [dict(at=line.split()[0][:32], program=match.group(1)) for line in killed.get('output', '').splitlines()
             for match in [re.search(r'Killed process \d+ \(([^)]{1,32})\)', line)] if match]
    database = {}
    client = shutil.which('mariadb') or shutil.which('mysql')
    if client:
        answer = run([client, '--batch', '--skip-column-names', '-e',
                      'SELECT ' + ', '.join('@@' + name for name in DATABASE_MEMORY)], 15)
        cells = answer.get('output', '').strip().split('\t')
        if answer.get('exit_code') == 0 and len(cells) == len(DATABASE_MEMORY):
            database = dict(zip(DATABASE_MEMORY, (cell[:20] for cell in cells)))
    return {'exit_code': listed.get('exit_code'), 'memory': memory,
            'programs': [dict(program=name, memory_mb=kilobytes // 1024, processes=count)
                         for name, (kilobytes, count) in largest],
            'killed_for_memory': kills[-10:], 'database': database,
            'note': ('memory_mb counts memory that processes of a program share more than once. swap_total_mb 0 '
                     'means there is no swap: a short peak then kills a program.')}


def top_processes(run):
    """What keeps the CPU busy. Program names only: arguments can hold secrets."""
    result = run(['/usr/bin/ps', '-eo', 'pid=,user=,pcpu=,pmem=,etimes=,stat=,comm=', '--sort=-pcpu'], 10)
    processes = []
    for line in result.get('output', '').splitlines()[:15]:
        cells = line.split(None, 6)
        if len(cells) == 7:
            processes.append(dict(zip(('pid', 'user', 'cpu_percent', 'memory_percent', 'running_seconds', 'state', 'program'),
                                      [cell[:32] for cell in cells])))
    try:
        load = Path('/proc/loadavg').read_text().split()[:3]
    except OSError:
        load = []
    return {'exit_code': result.get('exit_code'), 'load_average': load, 'processes': processes,
            'note': ('cpu_percent is the share since the process started, summed over CPUs. A program near the top '
                     'that is not a TaraSec or system service is the likely cause; report it with its user.')}


def package_updates(run):
    """Read pending package changes and cache age; never mutate package state."""
    simulation = run(['/usr/bin/apt-get', '-s', '--with-new-pkgs', 'upgrade'], 45)
    cache = run(['/usr/bin/apt-get', 'indextargets', '--format', '$(IDENTIFIER)'], 10)
    output = simulation.get('output', '')
    return {'simulation_exit_code': simulation.get('exit_code'),
            'simulation': output[:12000], 'truncated': len(output) > 12000,
            'package_cache_readable': cache.get('exit_code') == 0,
            'note': 'Simulation only; no package changes were made.'}


def firmware_updates(run):
    """Report firmware inventory while dropping serials, device IDs, and URLs."""
    try:
        result = run(['/usr/bin/fwupdmgr', 'get-upgrades', '--json'], 45)
        if result.get('exit_code') != 0:
            return {'available': None, 'exit_code': result.get('exit_code')}
        data = json.loads(result.get('output', '')[:2 * 1024 * 1024])
        devices = data.get('Devices') if isinstance(data, dict) else None
        if not isinstance(devices, list) or len(devices) > 512:
            return {'available': None, 'error': 'Firmware inventory shape is invalid.'}
        items = []
        for device in devices:
            if not isinstance(device, dict):
                continue
            releases = device.get('Releases')
            if not isinstance(releases, list) or not releases:
                continue
            release = releases[0] if isinstance(releases[0], dict) else {}
            items.append({'device': str(device.get('Name', 'Unknown device'))[:120],
                          'current_version': str(device.get('Version', 'unknown'))[:80],
                          'available_version': str(release.get('Version', 'unknown'))[:80],
                          'update_message': str(release.get('Summary', ''))[:240]})
        return {'available': len(items), 'devices': items}
    except (OSError, ValueError, TypeError, KeyError):
        return {'available': None, 'error': 'Firmware inventory could not be read.'}


def firewall_logging(run, conf=Path('/etc/rsyslog.d')):
    """Inspect logging without exposing credentials or changing traffic rules."""
    ipv4 = run(['/usr/sbin/iptables', '-S'], 10)
    ipv6 = run(['/usr/sbin/ip6tables', '-S'], 10)
    service = run(['/usr/bin/systemctl', 'show', 'rsyslog', '--no-pager',
                   '--property=LoadState,ActiveState,SubState,Result'], 10)
    destinations = []
    try:
        for path in sorted(conf.glob('*.conf'))[:64]:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
                continue
            for line in path.read_text(errors='replace').splitlines():
                match = re.match(r'^\s*\*\.\*\s+@{1,2}([A-Za-z0-9_.:-]{1,253})(?:\s|$)', line)
                if match:
                    destinations.append(match.group(1))
    except OSError:
        pass
    def log_rules(result):
        output = result.get('output', '')
        return [line[:500] for line in output.splitlines() if ' -j LOG' in line][:64]

    properties = {}
    for line in service.get('output', '').splitlines():
        key, _, value = line.partition('=')
        if key in ('LoadState', 'ActiveState', 'SubState', 'Result'):
            properties[key] = value
    return {'ipv4_filter_exit_code': ipv4.get('exit_code'), 'ipv4_log_rules': log_rules(ipv4),
            'ipv6_filter_exit_code': ipv6.get('exit_code'), 'ipv6_log_rules': log_rules(ipv6),
            'rsyslog': properties, 'forwarding_destinations': sorted(set(destinations)),
            'note': 'Read-only inspection; firewall traffic rules were not changed.'}


def diagnose(name, run):
    if name not in CATALOG:
        raise ValueError('Unknown read-only diagnostic')
    if name == 'ssh_access':
        return ssh_access(run)
    if name == 'gateway_app_service':
        return gateway_app_service(run)
    if name == 'firewall_input':
        return firewall_input(run)
    if name == 'firewall_config':
        return firewall_config(run)
    if name == 'top_processes':
        return top_processes(run)
    if name == 'memory_usage':
        return memory_usage(run)
    if name == 'sql_connections':
        return sql_connections(run)
    if name == 'package_updates':
        return package_updates(run)
    if name == 'firmware_updates':
        return firmware_updates(run)
    if name == 'firewall_logging':
        return firewall_logging(run)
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
