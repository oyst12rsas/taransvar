"""Owner-authorized required-reboot maintenance, independent of model budgets."""
import fcntl
import os
import re
from pathlib import Path
import time
import math
import stat
from operations_policy import maintenance_enabled
from operations_gateway_wifi import is_gateway, sample as gateway_wifi_sample

DEFAULT_PROBE = "/usr/local/lib/tarasec-operations/reboot-verification-probe"


TTY_NAME = r'(?:pts/[0-9]+|tty(?:S|AMA|USB|ACM|hvc)?[0-9]+|hvc[0-9]+|xvc[0-9]+)'


NO_SHELL = {'/usr/sbin/nologin', '/sbin/nologin', '/usr/bin/nologin', '/bin/false', '/usr/bin/false'}
SSHD = {'/usr/sbin/sshd', '/usr/lib/openssh/sshd-session'}


def session_members(run, session, properties, root):
    """Process IDs in the exact systemd scope of one login session."""
    scope = properties.get('Scope', '')
    if scope != 'session-' + session + '.scope':
        raise ValueError('Session scope unavailable')
    answer = run(['systemctl', 'show', scope, '-p', 'ControlGroup', '--value'], 5)
    group = answer['output'].strip()
    if (answer['exit_code'] != 0 or not group.startswith('/') or
            '..' in group.split('/') or not group.endswith('/' + scope)):
        raise ValueError('Invalid session control group')
    directory = root / 'sys/fs/cgroup' / group.lstrip('/')
    members = set()
    for path in [directory / 'cgroup.procs', *directory.glob('**/cgroup.procs')]:
        members.update(path.read_text().split())
    if not members or len(members) > 512:
        raise ValueError('Session process inventory unavailable')
    return group, members


def forwarding_only(run, session, properties, root):
    """True only for an SSH port-forwarding connection which cannot hold a user.

    Requires an account without a login shell and nothing but sshd in the scope.
    sshd titles a connection "sshd: name" until a terminal, command or file
    transfer is opened, then "sshd: name@...". Anything unclear is not a tunnel.
    """
    name = properties.get('Name', '')
    if properties.get('Service') != 'sshd' or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', name):
        return False
    try:
        accounts = [line.split(':') for line in (root / 'etc/passwd').read_text().splitlines()]
        shells = [a[6] for a in accounts if len(a) == 7 and a[0] == name and a[2] == properties.get('User')]
        if len(shells) != 1 or shells[0] not in NO_SHELL:
            return False
        group, members = session_members(run, session, properties, root)
        titles = []
        for pid in sorted(members):
            if not pid.isdigit():
                return False
            proc = root / 'proc' / pid
            memberships = [line.split(':', 2)[2] for line in (proc / 'cgroup').read_text().splitlines()]
            if not any(g == group or g.startswith(group + '/') for g in memberships):
                return False
            # A replaced binary (package update) still identifies the same sshd.
            if os.readlink(proc / 'exe').removesuffix(' (deleted)') not in SSHD:
                return False
            fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
            if int(fields[4]) != 0:  # Has a controlling terminal.
                return False
            titles.append((proc / 'cmdline').read_bytes().rstrip(b'\0 ').decode())
        return sorted(titles) == sorted(['sshd: ' + name, 'sshd: ' + name + ' [priv]'])
    except (OSError, ValueError, IndexError):
        return False


def session_terminals(run, session, properties, root):
    """Resolve missing logind TTY through kernel session-scope membership."""
    group, members = session_members(run, session, properties, root)
    terminals = set()
    for pid in members:
        if not pid.isdigit():
            raise ValueError('Invalid session PID')
        proc = root / 'proc' / pid
        try:
            # Recheck membership to reject PID reuse or a process moved elsewhere.
            memberships = [line.split(':', 2)[2] for line in
                           (proc / 'cgroup').read_text().splitlines()]
            if not any(g == group or g.startswith(group + '/') for g in memberships):
                raise ValueError('Session membership changed')
            fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
            device = int(fields[4]) & 0xffffffff  # tty_nr, after pid and comm.
            if device == 0:
                continue
            for fd in ('0', '1', '2'):
                link = proc / 'fd' / fd
                try:
                    name = os.readlink(link)
                except FileNotFoundError:
                    continue
                if not name.startswith('/dev/') or not re.fullmatch(TTY_NAME, name[5:]):
                    continue
                metadata = (root / name.lstrip('/')).stat()
                if not stat.S_ISCHR(metadata.st_mode):
                    continue
                tty = name[5:]
                # Nested sudo/PTY sessions can have fd 0/1/2 attached to the
                # parent PTY while tty_nr names their child PTY. The cgroup
                # membership check above binds every discovered terminal to
                # this login session, so retain each verified character TTY.
                if tty.startswith('pts/'):
                    expected_minor = int(tty[4:])
                    if os.major(metadata.st_rdev) != 136 or os.minor(metadata.st_rdev) != expected_minor:
                        continue
                else:
                    major = (device >> 8) & 0xfff
                    minor = (device & 0xff) | ((device >> 12) & 0xfff00)
                    if os.major(metadata.st_rdev) != major or os.minor(metadata.st_rdev) != minor:
                        continue
                terminals.add(tty)
        except FileNotFoundError:
            # A session process may exit during inspection; never infer idle from it.
            raise ValueError('Session process disappeared')
    if not terminals:
        raise ValueError('No verified session terminal')
    return sorted(terminals)


def session_activity(run, policy, root=Path('/')):
    """TTY input time measures activity, rather than merely an open login."""
    idle_seconds = policy.get('reboot_session_idle_seconds', 900)
    if not isinstance(idle_seconds, int) or isinstance(idle_seconds, bool) or idle_seconds < 60:
        return {'blockers': ['invalid_reboot_session_idle_seconds'], 'sessions': []}
    result = run(['loginctl', 'list-sessions', '--no-legend', '--no-pager'], 20)
    evidence = {'idle_seconds': idle_seconds, 'sessions': [], 'blockers': []}
    if result['exit_code'] != 0:
        evidence['blockers'].append('interactive_session_activity_unverified')
        return evidence
    now = time.time()
    for line in result['output'].splitlines():
        if not line.strip():
            continue
        session = line.split()[0]
        item = {'session': session, 'status': 'unknown'}
        evidence['sessions'].append(item)
        if not re.fullmatch(r'[A-Za-z0-9_-]+', session):
            evidence['blockers'].append('interactive_session_activity_unverified')
            continue
        details = run(['loginctl', 'show-session', session, '--no-pager',
                       '-p', 'Class', '-p', 'TTY', '-p', 'TimestampMonotonic', '-p', 'IdleHint',
                       '-p', 'IdleSinceHintMonotonic', '-p', 'Scope',
                       '-p', 'Name', '-p', 'User', '-p', 'Service'], 20)
        try:
            if details['exit_code'] != 0:
                raise ValueError('Session inspection failed')
            properties = dict(line.split('=', 1) for line in details['output'].splitlines())
            if properties.get('Class') == 'manager':
                item.update(status='noninteractive', session_class='manager')
                continue
            uptime = float((root / 'proc/uptime').read_text().split()[0])
            age = uptime - int(properties['TimestampMonotonic']) / 1000000
            tty = properties.get('TTY', '')
            if tty:
                if not re.fullmatch(TTY_NAME, tty):
                    raise ValueError('Unsupported TTY')
                idle = min(age, now - (root / 'dev' / tty).stat().st_atime)
                item['terminals'] = [tty]
            elif properties.get('IdleHint') == 'yes':
                since = int(properties['IdleSinceHintMonotonic']) / 1000000
                if since <= 0:
                    raise ValueError('Missing idle timestamp')
                idle = min(age, uptime - since)
            elif forwarding_only(run, session, properties, root):
                item['status'] = 'forwarding_only'
                continue
            else:
                terminals = session_terminals(run, session, properties, root)
                idle = min([age] + [now - (root / 'dev' / t).stat().st_atime for t in terminals])
                item['terminals'] = terminals
            if not math.isfinite(idle) or idle < 0:
                raise ValueError('Invalid activity timestamp')
            item.update(status='idle' if idle >= idle_seconds else 'recently_active',
                        idle_seconds=int(idle))
            if idle < idle_seconds:
                evidence['blockers'].append('interactive_session_recently_active')
        except (OSError, ValueError, KeyError, IndexError) as error:
            item['reason'] = str(error)[:160]
            evidence['blockers'].append('interactive_session_activity_unverified')
    evidence['blockers'] = sorted(set(evidence['blockers']))
    return evidence


def safe_runner(runner):
    def checked(argv, timeout):
        try:
            return runner(argv, timeout)
        except OSError:
            return {'exit_code': 127, 'output': ''}
    return checked


def newest_kernel(run, root=Path('/')):
    """Newest kernel image in /boot, the one GRUB_DEFAULT=0 boots after update-grub."""
    kernels = [p.name[8:] for p in (root / 'boot').glob('vmlinuz-*') if p.is_file()]
    # Debian version ordering (lexical ordering puts 6.8.0-9 after 6.8.0-100).
    newest = None
    for candidate in kernels:
        if newest is None or run(['dpkg', '--compare-versions', candidate, 'gt', newest], 10)['exit_code'] == 0:
            newest = candidate
    return newest


def dkms_installed(run, kernel):
    """DKMS reports tarakernel built and installed for this kernel."""
    dkms = run(['dkms', 'status', '-m', 'tarakernel', '-k', kernel], 20)
    return dkms['exit_code'] == 0 and any(
        kernel in line and line.rstrip().endswith((': installed', ': installed (Original modules exist)'))
        for line in dkms['output'].splitlines())


def superseded(target, booted, run, root=Path('/')):
    """True when a package upgrade after the reboot request installed a newer kernel
    and the node booted it. The checkpoint target is then stale, not a boot fault:
    module, service and functional checks still decide whether the boot is healthy."""
    return (booted != target and (root / 'boot' / ('vmlinuz-' + booted)).is_file()
            and newest_kernel(run, root) == booted
            and run(['dpkg', '--compare-versions', booted, 'gt', target], 10)['exit_code'] == 0)


def upgrade_running(root=Path('/'), wait=20):
    """True while an upgrade holds the shared upgrade lock.

    The minute health check takes the same lock for a few seconds, so wait briefly."""
    deadline = time.monotonic() + wait
    try:
        with (root / 'var/lib/tarasec/upgrade/upgrade.lock').open('r') as lock:
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return False
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        return True
                    time.sleep(0.5)
    except FileNotFoundError:
        return False


def request_module_reboot(run, root=Path('/'), wait=20):
    """Raise the normal reboot request when an upgrade installed a newer tarakernel
    than the one running: only a reboot activates it, fixes for memory leaks included.

    Only for a module installed after this boot. If a reboot already had its chance to
    load the installed file and did not, another one will not help, so never loop.
    The request lives in /run and disappears at the reboot. Never reboots by itself."""
    run = safe_runner(run)
    marker = root / 'var/run/reboot-required'
    if marker.exists():
        return False
    try:
        loaded = (root / 'sys/module/tarakernel/srcversion').read_text().strip()
        version = run(['modinfo', '-F', 'srcversion', 'tarakernel'], 20)
        installed = version['output'].strip()
        if (version['exit_code'] != 0 or not re.fullmatch(r'[0-9A-F]+', installed)
                or not loaded or installed == loaded):
            return False
        path = run(['modinfo', '-n', 'tarakernel'], 20)
        if path['exit_code'] != 0:
            return False
        booted = time.time() - float((root / 'proc/uptime').read_text().split()[0])
        if (root / path['output'].strip().lstrip('/')).stat().st_mtime <= booted:
            return False
        if upgrade_running(root, wait):
            return False
        with (root / 'var/run/reboot-required.pkgs').open('a') as packages:
            packages.write('tarakernel\n')
        marker.write_text('*** System restart required ***\n')
        return True
    except (OSError, ValueError, IndexError):
        return False


def inspect(run, root=Path('/')):
    run = safe_runner(run)
    marker = root / 'var/run/reboot-required'
    evidence = {'required': marker.exists(), 'running_kernel': os.uname().release,
                'checked_at': time.time(), 'blockers': []}
    if not evidence['required']:
        return evidence
    packages = root / 'var/run/reboot-required.pkgs'
    evidence['packages'] = packages.read_text()[:2000].splitlines()[:40] if packages.exists() else []
    if upgrade_running(root):
        evidence['blockers'].append('upgrade_in_progress')
    target = newest_kernel(run, root)
    evidence['target_kernel'] = target
    if not target:
        evidence['blockers'].append('boot_kernel_missing')
        return evidence
    if not (root / 'boot' / ('initrd.img-' + target)).is_file():
        evidence['blockers'].append('target_initramfs_missing')
    if not (root / 'lib/modules' / target / 'build').is_dir():
        evidence['blockers'].append('target_headers_missing')
    module = run(['modinfo', '-k', target, '-F', 'vermagic', 'tarakernel'], 20)
    if module['exit_code'] != 0 or module['output'].split()[:1] != [target]:
        evidence['blockers'].append('target_tarakernel_missing_or_mismatched')
    if not dkms_installed(run, target):
        evidence['blockers'].append('target_dkms_installation_unverified')
    dependency = run(['modprobe', '--dry-run', '--set-version', target, 'tarakernel'], 20)
    if dependency['exit_code'] != 0:
        evidence['blockers'].append('target_module_dependencies_failed')
    # Do not infer boot readiness from an installed file when a custom boot
    # selection or Secure Boot can load another kernel or reject the module.
    grub = root / 'boot/grub/grub.cfg'
    text = grub.read_text(errors='replace') if grub.is_file() else ''
    entries = re.findall(r'^\s*linux(?:efi)?\s+\S*vmlinuz-([^\s/]+)', text, re.M)
    if not entries or entries[0] != target:
        evidence['blockers'].append('target_boot_entry_unverified')
    environment = root / 'boot/grub/grubenv'
    if environment.exists() and re.search(rb'(?:^|\n)next_entry=[^\n\x00]+', environment.read_bytes()):
        evidence['blockers'].append('one_shot_boot_selection_unverified')
    defaults = root / 'etc/default/grub'
    lines = defaults.read_text().splitlines() if defaults.exists() else []
    if not any(line.strip() in ('GRUB_DEFAULT=0', 'GRUB_DEFAULT="0"', "GRUB_DEFAULT='0'") for line in lines):
        evidence['blockers'].append('default_boot_selection_unverified')
    if any(line.strip().startswith('GRUB_SAVEDEFAULT=') and 'true' in line for line in lines):
        evidence['blockers'].append('saved_boot_selection_unverified')
    if (root / 'sys/firmware/efi').exists():
        secure = run(['mokutil', '--sb-state'], 20)
        if secure['exit_code'] != 0 or 'SecureBoot disabled' not in secure['output']:
            evidence['blockers'].append('secure_boot_module_acceptance_unverified')
    return evidence


def permission(policy, state, now):
    # Demo mode always grants reboot permission, even if the obsolete
    # allow_reboot setting is false or absent. Permission is not unconditional
    # dispatch: interrupted work and the daily limit still block here, while
    # maintain() separately checks boot readiness, activity and quiet time.
    if not maintenance_enabled(policy):
        return 'local_mode_prohibits_reboot'
    if state.get('command_pending'):
        return 'interrupted_command_requires_reconciliation'
    recent = [stamp for stamp in state.get('reboots', []) if 0 <= now - stamp < 86400]
    maximum = policy.get('max_reboots_per_day', 1)
    if not isinstance(maximum, int) or isinstance(maximum, bool) or maximum < 0:
        return 'invalid_reboot_limit'
    if len(recent) >= maximum:
        return 'daily_reboot_limit_reached'
    return None


def boot_evidence(target, run, root=Path('/')):
    """Why a reboot came back on another kernel. Read-only; no full command line or secrets."""
    run = safe_runner(run)
    booted = os.uname().release
    evidence = {'booted_kernel': booted, 'target_kernel': target,
                'firmware': 'efi' if (root / 'sys/firmware/efi').exists() else 'bios'}
    try:
        image = re.search(r'(?:^|\s)BOOT_IMAGE=(\S+)', (root / 'proc/cmdline').read_text())
        evidence['boot_image'] = image.group(1)[:120] if image else 'none (kernel not started by GRUB)'
    except OSError:
        pass
    try:
        for line in (root / 'etc/default/grub').read_text().splitlines():
            if line.strip().startswith('GRUB_DEFAULT='):
                evidence['grub_default'] = line.split('=', 1)[1].strip().strip('"\'')[:80]
    except OSError:
        pass
    env = run(['grub-editenv', 'list'], 10)
    if env['exit_code'] == 0:
        for line in env['output'].splitlines():
            if line.startswith(('saved_entry=', 'next_entry=')):
                key, _, value = line.partition('=')
                evidence[key] = value[:80]
    try:
        first = re.search(r'^\s*linux\s+\S*vmlinuz-(\S+)', (root / 'boot/grub/grub.cfg').read_text(), re.M)
        evidence['grub_cfg_first_kernel'] = first.group(1) if first else 'none'
    except OSError:
        evidence['grub_cfg_first_kernel'] = 'unreadable'
    virt = run(['systemd-detect-virt'], 10)
    evidence['virtualization'] = (virt['output'].strip() or 'none')[:40]
    first = evidence.get('grub_cfg_first_kernel')
    if evidence.get('boot_image', '').startswith('none'):
        cause = 'the kernel was not started by GRUB: the hypervisor or firmware boots a fixed kernel (direct kernel boot); update it there'
    elif target and not (root / 'boot' / ('vmlinuz-' + target)).is_file():
        cause = ('the target kernel is no longer installed (a later package upgrade removed it); '
                 'the reboot checkpoint is stale')
    elif first not in (target, 'unreadable', None):
        cause = 'grub.cfg does not list the target kernel first; update-grub did not run or failed'
    elif evidence.get('grub_default', '0') not in ('0', ''):
        cause = 'GRUB_DEFAULT=' + evidence['grub_default'] + ' selects another menu entry'
    elif evidence.get('saved_entry') or evidence.get('next_entry'):
        cause = 'a saved GRUB entry selects another kernel'
    elif evidence['firmware'] == 'efi':
        cause = 'grub.cfg lists the target first, yet another kernel booted: the EFI boot loader probably reads a different grub.cfg'
    else:
        cause = 'grub.cfg lists the target first, yet another kernel booted: check the boot loader the machine actually uses'
    evidence['cause'] = cause
    return evidence


def verify(checkpoint, policy, run, trusted, root=Path('/')):
    run = safe_runner(run)
    blockers = []
    booted = os.uname().release
    if booted != checkpoint['target_kernel'] and not superseded(checkpoint['target_kernel'], booted, run, root):
        blockers.append('booted_kernel_differs_from_target')
    if (root / 'var/run/reboot-required').exists():
        blockers.append('reboot_requirement_not_cleared')
    loaded = run(['lsmod'], 20)
    if loaded['exit_code'] != 0 or not any(line.split()[:1] == ['tarakernel'] for line in loaded['output'].splitlines()):
        blockers.append('tarakernel_not_loaded')
    for service in checkpoint['services']:
        if run(['systemctl', 'is-active', '--quiet', service], 20)['exit_code'] != 0:
            blockers.append('service_not_active:' + service)
    for version, before in checkpoint.get('forwarding', {}).items():
        file = root / version
        if before == '1' and (not file.exists() or file.read_text().strip() != '1'):
            blockers.append('forwarding_not_restored:' + version)
    # Operator-owned probe checks real TaraLink/DB exchange and a fresh central
    # heartbeat. Exit 0 is its explicit acceptance contract, not model text.
    probe = policy.get('reboot_verification_probe') or DEFAULT_PROBE
    if not probe:
        blockers.append('functional_verification_probe_missing')
    else:
        try:
            accepted = run([str(trusted(probe))], 30)['exit_code'] == 0
        except (OSError, ValueError):
            accepted = False
        if not accepted:
            blockers.append('functional_verification_pending_or_failed')
    return blockers


def activity_blockers(sample, now):
    stamp = sample.get('checked_at')
    if not isinstance(stamp, (int, float)) or isinstance(stamp, bool) or not 0 <= now - stamp <= 90:
        return ['activity_observer_missing_or_stale']
    if sample.get('complete') is not True:
        allowed = {'demo_feed_url_not_configured', 'demo_feed_unreachable',
                   'demo_configuration_or_key_missing', 'demo_feed_incomplete_or_stale',
                   'demo_feed_netbird_route_unverified', 'demo_feed_loopback_route_unverified',
                   'demo_activity_unavailable', 'traffic_activity_unavailable_or_awaiting_baseline',
                   'demo_feed_http_401', 'demo_feed_http_403', 'demo_feed_http_404',
                   'demo_feed_http_409', 'demo_feed_http_500', 'demo_feed_http_503'}
        reasons = sample.get('blockers', [])
        if not isinstance(reasons, list): reasons = []
        return [b for b in reasons if isinstance(b, str) and b in allowed] or ['activity_observer_incomplete']
    if not isinstance(sample.get('active_demo'), bool) or not isinstance(sample.get('meaningful_traffic'), bool):
        return ['activity_observer_incomplete']
    if sample['active_demo']:
        return ['demo_currently_active']
    if sample['meaningful_traffic']:
        return ['meaningful_client_traffic_active']
    return ['quiet_period_not_yet_elapsed']


def _gateway_wifi_quiet(state, run, trusted, quiet, now):
    sample = gateway_wifi_sample(run, trusted, now)
    state['activity'] = sample
    if not sample.get('complete'):
        return False, ['gateway_wifi_activity_unavailable']
    idle = quiet(state, sample, now, 120)
    return idle, [] if idle else ['meaningful_hotspot_traffic_within_2_minutes']


def maintain(state, policy, evidence, boot, now, run, trusted, quiet, persist, record, root=Path('/'),
             operator_requested=False):
    """Return True when reboot maintenance owns this tick (including blockers)."""
    run = safe_runner(run)
    checkpoint = state.get('reboot_checkpoint')
    if checkpoint:
        if checkpoint['boot_id'] == boot:
            state['reboot'] = dict(evidence, status='awaiting_boot', blockers=['reboot_did_not_change_boot'])
            state['status'] = 'reboot_waiting_for_boot'
        else:
            blockers = verify(checkpoint, policy, run, trusted, root)
            state['reboot'] = dict(evidence, status='verification_pending' if blockers else 'verified', blockers=blockers)
            if 'booted_kernel_differs_from_target' in blockers:
                state['reboot']['boot_evidence'] = boot_evidence(checkpoint['target_kernel'], run, root)
            state['status'] = 'reboot_verification_pending' if blockers else 'reboot_verified'
            if not blockers:
                state['last_verified_reboot'] = dict(checkpoint, verified_at=now)
                if os.uname().release != checkpoint['target_kernel']:
                    state['last_verified_reboot']['target_superseded_by'] = os.uname().release
                state.pop('reboot_checkpoint', None)
                state.pop('reboot_pending', None)
                state['resume_required'] = False
                record({'reboot_verified': state['last_verified_reboot']})
        persist()
        return True
    state['reboot'] = dict(evidence, status='required' if evidence['required'] else 'not_required')
    if not evidence['required']:
        return False
    blocked = permission(policy, state, now)
    blockers = ([blocked] if blocked else []) + evidence['blockers']
    probe = policy.get('reboot_verification_probe') or DEFAULT_PROBE
    if not probe:
        blockers.append('functional_verification_probe_missing')
    elif not blockers:
        try:
            executable = trusted(probe)
            if not executable.is_file() or not os.access(executable, os.X_OK):
                blockers.append('functional_verification_probe_not_executable')
        except (OSError, ValueError):
            blockers.append('functional_verification_probe_unavailable_or_untrusted')
    services = policy.get('reboot_required_services', ['taralink.service', 'netbird.service', 'rsyslog.service'])
    if not isinstance(services, list) or not services or len(services) > 20 or any(
            not isinstance(s, str) or not s.endswith('.service') or not all(c.isalnum() or c in '@_.-' for c in s) for s in services):
        blockers.append('invalid_reboot_required_services')
    if blockers:
        state['reboot']['blockers'] = blockers
        state['reboot']['status'] = 'blocked'
        # Keep unrelated model diagnostics available even when reboot is disabled.
        return False
    if operator_requested:
        state['reboot']['idle_guard_bypass'] = 'explicit_operator_request'
        state['reboot']['session_activity'] = {'status': 'bypassed_by_operator', 'checked_at': now}
        record({'reboot_idle_guard_bypassed': {'requested_at': now, 'target_kernel': evidence['target_kernel']}})
    else:
        if is_gateway(trusted):
            state['reboot']['activity_policy'] = 'gateway_authenticated_wifi_meaningful_usage'
            idle, blockers = _gateway_wifi_quiet(state, run, trusted, quiet, time.time())
        else:
            sessions = session_activity(run, policy, root)
            state['reboot']['session_activity'] = sessions
            observed = run([str(trusted(policy['quiet_probe']))], 20)
            import json
            try:
                sample = json.loads(observed['output']) if observed['exit_code'] == 0 else {}
                if not isinstance(sample, dict): sample = {}
            except ValueError:
                sample = {}
            state['activity'] = sample
            blockers = list(sessions['blockers'])
            idle = quiet(state, sample, time.time(), max(60, int(policy.get('quiet_seconds', 300))))
            if not idle:
                blockers += activity_blockers(sample, time.time())
        if blockers:
            state['reboot'].update(status='waiting_for_quiet', blockers=blockers)
            if 'demo_currently_active' in blockers and isinstance(sample.get('active_demo_sources'), list):
                # Name the central check that reports the demo, so an operator can clear the cause.
                state['reboot']['active_demo_sources'] = sample['active_demo_sources']
            return False
    # Repeat readiness and activity immediately before dispatch. No model output
    # or cached diagnosis can substitute for either observation.
    fresh = inspect(run, root)
    if not fresh['required'] or fresh['blockers'] or fresh.get('target_kernel') != evidence['target_kernel']:
        state['reboot'] = dict(fresh, status='readiness_changed')
        return False
    if not operator_requested:
        if is_gateway(trusted):
            idle, blockers = _gateway_wifi_quiet(state, run, trusted, quiet, time.time())
            if not idle:
                state['reboot'].update(status='waiting_for_quiet', blockers=blockers)
                return False
        else:
            observed = run([str(trusted(policy['quiet_probe']))], 20)
            sample = json.loads(observed['output']) if observed['exit_code'] == 0 else {}
            if not quiet(state, sample, time.time(), max(60, int(policy.get('quiet_seconds', 300)))):
                state['reboot'].update(status='waiting_for_quiet', blockers=['activity_changed_before_dispatch'])
                return False
            sessions = session_activity(run, policy, root)
            state['reboot']['session_activity'] = sessions
            if sessions['blockers']:
                state['reboot'].update(status='waiting_for_quiet', blockers=sessions['blockers'])
                return False
    checkpoint = {'boot_id': boot, 'requested_at': now, 'target_kernel': evidence['target_kernel'],
                  'reason': 'Operator-requested reboot' if operator_requested else 'OS reboot-required marker',
                  'operator_requested': bool(operator_requested), 'packages': evidence.get('packages', []),
                  'services': services, 'task_state': state.get('task_state', {}), 'forwarding': {}}
    for file in ('proc/sys/net/ipv4/ip_forward', 'proc/sys/net/ipv6/conf/all/forwarding'):
        path = root / file
        if path.exists():
            checkpoint['forwarding'][file] = path.read_text().strip()
    state['reboot_checkpoint'] = checkpoint
    state['reboot_pending'] = True
    state['reboots'] = [t for t in state.get('reboots', []) if 0 <= now - t < 86400] + [now]
    state['status'] = 'reboot_requested'
    state['reboot']['status'] = 'requested'
    persist()  # Durable checkpoint and budget BEFORE calling systemctl.
    record({'reboot_requested': checkpoint})
    result = run(['systemctl', 'reboot'], 30)
    if result['exit_code'] != 0:
        state.pop('reboot_checkpoint', None)
        state.pop('reboot_pending', None)
        state['status'] = 'reboot_failed'
        state['reboot'].update(status='failed', blockers=['reboot_command_failed'])
        record({'reboot_failed': result['exit_code']})
    persist()
    return True


def functional_receipt(sample, boot, boot_started, now):
    """A fresh report from this boot must prove kernel/link health at the DB."""
    stamp = sample.get('central_received_at')
    return (isinstance(stamp, (int, float)) and not isinstance(stamp, bool)
            and boot_started <= stamp <= now and now - stamp <= 180
            and sample.get('operations_boot_id') == boot
            and sample.get('kernel_running') is True and sample.get('link_running') is True)


def probe_main():
    # Reuse the source-bound feed token and its HTTPS/explicit NetBird transport.
    from operations_collectors import demo
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    started = time.time() - float(Path('/proc/uptime').read_text().split()[0])
    try:
        accepted = functional_receipt(demo(), boot, started, time.time())
    except Exception:
        accepted = False
    raise SystemExit(0 if accepted else 1)


if __name__ == '__main__':
    probe_main()

