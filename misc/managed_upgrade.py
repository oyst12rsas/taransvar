#!/usr/bin/env python3
"""Daily desired-state maintenance, pinned releases and a central canary gate."""
import argparse
import fcntl
import fnmatch
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request

POLICY = Path('/etc/tarasec/managed-upgrade.json')
STATE = Path('/var/lib/tarasec/upgrade/state.json')
INSTALL = Path('/usr/local/lib/tarasec-upgrade')
CORE = ('telemetry', 'tarakernel', 'database', 'runtime', 'taralink', 'gatekeeper', 'google', 'operations',
        'ssh-key', 'ssh-auth', 'ssh-window', 'honeypot')
SHA = re.compile(r'[a-f0-9]{40}')
HEALTH_FAILED = 'Post-deployment health failed'
PATHS = {'telemetry': ('misc/install_telemetry_workers.py', 'misc/worker_read_dmesg.pl',
                       'misc/worker_conntrack.pl', 'misc/systemd/worker_read_dmesg.service',
                       'misc/systemd/worker_conntrack.service'),
         'database': ('misc/install.sql',), 'runtime': ('misc/',),
         'taralink': ('taralink/',), 'gatekeeper': ('html/', 'hotspot/opennds/theme_tarasec.sh', 'misc/refresh_hotspot_portal.py', 'misc/install_app_link.sh', 'misc/setup_gateway_app_account.sh',
                        'misc/gateway_app_poll.php', 'misc/gateway_app_link.sql'),
         'google': ('misc/install_agent_approvals.sh', 'misc/ssh_port_setup.py', 'misc/ssh_honeypot_route.py', 'misc/agent_approval_worker.py', 'misc/ssh_device_enrollment.py', 'misc/ssh_enrollment_source.py',
                    'misc/ssh_google_window.py', 'misc/ssh_approval_poll.py',
                    'misc/ssh_security_evidence.py', 'misc/local_manager_policy.py',
                    'misc/enroll_google_manager.py', 'misc/enroll_gatekeeper_google.py'),
         'operations': ('misc/gateway_firewall_drift.py', 'misc/firewall.sh', 'misc/firewall_interfaces.sh', 'misc/firewall_ipv6.sh',
                        'misc/operations*.py', 'misc/install_operations*.py', 'misc/install_operations_agent.sh',
                        'misc/server_ai_report_client.py'),
         'tarakernel': ('tarakernel/', 'misc/install_tarakernel_dkms.sh'),
         'honeypot': ('misc/setup_ssh_honeypot.sh', 'misc/tarasec_ssh_honeypot.py')}


def run(argv, **kwargs):
    return subprocess.run([str(a) for a in argv], check=True, text=True, **kwargs)


def atomic(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            os.fchmod(out.fileno(), mode)
            json.dump(data, out, indent=2); out.write('\n'); out.flush(); os.fsync(out.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp): os.unlink(temp)


def private_json(path):
    from enroll_google_manager import private_read
    return json.loads(private_read(path))


def record(result, scheduler_only=False):
    STATE.parent.mkdir(parents=True,exist_ok=True)
    with (STATE.parent/'receipt.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        state = json.loads(STATE.read_text()) if STATE.exists() else {'features': {}, 'history': []}
        if scheduler_only:
            merged=state.get('managed_upgrade',{})
            merged['scheduler']=result['scheduler'];result=merged
        state['managed_upgrade'] = result
        atomic(STATE, state)
        software = STATE.parent/'software.json'
        data = json.loads(software.read_text()) if software.exists() else {}
        data['managed_upgrade'] = result
        atomic(software, data, 0o644)


def note_failure(result):
    # Survives recovery, so central sees a failure that cleared between two reports.
    result['last_failure'] = {'at': time.time(), 'failed': result['failed'][:5]}


def scheduler_notice(status, reason, **extra):
    record({'scheduler':{'status':status,'reason':reason,'checked_at':time.time(),**extra}},scheduler_only=True)


BUSY_RETRY_SECONDS = 3600
# A test unit asks this often whether another test unit has approved a candidate it should install.
FOLLOW_INTERVAL_SECONDS = 900
# A fleet unit waiting for a candidate under test asks again this often, so a release the test
# units verify in the nightly window reaches the fleet the same night instead of the next one.
PROMOTION_RETRY_SECONDS = 1800
LOCK_WAIT_SECONDS = 120


class Busy(Exception): pass


def busy_notice(reason, quiet_wait=False):
    # Busy is never a failure: it does not hold other machines, and is retried in an hour.
    # quiet_wait: busy because of local activity. The minute check then starts the upgrade in
    # the first quiet minute, at any time of day, instead of waiting for the hourly retry.
    scheduler_notice('waiting', reason, retry_at=time.time()+BUSY_RETRY_SECONDS,
                     **({'waiting_for_quiet': True} if quiet_wait else {}))
    print('Daily upgrade busy, retrying at the first quiet minute (at the latest in one hour): '+reason
          if quiet_wait else 'Daily upgrade busy, retrying in one hour: '+reason)


def wait_for_lock(lock):
    deadline = time.monotonic()+LOCK_WAIT_SECONDS
    while True:
        try: return fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= deadline: raise Busy('Another upgrade task is running') from None
            time.sleep(1)


def retry_when_due(policy=None):
    """Called by the minute health check: start the daily service once when a busy retry is due.

    A wait for local quiet does not have to sit out the hour: whenever the same local quiet check
    the daily run uses passes, the upgrade starts at once. People may be busy all night, and a
    quiet afternoon (everyone at work or school, a link down) is as good a time as 03:00."""
    try: scheduler = json.loads(STATE.read_text()).get('managed_upgrade', {}).get('scheduler', {})
    except (OSError, ValueError): return False
    due = scheduler.get('retry_at')
    if scheduler.get('status') != 'waiting' or type(due) not in (int, float): return False
    if time.time() < due:
        if scheduler.get('waiting_for_quiet') is not True or policy is None: return False
        try:
            if not quiet(policy): return False
        except (OSError, ValueError, KeyError, TypeError, ImportError, subprocess.SubprocessError):
            return False
    # Claim it first, so a run which ends without a new notice is not started every minute.
    scheduler_notice('waiting', str(scheduler.get('reason', ''))[:300])
    subprocess.run(['systemctl', 'start', '--no-block', 'tarasec-managed-upgrade.service'], check=False)
    return True


def remember_rollout_role(decision):
    """Keep whether central treats this unit as a test unit (canary) or fleet unit, outside the
    release receipt (which each run replaces), so the minute check knows whether to follow."""
    role = decision.get('cohort') if isinstance(decision, dict) else None
    if role not in ('canary', 'fleet'): return
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with (STATE.parent/'receipt.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(STATE.read_text()) if STATE.exists() else {'features': {}, 'history': []}
        if state.get('rollout_role') != role:
            state['rollout_role'] = role
            atomic(STATE, state)


def follow_when_due(policy, now=None):
    """Called by the minute health check on a test unit: every FOLLOW_INTERVAL_SECONDS ask central
    (without nominating anything) whether a candidate another test unit approved is due, and if
    so start one run that installs exactly that candidate."""
    now = time.time() if now is None else now
    try: state = json.loads(STATE.read_text()) if STATE.exists() else {}
    except (OSError, ValueError): return False
    if state.get('rollout_role') != 'canary': return False
    last = state.get('follow_checked_at')
    if type(last) in (int, float) and 0 <= now - last < FOLLOW_INTERVAL_SECONDS: return False
    with (STATE.parent/'receipt.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        fresh = json.loads(STATE.read_text()) if STATE.exists() else {}
        fresh['follow_checked_at'] = now
        atomic(STATE, fresh)
    try: decision = gate(policy, '', 0)
    except Exception: return False  # central unreachable: ask again next interval
    remember_rollout_role(decision)
    target, pickup = decision.get('target_revision'), decision.get('pickup_at')
    if (decision.get('cohort') != 'canary' or decision.get('allowed') is not True
            or not isinstance(target, str) or not SHA.fullmatch(target)
            or type(pickup) not in (int, float) or now < pickup):
        return False
    # Installed or tried already: a failed candidate is retried by the nightly run, not every 15 min.
    if state.get('managed_upgrade', {}).get('revision') == target: return False
    subprocess.run(['systemd-run', '--no-block', '--unit', 'tarasec-managed-follow-'+str(int(now)),
                    '/usr/bin/python3', str(INSTALL/'managed_upgrade.py'), 'follow'], check=False)
    return True


def git(policy, *args, **kwargs):
    source = Path(policy['source_repo']).resolve()
    owner = pwd.getpwuid(source.stat().st_uid).pw_name
    cmd = ['git', '-C', str(source), *args]
    if os.geteuid() == 0 and owner != 'root': cmd = ['runuser', '-u', owner, '--', *cmd]
    return run(cmd, env=dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_NO_REPLACE_OBJECTS='1'), **kwargs)


def export_release(policy, revision, destination):
    if not SHA.fullmatch(revision): raise ValueError('Invalid release revision')
    # A central reply cannot select arbitrary code: it must be in this repository's main history.
    git(policy, 'merge-base', '--is-ancestor', revision, 'refs/remotes/origin/main', capture_output=True)
    source = Path(policy['source_repo']).resolve()
    owner = pwd.getpwuid(source.stat().st_uid).pw_name
    cmd = ['git', '-C', str(source), 'archive', '--format=tar', revision]
    if owner != 'root': cmd = ['runuser', '-u', owner, '--', *cmd]
    archive = subprocess.run(cmd, check=True, capture_output=True, env=dict(os.environ,GIT_NO_REPLACE_OBJECTS='1')).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar.getmembers():
            if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                raise ValueError('Release archive contains unsupported links/devices')
        tar.extractall(destination, filter='data')


def gate(policy, offered, version):
    from operations_agent import run as collector_run, trusted
    from operations_collectors import validate_feed_url
    cfg = json.loads(trusted('/etc/tarasec/operations-activity.json').read_text())
    if not cfg.get('demo_url'):
        # Same wording as the activity collector: this node is not enrolled in the feed.
        raise ValueError('Demo feed URL not configured; run: sudo tarasec upgrade --configure-activity')
    validate_feed_url(cfg, collector_run)
    token = trusted(cfg['demo_key_file']).read_text().strip()
    url = cfg['demo_url'] + '?' + urllib.parse.urlencode(dict(rollout=1, revision=offered, version=version))
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs): return None
    request = urllib.request.Request(url, headers={'X-TaraSec-Operations-Token': token})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=10) as response:
        raw = response.read(16385)
    if len(raw)>16384: raise ValueError('Oversized rollout response')
    answer = json.loads(raw)
    if answer.get('complete') is not True or not 0 <= time.time()-answer.get('checked_at', 0) <= 30:
        raise ValueError('Rollout evidence missing or stale')
    rollout = answer.get('rollout')
    if not isinstance(rollout, dict): raise ValueError('Central rollout service not installed')
    return rollout


def quiet(policy):
    from operations_reboot import session_activity
    from operations_agent import run as safe_run, trusted
    from operations_gateway_wifi import is_gateway, sample as gateway_wifi_sample
    if is_gateway(trusted):
        data = gateway_wifi_sample(safe_run, trusted, time.time())
        return (data.get('complete') is True
                and data.get('meaningful_traffic') is False
                and data.get('quiet_for_seconds', 0) >= 120)
    data = json.loads(trusted('/run/tarasec-operations/activity.json').read_text())
    if (data.get('complete') is not True or data.get('active_demo') is not False
            or data.get('meaningful_traffic') is not False
            or not 0 <= time.time()-data.get('checked_at', 0) <= 30
            or data.get('quiet_for_seconds', 0) < policy.get('quiet_seconds', 300)):
        return False
    return not session_activity(safe_run, {'reboot_session_idle_seconds': 300})['blockers']


def maintain_ssh_window(u, policy, result, backup):
    """Keep an owner-enabled SSH window current; a failure is a failure, not a withheld task."""
    try:
        if healthy('ssh-window', u, policy):
            return
        apply_component('ssh-window', u, policy, backup)
        if not healthy('ssh-window', u, policy):
            raise ValueError('SSH window still differs from the release after refresh')
    except Prerequisite as error:
        result['pending'].append({'component': 'ssh-window', 'reason': str(error)})
        result['withheld_tasks'].append({'component': 'ssh-window', 'state': 'requires_local_testing'})
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result['failed'].append({'component': 'ssh-window',
                                 'reason': str(getattr(error, 'safe_reason', type(error).__name__))[:160]})


NEVER_EXCLUDED = ('database',)


def feature_plan(policy, release, cohort='fleet'):
    tasks = release.get('managed_tasks', {})
    if not isinstance(tasks, dict): raise ValueError('Invalid release task catalog')
    allowed = {'ready','being_tested','requires_manual_installation','requires_local_testing'}
    if any(not isinstance(name,str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}',name) for name in tasks):
        raise ValueError('Invalid task identifier')
    if any(value not in allowed for value in tasks.values()): raise ValueError('Unknown task deployment state')
    selected, skipped = [], []
    for name in CORE:
        # The schema is never excluded: Gatekeeper, runtime and the agent of the same
        # release need it, and a page newer than its database fails (unknown column).
        if name in policy.get('excluded_features', []) and name not in NEVER_EXCLUDED: continue
        if name in ('database', 'gatekeeper') and not set(policy['roles']) & {'database', 'gateway'}:
            continue
        status = tasks.get(name, 'requires_local_testing')
        manual_kernel = name == 'tarakernel' and status == 'requires_local_testing' and cohort == 'manual'
        if status == 'ready' or (status == 'being_tested' and cohort in ('canary', 'manual')) or manual_kernel:
            selected.append(name)
        else: skipped.append({'component':name, 'state':status})
    # New tasks require an implemented adapter; unknown IDs can never become commands.
    for name,status in tasks.items():
        if name not in CORE:
            skipped.append({'component':name,'state':'requires_manual_installation'})
    return selected, skipped


def fingerprint(repo, name):
    digest = hashlib.sha256()
    paths = PATHS.get(name, ())
    for path in sorted(p for p in repo.rglob('*') if p.is_file() and not p.is_symlink()):
        relative = path.relative_to(repo).as_posix()
        if any((relative.startswith(prefix) if prefix.endswith('/') else fnmatch.fnmatchcase(relative,prefix)) for prefix in paths):
            digest.update(relative.encode()); digest.update(path.read_bytes())
    return digest.hexdigest()


def component_unchanged(policy, old, revision, name, digest):
    if old.get('managed_fingerprint')==digest: return True
    previous=old.get('installed_revision','')
    if not isinstance(previous,str) or not SHA.fullmatch(previous): return False
    paths=PATHS.get(name)
    if not paths: return False
    try:
        return not git(policy,'diff','--name-only',previous,revision,'--',*paths,capture_output=True).stdout.strip()
    except (OSError,subprocess.SubprocessError): return False


def start_approval_worker(u):
    """Run the approval worker once now. With the node coordinator, it schedules the worker."""
    if u.node_coordinator_active():
        return
    run(['systemctl','restart','tarasec-agent-approvals.timer'])
    run(['systemctl','start','tarasec-agent-approvals.service'])


def active(*units):
    return any(subprocess.run(['systemctl', 'is-active', '--quiet', unit],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0 for unit in units)


# Why the last healthy() call for a component failed, reported with the failure
# so the central server shows the cause instead of only "health failed".
HEALTH_DETAIL = {}


def unhealthy(name, detail):
    HEALTH_DETAIL[name] = detail
    return False


def healthy(name, u, policy):
    HEALTH_DETAIL.pop(name, None)
    if name == 'tarakernel':
        kernels = [p.name[8:] for p in Path('/boot').glob('vmlinuz-*') if p.is_file()]
        if not kernels: return False
        target = kernels[0]
        for candidate in kernels[1:]:
            newer = subprocess.run(['dpkg', '--compare-versions', candidate, 'gt', target],
                                   capture_output=True, timeout=10)
            if newer.returncode == 0: target = candidate
        try:
            module = subprocess.run(['modinfo', '-k', target, '-F', 'vermagic', 'tarakernel'],
                                    capture_output=True, text=True, timeout=20)
            dkms = subprocess.run(['dkms', 'status', '-m', 'tarakernel', '-k', target],
                                  capture_output=True, text=True, timeout=20)
            dependencies = subprocess.run(['modprobe', '--dry-run', '--set-version', target, 'tarakernel'],
                                          capture_output=True, text=True, timeout=20)
            installed = any(target in line and line.rstrip().endswith((': installed', ': installed (Original modules exist)'))
                            for line in dkms.stdout.splitlines())
            return (module.returncode == 0 and module.stdout.split()[:1] == [target]
                    and dkms.returncode == 0 and installed and dependencies.returncode == 0)
        except (OSError, subprocess.SubprocessError): return False
    if name == 'telemetry':
        try:
            result = run(['python3', u.REPO/'misc/install_telemetry_workers.py', '--check'],
                         capture_output=True, timeout=30)
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError): return False
    if name == 'runtime':
        if not Path('/root/taransvar/perl/crontasks.pl').is_file(): return False
        try:
            result = run(['python3', u.REPO/'misc/install_telemetry_workers.py', '--check'],
                         capture_output=True, timeout=30)
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError): return False
    if name == 'database':
        try:
            client = shutil.which('mariadb') or shutil.which('mysql')
            if not client:
                return unhealthy(name, 'no mariadb/mysql client')
            value = run([client, '--batch', '--skip-column-names', 'taransvar', '-e',
                         'SELECT dbVersion FROM setup LIMIT 1'], capture_output=True).stdout.strip()
            versions = re.findall(r'^#version\s+(\d+)\b', (u.REPO/'misc/install.sql').read_text(), re.M)
            if value.isdigit() and int(value) == max(map(int, versions)): return True
            return unhealthy(name, f'dbVersion {value[:12] or "unreadable"}, release expects {max(map(int, versions))}')
        except (OSError, ValueError, subprocess.SubprocessError) as error: return unhealthy(name, 'database check error: '+type(error).__name__)
    if name == 'taralink': return active('taralink.service')
    if name == 'gatekeeper':
        if not Path('/var/www/html/gatekeeper/index.php').is_file() or not active('apache2.service','nginx.service'): return False
        try:
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self,*args,**kwargs): return None
            with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect()).open('http://127.0.0.1/gatekeeper/index.php',timeout=5) as response:
                body=response.read(65536)
                return response.status==200 and b'tarasec-product' in body and not body.lstrip().startswith(b'<?')
        except (OSError,ValueError): return False
    if name == 'google':
        if not u.existing_google_setup(): return unhealthy(name, 'no Google/agent enrollment files')
        if not u.approval_worker_current():
            installed, differing = Path('/usr/local/lib/tarasec'), []
            for n in getattr(u, 'APPROVAL_WORKER_FILES', ()):
                try:
                    if (installed/n).read_bytes() != (u.REPO/'misc'/n).read_bytes(): differing.append(n)
                except OSError: differing.append(n)
            return unhealthy(name, 'approval worker differs from release: '+(', '.join(differing[:6]) or 'unknown files'))
        if not (u.node_coordinator_active() or active('tarasec-agent-approvals.timer')):
            return unhealthy(name, 'neither tarasec-node-coordinator.service nor tarasec-agent-approvals.timer active')
        try:
            snapshot=json.loads(Path('/var/lib/tarasec/agent-status.json').read_text())
            age=time.time()-float(snapshot.get('checked_at',0) or 0)
            if not 0<=age<=180: return unhealthy(name, f'agent-status.json is {int(age)}s old (limit 180s)')
            if snapshot.get('approval_service') not in ('connected','checking'):
                return unhealthy(name, 'approval_service is '+str(snapshot.get('approval_service'))[:40])
            return True
        except (OSError,ValueError,TypeError) as error: return unhealthy(name, 'agent-status.json unreadable: '+type(error).__name__)
    if name == 'operations': return u.operations_installed() and active('tarasec-operations-agent.timer')
    if name == 'ssh-window': return u.ssh_window_current()
    if name == 'ssh-auth': return u.ssh_auth_policy(policy['admin_user']).get('authenticationmethods') == 'publickey,password'
    if name == 'ssh-key':
        account = pwd.getpwnam(policy['admin_user'])
        path = Path(account.pw_dir)/'.ssh/authorized_keys'
        return path.is_file() and any(re.match(r'^(ssh-|ecdsa-)', line) for line in path.read_text().splitlines())
    if name == 'honeypot':
        if not active('tarasec-ssh-honeypot.service'): return False
        port=u.settings(Path('/etc/tarasecfw.conf')).get('SSH_HONEYPOT_PORT','22')
        return port.isdigit() and bool(run(['ss','-H','-ltn','sport = :'+port],capture_output=True).stdout.strip())
    return False


class Prerequisite(Exception): pass


KERNEL_PREREQUISITE = 3  # exit code of install_tarakernel_dkms.sh


def installed_module_running():
    """False while the loaded tarakernel is older than the installed one: a reboot activates it."""
    try:
        loaded = Path('/sys/module/tarakernel/srcversion').read_text().strip()
        installed = run(['modinfo', '-F', 'srcversion', 'tarakernel'], capture_output=True, timeout=20).stdout.strip()
        return bool(loaded) and loaded == installed
    except (OSError, subprocess.SubprocessError): return False


def apply_component(name, u, policy, backup):
    # All adapters are noninteractive. A missing real prerequisite is an issue, not an input prompt.
    if name == 'tarakernel':
        try: run(['bash', u.REPO/'misc/install_tarakernel_dkms.sh', '--managed-upgrade'])
        except subprocess.CalledProcessError as error:
            if error.returncode != KERNEL_PREREQUISITE: raise
            raise Prerequisite('dkms, build-essential or matching kernel headers could not be installed') from None
        return {'dkms': 'installed_for_running_and_next_kernel', 'running_module_reloaded': False,
                'reboot_requested': False, 'installed_module_running': installed_module_running()}
    if name == 'telemetry':
        run(['python3', u.REPO/'misc/install_telemetry_workers.py'])
        return {'collectors': 'installed_and_active'}
    if name == 'google' and (not Path('/etc/tarasec/agent-enrollment.json').is_file() or not u.existing_google_setup()):
        from enroll_google_manager import enroll
        from local_manager_policy import manager_hashes
        if not Path('/etc/tarasec/access.conf').is_file() or not manager_hashes(): raise Prerequisite('Google manager enrollment required on the approval website')
        enroll([], sync=True)
        run(['bash', u.REPO/'misc/install_agent_approvals.sh', '--no-enrollment'])
        answer=u.refresh_google(backup)
        if not answer.get('pending_configuration'):
            start_approval_worker(u)
        return answer
    if name == 'honeypot':
        cfg = u.settings(Path('/etc/tarasecfw.conf'))
        port = cfg.get('SSH_PORT', '')
        if not port.isdigit() or int(port) == 22:
            raise Prerequisite('Administrator SSH port must be assigned and verified before installing the honeypot')
        honeypot_port=cfg.get('SSH_HONEYPOT_PORT','22')
        if not honeypot_port.isdigit(): raise Prerequisite('Honeypot port is not assigned')
        if not active('tarasec-ssh-honeypot.service') and run(['ss','-H','-ltn','sport = :'+honeypot_port],capture_output=True).stdout.strip():
            raise Prerequisite('An existing workload owns the honeypot port; role-specific integration is required')
        run(['bash', u.REPO/'misc/setup_ssh_honeypot.sh', '--refresh-only'])
        return {'administrator_ssh': 'unchanged', 'honeypot': 'installed_or_refreshed'}
    if name == 'taralink' and not Path('/usr/local/sbin/taralink').exists():
        # The legacy combined installer also installs a kernel module. Never let
        # a ready taralink task silently deploy a requires_local_testing kernel.
        if not Path('/sys/module/tarakernel').is_dir():
            raise Prerequisite('A locally tested tarakernel must be installed before starting taralink')
        helper=shutil.which('mariadb_config') or shutil.which('mysql_config')
        if not helper: raise Prerequisite('MariaDB build headers are missing')
        import shlex
        flags=shlex.split(run([helper,'--cflags','--libs'],capture_output=True).stdout)
        backup.mkdir(parents=True,exist_ok=True)
        binary=backup/'taralink.new'
        run(['gcc','-g',u.REPO/'taralink/taralink.c','-o',binary,*flags,'-lcurl','-lcjson'])
        run(['install','-o','root','-g','root','-m','0755',binary,'/usr/local/sbin/taralink'])
        run(['install','-o','root','-g','root','-m','0644',u.REPO/'misc/systemd/taralink.service','/etc/systemd/system/taralink.service'])
        Path('/etc/tarasec/taralink-managed-by-systemd').touch()
        run(['systemctl','daemon-reload']);run(['systemctl','enable','--now','taralink.service'])
        return {'service':'installed','kernel':'existing tested module preserved'}
    if name == 'ssh-key': raise Prerequisite('Administrator public key must be enrolled; no private key is generated on the server')
    if name == 'ssh-auth':
        raise Prerequisite('First key-plus-password login and recovery verification required; existing verified policy is maintained without prompts')
    if name == 'ssh-window':
        if not u.ssh_window_enabled():
            raise Prerequisite('Google/TOTP reopening and recovery console must be verified once before closing SSH')
        # The window runs on the approval worker. Keep its code current even when the
        # owner declined the Google web login; update-only never enrolls or reschedules.
        run(['bash', u.REPO/'misc/install_agent_approvals.sh', '--update-only'])
        run(['python3', '/usr/local/lib/tarasec/ssh_google_window.py', 'reconcile'])
        return {'existing_window_policy': 'reconciled', 'approval_worker': 'updated'}
    if name == 'database' and not Path('/var/lib/mysql/taransvar').exists():
        raise Prerequisite('Initial local TaraSec database and credentials must be provisioned')
    if name == 'gatekeeper' and not Path('/var/www/html/dbfunc.php').exists():
        raise Prerequisite('Initial Gatekeeper database connection must be provisioned')
    answer=u.apply_feature(name,backup)
    if name=='taralink': run(['systemctl','enable','--now','taralink.service'])
    if name=='google' and not (isinstance(answer,dict) and answer.get('pending_configuration')):
        start_approval_worker(u)
    return answer


def converge(policy, revision, generation, repo, cohort='fleet'):
    import standard_upgrade as u
    u.REPO = repo
    state = u.load_state()
    previous_result = state.get('managed_upgrade', {})
    if state.get('roles') != policy['roles']: raise ValueError('Assigned roles changed; explicit reassignment required')
    release = json.loads((repo/'release.json').read_text())
    selected, excluded = feature_plan(policy, release, cohort)
    result = dict(status='running', revision=revision, generation=generation, checked_at=time.time(),
                  withheld_tasks=[], pending=[], failed=[], cohort=cohort)
    if (previous_result.get('revision'), previous_result.get('generation')) == (revision, generation) and previous_result.get('last_failure'):
        result['last_failure'] = previous_result['last_failure']
    backup = STATE.parent/'backups'/('daily-'+str(int(time.time())))
    # Existing upgrade and daily workers share the same mutation lock.
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with (STATE.parent/'upgrade.lock').open('w') as lock:
        wait_for_lock(lock)
        state = u.load_state()
        state['managed_upgrade'] = result
        record(result)
        for name in selected:
            old = state.setdefault('features', {}).get(name, {})
            content = fingerprint(repo, name)
            try:
                working = healthy(name, u, policy)
                effective_only = name in ('database', 'ssh-key', 'ssh-auth', 'ssh-window')
                if working and (effective_only or component_unchanged(policy,old,revision,name,content)):
                    state['features'][name]=dict(old,status='completed',managed_fingerprint=content,installed_version=release['version'],installed_revision=revision)
                    u.save(state)
                    continue
                answer = apply_component(name, u, policy, backup/name)
                if isinstance(answer, dict) and (answer.get('pending_configuration') or answer.get('activation') in ('pending_model_configuration', 'pending_model_connection')):
                    raise Prerequisite('Component configuration or web activation pending')
                if not healthy(name, u, policy): raise ValueError('Post-upgrade health check failed')
                state['features'][name] = dict(old, status='completed', managed_fingerprint=content,
                    installed_version=release['version'], installed_revision=revision, details=answer or {})
                u.save(state)
            except Prerequisite as error:
                result['pending'].append({'component':name, 'reason':str(error)})
                result['withheld_tasks'].append({'component':name,'state':'requires_local_testing' if name in ('ssh-auth','ssh-window') else 'requires_manual_installation'})
                # Stop dependents after a missing core dependency; never run against a guessed schema.
                if name in ('database', 'runtime', 'google'): break
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                entry={'component':name,'reason':str(getattr(error,'safe_reason',type(error).__name__))[:160]}
                failed_step=failed_command(error)
                if failed_step: entry['detail']=failed_step
                result['failed'].append(entry)
                # The loaded module keeps running until a reboot anyway, so the rest must work with
                # it: a module that cannot be built here must not hold back the other updates.
                if name != 'tarakernel': break
        # Withheld tasks are judged after the installers: a task that is already in place
        # (ssh-window) checks files the runtime installs, and before it has run they are
        # still the previous release's, so the task looked withheld after every change.
        for task in excluded:
            name=task['component']
            if name == 'ssh-window' and name not in policy.get('excluded_features', []) and u.ssh_window_enabled():
                # The owner turned it on after testing it locally: keep it current, report real failures.
                maintain_ssh_window(u, policy, result, backup/name)
                continue
            try:
                current=healthy(name,u,policy)
                old=state.get('features',{}).get(name,{})
                effective_only=name in ('database','ssh-key','ssh-auth','ssh-window')
                if current and (effective_only or component_unchanged(policy,old,revision,name,fingerprint(repo,name))):
                    continue
            except (OSError,ValueError,KeyError,subprocess.SubprocessError): pass
            result['withheld_tasks'].append(task)
        result.update(status='failed' if result['failed'] else 'pending' if result['pending'] else 'verified', checked_at=time.time())
        if result['status'] == 'verified':
            # Recheck the whole eligible set after all installers have finished.
            for name in selected:
                if not healthy(name,u,policy): result['failed'].append(dict({'component':name,'reason':'Final health check failed'},
                                                                         **({'detail':HEALTH_DETAIL[name][:200]} if name in HEALTH_DETAIL else {})))
            if result['failed']: result['status']='failed'
        if result['status'] == 'verified':
            result['health']={'ok':True,'checked_at':time.time()}
            prior = previous_result
            result['verified_at'] = prior.get('verified_at', time.time()) if prior.get('revision') == revision else time.time()
        if result['failed']: note_failure(result)
        record(result)
        if result['status'] == 'verified':
            # Verified: this run's own backup now follows the disk rules too.
            # An older standard_upgrade (mixed releases) has no pruning yet.
            prune = getattr(u, 'prune_upgrade_backups_safely', None)
            if prune: prune()
        if result['status']=='verified' and 'runtime' in selected and INSTALL.exists():
            for source in (repo/'misc').glob('*.py'):
                shutil.copyfile(source,INSTALL/source.name);(INSTALL/source.name).chmod(0o644)
            health_source=INSTALL/'health-source'/'misc'
            health_source.mkdir(parents=True,exist_ok=True)
            for source in (repo/'misc').glob('*.py'): shutil.copyfile(source,health_source/source.name)
            for relative in ('worker_read_dmesg.pl', 'worker_conntrack.pl',
                             'systemd/worker_read_dmesg.service', 'systemd/worker_conntrack.service'):
                source=repo/'misc'/relative
                destination=health_source/relative
                destination.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(source,destination)
            shutil.copyfile(repo/'misc/install.sql',health_source/'install.sql')
            atomic(INSTALL/'health-target.json',dict(revision=revision,generation=generation,features=selected))
            try: install_launcher(repo, Path(policy.get('source_repo') or repo))
            except OSError as error: print('The tarasec command was not refreshed: '+type(error).__name__)
    return result


def install_launcher(repo, source, link=Path('/usr/local/sbin/tarasec')):
    """Keep the `tarasec` command current: install the verified release's launcher next to the
    controller and point the command at it, but only where it pointed into the source checkout
    (or nowhere); a launcher the owner placed elsewhere is left alone."""
    launcher = INSTALL/'tarasec'
    shutil.copyfile(repo/'tarasec', launcher); launcher.chmod(0o755)
    try: current = link.resolve(strict=False) if link.is_symlink() else None
    except OSError: current = None
    if link.exists() and not link.is_symlink(): return
    if current is not None and current not in (launcher, (source/'tarasec').resolve(strict=False)): return
    if current == launcher: return
    temporary = link.with_name('.tarasec.new')
    if temporary.is_symlink() or temporary.exists(): temporary.unlink()
    temporary.symlink_to(launcher); temporary.replace(link)


# Fixed descriptions for installer exit codes, so the status says which step failed
# without carrying the installer's output.
STEP_EXITS = {'install_app_link.sh': {2: 'no address for this machine', 3: 'phone-app account setup failed',
                                      4: 'discovery page does not answer', 5: 'link schema update failed'}}


def failed_command(error):
    """Which installer step failed, e.g. 'install_telemetry_workers.py exit 1'.

    Only a script's or program's file name and the exit code: never arguments or output,
    which can carry credentials. The full output stays in the upgrade service journal."""
    command = getattr(error, 'cmd', None)
    if not isinstance(error, subprocess.CalledProcessError) or not command:
        return None
    parts = [str(part) for part in command] if isinstance(command, (list, tuple)) else str(command).split()
    if not parts: return None
    scripts = [part for part in parts if re.search(r'\.(py|sh|pl|php)$', part)]
    name = os.path.basename(scripts[0] if scripts else parts[0])
    name = re.sub(r'[^A-Za-z0-9._+-]', '', name)[:80]
    if not name: return None
    if type(error.returncode) is not int:
        return name
    step = STEP_EXITS.get(name, {}).get(error.returncode)
    return name + ' exit ' + str(error.returncode) + (': ' + step if step else '')


def check_health(policy):
    import standard_upgrade as u
    STATE.parent.mkdir(parents=True,exist_ok=True)
    with (STATE.parent/'upgrade.lock').open('w') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: return 0
        state=json.loads(STATE.read_text()) if STATE.exists() else {}
        result=state.get('managed_upgrade',{})
        # A health failure keeps being rechecked and may recover. A failed installation may not:
        # only a new upgrade run can show that the release was installed.
        failures=result.get('failed') or []
        rechecking=result.get('status')=='failed' and bool(failures) and all(f.get('reason')==HEALTH_FAILED for f in failures)
        if result.get('status')!='verified' and not rechecking: return 0
        try:
            target=private_json(INSTALL/'health-target.json')
            if (target.get('revision'),target.get('generation'))!=(result.get('revision'),result.get('generation')):
                raise ValueError('Health target mismatch')
            u.REPO=INSTALL/'health-source'
            failed=[name for name in target['features'] if not healthy(name,u,policy)]
        except (OSError,ValueError,KeyError,subprocess.SubprocessError) as error:
            failed=['health_evidence']; HEALTH_DETAIL['health_evidence']=type(error).__name__+': '+str(error)[:120]
        entries=[dict({'component':name,'reason':HEALTH_FAILED},
                      **({'detail':HEALTH_DETAIL[name][:200]} if name in HEALTH_DETAIL else {})) for name in failed]
        # One failed check of a verified release is only a suspicion: it must repeat on the
        # next check (about a minute later) to count. A single blip used to latch the unit as
        # failed and restart the fleet's whole observation period on the central server.
        if failed and result.get('status')=='verified' and not result.get('health_suspect'):
            result['health_suspect']={'at':time.time(),'failed':entries[:5]}
            result['health']={'ok':True,'checked_at':time.time(),'suspect':True}
            record(result)
            return 0
        result.pop('health_suspect',None)
        result['health']={'ok':not failed,'checked_at':time.time()}
        if failed:
            result['status']='failed'
            result['failed']=entries
            if not rechecking: note_failure(result)
        elif rechecking:
            result.update(status='verified',failed=[],verified_at=time.time())
            # An older controller latched the failure without last_failure.
            result.setdefault('last_failure',{'at':result.get('checked_at',time.time()),'failed':failures[:5]})
            result['last_failure']['recovered_at']=time.time()
        record(result)
        return 1 if failed else 0


class DailyBlocked(ValueError):
    def __init__(self, stage, error):
        code = getattr(error, 'returncode', None)
        suffix = '; exit ' + str(code) if type(code) is int else ''
        # Say why for our own checks (fixed messages), missing keys and file/network errors.
        # Subprocess errors stay class-only: their text carries argv.
        if not isinstance(error, subprocess.SubprocessError):
            text = str(error.args[0] if isinstance(error, KeyError) and error.args else error)
            text = re.sub(r'[^\x20-\x7e]', ' ', text).strip()[:120]
            if text: suffix += ': ' + text
        super().__init__(stage + ' failed (' + type(error).__name__ + suffix + ')')


def collab_freeze(policy):
    """True while an AI collaboration freeze is open (docs/CLAUDE_COLLABORATION.md).

    Kept self-contained: this file runs from its installed copy, which must not
    depend on a module that only a later upgrade would install. Only an open
    freeze issue holds an upgrade; an unreadable status is not a freeze. The node
    owner can turn the check off with "collab_freeze_check": false.
    """
    if policy.get('collab_freeze_check', True) is False:
        return False
    request = urllib.request.Request(
        'https://api.github.com/repos/oyst12rsas/taransvar/issues?state=open&labels=freeze&per_page=100',
        headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'tarasec-managed-upgrade'})
    with urllib.request.urlopen(request, timeout=15) as response:
        issues = json.load(response)
    if not isinstance(issues, list):
        raise ValueError('Unexpected freeze response')
    return any(isinstance(i, dict) and i.get('state') == 'open' and 'pull_request' not in i
               and i.get('author_association') in ('OWNER', 'MEMBER', 'COLLABORATOR')
               for i in issues)


def collab_frozen(policy):
    try:
        return collab_freeze(policy)
    except Exception:
        # Missing evidence of a freeze is not a reason to block an upgrade.
        print('Note: AI collaboration freeze status unavailable; continuing as not frozen.')
        return False


def daily_step(stage, action, *args, **kwargs):
    try: return action(*args, **kwargs)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        # Fixed stage labels and exception classes only, never argv or provider output.
        raise DailyBlocked(stage, error) from None


def installed_is_newer(policy, target, installed):
    """True when the installed revision already contains the target (the target is older)."""
    try:
        git(policy, 'merge-base', '--is-ancestor', target, installed, capture_output=True)
        return True
    except (subprocess.CalledProcessError, OSError):
        return False  # Unrelated or unknown revisions: let the normal checks decide.


STANDALONE_HINT = ('To upgrade without central rollout evidence or holds, run this from your TaraSec checkout: '
                   'sudo ./tarasec upgrade --standalone')


def standalone_hint(manual):
    """Tell the owner of a stopped manual run about the local-only upgrade path."""
    if manual: print(STANDALONE_HINT)


def manual_promotion_wait(decision, offered):
    """Return true only when the gate is clear except for automatic promotion."""
    reason = decision.get('reason')
    if decision.get('allowed') is not True:
        return reason == 'Waiting for healthy test machines and observation period'
    # Fleet nodes are normally allowed to keep running the last stable revision
    # while the newest main revision waits for canary health and soak. A manual
    # owner request explicitly chooses that offered revision instead.
    return reason == 'Eligible pinned release' and decision.get('target_revision') != offered


# OS packages are installed at the start of the nightly window, before the TaraSec release,
# so apt/needrestart service restarts never collide with a release or its health checks.
# Ubuntu's own apt-daily-upgrade.timer is switched off on managed units for the same reason.
OS_PACKAGES_INTERVAL = 20 * 3600
APT = '/usr/bin/apt-get'
APT_OPTIONS = ('-q', '-y', '-o', 'DPkg::Lock::Timeout=300', '-o', 'Dpkg::Options::=--force-confdef',
               '-o', 'Dpkg::Options::=--force-confold')
UPGRADED = re.compile(r'^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded', re.M)


def record_os_packages(result):
    """Keep the nightly package result next to the release result (state and software.json)."""
    with (STATE.parent/'receipt.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        state = json.loads(STATE.read_text()) if STATE.exists() else {'features': {}, 'history': []}
        state['os_packages'] = result
        atomic(STATE, state)
        software = STATE.parent/'software.json'
        data = json.loads(software.read_text()) if software.exists() else {}
        data['os_packages'] = result
        atomic(software, data, 0o644)


def ubuntu_upgrade_timer_off():
    """Managed units install packages in the nightly window, not at Ubuntu's own time."""
    unit = 'apt-daily-upgrade.timer'
    probe = subprocess.run(['systemctl', 'is-enabled', unit], capture_output=True, text=True)
    if probe.stdout.strip() in ('enabled', 'static', 'enabled-runtime'):
        subprocess.run(['systemctl', 'disable', '--now', unit], capture_output=True, text=True)


KERNEL_ROOT = Path('/')


def kernel_module(running=None):
    """After a package upgrade: build tarakernel for a newly installed kernel.

    The kernel package's DKMS hook (AUTOINSTALL) normally builds it during apt. This
    checks that it did and builds it explicitly when it did not, so the reboot that
    follows boots a kernel with a module, and a failed build is recorded with its cause
    instead of only blocking the reboot. Never loads the module or reboots: reboot
    maintenance reboots when the node is quiet and verifies the module after boot.
    """
    from operations_reboot import newest_kernel, dkms_installed
    def check(argv, timeout):
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return {'exit_code': done.returncode, 'output': (done.stdout or '') + (done.stderr or '')}
        except (OSError, subprocess.SubprocessError):
            return {'exit_code': 127, 'output': ''}
    running = running or os.uname().release
    newest = newest_kernel(check, KERNEL_ROOT)
    if not newest or newest == running or check(['dpkg', '--compare-versions', newest, 'gt', running], 10)['exit_code']:
        return {'status': 'no_new_kernel', 'running': running}
    result = {'kernel': newest, 'running': running}
    if dkms_installed(check, newest):
        return dict(result, status='built', built_by='dkms_autoinstall')
    if not (KERNEL_ROOT / 'lib/modules' / newest / 'build/Makefile').is_file():
        return dict(result, status='failed', reason='headers for ' + newest + ' are not installed')
    build = check(['dkms', 'autoinstall', '-k', newest], 1200)
    if build['exit_code'] == 0 and dkms_installed(check, newest):
        return dict(result, status='built', built_by='explicit_dkms_autoinstall')
    tail = [line for line in build['output'].splitlines() if line.strip()][-3:]
    return dict(result, status='failed', reason='dkms autoinstall failed (exit ' + str(build['exit_code']) + ')',
                output_tail=[line[:200] for line in tail])


def os_packages(policy, manual=False, now=None):
    """Install pending OS package updates once a day, first thing in the nightly run.

    Never removes packages and keeps local configuration files. A failure is recorded and
    shown, never raised: the TaraSec release still runs. Returns the result, or None when
    nothing was due (or the owner switched it off with "os_packages": false).
    """
    if policy.get('os_packages') is False or os.geteuid() != 0: return None
    now = time.time() if now is None else now
    try: last = json.loads(STATE.read_text()).get('os_packages', {}) if STATE.exists() else {}
    except ValueError: last = {}
    tried = last.get('attempted_at') if isinstance(last, dict) else None
    if not manual and type(tried) in (int, float) and 0 <= now - tried < OS_PACKAGES_INTERVAL: return None
    if not manual:
        try:
            if not quiet(policy): return None
        except (OSError, ValueError, KeyError, TypeError, ImportError, subprocess.SubprocessError):
            return None  # no activity evidence: try again on the next run
    ubuntu_upgrade_timer_off()
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='a', APT_LISTCHANGES_FRONTEND='none')
    result = {'attempted_at': now}
    # The minute health check skips while this lock is held: needrestart restarts services.
    with (STATE.parent/'upgrade.lock').open('w') as lock:
        wait_for_lock(lock)
        try:
            refresh = subprocess.run([APT, *APT_OPTIONS, 'update'], env=env, capture_output=True, text=True, timeout=600)
            if refresh.returncode:
                result.update(status='failed', reason='apt-get update failed', exit_code=refresh.returncode)
            else:
                upgrade = subprocess.run([APT, *APT_OPTIONS, '--with-new-pkgs', 'upgrade'], env=env,
                                         capture_output=True, text=True, timeout=1800)
                counts = UPGRADED.search(upgrade.stdout or '')
                if counts:
                    result.update(upgraded=int(counts.group(1)) + int(counts.group(2)), held_back=int(counts.group(4)))
                result.update(status='ok' if upgrade.returncode == 0 else 'failed', exit_code=upgrade.returncode)
                if upgrade.returncode: result['reason'] = 'apt-get upgrade failed'
                else: result['kernel_module'] = kernel_module()
        except (OSError, subprocess.SubprocessError) as error:
            result.update(status='failed', reason=type(error).__name__)
    result['finished_at'] = time.time()
    record_os_packages(result)
    print('OS packages: ' + result['status'] + ('; ' + str(result['upgraded']) + ' installed' if 'upgraded' in result else '')
          + ('; ' + result['reason'] if result.get('reason') else ''))
    module = result.get('kernel_module') or {}
    if module.get('kernel'):
        print('tarakernel for ' + module['kernel'] + ': ' + module['status']
              + ('; ' + module['reason'] if module.get('reason') else ''))
    return result


def daily(policy, *, manual=False, follow=False):
    # follow: a test unit installing the candidate another test unit approved. It asks central
    # without offering its fetched main, so it never nominates a newer candidate during the day.
    from operations_agent import trusted
    from operations_gateway_wifi import is_gateway
    if Path('/etc/tarasec-operations-feed/tokens.json').is_file():
        try: daily_step('Central local identity refresh',refresh_rollout_local_addresses)
        except DailyBlocked as error:
            if not manual: raise
            print('Manual upgrade: continuing without the central identity refresh ('+str(error)+').')
    if not follow:
        try: os_packages(policy, manual)
        except Busy as error: print('OS packages postponed: '+str(error))
    before = json.loads(STATE.read_text()).get('managed_upgrade', {}) if STATE.exists() else {}
    origin=daily_step('Source repository lookup',git,policy,'remote','get-url','origin',capture_output=True).stdout.strip()
    if origin not in ('https://github.com/oyst12rsas/taransvar.git','https://github.com/oyst12rsas/taransvar','git@github.com:oyst12rsas/taransvar.git'):
        raise ValueError('Assigned source repository changed')
    daily_step('Source fetch',git,policy, 'fetch', '--no-tags', 'https://github.com/oyst12rsas/taransvar.git', 'main:refs/remotes/origin/main', capture_output=True)
    offered = daily_step('Release revision lookup',git,policy, 'rev-parse', 'refs/remotes/origin/main', capture_output=True).stdout.strip()
    if not SHA.fullmatch(offered): raise ValueError('Invalid source revision')
    manifest = json.loads(daily_step('Release manifest lookup',git,policy, 'show', offered+':release.json', capture_output=True).stdout)
    central_unavailable = False
    ask_revision, ask_version = ('', 0) if follow else (offered, manifest['version'])
    try:
        decision = daily_step('Central rollout evidence',gate,policy, ask_revision, ask_version)
        remember_rollout_role(decision)
    except DailyBlocked as error:
        if not manual: raise
        # The owner ran this by hand. Missing or unreachable central evidence is
        # not a hold: install the fetched main revision, as --standalone would.
        # An explicit central pause or failed-candidate hold still answers normally.
        central_unavailable = True
        decision = dict(allowed=True, target_revision=offered, cohort='manual',
                        generation=before.get('generation', 0) if isinstance(before.get('generation', 0), int) else 0,
                        reason='Owner-requested manual upgrade without central rollout evidence')
        print('Manual upgrade: central rollout evidence unavailable ('+str(error)+'); continuing with current main.')
    manual_override = manual and not central_unavailable and manual_promotion_wait(decision, offered)
    if manual_override:
        # An explicit owner-run upgrade selects current main instead of the
        # automatic fleet's older stable pin. Pause, failed-candidate hold,
        # test enrollment and local task prerequisites remain authoritative.
        decision = dict(decision, allowed=True, target_revision=offered, cohort='manual',
                        reason='Owner-requested manual upgrade')
        print('Manual upgrade requested: overriding the automatic test-cohort promotion delay.')
    elif manual and decision.get('allowed') is True:
        # Manual task overrides apply only after the central gate has allowed the
        # offered/pinned revision. Central pause and failed-candidate holds still win.
        decision = dict(decision, cohort='manual')
    target = decision.get('target_revision')
    generation = decision.get('generation', 0)
    if decision.get('allowed') is not True or not isinstance(target, str) or not SHA.fullmatch(target):
        reason=str(decision.get('reason','rollout not ready'))
        if isinstance(decision.get('detail'),str) and decision['detail']:
            reason=(reason+': '+decision['detail'])[:300]  # central explains why (counts only, no other units)
        if not manual and decision.get('reason') == 'Waiting for healthy test machines and observation period':
            scheduler_notice('waiting',reason,retry_at=time.time()+PROMOTION_RETRY_SECONDS)
        else:
            scheduler_notice('waiting',reason)
        print('Daily upgrade waiting: '+reason)
        standalone_hint(manual)
        return 0
    # A local failure pauses unattended fleet retries. Operators can retry the
    # same release after repair once the central gate has allowed dispatch.
    if (before.get('revision') == target and before.get('generation') == generation
            and before.get('status') == 'failed'):
        if manual:
            print('Manual upgrade: retrying the previously failed release after local repair.')
        elif decision.get('cohort') != 'canary':
            print('Daily upgrade held after a local failure. Inspect '
                  '/var/lib/tarasec/upgrade/last-daily-error.json, repair the cause, '
                  'then run sudo ./tarasec upgrade from the TaraSec checkout.')
            return 0
    # Already on the fleet release while test units verify a newer candidate: nothing to install
    # now, so ask again soon rather than at the next nightly window.
    if (not manual and decision.get('cohort') == 'fleet' and decision.get('promotion_pending') is True
            and before.get('revision') == target and before.get('status') == 'verified'):
        scheduler_notice('waiting','Fleet release installed; waiting for test units to verify the next candidate',
                         retry_at=time.time()+PROMOTION_RETRY_SECONDS)
        print('Daily upgrade: fleet release current; checking again in '+str(PROMOTION_RETRY_SECONDS//60)+' min for the next promotion.')
        return 0
    # A fleet unit never goes backwards: after a manual upgrade, or after leaving the test units,
    # it can already run something newer than the fleet release. It waits for a newer release.
    installed = str(before.get('revision', ''))
    if (decision.get('cohort') == 'fleet' and before.get('status') == 'verified' and SHA.fullmatch(installed)
            and installed != target and installed_is_newer(policy, target, installed)):
        print('Daily upgrade skipped: this unit already runs '+installed[:9]+', newer than the fleet release '+target[:9]+'.')
        return 0
    # Test units run in the nightly window without the fleet's DB/demo/session
    # quiet gate. A gateway still protects authenticated hotspot clients.
    test_unit = decision.get('cohort') == 'canary'
    manual_run = decision.get('cohort') == 'manual'
    gateway = is_gateway(trusted)
    unblocked = (manual or test_unit) and not gateway
    if not unblocked and not daily_step('Local activity evidence',quiet,policy):
        busy_notice('Waiting for quiet activity and inactive sessions', quiet_wait=True)
        return 0
    if manual and collab_frozen(policy):
        # The owner asked for this run: an open freeze is reported, not obeyed.
        print('Note: AI collaboration freeze open; continuing because this is a manual upgrade.')
    elif not test_unit and collab_frozen(policy):
        scheduler_notice('waiting','AI collaboration freeze open')
        print('Daily upgrade waiting: AI collaboration freeze open.')
        standalone_hint(manual)
        return 0
    with tempfile.TemporaryDirectory(prefix='tarasec-release-') as tmp:
        repo = Path(tmp)
        daily_step('Release archive',export_release,policy, target, repo)
        # Recheck pause/generation and activity after download/export, immediately before dispatch.
        if central_unavailable:
            latest = decision
        else:
            try: latest=daily_step('Central rollout recheck',gate,policy,ask_revision,ask_version)
            except DailyBlocked:
                if not manual_run: raise
                latest = decision  # Central went away mid-run: a manual run keeps its decision.
        manual_recheck = (manual_run and latest.get('generation') == generation and
                          ((latest.get('allowed') is True and latest.get('target_revision') == target) or
                           manual_promotion_wait(latest, offered)))
        if ((not manual_recheck and (latest.get('allowed') is not True or
                latest.get('target_revision')!=target or latest.get('generation')!=generation or
                latest.get('cohort')!=decision.get('cohort'))) or
                (not test_unit and not manual and collab_frozen(policy))):
            scheduler_notice('waiting','Rollout or freeze changed before dispatch')
            if manual: print('Daily upgrade waiting: rollout or freeze changed before dispatch.')
            standalone_hint(manual)
            return 0
        if not unblocked and not daily_step('Local activity recheck',quiet,policy):
            busy_notice('Activity started before dispatch', quiet_wait=True)
            return 0
        # Execute only a controller from a revision which has passed this unit's central gate.
        try:
            result = run(['python3', repo/'misc/managed_upgrade.py', 'apply', '--revision', target,
                      '--generation', str(generation), '--cohort', decision.get('cohort','fleet')], stdin=subprocess.DEVNULL,
                         timeout=1800, capture_output=True)
        except (OSError, subprocess.SubprocessError) as error:
            def diagnostic(value):
                if isinstance(value,bytes):value=value.decode('utf-8','replace')
                return str(value or '')[-32768:]
            atomic(STATE.parent/'last-daily-error.json',dict(error=type(error).__name__,
                stdout=diagnostic(getattr(error,'stdout','')),stderr=diagnostic(getattr(error,'stderr',''))))
            current=json.loads(STATE.read_text()).get('managed_upgrade',{}) if STATE.exists() else {}
            if current.get('revision')!=target or current.get('generation')!=generation or current.get('status')!='failed':
                failure=dict(status='failed', revision=target, generation=generation, checked_at=time.time(), failed=[{'component':'release','reason':'Execution failed or timed out'}])
                note_failure(failure)
                record(failure)
            if manual: print('Upgrade details saved locally in /var/lib/tarasec/upgrade/last-daily-error.json.')
            raise DailyBlocked('Pinned release execution',error) from None
        print(result.stdout)
        exit_code = result.returncode if type(getattr(result, 'returncode', 0)) is int else 0
        if exit_code:
            def diagnostic(value):
                if isinstance(value,bytes):value=value.decode('utf-8','replace')
                return str(value or '')[-32768:]
            atomic(STATE.parent/'last-daily-error.json',dict(error='component rollout failed',
                exit_code=exit_code, stdout=diagnostic(result.stdout),
                stderr=diagnostic(result.stderr)))
            print('Upgrade details saved locally in /var/lib/tarasec/upgrade/last-daily-error.json.')
            return exit_code
        if result.stderr: print('See component service journals for additional diagnostics.')
    return 0



def rollout_local_addresses():
    """Observe this host's assigned IPv4 addresses; no DB address or VPN assumption.

    An address on lo inside a network another interface is attached to belongs
    to some other host on that network (a leftover test fixture, for example);
    it is not this host's identity."""
    rows=json.loads(run(['ip','-j','-4','address','show'],capture_output=True).stdout)
    networks=[ipaddress.IPv4Network(f"{entry.get('local')}/{entry.get('prefixlen',32)}",strict=False)
              for row in rows if row.get('ifname')!='lo'
              for entry in row.get('addr_info',[]) if entry.get('family')=='inet']
    addresses=set()
    for row in rows:
        for entry in row.get('addr_info',[]):
            if entry.get('family')!='inet': continue
            address=ipaddress.IPv4Address(entry.get('local',''))
            if row.get('ifname')=='lo' and any(n.prefixlen<32 and address in n for n in networks): continue
            if not address.is_loopback and not address.is_unspecified and not address.is_multicast:
                addresses.add(str(address))
    if not addresses: raise ValueError('No assigned local IPv4 address for central rollout identity')
    return sorted(addresses)


def refresh_rollout_local_addresses():
    import grp
    directory=Path('/etc/tarasec-operations-feed')
    if directory.is_symlink(): raise ValueError('Symlinked rollout identity directory')
    addresses=rollout_local_addresses()
    directory.mkdir(parents=True,exist_ok=True,mode=0o750)
    os.chown(directory,0,grp.getgrnam('www-data').gr_gid)
    os.chmod(directory,0o750)
    atomic(directory/'rollout-local-addresses.json',dict(addresses=addresses),0o644)


def prepare_rollout_web(source):
    import standard_upgrade as u
    if u.operations_central_database() is not True: return
    refresh_rollout_local_addresses()
    import grp
    directory=Path('/var/lib/tarasec-rollout')
    if directory.is_symlink(): raise ValueError('Symlinked rollout storage is not permitted')
    directory.mkdir(parents=True,exist_ok=True,mode=0o770)
    os.chown(directory,0,grp.getgrnam('www-data').gr_gid);os.chmod(directory,0o770)
    if not (directory/'policy.json').exists():
        atomic(directory/'policy.json',dict(paused=True,canaries=[],generation=1,soak_seconds=82800),0o660)
        os.chown(directory/'policy.json',0,grp.getgrnam('www-data').gr_gid)
    web=Path('/var/www/html')
    if not (web/'dbfunc.php').is_file(): raise ValueError('Central Gatekeeper web root is not configured')
    backup=STATE.parent/'backups'/('daily-bootstrap-'+str(int(time.time())))
    for relative in ('script/modelProviderError.php','script/aiGatewayAssess.php','script/operationsActivity.php','script/operationsActivityAuth.php','script/upgradeRolloutLib.php','script/upgradeNotices.php','gatekeeper/func/upgradeRollout.php'):
        src=source/'html'/relative;dst=web/relative
        run(['php','-l',src],capture_output=True)
        u.backup(dst,backup)
        shutil.copyfile(src,dst);dst.chmod(0o644)
    index=web/'gatekeeper/index.php'
    text=index.read_text()
    needle='<a href="index.php?f=setup">Setup</a>'
    if 'f=upgradeRollout' not in text and needle in text:
        u.backup(index,backup)
        u.atomic(index,text.replace(needle,needle+' · <a href="index.php?f=upgradeRollout">Upgrade rollout</a>'),0o644)
    print('Central rollout control ready: /gatekeeper/index.php?f=upgradeRollout (administrator login required).')


def enroll(source, roles, admin_user, reassign=False):
    STATE.parent.mkdir(parents=True,exist_ok=True)
    with (STATE.parent/'upgrade.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return enroll_locked(source,roles,admin_user,reassign)


def enroll_locked(source, roles, admin_user, reassign=False):
    if not roles: raise ValueError('Assign roles once before enabling daily upgrades')
    old = private_json(POLICY) if POLICY.exists() else None
    if old and old['roles'] != roles and not reassign: raise ValueError('Role assignment is fixed; use explicit reassignment')
    import standard_upgrade as u
    state=u.load_state()
    if state.get('roles') and state['roles']!=roles and not reassign:
        raise ValueError('Role reassignment must be explicit')
    pwd.getpwnam(admin_user)
    source = source.resolve()
    policy = dict(enabled=True, roles=roles, admin_user=admin_user, source_repo=str(source),
                  excluded_features=(old.get('excluded_features', []) if old else
                      sorted(name for name, record in state.get('features', {}).items()
                             if record.get('choice') == 'never' and name not in NEVER_EXCLUDED)), quiet_seconds=300)
    url = git(policy, 'remote', 'get-url', 'origin', capture_output=True).stdout.strip()
    if url not in ('https://github.com/oyst12rsas/taransvar.git', 'https://github.com/oyst12rsas/taransvar', 'git@github.com:oyst12rsas/taransvar.git'):
        raise ValueError('Daily source must be the assigned TaraSec repository')
    prepare_rollout_web(source)
    atomic(POLICY, policy)
    state['roles']=roles
    state['managed_policy']={'enabled':True,'schedule':'03:00–03:10 Europe/Oslo','roles':roles}
    u.save(state)
    INSTALL.mkdir(parents=True, exist_ok=True)
    for path in (source/'misc').glob('*.py'):
        shutil.copyfile(path, INSTALL/path.name); (INSTALL/path.name).chmod(0o644)
    # Stop the older notice-driven path from bypassing the staged daily controller.
    adapter = Path('/usr/local/lib/tarasec-operations/operations_upgrade.py')
    if adapter.parent.is_dir(): shutil.copyfile(source/'misc/operations_upgrade.py', adapter)
    service='''[Unit]\nDescription=TaraSec staged daily desired-state upgrade\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=oneshot\nUMask=0077\nExecStart=/usr/bin/python3 /usr/local/lib/tarasec-upgrade/managed_upgrade.py daily\nTimeoutStartSec=35min\n'''
    timer='''[Unit]\nDescription=Daily TaraSec release rollout at 03:00 Europe/Oslo\n[Timer]\nOnCalendar=*-*-* 03:00:00 Europe/Oslo\nRandomizedDelaySec=10min\nPersistent=true\n[Install]\nWantedBy=timers.target\n'''
    Path('/etc/systemd/system/tarasec-managed-upgrade.service').write_text(service)
    Path('/etc/systemd/system/tarasec-managed-upgrade.timer').write_text(timer)
    Path('/etc/systemd/system/tarasec-managed-health.service').write_text('[Unit]\nDescription=Verify the deployed TaraSec release\n[Service]\nType=oneshot\nUMask=0077\nExecStart=/usr/bin/python3 /usr/local/lib/tarasec-upgrade/managed_upgrade.py check\nTimeoutStartSec=60\n')
    Path('/etc/systemd/system/tarasec-managed-health.timer').write_text('[Unit]\nDescription=Observe staged TaraSec release health every minute\n[Timer]\nOnBootSec=2min\nOnUnitInactiveSec=60s\n[Install]\nWantedBy=timers.target\n')
    run(['systemctl', 'daemon-reload']); run(['systemctl','enable','--now','tarasec-managed-upgrade.timer','tarasec-managed-health.timer'])
    if policy.get('os_packages') is not False: ubuntu_upgrade_timer_off()
    print('Daily maintenance enabled: 03:00–03:10 Europe/Oslo. Roles retained. Central rollout policy selects test units and holds fleet promotion.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('daily','manual','apply','check','follow'))
    parser.add_argument('--revision'); parser.add_argument('--generation', type=int, default=0)
    parser.add_argument('--cohort',choices=('canary','fleet','manual'),default='fleet')
    args=parser.parse_args(argv)
    if os.geteuid()!=0: raise ValueError('Run as root')
    policy=private_json(POLICY)
    if policy.get('enabled') is not True: return 0
    if args.command=='check':
        answer=check_health(policy)
        if not retry_when_due(policy): follow_when_due(policy)
        return answer
    if args.command=='apply':
        if not args.revision or not SHA.fullmatch(args.revision): raise ValueError('Invalid pinned revision')
        try: answer=converge(policy,args.revision,args.generation,Path(__file__).resolve().parent.parent,args.cohort)
        except Busy as error:
            # Exit 0: an older controller records any other exit as a failed release.
            busy_notice(str(error))
            return 0
        print(json.dumps(answer)); return 1 if answer['status']=='failed' else 0
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with (STATE.parent/'daily.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try: return daily(policy, manual=args.command == 'manual', follow=args.command == 'follow')
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            # No credential-bearing command output is published.
            reason=str(error) if isinstance(error,DailyBlocked) else type(error).__name__+'; local setup or central evidence unavailable'
            scheduler_notice('blocked',reason)
            print('Daily maintenance blocked: '+reason)
            standalone_hint(args.command == 'manual')
            return 1

if __name__=='__main__': raise SystemExit(main())

