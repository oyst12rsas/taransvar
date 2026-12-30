#!/usr/bin/env python3
"""Role-aware staged maintenance by default; explicit interactive setup remains available."""
import argparse
import datetime
import fcntl
import getpass
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from operations_model import OPENAI_CHAT_URL
from upgrade_release import release_info, deployment_status, automatic_features, AUTOMATIC_FEATURES, upgrade_risk, demo_automatic

REPO = Path(__file__).resolve().parent.parent
STATE = Path('/var/lib/tarasec/upgrade/state.json')
MODE = Path('/etc/tarasec-deployment-mode')
COMMAND = Path('/usr/local/sbin/tarasec')
OPERATIONS_LOCK = Path('/var/lib/tarasec-operations/lock')
SSH_AUTH_TARGET = Path('/etc/ssh/sshd_config.d/00-tarasec-key-password.conf')
ROLES = ('database', 'gateway', 'node')
FEATURES = (
    ('database', 'Back up and migrate the local database schema', {'database', 'gateway'}),
    ('runtime', 'Update installed Perl runtime (preserves local configuration)', set(ROLES)),
    ('taralink', 'Build and update the installed systemd-managed Taralink service', set(ROLES)),
    ('gatekeeper', 'Back up and update Gatekeeper web files', {'database', 'gateway'}),
    ('google', 'Install/update Google manager sign-in and approval worker', set(ROLES)),
    ('operations', 'Install/update and activate the AI operations agent', set(ROLES)),
    ('ssh-window', 'Enable/refresh Google-controlled temporary SSH access (requires verified console and MFA)', set(ROLES)),
    ('ssh-key', 'Add an administrator SSH public key (password policy unchanged)', set(ROLES)),
    ('ssh-auth', 'Require both administrator SSH key and account password', set(ROLES)),
    ('honeypot', 'Install or refresh the fake SSH service (honeypot)', set(ROLES)),
)
class FeaturePostponed(Exception):
    pass


class PendingVerification(ValueError):
    pass


DEMO_UNITS = ('tarasec-demo4-hotspot.service', 'tarasec-demo5-gateway.service',
              'tarasec-demo5-rejection-target.service', 'tarasec-demo5-gateway.timer')


def run(argv, **kwargs):
    kwargs.setdefault('check', True)
    return subprocess.run([str(a) for a in argv], **kwargs)


def disarm_rollback(unit):
    """Cancel a systemd-run rollback timer. Stopping a transient timer unloads its
    never-started service, so "not loaded" is expected and not an error."""
    run(['systemctl', 'stop', unit + '.timer'], check=False)
    run(['systemctl', 'stop', unit + '.service'], check=False, stderr=subprocess.DEVNULL)
    state = run(['systemctl', 'show', unit + '.timer', '--property=ActiveState', '--value'],
                capture_output=True, text=True, check=False).stdout.strip()
    if state in ('active', 'activating'):
        raise ValueError('Rollback timer ' + unit + '.timer is still armed; stop it before confirming')


def atomic(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w') as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


# Steps that can only be postponed. A unit cannot keep working with a schema older
# than its pages and programs, so database migrations are never declined for good.
NEVER_DECLINABLE = ('database',)


def choice(prompt, allow_never=True):
    if not allow_never:
        print('yes = apply this step; no (or Enter) = skip this time. This step is required, so it is offered again.')
        while True:
            answer = input(prompt + ' [yes/no]: ').strip().lower()
            if answer in ('yes', 'y'): return 'yes'
            if answer in ('no', 'n', ''): return 'no'
            print('Enter yes or no. Enter postpones the change.')
    print('yes = apply this step; no (or Enter) = skip this time; never = skip on future runs too.')
    print('To reconsider a never choice later, run: sudo tarasec upgrade --review-declined')
    while True:
        answer = input(prompt + ' [yes/no/never]: ').strip().lower()
        if answer in ('yes', 'y'): return 'yes'
        if answer in ('no', 'n', ''): return 'no'
        if answer == 'never': return 'never'
        print('Enter yes, no or never. Enter postpones the change.')


def core_node_status(root=Path('/')):
    """Presence is inventory evidence, not a claim that a component is healthy."""
    def present(path):
        try: return (root / path).exists()
        except OSError: return False
    kernel = present('sys/module/tarakernel')
    return [
        ('tarakernel', 'loaded' if kernel else 'not loaded; installation not verified'),
        ('taralink', 'installed; service health not verified' if present('usr/local/sbin/taralink') else 'not detected'),
        ('MySQL/MariaDB TaraSec database', 'present' if present('var/lib/mysql/taransvar') else 'not detected'),
        ('Gatekeeper', 'installed' if present('var/www/html/gatekeeper/index.php') else 'not detected at /var/www/html'),
        ('Server protection: AI agent', 'installed; activation not verified' if present('etc/tarasec/operations-agent.json') else 'not configured'),
        ('Server protection: Google/TOTP', 'enrolled; login enforcement not verified' if present('etc/tarasec/agent-enrollment.json') else 'not enrolled'),
    ]


def optional_node_functions(root=Path('/')):
    central = operations_central_database(root)
    hotspot = gateway = 'not verified'
    try: local_db = (root / 'var/lib/mysql/taransvar').is_dir()
    except OSError: local_db = False
    if local_db:
        try:
            result = run(['mariadb', '--batch', '--skip-column-names', 'taransvar', '-e',
                          "SELECT CAST(hotspot AS UNSIGNED), IFNULL(internalNic,'') FROM setup LIMIT 1"],
                         capture_output=True, text=True, timeout=15)
            values = result.stdout.rstrip('\n').split('\t')
            if values[0] in ('0', '1'):
                hotspot = 'configured' if values[0] == '1' else 'not configured'
                gateway = 'internal interface configured; forwarding not verified' if len(values) == 2 and values[1].strip() else 'no internal interface configured'
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    return [('Central coordination', 'configured' if central is True else 'not configured' if central is False else 'not verified'),
            ('Gateway/routing', gateway), ('Hotspot', hotspot)]


def print_local_inventory(root=Path('/')):
    print('\nCurrent TaraSec core on this server:')
    for name, status in core_node_status(root):
        print('  ' + name + ': ' + status)
    print('Additional functions (observed settings; this upgrade does not enable them):')
    for name, status in optional_node_functions(root):
        print('  ' + name + ': ' + status)
    print('Every standard TaraSec node has tarakernel, taralink, MySQL/MariaDB, Gatekeeper and server protection.')
    print('A local TaraSec database is part of the core, not a central-server role.')
    print('This command updates an existing installation. Missing core components need initial setup; they are not silently installed.')


def activity_central_host(root=Path('/')):
    """Use the same Global DB 1 setting as Gatekeeper and normal reporting."""
    try: local_db = (root / 'var/lib/mysql/taransvar').is_dir()
    except OSError:
        print('Activity setup pending: local database presence could not be verified.')
        return None
    if local_db:
        try:
            result = run(['mariadb', '--batch', '--skip-column-names', 'taransvar', '-e',
                          'SELECT INET_NTOA(globalDb1ip) FROM setup LIMIT 1'],
                         capture_output=True, text=True, timeout=15)
            import ipaddress
            host = result.stdout.strip()
            address = ipaddress.ip_address(host)
            if address.is_unspecified: raise ValueError('Global DB 1 is unset')
            print('Central activity server from Global DB 1: ' + host)
            return host
        except (OSError, ValueError, subprocess.SubprocessError):
            print('Activity setup pending: Global DB 1 could not be read from the local TaraSec setup. Stale DBSERVER is not used.')
            return None
    # Compatibility for an existing protection-only installation without local DB.
    return settings(root / 'etc/tarasecfw.conf').get('DBSERVER', '').strip() or None


def confirm_verified(prompt, help_callback):
    while True:
        answer = input(prompt + ' [VERIFIED / no / ?]: ').strip()
        if answer.upper() == 'VERIFIED': return
        if answer.lower() in ('', 'no', 'n', 'skip'):
            raise FeaturePostponed('Step postponed; verification was not confirmed')
        if answer.lower() in ('?', 'help'):
            help_callback()
        else:
            print('Not recognized. Type VERIFIED after completing the checks, no to postpone, or ? for help. This verification has not changed SSH access.')


def detect_roles(root=Path('/')):
    """Infer maintenance scope from installed components and explicit routing policy."""
    roles = {'node'}
    if (root / 'var/lib/mysql/taransvar').is_dir(): roles.add('database')
    cfg = settings(root / 'etc/tarasecfw.conf')
    if cfg.get('IS_GATEWAY', '').lower() in ('1', 'yes', 'true', 'on'):
        roles.add('gateway')
    return sorted(roles)

def read_mode():
    if not MODE.exists(): return 'unconfigured'
    mode = MODE.read_text().strip()
    if mode not in ('demo', 'production'):
        raise ValueError('Invalid deployment-mode file; repair it before upgrading')
    return mode


def load_state():
    if not STATE.exists(): return {'features': {}, 'history': []}
    state = json.loads(STATE.read_text())
    if not isinstance(state.get('features'), dict) or not isinstance(state.get('history'), list):
        raise ValueError('Invalid upgrade state; restore its backup before continuing')
    return state


def save(state):
    atomic(STATE, json.dumps(state, indent=2) + '\n')
    if state.get('roles'):
        atomic(STATE.parent / 'software.json', json.dumps(deployment_status(state, release_info(REPO))) + '\n', 0o644)


def backup(path, directory):
    if path.exists():
        target = directory / str(path).lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists(): return  # Retain the first pre-change snapshot on retries.
        if path.is_dir(): shutil.copytree(path, target, symlinks=True)
        else: shutil.copy2(path, target)


def settings(path):
    text = path.read_text() if path.exists() else ''
    return dict(re.findall(r'^\s*([A-Z_]+)\s*=\s*[\'\"]?([^\n\'\"#]*?)[\'\"]?\s*(?:#.*)?$', text, re.M))


def set_setting(path, key, value):
    text = path.read_text() if path.exists() else ''
    text = re.sub(r'^\s*' + re.escape(key) + r'\s*=.*\n?', '', text, flags=re.M)
    atomic(path, text.rstrip() + '\n' + key + '=' + value + '\n')


def production_preflight(roles=()):
    # Do not strand live containment or silently clear security history.
    cfg = settings(Path('/etc/tarasecfw.conf'))
    if cfg.get('SSH_HONEYPOT_DEMO_PORT', '0').strip() not in ('', '0'):
        raise ValueError('Disable the configured honeypot demo port and verify its restart before switching to production')
    for unit in DEMO_UNITS:
        active = subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0
        enabled = subprocess.run(['systemctl', 'is-enabled', '--quiet', unit],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        if active or enabled:
            raise ValueError('Release active demo restrictions and disable ' + unit + ' before switching to production')
    # Keep this independent of PHP credentials. Check the local DB only when present.
    if 'database' in roles or 'gateway' in roles or Path('/var/lib/mysql/taransvar').is_dir():
        tables = run(['mariadb', '--batch', '--skip-column-names', 'taransvar', '-e',
                      'SHOW TABLES'], capture_output=True, text=True).stdout.splitlines()
        checks = {'demoSshSession': "state NOT IN ('cleared','expired','cancelled')",
                  'demo5Session': "state NOT IN ('released','expired')",
                  'demoAssistanceSession': "state <> 'closed'",
                  'demo4Session': 'expiresAt > NOW()',
                  'demo': "activeDemo = b'1'",
                  'internalInfections': "active = b'1' AND why LIKE 'DEMO:%'"}
        for table, condition in checks.items():
            if table not in tables: continue
            count = run(['mariadb', '--batch', '--skip-column-names', 'taransvar', '-e',
                         f'SELECT COUNT(*) FROM {table} WHERE {condition}'],
                        capture_output=True, text=True).stdout.strip()
            if count != '0':
                raise ValueError('Finish/reset active sessions in ' + table + ' before switching to production')


def copy_tree(source, target, excluded=()):
    # No --delete and no overwrite of credential-bearing local dbfunc.php.
    target.mkdir(parents=True, exist_ok=True)
    for item in source.iterdir():
        if item.name in excluded: continue
        dst = target / item.name
        if dst.is_symlink(): raise ValueError('Refusing destination symlink: ' + str(dst))
        if item.is_symlink(): raise ValueError('Refusing source symlink: ' + str(item))
        if item.is_dir(): copy_tree(item, dst, excluded)
        else: shutil.copy2(item, dst)


def public_key_input(value, home):
    value = value.strip()
    if len(value) > 16384: raise ValueError('Public-key input is too large')
    if re.match(r'^(ssh-|ecdsa-)[^ ]+ ', value):
        key = value
    else:
        if not value: raise ValueError('No key supplied. Find a .pub key on your administrator computer first.')
        path = Path(home) / value[2:] if value.startswith('~/') else Path(value)
        if not path.is_file():
            raise ValueError('Public-key file not found on this server. Paste the complete .pub line from your administrator computer instead.')
        if path.stat().st_size > 16384: raise ValueError('Public-key file is too large')
        key = path.read_text().strip()
    if len(key.splitlines()) != 1 or not re.fullmatch(r'(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+=*(?: .*)?', key):
        raise ValueError('Supply one OpenSSH PUBLIC key line from a .pub file, never a private key or authorized_keys list.')
    return key


def feature_guidance(name, root=Path('/')):
    explanations = {
        'database': (
            'The database stores TaraSec units, reports and settings. This updates its tables to the format required by this release.',
            'Yes creates a database backup and applies schema migrations; this does not upgrade MariaDB itself.',
            'Choose yes on a server hosting the TaraSec database. Skipping may leave newer features unavailable.',
        ),
        'runtime': (
            'The runtime is the installed set of Perl scripts used for scheduled TaraSec maintenance and reporting.',
            'Yes replaces those scripts while preserving local configuration. Choose yes to use the current maintenance code.',
        ),
        'taralink': (
            'Taralink is the background service that processes TaraSec traffic and security reports.',
            'Yes builds and replaces the installed program. A running service is briefly stopped and restarted.',
            'Choose yes to update an existing installation; this step requires its build tools and libraries.',
        ),
        'gatekeeper': (
            'Gatekeeper is the web interface for units, issues, reports and administration.',
            'Yes backs up and updates the installed web files while preserving the database connection settings.',
            'Choose yes on a server already hosting Gatekeeper to make the current pages available.',
            'It also sets up phone-app linking. The app can always connect; seeing data needs Google sign-in and an administrator approval.',
        ),
        'operations': (
            'The operations agent monitors this server and can perform maintenance allowed by its configured policy.',
            'If missing, you are asked before installation, including in demo mode. Yes installs or updates it and activates its recurring timer.',
            'Activation uses the demo/production mode already selected and first tests the configured model connection without executing model actions.',
            'Missing model settings or a failed connection are reported as pending activation; rerun after fixing them.',
        ),
        'google': (
            'This connects the manager/approval pages to Google sign-in and the approval worker.',
            'Yes refreshes an existing integration, or starts enrollment if none exists and you explicitly approve it.',
            'This step alone does not enable temporary SSH closure. The separate ssh-window step controls that.',
        ),
        'ssh-window': (
            'SSH is remote terminal access. An SSH window temporarily permits NEW connections after Google sign-in and authenticator verification.',
            'Yes enables or refreshes this access control: new SSH connections are blocked outside an approved opening.',
            'You still need your SSH key and any required server password. Existing sessions may survive window expiry.',
            'Choose yes only after Google enrollment and recovery-console testing; choose no to leave the current access policy unchanged.',
        ),
        'ssh-auth': (
            'A working SSH key does not prevent password-only login when AuthenticationMethods is any.',
            'Yes requires BOTH the SSH key and the server account password for new SSH connections.',
            'The private-key passphrase is separate and does not replace the account password.',
            'Google/TOTP temporary opening remains an additional requirement; ports and firewall rules are unchanged.',
            'First test your key and account password, and keep independent console recovery available.',
            'A ten-minute rollback is armed before reloading SSH. Confirm a NEW key-plus-password login to retain the change.',
            'No skips this run; never suppresses this upgrade offer until --review-declined.',
        ),
        'ssh-key': (
            'An SSH key identifies your administrator computer when logging in to this server.',
            'Yes adds its public key to a chosen server account. The private key and its passphrase stay on your computer.',
            'Choose no if your intended key already works. Adding a key does not remove existing keys or change password requirements.',
        ),
        'honeypot': (
            'A honeypot is a fake SSH service that records suspicious connection and login attempts for TaraSec reporting.',
            'It is separate from your real administrator login; do not use the honeypot port for administration.',
            'Yes refreshes an existing setup, or deploys the honeypot and moves real SSH to a separate administrator port when needed.',
            'Choose no to leave the current setup unchanged for this run. A port migration needs console recovery and a fresh login test.',
        ),
    }
    for explanation in explanations.get(name, ()):
        print(explanation)
    if name == 'ssh-key':
        print('Choose the Linux account ON THIS SERVER that you want to log in to: the username you normally use with ssh.')
        print('Find the key on your ADMINISTRATOR COMPUTER (for example Acer), in another terminal:')
        print('  ls ~/.ssh/*.pub')
        print('  cat ~/.ssh/id_ed25519.pub   # use a .pub filename from the list')
        print('To compare the fingerprint shown here, run there: ssh-keygen -lf ~/.ssh/id_ed25519.pub')
        print('Paste that entire public-key line here; it normally starts with ssh-ed25519 or ssh-rsa.')
        print('A filename entered here is read ON THIS SERVER, not on your administrator computer.')
        print('If no public key exists, create one on your administrator computer: ssh-keygen -t ed25519')
        print('Keep the matching private key on that computer. Only the .pub public key is installed on this server.')
        print('Adding a key does not disable password authentication. Test a NEW SSH login afterwards.')
    elif name == 'ssh-window':
        cfg = settings(root / 'etc/tarasecfw.conf')
        nickname = cfg.get('AGENT_PUBLIC_NICKNAME', '')
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9 _-]{2,31}', nickname): nickname = 'not configured'
        print('\nTaraSec SSH protection')
        print(f'  This server       {os.uname().nodename}')
        print(f'  Machine control   {nickname}')
        manager = settings(root / 'etc/tarasec-server-manager.conf')
        url = manager.get('AGENT_APPROVAL_URL', 'https://tarasec.org/ops/agent/api.php')
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme == 'https' and parsed.hostname and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment:
            print('  Approvals page    ' + urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rsplit('/', 1)[0] + '/', '', '')))
        else:
            print('  See AGENT_APPROVAL_URL in /etc/tarasec-server-manager.conf.')
        print('\nBefore enabling')
        print('  1. Keep this VM or physical console open throughout setup.')
        print('  2. Check that your authenticator is set up for your Google account.')
        print('  3. Open a second terminal on your workstation for testing.')
        print('     For guidance, you can use Codex CLI or Claude Code in that terminal.')
        print('\nAfter enabling')
        print(f'  Google sign-in alone does not open SSH: select {nickname} in Machine control and approve a temporary SSH window.')
        print('  Test a fresh login from the second terminal. New SSH connections are blocked outside an approved window.')
        print()
    elif name == 'honeypot':
        print('An existing setup is refreshed without changing administrator SSH ports or firewall rules.')
        print('Only an actual port migration changes SSH and arms a recovery timer.')
        print('Keep the VM/physical console open. Afterward, test a NEW SSH login on the displayed administrator port.')
        print('The rollback timer stays armed until you complete those checks; this upgrader does not cancel it.')


def ssh_auth_policy(user=None):
    user = user or os.environ.get('SUDO_USER') or getpass.getuser()
    context = f'user={user},host=localhost,addr=127.0.0.1'
    connection = os.environ.get('SSH_CONNECTION', '').split()
    if len(connection) == 4:
        context = f'user={user},host={connection[0]},addr={connection[0]},laddr={connection[2]},lport={connection[3]}'
    output = run(['/usr/sbin/sshd', '-T', '-C', context], capture_output=True, text=True).stdout
    return dict(line.split(None, 1) for line in output.splitlines() if ' ' in line)


def require_ssh_key_password(directory):
    user = input('Administrator Linux username ON THIS SERVER [blank = postpone]: ').strip()
    if not user:
        raise FeaturePostponed('SSH authentication change postponed')
    try:
        pwd.getpwnam(user)
    except KeyError:
        raise ValueError('Administrator account does not exist; no SSH changes made')
    status = run(['passwd', '-S', user], capture_output=True, text=True).stdout.split()
    if len(status) < 2 or status[1] != 'P':
        raise ValueError('Set an account password with sudo passwd USER before requiring both factors')
    current = ssh_auth_policy(user)
    if current.get('authenticationmethods') == 'publickey,password':
        return {'authentication_methods': 'publickey,password', 'changed': False}
    if current.get('authenticationmethods') != 'any':
        raise ValueError('Custom SSH authentication policy requires manual review; nothing changed')
    confirm_verified('Confirm a tested key login, known account password AND independent console recovery',
                     lambda: feature_guidance('ssh-auth'))
    target = SSH_AUTH_TARGET
    if any(p.is_symlink() for p in [target, *target.parents]):
        raise ValueError('Symlinked SSH configuration requires manual review')
    if target.exists() and not target.is_file():
        raise ValueError('SSH authentication drop-in must be a regular file')
    run(['/usr/sbin/sshd', '-t'])
    service = next((unit for unit in ('ssh.service', 'sshd.service') if
                    run(['systemctl', 'show', unit, '--property=LoadState', '--value'],
                        capture_output=True, text=True).stdout.strip() == 'loaded'), None)
    if service is None:
        raise ValueError('No installed SSH service found; nothing changed')
    backup(target, directory)
    snapshot = directory / str(target).lstrip('/')
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    rollback = directory / 'restore-ssh-auth.sh'
    restore = ('cp -p -- ' + shlex.quote(str(snapshot)) + ' ' + shlex.quote(str(target))
               if target.exists() else 'rm -f -- ' + shlex.quote(str(target)))
    atomic(rollback, '#!/bin/sh\nset -eu\n' + restore + '\n/usr/sbin/sshd -t\nsystemctl reload ' + service + '\n', 0o700)
    unit = 'tarasec-ssh-auth-rollback-' + str(os.getpid()) + '-' + str(time.time_ns())
    run(['systemd-run', '--unit=' + unit, '--on-active=10m', '/bin/sh', rollback])
    try:
        atomic(target, 'PubkeyAuthentication yes\nPasswordAuthentication yes\nAuthenticationMethods publickey,password\n', 0o644)
        run(['/usr/sbin/sshd', '-t'])
        effective = ssh_auth_policy(user)
        if any(effective.get(key) != value for key, value in {
                'authenticationmethods': 'publickey,password', 'pubkeyauthentication': 'yes',
                'passwordauthentication': 'yes'}.items()):
            raise ValueError('Existing SSH configuration overrides the new policy; restoring previous configuration')
        run(['systemctl', 'reload', service])
        print('Rollback armed for ten minutes. Keep this session open. Open the normal Google/TOTP SSH window if configured.')
        print('From your administrator computer, open a NEW connection with connection sharing disabled:')
        print('  ssh -o ControlMaster=no -o ControlPath=none YOUR_SSH_ALIAS')
        print('It must accept your key AND ask for the SERVER ACCOUNT password. A private-key passphrase is not this password.')
        confirm_verified('Confirm the NEW key-plus-account-password login succeeded', lambda: feature_guidance('ssh-auth'))
        disarm_rollback(unit)
        if ssh_auth_policy(user).get('authenticationmethods') != 'publickey,password':
            raise ValueError('SSH policy changed or rollback already ran; retry verification')
    except BaseException:
        # Restore immediately on failure, refusal or Ctrl+C. Timer remains a fallback
        # if the session disappears before restoration can run.
        run(['/bin/sh', rollback])
        disarm_rollback(unit)
        raise
    return {'authentication_methods': 'publickey,password', 'changed': True, 'new_login_confirmed': True}


def install_key(directory):
    feature_guidance('ssh-key')
    print('You can enter ? for help or leave an answer blank to postpone this step.')
    while True:
        user = input('Local administrator username ON THIS SERVER [blank = postpone, ? = help]: ').strip()
        if not user or user.lower() in ('skip', 'no'): raise FeaturePostponed('Public-key installation postponed')
        if user.lower() in ('?', 'help'):
            feature_guidance('ssh-key'); continue
        try:
            account = pwd.getpwnam(user)
            break
        except KeyError:
            print('That account does not exist on this server. Use its Linux login username (for example the name before @ in your server prompt). Try again or leave blank to postpone.')
    print('Target account: ' + user + '; server home: ' + account.pw_dir)
    while True:
        value = input('Paste administrator PUBLIC key, or enter its path ON THIS SERVER [blank = postpone, ? = help]: ').strip()
        if not value or value.lower() in ('skip', 'no'): raise FeaturePostponed('Public-key installation postponed')
        if value.lower() in ('?', 'help'):
            feature_guidance('ssh-key'); continue
        try:
            key = public_key_input(value, account.pw_dir)
            with tempfile.NamedTemporaryFile(mode='w', prefix='tarasec-public-key-') as public:
                public.write(key + '\n'); public.flush()
                run(['ssh-keygen', '-l', '-f', public.name])
            break
        except ValueError as error:
            print(str(error) + ' Try again, enter ? for help, or leave blank to postpone.')
        except (OSError, UnicodeError):
            print('Cannot read a public-key file on this server. Paste the complete .pub line from your administrator computer, or enter ? for help.')
        except subprocess.CalledProcessError:
            print('OpenSSH could not validate that public key. Paste the complete .pub line again, enter ? for help, or leave blank to postpone.')
    ssh = Path(account.pw_dir) / '.ssh'
    target = ssh / 'authorized_keys'
    if ssh.is_symlink() or target.is_symlink(): raise ValueError('Symlinked SSH key paths require manual review')
    effective = run(['/usr/sbin/sshd', '-T', '-C', f'user={user},host=localhost,addr=127.0.0.1'],
                    capture_output=True, text=True).stdout
    line = next((s for s in effective.splitlines() if s.startswith('authorizedkeysfile ')), '')
    if '.ssh/authorized_keys' not in line.split()[1:]:
        raise ValueError('Custom AuthorizedKeysFile policy requires manual review')
    backup(target, directory)
    ssh.mkdir(mode=0o700, exist_ok=True)
    old = target.read_text() if target.exists() else ''
    if not any(s.split()[:2] == key.split()[:2] for s in old.splitlines()):
        atomic(target, old.rstrip() + '\n' + key + '\n')
    os.chown(ssh, account.pw_uid, account.pw_gid)
    os.chown(target, account.pw_uid, account.pw_gid)
    os.chmod(ssh, 0o700)
    print('Public key installed. Verify a NEW login before changing password authentication.')


def existing_google_setup(root=Path('/')):
    # Observe existing local setup without evaluating PHP or reading secrets.
    return any((root / path).is_file() and (root / path).stat().st_size > 0 for path in (
        'etc/tarasec/gatekeeper-google.php', 'etc/tarasec/agent-enrollment.json',
        'etc/tarasec/agent-node.token'))



APPROVAL_WORKER_FILES = (
    'ssh_port_setup.py', 'ssh_honeypot_route.py', 'agent_approval_worker.py', 'ssh_device_enrollment.py', 'ssh_enrollment_source.py', 'ssh_approval_poll.py', 'ssh_google_window.py',
    'ssh_security_evidence.py', 'local_manager_policy.py',
    'enroll_google_manager.py', 'enroll_gatekeeper_google.py',
)


def approval_worker_current(root=Path('/')):
    """Compare deployed worker code with the assigned release, not an old receipt."""
    installed = root / 'usr/local/lib/tarasec'
    try:
        return all((installed / name).is_file()
                   and (installed / name).read_bytes() == (REPO / 'misc' / name).read_bytes()
                   for name in APPROVAL_WORKER_FILES)
    except OSError:
        return False


def enroll_gatekeeper_from_ssh_managers(directory, root=Path('/')):
    """Give Gatekeeper the same Google managers that already handle SSH.

    The node identity and the manager hashes in access.conf are reused, so no
    email is asked for. Failure leaves SSH untouched and is reported as pending.
    """
    web = root / 'var/www/html/gatekeeper'
    config = root / 'etc/tarasec/gatekeeper-google.php'
    if config.exists() or not (web / 'index.php').is_file():
        return None
    if not (root / 'etc/tarasec/agent-enrollment.json').is_file():
        return None
    try:
        import local_manager_policy
        if not local_manager_policy.manager_hashes(str(root / 'etc/tarasec/access.conf')):
            return None
        names = ('google_start.php', 'google_callback.php', 'google_local_managers.php')
        for name in names:
            run(['php', '-l', REPO / 'html/gatekeeper' / name])
        for name in names:
            backup(web / name, directory)
            shutil.copy2(REPO / 'html/gatekeeper' / name, web / name)
        if not shutil.which('setfacl'):
            raise ValueError('setfacl missing (install the acl package)')
        import enroll_gatekeeper_google
        url = enroll_gatekeeper_google.enable(web_root=web.parent, root=root)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print('Gatekeeper Google login pending (' + type(error).__name__ + '); SSH unchanged. Rerun sudo tarasec upgrade.')
        return 'pending'
    print('Gatekeeper Google login enabled for the managers that handle SSH' + (': ' + url if url else '.'))
    return 'enrolled'


def refresh_google(directory, root=Path('/')):
    web = root / 'var/www/html/gatekeeper'
    refreshed = False
    details = {}
    if (root / 'etc/tarasec/gatekeeper-google.php').is_file() and web.is_dir():
        if not (web.parent / 'script/serviceDiscoveryCommon.php').is_file():
            raise ValueError('Update Gatekeeper before refreshing its Google integration')
        names = ('google_start.php', 'google_callback.php', 'google_local_managers.php')
        for name in names:
            run(['php', '-l', REPO / 'html/gatekeeper' / name])
        for name in names:
            backup(web / name, directory)
            shutil.copy2(REPO / 'html/gatekeeper' / name, web / name)
        refreshed = True
        details['gatekeeper_google'] = 'updated'
        print('Existing Gatekeeper Google login refreshed; client configuration retained.')
    if (root / 'etc/tarasec/agent-node.token').is_file():
        missing = [path for path in ('/etc/tarasec/access.conf', '/etc/tarasec-server-manager.conf')
                   if not (root / path.lstrip('/')).is_file() or
                   not os.access(root / path.lstrip('/'), os.R_OK)]
        if not settings(root / 'etc/tarasecfw.conf').get('AGENT_PUBLIC_NICKNAME'):
            missing.append('AGENT_PUBLIC_NICKNAME in /etc/tarasecfw.conf')
        if missing:
            details.update(pending_configuration=True, approval_worker='needs_configuration', missing_policy=missing)
            print('Optional approval worker needs configuration: ' + ', '.join(missing))
            print('Worker left unchanged; continuing other upgrades. Existing Google web login is independent.')
        else:
            run(['bash', REPO / 'misc/install_agent_approvals.sh', '--no-enrollment', '--update-only'])
            if not approval_worker_current(root):
                raise ValueError('Approval worker update did not install the assigned release; rerun the upgrade')
            refreshed = True
            details['approval_worker'] = 'updated'
            gatekeeper = enroll_gatekeeper_from_ssh_managers(directory, root)
            if gatekeeper: details['gatekeeper_google'] = gatekeeper
    if not refreshed and not details.get('pending_configuration'):
        raise ValueError('Existing enrollment receipt has no deployed Google configuration or worker identity; repair is required')
    print('Existing Google setup retained. No manager enrollment or SSH policy change requested.')
    return details


def record_feature_result(record, name, result, version, revision):
    details = result if isinstance(result, dict) else {}
    partial = details.get('pending_configuration') is True
    record['status'] = 'partial' if partial else 'completed'
    if details: record['details'] = details
    else: record.pop('details', None)
    if name in AUTOMATIC_FEATURES:
        record.update(installed_once=True, installed_version=0 if partial else version, installed_revision=revision)


def existing_honeypot_setup(cfg):
    port = cfg.get('SSH_PORT', '')
    if not port.isdigit() or not 1 <= int(port) <= 65535: return False
    if not Path('/etc/systemd/system/tarasec-ssh-honeypot.service').is_file(): return False
    if not Path('/usr/local/lib/tarasec/tarasec_ssh_honeypot.py').is_file(): return False
    try:
        effective = run(['/usr/sbin/sshd', '-T'], capture_output=True, text=True).stdout
        ports = {line.split()[1] for line in effective.splitlines() if line.startswith('port ')}
        listeners = run(['ss', '-H', '-ltn', 'sport = :' + port], capture_output=True, text=True).stdout
        return ports == {port} and bool(listeners.strip())
    except (OSError, subprocess.CalledProcessError):
        return False


def unit_active(unit):
    return subprocess.run(['systemctl', 'is-active', '--quiet', unit], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=15).returncode == 0


def node_coordinator_active():
    """The node coordinator runs the approval jobs itself and disables their standalone timers."""
    return unit_active('tarasec-node-coordinator.service')


def approval_scheduling_active():
    """SSH approvals and approval-worker runs are scheduled, by the coordinator or by their timers."""
    return node_coordinator_active() or all(
        unit_active(timer) for timer in ('tarasec-agent-approvals.timer', 'tarasec-ssh-approval-poll.timer'))


def ssh_window_enabled(root=Path('/')):
    """The owner has turned on Google-authorized SSH reopening on this node (tested locally first)."""
    policy = settings(root / 'etc/tarasec-server-manager.conf')
    return (policy.get('SSH_GOOGLE_REOPEN_ENABLED', '').lower() in ('yes', 'on', 'true', '1')
            and (root / 'etc/tarasec/agent-enrollment.json').is_file())


def ssh_window_current(root=Path('/')):
    """Read-only deployment check; never reconcile or open/close an SSH lease."""
    policy = settings(root / 'etc/tarasec-server-manager.conf')
    if policy.get('SSH_GOOGLE_REOPEN_ENABLED', '').lower() not in ('yes', 'on', 'true', '1'):
        return False
    if not (root / 'etc/tarasec/agent-enrollment.json').is_file(): return False
    try:
        for name in ('ssh_google_window.py', 'local_manager_policy.py', 'agent_approval_worker.py', 'ssh_approval_poll.py'):
            if (root / 'usr/local/lib/tarasec' / name).read_bytes() != (REPO / 'misc' / name).read_bytes():
                return False
        port = settings(root / 'etc/tarasecfw.conf').get('SSH_PORT', '22')
        if not port.isdigit() or not 1 <= int(port) <= 65535: return False
        if not approval_scheduling_active():
            return False
        for tool in ('iptables', 'ip6tables'):
            run([tool, '-w', '5', '-C', 'INPUT', '-p', 'tcp', '--dport', port,
                 '-m', 'conntrack', '--ctstate', 'NEW', '-j', 'TARASEC_SSH_GOOGLE'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


MANAGED_CONTROLLER = Path('/usr/local/lib/tarasec-upgrade')


def refresh_managed_controller(controller=MANAGED_CONTROLLER, source=None):
    """After a successful standalone run, bring an enrolled unit's upgrade controller to the same code.

    `sudo tarasec upgrade` on a managed unit runs this installed controller, and only a
    verified managed release refreshed it. A standalone upgrade could therefore leave it
    behind (e.g. an old gateway activity check reporting busy forever, so no managed
    upgrade could ever run). Refresh only an existing controller; never enroll a unit.
    """
    source = Path(source or REPO / 'misc')
    if not (controller / 'managed_upgrade.py').is_file():
        return False
    for path in sorted(source.glob('*.py')):
        target = controller / path.name
        temporary = target.with_name('.' + path.name + '.tmp')
        shutil.copyfile(path, temporary)
        temporary.chmod(0o644)
        temporary.replace(target)
    print('Upgrade controller in ' + str(controller) + ' refreshed from this checkout.')
    return True


def operations_installed():
    return (Path('/usr/local/lib/tarasec-operations/operations_agent.py').is_file()
            and Path('/etc/systemd/system/tarasec-operations-agent.timer').is_file())


def wait_operations_approval(request, answer):
    from enroll_google_manager import NoRedirect
    print('Waiting up to 5 minutes. Press Ctrl+C to postpone approval for now and continue the remaining upgrades.')
    print('You can approve later and rerun sudo tarasec upgrade to resume.')
    deadline = time.monotonic() + 300
    try:
        while answer.get('state') == 'pending' and answer.get('approved') is not True:
            remaining = deadline - time.monotonic()
            if remaining <= 0: break
            time.sleep(min(5, remaining))
            remaining = deadline - time.monotonic()
            if remaining <= 0: break
            with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=min(20, remaining)) as response:
                answer = json.loads(response.read(8193))
    except KeyboardInterrupt:
        print('\nApproval postponed; the approval request remains available. Continuing remaining upgrades.')
        return {'approved': False, 'state': 'pending'}
    except (OSError, ValueError):
        print('Approval check unavailable; activation postponed. Rerun sudo tarasec upgrade to resume.')
        return {'approved': False, 'state': 'pending'}
    if answer.get('approved') is not True and answer.get('state') == 'pending':
        print('Five-minute wait ended; activation postponed. Approve on the website and rerun sudo tarasec upgrade to resume.')
    return answer


def enroll_operations_model(policy, policy_path, directory, root=Path('/')):
    from enroll_google_manager import private_read, NoRedirect, enrollment_url
    receipt_path = root / 'etc/tarasec/agent-enrollment.json'
    if not receipt_path.is_file():
        print('TaraSec AI enrollment pending: complete Google manager enrollment first so the site can identify this node and its authorized managers.')
        return False
    receipt = json.loads(private_read(receipt_path))
    api = receipt['approval_url']
    enrollment_url(api)  # Strict HTTPS service URL validation.
    token_path = root / 'etc/tarasec/agent-node.token'
    token = private_read(token_path).strip()
    endpoint = api + '?action=operations_model'
    request = urllib.request.Request(api + '?action=operations_enroll',
        data=json.dumps({'mode': read_mode()}).encode(),
        headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=20) as response:
            answer = json.loads(response.read(8193))
    except (OSError, ValueError):
        print('TaraSec AI enrollment unavailable; deploy the central enrollment update and retry. Local credentials were retained.')
        return False
    if answer.get('approved') is not True:
        print('\nACTION REQUIRED IN YOUR BROWSER — activate the AI agent')
        print('1. Open ' + api.rsplit('/', 1)[0] + '/')
        print('2. Sign in with Google and select machine: ' + str(receipt.get('nickname', 'this node')))
        print('3. Find "Activate AI operations agent", enter your authenticator code, and click Approve.')
        print('Leave this terminal open. No prediction URL or provider key is needed.')
        if sys.stdin.isatty() and answer.get('state') == 'pending':
            answer = wait_operations_approval(request, answer)
        if answer.get('approved') is not True: return False
    if answer.get('model_ready') is not True:
        print('AI activation approved; the central TaraSec model connection still needs configuration by its administrator. Rerun after it is ready.')
        return False
    backup(policy_path, directory)
    policy.update(model_provider='flowise', model_url=endpoint,
                  model_key_file=str(token_path), model_connection='tarasec')
    atomic(policy_path, json.dumps(policy, indent=2) + '\n')
    return True


def reuse_local_flowise(policy, policy_path, directory, root=Path('/')):
    """Reuse the owner's local TaraSec connection only for an unconfigured agent."""
    source = root / 'etc/tarasec.conf'
    if not source.exists(): return None
    try:
        from operations_agent import trusted
        trusted(source)
        # Use the same INI parser as the existing PHP assessment endpoint. Values
        # stay in captured memory, never argv, logs, JSON status or terminal output.
        raw = run(['php', '-r', '$c=parse_ini_file($argv[1],false,INI_SCANNER_RAW); if(!is_array($c)) exit(1); echo json_encode($c,JSON_THROW_ON_ERROR);', source],
                  capture_output=True, text=True, timeout=10).stdout
        cfg = json.loads(raw)
        if cfg == []: return None
        if not isinstance(cfg, dict): raise ValueError('Invalid shared Flowise configuration')
        url = cfg.get('TARASEC_FLOWISE_URL', cfg.get('FLOWISE_URL', ''))
        key = cfg.get('TARASEC_FLOWISE_API_KEY', cfg.get('FLOWISE_API_KEY', ''))
        if not url and not key: return None
        if not isinstance(url, str) or not isinstance(key, str) or not url.strip() or not key.strip():
            print('Existing TaraSec Flowise settings are incomplete. Settings retained; repair the existing URL/key instead of choosing another provider.')
            return False
        url = url.strip(); key = key.strip()
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            print('Existing TaraSec Flowise URL is unsupported for the operations agent. Settings retained; no alternate provider selected.')
            return False
        trusted(policy_path.parent)
        destination = root / 'etc/tarasec/operations-model.key'
        if destination.is_symlink() or (destination.is_file() and destination.read_text().strip() not in ('', key)):
            print('An existing operations credential was retained. Configure its matching endpoint instead of replacing it with another connection.')
            return False
        backup(policy_path, directory)
        backup(destination, directory)
        atomic(destination, key + '\n')
        updated = dict(policy, model_provider='flowise', model_url=url,
                       model_key_file=str(destination), model_connection='local-flowise',
                       allow_insecure_model_http=parsed.scheme == 'http')
        atomic(policy_path, json.dumps(updated, indent=2) + '\n')
        policy.clear(); policy.update(updated)
    except (OSError, ValueError, subprocess.SubprocessError):
        print('Existing TaraSec Flowise settings could not be reused securely. No provider selection was opened; inspect the local configuration and permissions.')
        return False
    print('Reusing the Flowise connection from /etc/tarasec.conf. Credentials saved privately for this agent; testing its operations response format before activation.')
    return True


def configure_operations_model(policy, policy_path, directory, root=Path('/'), *, choose_provider=False):
    """Reuse configured connections, or collect first-time settings without printing credentials."""
    provider = policy.get('model_provider', 'flowise')
    endpoint_field = 'openai_model' if provider == 'openai' else 'model_url'
    key_field = 'openai_key_file' if provider == 'openai' else 'model_key_file'
    default_key = '/etc/tarasec/operations-openai.key' if provider == 'openai' else '/etc/tarasec/operations-model.key'
    key_value = policy.get(key_field, default_key)
    key_path = Path(key_value) if isinstance(key_value, str) and key_value else None
    key_problem = 'credential file is missing'
    key_ready = False
    if key_path is not None:
        try:
            key_ready = key_path.is_file() and bool(key_path.read_text().strip())
            if key_path.is_file() and not key_ready: key_problem = 'credential file is empty'
        except OSError:
            key_problem = 'credential file is unreadable'
    endpoint = policy.get(endpoint_field)
    endpoint_ready = isinstance(endpoint, str) and bool(endpoint.strip())
    configured = endpoint_ready or 'model_provider' in policy or bool(policy.get('model_connection'))
    if provider not in ('flowise', 'openai'):
        print('Existing model provider is unsupported. Settings retained; correct the operations-agent policy instead of enrolling another connection.')
        return False
    if endpoint_ready and key_ready:
        # Supply only the dedicated provider default when an older policy omitted
        # its path. Do not discover/copy keys from another application or provider.
        if key_field not in policy:
            backup(policy_path, directory)
            policy[key_field] = str(key_path)
            atomic(policy_path, json.dumps(policy, indent=2) + '\n')
        print('Reusing the existing ' + ('TaraSec' if policy.get('model_connection') == 'tarasec' else provider) + ' model connection; testing it before activation.')
        return True
    if policy.get('model_connection') == 'tarasec':
        # Resume a previously selected hosted enrollment only when incomplete.
        return enroll_operations_model(policy, policy_path, directory, root)
    if configured:
        missing = []
        if not endpoint_ready: missing.append('OpenAI model name is missing' if provider == 'openai' else 'Flowise endpoint is missing')
        if not key_ready: missing.append(key_problem)
        print('Existing ' + provider + ' model connection retained: ' + '; '.join(missing) + '. Repair that connection and rerun --configure-operations. Provider selection was not reopened.')
        return False
    reused = reuse_local_flowise(policy, policy_path, directory, root)
    if reused is not None: return reused
    if not choose_provider or not sys.stdin.isatty():
        return enroll_operations_model(policy, policy_path, directory, root)
    print('Blank uses TaraSec enrollment and Google/TOTP approval on the agent page. A custom Flowise URL or OpenAI connection is optional. Model calls may incur provider charges.')
    while True:
        selected = input('Model provider [flowise/openai; blank = TaraSec system, none = postpone]: ').strip().lower()
        if selected == 'none': return False
        if not selected: return enroll_operations_model(policy, policy_path, directory, root)
        if selected in ('flowise', 'openai'): break
        print('Enter flowise or openai.')
    updated = dict(policy, model_provider=selected)
    if selected == 'flowise':
        while True:
            value = input('Flowise prediction URL [blank = TaraSec system, none = postpone]: ').strip()
            if value.lower() == 'none': return False
            if not value: return enroll_operations_model(policy, policy_path, directory, root)
            url = urllib.parse.urlsplit(value)
            if url.scheme in ('https', 'http') and url.hostname and not url.username and not url.password and not url.query and not url.fragment: break
            print('Use an HTTP(S) prediction URL without embedded credentials, query or fragment.')
        updated['model_url'] = value
        updated['allow_insecure_model_http'] = url.scheme == 'http'
        if url.scheme == 'http': print('Custom HTTP connection selected: its model key and requests travel without TLS.')
        field, filename = 'model_key_file', 'operations-model.key'
    else:
        value = input('OpenAI model name supported by your account [blank = postpone]: ').strip()
        if not value: return False
        updated['openai_model'] = value
        field, filename = 'openai_key_file', 'operations-openai.key'
    secret = getpass.getpass('Dedicated model API key (hidden; blank = postpone): ').strip()
    if not secret: return False
    destination = root / 'etc/tarasec' / filename
    backup(policy_path, directory)
    backup(destination, directory)
    atomic(destination, secret + '\n')
    updated[field] = str(destination)
    atomic(policy_path, json.dumps(updated, indent=2) + '\n')
    policy.clear(); policy.update(updated)
    print('Model settings saved privately. Testing the connection before activating the agent.')
    return True


def enroll_operations_activity_key(url, root=Path('/'), interactive=False):
    """Register a separate read-only key using the existing HTTPS node identity."""
    from enroll_google_manager import private_read, NoRedirect
    from operations_collectors import validate_feed_url
    import hashlib
    import secrets
    # This automatic path is for the existing NetBird deployment. Never send
    # identity or credentials over an unverified route, redirect or HTTP service.
    cfg = dict(demo_url=url, allow_netbird_http=True)
    def route_run(argv, timeout):
        result = run(argv, capture_output=True, text=True, timeout=timeout)
        return dict(exit_code=result.returncode, output=result.stdout)
    try:
        validate_feed_url(cfg, route_run)
        host = urllib.parse.urlsplit(url).hostname
        route = route_run(['/usr/sbin/ip', '-j', 'route', 'get', host], 3)
        routes = json.loads(route['output'])
        if len(routes) != 1 or routes[0].get('dev') != 'wt0':
            raise ValueError('NetBird route unavailable')
        source = routes[0].get('prefsrc') or routes[0].get('src')
        import ipaddress
        if ipaddress.ip_address(source) not in ipaddress.ip_network('100.64.0.0/10'):
            raise ValueError('NetBird source unavailable')
        receipt = json.loads(private_read(root / 'etc/tarasec/agent-enrollment.json'))
        if receipt.get('approval_url') != 'https://tarasec.org/ops/agent/api.php':
            raise ValueError('Automatic feed enrollment needs the TaraSec identity service')
        identity = private_read(root / 'etc/tarasec/agent-node.token').strip()
        if not re.fullmatch('[a-f0-9]{64}', identity):
            raise ValueError('Invalid node identity')
        key = root / 'etc/tarasec/operations-central-node.key'
        if not key.exists():
            atomic(key, secrets.token_hex(32) + '\n')
        token = private_read(key).strip()
        if not re.fullmatch('[a-f0-9]{64}', token):
            raise ValueError('Invalid activity credential')
        request = urllib.request.Request('https://tarasec.org/ops/agent/activity.php?action=register',
            data=json.dumps(dict(source_ip=source, token_hash=hashlib.sha256(token.encode()).hexdigest())).encode(),
            headers={'Content-Type':'application/json', 'Authorization':'Bearer ' + identity})
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=15) as response:
            answer = json.loads(response.read(8193))
        if answer.get('approved') is not True:
            print('Approve "Enable activity monitoring" for this server at https://tarasec.org/ops/agent/ using Google and your authenticator.')
            if interactive and answer.get('state') == 'pending':
                answer = wait_operations_approval(request, answer)
            if answer.get('approved') is not True:
                return None
        if (answer.get('ok') is not True or answer.get('scope') != 'operations_activity'
                or answer.get('source_ip') != source):
            raise ValueError('Activity registration incomplete')
        print('Read-only activity key enrolled automatically using this node identity.')
        return str(key)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print('Activity enrollment pending: verify NetBird and deploy the activity credential service on tarasec.org. No manual key entry is needed; rerun after updating.')
        return None


def operations_central_database(root=Path('/')):
    """A node-local database is not evidence that this is the central server."""
    try:
        if not (root / 'var/lib/mysql/taransvar').is_dir(): return False
    except OSError:
        return None
    try:
        result = run(['mariadb', '--batch', '--skip-column-names', 'taransvar', '-e',
                      'SELECT CAST(isGlobalDbServer AS UNSIGNED) FROM setup LIMIT 1'],
                     capture_output=True, text=True, timeout=15)
        value = result.stdout.strip()
        return True if value == '1' else False if value == '0' else None
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return None


def local_hotspot_enabled(root=Path('/')):
    """The hotspot flag controls endpoint inventory workers, not VPN routing."""
    try:
        if not (root / 'var/lib/mysql/taransvar').is_dir(): return False
        managed = root / 'etc/tarasec/managed-upgrade.json'
        roles = json.loads(managed.read_text()).get('roles', [])
        if not isinstance(roles, list) or 'gateway' not in roles: return False
        client = shutil.which('mariadb') or shutil.which('mysql')
        if not client: return None
        result = run([client, '--batch', '--skip-column-names', 'taransvar', '-e',
                      'SELECT CAST(hotspot AS UNSIGNED) FROM setup LIMIT 1'],
                     capture_output=True, text=True, timeout=15)
        value = result.stdout.strip()
        return True if value == '1' else False if value == '0' else None
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return None


def refresh_wifi_watch(directory, target=Path('/usr/local/sbin/tarasec-wifi-session-watch')):
    """Update an installed hotspot session watcher; only hotspot setup installs it."""
    source = REPO / 'hotspot/opennds/tarasec-wifi-session-watch'
    if not target.is_file() or target.read_bytes() == source.read_bytes():
        return False
    backup(target, directory)
    atomic(target, source.read_text(), 0o755)
    # try-restart leaves a hotspot that is switched off alone.
    run(['systemctl', 'try-restart', 'tarasec-wifi-session-watch.service'])
    return True


def ensure_operations_activity(root=Path('/'), interactive=False):
    """Resume a configured observer; require real feed enrollment for missing data."""
    path = root / 'etc/tarasec/operations-activity.json'
    try:
        config = json.loads(path.read_text())
        if not isinstance(config, dict): config = {}
    except (OSError, ValueError):
        config = {}
    central = operations_central_database(root)
    # Repair the loopback setting created by the earlier directory-only role
    # detection, but only when the DB explicitly confirms a non-central role.
    if (central is False and
            config.get('demo_url') == 'http://127.0.0.1/script/operationsActivity.php'):
        config = dict(config)
        config.pop('demo_url')
        # The installed activity.key is a loopback token from this node's own
        # registry, not an enrollment key for the remote central feed.
        config['demo_key_file'] = '/etc/tarasec/operations-central-node.key'
        print('Replacing central-only loopback feed on this non-central node.')
    if not config.get('demo_url'):
        # Reuse the central address already used by TaraSec reporting.
        import ipaddress
        host = activity_central_host(root)
        if central is None:
            print('Activity observer pending: could not verify setup.isGlobalDbServer; no local enrollment attempted.')
            return 'needs_configuration'
        if central:
            try:
                run(['bash', REPO / 'misc/configure_operations_local_activity.sh',
                     root / 'var/www/html'])
                config = json.loads(path.read_text())
            except (OSError, ValueError, subprocess.SubprocessError):
                print('Activity observer pending: central loopback feed verification failed.')
                return 'feed_unavailable'
        elif host:
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                address = None
            netbird = (address is not None and address.version == 4
                       and address in ipaddress.ip_network('100.64.0.0/10'))
            # Only the existing literal overlay address selects HTTP. The
            # collector still verifies the wt0 route before sending a token.
            if address is None and not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', host):
                raise ValueError('Invalid DBSERVER address; repair /etc/tarasecfw.conf')
            authority = '[' + host + ']' if address and address.version == 6 else host
            url = ('http://' if netbird else 'https://') + authority + '/script/operationsActivity.php'
            key = config.get('demo_key_file', '/etc/tarasec/operations-activity.key')
            key_path = root / key.lstrip('/')
            print('Activity feed selected: ' + url)
            if not key_path.is_file() or key == '/etc/tarasec/operations-central-node.key':
                key = enroll_operations_activity_key(url, root, interactive=interactive)
                if not key:
                    return 'needs_configuration'
            try:
                run(['bash', REPO / 'misc/configure_operations_activity.sh', url, key,
                     *(['--netbird-http'] if netbird else [])])
                config = json.loads(path.read_text())
            except (OSError, ValueError, subprocess.SubprocessError):
                print('Activity feed verification pending: update dbserver1 web files and check the authenticated feed.')
                return 'feed_unavailable'
    if not config.get('demo_url'):
        print('Activity observer pending: central server unknown. Check Global DB 1 in TaraSec Setup and run sudo ./tarasec upgrade --configure-activity.')
        return 'needs_configuration'
    try:
        # Verify the configured collector before claiming activity readiness.
        collector = config.get('demo_collector', '/usr/local/lib/tarasec-operations/demo-collector')
        from operations_agent import trusted
        executable = trusted(collector)
        observed = run([executable], capture_output=True, text=True, timeout=15)
        sample = json.loads(observed.stdout)
        stamp = sample.get('checked_at')
        if (sample.get('complete') is not True or not isinstance(sample.get('active_demo'), bool)
                or not isinstance(stamp, (int, float)) or isinstance(stamp, bool)
                or not 0 <= time.time() - stamp <= 30):
            print('Activity observer pending: authenticated demo feed is incomplete. Run the demo-collector for its specific reason.')
            return 'feed_unavailable'
        run(['systemctl', 'enable', '--now', 'tarasec-operations-activity.service'])
        run(['systemctl', 'restart', 'tarasec-operations-activity.service'])
        run(['systemctl', 'is-active', '--quiet', 'tarasec-operations-activity.service'])
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print('Activity observer pending: collector or observer service unavailable. Inspect demo-collector and the activity-service journal.')
        return 'feed_unavailable'
    print('Authenticated demo feed verified; continuous observer active. Fresh traffic baseline and quiet time are still required.')
    return 'active'


def operations_model_origin(policy):
    endpoint = OPENAI_CHAT_URL if policy.get('model_provider') == 'openai' else policy.get('model_url')
    if not isinstance(endpoint, str):
        return None
    try:
        url = urllib.parse.urlsplit(endpoint)
        host, port = url.hostname, url.port
    except ValueError:
        return None
    if url.scheme not in ('http', 'https') or not host:
        return None
    if ':' in host:
        if not re.fullmatch(r'[0-9a-f:.]+', host):
            return None
        host = f'[{host}]'
    elif not re.fullmatch(r'[a-z0-9._-]{1,253}', host):
        return None
    return f'{url.scheme}://{host}' + (f':{port}' if port is not None else '')


# Waits before the 2nd and 3rd connection check when the failure looks temporary.
PROBE_RETRY_DELAYS = (10, 30)


def transient_probe_failure(probe):
    """A gateway/server error, timeout or rate limit can clear by itself; credentials and protocol errors do not."""
    try:
        diagnostic = json.loads(probe.stdout) if isinstance(probe.stdout, str) else {}
    except (ValueError, TypeError):
        return False
    if not isinstance(diagnostic, dict): return False
    code, http = diagnostic.get('code'), diagnostic.get('http_status')
    if code in ('model_unreachable', 'rate_limited'): return True
    return code == 'model_http_error' and type(http) is int and (http >= 500 or http == 429)


def model_probe_with_retry():
    """Run the connection check; retry a temporary failure before leaving activation pending."""
    argv = ['python3', REPO / 'misc/operations_model_probe.py', '--connection-check', '--deployed-runtime', '--json']
    probe = subprocess.run(argv, capture_output=True, text=True, timeout=240)
    for delay in PROBE_RETRY_DELAYS:
        if not probe.returncode or not transient_probe_failure(probe): break
        print(f'Model check failed temporarily; retrying in {delay} seconds.', flush=True)
        time.sleep(delay)
        probe = subprocess.run(argv, capture_output=True, text=True, timeout=240)
    return probe


def activate_operations(directory, root=Path('/'), interactive=False, inspection_only=False, *, choose_provider=False):
    policy_path = root / 'etc/tarasec/operations-agent.json'
    policy = json.loads(policy_path.read_text())
    mode = read_mode()
    if mode not in ('demo', 'production'):
        raise ValueError('Select demo or production mode before AI agent activation')
    backup(root / 'etc/tarasec/operations-activity.json', directory)
    backup(root / 'etc/tarasec/operations-activity.key', directory)
    activity = ensure_operations_activity(root, interactive=interactive)
    if not configure_operations_model(policy, policy_path, directory, root, choose_provider=choose_provider):
        print('AI agent installed; activation pending model configuration. Run sudo ./tarasec upgrade --configure-operations to resume setup.')
        return {'pending_configuration': True, 'activation': 'pending_model_configuration'}
    origin = operations_model_origin(policy)
    if origin:
        print(f'Model check destination: {origin}', flush=True)
    # Probe before policy/timer changes. The probe never dispatches returned actions.
    probe = model_probe_with_retry()
    if probe.returncode:
        # The probe emits a fixed diagnostic vocabulary. Never publish arbitrary
        # output from a subprocess, provider, model response or exception.
        try:
            diagnostic = json.loads(probe.stdout) if isinstance(probe.stdout, str) else {}
        except (ValueError, TypeError): diagnostic = {}
        allowed_codes = {'gateway_assessment_response','authentication_failed','rate_limited',
            'model_http_error','provider_quota_exhausted','provider_credential_rejected','model_unreachable','invalid_json','configuration_unavailable',
            'response_schema_error','configuration_or_response_error','probe_error'}
        code = diagnostic.get('code') if isinstance(diagnostic,dict) else None
        if not isinstance(code,str): code = None
        if code in allowed_codes:
            print('Model check: ' + code + ' at ' + str(diagnostic.get('stage') if diagnostic.get('stage') in ('configuration','model_request','response_validation') else 'unknown'))
            http = diagnostic.get('http_status')
            if type(http) is int and 100 <= http <= 599: print('Model HTTP status: ' + str(http))
            if code == 'provider_quota_exhausted': print('Model provider credits/quota exhausted. Restore billing for the credential used by Flowise; existing model settings are retained.')
            elif code == 'provider_credential_rejected': print('The model provider rejected the API credential used by this flow.')
            elif code == 'rate_limited': print('Model requests are rate limited; retry after the provider cooldown.')
            elif code == 'gateway_assessment_response': print('The Flowise chatflow returned a gateway assessment instead of an operations decision.')
            elif code == 'invalid_json': print('The deployed runtime could not parse the response as JSON; check the response format, including Markdown wrappers.')
            elif code == 'authentication_failed': print('The model endpoint rejected authentication or access.')
            elif code == 'model_unreachable': print('The model endpoint timed out or could not be reached.')
        if policy.get('model_connection') == 'local-flowise' and code in (None,'gateway_assessment_response','response_schema_error','invalid_json'):
            print('The existing local Flowise connection did not pass the operations response check. Its chatflow may be intended for gateway assessments. No returned action was executed.')
        print('AI agent activation pending: model connection/protocol check failed. Check the endpoint, credentials and model configuration; run sudo ./tarasec upgrade --configure-operations.')
        return {'pending_configuration': True, 'activation': 'pending_model_connection',
                **({'connection_check':code} if code in allowed_codes else {})}
    backup(policy_path, directory)
    if inspection_only:
        mode = 'inspect'
        schedule = policy.setdefault('model_schedule', {})
        if not schedule.get('periodic_review_seconds'):
            schedule['periodic_review_seconds'] = 900
    policy['mode'] = mode
    atomic(policy_path, json.dumps(policy, indent=2) + '\n')
    run(['systemctl', 'enable', '--now', 'tarasec-operations-agent.timer'])
    run(['systemctl', 'is-active', '--quiet', 'tarasec-operations-agent.timer'])
    print('AI operations agent activated in ' + mode + ' mode. Scheduled checks are enabled; action-specific readiness checks still apply.')
    return {'activation': 'active', 'mode': mode, 'activity_observer': activity}


# High-volume telemetry with its own retention/archive path. Rows are left out of
# the pre-migration dump so upgrades fit on small disks; schemas are still dumped.
BULK_TELEMETRY_TABLES = ('traffic', 'partnerRouterStatusLog', 'syslog')


def dump_can_skip_table_data(dump):
    """True only when this dump client documents --ignore-table-data (MariaDB);
    otherwise the full dump and full space estimate are kept."""
    try:
        result = subprocess.run([dump, '--help'], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and '--ignore-table-data' in result.stdout


class DatabaseStepError(ValueError):
    def __init__(self, stage, error):
        code = getattr(error, 'returncode', None)
        self.safe_reason = stage + ' failed' + (' (exit ' + str(code) + ')' if type(code) is int else '')
        super().__init__(self.safe_reason)


def database_run(stage, argv, **kwargs):
    try:
        return run(argv, **kwargs)
    except subprocess.CalledProcessError as error:
        # Keep the central status free of raw command output and database values.
        raise DatabaseStepError(stage, error) from None


def apply_feature(name, directory, allow_enrollment=False, configure_activity=False):
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    if name == 'database':
        client = shutil.which('mariadb') or shutil.which('mysql')
        if not client: raise ValueError('Install mariadb-client before database migration')
        versions = re.findall(r'^#version\s+(\d+)\b', (REPO / 'misc/install.sql').read_text(), re.M)
        if not versions: raise ValueError('No database migrations found')
        latest = max(map(int, versions))
        current_text = database_run('Schema version query', [client, '--batch', '--skip-column-names', 'taransvar', '-e',
                            'SELECT dbVersion FROM setup'], capture_output=True, text=True).stdout.strip()
        if not current_text.isdigit(): raise ValueError('Expected one database schema version')
        current = int(current_text)
        if current > latest: raise ValueError('Database schema is newer than this checkout')
        if current == latest:
            print('Database schema ' + str(current) + ' is already current; no migration or database dump needed.')
            return {'schema_version': current, 'migration': 'not_needed'}
        dump = shutil.which('mariadb-dump') or shutil.which('mysqldump')
        if not dump: raise ValueError('Install mariadb-client before database migration')
        # Bulk telemetry rows dominate the database and are not needed to roll a
        # migration back. Their tables (schema) stay in the dump; their rows are
        # recoverable from their archives/source logs, not from this backup.
        skip_rows = BULK_TELEMETRY_TABLES if dump_can_skip_table_data(dump) else ()
        excluded = ''.join(f" AND table_name<>'{table}'" for table in skip_rows)
        size = database_run('Database backup size query', [client, '--batch', '--skip-column-names', '-e',
                    "SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables WHERE table_schema='taransvar'" + excluded],
                   capture_output=True, text=True).stdout.strip()
        if not size.isdigit(): raise ValueError('Could not estimate database backup size')
        required = 2 * int(size) + 256 * 1024 * 1024
        if shutil.disk_usage(directory).free < required:
            raise ValueError('Insufficient space for a safe database backup: need approximately ' + str(required // (1024*1024)) + ' MiB including reserve. No dump or migration started. Free space or expand the disk, then rerun.')
        partial = directory / 'taransvar.sql.partial'
        created = False
        try:
            with partial.open('xb') as out:
                created = True
                if skip_rows:
                    print('Database backup keeps the table definitions but not the rows of ' + ', '.join(skip_rows) + '; restore those rows from their archives if ever needed.')
                database_run('Database backup', [dump, '--single-transaction', '--routines', '--events', '--triggers',
                     *[f'--ignore-table-data=taransvar.{table}' for table in skip_rows], 'taransvar'], stdout=out)
                out.flush(); os.fsync(out.fileno())
            partial.replace(directory / 'taransvar.sql')
        except BaseException:
            if created: partial.unlink(missing_ok=True)
            raise
        database_run('Schema migration', ['perl', REPO / 'misc/upgrade_db.pl', '--confirmed'])
    elif name == 'runtime':
        target = Path('/root/taransvar/perl')
        backup(target, directory)
        copy_tree(REPO / 'misc', target, ('dbfunc.php',))
        # The NetBird input guard (#555) only came with a firewall.sh run, so
        # machines set up before it kept accepting everything from the VPN.
        # This is the runtime step because managed upgrades rerun it whenever
        # misc/ changes (the gatekeeper step only reruns for html/). The guard's
        # one-minute timer opens 8091 once the hotspot listener is enabled.
        # Firewall repair comes first, so a later step that fails cannot hold it back.
        # --automatic: gateway repair always runs unless AUTO_FIREWALL_FIXES=no; the guard
        # also needs demo mode or AUTO_FIREWALL_FIXES=yes (it closes ports above 6000).
        if Path('/etc/tarasecfw.conf').exists():
            guard = subprocess.run(['bash', str(REPO / 'misc/install_vpn_input_guard.sh'), '--automatic'])
            if guard.returncode:
                # The installer's last step runs the guard, so this also reports a guard
                # that installed but failed; journalctl shows the guard's own error.
                print('The NetBird input guard was NOT installed or failed its first run. '
                      f"Retry: sudo bash {REPO / 'misc/install_vpn_input_guard.sh'} "
                      '(errors: journalctl -u tarasec-vpn-input-guard)')
            gateway_firewall = subprocess.run(
                ['bash', str(REPO / 'misc/install_gateway_firewall.sh'), '--automatic'])
            if gateway_firewall.returncode:
                print('Gateway firewall persistence was NOT repaired. Retry with the approved '
                      f"policy: sudo bash {REPO / 'misc/install_gateway_firewall.sh'}")
        run(['python3', REPO / 'misc/install_telemetry_workers.py'])
        # Runtime replacement must preserve operations reporting/receipt integration.
        from install_operations_reporter_bridge import patched_source
        reporter = target / 'crontasks.pl'
        atomic(reporter, patched_source(reporter.read_text()), 0o644)
        run(['bash', REPO / 'misc/install_upgrade_monitor.sh'])
        # A cleanup problem must be visible but must not stop the rest of the upgrade.
        cleanup = subprocess.run(['bash', str(REPO / 'misc/install_retention.sh'), '--automatic'])
        if cleanup.returncode:
            print('Automatic database cleanup is NOT on. Retry: sudo bash misc/install_retention.sh --automatic')
        # Archive jobs set up on this machine follow the repo's scripts and policy too.
        for job in ('traffic', 'statuslog'):
            archive = subprocess.run(['bash', str(REPO / f'misc/install_{job}_archive.sh'), '--automatic'])
            if archive.returncode:
                print(f'The {job} archive job was NOT updated. Retry: sudo bash misc/install_{job}_archive.sh --automatic')
        # Managed upgrades apply features without passing the mode step, so the
        # old migration timer is retired here as well.
        retire_migration_timer()
        # Hotspots added to a gateway must come back after a reboot (no-op elsewhere).
        if Path('/etc/tarasec/gateway-hotspot.json').exists():
            hotspot = subprocess.run(['python3', str(REPO / 'misc/gateway_hotspot.py'), 'refresh'])
            if hotspot.returncode:
                print('The gateway hotspot was NOT updated. Retry: sudo python3 '
                      f"{REPO / 'misc/gateway_hotspot.py'} refresh")
        try:
            refresh_wifi_watch(directory)
        except (OSError, subprocess.SubprocessError) as error:
            print(f'The hotspot session watcher was NOT updated: {error}. '
                  f"Retry: sudo bash {REPO / 'misc/install_wifi_session_watch.sh'}")
        # Nodes with the two-minute node firewall timer run a root-owned copy of
        # firewall.sh; refresh it so firewall fixes reach the timer (no-op elsewhere).
        if Path('/etc/systemd/system/tarasec-node-firewall.service').exists():
            node = subprocess.run(['bash', str(REPO / 'misc/install_node_firewall.sh'), '--refresh'])
            if node.returncode:
                print('The node firewall copy was NOT refreshed. Retry: sudo bash '
                      f"{REPO / 'misc/install_node_firewall.sh'} --refresh")
        # Both upgrade paths pass here; old backups are not left to fill the disk.
        prune_upgrade_backups_safely(in_progress=backup_folder_of(directory))
        report = subprocess.run(['bash', str(REPO / 'misc/install_server_ai_report.sh'), '--automatic'])
        if report.returncode:
            print('The server AI report service was NOT updated. Retry: sudo bash misc/install_server_ai_report.sh --automatic')
        # The manager SSH timer runs a separate installed copy; refresh it when present.
        if Path('/usr/local/share/tarasec/manager-ssh/misc/manager_ssh_worker.php').exists():
            run(['bash', REPO / 'misc/setup_manager_ssh.sh', '--refresh-only'])
        # Move the launcher off a user-writable checkout so automatic upgrades can run.
        # Only for a git checkout: managed upgrades run from a temporary release
        # export, which has no origin to clone and must never become the launcher.
        if (REPO / '.git').exists():
            run(['bash', REPO / 'misc/setup_upgrade_source.sh', REPO])
    elif name == 'taralink':
        target = Path('/usr/local/sbin/taralink')
        if not target.exists() or subprocess.run(['systemctl', 'cat', '--quiet', 'taralink.service']).returncode:
            raise ValueError('Taralink systemd installation required before this upgrade adapter can run')
        helper = shutil.which('mariadb_config') or shutil.which('mysql_config')
        if not helper: raise ValueError('Install MariaDB development headers first')
        flags = shlex.split(run([helper, '--cflags', '--libs'], capture_output=True, text=True).stdout)
        binary = directory / 'taralink.new'
        run(['gcc', '-g', REPO / 'taralink/taralink.c', '-o', binary, *flags, '-lcurl', '-lcjson'])
        backup(target, directory)
        active = subprocess.run(['systemctl', 'is-active', '--quiet', 'taralink.service']).returncode == 0
        run(['systemctl', 'stop', 'taralink.service'])
        try:
            run(['install', '-o', 'root', '-g', 'root', '-m', '0755', binary, target])
        finally:
            if active: run(['systemctl', 'start', 'taralink.service'])
        if active: run(['systemctl', 'is-active', '--quiet', 'taralink.service'])
    elif name == 'gatekeeper':
        target = Path('/var/www/html')
        if not (target / 'dbfunc.php').exists():
            raise ValueError('Gatekeeper is not installed; complete initial installation first')
        backup(target, directory)
        copy_tree(REPO / 'html', target, ('dbfunc.php',))
        run(['bash', REPO / 'misc/remove_apache_default_page.sh', target])
        run(['php', '-l', target / 'deploymentMode.php'])
        run(['bash', REPO / 'misc/install_pentest_config.sh'])
        import grp
        rollout = Path('/var/lib/tarasec-rollout')
        if rollout.is_symlink(): raise ValueError('Refusing symlinked rollout storage')
        rollout.mkdir(mode=0o770, parents=True, exist_ok=True)
        os.chown(rollout, 0, grp.getgrnam('www-data').gr_gid)
        os.chmod(rollout, 0o770)
        if not (rollout / 'policy.json').exists():
            atomic(rollout / 'policy.json', json.dumps(dict(paused=True, canaries=[], generation=1, soak_seconds=82800))+'\n', 0o660)
            os.chown(rollout / 'policy.json', 0, grp.getgrnam('www-data').gr_gid)
        # Hotspot gateways register and report to the central server on 8091.
        if operations_central_database() is True:
            run(['python3', REPO / 'misc/install_hotspot_listener.py'])
        # Every machine with Gatekeeper can be linked from the phone app.
        run(['bash', REPO / 'misc/install_app_link.sh'])
        if local_hotspot_enabled() is True:
            # Keep DHCP-observed hotspot devices in the same unit inventory
            # that records registered VPN peers.
            run(['bash', REPO / 'misc/setup_node_app_services.sh'])
    elif name == 'operations':
        backup(Path('/usr/local/lib/tarasec-operations'), directory)
        backup(Path('/etc/tarasec/operations-agent.json'), directory)
        run(['bash', REPO / 'misc/install_operations_agent.sh'])
        return activate_operations(directory, interactive=configure_activity)
    elif name == 'google':
        backup(Path('/etc/tarasec'), directory)
        backup(Path('/etc/tarasec-server-manager.conf'), directory)
        if existing_google_setup():
            return refresh_google(directory)
        elif allow_enrollment:
            run(['bash', REPO / 'misc/install_agent_approvals.sh', '--enroll-google'])
        else:
            raise ValueError('New Google enrollment requires explicit confirmation')
        print('Verify Google/TOTP and console recovery before enabling temporary SSH closure; see docs/google-ssh.md.')
    elif name == 'ssh-window':
        if not Path('/etc/tarasec/agent-enrollment.json').exists():
            raise ValueError('Complete Google enrollment first')
        if os.environ.get('SSH_CONNECTION') or os.environ.get('SSH_TTY'):
            raise ValueError('Enable SSH closure from the independent console, not an SSH session')
        feature_guidance('ssh-window')
        confirm_verified('Authenticator ready and recovery console open?', lambda: feature_guidance('ssh-window'))
        policy = Path('/etc/tarasec-server-manager.conf')
        backup(policy, directory)
        set_setting(policy, 'SSH_GOOGLE_REOPEN_ENABLED', 'yes')
        run(['python3', '/usr/local/lib/tarasec/ssh_google_window.py', 'reconcile'])
        run(['systemctl', 'start', 'tarasec-agent-approvals.service'])
        print('Google gate applied. Test a NEW connection closed, approved, then expired; existing sessions can survive closure.')
    elif name == 'ssh-key':
        install_key(directory)
    elif name == 'ssh-auth':
        return require_ssh_key_password(directory)
    elif name == 'honeypot':
        cfg_path = Path('/etc/tarasecfw.conf')
        cfg = settings(cfg_path)
        if existing_honeypot_setup(cfg):
            print('Existing administrator SSH and honeypot detected; refreshing without port migration.')
            run(['bash', REPO / 'misc/setup_ssh_honeypot.sh', '--refresh-only'])
            return {'administrator_ssh': 'unchanged', 'honeypot': 'refreshed'}
        feature_guidance('honeypot')
        confirm_verified('Confirm independent console recovery and ability to test a NEW login', lambda: feature_guidance('honeypot'))
        cfg_path = Path('/etc/tarasecfw.conf')
        cfg = settings(cfg_path)
        if not cfg or cfg.get('SSH_PORT', '22').strip() == '22':
            while True:
                port = input('New administrator SSH port [48222; no = postpone, ? = help]: ').strip() or '48222'
                if port.lower() in ('no', 'skip'): raise FeaturePostponed('SSH port migration postponed')
                if port.lower() in ('?', 'help'):
                    feature_guidance('honeypot'); continue
                if port.isdigit() and 1 <= int(port) <= 65535 and int(port) != 22: break
                print('Enter a port from 1 to 65535 other than 22, or no to postpone. Try again.')
            backup(cfg_path, directory)
            set_setting(cfg_path, 'SSH_PORT', port)
            set_setting(cfg_path, 'SSH_HONEYPOT', 'on')
            set_setting(cfg_path, 'SSH_FAILSAFE', 'on')
        if cfg.get('SSH_FAILSAFE', 'on').strip().lower() not in ('on', 'yes', '1', 'true'):
            raise ValueError('Enable SSH_FAILSAFE before migrating SSH')
        backup(cfg_path, directory)
        run(['bash', REPO / 'misc/setup_ssh_honeypot.sh'])
        # A first honeypot deployment may also find SSH already moved.
        armed = subprocess.run(['systemctl', 'is-active', '--quiet', 'tarasec-ssh-rollback.timer'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        if not armed:
            return {'administrator_ssh': 'unchanged', 'honeypot': 'updated'}
        raise PendingVerification('SSH staged with rollback armed. Verify a NEW login and complete the printed recovery checks; upgrade does not cancel rollback')


BACKUP_KEEP_NEWEST = 10
BACKUP_KEEP_DAYS = 7
ROLLBACK_GRACE_SECONDS = 3600
OPERATIONS_CONFIG = Path('/etc/tarasec/operations-agent.json')


def backup_disk_level(path):
    """'red', 'yellow' or 'green' by the same rule as the disk dot: used/total,
    yellow from the agent's maintenance threshold (default 85%), red from its
    critical threshold (default 90%)."""
    config = {}
    try:
        config = json.loads(OPERATIONS_CONFIG.read_text()).get('resource_protection') or {}
    except (OSError, ValueError, AttributeError):
        pass
    yellow = float(config.get('disk_used_percent', 85))
    red = float(config.get('disk_critical_percent', 90))
    usage = shutil.disk_usage(path)
    percent = 100.0 * usage.used / usage.total if usage.total else 100.0
    return 'red' if percent >= red else 'yellow' if percent >= yellow else 'green'


def prune_upgrade_backups(directory=None, state=None, now=None, level=None, in_progress=None):
    """Delete old upgrade backup folders, more strictly as the disk fills.
    green:  keep every folder the upgrade state names (the backups a rollback
            would use), the BACKUP_KEEP_NEWEST newest and anything younger
            than BACKUP_KEEP_DAYS;
    yellow: keep only the newest folder;
    red:    keep none.
    Always kept: a folder holding a restore script written in the last hour,
    which an armed rollback may still run.
    `in_progress` is the folder the running upgrade is still writing; it stays
    until the upgrade has finished, when this runs again without it. Upgrades
    hold the upgrade lock, so no other upgrade writes a backup meanwhile."""
    directory = Path(directory or STATE.parent / 'backups')
    if not directory.is_dir() or directory.is_symlink():
        return {'removed': 0, 'freed_bytes': 0, 'level': level}
    level = level or backup_disk_level(directory)
    now = time.time() if now is None else now
    text = json.dumps(load_state() if state is None else state)
    referenced = {Path(m).name for m in re.findall(r'/backups/([^"/\\]+)', text)}
    folders = sorted((p for p in directory.iterdir() if p.is_dir() and not p.is_symlink()),
                     key=lambda p: p.lstat().st_mtime, reverse=True)
    removed = freed = 0
    for index, folder in enumerate(folders):
        if in_progress is not None and folder.name == Path(in_progress).name:
            continue
        # An armed rollback (SSH policy: ten minutes) runs a restore script from
        # its backup folder. Whatever the disk, that folder must outlive it.
        if any(now - f.lstat().st_mtime < ROLLBACK_GRACE_SECONDS
               for f in folder.rglob('restore-*.sh') if f.is_file() and not f.is_symlink()):
            continue
        if level == 'green' and (index < BACKUP_KEEP_NEWEST or folder.name in referenced
                                 or now - folder.lstat().st_mtime < BACKUP_KEEP_DAYS * 86400):
            continue
        if level == 'yellow' and index == 0:
            continue
        size = sum(f.lstat().st_size for f in folder.rglob('*') if f.is_file() and not f.is_symlink())
        shutil.rmtree(folder)
        removed += 1
        freed += size
    if removed:
        print('Removed %d upgrade backup folder(s), %.0f MiB (disk %s).' % (removed, freed / 1048576, level))
    return {'removed': removed, 'freed_bytes': freed, 'level': level}


def backup_folder_of(path):
    """The top-level backup folder that `path` lies in, or None."""
    root = (STATE.parent / 'backups').absolute()
    path = Path(path).absolute()
    while path.parent != path:
        if path.parent == root:
            return path
        path = path.parent
    return None


def prune_upgrade_backups_safely(in_progress=None):
    # A cleanup problem must be visible but must not stop or fail the upgrade.
    try:
        return prune_upgrade_backups(in_progress=in_progress)
    except (OSError, ValueError) as error:
        print('Old upgrade backups were NOT pruned: ' + str(error))


def retire_migration_timer():
    # Older installations have an independent scheduler that runs upgrade_db.pl
    # from the checkout it was installed from. Upgrade applies migrations itself,
    # so that timer only bypasses production confirmation, and in any mode it
    # fails every five minutes once its checkout is behind the database.
    if Path('/etc/systemd/system/tarasec-db-migrate.timer').exists():
        run(['systemctl', 'disable', '--now', 'tarasec-db-migrate.timer'])
        subprocess.run(['systemctl', 'reset-failed', 'tarasec-db-migrate.service'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def source_revision():
    revision = run(['git', '-C', REPO, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    if not re.fullmatch('[a-f0-9]{40}', revision): raise ValueError('Invalid source revision')
    return revision


def automatic_upgrade(args, state, mode):
    if os.geteuid() != 0: raise ValueError('Automatic upgrade requires root')
    if args.mode or args.roles or args.review_declined:
        raise ValueError('Automatic upgrades cannot change mode, roles or feature choices')
    if mode != 'demo':
        raise ValueError('Production upgrades require user confirmation for every upgrade')
    if not state.get('roles'):
        raise ValueError('Complete interactive setup before automatic upgrades')
    os.umask(0o077)
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with (STATE.parent / 'upgrade.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = load_state()
        state['google_existing'] = existing_google_setup()
        names = [name for name, _, roles in FEATURES if set(state['roles']) & roles]
        # Re-read authoritative policy after acquiring the deployment lock.
        if read_mode() != 'demo': raise ValueError('Node is no longer in demo mode')
        release = release_info(REPO)
        state['mode'] = 'demo'
        if isinstance(release.get('managed_tasks'),dict):
            state['managed_upgrade']={'status':'pending','pending':[],
                'withheld_tasks':[{'component':'daily-enrollment','state':'requires_manual_installation'}]}
            save(state)
            print('Staged release requires one-time daily enrollment: sudo tarasec upgrade --enable-daily. No legacy automatic deployment was run.')
            return 0
        selected = automatic_features(state, names, 'demo', release)
        if 'operations' in selected and not operations_installed():
            selected.remove('operations')
            print('AI agent not installed: run sudo tarasec upgrade to approve installation.')
        if not selected: raise ValueError('No upgrades eligible for automatic demo testing')
        revision = source_revision()
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
        directory = STATE.parent / 'backups' / stamp
        directory.mkdir(parents=True, mode=0o700)
        for name in selected:
            if read_mode() != 'demo': raise ValueError('Mode changed; automatic upgrades stopped')
            record = state['features'].setdefault(name, {})
            if record.get('installed_revision') == revision and record.get('installed_version') == release['version']:
                continue
            record.update(status='running', installed_version=0, backup=str(directory), time=stamp,
                          approval='demo_policy', risk=upgrade_risk(name, release, state))
            save(state)
            try:
                result = apply_feature(name, directory / name)
                record_feature_result(record, name, result, release['version'], revision)
            except (OSError, ValueError, subprocess.CalledProcessError) as error:
                record.update(status='failed', error=type(error).__name__)
                state['history'].append({'time': stamp, 'feature': name, 'status': 'failed', 'automatic': True})
                save(state)
                raise
            state['history'].append({'time': stamp, 'feature': name, 'status': record['status'], 'automatic': True})
            save(state)
        print('Eligible component updates finished; the next heartbeat verifies notice clearance.')
        if any(r.get('status') == 'partial' for r in state['features'].values()):
            print('Configuration warnings remain; see sudo tarasec upgrade --status.')
        return 0


def resume_operations(state, *, choose_provider=False):
    """Configure the existing deployment; never advance versions to fetched source."""
    if read_mode() not in ('demo', 'production'):
        raise ValueError('Select the host deployment mode before configuring operations')
    if not operations_installed():
        raise ValueError('Operations agent is not installed; complete its staged installation first')
    if state.get('features', {}).get('operations', {}).get('choice') == 'never':
        raise ValueError('Operations was declined permanently; review that choice before activation')
    if read_mode() == 'production' and choice('Activate the existing operations agent in production mode') != 'yes':
        return 0
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with (STATE.parent / 'upgrade.lock').open('w') as upgrade_lock, OPERATIONS_LOCK.open('a') as worker_lock:
        try:
            fcntl.flock(upgrade_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(worker_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('An upgrade or operations assessment is running; retry after it finishes') from None
        state = load_state()
        record = state.setdefault('features', {}).setdefault('operations', {})
        inspection_only = not record or (
            record.get('local_inspection_only') is True and not record.get('installed_revision')
        )
        if not inspection_only and record.get('status') not in ('partial', 'completed'):
            raise ValueError('No completed operations installation receipt; finish the staged installation before activation')
        revision = record.get('installed_revision', '')
        version = record.get('installed_version', 0)
        if type(version) is not int or version < 0:
            raise ValueError('Invalid operations version receipt; inspect upgrade state before configuring')
        if record.get('choice') == 'never':
            raise ValueError('Operations was declined permanently; review that choice before activation')
        # Partial receipts store version zero. Recover the attempted release from
        # that exact recorded revision, never from the currently fetched checkout.
        if (not version and record.get('status') == 'partial'
                and record.get('details', {}).get('activation') in ('pending_model_configuration', 'pending_model_connection')
                and re.fullmatch('[a-f0-9]{40}', str(revision))):
            try:
                manifest = json.loads(run(['git', '-C', REPO, 'show', revision + ':release.json'],
                                          capture_output=True, text=True).stdout)
                candidate = manifest.get('version')
                if type(candidate) is int and candidate > 0: version = candidate
            except (OSError, ValueError, subprocess.SubprocessError): pass
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
        directory = STATE.parent / 'backups' / ('operations-setup-' + stamp)
        directory.mkdir(parents=True, mode=0o700)
        backup(Path('/etc/tarasec/operations-agent.json'), directory)
        if inspection_only:
            result = activate_operations(directory, interactive=True, inspection_only=True, choose_provider=choose_provider)
            record['local_inspection_only'] = True
        else:
            result = activate_operations(directory, interactive=True, choose_provider=choose_provider)
        record_feature_result(record, 'operations', result, version, revision)
        state.setdefault('history', []).append({'time':stamp,'feature':'operations',
            'status':record['status'],'configuration_only':True})
        save(state)
        if record['status'] != 'completed':
            print('Operations activation is still pending; run sudo ./tarasec upgrade --configure-operations to resume.')
            return 1
        print('Operations activation completed. Other components and SSH policy were not changed.')
        if not version: print('Deployed operations version is unknown; the next staged upgrade must verify it.')
        print('Run the standard upgrade again to refresh staged verification and scheduler status.')
        return 0


def print_upgrade_details(state):
    explanations = {
        'pending_model_configuration':'Model configuration or approval is pending.',
        'pending_model_connection':'The configured model failed its connection/protocol check.',
    }
    for name, record in state.get('features', {}).items():
        if name not in {entry[0] for entry in FEATURES}: continue
        version = record.get('installed_version')
        if type(version) is int: print('  Recorded ' + name + ' deployed release: ' + str(version))
        if name == 'operations' and record.get('status') == 'partial':
            activation = record.get('details', {}).get('activation')
            print('  Operations: ' + explanations.get(activation, 'Installation is partial; activation is not verified.'))
            check = record.get('details', {}).get('connection_check')
            if check == 'provider_quota_exhausted': print('  Model provider credits/quota exhausted; restore billing for the configured credential.')
            elif check == 'provider_credential_rejected': print('  Model provider rejected the configured API credential.')
            elif check == 'rate_limited': print('  Model request rate limited; retry after the provider cooldown.')
            print('  Resume only this setup: sudo ./tarasec upgrade --configure-operations')
    managed = state.get('managed_upgrade', {})
    if isinstance(managed, dict):
        scheduler = managed.get('scheduler', {})
        if isinstance(scheduler, dict) and scheduler.get('status'):
            print('  Daily scheduler status: ' + str(scheduler['status']))
    if read_mode() == 'unconfigured':
        print('Host mode is not configured; finish explicit mode setup before enabling automatic maintenance.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('upgrade',))
    parser.add_argument('--enable-daily', action='store_true', help='Configure daily maintenance without running an immediate upgrade')
    parser.add_argument('--standalone', action='store_true',
                        help='Upgrade local core components unattended without a central activity credential')
    parser.add_argument('--interactive', action='store_true', help='Explicit legacy setup workflow for an unenrolled installation')
    parser.add_argument('--assign-roles', action='store_true', help='Explicitly reassign the roles of an enrolled unit')
    parser.add_argument('--automatic', action='store_true', help='Run staged maintenance with scheduled activity checks')
    parser.add_argument('--no-pull', action='store_true', help='Use the current checkout without fetching updates')
    parser.add_argument('--mode', choices=('demo', 'production'))
    parser.add_argument('--roles', help='Comma-separated local roles: database,gateway,node')
    parser.add_argument('--review-declined', action='store_true')
    parser.add_argument('--configure-ssh-window', action='store_true',
                        help='Enable Google-controlled SSH access only, from the console')
    parser.add_argument('--configure-ssh-auth', action='store_true',
                        help='Require both SSH key and account password only; rollback armed until a new login is confirmed')
    parser.add_argument('--configure-operations', action='store_true', help='Resume model/activity setup and activation of the existing operations agent only')
    parser.add_argument('--configure-activity', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--status', action='store_true', help='Read status without changing anything')
    parser.add_argument('--plan', action='store_true', help='Show applicable features without changing anything')
    parser.add_argument('--choose-model-provider', action='store_true', help='Offer custom providers during first-time operations setup')
    args = parser.parse_args(argv)
    if args.choose_model_provider and not args.configure_operations:
        parser.error('--choose-model-provider requires --configure-operations')
    if args.standalone and any((args.enable_daily, args.assign_roles, args.mode,
                                args.configure_activity, args.configure_operations,
                                args.configure_ssh_window, args.configure_ssh_auth, args.interactive)):
        parser.error('--standalone is a local owner-run upgrade')
    if args.configure_ssh_auth:
        # Managed units withhold ssh-auth (requires_local_testing) and refuse --interactive,
        # so this is the owner's only way to apply it there.
        if any((args.enable_daily, args.interactive, args.assign_roles, args.automatic,
                args.mode, args.roles, args.review_declined, args.configure_operations,
                args.configure_activity, args.configure_ssh_window, args.status, args.plan)):
            parser.error('--configure-ssh-auth must be used on its own')
        if os.geteuid() != 0 or not sys.stdin.isatty():
            parser.error('Run --configure-ssh-auth with sudo in an interactive terminal')
        STATE.parent.mkdir(parents=True, exist_ok=True)
        with (STATE.parent / 'upgrade.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
            try:
                answer = apply_feature('ssh-auth', STATE.parent / 'backups' / stamp)
            except FeaturePostponed as error:
                print(error)
                return 1
        print('SSH now requires both key and account password.' if (answer or {}).get('changed')
              else 'SSH already requires both key and account password; no change needed.')
        return 0
    if args.configure_ssh_window:
        if any((args.enable_daily, args.interactive, args.assign_roles, args.automatic,
                args.mode, args.roles, args.review_declined, args.configure_operations,
                args.configure_activity, args.status, args.plan)):
            parser.error('--configure-ssh-window must be used on its own')
        if os.geteuid() != 0 or not sys.stdin.isatty():
            parser.error('Run --configure-ssh-window with sudo from the independent console')
        STATE.parent.mkdir(parents=True, exist_ok=True)
        with (STATE.parent / 'upgrade.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if not ssh_window_current():
                stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
                try:
                    apply_feature('ssh-window', STATE.parent / 'backups' / stamp)
                except FeaturePostponed as error:
                    print(error)
                    return 1
        return 0
    state = load_state()
    roles = args.roles.split(',') if args.roles else (state.get('roles') or detect_roles())
    if not roles or any(r not in ROLES for r in roles): parser.error('Invalid roles')
    state['google_existing'] = existing_google_setup()
    old_mode = read_mode()
    print('TaraSec upgrade — host: ' + os.uname().nodename)
    print('Mode: ' + old_mode + '; profile: TaraSec core with existing optional functions')
    applicable = [f for f in FEATURES if set(roles) & f[2]]
    if args.standalone:
        # Core steps, plus an operations agent that is already installed: a standalone
        # run refreshes what is there (never a first install), so no part of the node
        # is left running older code than the checkout it was upgraded from.
        standalone_steps = ('database', 'runtime', 'taralink', 'gatekeeper') + (
            ('operations',) if operations_installed() else ())
        applicable = [feature for feature in applicable if feature[0] in standalone_steps]
    for name, title, _ in applicable:
        prior = state['features'].get(name, {})
        print(f"  {name}: {title} [{prior.get('status', 'not recorded')}; risk: {upgrade_risk(name, release_info(REPO), state)}]")
        details = prior.get('details', {})
        if details.get('approval_worker') == 'needs_configuration':
            print('    Optional approval worker needs configuration: ' + ', '.join(details.get('missing_policy', [])))
    print_upgrade_details(state)
    if args.status or args.plan: return 0
    if args.configure_operations:
        if args.automatic or args.configure_activity or args.enable_daily or args.assign_roles or args.mode or args.roles or args.review_declined:
            parser.error('--configure-operations cannot change roles, mode, or other components')
        if os.geteuid() != 0 or not sys.stdin.isatty():
            parser.error('Run --configure-operations with sudo in an interactive terminal')
        return resume_operations(state, choose_provider=args.choose_model_provider)
    from managed_upgrade import POLICY as managed_policy
    if args.enable_daily:
        if os.geteuid() != 0: parser.error('Run daily enrollment with sudo')
        from managed_upgrade import enroll
        admin_user = os.environ.get('SUDO_USER') or getpass.getuser()
        # Existing assignment is retained; this is standing authorization for future standard releases.
        if state.get('roles') and roles != state['roles'] and not args.assign_roles:
            parser.error('Roles are fixed; use --assign-roles for an intentional reassignment')
        enroll(REPO, roles, admin_user, reassign=args.assign_roles)
        return 0
    staged_default = isinstance(release_info(REPO).get('managed_tasks'), dict)
    if args.automatic:
        managed_command = ['python3', '/usr/local/lib/tarasec-upgrade/managed_upgrade.py', 'daily']
    else:
        managed_command = ['python3', str(REPO / 'misc/managed_upgrade.py'), 'manual']
    if not (args.standalone or args.configure_activity or args.interactive) and staged_default and not managed_policy.exists():
        if os.geteuid() != 0: parser.error('Run automatic maintenance with sudo')
        if args.mode or args.review_declined:
            parser.error('Use --interactive for initial mode/access setup before daily enrollment')
        from managed_upgrade import enroll
        admin_user = os.environ.get('SUDO_USER') or getpass.getuser()
        print('Automatic maintenance scope: ' + ', '.join(roles))
        enroll(REPO, roles, admin_user)
        return subprocess.run(managed_command).returncode
    if args.standalone and managed_policy.exists() and roles != state.get('roles'):
        parser.error('Roles are fixed; use --enable-daily --assign-roles for an intentional reassignment')
    if managed_policy.exists() and not (args.configure_activity or args.standalone):
        if args.interactive:
            parser.error('This unit uses staged maintenance; configure prerequisites through their explicit setup commands')
        if os.geteuid() != 0: parser.error('Run automatic maintenance with sudo')
        if args.roles and roles != state.get('roles'):
            parser.error('Roles are fixed; use --enable-daily --assign-roles for an intentional reassignment')
        if args.mode or args.review_declined:
            parser.error('Daily policy is assigned separately; use --enable-daily to update it')
        return subprocess.run(managed_command).returncode
    if args.configure_activity:
        if args.automatic: parser.error('--configure-activity requires interactive owner configuration')
        if os.geteuid() != 0 or not sys.stdin.isatty(): parser.error('Run with sudo in an interactive terminal')
        STATE.parent.mkdir(parents=True, exist_ok=True)
        with (STATE.parent / 'upgrade.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Preserve the previous configuration before any enrollment change.
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
            directory = STATE.parent / 'backups' / stamp
            backup(Path('/etc/tarasec/operations-activity.json'), directory)
            backup(Path('/etc/tarasec/operations-activity.key'), directory)
            run(['bash', REPO / 'misc/install_operations_agent.sh'])
            readiness = ensure_operations_activity(interactive=True)
            print('Activity observer: ' + readiness)
            return 0 if readiness == 'active' else 1
    if args.automatic and not args.standalone: return automatic_upgrade(args, state, old_mode)
    if os.geteuid() != 0: parser.error('Run with sudo on the intended server')
    if not args.standalone and not sys.stdin.isatty():
        parser.error('An interactive terminal is required for owner confirmation')
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with (STATE.parent / 'upgrade.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = load_state()
        roles = args.roles.split(',') if args.roles else state.get('roles', roles)
        mode = read_mode()
        if not args.standalone:
            mode = args.mode or ('demo' if mode == 'unconfigured' else mode)
        print('Source: ' + str(REPO))
        if args.standalone:
            print('Applying core updates unattended. Required backups run automatically.')
        else:
            print('Demo automatically applies none/low/medium risk upgrades; production confirms each upgrade. High/unknown risk always requires confirmation.')
        print_local_inventory()
        # Backups and audit state are private even when the caller has a permissive umask.
        os.umask(0o077)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
        directory = STATE.parent / 'backups' / stamp
        directory.mkdir(parents=True, mode=0o700)
        if not args.standalone and mode != old_mode:
            print('Mode change: ' + old_mode + ' → ' + mode)
            if mode == 'production':
                print('Production updates the installed web tree to enforce demo API/page restrictions; local DB credentials are preserved. Live demo services/sessions must be released first. History is preserved.')
            if (old_mode != 'unconfigured' or args.mode) and choice('Apply this mode change') != 'yes': return 0
            if mode == 'production':
                production_preflight(roles)
                if Path('/var/www/html').exists():
                    apply_feature('gatekeeper', directory / 'mode-web')
            backup(MODE, directory)
            MODE.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            atomic(MODE, mode + '\n', 0o644)
            state['mode'] = mode
            state['history'].append({'time': stamp, 'mode': mode, 'previous_mode': old_mode})
        if not args.standalone and mode == 'demo':
            print('Running in demo mode. To switch to production, run: sudo tarasec upgrade --interactive --mode production')
        if not args.standalone:
            retire_migration_timer()
        state['roles'] = roles
        state['mode'] = mode
        save(state)
        launcher = COMMAND
        if not args.standalone and launcher.exists() and launcher.resolve() != REPO / 'tarasec':
            raise ValueError('An unrelated /usr/local/sbin/tarasec exists; refusing to replace it')
        if not args.standalone and not launcher.exists():
            launcher.parent.mkdir(parents=True, exist_ok=True)
            launcher.symlink_to(REPO / 'tarasec')
        failed = False
        for name, title, feature_roles in applicable:
            if not set(roles) & feature_roles: continue
            prior = state['features'].get(name, {})
            # An old "never" on a required step (recorded before it became required) is ignored.
            if prior.get('choice') == 'never' and name not in NEVER_DECLINABLE and not args.review_declined: continue
            if name == 'ssh-window' and ssh_window_current():
                print('\nSSH window already enabled and current; installed code, polling timers and IPv4/IPv6 firewall hooks checked. No changes made.')
                continue
            if name == 'ssh-auth':
                try:
                    methods = ssh_auth_policy().get('authenticationmethods', 'unknown')
                except (OSError, subprocess.CalledProcessError):
                    methods = 'unknown'
                if methods == 'publickey,password':
                    print('\nSSH already requires both public key and account password; no change needed.')
                    continue
                print('\nWARNING: SSH AuthenticationMethods is ' + methods +
                      ('; a public key and account password are not both required.' if methods == 'any'
                       else '; inspect the effective policy before changing it.'))
            print('\n' + title)
            feature_guidance(name)
            print('Affected configuration is backed up under ' + str(directory))
            release = release_info(REPO)
            state['google_existing'] = existing_google_setup()
            if name == 'google' and state['google_existing']:
                print('Google login already configured: refresh existing integration only.')
            risk = upgrade_risk(name, release, state)
            # A low-risk dependent still waits for its schema/runtime prerequisites.
            applicable_names = [n for n, _, _ in applicable]
            auto = mode == 'demo' and name in automatic_features(state, applicable_names, mode, release)
            if name == 'operations':
                installed = operations_installed()
                print('AI operations agent: ' + ('installed; update and activate.' if installed else 'not installed; installation requires your confirmation.'))
                if not installed:
                    auto = False
            print('Risk: ' + risk + '; release: ' + str(release['version']))
            if args.standalone:
                answer = 'yes'
            elif auto:
                print('Applying automatically under demo testing policy.')
                answer = 'yes'
            else:
                answer = choice('Apply ' + name, allow_never=name not in NEVER_DECLINABLE)
            record = dict(prior, choice=answer, time=stamp, risk=risk,
                          approval='local_standalone' if args.standalone else ('demo_policy' if auto else 'user_confirmation'))
            if answer != 'yes':
                record['status'] = 'declined' if answer == 'never' else 'postponed'
            else:
                record.update(status='running', backup=str(directory))
                state['features'][name] = record
                save(state)
                try:
                    if name in AUTOMATIC_FEATURES:
                        record['installed_version'] = 0
                        save(state)
                    if name == 'google' and not auto:
                        result = apply_feature(name, directory / name, allow_enrollment=True)
                    elif name == 'operations':
                        result = apply_feature(name, directory / name, configure_activity=True)
                    else:
                        result = apply_feature(name, directory / name)
                    record_feature_result(record, name, result, release_info(REPO)['version'], source_revision())
                except FeaturePostponed as error:
                    record.update(status='postponed', choice='no')
                    print(str(error) + '; continuing the remaining upgrade steps.')
                except (OSError, ValueError, subprocess.CalledProcessError) as error:
                    record['status'] = 'pending_verification' if isinstance(error, PendingVerification) else 'failed'
                    # Do not store command arguments or enrollment output in the audit.
                    record['error'] = type(error).__name__
                    print('Upgrade stopped: ' + (str(error) if isinstance(error, ValueError) else type(error).__name__))
                    failed = True
            state['features'][name] = record
            state['history'].append({'time': stamp, 'feature': name, 'status': record['status']})
            save(state)
            if failed: break
        if args.standalone and not failed:
            refresh_managed_controller()
        if not failed:
            # Finished: this run's own backup now follows the disk rules too.
            prune_upgrade_backups_safely()
        print('Upgrade ' + ('stopped; fix the reported prerequisite and rerun.' if failed else 'finished.'))
        if any(r.get('status') == 'partial' for r in state['features'].values()):
            print('Configuration warnings remain; optional components were left unchanged.')
        print('Status: sudo tarasec upgrade --status')
        return 1 if failed else 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, EOFError, KeyboardInterrupt, subprocess.CalledProcessError) as error:
        print('Upgrade stopped: ' + (str(error) if isinstance(error, ValueError) else type(error).__name__), file=sys.stderr)
        raise SystemExit(1)

