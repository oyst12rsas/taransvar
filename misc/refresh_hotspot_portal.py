#!/usr/bin/env python3
"""Bring an installed TaraSec captive portal up to date during a normal upgrade.

Only adds what the current portal pages need. A machine without the TaraSec
portal is left alone, and a hotspot that is switched off stays off.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[1]
THEME = 'usr/lib/opennds/theme_tarasec.sh'
UCI = 'etc/config/opennds'
CONF = 'etc/opennds/opennds.conf'
DNS = 'etc/NetworkManager/dnsmasq-shared.d/tarasec-walledgarden.conf'
VHOST = 'etc/apache2/conf-available/tarasec-captive-login.conf'
ACCESS = 'usr/local/sbin/tarasec-access-refresh'
GUARD = 'tarasec-gateway-hotspot.service'
# Reachable before login: TaraSec's sign-in page and what Google's pages load.
HOSTS = ('tarasec.org', 'accounts.google.com', 'oauth2.googleapis.com', 'www.googleapis.com',
         'ssl.gstatic.com', 'www.gstatic.com', 'fonts.gstatic.com', 'accounts.googleusercontent.com')


def run(*args, check=True, timeout=90):
    return subprocess.run(args, check=check, text=True, stdout=subprocess.PIPE, timeout=timeout)


def merged(hosts):
    """Keep the existing names; a listed parent domain already covers its hosts."""
    extra = [h for h in HOSTS if not any(h == old or h.endswith('.' + old) for old in hosts)]
    return list(hosts) + extra


def lists(text, pattern, line, port_pattern, port_line):
    match = re.search(pattern, text, re.M)
    if match:
        text = text[:match.start(1)] + ' '.join(merged(match.group(1).split())) + text[match.end(1):]
    else:
        text = text.rstrip('\n') + '\n' + line.format(' '.join(HOSTS)) + '\n'
    if not re.search(port_pattern, text, re.M):
        text = text.rstrip('\n') + '\n' + port_line + '\n'
    return text


def uci(text):
    return lists(text, r"^[ \t]*list[ \t]+walledgarden_fqdn_list[ \t]+'([^'\n]*)'", "    list walledgarden_fqdn_list '{}'",
                 r'^[ \t]*list[ \t]+walledgarden_port_list\b', "    list walledgarden_port_list '443'")


def conf(text):
    return lists(text, r'^[ \t]*walledgarden_fqdn_list[ \t]+([^\n]*)', 'walledgarden_fqdn_list {}',
                 r'^[ \t]*walledgarden_port_list\b', 'walledgarden_port_list 443')


def dns(text):
    match = re.search(r'^nftset=/([^#\n]+)/4#ip#nds_filter#walledgarden[ \t]*$', text, re.M)
    if match:
        return text[:match.start(1)] + '/'.join(merged(match.group(1).split('/'))) + text[match.end(1):]
    line = 'nftset=/' + '/'.join(HOSTS) + '/4#ip#nds_filter#walledgarden\n'
    return (text.rstrip('\n') + '\n' if text.strip() else '') + line


def vhost(text):
    # Gateways with an isolated guest network list the pages guests may open.
    return text if 'portal_google' in text else text.replace('(portal_login|', '(portal_login|portal_google|', 1)


def access(text):
    # Change only the two openNDS calls: the rest depends on the machine's database.
    for call, quiet in (('ndsctl json >"$NDS_TMP"', '2>/dev/null'), ('ndsctl auth "$ip"', '>/dev/null 2>&1')):
        text = text.replace(f'if {call} {quiet}; then',
                            f'if (for _ in 1 2 3 4; do {call} && exit 0; sleep 0.5; done; exit 1) {quiet}; then')
    return text


def plan(root, repo=REPO):
    """Return {path: new bytes} for files that differ, or None without a TaraSec portal."""
    try:
        if 'theme_tarasec.sh' not in (root / UCI).read_text() or not (root / THEME).is_file(): return None
    except FileNotFoundError:
        return None
    changes = {}
    for name, update in ((UCI, uci), (CONF, conf), (DNS, dns), (VHOST, vhost), (ACCESS, access)):
        path = root / name
        if path.is_symlink(): raise ValueError('Refusing symlink: ' + str(path))
        if not path.exists() and name != DNS: continue
        old = path.read_text() if path.exists() else ''
        new = update(old)
        if new != old: changes[name] = new.encode()
    theme = (repo / 'hotspot/opennds/theme_tarasec.sh').read_bytes()
    if (root / THEME).read_bytes() != theme: changes[THEME] = theme
    return changes


def write(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.tarasec-')
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data); os.fchmod(out.fileno(), mode)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp): os.unlink(temp)


def active(unit):
    return run('systemctl', 'is-active', '--quiet', unit, check=False).returncode == 0


def running(interface):
    """The active hotspot connection, or '' when the hotspot is off."""
    name = run('nmcli', '-g', 'GENERAL.CONNECTION', 'device', 'show', interface, check=False).stdout.strip()
    return '' if name == '--' else name


def restart(interface, connection, guarded):
    # The hotspot's DNS server reads its settings only at start. Stop openNDS
    # first and start it last: the gateway guard stops the hotspot when a portal
    # it has seen working goes away.
    if guarded: run('systemctl', 'stop', GUARD)
    run('systemctl', 'stop', 'opennds')
    if guarded:
        run('systemctl', 'start', GUARD)
    else:
        run('nmcli', 'connection', 'down', connection, check=False)
        run('nmcli', 'connection', 'up', connection)
    deadline = time.monotonic() + 75
    while time.monotonic() < deadline:
        # Just after a stop openNDS can refuse with "already running, retry later".
        if not active('opennds'): run('systemctl', 'start', 'opennds', check=False)
        if interface in run('ndsctl', 'status', check=False, timeout=10).stdout and (not guarded or active(GUARD)): return
        time.sleep(2)
    raise RuntimeError('The captive portal did not come back')


def main(root=Path('/'), repo=REPO):
    changes = plan(root, repo)
    if changes is None: return 'no TaraSec captive portal here'
    if not changes: return 'captive portal is current'
    match = re.search(r"^[ \t]*option[ \t]+gatewayinterface[ \t]+'([A-Za-z0-9_.:-]+)'", (root / UCI).read_text(), re.M)
    if not match: raise ValueError('The captive portal has no interface')
    interface = match.group(1)
    connection = running(interface)
    guarded = active(GUARD)
    network = any(name in changes for name in (UCI, CONF, DNS))
    old = {name: ((root / name).read_bytes(), (root / name).stat().st_mode & 0o777) if (root / name).exists() else None
           for name in changes}
    try:
        for name in (UCI, CONF, DNS, VHOST):
            if name in changes: write(root / name, changes[name], old[name][1] if old[name] else 0o644)
        if VHOST in changes:
            run('apache2ctl', 'configtest')
            run('systemctl', 'reload', 'apache2')
        if network and connection: restart(interface, connection, guarded)
        if ACCESS in changes: write(root / ACCESS, changes[ACCESS], old[ACCESS][1])
        # The page that shows the new choices goes in last, once they work.
        if THEME in changes: write(root / THEME, changes[THEME], 0o755)
    except BaseException:
        for name, saved in old.items():
            if saved: write(root / name, *saved)
            else: (root / name).unlink(missing_ok=True)
        if VHOST in changes: run('systemctl', 'reload', 'apache2', check=False)
        if network and connection:
            try: restart(interface, connection, guarded)
            except (RuntimeError, subprocess.SubprocessError) as error:
                print('Hotspot did not recover after undoing the update: ' + str(error), file=sys.stderr)
        raise
    return 'captive portal updated: ' + ', '.join(sorted(changes))


if __name__ == '__main__':
    if os.geteuid(): sys.exit('Run as root')
    print(main())
