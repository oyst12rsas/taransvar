#!/usr/bin/env python3
"""Install the central server's hotspot registration listener (TCP 8091).

Hotspot gateways register and send their status heartbeat to the central
server on 8091 over NetBird. Run on the central server only; the Gatekeeper
upgrade calls it when setup.isGlobalDbServer is 1.

The listener binds every interface (see the template) so Apache never depends
on NetBird having assigned its address at boot. Apache cannot move an
address-specific bind to a wildcard bind on a graceful reload, so a changed
Listen set restarts Apache; an unchanged one reloads it.
"""
import argparse, ipaddress, os, re, shutil, subprocess, sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TEMPLATE = REPO / 'misc/hotspot-gateway-registration.apache.conf.example'
CONF_NAME = 'tarasec-hotspot-registration'
NETBIRD = ipaddress.ip_network('100.68.0.0/16')


def listens(text):
    return sorted(re.findall(r'^\s*Listen\s+(\S+)', text or '', re.M | re.I))


def plan(current, wanted):
    """Return 'none', 'reload' or 'restart' for replacing current with wanted."""
    if current == wanted: return 'none'
    return 'reload' if current is not None and listens(current) == listens(wanted) else 'restart'


def netbird_address(ip_output):
    """The local NetBird IPv4 address from `ip -4 -o addr show`, or None."""
    for line in ip_output.splitlines():
        match = re.search(r'^\d+:\s+(wt\d+)\s+inet\s+([\d.]+)/', line)
        if match and ipaddress.ip_address(match.group(2)) in NETBIRD:
            return match.group(2)
    return None


def identity_config(address):
    return ("<?php\n// Central server's NetBird IP for the hotspot registration listener.\n"
            "// Written by misc/install_hotspot_listener.py.\n"
            f"return ['server_ip' => '{address}'];\n")


def run(argv):
    subprocess.run([str(a) for a in argv], check=True)


def write(path, text, mode=0o644):
    tmp = path.with_name(path.name + '.tarasec-new')
    tmp.write_text(text)
    os.chmod(tmp, mode)
    tmp.replace(path)


def ensure_identity(etc):
    """Create the PHP identity file when missing; never overwrite an existing one."""
    path = etc / 'tarasec/hotspot-gateway-registration.php'
    if path.exists(): return 'kept'
    output = subprocess.run(['ip', '-4', '-o', 'addr', 'show'], capture_output=True, text=True).stdout
    address = netbird_address(output)
    if not address:
        print('Hotspot registration pending: connect NetBird, then rerun the upgrade so '
              f'{path} gets the central NetBird IP.')
        return 'pending'
    path.parent.mkdir(parents=True, exist_ok=True)
    write(path, identity_config(address))
    return 'created'


def install(etc=Path('/etc')):
    available = etc / f'apache2/conf-available/{CONF_NAME}.conf'
    enabled = etc / f'apache2/conf-enabled/{CONF_NAME}.conf'
    wanted = TEMPLATE.read_text()
    current = available.read_text() if available.exists() else None
    action = plan(current, wanted)
    identity = ensure_identity(etc)
    if action == 'none' and enabled.exists():
        print('Hotspot registration listener already current.')
        return identity
    backup = available.with_name(available.name + '.tarasec-old')
    if current is not None: shutil.copy2(available, backup)
    write(available, wanted)
    try:
        if not enabled.exists(): run(['a2enconf', '-q', CONF_NAME])
        run(['apache2ctl', '-t'])
    except subprocess.CalledProcessError:
        if current is not None: backup.replace(available)
        else: available.unlink(missing_ok=True)
        raise
    if action == 'none': action = 'reload'
    run(['systemctl', action, 'apache2'])
    run(['systemctl', 'is-active', '--quiet', 'apache2'])
    backup.unlink(missing_ok=True)
    print(f'Hotspot registration listener installed (Apache {action}ed).')
    return identity


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.parse_args(argv)
    if os.geteuid() != 0: sys.exit('Run as root.')
    install()


if __name__ == '__main__':
    main()
