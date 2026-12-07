#!/usr/bin/env python3
"""Turn off a DHCP server which was installed but never set up.

Older installers put isc-dhcp-server on every machine. It is turned off only if
the machine is verified not to be a router or hotspot, the service is not
running and nobody configured it. The package and its settings are kept.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess

SERVICES = {'isc-dhcp-server.service': ('dhcpd.conf', 'INTERFACESv4'),
            'isc-dhcp-server6.service': ('dhcpd6.conf', 'INTERFACESv6')}
# Any of these in a DHCP settings file means that someone set it up.
CONFIGURED = re.compile(r'\b(?:subnet6?|shared-network|host|pool6?|include)\b')


def run(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30)


def active_lines(path):
    if path.is_symlink():
        raise ValueError(f'{path} is a link')
    if not path.exists():
        return ''
    return '\n'.join(line.split('#', 1)[0] for line in path.read_text(errors='replace').splitlines())


def router_reason(root, runner):
    """Why this machine must be left alone, or None. Unknown counts as a reason."""
    config = active_lines(root / 'etc/tarasecfw.conf')
    values = re.findall(r'^\s*(?:export\s+)?IS_GATEWAY\s*=\s*["\']?(\w*)', config, re.M)
    if any(value.lower() not in ('', '0', 'no', 'false', 'off') for value in values):
        return 'this machine is set up as a gateway'
    result = runner(['mariadb', '--batch', '--skip-column-names', 'taransvar', '-e',
                     "SELECT CAST(hotspot AS UNSIGNED), IFNULL(internalNic,'') FROM setup"])
    rows = result.stdout.rstrip('\n').split('\n') if result.returncode == 0 else []
    fields = rows[0].split('\t') if len(rows) == 1 else []
    if len(fields) != 2:
        return 'the TaraSec network settings could not be read'
    if fields[0] not in ('0', 'NULL'):
        return 'this machine is set up as a hotspot'
    if fields[1].strip():
        return 'this machine has an internal network card set'
    return None


def unused_services(root, runner):
    found = []
    defaults = active_lines(root / 'etc/default/isc-dhcp-server')
    for unit, (conf, variable) in SERVICES.items():
        if runner(['systemctl', 'is-enabled', unit]).stdout.strip() != 'enabled':
            continue
        # A running or starting server is never touched.
        if runner(['systemctl', 'is-active', unit]).stdout.strip() not in ('inactive', 'failed'):
            continue
        if re.search(r'^\s*(?:' + variable + r'|INTERFACES)\s*=\s*["\']?[^\s"\']', defaults, re.M):
            continue
        # Another settings file may be in use.
        if re.search(r'^\s*(?:DHCPDv[46]_CONF|OPTIONS)\s*=\s*["\']?[^\s"\']', defaults, re.M):
            continue
        if (root / 'etc/ltsp' / conf).exists() or CONFIGURED.search(active_lines(root / 'etc/dhcp' / conf)):
            continue
        found.append(unit)
    return found


def main(root=Path('/'), runner=run):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='show what would happen; change nothing')
    args = parser.parse_args()
    if not args.check and os.geteuid() != 0:
        raise SystemExit('Run as root')
    units = unused_services(root, runner)
    if not units:
        print('DHCP: nothing to turn off.')
        return 0
    reason = router_reason(root, runner)
    if reason:
        print('DHCP left unchanged: ' + reason + '.')
        return 0
    if args.check:
        print('DHCP would be turned off: ' + ', '.join(units))
        return 0
    for command in (['systemctl', 'disable', *units], ['systemctl', 'reset-failed', *units]):
        result = runner(command)
        if result.returncode:
            print('DHCP could not be turned off: ' + result.stderr.strip()[:200])
            return 1
    print('Unused DHCP server turned off; its package and settings are kept: ' + ', '.join(units))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
