#!/usr/bin/env python3
"""Apply the IPv4 Demo 4 policy to an existing, isolated gateway segment."""

import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

TABLE = 4044
PRIORITY = 10444
NFT_TABLE = 'tarasec_demo4'
STATE = Path('/run/tarasec-demo4-routing.json')


def run(*args, payload=None, check=True):
    return subprocess.run(args, input=payload, text=True, capture_output=True, check=check)


def prefixes(values):
    if not isinstance(values, list):
        raise ValueError('Prefix lists must be JSON arrays.')
    return list(ipaddress.collapse_addresses(ipaddress.IPv4Network(value) for value in values))


def assessed_prefixes(partners, bulk):
    """Subtract bulk exceptions before routing so prefix length cannot change precedence."""
    selected = partners
    for exception in bulk:
        remaining = []
        for network in selected:
            if not exception.overlaps(network):
                remaining.append(network)
            elif not network.subnet_of(exception):
                remaining.extend(network.address_exclude(exception))
        selected = remaining
    return selected


def load(path):
    cfg = json.loads(path.read_text())
    interfaces = [cfg[key] for key in ('dirty_interface', 'standard_interface', 'assessed_interface')]
    if len(set(interfaces)) != 3 or any(not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', name) for name in interfaces):
        raise ValueError('Configure three distinct Linux interface names.')
    for name in interfaces:
        run('ip', 'link', 'show', 'dev', name)
    dirty = ipaddress.IPv4Network(cfg['dirty_subnet'])
    if not cfg['protected_subnets']:
        raise ValueError('List the clean and management subnets in protected_subnets.')
    protected = prefixes(cfg['protected_subnets'] + [str(dirty)])
    bulk = prefixes(cfg['bulk_destinations'])
    partners = prefixes(cfg['partner_destinations'])
    if not partners:
        raise ValueError('Configure at least one enrolled partner destination.')
    if any(net.prefixlen == 0 or any(net.overlaps(local) for local in protected) for net in bulk + partners):
        raise ValueError('Partner and bulk destinations cannot include the default route or overlap a protected subnet.')
    standard = str(ipaddress.IPv4Address(cfg['standard_gateway']))
    next_hop = cfg.get('assessed_gateway')
    assessed = str(ipaddress.IPv4Address(next_hop)) if next_hop else None
    if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
        raise ValueError('Enable IPv4 forwarding through the existing gateway setup first.')
    return {
        'interfaces': interfaces,
        'dirty': str(dirty),
        'protected': [str(net) for net in protected],
        'partners': [str(net) for net in assessed_prefixes(partners, bulk)],
        'standard': standard,
        'assessed': assessed,
    }


def nft_rules(cfg):
    dirty, standard, assessed = cfg['interfaces']
    protected = ', '.join(cfg['protected'])
    partners = ', '.join(cfg['partners'])
    lines = [
        f'add table inet {NFT_TABLE}',
        f'add chain inet {NFT_TABLE} guard {{ type filter hook forward priority -10; policy accept; }}',
        f'add rule inet {NFT_TABLE} guard iifname "{dirty}" meta nfproto ipv6 counter drop',
        f'add rule inet {NFT_TABLE} guard iifname "{dirty}" ip saddr != {cfg["dirty"]} counter drop',
        f'add rule inet {NFT_TABLE} guard iifname "{dirty}" ip daddr {{ {protected} }} counter drop',
        f'add rule inet {NFT_TABLE} guard oifname "{dirty}" ct state != established,related counter drop',
    ]
    if partners:
        lines.append(f'add rule inet {NFT_TABLE} guard iifname "{dirty}" ip daddr {{ {partners} }} oifname "{assessed}" counter accept')
        lines.append(f'add rule inet {NFT_TABLE} guard iifname "{dirty}" ip daddr {{ {partners} }} counter drop')
    lines.extend([
        f'add rule inet {NFT_TABLE} guard iifname "{dirty}" oifname "{standard}" counter accept',
        f'add rule inet {NFT_TABLE} guard iifname "{dirty}" counter drop',
        f'add chain inet {NFT_TABLE} snat {{ type nat hook postrouting priority srcnat; policy accept; }}',
        f'add rule inet {NFT_TABLE} snat iifname "{dirty}" oifname {{ "{standard}", "{assessed}" }} ip saddr {cfg["dirty"]} masquerade',
    ])
    return '\n'.join(lines) + '\n'


def routing_rule(cfg):
    return ('priority', str(PRIORITY), 'iif', cfg['interfaces'][0], 'lookup', str(TABLE))


def inspect():
    rules = json.loads(run('ip', '-j', '-4', 'rule', 'show').stdout)
    routes = json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all').stdout)
    tables = json.loads(run('nft', '-j', 'list', 'tables').stdout)['nftables']
    occupied = any(rule.get('priority') == PRIORITY or str(rule.get('table')) == str(TABLE) for rule in rules)
    occupied |= any(str(route.get('table')) == str(TABLE) for route in routes)
    occupied |= any(row.get('table', {}).get('name') == NFT_TABLE for row in tables)
    if occupied:
        raise ValueError(f'Routing table {TABLE}, rule priority {PRIORITY}, or nft table {NFT_TABLE} is already in use.')


def remove(cfg):
    rule = run('ip', '-4', 'rule', 'show', 'priority', str(PRIORITY)).stdout
    if rule:
        run('ip', '-4', 'rule', 'del', *routing_rule(cfg))
    # These resources were checked for collisions before the state file was written.
    routes = json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all').stdout)
    if any(str(route.get('table')) == str(TABLE) for route in routes):
        run('ip', '-4', 'route', 'flush', 'table', str(TABLE))
    if run('nft', 'list', 'table', 'inet', NFT_TABLE, check=False).returncode == 0:
        run('nft', 'delete', 'table', 'inet', NFT_TABLE)
    STATE.unlink()


def apply(cfg):
    dirty, standard, assessed = cfg['interfaces']
    rules = nft_rules(cfg)
    inspect()
    run('nft', '-c', '-f', '-', payload=rules)
    STATE.write_text(json.dumps(cfg))
    try:
        run('nft', '-f', '-', payload=rules)
        route = ('ip', '-4', 'route', 'add', 'table', str(TABLE))
        run(*route, 'unreachable', 'default', 'metric', '32760')
        for subnet in cfg['protected']:
            run(*route, 'unreachable', subnet)
        run(*route, 'default', 'via', cfg['standard'], 'dev', standard, 'onlink', 'metric', '100')
        next_hop = ('via', cfg['assessed'], 'dev', assessed, 'onlink') if cfg['assessed'] else ('dev', assessed)
        for subnet in cfg['partners']:
            run(*route, 'unreachable', subnet, 'metric', '32760')
            run(*route, subnet, *next_hop, 'metric', '100')
        run('ip', '-4', 'rule', 'add', *routing_rule(cfg))
    except (OSError, subprocess.CalledProcessError):
        remove(cfg)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check', 'apply', 'remove', 'status'))
    parser.add_argument('--config', type=Path, default=Path('/etc/tarasec/demo4-routing.json'))
    options = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('run as root')
    with open('/run/tarasec-demo4-routing.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        active = STATE.exists()
        if options.action == 'status':
            print('Demo 4 state present' if active else 'Demo 4 inactive')
            if active:
                print(run('ip', '-4', 'rule', 'show', 'priority', str(PRIORITY)).stdout, end='')
                print(run('ip', '-4', 'route', 'show', 'table', str(TABLE)).stdout, end='')
                print(run('nft', 'list', 'table', 'inet', NFT_TABLE).stdout, end='')
        elif options.action == 'remove':
            if active:
                remove(json.loads(STATE.read_text()))
        else:
            if active:
                raise ValueError('Demo 4 state already exists. Use status or remove before reapplying.')
            cfg = load(options.config)
            if options.action == 'check':
                inspect()
                run('nft', '-c', '-f', '-', payload=nft_rules(cfg))
                print('Demo 4 configuration and nftables rules passed preflight.')
            else:
                apply(cfg)
                print('Demo 4 routing applied.')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(f'{error.cmd[0]}: {error.stderr.strip()}', file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
