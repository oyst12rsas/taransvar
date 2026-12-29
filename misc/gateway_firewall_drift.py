#!/usr/bin/env python3
"""Repair gateway firewall drift that has one known right answer. No AI involved.

operations_deployment.py reports these findings by looking at the live rules, while
install_gateway_firewall.sh only compared file dates, so the drift was never repaired:

- firewall_ssh_rule_ignores_allowed_sources: SSH_ALLOWED_SOURCES is set, but a
  broad ACCEPT for the SSH port lets everyone in. The rule is replaced in place by
  the rules firewall.sh writes: one ACCEPT per allowed source, then a REJECT.
- firewall_ipv6_input_policy_accept: `firewall.sh --ipv6-only` applies the
  configured IPv6 policy in one transaction.

Only these rules change. Chains are never flushed, so hotspot, VPN and timed SSH
rules stay. It runs in every upgrade and, through the issue catalog, as soon as the
operations agent sees the fault, unless the conf says AUTO_FIREWALL_FIXES=no.
"""
import argparse
import fcntl
import ipaddress
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from operations_deployment import read_firewall_config  # noqa: E402

IPTABLES = '/usr/sbin/iptables'
IP6TABLES = '/usr/sbin/ip6tables'
RULES_V4 = Path('/etc/iptables/rules.v4')
RULES_V6 = Path('/etc/iptables/rules.v6')
ISSUES = {'deployment:firewall_ssh_rule_ignores_allowed_sources': 'ssh',
          'deployment:firewall_ipv6_input_policy_accept': 'ipv6'}
KEPT = 4       # left alone: the repair would shut out a recent login
SWITCHED_OFF = 5
WINDOW_LOCK = Path('/run/tarasec/ssh-google-window.lock')


def run(argv, stdin=None, missing_ok=False):
    done = subprocess.run([str(part) for part in argv], input=stdin, capture_output=True, text=True, timeout=60)
    if done.returncode and not (missing_ok and done.returncode == 1 and not done.stderr.strip()):
        raise RuntimeError(Path(str(argv[0])).name + ' failed: ' + (done.stderr.strip()[:300] or 'no message'))
    return done.stdout


def enabled(value):
    return str(value).lower() in ('1', 'yes', 'true', 'on')


def broad_rule(port):
    return '-A INPUT -p tcp -m tcp --dport ' + port + ' -j ACCEPT'


def allowed_sources(config):
    """IPv4 sources firewall.sh would accept, recovery sources first."""
    listed = config.get('SSH_ALLOWED_SOURCES', '')
    if enabled(config.get('SSH_RECOVERY_PROTECT', 'on')):
        listed = config.get('SSH_RECOVERY_SOURCES', '') + ',' + listed
    sources = []
    for item in listed.split(','):
        if item.strip():
            network = str(ipaddress.IPv4Network(item.strip(), strict=False))
            if network not in sources:
                sources.append(network)
    return sources


def ssh_replacement(config):
    """The rules that take the broad rule's place, or None when it is configured."""
    if not config.get('SSH_ALLOWED_SOURCES', '').strip() or config.get('ALLOW_SSH', '1') != '1':
        return None
    port = config.get('SSH_PORT') or '22'
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError('SSH_PORT is not a valid port')
    # A bad source raises here, before any rule changes.
    return ([['-p', 'tcp', '-s', source, '--dport', port, '-j', 'ACCEPT'] for source in allowed_sources(config)]
            + [['-p', 'tcp', '--dport', port, '-j', 'REJECT', '--reject-with', 'tcp-reset']])


def repair_live_ssh(config, replacement, run=run):
    """Insert the replacement above the broad rule, then delete the broad rule."""
    broad = broad_rule(config.get('SSH_PORT') or '22')
    changed = False
    for _ in range(20):
        rules = [line for line in run([IPTABLES, '-S', 'INPUT']).splitlines() if line.startswith('-A INPUT')]
        if broad not in rules:
            return changed
        position = rules.index(broad) + 1
        if not changed:
            # Sources go in before the REJECT: an allowed administrator is never shut out.
            for offset, rule in enumerate(replacement):
                run([IPTABLES, '-I', 'INPUT', position + offset, *rule])
        run([IPTABLES, '-D', *broad.split()[1:]])
        changed = True
    raise RuntimeError('The broad SSH rule keeps coming back; another program adds it')


def saved_with_replacement(text, port, replacement):
    """The saved rules with only the broad SSH rule replaced.

    The live rules are not saved whole: they can hold a temporary SSH opening or
    hotspot rules that must not come back at boot.
    """
    lines, done = [], False
    for line in text.splitlines():
        if line.strip() != broad_rule(port):
            lines.append(line)
            continue
        if not done:
            lines += ['-A INPUT ' + ' '.join(rule) for rule in replacement]
            done = True
    return '\n'.join(lines) + '\n'


def write_rules(path, text):
    info = path.stat() if path.exists() else None
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name)
    with os.fdopen(handle, 'w') as out:
        out.write(text)
    os.chmod(name, info.st_mode & 0o777 if info else 0o640)
    os.replace(name, path)


def login_sources(run=run):
    """Addresses that logged in over SSH in the last 14 days."""
    text = run(['/usr/bin/journalctl', '-t', 'sshd', '-t', 'sshd-session', '--since', '-14days', '--no-pager', '-o', 'cat',
                '--grep', '^Accepted ', '-q'], missing_ok=True)
    found = set()
    for match in re.finditer(r'^Accepted \S+ for \S+ from (\S+) port ', text, re.M):
        address = ipaddress.ip_address(match.group(1).partition('%')[0])
        if not address.is_loopback:
            found.add(address)
    return found


def shut_out(sources, allowed):
    """How many recent login addresses the repaired rules would refuse."""
    networks = [ipaddress.ip_network(item.strip(), strict=False) for item in allowed if item.strip()]
    return sum(not any(address in network for network in networks) for address in sources)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--check', action='store_true', help='report only; exit 3 when there is drift')
    parser.add_argument('--protect-logins', action='store_true',
                        help='leave a rule alone when it would refuse an address that logged in recently')
    parser.add_argument('--issue', choices=sorted(ISSUES),
                        help='repair one operations issue; obeys AUTO_FIREWALL_FIXES')
    parser.add_argument('config', nargs='?', default='/etc/tarasecfw.conf')
    args = parser.parse_args(argv)
    config = read_firewall_config(Path(args.config))
    if config.get('IS_GATEWAY') != '1':
        return 0
    port = config.get('SSH_PORT') or '22'
    replacement = ssh_replacement(config)
    ssh = replacement is not None and broad_rule(port) in run([IPTABLES, '-S', 'INPUT']).splitlines()
    ipv6 = '-P INPUT ACCEPT' in run([IP6TABLES, '-S', 'INPUT']).splitlines()
    if args.check:
        for found, text in ((ssh, 'SSH is open to every source although SSH_ALLOWED_SOURCES is set.'),
                            (ipv6, 'The IPv6 INPUT policy is ACCEPT.')):
            if found:
                print(text)
        return 3 if ssh or ipv6 else 0
    if args.issue:
        if config.get('AUTO_FIREWALL_FIXES', '').lower() in ('no', '0', 'off', 'false'):
            print('Not repaired: AUTO_FIREWALL_FIXES is off in ' + args.config + '.')
            return SWITCHED_OFF
        ssh, ipv6 = ssh and ISSUES[args.issue] == 'ssh', ipv6 and ISSUES[args.issue] == 'ipv6'
    kept = False
    if args.protect_logins and (ssh or ipv6):
        recent = login_sources()
        lost = shut_out([a for a in recent if a.version == 4], allowed_sources(config)) if ssh else 0
        if lost:
            print(f'SSH rule kept: {lost} address(es) that logged in during the last 14 days are not in '
                  'SSH_ALLOWED_SOURCES. Add them to the list.')
            ssh, kept = False, True
        lost = shut_out([a for a in recent if a.version == 6],
                        config.get('SSH_ALLOWED_IPV6_SOURCES', '').split(',')) if ipv6 else 0
        if lost:
            print(f'IPv6 policy kept: {lost} IPv6 address(es) that logged in during the last 14 days are not in '
                  'SSH_ALLOWED_IPV6_SOURCES.')
            ipv6, kept = False, True
    if ssh:
        WINDOW_LOCK.parent.mkdir(parents=True, exist_ok=True)
        with WINDOW_LOCK.open('a') as lock:  # The timed SSH window edits the same chain.
            fcntl.flock(lock, fcntl.LOCK_EX)
            repair_live_ssh(config, replacement)
        if RULES_V4.exists():
            text = saved_with_replacement(RULES_V4.read_text(), port, replacement)
            run([IPTABLES + '-restore', '--test'], stdin=text)
            write_rules(RULES_V4, text)
        print('SSH now accepts only the sources in SSH_ALLOWED_SOURCES.')
    if ipv6:
        run(['/bin/bash', Path(__file__).resolve().parent / 'firewall.sh', '--ipv6-only', args.config])
        write_rules(RULES_V6, run([IP6TABLES + '-save']))
        print('The configured IPv6 INPUT policy is applied and saved.')
    return KEPT if kept else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print('Firewall drift was NOT repaired: ' + str(error), file=sys.stderr)
        sys.exit(1)
