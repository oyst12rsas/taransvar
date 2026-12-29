"""Generate the real IPv6 policy with mocked firewall/WireGuard commands.

These tests never change host firewall rules. The packet checks interpret the
generated allow/drop list; live Netfilter enforcement remains a deployment check.
"""
import ipaddress
import io
import json
import os
from contextlib import redirect_stdout
from unittest.mock import patch
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class IPv6FirewallTests(unittest.TestCase):
    def generate(self, **settings):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            command = folder / 'mock'
            command.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
name=Path(sys.argv[0]).name
if name=='wg':
    print(os.environ.get('WG_PORTS','wt0\\t56300\\nwg0\\t51820'))
elif name=='ip6tables':
    print(os.environ['INPUT_RULES'])
elif name=='ip6tables-restore':
    rules=sys.stdin.read()
    with open(os.environ['CAPTURE'],'a') as out:
        out.write(json.dumps({'args':sys.argv[1:],'rules':rules})+'\\n')
    if '--test' in sys.argv and os.environ.get('FAIL_TEST')=='1': sys.exit(1)
''')
            command.chmod(0o755)
            for name in ['wg', 'ip6tables', 'ip6tables-restore']:
                (folder / name).symlink_to(command)
            env = os.environ | dict(PATH=str(folder)+':'+os.environ['PATH'],
                CAPTURE=str(folder/'capture'), CONTROL_INTERFACE='wt0', SSH_PORT='5822',
                ALLOW_WEB='1', ALLOW_PING='0', TCP_PORTS='514', UDP_PORTS='5551,5552',
                SSH_ALLOWED_SOURCES='100.68.10.7', SSH_ALLOWED_IPV6_SOURCES='',
                IPV6_TRANSPORT_UDP_PORTS='',
                INPUT_RULES='-P INPUT ACCEPT\n-A INPUT -p tcp --dport 5822 -j TARASEC_SSH_SOURCE\n-A INPUT -i wt0 -j ACCEPT')
            env.update(settings)
            script = '''set -e
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
source "$1"
tarasec_ipv6_prepare
trap 'rm -f "${TARASEC_IPV6_RULE_FILE:-}"' EXIT
tarasec_ipv6_apply
'''
            result = subprocess.run(['bash','-c',script,'test',str(ROOT/'misc/firewall_ipv6.sh')],
                env=env, capture_output=True, text=True)
            captured = [json.loads(line) for line in (folder/'capture').read_text().splitlines()] if (folder/'capture').exists() else []
            return result, captured

    def accepts(self, rules, *, interface='wt0', proto='tcp', port=0,
                source='fdd1::2', state='NEW', icmp_type=128, sport=0):
        for line in rules.splitlines():
            fields = shlex.split(line)
            if fields[:2] != ['-A','TARASEC_IPV6_INPUT']:
                continue
            def option(name):
                return fields[fields.index(name)+1] if name in fields else None
            if option('-i') and option('-i') != interface: continue
            if option('-p') and option('-p') != proto: continue
            if option('--dport') and int(option('--dport')) != port: continue
            if option('--sport') and int(option('--sport')) != sport: continue
            if option('-s') and ipaddress.ip_address(source) not in ipaddress.ip_network(option('-s'), strict=False): continue
            if option('--ctstate') and state not in option('--ctstate').split(','): continue
            if option('--icmpv6-type') and int(option('--icmpv6-type')) != icmp_type: continue
            if option('-j') == 'ACCEPT': return True
            if option('-j') == 'DROP': return False
        return False

    def policy(self, **settings):
        result, captured = self.generate(**settings)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([c['args'] for c in captured], [['--test','--noflush'],['--noflush']])
        self.assertEqual(captured[0]['rules'],captured[1]['rules'])
        return captured[1]['rules']

    def test_configured_services_and_unconfigured_ports(self):
        rules = self.policy()
        for port in [80,443,514]: self.assertTrue(self.accepts(rules,port=port))
        for port in [22,3306,9090,5822]: self.assertFalse(self.accepts(rules,port=port))
        for port in [5551,5552]: self.assertTrue(self.accepts(rules,proto='udp',port=port))
        self.assertFalse(self.accepts(rules,proto='udp',port=9999))
        self.assertFalse(self.accepts(rules,interface='enp1s0',port=80))

    def test_transport_is_explicit_and_not_all_udp(self):
        rules = self.policy(IPV6_TRANSPORT_UDP_PORTS='45000')
        for port in [51820,56300,45000]:
            self.assertTrue(self.accepts(rules,interface='enp1s0',proto='udp',port=port))
        self.assertFalse(self.accepts(rules,interface='enp1s0',proto='udp',port=45001))

    def test_loopback_and_existing_sessions(self):
        rules = self.policy()
        self.assertTrue(self.accepts(rules,interface='lo',port=3306))
        for state in ['ESTABLISHED','RELATED']:
            self.assertTrue(self.accepts(rules,port=5822,state=state))

    def test_ipv6_control_traffic_without_echo_request(self):
        rules = self.policy()
        for icmp_type in [1,2,3,4,129,133,134,135,136]:
            self.assertTrue(self.accepts(rules,proto='ipv6-icmp',icmp_type=icmp_type))
        self.assertFalse(self.accepts(rules,proto='ipv6-icmp',icmp_type=128))
        self.assertTrue(self.accepts(self.policy(ALLOW_PING='1'),proto='ipv6-icmp',icmp_type=128))
        self.assertTrue(self.accepts(rules,source='fe80::1',proto='udp',sport=547,port=546))
        self.assertFalse(self.accepts(rules,source='fdd1::1',proto='udp',sport=547,port=546))

    def test_ipv4_ssh_permission_does_not_open_ipv6(self):
        rules = self.policy(TCP_PORTS='514,5822')
        self.assertFalse(self.accepts(rules,port=5822))
        rules = self.policy(SSH_ALLOWED_IPV6_SOURCES='fdd1::7/128')
        self.assertTrue(self.accepts(rules,source='fdd1::7',port=5822))
        self.assertFalse(self.accepts(rules,source='fdd1::8',port=5822))
        self.assertFalse(self.accepts(self.policy(ALLOW_SSH='0',SSH_ALLOWED_IPV6_SOURCES='fdd1::7'),source='fdd1::7',port=5822))

    def test_only_blanket_rule_and_owned_hook_are_removed(self):
        snapshot='-P INPUT ACCEPT\n-A INPUT -p tcp --dport 5822 -j TARASEC_SSH_SOURCE\n-A INPUT -i wt0 -j ACCEPT\n-A INPUT -i wt0 -j ACCEPT\n-A INPUT -j TARASEC_IPV6_INPUT'
        rules=self.policy(INPUT_RULES=snapshot)
        self.assertEqual(rules.count('-D INPUT -i wt0 -j ACCEPT'),2)
        self.assertEqual(rules.count('-D INPUT -j TARASEC_IPV6_INPUT'),1)
        self.assertEqual(rules.count('-A INPUT -j TARASEC_IPV6_INPUT'),1)
        self.assertNotIn('-D INPUT -p tcp',rules)
        self.assertNotIn('FORWARD',rules)
        self.assertNotIn('*nat',rules)
        self.assertIn(':INPUT DROP [0:0]',rules)

    def test_invalid_config_and_failed_validation_never_apply(self):
        for values in [dict(TCP_PORTS='99999'),dict(UDP_PORTS='bad'),
                dict(SSH_ALLOWED_IPV6_SOURCES='100.68.10.7'),dict(CONTROL_INTERFACE='wt0 injected')]:
            result,captured=self.generate(**values)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(captured,[])
        result,captured=self.generate(FAIL_TEST='1')
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(len(captured),1)
        self.assertIn('--test',captured[0]['args'])

    def test_gateway_integration_preflights_before_ipv4_changes(self):
        script=(ROOT/'misc/firewall.sh').read_text()
        self.assertLess(script.index('tarasec_ipv6_prepare'),script.index('iptables -F'))
        self.assertLess(script.index('tarasec_ipv6_apply'),script.index('netfilter-persistent save'))
        self.assertLess(script.index('SSH_GOOGLE_REOPEN_ENABLED'),script.index('iptables -F'))
        self.assertLess(script.index('flock -x 9'),script.index('iptables -F'))
        self.assertLess(script.index('ssh_google_window.reconcile()'),script.index('netfilter-persistent save'))
        self.assertLess(script.index('Node firewall: scoped control-route guard installed'),script.index('source "$(dirname -- "${BASH_SOURCE[0]}")/firewall_ipv6.sh"'))
        self.assertLess(script.index('if [[ "$IPV6_ONLY" == 1 ]]'),script.index('iptables -F'))
        isolated=script.split('if [[ "$IPV6_ONLY" == 1 ]]',1)[1].split('fi',1)[0]
        self.assertIn('tarasec_ipv6_apply',isolated)
        self.assertIn('exit 0',isolated)
        self.assertNotIn('netfilter-persistent',isolated)



class GatewayDriftRepairTests(unittest.TestCase):
    """misc/gateway_firewall_drift.py: known drift is repaired by code, not by an AI."""
    CONFIG = {'IS_GATEWAY': '1', 'SSH_PORT': '5822', 'SSH_ALLOWED_SOURCES': '192.0.2.7, 198.51.100.0/24',
              'SSH_RECOVERY_SOURCES': '192.0.2.9'}

    def setUp(self):
        sys.path.insert(0, str(ROOT / 'misc'))
        import gateway_firewall_drift
        self.drift = gateway_firewall_drift

    def test_broad_ssh_rule_is_replaced_in_place(self):
        broad = self.drift.broad_rule('5822')
        rules = ['-A INPUT -i lo -j ACCEPT', broad, '-A INPUT -i ap0 -j ACCEPT', broad]
        states = []

        def run(argv, stdin=None):
            if argv[1] == '-S':
                return '-P INPUT DROP\n' + '\n'.join(rules)
            if argv[1] == '-I':
                rules.insert(int(argv[3]) - 1, '-A INPUT ' + ' '.join(argv[4:]))
            else:
                rules.remove('-A ' + ' '.join(argv[2:]))
            states.append(list(rules))
            return ''

        replacement = self.drift.ssh_replacement(self.CONFIG)
        self.assertTrue(self.drift.repair_live_ssh(self.CONFIG, replacement, run))
        self.assertEqual(rules, ['-A INPUT -i lo -j ACCEPT'] + ['-A INPUT ' + ' '.join(r) for r in replacement]
                         + ['-A INPUT -i ap0 -j ACCEPT'])
        self.assertEqual([r[3] for r in replacement[:-1]], ['192.0.2.9/32', '192.0.2.7/32', '198.51.100.0/24'])
        for state in states:  # No moment where an allowed administrator meets the REJECT first.
            reject = [i for i, rule in enumerate(state) if 'REJECT' in rule]
            if reject:
                self.assertEqual(sum('-s ' in rule for rule in state[:reject[0]]), 3)

    def test_nothing_is_replaced_without_a_usable_source_list(self):
        self.assertIsNone(self.drift.ssh_replacement(dict(self.CONFIG, SSH_ALLOWED_SOURCES='')))
        self.assertIsNone(self.drift.ssh_replacement(dict(self.CONFIG, ALLOW_SSH='0')))
        with self.assertRaises(ValueError):
            self.drift.ssh_replacement(dict(self.CONFIG, SSH_ALLOWED_SOURCES='${ADMINS}'))

    def test_saved_rules_keep_everything_else(self):
        saved = '*filter\n:INPUT DROP [0:0]\n' + self.drift.broad_rule('5822') + '\n-A INPUT -i ap0 -j ACCEPT\nCOMMIT\n'
        text = self.drift.saved_with_replacement(saved, '5822', self.drift.ssh_replacement(self.CONFIG))
        self.assertNotIn(self.drift.broad_rule('5822'), text)
        self.assertIn('REJECT --reject-with tcp-reset\n-A INPUT -i ap0 -j ACCEPT\nCOMMIT\n', text)

    def test_recent_logins_outside_the_list_are_counted(self):
        log = ('Accepted publickey for a from 192.0.2.7 port 5 ssh2\nAccepted password for b from 203.0.113.5 port 6 ssh2\n'
               'Accepted password for b from 127.0.0.1 port 6 ssh2\n')
        found = self.drift.login_sources(lambda argv, missing_ok=False: log)
        self.assertEqual(self.drift.shut_out(found, self.drift.allowed_sources(self.CONFIG)), 1)
        self.assertEqual(self.drift.shut_out(found, ['192.0.2.7', '203.0.113.0/24', '']), 0)

    def main(self, conf, *args, logins=''):
        """Run the tool against drifted rules; returns exit code and the rules it changed."""
        calls = []

        def run(argv, stdin=None, missing_ok=False):
            argv = [str(part) for part in argv]
            if argv[0].endswith('journalctl'):
                return logins
            if argv[1:3] == ['-S', 'INPUT']:
                return ('-P INPUT ACCEPT' if 'ip6' in argv[0] else '-P INPUT DROP\n' + self.drift.broad_rule('5822')) + '\n'
            calls.append(argv)
            return ''

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fw.conf'
            path.write_text('IS_GATEWAY=1\nSSH_PORT=5822\nSSH_ALLOWED_SOURCES="192.0.2.7"\n' + conf)
            with patch.object(self.drift, 'run', run), patch.object(self.drift, 'RULES_V6', Path(tmp) / 'rules.v6'), \
                    patch.object(self.drift, 'RULES_V4', Path(tmp) / 'rules.v4'), \
                    patch.object(self.drift, 'WINDOW_LOCK', Path(tmp) / 'lock'), \
                    patch.object(self.drift, 'login_sources', lambda: login_sources(lambda argv, missing_ok=False: logins)), \
                    patch.object(self.drift, 'repair_live_ssh', lambda config, replacement: calls.append('ssh')), \
                    redirect_stdout(io.StringIO()):
                login_sources = self.drift.__dict__['_original_login_sources']
                return self.drift.main([*args, str(path)]), calls

    def test_agent_repairs_one_issue_unless_the_conf_says_no(self):
        self.drift._original_login_sources = self.drift.login_sources
        ssh, ipv6, _ = self.drift.ISSUES
        code, calls = self.main('', '--protect-logins', '--issue', ssh)
        self.assertEqual((code, calls), (0, ['ssh']))
        code, calls = self.main('', '--protect-logins', '--issue', ipv6)
        self.assertEqual(code, 0)
        self.assertIn('--ipv6-only', calls[0])
        self.assertNotIn('ssh', calls)
        self.assertEqual(self.main('AUTO_FIREWALL_FIXES=no\n', '--protect-logins', '--issue', ssh), (5, []))
        stranger = 'Accepted password for b from 203.0.113.5 port 6 ssh2\n'
        self.assertEqual(self.main('', '--protect-logins', '--issue', ssh, logins=stranger), (4, []))

    STALE_GUARD = ('#!/bin/bash\nset -euo pipefail\nsource /etc/tarasecfw.conf\n'
                   'test "${SSH_PORT:-}" = 4563\ntest "${SSH_ALLOWED_SOURCES:-}" = 192.0.2.7\n'
                   'iptables -w -N TARASEC_SSH_SOURCE\n')

    def guard_run(self, conf, input_rules):
        """Run the shipped guard with fake iptables; returns the commands it gave."""
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fake = folder / 'fake'
            fake.write_text('#!/bin/bash\necho "$(basename "$0") $*" >> "$LOG"\n'
                            'if [ "$2" = -S ] && [ "$3" = INPUT ]; then printf "%s\\n" "$RULES"; fi\n')
            fake.chmod(0o755)
            for name in ('iptables', 'ip6tables'):
                (folder / name).symlink_to(fake)
            (folder / 'fw.conf').write_text(conf)
            script = self.drift.GUARD_SCRIPT.replace('/etc/tarasecfw.conf', str(folder / 'fw.conf'))
            result = subprocess.run(['bash', '-c', script], capture_output=True, text=True,
                                    env=os.environ | dict(PATH=str(folder) + ':' + os.environ['PATH'],
                                                          LOG=str(folder / 'log'), RULES=input_rules))
            self.assertEqual(result.returncode, 0, result.stderr)
            return (folder / 'log').read_text().splitlines()

    def test_shipped_guard_reads_port_and_sources_from_the_conf(self):
        old_hook = '-A INPUT -p tcp -m tcp --dport 5822 -j TARASEC_SSH_SOURCE'
        new_hook = '-A INPUT -p tcp -m tcp --dport 4563 -j TARASEC_SSH_SOURCE'
        log = self.guard_run('SSH_PORT=4563\nSSH_ALLOWED_SOURCES="192.0.2.7, 198.51.100.0/24"\n'
                             'SSH_RECOVERY_SOURCES=192.0.2.9\n', old_hook + '\n' + new_hook)
        v4 = [line for line in log if line.startswith('iptables ')]
        for source in ('192.0.2.9', '192.0.2.7', '198.51.100.0/24'):
            self.assertIn('iptables -w -A TARASEC_SSH_SOURCE -s ' + source + ' -j RETURN', v4)
        self.assertLess(v4.index('iptables -w -A TARASEC_SSH_SOURCE -s 198.51.100.0/24 -j RETURN'),
                        v4.index('iptables -w -A TARASEC_SSH_SOURCE -j DROP'))
        # The old port's hook goes, the configured one stays; IPv6 gets no IPv4 sources.
        self.assertIn('iptables -w -D INPUT -p tcp -m tcp --dport 5822 -j TARASEC_SSH_SOURCE', v4)
        self.assertNotIn('iptables -w -D INPUT -p tcp -m tcp --dport 4563 -j TARASEC_SSH_SOURCE', v4)
        self.assertFalse([line for line in log if line.startswith('ip6tables') and ' -s ' in line])
        self.assertTrue(self.guard_run('SSH_PORT=4563\nSSH_ALLOWED_SOURCES=\n', ''))

    def repair(self, listening, guard=None, saved=None):
        calls = []

        def run(argv, stdin=None, missing_ok=False):
            argv = [str(part) for part in argv]
            calls.append(argv)
            if argv[0].endswith('/ss'):
                return 'LISTEN 0 128 0.0.0.0:4563 0.0.0.0:*\n' if listening else ''
            if argv[1:] == ['-S', 'TARASEC_SSH_SOURCE']:
                return '-N TARASEC_SSH_SOURCE\n-A TARASEC_SSH_SOURCE -s 192.0.2.7/32 -j RETURN\n-A TARASEC_SSH_SOURCE -j DROP\n'
            return ''

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / 'guard.sh'
            path.write_text(guard or self.STALE_GUARD)
            v4 = folder / 'rules.v4'
            if saved is not None:
                v4.write_text(saved)
            with patch.object(self.drift, 'GUARD', path), patch.object(self.drift, 'RULES_V4', v4), \
                    patch.object(self.drift, 'RULES_V6', folder / 'rules.v6'), \
                    patch.object(self.drift, 'WINDOW_LOCK', folder / 'lock'):
                reason = self.drift.repair_guard({'SSH_PORT': '4563', 'SSH_ALLOWED_SOURCES': '192.0.2.7'}, run, now=0)
            backups = sorted(p.name for p in folder.glob('guard.sh.bak-*'))
            return reason, path.read_text(), backups, v4.read_text() if v4.exists() else None, calls

    def test_stale_guard_is_replaced_and_kept_as_a_backup(self):
        saved = ('*filter\n:INPUT DROP [0:0]\n:TARASEC_SSH_SOURCE - [0:0]\n'
                 '-A INPUT -p tcp -m tcp --dport 5822 -j TARASEC_SSH_SOURCE\n-A INPUT -i ap0 -j ACCEPT\n'
                 '-A TARASEC_SSH_SOURCE -s 100.64.0.1/32 -j RETURN\n-A TARASEC_SSH_SOURCE -j DROP\nCOMMIT\n')
        reason, text, backups, rules, calls = self.repair(True, saved=saved)
        self.assertIsNone(reason)
        self.assertEqual(text, self.drift.GUARD_SCRIPT)
        self.assertEqual(backups, ['guard.sh.bak-19700101T000000Z'])
        self.assertIn(['/bin/bash', str(Path(calls[1][1]))], calls)
        self.assertEqual(rules, '*filter\n:INPUT DROP [0:0]\n:TARASEC_SSH_SOURCE - [0:0]\n'
                         '-A INPUT -p tcp -m tcp --dport 4563 -j TARASEC_SSH_SOURCE\n-A INPUT -i ap0 -j ACCEPT\n'
                         '-A TARASEC_SSH_SOURCE -s 192.0.2.7/32 -j RETURN\n-A TARASEC_SSH_SOURCE -j DROP\nCOMMIT\n')
        self.assertFalse(self.drift.guard_conflicts(text, {'SSH_PORT': '1'}))

    def test_guard_is_left_for_a_person_when_ssh_is_elsewhere_or_unknown(self):
        reason, text, backups, _, calls = self.repair(False)
        self.assertIn('nothing listens on SSH_PORT 4563', reason)
        self.assertEqual((text, backups), (self.STALE_GUARD, []))
        self.assertFalse([c for c in calls if c[0] == '/bin/bash'])
        reason, text, _, _, _ = self.repair(True, guard='#!/bin/bash\ntest "${SSH_PORT:-}" = 1\n')
        self.assertIn('not a TARASEC_SSH_SOURCE guard', reason)

    def test_guard_issue_obeys_recent_logins(self):
        self.drift._original_login_sources = self.drift.login_sources
        issue = 'deployment:firewall_ssh_guard_conflicts_with_config'
        repaired = []
        with patch.object(self.drift, 'guard_stale', lambda config: True), \
                patch.object(self.drift, 'repair_guard', lambda config: repaired.append(1)):
            stranger = 'Accepted password for b from 203.0.113.5 port 6 ssh2\n'
            self.assertEqual(self.main('', '--protect-logins', '--issue', issue, logins=stranger), (4, []))
            self.assertEqual(repaired, [])
            self.assertEqual(self.main('', '--protect-logins', '--issue', issue), (0, []))
            self.assertEqual(repaired, [1])

    def test_repair_is_first_and_only_the_conf_can_switch_it_off(self):
        installer = (ROOT / 'misc/install_gateway_firewall.sh').read_text()
        self.assertNotIn('COHORT', installer)
        self.assertNotIn('deployment-mode', installer)
        self.assertIn('--protect-logins "$conf"', installer)
        upgrade = (ROOT / 'misc/standard_upgrade.py').read_text()
        runtime = upgrade[upgrade.index("    elif name == 'runtime':"):]
        self.assertLess(runtime.index('install_gateway_firewall.sh'), runtime.index('install_telemetry_workers.py'))
        catalog = json.loads((ROOT / 'misc/operations_issue_catalog.json').read_text())
        for issue in self.drift.ISSUES:
            self.assertEqual(catalog['entries'][issue]['handler'], 'firewall_repair')
        agent = (ROOT / 'misc/install_operations_agent.sh').read_text()
        for name in ('gateway_firewall_drift.py', 'firewall.sh', 'firewall_interfaces.sh', 'firewall_ipv6.sh'):
            self.assertIn('$source_dir/' + name, agent)

    def test_installer_checks_live_rules_and_general_ports_skip_ssh(self):
        installer = (ROOT / 'misc/install_gateway_firewall.sh').read_text()
        self.assertIn('gateway_firewall_drift.py" --check', installer)
        self.assertIn('"$PORT" == "$SSH_PORT"', (ROOT / 'misc/firewall.sh').read_text())


if __name__ == '__main__': unittest.main()
