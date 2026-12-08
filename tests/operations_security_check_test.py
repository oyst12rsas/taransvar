import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
from operations_issues import observe, security_check_findings
from operations_diagnostics import CATALOG, diagnose, firewall_input
from agent_approval_worker import health


def snapshot(folder, checked_at, findings):
    path = Path(folder) / 'agent-status.json'
    path.write_text(json.dumps({'checked_at': checked_at, 'ssh_protection': {'findings': findings}}))
    path.chmod(0o600)
    return path


class SecurityCheckFindingsTest(unittest.TestCase):
    def test_fresh_findings_become_stable_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            path = snapshot(folder, 1000, ['Broad VPN INPUT acceptance', 'Broad VPN IPv6 INPUT acceptance', '', 7])
            found = security_check_findings(1100, path, require_root=False)
        self.assertEqual(found, {
            'broad_vpn_input_acceptance': 'Server manager: Broad VPN INPUT acceptance',
            'broad_vpn_ipv6_input_acceptance': 'Server manager: Broad VPN IPv6 INPUT acceptance'})

    def test_stale_missing_or_malformed_snapshot_is_no_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            path = snapshot(folder, 1000, ['Broad VPN INPUT acceptance'])
            self.assertIsNone(security_check_findings(1000 + 1801, path, require_root=False))
            self.assertIsNone(security_check_findings(1000, Path(folder) / 'missing', require_root=False))
            path.write_text('{not json')
            self.assertIsNone(security_check_findings(1000, path, require_root=False))
            path.write_text(json.dumps({'checked_at': 1000}))
            self.assertIsNone(security_check_findings(1000, path, require_root=False))

    def test_writable_or_foreign_snapshot_is_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            path = snapshot(folder, 1000, ['Broad VPN INPUT acceptance'])
            path.chmod(0o666)
            self.assertIsNone(security_check_findings(1000, path, require_root=False))
            path.chmod(0o600)
            if os.geteuid() != 0:
                self.assertIsNone(security_check_findings(1000, path))

    def test_empty_findings_close_issue_without_touching_command_tamper(self):
        state = {}
        observe(state, 'security', {'command-tamper': 'tamper'}, 10)
        observe(state, 'security_check', {'broad_vpn_input_acceptance': 'Server manager: Broad VPN INPUT acceptance'}, 10)
        observe(state, 'security_check', {}, 20)
        self.assertEqual(state['issues']['security_check:broad_vpn_input_acceptance']['status'], 'solved')
        self.assertEqual(state['issues']['security:command-tamper']['status'], 'open')


class FirewallInputDiagnosticTest(unittest.TestCase):
    def test_fixed_read_only_commands_and_config(self):
        calls = []
        def runner(argv, timeout):
            calls.append(argv)
            return {'exit_code': 0, 'output': 'ok'}
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder) / 'tarasecfw.conf'
            conf.write_text('WAN_INTERFACE="wt9"\nSSH_PORT=4810\n')
            result = firewall_input(runner, conf)
        self.assertEqual((result['vpn_interface'], result['ssh_port']), ('wt9', '4810'))
        self.assertEqual({argv[0] for argv in calls}, {'/usr/sbin/iptables', '/usr/sbin/ip6tables', '/usr/bin/ss'})
        for argv in calls:
            self.assertFalse({'-D', '-I', '-A', '-F', '-P', '--flush', '-X'} & set(argv), argv)
        self.assertIn('firewall_input', CATALOG)

    def test_unsafe_config_values_fall_back_to_defaults(self):
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder) / 'tarasecfw.conf'
            conf.write_text('WAN_INTERFACE=wt0; rm -rf /\nSSH_PORT=22x\n')
            result = firewall_input(lambda argv, timeout: {'exit_code': 0, 'output': ''}, conf)
        self.assertEqual((result['vpn_interface'], result['ssh_port']), ('wt0', '22'))

    def test_dispatch_and_missing_executable(self):
        def runner(argv, timeout):
            raise OSError('missing')
        result = diagnose('firewall_input', runner)
        self.assertEqual(result['listeners']['exit_code'], 127)


class FirewallFindingTest(unittest.TestCase):
    def test_broad_ipv6_input_is_reported_without_an_ipv6_ssh_listener(self):
        firewall_rule = '-A INPUT -i wt0 -j ACCEPT'
        evidence = {
            'tarasecfw_selected_fields': {},
            'ssh_listeners': {'stdout': 'LISTEN 0.0.0.0:22 sshd'},
            'sshd_effective_selected_fields': {'stdout': ''},
            'sshd_syntax': {'exit_code': 0},
            'filter_rules': {'exit_code': 0, 'stdout': '-P INPUT DROP'},
            'ipv6_filter_rules': {'exit_code': 0, 'stdout': firewall_rule},
            'services': {'tarasec-gateway.service': {'stdout': ''}},
        }
        self.assertIn('Broad VPN IPv6 INPUT acceptance', health(evidence))
        evidence['ipv6_filter_rules'] = {'exit_code': 1, 'stdout': ''}
        self.assertIn('IPv6 firewall evidence unavailable', health(evidence))
        evidence['ipv6_filter_rules'] = {'exit_code': 0, 'stdout': ':INPUT ACCEPT [0:0]'}
        self.assertIn('Broad VPN IPv6 INPUT acceptance', health(evidence))
        evidence['ipv6_filter_rules']['stdout'] += (
            '\n-A INPUT -j TARASEC_IPV6_INPUT\n-A TARASEC_IPV6_INPUT -j DROP')
        self.assertNotIn('Broad VPN IPv6 INPUT acceptance', health(evidence))
        evidence['ipv6_filter_rules'] = {'exit_code': 0, 'stdout': '-P INPUT DROP'}
        self.assertNotIn('Broad VPN IPv6 INPUT acceptance', health(evidence))


if __name__ == '__main__':
    unittest.main()
