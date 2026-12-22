import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / 'misc'))
import tempfile
import unittest
from operations_diagnostics import large_logs, gateway_startup, diagnose, firewall_logging, firewall_config

class DiagnosticsTest(unittest.TestCase):
    def test_log_discovery_ignores_links_and_bounds_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'small').write_bytes(b'x')
            (root / 'large').write_bytes(b'x' * 10000)
            (root / 'linked').symlink_to(root / 'large')
            before = (root / 'large').read_bytes()
            result = large_logs(root)
            self.assertTrue(result['complete'])
            self.assertEqual(result['files'][0]['path'], str(root / 'large'))
            self.assertNotIn(str(root / 'linked'), [x['path'] for x in result['files']])
            self.assertEqual(before, (root / 'large').read_bytes())
            self.assertFalse(large_logs(root, maximum=1)['complete'])

    def test_service_arguments_never_leave_diagnostic(self):
        calls = []
        def runner(argv, timeout):
            calls.append(argv)
            return {'exit_code': 0, 'output': 'ActiveState=failed\nExecMainStatus=203\nExecStart={ path=/missing/gateway ; argv[]=/missing/gateway --token=SECRET ; }\n'}
        result = gateway_startup(runner)
        self.assertNotIn('SECRET', str(result))
        self.assertFalse(result['properties']['executable']['exists'])
        self.assertEqual(result['properties']['ExecMainStatus'], '203')
        self.assertEqual(calls[0][:3], ['systemctl', 'show', 'tarasec-gateway.service'])

    def test_unknown_action_cannot_run_command(self):
        with self.assertRaises(ValueError):
            diagnose('/bin/sh', lambda *args: self.fail('Executed unknown command'))

    def test_firewall_logging_finds_rate_limited_rules_in_scoped_chains(self):
        def runner(argv, timeout):
            if argv == ['/usr/sbin/iptables', '-S']:
                return {'exit_code': 0, 'output': '-N TARASEC_VPN_INPUT\n-A TARASEC_VPN_INPUT -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix TARASEC_CONTROL_DENIED: \n'}
            if argv == ['/usr/sbin/ip6tables', '-S']:
                return {'exit_code': 0, 'output': '-N TARASEC_VPN_INPUT\n-A TARASEC_VPN_INPUT -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix TARASEC_CONTROL_DENIED: \n'}
            if argv[0] == '/usr/bin/systemctl':
                return {'exit_code': 0, 'output': 'LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\n'}
            self.fail('Unexpected diagnostic command: ' + str(argv))

        with tempfile.TemporaryDirectory() as folder:
            result = firewall_logging(runner, Path(folder))
            self.assertEqual(len(result['ipv4_log_rules']), 1)
            self.assertEqual(len(result['ipv6_log_rules']), 1)
            self.assertEqual(result['rsyslog']['ActiveState'], 'active')

if __name__ == '__main__':
    unittest.main()

class FirewallConfigDiagnosticsTest(unittest.TestCase):
    def test_guard_assertions_callers_and_journal_without_other_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'etc').mkdir()
            (root / 'etc/tarasecfw.conf').write_text(
                'IS_GATEWAY=1\nSSH_PORT="4563"\nSSH_ALLOWED_SOURCES="10.0.0.7"\nDB_PASSWORD=secret\n')
            guard = root / 'usr/local/sbin/tarasec-ssh-source-guard.sh'
            guard.parent.mkdir(parents=True)
            guard.write_text('test "${SSH_PORT:-}" = 5822\ntest "${SSH_ALLOWED_SOURCES:-}" = 10.0.0.7\n')
            dropin = root / 'etc/systemd/system/netfilter-persistent.service.d/guard.conf'
            dropin.parent.mkdir(parents=True)
            dropin.write_text('[Service]\nExecStartPre=/usr/local/sbin/tarasec-ssh-source-guard.sh\n')
            calls = []
            def run(argv, timeout):
                calls.append(argv)
                if argv[1] == 'show':
                    return {'exit_code': 0, 'output': 'LoadState=loaded\nActiveState=failed\n'}
                return {'exit_code': 0, 'output': 'guard: SSH_PORT mismatch'}
            result = firewall_config(run, root)
        self.assertEqual(result['config_fields'], {'IS_GATEWAY': '1', 'SSH_PORT': '4563',
                                                   'SSH_ALLOWED_SOURCES': '10.0.0.7'})
        self.assertNotIn('secret', str(result))
        self.assertEqual([(a['name'], a['matches_config']) for a in result['ssh_guard']['assertions']],
                         [('SSH_PORT', False), ('SSH_ALLOWED_SOURCES', True)])
        self.assertEqual(result['ssh_guard']['called_from'][0]['path'],
                         '/etc/systemd/system/netfilter-persistent.service.d/guard.conf')
        self.assertEqual(result['units']['netfilter-persistent.service']['ActiveState'], 'failed')
        self.assertIn('mismatch', result['units']['netfilter-persistent.service']['journal']['output'])
        self.assertTrue(all(argv[0] in ('/usr/bin/systemctl', '/usr/bin/journalctl') for argv in calls))

    def test_node_without_firewall_config_or_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            result = firewall_config(lambda argv, timeout: {'exit_code': 1, 'output': ''}, Path(directory))
        self.assertEqual(result['config_fields'], {})
        self.assertFalse(result['ssh_guard']['exists'])


class SshAccessDiagnosticsTest(unittest.TestCase):
    def test_fixed_read_only_commands_and_no_credential_fields(self):
        calls=[]
        def runner(argv,timeout):
            calls.append(argv)
            if argv==['/usr/sbin/sshd','-T']:
                return {'exit_code':0,'output':'port 5822\nlistenaddress [::]:5822\nauthorizedkeyscommand /example SECRET\npasswordauthentication yes\n'}
            return {'exit_code':0,'output':'Observed policy'}
        result=diagnose('ssh_access',runner)
        self.assertEqual(result['sshd_base']['settings']['port'],['5822'])
        self.assertNotIn('SECRET',str(result))
        self.assertEqual(calls,[['/usr/sbin/sshd','-T'],['/usr/bin/ss','-lnt'],
            ['/usr/sbin/iptables','-S'],['/usr/sbin/ip6tables','-S'],
            ['/usr/sbin/ipset','list','tarasec_app_ssh']])

    def test_missing_binary_does_not_abort_other_observations(self):
        def runner(argv,timeout):
            if argv[0]=='/usr/sbin/ipset': raise FileNotFoundError('SECRET')
            return {'exit_code':0,'output':''}
        result=diagnose('ssh_access',runner)
        self.assertEqual(result['app_window_set']['exit_code'],127)
        self.assertNotIn('SECRET',str(result))
