import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
from operations_deployment import deployment_inventory

class DeploymentTests(unittest.TestCase):
    def inspect(self, root, cron, units=None):
        def run(argv, timeout):
            if argv[0].endswith('crontab'):
                return {'exit_code': 0, 'output': cron}
            return {'exit_code': 0, 'output': (units or {}).get(argv[2], 'LoadState=not-found\nActiveState=inactive\n')}
        return deployment_inventory(run, Path(root), now=1000)

    def test_audi_layout_detected_without_secrets_or_cron_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reporter = root / 'root/taransvar/perl/crontasks.pl'
            reporter.parent.mkdir(parents=True)
            reporter.write_text('old reporter')
            token = root / 'etc/tarasec/agent-node.token'
            token.parent.mkdir(parents=True)
            token.write_text('SECRET_TOKEN')
            result = self.inspect(root, '* * * * * /usr/bin/perl /root/taransvar/perl/crontasks.pl cron --secret=CRON_SECRET\n')
            self.assertEqual(result['reporters'][0]['path'], '/root/taransvar/perl/crontasks.pl')
            self.assertIn('minute_reporter_missing_security_status_field', result['findings'])
            self.assertIn('security_worker_missing', result['findings'])
            self.assertTrue(result['components']['security_enrollment']['nonempty_regular_file'])
            self.assertNotIn('SECRET', json.dumps(result))

    def test_comments_and_symlink_reporters_are_not_claimed_inspected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'root/taransvar/perl/crontasks.pl'
            path.parent.mkdir(parents=True)
            target = root / 'secret'
            target.write_text('SECRET')
            path.symlink_to(target)
            result = self.inspect(root, '# /home/audi/taransvar/misc/crontasks.pl\n* * * * * perl /root/taransvar/perl/crontasks.pl cron')
            self.assertEqual(len(result['reporters']), 1)
            self.assertFalse(result['reporters'][0]['regular_file'])
            self.assertNotIn('security_status_field', result['reporters'][0])

    def test_empty_or_symlink_token_does_not_count_as_enrollment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            token = root / 'etc/tarasec/agent-node.token'
            token.parent.mkdir(parents=True)
            token.write_text('')
            self.assertIn('security_enrollment_missing_or_unverified', self.inspect(root, '')['findings'])
            token.unlink()
            token.symlink_to('/does/not/exist')
            self.assertFalse(self.inspect(root, '')['components']['security_enrollment']['nonempty_regular_file'])

    def test_current_fields_and_active_timer_are_not_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'home/audi/taransvar/misc/crontasks.pl'
            path.parent.mkdir(parents=True)
            path.write_text('$json{"aiAgent"} = $security; $json{"operationsAgent"} = $operations;')
            units = {'tarasec-operations-agent.timer': 'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n'}
            result = self.inspect(root, '* * * * * perl /home/audi/taransvar/misc/crontasks.pl cron', units)
            self.assertNotIn('minute_reporter_missing_security_status_field', result['findings'])
            self.assertNotIn('tarasec-operations-agent.timer_not_active', result['findings'])
            self.assertIsNone(result['reporters'][0]['matches_deployed_source_reference'])

    def test_cron_failure_is_unknown_not_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            result = deployment_inventory(lambda *args: {'exit_code': 1, 'output': 'PRIVATE ERROR'}, Path(directory))
            self.assertIn('minute_reporter_inventory_unknown', result['findings'])
            self.assertNotIn('minute_reporter_not_found_in_root_cron', result['findings'])
            self.assertNotIn('minute_reporter_not_found_in_cron', result['findings'])
            self.assertNotIn('PRIVATE ERROR', json.dumps(result))

    def test_system_cron_reporter_replaces_commented_root_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            cron=root/'etc/cron.d';cron.mkdir(parents=True)
            reporter='/root/taransvar/perl/crontasks.pl'
            (cron/'tarasec-status').write_text('* * * * * root sleep 3; /usr/bin/perl '+reporter+' cron --secret=PRIVATE_VALUE\n')
            result=self.inspect(root,'#* * * * * /usr/bin/perl '+reporter+' cron\n')
            self.assertTrue(result['system_cron_inspected'])
            self.assertEqual([p['path'] for p in result['reporters']],[reporter])
            self.assertNotIn('minute_reporter_not_found_in_cron',result['findings'])
            self.assertNotIn('minute_reporter_inventory_unknown',result['findings'])
            self.assertNotIn('PRIVATE_VALUE',json.dumps(result))

    def test_inactive_or_non_root_system_cron_is_not_a_minute_reporter(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);cron=root/'etc/cron.d';cron.mkdir(parents=True)
            command='/usr/bin/perl /root/taransvar/perl/crontasks.pl cron\n'
            (cron/'tarasec-status').write_text('#* * * * * root '+command+'* * * * * ubuntu '+command+'0 * * * * root '+command)
            (cron/'tarasec-status.disabled').write_text('* * * * * root '+command)
            result=self.inspect(root,'')
            self.assertEqual(result['reporters'],[])
            self.assertIn('minute_reporter_not_found_in_cron',result['findings'])

    def test_etc_crontab_and_root_crontab_reporter_are_deduplicated(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'etc').mkdir()
            command='/usr/bin/perl /root/taransvar/perl/crontasks.pl cron\n'
            (root/'etc/crontab').write_text('*/1 * * * * root '+command)
            result=self.inspect(root,'* * * * * '+command)
            self.assertEqual(len(result['reporters']),1)


class FirewallDriftTests(unittest.TestCase):
    """Gateway firewalls are never updated by upgrade; drift must be reported."""
    BROKEN_V4 = '-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 4563 -j ACCEPT\n-A INPUT -j DROP\n'
    GOOD_V4 = ('-P INPUT DROP\n-A INPUT -s 100.68.10.7/32 -p tcp -m tcp --dport 4563 -j ACCEPT\n'
               '-A INPUT -p tcp -m tcp --dport 4563 -j REJECT --reject-with tcp-reset\n')

    def check(self, root, unit, v4, v6):
        from operations_deployment import firewall_findings
        def run(argv, timeout):
            output = {'systemctl': unit, 'iptables': v4, 'ip6tables': v6}[Path(argv[0]).name]
            return {'exit_code': 0, 'output': output}
        return firewall_findings(run, Path(root))

    def gateway(self, root, config, rules_age=-10):
        etc = Path(root) / 'etc'
        (etc / 'iptables').mkdir(parents=True)
        (etc / 'tarasecfw.conf').write_text(config)
        rules = etc / 'iptables/rules.v4'
        rules.write_text('*filter\n')
        stamp = (etc / 'tarasecfw.conf').stat().st_mtime + rules_age
        import os
        os.utime(rules, (stamp, stamp))

    def test_drifted_hand_made_gateway_reports_every_problem(self):
        with tempfile.TemporaryDirectory() as directory:
            self.gateway(directory, 'IS_GATEWAY=1\nSSH_PORT="4563"\nSSH_ALLOWED_SOURCES="100.68.10.7,10.100.0.150/32"\n')
            guard = Path(directory) / 'usr/local/sbin/tarasec-ssh-source-guard.sh'
            guard.parent.mkdir(parents=True)
            guard.write_text('test "${SSH_PORT:-}" = 5822\ntest "${SSH_ALLOWED_SOURCES:-}" = 100.68.10.7\n')
            unit = ('LoadState=loaded\nActiveState=failed\nExecStart={ path=/usr/local/sbin/tarasec-firewall.sh ; '
                    'argv[]=/usr/local/sbin/tarasec-firewall.sh ; ignore_errors=no }\n')
            findings = self.check(directory, unit, self.BROKEN_V4, '-P INPUT ACCEPT\n')
            self.assertEqual(findings, ['firewall_service_failed', 'firewall_service_runs_unmanaged_script',
                'firewall_ssh_guard_conflicts_with_config', 'firewall_ssh_rule_ignores_allowed_sources',
                'firewall_ipv6_input_policy_accept', 'firewall_saved_rules_older_than_config'])
            self.assertNotIn('100.68', json.dumps(findings))

    def test_repository_managed_gateway_is_clean(self):
        with tempfile.TemporaryDirectory() as directory:
            self.gateway(directory, 'IS_GATEWAY=1\nSSH_PORT=4563\nSSH_ALLOWED_SOURCES="100.68.10.7"\n', rules_age=10)
            unit = ('LoadState=loaded\nActiveState=active\nExecStart={ path=/bin/bash ; '
                    'argv[]=/bin/bash /opt/tarasec/src/misc/firewall.sh ; ignore_errors=no }\n')
            self.assertEqual(self.check(directory, unit, self.GOOD_V4, '-P INPUT DROP\n'), [])

    def test_missing_service_and_saved_rules_are_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            etc = Path(directory) / 'etc'
            etc.mkdir()
            (etc / 'tarasecfw.conf').write_text('IS_GATEWAY=1\n')
            findings = self.check(directory, 'LoadState=not-found\n', self.GOOD_V4, '-P INPUT DROP\n')
            self.assertEqual(findings, ['firewall_service_not_installed', 'firewall_saved_rules_missing'])

    def test_non_gateways_and_nodes_without_config_are_not_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.check(directory, '', self.BROKEN_V4, '-P INPUT ACCEPT\n'), [])
            (Path(directory) / 'etc').mkdir()
            (Path(directory) / 'etc/tarasecfw.conf').write_text('IS_GATEWAY=0\n')
            self.assertEqual(self.check(directory, '', self.BROKEN_V4, '-P INPUT ACCEPT\n'), [])

    def test_config_is_parsed_not_executed(self):
        from operations_deployment import read_firewall_config
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'c.conf'
            marker = Path(directory) / 'executed'
            path.write_text('# comment\nIS_GATEWAY=1 # trailing\nSSH_PORT="4563"\nNAME=\'x y\'\n$(touch ' + str(marker) + ')\n')
            self.assertEqual(read_firewall_config(path), {'IS_GATEWAY': '1', 'SSH_PORT': '4563', 'NAME': 'x y'})
            self.assertFalse(marker.exists())

    def test_inventory_includes_firewall_findings_with_labels(self):
        from operations_reporting import LABELS
        import operations_deployment
        for finding in ('firewall_service_failed', 'firewall_service_not_installed', 'firewall_service_state_unknown',
                        'firewall_service_runs_unmanaged_script', 'firewall_ssh_guard_conflicts_with_config',
                        'firewall_ssh_rule_ignores_allowed_sources', 'firewall_ipv6_input_policy_accept',
                        'firewall_saved_rules_older_than_config', 'firewall_saved_rules_missing'):
            self.assertIn(finding, LABELS)
            self.assertIn(finding, Path(operations_deployment.__file__).read_text())
        self.assertIn('findings += firewall_findings(run, root)', Path(operations_deployment.__file__).read_text())


if __name__ == '__main__':
    unittest.main()
