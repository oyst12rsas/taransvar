from unittest.mock import patch
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / 'misc'))
import unittest
import tempfile
from contextlib import redirect_stdout
from io import StringIO
import json
from operations_actions import validate_command, validate_resource, pressure, perform_resource, inspection_only, reconcile_interrupted

class ActionsTest(unittest.TestCase):
    def decision(self):
        return dict(argv=['/usr/bin/true'], reason='test', expected_result='zero exit', recovery_plan='no changes')
    def demo(self):
        return dict(mode='demo', execute=True, allow_experimental_commands=True)
    def test_demo_explicit_root_authorization(self):
        self.assertEqual(validate_command(self.decision(), self.demo()), ['/usr/bin/true'])
        for change in [dict(mode='production'), dict(mode='inspect'), dict(mode='invalid')]:
            with self.assertRaises(ValueError):
                validate_command(self.decision(), dict(self.demo(), **change))
    def test_demo_mode_overrides_legacy_false_flags(self):
        self.assertEqual(validate_command(self.decision(), dict(mode='demo', execute=False,
            allow_experimental_commands=False)), ['/usr/bin/true'])

    def test_resource_mode_overrides_legacy_disabled_flags(self):
        action = dict(operation='stop_service', target='demo-worker.service')
        for mode in ('demo', 'production'):
            policy = dict(mode=mode, execute=False, resource_protection=dict(enabled=False,
                stoppable_services=['demo-worker.service']))
            validate_resource(action, policy, dict(triggered=True))
        for mode in ('inspect', 'invalid'):
            with self.assertRaises(ValueError):
                validate_resource(action, dict(self.production(), mode=mode), dict(triggered=True))

    def test_no_arbitrary_string_or_missing_recovery(self):
        for change in [dict(argv='echo hello'), dict(argv=['true']), dict(argv=['/bin/echo', '\x00']),dict(recovery_plan='')]:
            with self.assertRaises(ValueError):
                validate_command(dict(self.decision(), **change), self.demo())
    def test_direct_reboot_separate(self):
        for argv in [['/sbin/reboot'], ['/usr/bin/systemctl','reboot']]:
            with self.assertRaises(ValueError):
                validate_command(dict(self.decision(),argv=argv),self.demo())
    def production(self):
        return dict(mode='production',execute=True,resource_protection=dict(enabled=True,stoppable_services=['demo-worker.service','ssh.service']))
    def test_production_resource_needs_pressure(self):
        action=dict(operation='stop_service',target='demo-worker.service')
        validate_resource(action,self.production(),dict(triggered=True))
        with self.assertRaises(ValueError):
            validate_resource(action,self.production(),dict(triggered=False))
        with self.assertRaises(ValueError):
            validate_resource(dict(action,target='ssh.service'),self.production(),dict(triggered=True))
        with self.assertRaises(ValueError):
            validate_resource(dict(operation='delete_log',target='/var/log/syslog'),self.production(),dict(triggered=True))
        with self.assertRaises(ValueError):
            validate_resource(dict(operation='request_assistance'),self.production(),dict(triggered=True))
    def test_stop_verification(self):
        def runner(argv,timeout):
            return dict(exit_code=0,output='active\n' if 'show' in argv else '')
        result=perform_resource(dict(operation='stop_service',target='demo-worker.service'),{},runner,lambda p:p)
        self.assertEqual(result['exit_code'],1)
    def test_disposable_truncation_retains_open_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'disposable.log'
            log.write_bytes(b'old diagnostic data')
            with log.open('ab') as writer:
                result = perform_resource(dict(operation='delete_log',target=str(log)),{},None,None)
                self.assertEqual(result['after_bytes'],0)
                writer.write(b'new diagnostics')
            self.assertEqual(log.read_bytes(),b'new diagnostics')

    def test_log_rotation_is_mode_authorized_and_independent_of_model_budget(self):
        from operations_actions import automatic_log_rotation
        for mode in ('demo', 'production'):
            state = {}
            calls = []
            policy = dict(mode=mode, execute=False, model_schedule=dict(max_calls_per_day=0))
            runner = lambda argv, timeout: calls.append((argv, timeout)) or dict(exit_code=1)
            after = dict(disk_used_percent=89, triggered=True, disk_available_bytes=200)
            with patch('operations_actions.root_disk', return_value=dict(after, disk_available_bytes=100)), \
                 patch('operations_actions.pressure', return_value=after), \
                 patch('operations_disk.disk_inventory', return_value=([], 'unavailable')):
                self.assertTrue(automatic_log_rotation(policy, dict(disk_used_percent=89), state,
                                1000, runner, lambda: None, lambda event: None))
                self.assertFalse(automatic_log_rotation(policy, dict(disk_used_percent=89), state,
                                1060, runner, lambda: None, lambda event: None))
            self.assertEqual(calls, [(['/usr/sbin/logrotate', '/etc/logrotate.conf'], 120), (['/usr/bin/apt-get', 'clean'], 120)])
            self.assertEqual(state['last_log_rotation']['exit_code'], 1)
            self.assertEqual(state['last_log_rotation']['disk_used_percent_after'], 89)
            self.assertEqual(state['last_log_rotation']['disk_available_bytes_before'], 100)
            self.assertEqual(state['last_log_rotation']['disk_available_bytes_after'], 200)
            self.assertTrue(state['last_log_rotation']['disk_pressure_persists'])

    def test_log_rotation_only_runs_for_disk_pressure_in_maintenance_mode(self):
        from operations_actions import automatic_log_rotation
        for mode, disk in [('inspect', 95), ('unknown', 95), ('demo', 84), ('production', 50)]:
            self.assertFalse(automatic_log_rotation(dict(mode=mode), dict(disk_used_percent=disk),
                             {}, 1000, None, lambda: None, lambda event: None))

    def test_audi_retention_success_with_no_filesystem_recovery(self):
        from retention_housekeeping import run_retention
        measurement = dict(disk_used_percent=94, disk_available_bytes=1_300_000_000)
        categories = [dict(path='/var/lib/mysql', bytes=15_000_000_000)]
        calls = []

        def runner(argv, timeout):
            calls.append(argv)
            return 0, 'traffic: 60000 deleted; keep 1 days; batches=60\n' if '--apply' in argv else ''

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / 'db_retention.pl'
            with patch('retention_housekeeping.root_disk', return_value=measurement), \
                 patch('operations_disk.disk_inventory', return_value=(categories, 'measured')), \
                 redirect_stdout(StringIO()):
                for _ in range(2):
                    self.assertEqual(run_retention(root, script, runner), 0)
                    report = json.loads((root / 'disk-report.json').read_text())
                    self.assertEqual(report['steps']['database_retention'],
                                     dict(exit_code=0, rows_deleted=60000))
                    self.assertEqual(report['disk_available_bytes_before'], 1_300_000_000)
                    self.assertEqual(report['disk_available_bytes_after'], 1_300_000_000)
                    self.assertTrue(report['disk_pressure_persists'])
                    self.assertEqual(report['largest_categories'], categories)
            self.assertEqual(calls, [
                ['/usr/sbin/logrotate', '--state', str(root / 'logrotate.state'),
                 '/etc/tarasec-retention.logrotate'],
                ['/usr/bin/perl', str(script), '--apply'],
            ] * 2)

    def test_measured_pressure(self):
        result=pressure(dict(disk_used_percent=0))
        self.assertTrue(result['triggered'])
        self.assertIn('memory_available_percent',result)

    def test_inspection_only_recognises_fixed_read_commands(self):
        for argv in (['/usr/sbin/ss', '-ltnp'], ['/usr/bin/ss', '-tlnp', '-4'], ['/usr/bin/systemctl', 'status', 'taralink', '--no-pager'],
                     ['/usr/bin/systemctl', 'show', 'x', '-p', 'ActiveState', '--value'], ['/usr/bin/journalctl', '-u', 'x', '-n', '50'],
                     ['/usr/sbin/iptables', '-S', 'INPUT'], ['/usr/sbin/ip6tables', '-w', '-L', '-n', '-v'],
                     ['/usr/sbin/ip', '-br', 'addr'], ['/usr/sbin/ip', 'route', 'show'], ['/usr/bin/uptime'], ['/usr/bin/df', '-h']):
            self.assertTrue(inspection_only(argv), argv)
    def test_inspection_only_rejects_changes_and_unknown_commands(self):
        for argv in (['/usr/sbin/ss', '-K', 'dst', '1.2.3.4'], ['/usr/sbin/ss', '-D', '/tmp/x'], ['/usr/sbin/ss', '--kill'],
                     ['/usr/bin/systemctl', 'restart', 'taralink'], ['/usr/bin/systemctl', 'stop', 'x'], ['/usr/bin/systemctl'],
                     ['/usr/bin/journalctl', '--vacuum-size=1M'], ['/usr/bin/journalctl', '--rotate'],
                     ['/usr/sbin/iptables', '-F'], ['/usr/sbin/iptables', '-L', '-Z'], ['/usr/sbin/iptables', '-D', 'INPUT', '1'],
                     ['/usr/sbin/ip', 'route', 'del', 'default'], ['/usr/sbin/ip', 'link', 'set', 'eth0', 'down'],
                     ['/usr/bin/bash', '-c', 'ss -ltnp'], ['/tmp/ss', '-ltnp'], ['/usr/sbin/../../tmp/ss'], ['ss', '-l'], [], None,
                     ['/usr/bin/apt-get', 'upgrade']):
            self.assertFalse(inspection_only(argv), argv)
    def test_reconcile_clears_only_inspection_markers(self):
        state = {'command_pending': {'argv': ['/usr/sbin/ss', '-ltnp'], 'reason': 'r'}}
        cleared = reconcile_interrupted(state, 'boot-b')
        self.assertNotIn('command_pending', state)
        self.assertEqual(cleared['reconciled'], 'inspection_only')
        state = {'command_pending': {'argv': ['/usr/bin/systemctl', 'restart', 'taralink']}}
        self.assertIsNone(reconcile_interrupted(state, 'boot-b'))
        self.assertIn('command_pending', state, 'A possibly half-applied change waits for the owner, even after reboot')
        self.assertIsNone(reconcile_interrupted({}, 'boot-b'))

if __name__ == '__main__': unittest.main()
