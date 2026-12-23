from unittest.mock import patch
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / 'misc'))
import unittest
import tempfile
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
            with patch('operations_actions.pressure', return_value=dict(disk_used_percent=89, triggered=True)):
                self.assertTrue(automatic_log_rotation(policy, dict(disk_used_percent=89), state,
                                1000, runner, lambda: None, lambda event: None))
                self.assertFalse(automatic_log_rotation(policy, dict(disk_used_percent=89), state,
                                1060, runner, lambda: None, lambda event: None))
            self.assertEqual(calls[:2], [(['/usr/sbin/logrotate', '/etc/logrotate.conf'], 120), (['/usr/bin/apt-get', 'clean'], 120)])
            self.assertEqual(calls[2][0][:4], ['/usr/bin/mariadb', '-N', '-B', '-e'])   # table space reclaim listing
            self.assertEqual(len(calls), 3)                                          # listing failed: no rebuild
            self.assertEqual(state['last_log_rotation']['table_space_reclaim']['status'], 'database_unavailable')
            self.assertEqual(state['last_log_rotation']['exit_code'], 1)
            self.assertEqual(state['last_log_rotation']['disk_used_percent_after'], 89)

    def test_log_rotation_only_runs_for_disk_pressure_in_maintenance_mode(self):
        from operations_actions import automatic_log_rotation
        for mode, disk in [('inspect', 95), ('unknown', 95), ('demo', 84), ('production', 50)]:
            self.assertFalse(automatic_log_rotation(dict(mode=mode), dict(disk_used_percent=disk),
                             {}, 1000, None, lambda: None, lambda event: None))

    def test_upgrade_retention_preserves_two_complete_and_other_files(self):
        from operations_actions import prune_upgrade_dumps
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dumps = []
            for number in range(5):
                folder = root / 'backups' / f'20261023T10000{number}.000000Z' / 'database'
                folder.mkdir(parents=True)
                dump = folder / 'taransvar.sql'
                dump.write_bytes(b'SQL\n-- Dump completed on today\n' if number < 4 else b'incomplete')
                (folder / 'config.backup').write_text('preserve')
                dumps.append(dump)
            result = prune_upgrade_dumps(root)
            self.assertEqual(result['removed'], 2)
            self.assertGreater(result['freed_bytes'], 0)
            self.assertEqual([p.exists() for p in dumps], [False, False, True, True, True])
            self.assertEqual(len(list(root.glob('backups/*/database/config.backup'))), 5)
            self.assertEqual(prune_upgrade_dumps(root)['removed'], 0)

    def test_upgrade_retention_counts_daily_folders_and_keeps_newest_by_time(self):
        import os
        from operations_actions import prune_upgrade_dumps
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Oldest first by write time, mixing both naming styles (dbserver1 2026-11-30).
            names = ['20261023T091834.318699Z', 'daily-1796063504', 'daily-1796150000']
            dumps = []
            for age, name in enumerate(names):
                dump = root / 'backups' / name / 'database' / 'taransvar.sql'
                dump.parent.mkdir(parents=True)
                dump.write_bytes(b'SQL\n-- Dump completed on today\n')
                os.utime(dump, (1000 + age, 1000 + age))
                dumps.append(dump)
            self.assertEqual(prune_upgrade_dumps(root)['removed'], 1)
            self.assertEqual([p.exists() for p in dumps], [False, True, True])
            result = prune_upgrade_dumps(root, keep=1)
            self.assertEqual((result['removed'], result['kept_newest']), (1, 1))
            self.assertEqual([p.exists() for p in dumps], [False, False, True])
            self.assertEqual(prune_upgrade_dumps(root, keep=0)['removed'], 0)  # never below one

    def test_automatic_cleanup_keeps_one_dump_only_at_critical_usage(self):
        import operations_actions as actions
        for after, expected in ((88.0, 2), (95.0, 1)):
            calls = []
            with patch.object(actions, 'pressure', return_value={'disk_used_percent': after}), \
                 patch.object(actions, 'prune_upgrade_dumps', side_effect=lambda keep: calls.append(keep) or {}):
                actions.automatic_log_rotation(dict(mode='demo'), dict(disk_used_percent=after), {}, 1000,
                                               lambda argv, timeout: {'exit_code': 0, 'output': ''},
                                               lambda: None, lambda event: None)
            self.assertEqual(calls, [expected])

    def test_table_space_reclaim_rebuilds_one_table_with_room_to_spare(self):
        import operations_actions as actions
        MB = 1024 * 1024
        listing = 'traffic\t%d\t%d\nbad-name\t1\t%d\nhackReport\t%d\t%d\n' % (84 * MB, 4928 * MB, 900 * MB, 2 * MB, 300 * MB)
        calls = []
        def runner(argv, timeout):
            calls.append(argv)
            if argv[-1].startswith('SELECT'):
                return {'exit_code': 0, 'output': listing}
            return {'exit_code': 0, 'output': 'taransvar.traffic\toptimize\tnote\tdoing recreate + analyze instead\n'
                                              'taransvar.traffic\toptimize\tstatus\tOK\n'}
        result = actions.reclaim_table_space(runner, 2300 * MB)
        self.assertEqual(result['status'], 'rebuilt')
        self.assertEqual(result['table'], 'traffic')
        self.assertEqual(calls[1], ['/usr/bin/mariadb', '-N', '-B', 'taransvar', '-e', 'OPTIMIZE TABLE `traffic`'])
        self.assertEqual(len(calls), 2)                     # one table per call

    def test_table_space_reclaim_needs_twice_live_size_plus_margin(self):
        import operations_actions as actions
        MB = 1024 * 1024
        calls = []
        def runner(argv, timeout):
            calls.append(argv)
            return {'exit_code': 0, 'output': 'traffic\t%d\t%d\n' % (1000 * MB, 4000 * MB)}
        result = actions.reclaim_table_space(runner, 2000 * MB)   # needs 2*1000 + 512 MB
        self.assertEqual(result['status'], 'insufficient_disk_for_rebuild')
        self.assertEqual(len(calls), 1)                            # listed, nothing rebuilt

    def test_table_space_reclaim_reports_failed_rebuild_and_unavailable_database(self):
        import operations_actions as actions
        listing = {'exit_code': 0, 'output': 'traffic\t1\t%d\n' % (300 * 1024 * 1024)}
        failed = lambda argv, timeout: listing if argv[-1].startswith('SELECT') else {'exit_code': 1, 'output': 'ERROR'}
        self.assertEqual(actions.reclaim_table_space(failed, 10 ** 12)['status'], 'rebuild_failed')
        down = lambda argv, timeout: {'exit_code': 1, 'output': ''}
        self.assertEqual(actions.reclaim_table_space(down, 10 ** 12)['status'], 'database_unavailable')

    def test_table_space_reclaim_only_runs_while_disk_stays_above_threshold(self):
        import operations_actions as actions
        for after, expected in ((80.0, 0), (88.0, 1)):
            calls = []
            with patch.object(actions, 'pressure', return_value={'disk_used_percent': after, 'disk_available_bytes': 1}), \
                 patch.object(actions, 'prune_upgrade_dumps', return_value={}), \
                 patch.object(actions, 'reclaim_table_space', side_effect=lambda run, available: calls.append(available) or {}):
                actions.automatic_log_rotation(dict(mode='demo'), dict(disk_used_percent=89), {}, 1000,
                                               lambda argv, timeout: {'exit_code': 0, 'output': ''},
                                               lambda: None, lambda event: None)
            self.assertEqual(len(calls), expected)

    def test_upgrade_retention_skips_active_upgrade_and_symlinks(self):
        import fcntl
        from operations_actions import prune_upgrade_dumps
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (root / 'upgrade.lock').open('w') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(prune_upgrade_dumps(root)['status'], 'upgrade_busy')
            link = root / 'linked'
            link.symlink_to(root, target_is_directory=True)
            self.assertEqual(prune_upgrade_dumps(link)['status'], 'unsafe_path')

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
