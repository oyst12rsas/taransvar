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

    def test_enrolled_timer_without_run_record_becomes_actionable_deployment_issue(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            enrollment=root/'etc/tarasec/managed-upgrade.json'; enrollment.parent.mkdir(parents=True)
            enrollment.write_text('{"enabled":true}')
            snapshot=root/'var/lib/tarasec/upgrade/automatic-status.json'; snapshot.parent.mkdir(parents=True)
            snapshot.write_text(json.dumps({'checked_at':1000,'enrolled':True,'timer_active':'active',
                'timer_enabled':'enabled','service_active':'inactive','service_result':'success',
                'scheduler_status':'unknown'}))
            units={
                'tarasec-managed-upgrade.timer':'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n',
                'tarasec-managed-upgrade.service':'LoadState=loaded\nActiveState=inactive\nResult=success\n'}
            result=self.inspect(root,'',units)
            self.assertIn('managed_upgrade_run_missing_or_stale',result['findings'])
            self.assertEqual(result['automatic_upgrade']['scheduler_status'],'unknown')

    def test_recent_reported_wait_reason_is_not_misreported_as_missing_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            enrollment=root/'etc/tarasec/managed-upgrade.json'; enrollment.parent.mkdir(parents=True)
            enrollment.write_text('{"enabled":true}')
            snapshot=root/'var/lib/tarasec/upgrade/automatic-status.json'; snapshot.parent.mkdir(parents=True)
            snapshot.write_text(json.dumps({'checked_at':1000,'enrolled':True,'last_run_age_seconds':4000,
                'scheduler_status':'waiting','scheduler_check_age_seconds':300,'scheduler_reason':'Quiet window'}))
            units={'tarasec-managed-upgrade.timer':'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n'}
            result=self.inspect(root,'',units)
            self.assertNotIn('managed_upgrade_run_missing_or_stale',result['findings'])
            self.assertEqual(result['automatic_upgrade']['scheduler_reason'],'Quiet window')

    def test_recent_enrollment_waits_for_first_run_before_creating_issue(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            enrollment=root/'etc/tarasec/managed-upgrade.json'; enrollment.parent.mkdir(parents=True)
            enrollment.write_text('{"enabled":true}')
            snapshot=root/'var/lib/tarasec/upgrade/automatic-status.json'; snapshot.parent.mkdir(parents=True)
            snapshot.write_text(json.dumps({'checked_at':1000,'enrolled':True,'enrollment_age_seconds':600,
                'timer_active':'active','timer_enabled':'enabled','scheduler_status':'unknown'}))
            units={'tarasec-managed-upgrade.timer':'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n'}
            result=self.inspect(root,'',units)
            self.assertNotIn('managed_upgrade_run_missing_or_stale',result['findings'])

    def test_stale_monitor_report_becomes_its_own_issue(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            enrollment=root/'etc/tarasec/managed-upgrade.json'; enrollment.parent.mkdir(parents=True)
            enrollment.write_text('{"enabled":true}')
            snapshot=root/'var/lib/tarasec/upgrade/automatic-status.json'; snapshot.parent.mkdir(parents=True)
            snapshot.write_text(json.dumps({'checked_at':500,'enrolled':True,'last_run_age_seconds':1000}))
            units={'tarasec-upgrade-monitor.timer':'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n',
                'tarasec-managed-upgrade.timer':'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n'}
            result=self.inspect(root,'',units)
            self.assertIn('automatic_upgrade_monitor_report_stale',result['findings'])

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
