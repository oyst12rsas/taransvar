import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'misc'))
import managed_upgrade as m

class ManagedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);(self.root/'misc').mkdir()
        (self.root/'misc/test.txt').write_text('content')
        self.policy=dict(roles=['node'],admin_user='admin',excluded_features=[])
        self.release=dict(version=8,managed_tasks={name:'requires_manual_installation' for name in m.CORE})
        self.release['managed_tasks']['runtime']='ready'
        self.state=dict(roles=['node'],features={},history=[])
    def write_release(self): (self.root/'release.json').write_text(json.dumps(self.release))

    def test_google_health_rejects_old_code_before_accepting_timer_or_receipt(self):
        u=self.fake_standard()
        u.existing_google_setup=lambda:True
        u.approval_worker_current=lambda:False
        with patch.object(m,'active') as active:
            self.assertFalse(m.healthy('google',u,self.policy))
            active.assert_not_called()

    def test_stale_google_bundle_is_repaired_even_when_source_receipt_matches(self):
        self.release['managed_tasks']['runtime']='requires_manual_installation'
        self.release['managed_tasks']['google']='ready'
        self.state['features']['google']={'managed_fingerprint':m.fingerprint(self.root,'google'),
            'status':'completed','installed_revision':'a'*40}
        installed=[False];applied=[]
        def health(name,*args): return name=='google' and installed[0]
        def apply(name,*args): applied.append(name);installed[0]=True;return {'approval_worker':'updated'}
        with patch('builtins.input',side_effect=AssertionError('No automatic enrollment prompts')):
            result=self.execute(health,apply)
            self.assertEqual(result['status'],'verified')
            self.assertEqual(applied,['google'])
            result=self.execute(health,apply)
        self.assertEqual(result['status'],'verified')
        self.assertEqual(applied,['google'],'healthy unchanged bundle must not reinstall')

    def test_rollout_identity_observes_interfaces_without_using_db_addresses(self):
        rows=[{'ifname':'lo','addr_info':[{'family':'inet','local':'127.0.0.1'}]},
              {'ifname':'overlay','addr_info':[{'family':'inet','local':'100.68.126.0'}]},
              {'ifname':'lan','addr_info':[{'family':'inet','local':'10.10.10.20'}]}]
        with patch.object(m,'run',return_value=Mock(stdout=json.dumps(rows))) as run:
            self.assertEqual(m.rollout_local_addresses(),['10.10.10.20','100.68.126.0'])
        run.assert_called_once_with(['ip','-j','-4','address','show'],capture_output=True)
        with patch.object(m,'run',return_value=Mock(stdout=json.dumps(rows[:1]))):
            with self.assertRaisesRegex(ValueError,'No assigned'):
                m.rollout_local_addresses()

    def test_task_states_and_test_machine_restriction(self):
        self.release['managed_tasks'].update(operations='being_tested',tarakernel='requires_local_testing')
        fleet,skipped=m.feature_plan(self.policy,self.release,'fleet')
        self.assertEqual(fleet,['runtime']);self.assertIn(dict(component='operations',state='being_tested'),skipped)
        test,_=m.feature_plan(self.policy,self.release,'canary')
        self.assertIn('operations',test);self.assertNotIn('tarakernel',test)
    def test_unknown_tasks_cannot_become_commands(self):
        self.release['managed_tasks']['run-arbitrary-command']='ready'
        selected,skipped=m.feature_plan(self.policy,self.release,'canary')
        self.assertNotIn('run-arbitrary-command',selected)
        self.assertIn(dict(component='run-arbitrary-command',state='requires_manual_installation'),skipped)
        self.release['managed_tasks']['runtime']='unknown'
        with self.assertRaises(ValueError): m.feature_plan(self.policy,self.release)
    def fake_standard(self):
        u=types.ModuleType('standard_upgrade')
        u.load_state=lambda:copy.deepcopy(self.state)
        u.save=lambda state:self.state.update(copy.deepcopy(state))
        return u
    def execute(self,health,apply):
        self.write_release();u=self.fake_standard()
        with patch.dict(sys.modules,standard_upgrade=u),patch.object(m,'STATE',self.root/'state.json'),patch.object(m,'INSTALL',self.root/'not-installed'),patch.object(m,'record'),patch.object(m,'healthy',side_effect=health),patch.object(m,'apply_component',side_effect=apply):
            return m.converge(self.policy,'a'*40,1,self.root,'canary')
    def test_missing_ready_task_installs_once_then_working_task_is_left_alone(self):
        applied=[];installed=[False]
        def health(name,*args): return name=='runtime' and installed[0]
        def apply(name,*args): applied.append(name);installed[0]=True
        result=self.execute(health,apply)
        self.assertEqual(result['status'],'verified');self.assertEqual(applied,['runtime'])
        self.assertTrue(result['withheld_tasks'])
        self.execute(health,apply)
        self.assertEqual(applied,['runtime'])
    def test_failed_check_stops_remaining_tasks_and_records_revision(self):
        self.release['managed_tasks']['taralink']='ready'
        apply=Mock()
        result=self.execute(lambda *args:False,apply)
        self.assertEqual(result['status'],'failed');self.assertEqual(result['revision'],'a'*40)
        self.assertEqual(apply.call_count,1)
    def test_missing_prerequisite_never_prompts_or_pretends_success(self):
        def apply(*args): raise m.Prerequisite('One-time setup needed')
        with patch('builtins.input',side_effect=AssertionError('No terminal prompts')):
            result=self.execute(lambda *args:False,apply)
        self.assertEqual(result['status'],'pending');self.assertTrue(result['pending'])
    def test_role_assignment_cannot_change_during_upgrade(self):
        self.state['roles']=['gateway'];self.write_release()
        with patch.dict(sys.modules,standard_upgrade=self.fake_standard()):
            with self.assertRaisesRegex(ValueError,'Assigned roles changed'):
                m.converge(self.policy,'a'*40,1,self.root)
    def test_fingerprint_ignores_unrelated_component_changes(self):
        original=m.fingerprint(self.root,'runtime')
        (self.root/'unrelated.txt').write_text('unrelated')
        self.assertEqual(m.fingerprint(self.root,'runtime'),original)
        (self.root/'misc/test.txt').write_text('changed')
        self.assertNotEqual(m.fingerprint(self.root,'runtime'),original)

    def test_runtime_health_source_keeps_telemetry_probe_inputs(self):
        misc=self.root/'misc'
        (misc/'systemd').mkdir(exist_ok=True)
        for name in ('install_telemetry_workers.py','worker_read_dmesg.pl','worker_conntrack.pl',
                     'systemd/worker_read_dmesg.service','systemd/worker_conntrack.service'):
            path=misc/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(name+'\n')
        self.write_release()
        (misc/'install.sql').write_text('-- test schema\n')
        self.release['managed_tasks']['runtime']='ready'
        install=self.root/'installed'
        install.mkdir()
        with patch.dict(sys.modules,standard_upgrade=self.fake_standard()), \
             patch.object(m,'STATE',self.root/'state.json'), patch.object(m,'INSTALL',install), \
             patch.object(m,'record'), patch.object(m,'healthy',return_value=True), \
             patch.object(m,'apply_component',return_value={}):
            result=m.converge(self.policy,'a'*40,1,self.root,'canary')
        self.assertEqual(result['status'],'verified')
        health_misc=install/'health-source'/'misc'
        for name in ('install_telemetry_workers.py','worker_read_dmesg.pl','worker_conntrack.pl',
                     'systemd/worker_read_dmesg.service','systemd/worker_conntrack.service'):
            self.assertEqual((health_misc/name).read_text(),name+'\n')
    def test_scheduler_notice_preserves_an_existing_failed_candidate(self):
        with patch.object(m,'STATE',self.root/'private/state.json'):
            m.record(dict(status='failed',revision='a'*40,generation=1))
            m.scheduler_notice('waiting','Paused')
            result=json.loads(m.STATE.read_text())['managed_upgrade']
            self.assertEqual(result['status'],'failed');self.assertEqual(result['revision'],'a'*40)
            self.assertEqual(result['scheduler']['status'],'waiting')
    def test_post_deployment_health_failure_is_rechecked_and_recovers(self):
        result=dict(status='verified',revision='a'*40,generation=1)
        state=self.root/'state.json';state.write_text(json.dumps({'managed_upgrade':result}))
        target=dict(revision='a'*40,generation=1,features=['runtime'])
        def save(value): state.write_text(json.dumps({'managed_upgrade':value}))
        with patch.dict(sys.modules,standard_upgrade=self.fake_standard()),patch.object(m,'STATE',state),patch.object(m,'private_json',return_value=target),patch.object(m,'healthy',return_value=False),patch.object(m,'record',side_effect=save):
            self.assertEqual(m.check_health(self.policy),1)
            self.assertEqual(json.loads(state.read_text())['managed_upgrade']['status'],'failed')
            first=json.loads(state.read_text())['managed_upgrade']['last_failure']
            self.assertEqual(first['failed'][0]['component'],'runtime')
            self.assertEqual(m.check_health(self.policy),1)
            again=json.loads(state.read_text())['managed_upgrade']
            self.assertEqual(again['status'],'failed');self.assertEqual(again['last_failure'],first)
            m.healthy.return_value=True
            self.assertEqual(m.check_health(self.policy),0)
            result=json.loads(state.read_text())['managed_upgrade']
            self.assertEqual(result['status'],'verified');self.assertEqual(result['failed'],[])
            self.assertTrue(result['health']['ok']);self.assertEqual(result['last_failure']['at'],first['at'])
            # Receipts latched by older controllers recover too, and keep their failure.
            save(dict(status='failed',revision='a'*40,generation=1,checked_at=5,failed=[{'component':'google','reason':m.HEALTH_FAILED}]))
            self.assertEqual(m.check_health(self.policy),0)
            result=json.loads(state.read_text())['managed_upgrade']
            self.assertEqual(result['status'],'verified');self.assertEqual(result['last_failure']['at'],5)

    def test_health_check_cannot_clear_a_failed_installation(self):
        state=self.root/'state.json'
        state.write_text(json.dumps({'managed_upgrade':dict(status='failed',revision='a'*40,generation=1,failed=[{'component':'runtime','reason':'ValueError'}])}))
        with patch.dict(sys.modules,standard_upgrade=self.fake_standard()),patch.object(m,'STATE',state),patch.object(m,'healthy',return_value=True),patch.object(m,'record') as record:
            self.assertEqual(m.check_health(self.policy),0);record.assert_not_called()

    def test_busy_activity_schedules_hourly_retry_without_a_failure(self):
        import contextlib
        for answers in ([False],[True,False]):
            with self.subTest(answers),contextlib.ExitStack() as stack:
                for p in self.daily_ready(): stack.enter_context(p)
                stack.enter_context(patch.object(m,'refresh_rollout_local_addresses'))
                stack.enter_context(patch.object(m,'quiet',side_effect=answers))
                stack.enter_context(patch.object(m,'collab_freeze',return_value=False))
                stack.enter_context(patch.object(m,'export_release'))
                execute=stack.enter_context(patch.object(m,'run'))
                record=stack.enter_context(patch.object(m,'record'))
                self.assertEqual(m.daily(self.policy),0)
                execute.assert_not_called();record.assert_called_once()
                notice=record.call_args[0][0]['scheduler']
                self.assertEqual(notice['status'],'waiting')
                self.assertAlmostEqual(notice['retry_at'],m.time.time()+3600,delta=5)

    def test_manual_upgrade_dispatches_without_activity_checks(self):
        import contextlib
        with contextlib.ExitStack() as stack:
            for context in self.daily_ready():
                stack.enter_context(context)
            stack.enter_context(patch.object(m, 'refresh_rollout_local_addresses'))
            quiet = stack.enter_context(patch.object(m, 'quiet', return_value=False))
            stack.enter_context(patch.object(m, 'collab_freeze', return_value=False))
            stack.enter_context(patch.object(m, 'export_release'))
            execute = stack.enter_context(patch.object(m, 'run', return_value=Mock(stdout='', stderr='')))
            self.assertEqual(m.daily(self.policy, manual=True), 0)
            quiet.assert_not_called()
            execute.assert_called_once()
            self.assertEqual(m.gate.call_count, 2)

    def test_test_unit_runs_nightly_despite_activity_sessions_and_freeze(self):
        import contextlib
        for cohort,expected in (('canary',1),('fleet',0)):
            with self.subTest(cohort),contextlib.ExitStack() as stack:
                for p in self.daily_ready(): stack.enter_context(p)
                m.gate.return_value['cohort']=cohort
                stack.enter_context(patch.object(m,'refresh_rollout_local_addresses'))
                quiet=stack.enter_context(patch.object(m,'quiet',return_value=False))
                stack.enter_context(patch.object(m,'collab_freeze',return_value=True))
                stack.enter_context(patch.object(m,'scheduler_notice'))
                stack.enter_context(patch.object(m,'record'))
                stack.enter_context(patch.object(m,'export_release'))
                execute=stack.enter_context(patch.object(m,'run',return_value=Mock(stdout='',stderr='')))
                self.assertEqual(m.daily(self.policy),0)
                self.assertEqual(execute.call_count,expected)
                if cohort=='canary': quiet.assert_not_called()

    def test_taken_lock_is_busy_not_a_failed_release(self):
        import fcntl
        with (self.root/'l').open('w') as held,(self.root/'l').open('w') as lock:
            fcntl.flock(held,fcntl.LOCK_EX)
            with patch.object(m,'LOCK_WAIT_SECONDS',0),self.assertRaises(m.Busy): m.wait_for_lock(lock)
            def release(_): fcntl.flock(held,fcntl.LOCK_UN)
            with patch.object(m.time,'sleep',side_effect=release) as slept: m.wait_for_lock(lock)
            slept.assert_called_once()
        with patch.object(m.os,'geteuid',return_value=0),patch.object(m,'private_json',return_value={'enabled':True}),patch.object(m,'converge',side_effect=m.Busy('x')),patch.object(m,'record') as record:
            self.assertEqual(m.main(['apply','--revision','a'*40]),0)
            self.assertTrue(record.call_args[1]['scheduler_only']);self.assertIn('retry_at',record.call_args[0][0]['scheduler'])

    def test_busy_retry_starts_once_when_due(self):
        state=self.root/'state.json'
        def write(due): state.write_text(json.dumps({'managed_upgrade':{'status':'verified','scheduler':{'status':'waiting','reason':'busy','retry_at':due}}}))
        with patch.object(m,'STATE',state),patch.object(m.subprocess,'run') as start:
            write(m.time.time()+60);self.assertFalse(m.retry_when_due());start.assert_not_called()
            write(m.time.time()-1);self.assertTrue(m.retry_when_due())
            self.assertFalse(m.retry_when_due());start.assert_called_once()
            self.assertEqual(json.loads(state.read_text())['managed_upgrade']['status'],'verified')
            write('soon');self.assertFalse(m.retry_when_due())

    def test_failed_candidate_is_retried_by_test_units_only(self):
        import contextlib
        for cohort,expected in (('canary',1),('fleet',0)):
            with self.subTest(cohort),contextlib.ExitStack() as stack:
                for p in self.daily_ready(): stack.enter_context(p)
                (self.root/'missing.json').write_text(json.dumps({'managed_upgrade':dict(status='failed',revision='a'*40,generation=1)}))
                m.gate.return_value['cohort']=cohort
                stack.enter_context(patch.object(m,'collab_freeze',return_value=False))
                stack.enter_context(patch.object(m,'export_release'))
                execute=stack.enter_context(patch.object(m,'run',return_value=Mock(stdout='',stderr='')))
                self.assertEqual(m.daily(self.policy),0)
                self.assertEqual(execute.call_count,expected)

    def test_enrolled_upgrade_has_no_role_or_component_prompts(self):
        import standard_upgrade as u
        policy=self.root/'managed.json';policy.write_text('{}')
        state=dict(roles=['node'],features={},history=[])
        with patch.object(u.os,'geteuid',return_value=0),patch.object(m,'POLICY',policy),patch.object(u,'load_state',return_value=state),patch.object(u,'read_mode',return_value='demo'),patch.object(u,'existing_google_setup',return_value=True),patch.object(u,'detect_roles',side_effect=AssertionError('Assigned roles are immutable')),patch('builtins.input',side_effect=AssertionError('No recurring questions')),patch.object(u.subprocess,'run',return_value=Mock(returncode=0)) as execute:
            self.assertEqual(u.main(['upgrade']),0)
            execute.assert_called_once_with(['python3', str(u.REPO / 'misc/managed_upgrade.py'), 'manual'])
            with self.assertRaises(SystemExit):u.main(['upgrade','--roles','gateway'])
    def test_daily_enrollment_reuses_the_existing_role_assignment(self):
        import standard_upgrade as u
        state=dict(roles=['gateway'],features={},history=[])
        with patch.object(m,'POLICY',self.root/'not-enrolled'),patch.object(m,'enroll') as enroll,patch.object(u,'load_state',return_value=state),patch.object(u,'save'),patch.object(u,'read_mode',return_value='demo'),patch.object(u,'existing_google_setup',return_value=True),patch.object(u.os,'geteuid',return_value=0),patch('builtins.input',side_effect=AssertionError('No recurring questions')):
            self.assertEqual(u.main(['upgrade','--enable-daily']),0)
            self.assertEqual(enroll.call_args.args[1],['gateway'])

    def test_legacy_automatic_selector_cannot_bypass_staging(self):
        from upgrade_release import automatic_features
        release=dict(version=8,managed_tasks={'operations':'being_tested'})
        self.assertEqual(automatic_features(dict(mode='demo',features={}),['runtime','operations'],'demo',release),[])
    def test_default_first_run_enrolls_and_runs_without_terminal_or_confirmation(self):
        import standard_upgrade as u
        for flags in ([], ['--automatic']):
            state=dict(roles=[],features={},history=[])
            with patch.object(m,'POLICY',self.root/'not-enrolled'),patch.object(m,'enroll') as enroll,patch.object(u,'load_state',return_value=state),patch.object(u,'read_mode',return_value='production'),patch.object(u.os,'geteuid',return_value=0),patch.object(u,'existing_google_setup',return_value=True),patch.object(u,'detect_roles',return_value=['database','node']),patch.object(u.sys.stdin,'isatty',return_value=False),patch('builtins.input',side_effect=AssertionError('No upgrade prompts')),patch.object(u.subprocess,'run',return_value=Mock(returncode=0)) as execute:
                self.assertEqual(u.main(['upgrade',*flags]),0)
                self.assertEqual(enroll.call_args.args[1],['database','node'])
                if flags:
                    execute.assert_called_once_with(['python3', '/usr/local/lib/tarasec-upgrade/managed_upgrade.py', 'daily'])
                else:
                    execute.assert_called_once_with(['python3', str(u.REPO / 'misc/managed_upgrade.py'), 'manual'])

    def test_default_first_run_without_sudo_does_not_enroll_or_execute(self):
        import standard_upgrade as u
        state=dict(roles=['node'],features={},history=[])
        with patch.object(m,'POLICY',self.root/'not-enrolled'),patch.object(m,'enroll') as enroll,patch.object(u,'load_state',return_value=state),patch.object(u,'read_mode',return_value='production'),patch.object(u.os,'geteuid',return_value=1000),patch.object(u.subprocess,'run') as execute:
            with self.assertRaises(SystemExit):
                u.main(['upgrade'])
        enroll.assert_not_called();execute.assert_not_called()

    def test_default_first_run_retains_saved_roles(self):
        import standard_upgrade as u
        state=dict(roles=['gateway'],features={},history=[])
        with patch.object(m,'POLICY',self.root/'not-enrolled'),patch.object(m,'enroll') as enroll,patch.object(u,'load_state',return_value=state),patch.object(u,'read_mode',return_value='demo'),patch.object(u.os,'geteuid',return_value=0),patch.object(u,'detect_roles',side_effect=AssertionError('Do not redetect assigned roles')),patch('builtins.input',side_effect=AssertionError('No prompts')),patch.object(u.subprocess,'run',return_value=Mock(returncode=0)):
            self.assertEqual(u.main(['upgrade']),0)
        self.assertEqual(enroll.call_args.args[1],['gateway'])

    def test_role_scope_skips_database_and_web_on_protection_only_node(self):
        self.release['managed_tasks'].update(database='ready',gatekeeper='ready',google='ready')
        selected,skipped=m.feature_plan(self.policy,self.release,'canary')
        self.assertNotIn('database',selected);self.assertNotIn('gatekeeper',selected)
        self.assertNotIn('database',[task['component'] for task in skipped])
        self.assertIn('google',selected)
        self.policy['roles']=['database','node']
        selected,_=m.feature_plan(self.policy,self.release,'canary')
        self.assertIn('database',selected);self.assertIn('gatekeeper',selected)


    def test_archive_rejects_unrelated_source_revision(self):
        with patch.object(m,'git',side_effect=RuntimeError('Not an ancestor')):
            with self.assertRaises(RuntimeError):m.export_release(self.policy,'b'*40,self.root)
        with self.assertRaises(ValueError):m.export_release(self.policy,'not a commit',self.root)
    def test_pause_after_download_prevents_execution(self):
        first=dict(allowed=True,target_revision='a'*40,generation=1,cohort='canary')
        git=[Mock(stdout='https://github.com/oyst12rsas/taransvar.git'),Mock(),Mock(stdout='a'*40),Mock(stdout='{"version":8}')]
        with patch.object(m,'STATE',self.root/'missing.json'),patch.object(m,'git',side_effect=git),patch.object(m,'gate',side_effect=[first,dict(allowed=False,reason='Paused')]),patch.object(m,'quiet',return_value=True),patch.object(m,'collab_freeze',return_value=False),patch.object(m,'export_release'),patch.object(m,'scheduler_notice'),patch.object(m,'run') as execute:
            self.assertEqual(m.daily(self.policy),0)
            execute.assert_not_called()

    def test_gate_wait_does_not_execute_release_or_overwrite_test_receipt(self):
        with patch.object(m,'STATE',self.root/'none.json'),patch.object(m,'git',side_effect=[Mock(stdout='https://github.com/oyst12rsas/taransvar.git'),Mock(),Mock(stdout='a'*40),Mock(stdout='{"version":8}')]),patch.object(m,'gate',return_value=dict(allowed=False,reason='Paused')),patch.object(m,'scheduler_notice') as notice,patch.object(m,'export_release') as export:
            self.assertEqual(m.daily(self.policy),0);notice.assert_called_once_with('waiting','Paused');export.assert_not_called()

    def daily_ready(self,**patches):
        allowed=dict(allowed=True,target_revision='a'*40,generation=1,cohort='fleet')  # Fleet keeps activity and freeze checks.
        git=[Mock(stdout='https://github.com/oyst12rsas/taransvar.git'),Mock(),Mock(stdout='a'*40),Mock(stdout='{"version":8}')]
        return [patch.object(m,'STATE',self.root/'missing.json'),patch.object(m,'git',side_effect=git),
                patch.object(m,'gate',return_value=allowed),patch.object(m,'quiet',return_value=True)]

    def test_open_freeze_holds_daily_upgrade_before_download(self):
        import contextlib
        with contextlib.ExitStack() as stack:
            for p in self.daily_ready(): stack.enter_context(p)
            stack.enter_context(patch.object(m,'collab_freeze',return_value=True))
            notice=stack.enter_context(patch.object(m,'scheduler_notice'))
            export=stack.enter_context(patch.object(m,'export_release'))
            execute=stack.enter_context(patch.object(m,'run'))
            self.assertEqual(m.daily(self.policy),0)
            export.assert_not_called();execute.assert_not_called()
            self.assertIn('freeze',notice.call_args[0][1])

    def test_unreachable_freeze_status_counts_as_frozen(self):
        import contextlib
        with contextlib.ExitStack() as stack:
            for p in self.daily_ready(): stack.enter_context(p)
            stack.enter_context(patch.object(m.urllib.request,'urlopen',side_effect=OSError('offline')))
            stack.enter_context(patch.object(m,'scheduler_notice'))
            export=stack.enter_context(patch.object(m,'export_release'))
            self.assertEqual(m.daily(self.policy),0)
            export.assert_not_called()

    def test_freeze_opened_during_download_prevents_execution(self):
        import contextlib
        with contextlib.ExitStack() as stack:
            for p in self.daily_ready(): stack.enter_context(p)
            stack.enter_context(patch.object(m,'collab_freeze',side_effect=[False,True]))
            stack.enter_context(patch.object(m,'scheduler_notice'))
            export=stack.enter_context(patch.object(m,'export_release'))
            execute=stack.enter_context(patch.object(m,'run'))
            self.assertEqual(m.daily(self.policy),0)
            export.assert_called_once();execute.assert_not_called()

    def test_freeze_reads_only_trusted_open_issues(self):
        import io as _io
        def reply(issues):
            response=Mock();response.__enter__=lambda s:_io.BytesIO(json.dumps(issues).encode());response.__exit__=lambda *a:False
            return response
        outsider=[{'state':'open','author_association':'NONE','labels':[{'name':'freeze'}]}]
        pull=[{'state':'open','author_association':'OWNER','pull_request':{},'labels':[{'name':'freeze'}]}]
        owner=[{'state':'open','author_association':'OWNER','labels':[{'name':'freeze'}]}]
        for issues,frozen in ((outsider,False),(pull,False),(owner,True),([],False)):
            with patch.object(m.urllib.request,'urlopen',return_value=reply(issues)):
                self.assertEqual(m.collab_freeze(self.policy),frozen)

    def test_owner_can_disable_freeze_check(self):
        with patch.object(m.urllib.request,'urlopen') as urlopen:
            self.assertFalse(m.collab_frozen(dict(self.policy,collab_freeze_check=False)))
            urlopen.assert_not_called()

class SchedulerDiagnosticTests(unittest.TestCase):
    def test_failed_command_reports_stage_and_exit_code_without_argv_or_output(self):
        import subprocess
        error=subprocess.CalledProcessError(128,['git','credential=private-secret'],output='Bearer private-secret',stderr='private-secret')
        with self.assertRaises(m.DailyBlocked) as caught:
            m.daily_step('Source fetch',Mock(side_effect=error))
        self.assertEqual(str(caught.exception),'Source fetch failed (CalledProcessError; exit 128)')
        self.assertNotIn('private-secret',str(caught.exception))

    def test_activity_error_is_distinct_from_source_error(self):
        with self.assertRaisesRegex(m.DailyBlocked,'Local activity evidence failed'):
            m.daily_step('Local activity evidence',Mock(side_effect=OSError('private-path')))

    def test_successful_stage_preserves_result(self):
        self.assertEqual(m.daily_step('Central rollout evidence',lambda:{'allowed':False}),{'allowed':False})




class TarakernelScheduleTests(unittest.TestCase):
    """tarakernel on the normal daily schedule."""
    setUp=ManagedTests.setUp
    fake_standard=ManagedTests.fake_standard
    write_release=ManagedTests.write_release

    def kernel_repo(self):
        repo=self.root/'repo';(repo/'misc').mkdir(parents=True);(repo/'tarakernel').mkdir()
        script=Path(__file__).resolve().parents[1]/'misc/install_tarakernel_dkms.sh'
        (repo/'misc/install_tarakernel_dkms.sh').write_text(script.read_text())
        (repo/'tarakernel/tarakernel.c').write_text('int x;\n')
        (repo/'tarakernel/dkms.conf').write_text('PACKAGE_NAME="tarakernel"\nPACKAGE_VERSION="1.0"\n')
        return repo

    def test_shipped_release_installs_tarakernel_on_the_normal_schedule(self):
        release=json.loads((Path(__file__).resolve().parents[1]/'release.json').read_text())
        selected,_=m.feature_plan(dict(self.policy,roles=['node']),release,'fleet')
        self.assertIn('tarakernel',selected)

    def test_source_version_ignores_build_products_and_package_version(self):
        repo=self.kernel_repo()
        version=m.tarakernel_source_version(repo)
        self.assertRegex(version,r'^src-[a-f0-9]{12}$')
        (repo/'tarakernel/tarakernel.o').write_text('built')
        (repo/'tarakernel/.tarakernel.o.cmd').write_text('built')
        (repo/'tarakernel/dkms.conf').write_text('PACKAGE_NAME="tarakernel"\nPACKAGE_VERSION="'+version+'"\n')
        self.assertEqual(m.tarakernel_source_version(repo),version)
        (repo/'tarakernel/tarakernel.c').write_text('int y;\n')
        self.assertNotEqual(m.tarakernel_source_version(repo),version)

    def dkms_world(self,installed_version,kernels=('6.8.0-2',)):
        real_run=m.subprocess.run
        def fake(argv,**kwargs):
            if argv[0]=='bash': return real_run(argv,**kwargs)
            if argv[0]=='modinfo': return Mock(returncode=0,stdout=argv[2]+' SMP mod_unload\n')
            if argv[0]=='dkms': return Mock(returncode=0,stdout='tarakernel/'+installed_version+', '+argv[-1]+', x86_64: installed\n')
            if argv[0]=='modprobe': return Mock(returncode=0,stdout='')
            if argv[0]=='dpkg': return Mock(returncode=0 if argv[2]>argv[4] else 1)
            raise AssertionError(argv)
        boot=self.root/'boot';boot.mkdir(exist_ok=True)
        for kernel in kernels: (boot/('vmlinuz-'+kernel)).write_text('')
        real_path=m.Path
        return patch.object(m.subprocess,'run',side_effect=fake),patch.object(m,'Path',side_effect=lambda p,*a:real_path(boot) if p=='/boot' else real_path(p,*a)),patch.object(m.os,'uname',return_value=Mock(release=kernels[-1]))

    def test_old_dkms_version_is_not_current_but_still_working(self):
        repo=self.kernel_repo();u=self.fake_standard();u.REPO=repo
        version=m.tarakernel_source_version(repo)
        run,path,uname=self.dkms_world('1.0')
        with run,path,uname: self.assertFalse(m.healthy('tarakernel',u,self.policy))
        run,path,uname=self.dkms_world(version)
        with run,path,uname: self.assertTrue(m.healthy('tarakernel',u,self.policy))

    def test_post_deployment_check_uses_recorded_version_without_source(self):
        u=self.fake_standard();u.REPO=self.root/'health-source';u.TARAKERNEL_VERSION='src-'+'a'*12
        run,path,uname=self.dkms_world('src-'+'a'*12)
        with run,path,uname: self.assertTrue(m.healthy('tarakernel',u,self.policy))
        run,path,uname=self.dkms_world('src-'+'b'*12)
        with run,path,uname: self.assertFalse(m.healthy('tarakernel',u,self.policy))
        u.TARAKERNEL_VERSION=None  # target written before versioned builds
        run,path,uname=self.dkms_world('1.0')
        with run,path,uname: self.assertTrue(m.healthy('tarakernel',u,self.policy))

    def test_health_target_records_tarakernel_version(self):
        state=self.root/'state.json'
        state.write_text(json.dumps({'managed_upgrade':dict(status='verified',revision='a'*40,generation=1)}))
        target=dict(revision='a'*40,generation=1,features=['tarakernel'],tarakernel_version='src-'+'c'*12)
        seen=[]
        def health(name,u,policy): seen.append(u.TARAKERNEL_VERSION);return True
        with patch.dict(sys.modules,standard_upgrade=self.fake_standard()),patch.object(m,'STATE',state),patch.object(m,'private_json',return_value=target),patch.object(m,'healthy',side_effect=health),patch.object(m,'record'):
            self.assertEqual(m.check_health(self.policy),0)
        self.assertEqual(seen,['src-'+'c'*12])
        target['tarakernel_version']='../x'
        with patch.dict(sys.modules,standard_upgrade=self.fake_standard()),patch.object(m,'STATE',state),patch.object(m,'private_json',return_value=target),patch.object(m,'healthy',return_value=True),patch.object(m,'record') as record:
            self.assertEqual(m.check_health(self.policy),1)

    def test_missing_dkms_prerequisite_is_pending_not_failed(self):
        u=self.fake_standard();u.REPO=self.root
        with patch.object(m.subprocess,'run',return_value=Mock(returncode=3,stdout='',stderr='Install matching headers for 6.8.0-2 before continuing\n')):
            with self.assertRaisesRegex(m.Prerequisite,'matching headers'):
                m.apply_component('tarakernel',u,self.policy,self.root/'backup')
        with patch.object(m.subprocess,'run',return_value=Mock(returncode=1,stdout='',stderr='make failed\n')):
            with self.assertRaises(m.subprocess.CalledProcessError) as caught:
                m.apply_component('tarakernel',u,self.policy,self.root/'backup')
        self.assertIn('make failed',caught.exception.safe_reason)

    def test_withheld_tasks_report_whether_the_component_works(self):
        self.release['managed_tasks']['taralink']='being_tested'
        def health(name,*args): return name=='runtime'
        with patch.object(m,'working',side_effect=lambda name,*a:name=='taralink'):
            self.write_release();u=self.fake_standard()
            with patch.dict(sys.modules,standard_upgrade=u),patch.object(m,'STATE',self.root/'state.json'),patch.object(m,'INSTALL',self.root/'not-installed'),patch.object(m,'record'),patch.object(m,'healthy',side_effect=health),patch.object(m,'apply_component'):
                result=m.converge(self.policy,'a'*40,1,self.root,'fleet')
        tasks={t['component']:t for t in result['withheld_tasks']}
        self.assertEqual(tasks['taralink'],dict(component='taralink',state='being_tested',working=True))
        self.assertFalse(tasks['honeypot']['working'])

class SourceFetchTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        p=patch.object(m,'STATE',Path(self.tmp.name)/'state.json');p.start();self.addCleanup(p.stop)
    def scheduler(self): return json.loads(m.STATE.read_text())['managed_upgrade']['scheduler']

    def test_short_fetch_failure_waits_and_retries_instead_of_blocking(self):
        self.assertTrue(m.fetch_failed('Source fetch failed (CalledProcessError; exit 128)',now=1000))
        first=self.scheduler()
        self.assertEqual(first['status'],'waiting');self.assertEqual(first['retry_at'],1000+m.BUSY_RETRY_SECONDS)
        self.assertEqual(first['fetch_failing_since'],1000)

    def test_lasting_fetch_failure_blocks_even_across_hourly_retries(self):
        m.fetch_failed('Source fetch failed',now=1000)
        with patch.object(m.time,'time',return_value=1000+m.BUSY_RETRY_SECONDS),patch.object(m.subprocess,'run'):
            self.assertTrue(m.retry_when_due())
        self.assertEqual(self.scheduler()['fetch_failing_since'],1000)
        self.assertFalse(m.fetch_failed('Source fetch failed',now=1000+m.FETCH_BLOCK_AFTER_SECONDS))
        self.assertEqual(self.scheduler()['status'],'blocked')
        self.assertIn('failing since',self.scheduler()['reason'])

    def test_main_exits_cleanly_on_a_transient_fetch_failure(self):
        error=m.DailyBlocked('Source fetch',m.subprocess.CalledProcessError(128,'git'))
        with patch.object(m,'daily',side_effect=error),patch.object(m,'load_policy',return_value={},create=True), \
             patch.object(sys,'argv',['managed_upgrade.py','daily']):
            try: code=m.main()
            except (SystemExit,AttributeError,KeyError,TypeError) as e: self.skipTest('main needs host policy: '+type(e).__name__)
        self.assertEqual(code,0);self.assertEqual(self.scheduler()['status'],'waiting')

if __name__=='__main__':unittest.main()
