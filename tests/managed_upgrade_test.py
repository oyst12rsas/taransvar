import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import os
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'misc'))
import managed_upgrade as m

if os.geteuid() == 0 and not os.environ.get('CI'):
    # As root some of these reach the real apt-get and installers of this machine.
    raise unittest.SkipTest('Run as a normal user: as root these tests change this machine')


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

    def test_google_health_failure_says_which_check_failed(self):
        import time as _time
        with tempfile.TemporaryDirectory() as directory:
            u=types.SimpleNamespace(existing_google_setup=lambda:True,approval_worker_current=lambda:True,
                                    REPO=Path(directory),APPROVAL_WORKER_FILES=(),node_coordinator_active=lambda:False)
            with patch.object(m,'active',return_value=False):
                self.assertFalse(m.healthy('google',u,{}))
            self.assertEqual(m.HEALTH_DETAIL['google'],'neither tarasec-node-coordinator.service nor tarasec-agent-approvals.timer active')
            stale=json.dumps({'checked_at':_time.time()-900,'approval_service':'connected'})
            with patch.object(m,'active',return_value=True), patch.object(m.Path,'read_text',return_value=stale):
                self.assertFalse(m.healthy('google',u,{}))
            self.assertRegex(m.HEALTH_DETAIL['google'],r'agent-status.json is 9\d\ds old')
            fresh=json.dumps({'checked_at':_time.time(),'approval_service':'connected'})
            with patch.object(m,'active',return_value=True), patch.object(m.Path,'read_text',return_value=fresh):
                self.assertTrue(m.healthy('google',u,{}))
            self.assertNotIn('google',m.HEALTH_DETAIL)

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

    def test_rollout_identity_skips_loopback_address_borrowed_from_attached_network(self):
        rows=[{'ifname':'lo','addr_info':[{'family':'inet','local':'127.0.0.1','prefixlen':8},
                                          {'family':'inet','local':'100.68.10.7','prefixlen':32},
                                          {'family':'inet','local':'198.51.100.4','prefixlen':32}]},
              {'ifname':'overlay','addr_info':[{'family':'inet','local':'100.68.126.0','prefixlen':16}]}]
        with patch.object(m,'run',return_value=Mock(stdout=json.dumps(rows))):
            self.assertEqual(m.rollout_local_addresses(),['100.68.126.0','198.51.100.4'])

    def test_task_states_and_test_machine_restriction(self):
        self.release['managed_tasks'].update(operations='being_tested',tarakernel='requires_local_testing')
        fleet,skipped=m.feature_plan(self.policy,self.release,'fleet')
        self.assertEqual(fleet,['runtime']);self.assertIn(dict(component='operations',state='being_tested'),skipped)
        test,_=m.feature_plan(self.policy,self.release,'canary')
        self.assertIn('operations',test);self.assertNotIn('tarakernel',test)
    def test_the_shipped_release_installs_tarakernel_on_the_fleet(self):
        release=json.loads((Path(__file__).resolve().parents[1]/'release.json').read_text())
        for cohort in ('canary','fleet','manual'):
            self.assertIn('tarakernel',m.feature_plan(self.policy,release,cohort)[0])
        excluded=dict(self.policy,excluded_features=['tarakernel'])
        self.assertNotIn('tarakernel',m.feature_plan(excluded,release)[0])
    def test_kernel_build_prerequisites_are_pending_and_build_errors_are_failures(self):
        u=types.SimpleNamespace(REPO=self.root)
        with patch.object(m,'run',side_effect=m.subprocess.CalledProcessError(3,['bash'])), self.assertRaises(m.Prerequisite):
            m.apply_component('tarakernel',u,self.policy,self.root)
        with patch.object(m,'run',side_effect=m.subprocess.CalledProcessError(1,['bash'])), self.assertRaises(m.subprocess.CalledProcessError):
            m.apply_component('tarakernel',u,self.policy,self.root)
    def test_a_kernel_module_that_does_not_build_does_not_stop_other_updates(self):
        self.release['managed_tasks']['tarakernel']='ready';self.write_release();u=self.fake_standard()
        installed=set()
        def apply(name,*args):
            if name=='tarakernel': raise m.subprocess.CalledProcessError(1,['bash','install_tarakernel_dkms.sh'])
            installed.add(name)
        with patch.dict(sys.modules,standard_upgrade=u),patch.object(m,'STATE',self.root/'state.json'),patch.object(m,'INSTALL',self.root/'not-installed'),patch.object(m,'record'),patch.object(m,'healthy',side_effect=lambda name,*args:name in installed),patch.object(m,'apply_component',side_effect=apply):
            result=m.converge(self.policy,'a'*40,1,self.root,'fleet')
        self.assertEqual(installed,{'runtime'})
        self.assertEqual(([f['component'] for f in result['failed']],result['status']),(['tarakernel'],'failed'))
    def test_a_declined_database_step_is_still_applied(self):
        # A unit enrolled after its owner once said Never to the database step kept
        # getting new Gatekeeper pages without the columns they query (Audi, 2026-12-17).
        self.release['managed_tasks'].update(database='ready', gatekeeper='ready', honeypot='ready')
        policy=dict(self.policy,roles=['database','gateway','node'],excluded_features=['database','honeypot'])
        selected,_=m.feature_plan(policy,self.release,'fleet')
        self.assertIn('database',selected);self.assertNotIn('honeypot',selected)
        self.assertLess(selected.index('database'),selected.index('gatekeeper'))
    def test_unknown_tasks_cannot_become_commands(self):
        self.release['managed_tasks']['run-arbitrary-command']='ready'
        selected,skipped=m.feature_plan(self.policy,self.release,'canary')
        self.assertNotIn('run-arbitrary-command',selected)
        self.assertIn(dict(component='run-arbitrary-command',state='requires_manual_installation'),skipped)
        self.release['managed_tasks']['runtime']='unknown'
        with self.assertRaises(ValueError): m.feature_plan(self.policy,self.release)
    def test_owner_enabled_ssh_window_is_kept_current(self):
        # It needs local testing to turn on; once the owner has, the upgrade keeps it current.
        self.release['managed_tasks']['ssh-window']='requires_local_testing'
        self.write_release();u=self.fake_standard();u.ssh_window_enabled=lambda:True
        installed=[False];applied=[]
        def health(name,*args): return name=='runtime' or (name=='ssh-window' and installed[0])
        def apply(name,*args): applied.append(name);installed[0]=installed[0] or name=='ssh-window'
        with patch.dict(sys.modules,standard_upgrade=u),patch.object(m,'STATE',self.root/'state.json'),patch.object(m,'INSTALL',self.root/'not-installed'),patch.object(m,'record'),patch.object(m,'healthy',side_effect=health),patch.object(m,'apply_component',side_effect=apply):
            result=m.converge(self.policy,'a'*40,1,self.root,'canary')
        self.assertEqual(applied.count('ssh-window'),1)
        self.assertEqual(result['status'],'verified')
        self.assertNotIn('ssh-window',[t['component'] for t in result['withheld_tasks']])

    def test_owner_enabled_ssh_window_refresh_failure_is_reported(self):
        self.release['managed_tasks']['ssh-window']='requires_local_testing'
        self.write_release();u=self.fake_standard();u.ssh_window_enabled=lambda:True
        def health(name,*args): return name=='runtime'
        with patch.dict(sys.modules,standard_upgrade=u),patch.object(m,'STATE',self.root/'state.json'),patch.object(m,'INSTALL',self.root/'not-installed'),patch.object(m,'record'),patch.object(m,'healthy',side_effect=health),patch.object(m,'apply_component'):
            result=m.converge(self.policy,'a'*40,1,self.root,'canary')
        self.assertEqual([f['component'] for f in result['failed']],['ssh-window'])

    def test_ssh_window_not_enabled_stays_withheld(self):
        self.release['managed_tasks']['ssh-window']='requires_local_testing'
        applied=[]
        result=self.execute(lambda name,*a: name=='runtime',lambda name,*a: applied.append(name))
        self.assertNotIn('ssh-window',applied)
        self.assertIn('ssh-window',[t['component'] for t in result['withheld_tasks']])

    def test_approval_worker_left_to_the_coordinator(self):
        u=self.fake_standard()
        with patch.object(m,'run') as run:
            u.node_coordinator_active=lambda:True
            m.start_approval_worker(u)
            run.assert_not_called()
            u.node_coordinator_active=lambda:False
            m.start_approval_worker(u)
        self.assertEqual(run.call_count,2)

    def test_google_health_accepts_the_coordinator(self):
        u=self.fake_standard()
        u.existing_google_setup=lambda:True;u.approval_worker_current=lambda:True
        u.node_coordinator_active=lambda:True
        with patch.object(m,'active',return_value=False), patch.object(m,'unhealthy',side_effect=lambda n,why: why) as bad:
            outcome=m.healthy('google',u,self.policy)
        self.assertNotIn('tarasec-agent-approvals.timer',str(outcome))
    def fake_standard(self):
        u=types.ModuleType('standard_upgrade')
        u.load_state=lambda:copy.deepcopy(self.state)
        u.save=lambda state:self.state.update(copy.deepcopy(state))
        u.ssh_window_enabled=lambda:False
        u.node_coordinator_active=lambda:False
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
    def test_task_in_place_is_not_withheld_when_its_files_arrive_with_the_upgrade(self):
        # ssh-window checks files the runtime installs: before that it looks outdated.
        self.release['managed_tasks']['ssh-window']='requires_local_testing'
        installed=[False]
        def health(name,*args): return installed[0] and name in ('runtime','ssh-window')
        def apply(name,*args): installed[0]=True
        result=self.execute(health,apply)
        self.assertEqual(result['status'],'verified')
        self.assertNotIn('ssh-window',[t['component'] for t in result['withheld_tasks']])
        installed[0]=False
        self.release['managed_tasks']['runtime']='requires_local_testing'
        result=self.execute(lambda *args:False,apply)
        self.assertIn('ssh-window',[t['component'] for t in result['withheld_tasks']])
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
            # The first failed check is only a suspicion; the unit stays verified.
            self.assertEqual(m.check_health(self.policy),0)
            suspect=json.loads(state.read_text())['managed_upgrade']
            self.assertEqual(suspect['status'],'verified');self.assertNotIn('last_failure',suspect)
            self.assertEqual(suspect['health_suspect']['failed'][0]['component'],'runtime')
            self.assertEqual(m.check_health(self.policy),1)
            self.assertEqual(json.loads(state.read_text())['managed_upgrade']['status'],'failed')
            self.assertNotIn('health_suspect',json.loads(state.read_text())['managed_upgrade'])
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

    def test_single_health_blip_does_not_fail_the_release(self):
        state=self.root/'state.json';state.write_text(json.dumps({'managed_upgrade':dict(status='verified',revision='a'*40,generation=1)}))
        target=dict(revision='a'*40,generation=1,features=['google'])
        def save(value): state.write_text(json.dumps({'managed_upgrade':value}))
        with patch.dict(sys.modules,standard_upgrade=self.fake_standard()),patch.object(m,'STATE',state),patch.object(m,'private_json',return_value=target),patch.object(m,'healthy',side_effect=[False,True,False,True]),patch.object(m,'record',side_effect=save):
            for _ in range(4):
                self.assertEqual(m.check_health(self.policy),0)
                result=json.loads(state.read_text())['managed_upgrade']
                self.assertEqual(result['status'],'verified');self.assertNotIn('last_failure',result)
            self.assertNotIn('health_suspect',result);self.assertTrue(result['health']['ok'])

    def test_tarasec_command_follows_the_verified_release(self):
        repo=self.root/'release';repo.mkdir();(repo/'tarasec').write_text('#!/bin/sh\necho new\n')
        source=self.root/'checkout';source.mkdir();(source/'tarasec').write_text('#!/bin/sh\necho old\n')
        install=self.root/'install';install.mkdir();link=self.root/'sbin-tarasec'
        with patch.object(m,'INSTALL',install):
            link.symlink_to(source/'tarasec')
            m.install_launcher(repo,source,link)
            self.assertEqual(link.resolve(),(install/'tarasec').resolve());self.assertIn('new',link.read_text())
            (repo/'tarasec').write_text('#!/bin/sh\necho newer\n');m.install_launcher(repo,source,link)
            self.assertIn('newer',link.read_text())
            link.unlink();m.install_launcher(repo,source,link)
            self.assertEqual(link.resolve(),(install/'tarasec').resolve())
            # A command the owner pointed elsewhere, or a plain file, is left alone.
            other=self.root/'own-tarasec';other.write_text('mine');link.unlink();link.symlink_to(other)
            m.install_launcher(repo,source,link);self.assertEqual(link.resolve(),other.resolve())
            link.unlink();link.write_text('plain');m.install_launcher(repo,source,link)
            self.assertFalse(link.is_symlink());self.assertEqual(link.read_text(),'plain')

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

    def test_manual_upgrade_continues_when_central_evidence_fails(self):
        import contextlib
        for manual,dispatched in ((True,1),(False,0)):
            with self.subTest(manual=manual),contextlib.ExitStack() as stack:
                for context in self.daily_ready(): stack.enter_context(context)
                m.gate.side_effect=ValueError('Rollout evidence missing or stale')
                stack.enter_context(patch.object(m,'refresh_rollout_local_addresses',side_effect=OSError('offline')))
                stack.enter_context(patch.object(m,'collab_freeze',return_value=False))
                stack.enter_context(patch.object(m,'export_release'))
                execute=stack.enter_context(patch.object(m,'run',return_value=Mock(stdout='',stderr='',returncode=0)))
                if manual:
                    self.assertEqual(m.daily(self.policy,manual=True),0)
                    argv=execute.call_args[0][0]
                    self.assertIn('a'*40,argv);self.assertEqual(argv[argv.index('--cohort')+1],'manual')
                else:
                    with self.assertRaises(m.DailyBlocked): m.daily(self.policy)
                self.assertEqual(execute.call_count,dispatched)

    def test_manual_upgrade_still_honours_an_explicit_central_hold(self):
        import contextlib
        with contextlib.ExitStack() as stack:
            for context in self.daily_ready(): stack.enter_context(context)
            m.gate.return_value=dict(allowed=False,reason='Rollout paused centrally')
            stack.enter_context(patch.object(m,'refresh_rollout_local_addresses'))
            stack.enter_context(patch.object(m,'scheduler_notice'))
            execute=stack.enter_context(patch.object(m,'run'))
            self.assertEqual(m.daily(self.policy,manual=True),0)
            execute.assert_not_called()

    def test_stopped_manual_run_points_to_standalone_upgrade(self):
        import contextlib,io
        for manual in (True,False):
            with self.subTest(manual=manual),contextlib.ExitStack() as stack:
                for context in self.daily_ready(): stack.enter_context(context)
                m.gate.return_value=dict(allowed=False,reason='Rollout paused centrally')
                stack.enter_context(patch.object(m,'refresh_rollout_local_addresses'))
                stack.enter_context(patch.object(m,'scheduler_notice'))
                out=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(m.daily(self.policy,manual=manual),0)
                self.assertEqual('sudo ./tarasec upgrade --standalone' in out.getvalue(),manual)

    def test_blocked_manual_command_points_to_standalone_upgrade(self):
        import contextlib,io
        for command,expected in (('manual',True),('daily',False)):
            with self.subTest(command),patch.object(m.os,'geteuid',return_value=0),\
                    patch.object(m,'private_json',return_value={'enabled':True}),\
                    patch.object(m,'STATE',self.root/'state'/'state.json'),\
                    patch.object(m,'daily',side_effect=m.DailyBlocked('Source fetch',OSError('offline'))),\
                    patch.object(m,'scheduler_notice'),contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(m.main([command]),1)
                self.assertIn('Daily maintenance blocked',out.getvalue())
                self.assertEqual('--standalone' in out.getvalue(),expected)

    def test_manual_upgrade_reports_but_ignores_freeze(self):
        import contextlib,io
        with contextlib.ExitStack() as stack:
            for context in self.daily_ready(): stack.enter_context(context)
            stack.enter_context(patch.object(m,'refresh_rollout_local_addresses'))
            stack.enter_context(patch.object(m,'collab_freeze',return_value=True))
            stack.enter_context(patch.object(m,'export_release'))
            execute=stack.enter_context(patch.object(m,'run',return_value=Mock(stdout='',stderr='',returncode=0)))
            out=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(m.daily(self.policy,manual=True),0)
            execute.assert_called_once()
            self.assertIn('continuing because this is a manual upgrade',out.getvalue())

    def test_unreadable_freeze_status_does_not_hold_scheduled_upgrade(self):
        import contextlib,io
        with contextlib.ExitStack() as stack:
            for context in self.daily_ready(): stack.enter_context(context)
            stack.enter_context(patch.object(m,'refresh_rollout_local_addresses'))
            stack.enter_context(patch.object(m,'collab_freeze',side_effect=OSError('GitHub unreachable')))
            stack.enter_context(patch.object(m,'export_release'))
            execute=stack.enter_context(patch.object(m,'run',return_value=Mock(stdout='',stderr='',returncode=0)))
            out=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(m.daily(self.policy),0)
            execute.assert_called_once()
            self.assertIn('freeze status unavailable',out.getvalue())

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

    def test_test_unit_follows_an_approved_candidate_every_15_minutes(self):
        state=self.root/'state.json';sha='c'*40
        def write(role,installed='b'*40,checked=None):
            data={'rollout_role':role,'managed_upgrade':{'revision':installed,'status':'verified'}}
            if checked is not None: data['follow_checked_at']=checked
            state.write_text(json.dumps(data))
        due=dict(allowed=True,cohort='canary',target_revision=sha,generation=1,pickup_at=900.0)
        with patch.object(m,'STATE',state),patch.object(m.subprocess,'run') as start,patch.object(m,'gate',return_value=due) as gate:
            write('fleet');self.assertFalse(m.follow_when_due({},now=1000.0));gate.assert_not_called()
            write('canary',checked=500.0);self.assertFalse(m.follow_when_due({},now=1000.0));gate.assert_not_called()
            write('canary');self.assertTrue(m.follow_when_due({},now=1000.0))
            gate.assert_called_with({},'',0)  # asks without nominating its fetched main
            self.assertIn('follow',start.call_args[0][0]);self.assertIn('systemd-run',start.call_args[0][0])
            self.assertEqual(json.loads(state.read_text())['follow_checked_at'],1000.0)
            start.reset_mock();write('canary')
            self.assertFalse(m.follow_when_due({},now=800.0));start.assert_not_called()  # before pickup_at
            write('canary',installed=sha);self.assertFalse(m.follow_when_due({},now=1000.0));start.assert_not_called()
        with patch.object(m,'STATE',state),patch.object(m.subprocess,'run') as start,patch.object(m,'gate',return_value=dict(due,cohort='fleet')):
            write('canary');self.assertFalse(m.follow_when_due({},now=1000.0));start.assert_not_called()
            self.assertEqual(json.loads(state.read_text())['rollout_role'],'fleet')
        with patch.object(m,'STATE',state),patch.object(m.subprocess,'run') as start,patch.object(m,'gate',return_value={k:v for k,v in due.items() if k!='pickup_at'}):
            write('canary');self.assertFalse(m.follow_when_due({},now=1000.0));start.assert_not_called()  # not approved yet

    def test_follow_run_does_not_nominate_or_install_os_packages(self):
        git=[Mock(stdout='https://github.com/oyst12rsas/taransvar.git'),Mock(),Mock(stdout='a'*40),Mock(stdout='{"version":8}')]
        with patch.object(m,'STATE',self.root/'role.json'),patch.object(m,'git',side_effect=git),patch.object(m,'os_packages') as packages,\
                patch.object(m,'gate',return_value=dict(allowed=False,reason='Paused',cohort='canary')) as gate,patch.object(m,'scheduler_notice'),patch('sys.stdout'):
            m.daily(self.policy,follow=True)
            gate.assert_called_once_with(self.policy,'',0);packages.assert_not_called()
            self.assertEqual(json.loads((self.root/'role.json').read_text())['rollout_role'],'canary')

    def test_busy_retry_starts_once_when_due(self):
        state=self.root/'state.json'
        def write(due): state.write_text(json.dumps({'managed_upgrade':{'status':'verified','scheduler':{'status':'waiting','reason':'busy','retry_at':due}}}))
        with patch.object(m,'STATE',state),patch.object(m.subprocess,'run') as start:
            write(m.time.time()+60);self.assertFalse(m.retry_when_due());start.assert_not_called()
            write(m.time.time()-1);self.assertTrue(m.retry_when_due())
            self.assertFalse(m.retry_when_due());start.assert_called_once()
            self.assertEqual(json.loads(state.read_text())['managed_upgrade']['status'],'verified')
            write('soon');self.assertFalse(m.retry_when_due())

    def test_quiet_wait_starts_at_the_first_quiet_minute(self):
        state=self.root/'state.json'
        def write(flag=True): state.write_text(json.dumps({'managed_upgrade':{'status':'verified','scheduler':{
            'status':'waiting','reason':'busy','retry_at':m.time.time()+3000,**({'waiting_for_quiet':True} if flag else {})}}}))
        with patch.object(m,'STATE',state),patch.object(m.subprocess,'run') as start:
            write()
            with patch.object(m,'quiet',return_value=False): self.assertFalse(m.retry_when_due({}))
            with patch.object(m,'quiet',side_effect=ValueError('unreadable')): self.assertFalse(m.retry_when_due({}))
            self.assertFalse(m.retry_when_due()); start.assert_not_called()   # no policy: wait for the hour
            with patch.object(m,'quiet',return_value=True):
                self.assertTrue(m.retry_when_due({}))
                self.assertFalse(m.retry_when_due({}))                         # claimed: started once
            start.assert_called_once()
            write(flag=False)
            with patch.object(m,'quiet',return_value=True) as q: self.assertFalse(m.retry_when_due({}))
            q.assert_not_called()                                              # other waits keep their hour

    def test_activity_busy_notice_asks_for_quiet_wait(self):
        with patch.object(m,'record') as record:
            m.busy_notice('Waiting for quiet activity and inactive sessions',quiet_wait=True)
            self.assertIs(record.call_args[0][0]['scheduler']['waiting_for_quiet'],True)
            m.busy_notice('Another upgrade task is running')
            self.assertNotIn('waiting_for_quiet',record.call_args[0][0]['scheduler'])

    def test_fleet_unit_never_installs_an_older_release(self):
        import contextlib
        for newer,expected in ((True,0),(False,1)):
            with self.subTest(newer=newer),contextlib.ExitStack() as stack:
                for p in self.daily_ready(): stack.enter_context(p)
                (self.root/'missing.json').write_text(json.dumps({'managed_upgrade':dict(status='verified',revision='b'*40,generation=1)}))
                stack.enter_context(patch.object(m,'refresh_rollout_local_addresses'))
                stack.enter_context(patch.object(m,'installed_is_newer',return_value=newer))
                stack.enter_context(patch.object(m,'collab_freeze',return_value=False))
                stack.enter_context(patch.object(m,'export_release'))
                execute=stack.enter_context(patch.object(m,'run',return_value=Mock(stdout='',stderr='')))
                self.assertEqual(m.daily(self.policy),0)
                self.assertEqual(execute.call_count,expected)

    def test_local_failure_allows_test_units_and_manual_retries(self):
        import contextlib
        for cohort,manual,expected in (('canary',False,1),('fleet',False,0),('fleet',True,1)):
            with self.subTest(cohort=cohort,manual=manual),contextlib.ExitStack() as stack:
                for p in self.daily_ready(): stack.enter_context(p)
                (self.root/'missing.json').write_text(json.dumps({'managed_upgrade':dict(status='failed',revision='a'*40,generation=1)}))
                m.gate.return_value['cohort']=cohort
                stack.enter_context(patch.object(m,'collab_freeze',return_value=False))
                stack.enter_context(patch.object(m,'export_release'))
                execute=stack.enter_context(patch.object(m,'run',return_value=Mock(stdout='',stderr='')))
                self.assertEqual(m.daily(self.policy,manual=manual),0)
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

    def test_fleet_waiting_for_first_promotion_asks_again_in_30_minutes(self):
        git=[Mock(stdout='https://github.com/oyst12rsas/taransvar.git'),Mock(),Mock(stdout='a'*40),Mock(stdout='{"version":8}')]
        wait=dict(allowed=False,reason='Waiting for healthy test machines and observation period',detail='1 of 3 test units ready')
        with patch.object(m,'STATE',self.root/'none.json'),patch.object(m,'git',side_effect=git),patch.object(m,'gate',return_value=wait),patch.object(m,'scheduler_notice') as notice,patch.object(m,'export_release') as export,patch.object(m.time,'time',return_value=1000.0):
            self.assertEqual(m.daily(self.policy),0)
            export.assert_not_called()
            self.assertEqual(notice.call_args.kwargs.get('retry_at'),1000.0+m.PROMOTION_RETRY_SECONDS)

    def test_fleet_on_current_release_rechecks_while_a_candidate_is_pending(self):
        state=self.root/'state.json'
        state.write_text(json.dumps({'managed_upgrade':{'revision':'b'*40,'generation':1,'status':'verified'}}))
        git=[Mock(stdout='https://github.com/oyst12rsas/taransvar.git'),Mock(),Mock(stdout='a'*40),Mock(stdout='{"version":8}')]
        pending=dict(allowed=True,target_revision='b'*40,generation=1,cohort='fleet',promotion_pending=True)
        with patch.object(m,'STATE',state),patch.object(m,'git',side_effect=git),patch.object(m,'gate',return_value=pending),patch.object(m,'quiet') as quiet,patch.object(m,'scheduler_notice') as notice,patch.object(m,'export_release') as export,patch.object(m.time,'time',return_value=2000.0),patch('sys.stdout'):
            self.assertEqual(m.daily(self.policy),0)
            export.assert_not_called();quiet.assert_not_called()
            self.assertEqual(notice.call_args.kwargs.get('retry_at'),2000.0+m.PROMOTION_RETRY_SECONDS)

    def test_held_or_manual_waits_are_not_retried_every_30_minutes(self):
        for decision,manual in ((dict(allowed=False,reason='Test-machine failure; fleet held until test machines recover'),False),
                                (dict(allowed=False,reason='Paused'),False)):
            git=[Mock(stdout='https://github.com/oyst12rsas/taransvar.git'),Mock(),Mock(stdout='a'*40),Mock(stdout='{"version":8}')]
            with patch.object(m,'STATE',self.root/'none.json'),patch.object(m,'git',side_effect=git),patch.object(m,'gate',return_value=decision),patch.object(m,'scheduler_notice') as notice,patch('sys.stdout'):
                m.daily(self.policy,manual=manual)
                self.assertNotIn('retry_at',notice.call_args.kwargs)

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

    def test_check_failures_say_why(self):
        with self.assertRaises(m.DailyBlocked) as caught:
            m.daily_step('Central rollout evidence',Mock(side_effect=ValueError('Invalid demo feed URL')))
        self.assertEqual(str(caught.exception),'Central rollout evidence failed (ValueError: Invalid demo feed URL)')
        with self.assertRaises(m.DailyBlocked) as caught:
            m.daily_step('Central rollout evidence',Mock(side_effect=KeyError('demo_key_file')))
        self.assertEqual(str(caught.exception),'Central rollout evidence failed (KeyError: demo_key_file)')
        with self.assertRaises(m.DailyBlocked) as caught:
            m.daily_step('Central rollout evidence',Mock(side_effect=ValueError('x\n'*200)))
        self.assertLessEqual(len(str(caught.exception)),200);self.assertNotIn('\n',str(caught.exception))

    def test_failed_install_names_the_step_without_arguments(self):
        import subprocess
        error=subprocess.CalledProcessError(1,['python3','/tmp/release/misc/install_telemetry_workers.py','--token=private-secret'])
        self.assertEqual(m.failed_command(error),'install_telemetry_workers.py exit 1')
        error=subprocess.CalledProcessError(2,['systemctl','restart','private-secret.service'])
        self.assertEqual(m.failed_command(error),'systemctl exit 2')
        self.assertEqual(m.failed_command(subprocess.CalledProcessError(1,'bash /x/misc/install_retention.sh --automatic')),'install_retention.sh exit 1')
        self.assertIsNone(m.failed_command(ValueError('x')))
        # Known installer exit codes add a fixed description, never the installer's output.
        self.assertEqual(m.failed_command(subprocess.CalledProcessError(4,['bash','/x/misc/install_app_link.sh'])),
                         'install_app_link.sh exit 4: discovery page does not answer')
        self.assertEqual(m.failed_command(subprocess.CalledProcessError(1,['bash','/x/misc/install_app_link.sh'])),
                         'install_app_link.sh exit 1')

    def test_successful_stage_preserves_result(self):
        self.assertEqual(m.daily_step('Central rollout evidence',lambda:{'allowed':False}),{'allowed':False})


if __name__=='__main__':unittest.main()
