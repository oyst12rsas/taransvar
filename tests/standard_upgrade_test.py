#!/usr/bin/env python3
import sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'misc'))
import importlib.util
import io
import subprocess
import re
from pathlib import Path
import tempfile
import os
import unittest
from unittest.mock import patch, Mock

spec = importlib.util.spec_from_file_location('upgrade', Path(__file__).resolve().parents[1] / 'misc/standard_upgrade.py')
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


if os.geteuid() == 0 and not os.environ.get('CI'):
    # As root some of these reach the real apt-get and installers of this machine.
    raise unittest.SkipTest('Run as a normal user: as root these tests change this machine')


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        # This suite exercises the legacy manual/demo policy. The staged catalog
        # has independent coverage in managed_upgrade_test.py.
        original_release=u.release_info
        def legacy_release(repo):
            release=dict(original_release(repo));release.pop('managed_tasks',None);return release
        self.legacy_release=patch.object(u,'release_info',side_effect=legacy_release)
        self.legacy_release.start()
        self.addCleanup(self.legacy_release.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = patch.object(u, 'STATE', self.root / 'private/state.json')
        self.mode = patch.object(u, 'MODE', self.root / 'deployment-mode')
        self.uid = patch.object(u.os, 'geteuid', return_value=0)
        self.uid.start()
        self.installed = patch.object(u, 'operations_installed', return_value=True)
        self.installed.start()
        self.state.start(); self.mode.start()

    def tearDown(self):
        self.installed.stop()
        self.uid.stop(); self.mode.stop(); self.state.stop(); self.tmp.cleanup()


    def test_configure_ssh_auth_applies_only_ssh_auth_even_on_managed_unit(self):
        # Managed units withhold ssh-auth and refuse --interactive; this is the owner's way in.
        calls = []
        def apply(name, directory, **kw):
            calls.append(name); return {'changed': True}
        with patch.object(u, 'apply_feature', side_effect=apply), patch('sys.stdin.isatty', return_value=True), \
                patch('sys.stdout', new=io.StringIO()) as out:
            self.assertEqual(u.main(['upgrade', '--configure-ssh-auth']), 0)
        self.assertEqual(calls, ['ssh-auth'])
        self.assertIn('requires both key and account password', out.getvalue())

    def test_configure_ssh_auth_postponed_returns_nonzero(self):
        with patch.object(u, 'apply_feature', side_effect=u.FeaturePostponed('postponed')), \
                patch('sys.stdin.isatty', return_value=True), patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--configure-ssh-auth']), 1)

    def test_configure_ssh_auth_needs_a_terminal_and_stands_alone(self):
        for argv, tty in ((['upgrade', '--configure-ssh-auth'], False),
                          (['upgrade', '--configure-ssh-auth', '--mode', 'demo'], True),
                          (['upgrade', '--configure-ssh-auth', '--standalone'], True)):
            with patch.object(u, 'apply_feature') as apply, patch('sys.stdin.isatty', return_value=tty), \
                    patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit):
                u.main(argv)
            apply.assert_not_called()

    def test_automatic_role_detection_uses_installed_db_and_explicit_gateway_flag(self):
        config=self.root/'etc/tarasecfw.conf';config.parent.mkdir(parents=True)
        config.write_text('DBSERVER=100.68.126.0\n')
        self.assertEqual(u.detect_roles(self.root),['node'])
        (self.root/'var/lib/mysql/taransvar').mkdir(parents=True)
        self.assertEqual(u.detect_roles(self.root),['database','node'])
        config.write_text('IS_GATEWAY=1\n')
        self.assertEqual(u.detect_roles(self.root),['database','gateway','node'])

    def test_roles_explain_local_database_separately_from_central_server(self):
        (self.root/'var/lib/mysql/taransvar').mkdir(parents=True)
        (self.root/'etc').mkdir()
        (self.root/'etc/tarasecfw.conf').write_text('DBSERVER=100.68.126.0\n')
        with patch.object(u,'operations_central_database',return_value=False), patch('builtins.input',return_value='yes'), patch('sys.stdout',new=io.StringIO()) as output:
            u.print_local_inventory(self.root)
        self.assertIn('MySQL/MariaDB TaraSec database: present',output.getvalue())
        self.assertIn('Central coordination: not configured',output.getvalue())
        self.assertIn('local TaraSec database is part of the core',output.getvalue())

    def test_global_db_one_overrides_stale_firewall_setting(self):
        (self.root/'var/lib/mysql/taransvar').mkdir(parents=True)
        (self.root/'etc').mkdir()
        (self.root/'etc/tarasecfw.conf').write_text('DBSERVER=100.68.181.35\n')
        with patch.object(u,'run',return_value=Mock(stdout='100.68.126.0\n')):
            self.assertEqual(u.activity_central_host(self.root),'100.68.126.0')
        for reply in ('NULL\n','0.0.0.0\n','not-an-address\n'):
            with patch.object(u,'run',return_value=Mock(stdout=reply)):
                self.assertIsNone(u.activity_central_host(self.root))
        with patch.object(u,'run',side_effect=OSError):
            self.assertIsNone(u.activity_central_host(self.root))

    def test_core_inventory_does_not_call_firewall_configuration_a_gateway(self):
        (self.root/'etc').mkdir()
        (self.root/'etc/tarasecfw.conf').write_text('DBSERVER=100.68.126.0\n')
        with patch('builtins.input',return_value='yes'), patch('sys.stdout',new=io.StringIO()) as out:
            u.print_local_inventory(self.root)
        self.assertIn('tarakernel:',out.getvalue())
        self.assertIn('taralink:',out.getvalue())
        self.assertIn('Server protection: Google/TOTP: not enrolled',out.getvalue())
        self.assertIn('Gateway/routing: not verified',out.getvalue())
        self.assertNotIn('gateway components',out.getvalue())

    def test_google_enrollment_precedes_operations_activation(self):
        names=[name for name,_,_ in u.FEATURES]
        self.assertLess(names.index('google'),names.index('operations'))

    def test_unreadable_inventory_does_not_use_stale_central_address(self):
        with patch.object(u.Path,'exists',side_effect=PermissionError):
            self.assertTrue(all(status != 'loaded' for _,status in u.core_node_status(self.root)))
        with patch.object(u.Path,'is_dir',side_effect=PermissionError), patch.object(u,'settings') as settings:
            self.assertIsNone(u.activity_central_host(self.root))
            self.assertIsNone(u.operations_central_database(self.root))
            settings.assert_not_called()

    def test_ssh_auth_always_requires_confirmation_and_honors_never(self):
        for mode in ('demo', 'production'):
            for answer in ('no', 'never'):
                u.MODE.write_text(mode+'\n')
                u.save({'features': {}, 'history': []})
                with patch.object(u, 'FEATURES', (('ssh-auth', 'SSH factors', {'node'}),)), patch.object(u, 'COMMAND', self.root/'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch.object(u, 'ssh_auth_policy', return_value={'authenticationmethods':'any'}), patch('builtins.input', side_effect=[answer]) as prompt, patch.object(u, 'apply_feature') as apply, patch('sys.stdout', new=io.StringIO()) as output:
                    self.assertEqual(u.main(['upgrade','--roles','node']),0)
                    self.assertIn('WARNING: SSH AuthenticationMethods is any',output.getvalue())
                self.assertEqual(prompt.call_count, 1)
                apply.assert_not_called()
                self.assertEqual(u.load_state()['features']['ssh-auth']['choice'],answer)
                if answer == 'never':
                    with patch.object(u, 'FEATURES', (('ssh-auth','SSH factors',{'node'}),)), patch.object(u, 'COMMAND', self.root/'tarasec'), patch.object(u.sys.stdin,'isatty',return_value=True), patch('builtins.input',side_effect=[]) as prompt, patch.object(u,'ssh_auth_policy') as check, patch('sys.stdout',new=io.StringIO()):
                        self.assertEqual(u.main(['upgrade','--roles','node']),0)
                    check.assert_not_called()

    def test_ssh_auth_current_skips_offer(self):
        u.MODE.write_text('demo\n')
        with patch.object(u,'FEATURES',(('ssh-auth','SSH factors',{'node'}),)), patch.object(u,'COMMAND',self.root/'tarasec'), patch.object(u.sys.stdin,'isatty',return_value=True), patch.object(u,'ssh_auth_policy',return_value={'authenticationmethods':'publickey,password'}), patch('builtins.input',side_effect=[]) as prompt, patch.object(u,'apply_feature') as apply, patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.main(['upgrade','--roles','node']),0)
        self.assertEqual(prompt.call_count, 0)
        apply.assert_not_called()

    def test_ssh_auth_guarded_apply_and_rollback(self):
        for failure in (False, True):
            target=self.root/'ssh'/('failed.conf' if failure else 'success.conf')
            target.parent.mkdir(exist_ok=True)
            target.write_text('# previous config\n')
            before={'authenticationmethods':'any'}
            after={'authenticationmethods':'publickey,password','pubkeyauthentication':'yes','passwordauthentication':'yes'}
            checks=[before, before if failure else after, after]
            commands=[]
            def runner(argv, **kwargs):
                commands.append([str(x) for x in argv])
                return Mock(stdout='ubuntu P today 0 99999 7 -1' if argv[0]=='passwd' else 'loaded\n')
            with patch.object(u,'SSH_AUTH_TARGET',target), patch.object(u,'run',side_effect=runner), patch.object(u,'ssh_auth_policy',side_effect=checks), patch.object(u.pwd,'getpwnam'), patch('builtins.input',return_value='ubuntu'), patch.object(u,'confirm_verified'), patch('sys.stdout',new=io.StringIO()):
                directory=self.root/('backup-fail' if failure else 'backup-ok')
                if failure:
                    with self.assertRaises(ValueError):u.require_ssh_key_password(directory)
                else:
                    result=u.require_ssh_key_password(directory)
                    self.assertTrue(result['new_login_confirmed'])
            arm=next(i for i,c in enumerate(commands) if c[0]=='systemd-run')
            self.assertIn('--on-active=10m',commands[arm])
            self.assertTrue((directory/str(target).lstrip('/')).exists())
            if failure:
                self.assertTrue(any(c[0]=='/bin/sh' for c in commands))
                self.assertFalse(any(c[:2]==['systemctl','reload'] for c in commands))
            else:
                reload=next(i for i,c in enumerate(commands) if c[:2]==['systemctl','reload'])
                self.assertLess(arm,reload)

    def test_ssh_auth_confirmed_login_is_kept_when_transient_service_is_gone(self):
        # On gouda, stopping the rollback timer unloaded its never-started service; the
        # following "systemctl stop <service>" failed, and the error ran the rollback.
        target=self.root/'ssh'/'kept.conf'; target.parent.mkdir(exist_ok=True); target.write_text('# previous\n')
        before={'authenticationmethods':'any'}
        after={'authenticationmethods':'publickey,password','pubkeyauthentication':'yes','passwordauthentication':'yes'}
        commands=[]
        def runner(argv, **kwargs):
            argv=[str(x) for x in argv]; commands.append(argv)
            if argv[:2]==['systemctl','stop'] and argv[2].endswith('.service') and kwargs.get('check',True):
                raise subprocess.CalledProcessError(5, argv)
            if argv[:2]==['systemctl','show'] and argv[2].endswith('.timer'):
                return Mock(stdout='inactive\n', returncode=0)
            return Mock(stdout='ubuntu P today 0 99999 7 -1' if argv[0]=='passwd' else 'loaded\n', returncode=0)
        with patch.object(u,'SSH_AUTH_TARGET',target), patch.object(u,'run',side_effect=runner), \
                patch.object(u,'ssh_auth_policy',side_effect=[before, after, after]), patch.object(u.pwd,'getpwnam'), \
                patch('builtins.input',return_value='ubuntu'), patch.object(u,'confirm_verified'), patch('sys.stdout',new=io.StringIO()):
            result=u.require_ssh_key_password(self.root/'backup-kept')
        self.assertTrue(result['new_login_confirmed'])
        self.assertFalse(any(c[0]=='/bin/sh' for c in commands), 'confirmed policy must not be rolled back')

    def test_ssh_auth_refuses_to_confirm_while_rollback_still_armed(self):
        target=self.root/'ssh'/'armed.conf'; target.parent.mkdir(exist_ok=True); target.write_text('# previous\n')
        before={'authenticationmethods':'any'}
        after={'authenticationmethods':'publickey,password','pubkeyauthentication':'yes','passwordauthentication':'yes'}
        def runner(argv, **kwargs):
            argv=[str(x) for x in argv]
            if argv[:2]==['systemctl','show'] and argv[2].endswith('.timer'): return Mock(stdout='active\n', returncode=0)
            return Mock(stdout='ubuntu P today 0 99999 7 -1' if argv[0]=='passwd' else 'loaded\n', returncode=0)
        with patch.object(u,'SSH_AUTH_TARGET',target), patch.object(u,'run',side_effect=runner), \
                patch.object(u,'ssh_auth_policy',side_effect=[before, after, after]), patch.object(u.pwd,'getpwnam'), \
                patch('builtins.input',return_value='ubuntu'), patch.object(u,'confirm_verified'), patch('sys.stdout',new=io.StringIO()):
            with self.assertRaises(ValueError): u.require_ssh_key_password(self.root/'backup-armed')

    def test_ssh_auth_custom_policy_and_locked_password_never_mutate(self):
        for status, methods in [('ubuntu L today', 'any'), ('ubuntu P today', 'publickey')]:
            with patch('builtins.input',return_value='ubuntu'), patch.object(u.pwd,'getpwnam'), patch.object(u,'run',return_value=Mock(stdout=status)) as run, patch.object(u,'ssh_auth_policy',return_value={'authenticationmethods':methods}), patch.object(u,'atomic') as write:
                with self.assertRaises(ValueError):u.require_ssh_key_password(self.root/'backup')
            self.assertEqual(run.call_count,1)
            write.assert_not_called()

    def test_ssh_auth_policy_uses_actual_connection_context(self):
        with patch.dict(u.os.environ,{'SSH_CONNECTION':'100.68.1.2 1234 100.68.176.110 5822'}), patch.object(u,'run',return_value=Mock(stdout='authenticationmethods any\n')) as run:
            self.assertEqual(u.ssh_auth_policy('ubuntu')['authenticationmethods'],'any')
        self.assertIn('user=ubuntu',run.call_args.args[0][-1])
        self.assertIn('addr=100.68.1.2',run.call_args.args[0][-1])
        self.assertIn('lport=5822',run.call_args.args[0][-1])

    def test_activity_setup_starts_only_with_verified_demo_feed(self):
        config=self.root/'etc/tarasec/operations-activity.json'
        config.parent.mkdir(parents=True)
        with patch.object(u,'run') as run, patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.ensure_operations_activity(self.root),'needs_configuration')
        run.assert_not_called()
        config.write_text('{"demo_url":"https://example.test/feed","demo_collector":"/collector"}')
        for complete, expected in [(False,'feed_unavailable'),(True,'active')]:
            with patch('operations_agent.trusted',return_value=Path('/collector')), patch.object(u,'run',return_value=Mock(stdout=u.json.dumps(dict(complete=complete,active_demo=False,checked_at=u.time.time())))) as run, patch('sys.stdout',new=io.StringIO()):
                self.assertEqual(u.ensure_operations_activity(self.root),expected)
            services=[c.args[0] for c in run.call_args_list if c.args[0][0]=='systemctl']
            self.assertEqual(bool(services),complete)

    def test_activity_discovers_existing_dbserver_without_url_prompt(self):
        cfg = self.root/'etc/tarasecfw.conf'
        cfg.parent.mkdir(parents=True)
        cfg.write_text('DBSERVER="100.68.126.0"\n')
        path = self.root/'etc/tarasec/operations-activity.json'
        path.parent.mkdir()
        (path.parent/'operations-activity.key').write_text('a'*64)
        def configure(argv, **kwargs):
            if argv[0] == 'bash':
                self.assertEqual(argv[2:], ['http://100.68.126.0/script/operationsActivity.php',
                                          '/etc/tarasec/operations-activity.key', '--netbird-http'])
                path.write_text('{"demo_url":"http://100.68.126.0/script/operationsActivity.php"}')
            return Mock(stdout='{}')
        with patch.object(u, 'run', side_effect=configure), patch('builtins.input', side_effect=AssertionError('No URL prompt')):
            self.assertEqual(u.ensure_operations_activity(self.root, interactive=True), 'feed_unavailable')

    def test_activity_missing_key_remains_pending_without_prompt_when_automatic(self):
        cfg = self.root/'etc/tarasecfw.conf'
        cfg.parent.mkdir(parents=True)
        cfg.write_text('DBSERVER=100.68.126.0\n')
        with patch.object(u, 'run') as run, patch.object(u, 'enroll_operations_activity_key', return_value=None), patch('builtins.input', side_effect=AssertionError('No prompt')):
            self.assertEqual(u.ensure_operations_activity(self.root), 'needs_configuration')
            run.assert_not_called()

    def test_local_database_does_not_imply_central_role(self):
        (self.root/'var/lib/mysql/taransvar').mkdir(parents=True)
        with patch.object(u, 'run', return_value=Mock(stdout='0\n')) as run:
            self.assertIs(u.operations_central_database(self.root), False)
            self.assertIn('isGlobalDbServer', run.call_args.args[0][-1])
        with patch.object(u, 'run', return_value=Mock(stdout='1\n')):
            self.assertIs(u.operations_central_database(self.root), True)
        with patch.object(u, 'run', side_effect=OSError):
            self.assertIsNone(u.operations_central_database(self.root))

    def test_wrong_loopback_enrollment_does_not_reuse_its_key(self):
        cfg = self.root/'etc/tarasecfw.conf'
        cfg.parent.mkdir(parents=True)
        cfg.write_text('DBSERVER=100.68.126.0\n')
        path = self.root/'etc/tarasec/operations-activity.json'
        path.parent.mkdir()
        path.write_text('{"demo_url":"http://127.0.0.1/script/operationsActivity.php"}')
        (path.parent/'operations-activity.key').write_text('a'*64)
        with patch.object(u, 'operations_central_database', return_value=False), patch.object(u, 'enroll_operations_activity_key', return_value=None), patch.object(u, 'run') as run:
            self.assertEqual(u.ensure_operations_activity(self.root), 'needs_configuration')
            run.assert_not_called()

    def test_unknown_central_role_never_enrolls_local_feed(self):
        with patch.object(u, 'operations_central_database', return_value=None), patch.object(u, 'run') as run:
            self.assertEqual(u.ensure_operations_activity(self.root), 'needs_configuration')
            run.assert_not_called()

    def test_activity_key_registration_uses_separate_key_and_verified_route(self):
        private = self.root/'etc/tarasec'
        private.mkdir(parents=True)
        (private/'agent-enrollment.json').write_text('{"approval_url":"https://tarasec.org/ops/agent/api.php"}')
        (private/'agent-node.token').write_text('a'*64)
        for path in private.iterdir(): path.chmod(0o600)
        source='100.68.176.110'
        route=Mock(returncode=0, stdout=u.json.dumps([dict(dev='wt0',prefsrc=source)]))
        response=Mock()
        response.__enter__=Mock(return_value=response)
        response.__exit__=Mock(return_value=False)
        response.read.return_value=u.json.dumps(dict(ok=True,approved=True,scope='operations_activity',source_ip=source)).encode()
        opener=Mock(); opener.open.return_value=response
        with patch.object(u, 'run', return_value=route), patch('enroll_google_manager.private_read', side_effect=lambda path: Path(path).read_text()), patch.object(u.urllib.request,'build_opener',return_value=opener):
            path=u.enroll_operations_activity_key('http://100.68.126.0/script/operationsActivity.php',self.root)
        self.assertEqual(path,str(private/'operations-central-node.key'))
        key=Path(path).read_text().strip()
        self.assertNotEqual(key,'a'*64)
        request=opener.open.call_args.args[0]
        self.assertEqual(request.headers['Authorization'],'Bearer '+'a'*64)
        payload=u.json.loads(request.data)
        self.assertNotIn(key,request.data.decode())
        self.assertEqual(payload['token_hash'],__import__('hashlib').sha256(key.encode()).hexdigest())
        self.assertEqual(payload['source_ip'],source)
        self.assertEqual(Path(path).stat().st_mode & 0o777,0o600)
        response.read.return_value=b'{"ok":true,"approved":false,"state":"pending"}'
        with patch.object(u, 'run', return_value=route), patch('enroll_google_manager.private_read', side_effect=lambda path: Path(path).read_text()), patch.object(u.urllib.request,'build_opener',return_value=opener), patch.object(u,'wait_operations_approval') as wait:
            self.assertIsNone(u.enroll_operations_activity_key('http://100.68.126.0/script/operationsActivity.php',self.root))
            wait.assert_not_called()
        self.assertEqual(Path(path).read_text().strip(),key)

    def test_activity_registration_never_reads_identity_on_wrong_route(self):
        with patch.object(u,'run',return_value=Mock(returncode=0,stdout='[{"dev":"eth0"}]')), patch('enroll_google_manager.private_read') as read, patch.object(u.urllib.request,'build_opener') as http:
            self.assertIsNone(u.enroll_operations_activity_key('http://100.68.126.0/script/operationsActivity.php',self.root))
            read.assert_not_called()
            http.assert_not_called()

    def test_activity_repair_is_separate_from_full_upgrade(self):
        u.MODE.write_text('demo\n')
        with patch.object(u.sys.stdin,'isatty',return_value=True), patch.object(u,'run') as run, patch.object(u,'backup'), patch.object(u,'ensure_operations_activity',return_value='active') as configure, patch.object(u,'apply_feature') as apply, patch('builtins.input',side_effect=AssertionError('No full-upgrade prompts')), patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.main(['upgrade','--configure-activity','--roles','node']),0)
        configure.assert_called_once_with(interactive=True)
        apply.assert_not_called()
        run.assert_called_once_with(['bash',u.REPO/'misc/install_operations_agent.sh'])

    def test_normal_upgrade_includes_activity_configuration(self):
        u.MODE.write_text('demo\n')
        with patch.object(u,'FEATURES',(('operations','Operations',{'node'}),)), patch.object(u,'COMMAND',self.root/'tarasec'), patch.object(u.sys.stdin,'isatty',return_value=True), patch('builtins.input',side_effect=[]), patch.object(u,'apply_feature') as apply, patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.main(['upgrade','--roles','node']),0)
        self.assertTrue(apply.call_args.kwargs['configure_activity'])

    def test_configured_activity_is_reused_without_prompt_in_normal_upgrade(self):
        path=self.root/'etc/tarasec/operations-activity.json'
        path.parent.mkdir(parents=True)
        path.write_text('{"demo_url":"https://example.test/feed","demo_collector":"/collector"}')
        sample=dict(complete=True,active_demo=False,checked_at=u.time.time())
        with patch('operations_agent.trusted',return_value=Path('/collector')), patch.object(u,'run',return_value=Mock(stdout=u.json.dumps(sample))), patch('builtins.input',side_effect=AssertionError('Existing enrollment must not prompt')), patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.ensure_operations_activity(self.root,interactive=True),'active')

    def test_mode_is_explicit(self):
        self.assertEqual(u.read_mode(), 'unconfigured')
        u.MODE.write_text('production\n')
        self.assertEqual(u.read_mode(), 'production')
        u.MODE.write_text('invalid')
        with self.assertRaises(ValueError): u.read_mode()

    def test_current_ssh_window_is_checked_without_mutations(self):
        config=self.root/'etc';config.mkdir()
        (config/'tarasec-server-manager.conf').write_text('SSH_GOOGLE_REOPEN_ENABLED=yes\n')
        (config/'tarasecfw.conf').write_text('SSH_PORT=5822\n')
        (config/'tarasec').mkdir();(config/'tarasec/agent-enrollment.json').write_text('{}')
        installed=self.root/'usr/local/lib/tarasec';installed.mkdir(parents=True)
        for name in ('ssh_google_window.py','local_manager_policy.py','agent_approval_worker.py','ssh_approval_poll.py'):
            (installed/name).write_bytes((u.REPO/'misc'/name).read_bytes())
        with patch.object(u,'approval_scheduling_active',return_value=True), patch.object(u,'run') as run:
            self.assertTrue(u.ssh_window_current(self.root))
        self.assertEqual(run.call_count,2)
        self.assertTrue(all('-C' in c.args[0] for c in run.call_args_list))
        with patch.object(u,'approval_scheduling_active',return_value=False), patch.object(u,'run') as run:
            self.assertFalse(u.ssh_window_current(self.root))
        with patch.object(u,'approval_scheduling_active',return_value=True), patch.object(u,'run',side_effect=u.subprocess.CalledProcessError(1,['iptables'])):
            self.assertFalse(u.ssh_window_current(self.root))
        (installed/'ssh_google_window.py').write_text('outdated')
        with patch.object(u,'run') as run:
            self.assertFalse(u.ssh_window_current(self.root))
        run.assert_not_called()

    def test_coordinator_schedules_approvals_without_their_timers(self):
        # The node coordinator disables the standalone approval timers and runs the jobs itself.
        states={'tarasec-node-coordinator.service':True}
        with patch.object(u,'unit_active',side_effect=lambda unit: states.get(unit,False)):
            self.assertTrue(u.approval_scheduling_active())
            states.clear()
            self.assertFalse(u.approval_scheduling_active())
            states.update({'tarasec-agent-approvals.timer':True,'tarasec-ssh-approval-poll.timer':True})
            self.assertTrue(u.approval_scheduling_active())
            states['tarasec-ssh-approval-poll.timer']=False
            self.assertFalse(u.approval_scheduling_active())

    def test_current_ssh_window_skips_prompt_in_both_modes(self):
        for mode in ('demo','production'):
            u.MODE.write_text(mode+'\n')
            with patch.object(u,'ssh_window_current',return_value=True), patch.object(u,'FEATURES',(('ssh-window','SSH window',{'node'}),)), patch.object(u,'COMMAND',self.root/'tarasec'), patch.object(u.sys.stdin,'isatty',return_value=True), patch('builtins.input',side_effect=[]) as prompt, patch.object(u,'apply_feature') as apply, patch('sys.stdout',new=io.StringIO()):
                self.assertEqual(u.main(['upgrade','--roles','node']),0)
            self.assertEqual(prompt.call_count, 0)
            apply.assert_not_called()

    def test_new_agent_requires_installation_confirmation_in_demo(self):
        u.MODE.write_text('demo\n')
        with patch.object(u, 'operations_installed', return_value=False), patch.object(u, 'FEATURES', (('operations', 'AI agent', {'node'}),)), patch.object(u, 'COMMAND', self.root/'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=['no']) as prompt, patch.object(u, 'apply_feature') as apply, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade','--roles','node']),0)
        self.assertEqual(prompt.call_count, 1)
        apply.assert_not_called()

    def test_agent_activation_uses_selected_mode_only_after_successful_probe(self):
        path = self.root/'etc/tarasec/operations-agent.json'
        path.parent.mkdir(parents=True)
        original = '{"mode":"inspect","model_url":"https://example.test/agent","quiet_seconds":300}'
        for mode in ('demo','production'):
            u.MODE.write_text(mode+'\n')
            path.write_text(original)
            with patch.object(u,'configure_operations_model',return_value=True), patch.object(u.subprocess,'run',return_value=Mock(returncode=1)), patch.object(u,'run') as run:
                result=u.activate_operations(self.root/'backup',root=self.root)
            self.assertTrue(result['pending_configuration'])
            self.assertEqual(path.read_text(),original)
            run.assert_not_called()
            with patch.object(u,'configure_operations_model',return_value=True), patch.object(u.subprocess,'run',return_value=Mock(returncode=0)), patch.object(u,'run') as run:
                result=u.activate_operations(self.root/'backup',root=self.root)
            self.assertEqual(result['activation'],'active')
            self.assertEqual(u.json.loads(path.read_text())['mode'],mode)
            self.assertEqual(u.json.loads(path.read_text())['quiet_seconds'],300)
            run.assert_any_call(['systemctl','enable','--now','tarasec-operations-agent.timer'])

    def test_failed_model_probe_shows_only_allowlisted_diagnostics(self):
        path=self.root/'etc/tarasec/operations-agent.json';path.parent.mkdir(parents=True);path.write_text('{"mode":"inspect","model_url":"https://user:password-secret@flowise.example:8443/chatflow-secret?token=query-secret#fragment-secret"}')
        u.MODE.write_text('demo\n')
        report={'code':'authentication_failed','stage':'model_request','http_status':401,'message':'private-secret'}
        with patch.object(u,'configure_operations_model',return_value=True),patch.object(u,'ensure_operations_activity',return_value='active'),patch.object(u.subprocess,'run',return_value=Mock(returncode=1,stdout=u.json.dumps(report))) as probe,patch.object(u,'run') as run,patch('sys.stdout',new=io.StringIO()) as output:
            result=u.activate_operations(self.root/'backup',root=self.root)
        self.assertIn('Model check destination: https://flowise.example:8443\n', output.getvalue())
        for private in ('user:', 'password-secret', 'chatflow-secret', 'query-secret', 'fragment-secret'):
            self.assertNotIn(private, output.getvalue())
        self.assertIn('authentication_failed',output.getvalue());self.assertIn('401',output.getvalue())
        self.assertNotIn('private-secret',output.getvalue());self.assertEqual(result['connection_check'],'authentication_failed')
        self.assertIn('--deployed-runtime',probe.call_args.args[0]);run.assert_not_called()

    def test_temporary_model_failure_is_retried_before_activation_is_left_pending(self):
        path=self.root/'etc/tarasec/operations-agent.json';path.parent.mkdir(parents=True);path.write_text('{"mode":"inspect"}')
        u.MODE.write_text('demo\n')
        bad=Mock(returncode=1,stdout=u.json.dumps({'code':'model_http_error','stage':'model_request','http_status':502}))
        with patch.object(u,'configure_operations_model',return_value=True),patch.object(u,'ensure_operations_activity',return_value='active'),\
                patch.object(u.subprocess,'run',side_effect=[bad,Mock(returncode=0,stdout='{}')]) as probe,patch.object(u.time,'sleep') as sleep,\
                patch.object(u,'run'),patch('sys.stdout',new=io.StringIO()) as output:
            result=u.activate_operations(self.root/'backup',root=self.root)
        self.assertEqual(result['activation'],'active');self.assertEqual(probe.call_count,2)
        sleep.assert_called_once_with(10);self.assertIn('retrying',output.getvalue())

    def test_lasting_or_permanent_model_failures_are_not_retried_forever(self):
        path=self.root/'etc/tarasec/operations-agent.json';path.parent.mkdir(parents=True);path.write_text('{"mode":"inspect"}')
        u.MODE.write_text('demo\n')
        for report,calls in (({'code':'model_http_error','http_status':503},3),({'code':'authentication_failed','http_status':401},1),({'code':'model_http_error','http_status':404},1)):
            with self.subTest(report),patch.object(u,'configure_operations_model',return_value=True),patch.object(u,'ensure_operations_activity',return_value='active'),\
                    patch.object(u.subprocess,'run',return_value=Mock(returncode=1,stdout=u.json.dumps(report))) as probe,patch.object(u.time,'sleep'),\
                    patch.object(u,'run'),patch('sys.stdout',new=io.StringIO()):
                self.assertTrue(u.activate_operations(self.root/'backup',root=self.root)['pending_configuration'])
            self.assertEqual(probe.call_count,calls)

    def test_quota_diagnostic_reaches_cli_and_partial_receipt_without_schema_speculation(self):
        path=self.root/'etc/tarasec/operations-agent.json';path.parent.mkdir(parents=True);path.write_text('{"mode":"inspect","model_connection":"local-flowise"}')
        u.MODE.write_text('demo\n')
        report={'code':'provider_quota_exhausted','stage':'model_request','http_status':500,'message':'private-secret'}
        with patch.object(u,'configure_operations_model',return_value=True),patch.object(u,'ensure_operations_activity',return_value='active'),patch.object(u.subprocess,'run',return_value=Mock(returncode=1,stdout=u.json.dumps(report))),patch.object(u,'run') as run,patch('sys.stdout',new=io.StringIO()) as output:
            result=u.activate_operations(self.root/'backup',root=self.root)
        self.assertIn('credits/quota exhausted',output.getvalue())
        self.assertNotIn('chatflow may',output.getvalue());self.assertNotIn('private-secret',output.getvalue())
        self.assertEqual(result['connection_check'],'provider_quota_exhausted');run.assert_not_called()

    def test_invalid_probe_output_is_not_published_or_trusted(self):
        path=self.root/'etc/tarasec/operations-agent.json';path.parent.mkdir(parents=True);path.write_text('{"mode":"inspect"}')
        u.MODE.write_text('demo\n')
        with patch.object(u,'configure_operations_model',return_value=True),patch.object(u,'ensure_operations_activity',return_value='active'),patch.object(u.subprocess,'run',return_value=Mock(returncode=1,stdout='{"code":["private-secret"]}')),patch.object(u,'run'),patch('sys.stdout',new=io.StringIO()) as output:
            self.assertTrue(u.activate_operations(self.root/'backup',root=self.root)['pending_configuration'])
        self.assertNotIn('private-secret',output.getvalue())

    def test_missing_model_configuration_is_pending_not_completed(self):
        path=self.root/'etc/tarasec/operations-agent.json'
        path.parent.mkdir(parents=True);path.write_text('{"mode":"inspect","model_url":""}')
        u.MODE.write_text('demo\n')
        with patch.object(u.sys.stdin,'isatty',return_value=False), patch.object(u.subprocess,'run') as run:
            result=u.activate_operations(self.root/'backup',root=self.root)
        run.assert_not_called()
        record={}
        u.record_feature_result(record,'operations',result,5,'a'*40)
        self.assertEqual(record['status'],'partial')

    def test_guided_connection_saves_private_settings_and_retries_url(self):
        path=self.root/'etc/tarasec/operations-agent.json'
        path.parent.mkdir(parents=True);path.write_text('{"mode":"inspect"}')
        policy={'mode':'inspect'}
        with patch.object(u.sys.stdin,'isatty',return_value=True),patch('builtins.input',side_effect=['flowise','invalid','https://example.test/prediction/agent']),patch.object(u.getpass,'getpass',return_value='private-test-key'),patch('sys.stdout',new=io.StringIO()) as output:
            self.assertTrue(u.configure_operations_model(policy,path,self.root/'backup',root=self.root,choose_provider=True))
        self.assertNotIn('private-test-key',output.getvalue())
        key=Path(policy['model_key_file'])
        self.assertEqual(key.stat().st_mode & 0o777,0o600)
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        self.assertEqual(policy['mode'],'inspect')
        with patch('builtins.input',side_effect=AssertionError('Must reuse configured connection')):
            self.assertTrue(u.configure_operations_model(policy,path,self.root/'backup',root=self.root))

    def test_existing_openai_and_flowise_connections_are_reused_without_prompts(self):
        key=self.root/'model.key';key.write_text('private-test-key')
        for provider,fields in [('flowise',{'model_url':'https://example.test/prediction','model_key_file':str(key)}),
                                ('openai',{'openai_model':'test-model','openai_key_file':str(key)})]:
            policy={'model_provider':provider,**fields};before=dict(policy)
            with patch('builtins.input',side_effect=AssertionError('Existing provider must not prompt')),patch.object(u.getpass,'getpass',side_effect=AssertionError('Do not ask for an existing key')),patch.object(u,'enroll_operations_model') as enroll,patch('sys.stdout',new=io.StringIO()) as output:
                self.assertTrue(u.configure_operations_model(policy,self.root/'policy.json',self.root/'backup'))
            self.assertEqual(policy,before);enroll.assert_not_called()
            self.assertNotIn('private-test-key',output.getvalue())

    def test_complete_hosted_connection_is_reused_without_reenrollment(self):
        key=self.root/'node.token';key.write_text('private-node-token')
        policy={'model_provider':'flowise','model_connection':'tarasec','model_url':'https://example.test/model','model_key_file':str(key)}
        with patch.object(u,'enroll_operations_model',side_effect=AssertionError('No repeat enrollment')),patch('builtins.input',side_effect=AssertionError('No provider prompt')),patch('sys.stdout',new=io.StringIO()):
            self.assertTrue(u.configure_operations_model(policy,self.root/'policy.json',self.root/'backup'))

    def test_incomplete_existing_connection_is_retained_without_provider_or_key_prompt(self):
        for fields in [dict(model_provider='flowise',model_url='https://example.test/prediction',model_key_file=str(self.root/'missing.key')),
                       dict(model_provider='openai',openai_model='test-model',openai_key_file=str(self.root/'empty.key')),
                       dict(model_provider='openai',openai_key_file=str(self.root/'missing.key'))]:
            (self.root/'empty.key').write_text('')
            path=self.root/'policy.json';path.write_text(u.json.dumps(fields));before=path.read_bytes()
            with patch('builtins.input',side_effect=AssertionError('Do not reset an existing provider')),patch.object(u.getpass,'getpass',side_effect=AssertionError('Do not request replacement credentials')),patch.object(u,'enroll_operations_model') as enroll,patch('sys.stdout',new=io.StringIO()) as output:
                self.assertFalse(u.configure_operations_model(fields,path,self.root/'backup'))
            self.assertEqual(path.read_bytes(),before);enroll.assert_not_called()
            self.assertIn('connection retained',output.getvalue())

    def test_unreadable_existing_key_reports_prerequisite_without_reconfiguration(self):
        key=self.root/'model.key';key.write_text('private-test-key')
        policy={'model_provider':'flowise','model_url':'https://example.test/prediction','model_key_file':str(key)}
        with patch.object(Path,'read_text',side_effect=PermissionError('private-detail')),patch('builtins.input',side_effect=AssertionError('No provider prompt')),patch('sys.stdout',new=io.StringIO()) as output:
            self.assertFalse(u.configure_operations_model(policy,self.root/'policy.json',self.root/'backup'))
        self.assertIn('credential file is unreadable',output.getvalue())
        self.assertNotIn('private-detail',output.getvalue())

    def test_unsupported_existing_provider_does_not_fall_back_to_new_setup(self):
        with patch('builtins.input',side_effect=AssertionError('Do not reset unknown configuration')),patch('sys.stdout',new=io.StringIO()) as output:
            self.assertFalse(u.configure_operations_model({'model_provider':'custom'},self.root/'policy.json',self.root/'backup'))
        self.assertIn('unsupported',output.getvalue())

    def local_flowise_fixture(self):
        source=self.root/'etc/tarasec.conf';source.parent.mkdir(parents=True,exist_ok=True)
        source.write_text('existing INI settings with a private key')
        policy_path=source.parent/'tarasec/operations-agent.json'
        policy_path.parent.mkdir();policy_path.write_text('{"mode":"inspect","model_url":""}')
        cfg={'TARASEC_FLOWISE_URL':'https://example.test/prediction/existing','TARASEC_FLOWISE_API_KEY':'private-existing-key'}
        return source,policy_path,cfg

    def test_unconfigured_agent_reuses_existing_local_flowise_without_prompts(self):
        source,path,cfg=self.local_flowise_fixture();before=source.read_bytes();policy=u.json.loads(path.read_text())
        with patch('operations_agent.trusted',side_effect=lambda p:Path(p)),patch.object(u,'run',return_value=Mock(stdout=u.json.dumps(cfg))) as run,patch('builtins.input',side_effect=AssertionError('Reuse the configured provider')),patch.object(u.getpass,'getpass',side_effect=AssertionError('Do not ask for an existing key')),patch('sys.stdout',new=io.StringIO()) as output:
            self.assertTrue(u.configure_operations_model(policy,path,self.root/'backup',self.root))
        self.assertEqual(policy['model_connection'],'local-flowise')
        self.assertEqual(policy['model_url'],cfg['TARASEC_FLOWISE_URL'])
        self.assertEqual(Path(policy['model_key_file']).read_text().strip(),cfg['TARASEC_FLOWISE_API_KEY'])
        self.assertEqual(Path(policy['model_key_file']).stat().st_mode & 0o777,0o600)
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        self.assertEqual(policy['mode'],'inspect');self.assertEqual(source.read_bytes(),before)
        self.assertNotIn('private-existing-key',output.getvalue())
        self.assertNotIn('private-existing-key',str(run.call_args))
        self.assertNotIn('private-existing-key',path.read_text())

    def test_interrupted_matching_credential_import_can_resume(self):
        source,path,cfg=self.local_flowise_fixture()
        (path.parent/'operations-model.key').write_text(cfg['TARASEC_FLOWISE_API_KEY'])
        with patch('operations_agent.trusted',side_effect=lambda p:Path(p)),patch.object(u,'run',return_value=Mock(stdout=u.json.dumps(cfg))),patch('builtins.input',side_effect=AssertionError('No provider prompt')),patch('sys.stdout',new=io.StringIO()):
            self.assertTrue(u.configure_operations_model({},path,self.root/'backup',self.root))

    def test_shared_settings_never_replace_a_different_existing_agent_key(self):
        source,path,cfg=self.local_flowise_fixture();key=path.parent/'operations-model.key';key.write_text('different-owner-key')
        before=path.read_bytes()
        with patch('operations_agent.trusted',side_effect=lambda p:Path(p)),patch.object(u,'run',return_value=Mock(stdout=u.json.dumps(cfg))),patch('sys.stdout',new=io.StringIO()):
            self.assertFalse(u.configure_operations_model({},path,self.root/'backup',self.root))
        self.assertEqual(key.read_text(),'different-owner-key');self.assertEqual(path.read_bytes(),before)

    def test_existing_agent_connection_takes_priority_over_shared_flowise(self):
        source,path,cfg=self.local_flowise_fixture();key=self.root/'own.key';key.write_text('own-key')
        policy={'model_provider':'openai','openai_model':'existing-model','openai_key_file':str(key)}
        with patch.object(u,'reuse_local_flowise',side_effect=AssertionError('Do not replace existing agent settings')),patch('sys.stdout',new=io.StringIO()):
            self.assertTrue(u.configure_operations_model(policy,path,self.root/'backup',self.root))
        self.assertEqual(policy['model_provider'],'openai')

    def test_invalid_or_incomplete_shared_connection_does_not_open_provider_picker(self):
        source,path,cfg=self.local_flowise_fixture();before=path.read_bytes()
        for settings in [dict(cfg,TARASEC_FLOWISE_API_KEY=''),dict(cfg,TARASEC_FLOWISE_URL='https://user:secret@example.test/prediction')]:
            policy=u.json.loads(before)
            with patch('operations_agent.trusted',side_effect=lambda p:Path(p)),patch.object(u,'run',return_value=Mock(stdout=u.json.dumps(settings))),patch('builtins.input',side_effect=AssertionError('No alternate provider')),patch('sys.stdout',new=io.StringIO()):
                self.assertFalse(u.configure_operations_model(policy,path,self.root/'backup',self.root))
            self.assertEqual(path.read_bytes(),before)
            self.assertFalse((path.parent/'operations-model.key').exists())

    def test_untrusted_shared_connection_is_not_imported(self):
        source,path,cfg=self.local_flowise_fixture();before=path.read_bytes()
        with patch('operations_agent.trusted',side_effect=ValueError('unsafe')),patch.object(u,'run') as run,patch('builtins.input',side_effect=AssertionError('No provider picker')),patch('sys.stdout',new=io.StringIO()):
            self.assertFalse(u.configure_operations_model({},path,self.root/'backup',self.root))
        run.assert_not_called();self.assertEqual(path.read_bytes(),before)

    def test_reused_flowise_cannot_activate_on_failed_operations_protocol_probe(self):
        source,path,cfg=self.local_flowise_fixture();u.MODE.write_text('demo\n')
        with patch('operations_agent.trusted',side_effect=lambda p:Path(p)),patch.object(u,'ensure_operations_activity',return_value='active'),patch.object(u,'run',return_value=Mock(stdout=u.json.dumps(cfg))) as run,patch.object(u.subprocess,'run',return_value=Mock(returncode=1)),patch('builtins.input',side_effect=AssertionError('No provider picker')),patch('sys.stdout',new=io.StringIO()):
            result=u.activate_operations(self.root/'backup',self.root,interactive=True)
        self.assertTrue(result['pending_configuration'])
        self.assertEqual(u.json.loads(path.read_text())['mode'],'inspect')
        self.assertTrue(all(call.args[0][0]=='php' for call in run.call_args_list),'No timer enabled before the response protocol passes')

    def test_unconfigured_interactive_setup_defaults_to_taraSec_without_prompt(self):
        path = self.root / 'policy.json'
        with patch.object(u.sys.stdin, 'isatty', return_value=True), \
                patch('builtins.input', side_effect=AssertionError('No provider prompt')), \
                patch.object(u, 'enroll_operations_model', return_value=False) as enroll:
            self.assertFalse(u.configure_operations_model({}, path, self.root / 'backup', self.root))
        enroll.assert_called_once_with({}, path, self.root / 'backup', self.root)

    def test_blank_selects_central_system_and_none_postpones(self):
        path=self.root/'policy.json'
        for answers,called in [([''],True),(['flowise',''],True),(['none'],False),(['flowise','none'],False)]:
            with patch.object(u.sys.stdin,'isatty',return_value=True),patch('builtins.input',side_effect=answers),patch.object(u,'enroll_operations_model',return_value=False) as enroll,patch.object(u.getpass,'getpass') as secret:
                self.assertFalse(u.configure_operations_model({},path,self.root/'backup',root=self.root,choose_provider=True))
            self.assertEqual(enroll.called,called)
            secret.assert_not_called()

    def test_approval_wait_uses_five_minute_deadline(self):
        with patch.object(u.time,'monotonic',side_effect=[0,0,300]),patch.object(u.time,'sleep') as sleep,patch.object(u.urllib.request,'build_opener') as opener,patch('sys.stdout',new=io.StringIO()) as output:
            answer=u.wait_operations_approval(Mock(),{'state':'pending'})
        self.assertEqual(answer['state'],'pending')
        sleep.assert_called_once_with(5)
        opener.assert_not_called()
        self.assertIn('5 minutes',output.getvalue())

    def test_ctrl_c_postpones_only_the_approval_wait(self):
        with patch.object(u.time,'monotonic',return_value=0),patch.object(u.time,'sleep',side_effect=KeyboardInterrupt),patch('sys.stdout',new=io.StringIO()) as output:
            answer=u.wait_operations_approval(Mock(),{'state':'pending'})
        self.assertFalse(answer['approved'])
        self.assertIn('Continuing remaining upgrades',output.getvalue())

    def test_approval_received_during_wait_returns_immediately(self):
        import contextlib
        response=Mock();response.read.return_value=b'{"approved":true,"model_ready":true}'
        opener=Mock();opener.open.return_value=contextlib.nullcontext(response)
        with patch.object(u.time,'monotonic',side_effect=[0,0,5]),patch.object(u.time,'sleep'),patch.object(u.urllib.request,'build_opener',return_value=opener):
            answer=u.wait_operations_approval(Mock(),{'state':'pending'})
        self.assertTrue(answer['approved'])
        self.assertEqual(opener.open.call_count,1)

    def test_central_enrollment_installs_only_node_identity_after_approval(self):
        import contextlib
        config=self.root/'etc/tarasec';config.mkdir(parents=True)
        receipt=config/'agent-enrollment.json'
        receipt.write_text('{"approval_url":"https://tarasec.org/ops/agent/api.php","nickname":"Test node"}')
        token=config/'agent-node.token';token.write_text('a'*64);token.chmod(0o600);receipt.chmod(0o600)
        path=config/'operations-agent.json';path.write_text('{}')
        u.MODE.write_text('demo\n')
        for approved in (False,True):
            response=Mock();response.read.return_value=u.json.dumps({'approved':approved,'model_ready':True}).encode()
            opener=Mock();opener.open.return_value=contextlib.nullcontext(response)
            with patch('enroll_google_manager.private_read',side_effect=lambda p:p.read_text()), patch('enroll_google_manager.urllib.request.build_opener',return_value=opener):
                policy={}
                self.assertEqual(u.enroll_operations_model(policy,path,self.root/'backup',root=self.root),approved)
            if approved:
                self.assertEqual(policy['model_connection'],'tarasec')
                self.assertEqual(policy['model_key_file'],str(token))
                self.assertTrue(policy['model_url'].endswith('action=operations_model'))
            else:self.assertEqual(path.read_text(),'{}')

    def test_choice_defaults_to_postpone_and_retries_invalid(self):
        with patch('builtins.input', side_effect=['bogus', '']):
            self.assertEqual(u.choice('Apply'), 'no')
        with patch('builtins.input', return_value='never'):
            self.assertEqual(u.choice('Apply'), 'never')

    def test_database_migration_offers_no_never(self):
        with patch('builtins.input', side_effect=['never', 'no']) as asked, patch('sys.stdout', new=io.StringIO()) as out:
            self.assertEqual(u.choice('Apply database', allow_never=False), 'no')
        self.assertEqual(asked.call_count, 2)
        self.assertIn('[yes/no]', asked.call_args.args[0])
        self.assertNotIn('never', out.getvalue().split('This step is required')[0])

    def test_an_old_never_on_the_database_is_offered_again(self):
        # Recorded before migrations became required (Audi, 2026-12-08).
        u.MODE.write_text('production\n')
        u.save({'features': {'database': {'choice': 'never', 'status': 'declined'}}, 'history': []})
        with patch.object(u, 'FEATURES', (('database', 'Database', {'node'}),)), patch.object(u, 'COMMAND', self.root / 'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=['yes']) as asked, patch.object(u, 'apply_feature') as apply, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--roles', 'node']), 0)
        apply.assert_called_once()
        self.assertIn('[yes/no]', asked.call_args.args[0])
        self.assertEqual(u.load_state()['features']['database']['status'], 'completed')

    def test_backups_retain_original_and_credentials(self):
        source = self.root / 'configuration'
        source.write_text('original')
        dest = self.root / 'backup'
        u.backup(source, dest)
        source.write_text('changed')
        u.backup(source, dest)
        self.assertEqual((dest / str(source).lstrip('/')).read_text(), 'original')
        src, dst = self.root / 'src', self.root / 'dst'
        src.mkdir(); dst.mkdir()
        (src / 'dbfunc.php').write_text('repo credentials')
        (dst / 'dbfunc.php').write_text('local credentials')
        (src / 'controller.php').write_text('new')
        u.copy_tree(src, dst, ('dbfunc.php',))
        self.assertEqual((dst / 'dbfunc.php').read_text(), 'local credentials')
        self.assertEqual((dst / 'controller.php').read_text(), 'new')

    def test_plan_does_not_write_or_execute(self):
        with patch.object(u, 'run') as run, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--plan', '--roles', 'node']), 0)
        run.assert_not_called()
        self.assertFalse(u.STATE.exists())
        self.assertFalse(u.MODE.exists())

    def test_private_state_and_history(self):
        state = {'features': {'google': {'choice': 'never'}}, 'history': [{'mode': 'demo'}]}
        u.save(state)
        self.assertEqual(u.load_state(), state)
        self.assertEqual(u.STATE.stat().st_mode & 0o777, 0o600)

    def test_symlink_deployment_refused(self):
        src, dst = self.root / 'src', self.root / 'dst'
        src.mkdir(); dst.mkdir()
        (src / 'file').write_text('new')
        sensitive = self.root / 'sensitive'; sensitive.write_text('keep')
        (dst / 'file').symlink_to(sensitive)
        with self.assertRaises(ValueError): u.copy_tree(src, dst)
        self.assertEqual(sensitive.read_text(), 'keep')

    def test_database_dump_failure_prevents_migration(self):
        error = u.subprocess.CalledProcessError(1, 'mariadb-dump')
        def execute(argv, **kwargs):
            if 'stdout' in kwargs:
                kwargs['stdout'].write(b'incomplete backup')
                raise error
            return Mock(stdout='99' if 'taransvar' in argv else '1024')
        with patch.object(u.shutil, 'which', side_effect=lambda name:name), patch.object(u.shutil,'disk_usage',return_value=Mock(free=1024**3)), patch.object(u, 'run', side_effect=execute) as run:
            with self.assertRaises(u.DatabaseStepError) as caught:
                u.apply_feature('database', self.root / 'backup')
        self.assertEqual(caught.exception.safe_reason, 'Database backup failed (exit 1)')
        self.assertEqual(run.call_count, 3)
        self.assertEqual(run.call_args.args[0][0], 'mariadb-dump')
        self.assertFalse((self.root/'backup/taransvar.sql.partial').exists())
        self.assertFalse((self.root/'backup/taransvar.sql').exists())

    def test_current_schema_needs_no_dump_or_space(self):
        # Use the checkout's latest migration so a new schema version cannot stale this test.
        latest=max(map(int,re.findall(r'^#version\s+(\d+)\b',(u.REPO/'misc/install.sql').read_text(),re.M)))
        with patch.object(u.shutil,'which',side_effect=lambda name:name),patch.object(u,'run',return_value=Mock(stdout=str(latest))) as run,patch.object(u.shutil,'disk_usage') as disk:
            result=u.apply_feature('database',self.root/'backup')
        self.assertEqual(result['migration'],'not_needed')
        self.assertEqual(run.call_count,1)
        disk.assert_not_called()

    def test_database_space_check_precedes_dump_and_migration(self):
        with patch.object(u.shutil,'which',side_effect=lambda name:name),patch.object(u,'run',side_effect=[Mock(stdout='99'),Mock(stdout='1000000')]) as run,patch.object(u.shutil,'disk_usage',return_value=Mock(free=100)):
            with self.assertRaisesRegex(ValueError,'Insufficient space'):
                u.apply_feature('database',self.root/'backup')
        self.assertEqual(run.call_count,2)
        self.assertFalse((self.root/'backup/taransvar.sql.partial').exists())

    def _dump_with_row_skipping(self, supported):
        calls = []
        def execute(argv, **kwargs):
            calls.append(list(map(str, argv)))
            if 'stdout' in kwargs:
                kwargs['stdout'].write(b'-- Dump completed\n'); return Mock()
            if 'SELECT dbVersion FROM setup' in argv: return Mock(stdout='1')
            if any('information_schema' in str(a) for a in argv): return Mock(stdout='1024')
            return Mock(stdout='')
        output = io.StringIO()
        with patch.object(u.shutil, 'which', side_effect=lambda name: name), \
             patch.object(u, 'dump_can_skip_table_data', return_value=supported), \
             patch.object(u.shutil, 'disk_usage', return_value=Mock(free=1024**3)), \
             patch.object(u, 'run', side_effect=execute), patch('sys.stdout', new=output):
            u.apply_feature('database', self.root / 'backup')
        size_query = next(a for c in calls for a in c if 'information_schema' in a)
        dump_argv = next(c for c in calls if c[0] == 'mariadb-dump')
        return size_query, dump_argv, output.getvalue()

    def test_premigration_dump_skips_bulk_telemetry_rows_when_supported(self):
        size_query, dump_argv, text = self._dump_with_row_skipping(True)
        for table in u.BULK_TELEMETRY_TABLES:
            self.assertIn(f"table_name<>'{table}'", size_query)
            self.assertIn(f'--ignore-table-data=taransvar.{table}', dump_argv)
        self.assertEqual(dump_argv[-1], 'taransvar')
        self.assertIn('keeps the table definitions but not the rows', text)
        self.assertTrue((self.root / 'backup/taransvar.sql').exists())

    def test_premigration_dump_stays_full_without_row_skipping_support(self):
        size_query, dump_argv, text = self._dump_with_row_skipping(False)
        self.assertNotIn('table_name<>', size_query)
        self.assertFalse(any(a.startswith('--ignore-table-data') for a in dump_argv))
        self.assertNotIn('not the rows', text)

    def test_dump_row_skipping_probe_fails_closed(self):
        with patch.object(u.subprocess, 'run', side_effect=FileNotFoundError):
            self.assertFalse(u.dump_can_skip_table_data('mysqldump'))
        with patch.object(u.subprocess, 'run', return_value=Mock(returncode=0, stdout='--ignore-table=name')):
            self.assertFalse(u.dump_can_skip_table_data('mysqldump'))
        with patch.object(u.subprocess, 'run', return_value=Mock(returncode=0, stdout='--ignore-table-data=name')):
            self.assertTrue(u.dump_can_skip_table_data('mariadb-dump'))

    def test_production_refuses_active_services(self):
        with patch.object(u, 'settings', return_value={}), patch.object(u.subprocess, 'run', return_value=Mock(returncode=0)):
            with self.assertRaisesRegex(ValueError, 'Release active demo'):
                u.production_preflight()

    def test_production_refuses_active_demo_db_rows(self):
        def execute(args, **kwargs):
            return Mock(stdout='demoSshSession\ninternalInfections\n' if args[-1] == 'SHOW TABLES' else '1\n')
        with patch.object(u, 'settings', return_value={}), patch.object(u.subprocess, 'run', return_value=Mock(returncode=1)), patch.object(u, 'run', side_effect=execute):
            with self.assertRaisesRegex(ValueError, 'Finish/reset active sessions'):
                u.production_preflight(['database'])

    def test_never_is_skipped_and_failure_stops_following_features(self):
        u.MODE.write_text('demo\n')
        u.save({'features': {'google': {'choice': 'never', 'status': 'declined'}}, 'history': []})
        features = (('google', 'Google', {'node'}), ('runtime', 'Runtime', {'node'}), ('ssh-key', 'Key', {'node'}))
        with patch.object(u, 'FEATURES', features), patch.object(u, 'COMMAND', self.root / 'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=['yes']), patch.object(u, 'apply_feature', side_effect=ValueError('prerequisite missing')) as apply, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--roles', 'node']), 1)
        self.assertEqual(apply.call_count, 1)
        self.assertEqual(apply.call_args.args[0], 'runtime')
        state = u.load_state()
        self.assertEqual(state['features']['runtime']['status'], 'failed')
        self.assertEqual(state['features']['google']['choice'], 'never')
        self.assertNotIn('ssh-key', state['features'])

    def test_review_declined_offers_feature_again(self):
        u.MODE.write_text('demo\n')
        u.save({'features': {'google': {'choice': 'never'}}, 'history': []})
        with patch.object(u, 'FEATURES', (('google', 'Google', {'node'}),)), patch.object(u, 'COMMAND', self.root / 'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=['yes']), patch.object(u, 'apply_feature') as apply, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--roles', 'node', '--review-declined']), 0)
        apply.assert_called_once()
        self.assertEqual(u.load_state()['features']['google']['status'], 'completed')

    def test_production_rejects_automatic_even_with_legacy_opt_in(self):
        u.MODE.write_text('production\n')
        u.save({'mode':'production','roles':['node'],'automatic_enabled':True,'features':{},'history':[]})
        with patch.object(u, 'detect_roles', side_effect=AssertionError('Saved roles must not inspect the host')), patch.object(u, 'apply_feature') as apply, patch('sys.stdout', new=io.StringIO()):
            with self.assertRaisesRegex(ValueError, 'confirmation for every upgrade'):
                u.main(['upgrade', '--automatic'])
        apply.assert_not_called()

    def test_demo_medium_update_needs_no_feature_prompt(self):
        u.MODE.write_text('demo\n')
        with patch.object(u, 'FEATURES', (('operations', 'Operations', {'node'}),)), patch.object(u, 'COMMAND', self.root / 'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=[]) as prompt, patch.object(u, 'apply_feature') as apply, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--roles', 'node']), 0)
        self.assertEqual(prompt.call_count, 0)
        apply.assert_called_once()
        self.assertEqual(u.load_state()['features']['operations']['approval'], 'demo_policy')

    def test_production_asks_again_on_every_run(self):
        u.MODE.write_text('production\n')
        features = (('operations', 'Operations', {'node'}),)
        for attempt in range(2):
            with patch.object(u, 'FEATURES', features), patch.object(u, 'COMMAND', self.root / 'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=['yes']) as prompt, patch.object(u, 'apply_feature') as apply, patch('sys.stdout', new=io.StringIO()):
                self.assertEqual(u.main(['upgrade', '--roles', 'node']), 0)
            self.assertEqual(prompt.call_count, 1)
            apply.assert_called_once()
            self.assertEqual(u.load_state()['features']['operations']['approval'], 'user_confirmation')

    def test_automatic_demo_applies_new_bounded_component_without_opt_in(self):
        u.MODE.write_text('demo\n')
        u.save({'mode':'demo','roles':['node'],'automatic_enabled':False,'features':{},'history':[]})
        with patch.object(u, 'FEATURES', (('operations', 'Operations', {'node'}),)), patch.object(u, 'apply_feature') as apply, patch('builtins.input', side_effect=AssertionError('No unattended prompts')), patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--automatic']), 0)
        apply.assert_called_once()
        self.assertEqual(u.load_state()['features']['operations']['approval'], 'demo_policy')

    def test_legacy_gatekeeper_config_is_detected_without_node_receipt(self):
        config = self.root / 'etc/tarasec/gatekeeper-google.php'
        config.parent.mkdir(parents=True)
        config.write_text('<?php return [];')
        self.assertTrue(u.existing_google_setup(self.root))
        self.assertFalse((config.parent / 'agent-enrollment.json').exists())

    def test_existing_google_refresh_in_demo_has_no_upgrade_prompt(self):
        u.MODE.write_text('demo\n')
        with patch.object(u, 'existing_google_setup', return_value=True), patch.object(u, 'FEATURES', (('google', 'Google', {'node'}),)), patch.object(u, 'COMMAND', self.root / 'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=[]) as prompt, patch.object(u, 'apply_feature') as apply, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--roles', 'node']), 0)
        self.assertEqual(prompt.call_count, 0)
        self.assertNotIn('allow_enrollment', apply.call_args.kwargs)
        self.assertEqual(u.load_state()['features']['google']['risk'], 'medium')

    def test_existing_google_in_production_still_requires_confirmation(self):
        u.MODE.write_text('production\n')
        with patch.object(u, 'existing_google_setup', return_value=True), patch.object(u, 'FEATURES', (('google', 'Google', {'node'}),)), patch.object(u, 'COMMAND', self.root / 'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=['no']) as prompt, patch.object(u, 'apply_feature') as apply, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--roles', 'node']), 0)
        self.assertEqual(prompt.call_count, 1)
        apply.assert_not_called()

    def test_legacy_gatekeeper_only_refresh_does_not_enroll_worker(self):
        config = self.root / 'etc/tarasec/gatekeeper-google.php'
        config.parent.mkdir(parents=True); config.write_text('unchanged credentials')
        web = self.root / 'var/www/html/gatekeeper'; web.mkdir(parents=True)
        common = web.parent / 'script/serviceDiscoveryCommon.php'
        common.parent.mkdir(); common.write_text('<?php')
        with patch.object(u, 'run') as run, patch('sys.stdout', new=io.StringIO()):
            u.refresh_google(self.root / 'backup', root=self.root)
        self.assertEqual(config.read_text(), 'unchanged credentials')
        self.assertEqual(run.call_count, 3)
        self.assertTrue(all(call.args[0][0] == 'php' for call in run.call_args_list))
        self.assertTrue((web / 'google_callback.php').exists())


    def test_approval_bundle_detects_missing_and_stale_installed_code(self):
        installed=self.root/'usr/local/lib/tarasec';installed.mkdir(parents=True)
        self.assertFalse(u.approval_worker_current(self.root))
        for name in u.APPROVAL_WORKER_FILES:
            (installed/name).write_bytes((u.REPO/'misc'/name).read_bytes())
        self.assertTrue(u.approval_worker_current(self.root))
        for name in ('ssh_approval_poll.py','agent_approval_worker.py'):
            original=(installed/name).read_bytes()
            (installed/name).write_text('old installed worker')
            self.assertFalse(u.approval_worker_current(self.root))
            (installed/name).write_bytes(original)
        self.assertTrue(u.approval_worker_current(self.root))

    def test_google_refresh_rejects_installer_that_leaves_old_worker(self):
        token=self.root/'etc/tarasec/agent-node.token'
        token.parent.mkdir(parents=True);token.write_text('existing identity')
        (token.parent/'access.conf').write_text('existing manager policy')
        (self.root/'etc/tarasec-server-manager.conf').write_text('SSH_GOOGLE_REOPEN_ENABLED=yes')
        (self.root/'etc/tarasecfw.conf').write_text('AGENT_PUBLIC_NICKNAME=ExistingNode')
        with patch.object(u,'run'),patch('sys.stdout',new=io.StringIO()),patch('builtins.input',side_effect=AssertionError('No enrollment prompts')):
            with self.assertRaisesRegex(ValueError,'did not install'):
                u.refresh_google(self.root/'backup',self.root)
        self.assertEqual(token.read_text(),'existing identity')
        self.assertEqual((token.parent/'access.conf').read_text(),'existing manager policy')

    def test_google_refresh_installs_and_verifies_bundle_without_reenrollment(self):
        token=self.root/'etc/tarasec/agent-node.token'
        token.parent.mkdir(parents=True);token.write_text('existing identity')
        (token.parent/'access.conf').write_text('existing manager policy')
        (self.root/'etc/tarasec-server-manager.conf').write_text('SSH_GOOGLE_REOPEN_ENABLED=yes')
        (self.root/'etc/tarasecfw.conf').write_text('AGENT_PUBLIC_NICKNAME=ExistingNode')
        def install(argv):
            self.assertEqual(argv,['bash',u.REPO/'misc/install_agent_approvals.sh','--no-enrollment','--update-only'])
            installed=self.root/'usr/local/lib/tarasec';installed.mkdir(parents=True)
            for name in u.APPROVAL_WORKER_FILES:
                (installed/name).write_bytes((u.REPO/'misc'/name).read_bytes())
        with patch.object(u,'run',side_effect=install),patch('sys.stdout',new=io.StringIO()),patch('builtins.input',side_effect=AssertionError('No enrollment prompts')):
            result=u.refresh_google(self.root/'backup',self.root)
        self.assertEqual(result['approval_worker'],'updated')
        self.assertEqual(token.read_text(),'existing identity')
        self.assertEqual((token.parent/'access.conf').read_text(),'existing manager policy')

    def gatekeeper_node(self, managers=True):
        tarasec=self.root/'etc/tarasec';tarasec.mkdir(parents=True,exist_ok=True)
        (tarasec/'agent-enrollment.json').write_text('{}')
        web=self.root/'var/www/html/gatekeeper';web.mkdir(parents=True,exist_ok=True)
        (web/'index.php').write_text('<?php')
        return patch('local_manager_policy.manager_hashes',return_value={'h'} if managers else set())

    def test_gatekeeper_google_reuses_ssh_managers_without_asking(self):
        import enroll_gatekeeper_google
        with self.gatekeeper_node(),patch.object(u,'run'),patch.object(u.shutil,'which',return_value='/usr/bin/setfacl'),\
                patch.object(enroll_gatekeeper_google,'enable',return_value='http://100.64.0.9/gatekeeper/index.php?f=login') as enable,\
                patch('builtins.input',side_effect=AssertionError('No email prompt')),patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.enroll_gatekeeper_from_ssh_managers(self.root/'backup',self.root),'enrolled')
        enable.assert_called_once_with(web_root=self.root/'var/www/html',root=self.root)
        self.assertTrue((self.root/'var/www/html/gatekeeper/google_callback.php').exists())

    def test_gatekeeper_google_skipped_or_pending_without_breaking_upgrade(self):
        import enroll_gatekeeper_google
        with self.gatekeeper_node(managers=False),patch.object(enroll_gatekeeper_google,'enable') as enable:
            self.assertIsNone(u.enroll_gatekeeper_from_ssh_managers(self.root/'backup',self.root))
            enable.assert_not_called()
        (self.root/'etc/tarasec/gatekeeper-google.php').write_text('existing')
        with self.gatekeeper_node(),patch.object(enroll_gatekeeper_google,'enable') as enable:
            self.assertIsNone(u.enroll_gatekeeper_from_ssh_managers(self.root/'backup',self.root))
            enable.assert_not_called()
        (self.root/'etc/tarasec/gatekeeper-google.php').unlink()
        with self.gatekeeper_node(),patch.object(u,'run'),patch.object(u.shutil,'which',return_value='/usr/bin/setfacl'),\
                patch.object(enroll_gatekeeper_google,'enable',side_effect=ValueError('central old')),patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.enroll_gatekeeper_from_ssh_managers(self.root/'backup',self.root),'pending')

    def test_existing_node_identity_refresh_uses_update_only(self):
        token = self.root / 'etc/tarasec/agent-node.token'
        token.parent.mkdir(parents=True); token.write_text('existing private identity')
        (token.parent / 'access.conf').write_text('MANAGER_EMAIL_SHA256=existing')
        (self.root / 'etc/tarasec-server-manager.conf').write_text('SSH_GOOGLE_REOPEN_ENABLED=no')
        (self.root / 'etc/tarasecfw.conf').write_text('AGENT_PUBLIC_NICKNAME=ExistingNode')
        with patch.object(u, 'run') as run, patch.object(u, 'approval_worker_current', return_value=True), patch('sys.stdout', new=io.StringIO()):
            u.refresh_google(self.root / 'backup', root=self.root)
        run.assert_called_once_with(['bash', u.REPO / 'misc/install_agent_approvals.sh', '--no-enrollment', '--update-only'])
        self.assertEqual(token.read_text(), 'existing private identity')

    def test_incomplete_optional_worker_does_not_abort_google_refresh(self):
        config = self.root / 'etc/tarasec/gatekeeper-google.php'
        config.parent.mkdir(parents=True); config.write_text('existing client configuration')
        (config.parent / 'agent-node.token').write_text('existing private token')
        web = self.root / 'var/www/html/gatekeeper'; web.mkdir(parents=True)
        common = web.parent / 'script/serviceDiscoveryCommon.php'
        common.parent.mkdir(); common.write_text('<?php')
        with patch.object(u, 'run') as run, patch('sys.stdout', new=io.StringIO()):
            result = u.refresh_google(self.root / 'backup', self.root)
        self.assertEqual(result['gatekeeper_google'], 'updated')
        self.assertEqual(result['approval_worker'], 'needs_configuration')
        self.assertIn('/etc/tarasec/access.conf', result['missing_policy'])
        self.assertTrue(all(call.args[0][0] == 'php' for call in run.call_args_list))
        self.assertEqual(config.read_text(), 'existing client configuration')
        self.assertFalse((config.parent / 'access.conf').exists())
        record = {}
        u.record_feature_result(record, 'google', result, 4, 'a' * 40)
        self.assertEqual(record['status'], 'partial')
        self.assertEqual(record['installed_version'], 0)
        u.record_feature_result(record, 'google', {'approval_worker':'updated'}, 4, 'a' * 40)
        self.assertEqual(record['status'], 'completed')
        self.assertNotIn('pending_configuration', record['details'])

    def test_partial_google_result_does_not_stop_later_upgrade(self):
        u.MODE.write_text('demo\n')
        features=(('google','Google',{'node'}),('operations','Operations',{'node'}))
        partial={'pending_configuration':True,'approval_worker':'needs_configuration'}
        with patch.object(u,'existing_google_setup',return_value=True), patch.object(u,'FEATURES',features), patch.object(u,'COMMAND',self.root/'tarasec'), patch.object(u.sys.stdin,'isatty',return_value=True), patch('builtins.input',side_effect=[]), patch.object(u,'apply_feature',side_effect=[partial,None]) as apply, patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.main(['upgrade','--roles','node']),0)
        self.assertEqual(apply.call_count,2)
        self.assertEqual(u.load_state()['features']['google']['status'],'partial')
        self.assertEqual(u.load_state()['features']['operations']['status'],'completed')

    def test_unattended_google_cannot_fall_back_to_new_enrollment(self):
        with patch.object(u, 'existing_google_setup', return_value=False), patch.object(u, 'backup'), patch.object(u, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'explicit confirmation'):
                u.apply_feature('google', self.root / 'backup')
        run.assert_not_called()

    def test_public_key_can_be_pasted_or_read_from_server_file(self):
        key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGZha2Vmb3JwYXJzZXJ0ZXN0b25seQ== admin@acer'
        ssh = self.root / '.ssh'; ssh.mkdir()
        path = ssh / 'id_ed25519.pub'; path.write_text(key + '\n')
        self.assertEqual(u.public_key_input(key, self.root), key)
        self.assertEqual(u.public_key_input(str(path), self.root), key)
        self.assertEqual(u.public_key_input('~/.ssh/id_ed25519.pub', self.root), key)
        with self.assertRaisesRegex(ValueError, 'ON|on this server'):
            u.public_key_input('/missing/administrator.pub', self.root)
        private = ssh / 'id_ed25519'; private.write_text('-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n')
        with self.assertRaisesRegex(ValueError, 'PUBLIC'):
            u.public_key_input(str(private), self.root)

    def test_ssh_window_guidance_shows_local_nickname_and_approval_page(self):
        etc = self.root / 'etc'; etc.mkdir()
        (etc / 'tarasecfw.conf').write_text('AGENT_PUBLIC_NICKNAME="Silver Cedar"\n')
        (etc / 'tarasec-server-manager.conf').write_text('AGENT_APPROVAL_URL=https://approvals.example.org/ops/agent/api.php\n')
        output = io.StringIO()
        with patch('sys.stdout', new=output): u.feature_guidance('ssh-window', self.root)
        text = output.getvalue()
        self.assertIn('Silver Cedar', text)
        self.assertIn('https://approvals.example.org/ops/agent/', text)
        self.assertIn('Google sign-in alone does not open SSH', text)
        self.assertIn('console', text)

    def test_verification_typo_retries_without_accepting_misspelling(self):
        help_callback=Mock()
        with patch('builtins.input',side_effect=['VERIDIED','?','verified']) as prompt, patch('sys.stdout',new=io.StringIO()):
            u.confirm_verified('Confirm checks',help_callback)
        self.assertEqual(prompt.call_count,3)
        help_callback.assert_called_once()
        with patch('builtins.input',return_value='no'):
            with self.assertRaises(u.FeaturePostponed): u.confirm_verified('Confirm checks',Mock())

    def test_key_help_invalid_account_and_missing_file_can_be_retried(self):
        account=Mock(pw_dir=str(self.root),pw_uid=0,pw_gid=0)
        with patch('builtins.input',side_effect=['wrong-user','ubuntu','?','/missing/key.pub','']) as prompt, patch.object(u.pwd,'getpwnam',side_effect=[KeyError('wrong-user'),account]), patch.object(u,'run') as run, patch('sys.stdout',new=io.StringIO()) as output:
            with self.assertRaises(u.FeaturePostponed): u.install_key(self.root/'backup')
        self.assertIn('ADMINISTRATOR COMPUTER',output.getvalue())
        self.assertIn('does not exist',output.getvalue())
        self.assertIn('not found on this server',output.getvalue())
        self.assertEqual(prompt.call_count,5)
        run.assert_not_called()
        self.assertFalse((self.root/'.ssh/authorized_keys').exists())

    def test_postponing_verification_continues_later_features(self):
        u.MODE.write_text('demo\n')
        features=(('ssh-window','SSH window',{'node'}),('operations','Operations',{'node'}))
        with patch.object(u,'FEATURES',features),patch.object(u,'COMMAND',self.root/'tarasec'),patch.object(u.sys.stdin,'isatty',return_value=True),patch('builtins.input',side_effect=['yes']),patch.object(u,'apply_feature',side_effect=[u.FeaturePostponed('Not confirmed'),None]) as apply,patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.main(['upgrade','--roles','node']),0)
        self.assertEqual(apply.call_count,2)
        self.assertEqual(u.load_state()['features']['ssh-window']['status'],'postponed')
        self.assertEqual(u.load_state()['features']['operations']['status'],'completed')

    def test_unconfigured_interactive_upgrade_defaults_to_demo_without_prompt(self):
        with patch.object(u, 'FEATURES', ()), patch.object(u, 'COMMAND', self.root/'tarasec'), patch.object(u.sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=AssertionError('Unexpected prompt')), patch('sys.stdout', new=io.StringIO()) as output:
            self.assertEqual(u.main(['upgrade', '--interactive', '--roles', 'node']), 0)
        self.assertEqual(u.MODE.read_text(), 'demo\n')
        self.assertIn('--interactive --mode production', output.getvalue())

    def test_standalone_upgrades_core_without_enrolling_or_contacting_rollout(self):
        import managed_upgrade
        features = (('runtime', 'Runtime', {'node'}), ('operations', 'Operations', {'node'}))
        policy = self.root/'managed-upgrade.json'
        for enrolled, agent in ((False, False), (True, False), (True, True)):
            with self.subTest(enrolled=enrolled, agent=agent):
                if enrolled:
                    policy.touch()
                with patch.object(managed_upgrade, 'POLICY', policy), \
                     patch.object(u, 'operations_installed', return_value=agent), \
                     patch.object(u, 'refresh_managed_controller') as refresh, \
                     patch.object(managed_upgrade, 'enroll') as enroll, \
                     patch.object(u, 'FEATURES', features), \
                     patch.object(u, 'COMMAND', self.root/'tarasec'), \
                     patch.object(u.sys.stdin, 'isatty', return_value=False), \
                     patch('builtins.input', side_effect=AssertionError('Unexpected upgrade prompt')), \
                     patch.object(u, 'source_revision', return_value='a'*40), patch.object(u, 'apply_feature', return_value=None) as apply, \
                     patch.object(u.subprocess, 'run') as run, \
                     patch('sys.stdout', new=io.StringIO()):
                    self.assertEqual(u.main(['upgrade', '--standalone', '--automatic', '--roles', 'node']), 0)
                enroll.assert_not_called()
                run.assert_not_called()
                # An installed operations agent is refreshed too; it is never installed fresh.
                self.assertEqual([c.args[0] for c in apply.call_args_list],
                                 ['runtime', 'operations'] if agent else ['runtime'])
                refresh.assert_called_once()

    def test_standalone_refreshes_only_an_existing_upgrade_controller(self):
        source = self.root/'src'; source.mkdir()
        (source/'managed_upgrade.py').write_text('new controller\n')
        (source/'operations_gateway_wifi.py').write_text('new gateway check\n')
        controller = self.root/'controller'
        with patch('sys.stdout', new=io.StringIO()):
            self.assertFalse(u.refresh_managed_controller(controller, source))    # not enrolled: nothing created
            self.assertFalse(controller.exists())
            controller.mkdir(); (controller/'managed_upgrade.py').write_text('old\n')
            (controller/'operations_gateway_wifi.py').write_text('old\n')
            self.assertTrue(u.refresh_managed_controller(controller, source))
        self.assertEqual((controller/'operations_gateway_wifi.py').read_text(), 'new gateway check\n')
        self.assertEqual((controller/'managed_upgrade.py').stat().st_mode & 0o777, 0o644)
        self.assertEqual(sorted(p.name for p in controller.iterdir()), ['managed_upgrade.py', 'operations_gateway_wifi.py'])

    def test_failed_standalone_does_not_refresh_the_controller(self):
        import managed_upgrade
        features = (('runtime', 'Runtime', {'node'}),)
        with patch.object(managed_upgrade, 'POLICY', self.root/'none.json'), \
             patch.object(u, 'FEATURES', features), patch.object(u, 'COMMAND', self.root/'tarasec'), \
             patch.object(u, 'operations_installed', return_value=False), \
             patch.object(u, 'refresh_managed_controller') as refresh, \
             patch.object(u.sys.stdin, 'isatty', return_value=False), \
             patch.object(u, 'source_revision', return_value='a'*40), \
             patch.object(u, 'apply_feature', side_effect=ValueError('broken')), \
             patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.main(['upgrade', '--standalone', '--automatic', '--roles', 'node']), 1)
        refresh.assert_not_called()

    def test_runtime_refreshes_installed_manager_ssh_worker_only_when_present(self):
        worker=Path('/usr/local/share/tarasec/manager-ssh/misc/manager_ssh_worker.php')
        for present in (True, False):
            real_exists=Path.exists
            with patch.object(u,'backup'),patch.object(u,'copy_tree'),patch.object(u,'atomic'),patch.object(u,'run') as run,\
                 patch('install_operations_reporter_bridge.patched_source',return_value=''),patch.object(Path,'read_text',return_value=''),\
                 patch.object(Path,'exists',lambda p: present if p==worker else real_exists(p)):
                u.apply_feature('runtime',self.root/'backup')
            refresh=['bash',u.REPO/'misc/setup_manager_ssh.sh','--refresh-only']
            self.assertEqual(refresh in [c.args[0] for c in run.call_args_list], present)

    def test_runtime_repoints_launcher_only_from_a_git_checkout(self):
        # Managed upgrades run from a temporary release export without .git.
        for checkout in (True, False):
            repo = self.root / ('checkout' if checkout else 'export'); (repo / 'misc').mkdir(parents=True)
            if checkout: (repo / '.git').mkdir()
            with patch.object(u,'REPO',repo),patch.object(u,'backup'),patch.object(u,'copy_tree'),patch.object(u,'atomic'),patch.object(u,'run') as run,\
                 patch('install_operations_reporter_bridge.patched_source',return_value=''),patch.object(Path,'read_text',return_value=''):
                u.apply_feature('runtime',self.root/'backup')
            launcher=['bash',repo/'misc/setup_upgrade_source.sh',repo]
            self.assertEqual(launcher in [c.args[0] for c in run.call_args_list], checkout)

    def test_existing_honeypot_uses_refresh_only_without_confirmation_or_policy_write(self):
        with patch.object(u,'settings',return_value={'SSH_PORT':'5822'}),patch.object(u,'existing_honeypot_setup',return_value=True),patch('builtins.input',side_effect=AssertionError('Refresh must not prompt for migration')),patch.object(u,'run') as run,patch.object(u,'set_setting') as write,patch('sys.stdout',new=io.StringIO()):
            result=u.apply_feature('honeypot',self.root/'backup')
        run.assert_called_once_with(['bash',u.REPO/'misc/setup_ssh_honeypot.sh','--refresh-only'])
        write.assert_not_called()
        self.assertEqual(result['administrator_ssh'],'unchanged')

    def test_shell_settings(self):
        p = self.root / 'config'
        p.write_text('SSH_PORT="5822"\nSSH_FAILSAFE=on\nSSH_HONEYPOT_DEMO_PORT=0\n')
        self.assertEqual(u.settings(p)['SSH_PORT'], '5822')
        u.set_setting(p, 'SSH_PORT', '6000')
        self.assertEqual(u.settings(p)['SSH_PORT'], '6000')
        self.assertEqual(p.read_text().count('SSH_PORT='), 1)

    def test_all_demo_entrypoints_guard_before_dependencies(self):
        root = Path(__file__).resolve().parents[1]
        for p in (root / 'html/script').glob('appDemo*.php'):
            text = p.read_text()
            self.assertIn('tarasecRequireDemo();', text, str(p))
            if 'declare(strict_types=1);' in text:
                self.assertLess(text.index('declare(strict_types=1);'), text.index('tarasecRequireDemo();'))
            self.assertLess(text.index('tarasecRequireDemo();'), text.find("include '../dbfunc.php'") if "include '../dbfunc.php'" in text else len(text))


class OperationsRecoveryTests(unittest.TestCase):
    setUp = UpgradeTests.setUp
    tearDown = UpgradeTests.tearDown
    def prepare_recovery(self):
        u.MODE.write_text('demo\n')
        state={'roles':['database','node'],'features':{
            'runtime':{'status':'completed','installed_version':7,'installed_revision':'b'*40},
            'operations':{'status':'partial','installed_version':0,'installed_revision':'a'*40,
                'details':{'activation':'pending_model_configuration'}}},'history':[]}
        u.save(state)
        return state

    def test_activation_recovery_only_touches_operations_and_uses_deployed_revision(self):
        before=self.prepare_recovery()
        with patch.object(u,'OPERATIONS_LOCK',self.root/'worker.lock'),patch.object(u.sys.stdin,'isatty',return_value=True),patch.object(u,'activate_operations',return_value={'activation':'active'}) as activate,patch.object(u,'run',return_value=Mock(stdout='{"version":5}')) as run,patch.object(u,'apply_feature') as install,patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.main(['upgrade','--configure-operations']),0)
        after=u.load_state()
        self.assertEqual(after['features']['runtime'],before['features']['runtime'])
        self.assertEqual(after['features']['operations']['installed_version'],5)
        self.assertEqual(after['features']['operations']['installed_revision'],'a'*40)
        self.assertEqual(after['roles'],before['roles'])
        self.assertEqual(after['features']['operations']['status'],'completed')
        self.assertEqual(activate.call_args.kwargs,{'interactive':True,'choose_provider':False})
        self.assertEqual(run.call_args.args[0][-1],'a'*40+':release.json')
        install.assert_not_called()

    def test_activation_recovery_keeps_incomplete_setup_partial(self):
        self.prepare_recovery()
        with patch.object(u,'OPERATIONS_LOCK',self.root/'worker.lock'),patch.object(u,'activate_operations',return_value={'pending_configuration':True,'activation':'pending_model_connection'}),patch.object(u,'run',return_value=Mock(stdout='{"version":5}')),patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.resume_operations(u.load_state()),1)
        record=u.load_state()['features']['operations']
        self.assertEqual(record['status'],'partial')
        self.assertEqual(record['installed_version'],0)

    def test_activation_recovery_does_not_guess_version_from_new_checkout(self):
        self.prepare_recovery()
        with patch.object(u,'OPERATIONS_LOCK',self.root/'worker.lock'),patch.object(u,'activate_operations',return_value={'activation':'active'}),patch.object(u,'run',side_effect=OSError('Old revision unavailable')),patch('sys.stdout',new=io.StringIO()):
            self.assertEqual(u.resume_operations(u.load_state()),0)
        self.assertEqual(u.load_state()['features']['operations']['installed_version'],0)

    def test_failed_installation_cannot_be_relabelled_as_activation_only(self):
        self.prepare_recovery()
        state=u.load_state();state['features']['operations']['status']='failed';u.save(state)
        with patch.object(u,'OPERATIONS_LOCK',self.root/'worker.lock'),patch.object(u,'activate_operations') as activate:
            with self.assertRaisesRegex(ValueError,'finish the staged installation'):
                u.resume_operations(u.load_state())
        activate.assert_not_called()

    def test_unrecorded_local_install_can_start_inspection_without_a_release_receipt(self):
        before = self.prepare_recovery()
        del before['features']['operations']
        u.save(before)
        with patch.object(u, 'OPERATIONS_LOCK', self.root/'worker.lock'), \
             patch.object(u, 'activate_operations', return_value={'activation':'active', 'mode':'inspect'}) as activate, \
             patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(u.resume_operations(u.load_state()), 0)
            self.assertEqual(u.resume_operations(u.load_state()), 0)
        self.assertEqual(activate.call_count, 2)
        self.assertEqual(activate.call_args.kwargs, {'interactive':True, 'inspection_only':True,'choose_provider':False})
        record = u.load_state()['features']['operations']
        self.assertEqual(record['installed_version'], 0)
        self.assertFalse(record.get('installed_revision'))

    def test_running_worker_blocks_configuration(self):
        self.prepare_recovery()
        lock_path=self.root/'worker.lock'
        import fcntl
        with lock_path.open('a') as lock,patch.object(u,'OPERATIONS_LOCK',lock_path),patch.object(u,'activate_operations') as activate:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError,'assessment is running'):
                u.resume_operations(u.load_state())
        activate.assert_not_called()

    def test_installed_wifi_watch_is_replaced_once(self):
        target=self.root/'sbin/watch';saved=self.root/'backup'
        source=u.REPO/'hotspot/opennds/tarasec-wifi-session-watch'
        with patch.object(u,'run') as run:
            self.assertFalse(u.refresh_wifi_watch(saved,target))
            self.assertFalse(target.exists());run.assert_not_called()
            target.parent.mkdir();target.write_text('old')
            self.assertTrue(u.refresh_wifi_watch(saved,target))
            self.assertEqual(target.read_bytes(),source.read_bytes())
            self.assertEqual(target.stat().st_mode & 0o777,0o755)
            self.assertEqual((saved/str(target).lstrip('/')).read_text(),'old')
            self.assertFalse(u.refresh_wifi_watch(saved,target))
        run.assert_called_once_with(['systemctl','try-restart','tarasec-wifi-session-watch.service'])

    def test_production_activation_needs_fresh_confirmation(self):
        self.prepare_recovery();u.MODE.write_text('production\n')
        with patch.object(u,'choice',return_value='no') as confirm,patch.object(u,'activate_operations') as activate:
            self.assertEqual(u.resume_operations(u.load_state()),0)
        confirm.assert_called_once();activate.assert_not_called()

    def test_status_explains_activation_without_changing_state(self):
        self.prepare_recovery();before=u.STATE.read_bytes()
        with patch('sys.stdout',new=io.StringIO()) as output:
            u.print_upgrade_details(u.load_state())
        self.assertIn('Model configuration or approval is pending',output.getvalue())
        self.assertIn('--configure-operations',output.getvalue())
        self.assertEqual(u.STATE.read_bytes(),before)

    def test_targeted_setup_requires_terminal_and_rejects_mode_changes(self):
        self.prepare_recovery()
        with patch.object(u.sys.stdin,'isatty',return_value=False),patch.object(u,'resume_operations') as resume,patch('sys.stdout',new=io.StringIO()),patch('sys.stderr',new=io.StringIO()):
            with self.assertRaises(SystemExit):u.main(['upgrade','--configure-operations'])
            with self.assertRaises(SystemExit):u.main(['upgrade','--configure-operations','--mode','production'])
        resume.assert_not_called()


if __name__ == '__main__': unittest.main()


