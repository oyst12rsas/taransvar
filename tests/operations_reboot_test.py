import fcntl
import json
import os
import re
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).parents[1] / 'misc'))
from operations_reboot import inspect, maintain, permission, functional_receipt, boot_evidence, request_module_reboot, upgrade_running
from operations_agent import quiet


class RebootTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.kernel = os.uname().release
        for name, contents in {'var/run/reboot-required': '', 'boot/vmlinuz-' + self.kernel: '',
                'boot/initrd.img-' + self.kernel: '', 'boot/grub/grub.cfg': ' linux /boot/vmlinuz-' + self.kernel,
                'etc/default/grub': 'GRUB_DEFAULT=0', 'probe': '#!/bin/sh\nexit 0',
                'proc/sys/net/ipv4/ip_forward': '1'}.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents)
        (self.root / 'probe').chmod(0o700)
        (self.root / 'lib/modules' / self.kernel / 'build').mkdir(parents=True)
        self.policy = dict(mode='demo', execute=True, allow_reboot=True, quiet_seconds=300,
                           quiet_probe='/quiet', reboot_verification_probe=str(self.root / 'probe'))
        self.calls = []
        self.saved = []
        self.state = {}
        self.fail = None
        self.active = False
        self.events = []

    def runner(self, argv, timeout):
        self.calls.append(argv)
        if argv == self.fail:
            return dict(exit_code=1, output='failure')
        output = ''
        if argv[0] == 'dkms': output = 'tarakernel/1.0, ' + self.kernel + ', x86_64: installed'
        if argv[0] == 'modinfo': output = self.kernel + ' SMP'
        if argv[0] == 'lsmod': output = 'tarakernel 100 0'
        if argv[0] == 'dpkg':
            key = lambda v: [int(x) for x in re.findall(r'[0-9]+', v)]
            return dict(exit_code=0 if key(argv[2]) > key(argv[4]) else 1, output='')
        if argv[0] == '/quiet': output = json.dumps(dict(checked_at=1000, complete=True,
            active_demo=self.active, meaningful_traffic=False, quiet_for_seconds=400,
            **({'active_demo_sources': ['demoAssistanceSession']} if self.active else {})))
        return dict(exit_code=0, output=output)

    def tick(self, boot='old'):
        with patch('operations_reboot.time.time', return_value=1000):
            return maintain(self.state, self.policy, inspect(self.runner, self.root), boot, 1000,
                self.runner, Path, quiet, lambda: self.saved.append(json.loads(json.dumps(self.state))),
                self.events.append, self.root)

    def test_session_activity_does_not_hide_missing_demo_evidence(self):
        original=self.runner
        def runner(argv,timeout):
            if argv == ['loginctl','list-sessions','--no-legend','--no-pager']:
                return dict(exit_code=1,output='')
            if argv == ['/quiet']:
                return dict(exit_code=0,output=json.dumps(dict(checked_at=1000,complete=False,blockers=['demo_feed_url_not_configured'])))
            return original(argv,timeout)
        self.runner=runner
        self.assertFalse(self.tick())
        self.assertIn('interactive_session_activity_unverified',self.state['reboot']['blockers'])
        self.assertIn('demo_feed_url_not_configured',self.state['reboot']['blockers'])
        self.assertNotIn(['systemctl','reboot'],self.calls)

    def test_activity_blockers_distinguish_unknown_active_and_waiting(self):
        from operations_reboot import activity_blockers
        sample=dict(checked_at=1000,complete=True,active_demo=False,meaningful_traffic=False)
        self.assertEqual(activity_blockers(sample,1000),['quiet_period_not_yet_elapsed'])
        self.assertEqual(activity_blockers(dict(sample,active_demo=True),1000),['demo_currently_active'])
        self.assertEqual(activity_blockers(dict(sample,meaningful_traffic=True),1000),['meaningful_client_traffic_active'])
        self.assertEqual(activity_blockers(sample,1100),['activity_observer_missing_or_stale'])
        self.assertEqual(activity_blockers(dict(sample,complete=False,blockers=['demo_feed_http_403']),1000),['demo_feed_http_403'])
        self.assertEqual(activity_blockers(dict(sample,complete=False,blockers=['PRIVATE']),1000),['activity_observer_incomplete'])

    def test_required_reboot_persists_checkpoint_and_budget_before_dispatch(self):
        self.assertTrue(self.tick())
        self.assertEqual(self.calls[-1], ['systemctl', 'reboot'])
        self.assertTrue(self.saved[0]['reboot_pending'])
        self.assertEqual(self.saved[0]['reboots'], [1000])
        self.assertEqual(self.saved[0]['reboot_checkpoint']['target_kernel'], self.kernel)

    def test_running_upgrade_blocks_the_reboot(self):
        with patch('operations_reboot.upgrade_running', return_value=True):
            self.assertFalse(self.tick())
        self.assertIn('upgrade_in_progress', self.state['reboot']['blockers'])
        self.assertNotIn(['systemctl', 'reboot'], self.calls)

    def test_no_marker_never_reboots(self):
        (self.root / 'var/run/reboot-required').unlink()
        self.assertFalse(self.tick())
        self.assertEqual(self.calls, [])

    def test_read_only_modes_and_daily_budget_block(self):
        for changes in (dict(mode='inspect'), dict(mode='unknown')):
            self.policy.update(changes)
            self.assertFalse(self.tick())
            self.assertNotIn(['systemctl', 'reboot'], self.calls)
            self.assertEqual(self.state['reboot']['status'], 'blocked')
        self.policy.update(mode='demo', execute=True, allow_reboot=True)
        self.state['reboots'] = [999]
        self.assertFalse(self.tick())
        self.assertIn('daily_reboot_limit_reached', self.state['reboot']['blockers'])

    def test_demo_and_production_mode_override_legacy_false_flags(self):
        for mode in ('demo', 'production'):
            self.assertIsNone(permission(dict(mode=mode,execute=False,allow_reboot=False), {}, 1000))
        self.policy.update(mode='production',execute=False,allow_reboot=False)
        self.assertTrue(self.tick())
        self.assertEqual(self.calls[-1], ['systemctl', 'reboot'])

    def test_demo_dispatch_ignores_false_true_and_absent_legacy_flags(self):
        for legacy in ({}, dict(execute=False, allow_reboot=False),
                       dict(execute=True, allow_reboot=True)):
            with self.subTest(legacy=legacy):
                self.policy.pop('execute', None)
                self.policy.pop('allow_reboot', None)
                self.policy.update(legacy)
                self.state = {'model_call_times': [999] * 32}
                self.calls.clear()
                self.assertTrue(self.tick())
                self.assertEqual(self.calls.count(['systemctl', 'reboot']), 1)
                self.assertEqual(self.state['status'], 'reboot_requested')

    def test_demo_false_legacy_flag_does_not_bypass_reboot_guards(self):
        self.policy.update(execute=False, allow_reboot=False)
        cases = (
            ('budget', 'daily_reboot_limit_reached'),
            ('interrupted', 'interrupted_command_requires_reconciliation'),
            ('readiness', 'target_initramfs_missing'),
            ('activity', 'demo_currently_active'),
        )
        initramfs = self.root / ('boot/initrd.img-' + self.kernel)
        for scenario, blocker in cases:
            with self.subTest(scenario=scenario):
                self.state = {}
                self.calls.clear()
                self.active = scenario == 'activity'
                initramfs.write_text('')
                if scenario == 'budget':
                    self.state['reboots'] = [999]
                elif scenario == 'interrupted':
                    self.state['command_pending'] = {'argv': ['/bin/true']}
                elif scenario == 'readiness':
                    initramfs.unlink()
                self.assertFalse(self.tick())
                self.assertIn(blocker, self.state['reboot']['blockers'])
                self.assertNotIn(['systemctl', 'reboot'], self.calls)

    def test_missing_module_headers_initramfs_and_custom_boot_block(self):
        for name in ('boot/initrd.img-' + self.kernel, 'etc/default/grub'):
            (self.root / name).unlink()
        self.fail = ['modinfo', '-k', self.kernel, '-F', 'vermagic', 'tarakernel']
        self.assertFalse(self.tick())
        self.assertIn('target_tarakernel_missing_or_mismatched', self.state['reboot']['blockers'])
        self.assertIn('target_initramfs_missing', self.state['reboot']['blockers'])
        self.assertNotIn(['systemctl', 'reboot'], self.calls)

    def test_active_demo_and_missing_probe_defer(self):
        self.active = True
        self.assertFalse(self.tick())
        self.assertEqual(self.state['reboot']['status'], 'waiting_for_quiet')
        self.assertEqual(self.state['reboot']['active_demo_sources'], ['demoAssistanceSession'])
        (self.root / 'probe').chmod(0o600)
        self.active = False
        self.assertFalse(self.tick())
        self.assertIn('functional_verification_probe_not_executable', self.state['reboot']['blockers'])

    def test_failed_reboot_consumes_budget_and_clears_checkpoint(self):
        self.fail = ['systemctl', 'reboot']
        self.assertTrue(self.tick())
        self.assertEqual(self.state['status'], 'reboot_failed')
        self.assertNotIn('reboot_checkpoint', self.state)
        self.assertEqual(self.state['reboots'], [1000])
        self.assertFalse(self.tick())

    def test_activity_starting_before_dispatch_prevents_reboot(self):
        original = self.runner
        reads = []
        def changing(argv, timeout):
            if argv[0] == '/quiet':
                reads.append(True)
                if len(reads) == 2:
                    self.active = True
            return original(argv, timeout)
        self.runner = changing
        self.assertFalse(self.tick())
        self.assertIn('activity_changed_before_dispatch', self.state['reboot']['blockers'])
        self.assertNotIn(['systemctl', 'reboot'], self.calls)

    def test_missing_dkms_binary_is_visible_and_blocks(self):
        original = self.runner
        def missing(argv, timeout):
            if argv[0] == 'dkms':
                raise FileNotFoundError('dkms')
            return original(argv, timeout)
        self.runner = missing
        self.assertFalse(self.tick())
        self.assertIn('target_dkms_installation_unverified', self.state['reboot']['blockers'])
        self.assertNotIn(['systemctl', 'reboot'], self.calls)

    def test_session_inspection_failure_blocks_reboot(self):
        self.fail = ['loginctl', 'list-sessions', '--no-legend', '--no-pager']
        self.assertFalse(self.tick())
        self.assertNotIn(['systemctl', 'reboot'], self.calls)
        self.assertIn('interactive_session_activity_unverified', self.state['reboot']['blockers'])

    def logged_in(self, idle=901, started=100):
        tty = self.root / 'dev/pts/0'
        tty.parent.mkdir(parents=True, exist_ok=True)
        tty.touch()
        os.utime(tty, (1000 - idle, 1000 - idle))
        uptime = self.root / 'proc/uptime'
        uptime.write_text('2000 0')
        original = self.runner
        def sessions(argv, timeout):
            result = original(argv, timeout)
            if argv[:2] == ['loginctl', 'list-sessions']:
                result['output'] = '1 1000 ubuntu pts/0\n'
            elif argv[:2] == ['loginctl', 'show-session']:
                result['output'] = 'TTY=pts/0\nTimestampMonotonic=' + str(started * 1000000) + '\n'
            return result
        self.runner = sessions
        return tty

    def test_idle_ssh_session_does_not_block_even_with_exhausted_model_budget(self):
        self.logged_in()
        self.state['model_call_times'] = [999] * 32
        self.assertTrue(self.tick())
        self.assertEqual(self.calls[-1], ['systemctl', 'reboot'])
        self.assertEqual(self.state['reboot']['session_activity']['sessions'][0]['status'], 'idle')

    def test_recent_input_or_new_login_blocks(self):
        for idle, started in ((899, 100), (901, 1900)):
            self.runner = RebootTests.runner.__get__(self)
            self.logged_in(idle, started)
            self.assertFalse(self.tick())
            self.assertIn('interactive_session_recently_active', self.state['reboot']['blockers'])
        self.assertNotIn(['systemctl', 'reboot'], self.calls)

    def test_input_at_dispatch_blocks(self):
        tty = self.logged_in()
        original = self.runner
        reads = []
        def changing(argv, timeout):
            if argv[:2] == ['loginctl', 'list-sessions']:
                reads.append(True)
                if len(reads) == 2:
                    os.utime(tty, (1000, 1000))
            return original(argv, timeout)
        self.runner = changing
        self.assertFalse(self.tick())
        self.assertNotIn(['systemctl', 'reboot'], self.calls)

    def test_missing_tty_activity_and_invalid_threshold_block(self):
        tty = self.logged_in()
        tty.unlink()
        self.assertFalse(self.tick())
        self.assertIn('interactive_session_activity_unverified', self.state['reboot']['blockers'])
        self.policy['reboot_session_idle_seconds'] = True
        self.assertFalse(self.tick())
        self.assertIn('invalid_reboot_session_idle_seconds', self.state['reboot']['blockers'])

    def test_idle_boundary_and_custom_threshold(self):
        self.logged_in(idle=900)
        self.assertTrue(self.tick())
        self.state = {}
        self.policy['reboot_session_idle_seconds'] = 1200
        self.assertFalse(self.tick())

    def test_non_tty_idle_hint_requires_timestamp(self):
        self.logged_in()
        original = self.runner
        def graphical(argv, timeout):
            result = original(argv, timeout)
            if argv[:2] == ['loginctl', 'show-session']:
                result['output'] = ('TTY=\nTimestampMonotonic=100000000\n'
                                    'IdleHint=yes\nIdleSinceHintMonotonic=1000000000\n')
            return result
        self.runner = graphical
        self.assertTrue(self.tick())

    def test_same_boot_does_not_dispatch_twice(self):
        self.tick()
        self.assertTrue(self.tick())
        self.assertEqual(self.calls.count(['systemctl', 'reboot']), 1)
        self.assertEqual(self.state['status'], 'reboot_waiting_for_boot')

    def test_after_boot_requires_functional_probe_services_module_and_forwarding(self):
        self.tick()
        (self.root / 'var/run/reboot-required').unlink()
        self.fail = ['systemctl', 'is-active', '--quiet', 'taralink.service']
        self.tick('new')
        self.assertEqual(self.state['status'], 'reboot_verification_pending')
        self.assertIn('service_not_active:taralink.service', self.state['reboot']['blockers'])
        self.fail = [str(self.root / 'probe')]
        self.tick('new')
        self.assertIn('functional_verification_pending_or_failed', self.state['reboot']['blockers'])
        self.fail = None
        (self.root / 'proc/sys/net/ipv4/ip_forward').write_text('0')
        self.tick('new')
        self.assertEqual(self.state['status'], 'reboot_verification_pending')
        (self.root / 'proc/sys/net/ipv4/ip_forward').write_text('1')
        self.tick('new')
        self.assertEqual(self.state['status'], 'reboot_verified')
        self.assertNotIn('reboot_checkpoint', self.state)
        self.assertEqual(self.calls.count(['systemctl', 'reboot']), 1)

    def booted_on(self, kernel):
        with patch('os.uname', return_value=os.uname_result(('Linux', 'n', kernel, '#1', 'x86_64'))):
            self.tick('new')

    def test_newer_kernel_installed_after_request_supersedes_stale_target(self):
        # Audi: reboot requested for one kernel, a later apt upgrade installed a newer one
        # and removed the target, and GRUB_DEFAULT=0 correctly booted the newest.
        self.tick()
        target = self.state['reboot_checkpoint']['target_kernel']
        (self.root / 'var/run/reboot-required').unlink()
        (self.root / 'boot' / ('vmlinuz-' + target)).unlink()
        (self.root / 'boot/vmlinuz-99.0.0-155-generic').write_text('')
        self.booted_on('99.0.0-155-generic')
        self.assertEqual(self.state['status'], 'reboot_verified')
        self.assertEqual(self.state['last_verified_reboot']['target_superseded_by'], '99.0.0-155-generic')

    def test_booting_an_older_kernel_than_target_still_blocks(self):
        self.tick()
        (self.root / 'var/run/reboot-required').unlink()
        (self.root / 'boot/vmlinuz-0.0.1-1-generic').write_text('')
        self.booted_on('0.0.1-1-generic')
        self.assertIn('booted_kernel_differs_from_target', self.state['reboot']['blockers'])

    def test_booting_a_newer_kernel_that_is_not_the_newest_still_blocks(self):
        self.tick()
        (self.root / 'var/run/reboot-required').unlink()
        for kernel in ('99.0.0-151-generic', '99.0.0-155-generic'):
            (self.root / 'boot' / ('vmlinuz-' + kernel)).write_text('')
        self.booted_on('99.0.0-151-generic')
        self.assertIn('booted_kernel_differs_from_target', self.state['reboot']['blockers'])

    def test_boot_entry_and_secure_boot_fail_closed(self):
        (self.root / 'boot/grub/grub.cfg').write_text(' linux /boot/vmlinuz-other')
        (self.root / 'sys/firmware/efi').mkdir(parents=True)
        self.assertFalse(self.tick())
        self.assertIn('target_boot_entry_unverified', self.state['reboot']['blockers'])
        self.assertIn('secure_boot_module_acceptance_unverified', self.state['reboot']['blockers'])

    def test_interrupted_command_and_invalid_limit_block(self):
        self.assertEqual(permission(self.policy, {'command_pending': {}}, 1000), None)
        self.assertEqual(permission(self.policy, {'command_pending': {'argv': []}}, 1000),
                         'interrupted_command_requires_reconciliation')
        self.assertEqual(permission(dict(self.policy, max_reboots_per_day=True), {}, 1000), 'invalid_reboot_limit')


class ModuleRebootTest(unittest.TestCase):
    """An upgraded tarakernel runs only after a reboot, so its installation requests one."""
    MODULE = 'lib/modules/k/updates/dkms/tarakernel.ko.zst'

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name, text in {'sys/module/tarakernel/srcversion': 'AAA1\n', 'proc/uptime': '1000.0 1.0',
                           self.MODULE: '', 'var/run/x': '', 'var/lib/tarasec/upgrade/upgrade.lock': ''}.items():
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_text(text)
        self.installed(age=10)
        self.source, self.code = 'BBB2', 0
        self.marker = self.root / 'var/run/reboot-required'

    def installed(self, age):
        stamp = time.time() - age
        os.utime(self.root / self.MODULE, (stamp, stamp))

    def run_(self, argv, timeout):
        return dict(exit_code=self.code, output=('/' + self.MODULE if '-n' in argv else self.source) + '\n')

    def request(self):
        return request_module_reboot(self.run_, self.root, wait=0)

    def test_newer_installed_module_requests_one_reboot(self):
        self.assertTrue(self.request())
        self.assertTrue(self.marker.exists())
        self.assertEqual((self.root / 'var/run/reboot-required.pkgs').read_text(), 'tarakernel\n')
        self.assertFalse(self.request())

    def test_running_the_installed_module_requests_nothing(self):
        self.source = 'AAA1'
        self.assertFalse(self.request())
        self.assertFalse(self.marker.exists())

    def test_module_a_reboot_already_failed_to_load_does_not_loop(self):
        self.installed(age=5000)
        self.assertFalse(self.request())
        self.assertFalse(self.marker.exists())

    def test_unknown_or_unloaded_module_requests_nothing(self):
        self.code = 1
        self.assertFalse(self.request())
        self.code, self.source = 0, ''
        self.assertFalse(self.request())
        self.source = 'BBB2'
        (self.root / 'sys/module/tarakernel/srcversion').unlink()
        self.assertFalse(self.request())
        self.assertFalse(self.marker.exists())

    def test_waits_for_a_running_upgrade(self):
        with (self.root / 'var/lib/tarasec/upgrade/upgrade.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertTrue(upgrade_running(self.root, 0))
            self.assertFalse(self.request())
            self.assertFalse(self.marker.exists())
        self.assertTrue(self.request())


class ReceiptTest(unittest.TestCase):
    def test_requires_this_boot_fresh_receipt_and_kernel_link_health(self):
        sample = dict(central_received_at=950, operations_boot_id='new', kernel_running=True, link_running=True)
        self.assertTrue(functional_receipt(sample, 'new', 900, 1000))
        for changes in (dict(central_received_at=899), dict(central_received_at=1001),
                        dict(central_received_at=600), dict(operations_boot_id='old'),
                        dict(kernel_running=False), dict(link_running=False), dict(central_received_at=True)):
            self.assertFalse(functional_receipt(dict(sample, **changes), 'new', 900, 1000))


class BootEvidenceTest(unittest.TestCase):
    """A reboot that lands on another kernel must say why, from evidence on the node."""
    def evidence(self, cmdline, grub_default='0', grub_first='6.8.0-155-generic', env='', efi=False, installed=True):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path, text in (('proc/cmdline', cmdline), ('etc/default/grub', 'GRUB_DEFAULT=' + grub_default + '\n'),
                               ('boot/grub/grub.cfg', "menuentry 'Ubuntu' {\n\tlinux /boot/vmlinuz-" + grub_first + ' root=UUID=x ro\n}\n')):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text(text)
            if efi:
                (root / 'sys/firmware/efi').mkdir(parents=True)
            if installed:
                (root / 'boot/vmlinuz-6.8.0-155-generic').write_text('')
            def run(argv, timeout):
                return {'exit_code': 0, 'output': env if argv[0] == 'grub-editenv' else 'kvm\n'}
            with patch('os.uname', return_value=os.uname_result(('Linux', 'n', '6.8.0-151-generic', '#1', 'x86_64'))):
                return boot_evidence('6.8.0-155-generic', run, root)

    def test_cause_for_each_boot_path(self):
        direct = self.evidence('console=ttyS0 root=/dev/vda1 secret=no')
        self.assertIn('direct kernel boot', direct['cause'])
        self.assertNotIn('secret', json.dumps(direct))
        self.assertIn('update-grub', self.evidence('BOOT_IMAGE=/vmlinuz-6.8.0-151-generic ro', grub_first='6.8.0-151-generic')['cause'])
        self.assertIn('GRUB_DEFAULT=1>2', self.evidence('BOOT_IMAGE=/vmlinuz-6.8.0-151-generic', grub_default='"1>2"')['cause'])
        self.assertIn('saved GRUB entry', self.evidence('BOOT_IMAGE=/vmlinuz-6.8.0-151-generic', env='saved_entry=gnulinux-6.8.0-151\n')['cause'])
        efi = self.evidence('BOOT_IMAGE=/vmlinuz-6.8.0-151-generic', efi=True)
        self.assertIn('EFI boot loader', efi['cause'])
        self.assertEqual((efi['booted_kernel'], efi['target_kernel'], efi['virtualization']), ('6.8.0-151-generic', '6.8.0-155-generic', 'kvm'))
        removed = self.evidence('BOOT_IMAGE=/vmlinuz-6.8.0-151-generic', grub_first='6.8.0-151-generic', installed=False)
        self.assertIn('no longer installed', removed['cause'])
        self.assertNotIn('update-grub', removed['cause'])
