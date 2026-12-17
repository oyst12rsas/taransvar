"""OS package updates run first in the nightly managed upgrade; the AI waits for that run."""
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import managed_upgrade as m

APT_OK = 'Reading package lists...\n7 upgraded, 1 newly installed, 0 to remove and 2 not upgraded.\n'


class NightlyPackagesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state_path = Path(directory.name) / 'state.json'
        self.patches = [patch.object(m, 'STATE', self.state_path), patch.object(m.os, 'geteuid', return_value=0),
                        patch.object(m, 'ubuntu_upgrade_timer_off'), patch.object(m, 'quiet', return_value=True),
                        patch.object(m, 'KERNEL_ROOT', Path(directory.name) / 'root')]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.calls = []

    def apt(self, upgrade_code=0, update_code=0):
        def run(argv, **kwargs):
            self.calls.append((argv, kwargs.get('env', {})))
            code = update_code if argv[-1] == 'update' else upgrade_code
            return Mock(returncode=code, stdout=APT_OK if argv[-1] == 'upgrade' else '', stderr='')
        return patch.object(m.subprocess, 'run', side_effect=run)

    def saved(self):
        return json.loads(self.state_path.read_text())['os_packages']

    def test_installs_updates_noninteractively_without_removing_packages(self):
        with self.apt():
            result = m.os_packages({}, now=1000)
        self.assertEqual((result['status'], result['upgraded'], result['held_back']), ('ok', 8, 2))
        update, upgrade = self.calls
        self.assertEqual(update[0][-1], 'update')
        self.assertEqual(upgrade[0][-2:], ['--with-new-pkgs', 'upgrade'])
        self.assertIn('Dpkg::Options::=--force-confold', upgrade[0])
        self.assertNotIn('dist-upgrade', upgrade[0])
        self.assertNotIn('full-upgrade', upgrade[0])
        self.assertEqual((upgrade[1]['DEBIAN_FRONTEND'], upgrade[1]['NEEDRESTART_MODE']), ('noninteractive', 'a'))
        self.assertEqual(self.saved()['status'], 'ok')
        self.assertEqual(json.loads((self.state_path.parent / 'software.json').read_text())['os_packages']['upgraded'], 8)

    def test_once_a_day_unless_run_by_hand(self):
        with self.apt():
            m.os_packages({}, now=1000)
            self.assertIsNone(m.os_packages({}, now=1000 + 3600))
            self.assertIsNotNone(m.os_packages({}, manual=True, now=1000 + 3600))
            self.assertIsNotNone(m.os_packages({}, now=1000 + 3600 + m.OS_PACKAGES_INTERVAL))

    def test_a_failure_is_recorded_not_raised(self):
        with self.apt(update_code=100):
            result = m.os_packages({}, now=1000)
        self.assertEqual((result['status'], result['reason']), ('failed', 'apt-get update failed'))
        self.assertEqual(len(self.calls), 1)

    def test_waits_for_quiet_and_can_be_switched_off(self):
        with self.apt(), patch.object(m, 'quiet', return_value=False):
            self.assertIsNone(m.os_packages({}, now=1000))
        with self.apt(), patch.object(m, 'quiet', side_effect=OSError):
            self.assertIsNone(m.os_packages({}, now=1000))
        with self.apt():
            self.assertIsNone(m.os_packages({'os_packages': False}, now=1000))
        self.assertEqual(self.calls, [])

    def test_never_runs_without_root(self):
        with self.apt(), patch.object(m.os, 'geteuid', return_value=1000):
            self.assertIsNone(m.os_packages({}, manual=True, now=1000))
        self.assertEqual(self.calls, [])


class KernelModuleTest(unittest.TestCase):
    """After apt installs a new kernel, tarakernel must be built for it before the reboot."""
    RUNNING, NEW = '6.8.0-151-generic', '6.8.0-155-generic'

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / 'boot').mkdir()
        patcher = patch.object(m, 'KERNEL_ROOT', self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.calls, self.installed, self.build_code = [], set(), 0

    def kernels(self, *names, headers=True):
        for name in names:
            (self.root / 'boot' / ('vmlinuz-' + name)).write_text('')
            if headers:
                (self.root / 'lib/modules' / name / 'build').mkdir(parents=True, exist_ok=True)
                (self.root / 'lib/modules' / name / 'build/Makefile').write_text('')

    def run_module(self):
        def run(argv, **kwargs):
            self.calls.append(argv)
            if argv[0] == 'dpkg':
                key = lambda v: [int(x) for x in v.replace('-', '.').split('.') if x.isdigit()]
                return Mock(returncode=0 if key(argv[2]) > key(argv[4]) else 1, stdout='', stderr='')
            if argv[:2] == ['dkms', 'status']:
                out = 'tarakernel/1.0, ' + argv[-1] + ', x86_64: installed' if argv[-1] in self.installed else ''
                return Mock(returncode=0, stdout=out, stderr='')
            if argv[:2] == ['dkms', 'autoinstall']:
                if self.build_code == 0: self.installed.add(argv[-1])
                return Mock(returncode=self.build_code, stdout='', stderr='make: *** [tarakernel.o] Error 1\n')
            raise AssertionError(argv)
        with patch.object(m.subprocess, 'run', side_effect=run):
            return m.kernel_module(self.RUNNING)

    def test_no_new_kernel_builds_nothing(self):
        self.kernels(self.RUNNING)
        self.assertEqual(self.run_module()['status'], 'no_new_kernel')
        self.assertFalse(any(c[0] == 'dkms' for c in self.calls))

    def test_module_already_built_by_the_dkms_hook(self):
        self.kernels(self.RUNNING, self.NEW)
        self.installed.add(self.NEW)
        result = self.run_module()
        self.assertEqual((result['status'], result['kernel'], result['built_by']), ('built', self.NEW, 'dkms_autoinstall'))
        self.assertNotIn(['dkms', 'autoinstall', '-k', self.NEW], self.calls)

    def test_missing_module_is_built_explicitly(self):
        self.kernels(self.RUNNING, self.NEW)
        result = self.run_module()
        self.assertEqual((result['status'], result['built_by']), ('built', 'explicit_dkms_autoinstall'))
        self.assertIn(['dkms', 'autoinstall', '-k', self.NEW], self.calls)

    def test_failed_build_and_missing_headers_are_recorded_with_the_cause(self):
        self.kernels(self.RUNNING, self.NEW)
        self.build_code = 10
        failed = self.run_module()
        self.assertEqual(failed['status'], 'failed')
        self.assertIn('exit 10', failed['reason'])
        self.assertIn('Error 1', failed['output_tail'][-1])
        self.calls.clear()
        (self.root / 'lib/modules' / self.NEW / 'build/Makefile').unlink()
        headers = self.run_module()
        self.assertEqual(headers['status'], 'failed')
        self.assertIn('headers', headers['reason'])
        self.assertNotIn(['dkms', 'autoinstall', '-k', self.NEW], self.calls)

    def test_upgrade_records_the_module_result(self):
        self.kernels(self.RUNNING, self.NEW)
        self.installed.add(self.NEW)
        with patch.object(m, 'kernel_module', return_value={'status': 'built', 'kernel': self.NEW}) as module, \
                tempfile.TemporaryDirectory() as directory, \
                patch.object(m, 'STATE', Path(directory) / 'state.json'), patch.object(m.os, 'geteuid', return_value=0), \
                patch.object(m, 'ubuntu_upgrade_timer_off'), \
                patch.object(m.subprocess, 'run', return_value=Mock(returncode=0, stdout=APT_OK, stderr='')):
            result = m.os_packages({}, manual=True, now=1000)
        module.assert_called_once()
        self.assertEqual(result['kernel_module']['status'], 'built')


if __name__ == '__main__':
    unittest.main()
