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
from operations_issues import observe, awaiting_nightly_packages, NIGHTLY_PACKAGE_GRACE
from operations_schedule import choose_issue

APT_OK = 'Reading package lists...\n7 upgraded, 1 newly installed, 0 to remove and 2 not upgraded.\n'


class NightlyPackagesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state_path = Path(directory.name) / 'state.json'
        self.patches = [patch.object(m, 'STATE', self.state_path), patch.object(m.os, 'geteuid', return_value=0),
                        patch.object(m, 'ubuntu_upgrade_timer_off'), patch.object(m, 'quiet', return_value=True)]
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


class AiWaitsForNightlyRunTest(unittest.TestCase):
    def setUp(self):
        self.state = {'nightly_os_packages': {}}
        observe(self.state, 'package_update', {'available': '7 OS package updates available'}, now=1000)
        self.item = self.state['issues']['package_update:available']

    def test_not_asked_before_the_nightly_run_tried(self):
        self.assertTrue(awaiting_nightly_packages(self.state, self.item, 2000))
        self.assertIsNone(choose_issue(self.state, 2000, requested=True))

    def test_asked_when_the_nightly_run_failed(self):
        self.state['nightly_os_packages'] = {'attempted_at': 5000, 'finished_at': 5100, 'status': 'failed'}
        self.assertEqual(choose_issue(self.state, 5200, requested=True), 'package_update:available')

    def test_asked_when_updates_remain_an_hour_after_a_good_run(self):
        self.state['nightly_os_packages'] = {'attempted_at': 5000, 'finished_at': 5100, 'status': 'ok'}
        self.assertTrue(awaiting_nightly_packages(self.state, self.item, 5200))
        self.assertFalse(awaiting_nightly_packages(self.state, self.item, 5100 + 3600))

    def test_asked_when_no_nightly_run_comes(self):
        self.assertFalse(awaiting_nightly_packages(self.state, self.item, 1000 + NIGHTLY_PACKAGE_GRACE))

    def test_units_without_managed_upgrades_are_unchanged(self):
        del self.state['nightly_os_packages']
        self.assertFalse(awaiting_nightly_packages(self.state, self.item, 2000))


if __name__ == '__main__':
    unittest.main()
