"""The agent starts a failed managed upgrade without waiting, and judges it by how it ends."""
import fcntl
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import operations_issue_catalog as catalog_module
import operations_service_start as service_start
from operations_issue_catalog import annotate, finish_started, load, run_local_handler, running_repairs
from operations_issues import event, lasting_failures, observe

UNIT = service_start.UPGRADE
KEY = 'service:' + UNIT


def listing(active):
    mark = '●' if active == 'failed' else ' '
    return f'{mark} {UNIT}  loaded {active} {"start" if active == "activating" else active}  TaraSec staged upgrade\n'


class StartTests(unittest.TestCase):
    def start(self, active='failed', code=0, running=False):
        calls = []

        def call(*args):
            calls.append(args)
            return (code, '') if args[0] == 'start' else (
                0, f'LoadState=loaded\nType=oneshot\nUnitFileState=static\nActiveState={active}\nResult=exit-code\n')
        sleep = Mock(side_effect=AssertionError('must not wait'))
        return service_start.start(KEY, call, sleep, running=lambda: running)[0], calls

    def test_exit_codes_match_the_agent(self):
        self.assertEqual((catalog_module.BUSY, catalog_module.STARTED), (service_start.BUSY, service_start.STARTED))

    def test_started_without_blocking(self):
        code, calls = self.start()
        self.assertEqual(code, service_start.STARTED)
        self.assertEqual([args for args in calls if args[0] == 'start'], [('start', '--no-block', UNIT)])

    def test_refused_start_is_a_failure(self):
        self.assertEqual(self.start(code=1)[0], 1)

    def test_no_second_upgrade(self):
        for options in ({'active': 'activating'}, {'running': True}):
            code, calls = self.start(**options)
            self.assertEqual(code, service_start.BUSY)
            self.assertEqual({args[0] for args in calls}, {'show'})  # not even reset-failed

    def test_an_upgrade_started_by_hand_is_seen_by_its_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            locks = [Path(tmp) / 'daily.lock', Path(tmp) / 'upgrade.lock']
            self.assertFalse(service_start.upgrade_running(locks))
            locks[1].touch()
            self.assertFalse(service_start.upgrade_running(locks))
            with locks[1].open('w') as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                self.assertTrue(service_start.upgrade_running(locks))


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.catalog, self.state = load(local_path=Path('/nonexistent')), {}
        self.code = service_start.STARTED
        self.run = Mock(side_effect=lambda argv, timeout: {'exit_code': self.code, 'output': ''})

    def tick(self, now, active):
        """The order the agent's minute tick uses."""
        text = listing(active)
        failed = lasting_failures(self.state, [UNIT] if active == 'failed' else [], now)
        repairing = running_repairs(self.state, text)
        observe(self.state, 'service', {name: 'Service: ' + name for name in failed + repairing}, now)
        finish_started(self.state, repairing, now, event)
        annotate(self.state, self.catalog, [])
        run_local_handler(self.state, self.catalog, [], now, self.run, Mock(), Mock(), event)
        annotate(self.state, self.catalog, [])
        return self.state['issues'].get(KEY)

    def begin(self):
        self.tick(0, 'failed')
        return self.tick(300, 'failed')

    def test_long_run_is_neither_solved_nor_failed_until_it_ends(self):
        item = self.begin()
        self.assertEqual((item['status'], item['local_attempts'], item['blocker']), ('verification_pending', 1, None))
        for now in range(360, 300 + 35 * 60, 60):
            item = self.tick(now, 'activating')
            self.assertEqual((item['status'], item['action']), ('verification_pending', 'handle_locally'))
        self.assertEqual(self.run.call_count, 1)
        self.assertEqual(self.tick(2460, 'inactive')['status'], 'solved')
        self.assertNotIn('local_started_at', item)

    def test_failed_runs_count_and_then_go_to_the_ai(self):
        self.begin()
        self.tick(360, 'activating')
        item = self.tick(1500, 'failed')
        self.assertEqual((item['status'], item['local_attempts'], item['next_action_at']), ('blocked', 1, 2400))
        self.assertEqual(self.run.call_count, 1)  # not again at once
        item = self.tick(2400, 'failed')
        self.assertEqual((self.run.call_count, item['local_attempts']), (2, 2))
        self.assertEqual(self.tick(2460, 'activating')['action'], 'handle_locally')  # AI waits for the result
        item = self.tick(3600, 'failed')
        self.assertEqual((item['status'], item['action']), ('blocked', 'send_inhouse_ai'))
        self.tick(9000, 'failed')
        self.assertEqual(self.run.call_count, 2)

    def test_run_that_fails_within_a_minute_is_seen(self):
        self.begin()
        self.assertEqual(self.tick(360, 'failed')['status'], 'blocked')

    def test_busy_is_not_an_attempt_and_is_asked_again(self):
        self.code = service_start.BUSY
        item = self.begin()
        self.assertEqual((item['status'], item['local_attempts'], item['next_action_at']), ('open', 0, 360))
        for now in (360, 420, 480):
            item = self.tick(now, 'failed')
        self.assertEqual((self.run.call_count, item['action']), (4, 'handle_locally'))
        self.code = service_start.STARTED
        self.assertEqual(self.tick(540, 'failed')['local_attempts'], 1)

    def test_other_units_that_are_activating_are_not_held(self):
        self.begin()
        self.assertEqual(running_repairs(self.state, 'taralink.service loaded activating auto-restart x\n'), [])


if __name__ == '__main__':
    unittest.main()
