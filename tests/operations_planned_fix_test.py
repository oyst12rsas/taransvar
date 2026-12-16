"""A fix already on its way is waited for; owner cases an update fixed close themselves."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
from operations_issues import (observe, plan_tick, report, hand_to_owner, NIGHTLY_WAIT, SETTLE_AFTER_UPDATE,
                               RELEASE_WAIT, CAME_BACK_DAYS)
from operations_schedule import choose_issue
import operations_issue_catalog as catalog

PKG = 'package_update:available'
NOTICE = 'upgrade:refresh-v5'
HOUR = 3600


def managed(last=None, release=12):
    return {'managed': True, 'release': release, 'last_update_at': last}


class PlannedFixTest(unittest.TestCase):
    def setUp(self):
        self.state = {'update_facts': managed()}
        self.catalog = catalog.load(local_path=None)

    def found(self, category, key, text, now):
        observe(self.state, category, {key: text}, now=now)
        catalog.annotate(self.state, self.catalog, [])

    def gone(self, category, now):
        observe(self.state, category, {}, now=now)

    def item(self, key=PKG):
        return self.state['issues'][key]

    def test_optional_by_hand_tasks_are_not_owner_cases(self):
        # The optional timed SSH window: nothing to do on the unit. tarakernel still matters: an
        # existing unit is only protected against kernel updates once registered with DKMS.
        for task in ('ssh-window',):
            key = 'upgrade_task:' + task
            self.found('upgrade_task', task, 'Daily upgrade withheld ' + task + ': requires local testing', 1000)
            plan_tick(self.state, 1000)
            self.assertEqual(self.item(key)['action'], 'ignore')
            self.assertNotEqual(self.item(key)['status'], 'with_owner', task)

    def test_an_owner_case_the_catalog_now_ignores_closes_itself(self):
        self.found('upgrade_task', 'ssh-window', 'Daily upgrade withheld ssh-window: requires local testing', 1000)
        item = self.item('upgrade_task:ssh-window')
        hand_to_owner(item, 1100, 'handed before the catalog changed')
        plan_tick(self.state, 1200)
        self.assertEqual(item['status'], 'solved')
        self.assertEqual(item['history'][-1]['kind'], 'no_action_needed')
        # An owner case for a task a person must still do stays with the owner.
        self.found('upgrade_task', 'ssh-key', 'Daily upgrade withheld ssh-key: requires manual installation', 1300)
        hand_to_owner(self.item('upgrade_task:ssh-key'), 1300, 'needs a person')
        plan_tick(self.state, 1400)
        self.assertEqual(self.item('upgrade_task:ssh-key')['status'], 'with_owner')

    def test_package_updates_wait_for_the_nightly_run_asking_nobody(self):
        self.found('package_update', 'available', '7 OS package updates available', 1000)
        plan_tick(self.state, 1000)
        self.assertEqual(self.item()['status'], 'pending')
        self.assertIn("tonight's upgrade", self.item()['waiting_for'])
        self.assertIsNone(choose_issue(self.state, 2000, requested=True))
        self.assertIn('Nobody needs to act', report(self.state, {})[0]['status_explanation'])
        self.assertEqual(self.item()['history'][-1]['kind'], 'waiting_for_fix')

    def test_fixed_by_the_nightly_run_it_closes_as_solved(self):
        self.found('package_update', 'available', '7 OS package updates available', 1000)
        plan_tick(self.state, 1000)
        self.state['update_facts'] = managed(last=5000)
        plan_tick(self.state, 5100)
        self.gone('package_update', 5200)
        self.assertEqual(self.item()['status'], 'solved')
        self.assertNotIn('waiting_for', self.item())

    def test_still_there_after_the_nightly_run_it_goes_to_the_owner_once(self):
        self.found('package_update', 'available', '7 OS package updates available', 1000)
        plan_tick(self.state, 1000)
        self.state['update_facts'] = managed(last=5000)
        plan_tick(self.state, 5000 + HOUR - 1)
        self.assertEqual(self.item()['status'], 'pending')        # checks get an hour after the update
        plan_tick(self.state, 5000 + HOUR)
        item = self.item()
        self.assertEqual(item['status'], 'with_owner')
        self.assertTrue(item['planned_fix_missed'])
        self.assertIn('did not clear it', item['owner_note'])
        self.assertIn('sudo tarasec upgrade', item['proposed_action'])

    def test_no_nightly_run_within_a_day_stops_the_wait(self):
        self.found('package_update', 'available', '7 OS package updates available', 1000)
        plan_tick(self.state, 1000)
        plan_tick(self.state, 1000 + NIGHTLY_WAIT)
        self.assertEqual(self.item()['status'], 'with_owner')

    def test_units_without_managed_upgrades_do_not_wait(self):
        del self.state['update_facts']
        self.found('package_update', 'available', '7 OS package updates available', 1000)
        plan_tick(self.state, 1000)
        self.assertEqual(self.item()['status'], 'with_owner')
        self.assertNotIn('waiting_for', self.item())

    def test_waits_for_the_release_that_fixes_it(self):
        self.catalog['entries']['upgrade:*'] = dict(self.catalog['entries']['upgrade:*'], fixed_in_release=13)
        self.found('upgrade', 'refresh-v5', 'Refresh the honeypot', 1000)
        plan_tick(self.state, 1000)
        self.assertIn('release 13', self.item(NOTICE)['waiting_for'])
        self.assertIsNone(choose_issue(self.state, 2000, requested=True))
        plan_tick(self.state, 1000 + RELEASE_WAIT)                      # it never came
        self.assertNotIn('waiting_for', self.item(NOTICE))
        self.assertTrue(self.item(NOTICE)['planned_fix_missed'])
        self.assertEqual(choose_issue(self.state, 1000 + RELEASE_WAIT, requested=True), NOTICE)

    def test_manual_only_entries_go_straight_to_the_owner(self):
        self.found('upgrade_task', 'ssh-key', 'Daily upgrade withheld ssh-key: requires manual installation', 1000)
        plan_tick(self.state, 1000)
        item = self.item('upgrade_task:ssh-key')
        self.assertEqual(item['status'], 'with_owner')
        self.assertIn('SSH_DEVICE_ENROLLMENT', item['proposed_action'])

    def test_ignored_entries_say_nothing_is_needed(self):
        self.found('upgrade_task', 'operations', 'Daily upgrade withheld operations: being tested', 1000)
        plan_tick(self.state, 1000)
        public = report(self.state, {})[0]
        self.assertEqual(public['status'], 'open')
        self.assertIn('Nothing to do on this unit', public['status_explanation'])


class ClosedByUpdateTest(unittest.TestCase):
    def setUp(self):
        self.state = {'update_facts': managed()}
        observe(self.state, 'service', {'x.service': 'Service failed: x.service'}, now=1000)
        self.item = lambda: self.state['issues']['service:x.service']
        hand_to_owner(self.item(), 1100, 'The AI found no permitted way to fix this and handed it to you.')

    def test_an_update_after_the_handover_that_fixes_it_closes_it(self):
        self.state['update_facts'] = managed(last=2000)
        observe(self.state, 'service', {}, now=2100)
        plan_tick(self.state, 2100 + SETTLE_AFTER_UPDATE - 1)
        self.assertEqual(self.item()['status'], 'with_owner')          # gone for under an hour
        plan_tick(self.state, 2100 + SETTLE_AFTER_UPDATE)
        self.assertEqual(self.item()['status'], 'solved')
        self.assertEqual(self.item()['history'][-1]['kind'], 'closed_by_update')
        self.assertIn('closed automatically', report(self.state, {})[0]['status_explanation'])

    def test_gone_without_an_update_still_waits_for_the_owner(self):
        observe(self.state, 'service', {}, now=2100)
        plan_tick(self.state, 2100 + 10 * HOUR)
        self.assertEqual(self.item()['status'], 'with_owner')
        self.state['update_facts'] = managed(last=1050)                  # before the handover
        plan_tick(self.state, 2100 + 10 * HOUR)
        self.assertEqual(self.item()['status'], 'with_owner')

    def test_a_named_fix_release_must_be_installed(self):
        self.item()['planned_fix'] = {'fixed_in_release': 13}
        self.state['update_facts'] = managed(last=2000, release=12)
        observe(self.state, 'service', {}, now=2100)
        plan_tick(self.state, 2100 + SETTLE_AFTER_UPDATE)
        self.assertEqual(self.item()['status'], 'with_owner')
        self.state['update_facts'] = managed(last=2000, release=13)
        plan_tick(self.state, 2100 + SETTLE_AFTER_UPDATE)
        self.assertEqual(self.item()['status'], 'solved')

    def test_back_within_a_week_goes_straight_to_the_owner(self):
        self.state['update_facts'] = managed(last=2000)
        observe(self.state, 'service', {}, now=2100)
        plan_tick(self.state, 2100 + SETTLE_AFTER_UPDATE)
        observe(self.state, 'service', {'x.service': 'Service failed: x.service'}, now=10000)
        self.assertEqual(self.item()['status'], 'with_owner')
        self.assertIn('came back after an update', self.item()['owner_note'])
        self.assertIsNone(choose_issue(self.state, 10 ** 6, requested=True))

    def test_back_after_a_week_is_an_ordinary_reopen(self):
        self.state['update_facts'] = managed(last=2000)
        observe(self.state, 'service', {}, now=2100)
        plan_tick(self.state, 2100 + SETTLE_AFTER_UPDATE)
        observe(self.state, 'service', {'x.service': 'Service failed: x.service'}, now=2100 + CAME_BACK_DAYS * 86400 + HOUR)
        self.assertEqual(self.item()['status'], 'open')


if __name__ == '__main__':
    unittest.main()
