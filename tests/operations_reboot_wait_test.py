"""A required reboot that only waits for a quiet moment asks neither the AI nor the owner."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
from operations_issues import observe, plan_tick, report, hand_to_owner, QUIET_WAIT_LIMIT
from operations_schedule import choose_issue, choose_trigger
import operations_issue_catalog as catalog

KEY = 'reboot:required'


class RebootWaitTest(unittest.TestCase):
    def setUp(self):
        self.catalog = catalog.load(local_path=None)
        self.state = {}
        self.tick(1000, 'waiting_for_quiet', 'quiet_period_not_yet_elapsed')

    def tick(self, now, status, *blockers):
        self.state['reboot'] = dict(required=True, status=status, blockers=list(blockers))
        observe(self.state, 'reboot', {'required': 'OS requires a reboot'}, now=now)
        catalog.annotate(self.state, self.catalog, [])
        plan_tick(self.state, now)

    def trigger(self, now):
        return choose_trigger(self.state, {}, {'reboot_required': True}, [], now)

    @property
    def item(self):
        return self.state['issues'][KEY]

    def test_waits_without_waking_the_model(self):
        for now, blocker in ((1000, 'quiet_period_not_yet_elapsed'), (5000, 'interactive_session_recently_active')):
            self.tick(now, 'waiting_for_quiet', blocker)
            self.assertEqual(self.item['status'], 'pending')
            self.assertIsNone(self.trigger(now))
            self.assertIsNone(choose_issue(self.state, now, requested=True))
        self.assertEqual([e['kind'] for e in self.item['history']].count('waiting_for_quiet'), 1)
        self.assertIn('Nobody needs to act', report(self.state, {})[0]['status_explanation'])

    def test_a_case_already_handed_over_comes_back_from_the_owner(self):
        self.tick(1100, 'blocked', 'target_tarakernel_missing_or_mismatched')
        hand_to_owner(self.item, 1200, 'reported')
        self.tick(1300, 'waiting_for_quiet', 'quiet_period_not_yet_elapsed')
        self.assertEqual(self.item['status'], 'pending')
        self.assertNotIn('owner_note', self.item)

    def test_any_real_blocker_goes_on_as_usual(self):
        self.tick(2000, 'waiting_for_quiet', 'quiet_period_not_yet_elapsed', 'interactive_session_activity_unverified')
        self.assertNotIn('waiting_for', self.item)
        self.assertEqual(self.trigger(2000), 'reboot_required')
        self.assertEqual(choose_issue(self.state, 2000), KEY)
        self.assertNotIn('planned_fix_missed', self.item)

    def test_a_blocked_reboot_with_the_owner_stays_there(self):
        self.tick(2000, 'blocked', 'target_tarakernel_missing_or_mismatched')
        hand_to_owner(self.item, 2100, 'needs a person')
        self.tick(2200, 'blocked', 'target_tarakernel_missing_or_mismatched')
        self.assertEqual(self.item['status'], 'with_owner')

    def test_never_quiet_ends_the_wait_for_good(self):
        end = 1000 + QUIET_WAIT_LIMIT
        self.tick(end - 1, 'waiting_for_quiet', 'demo_currently_active')
        self.assertIsNone(self.trigger(end - 1))
        self.tick(end, 'waiting_for_quiet', 'demo_currently_active')
        self.assertEqual(self.trigger(end), 'reboot_required')
        hand_to_owner(self.item, end + 1, 'never quiet')
        self.tick(end + 60, 'waiting_for_quiet', 'demo_currently_active')
        self.assertEqual(self.item['status'], 'with_owner')

    def test_after_the_reboot_the_next_one_gets_a_new_wait(self):
        self.state['reboot'] = {'required': False, 'status': 'not_required'}
        observe(self.state, 'reboot', {}, now=3000)
        plan_tick(self.state, 3000)
        self.assertEqual(self.item['status'], 'solved')
        later = 3000 + QUIET_WAIT_LIMIT
        self.tick(later, 'waiting_for_quiet', 'quiet_period_not_yet_elapsed')
        self.assertEqual(self.item['status'], 'pending')


if __name__ == '__main__':
    unittest.main()
