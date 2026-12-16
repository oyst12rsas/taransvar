#!/usr/bin/env python3
"""A failed run that the next run fixes is not an issue; a lasting failure is."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
from operations_issues import lasting_failures, observe, SERVICE_FAILURE_GRACE_SECONDS as GRACE


class ServiceFailureGraceTest(unittest.TestCase):
    def tick(self, state, failed, now):
        lasting = lasting_failures(state, failed, now)
        observe(state, 'service', {n: 'Service failed: ' + n for n in lasting}, now)
        return lasting

    def test_one_failed_run_raises_no_issue(self):
        state = {}
        self.assertEqual(self.tick(state, ['app.service'], 1000), [])
        self.assertEqual(self.tick(state, [], 1060), [])
        self.assertEqual(state.get('issues', {}), {})
        self.assertEqual(state['service_failed_since'], {})

    def test_lasting_failure_becomes_issue(self):
        state = {}
        for now in range(1000, 1000 + GRACE, 60):
            self.assertEqual(self.tick(state, ['ai.service'], now), [])
        self.assertEqual(self.tick(state, ['ai.service'], 1000 + GRACE), ['ai.service'])
        self.assertEqual(state['issues']['service:ai.service']['status'], 'open')

    def test_recovery_restarts_the_count(self):
        state = {}
        self.tick(state, ['app.service'], 1000)
        self.tick(state, [], 1200)
        self.assertEqual(self.tick(state, ['app.service'], 1000 + GRACE), [])

    def test_open_case_is_not_solved_during_grace(self):
        # A unit already tracked before this change keeps its case: no solved/reopened churn.
        state = {}
        observe(state, 'service', {'gw.service': 'Service failed: gw.service'}, 500)
        self.assertEqual(self.tick(state, ['gw.service'], 1000), ['gw.service'])
        self.assertEqual(state['issues']['service:gw.service']['status'], 'open')
        self.assertFalse(any(e.get('kind') == 'verified_solved'
                             for e in state['issues']['service:gw.service'].get('history', [])))

    def test_solved_case_waits_for_grace_again(self):
        state = {}
        observe(state, 'service', {'gw.service': 'Service failed: gw.service'}, 500)
        observe(state, 'service', {}, 600)
        self.assertEqual(state['issues']['service:gw.service']['status'], 'solved')
        self.assertEqual(self.tick(state, ['gw.service'], 1000), [])
        self.assertEqual(state['issues']['service:gw.service']['status'], 'solved')


if __name__ == '__main__':
    unittest.main()
