import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'misc'))
import json
import tempfile
import unittest

from operations_diagnostics import CATALOG
from operations_evidence import evidence_for, escalation, blocker, settle
from operations_issue_catalog import load, resolve, annotate, markdown
from operations_issues import progress

VPN = 'security_check:broad_vpn_input_acceptance'
VPN6 = 'security_check:broad_vpn_ipv6_input_acceptance'


class ShippedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.catalog = load(local_path=None)

    def test_vpn_findings_collect_firewall_input_first(self):
        for key in (VPN, VPN6):
            guidance = resolve(self.catalog, key)
            self.assertEqual(guidance['evidence'], ['firewall_input'])
            self.assertEqual(guidance['escalate_after'], 2)
            self.assertEqual(evidence_for(guidance, {}, CATALOG), ['firewall_input'])

    def test_every_shipped_evidence_name_is_a_worker_diagnostic(self):
        for pattern, entry in self.catalog['entries'].items():
            for name in entry.get('evidence', []):
                self.assertIn(name, CATALOG, pattern)

    def test_entries_without_evidence_collect_nothing(self):
        self.assertEqual(resolve(self.catalog, 'service:x.service')['evidence'], [])
        self.assertEqual(resolve(self.catalog, 'nocategory:x')['evidence'], [])

    def test_docs_mention_the_evidence(self):
        self.assertIn('Evidence collected first: `firewall_input`', markdown(self.catalog))


class LocalOverlayTests(unittest.TestCase):
    def overlay(self, entries):
        handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False)
        json.dump({'schema': 1, 'entries': entries}, handle)
        handle.close()
        return load(local_path=handle.name, trust=lambda p: Path(p))

    def test_owner_can_turn_evidence_off_for_an_entry(self):
        catalog = self.overlay({VPN: {'evidence': []}})
        self.assertEqual(catalog['meta']['local'], 'ok')
        self.assertEqual(resolve(catalog, VPN)['evidence'], [])

    def test_invalid_evidence_rejects_the_whole_overlay(self):
        for bad in ('firewall_input', ['Bad Name'], ['a', 'a'], ['a', 'b', 'c', 'd', 'e'], [1]):
            catalog = self.overlay({VPN: {'evidence': bad}})
            self.assertEqual(catalog['meta']['local'], 'invalid', bad)
            self.assertEqual(resolve(catalog, VPN)['evidence'], ['firewall_input'])

    def test_unknown_names_never_run(self):
        catalog = self.overlay({VPN: {'evidence': ['rm_rf', 'firewall_input']}})
        self.assertEqual(evidence_for(resolve(catalog, VPN), {}, CATALOG), ['firewall_input'])


class EscalationTests(unittest.TestCase):
    guidance = {'evidence': ['firewall_input'], 'escalate_after': 2}

    def test_policy_switch_turns_collection_off(self):
        self.assertEqual(evidence_for(self.guidance, {'auto_evidence': False}, CATALOG), [])
        self.assertEqual(evidence_for(None, {}, CATALOG), [])

    def test_reports_without_progress_escalate_to_paid_then_operator(self):
        item = {}
        settle(item, 'reported')
        self.assertIsNone(escalation(item, self.guidance, True))
        settle(item, 'model_stalled')
        self.assertEqual(escalation(item, self.guidance, True), 'paid_tier')
        item['paid_tier_tried'] = True
        self.assertEqual(escalation(item, self.guidance, True), 'operator')

    def test_without_paid_model_it_goes_to_an_operator(self):
        item = {'no_progress_after_evidence': 2}
        self.assertEqual(escalation(item, self.guidance, False), 'operator')

    def test_progress_resets_the_count(self):
        for status in ('awaiting_approval', 'command_executed', 'procedure_ok'):
            item = {'no_progress_after_evidence': 5, 'paid_tier_tried': True, 'evidence_escalated': True}
            settle(item, status)
            self.assertEqual(item, {}, status)

    def test_blocked_runs_do_not_count(self):
        item = {}
        for status in ('blocked', 'needs_escalation', 'deferred_activity_or_unknown', None):
            settle(item, status)
        self.assertEqual(item, {})

    def test_blocker_names_evidence_and_last_reason(self):
        item = {}
        settle(item, 'reported', 'Choose diagnostic=x')
        settle(item, 'model_stalled', 'Propose a command')
        text = blocker(item, ['firewall_input'])
        self.assertIn('firewall_input', text)
        self.assertIn('2 assessments', text)
        self.assertIn('Last blocker: Propose a command', text)
        self.assertEqual(text.count('Last blocker'), 1)
        settle(item, 'model_stalled', 'x' * 5000)
        self.assertLessEqual(len(blocker(item, ['a'])), 1000)

    def test_identical_escalations_of_two_issues_both_record_progress(self):
        state = {'status': 'needs_escalation', 'decision_feedback': 'No progress after collecting firewall_input',
                 'last_model_attempt_at': 50, 'issues': {}}
        for key in (VPN, VPN6):
            state['issues'][key] = {'key': key, 'status': 'pending', 'history': []}
        for key in (VPN, VPN6):
            state['active_issue_key'] = key
            progress(state, now=100)
        for key in (VPN, VPN6):
            item = state['issues'][key]
            # Nowhere else to escalate: each case goes to the owner, with the worker's reason.
            self.assertEqual(item['status'], 'with_owner', key)
            self.assertIn('No progress after collecting firewall_input', item['blocker'], key)
            self.assertEqual([e['kind'] for e in item['history']][-2:], ['progress', 'handed_to_owner'], key)

    def test_a_solved_issue_starts_over(self):
        catalog = load(local_path=None)
        state = {'issues': {VPN: {'key': VPN, 'status': 'solved', 'no_progress_after_evidence': 3,
                                  'paid_tier_tried': True, 'evidence_escalated': True}}}
        annotate(state, catalog, [])
        self.assertNotIn('no_progress_after_evidence', state['issues'][VPN])
        self.assertNotIn('evidence_escalated', state['issues'][VPN])


if __name__ == '__main__':
    unittest.main()
