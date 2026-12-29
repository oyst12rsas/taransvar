"""Every case ends solved or with the owner; only the owner settles it, and found again it is a new issue."""
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
from operations_issues import (observe, progress, report, settle, owner_cases, ai_eligible, mark_owner_retries,
                               NO_PROGRESS_LIMIT, AI_ROUND_CEILING, CHECKED_CATEGORIES, close_orphans)
from operations_schedule import choose_issue
from operations_manual import sync
import operations_manual

KEY = 'service:tarasec-node-firewall.service'


def assess(state, status, now, summary='MODEL TEXT about the firewall', argv=None, diagnostic=None):
    """One finished assessment of KEY with this outcome (and the command it ran, the diagnostic it collected)."""
    state.update(status=status, active_issue_key=KEY, last_model_attempt_at=now, summary=summary,
                 issue_decision={'action': 'command', 'argv': argv or ['/usr/bin/systemctl', 'restart', 'x']},
                 last_action_result={'action': 'command', 'exit_code': 0})
    if diagnostic:
        state.setdefault('diagnostics', {})[diagnostic] = {'checked_at': now, 'result': {}}
    state.pop('decision_feedback', None)
    progress(state, now)


class OrphanTests(unittest.TestCase):
    def test_issue_no_check_reports_any_more_is_closed_even_with_the_owner(self):
        state = {}
        observe(state, 'maintenance', {'mode_unconfigured': 'Maintenance mode is not configured'}, now=10)
        observe(state, 'service', {'x.service': 'Service failed: x.service'}, now=10)
        for item in state['issues'].values():
            item.update(status='with_owner', next_action_at=None)
        close_orphans(state, 20)
        self.assertEqual(state['issues']['maintenance:mode_unconfigured']['status'], 'solved')
        self.assertEqual(state['issues']['service:x.service']['status'], 'with_owner')

    def test_every_category_in_use_counts_as_checked(self):
        misc = Path(__file__).resolve().parents[1] / 'misc'
        used = {key.partition(':')[0] for key in json.loads((misc / 'operations_issue_catalog.json').read_text())['entries']}
        for path in misc.glob('operations*.py'):
            used |= set(re.findall(r"observe(?:_issues)?\(\s*state,\s*'([a-z_]+)'", path.read_text()))
        self.assertGreater(len(used), 10)
        self.assertEqual(used - CHECKED_CATEGORIES, set())


class OwnerCaseTests(unittest.TestCase):
    def setUp(self):
        self.state = {}
        observe(self.state, 'service', {'tarasec-node-firewall.service': 'Firewall service failed'}, now=10)
        self.item = lambda: self.state['issues'][KEY]

    def test_escalation_with_no_other_ai_goes_to_the_owner_at_once(self):
        assess(self.state, 'needs_escalation', 100)
        self.assertEqual(self.item()['status'], 'with_owner')
        self.assertFalse(ai_eligible(self.item()))
        self.assertIsNone(choose_issue(self.state, 10 ** 9, requested=True))

    def test_a_report_on_the_issue_goes_to_the_owner_at_once(self):
        assess(self.state, 'reported', 100)
        self.assertEqual(self.item()['status'], 'with_owner')
        self.assertIn('no permitted way to fix', self.item()['owner_note'])

    def test_rounds_without_progress_go_to_the_owner(self):
        for number in range(NO_PROGRESS_LIMIT):
            self.assertNotEqual(self.item()['status'], 'with_owner', number)
            assess(self.state, 'model_stalled', 100 + number)
        self.assertEqual(self.item()['status'], 'with_owner')
        self.assertIn('round in circles', self.item()['owner_note'])

    def test_ticks_without_an_assessment_are_not_rounds(self):
        for number in range(10):
            assess(self.state, 'request_cooldown', 100 + number)
            assess(self.state, 'model_budget_deferred', 200 + number)
        self.assertNotEqual(self.item()['status'], 'with_owner')
        self.assertNotIn('ai_rounds', self.item())

    def test_a_complex_issue_may_take_many_rounds_while_each_tries_something_new(self):
        for number in range(AI_ROUND_CEILING - 1):
            assess(self.state, 'command_executed' if number % 2 else 'command_failed', 100 + number,
                   argv=['/usr/bin/step', str(number)])
        self.assertNotEqual(self.item()['status'], 'with_owner')
        self.assertEqual(self.item()['ai_rounds'], AI_ROUND_CEILING - 1)

    def test_a_new_diagnostic_is_progress_but_not_the_same_one_again(self):
        assess(self.state, 'model_stalled', 100, diagnostic='firewall_input')
        assess(self.state, 'model_stalled', 101, diagnostic='rsyslog')
        self.assertNotEqual(self.item()['status'], 'with_owner')
        assess(self.state, 'model_stalled', 102, diagnostic='rsyslog')
        self.assertNotEqual(self.item()['status'], 'with_owner')
        assess(self.state, 'model_stalled', 103, diagnostic='firewall_input')
        self.assertEqual(self.item()['status'], 'with_owner')

    def test_the_same_fix_again_and_again_is_circling(self):
        assess(self.state, 'command_executed', 100)          # new: progress
        for number in range(NO_PROGRESS_LIMIT):
            self.assertNotEqual(self.item()['status'], 'with_owner', number)
            assess(self.state, 'command_executed', 101 + number)   # same command "succeeds", problem stays
        self.assertEqual(self.item()['status'], 'with_owner')

    def test_even_with_progress_a_person_looks_after_the_ceiling(self):
        for number in range(AI_ROUND_CEILING):
            assess(self.state, 'command_failed', 100 + number, argv=['/usr/bin/step', str(number)])
        self.assertEqual(self.item()['status'], 'with_owner')
        self.assertIn(str(AI_ROUND_CEILING) + ' times without solving', self.item()['owner_note'])

    def test_waiting_for_approval_or_quiet_time_is_not_circling(self):
        for number in range(AI_ROUND_CEILING + 3):
            assess(self.state, ('awaiting_approval', 'deferred_activity_or_unknown')[number % 2], 100 + number)
        self.assertNotEqual(self.item()['status'], 'with_owner')

    def test_commands_stay_hashed(self):
        assess(self.state, 'command_executed', 100, argv=['/usr/bin/secret-tool', 'PASSWORD123'])
        self.assertNotIn('PASSWORD123', json.dumps(self.item()['ai_tried']))
        self.assertNotIn('ai_tried', report(self.state, {})[0])

    def test_only_the_owner_closes_it_and_found_again_it_is_new(self):
        assess(self.state, 'needs_escalation', 100)
        first = self.item()['incarnation']
        observe(self.state, 'service', {}, now=200)                        # check no longer finds it
        self.assertEqual(self.item()['status'], 'with_owner')
        self.assertFalse(self.item()['detected'])
        self.assertEqual(self.item()['history'][-1]['kind'], 'no_longer_detected')
        observe(self.state, 'service', {'tarasec-node-firewall.service': 'Firewall service failed'}, now=300)
        self.assertEqual((self.item()['status'], self.item()['detected'], self.item()['incarnation']), ('with_owner', True, first))
        self.assertEqual([c['key'] for c in owner_cases(self.state)], [KEY])
        self.assertTrue(settle(self.state, KEY, 400, 'Replaced the firewall unit'))
        self.assertFalse(settle(self.state, KEY, 401))                       # already settled
        self.assertEqual(owner_cases(self.state), [])
        observe(self.state, 'service', {}, now=500)
        self.assertEqual(self.item()['status'], 'settled')
        observe(self.state, 'service', {'tarasec-node-firewall.service': 'Firewall service failed'}, now=600)
        item = self.item()
        self.assertEqual(item['status'], 'open')
        self.assertNotEqual(item['incarnation'], first)
        self.assertEqual([e['kind'] for e in item['history']], ['discovered'])
        self.assertNotIn('ai_rounds', item)
        self.assertTrue(ai_eligible(item))

    def test_model_text_stays_on_the_node(self):
        assess(self.state, 'needs_escalation', 100, summary='SECRET MODEL TEXT')
        self.assertEqual(self.item()['ai_last_reason'], 'SECRET MODEL TEXT')
        self.assertNotIn('SECRET', json.dumps(report(self.state, {})))
        public = report(self.state, {})[0]
        self.assertIn('with the owner', public['status_explanation'])
        self.assertIn('--settle ' + KEY, public['verification_needed'])

    def test_gatekeeper_settle_request_reaches_the_agent(self):
        assess(self.state, 'needs_escalation', 100)

        class Bridge:
            returncode, stderr = 0, ''
            stdout = json.dumps({'issues': [], 'acknowledgements': {}, 'settle': [KEY, 'service:unknown']})
        original = operations_manual.subprocess.run
        operations_manual.subprocess.run = lambda *a, **k: Bridge()
        try:
            sync(self.state, 200)
        finally:
            operations_manual.subprocess.run = original
        self.assertEqual(self.item()['status'], 'settled')
        self.assertEqual(self.item()['history'][-1]['kind'], 'owner_settled')

    def test_settle_request_does_not_settle_the_case_found_again(self):
        assess(self.state, 'needs_escalation', 100)
        self.assertTrue(settle(self.state, KEY, 150))
        observe(self.state, 'service', {'tarasec-node-firewall.service': 'Firewall service failed'}, now=160)
        incarnation = self.item()['incarnation']

        class Bridge:      # the old request is still listed when the new case is reported
            returncode, stderr = 0, ''
            stdout = json.dumps({'issues': [], 'acknowledgements': {}, 'settle': [KEY]})
        original = operations_manual.subprocess.run
        operations_manual.subprocess.run = lambda *a, **k: Bridge()
        try:
            sync(self.state, 200)
        finally:
            operations_manual.subprocess.run = original
        self.assertEqual((self.item()['status'], self.item()['incarnation']), ('open', incarnation))


    def test_operator_handoff_shows_the_catalog_fix_before_the_ai_text(self):
        import operations_agent as agent
        item = self.item()
        agent.escalate_issue_to_operator(item, 'Stalled', {'next_check': 'MODEL: open VPN ACCEPT rules'}, [],
                                         {'handling': 'Add the firewall LOG rule and restart rsyslog.'})
        self.assertEqual(item['proposed_action'], 'Add the firewall LOG rule and restart rsyslog.')

    def test_operator_handoff_uses_the_ai_text_when_the_catalog_has_none(self):
        import operations_agent as agent
        item = self.item()
        agent.escalate_issue_to_operator(item, 'Stalled', {'next_check': 'Narrow the VPN input rule'}, [], {'handling': ''})
        self.assertEqual(item['proposed_action'], 'Narrow the VPN input rule')

    def test_operator_escalation_is_an_owner_case(self):
        import operations_agent as agent
        item = self.item()
        agent.escalate_issue_to_operator(item, 'No progress after collecting firewall_input',
                                         {'next_check': 'Narrow the VPN input rule'}, ['firewall_input'])
        self.assertEqual((item['status'], item['proposed_action']), ('with_owner', 'Narrow the VPN input rule'))
        self.assertEqual(item['history'][-1]['kind'], 'handed_to_owner')
        self.assertEqual(item['history'][-1]['detail']['diagnostics'], ['firewall_input'])
        self.assertIsNone(choose_issue(self.state, 10 ** 9, requested=True))
        self.assertTrue(settle(self.state, KEY, 500))

class OwnerCaseRetryTests(unittest.TestCase):
    """Owner rule (2026-12-22): a fix in the repository reaches owner cases after the next upgrade."""
    def setUp(self):
        self.state = {'update_facts': {'release': 50}}
        observe(self.state, 'service', {'tarasec-node-firewall.service': 'Firewall service failed'}, now=10)
        assess(self.state, 'reported', 100)
        self.item = lambda: self.state['issues'][KEY]
        mark_owner_retries(self.state, 110, allowed=True)                   # records release 50

    def upgrade(self, release, now, allowed=True):
        self.state['update_facts'] = {'release': release}
        mark_owner_retries(self.state, now, allowed)

    def test_guidance_change_keeps_handoff_and_does_not_repeat(self):
        from operations_issues import end_owner_retry
        from operations_issue_catalog import annotate
        from operations_agent import owner_retry_inputs
        entry = {'title': 'Test', 'origin': 'local', 'action': 'send_inhouse_ai',
                 'handling': 'check logs', 'evidence': ['firewall_config']}
        catalog = {'meta': {}, 'entries': {'service:*': entry}}
        inputs = lambda item: owner_retry_inputs(item, catalog, [], {}, {}, None)
        annotate(self.state, catalog, [])
        mark_owner_retries(self.state, 120, True, inputs)
        handed = self.item()['handed_at']
        entry['handling'] = 'compare guard assertions'
        annotate(self.state, catalog, [])
        mark_owner_retries(self.state, 130, True, inputs)
        self.assertEqual(choose_issue(self.state, 130), KEY)
        self.assertEqual(self.item()['status'], 'with_owner')
        self.assertEqual(self.item()['handed_at'], handed)
        self.assertEqual(self.item()['history'][-1]['kind'], 'ai_retry_inputs_changed')
        end_owner_retry(self.item(), 140, 'no progress')
        for text in ('compare guard assertions', 'check logs', 'compare guard assertions'):
            entry['handling'] = text
            mark_owner_retries(self.state, 150, True, inputs)
            self.assertFalse(ai_eligible(self.item()))
        catalog['entries'][KEY] = dict(entry)
        annotate(self.state, catalog, [])
        mark_owner_retries(self.state, 160, False, inputs)
        self.assertEqual(self.item()['status'], 'with_owner')
        self.assertFalse(ai_eligible(self.item()))
        mark_owner_retries(self.state, 170, True, inputs)
        self.assertTrue(ai_eligible(self.item()))

    def test_only_relevant_evidence_changes_count(self):
        from operations_agent import owner_retry_inputs
        from operations_issues import end_owner_retry
        catalog = {'entries': {KEY: {'title': 'Guard', 'origin': 'local', 'handling': 'compare',
                                    'action': 'send_inhouse_ai', 'evidence': ['firewall_config']}}}
        cache = {}
        inputs = lambda item: owner_retry_inputs(item, catalog, [], {}, cache, None)
        mark_owner_retries(self.state, 120, True, inputs)
        cache['gateway_startup'] = {'result': {'available': True}}
        mark_owner_retries(self.state, 125, True, inputs)
        self.assertFalse(ai_eligible(self.item()))
        guard = {'ssh_guard': {'assertions': ['private-marker']}, 'journal': 'old'}
        cache['firewall_config'] = {'result': guard}
        mark_owner_retries(self.state, 130, True, inputs)
        self.assertTrue(ai_eligible(self.item()))
        self.assertNotIn('private-marker', json.dumps(self.item()))
        self.assertNotIn('owner_inputs', json.dumps(report(self.state)))
        end_owner_retry(self.item(), 135, 'no progress')
        cache.clear()
        mark_owner_retries(self.state, 140, True, inputs)
        guard['journal'] = 'new'
        cache['firewall_config'] = {'checked_at': 150, 'result': guard}
        mark_owner_retries(self.state, 150, True, inputs)
        self.assertFalse(ai_eligible(self.item()))
        guard['ssh_guard']['assertions'] = ['changed']
        mark_owner_retries(self.state, 160, True, inputs)
        self.assertTrue(ai_eligible(self.item()))
        self.item()['detected'] = False
        mark_owner_retries(self.state, 170, True, inputs)
        self.assertFalse(ai_eligible(self.item()))

    def test_owner_probe_is_scoped_and_throttled(self):
        from unittest.mock import patch
        from operations_agent import refresh_owner_evidence
        entry = {'title': 'Guard', 'origin': 'local', 'handling': 'compare',
                 'action': 'send_inhouse_ai', 'evidence': ['firewall_config', 'package_updates']}
        catalog = {'entries': {KEY: entry}}
        self.item()['action'] = 'send_inhouse_ai'
        with patch('operations_agent.diagnose', return_value={'available': True}) as probe:
            refresh_owner_evidence(self.state, catalog, [], {'auto_evidence': False}, {}, 1000)
            probe.assert_not_called()
            refresh_owner_evidence(self.state, catalog, [], {}, {}, 1000)
            refresh_owner_evidence(self.state, catalog, [], {}, {}, 1600)
            self.assertEqual(probe.call_count, 1)
            self.assertEqual(probe.call_args.args[0], 'firewall_config')
            self.item()['action'] = 'send_to_owner'
            refresh_owner_evidence(self.state, catalog, [], {}, {}, 2100)
            self.assertEqual(probe.call_count, 1)

    def test_new_command_permission_and_partial_inventory(self):
        from types import SimpleNamespace
        from operations_agent import owner_retry_inputs
        registry = SimpleNamespace(rules=[], record={})
        catalog = {'entries': {}, 'unknown_action': 'send_inhouse_ai'}
        self.item()['commands'] = ['/bin/true']
        inputs = lambda item: owner_retry_inputs(item, catalog, [], {}, {}, registry)
        self.state['update_facts']['installed_code'] = 'v1'
        mark_owner_retries(self.state, 120, True, inputs)
        del self.state['update_facts']['installed_code']
        mark_owner_retries(self.state, 130, True, inputs)
        self.assertFalse(ai_eligible(self.item()))
        from unittest.mock import patch
        with patch('operations_agent.command_rules.evaluate', return_value=('run', None)):
            mark_owner_retries(self.state, 140, True, inputs)
        self.assertTrue(ai_eligible(self.item()))


    def test_no_retry_without_a_new_release(self):
        for now in (200, 10 ** 6, 10 ** 7):
            mark_owner_retries(self.state, now, allowed=True)
            self.assertFalse(ai_eligible(self.item()))
            self.assertIsNone(choose_issue(self.state, now))
        self.state['update_facts'] = {'release': 50, 'last_update_at': 10 ** 7}   # nightly OS packages only
        mark_owner_retries(self.state, 10 ** 7, allowed=True)
        self.assertFalse(ai_eligible(self.item()))

    def test_production_units_retry_only_if_the_operator_chose_it(self):
        self.upgrade(51, 1000, allowed=False)
        self.assertFalse(ai_eligible(self.item()))
        self.assertIsNone(choose_issue(self.state, 1000, requested=True))

    def test_one_attempt_per_release_and_the_case_stays_with_the_owner(self):
        handed = self.item()['handed_at']
        self.upgrade(51, 1000)
        self.assertTrue(ai_eligible(self.item()))
        self.assertEqual(self.item()['history'][-1]['kind'], 'ai_retry_after_upgrade')
        self.assertEqual(choose_issue(self.state, 1000), KEY)
        assess(self.state, 'command_executed', 1000, argv=['/usr/bin/true'])
        self.assertEqual((self.item()['status'], self.item()['handed_at']), ('with_owner', handed))
        self.assertEqual(self.item()['next_action_at'], 1900)                 # keeps working on it
        assess(self.state, 'reported', 1900)
        item = self.item()
        self.assertEqual((item['status'], item['handed_at']), ('with_owner', handed))
        self.assertEqual(item['history'][-1]['kind'], 'ai_retry_ended')
        self.assertIsNone(item['next_action_at'])
        self.assertNotIn('ai_reports', item)
        self.assertEqual(sum(e['kind'] == 'handed_to_owner' for e in item['history']), 1)
        self.upgrade(51, 5000)                                               # same release: no circling
        self.assertFalse(ai_eligible(self.item()))
        self.upgrade(52, 6000)
        self.assertTrue(ai_eligible(self.item()))

    def test_open_issues_come_before_owner_case_retries(self):
        observe(self.state, 'service', {'tarasec-node-firewall.service': 'Firewall service failed',
                                        'other.service': 'Other failed'}, now=1000)
        self.upgrade(51, 1000)
        self.assertEqual(choose_issue(self.state, 1000), 'service:other.service')

    def test_no_retry_once_the_check_no_longer_finds_it_or_the_owner_settled_it(self):
        observe(self.state, 'service', {}, now=200)
        self.upgrade(51, 1000)
        self.assertFalse(ai_eligible(self.item()))
        self.assertTrue(settle(self.state, KEY, 1100))
        self.upgrade(52, 1200)
        self.assertEqual(self.item()['status'], 'settled')
        self.assertFalse(ai_eligible(self.item()))

    def test_evidence_escalation_during_a_retry_is_not_a_new_handover(self):
        import operations_agent as agent
        self.upgrade(51, 1000)
        agent.escalate_issue_to_operator(self.item(), 'No progress after collecting firewall_input',
                                         {}, ['firewall_input'])
        item = self.item()
        self.assertEqual(item['history'][-1]['kind'], 'ai_retry_ended')
        self.assertEqual(sum(e['kind'] == 'handed_to_owner' for e in item['history']), 1)
        self.assertFalse(ai_eligible(item))

    def test_new_code_within_the_same_release_is_an_upgrade_too(self):
        self.state['update_facts'] = {'release': 50, 'installed_code': 'aaaa'}
        mark_owner_retries(self.state, 1000, allowed=True)                 # the older rule's record carries over
        self.assertFalse(ai_eligible(self.item()))
        self.state['update_facts'] = {'release': 50, 'installed_code': 'bbbb'}
        mark_owner_retries(self.state, 2000, allowed=True)
        self.assertTrue(ai_eligible(self.item()))
        assess(self.state, 'reported', 2000)
        mark_owner_retries(self.state, 3000, allowed=True)                 # same code: no circling
        self.assertFalse(ai_eligible(self.item()))

    def test_update_facts_fingerprint_the_installed_component_revisions(self):
        import json, tempfile
        import operations_upgrade as upgrade
        with tempfile.TemporaryDirectory() as directory:
            files = {upgrade.MANAGED_STATE: Path(directory) / 'state.json',
                     upgrade.SOFTWARE: Path(directory) / 'software.json'}
            files[upgrade.MANAGED_STATE].write_text('{}')
            def facts(revision):
                files[upgrade.SOFTWARE].write_text(json.dumps({'version': 13, 'components': {
                    'operations': {'installed_version': 13, 'installed_revision': revision},
                    'runtime': {'installed_version': 13, 'installed_revision': 'r1'}}}))
                return upgrade.update_facts(lambda path: files[path], 10 ** 6)
            first, again, other = facts('abc'), facts('abc'), facts('def')
        self.assertEqual(first['release'], 13)
        self.assertEqual(first['installed_code'], again['installed_code'])
        self.assertNotEqual(first['installed_code'], other['installed_code'])


if __name__ == '__main__':
    unittest.main()
