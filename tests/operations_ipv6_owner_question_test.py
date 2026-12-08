import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import operations_agent as agent
import operations_commands as commands


class Ipv6OwnerQuestionTest(unittest.TestCase):
    def test_only_fixed_owner_answers_are_allowed(self):
        entry = dict(argv=commands.IPV6_OWNER_QUESTION, argv_sha256='digest',
                     approver='operator', deadline=100, choices={'gatekeeper': ['run', 'no']})
        row = dict(argv_sha256='digest', approver='operator', decided_via='gatekeeper')
        for choice in ('run', 'no'):
            self.assertEqual(commands.verify_decision(entry, dict(row, decision=choice),
                                                      commands.DEFAULT_AUTHORITY, 1), choice)
        for bad in (dict(row, decision='always_ask'), dict(row, decision='run', decided_via='ai')):
            with self.assertRaises(ValueError):
                commands.verify_decision(entry, bad, commands.DEFAULT_AUTHORITY, 1)

    def test_question_uses_finding_and_answer_records_without_closing(self):
        key = agent.IPV6_OWNER_ISSUE
        item = {'status': 'pending'}
        state = {'issues': {key: item}}
        entry = {'ask_id': 'test', 'issue_key': key, 'choice': 'no'}
        with patch.object(agent.command_flow, 'ask_for', return_value=(entry, True)) as ask:
            agent.queue_ipv6_owner_question(state, Mock(), Mock())
        self.assertEqual(ask.call_args.args[1], commands.IPV6_OWNER_QUESTION)
        self.assertIsNone(agent.apply_ipv6_owner_answer(state, entry, None, 2))
        findings = {'broad_vpn_ipv6_input_acceptance': 'found'}
        self.assertEqual(agent.apply_ipv6_owner_answer(state, entry, findings, 3),
                         {'outcome': 'restrict_manually'})
        self.assertEqual(item['status'], 'pending')
        self.assertEqual(item['history'][-1]['kind'], 'owner_decision')
