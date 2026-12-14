import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import operations_agent as agent
import operations_commands as commands


class MaintenanceQuestionTest(unittest.TestCase):
    def test_observation_and_one_model_request(self):
        state = {}
        registry, persist, audit = Mock(), Mock(), Mock()
        with patch.object(agent, 'Path') as path, \
                patch.object(agent, 'missing_upgrade_timer', return_value=True), \
                patch.object(agent, 'new_request_trace', return_value={'request_id': 'test'}), \
                patch.object(agent, 'model', return_value={'action': 'command'}) as model, \
                patch.object(agent.command_flow, 'ask_for') as ask:
            path.return_value.is_file.return_value = False
            agent.maintenance_owner_question(state, {}, registry, 10, persist, audit)
            agent.maintenance_owner_question(state, {}, registry, 20, persist, audit)
        self.assertIn('maintenance:mode_unconfigured', state['issues'])
        self.assertEqual(model.call_count, 1)
        self.assertEqual(json.loads(model.call_args.args[1])['core_upgrade_timer'], 'not_found')
        audit.assert_any_call({'maintenance_question_assessment': 'test', 'valid_proposal': False})
        self.assertEqual(ask.call_args.args[1], commands.MAINTENANCE_QUESTION)

    def test_choice_requires_gatekeeper_and_cannot_grant_a_rule(self):
        entry = {'argv': commands.MAINTENANCE_QUESTION, 'argv_sha256': 'digest',
                 'approver': 'operator', 'deadline': 100}
        row = dict(argv_sha256='digest', approver='operator', decided_via='gatekeeper')
        for choice in ('run', 'no'):
            self.assertEqual(commands.verify_decision(entry, dict(row, decision=choice),
                                                      commands.DEFAULT_AUTHORITY, 1), choice)
        for bad in (dict(row, decision='always_ask'), dict(row, decision='run', decided_via='ai')):
            with self.assertRaises(ValueError):
                commands.verify_decision(entry, bad, commands.DEFAULT_AUTHORITY, 1)
