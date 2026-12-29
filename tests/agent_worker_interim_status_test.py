"""A worker run must never leave its interim "checking" snapshot as the final status."""
from pathlib import Path
import json
import signal
import sys
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import agent_approval_worker as worker


class InterimStatusTest(unittest.TestCase):
    def run_main(self, api):
        with tempfile.TemporaryDirectory() as directory:
            token = Path(directory) / 'token'
            token.write_text('a' * 64)
            status = Path(directory) / 'agent-status.json'
            snapshots = []
            def write(data):
                snapshots.append(data['status'])
                status.write_text(json.dumps(data))
            def snapshot(evidence, concerns, terminal, attack, actions, pending, remote):
                return {'status': 'checking' if remote == 'checking' else 'attention' if pending else 'ok',
                        'approval_service': remote, 'pending_operator_messages': list(pending)}
            patches = dict(TOKEN_PATH=str(token), STATUS_PATH=str(status),
                           setting=lambda *a: 'Camembert', enabled=lambda *a: False,
                           health=lambda *a: [], terminal_state=lambda: {},
                           ssh_attack_evidence=lambda: {'ongoing': False}, contain_ssh=lambda *a: None,
                           terminate_existing_ssh_sessions=lambda *a: None, assessment=lambda *a: {},
                           reported_boot_id=lambda: None, google_ssh_state=lambda: {},
                           ssh_client_peers=lambda: [], ssh_source_policy_version=lambda: None,
                           obsolete_unit_candidate=lambda *a: False, write_status_snapshot=write,
                           status_snapshot=snapshot, api=api)
            with ExitStack() as stack:
                for name, value in patches.items():
                    stack.enter_context(patch.object(worker, name, value))
                stack.enter_context(patch.object(worker.os, 'geteuid', return_value=0))
                stack.enter_context(patch.object(sys, 'argv', ['worker']))
                stack.enter_context(patch.object(worker.ssh_security_evidence, 'collect', return_value={}))
                try:
                    worker.main()
                except BaseException as error:
                    raised = error
                else:
                    raised = None
            return snapshots, json.loads(status.read_text()), raised

    def test_sigterm_during_the_heartbeat_writes_a_final_status(self):
        def api(action, body, token):
            worker.stop_on_sigterm(signal.SIGTERM, None)
        snapshots, final, raised = self.run_main(api)
        self.assertIsInstance(raised, SystemExit)
        self.assertEqual(raised.code, 143)
        self.assertEqual(snapshots[0], 'checking')
        self.assertNotEqual(final['status'], 'checking')
        self.assertEqual(final['approval_service'], 'unavailable')
        self.assertIn('ended before the approval service answered', final['pending_operator_messages'][-1])

    def test_unexpected_error_does_not_leave_checking(self):
        def api(action, body, token):
            raise KeyError('state')
        snapshots, final, raised = self.run_main(api)
        self.assertIsInstance(raised, KeyError)
        self.assertEqual(final['approval_service'], 'unavailable')

    def test_successful_run_ends_ok(self):
        def api(action, body, token):
            return {} if action == 'poll' else {'state': 'accepted'}
        snapshots, final, raised = self.run_main(api)
        self.assertIsNone(raised)
        self.assertEqual((snapshots[0], final['status'], final['approval_service']), ('checking', 'ok', 'connected'))


if __name__ == '__main__':
    unittest.main()
