import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'misc'))
import io
import json
import tempfile
import unittest
from urllib.error import HTTPError

import operations_report_evidence as evidence
import server_ai_report_client as client

REPORT = 'a' * 32
DU = ['du', '-x', '-k', '--max-depth=1', '/']


class Registry:
    def __init__(self):
        self.rules, self.record = [], {'pending': {}, 'approved': {}, 'always_run': {}}


class NormalizeTests(unittest.TestCase):
    def test_known_read_only_forms_get_the_nodes_executable(self):
        self.assertEqual(evidence.normalize(DU), ['/usr/bin/du', '-x', '-k', '--max-depth=1', '/'])
        self.assertEqual(evidence.normalize(['/bin/df', '-k']), ['/usr/bin/df', '-k'])
        self.assertEqual(evidence.normalize(['swapon', '--show']), ['/usr/sbin/swapon', '--show'])

    def test_anything_else_is_refused(self):
        for argv in (['rm', '-rf', '/'], ['du', '-x', '-k', '--max-depth=1', '/../etc'],
                     ['du', '-k', '/'], ['du', '-x', '-k', '--max-depth=1', 'relative'],
                     ['du', '-x', '-k', '--max-depth=1', '/no/such/dir'], ['/tmp/du', '-k'],
                     ['df', '-k', '--output'], ['bash', '-c', 'df'], 'du -k /', [], [1]):
            self.assertIsNone(evidence.normalize(argv), argv)


class ProcessTests(unittest.TestCase):
    def setUp(self):
        # The evidence folder lives inside a parent whose mode must never change.
        self.parent = Path(tempfile.mkdtemp())
        self.parent.chmod(0o1777)
        self.base = self.parent / 'report-evidence'
        self.events, self.asks, self.runs = [], [], []
        self.registry = Registry()

    def queue(self, argv=DU, ident='b' * 32):
        client.queue_diagnostic(REPORT, 'disk', {'argv': argv, 'id': ident, 'reason': 'find what grew'},
                                self.base, emit=lambda v: None)
        return ident

    def ask_for(self, registry, argv, rule, decision, issue_key, record_event):
        entry = {'ask_id': 'ask-1', 'deadline': 2000}
        self.asks.append((argv, decision, issue_key))
        registry.record['pending']['ask-1'] = entry
        return entry, True

    def fake_run(self, argv, timeout):
        self.runs.append(argv)
        return {'exit_code': 0, 'output': '15000\t/var\n'}

    def process(self, verdict, now=1000):
        evidence.process(self.registry, lambda argv, rules, record: (verdict, None), self.ask_for,
                         self.fake_run, self.events.append, base=self.base, now=now)

    def result(self, ident='b' * 32):
        return json.loads(evidence.result_path(self.base, ident).read_text())

    def test_unknown_commands_become_an_approval_ask_and_never_run(self):
        self.queue()
        self.process('ask')
        self.assertEqual(self.runs, [])
        argv, decision, issue = self.asks[0]
        self.assertEqual(argv[0], '/usr/bin/du')
        self.assertEqual(issue, 'report_ai:disk')
        self.assertIn('find what grew', decision['reason'])
        self.assertFalse(evidence.result_path(self.base, 'b' * 32).exists())

    def test_approved_ask_runs_once_and_keeps_output(self):
        self.queue()
        self.process('ask')
        request = evidence.owned('ask-1', base=self.base)
        outcome = evidence.run_approved(request, {'argv': request['argv']}, self.fake_run, self.events.append, base=self.base)
        self.assertEqual(outcome, {'outcome': 'ran', 'exit_code': 0})
        self.registry.record['pending'].clear()
        self.process('ask')
        result = self.result()
        self.assertEqual((result['status'], result['output']), ('ran', '15000\t/var\n'))
        self.assertIsNone(evidence.owned('ask-1', base=self.base))

    def test_approved_argv_must_still_match(self):
        self.queue()
        self.process('ask')
        request = evidence.owned('ask-1', base=self.base)
        evidence.run_approved(request, {'argv': ['/usr/bin/df', '-k']}, self.fake_run, self.events.append, base=self.base)
        self.assertEqual(self.runs, [])
        self.assertEqual(self.result()['status'], 'refused')

    def test_declined_or_expired_asks_are_reported(self):
        self.queue()
        self.process('ask')
        self.registry.record['pending'].clear()
        self.process('ask', now=1500)
        self.assertEqual(self.result()['status'], 'refused')
        self.queue(ident='c' * 32)
        self.process('ask', now=1600)
        self.registry.record['pending'].clear()
        self.process('ask', now=2500)
        self.assertEqual(self.result('c' * 32)['status'], 'expired')

    def test_owner_rules_run_or_refuse_without_asking(self):
        self.queue()
        self.process('run')
        self.assertEqual(self.result()['status'], 'ran')
        self.queue(ident='c' * 32)
        self.process('never')
        self.assertEqual(self.result('c' * 32)['status'], 'refused')
        self.assertEqual(self.asks, [])
        self.assertEqual(len(self.runs), 1)

    def test_unsupported_requests_are_answered_not_run(self):
        self.queue(argv=['rm', '-rf', '/'])
        self.process('run')
        self.assertEqual(self.runs, [])
        self.assertEqual(self.result()['status'], 'unsupported')

    def test_evidence_folders_are_root_only(self):
        self.queue()
        self.process('run')
        for folder in (self.base, self.base / 'requests', self.base / 'results'):
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700, folder)
        self.assertEqual(self.parent.stat().st_mode & 0o7777, 0o1777)

    def test_without_approvals_the_queue_waits(self):
        self.queue()
        evidence.process(None, None, None, None, self.events.append, base=self.base)
        self.assertTrue((self.base / 'requests' / ('b' * 32 + '.json')).exists())


class Opener:
    """A fake dispatcher."""
    def __init__(self, evidence_status=202, error='Unknown path', forgotten=()):
        self.evidence_status, self.sent, self.round = evidence_status, [], 0
        self.error, self.forgotten = error, forgotten

    def open(self, request, timeout):
        path = request.full_url.split('example.test', 1)[1]
        body = json.loads(request.data) if request.data else None
        self.sent.append((path, body))
        if path.endswith('/evidence'):
            if path.split('/')[2] in self.forgotten:
                raise HTTPError(request.full_url, 404, 'x', {},
                                io.BytesIO(b'{"error": "Report or topic not found"}'))
            if self.evidence_status != 202:
                body = io.BytesIO(json.dumps({'error': self.error}).encode())
                raise HTTPError(request.full_url, self.evidence_status, 'x', {}, body)
            self.round = 2
            return io.BytesIO(b'{}')
        if path == '/reports':
            return io.BytesIO(json.dumps({'report_id': REPORT}).encode())
        disk = ({'status': 'done', 'summary': 'Mostly /var.'} if self.round == 2 else
                {'status': 'done', 'summary': 'High.', 'diagnostic': {'argv': DU}})
        return io.BytesIO(json.dumps({'results': {'disk': disk}}).encode())


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.out = []

    def run_client(self, opener):
        return client.submit_and_poll('https://example.test', 'node', 'token', {'topics': {'disk': {}}}, 30,
                                      emit=self.out.append, opener=opener, base=self.base)

    def test_requested_diagnostic_is_queued_with_a_stable_id(self):
        self.run_client(Opener())
        queued = list((self.base / 'requests').glob('*.json'))
        self.assertEqual(len(queued), 1)
        request = json.loads(queued[0].read_text())
        self.assertEqual((request['argv'], request['dispatcher_id']), (DU, False))
        self.run_client(Opener())  # the same request again is not queued twice
        self.assertEqual(len(list((self.base / 'requests').glob('*.json'))), 1)

    def test_results_are_returned_and_the_next_answer_printed(self):
        self.run_client(Opener())
        request = json.loads(next((self.base / 'requests').glob('*.json')).read_text())
        evidence.write_result(self.base, evidence._request(request), 'ran', ['/usr/bin/du'] + DU[1:],
                              {'exit_code': 0, 'output': '15000\t/var\n'})
        opener = Opener()
        self.run_client(opener)
        path, body = opener.sent[0]
        self.assertEqual(path, '/reports/' + REPORT + '/evidence')
        self.assertEqual((body['status'], body['output'], body['topic']), ('ran', '15000\t/var\n', 'disk'))
        self.assertIn({'report_id': REPORT, 'topic': 'disk', 'result': {'status': 'done', 'summary': 'Mostly /var.'}},
                      self.out)
        self.assertFalse(list((self.base / 'results').glob('*.json')))

    def test_results_wait_while_the_dispatcher_has_no_endpoint(self):
        self.run_client(Opener())
        request = json.loads(next((self.base / 'requests').glob('*.json')).read_text())
        evidence.write_result(self.base, evidence._request(request), 'refused')
        self.run_client(Opener(evidence_status=404))
        self.assertEqual(len(list((self.base / 'results').glob('*.json'))), 1)
        self.assertTrue(any('diagnostic_waiting' in line for line in self.out))

    def test_a_forgotten_report_does_not_block_newer_results(self):
        self.run_client(Opener())
        request = json.loads(next((self.base / 'requests').glob('*.json')).read_text())
        stale = dict(evidence._request(request), report_id='0' * 32, diagnostic_id='0' * 32)
        evidence.write_result(self.base, stale, 'refused')
        evidence.write_result(self.base, evidence._request(request), 'ran', DU, {'exit_code': 0, 'output': '1\t/var\n'})
        opener = Opener(forgotten=('0' * 32,))
        self.run_client(opener)
        sent = [path for path, _ in opener.sent if path.endswith('/evidence')]
        self.assertEqual(sent, ['/reports/' + '0' * 32 + '/evidence', '/reports/' + REPORT + '/evidence'])
        self.assertFalse(list((self.base / 'results').glob('*.json')))
        self.assertTrue(any(line.get('reason') == 'dispatcher no longer has the report' for line in self.out))


if __name__ == '__main__':
    unittest.main()
