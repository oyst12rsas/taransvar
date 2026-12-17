import json
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
from operations_agent import model
from operations_flowise_proxy import OperationsServer, ROUTE, UPSTREAM_LIMIT
from operations_prompt import validate_decision


@contextmanager
def running(server):
    thread = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
    with server:
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}'
        finally:
            server.shutdown()
            thread.join()


class Upstream(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        if self.path != '/configured' or self.headers.get('Authorization') != 'Bearer upstream':
            self.send_error(403)
            return
        self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(self.server.status)
        self.end_headers()
        self.wfile.write(self.server.body)


class OperationsProxyTest(unittest.TestCase):
    def test_flowise_envelope(self):
        decision = {
            'action': 'report', 'reason': 'Synthetic check',
            'task_state': {'goal': 'Inspect', 'next_check': '', 'verified': [],
                           'pending': [], 'blockers': []},
        }
        upstream = HTTPServer(('127.0.0.1', 0), Upstream)
        upstream.status = 200
        upstream.body = json.dumps({
            'question': 'x' * 300_000, 'text': json.dumps(decision), 'extra': 'upstream only',
        }).encode()

        with running(upstream) as base, running(OperationsServer(
            ('127.0.0.1', 0), base + '/configured', 'worker', 'upstream'
        )) as proxy:
            policy = {'model_url': proxy + ROUTE, 'model_key_file': 'unused',
                      'allow_insecure_model_http': True}
            request = Request(policy['model_url'], data=b'{"question":"test"}',
                              headers={'Authorization': 'Bearer worker'})
            with urlopen(request, timeout=5) as response:
                compact = response.read()
                self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(compact), {'text': json.dumps(decision)})
            self.assertLess(len(compact), 256_000)
            with patch('operations_agent.trusted') as trusted:
                trusted.return_value.read_text.return_value = 'worker'
                self.assertEqual(validate_decision(model(policy, 'x' * 300_000)), decision)

                for upstream_status, upstream_body, expected in (
                    (500, b'upstream details', 500),
                    (200, b' ' * (UPSTREAM_LIMIT + 1), 502),
                ):
                    with self.subTest(upstream_status=upstream_status):
                        upstream.status = upstream_status
                        upstream.body = upstream_body
                        with self.assertRaises(HTTPError) as failure:
                            model(policy, 'test')
                        with failure.exception as error:
                            self.assertEqual(error.code, expected)
                            self.assertEqual(error.read(), b'{}')

            with self.assertRaises(HTTPError) as denied:
                urlopen(Request(policy['model_url'], data=b'{}'), timeout=5)
            with denied.exception as error:
                self.assertEqual(error.code, 401)


if __name__ == '__main__':
    unittest.main()
