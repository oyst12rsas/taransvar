import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'misc'))
import operations_agent as agent


class Response(io.BytesIO):
    headers = {}


class ModelQueueRetryTest(unittest.TestCase):
    """The dispatcher answers 503 when a model call could not start in its queue."""

    def ask(self, *outcomes):
        opener = Mock()
        opener.open.side_effect = list(outcomes)
        key = Mock(); key.read_text.return_value = 'test'
        sleeps = []
        with patch.object(agent, 'trusted', return_value=key), \
                patch.object(agent.urllib.request, 'build_opener', return_value=opener), \
                patch.object(agent.time, 'sleep', sleeps.append):
            result = agent.model({'model_url': 'https://model.example/predict', 'model_key_file': '/x'}, 'q')
        return result, opener.open.call_count, sleeps

    @staticmethod
    def busy():
        return HTTPError('https://model.example/predict', 503, 'busy', {}, io.BytesIO(b'{"error":"assessment_queue_timeout"}'))

    @staticmethod
    def answer():
        return Response(json.dumps({'text': '{"action": "report"}'}).encode())

    def test_a_busy_queue_is_retried_with_backoff(self):
        result, calls, sleeps = self.ask(self.busy(), self.busy(), self.answer())
        self.assertEqual((result, calls), ({'action': 'report'}, 3))
        self.assertEqual(sleeps, [agent.MODEL_QUEUE_BACKOFF, 2 * agent.MODEL_QUEUE_BACKOFF])

    def test_retries_are_bounded(self):
        with self.assertRaises(HTTPError) as caught:
            self.ask(*(self.busy() for _ in range(agent.MODEL_QUEUE_RETRIES + 1)))
        self.assertEqual(caught.exception.code, 503)

    def test_other_errors_are_not_retried(self):
        error = HTTPError('https://model.example/predict', 502, 'bad', {}, io.BytesIO(b'{}'))
        with self.assertRaises(HTTPError):
            self.ask(error, self.answer())


if __name__ == '__main__':
    unittest.main()
