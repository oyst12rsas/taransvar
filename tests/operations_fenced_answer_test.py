import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'misc'))
import operations_agent as agent


class FencedAnswerTest(unittest.TestCase):
    def ask(self, text):
        opener = Mock()
        response = io.BytesIO(json.dumps({'text': text}).encode())
        response.headers = {}  # model() records provider trace headers like a real HTTP response
        opener.open.return_value = response
        key = Mock(); key.read_text.return_value = 'test'
        with patch.object(agent, 'trusted', return_value=key), \
                patch.object(agent.urllib.request, 'build_opener', return_value=opener):
            return agent.model({'model_url': 'https://model.example/predict', 'model_key_file': '/x'}, 'q')

    def test_plain_and_fenced_answers_give_the_same_decision(self):
        plain = '{"action": "report"}'
        for text in (plain, '```json\n'+plain+'\n```', '```\n'+plain+'\n```', '  ```JSON\n'+plain+'\n```\n'):
            with self.subTest(text): self.assertEqual(self.ask(text), {'action': 'report'})

    def test_text_around_the_fence_and_open_fences_are_still_rejected(self):
        for text in ('Here:\n```json\n{}\n```', '```json\n{}', '```json\n{}\n```\n```json\n{}\n```', '```json\n[]\n```'):
            with self.subTest(text), self.assertRaises(ValueError): self.ask(text)


if __name__ == '__main__':
    unittest.main()
