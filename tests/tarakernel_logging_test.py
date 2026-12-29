"""tarakernel: per-configuration chatter is pr_debug; errors and detections stay visible."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'tarakernel'
SOURCES = {name: (ROOT / name).read_text() for name in ('module_store_configuration.c', 'module_configuration.c')}


def call_for(message):
    for text in SOURCES.values():
        for line in text.splitlines():
            code = line.split('//', 1)[0]
            if message in code:
                return re.search(r'(pr_\w+)\(', code).group(1)
    raise AssertionError('message not found: ' + message)


class TarakernelLoggingTest(unittest.TestCase):
    def test_configuration_chatter_is_debug(self):
        # Seen on camembert about 5 lines per second, ~250 MB/day of kern.log.
        for message in ('In the loop with configuration', 'About to read partners', 'Array exist: %s',
                        'IPs in array', 'Trying to turn IP', 'Partner:%s/%s'):
            self.assertEqual(call_for(message), 'pr_debug', message)

    def test_errors_state_changes_and_detections_stay_visible(self):
        for message in ('Interpretation of partner failed', 'ERROR unknown block descriptor',
                        'is a new infection', 'removed from pointer list', 'Configuration received set to'):
            self.assertEqual(call_for(message), 'pr_info', message)
        for message in ('Blacklisted address found: ', 'Traffic from infected unit! Threat'):
            self.assertEqual(call_for(message), 'pr_info_ratelimited', message)


if __name__ == '__main__':
    unittest.main()
