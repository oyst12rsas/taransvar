"""App-link setup tries its first poll again, and still stops the upgrade when it keeps failing."""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'misc/setup_gateway_app_account.sh'
STUBS = '''set -euo pipefail
systemctl() {
    echo "$*" >> "$LOG"
    [[ $1 == start ]] || return 0
    (( $(grep -c '^start ' "$LOG") > FAILURES ))
}
sleep() { echo "sleep $1" >> "$LOG"; }
'''


class CollectorStartTests(unittest.TestCase):
    def setUp(self):
        # The real lines, from the retry function up to and including the timer they protect.
        found = re.search(r'^start_collector\(\) \{.*?^systemctl enable --now tarasec-gateway-app\.timer$',
                          SCRIPT.read_text(), re.M | re.S)
        self.assertIsNotNone(found)
        self.block = found.group(0)

    def run_with(self, failures):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'log'
            done = subprocess.run(['bash', '-c', STUBS + self.block], capture_output=True, text=True, timeout=20,
                                  env=dict(os.environ, LOG=str(log), FAILURES=str(failures)))
            calls = log.read_text().splitlines()
        return (done, calls.count('start tarasec-gateway-app.service'), calls.count('sleep 15'),
                'enable --now tarasec-gateway-app.timer' in calls)

    def test_success_first_time_does_not_wait(self):
        done, starts, waits, enabled = self.run_with(0)
        self.assertEqual((done.returncode, starts, waits, enabled, done.stderr), (0, 1, 0, True, ''))

    def test_one_failure_then_success_goes_on(self):
        done, starts, waits, enabled = self.run_with(1)
        self.assertEqual((done.returncode, starts, waits, enabled), (0, 2, 1, True))
        self.assertIn('attempt 1 of 4', done.stderr)

    def test_success_on_the_last_attempt_counts(self):
        done, starts, waits, enabled = self.run_with(3)
        self.assertEqual((done.returncode, starts, waits, enabled), (0, 4, 3, True))

    def test_lasting_failure_stops_before_the_timer_with_a_clear_message(self):
        done, starts, waits, enabled = self.run_with(99)
        self.assertEqual((done.returncode, starts, waits, enabled), (1, 4, 3, False))
        self.assertIn('could not reach the account service in 4 attempts', done.stderr)
        self.assertIn('journalctl -u tarasec-gateway-app.service', done.stderr)


if __name__ == '__main__':
    unittest.main()
