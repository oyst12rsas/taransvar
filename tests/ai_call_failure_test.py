#!/usr/bin/env python3
"""Exercise request-AI.pl's AI call state helpers: a failing call is reported
with a reason and retried with backoff, not on every timer or dispatch run."""
import json
import os
import re
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def helpers():
    with open(os.path.join(ROOT, "misc", "request-AI.pl"), encoding="utf-8") as source:
        text = source.read()
    block = re.search(r"# --- AI call state.*?# --- end AI call state", text, re.S)
    assert block, "AI call state block missing"
    return "use strict; use warnings; use JSON::PP qw(decode_json encode_json);\n" + block.group(0)


def perl(code, *args):
    result = subprocess.run(["perl", "-e", helpers() + "\n" + code, *args],
                            text=True, capture_output=True, check=True)
    return json.loads(result.stdout)


class AiCallFailureTests(unittest.TestCase):
    def test_reason_names_the_real_problem(self):
        reasons = perl("""print encode_json([
            ai_failure_reason("Flowise request x failed: 500 Internal Server Error - Error: input length exceeds the context length", 23900, 120),
            ai_failure_reason("Flowise request x from y failed: 500 read timeout", 23900, 120),
            ai_failure_reason("AI question is 30000 bytes, over the 24000 byte limit (TARASEC_AI_PROMPT_MAX_BYTES); not sent", undef, 120),
            ai_failure_reason("Invalid AI assessment JSON: oops\\nAI text was: x", 100, 120)]);""")
        self.assertIn("23900 bytes", reasons[0])
        self.assertIn("context", reasons[0])
        self.assertIn("within 120 seconds", reasons[1])
        self.assertIn("over the 24000 byte limit", reasons[2])
        self.assertEqual(reasons[3], "The AI answer was not valid JSON.")

    def test_repeated_failures_back_off_and_keep_first_time(self):
        states = perl("""
            my $s1 = ai_failed_state({}, 'r', 'd', 'k', 100, 1000);
            my $s2 = ai_failed_state($s1, 'r', 'd', 'k', 100, 2000);
            my $s9 = $s2; $s9 = ai_failed_state($s9, 'r', 'd', 'k', 100, 3000) for 1..7;
            my $fresh = ai_failed_state({status => 'ok'}, 'r', 'd', 'k', 100, 5000);
            print encode_json([$s1, $s2, $s9, $fresh]);""")
        s1, s2, s9, fresh = states
        self.assertEqual((s1["failures"], s1["next_attempt"]), (1, 1000 + 900))
        self.assertEqual((s2["failures"], s2["first_failed"], s2["next_attempt"]), (2, 1000, 2000 + 1800))
        self.assertEqual((s9["failures"], s9["next_attempt"]), (9, 3000 + 21600))
        self.assertEqual((fresh["failures"], fresh["first_failed"]), (1, 5000))

    def test_paused_until_retry_time_or_config_change(self):
        result = perl("""
            my $s = ai_failed_state({}, 'r', 'd', ai_config_key('u', 24000), 100, 1000);
            print encode_json([
                ai_paused($s, ai_config_key('u', 24000), 1500) ? 1 : 0,
                ai_paused($s, ai_config_key('u', 24000), 1900) ? 1 : 0,
                ai_paused($s, ai_config_key('u', 7000), 1500) ? 1 : 0,
                ai_paused({status => 'ok'}, ai_config_key('u', 24000), 1500) ? 1 : 0]);""")
        self.assertEqual(result, [1, 0, 0, 0])

    def test_state_file_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "sub", "state.json")
            state = perl("""ai_state_write($ARGV[0], {status => 'failed', failures => 2});
                print encode_json(ai_state_read($ARGV[0]));""", path)
            self.assertEqual(state, {"status": "failed", "failures": 2})
            with open(path, "w", encoding="utf-8") as target:
                target.write("not json")
            self.assertEqual(perl("print encode_json(ai_state_read($ARGV[0]));", path), {})


if __name__ == "__main__":
    unittest.main()
