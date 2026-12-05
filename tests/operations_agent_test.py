import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "misc"))
import importlib.util
from pathlib import Path
import unittest
import sys
import io
import urllib.error

spec = importlib.util.spec_from_file_location('agent', Path(__file__).parents[1] / 'misc/operations_agent.py')
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class OversizeModelTest(unittest.TestCase):
    def setUp(self):
        self.state = {}
        self.policy = {'model_url': 'https://example.test/assess'}
        self.sent = []
        self.events = []

    def guard(self, now, rejected):
        def send(prompt):
            self.sent.append(prompt)
            if prompt in rejected:
                raise urllib.error.HTTPError('https://example.test', 413, 'too large', {}, None)
            return {'action': 'report'}

        return agent.model_size_guard(self.state, self.policy, 'full request', 'short',
                                      send, self.events.append, now)

    def test_retry_once_then_keep_using_compact(self):
        self.assertEqual(self.guard(100, {'full request'}), {'action': 'report'})
        self.assertEqual(self.guard(200, {'full request'}), {'action': 'report'})
        self.assertEqual(self.sent, ['full request', 'short', 'short'])

    def test_repeated_rejection_backs_off_and_endpoint_change_resets(self):
        self.assertIsNone(self.guard(100, {'full request', 'short'}))
        self.assertIsNone(self.guard(200, {'full request', 'short'}))
        self.assertEqual(self.sent, ['full request', 'short'])
        self.assertIsNone(self.guard(3700, {'short'}))
        self.assertEqual(self.state['model_size_guard']['retry_after'], 10900)
        self.policy['model_url'] = 'https://example.test/new'
        self.assertEqual(self.guard(3800, set()), {'action': 'report'})
        self.assertEqual(self.sent[-1], 'full request')


class QuietTest(unittest.TestCase):
    def sample(self, now, **changes):
        return dict(checked_at=now, complete=True, active_demo=False,
                    meaningful_traffic=False, **changes)

    def test_five_minutes_required(self):
        state = {}
        for now in range(1000, 1300, 60):
            self.assertFalse(agent.quiet(state, self.sample(now), now, 300))
        self.assertTrue(agent.quiet(state, self.sample(1300), 1300, 300))

    def test_demo_and_traffic_reset(self):
        for field in ('active_demo', 'meaningful_traffic'):
            state = {'quiet_since': 1000, 'last_activity_check': 1240}
            sample = self.sample(1300)
            sample[field] = True
            self.assertFalse(agent.quiet(state, sample, 1300, 300))
            self.assertNotIn('quiet_since', state)

    def test_missing_stale_future_and_wrong_type(self):
        for sample in ({}, self.sample(1000), self.sample(1400),
                       dict(checked_at=1300, complete=True, active_demo='false', meaningful_traffic=False)):
            state = {'quiet_since': 1000, 'last_activity_check': 1240}
            self.assertFalse(agent.quiet(state, sample, 1300, 300))

    def test_sampling_gap_and_clock_regression(self):
        for last in (1000, 1400):
            state = {'quiet_since': 900, 'last_activity_check': last}
            self.assertFalse(agent.quiet(state, self.sample(1300), 1300, 300))


class ReadinessTest(unittest.TestCase):
    def setUp(self):
        self.commit = 'a' * 40
        self.policy = dict(mode='demo', execute=True, target_commit=self.commit)
        self.entry = {'validation': dict(readiness='deployment_tested', platform='ubuntu-24.04',
            commit=self.commit, tested_at='2026-10-07', evidence='reviewed acceptance transcript')}

    def test_matching_tested_release(self):
        self.assertTrue(agent.eligible(self.entry, self.policy, 'ubuntu-24.04'))

    def test_platform_commit_and_readiness(self):
        for field, value in [('readiness', 'automated_tests_passed'), ('commit', 'b' * 40),
                             ('platform', 'ubuntu-26.04'), ('evidence', '')]:
            entry = {'validation': dict(self.entry['validation'], **{field: value})}
            self.assertFalse(agent.eligible(entry, self.policy, 'ubuntu-24.04'))

    def test_inspection_and_unknown_modes_cannot_mutate(self):
        for policy in [dict(self.policy, mode='unknown'), dict(self.policy, mode='inspect')]:
            self.assertFalse(agent.eligible(self.entry, policy, 'ubuntu-24.04'))

    def test_demo_and_production_allow_reviewed_procedures_without_execute_flag(self):
        for mode in ('demo', 'production'):
            self.assertTrue(agent.eligible(self.entry, dict(self.policy, mode=mode, execute=False), 'ubuntu-24.04'))

    def test_timeout_stops_process_group(self):
        result = agent.run(['/bin/sh', '-c', 'sleep 5'], timeout=0.05)
        self.assertEqual(result['exit_code'], 124)


class CommandCaptureTests(unittest.TestCase):
    def test_verbose_command_has_bounded_output(self):
        result = agent.run([sys.executable, '-c', 'print("x" * 1000000)'])
        self.assertEqual(result['exit_code'], 0)
        self.assertEqual(len(result['output']), 16000)

    def test_timeout_stops_command(self):
        result = agent.run([sys.executable, '-c', 'import time; time.sleep(10)'], timeout=0.05)
        self.assertEqual(result['exit_code'], 124)


class ErrorReportTest(unittest.TestCase):
    def http_error(self, code, body):
        return urllib.error.HTTPError('https://SECRET.invalid', code,
                                      'SECRET', {'Authorization': 'SECRET'}, io.BytesIO(body))

    def test_flowise_wrapped_quota_error_is_actionable_and_private(self):
        error = self.http_error(500, b'{"message":"429 You have no credits remaining. SECRET"}')
        message = agent.safe_error(error)
        self.assertIn('HTTP 500', message)
        self.assertIn('credits/quota exhausted', message)
        self.assertIn('billing', message)
        self.assertNotIn('SECRET', message)

    def test_direct_quota_is_distinct_from_transient_rate_limit(self):
        quota = agent.safe_error(self.http_error(429, b'{"error":{"code":"insufficient_quota"}}'))
        rate = agent.safe_error(self.http_error(429, b'{"error":{"code":"rate_limit_exceeded"}}'))
        self.assertIn('credits/quota exhausted', quota)
        self.assertIn('retry after', rate)
        self.assertNotIn('quota exhausted', rate)

    def test_authentication_errors_use_fixed_labels(self):
        for code, body in ((500, b'Incorrect API key provided: SECRET'),
                           (401, b'SECRET'), (403, b'SECRET')):
            message = agent.safe_error(self.http_error(code, body))
            self.assertIn('credential', message)
            self.assertNotIn('SECRET', message)

    def test_unknown_or_unreadable_http_body_keeps_status_without_content(self):
        from unittest.mock import Mock
        for body in (b'SECRET <html>failure</html>', b'\xff\xfe'):
            message = agent.safe_error(self.http_error(502, body))
            self.assertIn('HTTP 502', message)
            self.assertNotIn('SECRET', message)
        error = self.http_error(500, b'')
        error.read = Mock(side_effect=OSError('SECRET'))
        self.assertIn('HTTP 500', agent.safe_error(error))
        error.read.assert_called_once_with(16384)

    def test_body_read_is_bounded(self):
        from unittest.mock import Mock
        error = self.http_error(500, b'')
        error.read = Mock(return_value=b'SECRET')
        self.assertNotIn('SECRET', agent.safe_error(error))
        error.read.assert_called_once_with(16384)

    def test_static_policy_error_is_visible(self):
        self.assertEqual(agent.safe_error(ValueError('Unknown model action')), 'Unknown model action')
    def test_arbitrary_exception_text_is_private(self):
        self.assertNotIn('SECRET', agent.safe_error(ValueError('SECRET')))
        self.assertNotIn('SECRET', agent.safe_error(RuntimeError('SECRET')))

class DiagnosticRetryTest(unittest.TestCase):
    def test_completed_diagnostic_is_removed(self):
        self.assertNotIn('gateway_startup', agent.remaining_diagnostics({'gateway_startup': {}}, 1))
        self.assertIn('large_logs', agent.remaining_diagnostics({'gateway_startup': {}}, 1))
    def test_repeat_uses_existing_evidence(self):
        self.assertIn('already completed', agent.diagnostic_feedback('gateway_startup', {'gateway_startup': {}}, 1))
        self.assertIsNone(agent.diagnostic_feedback('large_logs', {}, 0))
    def test_invalid_and_exhausted_requests_do_not_execute(self):
        self.assertIn('Unknown', agent.diagnostic_feedback({}, {}, 0))
        self.assertIn('exhausted', agent.diagnostic_feedback('large_logs', {}, 3))
        self.assertEqual(agent.remaining_diagnostics({}, 3), {})

if __name__ == '__main__':
    unittest.main()
