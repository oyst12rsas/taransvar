"""Red problems from the per-minute status report become cases; the SQL diagnostic reads only counts."""
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import operations_diagnostics  # noqa: E402
import operations_issues  # noqa: E402
from operations_issues import observe, status_report_findings  # noqa: E402

NOW = 1_800_000_000
ISSUES = [
    {'key': 'sql_connections', 'severity': 'red', 'title': 'SQL connections',
     'message': '142 SQL connections are open (running and sleeping).'},
    {'key': 'db_scan_rate', 'severity': 'yellow', 'title': 'DB scan rate', 'message': '144 rows/second.'},
    {'key': 'reboot_required', 'severity': 'red', 'title': 'Reboot required', 'message': 'x'},
    {'key': 'services', 'severity': 'red', 'title': 'Services', 'message': 'Not running: a.service.'},
    {'key': 'Bad Key!', 'severity': 'red', 'title': 't', 'message': 'm'},
]


def database(checked, status, exit_code=0):
    calls = []

    def run(argv, timeout):
        calls.append(argv)
        return {'exit_code': exit_code, 'output': f'{checked}\t{json.dumps(status)}\n'}
    run.calls = calls
    return run


class StatusReportFindings(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch('shutil.which', lambda name: '/usr/bin/' + name)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_red_problems_become_findings(self):
        run = database(NOW - 60, {'sqlConns': '142', 'issues': ISSUES})
        findings = status_report_findings(run, NOW)
        self.assertEqual(findings, {'sql_connections': 'SQL connections: 142 SQL connections are open (running and sleeping).'})
        self.assertIn('networkStatus', run.calls[0][-1])
        self.assertIn('taransvar', run.calls[0])

    def test_problems_the_agent_checks_itself_are_not_doubled(self):
        findings = status_report_findings(database(NOW, {'issues': ISSUES}), NOW)
        self.assertNotIn('reboot_required', findings)
        self.assertNotIn('services', findings)

    def test_no_fresh_list_is_no_evidence(self):
        self.assertIsNone(status_report_findings(database(NOW - 600, {'issues': ISSUES}), NOW))
        self.assertIsNone(status_report_findings(database(NOW, {'sqlConns': '142'}), NOW))  # older reporter
        self.assertIsNone(status_report_findings(database(NOW, {'issues': ISSUES}, exit_code=1), NOW))
        self.assertIsNone(status_report_findings(lambda argv, timeout: {'exit_code': 0, 'output': 'garbage'}, NOW))
        with mock.patch('shutil.which', lambda name: None):
            self.assertIsNone(status_report_findings(database(NOW, {'issues': ISSUES}), NOW))

    def test_case_opens_and_closes_with_the_report(self):
        state = {}
        observe(state, 'status', status_report_findings(database(NOW, {'issues': ISSUES}), NOW), NOW)
        self.assertEqual(state['issues']['status:sql_connections']['status'], 'open')
        observe(state, 'status', status_report_findings(database(NOW + 60, {'issues': []}), NOW + 60), NOW + 60)
        self.assertEqual(state['issues']['status:sql_connections']['status'], 'solved')

    def test_covered_keys_match_the_agents_own_checks(self):
        self.assertEqual(operations_issues.STATUS_KEYS_COVERED, {'reboot_required', 'services'})


class SqlConnectionsDiagnostic(unittest.TestCase):
    def test_groups_and_settings(self):
        output = ('tarasec\ttaransvar\tSleep\t\t120\t3400\n'
                  'root\t\tQuery\texecuting\t1\t0\n'
                  'max_connections\t151\nwait_timeout\t28800\nmax_used_connections\t149\n')
        calls = []

        def run(argv, timeout):
            calls.append(argv)
            return {'exit_code': 0, 'output': output}
        with mock.patch('shutil.which', lambda name: '/usr/bin/' + name):
            result = operations_diagnostics.diagnose('sql_connections', run)
        self.assertEqual(result['groups'][0], {'user': 'tarasec', 'db': 'taransvar', 'command': 'Sleep',
                                               'state': '', 'connections': '120', 'longest_seconds': '3400'})
        self.assertEqual(result['settings'], {'max_connections': '151', 'wait_timeout': '28800',
                                              'max_used_connections': '149'})
        query = calls[0][-1]
        self.assertNotIn('info', query.lower().replace('information_schema', ''))  # never the query text
        self.assertIn('sql_connections', operations_diagnostics.CATALOG)


if __name__ == '__main__':
    unittest.main()
