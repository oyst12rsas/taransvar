"""Red problems from the minute handoff become cases; the SQL diagnostic reads only counts."""
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import operations_diagnostics  # noqa: E402
import operations_issues  # noqa: E402
from operations_issues import observe, node_status_findings  # noqa: E402

NOW = 1_800_000_000
ISSUES = [
    {'key': 'sql_connections', 'severity': 'red', 'title': 'SQL connections',
     'message': '142 SQL connections are open (running and sleeping).'},
    {'key': 'db_scan_rate', 'severity': 'yellow', 'title': 'DB scan rate', 'message': '144 rows/second.'},
    {'key': 'reboot_required', 'severity': 'red', 'title': 'Reboot required', 'message': 'x'},
    {'key': 'services', 'severity': 'red', 'title': 'Services', 'message': 'Not running: a.service.'},
    {'key': 'Bad Key!', 'severity': 'red', 'title': 't', 'message': 'm'},
]


class Handoff:
    """The root-only minute handoff (/var/lib/tarasec/operations-observations.json)."""
    def __init__(self, data, uid=0, mode=0o100600):
        self.text = data if isinstance(data, str) else json.dumps(data)
        self.uid, self.mode = uid, mode

    def stat(self):
        return mock.Mock(st_uid=self.uid, st_mode=self.mode, st_size=len(self.text))

    def read_text(self):
        return self.text


def status_findings(data, now=NOW, **kw):
    found = node_status_findings(now, path=Handoff(data, **kw))
    return None if found is None else found['status']


class StatusReportFindings(unittest.TestCase):
    def test_red_problems_become_findings(self):
        findings = status_findings({'checked_at': NOW - 60, 'issues': ISSUES})
        self.assertEqual(findings, {'sql_connections': 'SQL connections: 142 SQL connections are open (running and sleeping).'})

    def test_problems_other_checks_cover_are_not_doubled(self):
        findings = status_findings({'checked_at': NOW, 'issues': ISSUES + [
            {'key': 'security_updates', 'severity': 'red', 'title': 'Security updates', 'message': '2.'}]})
        for key in ('reboot_required', 'services', 'security_updates'):
            self.assertNotIn(key, findings)

    def test_no_fresh_list_is_no_evidence(self):
        self.assertIsNone(node_status_findings(NOW, path=Handoff({'checked_at': NOW - 600, 'issues': ISSUES})))
        self.assertIsNone(status_findings({'checked_at': NOW, 'updates': '0;0'}))  # older reporter
        self.assertIsNone(node_status_findings(NOW, path=Handoff('garbage')))
        self.assertIsNone(node_status_findings(NOW, path=Handoff({'checked_at': NOW, 'issues': ISSUES}, uid=1000)))
        self.assertIsNone(node_status_findings(NOW, path=Handoff({'checked_at': NOW, 'issues': ISSUES}, mode=0o100666)))

    def test_case_opens_and_closes_with_the_report(self):
        state = {}
        observe(state, 'status', status_findings({'checked_at': NOW, 'issues': ISSUES}), NOW)
        self.assertEqual(state['issues']['status:sql_connections']['status'], 'open')
        observe(state, 'status', status_findings({'checked_at': NOW + 60, 'issues': []}, now=NOW + 60), NOW + 60)
        self.assertEqual(state['issues']['status:sql_connections']['status'], 'solved')

    def test_covered_keys(self):
        self.assertEqual(operations_issues.STATUS_KEYS_COVERED,
                         {'reboot_required', 'services', 'updates', 'security_updates'})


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


class TopProcessesDiagnostic(unittest.TestCase):
    def test_programs_without_arguments(self):
        calls = []

        def run(argv, timeout):
            calls.append(argv)
            return {'exit_code': 0, 'output': ' 4242 ubuntu 99.5 0.0 1200 R yes\n   17 root 0.3 0.1 99999 S tarakernel\n'}
        result = operations_diagnostics.diagnose('top_processes', run)
        self.assertEqual(result['processes'][0], {'pid': '4242', 'user': 'ubuntu', 'cpu_percent': '99.5', 'memory_percent': '0.0',
                                                   'running_seconds': '1200', 'state': 'R', 'program': 'yes'})
        self.assertIn('comm=', ' '.join(calls[0]))
        self.assertNotIn('args', ' '.join(calls[0]))          # never command lines: they can hold secrets

    def test_cpu_and_load_cases_collect_it_first(self):
        entries = json.loads((Path(__file__).resolve().parents[1] / 'misc/operations_issue_catalog.json').read_text())['entries']
        for key in ('status:server_load', 'status:cpu_usage', 'status:cpu_io_wait'):
            self.assertEqual(entries[key]['evidence'], ['top_processes'], key)
        self.assertIn('top_processes', operations_diagnostics.CATALOG)


if __name__ == '__main__':
    unittest.main()
