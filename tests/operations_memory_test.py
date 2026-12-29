"""Memory pressure is its own case, with evidence that answers it."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import operations_agent as agent
import operations_diagnostics as diagnostics
from operations_actions import gate_pressure
from operations_issue_catalog import load, resolve
from operations_issues import observe, resource_findings

CONFIG = dict(disk_used_percent=85, memory_available_percent=10, load_per_cpu=2)


def values(memory=40.0, disk=50.0, load=0.1):
    return dict(memory_available_percent=memory, disk_used_percent=disk, load_per_cpu=load,
                triggered=memory <= 10 or disk >= 85 or load >= 2)


class MemoryCaseTests(unittest.TestCase):
    def tick(self, state, now, **sample):
        gated = gate_pressure(state, values(**sample), CONFIG, now)
        observe(state, 'resource', resource_findings(gated), now)
        state['resource_pressure'] = gated
        return gated

    def open_keys(self, state):
        return sorted(key for key, item in state.get('issues', {}).items() if item['status'] != 'solved')

    def test_memory_disk_and_load_open_and_close_separately(self):
        state = {}
        for now in (0, 60, 120):
            self.tick(state, now, memory=8)
        self.assertEqual(self.open_keys(state), ['resource:memory'])
        for now in (180, 240, 300):
            self.tick(state, now, memory=8, disk=90)
        self.assertEqual(self.open_keys(state), ['resource:memory', 'resource:pressure'])
        self.assertTrue(self.tick(state, 360, memory=30, disk=90)['triggered'])
        self.assertEqual(self.open_keys(state), ['resource:pressure'])
        self.assertFalse(self.tick(state, 420, memory=30, disk=50)['triggered'])
        self.assertEqual(self.open_keys(state), [])

    def test_a_disk_spike_does_not_count_towards_memory(self):
        state = {}
        self.tick(state, 0, disk=90)
        self.tick(state, 60, disk=90)
        self.assertFalse(self.tick(state, 120, memory=8)['triggered'])

    def test_open_case_from_before_the_split_moves_to_memory(self):
        state = {'resource_pressure_gate': dict(active=True, streak=7, at=0)}
        observe(state, 'resource', {'pressure': 'Configured resource threshold exceeded'}, 0)
        self.assertTrue(self.tick(state, 60, memory=12)['memory_pressure'])  # inside the margin: still open
        self.assertEqual(self.open_keys(state), ['resource:memory'])

    def test_case_starts_from_the_memory_evidence_not_disk_checks(self):
        entry = resolve(load(local_path=None), 'resource:memory')
        self.assertEqual((entry['action'], entry['evidence']), ('send_inhouse_ai', ['memory_usage']))
        pressure = {'resource_pressure': {'triggered': True, 'memory_pressure': True, 'disk_or_load_pressure': False}}
        offered = agent.remaining_diagnostics({}, 0, 'resource:memory', pressure)
        self.assertIn('memory_usage', offered)
        self.assertNotIn('large_logs', offered)
        self.assertIn('large_logs', agent.remaining_diagnostics({}, 0, 'resource:pressure', pressure))


class MemoryUsageTests(unittest.TestCase):
    def collect(self, answers, client='/usr/bin/mariadb'):
        calls = []

        def run(argv, timeout):
            calls.append(argv)
            return answers.get(Path(argv[0]).name, {'exit_code': 1, 'output': ''})
        with tempfile.TemporaryDirectory() as tmp, patch('shutil.which', lambda name: client):
            meminfo = Path(tmp) / 'meminfo'
            meminfo.write_text('MemTotal: 1990656 kB\nMemFree: 1 kB\nMemAvailable: 204800 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n')
            return diagnostics.memory_usage(run, meminfo), calls

    def test_programs_are_added_up_and_kills_are_named(self):
        result, calls = self.collect({
            'ps': {'exit_code': 0, 'output': ' 409600 mariadbd\n 307200 apache2\n 204800 apache2\n 0 kworker/0:1\n'},
            'journalctl': {'exit_code': 0, 'output': '2026-12-29T10:00:00+0000 gw kernel: Out of memory: Killed process 812 (perl) total-vm:1kB\n'},
            'mariadb': {'exit_code': 0, 'output': '134217728\t134217728\t0\t151\n'}})
        self.assertEqual(result['programs'], [{'program': 'apache2', 'memory_mb': 500, 'processes': 2},
                                              {'program': 'mariadbd', 'memory_mb': 400, 'processes': 1}])
        self.assertEqual((result['memory']['available_mb'], result['memory']['swap_total_mb']), (200, 0))
        self.assertEqual(result['killed_for_memory'], [{'at': '2026-12-29T10:00:00+0000', 'program': 'perl'}])
        self.assertEqual(result['database']['innodb_buffer_pool_size'], '134217728')
        self.assertNotIn('args', ' '.join(calls[0]))
        self.assertLess(len(json.dumps(result)), 5000)

    def test_missing_database_and_journal_are_not_errors(self):
        result, _ = self.collect({'ps': {'exit_code': 0, 'output': ' 1024 init\n'}}, client=None)
        self.assertEqual((result['exit_code'], result['killed_for_memory'], result['database']), (0, [], {}))


if __name__ == '__main__':
    unittest.main()
