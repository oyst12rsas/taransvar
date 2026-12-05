from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import install_telemetry_workers as workers


class Runner:
    def __init__(self, active=True):
        self.active = active
        self.calls = []

    def __call__(self, argv, *, check=True, capture_output=False):
        argv = [str(part) for part in argv]
        self.calls.append(argv)
        if argv[0] == 'install':
            source, destination = Path(argv[-2]), Path(argv[-1])
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.read_bytes())
            destination.chmod(int(argv[argv.index('-m') + 1], 8))
        if argv[:3] == ['systemctl', 'is-active', '--quiet']:
            return type('Result', (), {'returncode': 0 if self.active else 3, 'stdout': ''})()
        return type('Result', (), {'returncode': 0, 'stdout': ''})()


class TelemetryWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        (self.source / 'systemd').mkdir(parents=True)
        for name in workers.WORKERS:
            (self.source / (name + '.pl')).write_text('# ' + name + '\n')
            (self.source / 'systemd' / (name + '.service')).write_text('[Service]\n')
        self.runner = Runner()
        self.source_patch = patch.object(workers, 'ROOT', self.source)
        self.source_patch.start()
        self.addCleanup(self.source_patch.stop)

    def test_install_repairs_missing_workers_and_services(self):
        self.assertTrue(workers.install(self.root, self.runner, central=False))
        self.assertTrue(workers.check(self.root, self.runner, central=False))
        self.assertEqual(sum(call[:2] == ['systemctl', 'enable'] for call in self.runner.calls), 2)
        self.assertEqual(sum(call[:2] == ['systemctl', 'restart'] for call in self.runner.calls), 2)

    def test_check_fails_when_a_worker_is_stopped(self):
        self.runner.active = False
        self.assertFalse(workers.check(self.root, self.runner, central=False))

    def test_central_database_role_skips_packet_workers(self):
        self.assertTrue(workers.install(self.root, self.runner, central=True))
        self.assertFalse(any(call[0] == 'install' for call in self.runner.calls))
        self.assertTrue(workers.check(self.root, self.runner, central=True))

    def test_role_probe_accepts_mysql_or_mariadb_and_rejects_unknown(self):
        result = type('Result', (), {'stdout': '0\n'})()
        runner = Mock(return_value=result)
        with patch.object(workers.shutil, 'which', side_effect=lambda name: '/usr/bin/mysql' if name == 'mysql' else None), \
             patch.object(workers, 'run', runner):
            self.assertFalse(workers.global_database(runner=runner))
            self.assertEqual(runner.call_args.args[0][0], '/usr/bin/mysql')
        result.stdout = 'unknown\n'
        with patch.object(workers.shutil, 'which', return_value='/usr/bin/mariadb'), \
             patch.object(workers, 'run', runner):
            runner.return_value = result
            with self.assertRaisesRegex(RuntimeError, 'determine the local TaraSec server role'):
                workers.global_database(runner=runner)


if __name__ == '__main__':
    unittest.main()
