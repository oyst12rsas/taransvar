import json, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'misc'))
import managed_upgrade as m

class DbUpgradeReportTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(); self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        patch = mock.patch.object(m, 'STATE', self.root / 'state.json'); patch.start(); self.addCleanup(patch.stop)
    def write(self, **data): (self.root / 'db-upgrade.json').write_text(json.dumps(data))
    def test_fresh_failure_is_used(self):
        self.write(status='failed', at=100, reason='Database stayed at 102, missing trigger x_y')
        self.assertEqual(m.database_reason(100), 'Database stayed at 102, missing trigger x_y')
    def test_old_successful_or_bad_files_are_ignored(self):
        self.assertIsNone(m.database_reason(0))
        for data in (dict(status='failed', at=99, reason='x'), dict(status='ok', at=100, reason='x'), dict(status='failed', at=100, reason=5)):
            self.write(**data); self.assertIsNone(m.database_reason(100))
    def test_reason_is_cleaned_and_shortened(self):
        self.write(status='failed', at=100, reason='<b>' + 'a' * 300)
        self.assertEqual(len(m.database_reason(100)), 110); self.assertNotIn('<', m.database_reason(100))
    def test_heartbeat_carries_it(self):
        self.write(status='failed', at=100, reason='Database stayed at 102, x')
        out = subprocess.run(['perl', '-I', str(ROOT/'misc'), '-Mupgrade_status=softwareForReport', '-MJSON', '-e',
            'print encode_json(softwareForReport($ARGV[0], "/nonexistent"))', str(self.root/'software.json')], capture_output=True, text=True, check=True).stdout
        self.assertEqual(json.loads(out)['database_upgrade']['reason'], 'Database stayed at 102, x')
    def test_central_view_shows_red_and_reason(self):
        status = {'software': {'version': 999, 'database_upgrade': {'status': 'failed', 'reason': 'Database stayed at 102, x<b>'},
                  'managed_upgrade': {'status': 'failed', 'failed': [{'component': 'database', 'reason': 'Database stayed at 102, y'}]}}}
        out = subprocess.run(['php', '-r', 'require $argv[1]; echo json_encode(taraSecUpgradeView(json_decode($argv[2], true)));',
            str(ROOT/'html/script/upgradeNotices.php'), json.dumps(status)], capture_output=True, text=True, check=True).stdout
        view = json.loads(out)
        self.assertEqual(view['color'], 'red')
        self.assertIn('Database upgrade stopped: Database stayed at 102, xb.', view['message'])
        self.assertIn('Failed: database: Database stayed at 102, y.', view['message'])

if __name__ == '__main__': unittest.main()
