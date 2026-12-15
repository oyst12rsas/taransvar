#!/usr/bin/env python3
"""Upgrade deletes old backup folders but keeps rollback backups, the newest and recent ones."""
import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import standard_upgrade as u

DAY = 86400
NOW = 2_000_000_000


class PruneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / 'backups'
        self.dir.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, name, age_days):
        folder = self.dir / name
        (folder / 'database').mkdir(parents=True)
        (folder / 'database' / 'taransvar.sql').write_bytes(b'x' * 1000)
        when = NOW - age_days * DAY
        os.utime(folder, (when, when))
        return folder

    def test_keeps_referenced_newest_and_recent(self):
        for i in range(15):
            self.make(f'daily-old-{i:02d}', 30 + i)
        self.make('rollback', 90)
        recent = [self.make(f'recent-{i}', 1) for i in range(12)]
        outside = Path(self.tmp.name) / 'outside'
        outside.mkdir()
        (self.dir / 'link').symlink_to(outside, target_is_directory=True)
        state = {'features': {'database': {'backup': str(self.dir / 'rollback')}}, 'history': []}
        result = u.prune_upgrade_backups(self.dir, state, NOW)
        left = {p.name for p in self.dir.iterdir()}
        self.assertIn('rollback', left, 'a backup the upgrade state names is kept')
        self.assertTrue(all(r.name in left for r in recent), 'backups younger than 7 days are kept')
        self.assertFalse(any(n.startswith('daily-old') for n in left), 'old backups beyond the newest 10 go')
        self.assertTrue(outside.exists() and (self.dir / 'link').is_symlink(), 'symlinks are never followed')
        self.assertEqual(result['removed'], 15)
        self.assertEqual(result['freed_bytes'], 15 * 1000)

    def test_always_keeps_newest_ten_even_if_old(self):
        for i in range(12):
            self.make(f'old-{i:02d}', 40 + i)
        u.prune_upgrade_backups(self.dir, {'features': {}, 'history': []}, NOW)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), [f'old-{i:02d}' for i in range(10)])

    def test_missing_folder_is_fine(self):
        self.assertEqual(u.prune_upgrade_backups(Path(self.tmp.name) / 'none', {}, NOW)['removed'], 0)


if __name__ == '__main__':
    unittest.main()
