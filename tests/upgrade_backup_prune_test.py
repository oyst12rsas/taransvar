#!/usr/bin/env python3
"""Upgrade deletes old backup folders: by age when disk is fine, all but the newest at yellow, all at red."""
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
        result = u.prune_upgrade_backups(self.dir, state, NOW, level='green')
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
        u.prune_upgrade_backups(self.dir, {'features': {}, 'history': []}, NOW, level='green')
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), [f'old-{i:02d}' for i in range(10)])

    def fill(self):
        self.make('rollback', 90)
        for i in range(5):
            self.make(f'recent-{i}', i)
        return {'features': {'database': {'backup': str(self.dir / 'rollback')}}, 'history': []}

    def test_yellow_keeps_only_the_newest(self):
        state = self.fill()
        u.prune_upgrade_backups(self.dir, state, NOW, level='yellow')
        self.assertEqual([p.name for p in self.dir.iterdir()], ['recent-0'])

    def test_red_keeps_none(self):
        state = self.fill()
        u.prune_upgrade_backups(self.dir, state, NOW, level='red')
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_red_keeps_the_running_upgrades_folder_until_it_finishes(self):
        state = self.fill()
        u.prune_upgrade_backups(self.dir, state, NOW, level='red', in_progress=self.dir / 'recent-3')
        self.assertEqual([p.name for p in self.dir.iterdir()], ['recent-3'])

    def test_armed_rollback_folder_is_kept_even_when_red(self):
        folder = self.make('ssh', 0)
        script = folder / 'restore-ssh-auth.sh'
        script.write_text('#!/bin/sh\n')
        os.utime(script, (NOW - 600, NOW - 600))
        u.prune_upgrade_backups(self.dir, {}, NOW, level='red')
        self.assertTrue(script.exists(), 'a rollback armed ten minutes ago can still run')
        os.utime(script, (NOW - 7200, NOW - 7200))
        u.prune_upgrade_backups(self.dir, {}, NOW, level='red')
        self.assertFalse(folder.exists(), 'an old restore script does not keep the folder')

    def test_disk_level_follows_the_agent_thresholds(self):
        config = Path(self.tmp.name) / 'operations-agent.json'
        original = u.OPERATIONS_CONFIG
        u.OPERATIONS_CONFIG = config
        try:
            import shutil as sh
            used = 100.0 * sh.disk_usage(self.tmp.name).used / sh.disk_usage(self.tmp.name).total
            config.write_text('{"resource_protection": {"disk_used_percent": %f, "disk_critical_percent": %f}}' % (used + 1, used + 2))
            self.assertEqual(u.backup_disk_level(self.tmp.name), 'green')
            config.write_text('{"resource_protection": {"disk_used_percent": %f, "disk_critical_percent": %f}}' % (used - 1, used + 2))
            self.assertEqual(u.backup_disk_level(self.tmp.name), 'yellow')
            config.write_text('{"resource_protection": {"disk_used_percent": %f}}' % (used - 2))
            u.OPERATIONS_CONFIG = Path(self.tmp.name) / 'missing.json'
            self.assertIn(u.backup_disk_level(self.tmp.name), ('green', 'yellow', 'red'))
        finally:
            u.OPERATIONS_CONFIG = original

    def test_missing_folder_is_fine(self):
        self.assertEqual(u.prune_upgrade_backups(Path(self.tmp.name) / 'none', {}, NOW)['removed'], 0)


if __name__ == '__main__':
    unittest.main()
