import os, pathlib, subprocess, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]


class AutomaticInstall(unittest.TestCase):
    """Run only the decision part of the installer, with fake commands."""
    def decide(self, database=True, archive=None, timer=None):
        source = (ROOT / 'misc/install_retention.sh').read_text()
        # Drop the root check and everything after the decision.
        body = '#!/usr/bin/env bash\nset -euo pipefail\n' + source[source.index('# --automatic is used'):source.index('repo_root=')]
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d); (p / 'bin').mkdir()
            (p / 'bin/mariadb').write_text('#!/bin/sh\nexit %d\n' % (0 if database else 1))
            (p / 'bin/systemctl').write_text('#!/bin/sh\nexit %d\n' % (0 if timer == 'enabled' else 1))
            for f in (p / 'bin').iterdir(): f.chmod(0o755)
            if archive is not None: (p / 'tarasec-traffic-archive.conf').write_text(archive)
            if timer: (p / 'tarasec-retention.timer').write_text('')
            (p / 's.sh').write_text(body + '\necho INSTALL\n')
            env = dict(os.environ, PATH=f"{p / 'bin'}:{os.environ['PATH']}", TARASEC_UNIT_DIR=d, TARASEC_CONF_DIR=d)
            r = subprocess.run(['bash', str(p / 's.sh'), '--automatic'], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout

    def test_new_machine_gets_cleanup(self): self.assertIn('INSTALL', self.decide())
    def test_no_database(self): self.assertNotIn('INSTALL', self.decide(database=False))
    def test_archiving_machine_is_left_alone(self): self.assertNotIn('INSTALL', self.decide(archive='RETENTION_DAYS=7\n'))
    def test_disabled_archive_gets_cleanup(self): self.assertIn('INSTALL', self.decide(archive='ENABLED=0\n'))
    def test_owner_disabled_timer_stays_off(self): self.assertNotIn('INSTALL', self.decide(timer='disabled'))
    def test_enabled_timer_is_refreshed(self): self.assertIn('INSTALL', self.decide(timer='enabled'))


class Wiring(unittest.TestCase):
    def test_install_and_upgrade_turn_cleanup_on(self):
        for path in ('install.sh', 'misc/standard_upgrade.py'):
            self.assertIn('install_retention.sh', (ROOT / path).read_text())


if __name__ == '__main__': unittest.main()
