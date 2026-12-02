#!/usr/bin/env python3
"""Boot/timer units: refreshed only when installed, and never run from a checkout."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'misc'))
spec = importlib.util.spec_from_file_location('upgrade', ROOT / 'misc/standard_upgrade.py')
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


class InstalledUnitsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.units = self.root / 'units'
        self.units.mkdir()

    def refresh(self):
        with patch.object(u, 'run') as run:
            u.refresh_installed_units(self.root / 'backup', self.units)
        return [[str(a) for a in call.args[0]] for call in run.call_args_list]

    def test_absent_units_are_not_installed(self):
        self.assertEqual(self.refresh(), [])
        self.assertEqual(list(self.units.iterdir()), [])

    def test_installed_units_are_refreshed_without_start(self):
        for name in ('tarasec-db-migrate.service', 'tarasec-demo4-hotspot.service'):
            (self.units / name).write_text('old')
        calls = self.refresh()
        self.assertEqual(calls[0][-1], '--refresh-only')
        self.assertFalse(any(a in ('start', 'enable', 'restart') for c in calls for a in c))
        self.assertIn('Restart=on-failure', (self.units / 'tarasec-demo4-hotspot.service').read_text())
        saved = self.root / 'backup' / str(self.units / 'tarasec-demo4-hotspot.service').lstrip('/')
        self.assertEqual(saved.read_text(), 'old')

    def test_only_shared_gateway_firewall_unit_is_refreshed(self):
        unit = self.units / 'tarasec-gateway.service'
        unit.write_text('ExecStart=/usr/local/sbin/tarasec-firewall.sh\n')
        self.assertEqual(self.refresh(), [])
        self.assertIn('/usr/local/sbin', unit.read_text())
        unit.write_text('ExecStart=/bin/bash /root/taransvar/perl/firewall.sh\n# old\n')
        self.assertEqual(self.refresh(), [['systemctl', 'daemon-reload']])
        self.assertEqual(unit.read_text(), (ROOT / 'misc/tarasec-gateway.service').read_text())

    def test_demo4_limits_are_in_unit_section(self):
        head, service = (ROOT / 'misc/tarasec-demo4-hotspot.service').read_text().split('[Service]')
        self.assertIn('StartLimitBurst=', head)
        self.assertIn('RestartSec=', service)

    @unittest.skipUnless(os.geteuid() == 0, 'installer requires root')
    def test_installer_copies_files_out_of_checkout(self):
        (self.units / 'tarasec-db-migrate.service').write_text('old')
        lib, bin_dir = self.root / 'lib', self.root / 'bin'
        bin_dir.mkdir()
        (bin_dir / 'systemctl').write_text('#!/bin/sh\necho "$@" >> "$LOG"\n')
        (bin_dir / 'systemctl').chmod(0o755)
        env = dict(os.environ, TARASEC_UNIT_DIR=str(self.units), TARASEC_DB_MIGRATE_LIB=str(lib),
                   PATH=f"{bin_dir}:{os.environ['PATH']}", LOG=str(self.root / 'log'))
        subprocess.run(['bash', str(ROOT / 'misc/install_db_migrations.sh'), '--refresh-only'], env=env, check=True)
        unit = (self.units / 'tarasec-db-migrate.service').read_text()
        self.assertIn(f'{lib}/upgrade_db.pl', unit)
        self.assertNotIn(str(ROOT), unit)
        for name in ('upgrade_db.pl', 'upgrade_policy.pm', 'install.sql'):
            self.assertEqual((lib / name).read_bytes(), (ROOT / 'misc' / name).read_bytes())
        self.assertEqual((self.root / 'log').read_text().split(), ['daemon-reload'])


if __name__ == '__main__':
    unittest.main()
