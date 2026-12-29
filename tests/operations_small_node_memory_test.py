"""Small-node memory baseline: decisions must respect owner settings and disk headroom."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
from configure_small_node_memory import (GiB, MiB, swap_plan, swap_active, fstab_swap, mem_total,
                                         db_profile, owner_db_settings, lowered, size_bytes, zram_unit)
import configure_small_node_memory as node
import io
import subprocess
import tempfile
from contextlib import redirect_stdout
from unittest.mock import patch

# Observed on camembert: 961 MiB RAM, no swap, 11 GiB root disk with 8.8 GiB used, 1.9 GiB free.
CAMEMBERT = dict(memory=961 * MiB, swap_on=False, fstab_has=False,
                 disk_used=int(8.8 * GiB), disk_available=int(1.9 * GiB), disk_limit=85)


class SwapPlanTest(unittest.TestCase):
    def plan(self, **change):
        args = dict(CAMEMBERT, zram_ok=True)
        args.update(change)
        return swap_plan(args['memory'], args['swap_on'], args['fstab_has'], args['disk_used'],
                         args['disk_available'], args['disk_limit'], args['zram_ok'])

    def test_nearly_full_disk_uses_zram_instead_of_a_swapfile(self):
        plan, reason = self.plan()
        self.assertEqual(plan[0], 'zram', 'A 1 GiB swapfile would push camembert to about 92% disk')
        self.assertEqual(plan[1], 480 * MiB)
        self.assertIn('no disk headroom', reason)

    def test_disk_headroom_gets_a_swapfile_sized_to_ram(self):
        plan, _ = self.plan(disk_used=4 * GiB, disk_available=16 * GiB)
        self.assertEqual(plan, ('swapfile', GiB))
        plan, _ = self.plan(memory=1900 * MiB, disk_used=4 * GiB, disk_available=40 * GiB)
        self.assertEqual(plan, ('swapfile', 2 * GiB))
        plan, _ = self.plan(memory=300 * MiB, disk_used=4 * GiB, disk_available=16 * GiB)
        self.assertEqual(plan, ('swapfile', 512 * MiB))

    def test_never_overrides_existing_or_owner_swap_or_large_nodes(self):
        for change, reason in ((dict(swap_on=True), 'swap already active'),
                               (dict(fstab_has=True), 'owner swap'),
                               (dict(memory=2 * GiB), '2 GiB or more')):
            plan, why = self.plan(**change)
            self.assertIsNone(plan)
            self.assertIn(reason, why)

    def test_no_headroom_and_no_zram_reports_instead_of_filling_the_disk(self):
        plan, reason = self.plan(zram_ok=False)
        self.assertIsNone(plan)
        self.assertIn('zram unavailable', reason)
        self.assertIn('free about 1.3 GiB', reason, 'camembert: 8.8 GiB used of 10.7 GiB, limit 80%')
        plan, _ = self.plan(zram_ok=False, disk_used=int(7.4 * GiB), disk_available=int(3.3 * GiB))
        self.assertEqual(plan, ('swapfile', GiB), 'After freeing the reported amount a swapfile fits')

    def test_zram_unit_escapes_shell_variables_from_systemd(self):
        unit = zram_unit(480 * MiB)
        exec_lines = [line for line in unit.splitlines() if line.startswith('Exec')]
        self.assertEqual(len(exec_lines), 2)
        for line in exec_lines:
            self.assertNotRegex(line.replace('$$', ''), r'\$', 'An unescaped $ is expanded (to nothing) by systemd')
        self.assertIn('--size 480M', unit)
        self.assertIn('WantedBy=swap.target', unit)

    def test_parsers(self):
        self.assertFalse(swap_active('Filename\tType\tSize\tUsed\tPriority\n'))
        self.assertTrue(swap_active('Filename\tType\n/swapfile file 1048572 0 -2\n'))
        self.assertTrue(fstab_swap('UUID=x / ext4 defaults 0 1\n/swap.img none swap sw 0 0\n'))
        self.assertFalse(fstab_swap('UUID=x / ext4 defaults 0 1\n#/swap.img none swap sw 0 0\n'))
        self.assertEqual(mem_total('MemTotal:         984064 kB\nMemFree: 1 kB\n'), 984064 * 1024)


class DatabaseProfileTest(unittest.TestCase):
    def test_flavor_specific_options(self):
        mariadb = db_profile('mariadb', 961 * MiB)
        mysql = db_profile('mysql', 1500 * MiB)
        self.assertIn('innodb_buffer_pool_size = 64M', mariadb)
        self.assertIn('aria_pagecache_buffer_size = 16M', mariadb)
        self.assertIn('innodb_buffer_pool_size = 128M', mysql)
        self.assertNotIn('key_buffer_size', mysql, 'The Ubuntu package sets it, which is not an owner choice')
        self.assertNotIn('aria', mysql, 'MySQL refuses to start on unknown Aria options')
        for text in (mariadb, mysql):
            self.assertEqual([line for line in text.splitlines() if not line.startswith('#')][0], '[mysqld]')
            self.assertIn('performance_schema = OFF', text)
            self.assertNotIn('max_connections', text, 'Connection limits stay the owner\'s choice')

    def test_owner_settings_are_detected_in_either_spelling(self):
        self.assertEqual(owner_db_settings('--bind-address=127.0.0.1\n--innodb-buffer-pool-size=512M\n'
                                           '--performance_schema=ON\n'),
                         ['innodb_buffer_pool_size', 'performance_schema'])
        self.assertEqual(owner_db_settings('--bind-address=127.0.0.1\n--port=3306\n'), [])

    def test_live_changes_only_lower_values(self):
        profile = db_profile('mariadb', 961 * MiB)
        current = dict(innodb_buffer_pool_size=str(128 * MiB), key_buffer_size=str(128 * MiB),
                       tmp_table_size=str(8 * MiB), max_heap_table_size=str(16 * MiB))
        self.assertEqual(lowered(profile, current),
                         ['SET GLOBAL innodb_buffer_pool_size = %d' % (64 * MiB),
                          'SET GLOBAL key_buffer_size = %d' % (8 * MiB)])
        self.assertEqual(size_bytes('16M'), 16 * MiB)
        self.assertEqual(size_bytes('1G'), GiB)
        self.assertEqual(size_bytes('4096'), 4096)


class OwnerChoiceTest(unittest.TestCase):
    """The script runs again at every upgrade: later owner choices must survive it."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.profile = db_profile('mariadb', 961 * MiB)
        self.own = ''.join('--%s=%s\n' % item for item in node.profile_values(self.profile).items())

    def database(self, defaults, content=None):
        target, calls = self.root / node.DB_NAME, []
        if content is not None:
            target.write_text(content)

        def run(argv, **_):
            calls.append(' '.join(str(a) for a in argv))
            output = defaults if argv[0] == 'my_print_defaults' else '134217728\t8388608\t16777216\t16777216\n'
            return subprocess.CompletedProcess(argv, 0, output, '')
        with patch.object(node, 'run', run), redirect_stdout(io.StringIO()), \
                patch.object(node, 'db_flavor', lambda: ('mariadb', self.root, '/nonexistent', 'mariadb')):
            node.configure_database(961 * MiB, False)
        return target, [call for call in calls if 'SET GLOBAL' in call]

    def test_first_run_writes_and_lowers(self):
        target, live = self.database('--port=3306\n')
        self.assertEqual(target.read_text(), self.profile)
        self.assertEqual(live, ['mariadb -e SET GLOBAL innodb_buffer_pool_size = 67108864'])

    def test_a_later_owner_value_is_not_lowered_at_the_next_upgrade(self):
        self.assertEqual(self.database(self.own + '--innodb-buffer-pool-size=512M\n', self.profile)[1], [])

    def test_an_edited_or_emptied_file_is_kept(self):
        for text in ('', self.profile.replace('64M', '256M')):
            target, live = self.database(self.own, text)
            self.assertEqual((target.read_text(), live), (text, []))

    def test_swap_is_left_alone_in_containers_and_after_the_owner_removed_it(self):
        def reason(container, configured):
            sysctl = self.root / 'sysctl'
            if configured:
                sysctl.touch()
            with patch.object(node, 'SYSCTL', sysctl), patch.object(node, 'ZRAM_UNIT', self.root / 'none'), \
                    patch.object(node, 'swap_active', lambda text: False), \
                    patch.object(node, 'run', lambda argv: subprocess.CompletedProcess(argv, 0 if container else 1)):
                return node.swap_not_ours()
        self.assertIn('container', reason(True, False))
        self.assertIsNone(reason(False, False))
        self.assertIn('removed', reason(False, True))


if __name__ == '__main__':
    unittest.main()
