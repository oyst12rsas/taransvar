import re, unittest
from pathlib import Path
ROOT = Path(__file__).parents[1]
text = lambda f: (ROOT / f).read_text()
SQL = text('misc/install.sql')
VERSIONS = [int(v) for v in re.findall(r'^#version\s+(\d+)\b', SQL, re.M)]
LATEST = VERSIONS[-1]
PARTS = {int(v): body for v, body in re.findall(r'^#version\s+(\d+)\b[^\n]*\n(.*?)(?=^#version|^#\*{4}|\Z)', SQL, re.M | re.S)}

class DbVersionTest(unittest.TestCase):
    def test_no_repeats_or_gaps(self):
        self.assertEqual(VERSIONS, list(range(VERSIONS[0], LATEST + 1)))
    def test_each_part_sets_its_own_number_once(self):
        for v in [v for v in PARTS if v >= 89]:
            self.assertEqual(re.findall(r'update setup set dbVersion\s*=\s*(\d+)', PARTS[v], re.I), [str(v)])
    def test_other_files_match(self):
        self.assertIn(f'-- Fresh TaraSec schema, version {LATEST}.', text('db/taransvar.sql'))
        self.assertRegex(text('db/postcreate.sql'), rf'dbVersion\) values \(.*,{LATEST}\);')
        self.assertIn(f'$reviewed_through = {LATEST};', text('misc/upgrade_db.pl'))
        self.assertIn(f'#update setup set dbVersion = {LATEST + 1};', SQL)
    def test_later_changes_can_run_twice(self):
        for v in [v for v in PARTS if v > 103]:
            body = re.sub(r'^\s*#.*$', '', PARTS[v], flags=re.M)
            self.assertNotRegex(body, r'(?i)create\s+table\s+(?!if\s+not\s+exists)', f'version {v}')
            self.assertNotRegex(body, r'(?i)\badd\s+(column\s+)?(?!column|if\s+not\s+exists|key\s+if|index\s+if|unique\s+(key|index)\s+if|constraint)\S', f'version {v}')
    def test_103_only_sets_the_number(self):
        body = re.sub(r'^\s*#.*$', '', PARTS[103], flags=re.M)
        self.assertEqual(body.split(), ['UPDATE', 'setup', 'SET', 'dbVersion', '=', '103;'])

if __name__ == '__main__': unittest.main()
