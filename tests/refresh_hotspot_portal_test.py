import sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import refresh_hotspot_portal as p

OLD = 'tarasec.org accounts.google.com oauth2.googleapis.com www.googleapis.com ssl.gstatic.com accounts.googleusercontent.com'


class PortalRefresh(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.put(p.UCI, "config opennds 'opennds'\n    option gatewayinterface 'wlan9'\n"
                 "    option themespec_path '/usr/lib/opennds/theme_tarasec.sh'\n"
                 f"    list walledgarden_fqdn_list '{OLD}'\n    list walledgarden_port_list '443'\n\toption faskey 'keep'\n")
        self.put(p.CONF, f'GatewayName x\nwalledgarden_fqdn_list {OLD}\nwalledgarden_port_list 443\nuse_outdated_mhd 1\n')
        self.put(p.DNS, 'nftset=/' + OLD.replace(' ', '/') + '/4#ip#nds_filter#walledgarden\n')
        self.put(p.VHOST, 'Listen 8080\n<LocationMatch "^/(?!hotspot/(portal_login|portal_status)\\.php$)">\n')
        self.put(p.THEME, 'old theme\n')
        self.calls = []; self.starts_needed = 1

    def put(self, name, text):
        path = self.root / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(text)

    def files(self):
        return {str(f.relative_to(self.root)): f.read_bytes() for f in self.root.rglob('*') if f.is_file()}

    def refresh(self, connection='hotspot', guarded=False, fail=None):
        def run(*args, **kwargs):
            self.calls.append(args)
            if args[0] == 'ndsctl' and not self.portal_up(): return p.subprocess.CompletedProcess(args, 1, '')
            if fail and args[:len(fail)] == fail and kwargs.get('check', True): raise p.subprocess.CalledProcessError(1, args)
            return p.subprocess.CompletedProcess(args, 0, 'wlan9')
        with patch.object(p, 'run', run), patch.object(p, 'running', return_value=connection), \
                patch.object(p, 'active', side_effect=lambda unit: guarded if unit == p.GUARD else self.portal_up()), \
                patch.object(p.time, 'sleep'):
            return p.main(self.root)

    def portal_up(self):
        return self.calls.count(('systemctl', 'start', 'opennds')) >= self.starts_needed

    def test_updates_everything_once(self):
        self.refresh()
        for name in (p.UCI, p.CONF, p.DNS):
            text = (self.root / name).read_text()
            for host in p.HOSTS: self.assertEqual(text.count(host), 1, (name, host))
        self.assertIn("option faskey 'keep'", (self.root / p.UCI).read_text())
        self.assertIn('(portal_login|portal_google|portal_status)', (self.root / p.VHOST).read_text())
        self.assertIn('portal_google.php', (self.root / p.THEME).read_text())
        self.assertIn(('nmcli', 'connection', 'up', 'hotspot'), self.calls)
        self.calls.clear()
        self.assertEqual(self.refresh(), 'captive portal is current')
        self.assertEqual(self.calls, [])

    def test_other_machines_are_untouched(self):
        (self.root / p.THEME).unlink(); before = self.files()
        self.assertIn('no TaraSec', self.refresh())
        self.assertEqual((self.files(), self.calls), (before, []))

    def test_hotspot_that_is_off_stays_off(self):
        self.refresh(connection='')
        self.assertFalse([c for c in self.calls if c[0] == 'nmcli' or 'start' in c])
        self.assertIn('www.gstatic.com', (self.root / p.DNS).read_text())

    def test_theme_change_alone_needs_no_restart(self):
        self.refresh(); self.put(p.THEME, 'older\n'); self.calls.clear(); self.refresh()
        self.assertEqual(self.calls, [])

    def test_access_helper_gets_the_same_retries_as_the_source(self):
        new = (p.REPO / 'hotspot/opennds/tarasec-access-refresh').read_text()
        self.assertEqual(p.access(new), new)
        old = ('# local\n    if ndsctl json >"$NDS_TMP" 2>/dev/null; then\n'
               '                if ndsctl auth "$ip" >/dev/null 2>&1; then\n')
        self.put(p.ACCESS, old); (self.root / p.ACCESS).chmod(0o755)
        self.refresh()
        lines = (self.root / p.ACCESS).read_text().splitlines()
        self.assertEqual(lines[0], '# local')
        for line in lines[1:]: self.assertIn(line, new.splitlines())
        self.assertEqual((self.root / p.ACCESS).stat().st_mode & 0o777, 0o755)

    def test_guard_is_started_before_the_portal(self):
        self.refresh(guarded=True)
        units = [c[1:] for c in self.calls if c[0] == 'systemctl' and c[1] in ('start', 'stop')]
        self.assertEqual(units, [('stop', p.GUARD), ('stop', 'opennds'), ('start', p.GUARD), ('start', 'opennds')])

    def test_portal_that_refuses_its_first_start_is_retried(self):
        self.starts_needed = 2
        self.assertIn('updated', self.refresh(guarded=True))
        self.assertEqual(self.calls.count(('systemctl', 'start', 'opennds')), 2)

    def test_failure_restores_every_file(self):
        for fail in (('apache2ctl',), ('nmcli', 'connection', 'up')):
            before = self.files()
            with self.assertRaises(p.subprocess.CalledProcessError), patch('sys.stderr'): self.refresh(fail=fail)
            self.assertEqual(self.files(), before)

    def test_parent_domains_and_missing_lists(self):
        self.assertNotIn('www.gstatic.com', p.conf('walledgarden_fqdn_list tarasec.org gstatic.com\n'))
        self.assertIn('walledgarden_port_list 443', p.conf('GatewayName x\n'))
        self.assertEqual(p.dns(p.dns('')), p.dns(''))


if __name__ == '__main__': unittest.main()
