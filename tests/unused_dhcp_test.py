import pathlib, sys, tempfile, unittest
from types import SimpleNamespace
from unittest.mock import patch
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'misc'))
import disable_unused_dhcp as d

STOCK = 'option domain-name "example.org";\n#subnet 10.0.0.0 netmask 255.0.0.0 {\n#}\n'
BOTH = list(d.SERVICES)


class UnusedDhcp(unittest.TestCase):
    def go(self, conf=STOCK, defaults='INTERFACESv4=""\nINTERFACESv6=""\n', firewall='IS_GATEWAY=0\n',
           active='failed', enabled='enabled', setup='0\t\n', check=False, fail=None):
        calls = []
        def runner(argv):
            if argv[0] == 'mariadb':
                return SimpleNamespace(returncode=0 if setup is not None else 1, stdout=setup or '', stderr='')
            if argv[1] in ('is-enabled', 'is-active'):
                return SimpleNamespace(returncode=0, stdout=enabled if argv[1] == 'is-enabled' else active, stderr='')
            calls.append(argv)
            return SimpleNamespace(returncode=1 if argv[1] == fail else 0, stdout='', stderr='no')
        with tempfile.TemporaryDirectory() as t:
            root = pathlib.Path(t)
            for name, text in (('etc/dhcp/dhcpd.conf', conf), ('etc/dhcp/dhcpd6.conf', STOCK),
                               ('etc/default/isc-dhcp-server', defaults), ('etc/tarasecfw.conf', firewall)):
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
            with patch.object(sys, 'argv', ['x'] + (['--check'] if check else [])), \
                    patch.object(d.os, 'geteuid', return_value=0), patch('builtins.print'):
                self.code = d.main(root, runner)
        return calls

    def test_never_configured_server_is_turned_off(self):
        calls = self.go()
        self.assertEqual(calls, [['systemctl', 'disable', *BOTH], ['systemctl', 'reset-failed', *BOTH]])
        self.assertEqual(self.code, 0)

    def test_check_changes_nothing(self): self.assertEqual(self.go(check=True), [])

    def test_routers_hotspots_and_unknown_machines_are_left_alone(self):
        for case in (dict(firewall='IS_GATEWAY="1"\n'), dict(firewall="IS_GATEWAY='yes'\n"),
                     dict(setup='1\t\n'), dict(setup='0\teth1\n'), dict(setup=None), dict(setup='')):
            with self.subTest(case): self.assertEqual(self.go(**case), [])

    def test_running_starting_or_already_disabled_server_is_left_alone(self):
        for case in (dict(active='active'), dict(active='activating'), dict(enabled='disabled'), dict(enabled='masked')):
            with self.subTest(case): self.assertEqual(self.go(**case), [])

    def test_configured_ipv4_server_is_kept(self):
        for case in (dict(conf='subnet 10.0.0.0 netmask 255.0.0.0 {}\n'), dict(conf='include "/etc/my.conf";\n'),
                     dict(defaults='INTERFACESv4="eth1"\n')):
            with self.subTest(case):
                self.assertNotIn(BOTH[0], [unit for call in self.go(**case) for unit in call])

    def test_other_settings_file_keeps_both(self):
        self.assertEqual(self.go(defaults='DHCPDv4_CONF=/srv/dhcpd.conf\n'), [])

    def test_failure_is_reported(self):
        self.go(fail='disable')
        self.assertEqual(self.code, 1)


class Wiring(unittest.TestCase):
    def test_installer_does_not_add_dhcp_and_upgrade_cleans_up(self):
        self.assertNotIn('isc-dhcp-server', (ROOT / 'install.sh').read_text())
        self.assertIn('disable_unused_dhcp.py', (ROOT / 'misc/standard_upgrade.py').read_text())

    def test_router_scripts_install_dhcp_before_using_it(self):
        for name in ('setup_network_wifi.pl', 'setup_network_deprecated.pl'):
            text = (ROOT / 'hotspot/perl' / name).read_text()
            self.assertLess(text.index('apt-get install -y isc-dhcp-server'), text.index('service isc-dhcp-server restart'))


if __name__ == '__main__': unittest.main()
