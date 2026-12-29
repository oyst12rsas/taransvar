import importlib.util, pathlib, re, unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('install_hotspot_listener', ROOT / 'misc/install_hotspot_listener.py')
hl = importlib.util.module_from_spec(spec); spec.loader.exec_module(hl)

OLD = 'Listen 100.68.126.0:8091\n<VirtualHost 100.68.126.0:8091>\n</VirtualHost>\n'


class Template(unittest.TestCase):
    def test_binds_every_interface_not_netbird_ip(self):
        text = hl.TEMPLATE.read_text()
        self.assertEqual(hl.listens(text), ['8091'])
        self.assertNotRegex(text, r'(?m)^\s*(Listen|<VirtualHost)\s+\d+\.\d+\.')

    def test_restricted_to_netbird_and_two_scripts(self):
        text = hl.TEMPLATE.read_text()
        self.assertIn('<RequireAll>', text)
        self.assertIn('Require ip 100.68.0.0/16', text)
        self.assertIn('hotspotGatewayRegister|statusReport', text)


class Plan(unittest.TestCase):
    def test_old_address_bind_needs_restart(self):
        # A graceful reload cannot replace 100.68.x.y:8091 with *:8091.
        self.assertEqual(hl.plan(OLD, hl.TEMPLATE.read_text()), 'restart')

    def test_missing_needs_restart(self): self.assertEqual(hl.plan(None, 'Listen 8091\n'), 'restart')
    def test_same_listen_reloads(self): self.assertEqual(hl.plan('Listen 8091\n#a\n', 'Listen 8091\n#b\n'), 'reload')
    def test_current_does_nothing(self): self.assertEqual(hl.plan('Listen 8091\n', 'Listen 8091\n'), 'none')


class Identity(unittest.TestCase):
    IP = ('1: lo    inet 127.0.0.1/8 scope host lo\n'
          '2: eth0    inet 192.168.1.5/24 brd 192.168.1.255 scope global eth0\n'
          '3: wt0    inet 100.68.4.7/16 brd 100.68.255.255 scope global wt0\n')

    def test_netbird_address_found(self): self.assertEqual(hl.netbird_address(self.IP), '100.68.4.7')
    def test_no_netbird(self): self.assertIsNone(hl.netbird_address(self.IP.splitlines()[1]))

    def test_existing_identity_is_kept(self):
        with mock.patch.object(pathlib.Path, 'exists', return_value=True):
            self.assertEqual(hl.ensure_identity(pathlib.Path('/nonexistent')), 'kept')

    def test_identity_config_parses(self):
        self.assertRegex(hl.identity_config('100.68.4.7'), r"return \['server_ip' => '100\.68\.4\.7'\];")


class Upgrade(unittest.TestCase):
    def test_gatekeeper_upgrade_installs_listener_on_central_only(self):
        source = (ROOT / 'misc/standard_upgrade.py').read_text()
        block = source[source.index("elif name == 'gatekeeper':"):source.index("elif name == 'operations':")]
        self.assertRegex(block, r"operations_central_database\(\) is True:\s*\n\s*run\(\['python3', REPO / 'misc/install_hotspot_listener.py'\]\)")


if __name__ == '__main__':
    unittest.main()
