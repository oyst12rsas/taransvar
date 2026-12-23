import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import operations_gateway_wifi as wifi  # noqa: E402

STATUS = 'Managed interface: wlan0\n'
CLIENTS = '{"clients": {"aa:bb:cc:dd:ee:01": {"mac": "aa:bb:cc:dd:ee:01", "state": "Authenticated"}}}'


def station_dump(inactive_ms):
    return 'Station aa:bb:cc:dd:ee:01 (on wlan0)\n\tinactive time:\t%d ms\n' % inactive_ms


class GatewayActivityTest(unittest.TestCase):
    """Only logged-in users count; missing or unreadable sources never mean busy."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.saved = (wifi.NDSCTL_CANDIDATES, wifi._tool)
        self.installed = {}

    def tearDown(self):
        wifi.NDSCTL_CANDIDATES, wifi._tool = self.saved
        self.tmp.cleanup()

    def install(self, *names):
        for name in names:
            path = self.dir / name
            path.write_text('#!/bin/sh\n')
            path.chmod(0o755)
            self.installed[name] = str(path)
        wifi.NDSCTL_CANDIDATES = (str(self.dir / 'ndsctl'),)

        def tool(name, trusted, candidates):
            if name not in self.installed:
                raise ValueError(name + ' is unavailable')
            return self.installed[name]
        wifi._tool = tool

    def runner(self, inactive_ms=300000, nds_exit=0, accounting='0\t-1\n', db_exit=0):
        def run(cmd, timeout):
            if cmd[0].endswith('mariadb'):
                return {'exit_code': db_exit, 'output': accounting}
            if cmd[1:] == ['status']:
                return {'exit_code': nds_exit, 'output': STATUS}
            if cmd[1:] == ['json']:
                return {'exit_code': nds_exit, 'output': CLIENTS}
            return {'exit_code': 0, 'output': station_dump(inactive_ms)}
        return run

    def sample(self, **kwargs):
        return wifi.sample(self.runner(**kwargs), lambda path: path, now=1000)

    def assertQuiet(self, sample):
        self.assertTrue(sample['complete'])
        self.assertFalse(sample['meaningful_traffic'])
        self.assertGreaterEqual(sample['quiet_for_seconds'], wifi.IDLE_SECONDS)
        self.assertEqual(sample['activity_policy'], 'gateway_authenticated_wifi_meaningful_usage')

    def test_nothing_readable_is_quiet(self):
        self.install()
        sample = self.sample()
        self.assertQuiet(sample)
        self.assertEqual(sample['evidence'], [])
        self.assertFalse(sample['hotspot_installed'])

    def test_vpn_gateway_with_active_logged_in_user_is_busy(self):
        self.install('mariadb')
        sample = self.sample(accounting='1\t70\n')
        self.assertTrue(sample['meaningful_traffic'])
        self.assertEqual(sample['accounting_active_users'], 1)
        self.assertEqual(sample['quiet_for_seconds'], 10)
        self.assertEqual(sample['evidence'], ['accounting'])

    def test_vpn_gateway_without_active_logged_in_user_is_quiet(self):
        self.install('mariadb')
        sample = self.sample(accounting='0\t-1\n')
        self.assertQuiet(sample)
        self.assertEqual(sample['evidence'], ['accounting'])

    def test_unreadable_accounting_is_quiet(self):
        self.install('mariadb')
        self.assertQuiet(self.sample(db_exit=1))
        self.assertQuiet(self.sample(accounting='garbage'))

    def test_recent_authenticated_wifi_frames_without_meaningful_usage_are_quiet(self):
        self.install('ndsctl', 'iw', 'mariadb')
        sample = self.sample(inactive_ms=5000)
        self.assertQuiet(sample)
        self.assertEqual(sample['recent_wifi_clients'], 1)
        self.assertEqual(sample['evidence'], ['wifi', 'accounting'])

    def test_idle_wifi_client_and_no_accounting_use_is_quiet(self):
        self.install('ndsctl', 'iw', 'mariadb')
        self.assertQuiet(self.sample(inactive_ms=300000))

    def test_accounting_use_counts_even_when_wifi_is_idle(self):
        self.install('ndsctl', 'iw', 'mariadb')
        self.assertTrue(self.sample(inactive_ms=300000, accounting='2\t30\n')['meaningful_traffic'])

    def test_failing_opennds_is_quiet_without_accounting_use(self):
        self.install('ndsctl', 'iw', 'mariadb')
        sample = self.sample(nds_exit=1)
        self.assertQuiet(sample)
        self.assertIn('wifi_diagnostic', sample)


if __name__ == '__main__':
    unittest.main()
