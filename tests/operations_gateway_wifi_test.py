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


class GatewayWifiSampleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.saved = (wifi.NDSCTL_CANDIDATES, wifi.TRAFFIC_EVIDENCE, wifi.UNIT_ACTIVITY)
        wifi.TRAFFIC_EVIDENCE = self.dir / 'activity.json'
        wifi.UNIT_ACTIVITY = self.dir / 'unit-activity.json'
        self.boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()

    def tearDown(self):
        wifi.NDSCTL_CANDIDATES, wifi.TRAFFIC_EVIDENCE, wifi.UNIT_ACTIVITY = self.saved
        self.tmp.cleanup()

    def routed(self, at, active, boot=None):
        import json
        wifi.UNIT_ACTIVITY.write_text(json.dumps(
            {'boot': boot or self.boot, 'at': at, 'flows': {}, 'active': active}))

    def no_hotspot(self):
        wifi.NDSCTL_CANDIDATES = (str(self.dir / 'missing-ndsctl'),)

    def traffic(self, checked_at, meaningful):
        import json
        wifi.TRAFFIC_EVIDENCE.write_text(json.dumps(
            {'checked_at': checked_at, 'meaningful_traffic': meaningful, 'quiet_for_seconds': 0}))

    def tool(self, name, mode=0o755):
        path = self.dir / name
        path.write_text('#!/bin/sh\n')
        path.chmod(mode)
        return str(path)

    def runner(self, inactive_ms, nds_exit=0):
        def run(cmd, timeout):
            if cmd[1:] == ['status']:
                return {'exit_code': nds_exit, 'output': STATUS}
            if cmd[1:] == ['json']:
                return {'exit_code': nds_exit, 'output': CLIENTS}
            return {'exit_code': 0, 'output': station_dump(inactive_ms)}
        return run

    def with_tools(self):
        ndsctl = self.tool('ndsctl')
        iw = self.tool('iw')
        wifi.NDSCTL_CANDIDATES = (ndsctl,)
        original = wifi._tool
        wifi._tool = lambda name, trusted, candidates: ndsctl if name == 'ndsctl' else iw
        self.addCleanup(setattr, wifi, '_tool', original)

    def test_gateway_without_opennds_is_quiet(self):
        wifi.NDSCTL_CANDIDATES = (str(self.dir / 'missing-ndsctl'),)
        sample = wifi.sample(self.runner(0), lambda path: path, now=1000)
        self.assertTrue(sample['complete'])
        self.assertFalse(sample['meaningful_traffic'])
        self.assertFalse(sample['hotspot_installed'])
        self.assertEqual(sample['evidence'], 'none')
        self.assertGreaterEqual(sample['quiet_for_seconds'], wifi.IDLE_SECONDS)
        self.assertEqual(sample['activity_policy'], 'gateway_authenticated_wifi_only')

    def test_installed_but_untrusted_ndsctl_is_quiet_without_evidence(self):
        ndsctl = self.tool('ndsctl')
        wifi.NDSCTL_CANDIDATES = (ndsctl,)

        def untrusted(path):
            if path == wifi.TRAFFIC_EVIDENCE:
                return path
            raise ValueError('not root-owned')
        sample = wifi.sample(self.runner(0), untrusted, now=1000)
        self.assertTrue(sample['complete'])
        self.assertFalse(sample['meaningful_traffic'])
        self.assertEqual(sample['hotspot_activity'], 'unavailable')
        self.assertEqual(sample['evidence'], 'none')

    def test_failing_ndsctl_is_quiet_without_evidence(self):
        self.with_tools()
        sample = wifi.sample(self.runner(0, nds_exit=1), lambda path: path, now=1000)
        self.assertTrue(sample['complete'])
        self.assertFalse(sample['meaningful_traffic'])

    def test_unreadable_hotspot_with_fresh_traffic_is_busy(self):
        wifi.NDSCTL_CANDIDATES = (str(self.dir / 'missing-ndsctl'),)
        self.traffic(990, True)
        sample = wifi.sample(self.runner(0), lambda path: path, now=1000)
        self.assertTrue(sample['meaningful_traffic'])
        self.assertEqual(sample['evidence'], 'traffic')

    def test_unreadable_hotspot_with_quiet_traffic_is_quiet(self):
        wifi.NDSCTL_CANDIDATES = (str(self.dir / 'missing-ndsctl'),)
        self.traffic(990, False)
        sample = wifi.sample(self.runner(0), lambda path: path, now=1000)
        self.assertFalse(sample['meaningful_traffic'])
        self.assertEqual(sample['evidence'], 'traffic')

    def test_stale_or_broken_traffic_evidence_is_ignored(self):
        wifi.NDSCTL_CANDIDATES = (str(self.dir / 'missing-ndsctl'),)
        self.traffic(1000 - wifi.TRAFFIC_EVIDENCE_MAX_AGE - 1, True)
        self.assertFalse(wifi.sample(self.runner(0), lambda path: path, now=1000)['meaningful_traffic'])
        wifi.TRAFFIC_EVIDENCE.write_text('not json')
        self.assertFalse(wifi.sample(self.runner(0), lambda path: path, now=1000)['meaningful_traffic'])

    def test_routed_client_in_last_five_minutes_is_busy(self):
        self.no_hotspot()
        self.routed(990, {'10.8.0.2': 1000 - 200})
        sample = wifi.sample(self.runner(0), lambda path: path, now=1000)
        self.assertTrue(sample['meaningful_traffic'])
        self.assertEqual(sample['evidence'], 'routed_clients')
        self.assertEqual(sample['quiet_for_seconds'], 200)

    def test_no_recent_routed_client_is_quiet(self):
        self.no_hotspot()
        self.routed(990, {'10.8.0.2': 1000 - 400})
        sample = wifi.sample(self.runner(0), lambda path: path, now=1000)
        self.assertFalse(sample['meaningful_traffic'])
        self.assertEqual(sample['evidence'], 'routed_clients')

    def test_stale_or_other_boot_routed_state_is_ignored(self):
        self.no_hotspot()
        self.routed(1000 - wifi.UNIT_ACTIVITY_MAX_AGE - 1, {'10.8.0.2': 999})
        sample = wifi.sample(self.runner(0), lambda path: path, now=1000)
        self.assertFalse(sample['meaningful_traffic'])
        self.assertEqual(sample['evidence'], 'none')
        self.routed(990, {'10.8.0.2': 999}, boot='another-boot')
        self.assertFalse(wifi.sample(self.runner(0), lambda path: path, now=1000)['meaningful_traffic'])

    def test_either_source_showing_activity_is_busy(self):
        self.no_hotspot()
        self.routed(990, {})
        self.traffic(990, True)
        sample = wifi.sample(self.runner(0), lambda path: path, now=1000)
        self.assertTrue(sample['meaningful_traffic'])
        self.assertEqual(sample['evidence'], 'routed_clients+traffic')

    def test_live_hotspot_takes_precedence_over_traffic(self):
        self.with_tools()
        self.traffic(990, True)
        sample = wifi.sample(self.runner(300000), lambda path: path, now=1000)
        self.assertFalse(sample['meaningful_traffic'])
        self.assertTrue(sample['hotspot_installed'])

    def test_recent_hotspot_client_is_active(self):
        self.with_tools()
        sample = wifi.sample(self.runner(5000), lambda path: path, now=1000)
        self.assertTrue(sample['complete'])
        self.assertTrue(sample['meaningful_traffic'])
        self.assertTrue(sample['hotspot_installed'])

    def test_idle_hotspot_client_is_quiet(self):
        self.with_tools()
        sample = wifi.sample(self.runner(300000), lambda path: path, now=1000)
        self.assertTrue(sample['complete'])
        self.assertFalse(sample['meaningful_traffic'])


if __name__ == '__main__':
    unittest.main()
