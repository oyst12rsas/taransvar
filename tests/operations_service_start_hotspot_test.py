"""The hotspot DNS repair brings the hotspot up first, and names what stops it."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
from operations_service_start import hotspot_ready, start

UP = '3: wlan9: <UP>\n    inet 192.0.2.1/24 scope global wlan9\n'


class HotspotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.conf = Path(self.temp.name) / 'conf'
        self.conf.write_text('HOTSPOT_IF=wlan9\nHOTSPOT_IP=192.0.2.1\n')
        self.net = Path(self.temp.name) / 'net'
        self.net.mkdir()
        self.calls, self.address, self.profile, self.works = [], '', 'wlan9\nap\nyes\n', True

    def call(self, *argv):
        self.calls.append(argv)
        if argv[0].endswith('/ip'):
            return 0, self.address
        if 'up' in argv:
            self.address = UP if self.works else ''
            return 0, ''
        if argv[-1] == 'show':
            return 0, 'aaa:802-3-ethernet\nbbb:802-11-wireless\n'
        return 0, self.profile

    def ready(self):
        return hotspot_ready(self.call, lambda s: None, self.conf, self.net)

    def raised(self):
        return any('up' in argv for argv in self.calls)

    def test_missing_adapter_is_named_and_nothing_is_started(self):
        self.assertIn('wlan9 is not connected', self.ready())
        self.assertEqual(self.calls, [])

    def test_hotspot_that_is_down_is_started(self):
        (self.net / 'wlan9').mkdir()
        self.assertIsNone(self.ready())
        self.assertTrue(self.raised())

    def test_running_hotspot_is_left_alone(self):
        (self.net / 'wlan9').mkdir()
        self.address = UP
        self.assertIsNone(self.ready())
        self.assertFalse(self.raised())

    def test_hotspot_kept_down_on_purpose_is_not_started(self):
        (self.net / 'wlan9').mkdir()
        self.profile = 'wlan9\nap\nno\n'
        self.assertIn('starts by itself', self.ready())
        self.assertFalse(self.raised())

    def test_hotspot_that_does_not_come_up_is_reported(self):
        (self.net / 'wlan9').mkdir()
        self.works = False
        self.assertIn('did not come up', self.ready())

    def test_service_is_not_started_without_its_hotspot(self):
        calls = []

        def call(*argv, **_):
            calls.append(argv[0])
            return 0, 'LoadState=loaded\nType=oneshot\nResult=success\nUnitFileState=enabled\n'
        key = 'service:tarasec-hotspot-dns.service'
        self.assertEqual(start(key, call, hotspot=lambda sleep: 'no adapter'), (4, 'no adapter'))
        self.assertEqual(start(key, call, hotspot=lambda sleep: 'It did not come up')[0], 1)  # may work next time
        self.assertNotIn('start', calls)
        self.assertEqual(start(key, call, hotspot=lambda sleep: None)[0], 0)
        self.assertIn('start', calls)


if __name__ == '__main__':
    unittest.main()
