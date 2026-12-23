"""Run with python3 tests/gateway_hotspot_test.py. No live firewall or database."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "misc"))
import gateway_hotspot as g

AUDI = dict(wifi="wlx088af12de289", wan="enp1s0", control="wt0", address="192.168.50.1/24",
            demo="100.68.187.10", peer="100.68.67.5", peer_if="wt0", ssid="audi")


class Gateway(unittest.TestCase):
    def test_guest_policy(self):
        data = g.rules(AUDI)
        self.assertEqual(data.count('iifname != "wlx088af12de289" return'), 2)
        self.assertIn('oifname "wt0" ip daddr 100.68.187.10 tcp dport { 80, 443 } return', data)
        self.assertIn('oifname != "enp1s0" drop', data)
        for net in ('10.0.0.0/8', '100.64.0.0/10', '192.168.0.0/16'):
            self.assertIn(net, data)
        self.assertNotIn('wt0', g.rules(dict(AUDI, demo=None)))
        self.assertNotIn('flush ruleset', data)
        self.assertIn('iifname @ready goto outgoing', data)
        self.assertIn('timeout 15s', data)

    def test_bad_settings(self):
        for key, value in [('wan', 'wt0'), ('wifi', 'evil";'), ('demo', '1.2.3.4/8'),
                           ('address', '192.168.50.1/16'), ('address', '1.1.1.1/24')]:
            with self.assertRaises(ValueError):
                g.rules(dict(AUDI, **{key: value}))

    @patch.object(g, 'run')
    def test_paths(self, run):
        run.return_value.stdout = '1.1.1.1 dev wg0 src 10.100.1.4 '
        with self.assertRaises(RuntimeError):
            g.check_path(AUDI)
        run.return_value.stdout = '1.1.1.1 dev enp1s0 src 192.168.122.10 '
        with self.assertRaisesRegex(RuntimeError, 'SSH'):
            g.check_path(AUDI)

    @patch.object(g, 'run')
    def test_overlap(self, run):
        run.side_effect = [subprocess.CompletedProcess([], 0, 'default dev enp1s0 src 1'),
                           subprocess.CompletedProcess([], 0, '[{"dst":"192.168.50.0/24"}]')]
        with self.assertRaisesRegex(RuntimeError, 'Conflicting'):
            g.preflight(dict(AUDI, peer=None))

    @patch.object(g, 'run')
    def test_rollback_scoped(self, run):
        run.return_value.returncode = 0
        with patch.object(g, 'READY'):
            g.stop(AUDI)
        calls = [x.args for x in run.call_args_list]
        self.assertEqual(calls[0], ('nft', 'flush', 'set', 'inet', 'tarasec_guest', 'ready'))
        self.assertEqual(calls[1][-1], 'tarasec-hotspot-wlx088af12de289')
        for call in calls[2:]:
            self.assertIn(AUDI['wifi'], call)
            self.assertNotIn('-F', call)

    def test_reconciler_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            source = (ROOT / 'hotspot/opennds/tarasec-access-refresh').read_text()
            source = source.replace('/etc/tarasec/gateway-hotspot.json', str(path / 'config'))
            source = source.replace('/run/', tmp + '/').replace('/tmp/dhcp.leases', tmp + '/leases')
            (path / 'mysql').write_text('#!/bin/sh\ncat > "$SQL_FILE"\necho 0\n')
            (path / 'mysql').chmod(0o755)
            env = dict(os.environ, PATH=tmp + ':' + os.environ['PATH'], SQL_FILE=tmp + '/sql',
                       TARASEC_ACCESS_CHECKER='/nonexistent', TARASEC_SESSION_CONFIG='/nonexistent')
            subprocess.run(['bash', '-c', source], env=env, check=True)
            self.assertIn('DELETE FROM access;', (path / 'sql').read_text())
            (path / 'config').write_text(g.json.dumps(AUDI))
            subprocess.run(['bash', '-c', source], env=env, check=True)
            sql = (path / 'sql').read_text()
            self.assertIn("DELETE FROM access WHERE ip LIKE '192.168.50.%';", sql)
            self.assertIn("AND s.ip LIKE '192.168.50.%'", sql)
            self.assertNotIn('DELETE FROM access;', sql)

    def test_logout(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            source = (ROOT / 'hotspot/opennds/tarasec-subscriber-logout').read_text()
            script = source.replace('/etc/tarasec/hotspot-dns.conf', str(path / 'config'))
            script = script[:script.index('run_mysql "DELETE')] + 'exit 0\n'
            for name in ['logger', 'mysql']:
                (path / name).write_text('#!/bin/sh\nexit 0\n')
                (path / name).chmod(0o755)
            (path / 'config').write_text('HOTSPOT_IP=192.168.50.1\n')
            for ip, code in [('192.168.50.130', 0), ('10.100.1.5', 2), ('192.168.50.1', 2)]:
                r = subprocess.run(['bash', '-c', script, 'logout', ip],
                                   env=dict(os.environ, PATH=tmp+':'+os.environ['PATH']))
                self.assertEqual(r.returncode, code)


class PortalStatusTest(unittest.TestCase):
    def status(self, *codes):
        results = [subprocess.CompletedProcess(['ndsctl'], c, stdout='wlan-test') for c in codes]
        with patch.object(g, 'run', side_effect=results) as run, patch.object(g.time, 'sleep'), \
                patch.object(g.time, 'monotonic', side_effect=range(10)):
            try:
                return g.portal_status(wait=3), run.call_count
            except subprocess.CalledProcessError as error:
                return error.returncode, run.call_count

    def test_busy_is_retried_but_failures_are_not(self):
        self.assertEqual(self.status(4, 4, 0), ('wlan-test', 3))
        self.assertEqual(self.status(4, 4, 4), (4, 3))
        self.assertEqual(self.status(1), (1, 1))


if __name__ == '__main__':
    unittest.main()
