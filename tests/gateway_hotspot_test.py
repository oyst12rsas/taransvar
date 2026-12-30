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

    def test_grant_survives_a_busy_portal(self):
        source = (ROOT / 'hotspot/opennds/tarasec-access-refresh').read_text()
        for refusals, granted in ((2, 1), (9, 0)):
            with self.subTest(refusals=refusals), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)
                script = source.replace('/etc/tarasec/gateway-hotspot.json', tmp + '/none')
                script = script.replace('/run/', tmp + '/').replace('/tmp/dhcp.leases', tmp + '/leases')
                script = script.replace('sleep 0.5', 'sleep 0')
                for name, body in (('mysql', 'cat >/dev/null; echo 1'), ('logger', ':'), ('checker', ':'), ('ndsctl', f'''
echo x >>{tmp}/$1
[ $(wc -l <{tmp}/$1) -gt {refusals if granted else '$([ $1 = auth ] && echo 9 || echo 0)'} ] || exit 4
[ $1 = auth ] || echo '{{"clients":{{"aa:bb:cc:dd:ee:ff":{{"ip":"192.168.50.9","state":"Preauthenticated"}}}}}}\'''')):
                    (path / name).write_text('#!/bin/bash\n' + body + '\n'); (path / name).chmod(0o755)
                subprocess.run(['bash', '-c', script], check=True, env=dict(
                    os.environ, PATH=tmp + ':' + os.environ['PATH'], TARASEC_ACCESS_CHECKER=tmp + '/checker',
                    TARASEC_SESSION_CONFIG='/nonexistent'))
                state = g.json.loads((path / 'tarasec-access-refresh.json').read_text())
                self.assertEqual((state['granted'], state['grant_errors']), (granted, 1 - granted))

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



class RebootTest(unittest.TestCase):
    """A hotspot in use comes back after a reboot; one that was rolled back stays off."""
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.conf, self.tool, self.ready, self.unit = (root / n for n in ('conf', 'tool', 'ready', 'unit'))
        self.conf.write_text(g.json.dumps(AUDI))
        os.utime(self.conf, (1000, 1000))
        self.tool.write_text('old tool')
        self.unit.write_text('old unit')
        self.enabled = self.active = self.trial_timer = False
        self.last_up, self.calls = '9000', []
        for name, value in dict(CONF=self.conf, TOOL=str(self.tool), READY=self.ready,
                                SERVICE_FILE=self.unit, run=self.run_command).items():
            p = patch.object(g, name, value)
            p.start()
            self.addCleanup(p.stop)

    def run_command(self, *args, check=True, **_):
        code, out = 0, ''
        if args[1:2] == ('is-enabled',):
            code = 0 if self.enabled else 1
        elif args[1:2] == ('is-active',):
            code = 0 if (self.trial_timer if args[-1].endswith('.timer') else self.active) else 3
        elif args[0] == 'nmcli':
            out = self.last_up + '\n'
        else:
            self.calls.append(args)
            if args[0] == 'install':
                self.tool.write_text(Path(args[-2]).read_text())
        return subprocess.CompletedProcess(args, code, out)

    def did(self, verb):
        return [c for c in self.calls if c[:2] == ('systemctl', verb)]

    def test_running_hotspot_enables_itself(self):
        g.survive_reboot()
        self.assertEqual(self.did('enable'), [('systemctl', 'enable', g.UNIT, g.DNS)])

    def test_unconfirmed_trial_does_not_enable_itself(self):
        self.ready.touch()
        g.survive_reboot()
        self.ready.unlink()
        self.trial_timer = True
        g.survive_reboot()
        self.assertEqual(self.calls, [])

    def test_upgrade_brings_back_a_hotspot_lost_in_a_reboot(self):
        g.refresh()
        self.assertTrue(self.did('enable'))
        self.assertEqual(self.did('start'), [('systemctl', 'start', '--no-block', g.UNIT)])
        self.assertIn('def survive_reboot', self.tool.read_text())
        self.assertEqual(self.unit.read_text(), g.SERVICE)

    def test_upgrade_does_so_only_once(self):
        g.refresh()
        self.calls.clear()
        g.refresh()  # The owner has rolled it back since: enabled is still False.
        self.assertFalse(self.did('enable') or self.did('start') or self.did('disable'))

    def test_running_hotspot_is_enabled_but_not_restarted(self):
        self.active = True
        g.refresh()
        self.assertTrue(self.did('enable'))
        self.assertFalse(self.did('start'))

    def test_hotspot_never_used_after_its_trial_stays_off_without_a_fault(self):
        for self.last_up in ('0', '1500', ''):
            self.tool.write_text('old tool')
            self.calls.clear()
            g.refresh()
            self.assertFalse(self.did('enable') or self.did('start'))
            self.assertTrue(self.did('disable') and self.did('reset-failed'))

    def test_enabled_hotspot_only_gets_the_new_tool(self):
        self.enabled = True
        g.refresh()
        self.assertFalse(self.did('enable') or self.did('start') or self.did('disable'))
        self.assertIn('def survive_reboot', self.tool.read_text())

    def test_nothing_happens_during_a_trial_or_without_a_hotspot(self):
        self.ready.touch()
        g.refresh()
        self.ready.unlink()
        self.conf.unlink()
        g.refresh()
        self.assertEqual(self.calls, [])



class OutageTest(unittest.TestCase):
    """A portal that is slow or restarting pauses guests; only a lasting fault ends the hotspot."""
    SLOW = subprocess.TimeoutExpired(('ndsctl', 'status'), 5)
    DOWN = subprocess.CalledProcessError(3, ('systemctl', 'is-active', '--quiet', 'apache2'))

    def monitor(self, *checks):
        """Returns (what ended the monitor, leases given, leases closed)."""
        class Done(Exception):
            pass
        clock = iter(range(0, 100000, 4))
        with patch.object(g, 'health', side_effect=[None, *checks, Done]), patch.object(g, 'survive_reboot'), \
                patch.object(g, 'READY'), patch.object(g, 'run') as run, patch.object(g.time, 'sleep'), \
                patch.object(g.time, 'monotonic', side_effect=lambda: next(clock)):
            try:
                g.monitor(dict(AUDI))
            except (Done, RuntimeError, subprocess.SubprocessError) as error:
                calls = [c.args[:2] for c in run.call_args_list]
                return type(error).__name__, calls.count(('nft', '-f')), calls.count(('nft', 'flush'))

    def test_one_slow_answer_does_not_end_the_hotspot(self):
        self.assertEqual(self.monitor(None, self.SLOW, None), ('Done', 2, 0))

    def test_restarting_service_closes_guest_access_until_it_is_back(self):
        self.assertEqual(self.monitor(None, self.DOWN, self.DOWN, None), ('Done', 2, 2))

    def test_wrong_uplink_closes_guest_access_at_once(self):
        self.assertEqual(self.monitor(RuntimeError('Unexpected Internet uplink'), None), ('Done', 1, 1))

    def test_lasting_fault_ends_the_hotspot(self):
        self.assertEqual(self.monitor(*[self.SLOW] * 40), ('TimeoutExpired', 0, 0))

    def test_separate_short_faults_do_not_add_up(self):
        self.assertEqual(self.monitor(*[self.SLOW, None] * 40)[:2], ('Done', 40))


if __name__ == '__main__':
    unittest.main()
