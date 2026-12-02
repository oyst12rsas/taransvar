#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

MISC = Path(__file__).resolve().parents[1] / 'misc'
STUB = '''#!/bin/sh
n=$(basename "$0")
echo "$n $*" >> "$LOG"
case "$n" in
  ss) echo "LISTEN 0 1 0.0.0.0:$LISTEN 0.0.0.0:*";;
  iptables-save|ip6tables-save) echo "old-$n";;
  iptables-restore|ip6tables-restore) cat >> "$LOG";;
  netfilter-persistent) echo new > "$TARASEC_SAVED_RULES/rules.v4";;
  sshd) echo "port $LISTEN";;
  systemctl) [ "$*" = 'is-active --quiet opennds.service' ] && exit ${PORTAL_RC:-3}; exit 0;;
  systemd-run) exit ${ARM_RC:-0};;
esac
'''


@unittest.skipUnless(os.geteuid() == 0, 'requires root')
class GatewayFirewallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ('bin', 'runtime', 'saved', 'units', 'sbin'):
            (self.root / name).mkdir()
        for name in ('ss', 'iptables-save', 'ip6tables-save', 'iptables-restore', 'ip6tables-restore',
                     'netfilter-persistent', 'systemd-run', 'systemctl', 'sshd', 'ip'):
            path = self.root / 'bin' / name
            path.write_text(STUB)
            path.chmod(0o755)
        (self.root / 'runtime/firewall_ipv6.sh').write_text('')
        self.firewall('echo applied >> "$LOG"; netfilter-persistent save')
        (self.root / 'saved/rules.v4').write_text('previous')
        for name in ('tarasec-firewall.sh', 'tarasec-ssh-source-guard.sh'):
            (self.root / 'sbin' / name).write_text('local')
        self.conf('4563')
        self.log = self.root / 'log'
        self.log.write_text('')

    def firewall(self, body):
        (self.root / 'runtime/firewall.sh').write_text(body + '\n')

    def conf(self, port, role='1'):
        (self.root / 'conf').write_text(f'IS_GATEWAY={role}\nSSH_PORT="{port}"\n')

    def call(self, command, answers='', **extra):
        r = self.root
        env = dict(os.environ, PATH=f"{r}/bin:{os.environ['PATH']}", LOG=str(r / 'log'), LISTEN='4563',
                   TARASEC_FW_CONF=str(r / 'conf'), TARASEC_RUNTIME=str(r / 'runtime'), TARASEC_FW_STATE=str(r / 'state'),
                   TARASEC_SAVED_RULES=str(r / 'saved'), TARASEC_UNIT_DIR=str(r / 'units'), TARASEC_SBIN=str(r / 'sbin'))
        env.update(extra)
        return subprocess.run(['bash', str(MISC / 'install_gateway_firewall.sh'), command], env=env,
                              capture_output=True, text=True, input=answers)

    def install(self, answers='yes\n', **extra):
        return self.call('install', answers, TARASEC_TEST_TTY='1', **extra)

    def test_check_uses_conf_port_and_changes_no_rules(self):
        self.assertEqual(self.call('check').returncode, 0)
        self.assertNotIn('applied', self.log.read_text())
        self.conf('5822')
        self.assertNotEqual(self.call('check').returncode, 0)
        self.conf('4563', '0')
        self.assertNotEqual(self.call('check').returncode, 0)

    def test_try_arms_rollback_first_and_keeps_boot_rules(self):
        self.assertEqual(self.call('try').returncode, 0)
        log = self.log.read_text()
        self.assertLess(log.index('systemd-run'), log.index('applied'))
        self.assertEqual((self.root / 'saved/rules.v4').read_text(), 'previous')
        self.assertTrue((self.root / 'sbin/tarasec-firewall.sh').exists())

    def test_unarmed_rollback_changes_nothing(self):
        self.assertNotEqual(self.call('try', ARM_RC='1').returncode, 0)
        self.assertNotIn('applied', self.log.read_text())

    def test_failed_firewall_restores_previous_rules(self):
        self.firewall('exit 1')
        self.assertEqual(self.call('try').returncode, 1)
        self.assertIn('old-iptables-save', self.log.read_text())
        self.assertFalse((self.root / 'state/trial').exists())

    def test_rollback_from_snapshot_copy(self):
        self.call('try')
        copy = self.root / 'state/trial/rollback.sh'
        self.assertTrue(copy.is_file())
        self.assertEqual(self.call('rollback').returncode, 0)
        self.assertIn('old-ip6tables-save', self.log.read_text())

    def test_confirm_installs_shared_unit_and_removes_local_scripts(self):
        self.call('try')
        result = self.call('confirm')
        self.assertEqual(result.returncode, 0, result.stderr)
        unit = (self.root / 'units/tarasec-gateway.service').read_text()
        self.assertIn('/root/taransvar/perl/firewall.sh', unit)
        self.assertNotRegex(unit, r'4563|5822')
        self.assertEqual(list((self.root / 'sbin').iterdir()), [])
        self.assertEqual(len(list((self.root / 'state').glob('replaced-*/tarasec-*.sh'))), 2)
        self.assertEqual((self.root / 'saved/rules.v4').read_text(), 'new\n')

    def test_confirm_without_trial_fails(self):
        self.assertNotEqual(self.call('confirm').returncode, 0)

    def unit(self):
        return self.root / 'units/tarasec-gateway.service'

    def test_install_keeps_rules_only_after_confirmation(self):
        result = self.install('no\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('old-iptables-save', self.log.read_text())
        self.assertFalse(self.unit().exists())
        result = self.install('yes\n')
        self.assertTrue(self.unit().exists(), result.stderr)

    def test_install_without_answer_rolls_back(self):
        self.install('')
        self.assertIn('old-iptables-save', self.log.read_text())
        self.assertFalse((self.root / 'state/trial').exists())

    def test_install_leaves_unsuitable_machines_alone(self):
        self.call('install', 'yes\n')              # no terminal
        self.install(PORTAL_RC='0')                # hotspot portal running
        self.conf('4563', '0'); self.install()     # not a gateway
        self.conf('4563'); self.unit().write_text('owner'); self.install()
        self.assertEqual(self.unit().read_text(), 'owner')
        self.assertNotIn('applied', self.log.read_text())

    def test_install_writes_missing_conf_from_answers(self):
        (self.root / 'conf').unlink()
        self.install('n\n')
        self.assertFalse((self.root / 'conf').exists())
        result = self.install('y\nlan0\nwt0\nyes\n')
        self.assertTrue(self.unit().exists(), result.stderr)
        self.assertEqual((self.root / 'conf').read_text(),
                         '\nIS_GATEWAY=1\nSSH_PORT="4563"\nLAN_INTERFACE="lan0"\nWAN_INTERFACE="wt0"\n')

    def test_install_keeps_early_nickname(self):
        (self.root / 'conf').write_text('AGENT_PUBLIC_NICKNAME="Silver Meadow"')
        result = self.install('y\nlan0\nwt0\nyes\n')
        self.assertTrue(self.unit().exists(), result.stderr)
        text = (self.root / 'conf').read_text()
        self.assertIn('"Silver Meadow"\nIS_GATEWAY=1\n', text)

    def test_install_rejects_bad_interface_without_writing_conf(self):
        (self.root / 'conf').unlink()
        self.install('y\nbad;name\nwt0\nyes\n')
        self.assertFalse((self.root / 'conf').exists())


if __name__ == '__main__':
    unittest.main()
