"""taralink writes hackReport, the web pages read it: both real, one real database.

Needs a disposable MariaDB with the taransvar schema and gcc; skipped otherwise.
Set HACKREPORT_TEST_DB=1 only where the local taransvar database may be emptied.
"""
import os
import re
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARTNER, STRANGER = '100.68.1.1', '100.68.9.9'


def hexip(ip):
    return ''.join('%02X' % int(part) for part in ip.split('.'))


@unittest.skipUnless(os.environ.get('HACKREPORT_TEST_DB') == '1', 'needs a disposable database')
class HackReportConnectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.harness = cls.dir.name + '/harness'
        flags = subprocess.check_output(['mariadb_config', '--cflags', '--libs'], text=True).split()
        subprocess.run(['gcc', '-w', '-g', '-fsanitize=address', str(ROOT / 'tests/hack_report_connection_harness.c'),
                        '-o', cls.harness, *flags, '-lcurl', '-lcjson'], check=True, cwd=ROOT / 'taralink')

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def sql(self, text):
        return subprocess.check_output(['mariadb', '-N', 'taransvar', '-e', text], text=True).strip()

    def setUp(self):
        self.sql("SET FOREIGN_KEY_CHECKS=0; DELETE FROM hackReportConnection; DELETE FROM hackReport; DELETE FROM partnerRouter;"
                 f"INSERT INTO partnerRouter(partnerId,ip,nettmask) VALUES (1,INET_ATON('{PARTNER}'),4294967295)")

    def run_harness(self, *args):
        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0')
        subprocess.run([self.harness, *args], check=True, stdout=subprocess.DEVNULL, env=env)

    def udp(self, port, severity, ip=PARTNER, sender=PARTNER, kind='ELABORATED_THREAT_INFO', info='Bot unit=5'):
        self.run_harness('udp', sender, f'{kind} {hexip(ip)}:{port}^1^{min(severity, 1)}^0^9^{severity}^0^{info}')

    def tag(self, port, severity, ip=PARTNER):
        self.run_harness('tag', hexip(ip), '%X' % port, '%X' % ((severity << 2 | 1) if severity else 0))

    def severity(self, port, ip=PARTNER):
        code = ("mysqli_report(MYSQLI_REPORT_ERROR|MYSQLI_REPORT_STRICT); chdir('html/script'); require '../dbfunc.php';"
                "require '../taraLib.php'; $d=getTagData(); fwrite(STDERR, $d['hackReportSeverity']);")
        code = f"$_SERVER['REMOTE_ADDR']='{ip}'; $_SERVER['REMOTE_PORT']={port};" + code
        run = subprocess.run(['php', '-r', code], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return int(run.stderr)

    def age(self, seconds):
        self.sql(f'UPDATE hackReportConnection SET lastSeen = lastSeen - INTERVAL {seconds} SECOND')

    def test_no_record_is_clean(self):
        self.assertEqual(self.severity(4000), 0)

    def test_every_connection_of_one_incident_is_tagged_and_only_those(self):
        self.udp(4000, 3)
        self.udp(4001, 3)
        self.assertEqual(self.sql('SELECT COUNT(*) FROM hackReport'), '1')
        self.assertEqual([self.severity(p) for p in (4000, 4001, 4002)], [3, 3, 0])

    def test_partner_change_goes_up_and_down(self):
        self.udp(4000, 3)
        self.udp(4000, 7, kind='INFECTION_CHANGED')
        self.assertEqual(self.severity(4000), 7)
        self.udp(4000, 0, kind='INFECTION_CHANGED')
        self.assertEqual(self.severity(4000), 0)
        self.assertEqual(self.sql('SELECT severity FROM hackReport'), '7')

    def test_stranger_cannot_clear_or_lower(self):
        self.udp(4000, 7)
        self.udp(4000, 0, sender=STRANGER)
        self.udp(4000, 1, sender=STRANGER)
        self.assertEqual(self.severity(4000), 7)

    def test_change_naming_a_private_address_is_ignored(self):
        self.udp(4000, 7, ip='192.168.50.104', kind='INFECTION_CHANGED')
        self.assertEqual(self.sql('SELECT COUNT(*) FROM hackReport'), '0')

    def test_change_for_a_whole_address(self):
        self.udp(4000, 3)
        self.udp(0, 0, kind='INFECTION_CHANGED')
        self.assertEqual(self.severity(4000), 0)

    def test_tag_without_message_is_reported(self):
        self.tag(4000, 4)
        self.assertEqual((self.severity(4000), self.severity(4001)), (4, 0))

    def test_untagged_traffic_writes_nothing(self):
        self.tag(4000, 0)
        self.assertEqual(self.sql('SELECT COUNT(*) FROM hackReport'), '0')
        self.assertEqual(self.sql('SELECT COUNT(*) FROM hackReportConnection'), '0')

    def test_cleared_tag_cleans_after_the_guard(self):
        self.udp(4000, 3)
        self.tag(4000, 0)
        self.assertEqual(self.severity(4000), 3)
        self.age(6)
        self.tag(4000, 0)
        self.assertEqual(self.severity(4000), 0)
        self.tag(4000, 3)
        self.assertEqual(self.severity(4000), 3)

    def test_repeated_tags_do_not_write_every_time(self):
        self.udp(4000, 3)
        self.tag(4000, 3)
        self.assertEqual(self.sql('SELECT count FROM hackReport'), '0')
        self.age(61)
        self.tag(4000, 3)
        self.assertEqual(self.sql('SELECT lastSeen > NOW() - INTERVAL 5 SECOND FROM hackReportConnection'), '1')

    def test_change_names_the_address_and_port_the_partner_sees(self):
        port = int(re.search(r'define TARALINK_LISTENING_TO_PORT\s+(\d+)', (ROOT / 'tarakernel/module_globals.h').read_text())[1])
        self.sql("SET FOREIGN_KEY_CHECKS=0; REPLACE INTO partner(partnerId,name) VALUES (1,'test');"
                 "INSERT INTO partnerRouter(partnerId,ip,nettmask) VALUES (1,INET_ATON('127.0.0.2'),4294967295)")
        fake = Path(self.dir.name) / 'conntrack'
        fake.write_text("#!/bin/sh\necho 'tcp 6 431999 ESTABLISHED src=192.168.50.104 dst=127.0.0.2 sport=5555 dport=80"
                        " src=127.0.0.2 dst=100.68.2.2 sport=80 dport=6666 [ASSURED] mark=0 use=1'\n")
        fake.chmod(0o755)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            listener.bind(('127.0.0.2', port))
            listener.settimeout(5)
            env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0', PATH=self.dir.name + ':' + os.environ['PATH'])
            subprocess.run([self.harness, 'change', '192.168.50.104', '3'], check=True, stdout=subprocess.DEVNULL, env=env)
            message = listener.recv(2048).decode()
        self.assertTrue(message.startswith(f"INFECTION_CHANGED {hexip('100.68.2.2')}:6666^"), message)

    def test_traffic_history_does_not_decide(self):
        self.sql(f"INSERT INTO traffic(ipFrom,portFrom,ipTo,portTo,count,tag,lastSeen) VALUES (INET_ATON('{PARTNER}'),4000,1,80,1,29,NOW())")
        self.assertEqual(self.severity(4000), 0)
        self.sql('DELETE FROM traffic')


if __name__ == '__main__':
    unittest.main()
