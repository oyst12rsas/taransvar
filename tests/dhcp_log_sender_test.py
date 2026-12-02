"""Real throwaway MariaDB plus a fake SFTP server folder. Skipped without mariadbd."""
import gzip, json, os, pathlib, shutil, subprocess, tempfile, time, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
MARIADBD = shutil.which('mariadbd') or ('/usr/sbin/mariadbd' if os.path.exists('/usr/sbin/mariadbd') else None)
SFTP = r'''#!/usr/bin/env python3
import os, shutil, sys
mode = open(os.environ['FAKE'] + '/mode').read().strip(); store = os.environ['FAKE'] + '/server'
if mode == 'down': sys.exit(255)
p = lambda n: store + '/' + os.path.basename(n)
for line in sys.stdin.read().split('\n'):
    w = line.split()
    if not w: continue
    if w[0] == 'put':
        shutil.copy(w[1], p(w[2]))
        if mode == 'halfway': sys.exit(255)
        if mode == 'corrupt': open(p(w[2]), 'ab').write(b'x')
    if w[0] == 'get': shutil.copy(p(w[1]), w[2])
    if w[0] == 'rename':
        if mode == 'rename': sys.exit(255)
        os.rename(p(w[1]), p(w[2]))
'''


@unittest.skipUnless(MARIADBD and shutil.which('mariadb-install-db'), 'needs MariaDB server')
class Sender(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = pathlib.Path(tempfile.mkdtemp()); cls.sock = cls.dir / 's'
        subprocess.run(['mariadb-install-db', '--no-defaults', f'--datadir={cls.dir}/d', '--auth-root-authentication-method=normal'], capture_output=True, check=True)
        cls.db = subprocess.Popen([MARIADBD, '--no-defaults', f'--datadir={cls.dir}/d', f'--socket={cls.sock}', '--skip-networking', f'--pid-file={cls.dir}/p'], stderr=subprocess.DEVNULL)
        (cls.dir / 'bin').mkdir()
        (cls.dir / 'bin/mariadb').write_text(f'#!/bin/sh\nexec {shutil.which("mariadb")} --no-defaults -uroot -S {cls.sock} "$@"\n')
        (cls.dir / 'bin/sftp').write_text(SFTP)
        for f in (cls.dir / 'bin').iterdir(): f.chmod(0o755)
        for _ in range(60):
            if subprocess.run([cls.dir / 'bin/mariadb', '-e', 'select 1'], capture_output=True).returncode == 0: break
            time.sleep(0.5)
        cls.q('create database taransvar', None)
        (cls.dir / 'key').write_text('x')

    @classmethod
    def tearDownClass(cls):
        cls.db.terminate(); cls.db.wait(); shutil.rmtree(cls.dir)

    @classmethod
    def q(cls, text, db='taransvar'):
        return subprocess.run([str(cls.dir / 'bin/mariadb'), '-N', '-B', *([db] if db else []), '-e', text], check=True, capture_output=True, text=True).stdout.split()

    def setUp(self):
        self.q('drop table if exists dhcpEvent, dhcpEventSent; create table dhcpEvent(dhcpEventId bigint unsigned auto_increment primary key, seenAt datetime(6), interfaceName varchar(64), srcIp int unsigned, dstIp int unsigned, clientMac varchar(17), yourIp int unsigned, hostname varchar(255), dhcpMessageType tinyint unsigned, handled bit default 0, unitId int)')
        shutil.rmtree(self.dir / 'server', ignore_errors=True); (self.dir / 'server').mkdir(); self.mode('ok')

    def mode(self, text): (self.dir / 'mode').write_text(text)

    def add(self, kind=5, days=0, handled=1):
        self.q(f"insert into dhcpEvent(seenAt,interfaceName,clientMac,yourIp,hostname,dhcpMessageType,handled) values(now()-interval {days} day,'wlan0','aa:bb:cc:dd:ee:ff',inet_aton('10.0.0.5'),'secret-name',{kind},{handled})")

    def run_sender(self, **settings):
        conf = dict(ENABLED=1, SERVER='log.example', KEY=self.dir / 'key'); conf.update(settings)
        (self.dir / 'conf').write_text(''.join(f'{k}={v}\n' for k, v in conf.items()))
        env = dict(os.environ, PATH=f"{self.dir / 'bin'}:{os.environ['PATH']}", FAKE=str(self.dir), TARASEC_DHCP_LOG_CONF=str(self.dir / 'conf'), TARASEC_DHCP_LOG_STATE=str(self.dir / 'state'))
        return subprocess.run(['python3', str(ROOT / 'misc/dhcp_log_sender.py')], env=env, capture_output=True, text=True)

    def files(self): return sorted(p for p in (self.dir / 'server').iterdir() if p.name.endswith('.jsonl.gz'))
    def count(self): return int(self.q('select count(*) from dhcpEvent')[0])

    def test_off_does_nothing(self):
        self.add(); r = self.run_sender(ENABLED=0)
        self.assertEqual((r.returncode, self.files()), (0, []))
        self.assertEqual(self.q("show tables like 'dhcpEventSent'"), [])

    def test_sends_once_without_device_name(self):
        self.add(); self.add(kind=1)
        self.assertEqual(self.run_sender().returncode, 0); self.run_sender()
        self.assertEqual(len(self.files()), 1)
        rows = [json.loads(x) for x in gzip.open(self.files()[0], 'rt')]
        self.assertEqual([r['assigned_ip'] for r in rows], ['10.0.0.5'])
        self.assertNotIn('secret-name', json.dumps(rows))

    def test_failures_keep_and_retry(self):
        for bad in ('down', 'halfway', 'corrupt', 'rename'):
            with self.subTest(bad):
                self.setUp(); self.add(days=90); self.mode(bad)
                r = self.run_sender(DELETE_LOCAL=1)
                self.assertEqual((r.returncode, self.count(), self.files()), (1, 1, []))
                self.assertIn('WARNING', r.stderr)
                self.mode('ok'); self.assertEqual(self.run_sender().returncode, 0)
                self.assertEqual(len(self.files()), 1)

    def test_local_records_kept_by_default(self):
        self.add(days=90); self.run_sender(); self.assertEqual(self.count(), 1)

    def test_delete_only_old_handled_and_sent(self):
        self.add(days=90); self.add(days=1); self.add(days=90, handled=0); self.add(kind=1, days=90); self.add(kind=1, days=1)
        self.assertEqual(self.run_sender(DELETE_LOCAL=1).returncode, 0)
        self.assertEqual(self.q('select dhcpEventId from dhcpEvent order by 1'), ['2', '3', '5'])

    def test_changed_record_is_resent_before_deletion(self):
        self.add(days=90); self.run_sender()
        self.q("update dhcpEvent set yourIp=inet_aton('10.0.0.9')"); self.mode('down')
        self.run_sender(DELETE_LOCAL=1); self.assertEqual(self.count(), 1)
        self.mode('ok'); self.run_sender(DELETE_LOCAL=1)
        self.assertEqual((self.count(), len(self.files())), (0, 2))

    def test_bad_settings_stop(self):
        for bad in ({'SERVER': 'a;b'}, {'REMOTE_DIR': '/a/../b'}, {'LOCAL_DAYS': '0'}, {'TYPO': '1'}, {'KEY': '/missing'}):
            with self.subTest(bad): self.assertEqual(self.run_sender(**bad).returncode, 1)


if __name__ == '__main__': unittest.main()
