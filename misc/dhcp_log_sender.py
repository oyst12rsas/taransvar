#!/usr/bin/env python3
"""Copy DHCP assignments to a log server over SFTP and check each copy.

Nothing is deleted locally unless DELETE_LOCAL=1, the copy was verified, and the
record is older than LOCAL_DAYS. See docs/DHCP_LOG_SERVER.md.
"""
import fcntl, gzip, hashlib, json, os, re, shutil, socket, subprocess, sys, tempfile, uuid
from datetime import datetime, timezone
from pathlib import Path

CONF = Path(os.environ.get('TARASEC_DHCP_LOG_CONF', '/etc/tarasec-dhcp-log.conf'))
STATE = Path(os.environ.get('TARASEC_DHCP_LOG_STATE', '/var/lib/tarasec-dhcp-log'))
DEFAULTS = {'ENABLED': '0', 'SERVER': '', 'PORT': '22', 'USER': 'tarasec-dhcp', 'KEY': '/root/.ssh/tarasec_dhcp_ed25519',
            'REMOTE_DIR': '/uploads', 'DELETE_LOCAL': '0', 'LOCAL_DAYS': '30', 'BATCH_ROWS': '5000', 'MAX_BATCHES': '20',
            'WARN_HOURS': '24'}
RULES = {'ENABLED': r'[01]', 'DELETE_LOCAL': r'[01]', 'SERVER': r'([A-Za-z0-9][A-Za-z0-9.-]*)?', 'USER': r'[A-Za-z_][A-Za-z0-9_-]*',
         'KEY': r'/[A-Za-z0-9_./-]+', 'REMOTE_DIR': r'/[A-Za-z0-9_./-]*', 'PORT': r'[1-9]\d{0,4}', 'LOCAL_DAYS': r'[1-9]\d{0,3}',
         'BATCH_ROWS': r'[1-9]\d{0,3}', 'MAX_BATCHES': r'[1-9]\d{0,2}', 'WARN_HOURS': r'[1-9]\d{0,3}'}
# 4 decline, 5 acknowledged assignment, 7 release; unknown types are kept to be safe.
SENT = '(e.dhcpMessageType IS NULL OR e.dhcpMessageType IN (4,5,7))'
# Only fields that are sent are compared, so a later unit match does not resend the row.
HASH = "MD5(CONCAT_WS('|',UNIX_TIMESTAMP(e.seenAt),HEX(e.interfaceName),HEX(e.clientMac),IFNULL(e.yourIp,''),IFNULL(e.srcIp,''),IFNULL(e.dhcpMessageType,'')))"


class Stop(Exception): pass


def read_conf(path=CONF):
    conf = dict(DEFAULTS)
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.split('#', 1)[0].strip()
            if not line: continue
            key, sep, value = line.partition('=')
            key, value = key.strip(), value.strip()
            if not sep or key not in conf: raise Stop('Unknown setting in ' + str(path) + ': ' + key)
            conf[key] = value
    for key, rule in RULES.items():
        if not re.fullmatch(rule, conf[key]): raise Stop('Invalid value for ' + key)
    if '..' in conf['REMOTE_DIR'] or int(conf['PORT']) > 65535: raise Stop('Invalid server settings')
    return conf


def sql(query):
    return subprocess.run(['mariadb', '--database=taransvar', '--batch', '--raw', '--skip-column-names'], input=query,
                          text=True, capture_output=True, check=True).stdout


def unsent(limit):
    # Text is fetched as hex, so table and connection text settings cannot conflict.
    rows = sql(f"""SELECT e.dhcpEventId,UNIX_TIMESTAMP(e.seenAt),HEX(e.interfaceName),HEX(e.clientMac),
        INET_NTOA(e.yourIp),INET_NTOA(e.srcIp),e.dhcpMessageType,{HASH}
        FROM dhcpEvent e LEFT JOIN dhcpEventSent s ON s.dhcpEventId=e.dhcpEventId AND BINARY s.hash=BINARY {HASH}
        WHERE s.dhcpEventId IS NULL AND {SENT} ORDER BY e.dhcpEventId LIMIT {limit}""")
    result = []
    for line in rows.splitlines():
        f = [None if x == 'NULL' else x for x in line.split('\t')]
        result.append({'id': int(f[0]), 'epoch': f[1], 'iface': bytes.fromhex(f[2]).decode('utf-8', 'replace'),
                       'mac': bytes.fromhex(f[3]).decode('utf-8', 'replace'), 'your': f[4], 'src': f[5],
                       'type': None if f[6] is None else int(f[6]), 'hash': f[7]})
    return result


def sftp(conf, commands):
    result = subprocess.run(['sftp', '-b', '-', '-P', conf['PORT'], '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3',
        '-i', conf['KEY'], conf['USER'] + '@' + conf['SERVER']], input='\n'.join(commands) + '\n', text=True,
        capture_output=True, timeout=300)
    if result.returncode: raise Stop('Upload to the log server failed. Records are kept and will be tried again.')


def send(conf, rows):
    if shutil.disk_usage(STATE).free < 100 * 1024 * 1024: raise Stop('Less than 100 MB free; not sending.')
    node = re.sub(r'[^A-Za-z0-9_-]', '_', socket.gethostname())
    with tempfile.TemporaryDirectory(dir=STATE) as folder:
        local, back = Path(folder) / 'out.gz', Path(folder) / 'back.gz'
        lines = [json.dumps({'node': node, 'id': r['id'], 'time_utc': datetime.fromtimestamp(float(r['epoch']), timezone.utc).isoformat(),
                             'interface': r['iface'], 'mac': r['mac'], 'assigned_ip': r['your'], 'source_ip': r['src'],
                             'dhcp_type': r['type']}) for r in rows]
        with gzip.open(local, 'wt') as out: out.write('\n'.join(lines) + '\n')
        name = f"{conf['REMOTE_DIR'].rstrip('/')}/dhcp_{node}_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}_{uuid.uuid4().hex}.jsonl.gz"
        # The final name appears only after the uploaded bytes were read back and compared.
        sftp(conf, [f'put {local} {name}.part', f'get {name}.part {back}'])
        if hashlib.sha256(local.read_bytes()).digest() != hashlib.sha256(back.read_bytes()).digest():
            raise Stop('The copy on the log server does not match. Nothing was marked as sent.')
        sftp(conf, [f'rename {name}.part {name}'])
    values = ','.join(f"({int(r['id'])},'{r['hash']}',NOW())" for r in rows)
    sql(f'INSERT INTO dhcpEventSent (dhcpEventId,hash,sentAt) VALUES {values} ON DUPLICATE KEY UPDATE hash=VALUES(hash),sentAt=VALUES(sentAt)')


def delete_local(conf):
    """Delete old verified records, and old packets that assign nothing."""
    old = f"e.seenAt < NOW() - INTERVAL {int(conf['LOCAL_DAYS'])} DAY AND e.handled=b'1'"
    total = 0
    for which in (f'JOIN dhcpEventSent s ON s.dhcpEventId=e.dhcpEventId AND BINARY s.hash=BINARY {HASH} WHERE {old} AND {SENT}',
                  f'WHERE {old} AND e.dhcpMessageType IN (1,2,3,6,8)'):
        for _ in range(int(conf['MAX_BATCHES'])):
            ids = sql(f'SELECT e.dhcpEventId FROM dhcpEvent e {which} ORDER BY e.dhcpEventId LIMIT 5000').split()
            if not ids: break
            joined = ','.join(str(int(i)) for i in ids)
            sql(f'DELETE e FROM dhcpEvent e {which} AND e.dhcpEventId IN ({joined})')
            total += len(ids)
    sql('DELETE s FROM dhcpEventSent s LEFT JOIN dhcpEvent e ON e.dhcpEventId=s.dhcpEventId WHERE e.dhcpEventId IS NULL')
    return total


def main():
    os.umask(0o077)
    try:
        conf = read_conf()
        if conf['ENABLED'] == '0': print('DHCP log sending is off.'); return 0
        if not conf['SERVER']: raise Stop('Set SERVER in ' + str(CONF))
        if not os.access(conf['KEY'], os.R_OK): raise Stop('The SSH key cannot be read: ' + conf['KEY'])
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (STATE / 'lock').open('w') as lock:
            try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError: print('Already running.'); return 0
            sql('CREATE TABLE IF NOT EXISTS dhcpEventSent (dhcpEventId BIGINT UNSIGNED PRIMARY KEY, hash CHAR(32) NOT NULL, sentAt DATETIME NOT NULL) ENGINE=InnoDB')
            sent, problem = 0, None
            try:
                for _ in range(int(conf['MAX_BATCHES'])):
                    rows = unsent(int(conf['BATCH_ROWS']))
                    if not rows: break
                    send(conf, rows); sent += len(rows)
            except (Stop, subprocess.TimeoutExpired) as error:
                problem = str(error) if isinstance(error, Stop) else 'The log server did not answer in time. Records are kept.'
            if problem is None and conf['DELETE_LOCAL'] == '1':
                print('Deleted locally: ' + str(delete_local(conf)))
            age = sql(f"""SELECT IFNULL(TIMESTAMPDIFF(HOUR,MIN(e.seenAt),NOW()),0) FROM dhcpEvent e LEFT JOIN dhcpEventSent s
                ON s.dhcpEventId=e.dhcpEventId AND BINARY s.hash=BINARY {HASH} WHERE s.dhcpEventId IS NULL AND {SENT}""").strip()
            print('Sent and checked: ' + str(sent))
            if int(age) >= int(conf['WARN_HOURS']): print('WARNING: the oldest unsent record is ' + age + ' hours old.', file=sys.stderr)
            if problem: raise Stop(problem)
    except Stop as error:
        print('FAILED: ' + str(error), file=sys.stderr); return 1
    except subprocess.CalledProcessError:
        print('FAILED: a database command failed. Nothing more was sent or deleted.', file=sys.stderr); return 1
    return 0


if __name__ == '__main__': sys.exit(main())
