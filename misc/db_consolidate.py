#!/usr/bin/env python3
"""Bring the local TaraSec database in line with the official schema.

Default: report only. --apply adds missing tables, columns and plain indexes.
Nothing is ever dropped, renamed, retyped or deleted. Extras are only listed.
Exits 1 while anything official is missing or different.
The official schema is db/taransvar.sql, freshly downloaded from main, or the
checkout this script sits in (--checkout, used by upgrade_db.pl).
"""
import argparse, os, re, subprocess, sys, tempfile, time, uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OFFICIAL = 'https://github.com/oyst12rsas/taransvar.git'
FILES = ('misc/install.sql', 'db/taransvar.sql', 'db/postcreate.sql')
DB = 'taransvar'
BACKUPS = Path(os.environ.get('TARASEC_CONSOLIDATE_STATE', '/var/lib/tarasec-db-consolidate'))


def fail(message):
    raise SystemExit('STOPPED: ' + message)


def sql(statement, db=None, stdin=None):
    command = ['mariadb', '--batch', '--raw', '--skip-column-names'] + ([db] if db else [])
    if stdin is None: command += ['-e', statement]
    result = subprocess.run(command, input=stdin, capture_output=True, text=True)
    if result.returncode: fail('database error: ' + result.stderr.strip()[:400])
    return [line.split('\t') for line in result.stdout.splitlines()]


def official_files(checkout):
    """Text of the official files; never trusts local edits unless --checkout."""
    if checkout:
        missing = [f for f in FILES if not (REPO / f).is_file()]
        if missing: fail('run the upgrade from a TaraSec checkout; missing ' + ', '.join(missing))
        return {f: (REPO / f).read_text() for f in FILES}
    with tempfile.TemporaryDirectory() as folder:
        for command in (['git', 'init', '-q', folder],
                        ['git', '-C', folder, 'fetch', '-q', '--depth', '1', OFFICIAL, 'main']):
            if subprocess.run(command, capture_output=True).returncode:
                fail('could not download the official files from main; nothing changed')
        texts = {}
        for f in FILES:
            r = subprocess.run(['git', '-C', folder, 'show', 'FETCH_HEAD:' + f], capture_output=True, text=True)
            if r.returncode: fail('main has no ' + f)
            texts[f] = r.stdout
        return texts


def check_versions(texts):
    latest = max(map(int, re.findall(r'^#version\s+(\d+)\b', texts['misc/install.sql'], re.M)))
    head = re.match(r'-- Fresh TaraSec schema, version (\d+)\.', texts['db/taransvar.sql'])
    seed = re.search(r"dbVersion\) values \(.*,(\d+)\);", texts['db/postcreate.sql'])
    if not head or not seed or {int(head[1]), int(seed[1])} != {latest}:
        fail('official files disagree on the version number')
    return latest


def shape(db):
    """{table: {'columns': {name: (type, null)}, 'indexes': {name: (unique, cols)}}}"""
    q = f"'{db}'"
    tables = {r[0]: {'columns': {}, 'indexes': {}} for r in sql(
        f"SELECT table_name FROM information_schema.tables WHERE table_schema={q} AND table_type='BASE TABLE'")}
    for t, c, typ, null in sql(f"SELECT table_name,column_name,column_type,is_nullable FROM information_schema.columns WHERE table_schema={q}"):
        if t in tables: tables[t]['columns'][c] = (typ, null)
    for t, i, unique, cols in sql("SELECT table_name,index_name,IF(non_unique,0,1),GROUP_CONCAT(column_name,IFNULL(CONCAT('(',sub_part,')'),'') ORDER BY seq_in_index) "
                                  f"FROM information_schema.statistics WHERE table_schema={q} GROUP BY BINARY table_name,BINARY index_name,table_name,index_name,non_unique"):
        if t in tables: tables[t]['indexes'][i] = (unique, cols)
    return tables


def definitions(db, table):
    text = '\n'.join(r[1] if n == 0 else r[0] for n, r in enumerate(sql(f'SHOW CREATE TABLE `{db}`.`{table}`')))
    return re.sub(r' AUTO_INCREMENT=\d+', '', text)


def line_for(create, pattern):
    for line in create.splitlines():
        if re.match(pattern, line.strip()): return line.strip().rstrip(',')
    return None


def compare(official_db):
    want, have = shape(official_db), shape(DB)
    plan, people, extras = [], [], []
    for table in sorted(want):
        create = definitions(official_db, table)
        if table not in have:
            plan.append(('table ' + table, create.replace('CREATE TABLE', 'CREATE TABLE IF NOT EXISTS', 1)))
            continue
        for column, spec in want[table]['columns'].items():
            mine = have[table]['columns'].get(column)
            if mine is None:
                definition = line_for(create, re.escape(f'`{column}`') + r'\s')
                if not definition or 'AUTO_INCREMENT' in definition:
                    people.append(f'missing column {table}.{column} needs a person')
                else:
                    plan.append((f'column {table}.{column}', f'ALTER TABLE `{table}` ADD COLUMN IF NOT EXISTS {definition}'))
            elif mine != spec:
                people.append(f'different column {table}.{column}: here {" null=".join(mine)}, official {" null=".join(spec)}')
        for index, spec in want[table]['indexes'].items():
            mine = have[table]['indexes'].get(index)
            if mine == spec: continue
            definition = line_for(create, r'KEY ' + re.escape(f'`{index}`') + r'\s')
            if mine is None and definition:
                plan.append((f'index {table}.{index}', f'ALTER TABLE `{table}` ADD {definition.replace("KEY", "KEY IF NOT EXISTS", 1)}'))
            else:
                people.append(f'{"missing" if mine is None else "different"} index {table}.{index}')
        extras += [f'column {table}.{c}' for c in have[table]['columns'] if c not in want[table]['columns']]
        extras += [f'index {table}.{i}' for i in have[table]['indexes'] if i not in want[table]['indexes']]
    extra_tables = sorted(set(have) - set(want))
    triggers = lambda db: {r[0] for r in sql(f"SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema='{db}'")}
    people += [f'missing trigger {t}' for t in sorted(triggers(official_db) - triggers(DB))]
    return plan, people, extra_tables, extras


def with_official(texts, action):
    scratch = 'ts_consolidate_' + uuid.uuid4().hex
    sql(f'CREATE DATABASE `{scratch}`')
    try:
        sql(None, scratch, texts['db/taransvar.sql'])
        return action(scratch)
    finally:
        sql(f'DROP DATABASE `{scratch}`')


def backup():
    BACKUPS.mkdir(parents=True, mode=0o700, exist_ok=True)
    target = BACKUPS / time.strftime('schema-%Y%m%dT%H%M%SZ.sql', time.gmtime())
    with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as out:
        if subprocess.run(['mariadb-dump', '--no-data', '--triggers', DB], stdout=out).returncode:
            fail('schema backup failed; nothing changed')
    return target


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--apply', action='store_true', help='add what is missing (default: report only)')
    p.add_argument('--checkout', action='store_true', help='use the files in this checkout instead of downloading main')
    p.add_argument('--write-extras', metavar='FILE', help='write SQL for tables that are only here, as a draft for install.sql')
    a = p.parse_args()
    texts = official_files(a.checkout)
    latest = check_versions(texts)
    local = REPO / 'misc/install.sql'
    if not a.checkout and local.is_file() and local.read_text() != texts['misc/install.sql']:
        print('WARNING: the local misc/install.sql is not the one in main. Update this checkout.')
        if a.apply: fail('local install.sql differs from main; nothing changed')
    version = int(sql('SELECT dbVersion FROM setup', DB)[0][0])
    print(f'Database version {version}; official version {latest}')

    def work(scratch):
        plan, people, extra_tables, extras = compare(scratch)
        for what, _ in plan: print(('adding ' if a.apply else 'MISSING ') + what)
        for text in people: print('CHECK ' + text)
        for t in extra_tables: print('EXTRA table ' + t)
        for text in extras: print('EXTRA ' + text)
        if a.write_extras:
            body = '\n\n'.join(definitions(DB, t).replace('CREATE TABLE', 'CREATE TABLE IF NOT EXISTS', 1) + ';' for t in extra_tables)
            Path(a.write_extras).write_text('-- Draft only. Review before adding to misc/install.sql.\n' + body + '\n')
        if a.apply and plan:
            print('Schema backup:', backup())
            # Official tables may refer to each other, so order must not matter.
            for what, statement in plan:
                sql('SET FOREIGN_KEY_CHECKS=0; ' + statement, DB)
            plan = compare(scratch)[0]
            if plan: fail('still missing: ' + ', '.join(w for w, _ in plan))
        return plan, people, extra_tables, extras
    plan, people, extra_tables, extras = with_official(texts, work)
    print(f'missing={len(plan)} check={len(people)} extra_tables={len(extra_tables)} other_extras={len(extras)}')
    if plan or people:
        # upgrade_db.pl sends this line to the central server: official names only, no types or data.
        first = people[0].split(':')[0] if people else 'missing ' + plan[0][0]
        more = len(plan) + len(people) - 1
        print('REASON ' + first + (f' and {more} more' if more else ''))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
