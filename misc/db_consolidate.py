#!/usr/bin/env python3
"""Report differences from the TaraSec schema snapshot in this checkout.

The installed taransvar database is queried only. A temporary reference
database is created on the same server and dropped after comparison.
Compares tables, column types and nullability, index metadata, and trigger names.
Run from a trusted checkout with credentials that can read the installed schema
and create and drop the reference database. Extra objects are informational.
Exit codes: 0 for no missing or changed objects, 1 for differences, 2 for errors.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

SCHEMA = Path(__file__).resolve().parents[1] / 'db/taransvar.sql'
DB = 'taransvar'


def sql(statement, db=None, *, schema=None):
    client = shutil.which('mariadb') or shutil.which('mysql')
    if not client:
        raise RuntimeError('install the MariaDB or MySQL command-line client')
    command = [client, '--batch', '--skip-column-names', '--skip-reconnect']
    if db:
        command.append(db)
    if statement is not None:
        command.extend(['-e', statement])
    result = subprocess.run(command, input=schema, capture_output=True, text=True, check=True)
    return [line.split('\t') for line in result.stdout.splitlines()]


def shape(db):
    """Return column and index metadata by table name."""
    q = f"'{db}'"
    tables = {r[0]: {'columns': {}, 'indexes': {}} for r in sql(
        f"SELECT table_name FROM information_schema.tables WHERE table_schema={q} AND table_type='BASE TABLE'")}
    for t, c, typ, null in sql(f"SELECT table_name,column_name,column_type,is_nullable FROM information_schema.columns WHERE table_schema={q}"):
        if t in tables:
            tables[t]['columns'][c] = (typ, null)
    for table, name, unique, column, prefix, direction, kind in sql(
        'SELECT table_name,index_name,non_unique,column_name,sub_part,collation,index_type '
        f'FROM information_schema.statistics WHERE table_schema={q} '
        'ORDER BY table_name,index_name,seq_in_index'
    ):
        if table in tables:
            parts = tables[table]['indexes'].setdefault(name, [])
            parts.append((unique, column, prefix, direction, kind))
    return tables


def trigger_names(db):
    return {row[0] for row in sql(
        f"SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema='{db}'"
    )}


def compare(official_db):
    want, have = shape(official_db), shape(DB)
    missing, different, extras = [], [], []
    for table in sorted(want):
        if table not in have:
            missing.append(f'table {table}')
            continue
        for column, spec in want[table]['columns'].items():
            mine = have[table]['columns'].get(column)
            if mine is None:
                missing.append(f'column {table}.{column}')
            elif mine != spec:
                different.append(f'different column {table}.{column}: here {" null=".join(mine)}, official {" null=".join(spec)}')
        for index, spec in want[table]['indexes'].items():
            mine = have[table]['indexes'].get(index)
            if mine is None:
                missing.append(f'index {table}.{index}')
            elif mine != spec:
                different.append(f'different index {table}.{index}')
        extras += [f'column {table}.{c}' for c in have[table]['columns'] if c not in want[table]['columns']]
        extras += [f'index {table}.{i}' for i in have[table]['indexes'] if i not in want[table]['indexes']]
    extras.extend(f'table {table}' for table in have.keys() - want.keys())
    expected_triggers, installed_triggers = trigger_names(official_db), trigger_names(DB)
    missing.extend(f'trigger {name}' for name in expected_triggers - installed_triggers)
    extras.extend(f'trigger {name}' for name in installed_triggers - expected_triggers)
    return sorted(missing), sorted(different), sorted(extras)


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    reference = 'ts_consolidate_' + uuid.uuid4().hex
    try:
        schema = SCHEMA.read_text(encoding='utf-8')
        versions = sql('SELECT dbVersion FROM setup', DB)
        if len(versions) != 1:
            raise RuntimeError('expected exactly one setup row')
        print(f'Installed database version: {versions[0][0]}')
        print(f'Reference: {SCHEMA}')
        sql(f'CREATE DATABASE `{reference}`')
        try:
            sql(None, reference, schema=schema)
            missing, different, extras = compare(reference)
        finally:
            sql(f'DROP DATABASE `{reference}`')
    except subprocess.CalledProcessError as error:
        print(f'Schema check failed: {error.stderr.strip()}', file=sys.stderr)
        return 2
    except (OSError, RuntimeError) as error:
        print(f'Schema check failed: {error}', file=sys.stderr)
        return 2

    for label, entries in [('MISSING', missing), ('CHECK', different), ('EXTRA', extras)]:
        for entry in entries:
            print(f'{label} {entry}')
    print(f'missing={len(missing)} different={len(different)} extras={len(extras)}')
    return int(bool(missing or different))


if __name__ == '__main__':
    sys.exit(main())
