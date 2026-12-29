#!/usr/bin/env python3
"""Install and verify the local telemetry workers on non-central nodes."""
import argparse
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUNTIME = Path('/root/taransvar/perl')
SYSTEMD = Path('/etc/systemd/system')
WORKERS = ('worker_read_dmesg', 'worker_conntrack')


def run(argv, *, check=True, capture_output=False):
    return subprocess.run([str(part) for part in argv], check=check,
                          capture_output=capture_output, text=True)


def global_database(root=Path('/'), runner=run):
    client = shutil.which('mariadb') or shutil.which('mysql')
    if not client:
        raise RuntimeError('No MariaDB/MySQL client is installed')
    result = runner([client, '--batch', '--skip-column-names', 'taransvar', '-e',
                     'SELECT CAST(isGlobalDbServer AS UNSIGNED) FROM setup LIMIT 1'],
                    capture_output=True)
    value = result.stdout.strip()
    if value not in ('0', '1'):
        raise RuntimeError('Could not determine the local TaraSec server role')
    return value == '1'


def check(root=Path('/'), runner=run, central=None):
    if central is None:
        central = global_database(root, runner)
    if central:
        return True
    runtime = root / RUNTIME.relative_to('/')
    systemd = root / SYSTEMD.relative_to('/')
    for name in WORKERS:
        source = ROOT / (name + '.pl')
        installed = runtime / (name + '.pl')
        unit = name + '.service'
        unit_source = ROOT / 'systemd' / unit
        unit_installed = systemd / unit
        try:
            if not source.is_file() or installed.read_bytes() != source.read_bytes():
                return False
            if not unit_installed.is_file() or unit_installed.read_bytes() != unit_source.read_bytes():
                return False
        except OSError:
            return False
        if runner(['systemctl', 'is-active', '--quiet', unit], check=False).returncode != 0:
            return False
    return True


def install(root=Path('/'), runner=run, central=None):
    if central is None:
        central = global_database(root, runner)
    if central:
        print('Central database server detected; packet collectors are not required.')
        return True

    runtime = root / RUNTIME.relative_to('/')
    systemd = root / SYSTEMD.relative_to('/')
    runtime.mkdir(parents=True, exist_ok=True)
    systemd.mkdir(parents=True, exist_ok=True)
    changed = set()
    for name in WORKERS:
        source = ROOT / (name + '.pl')
        worker_path = runtime / (name + '.pl')
        unit_source = ROOT / 'systemd' / (name + '.service')
        unit_path = systemd / (name + '.service')
        try:
            current_worker, current_unit = worker_path.read_bytes(), unit_path.read_bytes()
        except OSError:
            current_worker, current_unit = None, None
        worker_bytes, unit_bytes = source.read_bytes(), unit_source.read_bytes()
        if current_worker != worker_bytes:
            runner(['install', '-o', 'root', '-g', 'root', '-m', '0755', source, worker_path])
            changed.add(name)
        if current_unit != unit_bytes:
            runner(['install', '-o', 'root', '-g', 'root', '-m', '0644', unit_source, unit_path])
            changed.add(name)
    if changed:
        runner(['systemctl', 'daemon-reload'])
    for name in WORKERS:
        unit = name + '.service'
        runner(['systemctl', 'enable', '--now', unit])
        if name in changed or runner(['systemctl', 'is-active', '--quiet', unit], check=False).returncode != 0:
            runner(['systemctl', 'restart', unit])
        runner(['systemctl', 'is-active', '--quiet', unit])
    if not check(root, runner, central=False):
        raise RuntimeError('Telemetry worker installation did not pass its health check')
    print('TaraSec kernel and connection tracking collectors are installed and active.')
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='verify role, files and active services without changing them')
    args = parser.parse_args(argv)
    if args.check:
        return 0 if check() else 1
    if not install():
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
