"""Run the installed retention job and publish measured root disk evidence."""
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from operations_disk import DEFAULT_DISK_THRESHOLD, housekeeping_evidence, root_disk


def logged_run(argv, timeout):
    try:
        result = subprocess.run(argv, timeout=timeout, check=False,
                                stdout=subprocess.PIPE, text=True, errors='replace')
    except subprocess.TimeoutExpired:
        print(f'{argv[0]} timed out', flush=True)
        return 124, ''
    except OSError as error:
        print(f'{argv[0]} could not start ({error.strerror})', flush=True)
        return 127, ''
    print(result.stdout, end='', flush=True)
    return result.returncode, result.stdout


def run_retention(directory, script, run=logged_run):
    before = root_disk()
    steps = {}
    code, _ = run(['/usr/sbin/logrotate', '--state', str(directory / 'logrotate.state'),
                   '/etc/tarasec-retention.logrotate'], 25)
    steps['retention_logrotate'] = {'exit_code': code}
    if code != 0:
        steps['database_retention'] = {'status': 'skipped_logrotate_failed'}
    else:
        code, output = run(['/usr/bin/perl', str(script), '--apply'], 70)
        retention = {'exit_code': code}
        counts = re.findall(
            r'^([A-Za-z_]+): (\d+) deleted; keep \d+ days; batches=(\d+)(; batch limit reached)?$',
            output, re.MULTILINE)
        if counts:
            retention['tables'] = {
                table: {'rows_deleted': int(rows), 'batches': int(batches),
                        'batch_limit_reached': bool(limit)}
                for table, rows, batches, limit in counts
            }
            retention['rows_deleted'] = sum(table['rows_deleted'] for table in retention['tables'].values())
        if output.startswith('Retention disabled by local policy'):
            retention['status'] = 'disabled'
        elif output.startswith('Retention already running'):
            retention['status'] = 'busy'
        steps['database_retention'] = retention
    evidence = housekeeping_evidence(before, root_disk(), DEFAULT_DISK_THRESHOLD, steps)
    print(json.dumps(evidence), flush=True)
    write_report(directory / 'disk-report.json', evidence)
    try:
        sample_database_storage(directory / 'database-storage.json', script, run)
    except OSError as error:
        print(f'Could not cache database storage measurement: {error.strerror}', flush=True)
    return code


def sample_database_storage(path, script, run):
    if path.exists() and 0 <= time.time() - path.stat().st_mtime < 86400:
        return
    code, output = run(['/usr/bin/perl', str(script), '--storage'], 8)
    if code != 0:
        return
    try:
        report = json.loads(output)
    except ValueError:
        return
    if isinstance(report, dict) and isinstance(report.get('checked_at'), int):
        write_report(path, report)


def write_report(path, evidence):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', prefix=f'.{path.name}-', dir=path.parent,
                                         delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(evidence, stream)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == '__main__':
    raise SystemExit(run_retention(Path('/var/lib/tarasec-retention'),
                                   Path(__file__).with_name('db_retention.pl')))
