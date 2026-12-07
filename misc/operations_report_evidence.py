"""Evidence the report AI asks for, run only under the owner's command rules.

The maintenance report client (server_ai_report_client.py) queues each
diagnostic the dispatcher requests in requests/. On every tick the operations
worker takes them:

  * argv that is not on the fixed read-only list below -> result "unsupported"
  * owner rule "never"                                  -> result "refused"
  * owner rule "always run"                             -> run now, result "ran"
  * otherwise                                           -> an approval ask
    (Gatekeeper -> Commands); it runs once approved, or ends "refused"/"expired"

Results go to results/; the report client returns them to the dispatcher.
Nothing from the dispatcher is run as given: the argv must match a fixed form
and the executable path is chosen here.
"""
import json
import os
import re
import time
from pathlib import Path

BASE = Path('/var/lib/tarasec-operations/report-evidence')
OUTPUT_LIMIT = 16384
KEEP_SECONDS = 7 * 86400
MAX_REQUESTS_PER_TICK = 20
ID = re.compile(r'[a-f0-9]{32}')
TOPIC = re.compile(r'[a-z][a-z0-9_]{0,31}')
PATH = re.compile(r'/[A-Za-z0-9_./-]{0,200}')
# name -> (exact arguments, executable chosen by the node)
FIXED = {'df': (['-k'], '/usr/bin/df'),
         'free': (['-k'], '/usr/bin/free'),
         'swapon': (['--show'], '/usr/sbin/swapon'),
         'vmstat': (['1', '5'], '/usr/bin/vmstat')}
DU_FLAGS = ['-x', '-k', '--max-depth=1']
EXECUTABLES = {name: path for name, (_, path) in FIXED.items()}
EXECUTABLES['du'] = '/usr/bin/du'


def normalize(argv):
    """The node's read-only form of a requested argv, or None if it is not allowed."""
    if (not isinstance(argv, list) or not 1 <= len(argv) <= 8
            or any(not isinstance(a, str) or len(a) > 256 for a in argv)):
        return None
    name = os.path.basename(argv[0])
    if name not in EXECUTABLES:
        return None
    if argv[0] != name and argv[0] not in ('/usr/bin/' + name, '/bin/' + name,
                                           '/usr/sbin/' + name, '/sbin/' + name):
        return None
    rest = argv[1:]
    if name in FIXED:
        return [EXECUTABLES[name]] + rest if rest == FIXED[name][0] else None
    if len(rest) == 4 and rest[:3] == DU_FLAGS:
        path = rest[3]
        if (PATH.fullmatch(path) and '..' not in path.split('/')
                and os.path.isdir(path) and not os.path.islink(path)):
            return [EXECUTABLES['du']] + rest
    return None


def _read(path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def secure_base(base):
    """Create the evidence folder root-only. Its parent is left as it is."""
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(base, 0o700)


def _write(path, value):
    # Root only: requests and command output stay on the node until returned.
    # Only the file's own folder is tightened; callers create the evidence
    # folder itself with secure_base(). Never touch anything above it.
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix('.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as handle:
        json.dump(value, handle)
    os.replace(tmp, path)


def _request(raw):
    """A validated request from the queue, or None."""
    if not isinstance(raw, dict):
        return None
    ok = (isinstance(raw.get('report_id'), str) and ID.fullmatch(raw['report_id'])
          and isinstance(raw.get('diagnostic_id'), str) and ID.fullmatch(raw['diagnostic_id'])
          and isinstance(raw.get('topic'), str) and TOPIC.fullmatch(raw['topic'])
          and isinstance(raw.get('argv'), list))
    if not ok:
        return None
    reason = raw.get('reason') if isinstance(raw.get('reason'), str) else ''
    return {'report_id': raw['report_id'], 'diagnostic_id': raw['diagnostic_id'], 'topic': raw['topic'],
            'requested_argv': [str(a)[:256] for a in raw['argv'][:8]], 'reason': reason[:500],
            'received_at': raw.get('received_at') if isinstance(raw.get('received_at'), (int, float)) else time.time()}


def result_path(base, diagnostic_id):
    return base / 'results' / (diagnostic_id + '.json')


def write_result(base, request, status, argv=None, run_result=None, now=None):
    secure_base(base)
    result = {'report_id': request['report_id'], 'topic': request['topic'],
              'diagnostic_id': request['diagnostic_id'], 'status': status,
              'argv': argv or request['requested_argv'], 'finished_at': now or time.time()}
    if run_result is not None:
        output = run_result.get('output', '') or ''
        result.update(exit_code=run_result.get('exit_code'), output=output[:OUTPUT_LIMIT],
                      truncated=len(output) > OUTPUT_LIMIT)
    _write(result_path(base, request['diagnostic_id']), result)
    return result


def execute(argv, run):
    return run(argv, 60)


def owned(ask_id, base=BASE):
    """The pending report request an approval ask belongs to, if any."""
    for request in _read(base / 'pending.json', {}).values():
        if request.get('ask_id') == ask_id:
            return request
    return None


def run_approved(request, entry, run, record_event, base=BASE):
    """Run an approved report diagnostic and keep its output for the dispatcher."""
    argv = normalize(entry.get('argv'))
    if argv is None or argv != request.get('argv'):
        record_event({'report_evidence_refused': request['diagnostic_id'], 'reason': 'argv changed'})
        write_result(base, request, 'refused')
        return {'outcome': 'policy_refused'}
    result = execute(argv, run)
    write_result(base, request, 'ran', argv, result)
    record_event({'report_evidence_ran': request['diagnostic_id'], 'exit_code': result.get('exit_code')})
    return {'outcome': 'ran', 'exit_code': result.get('exit_code')}


def process(registry, evaluate, ask_for, run, record_event, base=BASE, now=None):
    """Take queued requests, apply the owner's rules, and settle finished asks."""
    now = time.time() if now is None else now
    if registry is None:
        return  # approvals unavailable: leave the queue for a later tick
    secure_base(base)
    pending = _read(base / 'pending.json', {})
    changed = False
    queue = base / 'requests'
    files = sorted(queue.glob('*.json'))[:MAX_REQUESTS_PER_TICK] if queue.is_dir() else []
    for path in files:
        request = _request(_read(path, None))
        path.unlink()
        if request is None:
            record_event({'report_evidence_invalid': path.name[:64]})
            continue
        ident = request['diagnostic_id']
        if ident in pending or result_path(base, ident).exists():
            continue
        argv = normalize(request['requested_argv'])
        if argv is None:
            write_result(base, request, 'unsupported', now=now)
            record_event({'report_evidence_unsupported': ident})
            continue
        verdict, rule = evaluate(argv, registry.rules, registry.record)
        if verdict == 'never':
            write_result(base, request, 'refused', argv, now=now)
            record_event({'report_evidence_refused': ident, 'reason': 'owner rule never'})
        elif verdict == 'run':
            result = execute(argv, run)
            write_result(base, request, 'ran', argv, result, now=now)
            record_event({'report_evidence_ran': ident, 'exit_code': result.get('exit_code')})
        else:
            decision = {'reason': ('The maintenance report AI asks for this read-only command for the '
                                   + request['topic'] + ' report. ' + request['reason'])[:4000],
                        'expected_result': 'Read-only output, returned to the report AI for its next answer.',
                        'recovery_plan': 'Read-only command; nothing to restore.'}
            entry, _ = ask_for(registry, argv, rule, decision, 'report_ai:' + request['topic'], record_event)
            pending[ident] = dict(request, argv=argv, ask_id=entry['ask_id'], deadline=entry['deadline'])
            record_event({'report_evidence_asked': ident, 'ask_id': entry['ask_id']})
        changed = True
    waiting = set(registry.record.get('pending', {})) | set(registry.record.get('approved', {}))
    for ident, request in list(pending.items()):
        if request['ask_id'] in waiting:
            continue
        if not result_path(base, ident).exists():
            status = 'expired' if now > request.get('deadline', 0) else 'refused'
            write_result(base, request, status, request.get('argv'), now=now)
            record_event({'report_evidence_' + status: ident})
        del pending[ident]
        changed = True
    if changed:
        _write(base / 'pending.json', pending)
