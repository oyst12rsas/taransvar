"""Issue catalog: the action each issue key gets, from reviewed files only.

Actions:
  ignore           Keep the issue visible but do not work on it (needs a reason).
  handle_locally   Run a named local handler, without AI. Escalates after failures.
  send_inhouse_ai  Leave it to the AI this unit is configured to use.
  send_to_owner    Nothing on the unit may fix it: it goes straight to the owner with
                   the entry's handling text, without asking the AI.

An entry can also name a fix that is already on its way. "handled_by":
"nightly_upgrade" (the managed nightly upgrade fixes it) or "fixed_in_release": N
(release N fixes it). On a unit with managed upgrades the issue then waits for
that, asking nobody, and is checked again afterwards; see operations_issues.

The shipped catalog (operations_issue_catalog.json, beside this file) holds the
defaults. A root-owned local catalog can override entries, add entries and
define handlers; upgrades never touch it. Unknown keys go to the AI. Text from
the DB, a model or an issue description never becomes a command: handlers are
fixed argv lists in a root-owned file.
"""
import argparse
import datetime
import json
import re
import sys
import time
from pathlib import Path

import operations_evidence

ACTIONS = ('ignore', 'handle_locally', 'send_inhouse_ai', 'send_to_owner')
HANDLED_BY = ('nightly_upgrade',)
AI = 'send_inhouse_ai'
SHIPPED = Path(__file__).with_name('operations_issue_catalog.json')
LOCAL = Path('/etc/tarasec/operations-issue-catalog.json')
ROLES_FILE = Path('/etc/tarasec/managed-upgrade.json')
PATTERN = re.compile(r'[a-z][a-z0-9_]{0,31}:(\*|[A-Za-z0-9_.@:-]{1,128})')
NAME = re.compile(r'[a-z][a-z0-9_.-]{0,63}')
ROLE = re.compile(r'[a-z][a-z0-9-]{0,31}')
DATE = re.compile(r'\d{4}-\d{2}-\d{2}')
ENTRY_FIELDS = {'title', 'action', 'handling', 'verification', 'handler', 'reason',
                'until', 'escalate_after', 'roles', 'source', 'evidence', 'severity', 'handled_by', 'fixed_in_release'}
ROLE_FIELDS = {'action', 'handler', 'reason'}
HANDLER_FIELDS = {'argv', 'timeout', 'description'}
DEFAULT_ESCALATE_AFTER = 3
MAX_EVIDENCE = 4
RETRY_SECONDS = 900
BUSY_RETRY_SECONDS = 60


def root_owned(path):
    """Same rule as the agent's policy files: root-owned, not group/world writable, up to /."""
    path = Path(path)
    for item in [path, *path.parents]:
        info = item.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(str(item) + ' must be owned by root and not writable by group or others')
    return path


def text(value, limit, field):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(field + ' must be text of 1-' + str(limit) + ' characters')
    return value


def check_action(where, item, handlers):
    action = item.get('action')
    if action not in ACTIONS:
        raise ValueError(where + ': action must be one of ' + ', '.join(ACTIONS))
    if action == 'ignore':
        text(item.get('reason'), 500, where + ': reason (required for ignore)')
    if action == 'handle_locally' and item.get('handler') not in handlers:
        raise ValueError(where + ': handle_locally needs a handler defined under handlers')
    if 'handler' in item and action != 'handle_locally':
        raise ValueError(where + ': handler is only used with handle_locally')


def check_handlers(handlers):
    if not isinstance(handlers, dict) or len(handlers) > 64:
        raise ValueError('handlers must be an object with at most 64 entries')
    for name, handler in handlers.items():
        where = 'handler ' + str(name)
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError(where + ': invalid name')
        if not isinstance(handler, dict) or set(handler) - HANDLER_FIELDS:
            raise ValueError(where + ': allowed fields are ' + ', '.join(sorted(HANDLER_FIELDS)))
        argv = handler.get('argv')
        if (not isinstance(argv, list) or not 1 <= len(argv) <= 16
                or any(not isinstance(a, str) or not a or len(a) > 256 or '\0' in a for a in argv)):
            raise ValueError(where + ': argv must be a list of 1-16 strings')
        if not argv[0].startswith('/') or '/../' in argv[0] + '/':
            raise ValueError(where + ': argv[0] must be an absolute path')
        timeout = handler.get('timeout', 300)
        if type(timeout) is not int or not 1 <= timeout <= 1800:
            raise ValueError(where + ': timeout must be 1-1800 seconds')
        if 'description' in handler:
            text(handler['description'], 500, where + ': description')


def check_entry(pattern, entry, handlers):
    where = 'entry ' + str(pattern)
    if not isinstance(pattern, str) or not PATTERN.fullmatch(pattern):
        raise ValueError(where + ': key must look like category:* or category:finding')
    if not isinstance(entry, dict) or set(entry) - ENTRY_FIELDS:
        raise ValueError(where + ': allowed fields are ' + ', '.join(sorted(ENTRY_FIELDS)))
    text(entry.get('title'), 120, where + ': title')
    text(entry.get('handling'), 2000, where + ': handling')
    for field, limit in (('verification', 500), ('source', 200)):
        if field in entry:
            text(entry[field], limit, where + ': ' + field)
    if entry.get('severity', 'critical') not in ('critical', 'warning', 'info'):
        raise ValueError(where + ': severity must be critical, warning, or info')
    check_action(where, entry, handlers)
    if 'until' in entry and (not isinstance(entry['until'], str) or not DATE.fullmatch(entry['until'])):
        raise ValueError(where + ': until must be YYYY-MM-DD')
    if 'handled_by' in entry and entry['handled_by'] not in HANDLED_BY:
        raise ValueError(where + ': handled_by must be one of ' + ', '.join(HANDLED_BY))
    if 'fixed_in_release' in entry and (type(entry['fixed_in_release']) is not int
                                        or not 1 <= entry['fixed_in_release'] <= 100000):
        raise ValueError(where + ': fixed_in_release must be a release number')
    if 'escalate_after' in entry and (type(entry['escalate_after']) is not int
                                      or not 1 <= entry['escalate_after'] <= 20):
        raise ValueError(where + ': escalate_after must be 1-20')
    evidence = entry.get('evidence', [])
    # Names only: the worker runs a name only if its fixed diagnostic catalog has it.
    if (not isinstance(evidence, list) or len(evidence) > MAX_EVIDENCE
            or any(not isinstance(n, str) or not NAME.fullmatch(n) for n in evidence)
            or len(set(evidence)) != len(evidence)):
        raise ValueError(where + ': evidence must be a list of at most ' + str(MAX_EVIDENCE)
                         + ' distinct diagnostic names')
    roles = entry.get('roles', {})
    if not isinstance(roles, dict) or len(roles) > 8:
        raise ValueError(where + ': roles must be an object')
    for role, override in roles.items():
        if not isinstance(role, str) or not ROLE.fullmatch(role):
            raise ValueError(where + ': invalid role name')
        if not isinstance(override, dict) or set(override) - ROLE_FIELDS:
            raise ValueError(where + ': role overrides allow ' + ', '.join(sorted(ROLE_FIELDS)))
        check_action(where + ' role ' + role, override, handlers)


def expired(entry, today):
    return 'until' in entry and entry['until'] < today


def read(path, trust):
    path = trust(path)
    if path.stat().st_size > 262144:
        raise ValueError(str(path) + ' is larger than 256 KiB')
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ValueError(str(path) + ' must hold a JSON object')
    return data


def load(local_path=LOCAL, shipped_path=SHIPPED, trust=lambda p: Path(p), today=None):
    """Shipped defaults merged with the local catalog.

    An invalid local catalog is reported and ignored as a whole, so a typo can
    never switch off part of the defaults. An invalid shipped catalog raises.
    """
    today = today or datetime.date.today().isoformat()
    shipped = json.loads(Path(shipped_path).read_text())
    if shipped.get('schema') != 1 or shipped.get('unknown_action') not in ACTIONS:
        raise ValueError('Shipped catalog: unsupported schema or unknown_action')
    handlers = shipped.get('handlers', {})
    check_handlers(handlers)
    entries = shipped.get('entries')
    if not isinstance(entries, dict):
        raise ValueError('Shipped catalog: entries must be an object')
    for pattern, entry in entries.items():
        check_entry(pattern, entry, handlers)
    catalog = {'entries': {k: dict(v, origin='shipped') for k, v in entries.items()},
               'handlers': dict(handlers), 'unknown_action': shipped['unknown_action'],
               'roles': None,
               'meta': {'shipped_version': shipped.get('version'), 'local': 'absent',
                        'local_entries': [], 'local_handlers': []}}
    if local_path is None or not Path(local_path).exists():
        return catalog
    try:
        local = read(local_path, trust)
        if local.get('schema') != 1:
            raise ValueError('schema must be 1')
        if set(local) - {'schema', 'entries', 'handlers', 'roles'}:
            raise ValueError('allowed top-level fields are schema, entries, handlers, roles')
        merged_handlers = dict(handlers, **local.get('handlers', {}))
        check_handlers(local.get('handlers', {}))
        check_handlers(merged_handlers)
        roles = local.get('roles')
        if roles is not None and (not isinstance(roles, list) or len(roles) > 8
                                  or any(not isinstance(r, str) or not ROLE.fullmatch(r) for r in roles)):
            raise ValueError('roles must be a list of role names')
        overrides = local.get('entries', {})
        if not isinstance(overrides, dict) or len(overrides) > 256:
            raise ValueError('entries must be an object with at most 256 entries')
        merged = dict(catalog['entries'])
        used = []
        for pattern, entry in overrides.items():
            if not isinstance(entry, dict):
                raise ValueError('entry ' + str(pattern) + ' must be an object')
            base = {k: v for k, v in catalog['entries'].get(pattern, {}).items() if k != 'origin'}
            if 'action' in entry and entry['action'] != 'ignore':
                base.pop('reason', None)
            if 'action' in entry and entry['action'] != 'handle_locally':
                base.pop('handler', None)
            combined = dict(base, **entry)
            check_entry(pattern, combined, merged_handlers)
            if expired(combined, today):
                continue
            merged[pattern] = dict(combined, origin='local')
            used.append(pattern)
    except (OSError, ValueError, TypeError) as error:
        catalog['meta'].update(local='invalid', local_error=str(error)[:300])
        return catalog
    catalog.update(entries=merged, handlers=merged_handlers, roles=roles)
    catalog['meta'].update(local='ok', local_entries=sorted(used),
                           local_handlers=sorted(set(local.get('handlers', {}))))
    return catalog


def node_roles(catalog, roles_file=ROLES_FILE, trust=lambda p: Path(p)):
    """Roles from the local catalog, else the daily upgrade's assigned roles."""
    if catalog.get('roles') is not None:
        return list(catalog['roles'])
    try:
        roles = read(roles_file, trust).get('roles', [])
    except (OSError, ValueError, TypeError):
        return []
    return [r for r in roles if isinstance(r, str) and ROLE.fullmatch(r)] if isinstance(roles, list) else []


def resolve(catalog, key, roles=()):
    """The entry for an issue key: exact key first, then category:*."""
    category = key.split(':', 1)[0]
    pattern = key if key in catalog['entries'] else category + ':*'
    entry = catalog['entries'].get(pattern)
    if entry is None:
        # Same fields as a catalog entry: annotate() and the prompt read severity and
        # escalate_after for every open issue, and a missing one blocked the whole stage.
        return {'action': catalog['unknown_action'], 'entry': None, 'origin': 'default',
                'title': 'Not in the issue catalog', 'handling': '', 'severity': 'critical',
                'verification': '', 'escalate_after': DEFAULT_ESCALATE_AFTER, 'evidence': []}
    result = {'action': entry['action'], 'entry': pattern, 'origin': entry['origin'],
              'title': entry['title'], 'handling': entry['handling'],
              'severity': entry.get('severity', 'critical'),
              'verification': entry.get('verification', ''),
              'escalate_after': entry.get('escalate_after', DEFAULT_ESCALATE_AFTER),
              'evidence': list(entry.get('evidence', []))}
    for field in ('handler', 'reason', 'handled_by', 'fixed_in_release'):
        if field in entry:
            result[field] = entry[field]
    # The first role listed in the entry that this unit has wins.
    for role, override in entry.get('roles', {}).items():
        if role in roles:
            result.pop('handler', None)
            result.pop('reason', None)
            result.update(override, role=role)
            break
    return result


def annotate(state, catalog, roles):
    """Record each open issue's action. A handler that keeps failing escalates to the AI."""
    for key, item in state.get('issues', {}).items():
        if item.get('status') == 'solved':
            item.pop('local_attempts', None)
            item.pop('local_started_at', None)
            operations_evidence.forget(item)
            continue
        previous_entry = item.get('catalog_entry')
        result = resolve(catalog, key, roles)
        action = result['action']
        if (action == 'handle_locally' and item.get('local_attempts', 0) >= result['escalate_after']
                and not item.get('local_started_at')):
            action = AI
            item['catalog_escalated'] = True
        else:
            item.pop('catalog_escalated', None)
        # The worker evaluates changed guidance under the same owner retry
        # policy as upgrades. Annotation alone must never remove a handoff.
        item['action'] = action
        item['catalog_entry'] = result['entry']
        item['severity'] = result['severity']
        # Upgrade existing owner handoffs as the catalog evolves. Older worker
        # versions could hand an issue to Gatekeeper without an action proposal.
        if item.get('status') == 'with_owner':
            if (not isinstance(item.get('proposed_action'), str) or not item['proposed_action'].strip()
                    or previous_entry != result['entry']):
                item['proposed_action'] = result['handling'][:1800]
            if not isinstance(item.get('evidence_summary'), dict):
                cached = state.get('diagnostics', {})
                summary = {}
                if isinstance(cached, dict):
                    for name in result['evidence'][:4]:
                        envelope = cached.get(name)
                        value = envelope.get('result') if isinstance(envelope, dict) else None
                        if value is not None:
                            encoded = json.dumps(value, sort_keys=True, ensure_ascii=False)
                            summary[name] = value if len(encoded) <= 5000 else {'summary': encoded[:5000]}
                if summary:
                    item['evidence_summary'] = summary
        plan = {k: result[k] for k in ('handled_by', 'fixed_in_release') if k in result}
        if plan:
            item['planned_fix'] = plan
        else:
            item.pop('planned_fix', None)
        if action == 'send_to_owner':
            item['owner_handling'] = result['handling'][:1000]
        if action == 'ignore':
            item['ignore_reason'] = result.get('reason')
        else:
            item.pop('ignore_reason', None)
    state['issue_catalog'] = dict(catalog['meta'], roles=list(roles))


NEEDS_PERSON = 4                # handler exit code: only a person can clear what is in the way
NEEDS_PERSON_RETRY = 3600       # look again by code, so the case clears once the person has acted
BUSY = 75                       # handler exit code: nothing was tried, ask again next minute
STARTED = 76                    # handler exit code: a long run was started; its end decides


def running_repairs(state, listing):
    """Service units started by a handler that are still at it, from `systemctl list-units`.

    A oneshot unit is "activating" while it runs: no longer failed, but not repaired either.
    """
    active = {}
    for line in listing.splitlines():
        fields = line.strip().lstrip('●').split()
        if len(fields) > 2:
            active[fields[0]] = fields[2]
    return [key.partition(':')[2] for key, item in state.get('issues', {}).items()
            if key.startswith('service:') and item.get('local_started_at')
            and active.get(key.partition(':')[2]) == 'activating']


def finish_started(state, running, now, event):
    """A run that ended and is still seen as failed was a failed attempt.

    Call after a fresh service check; one that ended well was closed by that check.
    """
    for key, item in state.get('issues', {}).items():
        if not item.get('local_started_at') or key.partition(':')[2] in running:
            continue
        started = item.pop('local_started_at')
        if item.get('status') != 'verification_pending':
            continue
        item.update(status='blocked', next_action_at=now + RETRY_SECONDS,
                    blocker='The run started by the local handler failed')
        event(item, 'local_run_failed', now, {'started_at': started, 'attempt': item.get('local_attempts')})


def run_local_handler(state, catalog, roles, now, run, trust, record, event):
    """Run the handler of at most one due handle_locally issue.

    The handler gets the issue key as its last argument. Success only means
    "verification pending": the issue closes when a fresh check stops seeing it.
    """
    for item in state.get('issues', {}).values():
        # Handed to the owner before this handler existed: the handler gets its turn first.
        if (item.get('status') == 'with_owner' and item.get('action') == 'handle_locally'
                and item.get('detected') is not False and not item.get('local_attempted_at')):
            item.update(status='open', next_action_at=now, blocker=None)
            event(item, 'local_handler_available', now, 'This can now be repaired without the owner.')
    due = [item for key, item in state.get('issues', {}).items()
           if item.get('status') not in ('solved', 'with_owner', 'settled') and item.get('action') == 'handle_locally'
           and not item.get('local_started_at')
           and isinstance(item.get('next_action_at'), (int, float))
           and not isinstance(item['next_action_at'], bool) and item['next_action_at'] <= now]
    # Waiting for a person: try again quietly, without reopening the case or a new alert.
    due += [item for item in state.get('issues', {}).values()
            if item.get('status') == 'with_owner' and item.get('action') == 'handle_locally'
            and item.get('local_needs_person') and item.get('detected') is not False
            and now - item.get('local_attempted_at', 0) >= NEEDS_PERSON_RETRY]
    if not due:
        return None
    item = min(due, key=lambda i: (i.get('local_attempted_at', 0), i['discovered_at'], i['key']))
    result = resolve(catalog, item['key'], roles)
    name = result.get('handler')
    handler = catalog['handlers'].get(name)
    waiting = item.get('status') == 'with_owner'
    item['local_attempts'] = item.get('local_attempts', 0) + 1
    item['local_attempted_at'] = now
    item['checked_at'] = now
    item['next_action_at'] = now + RETRY_SECONDS
    try:
        if handler is None:
            raise ValueError('Handler not defined')
        trust(handler['argv'][0])
        answer = run(list(handler['argv']) + [item['key']], timeout=handler.get('timeout', 300))
        code = answer.get('exit_code')
    except (OSError, ValueError) as error:
        code, answer = None, {'error': str(error)[:200]}
    ok = code in (0, STARTED)
    if code == BUSY and not waiting:
        item['local_attempts'] -= 1
        item['next_action_at'] = now + BUSY_RETRY_SECONDS
        return {'handler': name, 'exit_code': code, 'attempt': item['local_attempts']}
    if waiting and not ok:
        item['local_attempts'], item['next_action_at'] = 0, None
        return {'handler': name, 'exit_code': code, 'attempt': 0}
    item.pop('local_needs_person', None)
    item['status'] = 'verification_pending' if ok else 'blocked'
    if code == STARTED:
        item['local_started_at'] = now
    # The handler's last line says why it could not repair the fault.
    said = [line.strip() for line in str(answer.get('output') or '').splitlines() if line.strip()]
    item['blocker'] = None if ok else ('Local handler ' + str(name) + ' failed (exit ' + str(code) + ')'
                                       + (': ' + said[-1][:200] if said else ''))
    detail = {'handler': name, 'exit_code': code, 'attempt': item['local_attempts']}
    if 'error' in answer:
        detail['error'] = answer['error']
    event(item, 'local_handler', now, detail)
    if code == NEEDS_PERSON:
        # Asking the AI cannot help. Attempts start again, so the entry stays handle_locally.
        import operations_issues
        item['local_attempts'] = 0
        item['local_needs_person'] = True
        operations_issues.hand_to_owner(item, now, said[-1][:300] if said else item['blocker'])
    record({'local_handler': dict(detail, issue=item['key'])})
    return detail


def markdown(catalog):
    """docs/ISSUES.md, generated from the shipped catalog."""
    lines = ['# Issue catalog', '',
             'Generated from `misc/operations_issue_catalog.json` by',
             '`python3 misc/operations_issue_catalog.py --markdown`. Do not edit by hand.', '',
             'Each issue key the operations agent can raise has an entry here. The action says',
             'what happens to it:', '',
             '| Action | Meaning |', '| --- | --- |',
             '| `ignore` | Shown, but not worked on. Needs a reason. |',
             '| `handle_locally` | A named local handler fixes it without AI; after repeated failures it goes to the AI. |',
             '| `send_inhouse_ai` | Sent to the AI this unit is configured to use. |',
             '| `send_to_owner` | Nothing on the unit may fix it: goes straight to the owner with the fix below, without asking the AI. |', '',
             'An entry can also name a fix already on its way: `handled_by: nightly_upgrade` or',
             '`fixed_in_release: N`. On a unit with managed upgrades the issue then waits for it,',
             'asking nobody, and is checked again afterwards. Still there: it goes on as usual',
             '(and never waits for the same thing twice). A case already with the owner closes',
             'itself when complete fresh checks find it clear for an hour, whether an update or',
             'another repair fixed it;',
             'if it comes back within 7 days it goes straight back to the owner. A new exact',
             'catalog entry that adds reviewed evidence or a repair path gives an existing owner',
             'case one fresh automatic assessment.', '',
             'Entries may set `severity` to `critical`, `warning` or `info` (default `critical`).',
             'A warning handed to the owner stays yellow; only critical owner handoffs create',
             'the immediate-intervention indicator.', '',
             'Keys not listed here get `' + catalog['unknown_action'] + '`. An entry `category:*`',
             'covers every key in that category without an entry of its own.', '',
             '## Local catalog', '',
             'Each unit can override and extend these defaults in `' + str(LOCAL) + '`',
             '(owned by root, not writable by group or others). Upgrades never change it.',
             'An invalid local file is ignored as a whole and raises',
             '`issue_catalog:local_overlay_invalid`. Check it with',
             '`sudo python3 /usr/local/lib/tarasec-operations/operations_issue_catalog.py --check`.', '',
             '```json', json.dumps({
                 'schema': 1,
                 'roles': ['gateway'],
                 'handlers': {'narrow-ipv6-input': {
                     'argv': ['/usr/local/sbin/narrow-ipv6-input'], 'timeout': 300,
                     'description': 'Owner-tested script; gets the issue key as last argument'}},
                 'entries': {
                     'security_check:broad_vpn_ipv6_input_acceptance': {
                         'action': 'handle_locally', 'handler': 'narrow-ipv6-input',
                         'escalate_after': 2},
                     'deployment:tarasec-operations-agent.timer_not_active': {
                         'action': 'ignore', 'reason': 'Pilot: timer disabled on purpose',
                         'until': '2027-03-01'}}}, indent=2), '```', '',
             'A local entry for an existing key only needs the fields it changes. A new key',
             'needs `title`, `action` and `handling`. `roles` sets the unit\'s roles; without',
             'it the roles assigned to the daily upgrade are used. Entries can set different',
             'actions per role. `until` (YYYY-MM-DD) makes a local entry lapse back to the default.', '',
             'A handler is a fixed command run as root. It must be owned by root and not',
             'writable by group or others. It gets the issue key as its last argument. Exit 0',
             'only means the fix was attempted: the issue closes when the original check no',
             'longer finds it. Exit 75 means nothing was tried because something else is busy: it',
             'does not count as an attempt. After `escalate_after` attempts (default ' + str(DEFAULT_ESCALATE_AFTER) + ')',
             'the issue goes to the AI. Handlers do not run in inspection mode.', '',
             '`evidence` lists read-only diagnostics (at most ' + str(MAX_EVIDENCE) + ') that the worker runs',
             'itself when it selects the issue, before it asks the model for the next step.',
             'An entry can set `"evidence": []` to turn this off, and `"auto_evidence": false` in',
             'the operations agent configuration turns it off for every issue. After',
             '`escalate_after` assessments in which the model had the evidence but did not',
             'advance the issue, it goes to the paid model if one is configured, and then to',
             'an operator with the evidence and the remaining blocker.', '',
             '## Entries', '']
    for pattern, entry in catalog['entries'].items():
        lines += ['### `' + pattern + '`', '', '**' + entry['title'] + '**', '',
                  '- Action: `' + entry['action'] + '`' + (' (' + entry['reason'] + ')' if entry.get('reason') else '')]
        if entry.get('severity', 'critical') != 'critical':
            lines.append('- Severity: `' + entry['severity'] + '`')
        for role, override in entry.get('roles', {}).items():
            lines.append('- On `' + role + '`: `' + override['action'] + '`')
        if entry.get('handled_by'):
            lines.append('- Fixed by: the managed nightly upgrade (waits for it first)')
        if entry.get('fixed_in_release'):
            lines.append('- Fixed in release: ' + str(entry['fixed_in_release']) + ' (waits for it first)')
        if entry.get('source'):
            lines.append('- Raised by: ' + entry['source'])
        if entry.get('evidence'):
            lines.append('- Evidence collected first: ' + ', '.join('`' + n + '`' for n in entry['evidence'])
                         + ' (escalates after ' + str(entry.get('escalate_after', DEFAULT_ESCALATE_AFTER))
                         + ' assessments without progress)')
        lines += ['- How to fix: ' + entry['handling']]
        if entry.get('verification'):
            lines.append('- Solved when: ' + entry['verification'])
        lines.append('')
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--check', action='store_true', help='Validate the shipped and local catalog')
    parser.add_argument('--markdown', action='store_true', help='Print docs/ISSUES.md')
    parser.add_argument('--local', default=str(LOCAL))
    args = parser.parse_args()
    if args.markdown:
        print(markdown(load(local_path=None)), end='\n')
        return 0
    catalog = load(local_path=args.local, trust=root_owned)
    meta = catalog['meta']
    print('shipped catalog version', meta['shipped_version'], 'is valid')
    print('local catalog:', meta['local'] + (': ' + meta['local_error'] if meta.get('local_error') else ''))
    if meta['local'] == 'ok':
        print('local entries:', ', '.join(meta['local_entries']) or 'none')
        print('local handlers:', ', '.join(meta['local_handlers']) or 'none')
    return 1 if meta['local'] == 'invalid' else 0


if __name__ == '__main__':
    sys.exit(main())
