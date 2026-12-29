"""Import local admin reports without treating their text as authority."""
import json
import re
import subprocess
from pathlib import Path
from operations_issues import event, report, settle


def ingest(state, rows, now):
    issues = state.setdefault('issues', {})
    for row in rows:
        if not isinstance(row, dict) or not re.fullmatch(r'manual:[a-f0-9]{32}', row.get('issue_key', '')):
            continue
        key = row['issue_key']
        item = issues.get(key)
        if item is None:
            if row['status'] == 'solved':
                continue
            item = dict(key=key, incarnation=key.split(':')[1], description=row['description'],
                        discovered_at=float(row['discovered_at']), last_seen_at=now, checked_at=now,
                        status='open', next_action_at=now, commands=[], verification='manual',
                        history=[], sequence=0)
            issues[key] = item
            event(item, 'discovered', item['discovered_at'], row['description'])
        if row['status'] == 'solved' and item['status'] != 'solved':
            item.update(status='solved', solved_at=float(row['solved_at']), checked_at=now,
                        next_action_at=None, blocker=None)
            event(item, 'admin_verified_solved', now, 'Server administrator recorded a fresh verification check in Gatekeeper.')


def sync(state, now):
    bridge = Path(__file__).with_name('operations_manual_issues.pl')
    # Bounded, acknowledged replay to the local DB, independent of central delivery.
    items = report(state, state.get('local_issue_ack', {}))
    try:
        result = subprocess.run(['/usr/bin/perl', str(bridge)], input=json.dumps(items),
                                text=True, capture_output=True, timeout=15)
        if result.returncode:
            raise ValueError('Local issue database unavailable')
        response = json.loads(result.stdout)
        if not isinstance(response, dict) or not isinstance(response.get('issues'), list) or not isinstance(response.get('acknowledgements'), dict):
            raise ValueError('Invalid local issue response')
        ingest(state, response['issues'], now)
        for key in response.get('settle', []) if isinstance(response.get('settle'), list) else []:
            # Gatekeeper settles a case the owner has. A request still listed after that case
            # was found again belongs to the old incarnation, not to the new open one.
            item = state.get('issues', {}).get(key) if isinstance(key, str) and len(key) <= 255 else None
            if isinstance(item, dict) and item.get('status') == 'with_owner':
                settle(state, key, now, 'Settled by the owner in Gatekeeper.')
        acknowledgements = state.setdefault('local_issue_ack', {})
        for incarnation, serial in response['acknowledgements'].items():
            if re.fullmatch(r'[a-f0-9]{32}', incarnation) and isinstance(serial, int) and not isinstance(serial, bool) and serial > 0:
                acknowledgements[incarnation] = max(acknowledgements.get(incarnation, 0), serial)
        state.pop('manual_issue_sync_error', None)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        state['manual_issue_sync_error'] = 'Local issue history synchronization unavailable; inspect the local database and bridge installation.'
