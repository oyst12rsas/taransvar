"""Durable issue lifecycle from deterministic observations, never model claims."""
import hashlib
import ipaddress
import json
import re
import time
import uuid
from pathlib import Path


HISTORY_LIMIT = 200
AI_ACTION = 'send_inhouse_ai'


def ai_eligible(item):
    """Issues the issue catalog leaves to the AI; issues from before the catalog count too."""
    return item.get('action', AI_ACTION) == AI_ACTION


def event(issue, kind, now, detail):
    history = issue.setdefault('history', [])
    serial = issue.get('sequence', 0) + 1
    issue['sequence'] = serial
    history.append(dict(event_id=serial, at=now, kind=kind, detail=detail))
    # Keep the newest events only: a progress event is added on every assessment,
    # and state.json is rewritten each minute. event_id keeps counting, so
    # acknowledgements (event_id > ack) stay correct.
    del history[:-HISTORY_LIMIT]


def observe(state, category, findings, now=None, complete=True, evidence_classes=None):
    """Only call with a fresh, successful check; absent evidence is not recovery."""
    now = time.time() if now is None else now
    issues = state.setdefault('issues', {})
    for item in issues.values():  # also trims histories saved before the limit existed
        if isinstance(item.get('history'), list):
            del item['history'][:-HISTORY_LIMIT]
    for key, description in findings.items():
        identity = category + ':' + key
        evidence_class = (evidence_classes or {}).get(key, {'service': 'service_failed'}.get(category, category))
        item = issues.get(identity)
        if item is None:
            item = dict(key=identity, description=description, discovered_at=now,
                        status='open', next_action_at=now, commands=[], verification=category,
                        history=[], sequence=0, incarnation=uuid.uuid4().hex)
            issues[identity] = item
            event(item, 'discovered', now, description)
        elif item['status'] == 'solved':
            same_evidence = item.get('evidence_class') == evidence_class
            flapping = (same_evidence and isinstance(item.get('solved_at'), (int, float))
                        and 0 <= now - item['solved_at'] <= state.get('issue_flap_window_seconds', 86400))
            item.update(status='open', solved_at=None, next_action_at=now)
            if flapping:
                if not item.get('flapping'):
                    event(item, 'flapping', now, description)
                item['flapping'] = True
            else:
                item.pop('flapping', None)
                event(item, 'reopened', now, description)
        if item.get('evidence_class') != evidence_class:
            item.pop('flapping', None)
        if not item.get('seen_count'):
            item['first_seen_at'] = item.get('discovered_at', now)
        item.update(topic_key=identity, evidence_class=evidence_class, description=description,
                    seen_count=item.get('seen_count', 0) + 1, last_seen_at=now,
                    checked_at=now, verification_checked_at=now)
    for identity, item in issues.items():
        if not complete or not identity.startswith(category + ':') or identity.split(':', 1)[1] in findings:
            continue
        item['verification_checked_at'] = now
        if item['status'] != 'solved':
            item.update(status='solved', solved_at=now, checked_at=now, verification_checked_at=now, next_action_at=None,
                        blocker=None)
            if not item.get('flapping'):
                event(item, 'verified_solved', now, 'Fresh ' + category + ' check no longer detects the issue.')


def fingerprint(item, fix_rev):
    return hashlib.sha256(json.dumps([item['key'], item['evidence_class'], fix_rev],
                                    separators=(',', ':')).encode()).hexdigest()


def shadowed_loopback_findings(run):
    """Addresses on lo that lie inside a network another interface is attached to.

    Such an address belongs to some other host on that network (for example a
    VPN peer, left behind by a test fixture). The kernel then treats that
    host's packets as spoofed and routes replies to itself, so the host loses
    SSH and every other connection to this node. Intentional loopback service
    addresses outside attached networks are not reported. None = no evidence.
    """
    try:
        result = run(['ip', '-j', 'address', 'show'], 10)
        rows = json.loads(result['output']) if result.get('exit_code') == 0 else None
    except (OSError, ValueError, KeyError):
        return None
    if not isinstance(rows, list):
        return None
    networks, loopback = [], []
    for row in rows:
        for entry in row.get('addr_info', []) if isinstance(row, dict) else []:
            try:
                interface = ipaddress.ip_interface(f"{entry['local']}/{entry['prefixlen']}")
            except (KeyError, TypeError, ValueError):
                continue
            if row.get('ifname') == 'lo':
                loopback.append(interface.ip)
            elif interface.network.num_addresses > 1 and not interface.ip.is_link_local:
                networks.append((row.get('ifname'), interface.network))
    findings = {}
    for address in loopback:
        for name, network in networks:
            if address.version == network.version and address in network:
                findings[str(address)] = (f'Address {address} on lo is inside {network} on {name}: '
                                          'that host cannot connect to this node')
                break
    return findings


SECURITY_SNAPSHOT = Path('/var/lib/tarasec/agent-status.json')


def security_check_findings(now, path=SECURITY_SNAPSHOT, max_age=1800, require_root=True):
    """Server manager findings as issue findings, or None without a fresh, root-owned assessment.

    None means "no evidence", so callers must not treat it as recovery.
    """
    try:
        info = path.stat()
        if (require_root and info.st_uid != 0) or info.st_mode & 0o022:
            return None
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    checked = data.get('checked_at') if isinstance(data, dict) else None
    protection = data.get('ssh_protection') if isinstance(data, dict) else None
    if (not isinstance(checked, (int, float)) or not 0 <= now - checked <= max_age
            or not isinstance(protection, dict) or not isinstance(protection.get('findings'), list)):
        return None
    findings = {}
    for text in protection['findings'][:20]:
        if isinstance(text, str) and text.strip():
            key = re.sub(r'[^a-z0-9]+', '_', text.lower()).strip('_')[:64]
            findings[key] = 'Server manager: ' + text.strip()[:200]
    return findings


def progress(state, now=None):
    now = time.time() if now is None else now
    status = state.get('status')
    if status in ('inspecting', 'diagnosing', 'monitoring', 'resource_attention'):
        return
    decision = state.get('issue_decision', {})
    result = state.get('last_action_result', {})
    detail = {'assessment_at': state.get('last_model_attempt_at'), 'worker_status': status, 'blocker': state.get('error_detail') or state.get('decision_feedback'),
              'action': decision.get('action'), 'exit_code': result.get('exit_code'),
              'next_check': 'Continue repair or verify with fresh ' + ', '.join(sorted({i.get('verification', '') for i in state.get('issues', {}).values() if i['status'] != 'solved'}))}
    # The selected issue is part of the fingerprint: two issues can end with the
    # same outcome text (an escalation makes no model call and keeps the time).
    digest = hashlib.sha256(json.dumps(dict(detail, issue=state.get('active_issue_key')),
                                       sort_keys=True).encode()).hexdigest()
    for item in state.get('issues', {}).values():
        if item['status'] == 'solved' or item.get('progress_fingerprint') == digest or not ai_eligible(item):
            continue
        selected = state.get('active_issue_key') in (None, item['key'])
        item['progress_fingerprint'] = digest
        if not selected and item.get('fingerprint'):
            continue
        if not selected:
            # Another issue's assessment is not an attempt or a retry delay here.
            event(item, 'progress', now, dict(worker_status=status, action='other_issue'))
            continue
        item['status'] = ('verification_pending' if selected and status in ('command_executed', 'procedure_ok', 'resource_ok') and result.get('read_only') is not True
                          else 'blocked' if status in ('blocked', 'model_stalled', 'model_budget_deferred', 'command_failed', 'procedure_failed',
                                             'needs_escalation', 'escalation_budget_deferred',
                                             'command_blocked_by_owner', 'command_approval_unavailable')
                          else 'pending')
        item['checked_at'] = now
        item['blocker'] = detail['blocker'] or (status if item['status'] == 'blocked' else None)
        item['next_action_at'] = now + (3600 if status in ('model_budget_deferred', 'needs_escalation',
                                                           'escalation_budget_deferred') else 900)
        # Commands stay local: model argv may contain sensitive data.
        if selected and decision.get('argv'):
            item['commands'] = decision['argv']
        event(item, 'progress', now, detail)


def report(state, acknowledgements=None):
    if acknowledgements is None:
        try:
            acknowledgements = json.loads(Path('/var/lib/tarasec-operations/issue-ack.json').read_text())
        except (OSError, ValueError):
            acknowledgements = {}
    if not isinstance(acknowledgements, dict):
        acknowledgements = {}
    result = []
    for item in state.get('issues', {}).values():
        public = {k: v for k, v in item.items() if k not in ('commands', 'progress_fingerprint', 'history')}
        ack = acknowledgements.get(item.get('incarnation'), 0)
        if isinstance(ack, str) and ack.isascii() and ack.isdigit() and len(ack) <= 20:
            ack = int(ack)
        ack = ack if isinstance(ack, int) and not isinstance(ack, bool) else 0
        public['history'] = [e for e in item.get('history', []) if e['event_id'] > ack][:16]
        public['status_explanation'] = {
            'open': 'Discovered; no repair result has been recorded.',
            'pending': 'Still unresolved; awaiting the next permitted repair or check.',
            'blocked': 'Progress is blocked; the recorded reason must be addressed.',
            'verification_pending': 'An action returned success; recovery has not yet been verified.',
            'solved': 'A fresh check no longer detected this condition.'}.get(item['status'], 'Unknown lifecycle state.')
        public['verification_needed'] = {
            'service': 'Recheck ' + item['key'].split(':', 1)[1] + ' and confirm it is no longer failed.',
            'reboot': 'Complete an authorized reboot and pass the post-boot checks.',
            'deployment': 'Repeat deployment inventory and confirm this component is present and correctly configured.',
            'resource': 'Measure resources again and confirm the configured pressure threshold is clear.',
            'security_check': 'Wait for the next server manager assessment and confirm it no longer reports the finding.',
            'upgrade_task': 'Wait for the next daily upgrade run and confirm it no longer withholds the task.',
            'issue_catalog': 'Fix the local issue catalog and confirm the next agent run loads it.'}.get(item.get('verification'), 'Repeat the original check.')
        if item.get('verification') == 'manual':
            public['verification_needed'] = 'A server administrator must repeat the reported check and record the observed result in Gatekeeper → Report an issue.'
        if item.get('verification') == 'reboot':
            public['maintenance_blockers'] = state.get('reboot', {}).get('blockers', [])
            public['maintenance_status'] = state.get('reboot', {}).get('status')
        public['last_attempt'] = next((e['detail'] for e in reversed(item.get('history', [])) if e['kind'] == 'progress'), None)
        public['command_executable'] = item.get('commands', [None])[0] if item.get('commands') else None
        result.append(public)
    return sorted(result, key=lambda x: (not bool(x['history']), x['status'] == 'solved', x['discovered_at']))[:64]
