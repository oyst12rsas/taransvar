"""Worker-side orchestration of command approvals (docs/OPERATIONS_COMMAND_APPROVALS.md).

Order matters: the root-only record is saved before anything is mirrored to
the DB, and the DB is never trusted beyond what the record confirms.
"""
import json
import subprocess
import time
from pathlib import Path

import operations_commands as oc

BRIDGE = Path(__file__).with_name('operations_commands_bridge.pl')
TAMPER_ISSUE = {'command-tamper': 'Command approval records in the local DB were changed outside the approval path'}


def bridge(changes, runner=subprocess.run):
    result = runner(['/usr/bin/perl', str(BRIDGE)], input=json.dumps(changes), text=True,
                    capture_output=True, timeout=20)
    if result.returncode:
        raise ValueError('Command approval database unavailable')
    reply = json.loads(result.stdout)
    if not isinstance(reply, dict) or not isinstance(reply.get('rules'), list) or not isinstance(reply.get('asks'), list):
        raise ValueError('Command approval database reply malformed')
    return reply


class Registry:
    """One tick's view: authority, merged rules, record, DB asks and tamper findings."""

    def __init__(self, record_path=oc.RECORD_PATH, authority_path=oc.AUTHORITY_PATH,
                 base_path=oc.BASE_PACK_PATH, sync=bridge, now=time.time):
        self.record_path, self.sync, self.now = record_path, sync, now
        self.authority = oc.load_authority(authority_path)
        self.base = oc.load_base_pack(base_path)
        self.record = oc.load_record(record_path)
        self.rules, self.db_rules, self.db_asks, self.findings = list(self.base), [], [], []

    def save(self):
        oc.save_record(self.record, self.record_path)

    def refresh(self, changes=None):
        changes = dict(changes or {})
        changes.setdefault('rules_insert', [])
        changes['rules_insert'] = changes['rules_insert'] + [
            dict(rule, at=self.now()) for rule in self.base]
        reply = self.sync(changes)
        db_rules, findings = [], []
        for row in reply['rules']:
            try:
                rule = oc.normalize_rule({'argv': row.get('argv'), 'params': row.get('params') or {},
                                          'flag': row.get('flag')}, row.get('source') or 'local')
            except (ValueError, TypeError, AttributeError):
                findings.append(('invalid_rule_row', str(row.get('key'))[:64]))
                continue
            if rule['key'] != row.get('key'):
                findings.append(('rule_key_mismatch', str(row.get('key'))[:64]))
            db_rules.append(rule)
        self.db_rules = db_rules
        self.db_asks = [ask for ask in reply['asks'] if isinstance(ask, dict) and isinstance(ask.get('ask_id'), str)]
        # merge_rules keeps a base never from being relaxed; stricter DB flags win.
        self.rules = oc.merge_rules(self.base, db_rules)
        # Tightening in the DB (e.g. by an admin in Gatekeeper) is always accepted: drop the
        # recorded always_run, so a later flip back in the DB is not trusted.
        current = {rule['key']: rule['flag'] for rule in db_rules}
        tightened = [key for key, flag in current.items() if flag != 'always_run' and key in self.record['always_run']]
        for key in tightened:
            self.record['always_run'].pop(key)
        if tightened:
            self.save()
        findings += oc.tripwire(db_rules, self.db_asks, self.record)
        for ask in self.db_asks:
            if ask['ask_id'] not in self.record['pending'] and ask['ask_id'] not in self.record.get('approved', {}):
                findings.append(('ask_without_record', ask['ask_id']))
        self.findings = findings
        return self


def report_tamper(registry, state, observe_issues, record_event):
    """Honeypot: stay silent toward the DB, never act on it, raise a security issue."""
    if not registry.findings:
        return
    record_event({'command_tamper': registry.findings[:50]})
    state['command_tamper'] = {'checked_at': registry.now(), 'findings': registry.findings[:50]}
    observe_issues(state, 'security', TAMPER_ISSUE)


def collect_decisions(registry, record_event):
    """Verify DB decisions against the record. Returns (finish, flag_set, approved entries)."""
    now = registry.now()
    finish, flags, approved = [], [], []
    record = registry.record
    record.setdefault('approved', {})
    tampered = {ident for kind, ident in registry.findings if kind in ('pending_ask_changed', 'ask_without_record')}
    for ask_id, entry in list(record['pending'].items()):
        if now > entry['deadline']:
            record['pending'].pop(ask_id)
            finish.append({'ask_id': ask_id, 'decision': 'expired', 'outcome': 'expired', 'at': now})
            record_event({'command_ask_expired': ask_id})
    for row in registry.db_asks:
        ask_id = row['ask_id']
        if row.get('decision') in (None, 'pending'):
            continue
        if ask_id in tampered:
            continue  # never act on tampered rows; left in place for the honeypot
        entry = record['pending'].get(ask_id)
        if entry is None:
            continue
        try:
            choice = oc.verify_decision(entry, row, registry.authority, now)
        except ValueError as error:
            record['pending'].pop(ask_id)
            finish.append({'ask_id': ask_id, 'decision': 'rejected', 'outcome': str(error)[:64], 'at': now})
            record_event({'command_decision_rejected': ask_id, 'reason': str(error)})
            continue
        new_flag = oc.apply_choice(record, entry, choice)
        by = str(row.get('decided_by') or '')[:255]
        record_event({'command_decision': ask_id, 'choice': choice, 'via': row.get('decided_via'), 'by': by})
        if new_flag:
            flags.append({'key': entry['rule_key'], 'flag': new_flag, 'by': by, 'via': row.get('decided_via'), 'at': now})
        if choice in ('run', 'always_ask', 'always_run'):
            record['approved'][ask_id] = dict(entry, choice=choice, approved_at=now)
        else:
            finish.append({'ask_id': ask_id, 'outcome': 'declined' if choice == 'no' else 'blocked_never', 'at': now})
    for ask_id, entry in list(record['approved'].items()):
        if now > entry['approved_at'] + registry.authority['ask']['expires_seconds']:
            record['approved'].pop(ask_id)
            finish.append({'ask_id': ask_id, 'outcome': 'approved_but_never_quiet', 'at': now})
        else:
            approved.append(entry)
    return finish, flags, approved


def ask_for(registry, argv, rule, decision, issue_key, record_event):
    """Create (or reuse) a pending ask for a model-proposed command. Record first, then DB."""
    digest = oc.argv_sha256(argv)
    for entry in list(registry.record['pending'].values()) + list(registry.record.get('approved', {}).values()):
        if entry['argv_sha256'] == digest:
            return entry, False
    entry = oc.new_ask(registry.record, argv, rule, decision, issue_key, registry.authority, registry.now())
    registry.save()
    changes = {'asks_insert': [entry], 'proposed': [{'key': entry['rule_key'], 'at': entry['created_at']}]}
    if rule is None:
        changes['rules_insert'] = [{'key': entry['rule_key'], 'argv': entry['rule_argv'], 'params': {},
                                    'flag': 'always_ask', 'source': 'learned', 'at': entry['created_at']}]
    registry.sync(changes)
    record_event({'command_ask_created': entry['ask_id'], 'approver': entry['approver']})
    return entry, True
