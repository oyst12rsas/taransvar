"""Command approvals: rule matching, approver routing, root-only record and tripwire.

Design: docs/OPERATIONS_COMMAND_APPROVALS.md. This module never executes
commands. It decides whether a model-proposed argv may run now, must be
asked about, or is blocked, and it verifies decisions recorded in the
local DB against the worker's own root-only record.
"""
import hashlib
import json
import os
import re
import stat
import time
import uuid
from pathlib import Path

FLAGS = ('always_run', 'always_ask', 'never')
STRICTNESS = {'always_run': 0, 'always_ask': 1, 'never': 2}
CHOICES = ('no', 'run', 'always_ask', 'always_run', 'never')
ROLES = ('ai', 'soc', 'operator')
AI_CHOICES = ('run', 'no')  # the AI never changes rules
RANK = {'ai': 0, 'soc': 1, 'operator': 2}
AUTHORITY_PATH = Path('/etc/tarasec/operations-commands.json')
BASE_PACK_PATH = Path(__file__).with_name('operations-rules') / 'base.json'
RECORD_PATH = Path('/var/lib/tarasec-operations/command-record.json')
SOC_PACK_DIR = Path('/etc/tarasec/operations-rules/soc')
PACK_NAME = re.compile(r'^[a-z0-9][a-z0-9-]{0,31}$')
PLACEHOLDER = re.compile(r'^\{([a-z][a-z0-9_]{0,31}|\*)\}$')
DEFAULT_AUTHORITY = {
    'ask': {'default_approver': 'operator', 'overrides': [], 'ai_delay_seconds': 600, 'expires_seconds': 3600},
    'roles': {'operator': {'channels': ['gatekeeper']}},
    'channels': {'gatekeeper': {'trust': 'unverified', 'choices': ['no', 'never', 'run', 'always_ask']}},
}


def argv_sha256(argv):
    digest = hashlib.sha256()
    for element in argv:
        digest.update(element.encode('utf-8') + b'\x00')
    return digest.hexdigest()


def rule_key(template, params):
    canonical = json.dumps({'argv': template, 'params': params or {}}, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _validate_template(template, params, allow_tail):
    if not isinstance(template, list) or not 1 <= len(template) <= 64:
        raise ValueError('Rule argv template must be a list of 1-64 strings')
    if not isinstance(params, dict):
        raise ValueError('Rule params must be an object')
    names = set()
    for index, element in enumerate(template):
        if not isinstance(element, str) or not element or '\x00' in element or len(element) > 4096:
            raise ValueError('Rule argv elements must be nonempty strings')
        match = PLACEHOLDER.match(element)
        if index == 0 and (match or not element.startswith('/')):
            raise ValueError('Rule executable must be a literal absolute path')
        if match and match[1] == '*':
            if not allow_tail or index != len(template) - 1:
                raise ValueError('{*} is allowed only as the last element of never rules and overrides')
        elif match:
            if match[1] not in params:
                raise ValueError('Placeholder without a params pattern')
            names.add(match[1])
    for name, pattern in params.items():
        if name not in names or not isinstance(pattern, str) or len(pattern) > 512:
            raise ValueError('Unused or invalid params pattern')
        re.compile(pattern)


def normalize_rule(raw, source):
    if not isinstance(raw, dict):
        raise ValueError('Rule must be an object')
    template, params, flag = raw.get('argv'), raw.get('params', {}), raw.get('flag')
    if flag not in FLAGS:
        raise ValueError('Rule flag must be always_run, always_ask or never')
    _validate_template(template, params, allow_tail=flag == 'never')
    return {'key': rule_key(template, params), 'argv': list(template), 'params': dict(params),
            'flag': flag, 'source': source}


def _element_matches(element, value, params):
    match = PLACEHOLDER.match(element)
    if not match:
        return element == value
    return re.fullmatch(params[match[1]], value) is not None


def template_matches(template, params, argv):
    if template and template[-1] == '{*}':
        head = template[:-1]
        return len(argv) >= len(head) and all(_element_matches(e, v, params) for e, v in zip(head, argv))
    return len(template) == len(argv) and all(_element_matches(e, v, params) for e, v in zip(template, argv))


def specificity(template):
    literal = sum(1 for element in template if not PLACEHOLDER.match(element))
    tail = 1 if template and template[-1] == '{*}' else 0
    return (literal, -tail, len(template))


def best_match(entries, argv, flag_of=lambda entry: entry['flag']):
    """Most specific matching entry; ties go to the stricter flag."""
    matches = [entry for entry in entries if template_matches(entry['argv'], entry.get('params', {}), argv)]
    if not matches:
        return None
    return max(matches, key=lambda entry: (specificity(entry['argv']), STRICTNESS.get(flag_of(entry), 0)))


def _trusted_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'r', encoding='utf-8') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Command approval file must be root-owned and not group/world writable')
        text = source.read(1048577)
    if len(text) > 1048576:
        raise ValueError('Command approval file too large')
    return json.loads(text)


def load_authority(path=AUTHORITY_PATH):
    """Owner's root-only settings: who is asked, roles, channels. Defaults if absent."""
    raw = _trusted_file(path) if Path(path).exists() else DEFAULT_AUTHORITY
    if not isinstance(raw, dict):
        raise ValueError('Command approval authority must be an object')
    ask = dict(DEFAULT_AUTHORITY['ask'], **(raw.get('ask') or {}))
    if ask['default_approver'] not in ROLES:
        raise ValueError('default_approver must be ai, soc or operator')
    for name in ('ai_delay_seconds', 'expires_seconds'):
        if not isinstance(ask[name], int) or isinstance(ask[name], bool) or not 0 <= ask[name] <= 7 * 86400:
            raise ValueError('Invalid ' + name)
    if ask['expires_seconds'] < 60:
        raise ValueError('expires_seconds must be at least 60')
    overrides = []
    for item in ask.get('overrides') or []:
        if not isinstance(item, dict) or item.get('approver') not in ROLES:
            raise ValueError('Override needs match and approver ai, soc or operator')
        _validate_template(item.get('match'), item.get('params', {}), allow_tail=True)
        overrides.append({'argv': item['match'], 'params': item.get('params', {}), 'approver': item['approver']})
    ask['overrides'] = overrides
    roles = raw.get('roles') if 'roles' in raw else DEFAULT_AUTHORITY['roles']
    channels = raw.get('channels') if 'channels' in raw else DEFAULT_AUTHORITY['channels']
    if not isinstance(roles, dict) or not isinstance(channels, dict):
        raise ValueError('roles and channels must be objects')
    for name, channel in channels.items():
        if (not isinstance(channel, dict) or channel.get('trust') not in ('verified', 'unverified')
                or not isinstance(channel.get('choices', list(CHOICES)), list)
                or any(choice not in CHOICES for choice in channel.get('choices', CHOICES))):
            raise ValueError('Invalid channel ' + str(name))
        if channel['trust'] == 'unverified' and 'always_run' in channel.get('choices', CHOICES):
            raise ValueError('Always run requires a verified channel')
    for name, role in roles.items():
        if name not in ROLES or not isinstance(role, dict) or not isinstance(role.get('channels', []), list):
            raise ValueError('Invalid role ' + str(name))
    soc_packs = {}
    for name, spec in (raw.get('soc_packs') or {}).items():
        if (not PACK_NAME.match(str(name)) or not isinstance(spec, dict)
                or not re.fullmatch(r'[a-f0-9]{64}', str(spec.get('key', '')))
                or not isinstance(spec.get('may_set_always_run', False), bool)):
            raise ValueError('soc_packs entries need a pack name, a 64-hex Ed25519 key and a boolean may_set_always_run')
        soc_packs[name] = {'key': spec['key'], 'may_set_always_run': spec.get('may_set_always_run', False)}
    return {'ask': ask, 'roles': roles, 'channels': channels, 'soc_packs': soc_packs}


def load_base_pack(path=BASE_PACK_PATH):
    raw = json.loads(Path(path).read_text())
    if not isinstance(raw, dict) or not isinstance(raw.get('rules'), list):
        raise ValueError('Base rule pack must contain a rules list')
    rules = [normalize_rule(rule, 'base') for rule in raw['rules']]
    if any(rule['flag'] == 'always_run' for rule in rules):
        raise ValueError('The base pack may not grant always_run; only a verified operator can')
    return rules


def merge_rules(base, local):
    """Local rules replace base rules with the same key; a base never cannot be relaxed. (See layer_rules.)"""
    merged = {rule['key']: rule for rule in base}
    for rule in local:
        old = merged.get(rule['key'])
        if old and old['source'] == 'base' and old['flag'] == 'never' and rule['flag'] != 'never':
            continue
        merged[rule['key']] = rule
    return list(merged.values())


def pack_rules(pack, delegation):
    """Rules and approver overrides from a verified SOC pack. Undelegated always_run becomes always_ask."""
    rules = []
    for raw in pack['rules']:
        rule = normalize_rule(raw, 'soc')
        if rule['flag'] == 'always_run' and not delegation.get('may_set_always_run'):
            rule['flag'] = 'always_ask'
        rule['pack'] = pack['pack']
        rules.append(rule)
    overrides = []
    for item in (pack.get('overrides') or []):
        if not isinstance(item, dict) or item.get('approver') not in ROLES:
            raise ValueError('Pack override needs match and approver')
        _validate_template(item.get('match'), item.get('params', {}), allow_tail=True)
        overrides.append({'argv': item['match'], 'params': item.get('params', {}), 'approver': item['approver']})
    return rules, overrides


def stricter(a, b):
    return a if STRICTNESS[a] >= STRICTNESS[b] else b


def layer_rules(base, soc_lists, db_rules):
    """Base < SOC packs < local DB. A SOC rule replaces a base rule unless the base says never;
    for any rule a pack defines, the DB can only make it stricter."""
    packed = {rule['key']: dict(rule) for rule in base}
    for rules in soc_lists:
        for rule in rules:
            old = packed.get(rule['key'])
            if old is None or (old['source'] == 'base' and old['flag'] != 'never'):
                packed[rule['key']] = dict(rule)
            elif old['source'] == 'soc':
                packed[rule['key']] = dict(rule, flag=stricter(old['flag'], rule['flag']))
    result = dict(packed)
    for rule in db_rules:
        pack = packed.get(rule['key'])
        result[rule['key']] = dict(pack, flag=stricter(pack['flag'], rule['flag'])) if pack else rule
    return list(result.values())


def approver_for(authority, argv):
    """Owner overrides first, then overrides from accepted SOC packs, then the default."""
    for overrides in (authority['ask']['overrides'], authority.get('pack_overrides', [])):
        override = best_match(overrides, argv, flag_of=lambda entry: 'always_ask')
        if override:
            return override['approver']
    return authority['ask']['default_approver']


def channel_choices(authority, approver):
    """Choices each channel may offer for an ask routed to this approver role."""
    result = {}
    for name, channel in authority['channels'].items():
        allowed = [role for role, spec in authority['roles'].items()
                   if name in spec.get('channels', []) and RANK[role] >= RANK[approver]]
        if allowed:
            result[name] = [c for c in channel.get('choices', CHOICES)
                            if c != 'always_run' or (channel['trust'] == 'verified' and 'operator' in allowed)]
    return result


# ---- root-only record --------------------------------------------------------

def load_record(path=RECORD_PATH):
    if not Path(path).exists():
        return {'pending': {}, 'always_run': {}}
    record = json.loads(Path(path).read_text())
    record.setdefault('pending', {})
    record.setdefault('always_run', {})
    return record


def save_record(record, path=RECORD_PATH):
    path = Path(path)
    temp = path.with_suffix('.tmp')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as target:
        json.dump(record, target, sort_keys=True)
        target.flush()
        os.fsync(target.fileno())
    os.replace(temp, path)


def evaluate(argv, rules, record):
    """Return (verdict, rule) with verdict in never | run | ask. Unknown commands are asked."""
    rule = best_match(rules, argv)
    if rule is None:
        return 'ask', None
    if rule['flag'] == 'never':
        return 'never', rule
    if rule['flag'] == 'always_run':
        recorded = record['always_run'].get(rule['key'])
        if recorded and recorded.get('argv') == rule['argv'] and recorded.get('params', {}) == rule.get('params', {}):
            return 'run', rule
        return 'ask', rule  # DB says always_run without the root record: never trusted (tripwire reports it)
    return 'ask', rule


def new_ask(record, argv, rule, decision, issue_key, authority, now=None):
    """Write the pending ask to the root record first; the caller then mirrors it to the DB."""
    now = time.time() if now is None else now
    approver = approver_for(authority, argv)
    ask_id = str(uuid.uuid4())
    template = rule['argv'] if rule else list(argv)
    params = rule.get('params', {}) if rule else {}
    entry = {'ask_id': ask_id, 'argv': list(argv), 'argv_sha256': argv_sha256(argv),
             'rule_key': rule['key'] if rule else rule_key(template, params),
             'rule_argv': template, 'rule_params': params, 'new_rule': rule is None,
             'approver': approver, 'choices': channel_choices(authority, approver),
             'issue_key': issue_key, 'reason': decision['reason'][:4000],
             'expected_result': decision['expected_result'][:4000],
             'recovery_plan': decision['recovery_plan'][:4000],
             'created_at': now, 'deadline': now + authority['ask']['expires_seconds'],
             'ai_after': now + authority['ask']['ai_delay_seconds'] if approver == 'ai' else None}
    record['pending'][ask_id] = entry
    return entry


MAINTENANCE_QUESTION = ['/usr/local/lib/tarasec-operations/owner-choice', 'core-upgrades']


def verify_decision(entry, row, authority, now=None):
    """Return the accepted choice, or raise ValueError with a fixed reason."""
    now = time.time() if now is None else now
    if row.get('argv_sha256') != entry['argv_sha256'] or row.get('approver') != entry['approver']:
        raise ValueError('Ask changed in the DB')
    if now > entry['deadline']:
        raise ValueError('Ask expired')
    choice, via = row.get('decision'), row.get('decided_via')
    if entry['argv'] == MAINTENANCE_QUESTION:
        if (via != 'gatekeeper' or choice not in ('run', 'no')
                or choice not in channel_choices(authority, entry['approver']).get(via, [])):
            raise ValueError('Maintenance choice requires an allowed Gatekeeper answer')
    if entry.get('manual_review') and (via == 'ai' or choice not in ('no', 'run')):
        raise ValueError('Reopened ask requires a manual one-time decision')
    if via == 'ai':
        # The worker asks the AI itself and stores the verdict in the root record before
        # writing the DB; a DB row claiming an AI decision must match that verdict.
        if entry['approver'] != 'ai' or choice not in AI_CHOICES or entry.get('ai_verdict') != choice:
            raise ValueError('AI decision not confirmed by the record')
        return choice
    channel = authority['channels'].get(via)
    if choice not in CHOICES or channel is None:
        raise ValueError('Unknown choice or channel')
    roles = [role for role, spec in authority['roles'].items()
             if via in spec.get('channels', []) and RANK[role] >= RANK[entry['approver']]]
    if not roles:
        raise ValueError('Channel not allowed for this approver')
    if choice not in channel.get('choices', CHOICES):
        raise ValueError('Choice not allowed on this channel')
    if choice == 'always_run' and (channel['trust'] != 'verified' or 'operator' not in roles):
        raise ValueError('Always run requires an operator on a verified channel')
    return choice


def apply_choice(record, entry, choice):
    """Update the root record for an accepted choice; returns the new rule flag or None."""
    record['pending'].pop(entry['ask_id'], None)
    if choice == 'always_run':
        record['always_run'][entry['rule_key']] = {'argv': entry['rule_argv'], 'params': entry['rule_params']}
        return 'always_run'
    if choice == 'never':
        record['always_run'].pop(entry['rule_key'], None)
        return 'never'
    if choice == 'always_ask':
        record['always_run'].pop(entry['rule_key'], None)
        return 'always_ask'
    return None


def tripwire(db_rules, db_asks, record):
    """Fixed findings when the DB is looser than, or differs from, the root record."""
    findings = []
    by_key = {rule['key']: rule for rule in db_rules}
    for rule in db_rules:
        if rule['flag'] == 'always_run':
            recorded = record['always_run'].get(rule['key'])
            if recorded is None:
                findings.append(('always_run_without_record', rule['key']))
            elif recorded.get('argv') != rule['argv'] or recorded.get('params', {}) != rule.get('params', {}):
                findings.append(('always_run_rule_changed', rule['key']))
    for key in record['always_run']:
        if key not in by_key:
            findings.append(('recorded_rule_deleted', key))
    asks = {row['ask_id']: row for row in db_asks}
    for ask_id, entry in record['pending'].items():
        row = asks.get(ask_id)
        if row is None:
            continue  # not yet mirrored, or mirrored on the next sync
        if (row.get('argv_sha256') != entry['argv_sha256'] or row.get('approver') != entry['approver']
                or row.get('argv') != entry['argv']):
            findings.append(('pending_ask_changed', ask_id))
    return findings
