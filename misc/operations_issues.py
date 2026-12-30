"""Durable issue lifecycle from deterministic observations, never model claims."""
import hashlib
import ipaddress
import json
import re
import stat
import subprocess
import time
import uuid
from pathlib import Path


HISTORY_LIMIT = 200
# The issue list travels in the minute status report, which central and local
# servers store in TEXT columns (64 KiB). Without a receipt (a DB server reports
# only to itself) unacknowledged history never shrinks, so the report is bounded
# here: history beyond the budget is sent after the earlier events are receipted.
REPORT_HISTORY_BYTES = 12000
REPORT_ISSUE_BYTES = 40000
AI_ACTION = 'send_inhouse_ai'
# Every case ends solved or with the owner (a human). "with_owner": the AI could
# not take it further, so it is the owner's. A fresh complete check that stays
# clear for an hour closes it automatically.
# Owner rule (2026-12-22): the AI is there to fix errors, and a fix made in the
# repository should reach every demo unit. So after each upgrade that installs new
# TaraSec code (a new release, or new source revisions of its components), the AI
# gets one fresh attempt at every case that is with the owner and still detected
# (production units only if the operator opts in). Relevant new repair inputs also
# qualify once per distinct change. The case stays with the owner
# meanwhile (no new handover, no new alert); commands still go through command
# approvals and rule packs.
# "settled": the owner marked an active issue settled. If it returns, it is a
# new issue with a new incarnation and its own history.
OWNER_STATES = ('with_owner', 'settled')
CLOSED_STATES = ('solved', 'settled')
# Owner rule: every assessment of an issue ends in a fix (verified by a fresh check),
# a request for one more check, or escalation. A "report" fixes nothing, so it is an
# escalation. Complex issues may take many assessments, but each must bring something
# new; going round in circles goes to the owner.
NO_PROGRESS_LIMIT = 2       # assessments in a row that try nothing new
AI_ROUND_CEILING = 10       # safety net: a person looks after this many, progress or not
AI_REPORT_LIMIT = 1         # a "report" on the selected issue hands it over
NO_MODEL_CALL = ('model_budget_deferred', 'escalation_budget_deferred')
# Outcomes of a finished assessment of the selected issue; other statuses are not a round.
ASSESSED = ('reported', 'needs_escalation', 'model_stalled', 'blocked', 'command_failed', 'procedure_failed',
            'resource_failed', 'command_executed', 'procedure_ok', 'resource_ok', 'command_blocked_by_owner',
            'command_approval_unavailable', 'awaiting_approval', 'deferred_activity_or_unknown')
OWNER_WAIT = ('awaiting_approval', 'command_running')   # someone else must act first
# Rounds that wait for others or for quiet time: neither progress nor circling.
NEUTRAL = OWNER_WAIT + ('deferred_activity_or_unknown',)
# Outcomes where a step really ran on the node.
ACTED = ('command_executed', 'command_failed', 'procedure_ok', 'procedure_failed', 'resource_ok', 'resource_failed')
TRIED_LIMIT = 64
WAITING_FOR_RESULT = ('command_executed', 'procedure_ok', 'resource_ok', 'awaiting_approval',
                      'deferred_activity_or_unknown', 'command_running')


def ai_eligible(item):
    """Issues the issue catalog leaves to the AI; issues from before the catalog count too.

    Settled issues are never the AI's. Issues with the owner are the AI's again only
    while mark_owner_retries() allows it.
    """
    if item.get('action', AI_ACTION) != AI_ACTION or item.get('status') == 'settled':
        return False
    return item.get('status') != 'with_owner' or item.get('ai_retry') is True


def changed_retry_inputs(item, current, reset=False):
    """Remember digests only. Cache expiry and reappearance are not new evidence."""
    if reset:
        item.pop('owner_inputs', None)
    baseline = 'owner_inputs' not in item
    seen = item.setdefault('owner_inputs', {})
    changed = []
    for key, value in current.items():
        # A tighter rule cannot give the operator a new repair capability.
        if key == 'permission':
            rank = {'never': 0, 'ask': 1, 'run': 2}[value]
            previous = seen.get(key)
            if previous is None or rank > previous:
                seen[key] = rank
                if previous is not None:
                    changed.append(key)
            continue
        digest = hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:24]
        prior = seen.setdefault(key, [])
        if digest in prior or len(prior) >= 8:
            continue
        if not baseline and (prior or key.startswith('evidence:')):
            changed.append(key)
        prior.append(digest)
    return changed


def mark_owner_retries(state, now, allowed, inputs=None):
    """One attempt per upgrade or distinct issue-specific change, with ownership retained."""
    facts = state.get('update_facts') or {}
    release = facts.get('release') if type(facts.get('release')) is int else None
    code = facts.get('installed_code') if isinstance(facts.get('installed_code'), str) else None
    installed = None if release is None and code is None else str(release) + ':' + str(code)
    for item in state.get('issues', {}).values():
        if item.get('status') != 'with_owner':
            item.pop('ai_retry', None)
            continue
        if not allowed or item.get('action', AI_ACTION) != AI_ACTION or item.get('detected') is False:
            if item.pop('ai_retry', None):
                item['next_action_at'] = None
            continue
        known = item.pop('owner_release', None) if installed else None
        known = item.get('owner_code') or (str(known) + ':' + str(code) if type(known) is int else None)
        upgraded = False
        if installed is not None:
            # A missing component hash is not an upgrade. Keep the previous
            # baseline through partial inventory reads.
            old_release, _, old_code = (known or 'None:None').partition(':')
            upgraded = ((release is not None and old_release != 'None' and str(release) != old_release)
                        or (code is not None and old_code != 'None' and code != old_code))
            item['owner_code'] = ((str(release) if release is not None else old_release) + ':' +
                                  (code if code is not None else old_code))
        if upgraded and item.pop('catalog_escalated', None):
            # The upgrade may have improved the local repair: it goes first again, before the AI.
            for field in ('local_attempts', 'local_attempted_at', 'ai_retry'):
                item.pop(field, None)
            event(item, 'local_retry_after_upgrade', now, {'release': release})
            continue
        changed = changed_retry_inputs(item, inputs(item), upgraded) if inputs else []
        if item.get('ai_retry') or not (upgraded or changed):
            continue
        _reset_attempt(item)
        item.pop('progress_fingerprint', None)
        item.pop('ai_tried', None)
        item.update(ai_retry=True, next_action_at=now)
        if upgraded:
            event(item, 'ai_retry_after_upgrade', now, {'release': release})
        else:
            event(item, 'ai_retry_inputs_changed', now, {'changed': changed})


def _reset_attempt(item):
    import operations_evidence
    for field in ('ai_rounds', 'ai_reports', 'ai_idle_rounds'):
        item.pop(field, None)
    operations_evidence.forget(item)


def end_owner_retry(item, now, reason):
    """A retry on an owner case ended without a fix: it stays with the owner until another material change."""
    _reset_attempt(item)
    item.pop('ai_retry', None)
    item['next_action_at'] = None
    event(item, 'ai_retry_ended', now, {'reason': str(reason)[:600]})


def new_issue(identity, description, now, category, note=None):
    item = dict(key=identity, description=description, discovered_at=now,
                status='open', next_action_at=now, commands=[], verification=category,
                history=[], sequence=0, incarnation=uuid.uuid4().hex)
    event(item, 'discovered', now, note or description)
    return item


def hand_to_owner(item, now, reason, detail=None):
    """The AI is done with this case: it belongs to the owner while still detected."""
    reason = str(reason or 'The AI could not take this further.')[:1000]
    item.update(status='with_owner', handed_at=now, owner_note=reason, blocker=reason,
                next_action_at=None, detected=item.get('detected', True))
    # Establish the new baseline on the next eligible tick.
    _reset_attempt(item)
    for field in ('ai_retry', 'owner_release', 'owner_code', 'owner_inputs'):
        item.pop(field, None)
    event(item, 'handed_to_owner', now, dict(detail or {}, reason=reason))


def settle(state, key, now=None, note=''):
    """The owner marks an issue settled. Returns False when there is no open issue with that key."""
    now = time.time() if now is None else now
    item = state.get('issues', {}).get(key)
    if not isinstance(item, dict) or item.get('status') in CLOSED_STATES:
        return False
    item.update(status='settled', settled_at=now, next_action_at=None, blocker=None, checked_at=now)
    event(item, 'owner_settled', now, {'note': str(note or 'Settled by the owner.')[:600]})
    if state.get('active_issue_key') == key:
        state.pop('active_issue_key', None)
    return True


def owner_cases(state):
    """Issues waiting for the owner, oldest first."""
    return sorted((item for item in state.get('issues', {}).values() if item.get('status') == 'with_owner'),
                  key=lambda item: (item.get('handed_at', 0), item['key']))


def round_steps(state):
    """Fingerprints of what this assessment tried: steps that ran, and diagnostics it collected.

    Hashes only (argv may hold sensitive data). A step counts once per issue: trying
    it again, or collecting the same diagnostic again, is not progress.
    """
    steps = []
    if state.get('status') in ACTED:
        decision = state.get('issue_decision') or {}
        result = state.get('last_action_result') or {}
        step = dict(action=decision.get('action') or result.get('action'), argv=decision.get('argv'),
                    procedure=decision.get('procedure'), operation=result.get('operation'))
        steps.append('step:' + hashlib.sha256(json.dumps(step, sort_keys=True).encode()).hexdigest()[:16])
    started = state.get('last_model_attempt_at')
    for name, entry in sorted((state.get('diagnostics') or {}).items()):
        stamp = entry.get('checked_at') if isinstance(entry, dict) else None
        if isinstance(started, (int, float)) and isinstance(stamp, (int, float)) and stamp >= started:
            steps.append('diagnostic:' + str(name)[:80])
    return steps


# Planned fixes. The issue catalog can say a fix is on its way: "handled_by":
# "nightly_upgrade" or "fixed_in_release": N. The node then waits for it, asking
# nobody, using only its own upgrade records (state['update_facts'], written by
# operations_upgrade on units with managed upgrades). No AI decides to wait.
NIGHTLY_WAIT = 26 * 3600          # no nightly run in this time: stop waiting
RELEASE_WAIT = 14 * 86400         # the named release has not arrived: stop waiting
SETTLE_AFTER_UPDATE = 3600        # after an update, give the checks an hour
OWNER_RECOVERY_SECONDS = 3600     # a fresh, sustained recovery closes an owner case
CAME_BACK_DAYS = 7


def waiting_for(item, facts, now):
    """What a planned fix is waiting for (fixed text), or None when nobody should wait."""
    plan = item.get('planned_fix') or {}
    if not plan or item.get('planned_fix_missed') or not facts.get('managed'):
        return None
    started = item.get('wait_started_at', now)
    release, wanted = facts.get('release'), plan.get('fixed_in_release')
    if wanted and isinstance(release, int) and release < wanted:
        return ('Waiting for release ' + str(wanted) + ' (this unit runs ' + str(release)
                + '), which fixes this.') if now - started < RELEASE_WAIT else None
    last = facts.get('last_update_at')
    if plan.get('handled_by') == 'nightly_upgrade' and not wanted and 'last_nightly_at' in facts:
        # A daytime release install (test units) skips OS packages: only the nightly run counts.
        last = facts['last_nightly_at']
    if not isinstance(last, (int, float)) or last < item.get('discovered_at', now):
        if plan.get('handled_by') == 'nightly_upgrade' and now - started < NIGHTLY_WAIT:
            return "Waiting for tonight's upgrade, which fixes this."
        return None
    if now - last < SETTLE_AFTER_UPDATE:
        return 'Checking again after the upgrade that should have fixed this.'
    return None


# The reboot routine waits for these by itself and tries again every tick. The AI
# cannot shorten the wait, and a "report" from it used to hand the case to the owner.
QUIET_WAIT_BLOCKERS = frozenset((
    'quiet_period_not_yet_elapsed', 'interactive_session_recently_active', 'demo_currently_active',
    'meaningful_client_traffic_active', 'meaningful_hotspot_traffic_within_2_minutes',
    'activity_changed_before_dispatch', 'traffic_activity_unavailable_or_awaiting_baseline'))
QUIET_WAIT_LIMIT = 3 * 86400      # never quiet in this time: someone has to look


def quiet_wait(item, state, now):
    """Text while a required reboot only waits for a quiet moment, else None."""
    reboot = state.get('reboot') or {}
    blockers = reboot.get('blockers')
    if (item.get('key') != 'reboot:required' or item.get('detected') is False
            or reboot.get('status') != 'waiting_for_quiet'
            or not isinstance(blockers, list) or not blockers or not QUIET_WAIT_BLOCKERS.issuperset(blockers)
            or now - item.get('quiet_wait_since', now) >= QUIET_WAIT_LIMIT):
        return None
    return 'Restarts by itself at the next quiet moment.'


def update_since(item, facts):
    """An update was installed after the case went to the owner (and it is the fixing release, if named)."""
    last, handed = facts.get('last_update_at'), item.get('handed_at')
    if not isinstance(last, (int, float)) or not isinstance(handed, (int, float)) or last <= handed:
        return False
    wanted = (item.get('planned_fix') or {}).get('fixed_in_release')
    return not wanted or (isinstance(facts.get('release'), int) and facts['release'] >= wanted)


# Every category some check on this unit observes. An open issue in any other category
# was left by a version that no longer runs here: no check can ever close it.
CHECKED_CATEGORIES = frozenset((
    'account_service', 'deployment', 'firewall_logging', 'firmware', 'issue_catalog', 'loopback_address',
    'manual', 'package_update', 'reboot', 'resource', 'security', 'security_check', 'service', 'ssh_policy',
    'status', 'upgrade', 'upgrade_task'))


def close_orphans(state, now):
    """Close open issues that no check on this unit reports any more."""
    for key, item in state.get('issues', {}).items():
        if item.get('status') in CLOSED_STATES or key.partition(':')[0] in CHECKED_CATEGORIES:
            continue
        item.update(status='solved', solved_at=now, checked_at=now, next_action_at=None, blocker=None, detected=False)
        event(item, 'no_longer_checked', now, 'Left by an earlier version; nothing on this unit checks it any more.')


def plan_tick(state, now=None):
    """Apply planned fixes and owner-only entries to every open issue. Called each tick."""
    now = time.time() if now is None else now
    facts = state.get('update_facts') or {}
    for item in state.get('issues', {}).values():
        status = item.get('status')
        if status in CLOSED_STATES:
            item.pop('quiet_wait_since', None)
            continue
        waiting = quiet_wait(item, state, now)
        if waiting:
            item.setdefault('quiet_wait_since', now)
            if item.get('quiet_waiting') is not True or status == 'with_owner':
                event(item, 'waiting_for_quiet', now, waiting)
                _reset_attempt(item)
                for field in ('ai_retry', 'owner_note', 'handed_at'):
                    item.pop(field, None)
            item.update(waiting_for=waiting, quiet_waiting=True, status='pending', next_action_at=None, blocker=None)
            continue
        if item.pop('quiet_waiting', None):
            # Something else blocks it now, or it was never quiet: it goes on as usual.
            item.pop('waiting_for', None)
            item['next_action_at'] = now
            event(item, 'quiet_wait_ended', now, 'The reboot is no longer only waiting for a quiet moment.')
        if status == 'with_owner' and item.get('action') == 'ignore':
            # The catalog now says there is nothing to do on this unit (an optional, by-hand
            # task, say): the owner no longer has to settle it.
            item.update(status='solved', solved_at=now, next_action_at=None, blocker=None, checked_at=now)
            event(item, 'no_action_needed', now, 'Nothing to do on this unit'
                  + (': ' + item['ignore_reason'] if item.get('ignore_reason') else '.'))
            continue
        if status == 'with_owner':
            gone = item.get('undetected_at')
            if item.get('detected') is False and isinstance(gone, (int, float)) and now - gone >= OWNER_RECOVERY_SECONDS:
                updated = update_since(item, facts)
                item.update(status='solved', solved_at=now, next_action_at=None,
                            blocker=None, checked_at=now)
                item['closed_by_update_at'] = now  # legacy field also anchors the recurrence window
                event(item, 'closed_by_update' if updated else 'verified_solved', now, {
                    'release': facts.get('release') if updated else None,
                    'note': 'Fresh checks found this clear for an hour; closed automatically.'})
            continue
        waiting = waiting_for(item, facts, now)
        if waiting:
            if not item.get('waiting_for'):
                item.setdefault('wait_started_at', now)
                event(item, 'waiting_for_fix', now, waiting)
            item.update(waiting_for=waiting, status='pending', next_action_at=None)
            continue
        if item.pop('waiting_for', None):
            # The planned fix came and went: never wait for the same thing again.
            item['planned_fix_missed'] = True
            item['next_action_at'] = now
            event(item, 'planned_fix_missed', now, 'The planned fix did not clear this; it goes on as usual.')
        if item.get('action') == 'send_to_owner':
            item['proposed_action'] = item.get('owner_handling') or item.get('proposed_action')
            hand_to_owner(item, now, 'Nothing on this unit is allowed to fix this: it needs a person.'
                          + (' The planned fix did not clear it.' if item.get('planned_fix_missed') else ''),
                          {'proposed_action': item.get('proposed_action')})


def handoff_reason(item, status, feedback=None, steps=()):
    """Why the selected issue now goes to the owner, or None while the AI may continue.

    The AI may take as many assessments as a complex issue needs, as long as each one
    tries something new (a step or diagnostic not tried on this issue before). Fixed
    text only (plus the worker's own fixed feedback): model text never leaves the node.
    """
    if status == 'needs_escalation':
        return 'The AI escalated and no other AI is configured to take it' + (': ' + str(feedback)[:300] if feedback else '.')
    if status not in ASSESSED:
        return None
    if status == 'reported':
        item['ai_rounds'] = item.get('ai_rounds', 0) + 1
        item['ai_reports'] = item.get('ai_reports', 0) + 1
        if item['ai_reports'] >= AI_REPORT_LIMIT:
            return 'The AI found no permitted way to fix this and handed it to you.'
    if status in NEUTRAL:
        return None   # waiting for an approval, a running command or quiet time
    if status != 'reported':
        item['ai_rounds'] = item.get('ai_rounds', 0) + 1
    tried = item.setdefault('ai_tried', [])
    new = [step for step in steps if step not in tried]
    tried.extend(new)
    del tried[:-TRIED_LIMIT]
    item['ai_idle_rounds'] = 0 if new else item.get('ai_idle_rounds', 0) + 1
    if item['ai_idle_rounds'] >= NO_PROGRESS_LIMIT:
        return ('The AI has assessed this ' + str(item['ai_rounds']) + ' times; the last '
                + str(item['ai_idle_rounds']) + ' tried nothing new, so it is going round in circles.')
    if item['ai_rounds'] >= AI_ROUND_CEILING:
        return 'The AI has assessed this ' + str(item['ai_rounds']) + ' times without solving it.'
    return None


def event(issue, kind, now, detail):
    history = issue.setdefault('history', [])
    serial = issue.get('sequence', 0) + 1
    issue['sequence'] = serial
    history.append(dict(event_id=serial, at=now, kind=kind, detail=detail))
    # Keep the newest events only: a progress event is added on every assessment,
    # and state.json is rewritten each minute. event_id keeps counting, so
    # acknowledgements (event_id > ack) stay correct.
    del history[:-HISTORY_LIMIT]


# A timer-run unit can fail one run (a network blip) and succeed the next.
# Only a failure that lasts this long becomes an issue or wakes the model.
SERVICE_FAILURE_GRACE_SECONDS = 300


def lasting_failures(state, failed, now, grace=SERVICE_FAILURE_GRACE_SECONDS):
    """Units failed in every fresh snapshot for at least `grace` seconds.

    `failed` is the complete list from one successful snapshot. A unit that is
    no longer failed is forgotten, so a later failure starts a new count.
    """
    previous = state.get('service_failed_since')
    previous = previous if isinstance(previous, dict) else {}
    since = {}
    for name in failed:
        first = previous.get(name)
        since[name] = first if isinstance(first, (int, float)) and first <= now else now
    state['service_failed_since'] = since
    issues = state.get('issues') if isinstance(state.get('issues'), dict) else {}

    def tracked(name):
        # A case that still sees the failure keeps its evidence: no solved/reopened churn.
        # An owner case that has stopped seeing it waits for the grace like a new failure,
        # so one failed run does not restart its hour-clear countdown.
        item = issues.get('service:' + name)
        return (isinstance(item, dict) and item.get('status') not in CLOSED_STATES
                and item.get('detected') is not False)
    return sorted(name for name, first in since.items() if now - first >= grace or tracked(name))


def stopped_services(run):
    """Services that are switched on and meant to run always, but are not running.

    A stopped service is not "failed" to systemd, so the failed list misses it.
    To keep one off on purpose, disable it. None means the check gave no evidence.
    """
    listed = run(['systemctl', 'list-unit-files', '--state=enabled', '--no-legend', '--plain', '--no-pager',
                  'tarasec*.service', 'taralink.service', 'worker_*.service'], 20)
    if listed['exit_code'] != 0:
        return None
    units = [line.split()[0] for line in listed['output'].splitlines() if line.strip()]
    units = [unit for unit in units if unit.endswith('.service') and '@.' not in unit]
    if not units:
        return []
    shown = run(['systemctl', 'show', *units, '--no-pager',
                 '--property=Id,Type,Restart,ActiveState,ConditionResult,ConditionTimestampMonotonic'], 20)
    if shown['exit_code'] != 0:
        return None
    stopped = []
    for block in shown['output'].split('\n\n'):
        unit = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
        # A condition that was checked and not met means: not meant to run here.
        unmet = unit.get('ConditionResult') == 'no' and unit.get('ConditionTimestampMonotonic', '0') != '0'
        if (unit.get('Id') in units and (unit.get('Restart') == 'always' or unit.get('Id') == 'taralink.service')
                and unit.get('Type') != 'oneshot'
                and unit.get('ActiveState') == 'inactive' and not unmet):
            stopped.append(unit['Id'])
    return stopped


ACCOUNT_SERVICE_OUTAGE = Path('/var/lib/tarasec-node/account-service-outage.json')


def account_service_findings(now, path=ACCOUNT_SERVICE_OUTAGE, max_age=900):
    """The app poller's record that the central account service is down.

    None means no evidence: an unreadable record, or one the poller stopped refreshing.
    """
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    try:
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 4096:
            return None
        checked = json.loads(path.read_text()).get('checked_at')
    except (OSError, ValueError, AttributeError):
        return None
    if type(checked) not in (int, float) or not -60 <= now - checked <= max_age:
        return None
    return {'unavailable': 'Central account service is unavailable (not a fault on this unit)'}


def observe(state, category, findings, now=None, complete=True):
    """Only call with a fresh, successful check; absent evidence is not recovery."""
    now = time.time() if now is None else now
    issues = state.setdefault('issues', {})
    for item in issues.values():  # also trims histories saved before the limit existed
        if isinstance(item.get('history'), list):
            del item['history'][:-HISTORY_LIMIT]
    if category == 'firmware' and 'available' in findings:
        # Earlier versions put the changing upgrade count in the identity
        # (firmware:4, firmware:1), leaving a trail of duplicate owner cases.
        # Close those aliases only when the current, complete inventory confirms
        # the stable canonical finding.
        for identity, item in issues.items():
            if (identity.startswith('firmware:') and identity.split(':', 1)[1].isdigit()
                    and item.get('status') not in CLOSED_STATES):
                item.update(status='solved', solved_at=now, checked_at=now,
                            verification_checked_at=now, next_action_at=None,
                            blocker=None, detected=False)
                event(item, 'deduplicated', now,
                      'Replaced by the stable firmware:available inventory finding.')
    for key, description in findings.items():
        identity = category + ':' + key
        item = issues.get(identity)
        if item is None:
            item = issues[identity] = new_issue(identity, description, now, category)
        elif item['status'] == 'settled':
            # Settled by the owner and found again: a new issue, with its own history.
            item = issues[identity] = new_issue(identity, description, now, category,
                                                'Found again after the owner settled it: ' + description)
        elif item['status'] == 'solved' and now - item.get('closed_by_update_at', -10 ** 12) < CAME_BACK_DAYS * 86400:
            # An update fixed it and it is back: it goes to the owner (retried after the next release).
            item.update(solved_at=None, detected=True)
            hand_to_owner(item, now, 'It returned within seven days after a verified recovery.')
        elif item['status'] == 'solved':
            item.update(status='open', solved_at=None, next_action_at=now)
            event(item, 'reopened', now, description)
        elif item['status'] == 'with_owner' and item.get('detected') is False:
            event(item, 'detected_again', now, description)
        if item['status'] == 'with_owner':
            item['detected'] = True
            item.pop('undetected_at', None)
        item.update(description=description, last_seen_at=now, checked_at=now, verification_checked_at=now)
    for identity, item in issues.items():
        if not complete or not identity.startswith(category + ':') or identity.split(':', 1)[1] in findings:
            continue
        if item['status'] == 'with_owner':
            if item.get('detected', True):
                item.update(detected=False, undetected_at=now, checked_at=now, verification_checked_at=now)
                event(item, 'no_longer_detected', now, 'Fresh ' + category + ' check no longer detects the issue. Automatic closure follows an hour clear.')
            elif item.get('detected') is False and item.get('undetected_at') is None:
                # Older agents recorded the first clean check without starting the
                # recovery timer. Only repair it on a complete, clean recheck.
                since = item.get('verification_checked_at')
                if (type(since) not in (int, float) or not 0 < since <= now
                        or any(type(t) not in (int, float) or not t <= since
                               for t in (item.get('last_seen_at', 0), item.get('handed_at', 0)))):
                    since = now
                item.update(undetected_at=since, checked_at=now, verification_checked_at=now)
                event(item, 'recovery_timer_restored', now, {'clear_since': since})
            continue
        if item['status'] not in CLOSED_STATES:
            item.update(status='solved', solved_at=now, checked_at=now, verification_checked_at=now, next_action_at=None,
                        blocker=None)
            item.pop('waiting_for', None)
            item.pop('quiet_waiting', None)
            event(item, 'verified_solved', now, 'Fresh ' + category + ' check no longer detects the issue.')


def resource_findings(pressure):
    """Memory pressure is its own issue: disk and log evidence says nothing about it."""
    findings = {}
    if pressure.get('disk_or_load_pressure'):
        findings['pressure'] = 'Configured disk or load threshold exceeded'
    if pressure.get('memory_pressure'):
        findings['memory'] = 'Available memory is below the configured threshold'
    return findings


SSH_DECOY_CHOICE = 'ssh_policy:closed_honeypot'


def check_ssh_decoy_choice(state, now, trusted):
    """Ask once about an unset preference. Never execute or publish config text."""
    item = state.get('issues', {}).get(SSH_DECOY_CHOICE)
    if item and item['status'] == 'settled':
        return  # A No is a durable preference, not a recurring failure.

    def read_flags(path, names):
        source = trusted(Path(path))
        if source.stat().st_size > 262144:
            raise ValueError('Oversize policy')
        result = {}
        for line in source.read_text().splitlines():
            key, sep, raw = line.partition('=')
            key = key.strip()
            if sep and key in names:
                result[key] = raw.split('#', 1)[0].strip().strip("'\"").lower()
        return result

    try:
        cfg = read_flags('/etc/tarasecfw.conf', {'SSH_HONEYPOT', 'SSH_CLOSED_HONEYPOT',
                         'SSH_PORT', 'SSH_HONEYPOT_PORT', 'ALLOW_SSH'})
        policy = read_flags('/etc/tarasec-server-manager.conf', {'SSH_GOOGLE_REOPEN_ENABLED'})
        port = int(cfg.get('SSH_PORT', '22'))
        backend = int(cfg.get('SSH_HONEYPOT_PORT', '22'))
    except (OSError, ValueError):
        return  # Missing or unreadable policy is not a decision.
    enabled = ('yes', 'on', '1', 'true')
    eligible = (cfg.get('SSH_HONEYPOT') in enabled and cfg.get('ALLOW_SSH', '1') == '1'
                and policy.get('SSH_GOOGLE_REOPEN_ENABLED') in enabled
                and 1 <= port <= 65535 and 1 <= backend <= 65535 and port != backend
                and 'SSH_CLOSED_HONEYPOT' not in cfg)
    if not eligible:
        if item and item['status'] not in CLOSED_STATES:
            item.update(status='solved', solved_at=now, checked_at=now, detected=False,
                        next_action_at=None, blocker=None)
            event(item, 'verified_solved', now, 'The optional SSH routing question no longer applies.')
        return
    if item and item['status'] == 'with_owner':
        return
    observe(state, 'ssh_policy', {'closed_honeypot':
            'Send new SSH connections to the honeypot while the Google window is closed?'}, now)
    item = state['issues'][SSH_DECOY_CHOICE]
    item.update(severity='warning', action='send_to_owner')
    hand_to_owner(item, now, 'Optional routing choice. Current SSH access stays unchanged.')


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
STATUS_OBSERVATIONS = Path('/var/lib/tarasec/operations-observations.json')


# Status problems other checks already turn into cases: reboot:required,
# service:* and package_update:* (from the same minute report).
STATUS_KEYS_COVERED = {'reboot_required', 'services', 'updates', 'security_updates'}


def node_status_findings(now, path=STATUS_OBSERVATIONS, max_age=180):
    """Parse the root-only minute-reporter handoff into actionable warning issues.

    Each category is None when its evidence is unavailable, so stale/missing
    telemetry cannot silently close an existing issue.
    """
    try:
        info = path.stat()
        if info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 16384:
            return None
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    checked = data.get('checked_at') if isinstance(data, dict) else None
    if type(checked) not in (int, float) or not 0 <= now - checked <= max_age:
        return None

    findings = {'package_update': None, 'firewall_logging': None, 'status': None}
    # Red problems the minute report found (status_issues.pm) become cases
    # status:<key>. Yellow ones stay warnings on the Gatekeeper pages. A
    # reporter that does not send the list yet gives no evidence (None).
    issues = data.get('issues')
    if isinstance(issues, list):
        findings['status'] = {}
        for issue in issues[:40]:
            if (isinstance(issue, dict) and issue.get('severity') == 'red'
                    and isinstance(issue.get('key'), str) and re.fullmatch(r'[a-z_]{1,40}', issue['key'])
                    and issue['key'] not in STATUS_KEYS_COVERED):
                findings['status'][issue['key']] = (str(issue.get('title', ''))[:80] + ': '
                                                    + str(issue.get('message', ''))[:200])
    updates = data.get('updates')
    if isinstance(updates, str) and re.fullmatch(r'\d+;\d+', updates):
        total, security = (int(part) for part in updates.split(';'))
        if total <= 100000 and security <= total:
            descriptions = []
            if total: descriptions.append(f'{total} OS package updates available')
            if security: descriptions.append(f'{security} are security updates')
            findings['package_update'] = ({'available': '; '.join(descriptions)}
                                           if descriptions else {})

    role, status = data.get('role'), data.get('rsyslog')
    if role == 'global_db':
        findings['firewall_logging'] = {}
    elif isinstance(role, str) and isinstance(status, str):
        parts = {}
        for item in status.split(','):
            key, sep, value = item.partition(':')
            if sep: parts[key] = value
        log_ok = parts.get('log') in ('1', 'n/a')
        expected_db = data.get('globalDb1ip')
        destinations = parts.get('setup', '').replace('^', ',').split(',')
        destination_ok = isinstance(expected_db, str) and expected_db in destinations
        forwarding_ok = parts.get('rsyslog') == 'active' and bool(parts.get('setup'))
        if log_ok and forwarding_ok and destination_ok:
            findings['firewall_logging'] = {}
        else:
            reasons = []
            if not log_ok: reasons.append('firewall LOG rule is missing')
            if parts.get('rsyslog') != 'active': reasons.append('rsyslog service is not active')
            if not parts.get('setup'): reasons.append('no rsyslog forwarding destination is configured')
            elif not destination_ok: reasons.append('logs are not forwarded to the configured central DB server')
            findings['firewall_logging'] = {'configuration': 'Logging warning: ' + '; '.join(reasons)}
    return findings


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


def virtual_machine(run=subprocess.run):
    """True inside a virtual machine. Containers and unknown answers count as not a VM."""
    try:
        return run(['systemd-detect-virt', '--vm', '--quiet'], timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def firmware_update_findings(run=subprocess.run):
    """Return fwupd availability as a count-only issue; None means check unavailable.

    Never retain or report fwupd's device identifiers, serials, URLs, or raw JSON.
    This is an inventory check only; applying firmware is a separate owner decision.
    A virtual machine has no physical firmware of its own: the host's firmware is
    what matters, so a VM reports no firmware issue (and closes an open one).
    """
    if virtual_machine(run):
        return {}
    try:
        result = run(['fwupdmgr', 'get-upgrades', '--json'],
                                capture_output=True, text=True, timeout=45)
        if result.returncode != 0:
            return None
        output = result.stdout
        if len(output) > 2 * 1024 * 1024:
            return None
        data = json.loads(output)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return None
    devices = data.get('Devices') if isinstance(data, dict) else None
    if not isinstance(devices, list) or len(devices) > 512:
        return None
    available = sum(1 for device in devices
                    if isinstance(device, dict) and isinstance(device.get('Releases'), list)
                    and bool(device['Releases']))
    return ({'available': f'{available} device firmware upgrade(s) are available'}
            if available else {})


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
        if item['status'] == 'with_owner':
            # A retry on an owner case: only its own assessment counts, and it stays
            # with the owner until a fresh check clears it or the owner settles it.
            if state.get('active_issue_key') != item['key']:
                continue
            item['progress_fingerprint'] = digest
            reason = handoff_reason(item, status, state.get('decision_feedback'), round_steps(state))
            if decision.get('argv'):
                item['commands'] = decision['argv']
            if reason:
                item['ai_last_reason'] = str(state.get('summary') or '')[:1000]
                event(item, 'progress', now, detail)
                end_owner_retry(item, now, reason)
            else:
                item['checked_at'] = now
                item['next_action_at'] = now + 900
                event(item, 'progress', now, detail)
            continue
        item['progress_fingerprint'] = digest
        if selected and state.get('active_issue_key') == item['key']:
            if decision.get('argv'):
                item['commands'] = decision['argv']
            reason = handoff_reason(item, status, state.get('decision_feedback'), round_steps(state))
            if reason:
                # The AI's last reasoning stays local (operations_agent.py --cases).
                item['ai_last_reason'] = str(state.get('summary') or '')[:1000]
                event(item, 'progress', now, detail)
                hand_to_owner(item, now, reason)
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
        public = {k: v for k, v in item.items() if k not in ('commands', 'progress_fingerprint', 'owner_inputs', 'history', 'ai_last_reason', 'ai_tried')}
        ack = acknowledgements.get(item.get('incarnation'), 0)
        if isinstance(ack, str) and ack.isascii() and ack.isdigit() and len(ack) <= 20:
            ack = int(ack)
        ack = ack if isinstance(ack, int) and not isinstance(ack, bool) else 0
        public['history'] = [e for e in item.get('history', []) if e['event_id'] > ack][:16]
        public['status_explanation'] = {
            'open': 'New warning; queued for automatic assessment and handling.',
            'pending': 'Automatic handling is queued; the worker will retry or verify it.',
            'blocked': 'Progress is blocked; the recorded reason must be addressed.',
            'verification_pending': 'An action returned success; recovery has not yet been verified.',
            'solved': 'A fresh check no longer detected this condition.',
            'with_owner': 'The AI could not take this further; it is with the owner. Eligible cases can be retried after code, guidance, permission or evidence changes. A fresh check that stays clear for an hour closes it automatically.',
            'settled': 'The owner settled it. If its check finds the problem again, that is a new issue.'}.get(item['status'], 'Unknown lifecycle state.')
        public['verification_needed'] = {
            'service': 'Recheck ' + item['key'].split(':', 1)[1] + ' and confirm it is no longer failed.',
            'reboot': 'Complete an authorized reboot and pass the post-boot checks.',
            'deployment': 'Repeat deployment inventory and confirm this component is present and correctly configured.',
            'resource': 'Measure resources again and confirm the configured pressure threshold is clear.',
            'security_check': 'Wait for the next server manager assessment and confirm it no longer reports the finding.',
            'package_update': 'Repeat the local package inventory and confirm the updates are installed or the policy blocker is recorded.',
            'firewall_logging': 'Repeat the local firewall and rsyslog check and confirm the required logging path is active.',
            'upgrade_task': 'Wait for the next daily upgrade run and confirm it no longer withholds the task.',
            'issue_catalog': 'Fix the local issue catalog and confirm the next agent run loads it.'}.get(item.get('verification'), 'Repeat the original check.')
        if item.get('waiting_for') and item['status'] not in CLOSED_STATES + ('with_owner',):
            public['status_explanation'] = item['waiting_for'] + ' Nobody needs to act.'
        elif item.get('action') == 'ignore' and item['status'] not in CLOSED_STATES:
            public['status_explanation'] = 'Nothing to do on this unit' + (': ' + item['ignore_reason'] if item.get('ignore_reason') else '.')
        elif item.get('closed_by_update_at') and item['status'] == 'solved':
            public['status_explanation'] = 'Fresh checks found this clear for an hour; it was closed automatically.'
        if item['status'] == 'with_owner':
            public['verification_needed'] = ('If resolved, fresh checks close it after an hour. If it remains active, settle it in Gatekeeper (Issues) or with operations_agent.py --settle '
                                             + item['key'] + ' after the repair.')
        elif item.get('verification') == 'manual':
            public['verification_needed'] = 'A server administrator must repeat the reported check and record the observed result in Gatekeeper → Report an issue.'
        if item['key'] == SSH_DECOY_CHOICE and item['status'] == 'with_owner':
            public['status_explanation'] = 'Optional SSH routing decision for this server.'
            public['verification_needed'] = 'Choose Yes or No in local Gatekeeper Issues, or ask AI for manual guidance.'
        if item.get('verification') == 'reboot':
            public['maintenance_blockers'] = state.get('reboot', {}).get('blockers', [])
            public['maintenance_status'] = state.get('reboot', {}).get('status')
        public['last_attempt'] = next((e['detail'] for e in reversed(item.get('history', [])) if e['kind'] == 'progress'), None)
        public['command_executable'] = item.get('commands', [None])[0] if item.get('commands') else None
        result.append(public)
    return bounded_report(sorted(result, key=lambda x: (not bool(x['history']), x['status'] in CLOSED_STATES, x['discovered_at']))[:64])


def bounded_report(ordered):
    """Keep the report within its byte budget; open cases win over closed ones."""
    def size(value):
        return len(json.dumps(value, default=str)) + 1
    history_used = issues_used = 0
    kept = set()
    for public in sorted(ordered, key=lambda x: x['status'] in CLOSED_STATES):
        pending, public['history'], spent = public['history'], [], 0
        for entry in pending:
            # A receipt acknowledges up to an event id, so only a prefix may be sent.
            if history_used + spent + size(entry) > REPORT_HISTORY_BYTES:
                break
            public['history'].append(entry)
            spent += size(entry)
        if kept and issues_used + size(public) > REPORT_ISSUE_BYTES:
            continue
        kept.add(id(public))
        history_used += spent
        issues_used += size(public)
    return [public for public in ordered if id(public) in kept]
