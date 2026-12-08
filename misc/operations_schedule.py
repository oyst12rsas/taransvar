"""Local cheap trigger selection and durable per-call budgets for paid model providers."""
import time
from operations_issues import ai_eligible

DEFAULTS = dict(periodic_review_seconds=0, cooldown_seconds=900,
                worsening_cooldown_seconds=300, max_calls_per_hour=8,
                max_calls_per_day=32, continuation_seconds=300, resource_retry_seconds=900,
                disk_growth_bytes_per_hour=268435456, issue_flap_window_seconds=86400)

def limits(policy):
    config = dict(DEFAULTS, **policy.get('model_schedule', {}))
    for name in DEFAULTS:
        value = config[name]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError('Invalid model schedule setting')
    return config

def fix_retry_due(item):
    return item.get('fix_rev', 0) > item.get('last_posted_fix_rev', 0)


def topic_due(item, now):
    fingerprint = item.get('fingerprint')
    if not fingerprint:
        return None  # Older state or a finding without a fresh observation yet.
    if fix_retry_due(item):
        return True
    posted = item.get('last_posted_fingerprint')
    if not posted and item.get('last_assessed_at') and not item.get('fix_rev'):
        # Preserve the last attempt when upgrading nodes with existing issues.
        item.update(last_posted_fingerprint=fingerprint, last_posted_at=item['last_assessed_at'])
        posted = fingerprint
    return posted != fingerprint or now >= item.get('next_reminder_at', item.get('last_posted_at', now) + 86400)


def reminder_delays(policy):
    delays = policy.get('model_schedule', {}).get('issue_reminder_seconds', [86400, 259200, 604800])
    if not isinstance(delays, list) or not delays or any(type(value) is not int or value <= 0 for value in delays):
        raise ValueError('Invalid issue reminder delays')
    return delays


def choose_trigger(state, policy, evidence, failed_services, now, requested=False):
    cfg = limits(policy)
    last = state.get('last_model_attempt_at', 0)
    elapsed = now - last
    old = state.get('last_model_pressure', {})
    worsening = (evidence.get('disk_used_percent', 0) >= old.get('disk_used_percent', 100) + 2
        or evidence.get('memory_available_percent', 100) <= old.get('memory_available_percent', 0) - 5)
    previous = state.get('resource_sample')
    growth = False
    if isinstance(previous, dict) and 60 <= now - previous.get('at', now) <= 7200:
        delta = evidence.get('disk_used_bytes', 0) - previous.get('disk_used_bytes', 0)
        growth = delta * 3600 / (now - previous['at']) >= cfg['disk_growth_bytes_per_hour'] > 0
    state['resource_sample'] = dict(at=now, disk_used_bytes=evidence.get('disk_used_bytes', 0))
    failed = sorted(failed_services)
    new_failure = failed and failed != state.get('last_model_failed_services', [])
    selected = choose_issue(state, now)
    pending = state.get('issues', {}).get(selected, {})
    if fix_retry_due(pending):
        return 'topic_fix_revision'
    if requested:
        reason = 'owner_request'
    elif evidence.get('triggered') and (not old.get('triggered') or worsening):
        reason = 'resource_pressure_worsened' if worsening else 'resource_threshold_crossed'
    elif evidence.get('reboot_required') and not old.get('reboot_required'):
        reason = 'reboot_required'
    elif growth:
        reason = 'rapid_disk_growth'
    elif new_failure and any(
            topic_due(state.get('issues', {}).get('service:' + name, {}), now) is not False
            for name in failed):
        reason = 'new_service_failure'
    elif ((state.get('last_assessment_status') in ('command_executed', 'procedure_ok')
                or state.get('continuation_ready') is True)
          and elapsed >= max(60, cfg['continuation_seconds'])):
        reason = 'verify_completed_action'
    elif evidence.get('triggered') and elapsed >= max(60, cfg['resource_retry_seconds']):
        reason = 'persistent_resource_pressure'
    elif selected:
        reason = 'pending_issue'
    elif cfg['periodic_review_seconds'] and elapsed >= cfg['periodic_review_seconds']:
        reason = 'periodic_review_due'
    else:
        return None
    cooldown = cfg['worsening_cooldown_seconds'] if worsening else cfg['cooldown_seconds']
    if not requested and last and 0 <= elapsed < cooldown:
        return None
    return reason

def reserve_call(state, policy, now=None):
    now = time.time() if now is None else now
    cfg = limits(policy)
    if cfg['max_calls_per_day'] == 0:
        return False  # explicit owner kill switch, for every provider
    # Call budgets exist to cap paid API spend. Self-hosted models (Flowise in
    # front of Ollama) cost nothing per call, and a budget there starves the
    # schema-correction retry inside one assessment, stalling every issue.
    if policy.get('model_provider') != 'openai':
        return True
    calls = [stamp for stamp in state.get('model_call_times', []) if 0 <= now - stamp < 86400]
    state['model_call_times'] = calls
    if (len(calls) >= cfg['max_calls_per_day'] or
            sum(now - stamp < 3600 for stamp in calls) >= cfg['max_calls_per_hour']):
        return False
    calls.append(now)
    return True


def escalation_policy(policy):
    """Paid-tier policy for issues the routine model declares beyond its paygrade.

    The routine (self-hosted) model never calls a paid model itself; it returns
    action=escalate and the worker makes one budgeted call here. Returns None
    when no paid tier is configured."""
    config = policy.get('escalation')
    if not isinstance(config, dict):
        return None
    if config.get('model_provider') != 'openai':
        raise ValueError('Escalation requires the direct OpenAI provider')
    merged = dict(policy, **config)
    merged.pop('escalation', None)
    merged['_tier'] = 'escalated'
    return merged


def choose_issue(state, now, requested=False):
    """Rotate due work by last assessment; discovery order only breaks ties."""
    # Ignored and locally handled issues never reach the model.
    pending = [item for item in state.get('issues', {}).values()
               if item.get('status') != 'solved' and ai_eligible(item)]
    due = [item for item in pending if isinstance(item.get('next_action_at'), (int, float))
           and not isinstance(item['next_action_at'], bool) and item['next_action_at'] <= now]
    tracked = [item for item in pending if topic_due(item, now) is True]
    legacy = [item for item in due if not item.get('fingerprint')]
    candidates = tracked + legacy
    if requested and not candidates:
        candidates = [item for item in pending if not item.get('fingerprint')]
    def priority(item):
        # Upgrade existing state without assessing its oldest issue once again.
        previous = (state.get('last_assessment_checked_at', 0)
                    if not state.get('fair_issue_queue') and state.get('active_issue_key') == item['key'] else 0)
        return (not fix_retry_due(item),
                bool(item.get('fingerprint')) and item['fingerprint'] == item.get('last_posted_fingerprint'),
                item.get('last_assessed_at', previous), item['discovered_at'], item['key'])
    return min(candidates, key=priority)['key'] if candidates else None


def activate_issue(state, key):
    """Keep another issue's old model goal from overriding the selected work."""
    previous = state.get('active_issue_key')
    if not state.get('fair_issue_queue'):
        item = state.get('issues', {}).get(previous)
        if item and state.get('last_assessment_checked_at'):
            item.setdefault('last_assessed_at', state['last_assessment_checked_at'])
        state['fair_issue_queue'] = True
    if previous != key:
        tasks = state.setdefault('issue_task_states', {})
        if previous:
            tasks[previous] = state.get('task_state', {})
        state['task_state'] = tasks.get(key, {}) if key else {}
    state['active_issue_key'] = key


def mark_issue_assessed(state, now, policy=None):
    item = state.get('issues', {}).get(state.get('active_issue_key'))
    if item and item['status'] != 'solved':
        item['last_assessed_at'] = now

        fingerprint = item.get('fingerprint')
        if fingerprint and policy is not None:
            delays = reminder_delays(policy)
            level = 0
            if item.get('last_posted_fingerprint') == fingerprint:
                level = min(item.get('reminder_level', 0) + 1, len(delays) - 1)
            item.update(last_posted_fingerprint=fingerprint, last_posted_at=now,
                        last_posted_fix_rev=max(item.get('fix_rev', 0), item.get('last_posted_fix_rev', 0)),
                        reminder_level=level, next_reminder_at=now + delays[level])
