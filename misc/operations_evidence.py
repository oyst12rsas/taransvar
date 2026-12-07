"""Evidence the worker collects itself before asking the model about an issue.

An issue catalog entry can name read-only diagnostics in `evidence`. The worker
runs them when that issue is selected, so the model starts from the evidence
instead of having to ask for it. The model is then asked for the next concrete
step. When it keeps answering without advancing the issue, the issue escalates:
first to the paid model if one is configured, then to an operator, with the
evidence that was collected and the blocker that remains.
"""

# Final worker states in which the issue moved forward: something ran, or a
# person was asked to approve a concrete command.
ADVANCED = frozenset(('command_executed', 'command_failed', 'command_running', 'awaiting_approval',
                      'procedure_ok', 'procedure_failed', 'resource_ok', 'resource_failed'))
# Final worker states in which the model had the evidence but gave no next step.
NO_PROGRESS = frozenset(('reported', 'model_stalled'))
FIELDS = ('no_progress_after_evidence', 'paid_tier_tried', 'evidence_escalated', 'evidence_blocker')


def evidence_for(guidance, policy, catalog):
    """Diagnostic names to collect first, or [] when the owner turned it off."""
    if not guidance or policy.get('auto_evidence', True) is False:
        return []
    return [name for name in guidance.get('evidence', []) if name in catalog]


def escalation(item, guidance, paid_available):
    """None, 'paid_tier' or 'operator' for an issue that keeps not advancing."""
    stalls = item.get('no_progress_after_evidence', 0)
    if stalls < guidance.get('escalate_after', 3):
        return None
    # The caller supplies paid_available only when the installation explicitly
    # selected the paid_model escalation route. Otherwise exhaustion goes to a
    # human with the evidence already collected.
    if paid_available and not item.get('paid_tier_tried'):
        return 'paid_tier'
    return 'operator'


def blocker(item, names):
    """Fixed wording plus the blocker the last assessment ended with."""
    stalls = item.get('no_progress_after_evidence', 0)
    text = ('No progress after collecting ' + ', '.join(names) + ' in ' + str(stalls)
            + ' assessments; the model gave no concrete next step.')
    if item.get('evidence_blocker'):
        text += ' Last blocker: ' + item['evidence_blocker']
    return text[:1000]


def settle(item, status, last_blocker=None):
    """Count an assessment that started from collected evidence."""
    if status in ADVANCED:
        for field in FIELDS:
            item.pop(field, None)
    elif status in NO_PROGRESS:
        item['no_progress_after_evidence'] = item.get('no_progress_after_evidence', 0) + 1
        if last_blocker:
            item['evidence_blocker'] = str(last_blocker)[:600]


def forget(item):
    """A solved issue starts over if it comes back."""
    for field in FIELDS:
        item.pop(field, None)
