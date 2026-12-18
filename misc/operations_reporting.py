"""Deterministic local reporting survives model transport failure; no model text."""
import time
from operations_issues import report as issue_report

LABELS = {
    'firewall_service_failed': 'The netfilter-persistent boot restore service failed; saved firewall rules may not be restored after reboot.',
    'firewall_service_not_installed': 'The netfilter-persistent boot restore service is not installed; saved firewall rules will not be restored after reboot.',
    'firewall_service_not_enabled': 'The netfilter-persistent boot restore service is not enabled; saved firewall rules will not be restored after reboot.',
    'firewall_service_state_unknown': 'The netfilter-persistent boot restore service state could not be read.',
    'firewall_service_runs_unmanaged_script': 'Obsolete firewall service check; gateway startup is managed by netfilter-persistent.',
    'firewall_ssh_guard_conflicts_with_config': 'Hand-written SSH source guard asserts values that no longer match /etc/tarasecfw.conf; it makes the firewall start fail.',
    'firewall_ssh_rule_ignores_allowed_sources': 'Live firewall accepts administrator SSH from any source although SSH_ALLOWED_SOURCES is set.',
    'firewall_ipv6_input_policy_accept': 'IPv6 input policy is ACCEPT on this gateway.',
    'firewall_saved_rules_older_than_config': 'Saved firewall rules predate /etc/tarasecfw.conf; boot restores rules that do not reflect the current configuration.',
    'firewall_saved_rules_missing': 'No saved firewall rules; a reboot starts without the TaraSec firewall.',
    'minute_reporter_missing_security_status_field': 'Minute reporter lacks security-agent status.',
    'minute_reporter_missing_operations_status_field': 'Minute reporter lacks operations-agent status.',
    'security_worker_missing': 'Security/approval worker is not installed.',
    'security_config_missing': 'Security/approval configuration is missing.',
    'security_snapshot_missing': 'Security assessment snapshot is missing.',
    'security_enrollment_missing_or_unverified': 'Node-specific security enrollment is missing or unverified.',
    'tarasec-agent-approvals.timer_not_installed': 'Security/approval timer is not installed.',
    'tarasec-operations-agent.timer_not_active': 'Operations timer is inactive; pilot testing may require this.',
}

def local_report(state, now=None):
    findings = state.get('deployment_findings', [])
    result = state.get('diagnostics', {}).get('deployment_status', {}).get('result', {})
    task = state.get('task_state') if isinstance(state.get('task_state'), dict) else {}
    task_summary = {}
    for field in ('goal', 'next_check'):
        value = task.get(field)
        if isinstance(value, str) and value:
            task_summary[field] = value[:1000]
    for field in ('verified', 'pending', 'blockers'):
        values = task.get(field)
        if isinstance(values, list):
            task_summary[field] = [value[:500] for value in values[:8]
                                   if isinstance(value, str) and value]
    return {'checked_at': int(time.time() if now is None else now),
        'assessment_checked_at': int(state.get('last_assessment_checked_at', state.get('checked_at', 0))),
        'worker_heartbeat_at': int(state.get('worker_heartbeat_at', 0)),
        'last_assessment_status': state.get('last_assessment_status'),
        'summary': str(state.get('summary') or '')[:2000],
        'task_state': task_summary,
        'resource_pressure': state.get('resource_pressure'),
        'last_log_rotation': state.get('last_log_rotation'),
        'model_trigger': state.get('model_trigger'),
        'decision_feedback': state.get('decision_feedback'),
        'mode': state.get('mode'),
        'reboot': state.get('reboot'),
        'activity_observer': state.get('activity_observer'),
        'upgrade': state.get('upgrade'),
        'issue_catalog': state.get('issue_catalog'),
        'boot_id': state.get('boot_id'),
        'engine': 'operations_worker', 'status': state.get('status', 'unknown'),
        'error_stage': state.get('error_stage'),
        'error_detail': state.get('error_detail'),
        'last_failure': state.get('last_failure'),
        'deployment_checked_at': result.get('checked_at'),
        'deployment_findings': [item for item in findings if isinstance(item, str)][:24],
        'deployment_summary': [LABELS.get(item, 'Deployment check: ' + item)
                               for item in findings if isinstance(item, str)][:24],
        'issues': issue_report(state),
        'manual_issue_sync_error': state.get('manual_issue_sync_error'),
        'central_report_verified': False}

def stage_error(error, stage, provider=None):
    if isinstance(error, TimeoutError):
        if stage == 'model_request':
            return 'Model request timed out (' + ('openai' if provider == 'openai' else 'flowise') + '); local deployment report preserved; no decision returned.'
        return 'Timeout during ' + stage + '; inspect the recorded stage.'
    return None
