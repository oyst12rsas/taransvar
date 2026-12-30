#!/usr/bin/env python3
"""Pilot model-driven operations worker; executes only locally approved procedures."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.request
import urllib.parse
import urllib.error
from operations_model_errors import read_model_http_error
from operations_request_trace import new_request_trace
from operations_diagnostics import CATALOG, diagnose
from operations_actions import validate_command, pressure, validate_resource, perform_resource, read_only_command, automatic_log_rotation, reconcile_interrupted
from operations_prompt import build_prompt, flowise_body, prompt_issues, validate_decision, progress_feedback, completed_check_feedback, reboot_decision_feedback
from operations_tools import gateway_tools, resolve_tool, normalize_tool_reference
from operations_reporting import local_report, stage_error
from operations_issues import check_ssh_decoy_choice
from operations_issues import settle as settle_issue, owner_cases, hand_to_owner, plan_tick as plan_issues, mark_owner_retries, end_owner_retry
from operations_issues import lasting_failures as lasting_service_failures
from operations_issues import (observe as observe_issues, progress as issue_progress,
                               report as issue_report, event as issue_event,
                               security_check_findings, shadowed_loopback_findings,
                               firmware_update_findings, node_status_findings, account_service_findings,
                               stopped_services, close_orphans, resource_findings)
import operations_issue_catalog as issue_catalog
import operations_evidence as evidence_flow
import operations_report_evidence as report_evidence
from operations_schedule import choose_trigger, reserve_call, choose_issue, activate_issue, mark_issue_assessed, escalation_policy
from operations_manual import sync as sync_manual_issues
from operations_reboot import inspect as inspect_reboot, maintain as maintain_reboot, request_module_reboot
from operations_policy import maintenance_enabled, effective_policy, experimental_enabled
import operations_commands as command_rules
import operations_command_flow as command_flow
from operations_upgrade import maintain as maintain_upgrade
from operations_observer import maintain as maintain_activity
from operations_actions import gate_pressure


def save(path, value):
    if path.name == "state.json":
        issue_progress(value)
    if value.get('last_assessment_checked_at') and value.get('status') not in ('monitoring', 'resource_attention', 'inspecting'):
        value['last_assessment_status'] = value.get('status', 'unknown')
    result = value.get('last_action_result')
    if result:
        history = value.setdefault('action_history', [])
        fingerprint = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
        if value.get('last_result_fingerprint') != fingerprint:
            entry = dict(result, recorded_at=time.time(), boot_id=value.get('boot_id'))
            if 'output' in entry:
                entry['output'] = entry['output'][:2000]
            history.append(entry)
            del history[:-12]
            value['last_result_fingerprint'] = fingerprint
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix('.tmp')
    with temporary.open('w') as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o600)
    temporary.replace(path)
    if path.name == 'state.json':
        save(path.with_name('report.json'), local_report(value))


def escalate_issue_to_operator(item, blocker, task_state=None, diagnostics=None,
                               guidance=None, diagnostic_results=None):
    """Turn a stalled warning into a visible, actionable operator handoff.

    The case goes to the owner (with_owner); only the owner settles it. Material changes can enable
    another attempt while the case remains with the owner (mark_owner_retries).
    """
    task = task_state if isinstance(task_state, dict) else {}
    # The reviewed catalog's instructions come first: the AI's own next step can be
    # about something else (on one unit it proposed VPN rules for a missing log rule).
    proposed = guidance.get('handling') if isinstance(guidance, dict) else None
    generic_next_steps = ('Settle it in Gatekeeper', 'Continue repair or verify',
                          'Repeat the original check')
    if not isinstance(proposed, str) or not proposed.strip():
        proposed = task.get('next_check')
        if isinstance(proposed, str) and proposed.startswith(generic_next_steps):
            proposed = None
    if isinstance(proposed, str) and proposed.strip():
        item['proposed_action'] = proposed[:1800]
    summaries = {}
    if isinstance(diagnostics, list) and isinstance(diagnostic_results, dict):
        for name in diagnostics[:4]:
            envelope = diagnostic_results.get(name)
            result = envelope.get('result') if isinstance(envelope, dict) else None
            if result is None:
                continue
            encoded = json.dumps(result, sort_keys=True, ensure_ascii=False)
            summaries[name] = result if len(encoded) <= 5000 else {'summary': encoded[:5000]}
    if summaries:
        item['evidence_summary'] = summaries
    if item.get('status') == 'with_owner':
        # A retry on a case that is already with the owner: no new handover or alert.
        end_owner_retry(item, time.time(), str(blocker)[:1000])
        return
    hand_to_owner(item, time.time(), str(blocker)[:1000],
                  {'proposed_action': item.get('proposed_action'),
                   'evidence': summaries,
                   'diagnostics': diagnostics if isinstance(diagnostics, list) else []})


def trusted(path):
    path = Path(path)
    for item in [path, *path.parents]:
        stat = item.stat()
        if stat.st_uid != 0 or stat.st_mode & 0o022:
            raise ValueError('Policy/procedure path must be root owned and not group/world writable')
    return path


def quiet(state, sample, now, period):
    """All relevant traffic counts; observer must explicitly exclude reporting only."""
    stamp = sample.get('checked_at')
    valid = (isinstance(stamp, (int, float)) and not isinstance(stamp, bool)
             and 0 <= now - stamp <= 90 and sample.get('complete') is True
             and isinstance(sample.get('active_demo'), bool)
             and isinstance(sample.get('meaningful_traffic'), bool))
    idle = valid and not sample['active_demo'] and not sample['meaningful_traffic']
    previous = state.get('last_activity_check', 0)
    if now - previous > 90 or now < previous:
        state.pop('quiet_since', None)
    state['last_activity_check'] = now
    if not idle:
        state.pop('quiet_since', None)
        return False
    # A separate continuous observer avoids tying coverage to model-call timing.
    duration = sample.get('quiet_for_seconds')
    if isinstance(duration, (int, float)) and not isinstance(duration, bool):
        return duration >= period
    state.setdefault('quiet_since', now)
    return now - state['quiet_since'] >= period


def eligible(entry, policy, system):
    evidence = entry.get('validation', {})
    return (maintenance_enabled(policy)
            and evidence.get('readiness') == 'deployment_tested'
            and evidence.get('platform') == system
            and evidence.get('commit') == policy.get('target_commit')
            and len(evidence.get('commit', '')) == 40
            and all(c in '0123456789abcdef' for c in evidence.get('commit', ''))
            and bool(evidence.get('tested_at')) and bool(evidence.get('evidence')))


def run(argv, timeout=60):
    # Drain stdout continuously while retaining a bounded prefix. No disk spool.
    import signal
    import threading
    captured = bytearray()
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            start_new_session=True)
    def drain():
        while True:
            chunk = proc.stdout.read(4096)
            if not chunk:
                break
            captured.extend(chunk[:max(0, 16000 - len(captured))])
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        code = 124
    reader.join(timeout=1)
    if reader.is_alive():
        # A detached descendant may retain the pipe after its parent exits.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        reader.join(timeout=1)
    if not reader.is_alive():
        proc.stdout.close()
    return {'exit_code': code, 'output': bytes(captured).decode('utf-8', errors='replace')}


def unfenced(answer):
    """Remove one code fence around the whole answer; any other text stays and is rejected as before."""
    if not isinstance(answer, str): return answer
    lines = answer.strip().splitlines()
    if len(lines) >= 3 and lines[0].strip().lower() in ('```json', '```') and lines[-1].strip() == '```':
        return '\n'.join(lines[1:-1])
    return answer


def model(policy, prompt, trace=None):
    trace = trace or new_request_trace()
    provider = policy.get('model_provider', 'flowise')
    if provider == 'openai':
        from operations_model import direct_model
        return direct_model(policy, prompt, trusted, trace=trace)
    if provider != 'flowise':
        raise ValueError('Unknown model provider')
    url = policy.get('model_url', '')
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != 'https' and not (parsed.scheme == 'http' and policy.get('allow_insecure_model_http') is True)) or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Configure an HTTPS Flowise agent prediction URL without embedded credentials')
    key = trusted(policy['model_key_file']).read_text().strip()
    source_ip = trace.get('source_ip') or 'unknown'
    # Trace metadata travels inside `question` (see flowise_body), so the next hop can
    # recover it without relying on proxy-derived client IP headers. The size limit in
    # build_prompt measures this same body.
    request = urllib.request.Request(url, data=flowise_body(prompt, trace['request_id'], source_ip, trace.get('trigger')),
        headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + key,
                 'X-Request-ID': trace['request_id']})
    # Do not follow redirects with the bearer credential.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    with urllib.request.build_opener(NoRedirect).open(request, timeout=max(30, min(180, int(policy.get("model_timeout_seconds", 180))))) as response:
        body = response.read(256001)
        trace['flowise_chat_id'] = response.headers.get('x-flowise-chat-id')
        trace['provider_request_id'] = response.headers.get('x-request-id')
    if len(body) > 256000:
        raise ValueError('Model response too large')
    content = json.loads(body)
    trace['flowise_chat_id'] = content.get('chatId') or trace.get('flowise_chat_id')
    trace['flowise_message_id'] = content.get('chatMessageId')
    answer = content.get('text', content.get('answer', ''))
    decision = json.loads(unfenced(answer))
    if not isinstance(decision, dict):
        raise ValueError('Model must return one JSON decision')
    return decision


SAFE_ERRORS = frozenset({'Unknown model provider', 'Configure the direct OpenAI model name', 'Direct model response refused or incomplete', 'Direct OpenAI key is empty', 'Interrupted command requires owner reconciliation before more commands: run operations_agent.py --reconcile after checking it', 'Symlink log paths are prohibited', 'Assistance adapter not configured', 'Disposable log must be a regular file', 'Configure an HTTPS Flowise agent prediction URL without embedded credentials', 'Policy/procedure path must be root owned and not group/world writable', 'Experimental commands require explicit demo authorization', 'Invalid service name', 'Use the separately governed reboot action', 'Invalid or repeated diagnostic request', 'Resource action requires Demo or Production mode and measured pressure', 'Service is not designated nonessential', 'Approved procedure changed', 'Disposable logs must be explicit paths under /var/log', 'Command must be a bounded argv array with an absolute executable', 'Log is not explicitly disposable', 'Log changed type', 'Task state must be an object', 'Model must return one JSON decision', 'Procedure lacks matching deployment-test evidence', 'Daily reboot limit reached', 'Unknown model action', 'Command requires reason, expected result and recovery plan', 'Local policy prohibits autonomous mutation', 'Unknown resource operation', 'Reboot disabled by local owner policy', 'Model response too large', 'Escalation requires the direct OpenAI provider'})

def safe_error(error):
    if type(error) is ValueError and str(error) in SAFE_ERRORS:
        return str(error)
    if isinstance(error, json.JSONDecodeError):
        return "Model or local JSON could not be parsed; inspect format without sharing credentials"
    if isinstance(error, urllib.error.HTTPError):
        return read_model_http_error(error)['message']
    return "Unclassified " + type(error).__name__ + "; inspect local prerequisites"


def refresh_owner_evidence(state, catalog, roles, policy, diagnostics, now):
    """Rotate at most one read-only check per 15 minutes on existing ticks."""
    if now - state.get('owner_probe_at', 0) < 900:
        return
    candidates = set()
    for item in state.get('issues', {}).values():
        if (item.get('status') != 'with_owner' or item.get('action') != 'send_inhouse_ai'
                or item.get('detected') is False or item.get('ai_retry')):
            continue
        guidance = issue_catalog.resolve(catalog, item['key'], roles)
        candidates.update(evidence_flow.evidence_for(guidance, policy, CATALOG))
    # Only probes with stable configuration or service fields. Avoid running
    # package simulations, broad scans or arbitrary commands in the background.
    names = sorted((candidates & {'firewall_config', 'gateway_startup', 'gateway_app_service'})
                   - diagnostics.keys())
    if not names:
        return
    name = next((n for n in names if n > state.get('owner_probe_name', '')), names[0])
    state.update(owner_probe_at=now, owner_probe_name=name)
    try:
        result = diagnose(name, run)
    except (OSError, ValueError, subprocess.SubprocessError):
        return
    diagnostics[name] = {'checked_at': now, 'result': result}


def owner_retry_inputs(item, catalog, roles, policy, diagnostics, registry, last_action=None):
    """Only this issue's effective guidance, permissions and recent local observations."""
    guidance = issue_catalog.resolve(catalog, item['key'], roles)
    names = evidence_flow.evidence_for(guidance, policy, CATALOG)
    inputs = {'guidance': [guidance.get(k) for k in
                           ('entry', 'handling', 'verification', 'handler', 'fixed_in_release')],
              'diagnostics': sorted(names)}
    argv = item.get('commands')
    if registry is not None and isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv):
        verdict, _ = command_rules.evaluate(argv, registry.rules, registry.record)
        inputs['permission'] = verdict
    for name in names:
        result = diagnostics.get(name, {}).get('result')
        if not isinstance(result, dict) or not result or result.get('error'):
            continue
        # Never key a retry on journal lines, counters, timestamps or raw output.
        # For other checks, gaining a diagnostic is useful once per handoff.
        facts = {k: result[k] for k in ('available', 'installed', 'enabled', 'config_fields')
                 if k in result}
        if name == 'gateway_startup':
            facts['tools'] = sorted(gateway_tools(policy, {name: diagnostics[name]},
                                                  {'last_action_result': last_action}))
        guard = result.get('ssh_guard')
        if isinstance(guard, dict):
            facts['guard'] = [guard.get('exists'), guard.get('assertions'), guard.get('callers')]
        props = result.get('properties')
        if name == 'gateway_app_service':
            props = result.get('service', {}).get('properties')
        if isinstance(props, dict):
            facts['service'] = [props.get(k) for k in ('LoadState', 'ActiveState', 'Result', 'ExecMainStatus')]
            executable = props.get('executable')
            if isinstance(executable, dict):
                facts['executable'] = [executable.get(k) for k in ('path', 'exists', 'regular_file', 'executable_by_root')]
        inputs['evidence:' + name] = facts
    return inputs


def recent_diagnostics(state, now, boot):
    """Reuse bounded recent observations only until a command/action or reboot intervenes."""
    if (state.get('boot_id') != boot or state.get('status') not in
            ('reported', 'model_stalled', 'deferred_activity_or_unknown')):
        return {}
    results = state.get('diagnostics', {})
    if not isinstance(results, dict):
        return {}
    return {name: result for name, result in results.items()
            if name in CATALOG and isinstance(result, dict)
            and isinstance(result.get('checked_at'), (int, float))
            and not isinstance(result['checked_at'], bool)
            and 0 <= now - result['checked_at'] <= 300}


# Disk and log checks answer disk questions. Offered for other issues, the routine
# model asked for them on every issue (a failed firewall service, an SSH key task),
# round after round, and never got closer to the issue itself.
DISK_DIAGNOSTICS = frozenset({'storage_summary', 'large_logs', 'logging_policy'})


def disk_relevant(focus_key, snapshot):
    pressure = (snapshot or {}).get('resource_pressure') or {}
    return (not focus_key or str(focus_key) == 'resource:pressure'
            or bool(pressure.get('disk_or_load_pressure', pressure.get('triggered')))
            or 'disk' in str(focus_key) or 'log' in str(focus_key))


def remaining_diagnostics(results, round_number, focus_key=None, snapshot=None):
    disk = disk_relevant(focus_key, snapshot)
    return {name: description for name, description in CATALOG.items()
            if name not in results and (disk or name not in DISK_DIAGNOSTICS)} if round_number < 3 else {}


def diagnostic_feedback(name, results, round_number, focus_key=None, snapshot=None):
    if not isinstance(name, str) or name not in CATALOG:
        return 'Unknown diagnostic name; choose an exact name from the remaining catalog.'
    if name in DISK_DIAGNOSTICS and not disk_relevant(focus_key, snapshot):
        return 'This disk/log diagnostic does not apply to the focus issue; choose a diagnostic for the focus issue or report.'
    if name in results:
        return 'Diagnostic already completed; use its supplied result. Do not request it again.'
    if round_number >= 3:
        return 'Diagnostic budget exhausted; assess supplied evidence and choose a permitted action or report.'
    return None


def append_audit(directory, event):
    event['at'] = time.time()
    audit = directory / 'audit.jsonl'
    if audit.exists() and audit.stat().st_size > 2 * 1024 * 1024:
        oldest = directory / 'audit.jsonl.2'
        oldest.unlink(missing_ok=True)
        previous = directory / 'audit.jsonl.1'
        if previous.exists():
            previous.replace(oldest)
        audit.replace(previous)
    with audit.open('a') as stream:
        stream.write(json.dumps(event) + '\n')
        stream.flush()
        os.fsync(stream.fileno())


def owner_reconcile(directory):
    path = directory / 'state.json'
    with (directory / 'lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(path.read_text()) if path.exists() else {}
        pending = state.pop('command_pending', None)
        if pending is None:
            print('No interrupted command recorded.')
            return 0
        print('Clearing interrupted command: ' + json.dumps(pending.get('argv')))
        append_audit(directory, {'owner_reconciled': pending})
        state['last_action_result'] = {'action': 'command', 'argv': pending.get('argv'),
                                       'interrupted': True, 'reconciled': 'owner'}
        save(path, state)
    return 0


def owner_cases_command(directory, settle_key=None, note=''):
    """List the cases waiting for the owner, or settle one. Root only, under the worker lock."""
    path = directory / 'state.json'
    with (directory / 'lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(path.read_text()) if path.exists() else {}
        if settle_key is not None:
            if not settle_issue(state, settle_key, time.time(), note or 'Settled by the owner on the server.'):
                print('No open issue ' + settle_key + '. See: operations_agent.py --cases')
                return 1
            append_audit(directory, {'owner_settled': settle_key})
            save(path, state)
            print('Settled ' + settle_key + '. If its check finds the problem again, it starts as a new issue.')
            return 0
        cases = owner_cases(state)
        if not cases:
            print('No cases are waiting for you.')
        for item in cases:
            seen = 'still detected' if item.get('detected', True) else 'no longer detected'
            when = time.strftime('%Y-%m-%d %H:%M', time.gmtime(item.get('handed_at', 0)))
            print(item['key'] + '  (with you since ' + when + ' UTC, ' + seen + ')')
            print('    ' + str(item.get('description', ''))[:200])
            print('    ' + str(item.get('owner_note', ''))[:400])
            if item.get('ai_last_reason'):
                print('    AI: ' + str(item['ai_last_reason'])[:600])
        if cases:
            print('When it is done: operations_agent.py --settle KEY [--note TEXT]')
    return 0


def owner_block_feedback(decision, registry):
    """A command the owner marked Never is corrected inside the assessment, never asked about."""
    if registry is None or decision.get('action') != 'command' or not isinstance(decision.get('argv'), list):
        return None
    if command_rules.evaluate(decision['argv'], registry.rules, registry.record)[0] == 'never':
        return 'The owner blocked this exact command (Never). Choose a different step; do not propose it again.'
    return None


def start_command_approvals(state, policy, path, record):
    """Sync approvals, report tampering, apply verified decisions and run approved commands.

    Returns the tick's Registry, or None when approvals are unavailable (commands then do not run).
    """
    try:
        registry = command_flow.Registry().refresh()
        command_flow.report_tamper(registry, state, observe_issues, record)
        decide = command_flow.ai_decisions(registry, state, paid_approval_policy(policy, record),
                                           ask_approval_model, reserve_call, record)
        if decide:
            registry.save()
            registry.refresh({'asks_decide': decide})
        finish, flags, approved = command_flow.collect_decisions(registry, record)
        registry.save()  # record first, then DB
        ran = []
        for entry in approved:
            evidence = report_evidence.owned(entry['ask_id'])
            if evidence is not None:
                # A read-only diagnostic the report AI asked for: its output goes
                # back to the dispatcher, so it has its own runner.
                outcome = report_evidence.run_approved(evidence, entry, run, record)
            elif (entry.get('manual_review')
                    and command_rules.evaluate(entry['argv'], registry.rules, registry.record)[0] == 'never'):
                outcome = {'outcome': 'policy_refused'}
            else:
                outcome = run_approved_command(entry, state, policy, path, record)
            if outcome is None:
                continue  # still waiting for quiet; stays approved until it expires
            registry.record['approved'].pop(entry['ask_id'], None)
            finish.append(dict(outcome, ask_id=entry['ask_id'], at=time.time()))
            if outcome.get('exit_code') is not None:
                ran.append(entry['rule_key'])
        registry.save()
        if finish or flags or ran:
            registry.refresh({'asks_finish': finish, 'flag_set': flags, 'ran': ran})
        state['command_approvals'] = {'pending': len(registry.record['pending']),
                                      'approved_waiting': len(registry.record.get('approved', {})),
                                      'rule_packs': [{'pack': 'tarasec-base', 'status': 'active'}] + registry.pack_status,
                                      'checked_at': time.time()}
        save(path, state)
        return registry
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        record({'command_approvals_unavailable': type(error).__name__})
        state['command_approvals'] = {'unavailable': True, 'checked_at': time.time()}
        save(path, state)
        return None


def paid_approval_policy(policy, record):
    """The paid tier that answers AI-routed asks, or None. Misconfiguration is reported, not fatal."""
    try:
        return escalation_policy(policy)
    except ValueError as error:
        record({'command_ai_unavailable': str(error)})
        return None


def ask_approval_model(paid_policy, prompt):
    from operations_model import direct_model, APPROVAL_SCHEMA
    return direct_model(paid_policy, prompt, trusted, schema=APPROVAL_SCHEMA, schema_name='tarasec_command_approval')


def run_approved_command(entry, state, policy, path, record):
    """Run one approved command through the normal guards. None means: wait for quiet."""
    decision = {'action': 'command', 'argv': entry['argv'], 'reason': entry['reason'],
                'expected_result': entry['expected_result'], 'recovery_plan': entry['recovery_plan']}
    try:
        argv = validate_command(decision, policy)
        if not maintenance_enabled(policy):
            raise ValueError('Local policy prohibits autonomous mutation')
    except ValueError as error:
        record({'approved_command_refused': entry['ask_id'], 'reason': str(error)})
        return {'outcome': 'policy_refused'}
    if state.get('command_pending'):
        return {'outcome': 'interrupted_command_pending'}
    observed = run([str(trusted(policy['quiet_probe']))], timeout=20)
    sample = json.loads(observed['output']) if observed['exit_code'] == 0 else {}
    if not quiet(state, sample, time.time(), max(60, int(policy.get('quiet_seconds', 300)))):
        return None
    state['command_pending'] = {'argv': argv, 'reason': entry['reason'], 'ask_id': entry['ask_id'],
                                'expected_result': entry['expected_result'], 'recovery_plan': entry['recovery_plan']}
    save(path, state)
    record({'approved_command_start': entry['ask_id'], 'choice': entry['choice']})
    result = run(argv, max(1, min(300, int(policy.get('command_timeout_seconds', 120)))))
    record({'approved_command_result': entry['ask_id'], 'exit_code': result['exit_code']})
    state.pop('command_pending', None)
    state['last_action_result'] = {'action': 'command', 'argv': argv, 'approved_ask': entry['ask_id'],
                                   'exit_code': result['exit_code'], 'expected_result': entry['expected_result']}
    save(path, state)
    return {'outcome': 'ran', 'exit_code': result['exit_code']}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', default='/etc/tarasec/operations-agent.json')
    parser.add_argument('--tick', action='store_true', help='Cheap scheduled check; model only on a trigger')
    parser.add_argument('--reconcile', action='store_true',
                        help='Owner confirms an interrupted command was checked; clears its marker')
    parser.add_argument('--operator-reboot', action='store_true',
                        help='Operator explicitly requests reboot, bypassing only idle/quiet checks')
    parser.add_argument('--cases', action='store_true', help='List the cases waiting for the owner')
    parser.add_argument('--settle', metavar='KEY', help='Owner marks a case settled; found again, it is a new issue')
    parser.add_argument('--note', default='', help='With --settle: what was done')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('Run as root')
    if args.operator_reboot and not sys.stdin.isatty():
        raise SystemExit('Operator-requested reboot requires an interactive operator terminal')
    if args.operator_reboot and (args.tick or args.reconcile):
        parser.error('--operator-reboot cannot be combined with --tick or --reconcile')
    if args.reconcile:
        raise SystemExit(owner_reconcile(Path('/var/lib/tarasec-operations')))
    if args.cases or args.settle:
        raise SystemExit(owner_cases_command(Path('/var/lib/tarasec-operations'), args.settle, args.note))
    policy = effective_policy(json.loads(trusted(args.config).read_text()))
    directory = Path('/var/lib/tarasec-operations')
    directory.mkdir(mode=0o700, exist_ok=True)
    lock = (directory / 'lock').open('w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        if args.operator_reboot:
            raise SystemExit('Operations worker is active; retry the operator reboot request shortly')
        return
    path = directory / 'state.json'
    state = json.loads(path.read_text()) if path.exists() else {}
    now = time.time()
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    cached_diagnostics = recent_diagnostics(state, now, boot)
    if state.get('boot_id') != boot:
        state.pop('quiet_since', None)
        state['boot_id'] = boot
        state['resume_required'] = bool(state.get('reboot_pending'))
        state.pop('reboot_pending', None)
    state.setdefault('last_assessment_checked_at', state.get('checked_at', 0))
    state.setdefault('last_assessment_status', state.get('status', 'unknown'))
    state['mode'] = policy.get('mode', 'inspect')
    state['worker_heartbeat_at'] = now
    state['checked_at'] = now
    state['status'] = 'inspecting'
    sync_manual_issues(state, now)
    for field in ('error_type', 'error_detail', 'error_stage', 'summary', 'diagnostics'):
        state.pop(field, None)
    save(path, state)

    def record(event):
        append_audit(directory, event)

    if args.operator_reboot:
        record({'operator_reboot_request_received': {
            'requested_at': now, 'operator': os.environ.get('SUDO_USER') or 'root'}})
        state['current_stage'] = 'operator_reboot'
        save(path, state)
        evidence = inspect_reboot(run)
        maintain_reboot(state, policy, evidence, boot, time.time(), run, trusted, quiet,
                        lambda: save(path, state), record, operator_requested=True)
        save(path, state)
        if state.get('reboot', {}).get('status') == 'requested':
            print('Operator-requested reboot dispatched after readiness checks; idle/quiet checks were bypassed.')
            return 0
        blockers = state.get('reboot', {}).get('blockers', [])
        print('Operator-requested reboot not dispatched: ' +
              (', '.join(str(item) for item in blockers) if blockers else 'see the reboot status for details'))
        return 1

    cleared = reconcile_interrupted(state, boot)
    if cleared:
        record({'interrupted_command_reconciled': cleared})
        state['last_action_result'] = {'action': 'command', 'argv': cleared.get('argv'),
                                       'interrupted': True, 'reconciled': cleared['reconciled']}
        save(path, state)

    registry = start_command_approvals(state, policy, path, record)
    try:
        report_evidence.process(registry, command_rules.evaluate, command_flow.ask_for, run, record)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        record({'report_evidence_unavailable': type(error).__name__})
    # Set when this assessment started from evidence the worker collected itself.
    evidence_run = {}

    try:
        state['current_stage'] = 'snapshot'
        save(path, state)
        # Bounded, explicit inspection outputs only; never send arbitrary logs/configs.
        snapshot = {
            'disk': run(['df', '-B1', '/']),
            'services': run(['systemctl', 'list-units', '--all', '--no-pager',
                             'tarasec*', 'taralink*', 'worker_*']),
            'log_size_bytes': Path('/var/log/tarasec-crontasks.log').stat().st_size
                if Path('/var/log/tarasec-crontasks.log').exists() else None,
            'resume_after_reboot': state.get('resume_required', False),
        }
        snapshot['resource_pressure'] = gate_pressure(state, pressure(policy.get('resource_protection', {})),
                                                      policy.get('resource_protection', {}), now)
        failed_services = [line.strip().lstrip('●').strip().split()[0] for line in snapshot['services']['output'].splitlines()
                           if ' failed ' in line and line.strip().lstrip('●').strip().split()
                           and line.strip().lstrip('●').strip().split()[0].endswith('.service')]
        if snapshot['services']['exit_code'] == 0:
            # A single failed run that the next run fixes is not an issue.
            stopped = stopped_services(run)
            failed_services = lasting_service_failures(state, sorted(set(failed_services) | set(stopped or [])), now)
            findings = {name: ('Service stopped: ' if name in (stopped or []) else 'Service failed: ') + name
                        for name in failed_services}
            # A repair still running is neither solved nor failed: its issue stays open until it ends.
            repairing = issue_catalog.running_repairs(state, snapshot['services']['output'])
            findings.update({name: 'Service repair running: ' + name for name in repairing})
            observe_issues(state, 'service', findings, now, complete=stopped is not None)
            if stopped is not None:
                issue_catalog.finish_started(state, repairing, now, issue_event)
        else:
            failed_services = []
        # A central outage is named as such: nothing on this unit, or its AI, can fix it.
        account_service = account_service_findings(now)
        if account_service is not None:
            observe_issues(state, 'account_service', account_service, now)
        observe_issues(state, 'resource', resource_findings(snapshot['resource_pressure']), now)
        # Server manager findings (e.g. broad VPN INPUT acceptance) become tracked issues.
        # A missing or stale assessment is no evidence either way, so nothing is observed.
        security = security_check_findings(now)
        if security is not None:
            observe_issues(state, 'security_check', security, now)
        shadowed = shadowed_loopback_findings(run)
        if shadowed is not None:
            observe_issues(state, 'loopback_address', shadowed, now)
        snapshot['activity_observer'] = maintain_activity(state, policy, now, run, trusted, lambda: save(path, state))
        # Inventory is independent of model budget and is refreshed every 15 minutes.
        if now - state.get('issue_inventory_checked_at', 0) >= 900:
            deployment = diagnose('deployment_status', run)
            state['issue_inventory_checked_at'] = now
            state['deployment_findings'] = deployment['findings']
            unknown = any('unknown' in finding for finding in deployment['findings'])
            observe_issues(state, 'deployment', {finding: finding.replace('_', ' ') for finding in deployment['findings']}, now, complete=not unknown)
            firmware = firmware_update_findings()
            if firmware is not None:
                observe_issues(state, 'firmware', firmware, now)
            node_findings = node_status_findings(now)
            if node_findings is not None:
                for category, findings in node_findings.items():
                    if findings is not None:
                        observe_issues(state, category, findings, now)
        # Requests are root-local, never accepted from model or retrieved text.
        request_path = directory / 'assessment-request.json'
        requested = not args.tick
        request_id = None
        if request_path.exists():
            request = json.loads(trusted(request_path).read_text())
            request_id = request.get('id')
            requested = requested or (isinstance(request_id, str) and request_id != state.get('completed_request_id'))
        if automatic_log_rotation(policy, snapshot['resource_pressure'], state, now, run,
                                  lambda: save(path, state), record):
            snapshot['resource_pressure'] = state['resource_pressure'] = gate_pressure(
                state, state['resource_pressure'], policy.get('resource_protection', {}), now)
        # Optional emergency actions are typed and explicitly configured by the owner.
        resources = policy.get('resource_protection', {})
        automatic = resources.get('automatic_actions', [])
        if (maintenance_enabled(policy)
                and snapshot['resource_pressure']['triggered'] and automatic
                and now - state.get('last_automatic_resource_at', 0) >= 900):
            if not isinstance(automatic, list) or len(automatic) > 3:
                raise ValueError('Automatic resource actions must be a bounded list')
            state['last_automatic_resource_at'] = now
            save(path, state)
            for configured in automatic:
                current = pressure(resources)
                if not current['triggered']:
                    break
                decision = dict(action='resource', operation=configured['operation'], target=configured['target'])
                config = validate_resource(decision, policy, current)
                record({'automatic_resource_start': decision['operation']})
                result = perform_resource(decision, config, run, trusted)
                record({'automatic_resource_result': result})
                state['last_automatic_resource_result'] = {'operation': decision['operation'], 'exit_code': result['exit_code']}
                save(path, state)
            snapshot['resource_pressure'] = gate_pressure(state, pressure(resources), resources, now)
        state['current_stage'] = 'standard_upgrade'
        if maintain_upgrade(state, policy, now, run, trusted, quiet, lambda: save(path, state), record):
            return
        state['current_stage'] = 'required_reboot'
        if request_module_reboot(run):
            record({'reboot_required_for': 'tarakernel'})
        reboot = inspect_reboot(run)
        if reboot.get('required') is True:
            observe_issues(state, 'reboot', {'required': 'OS requires a reboot'}, now)
        if maintain_reboot(state, policy, reboot, boot, now, run, trusted, quiet,
                           lambda: save(path, state), record):
            return
        snapshot['reboot'] = state['reboot']
        if reboot.get('required') is True:
            observe_issues(state, 'reboot', {'required': 'OS requires a reboot'}, now)
        elif reboot.get('required') is False and state['reboot'].get('status') not in ('verification_pending', 'failed', 'awaiting_boot'):
            observe_issues(state, 'reboot', {}, now)
        snapshot['resource_pressure']['reboot_required'] = reboot['required']
        close_orphans(state, now)
        # The issue catalog decides which issues the model may work on.
        check_ssh_decoy_choice(state, now, trusted)
        state['current_stage'] = 'issue_catalog'
        catalog = issue_catalog.load(trust=trusted)
        problem = catalog['meta'].get('local_error')
        observe_issues(state, 'issue_catalog', {'local_overlay_invalid': 'Local issue catalog ignored: ' + problem}
                       if problem else {}, now)
        roles = issue_catalog.node_roles(catalog, trust=trusted)
        issue_catalog.annotate(state, catalog, roles)
        if maintenance_enabled(policy):
            issue_catalog.run_local_handler(state, catalog, roles, now, run, trusted, record, issue_event)
            issue_catalog.annotate(state, catalog, roles)
        save(path, state)
        state['continuation_ready'] = False
        if state.get('last_assessment_status') == 'deferred_activity_or_unknown':
            observed = run([str(trusted(policy['quiet_probe']))], timeout=20)
            sample = json.loads(observed['output']) if observed['exit_code'] == 0 else {}
            state['activity'] = sample
            state['continuation_ready'] = quiet(state, sample, now, max(60, int(policy.get('quiet_seconds', 300))))
        if args.tick and requested and now - state.get('last_model_attempt_at', 0) < 900:
            state['status'] = 'request_cooldown'
            state['diagnostics'] = cached_diagnostics
            state['resource_pressure'] = snapshot['resource_pressure']
            save(path, state)
            return
        # Before a trigger is chosen: an issue that only waits must not wake the model.
        plan_issues(state, now)
        allow_retry = experimental_enabled(policy) or policy.get('owner_case_retry_after_upgrade') is True
        if allow_retry and args.tick and not snapshot['resource_pressure']['triggered']:
            refresh_owner_evidence(state, catalog, roles, policy, cached_diagnostics, now)
        mark_owner_retries(state, now, allow_retry,
                           inputs=lambda case: owner_retry_inputs(case, catalog, roles, policy,
                                                                 cached_diagnostics, registry,
                                                                 state.get('last_action_result')))
        trigger = choose_trigger(state, policy, snapshot['resource_pressure'], failed_services, now, requested)
        state['resource_pressure'] = snapshot['resource_pressure']
        state['diagnostics'] = cached_diagnostics
        state['model_trigger'] = trigger
        if not trigger:
            state['status'] = 'resource_attention' if snapshot['resource_pressure']['triggered'] else 'monitoring'
            save(path, state)
            record({'lightweight_tick': state['status']})
            return
        activate_issue(state, choose_issue(state, now, requested))
        state.pop('issue_decision', None)
        previous_attempt_at = state.get('last_model_attempt_at', 0)
        state['last_model_attempt_at'] = now
        save(path, state)
        registry = json.loads(trusted(policy['procedures_file']).read_text())
        procedures = registry['procedures']
        system = 'ubuntu-' + dict(line.split('=', 1) for line in Path('/etc/os-release')
            .read_text().splitlines() if '=' in line).get('VERSION_ID', '').strip('"')
        available = {name: entry for name, entry in procedures.items() if eligible(entry, policy, system)}
        observed = run([str(trusted(policy['quiet_probe']))], timeout=20)
        snapshot['activity'] = json.loads(observed['output']) if observed['exit_code'] == 0 else {'complete': False}
        snapshot['resource_pressure'] = gate_pressure(state, pressure(policy.get('resource_protection', {})),
                                                      policy.get('resource_protection', {}), now)
        snapshot['last_action_result'] = state.get('last_action_result')
        snapshot['interrupted_command'] = state.get('command_pending')
        snapshot['worker_observation_note'] = (
            'This operations worker is running while collecting the snapshot; its activating '
            'state is expected, not a startup failure. Disk percentage alone does not prove '
            'insufficient headroom; consider available bytes and growth.')
        diagnostic_results = cached_diagnostics
        # Deployment coverage is mandatory evidence, not dependent on model selection.
        state['current_stage'] = 'deployment_status'
        save(path, state)
        deployment = diagnose('deployment_status', run)
        diagnostic_results['deployment_status'] = {'checked_at': time.time(), 'result': deployment}
        state['deployment_findings'] = deployment['findings']
        # Unknown inventory is evidence of a blocker, never proof of recovery.
        observe_issues(state, 'deployment', {finding: finding.replace('_', ' ') for finding in deployment['findings']},
                       complete=not any('unknown' in finding for finding in deployment['findings']))
        record({'diagnostic': 'deployment_status', 'result': deployment})
        state['diagnostics'] = diagnostic_results
        save(path, state)
        active = policy  # routine tier; switches to the paid tier only on escalate
        paid_tier = escalation_policy(policy)  # misconfiguration blocks visibly, not as model feedback
        # The issue catalog can name read-only diagnostics for the selected issue.
        # Run them now so the model starts from the evidence and is asked for the
        # next step, instead of relying on it to request them.
        focus_key = state.get('active_issue_key')
        focus_item = state.get('issues', {}).get(focus_key) if focus_key else None
        focus_guidance = issue_catalog.resolve(catalog, focus_key, roles) if focus_item else None
        collect = evidence_flow.evidence_for(focus_guidance, policy, CATALOG) if focus_item else []
        if collect:
            route = evidence_flow.escalation(focus_item, focus_guidance, paid_tier is not None)
            # An issue already handed to an operator keeps its evidence; do not
            # collect it again every hour.
            if not (route == 'operator' and focus_item.get('evidence_escalated')):
                for name in collect:
                    if name in diagnostic_results:
                        continue
                    state['current_stage'] = 'evidence:' + name
                    save(path, state)
                    result = diagnose(name, run)
                    diagnostic_results[name] = {'checked_at': time.time(), 'result': result}
                    record({'evidence_diagnostic': name, 'issue': focus_key, 'result': result})
                state['diagnostics'] = diagnostic_results
                issue_event(focus_item, 'evidence', time.time(), {'diagnostics': collect})
            if route:
                blocker = evidence_flow.blocker(focus_item, collect)
                record({'evidence_escalation': route, 'issue': focus_key, 'blocker': blocker})
                if route == 'paid_tier':
                    focus_item['paid_tier_tried'] = True
                    active = paid_tier
                    snapshot['routine_escalation'] = blocker
                else:
                    focus_item['evidence_escalated'] = True
                    task = state.get('task_state')
                    escalate_issue_to_operator(focus_item, blocker, task, collect,
                                               focus_guidance, diagnostic_results)
                    # No model call was made: leave the cooldown to other issues,
                    # and rotate to them before this issue comes up again.
                    state['last_model_attempt_at'] = previous_attempt_at
                    mark_issue_assessed(state, time.time())
                    state['status'] = 'needs_escalation'
                    state['summary'] = blocker
                    state['decision_feedback'] = blocker
                    save(path, state)
                    return
            evidence_run['key'] = focus_key
            save(path, state)
        for round_number in range(4):
            # Diagnostics/model calls can outlive freshness; obtain a new sample
            # for each decision and still recheck independently at dispatch.
            observed = run([str(trusted(policy['quiet_probe']))], timeout=20)
            snapshot['activity'] = json.loads(observed['output']) if observed['exit_code'] == 0 else {'complete': False}
            state['activity'] = snapshot['activity']
            snapshot['focus_issue_key'] = state.get('active_issue_key')
            if snapshot['focus_issue_key']:
                guidance = issue_catalog.resolve(catalog, snapshot['focus_issue_key'], roles)
                snapshot['focus_issue_handling'] = guidance['handling'] or None
            snapshot['issues'] = prompt_issues(issue_report(state), snapshot['focus_issue_key'])
            snapshot['action_history'] = state.get('action_history', [])[-6:]
            snapshot['boot_id'] = state.get('boot_id')
            save(path, state)
            prompt = build_prompt(active, snapshot, diagnostic_results,
                state.get('task_state', {}), available,
                remaining_diagnostics(diagnostic_results, round_number, snapshot['focus_issue_key'], snapshot))
            request_policy = dict(active, _remaining_diagnostics=list(
                remaining_diagnostics(diagnostic_results, round_number, snapshot['focus_issue_key'], snapshot)),
                _eligible_procedures=list(available),
                _available_tools=list(gateway_tools(policy, diagnostic_results, snapshot)))
            escalated = active is not policy
            if not reserve_call(state, active):
                state['status'] = 'escalation_budget_deferred' if escalated else 'model_budget_deferred'
                save(path, state)
                record({state['status']: True})
                return
            if round_number == 0:
                mark_issue_assessed(state, time.time())
            state['current_stage'] = 'model_request'
            state['model_provider'] = 'openai' if active.get('model_provider') == 'openai' else 'flowise'
            save(path, state)
            request_started = time.monotonic()
            request_trace = dict(new_request_trace(), trigger=state.get('model_trigger'))
            record({'model_request_start': state['model_provider'], 'round': round_number,
                    'request_id': request_trace['request_id'], 'source_ip': request_trace['source_ip'],
                    'prompt_bytes': len(prompt.encode()),
                    'evidence_supplied': sorted(name for name in collect if name in diagnostic_results)})
            decision = model(request_policy, prompt, request_trace)
            if focus_item:
                focus_item.pop('model_failures', None)
            record({'model_request_complete': state['model_provider'],
                    'request_id': request_trace['request_id'], 'source_ip': request_trace['source_ip'],
                    'flowise_chat_id': request_trace.get('flowise_chat_id'),
                    'flowise_message_id': request_trace.get('flowise_message_id'),
                    'provider_request_id': request_trace.get('provider_request_id'),
                    'duration_seconds': round(time.monotonic() - request_started, 3)})
            state['current_stage'] = 'decision_validation'

            try:
                decision = normalize_tool_reference(decision, gateway_tools(policy, diagnostic_results, snapshot))
                decision = validate_decision(decision, allow_escalate=not escalated)
                if decision['action'] == 'escalate':
                    # Beyond the routine model's paygrade: hand the same evidence to
                    # the paid tier in the next round, or park it for an operator.
                    record({'model_escalation_requested': state['model_provider']})
                    paid = paid_tier
                    if paid is None or round_number == 3:
                        state['status'] = 'needs_escalation'
                        state['summary'] = ('Routine model escalated; ' + ('no paid model configured: ' if paid is None
                            else 'no rounds left for the paid model: ') + decision['reason'][:3000])
                        state['task_state'] = decision['task_state']
                        if focus_item:
                            escalate_issue_to_operator(focus_item, state['summary'],
                                                       decision.get('task_state'), collect,
                                                       focus_guidance, diagnostic_results)
                        save(path, state)
                        return
                    active = paid
                    snapshot['routine_escalation'] = decision['reason']
                    snapshot.pop('worker_feedback', None)
                    continue
                if decision['action'] == 'tool':
                    record({'tool_selection': decision.get('tool')})
                    decision = resolve_tool(decision, gateway_tools(policy, diagnostic_results, snapshot))
                    decision = validate_decision(decision, allow_escalate=False)
            except ValueError as error:
                # Schema messages are fixed strings, never response text.
                feedback = str(error)
                record({'model_schema_correction': feedback})
                snapshot['worker_feedback'] = feedback
                if round_number < 3:
                    continue
                state['status'] = 'model_stalled'
                state['summary'] = feedback
                save(path, state)
                return
            if decision.get('action') == 'reboot':
                # Re-read OS evidence after the model call; a cached goal can be
                # obsolete even within this assessment. Never dispatch a no-op.
                snapshot['reboot'] = inspect_reboot(run)
            feedback = (reboot_decision_feedback(decision, policy, snapshot, state)
                or completed_check_feedback(decision, diagnostic_results, snapshot)
                or progress_feedback(decision, policy, diagnostic_results, snapshot)
                or owner_block_feedback(decision, registry))
            if feedback:
                state['decision_feedback'] = feedback
                record({'model_progress_correction': feedback})
                snapshot['worker_feedback'] = feedback
                if round_number < 3:
                    continue
                state['status'] = 'model_stalled'
                state['summary'] = feedback
                state['task_state'] = decision['task_state']
                save(path, state)
                return
            state.pop('decision_feedback', None)
            if decision.get('action') != 'diagnostic':
                break
            name = decision.get('diagnostic')
            feedback = diagnostic_feedback(name, diagnostic_results, round_number, snapshot['focus_issue_key'], snapshot)
            if feedback:
                record({'model_correction': feedback})
                snapshot['worker_feedback'] = feedback
                if round_number < 3:
                    continue
                state['status'] = 'model_stalled'
                state['summary'] = feedback
                save(path, state)
                return
            if not isinstance(decision.get('task_state', {}), dict):
                raise ValueError('Task state must be an object')
            state['task_state'] = decision.get('task_state', {})
            state['status'] = 'diagnosing'
            save(path, state)
            state['current_stage'] = 'diagnostic:' + name
            save(path, state)
            result = diagnose(name, run)
            diagnostic_results[name] = {'checked_at': time.time(), 'result': result}
            state['diagnostics'] = diagnostic_results
            record({'diagnostic': name, 'result': result})
            save(path, state)
        if not isinstance(decision.get('task_state', {}), dict):
            raise ValueError('Task state must be an object')
        snapshot['resource_pressure']['reboot_required'] = state.get('reboot', {}).get('required', False)
        state['last_model_pressure'] = snapshot['resource_pressure']
        state['last_model_failed_services'] = sorted(failed_services)
        state['last_assessment_checked_at'] = time.time()
        if request_id:
            state['completed_request_id'] = request_id
        action = decision.get('action')
        if action not in ('report', 'procedure', 'command', 'resource', 'reboot'):
            raise ValueError('Unknown model action')
        state['issue_decision'] = {key: decision[key] for key in ('action', 'argv', 'procedure', 'expected_result') if key in decision}
        state['task_state'] = decision.get('task_state', {})
        state['summary'] = str(decision.get('reason', ''))[:4000]
        record({'decision': decision, 'snapshot': snapshot})
        if action == 'report':
            state['status'] = 'reported'
            save(path, state)
            return
        if action == 'resource':
            evidence = pressure(policy.get('resource_protection', {}))
            config = validate_resource(decision, policy, evidence)
            # Emergency resource relief has its own explicit owner permission and
            # does not wait for quiet time while resources are being exhausted.
            record({'resource_start': decision, 'pressure': evidence})
            result = perform_resource(decision, config, run, trusted)
            after = pressure(config)
            state['last_action_result'] = {'action': 'resource', 'operation': decision['operation'],
                'exit_code': result['exit_code'], 'pressure_before': evidence, 'pressure_after': after}
            state['status'] = 'resource_ok' if result['exit_code'] == 0 else 'resource_failed'
            record({'resource_result': result, 'pressure_after': after})
            save(path, state)
            return
        if action == 'command':
            if state.get('command_pending'):
                raise ValueError('Interrupted command requires owner reconciliation before more commands: run operations_agent.py --reconcile after checking it')
            argv = validate_command(decision, policy)
            if read_only_command(argv, diagnostic_results):
                record({'read_only_command_start': argv})
                result = run(argv, 20)
                record({'read_only_command_result': result})
                state['last_action_result'] = {'action': 'command', 'read_only': True,
                    'argv': argv, 'exit_code': result['exit_code'],
                    'startup_file_identity': diagnostic_results.get('gateway_startup', {}).get('result', {}).get('properties', {}).get('executable', {}).get('file_identity'),
                    'expected_result': decision['expected_result']}
                if policy.get('share_command_output') is True:
                    state['last_action_result']['output'] = result['output']
                state['status'] = 'command_executed' if result['exit_code'] == 0 else 'command_failed'
                save(path, state)
                return
            approval_rule = None
            if registry is None:
                state['status'] = 'command_approval_unavailable'
                state['summary'] = 'Command not run: the command approval database is unavailable.'
                save(path, state)
                return
            verdict, approval_rule = command_rules.evaluate(argv, registry.rules, registry.record)
            if verdict == 'never':
                state['status'] = 'command_blocked_by_owner'
                state['summary'] = 'The owner blocked this command (Never).'
                record({'command_blocked_by_owner': command_rules.argv_sha256(argv)})
                save(path, state)
                return
            if verdict == 'ask':
                entry, created = command_flow.ask_for(registry, argv, approval_rule, decision,
                                                      state.get('active_issue_key'), record)
                state['status'] = 'awaiting_approval'
                state['summary'] = 'Waiting for ' + entry['approver'] + ' approval to run: ' + ' '.join(argv)[:400]
                state['task_state'] = decision.get('task_state', {})
                save(path, state)
                return
        if not maintenance_enabled(policy):
            raise ValueError('Local policy prohibits autonomous mutation')
        if action == 'procedure' and decision.get('procedure') not in available:
            raise ValueError('Procedure lacks matching deployment-test evidence')
        observer = trusted(policy['quiet_probe'])
        observed = run([str(observer)], timeout=20)
        sample = json.loads(observed['output']) if observed['exit_code'] == 0 else {}
        idle = quiet(state, sample, time.time(), max(60, int(policy.get('quiet_seconds', 300))))
        state['activity'] = sample
        save(path, state)
        if not idle:
            state['status'] = 'deferred_activity_or_unknown'
            save(path, state)
            return
        if action == 'command':
            # Quiet evidence is checked above immediately before dispatch.
            state['status'] = 'command_running'
            state['command_pending'] = {'argv': argv, 'reason': decision['reason'],
                'expected_result': decision['expected_result'], 'recovery_plan': decision['recovery_plan']}
            save(path, state)
            record({'command_start': state['command_pending']})
            result = run(argv, max(1, min(300, int(policy.get('command_timeout_seconds', 120)))))
            record({'command_result': result})
            state['last_action_result'] = {'action': 'command', 'argv': argv,
                'exit_code': result['exit_code'], 'expected_result': decision['expected_result']}
            if policy.get('share_command_output') is True:
                state['last_action_result']['output'] = result['output']
            state.pop('command_pending', None)
            state['status'] = 'command_executed' if result['exit_code'] == 0 else 'command_failed'
            save(path, state)
            if approval_rule is not None:
                try:
                    registry.sync({'ran': [approval_rule['key']], 'proposed': [{'key': approval_rule['key'], 'at': time.time()}]})
                except (OSError, ValueError, subprocess.SubprocessError):
                    record({'command_approval_sync_failed': 'ran'})
            return
        if action == 'procedure':
            entry = available[decision['procedure']]
            executable = trusted(entry['executable'])
            if hashlib.sha256(executable.read_bytes()).hexdigest() != entry['sha256']:
                raise ValueError('Approved procedure changed')
            # Recheck after validation so activity that began meanwhile defers.
            observed = run([str(observer)], timeout=20)
            sample = json.loads(observed['output']) if observed['exit_code'] == 0 else {}
            if not quiet(state, sample, time.time(), max(60, int(policy.get('quiet_seconds', 300)))):
                state['status'] = 'deferred_activity_or_unknown'
                save(path, state)
                return
            record({'starting_procedure': decision['procedure']})
            result = run([str(executable)], min(600, int(entry.get('timeout_seconds', 120))))
            # Keep command output local; it is not submitted to the model or central DB.
            record({'procedure': decision['procedure'], 'result': result})
            state['last_action_result'] = {'action': 'procedure', 'procedure': decision['procedure'], 'exit_code': result['exit_code']}
            state['status'] = 'procedure_ok' if result['exit_code'] == 0 else 'procedure_failed'
            state['task_state']['last_procedure'] = decision['procedure']
            state['task_state']['last_exit_code'] = result['exit_code']
        else:
            evidence = inspect_reboot(run)
            handled = maintain_reboot(state, policy, evidence, boot, time.time(), run,
                                      trusted, quiet, lambda: save(path, state), record)
            if not handled:
                state['status'] = 'reboot_deferred'
                if not evidence['required']:
                    state['reboot'].update(status='not_required', blockers=['no_os_reboot_requirement'])
        save(path, state)
    except Exception as error:
        # Do not log HTTP payloads, auth headers or configuration secrets.
        if state.get('current_stage') == 'model_request' and isinstance(locals().get('request_trace'), dict):
            record({'model_request_failed': state.get('model_provider'),
                    'request_id': request_trace.get('request_id'),
                    'source_ip': request_trace.get('source_ip'),
                    'error_type': type(error).__name__})
        state['status'] = 'blocked'
        state['error_type'] = type(error).__name__
        state['error_stage'] = state.get('current_stage', 'initialization')
        state['error_detail'] = stage_error(error, state['error_stage'], state.get('model_provider')) or safe_error(error)
        state['last_failure'] = {'checked_at': time.time(), 'stage': state['error_stage'],
                                 'detail': state['error_detail']}
        state['summary'] = 'Blocked: ' + state['error_detail']
        failed_issue = state.get('issues', {}).get(state.get('active_issue_key'))
        record({'blocked': type(error).__name__, 'detail': state['error_detail'], 'stage': state['error_stage']})
        save(path, state)
        if failed_issue and state.get('error_stage') == 'model_request':
            failed_issue['model_failures'] = failed_issue.get('model_failures', 0) + 1
            failure = 'AI assessment failed (' + state['error_detail'][:500] + ')'
            if failed_issue['model_failures'] >= 3:
                state['status'] = 'needs_escalation'
                state['summary'] = failure + '; three attempts failed. Operator action is needed.'
                escalate_issue_to_operator(failed_issue, state['summary'],
                    state.get('task_state'), collect if 'collect' in locals() else [],
                    focus_guidance if 'focus_guidance' in locals() else None,
                    diagnostic_results if 'diagnostic_results' in locals() else None)
            else:
                failed_issue['status'] = 'pending'
                failed_issue['blocker'] = failure
                failed_issue['next_action_at'] = time.time() + 900
                issue_event(failed_issue, 'assessment_retry', time.time(),
                            {'attempt': failed_issue['model_failures'], 'blocker': failure})
            save(path, state)
        raise SystemExit('Operations agent blocked: ' + state['error_detail'])
    finally:
        item = state.get('issues', {}).get(evidence_run.get('key'))
        if item is not None:
            evidence_flow.settle(item, state.get('status'),
                                 state.get('decision_feedback') or state.get('summary'))
            record({'evidence_outcome': state.get('status'), 'issue': evidence_run['key'],
                    'no_progress_after_evidence': item.get('no_progress_after_evidence', 0)})
            save(path, state)


if __name__ == '__main__':
    main()
