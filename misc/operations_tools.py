"""Evidence-backed gateway tools. Fixed commands, existing owner/quiet guards."""
from operations_policy import experimental_enabled


def _gateway_tools(policy, results, snapshot):
    if not experimental_enabled(policy):
        return {}
    properties=results.get('gateway_startup',{}).get('result',{}).get('properties',{})
    executable=properties.get('executable',{})
    path=executable.get('path')
    if (properties.get('ActiveState')!='failed' or executable.get('exists') is not True
        or executable.get('regular_file') is not True or not isinstance(path,str) or not path.startswith('/')):
        return {}
    last=snapshot.get('last_action_result') or {}
    syntax_verified=(last.get('argv') in (['/usr/bin/bash','-n',path],['/bin/bash','-n',path])
        and last.get('exit_code')==0 and last.get('read_only') is True
        and isinstance(executable.get('file_identity'),dict) and bool(executable['file_identity'])
        and last.get('startup_file_identity')==executable['file_identity'])
    if not syntax_verified:
        return {'gateway_syntax_check':dict(argv=['/usr/bin/bash','-n',path],requires_quiet=False,
            expected_result='Exit zero establishes shell syntax only; it does not execute the firewall.',
            recovery_plan='Read-only check; inspect reported syntax errors before modifying the script.')}
    if executable.get('executable_by_root') is False:
        return {'gateway_enable_execution':dict(argv=['/bin/chmod','u+x',path],requires_quiet=True,
            expected_result='Startup file gains owner execute permission; verify fresh metadata afterward.',
            recovery_plan='Record original mode before action; restore that mode if permission change needs rollback.')}
    return {'gateway_start':dict(argv=['/usr/bin/systemctl','start','tarasec-gateway.service'],requires_quiet=True,
        expected_result='Service starts; verify service status and forwarding separately before claiming recovery.',
        recovery_plan='Preserve recovery console and current firewall configuration; inspect journal if startup fails.')}


def normalize_tool_reference(decision, catalog):
    """Treat {"action": "command", "tool": <offered name>} without argv as action=tool.

    Local models often name the right offered tool but label it a command. The
    tool still resolves to its fixed, policy-gated argv through resolve_tool, so
    this grants no authority beyond what action=tool already allows.
    """
    if (isinstance(decision, dict) and decision.get('action') == 'command' and 'argv' not in decision
            and decision.get('command') is None and isinstance(decision.get('tool'), str)
            and decision['tool'] in catalog):
        return dict(decision, action='tool')
    return decision


def resolve_tool(decision, catalog):
    name=decision.get('tool')
    if name not in catalog:
        raise ValueError('Tool not currently available')
    tool=catalog[name]
    return dict(action='command',reason=decision['reason'],task_state=decision['task_state'],
        argv=tool['argv'],expected_result=tool['expected_result'],recovery_plan=tool['recovery_plan'])


def gateway_tools(policy, results, snapshot):
    tools = _gateway_tools(policy, results, snapshot)
    if experimental_enabled(policy):
        reporters = results.get('deployment_status', {}).get('result', {}).get('reporters', [])
        if len(reporters) == 1:
            reporter = reporters[0]
            if (reporter.get('regular_file') is True and reporter.get('operations_status_field') is False
                    and reporter.get('sha256') and reporter.get('path')):
                tools['minute_reporter_bridge'] = dict(
                    argv=['/usr/bin/python3', '/usr/local/lib/tarasec-operations/install_operations_reporter_bridge.py',
                          reporter['path'], reporter['sha256']], requires_quiet=True,
                    expected_result='Back up and patch the exact unchanged root-owned reporter to include separate operations/security snapshots. Verify fresh central receipt after cron; no security enrollment performed.',
                    recovery_plan='Restore the printed root-only backup if reporter execution fails; preserve cron schedule and owner configuration.')
    if not experimental_enabled(policy) or 'retention' not in str(policy.get('task', '')).lower():
        return tools
    evidence = results.get('logging_policy', {}).get('result', {}).get('journald_effective', {})
    text = evidence.get('output', '')
    explicit_limit = any(line.strip().startswith('SystemMaxUse=') for line in text.splitlines())
    if evidence.get('exit_code') == 0 and not explicit_limit:
        tools['journal_configure_limit'] = dict(
            argv=['/usr/bin/python3', '/usr/local/lib/tarasec-operations/configure_operations_journal.py'],
            requires_quiet=True,
            expected_result='Install 1G journal bound with 2G keep-free, restart journald, display effective config. Verify logging health next run; no explicit vacuum or DB changes.',
            recovery_plan='Remove only the newly created 60-tarasec-operations.conf drop-in and restart journald if needed. Existing differing owner configuration is preserved.')
    return tools
