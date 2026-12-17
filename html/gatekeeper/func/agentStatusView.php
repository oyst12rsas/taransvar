<?php
function agentStatusView($agent)
{
    if ($agent === 'report disabled')
        return array('color' => 'yellow', 'label' => 'Report disabled', 'reason' => 'Agent status reporting is disabled.', 'issue' => false);
    if (!is_array($agent))
        return array('color' => 'yellow', 'label' => 'Status unavailable', 'reason' => 'Agent status is unavailable.', 'issue' => true);

    $state = (string)($agent['status'] ?? 'unknown');
    $ssh = is_array($agent['ssh_protection'] ?? null) ? $agent['ssh_protection'] : array();
    $age = isset($agent['age_seconds']) ? (int)$agent['age_seconds'] : null;
    $pending = $agent['pending_operator_messages'] ?? array();
    $messages = is_array($pending) ? array_values(array_filter($pending, 'is_string')) : array();
    if (!empty($agent['ssh_attack_ongoing']))
        return array('color' => 'red', 'label' => 'Attack observed', 'reason' => 'Agent reports an ongoing SSH attack.', 'issue' => true);
    if (!empty($ssh['password_alone_possible']))
        return array('color' => 'yellow', 'label' => 'Needs review', 'reason' => 'SSH password alone may authenticate; a public key is not required.', 'issue' => true);
    $approvalProblem = agentApprovalReportProblem($agent);
    if ($approvalProblem !== '')
        return array('color' => 'yellow', 'label' => 'Approval reporting needs review', 'reason' => $approvalProblem, 'issue' => true);
    if ($age !== null && $age > 180)
        return array('color' => 'yellow', 'label' => 'Stale assessment', 'reason' => 'Agent assessment is '.$age.' seconds old.'.agentWorkerCause($agent['worker'] ?? null), 'issue' => true);
    // "checking" is the worker's interim snapshot while a run talks to the approval
    // service (at most TimeoutStartSec=120 s). A fresh one is a run in progress, not a
    // finding; local findings still show through $messages and the checks above.
    $inProgress = $state === 'checking' && $age !== null && $age <= 150;
    if (($state !== 'ok' && !$inProgress) || count($messages))
        return array('color' => 'yellow', 'label' => 'Needs review', 'reason' => count($messages) ? implode('; ', $messages) : 'Agent status: '.$state.'.', 'issue' => true);
    return array('color' => 'green', 'label' => 'Healthy', 'reason' => 'Agent checks report no pending findings.', 'issue' => false);
}

function agentApprovalReportProblem($agent)
{
    $worker = $agent['worker'] ?? array();
    $heartbeat = $agent['approval_heartbeat'] ?? array();
    if (!empty($worker['google_ssh_reopen']) && ($worker['coordinator_activestate'] ?? '') !== 'active') {
        $timerState = $worker['timer_activestate'] ?? '';
        $workerRunning = in_array($worker['service_activestate'] ?? '', array('active', 'activating'), true);
        if ($timerState === '')
            return 'Google SSH approval timer state could not be verified.';
        if ($timerState !== 'active' || (isset($worker['timer_scheduled']) && !$worker['timer_scheduled'] && !$workerRunning))
            return 'Google SSH approval timer is not scheduled.';
    }
    if (($heartbeat['status'] ?? '') === 'failed')
        return 'Google SSH approval heartbeat failed. Check the approval worker journal.';
    if (isset($heartbeat['age_seconds']) && $heartbeat['age_seconds'] > 180)
        return 'The last accepted Google SSH approval heartbeat is '.$heartbeat['age_seconds'].' seconds old.';
    return '';
}

/** The approval worker's own state, when the node reports it with a stale assessment. */
function agentWorkerCause($worker)
{
    if (!is_array($worker) || !$worker) return '';
    $v = fn($k) => substr(preg_replace('/[^A-Za-z0-9_.-]/', '', (string)($worker[$k] ?? '')), 0, 24);
    $timer = $v('timer_activestate'); $enabled = $v('timer_unitfilestate');
    $result = $v('service_result'); $exit = $v('service_execmainstatus');
    $parts = array();
    if ($timer !== '' && $timer !== 'active' && $v('coordinator_activestate') !== 'active') $parts[] = 'approval timer is '.$timer.($enabled !== '' ? ' ('.$enabled.')' : '');
    if ($v('service_activestate') === 'failed' || ($result !== '' && $result !== 'success'))
        $parts[] = 'last worker run failed ('.($result !== '' ? $result : 'failed').($exit !== '' && $exit !== '0' ? ', exit '.$exit : '').')';
    if (isset($worker['service_last_run_age']) && is_numeric($worker['service_last_run_age'])) {
        $parts[] = 'last run '.(int)$worker['service_last_run_age'].' s ago';
        if (!$parts || count($parts) === 1 && (int)$worker['service_last_run_age'] < 300)
            $parts[] = 'the worker runs and succeeds but does not refresh agent-status.json';
    }
    elseif ($timer === 'active') $parts[] = 'worker has not run since boot';
    return $parts ? ' Cause: '.implode('; ', $parts).'.' : '';
}

function agentStatusEscape($value)
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function agentStatusDetails($agent)
{
    $view = agentStatusView($agent);
    $rows = array(array('Assessment', '<span style="color:'.$view['color'].'">&#9679;</span> '.agentStatusEscape($view['label']).' — '.agentStatusEscape($view['reason'])));
    if (!is_array($agent)) return '<table>'.agentStatusRows($rows).'</table>';
    $ssh = is_array($agent['ssh_protection'] ?? null) ? $agent['ssh_protection'] : array();
    $forwarding = is_array($agent['forwarding'] ?? null) ? $agent['forwarding'] : array();
    $access = is_array($agent['ssh_access'] ?? null) ? $agent['ssh_access'] : array();
    $accessLabels = array('closed'=>'Closed to new connections; approval required',
        'open'=>'Temporarily open to configured sources',
        'disabled'=>'Timed access control disabled',
        'unverified'=>'Firewall enforcement could not be verified');
    $rows[] = array('Administrative SSH access', agentStatusEscape(
        $accessLabels[$access['state'] ?? ''] ?? 'Not reported by this worker version'));
    if (isset($access['expires_at']) && is_numeric($access['expires_at']))
        $rows[] = array('SSH opening expires', agentStatusEscape(gmdate('Y-m-d H:i:s', (int)$access['expires_at']).' UTC'));
    if (isset($access['ipv4'], $access['ipv6']))
        $rows[] = array('SSH access enforcement', agentStatusEscape(
            'IPv4: '.$access['ipv4'].'; IPv6: '.$access['ipv6']));
    $rows[] = array('Overall status', agentStatusEscape($agent['status'] ?? 'unknown'));
    $rows[] = array('SSH protection', agentStatusEscape($ssh['status'] ?? 'unknown'));
    $rows[] = array('SSH authentication', !empty($ssh['password_alone_possible'])
        ? 'Password alone may authenticate; public key not required'
        : 'Password-only authentication not reported');
    $rows[] = array('Authentication methods', agentStatusEscape($ssh['authentication_methods'] ?? 'unknown'));
    $rows[] = array('Firewall checks', 'IPv4: '.(empty($ssh['ipv4_firewall_checked']) ? 'not checked' : 'checked').
        '; IPv6: '.(empty($ssh['ipv6_firewall_checked']) ? 'not checked' : 'checked'));
    $rows[] = array('Approval service', agentStatusEscape($agent['approval_service'] ?? 'unknown'));
    $heartbeat = $agent['approval_heartbeat'] ?? array();
    if (isset($heartbeat['accepted_at']) && is_numeric($heartbeat['accepted_at']))
        $rows[] = array('Last accepted approval heartbeat',
            agentStatusEscape(gmdate('Y-m-d H:i:s', (int)$heartbeat['accepted_at']).' UTC'));
    $rows[] = array('Assessment age', isset($agent['age_seconds']) ? (int)$agent['age_seconds'].' seconds' : 'unknown');
    $rows[] = array('Ongoing SSH attack', !empty($agent['ssh_attack_ongoing']) ? 'Reported' : 'Not reported');
    $rows[] = array('Recovery console available (owner declared)', !empty($agent['recovery_console_verified']) ? 'Yes' : 'No');
    if (array_key_exists('is_gateway', $forwarding))
        $rows[] = array('Agent gateway role', $forwarding['is_gateway'] ? 'Gateway' : 'Node');
    foreach (array('pending_operator_messages' => 'For operator', 'actions' => 'Actions', 'findings' => 'SSH findings') as $field => $label) {
        $values = $field === 'findings' ? ($ssh[$field] ?? array()) : ($agent[$field] ?? array());
        if (is_array($values) && count($values))
            $rows[] = array($label, agentStatusEscape(json_encode($values, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)));
    }
    return '<table>'.agentStatusRows($rows).'</table>';
}

function agentStatusRows($rows)
{
    $html = '';
    foreach ($rows as $row)
        $html .= '<tr><td>'.agentStatusEscape($row[0]).'</td><td>'.$row[1].'</td></tr>';
    return $html;
}

