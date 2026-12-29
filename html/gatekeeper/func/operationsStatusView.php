<?php
function operationsSecurityFindings($agent)
{
    if (!is_array($agent)) return array();
    $labels = array(
        'security_worker_missing' => 'Security/approval worker is not installed.',
        'security_config_missing' => 'Security/approval configuration is missing.',
        'security_snapshot_missing' => 'Security assessment snapshot is missing.',
        'security_enrollment_missing_or_unverified' => 'Node-specific security enrollment is missing or unverified.',
        'tarasec-agent-approvals.timer_not_installed' => 'Security/approval timer is not installed.'
    );
    return array_intersect_key($labels, array_flip(array_filter(
        $agent['deployment_findings'] ?? array(), 'is_string')));
}

function operationsIssueHtml($message, $agent)
{
    $html = agentStatusEscape($message);
    if ($message === 'Security agent deployment is incomplete.') {
        $html .= '<details><summary>Missing components</summary><ul>';
        foreach (operationsSecurityFindings($agent) as $detail)
            $html .= '<li>'.agentStatusEscape($detail).'</li>';
        $html .= '</ul></details>';
    }
    return $html;
}

// Report heartbeat freshness separately from the most recent AI assessment.
function operationsActivityBlockerLabel($blocker)
{
    $labels = array(
        'meaningful_hotspot_traffic_within_2_minutes' => 'Meaningful authenticated hotspot use was observed within the last two minutes',
        'demo_feed_url_not_configured' => 'Demo activity feed is not configured; run sudo tarasec upgrade',
        'demo_configuration_or_key_missing' => 'Demo activity configuration or node key is missing',
        'demo_feed_http_403' => 'Demo activity feed rejected this node; check its source-IP enrollment and key',
        'demo_feed_http_409' => 'Demo activity endpoint is not connected to the central database',
        'demo_feed_http_503' => 'Central demo activity feed is unavailable; check its database/schema',
        'demo_feed_unreachable' => 'Cannot reach the configured demo activity feed',
        'demo_activity_unavailable' => 'Demo activity evidence is unavailable',
        'activity_observer_missing_or_stale' => 'Activity observer report is missing or stale',
        'activity_observer_incomplete' => 'Activity observer lacks complete demo or traffic evidence',
        'traffic_activity_unavailable_or_awaiting_baseline' => 'Traffic observer is unavailable or establishing its baseline',
        'gateway_wifi_activity_unavailable' => 'Authenticated Wi-Fi client activity cannot be checked',
        'quiet_period_not_yet_elapsed' => 'Verified quiet time is accumulating; required interval has not elapsed',
        'demo_currently_active' => 'An active demo was reported by the central feed',
        'meaningful_client_traffic_active' => 'Routed client traffic was observed'
    );
    return $labels[$blocker] ?? str_replace('_', ' ', (string)$blocker);
}

// Only critical owner handoffs need the red immediate-intervention indicator.
// Non-urgent warnings remain visible in the yellow tracked-issue list. Issues
// still being worked and resource pressure already shown elsewhere are omitted.
function operationsInterventionEntries($agent, $now = null, array $notRunning = array())
{
    if (!is_array($agent) || !is_array($agent['issues'] ?? null)) return array();
    $now = $now ?? time();
    // Stable within each priority: owner action, blocked, other actionable cases.
    $groups = [[], [], []];
    foreach ($agent['issues'] as $item) {
        if (!is_array($item)) continue;
        $state = (string)($item['status'] ?? '');
        $key = (string)($item['key'] ?? '');
        // A finding classified as a warning remains yellow whether it is open,
        // stalled or handed to the owner. Red is reserved for critical cases.
        if ($key === 'ssh_policy:closed_honeypot') continue; // Stored issue rows lack severity.
        if (in_array(($item['severity'] ?? 'critical'), array('warning', 'info'), true)) continue;
        // Nothing to do on this unit (catalog action "ignore"): listed, never red.
        if (($item['action'] ?? '') === 'ignore') continue;
        $title = trim((string)($item['description'] ?? '')) ?: ($key ?: 'Maintenance issue');
        if ($state === 'with_owner') {
            // Keep the history and one-hour recovery confirmation for an owner
            // case, but stop calling it immediate intervention after a fresh
            // check has stopped detecting it.
            if (($item['detected'] ?? true) === false) continue;
            $note = is_string($item['owner_note'] ?? null) && $item['owner_note'] !== '' ? $item['owner_note']
                : (is_string($item['blocker'] ?? null) ? $item['blocker'] : '');
            $reason = $title.' (with you; settle it on the Issues page when done)'.($note !== '' ? ': '.$note : '');
            $groups[0][] = ['title' => $title, 'reason' => $reason];
            continue;
        }
        if (!in_array($state, array('open', 'pending', 'blocked', 'verification_pending'), true)) continue;
        if ($key === '' || strncmp($key, 'resource:', 9) === 0) continue;
        $service = strncmp($key, 'service:', 8) === 0 ? substr($key, 8) : null;
        if ($service !== null && (in_array($service, $notRunning, true) || in_array(preg_replace('/\.service$/', '', $service), $notRunning, true))) continue;
        $age = max(0, $now - (float)($item['discovered_at'] ?? $now));
        if ($service === null && $state !== 'blocked' && $age < 86400) continue;
        $since = $age >= 86400 ? floor($age / 86400).' days' : ($age >= 3600 ? floor($age / 3600).' hours' : 'under an hour');
        $reason = $title.' ('.str_replace('_', ' ', $state).' for '.$since.')';
        if (is_string($item['blocker'] ?? null) && $item['blocker'] !== '') $reason .= ': '.$item['blocker'];
        $groups[$state === 'blocked' ? 1 : 2][] = ['title' => $title, 'reason' => $reason];
    }
    return array_merge(...$groups);
}

// Why a tracked issue is information and not a problem to solve, or null when it is a problem.
function operationsIssueInformation(array $item): ?string
{
    if (($item['status'] ?? '') === 'with_owner' && ($item['detected'] ?? true) === false)
        return 'cleared; closes by itself after an hour';
    if (($item['key'] ?? '') === 'ssh_policy:closed_honeypot') return 'optional choice';
    if (($item['action'] ?? '') === 'ignore') return 'nothing to do on this unit';
    if (($item['severity'] ?? '') === 'info') return 'no fault; can be done by hand';
    return null;
}

// Whether the Needs intervention dot already names this issue.
function unitInterventionNames(array $reasons, string $description): bool
{
    foreach ($reasons as $reason)
        if (strncmp((string)$reason, $description.' (', strlen($description) + 2) === 0) return true;
    return false;
}

function operationsInterventionNeeded($agent, $now = null, array $notRunning = array())
{
    return array_column(operationsInterventionEntries($agent, $now, $notRunning), 'reason');
}

// The reasons behind the "Needs intervention" dot for one reported status. The
// units list (hover) and the unit page (click) both use this, so they agree.
function unitInterventionEntries($status)
{
    $notRunning = array_map('trim', explode(',', (string)($status['srvcNtOk'] ?? '')));
    return operationsInterventionEntries($status['operationsAgent'] ?? null, null, $notRunning);
}

function unitInterventionReasons($status)
{
    return array_column(unitInterventionEntries($status), 'reason');
}

function unitInterventionLabel(int $count): string
{
    return 'Needs intervention'.($count > 1 ? " ($count)" : '');
}

function unitInterventionTooltip($status, bool $isAdmin): string
{
    $entries = unitInterventionEntries($status);
    if (!$entries) return '';
    if (!$isAdmin) {
        return 'Needs intervention: '.unitInterventionForViewer(array_column($entries, 'reason'), false)[0];
    }
    $title = preg_replace('/\s+/u', ' ', $entries[0]['title']);
    if (preg_match('/^(.{100})./u', $title, $match)) $title = rtrim($match[1]).'…';
    return unitInterventionLabel(count($entries)).': '.$title;
}

// What a viewer may read of those reasons: admins all of it, others only how many.
function unitInterventionForViewer(array $reasons, bool $isAdmin): array
{
    if ($isAdmin || !$reasons) return $reasons;
    $count = count($reasons);
    return array($count.($count === 1 ? ' issue' : ' issues').'. Login as admin to see the full info.');
}

function operationsStatusIssues($agent)
{
    if (!is_array($agent)) return array('Operations report is unavailable or invalid.');
    $issues = array();
    if (!empty($agent['manual_issue_sync_error'])) $issues[] = 'Local issue history synchronization unavailable; inspect the local database and operations worker installation.';
    $observer = $agent['activity_observer'] ?? null;
    if (is_array($observer) && ($observer['status'] ?? '') !== 'ready') {
        foreach (($observer['blockers'] ?? array()) as $blocker)
            if (is_string($blocker)) $issues[] = 'Activity monitoring: '.operationsActivityBlockerLabel($blocker).'.';
    }
    $status = (string)($agent['status'] ?? 'unknown');
    if (in_array($status, array('stale', 'unavailable', 'unknown'), true))
        $issues[] = 'Operations report is '.$status.'.';
    elseif (isset($agent['age_seconds']) && (int)$agent['age_seconds'] > 180)
        $issues[] = 'Operations heartbeat is stale.';
    if (!empty($agent['resource_pressure']['triggered']))
        $issues[] = 'Configured resource-pressure threshold reached.';
    $messages = array(
        'model_budget_deferred' => 'AI assessment deferred: model-call budget reached. Local monitoring continues.',
        'blocked' => 'Operations worker is currently blocked.',
        'command_failed' => 'Current maintenance command failed.',
        'model_stalled' => 'Last AI assessment did not advance the task.'
    );
    if (isset($messages[$status])) $issues[] = $messages[$status];
    if ($status === 'model_stalled' && is_string($agent['decision_feedback'] ?? null))
        $issues[] = 'Decision needs correction: '.$agent['decision_feedback'];
    if ($status === 'blocked') {
        $stage = $agent['error_stage'] ?? null;
        $detail = $agent['error_detail'] ?? null;
        if (is_string($detail) && $detail !== '')
            $issues[] = 'Blocker'.(is_string($stage) && $stage !== '' ? ' at '.$stage : '').': '.$detail;
        else $issues[] = 'Blocker reason was not included in this report; inspect the node worker journal.';
    }
    if (is_array($agent['reboot'] ?? null)) {
        $reboot = $agent['reboot'];
        if (!empty($reboot['required']) || in_array($reboot['status'] ?? '', array('verification_pending','failed','awaiting_boot'), true)) {
            $issues[] = 'Reboot maintenance: '.str_replace('_', ' ', (string)($reboot['status'] ?? 'unknown')).'.';
            foreach (($reboot['blockers'] ?? array()) as $blocker)
                if (is_string($blocker)) $issues[] = 'Reboot: '.operationsActivityBlockerLabel($blocker).'.';
            $boot = is_array($reboot['boot_evidence'] ?? null) ? $reboot['boot_evidence'] : null;
            if ($boot && isset($boot['cause'])) {
                $s = fn($k) => substr(strip_tags((string)($boot[$k] ?? '')), 0, 160);
                $issues[] = 'Reboot came back on kernel '.$s('booted_kernel').', not '.$s('target_kernel').': '.$s('cause')
                    .' (boot image '.$s('boot_image').', grub.cfg first '.$s('grub_cfg_first_kernel').', GRUB_DEFAULT '.($s('grub_default') !== '' ? $s('grub_default') : 'unset')
                    .', '.$s('firmware').', '.$s('virtualization').').';
            }
        }
    }
    $security = operationsSecurityFindings($agent);
    if ($security) $issues[] = 'Security agent deployment is incomplete.';
    foreach (($agent['deployment_summary'] ?? array()) as $message)
        if (is_string($message) && $message !== '' && !in_array($message, $security, true)) $issues[] = $message;
    if (empty($agent['deployment_summary'])) {
        foreach (($agent['deployment_findings'] ?? array()) as $finding)
            if (is_string($finding) && !isset($security[$finding])) $issues[] = str_replace('_', ' ', $finding);
    }
    return array_values(array_unique($issues));
}

function operationsStatusDetails($agent, bool $includeIssues = true)
{
    if (!is_array($agent)) return 'Operations report is unavailable or invalid.';
    $rows = array(
        'Maintenance mode' => $agent['mode'] ?? 'Not reported',
        'Worker status' => $agent['status'] ?? 'unknown',
        'Last assessment result' => $agent['last_assessment_status'] ?? 'unknown'
    );
    if (($agent['last_assessment_status'] ?? '') === 'reported') {
        $summary = trim((string)($agent['summary'] ?? ''));
        if ($summary !== '') $rows['AI report'] = $summary;
        $task = is_array($agent['task_state'] ?? null) ? $agent['task_state'] : array();
        $next = trim((string)($task['next_check'] ?? ''));
        if ($next !== '') $rows['AI-proposed next step'] = $next;
        foreach (array('blockers' => 'AI-reported blockers', 'pending' => 'AI-reported pending work') as $field => $label) {
            $values = array_slice(is_array($task[$field] ?? null) ? $task[$field] : array(), 0, 8);
            $values = array_values(array_filter($values, 'is_string'));
            $values = array_values(array_filter(array_map(fn($value) => substr(trim($value), 0, 500), $values), 'strlen'));
            if ($values) $rows[$label] = implode('; ', $values);
        }
    }
    if (is_string($agent['decision_feedback'] ?? null) && $agent['decision_feedback'] !== '')
        $rows['Last decision correction'] = $agent['decision_feedback'];
    foreach (array('worker_heartbeat_at' => 'Worker heartbeat', 'assessment_checked_at' => 'Last AI assessment',
                   'deployment_checked_at' => 'Deployment findings checked') as $field => $label) {
        $timestamp = $agent[$field] ?? null;
        $rows[$label] = is_numeric($timestamp) && $timestamp > 0
            ? gmdate('Y-m-d H:i:s', (int)$timestamp).' UTC'
            : 'Not reported; findings may reflect an earlier assessment';
    }
    $failure = $agent['last_failure'] ?? null;
    if (is_array($failure)) {
        $stamp = $failure['checked_at'] ?? null;
        $rows['Recorded failure time'] = is_numeric($stamp) && $stamp > 0
            ? gmdate('Y-m-d H:i:s', (int)$stamp).' UTC' : 'Not reported';
        $rows['Recorded failure stage'] = $failure['stage'] ?? 'Not reported';
        $rows['Recorded failure reason'] = $failure['detail'] ?? 'Not reported';
        if (($agent['status'] ?? '') !== 'blocked')
            $rows['Failure context'] = 'Historical failure; the current worker status is shown above.';
    }
    if (is_array($agent['reboot'] ?? null)) {
        $rows['Reboot maintenance'] = str_replace('_', ' ', (string)($agent['reboot']['status'] ?? 'unknown'));
        if (!empty($agent['reboot']['target_kernel'])) $rows['Reboot target kernel'] = $agent['reboot']['target_kernel'];
    }
    $html = '<table>';
    foreach ($rows as $label => $value)
        $html .= '<tr><td>'.agentStatusEscape($label).'</td><td>'.agentStatusEscape($value).'</td></tr>';
    $html .= '</table>';
    if ($includeIssues) $html .= operationsMaintenanceDetails($agent);

    $issues = operationsStatusIssues($agent);
    if ($issues) {
        $html .= '<p>Current reported issues:</p><ul>';
        foreach ($issues as $issue) $html .= '<li>'.operationsIssueHtml($issue, $agent).'</li>';
        $html .= '</ul>';
    }
    return $html;
}



/** $issueBase: another machine's Gatekeeper URL; each issue then links to its page there. */
function operationsMaintenanceDetails($agent, bool $expanded = false, ?string $issueBase = null, ?string $machine = null): string
{
    if (!is_array($agent)) return '<p>Operations report is unavailable.</p>';
    $html = '';
    if (isset($agent['status']) || isset($agent['last_assessment_status']))
        $html = '<p>Worker: '.agentStatusEscape($agent['status'] ?? 'unknown').'. Last assessment: '.agentStatusEscape($agent['last_assessment_status'] ?? 'unknown').'.</p>';
    if (is_array($agent['upgrade'] ?? null)) {
        $html .= '<p>TaraSec upgrade: '.agentStatusEscape(str_replace('_', ' ', (string)($agent['upgrade']['status'] ?? 'unknown'))).'</p>';
        if (!empty($agent['upgrade']['reason'])) $html .= '<p>'.agentStatusEscape($agent['upgrade']['reason']).'</p>';
    }
    $reboot = $agent['reboot'] ?? null;
    if (is_array($reboot)) {
        $html .= '<p>Reboot: '.agentStatusEscape(str_replace('_',' ',(string)($reboot['status'] ?? 'unknown'))).'</p>';
        if (!empty($reboot['target_kernel'])) $html .= '<p>Target kernel: '.agentStatusEscape($reboot['target_kernel']).'</p>';
        foreach (($reboot['blockers'] ?? []) as $blocker) {
            $labels = [
                'interactive_sessions_active_or_unknown' => 'Interactive sessions are active, or their absence could not be verified. Reboot is deferred.',
                'interactive_session_recently_active' => 'A login session has recent activity or was opened within the configured idle interval. Reboot is deferred.',
                'interactive_session_activity_unverified' => 'Login session activity could not be measured. Reboot is deferred.',
                'invalid_reboot_session_idle_seconds' => 'The reboot session idle interval is invalid; configure an integer of at least 60 seconds.',
            ];
            $label = $labels[$blocker] ?? operationsActivityBlockerLabel($blocker);
            $html .= '<p>Reboot blocker: '.agentStatusEscape($label).'</p>';
        }
    }
    foreach (array_slice(is_array($agent['issues'] ?? null) ? $agent['issues'] : [], 0, 64) as $item) {
        if (!is_array($item)) continue;
        $html .= '<details'.($expanded ? ' open' : '').'><summary>'.agentStatusEscape($item['description'] ?? 'Issue').' — '.agentStatusEscape($item['status'] ?? 'unknown').'</summary>';
        foreach (['discovered_at'=>'Discovered', 'checked_at'=>'Last update', 'next_action_at'=>'Next action', 'solved_at'=>'Solved'] as $key=>$label)
            if (is_numeric($item[$key] ?? null)) $html .= '<p>'.$label.': '.gmdate('Y-m-d H:i:s', (int)$item[$key]).' UTC</p>';
        if ($issueBase !== null && !empty($item['key']))
            $html .= '<p><a href="'.agentStatusEscape($issueBase.'?'.http_build_query(['f'=>'issue', 'key'=>(string)$item['key']])).'">Open on '
                .agentStatusEscape($machine ?? 'the machine').' to settle or review</a></p>';
        if (!empty($item['status_explanation'])) $html .= '<p>'.agentStatusEscape($item['status_explanation']).'</p>';
        if (!empty($item['proposed_action'])) $html .= '<p>Proposed action: '.agentStatusEscape($item['proposed_action']).'</p>';
        if (is_array($item['evidence_summary'] ?? null))
            $html .= '<details><summary>Evidence for review</summary><pre>'.agentStatusEscape(json_encode($item['evidence_summary'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)).'</pre></details>';
        if (!empty($item['verification_needed'])) $html .= '<p>Required check: '.agentStatusEscape($item['verification_needed']).'</p>';
        if (!empty($item['blocker'])) $html .= '<p>Blocker: '.agentStatusEscape($item['blocker']).'</p>';
        $html .= '<p>Verification: '.agentStatusEscape($item['verification'] ?? 'unknown').'</p><ul>';
        foreach (array_slice($item['history'] ?? [], 0, 16) as $event) {
            $detail = $event['detail'] ?? null;
            $text = is_string($detail) ? $detail : implode('; ', array_filter([
                !empty($detail['evidence']) ? 'Evidence: '.$detail['evidence'] : '',
                isset($detail['worker_status']) ? 'Worker: '.str_replace('_',' ',$detail['worker_status']) : '',
                isset($detail['action']) ? 'Action: '.$detail['action'] : '',
                isset($detail['exit_code']) ? 'Exit code: '.$detail['exit_code'] : '',
                !empty($detail['blocker']) ? 'Blocker: '.$detail['blocker'] : '',
                !empty($detail['next_check']) ? 'Next check: '.$detail['next_check'] : ''
            ]));
            $stamp = is_numeric($event['at'] ?? null) ? gmdate('Y-m-d H:i:s',(int)$event['at']).' UTC — ' : '';
            $html .= '<li>'.agentStatusEscape($stamp.($event['kind'] ?? '').': '.$text).'</li>';
        }
        $html .= '</ul><p>Complete received history is retained in issueReport. Command arguments remain on the node.</p></details>';
    }

    if (empty($agent['issues'])) $html .= '<p>No issues in this list.</p>';
    return $html;
}

function operationsStoredIssues($conn, string $ip, bool $includeSolved = true, int $offset = 0, ?string $issueKey = null): array
{
    // Additive rollout: old databases continue to show the ordinary status page.
    $version = $conn->query('SELECT dbVersion FROM setup LIMIT 1')->fetch_assoc();
    if ((int)($version['dbVersion'] ?? 0) < 100) return [];
    $filter = $includeSolved ? '' : ' AND status NOT IN ("solved","settled")';
    if ($issueKey !== null) $filter .= ' AND issueKey=?';
    $stmt = $conn->prepare('SELECT * FROM issue WHERE nodeIp=INET_ATON(?)'.$filter.' ORDER BY status IN ("solved","settled"), status<>"with_owner", discoveredAt, issueId LIMIT 65 OFFSET ?');
    $offset = max(0, $offset);
    if ($issueKey === null) $stmt->bind_param('si', $ip, $offset);
    else $stmt->bind_param('ssi', $ip, $issueKey, $offset); $stmt->execute(); $rows=$stmt->get_result()->fetch_all(MYSQLI_ASSOC); $stmt->close();
    $items=[];
    foreach ($rows as $row) {
        $id=(int)$row['issueId'];
        $stmt=$conn->prepare('SELECT reportedAt,kind,detail FROM issueReport WHERE issueId=? ORDER BY reportId DESC LIMIT 16');
        $stmt->bind_param('i',$id); $stmt->execute(); $events=$stmt->get_result()->fetch_all(MYSQLI_ASSOC); $stmt->close();
        $items[]=['key'=>$row['issueKey'],'description'=>$row['description'],'status'=>$row['status'],
            'discovered_at'=>$row['discoveredAt'],'checked_at'=>$row['checkedAt'],'next_action_at'=>$row['nextActionAt'],
            'solved_at'=>$row['solvedAt'],'verification'=>$row['verification'],'blocker'=>$row['blocker'],
            'history'=>array_map(fn($event)=>['at'=>$event['reportedAt'],'kind'=>$event['kind'],'detail'=>json_decode($event['detail'],true)],array_reverse($events))];
    }
    return $items;
}
