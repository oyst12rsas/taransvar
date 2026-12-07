<?php
// Notices are data only. They never contain commands, source URLs or local grants.
function taraSecUpgradeAssessment(array $status, ?array $catalog = null): array
{
    $software = is_array($status['software'] ?? null) ? $status['software'] : [];
    $version = $software['version'] ?? null;
    if (!is_int($version) || $version < 0) $version = null;
    $role = ($status['role'] ?? '') === 'global_db' ? 'database' : ($status['role'] ?? 'unknown');
    $result = ['checked_at'=>time(), 'installed_version'=>$version, 'pending'=>[], 'catalog_status'=>'ok'];
    if ($catalog === null) {
        $path = '/etc/tarasec/upgrade-notices.json';
        if (!file_exists($path)) $path = __DIR__.'/../upgrade-notices.json';
        $raw = @file_get_contents($path, false, null, 0, 65537);
        $catalog = is_string($raw) && strlen($raw) <= 65536 ? json_decode($raw, true) : null;
    }
    if (!is_array($catalog) || !is_array($catalog['notices'] ?? null) || count($catalog['notices']) > 8) {
        $result['catalog_status'] = 'unavailable';
        return $result;
    }
    foreach ($catalog['notices'] as $item) {
        if (!is_array($item) || !is_string($item['id'] ?? null) ||
            !preg_match('/^[a-zA-Z0-9_.-]{1,64}$/D', $item['id']) ||
            !is_int($item['minimum_version'] ?? null) || $item['minimum_version'] < 1 ||
            !in_array($item['severity'] ?? '', ['security','important','routine'], true) ||
            !is_array($item['roles'] ?? null) || !$item['roles'] || count($item['roles']) > 3 ||
            array_diff($item['roles'], ['database','gateway','node']) || !is_string($item['note'] ?? null) ||
            strlen($item['note']) > 192 || !is_string($item['network_impact'] ?? '') ||
            strlen($item['network_impact'] ?? '') > 128) {
            $result['catalog_status'] = 'unavailable';
            $result['pending'] = [];
            return $result;
        }
        // Unknown role cannot establish that a role-specific notice is irrelevant.
        if ($role !== 'unknown' && !in_array($role, $item['roles'], true)) continue;
        if ($version !== null && $version >= $item['minimum_version']) continue;
        $result['pending'][] = array_intersect_key($item, array_flip(
            ['id','minimum_version','severity','note','network_impact']));
    }
    return $result;
}
function taraSecUpgradeView(array $status): array
{
    // Reevaluate at display time: new DB notices affect even offline/legacy units.
    $assessment = taraSecUpgradeAssessment($status);
    $color = $assessment['catalog_status'] !== 'ok' ? 'yellow' : 'green';
    $messages = [];
    foreach ($assessment['pending'] as $item) {
        if (in_array($item['severity'], ['security','important'], true)) $color = 'red';
        elseif ($color !== 'red') $color = 'yellow';
        $messages[] = strtoupper($item['severity']).': '.$item['note'].' '.($item['network_impact'] ?? '').
            ' Required release: '.$item['minimum_version'].'.';
    }
    $google = $status['software']['components']['google']['details'] ?? null;
    if (is_array($google) && ($google['approval_worker'] ?? '') === 'needs_configuration') {
        if ($color === 'green') $color = 'yellow';
        $messages[] = 'Optional approval worker needs local policy configuration; existing Google web login is independent.';
    }
    $managed=$status['software']['managed_upgrade']??[];
    if (is_array($managed)&&($managed['status']??'')==='failed') {
        $color='red';$messages[]='Daily upgrade failed verification; the fleet is held for this candidate until it recovers. See Upgrade rollout on the central server.';
    } elseif (is_array($managed)&&($managed['status']??'')==='pending') {
        if ($color==='green')$color='yellow';
        foreach($managed['pending']??[] as $entry) if(is_array($entry))
            $messages[]='Daily setup prerequisite: '.substr((string)($entry['component']??''),0,32).': '.substr((string)($entry['reason']??''),0,180);
    }
    if (is_array($managed)&&!empty($managed['withheld_tasks'])) {
        $color='red';
        foreach($managed['withheld_tasks'] as $task) if(is_array($task))
            $messages[]='Task skipped: '.substr((string)($task['component']??''),0,40).' — '.substr((string)($task['state']??''),0,40).'.';
    }
    if (is_array($managed)&&($managed['scheduler']['status']??'')==='blocked') {
        $color='red';$messages[]='Daily upgrade scheduler blocked: '.substr((string)($managed['scheduler']['reason']??''),0,160).'.';
    }
    $version = $assessment['installed_version'];
    if ($version === null && $color === 'green') $color = 'yellow';
    $text = 'Installed TaraSec release: '.($version === null ? 'not reported' : $version).'.';
    $partial = [];
    foreach (($status['software']['components'] ?? []) as $name=>$component) {
        if (!is_array($component) || ($component['status'] ?? '') !== 'partial') continue;
        if ($name === 'operations') {
            $partial[] = 'operations agent activation';
            $check = $component['details']['connection_check'] ?? '';
            if ($check === 'provider_quota_exhausted') $text .= ' Model provider credits/quota exhausted; restore billing for the credential used by Flowise.';
            elseif ($check === 'provider_credential_rejected') $text .= ' Model provider API credential rejected; repair the credential used by the configured flow.';
            elseif ($check === 'rate_limited') $text .= ' Model request rate limited; retry after the provider cooldown.';
            $text .= ' Resume the installed operations agent on this server with sudo ./tarasec upgrade --configure-operations.';
        } elseif (in_array($name, ['google','runtime','database','gatekeeper','taralink'], true)) $partial[] = $name;
    }
    if ($partial) $text .= ' Combined release is incomplete because of '.implode(', ', $partial).'; this does not mean completed components are missing.';

    if ($assessment['catalog_status'] !== 'ok') $text .= ' Upgrade notice catalog unavailable.';
    if ($messages) $text .= ' '.implode(' ', $messages);
    $automatic = taraSecAutomaticUpgradeView($status);
    if ($automatic['color'] === 'red') $color = 'red';
    elseif ($automatic['color'] === 'yellow' && $color === 'green') $color = 'yellow';
    $text .= ' '.$automatic['message'];
    return ['color'=>$color, 'message'=>$text, 'assessment'=>$assessment];
}

// Enrollment/scheduler health is independent of the installed release notice.
function taraSecAutomaticUpgradeView(array $status, ?int $now = null): array
{
    $now ??= time();
    $a = $status['software']['automatic_upgrade'] ?? null;
    $view = fn($color, $message) => ['color'=>$color, 'message'=>'Automatic upgrades: '.$message];
    if (!is_array($a) || !is_numeric($a['checked_at'] ?? null) ||
        $now - $a['checked_at'] > 300 || $a['checked_at'] > $now + 60)
        return $view('yellow', 'not reported or report is stale. Update the node reporter.');
    if (($a['enrolled'] ?? null) === false)
        return $view('red', 'not enrolled in managed daily maintenance.');
    if (($a['enrolled'] ?? null) !== true) return $view('yellow', 'enrollment unknown.');
    if (($a['service_active'] ?? '') === 'failed' ||
        !in_array($a['service_result'] ?? '', ['', 'success', 'unknown'], true) ||
        ($a['scheduler_status'] ?? '') === 'blocked') {
        $reason = is_string($a['scheduler_reason'] ?? null) ? trim(substr($a['scheduler_reason'], 0, 180)) : '';
        return $view('red', 'last maintenance run failed or is blocked'.($reason ? ': '.$reason : '.').
            ' Inspect the upgrade service journal.');
    }
    if (($a['timer_enabled'] ?? '') !== 'enabled' || ($a['timer_active'] ?? '') !== 'active')
        return $view('red', 'enrolled, but the daily timer is disabled, inactive or unavailable.');
    if (($a['service_active'] ?? '') === 'activating')
        return $view('green', 'maintenance is running; completion has not yet been confirmed.');
    $schedulerAge = $a['scheduler_check_age_seconds'] ?? null;
    if (($a['scheduler_status'] ?? '') === 'waiting' && is_numeric($schedulerAge) &&
        $schedulerAge >= 0 && $schedulerAge <= 36*3600) {
        $reason = is_string($a['scheduler_reason'] ?? null) ? trim(substr($a['scheduler_reason'], 0, 180)) : '';
        $retry = is_numeric($a['scheduler_retry_at'] ?? null) ? ' Retry after '.gmdate('Y-m-d H:i', (int)$a['scheduler_retry_at']).' UTC.' : '';
        return $view('yellow', 'latest run checked rollout/activity and is waiting'.($reason ? ': '.$reason : '.').$retry);
    }
    $age = $a['last_run_age_seconds'] ?? null;
    if (!is_numeric($age) || $age < 0 || $age > 36*3600) {
        $next = is_string($a['timer_next_elapse'] ?? null) ? trim(substr($a['timer_next_elapse'], 0, 80)) : '';
        $enrollmentAge = $a['enrollment_age_seconds'] ?? null;
        if (is_numeric($enrollmentAge) && $enrollmentAge >= 0 && $enrollmentAge <= 36*3600)
            return $view('yellow', 'daily maintenance was enrolled recently; waiting for its first scheduled run'.
                ($next !== '' && !in_array(strtolower($next), ['n/a','unknown','0'], true) ? '; next trigger: '.$next : '.'));
        if ($next !== '' && !in_array(strtolower($next), ['n/a','unknown','0'], true))
            return $view('yellow', 'no recent completed run is recorded; next timer trigger: '.$next.'. Check the managed service journal if that trigger has passed.');
        return $view('yellow', 'timer active, but no completed run within 36 hours.');
    }
    if (($a['scheduler_status'] ?? '') === 'waiting')
        return $view('yellow', 'timer active; waiting for rollout permission or an idle node.');
    if (($a['service_result'] ?? '') !== 'success') return $view('yellow', 'last run result unavailable.');
    return $view('green', 'daily timer enabled and active; recent maintenance run completed.');
}
