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
    // Red means the unit is not being upgraded: an upgrade failed, a ready task was skipped by
    // error, maintenance is failing or blocked, or the unit is outside automatic upgrades while
    // below a required release. Tasks the release policy skips are not errors.
    $assessment = taraSecUpgradeAssessment($status);
    $software = is_array($status['software'] ?? null) ? $status['software'] : [];
    $managed = is_array($software['managed_upgrade'] ?? null) ? $software['managed_upgrade'] : [];
    $enrolled = $managed !== [] || (($software['automatic_upgrade']['enrolled'] ?? null) === true);
    $version = $assessment['installed_version'];
    $problems = []; $notes = []; $color = 'green';
    $raise = static function (string $to) use (&$color) {
        if ($to === 'red' || ($to === 'yellow' && $color === 'green')) $color = $to;
    };
    if (($managed['status'] ?? '') === 'failed') {
        $raise('red');
        $parts = [];
        foreach (array_slice($managed['failed'] ?? [], 0, 5) as $f) if (is_array($f))
            $parts[] = substr((string)($f['component'] ?? ''), 0, 32).(isset($f['detail']) ? ' ('.substr((string)$f['detail'], 0, 120).')' : '');
        $problems[] = 'Upgrade failed'.($parts ? ': '.implode(', ', $parts) : '').'. The fleet is held for this candidate until it recovers.';
    }
    // A task skipped by the release policy (requires_local_testing, requires_manual_installation)
    // is skipped for a reason and is not an error. A task the release made ready but that could
    // not be installed is skipped by error: the controller lists it under pending, with why.
    // It waits for a setup step (a model connection, a web approval): a warning, not an
    // emergency. Failed installations above stay red.
    foreach ($managed['pending'] ?? [] as $entry) if (is_array($entry)) {
        $raise('yellow');
        $problems[] = 'Not installed: '.substr((string)($entry['component'] ?? ''), 0, 32).' ('.substr((string)($entry['reason'] ?? ''), 0, 180).').';
    }
    if (($managed['scheduler']['status'] ?? '') === 'blocked') {
        $raise('red');
        $problems[] = 'Upgrade scheduler blocked: '.substr((string)($managed['scheduler']['reason'] ?? ''), 0, 160).'.';
    }
    // Release notices tell units without coordination to install it. An enrolled unit is
    // upgraded by the rollout, whose own failures are reported above.
    if (!$enrolled) {
        $urgent = array_filter($assessment['pending'], static fn($i) => in_array($i['severity'], ['security', 'important'], true));
        if ($assessment['pending']) {
            $raise($urgent ? 'red' : 'yellow');
            $required = max(array_map(static fn($i) => (int)$i['minimum_version'], $assessment['pending']));
            $problems[] = 'Not receiving automatic upgrades: running release '.($version === null ? 'not reported (old reporter)' : $version).
                ', release '.$required.' required. Run sudo tarasec upgrade on this unit to enroll it.';
        } elseif ($version === null) {
            $raise('yellow');
            $notes[] = 'Installed release not reported.';
        }
    }
    foreach (($software['components'] ?? []) as $name => $component) {
        if (!is_array($component) || ($component['status'] ?? '') !== 'partial') continue;
        if ($name === 'operations') {
            $check = $component['details']['connection_check'] ?? '';
            $why = ['provider_quota_exhausted' => 'model provider credits/quota exhausted',
                    'provider_credential_rejected' => 'model provider credential rejected',
                    'rate_limited' => 'model requests rate limited'][$check] ?? 'needs activation';
            $raise('yellow');
            $notes[] = 'Release incomplete because of operations agent activation: '.$why.'; resume it with sudo tarasec upgrade --configure-operations.';
        } elseif (in_array($name, ['google', 'runtime', 'database', 'gatekeeper', 'taralink'], true)) {
            $raise('yellow');
            $notes[] = ucfirst($name).' is only partly installed.';
        }
    }
    $google = $software['components']['google']['details'] ?? null;
    if (is_array($google) && ($google['approval_worker'] ?? '') === 'needs_configuration') {
        $raise('yellow');
        $notes[] = 'Optional approval worker needs local policy configuration; existing Google web login is independent.';
    }
    if ($assessment['catalog_status'] !== 'ok') { $raise('yellow'); $notes[] = 'Upgrade notice catalog unavailable.'; }
    $automatic = $enrolled || ($software['automatic_upgrade'] ?? null) !== null ? taraSecAutomaticUpgradeView($status) : null;
    if ($automatic && $automatic['color'] !== 'green') {
        // "Not enrolled" is already said, with what to do, by the release line above.
        if (!($problems && ($software['automatic_upgrade']['enrolled'] ?? null) === false)) {
            $raise($automatic['color']);
            if ($automatic['color'] === 'red') $problems[] = $automatic['message']; else $notes[] = $automatic['message'];
        }
    }
    $text = implode(' ', array_merge($problems, $notes));
    if ($text === '') $text = 'Release '.($version ?? 'unknown').'; automatic upgrades working.';
    elseif ($version !== null && !$problems) $text = 'Release '.$version.'. '.$text;
    return ['color' => $color, 'message' => $text, 'assessment' => $assessment];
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
        ($a['scheduler_status'] ?? '') === 'blocked')
        return $view('red', 'last maintenance run failed or is blocked. Inspect the upgrade service journal.');
    if (($a['timer_enabled'] ?? '') !== 'enabled' || ($a['timer_active'] ?? '') !== 'active')
        return $view('red', 'enrolled, but the daily timer is disabled, inactive or unavailable.');
    if (($a['service_active'] ?? '') === 'activating')
        return $view('green', 'maintenance is running; completion has not yet been confirmed.');
    $age = $a['last_run_age_seconds'] ?? null;
    if (!is_numeric($age) || $age < 0 || $age > 36*3600)
        return $view('yellow', 'timer active, but no completed run within 36 hours.');
    // Waiting for the staged rollout or an idle node is normal: shown, not a warning.
    if (($a['scheduler_status'] ?? '') === 'waiting')
        return $view('green', 'timer active; waiting for rollout permission or an idle node.');
    if (($a['service_result'] ?? '') !== 'success') return $view('yellow', 'last run result unavailable.');
    return $view('green', 'daily timer enabled and active; recent maintenance run completed.');
}
