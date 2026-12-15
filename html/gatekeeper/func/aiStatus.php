<?php

function aiStatusScalar($value)
{
    if ($value === null || $value === '') {
        return 'unknown';
    }
    if (is_bool($value)) {
        return $value ? 'true' : 'false';
    }
    return (string)$value;
}

function aiStatusIssues($secondsSince, $status)
{
    $issues = array();

    if ($secondsSince === null || $secondsSince > 200) {
        $issues[] = 'ERROR: status report is stale (' . aiStatusScalar($secondsSince) . ' seconds old)';
    } elseif ($secondsSince > 130) {
        $issues[] = 'WARNING: status report is delayed (' . $secondsSince . ' seconds old)';
    }

    if (!is_array($status)) {
        $issues[] = 'ERROR: status JSON is missing or invalid';
        return $issues;
    }

    if (($status['role'] ?? '') === 'managed_server') {
        // Special server (misc/managed_server): its own checks replace the TaraSec fields.
        $words = array('fail' => 'ERROR', 'warn' => 'WARNING', 'unknown' => 'WARNING');
        foreach (is_array($status['checks'] ?? null) ? array_slice($status['checks'], 0, 60) : array() as $check) {
            $state = is_array($check) ? (string)($check['state'] ?? 'unknown') : 'unknown';
            if ($state !== 'ok' && is_array($check)) {
                $issues[] = ($words[$state] ?? 'WARNING') . ': ' . aiStatusScalar($check['role'] ?? '') . ': '
                    . aiStatusScalar($check['title'] ?? '') . ' (' . aiStatusScalar($check['detail'] ?? '') . ')';
            }
        }
        if (!$issues) {
            $issues[] = 'OK: every check of this special server passes';
        }
        return $issues;
    }

    foreach (array('knl' => 'tarakernel', 'lnk' => 'taralink', 'cron' => 'status cron') as $field => $label) {
        if (!array_key_exists($field, $status)) {
            $issues[] = 'WARNING: ' . $label . ' state is not reported';
        } elseif ((string)$status[$field] !== '1') {
            $issues[] = 'ERROR: ' . $label . ' is not running';
        }
    }

	if (!array_key_exists('sshListen', $status)) {
		$issues[] = 'WARNING: administrative SSH listener state is not reported';
	} elseif ((string)$status['sshListen'] !== '1') {
		$issues[] = 'ERROR: administrative SSH is not listening';
	}

    if (array_key_exists('dmesgOk', $status)) {
        if ((string)$status['dmesgOk'] !== '1') {
            $issues[] = 'ERROR: dmesg collection worker is not running';
        }
    } elseif (isset($status['dmesg']) && (int)$status['dmesg'] >= 130) {
        $issues[] = 'ERROR: dmesg data is ' . (int)$status['dmesg'] . ' seconds old';
    }
    if (array_key_exists('trfcOk', $status)) {
        if ((string)$status['trfcOk'] !== '1') {
            $issues[] = 'ERROR: traffic reporting pipeline is not running';
        }
    } elseif (isset($status['trfc']) && (int)$status['trfc'] >= 130) {
        $issues[] = 'NOTICE: traffic data is ' . (int)$status['trfc'] . ' seconds old; this may be normal when there are no users';
    }
    if (isset($status['sqlThrds']) && (int)$status['sqlThrds'] >= 25) {
        $issues[] = 'ERROR: high MariaDB running-thread count (' . (int)$status['sqlThrds'] . ')';
    } elseif (isset($status['sqlThrds']) && (int)$status['sqlThrds'] > 12) {
        $issues[] = 'WARNING: elevated MariaDB running-thread count (' . (int)$status['sqlThrds'] . ')';
    }
    if (!empty($status['bootReq'])) {
        $issues[] = 'WARNING: reboot required';
    }
    if (!empty($status['srvcNtOk'])) {
        $servicesNotOk = array_values(array_filter(
            array_map('trim', explode(',', (string)$status['srvcNtOk'])),
            function ($service) { return $service !== '' && $service !== 'tarasec-gateway.service'; }
        ));
        if ($servicesNotOk) {
            $issues[] = 'ERROR: services not running: ' . implode(',', $servicesNotOk);
        }
    }
    if (isset($status['ld'])) {
        $loads = preg_split('/\s+/', trim((string)$status['ld']));
        $recentLoads = array_slice(array_map('floatval', $loads), 0, 2);
        if ($recentLoads && max($recentLoads) >= 2) {
            $issues[] = 'ERROR: high recent load (' . $status['ld'] . ')';
        } elseif ($recentLoads && max($recentLoads) > 0.7) {
            $issues[] = 'WARNING: elevated recent load (' . $status['ld'] . ')';
        }
    }
    if (isset($status['rsyslog'])) {
        $parts = array();
        foreach (explode(',', $status['rsyslog']) as $item) {
            $pair = explode(':', $item, 2);
            if (count($pair) === 2) {
                $parts[$pair[0]] = $pair[1];
            }
        }
        $rsyslogApplicable = (($parts['rsyslog'] ?? '') !== 'n/a');
        if ($rsyslogApplicable && ($parts['rsyslog'] ?? '') !== 'active') {
            $issues[] = 'ERROR: rsyslog is not active';
        }
        if ($rsyslogApplicable && empty($parts['setup'])) {
            $issues[] = 'ERROR: rsyslog has no forwarding destination';
        }
        if (($parts['log'] ?? '') === '0') {
            $issues[] = 'ERROR: expected firewall LOG rule is missing';
        }
    }
    if (!empty($status['err'])) {
        $severity = isset($status['errSev']) ? $status['errSev'] : 'unknown';
        $errorAge = isset($status['errAge']) ? (int)$status['errAge'] : -1;
        if ($errorAge >= 3600) {
            $issues[] = 'HISTORICAL ERROR (' . $errorAge . ' seconds old, severity ' . $severity . '): ' . $status['err'];
        } else {
            $issues[] = 'REPORTED ERROR (severity ' . $severity . '): ' . $status['err'];
        }
    }
    if (!$issues) {
        $issues[] = 'OK: no issue detected by the dashboard thresholds';
    }
    return $issues;
}

function aiStatusAddress($value)
{
    if (is_int($value) || (is_string($value) && preg_match('/^\d{1,10}$/D', $value))) {
        $number = (float)$value;
        if ($number > 0 && $number <= 4294967295) return long2ip((int)$number);
    }
    return is_string($value) && filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? $value : '';
}

function aiStatusAppendServer(&$lines, $name, $ip, $adminIp, $publicIp, $reportedAt, $secondsSince, $rawStatus, $kind)
{
    $status = json_decode((string)$rawStatus, true);
    $status = is_array($status) ? $status : [];
    $reportedPublicIp = aiStatusAddress($status['publicIP'] ?? null);
    $reportedAdminIp = aiStatusAddress($status['adminIP'] ?? null);
    $publicIp = $reportedPublicIp ?: aiStatusAddress($publicIp);
    $adminIp = $reportedAdminIp ?: aiStatusAddress($adminIp);
    $ip = $adminIp ?: aiStatusAddress($status['ip'] ?? null) ?: $publicIp ?: aiStatusAddress($ip);
    $lines[] = '';
    $lines[] = '============================================================';
    $lines[] = 'SERVER: ' . ($name !== '' ? $name : 'Unnamed');
    $lines[] = 'ROLE: ' . $kind;
    $lines[] = 'IP: ' . ($ip !== '' ? $ip : 'local/not reported');
    $lines[] = 'ADMIN_IP: ' . ($adminIp !== '' ? $adminIp : 'not reported');
    $lines[] = 'PUBLIC_IP: ' . ($publicIp !== '' ? $publicIp : 'not reported');
    $lines[] = 'REPORTED_AT: ' . aiStatusScalar($reportedAt);
    $lines[] = 'SECONDS_SINCE_REPORT: ' . aiStatusScalar($secondsSince);
    $lines[] = 'ASSESSMENT:';
    foreach (aiStatusIssues($secondsSince === null ? null : (int)$secondsSince, $status) as $issue) {
        $lines[] = '- ' . $issue;
    }
    $lines[] = 'STATUS_FIELDS:';
    if (is_array($status)) {
        ksort($status);
        foreach ($status as $key => $value) {
            if (is_array($value) || is_object($value)) {
                $value = json_encode($value, JSON_UNESCAPED_SLASHES);
            }
            $lines[] = $key . '=' . aiStatusScalar($value);
        }
    } else {
        $lines[] = 'invalid_or_missing_status_json';
    }
    $lines[] = 'RAW_STATUS_JSON:';
    $lines[] = is_array($status) ? json_encode($status, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) : aiStatusScalar($rawStatus);
}

function aiStatus()
{
    if (!isAdmin()) {
        http_response_code(403);
        print '<h2>Administrator access required</h2>';
        print '<p>This report contains infrastructure status for every registered server.</p>';
        return;
    }

    $conn = getConnection();
    $lines = array(
        'TARASEC AI STATUS REPORT',
        'GENERATED_UTC: ' . gmdate('Y-m-d\TH:i:s\Z'),
        'SOURCE: TaraSec Gatekeeper administrator dashboard',
        'REPOSITORY: https://github.com/oyst12rsas/taransvar',
        '',
        'AI ANALYSIS REQUEST:',
        'Review every server below. Prioritize current operational failures, distinguish stale or historical counters from active incidents, identify correlated failures, and propose safe verification commands before destructive changes.',
        '',
        'FIELD NOTES:',
        '- knl, lnk and cron: 1 means running.',
		'- sshListen: 1 means the configured administrative SSH port is listening; the port number is not reported.',
		'- IP and ADMIN_IP identify the node through its NetBird management address.',
		'- ADMIN_IP is the node NetBird address used for management and central reporting; PUBLIC_IP is the default-route source address.',
        '- dmesg and trfc: seconds since newest local record; old data alone does not mean failure.',
		'- dmesgOk and trfcOk: 1 means the corresponding collection/reporting pipeline is running.',
        '- sqlThrds: current actively running MariaDB threads.',
        '- sqlConns: current open MariaDB connections, including sleeping connections.',
        '- sqlActive: command/state breakdown for active MariaDB threads (query text omitted).',
		'- dbScan: rows/second scanned by this unit\'s own cron database session; it excludes other units.',
        '- ld: 1, 5 and 15 minute load averages.',
        '- updates: total;security updates.',
        '- log:n/a means a firewall LOG rule is not applicable to that node role.',
        '- Absent traffic can be normal on an idle node.',
    );

    $localSql = "SELECT COALESCE(nickname,'Local server') AS name, COALESCE(INET_NTOA(NULLIF(adminIP,0)),INET_NTOA(NULLIF(publicIP,0)),'') AS ip, COALESCE(INET_NTOA(NULLIF(adminIP,0)),'') AS admin_ip, COALESCE(INET_NTOA(NULLIF(publicIP,0)),'') AS public_ip, networkStatusChecked AS reported_at, TIMESTAMPDIFF(SECOND,networkStatusChecked,NOW()) AS seconds_since, networkStatus AS status FROM setup LIMIT 1";
    $localResult = $conn->query($localSql);
    if ($localResult && ($row = $localResult->fetch_assoc())) {
        aiStatusAppendServer($lines, (string)$row['name'], (string)$row['ip'], (string)$row['admin_ip'], (string)$row['public_ip'], $row['reported_at'], $row['seconds_since'], $row['status'], 'local server');
        $localResult->free();
    }

    $partnerSql = "SELECT R.routerId, COALESCE(P.name,CONCAT('Router ',R.routerId)) AS name, COALESCE(INET_NTOA(R.ip),'') AS ip, R.partnerStatusReceived AS reported_at, TIMESTAMPDIFF(SECOND,R.partnerStatusReceived,NOW()) AS seconds_since, R.status FROM partnerRouter R LEFT JOIN partner P ON P.partnerId=R.partnerId ORDER BY P.name,R.routerId";
    $partnerResult = $conn->query($partnerSql);
    if ($partnerResult) {
        while ($row = $partnerResult->fetch_assoc()) {
            aiStatusAppendServer($lines, (string)$row['name'], (string)$row['ip'], '', '', $row['reported_at'], $row['seconds_since'], $row['status'], 'partner router');
        }
        $partnerResult->free();
    }

    $conn->close();
    $report = implode("\n", $lines);
    ?>
    <style>
    .ai-status-wrap { max-width: 1100px; margin: 20px auto; text-align: left; padding: 0 8px; box-sizing: border-box; }
    .ai-status-actions { margin: 10px 0; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
    .ai-status-actions button { min-height: 44px; padding: 8px 14px; font-size: 16px; touch-action: manipulation; }
    #aiStatusReport { width: 100%; min-height: 650px; box-sizing: border-box; font-family: monospace; white-space: pre-wrap; overflow-wrap: anywhere; user-select: text; -webkit-user-select: text; font-size: 14px; }
    #aiStatusCopyResult { min-height: 1.4em; }
    @media (max-width: 600px) {
        .ai-status-wrap { margin: 10px auto; }
        .ai-status-actions button { width: 100%; }
        #aiStatusCopyResult { width: 100%; }
        #aiStatusReport { min-height: 60vh; font-size: 13px; }
    }
    </style>
    <div class="ai-status-wrap">
        <h2>AI status report</h2>
        <p>This administrator-only report combines the latest status received from the local server and every registered partner. Copy it into an AI conversation when requesting operational help.</p>
        <div class="ai-status-actions">
            <button type="button" id="aiStatusCopyButton" onclick="copyAiStatusReport()">Copy complete report</button>
            <button type="button" onclick="selectAiStatusReport()">Select report</button>
            <span id="aiStatusCopyResult" role="status" aria-live="polite"></span>
        </div>
        <textarea id="aiStatusReport" readonly spellcheck="false" autocapitalize="off" autocomplete="off"><?php print htmlspecialchars($report, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); ?></textarea>
    </div>
    <script>
    function selectAiStatusReport() {
        const report = document.getElementById('aiStatusReport');
        const result = document.getElementById('aiStatusCopyResult');
        report.focus();
        report.select();
        report.setSelectionRange(0, report.value.length);
        result.textContent = 'Report selected — use Copy from your phone menu';
    }

    function copyAiStatusReportLegacy(text) {
        const clipboardField = document.createElement('textarea');
        clipboardField.value = text;
        clipboardField.setAttribute('readonly', '');
        clipboardField.setAttribute('aria-hidden', 'true');
        clipboardField.style.position = 'fixed';
        clipboardField.style.left = '-9999px';
        clipboardField.style.top = '0';
        clipboardField.style.opacity = '0';
        document.body.appendChild(clipboardField);
        clipboardField.focus();
        clipboardField.select();
        clipboardField.setSelectionRange(0, clipboardField.value.length);

        let copied = false;
        try {
            copied = document.execCommand('copy');
        } finally {
            clipboardField.remove();
        }
        return copied;
    }

    async function copyAiStatusReport() {
        const report = document.getElementById('aiStatusReport');
        const result = document.getElementById('aiStatusCopyResult');
        const button = document.getElementById('aiStatusCopyButton');
        button.disabled = true;

        try {
            let copied = false;
            if (navigator.clipboard && window.isSecureContext) {
                try {
                    await navigator.clipboard.writeText(report.value);
                    copied = true;
                } catch (clipboardError) {
                    copied = copyAiStatusReportLegacy(report.value);
                }
            } else {
                copied = copyAiStatusReportLegacy(report.value);
            }

            if (!copied) {
                throw new Error('copy command unavailable');
            }

            result.textContent = 'Complete report copied to clipboard';
            button.textContent = 'Copied ✓';
            window.setTimeout(function () {
                button.textContent = 'Copy complete report';
                button.disabled = false;
            }, 1800);
        } catch (error) {
            button.disabled = false;
            selectAiStatusReport();
            result.textContent = 'Copy was blocked by the browser — report selected; choose Copy';
        }
    }
    </script>
    <?php
}
