<?php
function sizeToKB(string $str): int
{
    if (!preg_match('/^\s*([\d.]+)\s*([KMGT]?I?)?\s*$/i', $str, $m)) {
        return 0;
    }

    $value = (float)$m[1];
    $unit  = strtoupper($m[2] ?? '');

    $multiplier = match ($unit) {
        'K', 'KI' => 1,
        'M', 'MI' => 1000,
        'G', 'GI' => 1000000,
        'T', 'TI' => 1000000000,
        default   => 1,
    };

    return (int) round($value * $multiplier);
}

function diskStatusPercent($reported)
{
    $parts = preg_split('/\s+/', trim((string)$reported));
    $total = sizeToKB($parts[0] ?? '');
    $used = sizeToKB($parts[1] ?? '');
    return $total > 0 ? (int)round(100 * $used / $total) : 100;
}

function diskStatusThreshold($status)
{
    $value = $status['operationsAgent']['resource_pressure']['disk_threshold_percent'] ?? 85;
    return is_numeric($value) && $value > 0 && $value <= 100 ? (float)$value : 85;
}

function diskStatusCurrentPercent($status)
{
    $value = $status['rootDiskUsedPercent'] ?? null;
    return is_numeric($value) && $value >= 0 && $value <= 100
        ? (float)$value : diskStatusPercent($status['df'] ?? '');
}

function diskStatusIssue($reported, $threshold = 85, $status = array())
{
    $percent = diskStatusCurrentPercent($status + array('df' => $reported));
    if ($percent < $threshold) return null;
    $message = round($percent, 2).'% of disk used (reported total/used/free: '.(string)$reported.').';
    $reports = array(
        'Scheduled retention' => $status['retentionDisk'] ?? null,
        'Operations housekeeping' => $status['operationsAgent']['last_log_rotation'] ?? null,
    );
    $inventory = array();
    foreach ($reports as $label => $report) {
        if (!is_array($report) || !is_numeric($report['checked_at'] ?? null)) continue;
        $before = $report['disk_available_bytes_before'] ?? null;
        $after = $report['disk_available_bytes_after'] ?? null;
        if (!is_numeric($before) || !is_numeric($after)) continue;
        $message .= ' '.$label.' ('.gmdate('M j H:i', (int)$report['checked_at']).' UTC) left '.
            (int)$after.' bytes available ('.(int)$before.' before).';
        if ($after == $before) $message .= ' Available space was unchanged.';
        if (($report['disk_pressure_persists'] ?? null) === true)
            $message .= ' Disk pressure remained after cleanup.';
        $names = array('retention_logrotate' => 'TaraSec log rotation',
            'database_retention' => 'database retention',
            'system_logrotate' => 'system log rotation', 'package_cache' => 'APT cache cleanup');
        foreach ($names as $key => $name) {
            $step = $report['steps'][$key] ?? null;
            if (!is_array($step)) continue;
            $outcome = match ($step['status'] ?? null) {
                'disabled' => 'was disabled by local policy',
                'busy' => 'was skipped because another retention run held the lock',
                'skipped_logrotate_failed' => 'was skipped after log rotation failed',
                default => is_numeric($step['exit_code'] ?? null) ? 'exited '.(int)$step['exit_code'] : null,
            };
            if ($outcome !== null)
                $message .= ' '.$name.' '.$outcome.
                    (is_numeric($step['rows_deleted'] ?? null) ? ' ('.(int)$step['rows_deleted'].' rows deleted)' : '').'.';
        }
        if ($label === 'Scheduled retention') {
            $tables = $report['steps']['database_retention']['tables'] ?? null;
            if (is_array($tables)) {
                foreach ($tables as $table => $details) {
                    if (preg_match('/^[A-Za-z_]+$/D', (string)$table) &&
                        ($details['batch_limit_reached'] ?? null) === true &&
                        is_numeric($details['rows_deleted'] ?? null) &&
                        is_numeric($details['batches'] ?? null)) {
                        $message .= ' '.$table.' reached its retention batch limit ('.
                            (int)$details['rows_deleted'].' rows deleted in '.(int)$details['batches'].
                            ' batches). Remaining eligible rows were not measured.';
                    }
                }
            }
        }
        if (is_array($report['largest_categories'] ?? null) && $report['largest_categories'] && $report['checked_at'] >= ($inventory['checked_at'] ?? 0))
            $inventory = $report;
    }
    if ($inventory) {
        $categories = array();
        foreach (array_slice($inventory['largest_categories'], 0, 5) as $entry) {
            if (is_string($entry['path'] ?? null) && is_numeric($entry['bytes'] ?? null))
                $categories[] = substr($entry['path'], 0, 100).' ('.round($entry['bytes'] / 1048576).' MiB)';
        }
        if ($categories) $message .= ' Largest measured categories'.
            (($inventory['inventory_status'] ?? '') === 'partial' ? ' (partial scan)' : '').
            ': '.implode(', ', $categories).'.';
    }
    $message .= ' On this host, run du -x -h --max-depth=1 / and inspect the largest directories. '.
        'If database files or upgrade backups dominate, add capacity and verify available space with df -h /.';
    return array('severity' => $percent >= 90 ? 'red' : 'yellow', 'label' => 'Disk usage', 'message' => $message);
}

function printDatabaseStorage($report)
{
    if (!is_array($report) || !is_numeric($report['checked_at'] ?? null)) return;
    $escape = fn($value) => htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
    $mib = fn($bytes) => is_numeric($bytes) && $bytes >= 0
        ? number_format($bytes / 1048576, 1).' MiB' : 'Unavailable';
    $checked = (int)$report['checked_at'];
    $age = time() - $checked;
    print '<h2>Database storage</h2>';
    print '<p>Measured '.gmdate('Y-m-d H:i', $checked).' UTC'.
        ($age > 86400 + 3600 || $age < -3600 ? ' (stale)' : '').'.</p>';
    print '<p>TaraSec database directory uses '.$mib($report['schema_directory_bytes'] ?? null).
        (is_string($report['mount'] ?? null) ? ' on '.$escape($report['mount']) : '').'.</p>';
    if (is_numeric($report['traffic_retention_days'] ?? null))
        print '<p>Configured traffic retention is '.(int)$report['traffic_retention_days'].' days.</p>';
    if (!is_array($report['tables'] ?? null) || !$report['tables']) return;
    print '<table><thead><tr><th>Largest tables</th><th>Data</th><th>Indexes</th><th>Estimated rows</th></tr></thead><tbody>';
    foreach (array_slice($report['tables'], 0, 5) as $table) {
        if (!is_string($table['name'] ?? null)) continue;
        $rows = $table['estimated_rows'] ?? null;
        print '<tr><td>'.$escape($table['name']).'</td><td>'.$mib($table['data_bytes'] ?? null).
            '</td><td>'.$mib($table['index_bytes'] ?? null).'</td><td>'.
            (is_numeric($rows) && $rows >= 0 ? number_format($rows) : 'Unavailable').'</td></tr>';
    }
    print '</tbody></table>';
}
