<?php
// Also loaded by ajax.php, which does not load index.php's isAdmin().
function unitActivityIsAdmin()
{
    return isset($_SESSION['isAdmin']) && $_SESSION['isAdmin'] == 1;
}

function unitActivityHotspotReports($conn): array
{
    $schema = $conn->query("SHOW TABLES LIKE 'hotspotRegistration'");
    if (!$schema) return [];
    $installed = $schema->num_rows > 0;
    $schema->free();
    if (!$installed) return [];

    $statusColumn = unitActivityIsAdmin() ? 'H.status' : 'NULL AS status';
    $visibility = unitActivityIsAdmin() ? '' :
        "WHERE EXISTS (SELECT 1 FROM partnerRouter R WHERE R.ip=H.overlayIp AND R.showToAdminsOnly=b'0')";
    $result = $conn->query(
        "SELECT INET_NTOA(H.overlayIp) AS ip, $statusColumn, H.lastHeartbeatAt AS reportedAt,
                TIMESTAMPDIFF(SECOND,H.lastHeartbeatAt,NOW()) AS age
         FROM hotspotRegistration H $visibility ORDER BY H.overlayIp"
    );
    $reports = [];
    while ($row = $result->fetch_assoc()) {
        $reports[$row['ip']] = $row;
    }
    $result->free();
    return $reports;
}

function unitActivityLatestReport($partnerStatus, $partnerTime, $partnerAge, ?array $hotspot): array
{
    if (isset($hotspot['reportedAt']) && ($partnerTime === null || $hotspot['reportedAt'] > $partnerTime)) {
        return [$hotspot['status'], $hotspot['reportedAt'], $hotspot['age'], true];
    }
    return [$partnerStatus, $partnerTime, $partnerAge, false];
}

function unitActivityOverview($conn, ?array $hotspots = null)
{
    if (!unitActivityIsAdmin()) return '';
    $result = $conn->query("SELECT R.routerId, P.name, INET_NTOA(R.ip) AS ip, R.status, R.partnerStatusReceived, TIMESTAMPDIFF(SECOND,R.partnerStatusReceived,NOW()) AS age FROM partnerRouter R JOIN partner P ON P.partnerId=R.partnerId ORDER BY P.name,R.routerId");
    $hotspots ??= unitActivityHotspotReports($conn);
    $rows = [];
    while ($row = $result->fetch_assoc()) {
        [$row['status'], $row['partnerStatusReceived'], $row['age']] = unitActivityLatestReport(
            $row['status'], $row['partnerStatusReceived'], $row['age'], $hotspots[$row['ip']] ?? null
        );
        unset($hotspots[$row['ip']]);
        $rows[] = $row;
    }
    $result->free();
    foreach ($hotspots as $hotspot) {
        $rows[] = [
            'routerId' => null, 'name' => 'Self-registered hotspot', 'ip' => $hotspot['ip'],
            'status' => $hotspot['status'], 'partnerStatusReceived' => $hotspot['reportedAt'],
            'age' => $hotspot['age'],
        ];
    }
    $groups = ['Active client traffic' => '', 'Missing reports (over 200 seconds or never received)' => '', 'Other reporting units' => ''];
    $escape = function($value) { return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8'); };
    foreach ($rows as $row) {
        $missing = $row['age'] === null || (int)$row['age'] > 200;
        $fresh = !$missing && (int)$row['age'] <= 130 && (int)$row['age'] >= 0;
        $status = json_decode($row['status'] ?? '', true) ?: [];
        $activity = $status['unitActivity'] ?? [];
        $clients = $activity['clients'] ?? null;
        $clients = is_int($clients) ? $clients : null;
        $ssh = $activity['ssh'] ?? null;
        $group = $missing ? 'Missing reports (over 200 seconds or never received)' : ($fresh && is_int($clients) && $clients > 0 ? 'Active client traffic' : 'Other reporting units');
        $sshText = 'Unknown';
        if (is_array($ssh)) {
            $items = [];
            foreach ($ssh as $session) {
                if (!is_array($session)) continue;
                $user = $session['user'] ?? null;
                $terminal = $session['terminal'] ?? null;
                $items[] = (is_string($user) ? $user : '?').' ('.(is_string($terminal) ? $terminal : '?').')';
            }
            $sshText = count($ssh).(count($ssh) ? ': '.implode(', ', $items) : '');
        }
        $suffix = !$fresh ? ' (stale)' : '';
        $name = $escape($row['name']);
        if ($row['routerId'] !== null) {
            $name = '<a href="index.php?f=unitsMore&amp;id='.(int)$row['routerId'].'">'.$name.'</a>';
        }
        $groups[$group] .= '<tr><td>'.$name.'</td><td>'.$escape($row['ip']).'</td><td>'.$escape($row['partnerStatusReceived'] ?? 'Never').' / '.$escape($row['age'] === null ? 'unknown' : $row['age'].'s').'</td><td>'.$escape(($clients === null ? 'Unknown' : $clients).$suffix).'</td><td>'.$escape($sshText.$suffix).'</td></tr>';
    }
    $html = '<p>Client activity: routed connection packet changes observed in the last five minutes; local server traffic is excluded. SSH: authenticated sessions, including idle and non-terminal sessions. Unknown means unavailable or awaiting a baseline.</p>';
    foreach ($groups as $title => $rows) {
        $html .= '<h3>'.$escape($title).'</h3>'.($rows ? '<table><tr><th>Unit</th><th>IP</th><th>Last report / age</th><th>Active clients</th><th>SSH logins</th></tr>'.$rows.'</table>' : '<p>None.</p>');
    }
    return $html;
}
