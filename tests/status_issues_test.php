<?php
// The unit's own problem list (misc/status_issues.pm, sent by crontasks.pl) must
// match the checks the Gatekeeper pages ran before units sent one, and the pages
// must show that list instead of running the checks again.
// Run: php tests/status_issues_test.php
require_once __DIR__ . '/../html/gatekeeper/func/unitsMore.php';

$failed = 0;
function verify(bool $ok, string $name): void {
    global $failed;
    echo ($ok ? 'PASS ' : 'FAIL ') . $name . "\n";
    if (!$ok) $failed++;
}

function perlIssues(array $status): array {
    $cmd = 'perl -I ' . escapeshellarg(__DIR__ . '/../misc') . ' -MJSON::PP -Mstatus_issues=status_issues -e '
        . escapeshellarg('local $/; my $s = JSON::PP->new->decode(<STDIN>); print JSON::PP->new->canonical->encode(status_issues($s));');
    $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w']], $pipes);
    fwrite($pipes[0], json_encode($status));
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    proc_close($proc);
    return json_decode($out, true) ?? [];
}

$cases = [
    'healthy' => ['knl' => '1', 'lnk' => 1, 'cron' => 1, 'sshListen' => 1, 'dmesgOk' => 1, 'trfcOk' => 1,
        'sqlThrds' => '2', 'sqlConns' => '20', 'bootReq' => 0, 'updates' => '3;0', 'lstUp' => 3600,
        'ld' => "0.10 0.20 0.30\n", 'cpuCount' => 4, 'cpu' => 5.5, 'cpuWait' => 0.4, 'dbScan' => 12,
        'srvcNtOk' => '', 'usr' => 1],
    'squash today' => ['sqlConns' => '142', 'dbScan' => 144, 'sqlThrds' => '13'],
    'yellow edges' => ['sqlConns' => '75', 'sqlThrds' => '12', 'updates' => '16;0', 'lstUp' => 8 * 86400,
        'ld' => '2.9 3.1 1.0', 'cpuCount' => 4, 'cpu' => 70.1, 'cpuWait' => 10, 'dbScan' => 1000, 'usr' => 2],
    'red' => ['knl' => '0', 'lnk' => 0, 'trfcOk' => 0, 'sqlThrds' => '25', 'sqlConns' => '120', 'bootReq' => 1,
        'updates' => '40;2', 'lstUp' => 45 * 86400 + 43200, 'ld' => '9.5 8.25 7', 'cpuCount' => '2', 'cpu' => 95.2,
        'cpuWait' => 31, 'srvcNtOk' => ' taralink.service, tarasec-gateway.service ,,mariadb.service', 'usr' => 3],
    'updates without security' => ['updates' => '30;0'],
    'unknown last update' => ['lstUp' => -1],
    'load on one value' => ['ld' => '1.5', 'cpuCount' => 'x'],
];

foreach ($cases as $name => $status) {
    $legacy = [];
    legacyUnitStatusIssues($legacy, $status);
    $own = perlIssues($status);
    $shown = array_map(fn($i) => [$i['severity'], $i['title'], $i['message']], $own);
    $expected = array_map(fn($i) => [$i['severity'], $i['label'], $i['message']], $legacy);
    verify($shown === $expected, "unit list matches the former page checks: $name");
    if ($shown !== $expected) { var_export($expected); var_export($shown); }
    verify(count(array_unique(array_column($own, 'key'))) === count($own)
        && !array_filter($own, fn($i) => !preg_match('/^[a-z_]{1,40}$/', $i['key'])), "keys usable as case names: $name");

    // The page shows the unit's list and does not repeat the checks.
    $page = collectUnitIssues($status + ['issues' => $own], 0, 'local');
    $fromPage = array_map(fn($i) => [$i['severity'], $i['label'], $i['message']],
        array_values(array_filter($page, fn($i) => !in_array($i['label'], ['TaraSec upgrade', 'Blocked by', 'Status reporting'], true))));
    usort($expected, fn($a, $b) => ($a[0] === $b[0]) ? 0 : ($a[0] === 'red' ? -1 : 1));
    verify($fromPage === $expected, "page shows the unit's list once: $name");
}

// A unit that sends a list is trusted for content, not shape.
$page = collectUnitIssues(['sqlConns' => '142', 'issues' => [
    ['key' => 'x', 'severity' => 'purple', 'title' => 'Bad', 'message' => 'm'],
    'junk',
    ['key' => 'ok', 'severity' => 'yellow', 'title' => str_repeat('T', 200), 'message' => 'fine'],
]], 0, 'local');
$labels = array_column($page, 'label');
verify(!in_array('Bad', $labels, true) && !in_array('SQL connections', $labels, true)
    && in_array(str_repeat('T', 80), $labels, true), 'invalid entries dropped, text bounded, no second check');
verify(unitReportedIssues(['sqlConns' => '142']) === null, 'older unit without a list: page runs the checks itself');

echo $failed === 0 ? "all passed\n" : "$failed failed\n";
exit($failed === 0 ? 0 : 1);
