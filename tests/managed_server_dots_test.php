<?php
// Fields a server marks "na" get no dot and no issue on the DB server; a
// server's own "checks" get one dot and, when not ok, one issue each. Special
// servers (misc/managed_server) use both. Also: the memory dot reads "used/total".
require __DIR__.'/../html/script/managerOverviewIssues.php';
require_once __DIR__.'/../html/gatekeeper/func/aiStatus.php';
if (!function_exists('age')) { function age($seconds) { return $seconds.' seconds'; } }
$here = getcwd();
chdir(__DIR__.'/../html/gatekeeper/ajax');     // units_partners.php includes ../XmlCommand.class.php
require_once __DIR__.'/../html/gatekeeper/ajax/units_partners.php';
chdir($here);
function checkDots(bool $ok, string $message) { if (!$ok) throw new RuntimeException($message); }
function dotTitles(string $html) {
    preg_match_all('/title="([^"]*)"><img src="img\/(\w+)_dot\.png"/', $html, $m, PREG_SET_ORDER);
    return array_map(fn($x) => $x[2].' '.html_entity_decode($x[1], ENT_QUOTES), $m);
}

$na = array('knl','lnk','cron','sshListen','dmesgOk','trfcOk','sqlThrds','sqlConns','updates','lstUp','upgrade',
    'cpu','cpuWait','dbScan','rsyslog','usr');
$status = array('role' => 'managed_server', 'name' => 'AI server', 'df' => '19000000K 9000000K 10000000K',
    'ld' => '0.10 0.10 0.10', 'cpuCount' => 2, 'mem' => '1000000K/4000000K', 'bootReq' => 0, 'srvcNtOk' => 'fwupd.service',
    'na' => $na, 'checks' => array(
        array('role' => 'AI dispatcher', 'title' => 'AI requests handled wrongly', 'state' => 'fail', 'detail' => '2 in the last 60 min'),
        array('role' => 'AI dispatcher', 'title' => 'Model server', 'state' => 'ok', 'detail' => 'answers'),
        array('role' => 'Global threat AI', 'title' => 'Last answer', 'state' => 'warn', 'detail' => '<b>40</b> min ago')));

// Gatekeeper's dot row
$dots = dotTitles(getServerStatus(30, json_encode($status), 7));
$text = implode("\n", $dots);
checkDots(count($dots) === 9, "Report age, restart, load, disk, memory, services and three checks:\n".$text);
foreach (array('tarakernel', 'taralink', 'crontask', 'SSH', 'dmesg', 'Traffic', 'SQL', 'updates', 'upgrade', 'CPU usage', 'I/O wait', 'scan', 'syslog', 'should be upgraded') as $word)
    checkDots(stripos($text, $word) === false, "No dot for a field that does not apply: $word\n".$text);
checkDots(in_array('red AI dispatcher: AI requests handled wrongly - 2 in the last 60 min', $dots, true), 'Failed AI requests are a red dot');
checkDots(in_array('yellow Global threat AI: Last answer - <b>40</b> min ago', $dots, true), 'A warning is a yellow dot, its text escaped');
checkDots(strpos($text, '25% of memory used') !== false, 'Memory is read as used/total');
checkDots(strpos($text, 'Services not running: fwupd.service') !== false, 'Failed services keep their dot');

// A full server without "na" still gets every dot.
$full = array('knl' => '1', 'lnk' => '1', 'cron' => 1, 'sshListen' => 1, 'dmesgOk' => 1, 'trfcOk' => 1, 'sqlThrds' => 1,
    'bootReq' => 0, 'updates' => '0;0', 'lstUp' => 100, 'ld' => '0.1 0.1 0.1', 'cpu' => 5, 'cpuWait' => 1, 'dbScan' => 1,
    'df' => '100G 10G 90G', 'mem' => '1Gi/4Gi', 'rsyslog' => 'log:1,rsyslog:active,setup:@100.68.126.0', 'srvcNtOk' => '');
$fullDots = implode("\n", dotTitles(getServerStatus(30, json_encode($full), 7)));
foreach (array('tarakernel is running', 'taralink is running', 'SQL threads', 'days since update', 'CPU usage', 'rsyslog forwarding', '25% of memory used') as $word)
    checkDots(stripos($fullDots, $word) !== false, "A full server keeps its dot: $word\n".$fullDots);

// The app's issue list
$issues = managerOverviewIssues($status, 30);
$labels = array_column($issues, 'label');
checkDots(in_array(array('severity' => 'red', 'label' => 'AI dispatcher: AI requests handled wrongly', 'message' => '2 in the last 60 min'), $issues, true), 'Failed AI requests are a red issue: '.json_encode($issues));
checkDots(in_array('Global threat AI: Last answer', $labels, true) && in_array('Services', $labels, true), 'Warnings and failed services are issues');
checkDots(!in_array('TaraSec upgrade', $labels, true), 'No upgrade issue when upgrade is not applicable');
foreach ($issues as $issue)
    checkDots(strpos($issue['message'], '<') === false, 'Messages are plain text');
checkDots(in_array('Status reporting', array_column(managerOverviewIssues($status, 500), 'label'), true), 'A silent server is an issue');
$reporting = array_values(array_filter($issues, fn($i) => $i['label'] === 'Status reporting'));
checkDots($reporting === array(), 'Fields marked na are not reported as missing: '.json_encode($reporting));

// The AI status report
$report = implode("\n", aiStatusIssues(30, $status));
checkDots(strpos($report, 'ERROR: AI dispatcher: AI requests handled wrongly') !== false, 'AI status report names the failure');
checkDots(strpos($report, 'tarakernel') === false && strpos($report, 'SSH') === false, 'AI status report skips fields that do not apply');
echo "Managed server dot checks passed.\n";
