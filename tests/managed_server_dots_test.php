<?php
// A special server's heartbeat (misc/managed_server, role "managed_server")
// shows its own checks as dots and issues, without tarakernel/taralink/cron
// or TaraSec-upgrade warnings it can never satisfy.
require __DIR__.'/../html/script/managerOverviewIssues.php';
require_once __DIR__.'/../html/gatekeeper/func/aiStatus.php';
function checkDots(bool $ok, string $message) { if (!$ok) throw new RuntimeException($message); }

$status = array('role' => 'managed_server', 'name' => 'AI server', 'df' => '19000000K 9000000K 10000000K',
    'checks' => array(
        array('role' => 'AI dispatcher', 'title' => 'AI requests handled wrongly', 'state' => 'fail', 'detail' => '2 in the last 60 min'),
        array('role' => 'Server', 'title' => 'Disk', 'state' => 'ok', 'detail' => '47% used'),
        array('role' => 'Server', 'title' => 'Failed services', 'state' => 'warn', 'detail' => '<b>x</b>.service')));

$issues = managerOverviewIssues($status, 30);
checkDots(count($issues) === 2, 'Only the failing and warning checks are issues: '.json_encode($issues));
checkDots($issues[0]['severity'] === 'red' && $issues[0]['label'] === 'AI dispatcher: AI requests handled wrongly', 'Failed AI requests are red');
checkDots($issues[1]['severity'] === 'yellow', 'A warning is yellow');
checkDots(strpos($issues[1]['message'], '<') === false, 'Messages are plain text');
foreach ($issues as $issue)
    checkDots(!preg_match('/tarakernel|taralink|crontasks|upgrade/i', $issue['label'].' '.$issue['message']), 'No TaraSec-only issues');

$stale = managerOverviewIssues($status, 500);
checkDots(in_array('Status reporting', array_column($stale, 'label'), true), 'A silent special server is red');

$healthy = $status;
$healthy['checks'] = array(array('role' => 'Server', 'title' => 'Disk', 'state' => 'ok', 'detail' => '47% used'));
checkDots(managerOverviewIssues($healthy, 30) === array(), 'A healthy special server has no issues');

$dots = managedServerDots($status);
checkDots(substr_count($dots, '<img') === 3, 'One dot per check');
checkDots(strpos($dots, 'red_dot.png') !== false && strpos($dots, 'yellow_dot.png') !== false, 'Dot colors follow the states');
checkDots(strpos($dots, '<b>') === false, 'Dot titles are escaped');

$text = implode("\n", aiStatusIssues(30, $status));
checkDots(strpos($text, 'ERROR: AI dispatcher: AI requests handled wrongly') !== false, 'AI status report names the failure');
checkDots(strpos($text, 'tarakernel') === false, 'AI status report does not expect tarakernel');

$source = file_get_contents(__DIR__.'/../html/gatekeeper/ajax/units_partners.php');
checkDots(strpos($source, 'if (isManagedServerStatus($json))') !== false, 'Gatekeeper dots use the special-server view');
echo "Managed server dot checks passed.\n";
