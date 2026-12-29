<?php
// The app receives Gatekeeper's computed issues, including the operations
// agent's, instead of re-deriving its own dots from raw fields.
require __DIR__.'/../html/script/managerOverviewIssues.php';
function checkOverview(bool $ok, string $message) { if (!$ok) throw new RuntimeException($message); }
$status = array('knl'=>'1', 'lnk'=>'1', 'cron'=>1, 'df'=>'100G 91G 9G', 'srvcNtOk'=>'tarasec-gateway',
    'operationsAgent'=>array('status'=>'monitoring', 'reboot'=>array('required'=>true, 'status'=>'waiting_for_quiet', 'blockers'=>array()),
        'deployment_summary'=>array('Gateway firewall service failed <b>now</b>.')));
$issues = managerOverviewIssues($status, 30);
checkOverview(is_array($issues) && count($issues) > 0, 'Issues must be returned');
foreach ($issues as $issue) {
    checkOverview(array_keys($issue) === array('severity', 'label', 'message'), 'Fixed issue shape');
    checkOverview(in_array($issue['severity'], array('red', 'yellow'), true), 'Severity is red or yellow');
    checkOverview(strpos($issue['message'], '<') === false, 'Messages are plain text');
}
$labels = array_column($issues, 'label');
checkOverview(in_array('Operations agent', $labels, true), 'Operations-agent issues must reach the app');
checkOverview(in_array('Disk usage', $labels, true), 'Disk issue must be included');
$text = implode(' ', array_column($issues, 'message'));
checkOverview(strpos($text, 'Gateway firewall service failed now.') !== false, 'Deployment findings must reach the app');
checkOverview(strpos($text, 'Reboot maintenance') !== false, 'Reboot state must reach the app');
checkOverview($issues[0]['severity'] === 'red', 'Red issues come first');
$stale = managerOverviewIssues(array('knl'=>'1'), 500);
checkOverview(in_array('Status reporting', array_column($stale, 'label'), true), 'Stale status must be an issue');
checkOverview(managerOverviewIssues(array('knl'=>'1','lnk'=>'1','cron'=>1), 10) !== null, 'Healthy status gives a list, not null');
$overview = file_get_contents(__DIR__.'/../html/script/managerOverview.php');
checkOverview(strpos($overview, "\$local['issues'] = \$local['status'] ? managerOverviewIssues(") !== false, 'Overview must send issues');
// A ready test unit waiting for others is information: green on the page, not sent to the app.
checkOverview(unitIssueColor('green') === 'green', 'A green row has a green dot, not a warning dot');
checkOverview(unitIssueColor('red') === 'red' && unitIssueColor('yellow') === '#9a6b00', 'Red and yellow keep their colours');
$overviewSource = file_get_contents(__DIR__.'/../html/script/managerOverviewIssues.php');
checkOverview(strpos($overviewSource, "=== 'green') continue;") !== false, 'Green rows are not sent to the app as issues');
echo "Manager overview issue checks passed.\n";
