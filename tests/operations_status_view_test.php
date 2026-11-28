<?php
require __DIR__.'/../html/gatekeeper/func/agentStatusView.php';
require __DIR__.'/../html/gatekeeper/func/operationsStatusView.php';
function checkOperationsView($condition, $message) {
    if (!$condition) throw new RuntimeException($message);
}
foreach (['interactive_session_recently_active'=>'recent activity',
          'interactive_session_activity_unverified'=>'could not be measured'] as $blocker=>$expected) {
    $view = operationsMaintenanceDetails(['reboot'=>['status'=>'waiting_for_quiet','blockers'=>[$blocker]]]);
    checkOperationsView(strpos($view, $expected) !== false, 'Specific session activity blocker missing');
}
$failure = array('checked_at'=>1791712335, 'stage'=>'decision_validation', 'detail'=>'Daily reboot limit reached');
$agent = array('status'=>'resource_attention', 'last_assessment_status'=>'blocked',
    'last_failure'=>$failure, 'resource_pressure'=>array('triggered'=>true));
$issues = operationsStatusIssues($agent);
checkOperationsView(count($issues) === 1 && strpos($issues[0], 'resource-pressure') !== false,
    'Historical failure must not be a current blocker');
$html = operationsStatusDetails($agent);
checkOperationsView(strpos($html, '2026-10-11 09:52:15 UTC') !== false, 'Failure timestamp missing');
checkOperationsView(strpos($html, 'Historical failure') !== false, 'Historical context missing');
checkOperationsView(strpos($html, 'Daily reboot limit reached') !== false, 'Failure reason missing');
$agent['status'] = 'blocked';
$agent['error_stage'] = 'model_request';
$agent['error_detail'] = 'Model <unavailable>';
$issues = operationsStatusIssues($agent);
checkOperationsView(in_array('Operations worker is currently blocked.', $issues, true), 'Current blocker missing');
checkOperationsView(in_array('Blocker at model_request: Model <unavailable>', $issues, true), 'Current reason missing');
$html = operationsStatusDetails($agent);
checkOperationsView(strpos($html, 'Model &lt;unavailable&gt;') !== false, 'Blocker must be HTML escaped');
unset($agent['error_detail']);
checkOperationsView(strpos(implode(' ', operationsStatusIssues($agent)), 'not included') !== false,
    'Older snapshot must say its reason is unavailable');
$agent['status'] = 'model_stalled';
$agent['decision_feedback'] = 'No reboot needed; inspect <logs>';
checkOperationsView(strpos(implode(' ', operationsStatusIssues($agent)), 'Decision needs correction:') !== false,
    'Exhausted correction must give an actionable reason');
checkOperationsView(strpos(operationsStatusDetails($agent), 'inspect &lt;logs&gt;') !== false,
    'Decision feedback must be escaped');
// Observed on a demo node: worker back at "monitoring" between calls, model
// returning HTTP 500 for 30 days. The outage must be a current issue.
$down = array('status'=>'monitoring', 'last_assessment_status'=>'blocked', 'assessment_checked_at'=>1793289474,
    'last_failure'=>array('checked_at'=>1795888109, 'stage'=>'model_request', 'detail'=>'Model endpoint returned HTTP 500 <x>.'),
    'issues'=>array(array('status'=>'blocked'), array('status'=>'open'), array('status'=>'solved')));
$issues = operationsStatusIssues($down);
checkOperationsView(strpos($issues[0] ?? '', 'AI assessments are failing') === 0, 'Model outage must be the first current issue');
checkOperationsView(strpos($issues[0], '2026-10-29') !== false && strpos($issues[0], 'HTTP 500') !== false
    && strpos($issues[0], '2 open issues are waiting') !== false, 'Model outage must give since, reason and impact');
$html = operationsStatusDetails($down);
checkOperationsView(strpos($html, 'Historical failure') === false && strpos($html, 'Unresolved') !== false,
    'Unresolved model outage must not be labelled historical');
checkOperationsView(strpos($html, '&lt;x&gt;') !== false && strpos($html, '<x>') === false, 'Model error must be escaped');
$deferred = $down + array();
$deferred['status'] = 'model_budget_deferred';
checkOperationsView(!in_array('AI assessment deferred: model-call budget reached. Local monitoring continues.', operationsStatusIssues($deferred), true),
    'Budget deferral must not mask the connection outage');
$recovered = $down;
$recovered['assessment_checked_at'] = 1795888200;
checkOperationsView(operationsModelConnectionIssue($recovered) === null, 'A later successful assessment clears the outage');
$other = $down;
$other['last_failure']['stage'] = 'decision_validation';
checkOperationsView(operationsModelConnectionIssue($other) === null, 'Non-model failures are not connection outages');
checkOperationsView(operationsModelConnectionIssue(array('status'=>'monitoring')) === null, 'Reports without failures stay quiet');
$rejected = $down;
$rejected['last_failure'] = array('checked_at'=>1795891723, 'stage'=>'model_response',
    'detail'=>'Model replied but the reply was rejected: Decision must contain a supported action');
$message = operationsModelConnectionIssue($rejected);
checkOperationsView(strpos($message ?? '', 'replies are not usable decisions') !== false
    && strpos($message, 'supported action') !== false && strpos($message, 'HTTP 500') === false,
    'A rejected reply must replace the older transport error');
echo "Operations status view checks passed.\n";

require __DIR__.'/../html/gatekeeper/func/unitsMore.php';
foreach (array(70 => null, 77 => null, 84 => null, 85 => 'yellow', 89 => 'yellow', 90 => 'red') as $percent => $severity) {
    $issues = array_values(array_filter(collectUnitIssues(array('df' => '100G '.$percent.'G '.(100-$percent).'G'), 0),
        fn($issue) => $issue['label'] === 'Disk usage'));
    checkOperationsView(count($issues) === ($severity === null ? 0 : 1), 'Disk warning boundary mismatch');
    if ($severity !== null) {
        checkOperationsView($issues[0]['severity'] === $severity, 'Disk dot severity mismatch');
        checkOperationsView(strpos($issues[0]['message'], $percent.'% of disk used') !== false, 'Disk usage explanation missing');
    }
}
checkOperationsView(diskStatusPercent('11G 8.5G 2.5G') === 77, 'Decimal disk sizes mismatch');
$modelDot = array_values(array_filter(collectUnitIssues(array('operationsAgent' => $down), 0),
    fn($issue) => strpos($issue['message'], 'AI assessments are failing') === 0));
checkOperationsView(count($modelDot) === 1 && $modelDot[0]['severity'] === 'red', 'Model outage must be a red unit issue');

$ssh = array_values(array_filter(collectUnitIssues(array('sshCtl' => array('missing' => array('manager SSH worker healthy', '<b>x</b>'))), 0), fn($issue) => $issue['label'] === 'SSH security'));
checkOperationsView(count($ssh) === 1 && $ssh[0]['severity'] === 'yellow' && strpos($ssh[0]['message'], 'manager SSH worker healthy') !== false, 'SSH control gap warning missing');
checkOperationsView(!array_filter(collectUnitIssues(array('sshCtl' => array('missing' => array())), 0), fn($issue) => $issue['label'] === 'SSH security'), 'Complete SSH controls must not warn');
checkOperationsView(!array_filter(collectUnitIssues(array(), 0), fn($issue) => $issue['label'] === 'SSH security'), 'Units without SSH control reporting must not warn');
ob_start(); printUnitIssues(array('sshCtl' => array('missing' => array('<b>x</b>'))), 0); $html = ob_get_clean();
checkOperationsView(strpos($html, '<b>x</b>') === false && strpos($html, 'SSH security') !== false, 'SSH control labels must be escaped');

$custom = array('df' => '100G 77G 23G', 'operationsAgent' => array('status' => 'monitoring', 'resource_pressure' => array('disk_threshold_percent' => 75)));
checkOperationsView(diskStatusThreshold($custom) === 75.0, 'Configured threshold missing');
checkOperationsView(count(array_filter(collectUnitIssues($custom, 0), fn($issue) => $issue['label'] === 'Disk usage')) === 1, 'Configured maintenance warning missing');

$maintenance = operationsMaintenanceDetails(['status'=>'monitoring','last_assessment_status'=>'command_executed',
    'reboot'=>['status'=>'waiting_for_quiet','target_kernel'=>'6.8.0-test','blockers'=>['interactive_sessions_active_or_unknown']],
    'issues'=>[['description'=>'Failed <script>','status'=>'verification_pending','history'=>[
        ['at'=>100,'kind'=>'progress','detail'=>['worker_status'=>'command_executed','exit_code'=>0]]]]]]);
if (strpos($maintenance, '<script>') !== false || strpos($maintenance, 'Interactive sessions') === false
    || strpos($maintenance, 'Exit code: 0') === false || strpos($maintenance, '6.8.0-test') === false)
    throw new Exception('Admin maintenance details missing or unsafe');
$unitSource = file_get_contents(__DIR__.'/../html/gatekeeper/func/unitsMore.php');
if (strpos($unitSource, "if (isAdmin() && isset(\$status['operationsAgent']))") === false)
    throw new Exception('Maintenance panel must require admin');


$upgradeHtml = operationsMaintenanceDetails(['upgrade'=>['status'=>'awaiting_confirmation','reason'=>'Production requires confirmation <now>']]);
checkOperationsView(strpos($upgradeHtml,'awaiting confirmation') !== false, 'Production upgrade confirmation state missing');
checkOperationsView(strpos($upgradeHtml,'&lt;now&gt;') !== false, 'Upgrade reason must be escaped');

if (strpos(operationsActivityBlockerLabel('demo_feed_http_403'), 'enrollment') === false) throw new Exception('Feed authentication failure must be actionable');
if (strpos(operationsActivityBlockerLabel('quiet_period_not_yet_elapsed'), 'accumulating') === false) throw new Exception('Quiet interval must be distinct from missing evidence');

$observerIssues = operationsStatusIssues(['status'=>'monitoring','activity_observer'=>['status'=>'unavailable','blockers'=>['demo_feed_url_not_configured']]]);
if (strpos(implode(' ', $observerIssues), 'Activity monitoring:') === false) throw new Exception('Observer readiness must be reported without a reboot');
