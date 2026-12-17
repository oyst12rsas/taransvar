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
// The worker's interim "checking" snapshot is a run in progress while fresh, an issue once it outlives a run.
$running = agentStatusView(array('status' => 'checking', 'age_seconds' => 20));
checkOperationsView($running['color'] === 'green' && !$running['issue'], 'A fresh checking snapshot must not raise an issue');
$finding = agentStatusView(array('status' => 'checking', 'age_seconds' => 20, 'pending_operator_messages' => array('VPN input is broad')));
checkOperationsView($finding['issue'] && $finding['reason'] === 'VPN input is broad', 'Local findings must still show during a run');
checkOperationsView(agentStatusView(array('status' => 'checking', 'age_seconds' => 170))['issue'], 'A checking snapshot older than a run must raise an issue');
checkOperationsView(agentStatusView(array('status' => 'checking'))['issue'], 'Without an age, checking must stay an issue');
// A stale assessment names the approval worker's state when the node reports it.
$staleView = agentStatusView(array('status' => 'stale', 'age_seconds' => 28432, 'worker' => array('timer_activestate' => 'inactive', 'timer_unitfilestate' => 'enabled', 'service_result' => 'success', 'service_last_run_age' => 28400)));
checkOperationsView(strpos($staleView['reason'], 'approval timer is inactive (enabled)') !== false, 'Stale assessment must name an inactive approval timer');
$staleView = agentStatusView(array('status' => 'stale', 'age_seconds' => 900, 'worker' => array('timer_activestate' => 'active', 'service_result' => 'exit-code', 'service_execmainstatus' => '1<b>', 'service_last_run_age' => 40)));
checkOperationsView(strpos($staleView['reason'], 'last worker run failed (exit-code, exit 1b)') !== false, 'Stale assessment must name a failing worker run, sanitised');
checkOperationsView(agentStatusView(array('status' => 'stale', 'age_seconds' => 900))['reason'] === 'Agent assessment is 900 seconds old.', 'Older nodes without worker state keep the old text');
$approval = ['status' => 'ok', 'worker' => ['google_ssh_reopen' => 1,
    'timer_activestate' => 'active', 'timer_scheduled' => 0]];
checkOperationsView(agentStatusView($approval)['reason'] === 'Google SSH approval timer is not scheduled.',
    'A fresh assessment must report an unscheduled timer');
$approval['worker']['service_activestate'] = 'activating';
checkOperationsView(!agentStatusView($approval)['issue'], 'A currently running worker must not trigger a scheduling warning');
$approval['worker']['timer_activestate'] = 'inactive';
$approval['worker']['coordinator_activestate'] = 'active';
checkOperationsView(!agentStatusView($approval)['issue'], 'Coordinator scheduling must not require a standalone timer');
$approval['approval_heartbeat'] = ['status' => 'failed', 'accepted_at' => 1791712335];
checkOperationsView(strpos(agentStatusView($approval)['reason'], 'heartbeat failed') !== false,
    'A failed heartbeat must be reported independently of timer state');
checkOperationsView(strpos(agentStatusDetails($approval), '2026-10-11 09:52:15 UTC') !== false,
    'Details must show the last accepted heartbeat');
$approval['approval_heartbeat'] = ['status' => 'accepted', 'age_seconds' => 30];
checkOperationsView(!agentStatusView($approval)['issue'], 'A successful heartbeat must clear the failure warning');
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
