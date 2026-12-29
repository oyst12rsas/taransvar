<?php
// One red "Needs intervention" dot, only for agent issues that need someone to step in.
require __DIR__.'/../html/gatekeeper/func/unitsMore.php';
function checkDot(bool $ok, string $message) { if (!$ok) { fwrite(STDERR, "FAIL - $message\n"); exit(1); } echo "ok - $message\n"; }
$now = 2000000000;
$issue = fn($key, $status, $age, $blocker = null) => ['key'=>$key, 'description'=>"Issue $key", 'status'=>$status, 'discovered_at'=>$now - $age, 'blocker'=>$blocker];
$agent = ['issues' => [
    $issue('service:tarasec-a.service', 'pending', 60),
    $issue('security_check:x', 'blocked', 60, 'needs_escalation'),
    $issue('deployment:new', 'open', 3600),
    $issue('deployment:old', 'open', 2 * 86400),
    $issue('resource:pressure', 'pending', 9 * 86400),
    $issue('service:tarasec-b.service', 'solved', 9 * 86400),
]];
$reasons = operationsInterventionNeeded($agent, $now);
checkDot(count($reasons) === 3, 'failed service, blocked and day-old issues need intervention');
checkDot(strpos(implode(' ', $reasons), 'deployment:new') === false, 'an issue the agent is still on is not listed');
checkDot(strpos(implode(' ', $reasons), 'resource:') === false, 'resource pressure is left to the disk, memory and load dots');
checkDot(strpos(implode(' ', $reasons), 'needs_escalation') !== false, 'the blocker is named');
checkDot(strpos(implode(' ', $reasons), '2 days') !== false, 'how long it has been unresolved is shown');
checkDot(count(operationsInterventionNeeded($agent, $now, ['tarasec-a'])) === 2, 'a service already in the Services dot is not repeated');
checkDot(operationsInterventionNeeded(['issues' => [$issue('deployment:new', 'open', 60)]], $now) === [], 'nothing to do: no reasons');

$ignored = ['issues' => [$issue('upgrade_task:ssh-window', 'open', 5 * 86400) + ['action'=>'ignore'],
                         $issue('upgrade_task:tarakernel', 'with_owner', 86400) + ['action'=>'ignore'],
                         $issue('upgrade_task:operations', 'open', 3 * 86400) + ['action'=>'ignore', 'severity'=>'critical']]];
checkDot(operationsInterventionNeeded($ignored, $now) === [], 'nothing to do on the unit (catalog ignore) is never red, however old');

$status = ['knl'=>'1', 'lnk'=>'1', 'cron'=>1, 'srvcNtOk'=>'', 'operationsAgent'=>['status'=>'monitoring'] + $agent];
$dots = array_values(array_filter(collectUnitIssues($status, 10, null), fn($i) => $i['label'] === 'Needs intervention'));
checkDot(count($dots) === 1 && $dots[0]['severity'] === 'red', 'one red Needs intervention dot, not one per issue');
$status['operationsAgent']['issues'] = [$issue('deployment:new', 'open', 60)];
$dots = array_filter(collectUnitIssues($status, 10, null), fn($i) => $i['label'] === 'Needs intervention');
checkDot(count($dots) === 0, 'no dot while the agent is still handling everything');

// A case the AI handed to the owner always needs someone, whatever its age or
// kind, until the owner settles it; a settled case needs nobody.
$owner = array('issues' => array(
    array('key' => 'service:tarasec-node-firewall.service', 'description' => 'Firewall service failed', 'status' => 'with_owner',
          'discovered_at' => $now - 60, 'owner_note' => 'The AI has assessed this 4 times without solving it.'),
    array('key' => 'security_check:x', 'description' => 'Old finding', 'status' => 'settled', 'discovered_at' => $now - 9 * 86400)));
$reasons = operationsInterventionNeeded($owner, $now, array('tarasec-node-firewall.service'));
checkDot(count($reasons) === 1, 'a case with the owner needs intervention, a settled one does not');
checkDot(strpos($reasons[0], 'with you') !== false && strpos($reasons[0], '4 times') !== false, 'the reason says it is with the owner and why');

// A warning handed to the owner (package updates, firmware, logging) stays yellow:
// it is listed as a tracked issue, not in the red Needs intervention dot.
$warning = array('issues' => array(
    array('key' => 'package_update:available', 'description' => '7 OS package updates available', 'status' => 'with_owner',
          'severity' => 'warning', 'discovered_at' => $now - 60, 'owner_note' => 'Nothing on this unit is allowed to fix this.'),
    array('key' => 'firewall_logging:configuration', 'description' => 'Firewall logging warning', 'status' => 'blocked',
          'severity' => 'warning', 'discovered_at' => $now - 3 * 86400, 'blocker' => 'needs_escalation')));
checkDot(operationsInterventionNeeded($warning, $now) === array(), 'warnings stay yellow while handled, blocked or with the owner');
$warning['issues'][0]['severity'] = 'critical';
checkDot(count(operationsInterventionNeeded($warning, $now)) === 1, 'a critical case with the owner still does');

// A case the owner settled is closed: it is not listed as an operations issue either.
$status['operationsAgent']['issues'] = array(
    array('key' => 'package_update:available', 'description' => 'Settled package updates', 'status' => 'settled', 'discovered_at' => $now - 60),
    array('key' => 'upgrade_task:ssh-window', 'description' => 'Owner case', 'status' => 'with_owner', 'severity' => 'warning', 'discovered_at' => $now - 60));
$listed = array_column(array_filter(collectUnitIssues($status, 10, null), fn($i) => $i['label'] === 'Operations issue'), 'message');
checkDot($listed === array('Owner case'), 'a settled case is not listed; one with the owner is');

// Information is not a problem, and one fault gets one row from the agent.
$case = fn($key, $extra) => $extra + array('key' => $key, 'description' => $key, 'status' => 'with_owner', 'severity' => 'critical', 'discovered_at' => $now - 60);
$status['operationsAgent']['issues'] = array(
    $case('service:hotspot', array('owner_note' => 'No adapter')),
    $case('upgrade_task:tarakernel', array('severity' => 'info')),
    $case('ssh_policy:closed_honeypot', array('severity' => 'warning')),
    $case('service:cleared', array('detected' => false)),
    $case('account_service:unavailable', array('status' => 'open', 'severity' => 'warning', 'action' => 'ignore')),
    $case('package_update:available', array('severity' => 'warning')));
$rows = array('red' => array(), 'yellow' => array(), 'green' => array());
foreach (collectUnitIssues($status, 10, null) as $i)
    if (in_array($i['label'], array('Operations issue', 'For information', 'Needs intervention'), true)) $rows[$i['severity']][] = $i['message'];
checkDot(count($rows['red']) === 1 && str_contains($rows['red'][0], 'service:hotspot'), 'the real fault is red');
checkDot($rows['yellow'] === array('package_update:available'), 'it is not repeated in yellow; a warning still is yellow');
checkDot(count($rows['green']) === 4, 'information, optional, cleared and nothing-to-do rows are green');
