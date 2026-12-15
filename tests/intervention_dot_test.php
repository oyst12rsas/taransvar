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

$status = ['knl'=>'1', 'lnk'=>'1', 'cron'=>1, 'srvcNtOk'=>'', 'operationsAgent'=>['status'=>'monitoring'] + $agent];
$dots = array_values(array_filter(collectUnitIssues($status, 10, null), fn($i) => $i['label'] === 'Needs intervention'));
checkDot(count($dots) === 1 && $dots[0]['severity'] === 'red', 'one red Needs intervention dot, not one per issue');
$status['operationsAgent']['issues'] = [$issue('deployment:new', 'open', 60)];
$dots = array_filter(collectUnitIssues($status, 10, null), fn($i) => $i['label'] === 'Needs intervention');
checkDot(count($dots) === 0, 'no dot while the agent is still handling everything');
