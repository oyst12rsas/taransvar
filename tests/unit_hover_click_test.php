<?php
// Every problem a dot in the units list shows on hover must also be listed on
// the page that opens when the dots are clicked. Viewers who are not admin get, in
// both places, the number of issues needing intervention but not what they are.
$admin = false;
$unitStatus = '';
$storedRows = array();
function isAdmin() { global $admin; return $admin; }
function age($seconds) { return $seconds.' seconds'; }
class FakeResult {
    public int $num_rows;
    function __construct(private array $rows) { $this->num_rows = count($rows); }
    function fetch_assoc() { return array_shift($this->rows); }
    function fetch_all($mode = 0) { return $this->rows; }
}
class FakeStatement {
    function __construct(private array $rows) {}
    function bind_param($types, &...$values) {}
    function execute() {}
    function get_result() { return new FakeResult($this->rows); }
    function close() {}
}
class FakeConnection {
    function query($sql) { return new FakeResult(array(array('dbVersion' => 114))); }
    function prepare($sql) {
        global $unitStatus, $storedRows;
        if (strpos($sql, 'partnerRouter') !== false)
            return new FakeStatement(array(array('routerId' => 2, 'name' => 'Squash', 'ip' => '192.0.2.10', 'seconds_since' => 10, 'status' => $unitStatus)));
        return new FakeStatement(strpos($sql, 'FROM issueReport') !== false ? array() : $storedRows);
    }
    function close() {}
}
function getConnection() { return new FakeConnection(); }
if (!defined('MYSQLI_ASSOC')) define('MYSQLI_ASSOC', 1);
require __DIR__.'/../html/gatekeeper/func/unitsMore.php';
$here = getcwd();
chdir(__DIR__.'/../html/gatekeeper/ajax');     // units_partners.php includes ../XmlCommand.class.php
require_once __DIR__.'/../html/gatekeeper/ajax/units_partners.php';
chdir($here);

function checkClick(bool $ok, string $message) { if (!$ok) { fwrite(STDERR, "FAIL - $message\n"); exit(1); } echo "ok - $message\n"; }
function hoverText(array $status, bool $asAdmin) { $_SESSION = array('isAdmin' => $asAdmin ? 1 : 0); return html_entity_decode(getServerStatus(10, json_encode($status), 2), ENT_QUOTES); }
function clickText(array $status, bool $asAdmin, array $stored = array(), array $get = array()) {
    global $admin, $unitStatus, $storedRows;
    $admin = $asAdmin; $unitStatus = json_encode($status); $storedRows = $stored;
    $_GET = array('id' => 2) + $get;
    ob_start(); unitsMore(); $html = ob_get_clean();
    return html_entity_decode($html, ENT_QUOTES);
}

$handed = 'The AI found no permitted way to fix this and handed it to you.';
$case = fn($key, $description) => array('key' => $key, 'description' => $description, 'status' => 'with_owner',
    'severity' => 'critical', 'discovered_at' => time() - 60, 'owner_note' => $handed);
$status = array('role' => 'gateway', 'knl' => '1', 'lnk' => '1', 'cron' => 1, 'sshListen' => 1, 'dmesgOk' => 1, 'trfcOk' => 1,
    'sqlThrds' => 1, 'bootReq' => 0, 'updates' => '0;0', 'lstUp' => 100, 'ld' => '0.1 0.1 0.1', 'cpu' => 5, 'cpuWait' => 1,
    'dbScan' => 1, 'df' => '100G 10G 90G', 'mem' => '1Gi/4Gi', 'rsyslog' => 'log:1,rsyslog:active,setup:@100.68.126.0',
    'srvcNtOk' => 'tarasec-gateway-app.service', 'operationsAgent' => array('status' => 'monitoring', 'issues' => array(
        $case('firewall:ssh_sources', 'firewall ssh rule ignores allowed sources'),
        $case('firewall:ipv6', 'firewall ipv6 input policy accept'),
        $case('service:tarasec-gateway-app.service', 'Service failed: tarasec-gateway-app.service'))));

$reasons = unitInterventionReasons($status);
checkClick(count($reasons) === 3, 'the reported cases need intervention');
$hover = hoverText($status, true);
$headline = 'Needs intervention (3): firewall ssh rule ignores allowed sources';
checkClick(str_contains($hover, $headline) && !str_contains($hover, $handed)
    && !str_contains($hover, 'firewall ipv6 input policy accept'), 'only the first headline and total on hover');
$priority = $status;
array_unshift($priority['operationsAgent']['issues'], ['status'=>'blocked', 'key'=>'deployment:test', 'description'=>'Blocked case']);
checkClick(str_contains(hoverText($priority, true), 'Needs intervention (4): firewall ssh rule ignores allowed sources')
    && unitInterventionReasons($priority)[0] === $reasons[0], 'owner action comes before blocked in both views');
$long = $status;
$long['operationsAgent']['issues'] = [$case('deployment:test', str_repeat('ø', 130))];
checkClick(str_ends_with(unitInterventionTooltip($long, true), str_repeat('ø', 100).'…')
    && str_contains(clickText($long, true), str_repeat('ø', 130)), 'long UTF-8 headline expands on click');
$stale = array(array('issueId' => 1, 'issueKey' => 'other', 'description' => 'Older stored case', 'status' => 'open',
    'discoveredAt' => time() - 60, 'checkedAt' => 1, 'nextActionAt' => null, 'solvedAt' => null, 'verification' => '', 'blocker' => null));
foreach (array('admin, nothing stored' => array(true, array()), 'admin, other cases stored' => array(true, $stale)) as $who => $view) {
    $page = clickText($status, $view[0], $view[1]);
    checkClick(str_contains($page, 'Needs intervention (3):</td><td>'.$reasons[0]), "clicked row starts with the hover issue ($who)");
    foreach ($reasons as $reason)
        checkClick(strpos($page, $reason) !== false, "click shows full reason ($who): ".substr($reason, 0, 45));
    checkClick(substr_count($page, 'Needs intervention') === 1, "one Needs intervention row ($who)");
    checkClick(strpos($page, 'Not running: tarasec-gateway-app.service') !== false, "the failed service is listed ($who)");
}
$hover = hoverText($status, false);
$page = clickText($status, false);
$notice = '3 issues. Login as admin to see the full info.';
checkClick(strpos($hover, 'Needs intervention: '.$notice) !== false && strpos($page, $notice) !== false, 'not logged in: hover and click both ask for admin login');
checkClick(strpos($hover, 'red_dot') !== false && substr_count($page, 'Needs intervention') === 1, 'not logged in: still a red dot and one row');
foreach ($reasons as $reason)
    checkClick(strpos($hover.$page, $reason) === false, 'not logged in: details hidden: '.substr($reason, 0, 45));
checkClick(strpos($page, 'Not running: tarasec-gateway-app.service') !== false, 'not logged in: the failed service is listed');
checkClick(strpos($page, 'Open maintenance issues') === false, 'the maintenance panel stays admin-only');
checkClick(strpos(hoverText(array('operationsAgent' => array('issues' => array())) + $status, false), 'No maintenance issue needs intervention') !== false, 'not logged in: nothing to do stays green');
checkClick(unitInterventionForViewer(array('x'), false) === array('1 issue. Login as admin to see the full info.'), 'one issue is singular');

// The agent's own findings and the raw report are admin-only on every view.
$weak = array('Live firewall accepts administrator SSH from any source although SSH_ALLOWED_SOURCES is set.', 'IPv6 input policy is ACCEPT on this gateway.');
$found = $status + array('boot' => 1, 'ip' => 0, 'nett' => 0);
$found['operationsAgent'] += array('deployment_summary' => $weak, 'summary' => 'Private AI report', 'last_assessment_status' => 'reported');
$secrets = array_merge($weak, $reasons, array('Private AI report', 'deployment_summary'));
foreach (array('issues' => array(), 'all details' => array('view' => 'all'), 'JSON' => array('view' => 'all', 'json' => '1')) as $name => $get) {
    $page = clickText($found, false, array(), $get);
    checkClick(!array_filter($secrets, fn($text) => strpos($page, $text) !== false), "not logged in: no agent findings on the $name view");
    checkClick(strpos($page, 'Operations agent</td><td>2 issues. Login as admin to see the full info.') !== false && strpos($page, 'json=1') === false, "not logged in: the $name view says to log in, without a JSON link");
    $page = clickText($found, true, array(), $get);
    checkClick(strpos($page, $weak[0]) !== false && strpos($page, $weak[1]) !== false, "admin: the findings are on the $name view");
}
checkClick(strpos($page, '"deployment_summary"') !== false, 'admin: the JSON view still prints the report');

// The other dots: anything not green is on the clicked page too.
$labels = fn($changed) => implode("\n", array_map(fn($i) => $i['severity'].' '.$i['label'].' '.$i['message'], collectUnitIssues($changed, 10)));
$healthy = array('srvcNtOk' => '', 'operationsAgent' => array('status' => 'monitoring', 'issues' => array())) + $status;
foreach (array('3.4Gi/4Gi' => 'yellow', '3.9Gi/4Gi' => 'red') as $mem => $color)
    checkClick(strpos($labels(array('mem' => $mem) + $healthy), $color.' Memory usage') !== false
        && preg_match('/% of memory used[^"]*"><img src="img\/'.$color.'_dot/', getServerStatus(10, json_encode(array('mem' => $mem) + $healthy), 2)) === 1, "memory $mem is $color in both places");
checkClick(strpos($labels($healthy), 'Memory usage') === false && strpos($labels($healthy), 'missing') === false, 'a healthy unit gets no memory or missing-data row');
foreach (array('knl', 'lnk', 'cron', 'sshListen', 'dmesgOk', 'trfcOk', 'sqlThrds', 'cpu', 'cpuWait', 'dbScan') as $field) {
    $without = $healthy; unset($without[$field]);
    checkClick(preg_match('/missing or has unavailable data for: '.$field.'\./', $labels($without)) === 1, "an unreported $field is listed");
    checkClick(strpos($labels(array('na' => array($field)) + $without), 'missing') === false, "$field marked not applicable is not");
}
