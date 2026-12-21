<?php
// Every problem a dot in the units list shows on hover must also be listed on
// the page that opens when the dots are clicked, whether or not the viewer is admin.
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
function hoverText(array $status) { return html_entity_decode(getServerStatus(10, json_encode($status), 2), ENT_QUOTES); }
function clickText(array $status, bool $asAdmin, array $stored = array()) {
    global $admin, $unitStatus, $storedRows;
    $admin = $asAdmin; $unitStatus = json_encode($status); $storedRows = $stored;
    $_GET = array('id' => 2);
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
$hover = hoverText($status);
$stale = array(array('issueId' => 1, 'issueKey' => 'other', 'description' => 'Older stored case', 'status' => 'open',
    'discoveredAt' => time() - 60, 'checkedAt' => 1, 'nextActionAt' => null, 'solvedAt' => null, 'verification' => '', 'blocker' => null));
foreach (array('not logged in' => array(false, array()), 'admin, nothing stored' => array(true, array()), 'admin, other cases stored' => array(true, $stale)) as $who => $view) {
    $page = clickText($status, $view[0], $view[1]);
    foreach ($reasons as $reason)
        checkClick(strpos($hover, $reason) !== false && strpos($page, $reason) !== false, "hover and click both show ($who): ".substr($reason, 0, 45));
    checkClick(substr_count($page, 'Needs intervention') === 1, "one Needs intervention row ($who)");
    checkClick(strpos($page, 'Not running: tarasec-gateway-app.service') !== false, "the failed service is listed ($who)");
}
checkClick(strpos(clickText($status, false), 'Open maintenance issues') === false, 'the maintenance panel stays admin-only');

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
