<?php
require_once __DIR__.'/../html/gatekeeper/func/aiStatus.php';

function isAdmin() { return $GLOBALS['admin']; }
function getConnection() {
    if (!isAdmin()) throw new RuntimeException('Unauthorized query');
    return new class {
        function query($sql) {
            return new class(str_contains($sql, 'FROM setup') ? [] : $GLOBALS['nodes']) {
                function __construct(private array $rows) {}
                function fetch_assoc() { return array_shift($this->rows); }
                function free() {}
            };
        }
        function close() {}
    };
}
function renderReport($full = false) {
    $_GET['detail'] = $full ? 'full' : '';
    ob_start();
    aiStatus();
    $html = ob_get_clean();
    if (!preg_match('~<textarea[^>]*>(.*?)</textarea>~s', $html, $match))
        throw new RuntimeException('Missing report');
    return html_entity_decode($match[1], ENT_QUOTES, 'UTF-8');
}
function verifySummary($ok, $msg) {
    if (!$ok) throw new RuntimeException($msg);
}
$admin = false;
ob_start();
aiStatus();
verifySummary(str_contains(ob_get_clean(), 'Administrator access required'), 'admin guard');
$admin = true;
$ok = ['knl'=>1, 'lnk'=>1, 'cron'=>1, 'sshListen'=>1, 'details'=>str_repeat('rawOnly', 500)];
function nodeRow($name, $data, $age = 10) {
    return ['name'=>$name, 'ip'=>'192.0.2.1', 'reported_at'=>'today', 'seconds_since'=>$age,
            'status'=>json_encode($data)];
}
$nodes = [
    nodeRow('healthy', $ok),
    nodeRow('old', ['err'=>'resolved', 'errAge'=>4000] + $ok),
    nodeRow('offline', $ok, 500),
    nodeRow('busy', ['mem'=>'98M/100M', 'srvcNtOk'=>'database.service',
        'df'=>'100K 99K 1K', 'operationsAgent'=>[], 'aiAgent'=>'report disabled'] + $ok),
    nodeRow('tracked', ['operationsAgent'=>['issues'=>[
        ['status'=>'open', 'description'=>'heartbeat overdue'],
        ['status'=>'solved', 'description'=>'resolved'],
    ]]] + $ok),
    nodeRow('invalid', null),
];
$summary = renderReport();
$full = renderReport(true);
foreach (['healthy', 'heartbeat overdue', 'Historical errors hidden: 1', 'stale', 'RAM 98%', 'database.service', 'missing or invalid'] as $needle)
    verifySummary(str_contains($summary, $needle), $needle);
verifySummary(strpos($summary, 'offline') < strpos($summary, 'healthy'), 'priority');
verifySummary(!str_contains($summary, 'rawOnly') && !str_contains($summary, 'resolved'), 'noise');
verifySummary(str_contains($full, 'rawOnly') && str_contains($full, 'resolved'), 'full report');
echo strlen($summary).' summary bytes, '.strlen($full)." diagnostic bytes\n";
$nodes = array_fill(0, 200, nodeRow('long', ['err'=>str_repeat("ø\n", 300)] + $ok));
$large = renderReport();
verifySummary(strlen($large) <= 12000 && str_contains($large, 'nodes omitted'), 'length limit');
verifySummary(preg_match('//u', $large) && !str_contains($large, '�'), 'UTF-8');
$loadIssue = fn($data) => implode("\n", preg_grep('/recent load/', aiStatusIssues(10, $data + $ok)));
verifySummary($loadIssue(['ld'=>'1.30 1.20 1.40', 'cpuCount'=>2]) === '', 'normal load per CPU');
verifySummary(str_starts_with($loadIssue(['ld'=>'2.22 1.77 1.58', 'cpuCount'=>2]), 'WARNING'), 'load 2.22 on 2 CPUs');
verifySummary(str_starts_with($loadIssue(['ld'=>'4.10 1.77 1.58', 'cpuCount'=>2]), 'ERROR'), 'high load per CPU');
verifySummary(str_starts_with($loadIssue(['ld'=>'2.22 1.77 1.58']), 'ERROR'), 'one CPU when not reported');
echo "PASS\n";
