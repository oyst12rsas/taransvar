<?php
declare(strict_types=1);
ini_set('display_errors','0');
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
require_once '../dbfunc.php';
header('Content-Type: application/json');
header('Cache-Control: no-store');
function operationsActivityReply(int $code,array $body): never {
    http_response_code($code);echo json_encode($body);exit;
}
try {
    if (($_SERVER['REQUEST_METHOD']??'')!=='GET') operationsActivityReply(405,['complete'=>false]);
    $registry='/etc/tarasec-operations-feed/tokens.json';
    $tokens=is_file($registry) ? json_decode(file_get_contents($registry),true,512,JSON_THROW_ON_ERROR) : [];
    $ip=(string)($_SERVER['REMOTE_ADDR']??'');
    $token=(string)($_SERVER['HTTP_X_TARASEC_OPERATIONS_TOKEN']??'');
    $localAuth=strlen($token)===64 && isset($tokens[$ip]) && hash_equals($tokens[$ip],hash('sha256',$token));
    if (!$localAuth) {
        require_once __DIR__.'/operationsActivityAuth.php';
        if (!operationsActivityRemoteAuth($token,$ip)) operationsActivityReply(403,['complete'=>false]);
    }
    $db=getConnection();
    $role=$db->query('SELECT CAST(isGlobalDbServer AS UNSIGNED) central FROM setup LIMIT 1')->fetch_assoc();
    if (empty($role['central'])) operationsActivityReply(409,['complete'=>false]);
    // Deliberately global: any active exercise blocks disruption on all pilot nodes.
    // Missing tables/columns fail closed; never silently omit an unsupported demo.
    // Every check is time-bounded so an abandoned row cannot block reboots forever.
    require_once __DIR__.'/operationsActivityDemoChecks.php';
    $sources=operationsActivityActiveDemoSources($db);
    $active=(bool)$sources;
    if ($ip === '127.0.0.1' || $ip === '::1') {
        // Authenticated central-local observer: use the central server's own report.
        $node=$db->query('SELECT UNIX_TIMESTAMP(networkStatusChecked) received, networkStatus status FROM setup LIMIT 1')->fetch_assoc();
    } else {
    $receipt=$db->prepare('SELECT UNIX_TIMESTAMP(partnerStatusReceived) received, status FROM partnerRouter WHERE ip=INET_ATON(?) ORDER BY partnerStatusReceived DESC LIMIT 1');
    $receipt->bind_param('s',$ip);
    $receipt->execute();
    $node=$receipt->get_result()->fetch_assoc();
    $receipt->close();
    }
    $status=$node ? json_decode((string)$node['status'],true) : null;
    require_once __DIR__.'/upgradeRolloutLib.php';
    try {$rollout=upgradeRolloutDecision($db,$ip,(string)($_GET['revision']??''),(int)($_GET['version']??0));}
    catch(Throwable $e) {$rollout=['allowed'=>false,'reason'=>'Rollout evidence unavailable'];}
    operationsActivityReply(200,['central_received_at'=>$node ? (int)$node['received'] : null,
        'operations_boot_id'=>is_array($status) ? ($status['operationsAgent']['boot_id']??null) : null,
        'kernel_running'=>is_array($status) && (string)($status['knl']??'')==='1',
        'link_running'=>is_array($status) && (string)($status['lnk']??'')==='1',
        'checked_at'=>time(),'complete'=>true,'active_demo'=>$active,'active_demo_sources'=>$sources,
        'rollout'=>$rollout,'scope'=>'all central demo sessions and active DEMO infections, each time-bounded']);
} catch(Throwable $e) {
    error_log('Operations activity feed unavailable: '.get_class($e));
    operationsActivityReply(503,['complete'=>false]);
}
