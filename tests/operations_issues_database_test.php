<?php
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
require __DIR__.'/../html/script/operationsIssues.php';
require __DIR__.'/../html/gatekeeper/func/manualIssues.php';
require __DIR__.'/../html/gatekeeper/func/agentStatusView.php';
require __DIR__.'/../html/gatekeeper/func/operationsStatusView.php';
$conn=new mysqli('127.0.0.1','root',getenv('ISSUE_TEST_PASSWORD') ?: '', '', (int)(getenv('ISSUE_TEST_PORT') ?: 3307));
$conn->query('CREATE DATABASE IF NOT EXISTS tarasec_issue_test'); $conn->select_db('tarasec_issue_test');
$conn->query('DROP TABLE IF EXISTS issueReport'); $conn->query('DROP TABLE IF EXISTS issue'); $conn->query('DROP TABLE IF EXISTS setup');
$conn->query('DROP TABLE IF EXISTS managerRequest'); $conn->query('CREATE TABLE managerRequest (requestId INT PRIMARY KEY, expires TIMESTAMP NULL, emailVerifiedTime TIMESTAMP NULL, gatewayApprovedTime TIMESTAMP NULL, credentialHash VARCHAR(255) NULL, rejectedTime TIMESTAMP NULL)'); // Migration 107 updates this existing table.
$conn->query('DROP TABLE IF EXISTS hackReport'); $conn->query('CREATE TABLE hackReport (reportId INT PRIMARY KEY, ip INT UNSIGNED, sentByIp INT UNSIGNED, hrCategory VARCHAR(40), lastSeen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)'); // Migration 108 indexes this existing table.
$conn->query('DROP TABLE IF EXISTS partnerRouterStatusLog'); $conn->query('CREATE TABLE partnerRouterStatusLog (ip INT UNSIGNED NOT NULL, created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, status TEXT NULL, PRIMARY KEY (ip, created))'); // Migration 109 indexes this existing table.
$conn->query('DROP TABLE IF EXISTS unit'); $conn->query('CREATE TABLE unit (unitId INT PRIMARY KEY, mac VARCHAR(17) NULL, lastSeen TIMESTAMP NULL)'); // Migration 110 alters this existing table.
$conn->query('DROP TABLE IF EXISTS partnerRouter'); $conn->query('CREATE TABLE partnerRouter (routerId INT PRIMARY KEY, ip INT UNSIGNED, nettmask INT UNSIGNED)'); // Migration 103 alters this existing table.
$conn->query('CREATE TABLE setup (dbVersion INT, globalDb1ip INT UNSIGNED, adminIP INT UNSIGNED, isGlobalDbServer BIT(1) NOT NULL DEFAULT b\'0\', hotspot BIT(1) NOT NULL DEFAULT b\'1\')'); $conn->query('INSERT INTO setup (dbVersion) VALUES (99)'); // hotspot: created before v100 on real units; migration 106 changes its default.
$item=['key'=>'service:test.service','incarnation'=>str_repeat('a',32),'discovered_at'=>100,'last_seen_at'=>100,'checked_at'=>100,'description'=>'Failed <script>','status'=>'open','verification'=>'service','next_action_at'=>100,'history'=>[['event_id'=>1,'at'=>100,'kind'=>'discovered','detail'=>'Failed']]];
if (storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$item]]) !== []) throw new Exception('Old schema must skip ingestion');
$sql=file_get_contents(__DIR__.'/../misc/install.sql');
$block=explode('#********',explode('#version 100',$sql,2)[1],2)[0];
$block=preg_replace('/^.*\(261013\).*$/m','',$block);
foreach (explode(';',$block) as $statement) if (trim($statement)) $conn->query($statement);
$conn->begin_transaction(); $ack=storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$item]]); $conn->commit();
if (($ack[$item['incarnation']] ?? 0) !== 1) throw new Exception('Missing receipt');
storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$item]]);
if ((int)$conn->query('SELECT COUNT(*) AS n FROM issueReport')->fetch_assoc()['n'] !== 1) throw new Exception('Duplicate event');
$new=$item; $new['status']='solved'; $new['checked_at']=200; $new['solved_at']=200;
$new['history'][]=['event_id'=>2,'at'=>200,'kind'=>'verified_solved','detail'=>'Fresh check passed'];
storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$new]]);
storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$item]]);
if ($conn->query('SELECT status FROM issue')->fetch_assoc()['status'] !== 'solved') throw new Exception('Stale report overwrote resolution');
if ((int)$conn->query('SELECT COUNT(*) AS n FROM issueReport')->fetch_assoc()['n'] !== 2) throw new Exception('Missing lifecycle history');
$other=$item; $other['incarnation']=str_repeat('b',32);
storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$other]]);
if ((int)$conn->query('SELECT COUNT(*) AS n FROM issueReport')->fetch_assoc()['n'] !== 3) throw new Exception('Fresh local state event collided');
$rows=operationsStoredIssues($conn,'100.68.165.190');
$html=operationsStatusDetails(['issues'=>$rows]);
if (strpos($html,'<script>') !== false || strpos($html,'verified_solved') === false) throw new Exception('Unsafe or incomplete history view');
$conn->begin_transaction(); storeOperationsIssues($conn,'100.68.165.190',['issues'=>[['key'=>'reboot:required']+$item]]); $conn->rollback();
if ((int)$conn->query('SELECT COUNT(*) AS n FROM issue')->fetch_assoc()['n'] !== 1) throw new Exception('Rollback failed');
echo "Issue database lifecycle checks passed\n";
if (operationsStoredIssues($conn,'100.68.165.190',false) !== []) throw new Exception('Solved issue leaked into open list');
if (count(operationsStoredIssues($conn,'100.68.165.190',true)) !== 1) throw new Exception('Full list must include solved');
if (operationsStoredIssues($conn,'100.68.165.190',true,64) !== []) throw new Exception('Issue pagination offset ignored');

$conn->query('ALTER TABLE setup ADD nickname VARCHAR(64), ADD networkStatus TEXT'); // adminIP is in the fixture: migration 105 needs it
$conn->query('UPDATE setup SET adminIP=INET_ATON("100.68.165.190"),nickname="Standard"');
$session=['manualIssueCsrf'=>str_repeat('c',64),'userid'=>9];
$post=['csrf'=>$session['manualIssueCsrf'],'description'=>'New SSH login succeeds while the gate is closed','nodeIp'=>'1.2.3.4'];
foreach ([[false,$post],[true,array_merge($post,['csrf'=>'wrong'])],[true,array_merge($post,['description'=>'short'])]] as [$admin,$bad]) {
    try { manualIssueSubmit($conn,$admin,$session,$bad); throw new Exception('Invalid submission accepted'); }
    catch (RuntimeException $expected) {}
}
manualIssueSubmit($conn,true,$session,$post);
manualIssueSubmit($conn,true,$session,$post);
$manual=$conn->query('SELECT *,INET_NTOA(nodeIp) ip FROM issue WHERE verification="manual"')->fetch_assoc();
if ($manual['ip'] !== '100.68.165.190' || $manual['status'] !== 'open') throw new Exception('Manual report target or status incorrect');
if ((int)$conn->query('SELECT COUNT(*) n FROM issue WHERE verification="manual"')->fetch_assoc()['n'] !== 1) throw new Exception('Retry duplicated issue');
$id=(int)$manual['issueId'];
if ((int)$conn->query("SELECT COUNT(*) n FROM issueReport WHERE issueId=$id")->fetch_assoc()['n'] !== 1) throw new Exception('Discovery history incorrect');
try {
    manualIssueSubmit($conn,true,$session,$post+['action'=>'verify','key'=>'manual:foreign']);
    throw new Exception('Foreign issue accepted');
} catch (RuntimeException $expected) {}
manualIssueSubmit($conn,true,$session,array_merge($post,['action'=>'verify','key'=>$manual['issueKey'],'description'=>'Fresh new SSH connection rejected with gate closed; reopening permits login.']));
if ($conn->query("SELECT status FROM issue WHERE issueId=$id")->fetch_assoc()['status'] !== 'solved') throw new Exception('Verified resolution not recorded');
echo "Manual issue authorization, target binding, replay and verification checks passed\n";

// The owner settles a case the AI handed over; only a case with the owner can be settled.
$case=['key'=>'security_check:owner-case','incarnation'=>str_repeat('d',32),'discovered_at'=>300,'last_seen_at'=>300,'checked_at'=>300,
    'description'=>'Broad VPN input','status'=>'with_owner','verification'=>'security_check','history'=>[]];
storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$case]]);
if ($conn->query("SELECT status FROM issue WHERE issueKey='security_check:owner-case'")->fetch_assoc()['status'] !== 'with_owner') throw new Exception('Owner case status not stored');
if (operationsStoredIssues($conn,'100.68.165.190',false)[0]['key'] !== 'security_check:owner-case') throw new Exception('Owner case must head the open list');
try { manualIssueSubmit($conn,true,$session,array_merge($post,['action'=>'settle','key'=>'service:test.service'])); throw new Exception('Settled an issue that is not with the owner'); }
catch (RuntimeException $expected) {}
$message=manualIssueSubmit($conn,true,$session,array_merge($post,['action'=>'settle','key'=>'security_check:owner-case','description'=>'Narrowed the VPN input rule by hand.']));
if (strpos($message,'Settled') !== 0) throw new Exception('Settle message missing');
$row=$conn->query("SELECT issueId,status FROM issue WHERE issueKey='security_check:owner-case'")->fetch_assoc();
if ($row['status'] !== 'settle_requested') throw new Exception('Settle request not recorded');
if ((int)$conn->query("SELECT COUNT(*) n FROM issueReport WHERE issueId=".(int)$row['issueId']." AND kind='owner_settled'")->fetch_assoc()['n'] !== 1) throw new Exception('Settle not in history');
$case['status']='settled'; $case['checked_at']=microtime(true);
storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$case]]);
foreach (operationsStoredIssues($conn,'100.68.165.190',false) as $open)
    if ($open['key'] === 'security_check:owner-case') throw new Exception('Settled case still in the open list');
echo "Owner case settle checks passed\n";

$stale=['key'=>$manual['issueKey'],'incarnation'=>substr($manual['issueKey'],7),
    'discovered_at'=>100,'last_seen_at'=>microtime(true)+100,'checked_at'=>microtime(true)+100,
    'description'=>'Stale snapshot','status'=>'pending','verification'=>'manual','history'=>[]];
storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$stale]]);
$closed=$conn->query("SELECT status,solvedAt FROM issue WHERE issueId=$id")->fetch_assoc();
if ($closed['status'] !== 'solved' || !$closed['solvedAt']) throw new Exception('Stale worker reopened verified manual issue');

require_once __DIR__.'/../html/gatekeeper/func/issues.php';
require_once __DIR__.'/../html/gatekeeper/func/issue.php';
function isAdmin() { return !empty($_SESSION['isAdmin']); }
function getConnection() {
    return new mysqli('127.0.0.1','root',getenv('ISSUE_TEST_PASSWORD') ?: '',
        'tarasec_issue_test',(int)(getenv('ISSUE_TEST_PORT') ?: 3307));
}
$_SESSION=['isAdmin'=>false]; $_SERVER['REQUEST_METHOD']='GET'; $_GET=[];
ob_start(); issues(); $html=ob_get_clean();
if (strpos($html,'Administrator login required') === false || strpos($html,'<form') !== false) throw new Exception('Issues page admin gate failed');
$_SESSION=['isAdmin'=>true,'manualIssueCsrf'=>str_repeat('d',64),'userid'=>9];
manualIssueSubmit($conn,true,$_SESSION,['csrf'=>$_SESSION['manualIssueCsrf'],'description'=>'Unresolved manual issue for navigation test']);
ob_start(); issues(); $html=ob_get_clean();
if (strpos($html,'<h1>Open issues</h1>') === false || strpos($html,'Unresolved manual issue for navigation test') === false
    || strpos($html,$manual['description']) !== false || strpos($html,'value="report"') !== false) throw new Exception('Open issues page filtering or navigation failed');
$_GET=['history'=>'all'];
ob_start(); issues(); $html=ob_get_clean();
if (strpos($html,'<h1>Full issue history</h1>') === false || strpos($html,$manual['description']) === false) throw new Exception('Full history omitted solved issue');
$_GET=[];
ob_start(); reportIssue(); $html=ob_get_clean();
if (strpos($html,'value="report"') === false || strpos($html,'Unresolved manual issue for navigation test') !== false) throw new Exception('New report form not separate from list');
echo "Issues navigation and admin rendering checks passed\n";

$workerStatus=json_encode(['operationsAgent'=>['status'=>'monitoring','last_assessment_status'=>'reported']]);
$stmt=$conn->prepare('UPDATE setup SET networkStatus=?'); $stmt->bind_param('s',$workerStatus); $stmt->execute();
$_GET=[]; ob_start(); issues(); $html=ob_get_clean();
if (strpos($html,'f=issue&amp;key=') === false || strpos($html,'<details') !== false || strpos($html,'value="verify"') !== false)
    throw new Exception('Issue list must link to details without inline evidence or controls');
$selected = array_values(array_filter(operationsStoredIssues($conn,'100.68.165.190',false),
    fn($item)=>$item['description']==='Unresolved manual issue for navigation test'))[0];
$_GET=['key'=>$selected['key']]; ob_start(); issue(); $html=ob_get_clean();
if (strpos($html,'<h1>Issue details</h1>') === false || strpos($html,'Evidence: Unresolved manual issue for navigation test') === false
    || strpos($html,'value="verify"') === false || strpos($html,'<details open>') === false)
    throw new Exception('Selected issue lost evidence or verification controls');
$_GET=['key'=>'missing:issue']; ob_start(); issue(); $html=ob_get_clean();
if (strpos($html,'Issue not found on this server') === false || strpos($html,'value="verify"') !== false)
    throw new Exception('Missing issue should not expose other issues');
$_GET=[];
$conn->query('UPDATE setup SET networkStatus=NULL');
ob_start(); issues(); $html=ob_get_clean();
if (strpos($html,'Worker: unknown') !== false || strpos($html,'Worker status is unavailable') === false) throw new Exception('Missing snapshot fabricated unknown worker state');
echo "Worker metadata and manual discovery evidence checks passed\n";

$choice = array_merge($case, ['key'=>'ssh_policy:closed_honeypot', 'verification'=>'ssh_policy',
    'status'=>'with_owner', 'description'=>'Offer optional SSH routing?', 'incarnation'=>str_repeat('e',32)]);
storeOperationsIssues($conn,'100.68.165.190',['issues'=>[$choice]]);
if (operationsInterventionNeeded(['issues'=>[$choice]])) throw new Exception('Stored routing question must never be red');
$_GET=['key'=>$choice['key']];
foreach (['decoy_yes'=>'ssh_port_setup.py', 'decoy_ai'=>'Copy this request', 'decoy_no'=>'keep the existing'] as $action=>$expected) {
    $_SERVER['REQUEST_METHOD']='POST';
    $_POST=['csrf'=>$_SESSION['manualIssueCsrf'], 'key'=>$choice['key'], 'action'=>$action];
    ob_start(); issue(); $html=ob_get_clean();
    if (stripos($html,$expected) === false) throw new Exception('Missing routing choice result '.$action);
    $row=$conn->query("SELECT status FROM issue WHERE issueKey='ssh_policy:closed_honeypot'")->fetch_assoc();
    if ($row['status'] !== ($action === 'decoy_no' ? 'settle_requested' : 'with_owner'))
        throw new Exception('Unverified setup was settled or decline was lost');
}
echo "Optional SSH routing decision checks passed\n";
