<?php
// Orphaned Demo 3 sessions (issue #366): the sweep must finish the timed
// lifecycle without any client poll, and the operations activity check must
// stop counting abandoned sessions. Real SQL against a disposable MariaDB only.
declare(strict_types=1);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$port=(int)getenv('DEMO3_TEST_PORT');
if(!$port) throw new RuntimeException('Set DEMO3_TEST_PORT to a disposable MariaDB');
$db=new mysqli('127.0.0.1','root',getenv('DEMO3_TEST_PASSWORD')?:'','',$port);
$db->query('CREATE DATABASE IF NOT EXISTS tarasec_demo3_sweep_test'); $db->select_db('tarasec_demo3_sweep_test');
$db->query("SET time_zone='+00:00'");
function sqlS(mysqli $db,string $text):void {
    $db->multi_query($text); do {if($r=$db->store_result())$r->free();}while($db->more_results()&&$db->next_result());
}
function checkS(bool $ok,string $label):void {if(!$ok)throw new RuntimeException($label);echo "PASS: $label\n";}
$db->query('SET FOREIGN_KEY_CHECKS=0');
foreach(['demoAssistanceParticipant','demoAssistanceSession','assistanceRequest']as $t)$db->query("DROP TABLE IF EXISTS $t");
$db->query('SET FOREIGN_KEY_CHECKS=1');
$install=file_get_contents(__DIR__.'/../misc/install.sql');
$start=strpos($install,'CREATE TABLE IF NOT EXISTS demoAssistanceSession (');
$end=strpos($install,'ALTER TABLE demoAssistanceSession',$start);
sqlS($db,substr($install,$start,$end-$start));
sqlS($db,"CREATE TABLE assistanceRequest(requestId INT AUTO_INCREMENT PRIMARY KEY,purpose VARCHAR(32),ip INT UNSIGNED,port INT,senderIp INT UNSIGNED,senderPort INT,category VARCHAR(64),comment TEXT,requestQuality INT,wantSpoofed BIT,active BIT,isDemo BIT DEFAULT b'0',handled BIT,regardingRequestId INT,fromOther BIT,sentPartners BIT DEFAULT b'0',handlingComment TEXT);");

function sessionS(mysqli $db,string $state,string $releaseAgo,?int $releaseRequestId):int {
    $db->query("INSERT INTO demoAssistanceSession(name,threshold,state,controllerToken,targetIp,visibility,containmentSeconds,startsAt,blockAt,assistanceRequestId,releaseRequestId,releaseAt)
        VALUES('sweep','7','$state','".bin2hex(random_bytes(32))."','100.68.126.0','public',30,DATE_SUB(UTC_TIMESTAMP(),INTERVAL 2 HOUR),DATE_SUB(UTC_TIMESTAMP(),INTERVAL 2 HOUR),1,".($releaseRequestId??'NULL').",DATE_SUB(UTC_TIMESTAMP(),INTERVAL $releaseAgo))");
    $sid=(int)$db->insert_id;
    // A participant that stopped polling without leaving, as in session 161.
    $db->query("INSERT INTO demoAssistanceParticipant(sessionId,participantToken,nickname,observedIp,lastSeenAt,decision) VALUES($sid,'".bin2hex(random_bytes(32))."','gone','100.68.1.2',DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 HOUR),'connected')");
    return $sid;
}
function stateS(mysqli $db,int $sid):array {return $db->query("SELECT state,releaseRequestId,closedAt FROM demoAssistanceSession WHERE sessionId=$sid")->fetch_assoc();}

$feed=file_get_contents(__DIR__.'/../html/script/operationsActivity.php');
preg_match('/\'demoAssistanceSession\' => "([^"]+)"/',$feed,$m) || throw new RuntimeException('demoAssistanceSession check not found');
$activityCheck=$m[1];
preg_match_all('/^\s*\'([A-Za-z0-9]+)\' => [\'"]SELECT/m',$feed,$names);
// Contract with the gateway observer (DEMO_SOURCES): it drops unknown names.
checkS($names[1]===['demoSshSession','demoAssistanceSession','demo4Session','demo5Session','demoInfection'],'activity feed reports the source names gateways accept');
function activeS(mysqli $db,string $sql):bool {return (bool)$db->query($sql)->fetch_assoc()['active'];}

$orphan=sessionS($db,'releasing','4 DAY',99);
checkS(!activeS($db,$activityCheck),'abandoned releasing session no longer counts as an active demo');
$recent=sessionS($db,'releasing','2 MINUTE',98);
checkS(activeS($db,$activityCheck),'session inside its observation window still counts as active');
$stuckContained=sessionS($db,'contained','1 HOUR',null);

require __DIR__.'/../html/script/demoAssistanceLib.php';
checkS(demoAssistanceSweep($db)===3,'sweep visits every unfinished session');
$o=stateS($db,$orphan);
checkS($o['state']==='closed'&&$o['closedAt']!==null,'orphaned releasing session is closed without any client poll');
checkS(stateS($db,$recent)['state']==='releasing','session inside its observation window is left open');
$c=stateS($db,$stuckContained);
checkS($c['state']==='releasing'&&$c['releaseRequestId']!==null,'overdue contained session gets its release issued');
$rel=$db->query("SELECT COUNT(*) FROM assistanceRequest WHERE category='demo3_$stuckContained' AND active=b'0' AND isDemo=b'1'")->fetch_row()[0];
checkS((int)$rel===1,'release is distributed as an inactive assistance request');
demoAssistanceSweep($db);
checkS(stateS($db,$stuckContained)['state']==='releasing','sweep never cuts the post-release observation window short');
checkS((int)$db->query("SELECT COUNT(*) FROM assistanceRequest")->fetch_row()[0]===1,'repeated sweeps do not issue duplicate releases');
$db->query('DROP DATABASE tarasec_demo3_sweep_test');
echo "All demo3 sweep checks passed\n";
