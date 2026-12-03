<?php
require_once __DIR__.'/../deploymentMode.php';
tarasecRequireDemo();
ini_set('display_errors','0'); error_reporting(E_ALL);
mysqli_report(MYSQLI_REPORT_ERROR|MYSQLI_REPORT_STRICT);
require_once '../dbfunc.php'; require_once '../taraLib.php'; require_once __DIR__.'/demo4BulkLib.php';
header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store');
function bulkReply($s,$p){http_response_code($s);print json_encode($p,JSON_UNESCAPED_SLASHES);exit;}
function bulkBool($v){return filter_var($v,FILTER_VALIDATE_BOOLEAN);}
try {
 $c=getConnection(); $ip=(string)($_SERVER['REMOTE_ADDR']??''); // getSenderIp() trusts spoofable headers
 $q=$c->prepare("select unitId,coalesce(nullif(hostname,''),concat('Unit ',unitId)) serverName from unit where ipAddress=INET_ATON(?) and lastSeen>now()-interval 24 hour order by lastSeen desc limit 1");
 $q->bind_param('s',$ip);$q->execute();$unit=$q->get_result()->fetch_assoc();$q->close();
 $g=$c->prepare("select 1 from partnerRouter where (INET_ATON(?) & nettmask)=(ip & nettmask) limit 1");
 $g->bind_param('s',$ip);$g->execute();$gateway=$g->get_result()->num_rows>0;$g->close();
 if($_SERVER['REQUEST_METHOD']==='POST' && !$unit) bulkReply(403,['ok'=>false,'error'=>'recent_registered_managed_server_required']);
 if($_SERVER['REQUEST_METHOD']!=='POST' && !$gateway && !in_array($ip,['127.0.0.1','::1'],true)) bulkReply(403,['ok'=>false,'error'=>'registered_tarasec_gateway_required']);
 if($_SERVER['REQUEST_METHOD']==='POST'){
  $b=json_decode(file_get_contents('php://input')?:'',true);
  if(!is_array($b)) bulkReply(400,['ok'=>false,'error'=>'invalid_json']);
  if(($b['schema']??'')!=='tarasec.demo4.bulk-assessment.v2'||($b['source']??'')!=='traffic_table') bulkReply(400,['ok'=>false,'error'=>'traffic_table_assessment_required']);
  $id=(int)$unit['unitId'];$name=mb_substr((string)$unit['serverName'],0,128);
  $state=(string)($b['policy_state']??'observed');$candidates=$b['candidates']??[];
  if($id<1||$name===''||!in_array($state,['observed','approved','rejected'],true)||!is_array($candidates)||count($candidates)>50)
   bulkReply(400,['ok'=>false,'error'=>'invalid_assessment']);
  $start=date('Y-m-d H:i:s',strtotime((string)($b['observed_start']??''))?:0);
  $end=date('Y-m-d H:i:s',strtotime((string)($b['observed_end']??''))?:0);
  if($start==='1970-01-01 00:00:00'||$end==='1970-01-01 00:00:00'||$start>$end) bulkReply(400,['ok'=>false,'error'=>'invalid_observation_window']);
  $json=bulkCanonical($candidates);if(!is_string($json)) bulkReply(400,['ok'=>false,'error'=>'invalid_assessment']);$hash=(string)($b['policy_hash']??hash('sha256',$json));
  if(!preg_match('/^[a-f0-9]{64}$/',$hash)) bulkReply(400,['ok'=>false,'error'=>'invalid_policy_hash']);
  if(!hash_equals(hash('sha256',$json),$hash)) bulkReply(400,['ok'=>false,'error'=>'policy_hash_mismatch']);
  $bytes=max(0,(int)($b['total_bytes']??0));$flows=max(0,(int)($b['flow_count']??0));
  $vpn=bulkBool($b['vpn_ready']??false);$fail=bulkBool($b['fail_closed_ready']??false);$control=bulkBool($b['control_ready']??false);
  $approved=$state==='approved'?date('Y-m-d H:i:s'):null;
  $s=$c->prepare("insert into demo4BulkAssessment(unitId,sourceIp,serverName,assessmentVersion,observedStart,observedEnd,totalBytes,flowCount,candidateJson,policyHash,policyState,vpnReady,failClosedReady,controlReady,approvedAt) values(?,INET_ATON(?),?,1,?,?,?,?,?,?,?,?,?,?,?) on duplicate key update sourceIp=values(sourceIp),serverName=values(serverName),assessmentVersion=assessmentVersion+1,observedStart=values(observedStart),observedEnd=values(observedEnd),totalBytes=values(totalBytes),flowCount=values(flowCount),candidateJson=values(candidateJson),policyHash=values(policyHash),policyState=values(policyState),vpnReady=values(vpnReady),failClosedReady=values(failClosedReady),controlReady=values(controlReady),assessedAt=current_timestamp,approvedAt=values(approvedAt)");
  $s->bind_param('issssiiissiiis',$id,$ip,$name,$start,$end,$bytes,$flows,$json,$hash,$state,$vpn,$fail,$control,$approved);$s->execute();$s->close();
 }
 $s=$c->prepare("select unitId,inet_ntoa(sourceIp) sourceIp,serverName,assessmentVersion,observedStart,observedEnd,totalBytes,flowCount,policyHash,policyState,vpnReady,failClosedReady,controlReady,assessedAt,approvedAt from demo4BulkAssessment order by serverName");
 $s->execute();$r=$s->get_result();$servers=[];$all=true;
 while($x=$r->fetch_assoc()){
  $fresh=strtotime($x['assessedAt'])>=time()-86400;$ready=$fresh&&$x['policyState']==='approved'&&(bool)$x['vpnReady']&&(bool)$x['failClosedReady']&&(bool)$x['controlReady'];
  $missing=[];if(!$fresh)$missing[]='fresh_assessment';if($x['policyState']!=='approved')$missing[]='local_policy_approval';if(!$x['vpnReady'])$missing[]='customer_vpn';if(!$x['failClosedReady'])$missing[]='fail_closed_policy';if(!$x['controlReady'])$missing[]='netbird_control_plane';
  $servers[]=['unitId'=>(int)$x['unitId'],'sourceIp'=>$x['sourceIp'],'serverName'=>$x['serverName'],'assessmentVersion'=>(int)$x['assessmentVersion'],'observedStart'=>$x['observedStart'],'observedEnd'=>$x['observedEnd'],'totalBytes'=>(int)$x['totalBytes'],'flowCount'=>(int)$x['flowCount'],'policyHash'=>$x['policyHash'],'policyState'=>$x['policyState'],'assessedAt'=>$x['assessedAt'],'approvedAt'=>$x['approvedAt'],'ready'=>$ready,'missing'=>$missing];
  $all=$all&&$ready;
 }
 if(!$servers)$all=false;
 bulkReply(200,['ok'=>true,'demo'=>4,'variant'=>'bulk_and_assessed','sourceIp'=>$ip,'trafficPlane'=>'customer_isp_vpn','controlPlane'=>'netbird','ready'=>$all,'servers'=>$servers,'legacyEndpoint'=>'appDemo4.php']);
} catch(Throwable $e){error_log('appDemo4Bulk.php: '.$e->getMessage());bulkReply(503,['ok'=>false,'error'=>'demo4_bulk_unavailable']);}
