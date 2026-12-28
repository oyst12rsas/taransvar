<?php
declare(strict_types=1);
if (PHP_SAPI!=='cli') { http_response_code(404); exit; }
require_once __DIR__.'/../html/script/gatewayAppLinkCommon.php';
require_once __DIR__.'/../html/script/nodePublicMetadata.php';
require_once __DIR__.'/../html/dbfunc.php';
// Name the failing hop without logging secrets, identifiers or reply text:
// only the HTTP status and the service's own short reason code.
function gatewayAccountFailure(int $status,$reply,string $nodeId): string {
    $reason=is_array($reply) && is_string($reply['reason'] ?? null) && preg_match('/^[a-z0-9_]{1,64}$/D',$reply['reason'])?$reply['reason']:null;
    if ($status===0) $detail='no HTTP response (DNS, TLS or connection failure)';
    elseif (!is_array($reply)) $detail='HTTP '.$status.', reply is not JSON';
    elseif ($status===200 && ($reply['ok'] ?? false)===true) $detail='HTTP 200, reply is for a different service node';
    else $detail='HTTP '.$status.($reason!==null?', reason '.$reason:'');
    return 'Hosted account service call failed: '.$detail.'.';
}
// Fixed messages only: driver errors can contain hosts or schema details.
function gatewayPollFailure(Throwable $e): string {
    if ($e instanceof UnitLinkException) return 'Hosted app collection failed. '.$e->getMessage();
    if ($e instanceof mysqli_sql_exception) return 'Hosted app collection failed: local database error '.$e->getCode().'.';
    return 'Hosted app collection failed: '.get_class($e).'; check configuration and schema.';
}
// The website answered that the central account service behind it is down. The unit
// works and the next run retries, so this is recorded as a central outage instead of
// failing the unit's own service (which turned every linked unit red).
class GatewayCentralOutage extends UnitLinkException {}
const GATEWAY_CENTRAL_OUTAGE='/var/lib/tarasec-node/account-service-outage.json';
function gatewayIsCentralOutage(int $status,$reply): bool {
    return in_array($status,[502,503],true) && is_array($reply) && ($reply['reason'] ?? null)==='central_service_unavailable';
}
function gatewayRecordOutage(bool $down,string $path=GATEWAY_CENTRAL_OUTAGE): bool {
    if (!$down) return !is_file($path) || @unlink($path);
    $old=is_file($path)?json_decode((string)@file_get_contents($path),true):null;
    $since=is_array($old) && is_int($old['since'] ?? null)?$old['since']:time();
    $new=$path.'.new';
    return @file_put_contents($new,json_encode(['since'=>$since,'checked_at'=>time()]))!==false && @chmod($new,0644) && @rename($new,$path);
}
function gatewayAccountCall(array $cfg,array $extra=[]): array {
    $provider=taraAccountServices()['identity_api_base'];
    $body=['action'=>'node_poll','service_node_id'=>unitServiceNodeId($cfg),'node_secret'=>unitServiceNodeSecret($cfg),'gateway_id'=>$cfg['gateway_id'],'node_label'=>substr(gethostname() ?: 'TaraSec node',0,100)]+$extra;
    $ch=curl_init($provider.'/app-node.php');
    curl_setopt_array($ch,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>http_build_query($body),CURLOPT_RETURNTRANSFER=>true,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>5,CURLOPT_TIMEOUT=>15,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS]);
    $raw=curl_exec($ch); $status=(int)curl_getinfo($ch,CURLINFO_RESPONSE_CODE); curl_close($ch);
    $r=is_string($raw) && strlen($raw)<131072?json_decode($raw,true):null;
    if (gatewayIsCentralOutage($status,$r)) throw new GatewayCentralOutage(gatewayAccountFailure($status,$r,unitServiceNodeId($cfg)));
    if ($status!==200 || !is_array($r) || ($r['ok'] ?? false)!==true || ($r['service_node_id'] ?? '')!==unitServiceNodeId($cfg)) throw new UnitLinkException(gatewayAccountFailure($status,$r,unitServiceNodeId($cfg)));
    return $r;
}
function gatewayApplyHosted(mysqli $db,array $cfg,array $r): string {
    $id=(string)($r['requestId'] ?? ''); $subject=(string)($r['subject'] ?? ''); $client=(string)($r['clientHash'] ?? '');
    if (!preg_match('/^[a-f0-9]{32}$/D',$id) || !preg_match('/^[a-f0-9]{64}$/D',$client) || !preg_match('/^[A-F0-9]{8}$/D',(string)($r['confirmationCode'] ?? ''))) throw new UnitLinkException('Invalid hosted request.');
    $hash=unitSubjectHash($subject,$cfg); $provider=taraAccountServices()['identity_api_base'];
    if ($r['state']==='revoking') { gatewayAppUnlink($db,$hash,$client); return 'revoked'; }
    $q=unitLinkQuery($db,'SELECT decision,subjectHash,clientHash,provider,gatewayId FROM gatewayAppRequest WHERE requestId=?',[$id]);
    $local=$q->get_result()->fetch_assoc(); $q->close();
    if ($local && ($local['subjectHash']!==$hash || $local['clientHash']!==$client || $local['provider']!==$provider || $local['gatewayId']!==$cfg['gateway_id'])) return 'rejected';
    if ($r['state']==='approved' || ($local && $local['decision']!=='pending')) {
        $q=unitLinkQuery($db,"SELECT linkId FROM gatewayAppLink WHERE subjectHash=? AND clientHash=? AND gatewayId=? AND provider=? AND active=b'1'",[$hash,$client,$cfg['gateway_id'],$provider]);
        $active=(bool)$q->get_result()->fetch_assoc(); $q->close();
        return $local && $local['decision']==='approved' && $active?'approved':'revoked';
    }
    if ($r['state']!=='decision') return 'rejected';
    $q=unitLinkQuery($db,'SELECT userId FROM user WHERE LOWER(username)=? AND CAST(isAdmin AS UNSIGNED)=1 LIMIT 2',[strtolower((string)($r['adminEmail'] ?? ''))]);
    $admins=$q->get_result()->fetch_all(MYSQLI_ASSOC); $q->close();
    if (count($admins)!==1) return 'rejected';
    if (!$local) {
        $q=unitLinkQuery($db,'INSERT INTO gatewayAppRequest(requestId,gatewayId,provider,subjectHash,clientHash,confirmationCode,expiresAt) VALUES(?,?,?,?,?,?,?)',[$id,$cfg['gateway_id'],$provider,$hash,$client,$r['confirmationCode'],$r['expiresAt']]); $q->close();
    }
    try { gatewayAppDecide($db,$cfg,$id,(int)$admins[0]['userId'],true,(string)$r['adminEmail']); return 'approved'; }
    catch(UnitLinkException $e) { return 'rejected'; }
}
if (realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? ''))===__FILE__) {
    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    $stage='configuration';
    try {
        $cfg=unitLinkConfig(); if ($cfg['mode']!=='hosted_gateway') exit;
        // Older worker installations have no publication directory yet.
        if (is_dir(dirname(TARA_NODE_METADATA))) { $stage='metadata_publication'; nodePublicWrite($cfg); }
        $stage='database_connection'; $db=getConnection();
        $stage='database_lock'; if (!(int)$db->query("SELECT GET_LOCK('tarasec:gateway-app-worker',0)")->fetch_row()[0]) exit;
        try {
            $stage='account_service_poll'; $reply=gatewayAccountCall($cfg);
            gatewayRecordOutage(false);
            foreach ($reply['requests'] as $r) {
                $stage='local_request_apply';
                $result=gatewayApplyHosted($db,$cfg,$r);
                // Local decision is persisted before reporting: retries cannot restore revoked links.
                $stage='account_service_report';
                gatewayAccountCall($cfg,['report_id'=>$r['requestId'],'report_state'=>$result]);
            }
        } finally { $db->query("SELECT RELEASE_LOCK('tarasec:gateway-app-worker')"); $db->close(); }
    } catch(GatewayCentralOutage $e) {
        fwrite(STDERR,"Hosted app collection waits for the central account service. ".$e->getMessage()."\n");
        // Without the record the outage would be invisible, so then the run fails as before.
        exit(gatewayRecordOutage(true)?0:1);
    } catch(Throwable $e) {
        gatewayRecordOutage(false);
        // Stage names are fixed and safe to log. Never include exception text,
        // SQL, endpoint URLs, node credentials or hosted request contents.
        fwrite(STDERR,"Hosted app collection unavailable at stage: ".$stage.". ".gatewayPollFailure($e)."\n");
        exit(1);
    }
}
