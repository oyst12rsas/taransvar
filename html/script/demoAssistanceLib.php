<?php
// Shared Demo 3 (community assistance) lifecycle. Used by the participant API
// (appDemoAssistance.php) and by the central operations activity feed, which
// sweeps unfinished sessions so the timed lifecycle completes even when every
// participant closed the browser without leaving.
function category3(int $sid): string { return 'demo3_'.$sid; }

function queueAssistance3(mysqli $c, int $sid, string $targetIp, int $threshold, bool $active): int {
    $category=category3($sid);
    $comment=($active?'DEMO3 start ':'DEMO3 release ').$sid;
    $activeInt=$active?1:0;
    if(!$active) {
        // The inactive row is the event distributed to partners. Also disable
        // the original local start row, otherwise this DB server's aggregate
        // assistance configuration remains active forever.
        $s=$c->prepare("UPDATE assistanceRequest SET active=b'0',handled=NULL WHERE category=? AND isDemo=b'1' AND active=b'1'");
        $s->bind_param('s',$category); $s->execute(); $s->close();
    }
    $s=$c->prepare("INSERT INTO assistanceRequest (purpose,ip,port,category,comment,requestQuality,wantSpoofed,active,isDemo) VALUES ('forDistribution',INET_ATON(?),0,?,?,?,b'0',?,b'1')");
    $s->bind_param('sssii',$targetIp,$category,$comment,$threshold,$activeInt);
    $s->execute(); $id=(int)$s->insert_id; $s->close(); return $id;
}

function advance3(mysqli $c, int $sid): void {
    $s=$c->prepare("SELECT state,targetIp,threshold,containmentSeconds,blockAt,releaseAt,assistanceRequestId,releaseRequestId FROM demoAssistanceSession WHERE sessionId=? FOR UPDATE");
    $s->bind_param('i',$sid); $s->execute(); $r=$s->get_result()->fetch_assoc(); $s->close();
    if(!$r) return;

    $now=time();
    if($r['state']==='active' && $r['blockAt'] && strtotime($r['blockAt'].' UTC') <= $now && empty($r['assistanceRequestId'])) {
        $rid=queueAssistance3($c,$sid,(string)$r['targetIp'],(int)$r['threshold'],true);
        $containment=max(15,(int)$r['containmentSeconds']);
        $s=$c->prepare("UPDATE demoAssistanceSession SET state='contained',assistanceRequestId=?,assistanceIssuedAt=UTC_TIMESTAMP(),releaseAt=DATE_ADD(UTC_TIMESTAMP(),INTERVAL ? SECOND) WHERE sessionId=?");
        $s->bind_param('iii',$rid,$containment,$sid); $s->execute(); $s->close();
    }

    $s=$c->prepare("SELECT state,targetIp,threshold,releaseAt,releaseRequestId FROM demoAssistanceSession WHERE sessionId=?");
    $s->bind_param('i',$sid); $s->execute(); $r=$s->get_result()->fetch_assoc(); $s->close();
    if(!$r) return;

    // Release is automatic. Clients may be unable to reach this endpoint while
    // contained, so any clean participant/status poll after releaseAt can issue
    // the real release request for the whole exercise.
    if($r['state']==='contained' && !empty($r['releaseAt']) && strtotime($r['releaseAt'].' UTC') <= $now && empty($r['releaseRequestId'])) {
        $rid=queueAssistance3($c,$sid,(string)$r['targetIp'],(int)$r['threshold'],false);
        $s=$c->prepare("UPDATE demoAssistanceSession SET state='releasing',releaseRequestId=?,releaseAt=UTC_TIMESTAMP() WHERE sessionId=? AND state='contained' AND releaseRequestId IS NULL");
        $s->bind_param('ii',$rid,$sid); $s->execute(); $s->close();
        $r['state']='releasing'; $r['releaseRequestId']=$rid; $r['releaseAt']=gmdate('Y-m-d H:i:s');
    }

    // After release, keep the completed exercise visible for ten minutes so
    // participants can review containment and restored connectivity. Close
    // earlier only after every participant explicitly leaves. Failed polling
    // during containment must never be interpreted as leaving the demo.
    if($r['state']==='releasing' && !empty($r['releaseRequestId'])) {
        $s=$c->prepare("SELECT COUNT(*) remaining FROM demoAssistanceParticipant WHERE sessionId=? AND decision<>'left'");
        $s->bind_param('i',$sid); $s->execute(); $remaining=(int)$s->get_result()->fetch_assoc()['remaining']; $s->close();
        $observationExpired=!empty($r['releaseAt']) && strtotime($r['releaseAt'].' UTC')+600 <= $now;
        if($remaining===0 || $observationExpired) {
            $s=$c->prepare("UPDATE demoAssistanceSession SET state='closed',closedAt=UTC_TIMESTAMP() WHERE sessionId=? AND state='releasing'");
            $s->bind_param('i',$sid); $s->execute(); $s->close();
        }
    }

    // A participant above the threshold is considered observably contained only
    // after its polling actually stops. This independently verifies enforcement.
    $s=$c->prepare("UPDATE demoAssistanceParticipant p JOIN demoAssistanceSession d ON d.sessionId=p.sessionId SET p.decision='silent',p.firstSilentAt=COALESCE(p.firstSilentAt,UTC_TIMESTAMP()) WHERE p.sessionId=? AND d.state IN ('contained','releasing') AND p.severity>d.threshold AND p.decision IN ('pending','connected') AND (p.lastSeenAt IS NULL OR p.lastSeenAt<DATE_SUB(UTC_TIMESTAMP(),INTERVAL 6 SECOND))");
    $s->bind_param('i',$sid); $s->execute(); $s->close();
}

// Advance every unfinished session through its normal, time-based lifecycle:
// due containment is issued, due release is issued, and the observation window
// closes. Nothing is skipped or force-closed; this is the same advance3() a
// client poll would run, so a session can no longer be orphaned in
// 'active', 'contained' or 'releasing' because nobody polls it.
function demoAssistanceSweep(mysqli $c, int $limit = 50): int {
    $q=$c->query("SELECT sessionId FROM demoAssistanceSession WHERE state IN ('active','contained','releasing') ORDER BY sessionId LIMIT ".max(1,$limit));
    $ids=[]; while($r=$q->fetch_assoc()) $ids[]=(int)$r['sessionId'];
    foreach($ids as $sid) {
        $c->begin_transaction();
        try { advance3($c,$sid); $c->commit(); } catch(Throwable $e){ $c->rollback(); throw $e; }
    }
    return count($ids);
}
