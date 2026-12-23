<?php
require __DIR__.'/../html/script/upgradeRolloutLib.php';
require __DIR__.'/../html/script/upgradeNotices.php';
function verify($x,$message){if(!$x)throw new Exception($message);}
$p=['paused'=>false,'canaries'=>['100.68.176.110'],'generation'=>1,'soak_seconds'=>3600];$s=[];$sha=str_repeat('a',40);$new=str_repeat('b',40);$now=10000;
$a=upgradeRolloutEvaluate($p,$s,[],'100.68.51.247',$sha,8,$now);verify(!$a['allowed'],'Fleet cannot nominate or skip test stage');
$a=upgradeRolloutEvaluate($p,$s,[],'100.68.176.110',$sha,8,$now);verify($a['allowed']&&$a['cohort']==='canary','Designated test gets candidate');
$r=['100.68.176.110'=>['received_at'=>$now,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$sha,'generation'=>1,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>$now]]]]];
for($t=$now;$t<=$now+3600;$t+=60){$r['100.68.176.110']['received_at']=$t;$r['100.68.176.110']['software']['managed_upgrade']['health']=['ok'=>true,'checked_at'=>$t];$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.51.247',$sha,8,$t);if($t<$now+3600)verify(!$a['allowed'],'No early promotion');}
verify($a['allowed']&&$a['target_revision']===$sha,'Healthy exact revision promotes after soak');
$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.176.110',$new,9,$now+3601);verify($a['target_revision']===$new,'Next candidate is independent');
$r['100.68.176.110']['software']['managed_upgrade']=['revision'=>$new,'generation'=>1,'status'=>'failed'];$r['100.68.176.110']['received_at']=$now+3602;
$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.51.247',$new,9,$now+3602);verify(!$a['allowed']&&!empty($s['failed']),'Failure holds fleet');
$r['100.68.176.110']['software']['managed_upgrade']['status']='verified';
$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.176.110',$new,9,$now+3603);verify($a['allowed']&&$a['target_revision']===$new,'Test unit keeps running after a failure');
$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.51.247',$new,9,$now+3603);verify(!$a['allowed'],'Fleet stays held without fresh healthy evidence');
$p['generation']=2;$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.176.110',$new,9,$now+3604);verify($a['allowed'],'Explicit reset allows testing again');
// Evidence for another generation cannot promote a candidate.
for($t=$now+3604;$t<=$now+7604;$t+=60){$r['100.68.176.110']['received_at']=$t;$r['100.68.176.110']['software']['managed_upgrade']['health']=['ok'=>true,'checked_at'=>$t];$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.51.247',$new,9,$t);}verify(($a['target_revision']??'')===$sha,'Wrong-generation receipts are not proof; the fleet keeps its release');
// Fresh minute reports are insufficient without fresh post-deployment health checks.
$p['generation']=3;$s=[];$r['100.68.176.110']['software']['managed_upgrade']=['revision'=>$new,'generation'=>3,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>1]];
upgradeRolloutEvaluate($p,$s,$r,'100.68.176.110',$new,9,$now+8000);
for($t=$now+8000;$t<=$now+12000;$t+=60){$r['100.68.176.110']['received_at']=$t;$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.51.247',$new,9,$t);}verify(!$a['allowed'],'Stale health cannot promote');
$p['paused']=true;$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.176.110',$new,9,$now+7700);verify(!$a['allowed'],'Pause blocks test dispatch too');
$view=taraSecUpgradeView(['software'=>['version'=>999,'managed_upgrade'=>['status'=>'verified','withheld_tasks'=>[['component'=>'tarakernel','state'=>'requires_local_testing']]]]]);
verify($view['color']!=='red'&&!str_contains($view['message'],'requires_local_testing'),'Tasks the release policy skips are not a unit failure');

// Authenticated central-local transport must match the selected server identity.
$addresses=['10.10.10.20','100.68.126.0'];$tests=['100.68.126.0'];
$central=['central'=>1,'ip'=>'10.10.10.10','received'=>20000,
    'status'=>json_encode(['knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>[
        'revision'=>$sha,'generation'=>4,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>20000]]]])];
verify(upgradeRolloutCallerIp('127.0.0.1',$central,$addresses,$tests)==='100.68.126.0','Loopback caller uses configured central identity');
verify(upgradeRolloutCallerIp('::1',$central,$addresses,$tests)==='100.68.126.0','IPv6 loopback uses same canonical identity');
verify(upgradeRolloutCallerIp('100.68.176.110',$central,$addresses,$tests)==='100.68.176.110','Remote caller retains its authenticated source');
$denied=false;try{upgradeRolloutCallerIp('127.0.0.1',['central'=>0],$addresses,$tests);}catch(RuntimeException $e){$denied=true;}
verify($denied,'A non-central service cannot map a local caller');
verify(upgradeRolloutCallerIp('127.0.0.1',$central,$addresses,['100.68.176.110'])==='127.0.0.1','No selected local address remains fleet');
verify(upgradeRolloutCallerIp('127.0.0.1',$central,$addresses,['10.10.10.10'])==='127.0.0.1','Stale DB identity is not an assigned local address');
$denied=false;try{upgradeRolloutCallerIp('127.0.0.1',$central,$addresses,$addresses);}catch(RuntimeException $e){$denied=true;}
verify($denied,'Multiple selected aliases of this server require one explicit test address');
$localPolicy=['paused'=>false,'canaries'=>['100.68.126.0'],'generation'=>4,'soak_seconds'=>3600];$localState=[];
$localIp=upgradeRolloutCallerIp('127.0.0.1',$central,$addresses,$tests);
$decision=upgradeRolloutEvaluate($localPolicy,$localState,[],$localIp,$sha,9,20000);
verify($decision['allowed']&&$decision['cohort']==='canary','Central server can nominate its candidate over loopback');
$localReports=[$localIp=>upgradeRolloutReport($central)];
for($at=20000;$at<=23600;$at+=60) {
    $localReports[$localIp]['received_at']=$at;
    $localReports[$localIp]['software']['managed_upgrade']['health']['checked_at']=$at;
    $decision=upgradeRolloutEvaluate($localPolicy,$localState,$localReports,'100.68.51.247',$sha,9,$at);
    if($at<23600)verify(!$decision['allowed'],'Central test does not bypass observation period');
}
verify($decision['allowed'],'Central own report supplies health evidence for fleet promotion');
verify(upgradeRolloutReport(['status'=>'invalid','received'=>20000])===null,'Malformed central report is not healthy evidence');
$localPolicy['generation']=5;$localState=[];
$oldStatus=json_decode($central['status'],true);$oldStatus['software']['managed_upgrade']['generation']=5;$central['status']=json_encode($oldStatus);
upgradeRolloutEvaluate($localPolicy,$localState,[],$localIp,$sha,9,24000);
for($at=24000;$at<=28000;$at+=60) {
    $decision=upgradeRolloutEvaluate($localPolicy,$localState,[$localIp=>upgradeRolloutReport($central)],'100.68.51.247',$sha,9,$at);
}
verify(!$decision['allowed'],'Old central report cannot promote a release');


// Diagnosis: every promotion condition is named per test unit, and nodes get a count-only detail line.
$c=str_repeat('c',40);$now2=50000;
$good=['received_at'=>$now2,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$c,'generation'=>7,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>$now2]]]];
verify(upgradeRolloutUnitProblems($good,$c,7,$now2)===[],'Healthy unit has no problems');
verify(upgradeRolloutUnitProblems([],$c,7,$now2)===['No status report received from this unit'],'Missing report is named');
$cases=[
  ['received_at'=>$now2-4000,'Status report is stale'],
  ['software.revision'=>str_repeat('d',40),'Not running the candidate (running ddddddddd)'],
  ['software.generation'=>6,'another rollout round'],
  ['software.status'=>'installing','Upgrade status is installing'],
  ['software.health'=>['ok'=>false,'checked_at'=>$now2],'Health check is failing'],
  ['software.health'=>['ok'=>true,'checked_at'=>1],'Health check is stale'],
  ['software.scheduler'=>['status'=>'blocked','reason'=>'activity'],'scheduler is blocked: activity']];
foreach($cases as $case){$expect=array_pop($case);$r=$good;foreach($case as $k=>$v){if(str_starts_with($k,'software.'))$r['software']['managed_upgrade'][substr($k,9)]=$v;else $r[$k]=$v;}
  $found=implode(' | ',upgradeRolloutUnitProblems($r,$c,7,$now2));verify(str_contains($found,$expect),"Problem named: $expect (got: $found)");}
// The first ready test unit approves the candidate: other test units get pickup_at 30 minutes later.
$fc2=str_repeat('9',40);$q0=90000;$qt=['100.68.4.1','100.68.4.2','100.68.4.3'];$qp=['paused'=>false,'canaries'=>$qt,'generation'=>5];$qs=[];
$qok=static fn($t)=>['received_at'=>$t,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$fc2,'generation'=>5,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>$t]]]];
upgradeRolloutEvaluate($qp,$qs,[],'100.68.4.1',$fc2,30,$q0);
$d=upgradeRolloutEvaluate($qp,$qs,[],'100.68.4.2','',0,$q0+10);
verify(!isset($d['pickup_at']),'No pickup before a test unit is ready');
$d=upgradeRolloutEvaluate($qp,$qs,['100.68.4.1'=>$qok($q0+100)],'100.68.4.2','',0,$q0+100);
verify(($d['pickup_at']??null)===$q0+100+upgradeRolloutPickupSeconds()&&$d['target_revision']===$fc2,'Test units get the approved candidate 30 minutes after the first ready unit');
$d=upgradeRolloutEvaluate($qp,$qs,['100.68.4.1'=>$qok($q0+200)],'100.68.4.2','',0,$q0+200);
verify(($d['pickup_at']??null)===$q0+100+upgradeRolloutPickupSeconds(),'The approval time does not move');
$d=upgradeRolloutEvaluate($qp,$qs,['100.68.4.1'=>$qok($q0+200)],'100.68.9.9','',0,$q0+200);
verify(!isset($d['pickup_at']),'Fleet units get no pickup time');
upgradeRolloutEvaluate($qp,$qs,[],'100.68.4.3',str_repeat('8',40),31,$q0+300);
verify(!isset($qs['approved_at']),'A new candidate needs a new approval');
// Kernel module and taralink are warnings: shown, never holding the fleet.
verify(upgradeRolloutUnitProblems(['knl'=>'0','lnk'=>'0']+$good,$c,7,$now2)===[],'Kernel module and taralink do not block');
verify(upgradeRolloutUnitWarnings(['knl'=>'0','lnk'=>'0']+$good)===['Warning: kernel module is not running','Warning: taralink is not running'],'They are shown as warnings');


// A quiet test unit is shown as not ready, with the reason; warnings do not hold promotion.
$wc=str_repeat('e',40);$w0=70000;$wt=['100.68.3.1','100.68.3.2'];$wp=['paused'=>false,'canaries'=>$wt,'generation'=>4,'min_healthy_units'=>2];$ws=[];
$wok=static fn($t)=>['received_at'=>$t,'knl'=>'0','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$wc,'generation'=>4,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>$t]]]];
upgradeRolloutEvaluate($wp,$ws,[],'100.68.3.1',$wc,20,$w0);
upgradeRolloutEvaluate($wp,$ws,['100.68.3.1'=>$wok($w0-600),'100.68.3.2'=>$wok($w0)],'100.68.9.9','',0,$w0);
verify(str_contains(implode(' ',$ws['units']['100.68.3.1']),'Status report is stale'),'A quiet test unit is not ready and says why');
verify(empty($ws['stable_revision']),'A quiet test unit does not count');
verify(($ws['warnings']['100.68.3.2']??[])===['Warning: kernel module is not running'],'The warning is kept for the page');
upgradeRolloutEvaluate($wp,$ws,['100.68.3.1'=>$wok($w0+60),'100.68.3.2'=>$wok($w0+60)],'100.68.9.9','',0,$w0+60);
verify(($ws['stable_revision']??'')===$wc,'Two healthy units promote although their kernel module warns');

$p2=['paused'=>false,'canaries'=>['100.68.1.1','100.68.1.2'],'generation'=>7,'soak_seconds'=>3600];$s2=[];
$a=upgradeRolloutEvaluate($p2,$s2,[],'100.68.9.9','',0,$now2);verify(str_starts_with($a['detail'],'No candidate yet'),'Detail explains missing candidate');
$a=upgradeRolloutEvaluate($p2,$s2,[],'100.68.1.1',$c,10,$now2);verify(str_contains($a['detail'],'nominated'),'Detail on nomination');
$a=upgradeRolloutEvaluate($p2,$s2,['100.68.1.1'=>$good],'100.68.9.9','',0,$now2);
verify($a['detail']==='1 of 2 test units ready for candidate ccccccccc; promotion needs 2; see Upgrade rollout on the central server','Count-only detail for fleet (got '.$a['detail'].')');
verify(!str_contains($a['detail'],'100.68.1.2'),'Fleet detail does not reveal other units');
verify($s2['units']['100.68.1.1']===[]&&$s2['units']['100.68.1.2']===['No status report received from this unit'],'Per-unit problems stored for the admin page');
$both=['100.68.1.1'=>$good,'100.68.1.2'=>$good];
$a=upgradeRolloutEvaluate($p2,$s2,$both,'100.68.9.9','',0,$now2+60);verify(str_contains($a['detail'],'promotion in'),'Soak countdown shown');
$at=static function(array $units,int $t):array{foreach($units as &$r){$r['received_at']=$t;$r['software']['managed_upgrade']['health']['checked_at']=$t;}return $units;};
// Two of four healthy test units are enough by default; a failure on any unit still holds.
verify(upgradeRolloutRequiredUnits([],4)===3&&upgradeRolloutRequiredUnits([],1)===1&&upgradeRolloutRequiredUnits(['min_healthy_units'=>9],4)===4&&upgradeRolloutRequiredUnits(['min_healthy_units'=>0],4)===1,'Required units default to 3 and are clamped');
verify(upgradeRolloutRequiredUnits([],5,2)===2&&upgradeRolloutRequiredUnits([],5,1)===2&&upgradeRolloutRequiredUnits([],5,0)===2&&upgradeRolloutRequiredUnits([],5,5)===3&&upgradeRolloutRequiredUnits(['min_healthy_units'=>1],5,0)===1,'Offline test units lower the requirement, never below two (or a lower setting)');
$p4=['paused'=>false,'canaries'=>['100.68.2.1','100.68.2.2','100.68.2.3','100.68.2.4'],'generation'=>7,'soak_seconds'=>3600];$s4=[];
upgradeRolloutEvaluate($p4,$s4,[],'100.68.2.1',$c,10,$now2);
$two=['100.68.2.1'=>$good,'100.68.2.2'=>$good];
$a=upgradeRolloutEvaluate($p4,$s4,['100.68.2.1'=>$good],'100.68.9.9','',0,$now2+30);verify(!$a['allowed']&&!isset($s4['healthy_since']),'One of four healthy does not start the clock');
upgradeRolloutEvaluate($p4,$s4,$two,'100.68.9.9','',0,$now2+60);verify(isset($s4['healthy_since']),'Two of four healthy start the clock');
for($t=$now2+120;$t<=$now2+3800;$t+=120) $a=upgradeRolloutEvaluate($p4,$s4,$at($two,$t),'100.68.9.9','',0,$t);
verify($a['allowed']&&$a['target_revision']===$c,'Two of four healthy for the soak promotes to the fleet');
$s5=[];$p5=$p4+['min_healthy_units'=>3];upgradeRolloutEvaluate($p5,$s5,[],'100.68.2.1',$c,10,$now2);
$behind=$good;$behind['software']['managed_upgrade']['revision']=str_repeat('9',40); // online, not yet on the candidate
for($t=$now2+60;$t<=$now2+3800;$t+=120) $a=upgradeRolloutEvaluate($p5,$s5,$at($two+['100.68.2.3'=>$behind],$t),'100.68.9.9','',0,$t);
verify(!$a['allowed'],'Configured three of four is honoured while three are online');
$s6=[];upgradeRolloutEvaluate($p4,$s6,[],'100.68.2.1',$c,10,$now2);
$bad=$good;$bad['software']['managed_upgrade']['status']='failed';
for($t=$now2+60;$t<=$now2+3800;$t+=120) $a=upgradeRolloutEvaluate($p4,$s6,$at($two+['100.68.2.3'=>$bad],$t),'100.68.9.9','',0,$t);
verify(!$a['allowed']&&!empty($s6['failed']),'A failed upgrade on a third unit still holds the rollout');
verify(upgradeRolloutSoakSeconds([])===0&&upgradeRolloutSoakSeconds(['soak_seconds'=>86400])===0&&upgradeRolloutSoakSeconds(['soak_seconds'=>82800])===0&&upgradeRolloutSoakSeconds(['soak_seconds'=>3600])===3600&&upgradeRolloutSoakSeconds(['soak_seconds'=>60])===60&&upgradeRolloutSoakSeconds(['soak_seconds'=>-5])===0,'No observation period by default; legacy installer values mean none; an explicit period is kept');
// Healthy from 03:10 one night, promoted by 03:05 the next.
$p7=['paused'=>false,'canaries'=>['100.68.3.1','100.68.3.2'],'generation'=>7,'soak_seconds'=>86400];$s7=[];$n7=200000;
upgradeRolloutEvaluate($p7,$s7,[],'100.68.3.1',$c,10,$n7);$units7=['100.68.3.1'=>$good,'100.68.3.2'=>$good];
$a=upgradeRolloutEvaluate($p7,$s7,$at($units7,$n7+60),'100.68.9.9','',0,$n7+60);
verify($a['allowed']&&$a['target_revision']===$c,'Legacy 24 h policy promotes as soon as the test units are healthy');
// A failure holds only the fleet; test units retry, and recovery needs a new full observation period.
$p8=['paused'=>false,'canaries'=>['100.68.4.1','100.68.4.2','100.68.4.3'],'generation'=>7,'soak_seconds'=>3600];$s8=[];$n8=400000;$fleet='100.68.9.9';
upgradeRolloutEvaluate($p8,$s8,[],'100.68.4.1',$c,10,$n8);
$ok=['100.68.4.1'=>$good,'100.68.4.2'=>$good,'100.68.4.3'=>$good];
$broken=$ok;$broken['100.68.4.3']['software']['managed_upgrade']=array_replace($good['software']['managed_upgrade'],['status'=>'failed','failed'=>[['component'=>'google','reason'=>'Post-deployment health failed','detail'=>'tarasec-agent-approvals.timer inactive']],'last_failure'=>['at'=>77,'failed'=>[]]]);
foreach([60,120,180] as $d) $a=upgradeRolloutEvaluate($p8,$s8,$at($broken,$n8+$d),$fleet,'',0,$n8+$d);
verify(!$a['allowed']&&!str_contains($a['detail'],'100.68.4')&&count($s8['failure_log'])===1,'One failure holds the fleet and is logged once');
verify($s8['failure_log'][0]['ip']==='100.68.4.3'&&$s8['failure_log'][0]['revision']===$c&&$s8['failure_log'][0]['parts'][0]['component']==='google','Failure log names unit, version and part');
verify(($s8['failure_log'][0]['parts'][0]['detail']??'')==='tarasec-agent-approvals.timer inactive','Failure log keeps which health check failed');
foreach(array_keys($ok) as $unit) {$a=upgradeRolloutEvaluate($p8,$s8,$at($broken,$n8+180),$unit,$c,10,$n8+180);verify($a['allowed']&&$a['target_revision']===$c&&$a['cohort']==='canary','Every test unit keeps running during the hold');}
$retry=$broken;$retry['100.68.4.3']['software']['managed_upgrade']['status']='running';
for($t=$n8+240;$t<=$n8+4200;$t+=120) $a=upgradeRolloutEvaluate($p8,$s8,$at($retry,$t),$fleet,'',0,$t);
verify(!$a['allowed'],'A retry in progress is not recovery');
$silent=$at($ok,$n8+4200);$silent['100.68.4.3']=$at($broken,$n8)['100.68.4.3'];
$a=upgradeRolloutEvaluate($p8,$s8,$silent,$fleet,'',0,$n8+4200);verify(!$a['allowed'],'A silent failed unit is not recovery');
$fixed=$broken;$fixed['100.68.4.3']['software']['managed_upgrade']['status']='verified';
$n9=$n8+4260;
for($t=$n9;$t<=$n9+3600;$t+=120) {$a=upgradeRolloutEvaluate($p8,$s8,$at($fixed,$t),$fleet,'',0,$t);if($t<$n9+3600)verify(!$a['allowed'],'Recovery needs a new full observation period');}
verify($a['allowed']&&isset($s8['failure_log'][0]['recovered_at']),'Recovered release promotes and keeps its failure history');
// A failure that came and went between two reports restarts the clock.
$s9=[];upgradeRolloutEvaluate($p8,$s9,[],'100.68.4.1',$c,10,$n8);
for($t=$n8+60;$t<=$n8+3000;$t+=120) upgradeRolloutEvaluate($p8,$s9,$at($ok,$t),$fleet,'',0,$t);
$blip=$ok;$blip['100.68.4.2']['software']['managed_upgrade']['last_failure']=['at'=>88,'failed'=>[['component'=>'google','reason'=>'x']]];
for($t=$n8+3120;$t<=$n8+6600;$t+=120) $a=upgradeRolloutEvaluate($p8,$s9,$at($blip,$t),$fleet,'',0,$t);
verify(!$a['allowed']&&count($s9['failure_log'])===1,'Brief failure is logged and restarts the observation period');
// A failed candidate can be replaced by a newer version, but not by an older one.
$s10=[];$newer=str_repeat('e',40);upgradeRolloutEvaluate($p8,$s10,[],'100.68.4.1',$c,10,$n8);
upgradeRolloutEvaluate($p8,$s10,$at($broken,$n8+60),$fleet,'',0,$n8+60);
upgradeRolloutEvaluate($p8,$s10,$at($broken,$n8+61),'100.68.4.2',$newer,9,$n8+61);verify($s10['candidate_revision']===$c,'Lower version cannot replace it');
upgradeRolloutEvaluate($p8,$s10,$at($broken,$n8+62),$fleet,$newer,10,$n8+62);verify($s10['candidate_revision']===$c,'Fleet cannot replace it');
$s10['stable_revision']=$c;$s10['stable_version']=10;
$a=upgradeRolloutEvaluate($p8,$s10,$at($broken,$n8+63),'100.68.4.2',$newer,10,$n8+63);verify($a['allowed']&&$a['target_revision']===$newer,'Test unit can take the fix');
$a=upgradeRolloutEvaluate($p8,$s10,$at($broken,$n8+64),$fleet,'',0,$n8+64);verify(!$a['allowed'],'A promoted release that failed does not return to the fleet');
// State written by the old code, which latched the failure.
$s11=['generation'=>7,'candidate_revision'=>$c,'candidate_version'=>10,'failed'=>true];
$a=upgradeRolloutEvaluate($p8,$s11,$at($ok,$n8),'100.68.4.1',$c,10,$n8);verify($a['allowed']&&empty($s11['failed']),'Old latched state unblocks test units');
$p8['generation']=8;upgradeRolloutEvaluate($p8,$s9,[],$fleet,'',0,$n8+7000);verify(count($s9['failure_log'])===1,'Reset keeps the failure history');
// Each unit's report names the test units that block it (central admin view).
$bp=['paused'=>false,'canaries'=>['100.68.5.1','100.68.5.2','100.68.5.3'],'min_healthy_units'=>2];
$bs=['candidate_revision'=>str_repeat('c',40),'units'=>['100.68.5.1'=>[],'100.68.5.2'=>['Not running the candidate (running aaaaaaaaa)'],'100.68.5.3'=>['Health check is failing']],'failing'=>[]];
$bu=['100.68.5.1'=>['name'=>'Alpha','failed'=>[]],'100.68.5.2'=>['name'=>'Bravo','failed'=>[]],'100.68.5.3'=>['name'=>'Charlie','failed'=>['google: Post-deployment health failed (tarasec-agent-approvals.timer inactive)']]];
$b=upgradeRolloutBlockers($bp,$bs,$bu,['100.68.9.9']);
verify($b!==null&&str_contains($b['message'],'Blocked by: Bravo (Not running the candidate')&&str_contains($b['message'],'Charlie (Health check is failing; google: Post-deployment health failed (tarasec-agent-approvals.timer inactive))')&&str_contains($b['message'],'ready: Alpha'),'Fleet unit names each blocking test unit and why');
$b=upgradeRolloutBlockers($bp,$bs,$bu,['100.68.5.3']);
verify($b['severity']==='red'&&str_starts_with($b['message'],'This test unit holds fleet upgrades')&&str_contains($b['message'],'Also blocking: Bravo')&&!str_contains($b['message'],'Also blocking: Charlie'),'A blocking test unit is told it holds the fleet, and who else does');
// A test unit that has not yet reached its scheduled install is not red: nobody needs to act.
$sched=array_replace($bs,['approved_at'=>10000]);
$b=upgradeRolloutBlockers($bp,$sched,$bu,['100.68.5.2'],true,10000+600);
verify($b['severity']==='green'&&str_contains($b['message'],'in 20 min'),'A test unit waiting for its scheduled pickup gets no red dot');
$b=upgradeRolloutBlockers($bp,$sched,$bu,['100.68.5.2'],true,10000+upgradeRolloutPickupSeconds()+upgradeRolloutRunningTimeout()+1);
verify($b['severity']==='red','A test unit still off the candidate after pickup and the running timeout is red');
verify(upgradeRolloutBlockers($bp,$sched,$bu,['100.68.5.3'],true,10000+600)['severity']==='red','A test unit with a real problem is red at once');
verify(upgradeRolloutBlockers($bp,array_replace($sched,['failing'=>['100.68.5.2'=>true]]),$bu,['100.68.5.2'],true,10000+600)['severity']==='red','A failing test unit is red at once');
verify(str_contains(upgradeRolloutBlockers($bp,$bs,$bu,['100.68.5.1'])['message'],'This test unit is ready'),'A ready test unit is told it waits for the others');
verify(upgradeRolloutBlockers($bp,$bs,$bu,['100.68.9.9'])['severity']==='green'&&upgradeRolloutBlockers(array_replace($bp,[]),array_replace($bs,['failing'=>['100.68.5.3'=>true]]),$bu,['100.68.9.9'])['severity']==='green','Problems on other units are information on a fleet unit, not a warning');
verify(upgradeRolloutBlockers($bp,$bs,$bu,['100.68.5.1'])['severity']==='green','A ready test unit waiting for others gets no warning');
verify(upgradeRolloutBlockers($bp,$bs,$bu,['100.68.9.9'],false)===null,'A unit outside managed upgrades gets no rollout blocker');
verify(upgradeRolloutBlockers($bp,array_replace($bs,['stable_revision'=>str_repeat('c',40)]),$bu,['100.68.9.9'])===null,'Nothing blocks once the candidate is promoted');
verify(str_contains(upgradeRolloutBlockers(array_replace($bp,['paused'=>true]),$bs,$bu,['100.68.9.9'])['message'],'paused'),'A paused rollout is named as the blocker');
$soaking=$bs;
$soaking['units']['100.68.5.2']=[];
$soaking['units']['100.68.5.3']=['Not running the candidate'];
$soaking['healthy_since']=4000;
$soaking['last_observed_at']=4100;
$b=upgradeRolloutBlockers($bp,$soaking,$bu,['100.68.5.3']);
verify($b['severity']==='green'&&str_contains($b['message'],'observation period')&&!str_contains($b['message'],'Blocked by:'),'A unit off the candidate does not block a healthy quorum');
$soaking['failing']=['100.68.5.3'=>4050];
$b=upgradeRolloutBlockers($bp,$soaking,$bu,['100.68.5.3']);
verify($b['severity']==='red'&&str_contains($b['message'],'failing the candidate'),'An actual candidate failure still blocks a healthy quorum');
// The owner can release a healthy candidate before the observation period ends, never a failing one.
$rp=['paused'=>false,'canaries'=>['100.68.6.1','100.68.6.2','100.68.6.3'],'min_healthy_units'=>2,'generation'=>4];
$rs=['generation'=>4,'candidate_revision'=>str_repeat('d',40),'candidate_version'=>11,'stable_revision'=>str_repeat('e',40),'units'=>['100.68.6.1'=>[],'100.68.6.2'=>[],'100.68.6.3'=>['Health check is failing']],'failing'=>[],'units_checked_at'=>5000,'healthy_since'=>4000];
$x=$rs;verify(upgradeRolloutReleaseNow($rp,$x,5100)===null&&$x['stable_revision']===str_repeat('d',40)&&$x['stable_version']===11&&$x['release_log'][0]['by']==='owner'&&$x['release_log'][0]['observed_seconds']===1100,'Owner releases a candidate with enough healthy test units');
$a=upgradeRolloutEvaluate($rp,$x,[],'100.68.9.9','',0,5100);verify($a['target_revision']===str_repeat('d',40)&&$a['cohort']==='fleet','Fleet units receive the released candidate');
$x=$rs;$x['units']['100.68.6.2']=['Not running the candidate'];verify(str_contains((string)upgradeRolloutReleaseNow($rp,$x,5100),'1 of 3')&&$x['stable_revision']===str_repeat('e',40),'Too few healthy test units cannot be released');
$x=$rs;$x['failing']=['100.68.6.3'=>4900];verify(str_contains((string)upgradeRolloutReleaseNow($rp,$x,5100),'failing'),'A failing candidate cannot be released');
$x=$rs;verify(str_contains((string)upgradeRolloutReleaseNow(array_replace($rp,['paused'=>true]),$x,5100),'paused'),'A paused rollout cannot be released');
$x=$rs;verify(str_contains((string)upgradeRolloutReleaseNow($rp,$x,5000+601),'10 minutes'),'A stale evaluation cannot be released');
$x=array_replace($rs,['stable_revision'=>str_repeat('d',40)]);verify(str_contains((string)upgradeRolloutReleaseNow($rp,$x,5100),'already'),'An already released candidate is not released twice');
echo "Staged rollout and task visibility checks passed\n";

// The newest revision wins: a test unit offering newer source replaces an unpromoted candidate
// at once, so test units are never sent back to an older revision than the one they fetched.
$p=['paused'=>false,'canaries'=>['100.68.176.110','100.68.149.164'],'generation'=>1,'min_healthy_units'=>2];$s=[];
$old=str_repeat('c',40);$newer=str_repeat('d',40);
upgradeRolloutEvaluate($p,$s,[],'100.68.176.110',$old,9,50000);
$a=upgradeRolloutEvaluate($p,$s,[],'100.68.149.164',$newer,9,50000+60);verify($a['target_revision']===$newer&&str_contains($a['detail'],'nominated'),'Newer source replaces an unpromoted candidate at once');
$a=upgradeRolloutEvaluate($p,$s,[],'100.68.176.110',$newer,9,50000+120);verify($a['target_revision']===$newer,'The first test unit moves forward to the newer candidate');
$a=upgradeRolloutEvaluate($p,$s,[],'100.68.51.247',$newer,9,50000+180);verify(!$a['allowed'],'Fleet still waits for promotion');
// Units the owner upgrades to the newest revision count for it, and it promotes with no waiting period.
$good=static fn($rev,$t)=>['received_at'=>$t,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$rev,'generation'=>1,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>$t]]]];
$r=['100.68.176.110'=>$good($newer,50300),'100.68.149.164'=>$good($newer,50300)];
$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.51.247',$newer,9,50300);verify($a['allowed']&&$a['target_revision']===$newer,'Newest candidate promotes as soon as enough test units run it');
$s=['generation'=>1,'candidate_revision'=>$newer,'candidate_version'=>9,'candidate_at'=>50000];
$a=upgradeRolloutEvaluate($p,$s,[],'100.68.149.164',$old,8,50000+9000);verify($a['target_revision']===$newer,'Older source never replaces a newer candidate');
// With a configured observation period, a candidate that is healthy and soaking is not replaced before it can promote.
$p=['paused'=>false,'canaries'=>['100.68.176.110'],'generation'=>1,'soak_seconds'=>3600,'min_healthy_units'=>1];$s=[];
upgradeRolloutEvaluate($p,$s,[],'100.68.176.110',$old,9,60000);
$r=['100.68.176.110'=>['received_at'=>0,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$old,'generation'=>1,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>0]]]]];
for($t=61800;$t<=61800+3600;$t+=60){$r['100.68.176.110']['received_at']=$t;$r['100.68.176.110']['software']['managed_upgrade']['health']['checked_at']=$t;
  $a=upgradeRolloutEvaluate($p,$s,$r,'100.68.176.110',$newer,9,$t);if($t<61800+3600)verify($a['target_revision']===$old,'Soaking candidate kept past its age limit');}
$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.51.247',$newer,9,61800+3600);verify($a['allowed']&&$a['target_revision']===$old,'Soaking candidate still promotes');

// Changing the test units keeps the candidate, its healthy time and the fleet release:
// the round (generation) is unchanged and the units removed from the list stop counting.
$cand=str_repeat('e',40);$rel=str_repeat('f',40);$n=70000;$units=['100.68.7.1','100.68.7.2','100.68.7.3'];
$p=['paused'=>false,'canaries'=>$units,'generation'=>3,'soak_seconds'=>3600,'min_healthy_units'=>2];
$s=['generation'=>3,'candidate_revision'=>$cand,'candidate_version'=>11,'candidate_at'=>$n-1000,'stable_revision'=>$rel,'stable_version'=>10,'healthy_since'=>$n-1000,'last_observed_at'=>$n-60];
$good=static fn($t)=>['received_at'=>$t,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$cand,'generation'=>3,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>$t]]]];
$r=['100.68.7.1'=>$good($n),'100.68.7.2'=>$good($n)];
$p['canaries']=['100.68.7.1','100.68.7.2'];
$a=upgradeRolloutEvaluate($p,$s,$r,'100.68.9.9','',0,$n);
verify(($s['candidate_revision']??'')===$cand&&($s['healthy_since']??0)===$n-1000,'Removing a test unit keeps the candidate and its healthy time');
verify($a['allowed']&&$a['target_revision']===$rel,'Removing a test unit keeps the fleet release');
// An explicit reset (new generation) restarts the candidate but keeps the fleet release.
$p['generation']=4;$a=upgradeRolloutEvaluate($p,$s,[],'100.68.9.9','',0,$n+60);
verify(!isset($s['candidate_revision'])&&$a['allowed']&&$a['target_revision']===$rel&&$s['stable_version']===10,'Reset keeps the fleet release');
// A released candidate that test units are failing is dropped by a reset, never kept.
$s=['generation'=>4,'candidate_revision'=>$cand,'stable_revision'=>$cand,'stable_version'=>11,'failing'=>['100.68.7.1'=>$n]];
$p['generation']=5;$a=upgradeRolloutEvaluate($p,$s,[],'100.68.9.9','',0,$n+120);
verify(!$a['allowed']&&!isset($s['stable_revision']),'Reset drops a released candidate that is failing');
echo "Test-unit changes and resets keep the fleet release\n";
// Unit names: every rollout view labels units through the shared directory, never a bare IP.
$dir=['100.68.7.1'=>['name'=>'Roquefort'],'100.68.7.2'=>['name'=>''],'100.68.7.3'=>['name'=>'100.68.7.3']];
verify(upgradeRolloutUnitLabel('100.68.7.1',$dir)==='Roquefort (100.68.7.1)','Named unit shows name and IP');
verify(upgradeRolloutUnitLabel('100.68.7.2',$dir)==='100.68.7.2'&&upgradeRolloutUnitLabel('100.68.7.3',$dir)==='100.68.7.3'&&upgradeRolloutUnitLabel('100.68.7.9',$dir)==='100.68.7.9','Unnamed or unknown unit shows the IP once');
$page=file_get_contents(__DIR__.'/../html/gatekeeper/func/upgradeRollout.php');
verify(substr_count($page,'upgradeRolloutUnitLabel(')>=2&&str_contains($page,'upgradeRolloutUnitDirectory('),'Rollout page names test units in both tables');
verify(!preg_match('/<td>\'\.\$esc\(\$(ip|e\[\'ip\'\])\)/',$page),'Rollout page never prints a bare test-unit IP');
verify(str_contains(file_get_contents(__DIR__.'/../html/gatekeeper/func/unitsMore.php'),'upgradeRolloutUnitDirectory('),'Blocked-by lines use the same unit directory');

// Fast promotion: no observation period by default. Three test units verified and healthy after
// installation promote at once; the fleet is told while a newer candidate is pending.
$fc=str_repeat('1',40);$fs=str_repeat('2',40);$fn=900000;$ft=['100.68.8.1','100.68.8.2','100.68.8.3','100.68.8.4'];
$fp=['paused'=>false,'canaries'=>$ft,'generation'=>9];
$fstate=['generation'=>9,'stable_revision'=>$fs,'stable_version'=>20];
upgradeRolloutEvaluate($fp,$fstate,[],'100.68.8.1',$fc,21,$fn);
$fgood=static fn($t)=>['received_at'=>$t,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$fc,'generation'=>9,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>$t]]]];
$frun=static fn($t)=>['received_at'=>$t,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$fc,'generation'=>9,'status'=>'running']]];
$fold=static fn($t)=>['received_at'=>$t,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$fs,'generation'=>9,'status'=>'verified','health'=>['ok'=>true,'checked_at'=>$t]]]];
$a=upgradeRolloutEvaluate($fp,$fstate,['100.68.8.1'=>$fgood($fn+300),'100.68.8.2'=>$fgood($fn+300),'100.68.8.3'=>$frun($fn+300),'100.68.8.4'=>$fold($fn+300)],'100.68.9.9','',0,$fn+300);
verify($a['allowed']&&$a['target_revision']===$fs&&$a['promotion_pending']===true,'Fleet keeps its release and is told a candidate is pending');
verify(($fstate['required']??0)===3,'Three required while four test units are online');
$a=upgradeRolloutEvaluate($fp,$fstate,['100.68.8.1'=>$fgood($fn+600),'100.68.8.2'=>$fgood($fn+600),'100.68.8.3'=>$fgood($fn+600),'100.68.8.4'=>$fold($fn+600)],'100.68.9.9','',0,$fn+600);
verify($a['allowed']&&$a['target_revision']===$fc&&$a['promotion_pending']===false,'Three verified test units promote immediately, without an observation period');
// A test machine that is switched off does not block: two online and healthy are enough.
$gstate=['generation'=>9,'stable_revision'=>$fs];upgradeRolloutEvaluate($fp,$gstate,[],'100.68.8.1',$fc,21,$fn);
$a=upgradeRolloutEvaluate($fp,$gstate,['100.68.8.1'=>$fgood($fn+600),'100.68.8.2'=>$fgood($fn+600),'100.68.8.3'=>$fold($fn-7200)],'100.68.9.9','',0,$fn+600);
verify($a['target_revision']===$fc,'Offline test units lower the requirement to the units online');
// One healthy unit alone never releases while two or more are assigned.
$hstate=['generation'=>9,'stable_revision'=>$fs];upgradeRolloutEvaluate($fp,$hstate,[],'100.68.8.1',$fc,21,$fn);
$a=upgradeRolloutEvaluate($fp,$hstate,['100.68.8.1'=>$fgood($fn+600)],'100.68.9.9','',0,$fn+600);
verify($a['target_revision']===$fs,'A single healthy test unit cannot release');
// Silence is never success: a unit that started the candidate and has no result after 40 min fails it.
$istate=['generation'=>9,'stable_revision'=>$fs];upgradeRolloutEvaluate($fp,$istate,[],'100.68.8.1',$fc,21,$fn);
$stuck=$frun($fn+60);
upgradeRolloutEvaluate($fp,$istate,['100.68.8.1'=>$fgood($fn+60),'100.68.8.2'=>$fgood($fn+60),'100.68.8.3'=>$stuck],'100.68.9.9','',0,$fn+60);
verify(empty($istate['failing'])&&isset($istate['running_since']['100.68.8.3']),'A unit mid-upgrade is tracked, not yet failing');
$a=upgradeRolloutEvaluate($fp,$istate,['100.68.8.1'=>$fgood($fn+2460),'100.68.8.2'=>$fgood($fn+2460),'100.68.8.3'=>$stuck],'100.68.9.9','',0,$fn+2460);
verify(!$a['allowed']&&isset($istate['failing']['100.68.8.3']),'No verified result 40 min after starting holds the fleet, even after the unit went silent');
$last=end($istate['failure_log']);verify($last['ip']==='100.68.8.3'&&str_contains($last['parts'][0]['reason'],'40 min'),'The timeout is logged as a failure of that unit');
$a=upgradeRolloutEvaluate($fp,$istate,['100.68.8.1'=>$fgood($fn+2520),'100.68.8.2'=>$fgood($fn+2520),'100.68.8.3'=>$fgood($fn+2520)],'100.68.9.9','',0,$fn+2520);
verify(empty($istate['failing'])&&!isset($istate['running_since']['100.68.8.3'])&&$a['target_revision']===$fc,'The unit recovers once it reports verified and healthy');
// A fleet unit is never told to retry for a candidate it cannot get: none pending once promoted.
verify(($a['promotion_pending']??null)===false,'Nothing pending after promotion');
echo "Fast promotion checks passed\n";

