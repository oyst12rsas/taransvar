<?php
require __DIR__.'/../html/script/upgradeRolloutLib.php';
function verify($x,$m){if(!$x)throw new Exception($m);}
$u='100.68.149.164';$v='100.68.176.110';$a=str_repeat('a',40);$b=str_repeat('b',40);$now=100000;
$p=['paused'=>false,'canaries'=>[$u,$v],'generation'=>1,'soak_seconds'=>82800,'min_healthy_units'=>1];
$report=function($status,$age=0)use($a,$now){return ['received_at'=>$now-$age,'knl'=>'1','lnk'=>'1','software'=>['managed_upgrade'=>['revision'=>$a,'generation'=>1,'status'=>$status,'health'=>['ok'=>$status==='verified','checked_at'=>$now]]]];};
$run=function($reports,$ip,$version=9,$policy=null)use($p,$a,$b,$now){$s=['generation'=>1,'candidate_revision'=>$a,'candidate_version'=>9,'last_observed_at'=>$now];return upgradeRolloutEvaluate($policy??$p,$s,$reports,$ip,$b,$version,$now)['target_revision']??'';};
verify($run([$u=>$report('pending')],$u)===$b,'Pending candidate can be replaced by a newer one');
verify($run([$u=>$report('pending'),$v=>$report('verified')],$u)===$a,'Candidate under observation is kept');
verify($run([$u=>$report('pending',600)],$u)===$a,'Old report cannot replace the candidate');
verify($run([$u=>$report('pending')],$u,8)===$a,'Lower release version cannot replace the candidate');
verify($run([$u=>$report('pending')],'100.68.51.247')==='','Fleet cannot nominate');
verify($run([],$u)===$a,'Silent test units do not replace the candidate');
verify($run([$u=>$report('pending')],$u,9,['paused'=>true]+$p)==='','Pause still blocks');
echo "ok\n";
