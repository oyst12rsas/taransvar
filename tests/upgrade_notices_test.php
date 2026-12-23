<?php
require_once __DIR__.'/../html/script/upgradeNotices.php';
function ensure($condition, $message) { if (!$condition) throw new RuntimeException($message); }
$notice=['id'=>'security-fix','minimum_version'=>2,'roles'=>['node'],'severity'=>'security',
         'note'=>'Upgrade the protocol parser','network_impact'=>'Older senders affect other units'];
$catalog=['notices'=>[$notice]];
$a=taraSecUpgradeAssessment(['role'=>'node','software'=>['version'=>1]],$catalog);
ensure(count($a['pending'])===1,'Old version must be warned');
ensure($a['pending'][0]['network_impact']===$notice['network_impact'],'Network impact must survive');
ensure(taraSecUpgradeAssessment(['role'=>'node','software'=>['version'=>2]],$catalog)['pending']===[],'Current version clears');
ensure(taraSecUpgradeAssessment(['role'=>'gateway','software'=>['version'=>1]],$catalog)['pending']===[],'Role targeting');
ensure(count(taraSecUpgradeAssessment(['role'=>'node'],$catalog)['pending'])===1,'Legacy missing version is not current');
ensure(count(taraSecUpgradeAssessment([],$catalog)['pending'])===1,'Unknown role must not suppress notices');
$notice['minimum_version']='2';
ensure(taraSecUpgradeAssessment([],['notices'=>[$notice]])['catalog_status']==='unavailable','Reject invalid catalog');
$view=taraSecUpgradeView(['role'=>'node']);
ensure($view['color']==='red','Bundled important release marks legacy node red');
ensure(str_contains($view['message'],'not reported'),'Explain unknown version');
require_once __DIR__.'/../html/gatekeeper/func/unitsMore.php';
$issues=collectUnitIssues([],0);
ensure(count(array_filter($issues, fn($i)=>$i['label']==='TaraSec upgrade' && $i['severity']==='red'))===1,'Unit issue must explain upgrade red dot');
$view=taraSecUpgradeView(['role'=>'node','software'=>['version'=>999,'components'=>['google'=>['details'=>['approval_worker'=>'needs_configuration']]]]]);
ensure($view['color']==='yellow','Optional worker setup must remain visible');
ensure(str_contains($view['message'],'existing Google web login is independent'),'Explain separate login/worker state');
echo "Upgrade notice checks passed\n";

$partial=taraSecUpgradeView(['software'=>['version'=>0,'components'=>[
 'runtime'=>['status'=>'completed','installed_version'=>9],
 'operations'=>['status'=>'partial','installed_version'=>0,'details'=>['activation'=>'pending_model_configuration']]]]]);
ensure(str_contains($partial['message'],'operations agent activation'),'Explain incomplete composite release');
ensure(str_contains($partial['message'],'--configure-operations'),'Targeted activation recovery command missing');
ensure($partial['color']==='red','Partial deployment must not pretend the release is current');

$quota=taraSecUpgradeView(['software'=>['version'=>0,'components'=>['operations'=>[
 'status'=>'partial','details'=>['connection_check'=>'provider_quota_exhausted']]]]]);
ensure(str_contains($quota['message'],'credits/quota exhausted'),'Provider quota failure must reach Issues');

$now = time();
function autoView(array $a, int $now): array {
    return taraSecAutomaticUpgradeView(['software'=>['automatic_upgrade'=>$a]], $now);
}
$healthy = ['enrolled'=>true,'checked_at'=>$now,'timer_enabled'=>'enabled','timer_active'=>'active',
    'service_active'=>'inactive','service_result'=>'success','last_run_age_seconds'=>3600];
ensure(taraSecAutomaticUpgradeView([],$now)['color']==='yellow','Missing scheduler evidence cannot be green');
ensure(autoView(['enrolled'=>false,'checked_at'=>$now],$now)['color']==='red','Unenrolled node must be red');
ensure(autoView($healthy,$now)['color']==='green','Observed healthy daily timer should be green');
ensure(autoView(array_replace($healthy,['timer_active'=>'inactive']),$now)['color']==='red','Stopped timer must be red');
ensure(autoView(array_replace($healthy,['service_result'=>'exit-code']),$now)['color']==='red','Failed service must be red');
ensure(autoView(array_replace($healthy,['checked_at'=>$now-301]),$now)['color']==='yellow','Old report must be yellow');
ensure(autoView(array_replace($healthy,['last_run_age_seconds'=>37*3600]),$now)['color']==='yellow','Overdue daily run must be yellow');
$waiting=autoView(array_replace($healthy,['scheduler_status'=>'waiting']),$now);
ensure($waiting['color']==='green'&&str_contains($waiting['message'],'waiting for rollout permission'),'Withheld rollout is shown without a warning dot');
ensure(autoView(array_replace($healthy,['scheduler_status'=>'superseded']),$now)['color']==='green','A failed run superseded by a later verified upgrade is not red');
ensure(autoView(array_replace($healthy,['service_active'=>'activating']),$now)['color']==='green','Running must be identified');
$combined = taraSecUpgradeView(['software'=>['version'=>999,'automatic_upgrade'=>['enrolled'=>false,'checked_at'=>$now]]]);
// Red means not being upgraded; policy-skipped tasks and enrolled units' release notices are not failures.
$healthyAuto=['enrolled'=>true,'checked_at'=>time(),'timer_enabled'=>'enabled','timer_active'=>'active','service_result'=>'success','last_run_age_seconds'=>3600];
$v=taraSecUpgradeView(['software'=>['version'=>10,'automatic_upgrade'=>$healthyAuto,'managed_upgrade'=>['status'=>'verified','withheld_tasks'=>[['component'=>'tarakernel','state'=>'requires_local_testing']]]]]);
ensure($v['color']==='green'&&!str_contains($v['message'],'tarakernel'),'Policy-skipped tasks are not a red dot');
$v=taraSecUpgradeView(['software'=>['version'=>0,'automatic_upgrade'=>$healthyAuto,'managed_upgrade'=>['status'=>'verified']]]);
ensure($v['color']==='green','An enrolled, verified unit is not red for an old release number');
$v=taraSecUpgradeView(['software'=>['version'=>10,'automatic_upgrade'=>$healthyAuto,'managed_upgrade'=>['status'=>'failed','failed'=>[['component'=>'google','reason'=>'x','detail'=>'login page 502']]]]]);
ensure($v['color']==='red'&&str_starts_with($v['message'],'Upgrade failed: google (login page 502)'),'A failed upgrade is red and leads with what failed');
$v=taraSecUpgradeView(['software'=>['version'=>0,'automatic_upgrade'=>['enrolled'=>false,'checked_at'=>time()]]]);
ensure($v['color']==='red'&&str_starts_with($v['message'],'Not receiving automatic upgrades')&&substr_count($v['message'],'enroll')===1,'An unenrolled old unit says so once');
$v=taraSecUpgradeView(['software'=>['version'=>10,'automatic_upgrade'=>$healthyAuto,'managed_upgrade'=>['status'=>'pending','pending'=>[['component'=>'google','reason'=>'Component configuration or web activation pending']],'withheld_tasks'=>[['component'=>'google','state'=>'requires_manual_installation'],['component'=>'tarakernel','state'=>'requires_local_testing']]]]]);
ensure($v['color']==='yellow'&&str_contains($v['message'],'Not installed: google (Component configuration')&&!str_contains($v['message'],'tarakernel'),'A ready task waiting for setup is yellow; a policy skip is not listed');
ensure($combined['color']==='red' && str_contains($combined['message'],'not enrolled'),'Current release must not hide disabled automatic maintenance');
