<?php
require_once __DIR__.'/../../script/upgradeRolloutLib.php';
function upgradeRollout() {
    if (!isAdmin()) { print '<p>Administrator login required.</p>';return; }
    $db=getConnection();$row=$db->query('SELECT CAST(isGlobalDbServer AS UNSIGNED) central FROM setup LIMIT 1')->fetch_assoc();
    if (empty($row['central'])) {print '<p>Manage rollout on the central DB server.</p>';return;}
    $dir=upgradeRolloutFiles();
    if (!is_dir($dir)) {print '<p>Deploy the Gatekeeper upgrade on the central DB server first.</p>';return;}
    $_SESSION['rollout_csrf']??=bin2hex(random_bytes(32));
    $esc=static fn($s)=>htmlspecialchars((string)$s,ENT_QUOTES,'UTF-8');
    if (($_SERVER['REQUEST_METHOD']??'')==='POST') {
        if (!hash_equals($_SESSION['rollout_csrf'],(string)($_POST['csrf']??''))) {print '<p>Invalid request token.</p>';return;}
        $lock=fopen($dir.'/lock','c');flock($lock,LOCK_EX);
        try {
            $p=json_decode(file_get_contents($dir.'/policy.json'),true,512,JSON_THROW_ON_ERROR);
            $action=$_POST['action']??'';
            if ($action==='pause') $p['paused']=true;
            elseif (in_array($action,['resume','reset'],true)) {
                $tests=array_values(array_unique(array_filter(array_map('trim',explode(',',(string)($_POST['canaries']??''))))));
                if (!$tests||count($tests)>16) throw new RuntimeException('Select between one and sixteen test units.');
                foreach($tests as $ip) if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))throw new RuntimeException('Use IPv4 addresses for test units.');
                if ($tests!==($p['canaries']??[])||$action==='reset') $p['generation']=(int)($p['generation']??0)+1;
                $need=filter_var($_POST['min_healthy_units']??2,FILTER_VALIDATE_INT,['options'=>['min_range'=>1,'max_range'=>16]]);
                if ($need===false) throw new RuntimeException('Required healthy test units must be a number from 1 to 16.');
                $p['canaries']=$tests;$p['min_healthy_units']=$need;$p['paused']=false;
            } else throw new RuntimeException('Unknown action');
            $tmp=tempnam($dir,'policy-');file_put_contents($tmp,json_encode($p,JSON_THROW_ON_ERROR));chmod($tmp,0660);rename($tmp,$dir.'/policy.json');
        } catch(Throwable $e) {print '<p>'.$esc($e->getMessage()).'</p>';}
        finally {flock($lock,LOCK_UN);fclose($lock);}
    }
    $p=json_decode(file_get_contents($dir.'/policy.json'),true)??[];
    $s=is_file($dir.'/state.json')?json_decode(file_get_contents($dir.'/state.json'),true):[];
    print '<h1>Daily upgrade rollout</h1><p>Daily upgrade window: 03:00–03:10 Europe/Oslo. Test units receive the candidate first. Fleet units wait until enough test units (two by default) have sent fresh, healthy reports for 23 hours (so a release healthy after one night&rsquo;s window reaches the fleet in the next); a failed upgrade on any test unit holds the rollout. Tasks marked being_tested run only on designated test units. Tasks requiring manual installation or local testing are skipped and flagged red.</p>';
    print '<p>Status: '.(!empty($p['paused'])?'Paused':(!empty($s['failed'])?'Held after test failure':'Running')).'</p>';
    print '<p>Candidate: '.$esc($s['candidate_revision']??'none').'<br>Fleet release: '.$esc($s['stable_revision']??'not yet promoted').'</p>';
    upgradeRolloutPrintDiagnosis($p,is_array($s)?$s:[],$esc);
    print '<form method="post"><input type="hidden" name="csrf" value="'.$esc($_SESSION['rollout_csrf']).'"><label>Test-unit IPv4 addresses, separated by commas <input name="canaries" value="'.$esc(implode(',',$p['canaries']??[])).'" size="60"></label><br><label>Test units that must be healthy before promotion <input type="number" name="min_healthy_units" min="1" max="16" value="'.$esc((int)($p['min_healthy_units']??2)).'"></label><p><button name="action" value="resume">Save and resume</button> <button name="action" value="pause">Pause all upgrades</button> <button name="action" value="reset">Discard failed candidate and test latest</button></p></form>';
    print '<p>Roles are retained on each unit. Pause prevents subsequent dispatch; it does not undo an upgrade already running. Missing reports, pending setup or failed checks cannot promote a release.</p>';
}

/** Why the rollout is or isn't moving: per test unit, from the last evaluation. */
function upgradeRolloutPrintDiagnosis(array $p,array $s,callable $esc): void {
    $now=time();
    print '<h2>Why it is or isn&rsquo;t moving</h2>';
    if (!empty($p['paused'])) { print '<p>Rollout is paused: no unit receives upgrades until you resume.</p>'; return; }
    if (empty($p['canaries'])) { print '<p>No test units are selected, so no release can ever be promoted.</p>'; return; }
    if (!empty($s['failed'])) print '<p><strong>Held:</strong> a test unit reported a failed upgrade of the candidate. Fix it, then use <em>Discard failed candidate and test latest</em>.</p>';
    if (empty($s['candidate_revision'])) {
        print '<p>No candidate yet. A test unit nominates the newest revision at its next daily run (03:00&ndash;03:10 Europe/Oslo). A unit that is busy (demo, traffic, active SSH session) defers its run.</p>';
        return;
    }
    $checked=isset($s['units_checked_at']) ? (int)$s['units_checked_at'] : null;
    print '<p>Candidate nominated '.(isset($s['candidate_at']) ? $esc(upgradeRolloutAge(max(0,$now-(int)$s['candidate_at']))).' ago' : 'at an unknown time')
        .'. Last evaluated '.($checked ? $esc(upgradeRolloutAge(max(0,$now-$checked))).' ago' : 'never').' (evaluation runs whenever a unit asks for its rollout decision).</p>';
    $soak=upgradeRolloutSoakSeconds($p);
    $required=upgradeRolloutRequiredUnits($p,count($p['canaries']));
    $ready=count(array_filter($p['canaries'],static fn($ip)=>($s['units'][$ip]??null)===[]));
    if (($s['stable_revision']??'')===($s['candidate_revision']??'')) print '<p>The candidate has been promoted to the fleet.</p>';
    elseif (isset($s['healthy_since'])) print '<p>'.$esc($ready).' of '.$esc(count($p['canaries'])).' test units healthy (needs '.$esc($required).') for '.$esc(upgradeRolloutAge(max(0,$now-(int)$s['healthy_since']))).' of the required '.$esc(upgradeRolloutAge($soak)).'.</p>';
    else print '<p>Promotion needs '.$esc($required).' of '.$esc(count($p['canaries'])).' test units healthy on the candidate for '.$esc(upgradeRolloutAge($soak)).' without a gap; '.$esc($ready).' are ready now. The clock is not running.</p>';
    print '<table><tr><th>Test unit</th><th>Status</th></tr>';
    foreach ($p['canaries'] as $ip) {
        $problems=$s['units'][$ip]??null;
        $text=$problems===null ? 'Not evaluated yet' : ($problems ? implode('<br>',array_map($esc,$problems)) : 'Ready');
        print '<tr><td>'.$esc($ip).'</td><td>'.$text.'</td></tr>';
    }
    print '</table>';
}
