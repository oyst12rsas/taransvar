<?php
declare(strict_types=1);
function upgradeRolloutAge(int $seconds): string {
    if ($seconds < 120) return $seconds.' s';
    if ($seconds < 7200) return intdiv($seconds, 60).' min';
    if ($seconds < 172800) return intdiv($seconds, 3600).' h';
    return intdiv($seconds, 86400).' days';
}
/**
 * Why one test unit does not (yet) count as healthy for the candidate. An empty list means healthy.
 * These are exactly the conditions the promotion check requires; text from the unit is truncated.
 */
function upgradeRolloutUnitProblems(array $r, string $candidate, int $generation, int $now): array {
    if (!$r) return ['No status report received from this unit'];
    $problems=[];
    $m=$r['software']['managed_upgrade']??[];
    $age=is_int($r['received_at']??null) ? $now-$r['received_at'] : null;
    if ($age===null || $age<0 || $age>180)
        $problems[]='Status report is stale (last report '.($age===null ? 'unknown' : upgradeRolloutAge(max(0,$age)).' ago').')';
    $revision=(string)($m['revision']??'');
    if ($revision!==$candidate) $problems[]='Not running the candidate (running '.($revision!=='' ? substr($revision,0,9) : 'an unknown revision').')';
    elseif (($m['generation']??-1)!==$generation) $problems[]='Upgrade receipt is from another rollout round';
    $status=(string)($m['status']??'');
    if ($status!=='verified') $problems[]='Upgrade status is '.($status!=='' ? substr($status,0,40) : 'unknown').', not verified';
    $h=$m['health']??[];
    $healthAge=is_numeric($h['checked_at']??null) ? $now-(int)$h['checked_at'] : null;
    if ($healthAge===null || $healthAge<0 || $healthAge>180) $problems[]='Health check is stale ('.($healthAge===null ? 'never reported' : upgradeRolloutAge(max(0,$healthAge)).' old').')';
    elseif (($h['ok']??false)!==true) $problems[]='Health check is failing';
    if (($m['scheduler']['status']??'')==='blocked') $problems[]='Upgrade scheduler is blocked: '.substr((string)($m['scheduler']['reason']??'no reason given'),0,120);
    return $problems;
}
/** Shown on the rollout page but never holding the fleet: often unrelated to the release (a reboot is pending, say). */
function upgradeRolloutUnitWarnings(array $r): array {
    if (!$r) return [];
    $warnings=[];
    if ((string)($r['knl']??'')!=='1') $warnings[]='Warning: kernel module is not running';
    if ((string)($r['lnk']??'')!=='1') $warnings[]='Warning: taralink is not running';
    return $warnings;
}

/**
 * Optional observation period before promotion. Default none: a candidate promotes as soon as
 * enough test units report it verified and healthy after installation and none is failing.
 * Breadth (number of units) is the evidence, not waiting time; a failure or a unit stuck
 * mid-upgrade still holds the fleet. 82800 and 86400 are the values older installers wrote into
 * policy.json (no page sets them), so they are read as the new default.
 */
function upgradeRolloutSoakSeconds(array $policy): int {
    $s=is_numeric($policy['soak_seconds']??null) ? (int)$policy['soak_seconds'] : 0;
    return in_array($s,[82800,86400],true) ? 0 : max(0,$s);
}
/** A test unit that started the candidate but has no verified or failed result after this long is failing it. */
function upgradeRolloutRunningTimeout(): int { return 2400; }
/** Test units install a candidate on their own this long after the first test unit is ready on it. */
function upgradeRolloutPickupSeconds(): int { return 1800; }
/** A test unit that reported within this period counts as online for the required-unit count. */
function upgradeRolloutOnlineSeconds(): int { return 1800; }
/**
 * How many test units must be healthy on the candidate: the setting (default 3), never more than
 * are assigned, and lowered to the number online (reported within 30 min) so a test machine that
 * is switched off does not block the rollout. Never below two (or the setting, if lower) while two
 * or more are assigned, so one machine alone cannot release to the fleet.
 */
function upgradeRolloutRequiredUnits(array $policy, int $assigned, ?int $online=null): int {
    $n=is_numeric($policy['min_healthy_units']??null) ? (int)$policy['min_healthy_units'] : 3;
    $wanted=max(1,min($assigned,$n));
    return max(min($wanted,2),min($wanted,$online??$assigned));
}
/** The failure a unit reports for this candidate, or null. Text from the unit is truncated. */
function upgradeRolloutUnitFailure(array $m): ?array {
    $failed=($m['status']??'')==='failed';
    $last=is_array($m['last_failure']??null) ? $m['last_failure'] : [];
    if (!$failed&&!$last) return null;
    $parts=[];
    $items=$failed ? ($m['failed']??[]) : ($last['failed']??[]);
    foreach (array_slice(is_array($items)?$items:[],0,5) as $item) {
        if (!is_array($item)) continue;
        $text=static fn($v)=>is_scalar($v) ? substr((string)$v,0,120) : '';
        $part=['component'=>$text($item['component']??''),'reason'=>$text($item['reason']??'')];
        if (($detail=$text($item['detail']??''))!=='') $part['detail']=$detail; // which check failed, when the unit says
        $parts[]=$part;
    }
    // The unit's own failure time only identifies the event; it is never compared with central time.
    $at=$last['at']??($m['checked_at']??0);
    return ['current'=>$failed,'key'=>is_numeric($at)?(string)$at:'','parts'=>$parts];
}
/**
 * Keep every failure of the candidate. A unit stays in 'failing' until it reports a fresh, healthy,
 * verified result, so a retry in progress or a silent unit does not count as recovered.
 * A failure that recovered between two reports still restarts the observation period.
 */
function upgradeRolloutTrackFailure(array &$state, string $ip, array $m, bool $recovered, string $candidate, int $generation, int $now): void {
    $failure=upgradeRolloutUnitFailure($m);
    if ($failure && ($state['failure_seen'][$ip]??null)!==$failure['key']) {
        $state['failure_seen'][$ip]=$failure['key'];
        $state['failure_log'][]=['ip'=>$ip,'revision'=>$candidate,'generation'=>$generation,'at'=>$now,'parts'=>$failure['parts']];
        $state['failure_log']=array_slice($state['failure_log'],-50);
        unset($state['healthy_since']);
    }
    if ($failure && $failure['current']) $state['failing'][$ip]=$now;
    elseif ($recovered) {
        unset($state['failing'][$ip]);
        foreach ($state['failure_log']??[] as $i=>$entry)
            if ($entry['ip']===$ip&&$entry['revision']===$candidate&&!isset($entry['recovered_at'])) $state['failure_log'][$i]['recovered_at']=$now;
    }
}
/**
 * A rollout decision is data only; it never contains executable commands.
 * A test-unit failure holds the fleet. Test units keep running so they can retry, report, and
 * take a newer revision that fixes the failure.
 */
function upgradeRolloutEvaluate(array $policy, array &$state, array $reports, string $ip, string $offered, int $version, int $now): array {
    $generation=(int)($policy['generation']??0);
    // A new round (explicit reset) restarts the candidate, never the release the fleet already has.
    // A released candidate that test units are failing is not kept.
    if (($state['generation']??-1)!==$generation) {
        $keep=['release_log'];
        if (empty($state['failing'])||($state['stable_revision']??'')!==($state['candidate_revision']??'')) array_push($keep,'stable_revision','stable_version');
        $state=['generation'=>$generation,'failure_log'=>$state['failure_log']??[]]+array_intersect_key($state,array_flip($keep));
    }
    unset($state['failed']); // Derived below; older versions latched it until reset.
    $tests=$policy['canaries']??[];
    $base=['allowed'=>false,'generation'=>$generation,'reason'=>'Rollout paused'];
    if (($policy['paused']??true)!==false) {unset($state['healthy_since']);$state['last_observed_at']=$now;return $base;}
    if (!is_array($tests)||!$tests) return array_replace($base,['reason'=>'No test units assigned']); // No test machines can never establish readiness.
    $candidate=$state['candidate_revision']??'';
    $detail='No candidate yet: a test unit nominates the newest revision at its next daily run (03:00–03:10 Europe/Oslo)';
    $state['units']=[];
    if ($candidate!=='') {
        $online=count(array_filter($tests,static function($t) use ($reports,$now) {
            $at=$reports[$t]['received_at']??null;
            return is_int($at)&&$now-$at>=0&&$now-$at<=upgradeRolloutOnlineSeconds();
        }));
        $required=upgradeRolloutRequiredUnits($policy,count($tests),$online);
        $state['required']=$required;
        foreach ($tests as $test) {
            $r=$reports[$test]??[];$m=$r['software']['managed_upgrade']??[];
            $matches=($m['revision']??'')===$candidate&&($m['generation']??-1)===$generation;
            $problems=upgradeRolloutUnitProblems($r,$candidate,$generation,$now);
            $age=is_int($r['received_at']??null) ? $now-$r['received_at'] : -1;
            $checked=$m['health']['checked_at']??null;
            $healthAge=is_numeric($checked) ? $now-(int)$checked : -1;
            $recovered=($m['status']??'')==='verified'&&($m['health']['ok']??false)===true
                &&$age>=0&&$age<=180&&$healthAge>=0&&$healthAge<=180;
            if ($matches) upgradeRolloutTrackFailure($state,$test,$m,$recovered,$candidate,$generation,$now);
            // Silence is never success: a unit that started the candidate and has not reported a
            // verified (or failed) result within the timeout, including one that went quiet, fails it.
            // Measured on central time from when central first saw it running.
            if ($matches&&($m['status']??'')==='running') {
                $state['running_since'][$test]??=$now;
                if ($now-$state['running_since'][$test]>=upgradeRolloutRunningTimeout()&&!isset($state['failing'][$test])) {
                    $state['failing'][$test]=$now;
                    $state['failure_log'][]=['ip'=>$test,'revision'=>$candidate,'generation'=>$generation,'at'=>$now,
                        'parts'=>[['component'=>'release','reason'=>'No verified result within '.intdiv(upgradeRolloutRunningTimeout(),60).' min of starting the upgrade']]];
                    $state['failure_log']=array_slice($state['failure_log'],-50);
                    unset($state['healthy_since']);
                }
            } else unset($state['running_since'][$test]);
            $state['units'][$test]=$problems;
            $state['warnings'][$test]=upgradeRolloutUnitWarnings($r);
        }
        $state['warnings']=array_intersect_key($state['warnings']??[],array_flip($tests));
        // A unit removed from the test list no longer holds the fleet.
        $state['failing']=array_intersect_key($state['failing']??[],array_flip($tests));
        $state['running_since']=array_intersect_key($state['running_since']??[],array_flip($tests));
        // Enough healthy units promote; a failing test unit still holds (see below).
        $ready=count($tests)-count(array_filter($state['units']));
        // The first test unit ready on the candidate approves it for the other test units,
        // which install it on their own from upgradeRolloutPickupSeconds() later.
        if ($ready>=1&&!$state['failing']) $state['approved_at']??=$now;
        $healthy=$ready>=$required;
        if (!$healthy || $state['failing'] || $now-($state['last_observed_at']??0)>180) unset($state['healthy_since']);
        if ($healthy&&!$state['failing']) $state['healthy_since']??=$now;
        $state['last_observed_at']=$now;
        $soak=upgradeRolloutSoakSeconds($policy);
        if (!$state['failing']&&$healthy&&$now-($state['healthy_since']??$now)>=$soak) {
            $state['stable_revision']=$candidate;
            $state['stable_version']=$state['candidate_version'];
        }
        $detail=($state['stable_revision']??'')===$candidate ? 'Candidate '.substr($candidate,0,9).' promoted'
            : (!$healthy ? $ready.' of '.count($tests).' test units ready for candidate '.substr($candidate,0,9).'; promotion needs '.$required.'; see Upgrade rollout on the central server'
            : $ready.' of '.count($tests).' test units healthy (needs '.$required.'); promotion in '.upgradeRolloutAge(max(0,$soak-($now-($state['healthy_since']??$now)))));
    } else unset($state['required']);
    $state['units_checked_at']=$now;
    $isTest=in_array($ip,$tests,true);
    // The newest revision wins: a test unit offering newer main replaces an unpromoted candidate
    // straight away, so test units are never sent back to an older revision than they fetched,
    // and the units the owner upgrades by hand count for the candidate they install.
    // A unit offers the main head it has just fetched, so a different offer is newer source.
    // Only a candidate in a configured observation period (soak_seconds above zero) with enough
    // healthy units is kept, so it can still finish; with the default of no period it has
    // already promoted at that point.
    $observing=isset($state['healthy_since'])&&upgradeRolloutSoakSeconds($policy)>0&&empty($state['failing']);
    if ($isTest&&preg_match('/^[a-f0-9]{40}$/D',$offered)&&$version>0
        && ($candidate===''||($state['stable_revision']??'')===$candidate
            || (!$observing&&$version>=($state['candidate_version']??0))) && $offered!==$candidate) {
        // A promoted release that has since failed must not go back out to the fleet.
        if (!empty($state['failing'])&&($state['stable_revision']??'')===$candidate) unset($state['stable_revision'],$state['stable_version']);
        $state['candidate_revision']=$offered;$state['candidate_version']=$version;$state['candidate_at']=$now;
        $detail='Candidate '.substr($offered,0,9).' nominated; the other test units install it at their next daily run';
        unset($state['healthy_since'],$state['failing'],$state['failure_seen'],$state['running_since'],$state['approved_at']);$state['last_observed_at']=$now;
    }
    if (!empty($state['failing'])) {
        $state['failed']=true;
        $detail=count($state['failing']).' of '.count($tests).' test units failing candidate '.substr((string)($state['candidate_revision']??''),0,9).'; fleet held, test units keep running; see Upgrade rollout on the central server';
        if (!$isTest) return array_replace($base,['reason'=>'Test-machine failure; fleet held until test machines recover','detail'=>$detail]);
    }
    $target=$isTest?($state['candidate_revision']??''):($state['stable_revision']??'');
    // Tells a fleet unit that is already on the fleet release to ask again soon: the candidate
    // can promote within minutes of the test units' nightly run, and the fleet takes it the same night.
    $pending=!$isTest&&($state['candidate_revision']??'')!==''&&($state['candidate_revision']??'')!==($state['stable_revision']??'');
    // Test units pick up a candidate another test unit has approved, without waiting for 03:00.
    $pickup=$isTest&&isset($state['approved_at'])&&($state['stable_revision']??'')!==($state['candidate_revision']??'')
        ? ['pickup_at'=>(int)$state['approved_at']+upgradeRolloutPickupSeconds()] : [];
    return array_replace($base,$pickup,['allowed'=>$target!=='','target_revision'=>$target,
        'cohort'=>$isTest?'canary':'fleet','reason'=>$target!==''?'Eligible pinned release':'Waiting for healthy test machines and observation period',
        'detail'=>$detail,'promotion_pending'=>$pending]);
}
/**
 * What keeps fleet upgrades from reaching one unit, naming the test units responsible.
 * $units maps IPv4 => ['name'=>string, 'failed'=>list of "component: reason (detail)"].
 * $own are the viewed unit's addresses. Returns ['severity','message'] or null when nothing blocks.
 * Central (admin) view only: units themselves still receive counts, never other units' names.
 */
function upgradeRolloutBlockers(array $policy, array $state, array $units, array $own, bool $enrolled=true, ?int $now=null): ?array {
    $now??=time();
    $name=static fn(string $ip)=>(string)($units[$ip]['name']??$ip);
    $tests=is_array($policy['canaries']??null) ? $policy['canaries'] : [];
    // A unit outside managed daily upgrades is not waiting for the rollout; its own notice says so.
    if (!$enrolled&&!array_intersect($own,$tests)) return null;
    if (($policy['paused']??true)!==false) return ['severity'=>'yellow','message'=>'Upgrade rollout is paused on the central server (Upgrade rollout page).'];
    if (!$tests) return ['severity'=>'yellow','message'=>'No test units assigned on the central server, so no release can be promoted.'];
    $candidate=(string)($state['candidate_revision']??'');
    if ($candidate===''||($state['stable_revision']??'')===$candidate) return null;
    $required=is_int($state['required']??null) ? $state['required'] : upgradeRolloutRequiredUnits($policy,count($tests));
    $problems=is_array($state['units']??null) ? $state['units'] : [];
    $failing=is_array($state['failing']??null) ? $state['failing'] : [];
    $ready=[];$blocking=[];
    foreach ($tests as $ip) {
        $list=$problems[$ip]??['not evaluated yet'];
        if (!$list&&!isset($failing[$ip])) {$ready[]=$name($ip);continue;}
        $why=array_slice(array_map(static fn($x)=>substr((string)$x,0,120),$list),0,3);
        foreach (array_slice($units[$ip]['failed']??[],0,3) as $f) $why[]=substr((string)$f,0,200);
        if (isset($failing[$ip])) array_unshift($why,'failing the candidate');
        $blocking[$ip]=$name($ip).' ('.implode('; ',array_unique($why)).')';
    }
    $self=array_values(array_intersect($own,$tests));
    $round='candidate '.substr($candidate,0,9).': '.count($ready).' of '.count($tests).' test units ready, promotion needs '.$required
        .($ready ? ' (ready: '.implode(', ',$ready).')' : '');
    if (count($ready) >= $required) {
        if (!$failing) {
            $since=$state['healthy_since']??null;
            if (!is_int($since))
                return ['severity'=>'green','message'=>'Enough test units are ready for '.$round.'; waiting for the next rollout evaluation.'];
            $left=max(0,upgradeRolloutSoakSeconds($policy)-(($state['last_observed_at']??$since)-$since));
            return ['severity'=>'green','message'=>'Fleet upgrades wait for the observation period of '.$round.'; promotion in '.upgradeRolloutAge($left).'.'];
        }
        $blocking=array_intersect_key($blocking,$failing);
    }
    if ($self&&isset($blocking[$self[0]])&&!isset($failing[$self[0]])) {
        // Red means someone must step in. A test unit that simply has not reached its scheduled
        // install of the candidate yet (approved: pickup delay; otherwise the next daily run),
        // plus the time an upgrade may take, needs nobody: say when it installs, without a dot.
        $due=isset($state['approved_at']) ? (int)$state['approved_at']+upgradeRolloutPickupSeconds()
            : (int)($state['candidate_at']??$now)+86400;
        $notYet=static fn(string $p)=>str_starts_with($p,'Not running the candidate')
            ||str_starts_with($p,'Upgrade receipt is from another rollout round')||str_starts_with($p,'Upgrade status is ');
        $mine=$problems[$self[0]]??[];
        if ($mine&&count(array_filter($mine,$notYet))===count($mine)&&$now<$due+upgradeRolloutRunningTimeout())
            return ['severity'=>'green','message'=>'This test unit installs '.$round.' on its own '
                .($now<$due ? 'in '.upgradeRolloutAge($due-$now) : 'now').'; nothing to do.'];
    }
    if ($self&&isset($blocking[$self[0]])) {
        $others=array_diff_key($blocking,[$self[0]=>1]);
        return ['severity'=>'red','message'=>'This test unit holds fleet upgrades for '.$round.'. Its problems: '
            .substr($blocking[$self[0]],strlen($name($self[0]))+2,-1).'.'.($others ? ' Also blocking: '.implode('; ',$others).'.' : '')];
    }
    if (!$blocking) return null;
    $what=$self && ($problems[$self[0]]??null)===[]
        ? 'This test unit is ready; fleet promotion waits for other test units' : 'Fleet upgrades blocked';
    // Red is for the unit that must act (the blocking test unit, above). Here the
    // problem is on other units: shown for information, without a warning dot.
    return ['severity'=>'green','message'=>$what.' for '.$round.'. Blocked by: '.implode('; ',$blocking).'.'];
}
/**
 * Owner decision: release the candidate to the fleet without waiting out the observation
 * period. Allowed only when the automatic gate would pass apart from time: a candidate that
 * is not yet released, no failing test unit, and enough healthy test units in the latest
 * evaluation. Returns null on success, otherwise why not.
 */
function upgradeRolloutReleaseNow(array $policy, array &$state, int $now): ?string {
    $candidate=(string)($state['candidate_revision']??'');
    if (($policy['paused']??true)!==false) return 'The rollout is paused; resume it first.';
    if ($candidate==='') return 'There is no candidate to release.';
    if (($state['stable_revision']??'')===$candidate) return 'This candidate is already the fleet release.';
    if (!empty($state['failing'])) return 'A test unit is failing this candidate.';
    $tests=is_array($policy['canaries']??null) ? $policy['canaries'] : [];
    $units=is_array($state['units']??null) ? $state['units'] : [];
    $ready=count(array_filter($tests,static fn($ip)=>isset($units[$ip])&&$units[$ip]===[]));
    $required=is_int($state['required']??null) ? $state['required'] : upgradeRolloutRequiredUnits($policy,max(1,count($tests)));
    if ($ready<$required) return $ready.' of '.count($tests).' test units are healthy; releasing needs '.$required.'.';
    if ($now-(int)($state['units_checked_at']??0)>600) return 'The test units have not been evaluated in the last 10 minutes.';
    $state['stable_revision']=$candidate;
    $state['stable_version']=$state['candidate_version']??null;
    $state['release_log'][]=['at'=>$now,'revision'=>$candidate,'by'=>'owner','ready'=>$ready,
        'observed_seconds'=>isset($state['healthy_since'])?max(0,$now-(int)$state['healthy_since']):0];
    $state['release_log']=array_slice($state['release_log'],-20);
    return null;
}
/**
 * Central server: every known unit by NetBird IP, with its partner name and the
 * upgrade failures it reported. This computer is listed under its setup nickname.
 * Every rollout view names units through this, so names never fall back to bare IPs.
 */
function upgradeRolloutUnitDirectory(mysqli $conn): array {
    $units=[];
    $result=$conn->query("select p.name, inet_ntoa(r.ip) as ip, r.status from partnerRouter r join partner p on p.partnerId = r.partnerId");
    while ($result && ($row=$result->fetch_assoc())) {
        $failed=[];
        $s=json_decode((string)$row['status'],true);
        foreach ((array)($s['software']['managed_upgrade']['failed']??[]) as $f)
            if (is_array($f)) $failed[]=substr((string)($f['component']??''),0,32).': '.substr((string)($f['reason']??''),0,60)
                .(isset($f['detail']) ? ' ('.substr((string)$f['detail'],0,120).')' : '');
        $units[(string)$row['ip']]=['name'=>(string)$row['name'],'failed'=>$failed];
    }
    $local=[];
    try { $local=upgradeRolloutLocalAddresses(); } catch (Throwable $e) {}
    $self=$conn->query("select nickname from setup limit 1");
    $selfName=($self && ($r=$self->fetch_assoc()) && trim((string)$r['nickname'])!=='') ? trim((string)$r['nickname']) : 'this central server';
    foreach ($local as $ip) $units[$ip]=['name'=>$selfName,'failed'=>$units[$ip]['failed']??[]];
    return ['units'=>$units,'local'=>$local];
}
/** "Name (IP)" for a unit in the directory, or the IP alone when it has no name. */
function upgradeRolloutUnitLabel(string $ip, array $units): string {
    $name=trim((string)($units[$ip]['name']??''));
    return $name!==''&&$name!==$ip ? $name.' ('.$ip.')' : $ip;
}
function upgradeRolloutLocalAddresses(): array {
    $path='/etc/tarasec-operations-feed/rollout-local-addresses.json';
    if (is_link($path) || !is_file($path) || fileowner($path)!==0 || (fileperms($path)&0022)!==0)
        throw new RuntimeException('Refresh central rollout local identity');
    $value=json_decode(file_get_contents($path),true,512,JSON_THROW_ON_ERROR);
    $addresses=$value['addresses']??null;
    if (!is_array($addresses) || !$addresses || count($addresses)>64)
        throw new RuntimeException('Invalid central rollout local addresses');
    foreach($addresses as $ip) {
        if (!is_string($ip) || !filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)
            || $ip==='0.0.0.0' || str_starts_with($ip,'127.'))
            throw new RuntimeException('Invalid central rollout local address');
    }
    return array_values(array_unique($addresses));
}
function upgradeRolloutCallerIp(string $peer,array $central,array $addresses,array $tests): string {
    // Caller authentication happens before this function; root observes local addresses.
    // Never infer this central server's identity from old setup.adminIP/globalDb settings.
    if (!in_array($peer,['127.0.0.1','::1'],true)) return $peer;
    if (empty($central['central'])) throw new RuntimeException('Not a central rollout service');
    $matches=array_values(array_intersect($addresses,$tests));
    if (count($matches)>1) throw new RuntimeException('Select one test address for the central server');
    return $matches[0]??$peer; // No local test selection: remain a fleet unit.
}
function upgradeRolloutReport(array $row): ?array {
    $status=json_decode((string)($row['status']??''),true);
    return is_array($status) ? array_replace($status,['received_at'=>(int)($row['received']??0)]) : null;
}
function upgradeRolloutFiles(): string { return '/var/lib/tarasec-rollout'; }
function upgradeRolloutDecision(mysqli $db,string $ip,string $revision,int $version): array {
    $dir=upgradeRolloutFiles();
    if (!is_file($dir.'/policy.json')) return ['allowed'=>false,'reason'=>'Configure daily rollout under Gatekeeper Setup → Upgrade rollout'];
    $lock=fopen($dir.'/lock','c'); if (!$lock||!flock($lock,LOCK_EX)) throw new RuntimeException('Rollout lock unavailable');
    try {
        $policy=json_decode(file_get_contents($dir.'/policy.json'),true,512,JSON_THROW_ON_ERROR);
        $state=is_file($dir.'/state.json')?json_decode(file_get_contents($dir.'/state.json'),true,512,JSON_THROW_ON_ERROR):[];
        $central=$db->query('SELECT CAST(isGlobalDbServer AS UNSIGNED) central,UNIX_TIMESTAMP(networkStatusChecked) received,networkStatus status FROM setup LIMIT 1')->fetch_assoc()??[];
        $addresses=upgradeRolloutLocalAddresses();
        $ip=upgradeRolloutCallerIp($ip,$central,$addresses,$policy['canaries']??[]);
        $reports=[];
        foreach ($policy['canaries']??[] as $test) {
            if (!filter_var($test,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)) throw new RuntimeException('Invalid test address');
            if (!empty($central['central']) && in_array($test,$addresses,true)) {
                // The central server reports into setup, not its own partnerRouter row.
                $row=$central;
            } else {
                $q=$db->prepare('SELECT UNIX_TIMESTAMP(partnerStatusReceived) received,status FROM partnerRouter WHERE ip=INET_ATON(?) ORDER BY partnerStatusReceived DESC LIMIT 1');
                $q->bind_param('s',$test);$q->execute();$row=$q->get_result()->fetch_assoc();$q->close();
            }
            if ($row && ($report=upgradeRolloutReport($row))!==null) $reports[$test]=$report;
        }
        $answer=upgradeRolloutEvaluate($policy,$state,$reports,$ip,$revision,$version,time());
        $tmp=tempnam($dir,'state-');file_put_contents($tmp,json_encode($state,JSON_THROW_ON_ERROR));chmod($tmp,0660);rename($tmp,$dir.'/state.json');
        return $answer;
    } finally {flock($lock,LOCK_UN);fclose($lock);}
}
