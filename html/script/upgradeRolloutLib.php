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
    if ((string)($r['knl']??'')!=='1') $problems[]='Kernel module is not running';
    if ((string)($r['lnk']??'')!=='1') $problems[]='taralink is not running';
    return $problems;
}
/**
 * Observation period before promotion. 23 h, so a candidate that turns healthy in one nightly
 * window (03:00–03:10) can promote in time for the next one. 86400 is the value older installers
 * wrote into policy.json (no page sets it), so it is read as the new default. Minimum 1 h.
 */
function upgradeRolloutSoakSeconds(array $policy): int {
    $s=is_numeric($policy['soak_seconds']??null) ? (int)$policy['soak_seconds'] : 82800;
    return max(3600, $s===86400 ? 82800 : $s);
}
/** How many test units must be healthy on the candidate (default 2, never more than are assigned). */
function upgradeRolloutRequiredUnits(array $policy, int $assigned): int {
    $n=is_numeric($policy['min_healthy_units']??null) ? (int)$policy['min_healthy_units'] : 2;
    return max(1,min($assigned,$n));
}
/** A rollout decision is data only; it never contains executable commands. */
function upgradeRolloutEvaluate(array $policy, array &$state, array $reports, string $ip, string $offered, int $version, int $now): array {
    $generation=(int)($policy['generation']??0);
    if (($state['generation']??-1)!==$generation) $state=['generation'=>$generation];
    $tests=$policy['canaries']??[];
    $base=['allowed'=>false,'generation'=>$generation,'reason'=>'Rollout paused'];
    if (($policy['paused']??true)!==false) {unset($state['healthy_since']);$state['last_observed_at']=$now;return $base;}
    if (!is_array($tests)||!$tests) return array_replace($base,['reason'=>'No test units assigned']); // No test machines can never establish readiness.
    $candidate=$state['candidate_revision']??'';
    $detail='No candidate yet: a test unit nominates the newest revision at its next daily run (03:00–03:10 Europe/Oslo)';
    $state['units']=[];
    if ($candidate!=='') {
        $required=upgradeRolloutRequiredUnits($policy,count($tests));
        foreach ($tests as $test) {
            $r=$reports[$test]??[];$m=$r['software']['managed_upgrade']??[];
            $matches=($m['revision']??'')===$candidate&&($m['generation']??-1)===$generation;
            if ($matches&&($m['status']??'')==='failed') $state['failed']=true;
            $problems=upgradeRolloutUnitProblems($r,$candidate,$generation,$now);
            $state['units'][$test]=$problems;
        }
        // Enough healthy units promote; a failed upgrade on any unit still holds (see below).
        $ready=count($tests)-count(array_filter($state['units']));
        $healthy=$ready>=$required;
        if (!$healthy || $now-($state['last_observed_at']??0)>180) unset($state['healthy_since']);
        if ($healthy) $state['healthy_since']??=$now;
        $state['last_observed_at']=$now;
        $soak=upgradeRolloutSoakSeconds($policy);
        if (empty($state['failed'])&&$healthy&&$now-($state['healthy_since']??$now)>=$soak) {
            $state['stable_revision']=$candidate;
            $state['stable_version']=$state['candidate_version'];
        }
        $detail=($state['stable_revision']??'')===$candidate ? 'Candidate '.substr($candidate,0,9).' promoted'
            : (!$healthy ? $ready.' of '.count($tests).' test units ready for candidate '.substr($candidate,0,9).'; promotion needs '.$required.'; see Upgrade rollout on the central server'
            : $ready.' of '.count($tests).' test units healthy (needs '.$required.'); promotion in '.upgradeRolloutAge(max(0,$soak-($now-($state['healthy_since']??$now)))));
    }
    $state['units_checked_at']=$now;
    $isTest=in_array($ip,$tests,true);
    if ($isTest&&preg_match('/^[a-f0-9]{40}$/D',$offered)&&$version>0
        && ($candidate===''||($state['stable_revision']??'')===$candidate) && $offered!==$candidate) {
        $state['candidate_revision']=$offered;$state['candidate_version']=$version;$state['candidate_at']=$now;
        $detail='Candidate '.substr($offered,0,9).' nominated; the other test units install it at their next daily run';
        unset($state['healthy_since'],$state['failed']);$state['last_observed_at']=$now;
    }
    // A failed candidate stops the fleet as well as test retries until the operator resets it.
    if (!empty($state['failed'])) return array_replace($base,['reason'=>'Test-machine failure; rollout held until reset',
        'detail'=>'A test unit reported a failed upgrade of candidate '.substr((string)($state['candidate_revision']??''),0,9).'; see Upgrade rollout on the central server, then use Discard failed candidate and test latest']);
    $target=$isTest?($state['candidate_revision']??''):($state['stable_revision']??'');
    return array_replace($base,['allowed'=>$target!=='','target_revision'=>$target,
        'cohort'=>$isTest?'canary':'fleet','reason'=>$target!==''?'Eligible pinned release':'Waiting for healthy test machines and observation period',
        'detail'=>$detail]);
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
