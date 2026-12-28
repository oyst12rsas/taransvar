<?php
require_once __DIR__.'/../../script/upgradeNotices.php';
require_once __DIR__.'/adminLoginLink.php';
require_once __DIR__.'/agentStatusView.php';
require_once __DIR__.'/operationsStatusView.php';
require_once __DIR__.'/diskStatusView.php';
require_once __DIR__.'/managedServerView.php';
//unitsMore.php


function getBitStatus($szStatus)
{
	if (!strcmp($szStatus, "1" ))
	//if (!$szStatus == 1 )
		return "[running]";
	else 
		return '<font color="red">[stopped]</font>';
}

function checkPrint(&$status, $szFld, $szLabel)
{
	if (!array_key_exists($szFld, $status))
		return;

	print '<tr><td>'.$szLabel.'</td><td>'.$status[$szFld].'</td></tr>';
	unset($status[$szFld]);
}


function addUnitIssue(&$issues, $severity, $label, $message)
{
    $issues[] = array("severity" => $severity, "label" => $label, "message" => $message);
}

/**
 * Central server only: what blocks upgrades for one unit, naming the other units responsible.
 * $unitIp is the unit's address, 'local' for this computer, or null when unknown (no entry).
 */
function unitRolloutBlocker($unitIp, $enrolled = true)
{
    static $context = false;
    if ($unitIp === null || $unitIp === '') return null;
    if ($context === false) {
        $context = null;
        $dir = '/var/lib/tarasec-rollout';
        $policy = @json_decode((string)@file_get_contents($dir.'/policy.json'), true);
        $state = @json_decode((string)@file_get_contents($dir.'/state.json'), true);
        if (is_array($policy) && is_array($state) && function_exists('getConnection')) {
            require_once __DIR__.'/../../script/upgradeRolloutLib.php';
            try {
                $directory = upgradeRolloutUnitDirectory(getConnection());
                $units = $directory['units'];
                $local = $directory['local'];
            } catch (Throwable $e) { return null; }
            $context = array('policy' => $policy, 'state' => $state, 'units' => $units, 'local' => $local);
        }
    }
    if ($context === null) return null;
    $own = $unitIp === 'local' ? $context['local'] : array((string)$unitIp);
    return upgradeRolloutBlockers($context['policy'], $context['state'], $context['units'], $own, $enrolled);
}

/**
 * $intervention: reasons from the status as the unit reported it. Pass them when
 * $status['operationsAgent']['issues'] was hidden or replaced for display;
 * otherwise they are read from $status.
 */
function collectUnitIssues($status, $secondsSince, $unitIp = null, ?array $intervention = null)
{
    $issues = array();
    $na = statusNotApplicable($status);
    $status = array_diff_key($status, $na);     // no issue for a field the server says does not apply
    $upgrade = isset($na['upgrade']) ? array('color' => 'green') : taraSecUpgradeView($status);
    if ($upgrade['color'] !== 'green') addUnitIssue($issues, $upgrade['color'], 'TaraSec upgrade', $upgrade['message']);
    $software = is_array($status['software'] ?? null) ? $status['software'] : array();
    $enrolled = !empty($software['managed_upgrade']) || (($software['automatic_upgrade']['enrolled'] ?? null) === true);
    $blocker = unitRolloutBlocker($unitIp, $enrolled);
    if ($blocker !== null) addUnitIssue($issues, $blocker['severity'], 'Blocked by', $blocker['message']);
    if (isset($status['df'])) {
        $diskIssue = diskStatusIssue($status['df'], diskStatusThreshold($status));
        if ($diskIssue !== null) $issues[] = $diskIssue;
    }

    if (isset($status['mem'])) {
        // Same limits as the memory dot in the units list.
        $memory = explode('/', (string)$status['mem']);
        $v = round(100 * sizeToKB($memory[0]) / max(1, sizeToKB($memory[1] ?? '')));
        $memoryMessage = $v.'% of memory used ('.$memory[0].' of '.($memory[1] ?? '?').').';
        if ($v >= 95) addUnitIssue($issues, 'red', 'Memory usage', $memoryMessage);
        elseif ($v > 80) addUnitIssue($issues, 'yellow', 'Memory usage', $memoryMessage);
    }

    if (array_key_exists('aiAgent', $status)) {
        $agentView = agentStatusView($status['aiAgent']);
        if ($agentView['issue'] && !(operationsSecurityFindings($status['operationsAgent'] ?? null) && is_array($status['aiAgent']) && ($status['aiAgent']['status'] ?? '') === 'unavailable' && agentApprovalReportProblem($status['aiAgent']) === ''))
            addUnitIssue($issues, $agentView['color'], 'Server manager', $agentView['reason']);
    }

    $trackedCategories = array();
    if (array_key_exists('operationsAgent', $status)) {
        foreach (operationsStatusIssues($status['operationsAgent']) as $message)
            addUnitIssue($issues, 'yellow', 'Operations agent', $message);
        // Keep the worker's actual tracked findings visible in the same issue
        // list as legacy status thresholds. Otherwise reports can show warning
        // indicators while hiding the underlying issue descriptions.
        $tracked = $status['operationsAgent']['issues'] ?? null;
        $intervention = $intervention ?? unitInterventionReasons($status);
        if (is_array($tracked)) {
            $shown = 0;
            foreach ($tracked as $item) {
                // Solved, or settled by the owner: nothing left to do, so no dot.
                if (!is_array($item) || in_array($item['status'] ?? '', array('solved', 'settled'), true)) continue;
                $description = trim((string)($item['description'] ?? ''));
                if ($description === '') continue;
                $key = (string)($item['key'] ?? '');
                $category = explode(':', $key, 2)[0];
                if ($category !== '') $trackedCategories[$category] = true;
                // Red is kept for the single Needs intervention dot below, which
                // already names its cases: one fault, one dot.
                if (unitInterventionNames($intervention, $description)) continue;
                $note = operationsIssueInformation($item);
                addUnitIssue($issues, $note === null ? 'yellow' : 'green', $note === null ? 'Operations issue' : 'For information',
                    $description.($note === null ? '' : ' ('.$note.')'));
                if (++$shown >= 12) break;
            }
        }
        if ($intervention) {
            addUnitIssue($issues, 'red', 'Needs intervention', implode(' | ', $intervention));
            $issues[count($issues) - 1]['reasons'] = $intervention;
        }
    }

    // Reported by crontasks.pl from ssh_controls_status.py. Non-demo units keep
    // this on their own Gatekeeper; only demo units send it to DB servers.
    $sshMissing = $status['sshCtl']['missing'] ?? null;
    if (is_array($sshMissing)) {
        $sshMissing = array_values(array_filter(array_map(fn($item) => substr((string)$item, 0, 80), array_slice($sshMissing, 0, 8)), 'strlen'));
        if ($sshMissing) addUnitIssue($issues, 'yellow', 'SSH security', 'Not yet in place: '.implode(', ', $sshMissing).'.');
    }

    if ($secondsSince > 200)
        addUnitIssue($issues, "red", "Status reporting", "No status received for ".$secondsSince." seconds.");
    elseif ($secondsSince > 130)
        addUnitIssue($issues, "yellow", "Status reporting", "Last status was ".$secondsSince." seconds ago.");

    foreach (array(
        "knl" => array("Tarakernel", "tarakernel is not running"),
        "lnk" => array("Taralink", "taralink is not running"),
        "cron" => array("Cron task", "crontasks.pl is not running"),
        "sshListen" => array("Administrative SSH", "Administrative SSH is not listening"),
        "dmesgOk" => array("Kernel log collection", "dmesg collection worker is not running"),
        "trfcOk" => array("Traffic reporting", "Traffic reporting pipeline is not running")
    ) as $field => $info) {
        if (array_key_exists($field, $status) && (string)$status[$field] !== "1")
            addUnitIssue($issues, "red", $info[0], $info[1].".");
    }

    if (isset($status["sqlThrds"])) {
        $v = $status["sqlThrds"] + 0;
        if ($v >= 25) addUnitIssue($issues, "red", "Running SQL threads", $v." SQL threads are actively running.");
        elseif ($v > 12) addUnitIssue($issues, "yellow", "Running SQL threads", $v." SQL threads are actively running.");
    }
    if (isset($status["sqlConns"])) {
        $v = $status["sqlConns"] + 0;
        if ($v >= 120) addUnitIssue($issues, "red", "SQL connections", $v." SQL connections are open (running and sleeping).");
        elseif ($v >= 75) addUnitIssue($issues, "yellow", "SQL connections", $v." SQL connections are open (running and sleeping).");
    }
    if (!empty($status["bootReq"]))
        addUnitIssue($issues, "red", "Reboot required", "The system requires a reboot after upgrading.");

    $trackedIssues = is_array($status['operationsAgent']['issues'] ?? null);
    if (isset($status["updates"]) && !($trackedIssues && isset($trackedCategories['package_update']))) {
        $u = explode(";", $status["updates"]);
        $total = intval($u[0] ?? 0); $security = intval($u[1] ?? 0);
        if ($security >= 1) addUnitIssue($issues, "yellow", "Security updates", $security." security update(s) are available; review the pending package changes.");
        if ($total > 15) addUnitIssue($issues, "yellow", "Updates", $total." updates are available; review the pending package changes.");
    }
    if (!empty($status['rsyslog']) && ($status['role'] ?? '') !== 'global_db'
        && !($trackedIssues && isset($trackedCategories['firewall_logging']))) {
        $log = $forwarding = $destination = '';
        foreach (explode(',', (string)$status['rsyslog']) as $part) {
            $pair = explode(':', $part, 2);
            if (count($pair) === 2) {
                if ($pair[0] === 'log') $log = $pair[1];
                elseif ($pair[0] === 'rsyslog') $forwarding = $pair[1];
                elseif ($pair[0] === 'setup') $destination = $pair[1];
            }
        }
        $logOk = $log === 'n/a' || $log === '1';
        if ($forwarding !== 'active' || $destination === '' || !$logOk)
            addUnitIssue($issues, 'yellow', 'Firewall logging', 'Firewall logging or rsyslog forwarding is not set up; review the logging configuration.');
        elseif (!str_contains($destination, '100.68.126.0'))
            addUnitIssue($issues, 'yellow', 'Firewall logging', 'Rsyslog forwarding is configured, but not to the primary DB server (100.68.126.0).');
    }
    $missing = [];
    // A field the server marks as not applicable (na) was removed above: it is not missing.
    foreach (array('updates', 'lstUp', 'ld', 'df', 'mem', 'srvcNtOk') as $field)
        if (!array_key_exists($field, $status) && !isset($na[$field])) $missing[] = $field;
    // The units list also shows a dot when one of these is not reported.
    foreach (array('knl', 'lnk', 'cron', 'sshListen', 'dmesgOk', 'trfcOk', 'sqlThrds', 'cpu', 'cpuWait', 'dbScan') as $field)
        if (!array_key_exists($field, $status) && !isset($na[$field])
            && !($field === 'dmesgOk' && ($status['role'] ?? '') === 'global_db')) $missing[] = $field;
    if (($status['role'] ?? '') !== 'global_db' && !array_key_exists('rsyslog', $status) && !isset($na['rsyslog']))
        $missing[] = 'rsyslog';
    // Gateway maintenance uses authenticated hotspot accounting instead of the
    // generic routed-flow counter. That counter can be unavailable while its
    // conntrack baseline is forming, so do not report it as a missing gateway
    // status field.
    if (($status['role'] ?? '') !== 'gateway' && !isset($status['unitActivity']['clients']) && !isset($na['usr']))
        $missing[] = 'unitActivity.clients';
    if ($missing)
        addUnitIssue($issues, 'yellow', 'Status reporting', 'Status reporter is missing or has unavailable data for: '.implode(', ', $missing).'.');
    if (isset($status["lstUp"])) {
        $v = $status["lstUp"] + 0;
        if ($v >= 60*60*24*30) addUnitIssue($issues, "red", "System update", "Last update was ".round($v/86400)." days ago.");
        elseif ($v > 60*60*24*7) addUnitIssue($issues, "yellow", "System update", "Last update was ".round($v/86400)." days ago.");
    }
    if (isset($status["ld"])) {
        $loads = array_map("floatval", explode(" ", trim($status["ld"])));
        $systemLoad = max(array_slice($loads, 0, 2));
        $cpuCount = isset($status["cpuCount"]) && is_numeric($status["cpuCount"])
            ? max(1, (int)$status["cpuCount"]) : 1;
        $v = $systemLoad / $cpuCount;
        $loadMessage = "Load is ".round($v, 2)." per CPU (".$systemLoad." across ".$cpuCount." CPUs).";
        if ($v >= 2) addUnitIssue($issues, "red", "Server load", $loadMessage);
        elseif ($v > .7) addUnitIssue($issues, "yellow", "Server load", $loadMessage);
    }
    foreach (array("cpu" => array(70,90,"CPU usage","%"), "cpuWait" => array(10,25,"CPU I/O wait","%"), "dbScan" => array(100,1000,"DB scan rate"," rows/second")) as $field => $cfg) {
        if (!isset($status[$field])) continue;
        $v = $status[$field] + 0;
        if ($v >= $cfg[1]) addUnitIssue($issues, "red", $cfg[2], $v.$cfg[3].".");
        elseif ($v > $cfg[0]) addUnitIssue($issues, "yellow", $cfg[2], $v.$cfg[3].".");
    }
    if (isset($status["srvcNtOk"])) {
        $services = array_values(array_filter(array_map("trim", explode(",", $status["srvcNtOk"])), function($s) { return $s !== "" && $s !== "tarasec-gateway.service"; }));
        if (count($services)) addUnitIssue($issues, "red", "Services", "Not running: ".implode(", ", $services).".");
    }
    if (isset($status["usr"])) {
        $v=$status["usr"]+0;
        if ($v >= 3) addUnitIssue($issues, "red", "Active users", $v." users are active.");
        elseif ($v > 1) addUnitIssue($issues, "yellow", "Active users", $v." users are active.");
    }
    foreach (managedServerChecks($status) as $check)
        if ($check['color'] !== 'green') addUnitIssue($issues, $check['color'], $check['label'], $check['message']);

    usort($issues, function($a,$b) { return ($a["severity"] === $b["severity"]) ? 0 : ($a["severity"] === "red" ? -1 : 1); });
    return $issues;
}

/** Dot colour for an issue row. Green rows are information (for example a ready
 *  test unit waiting for the others), so they get no warning colour. */
/** The Gatekeeper base URL of another machine shown on this page, or null for this machine. */
function unitRemoteGatekeeper($row)
{
    if (empty($row['routerId'])) return null;
    $ip = (string)($row['ip'] ?? '');
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || $ip === '0.0.0.0') return null;
    return 'http://'.$ip.'/gatekeeper/index.php';
}

/** Link to the full (or open-only) issue list: on the machine itself when it is another one. */
function unitIssueListUrl(?string $remote, array $localParams, bool $wantAll)
{
    $which = ['issues' => $wantAll ? 'all' : 'open'];
    if ($remote !== null) return $remote.'?'.http_build_query(['f'=>'unitsMore', 'view'=>'all'] + $which);
    return 'index.php?'.http_build_query($localParams + $which);
}

function unitIssueColor($severity)
{
    return $severity === "red" ? "red" : ($severity === "green" ? "green" : "#9a6b00");
}

// The operations agent's findings name firewall and SSH weaknesses. Admins see
// them; others get one row saying how many there are.
function unitIssuesForViewer(array $issues, bool $isAdmin): array
{
    if ($isAdmin) return $issues;
    $shown = array();
    $at = null;
    $findings = array();
    foreach ($issues as $issue) {
        if ($issue['label'] !== 'Operations agent') { $shown[] = $issue; continue; }
        if ($at === null) { $at = count($shown); $shown[] = $issue; }
        $findings[] = $issue['message'];
    }
    if ($at !== null) $shown[$at]['message'] = unitInterventionForViewer($findings, false)[0];
    return $shown;
}

function printUnitIssues($status, $secondsSince, $unitIp = null, ?array $intervention = null, bool $isAdmin = true)
{
    $issues = unitIssuesForViewer(collectUnitIssues($status, $secondsSince, $unitIp, $intervention), $isAdmin);
    print '<h2>Issues</h2>';
    if (!count($issues)) {
        print '<p><b><font color="green">No issues detected.</font></b></p>';
        return;
    }
    print '<table>';
    foreach ($issues as $issue) {
        $color = unitIssueColor($issue["severity"]);
        if (isset($issue['reasons'])) {
            $reasons = $issue['reasons'];
            $label = unitInterventionLabel(count($reasons));
            print '<tr><td><span style="color:'.$color.'">&#9679;</span> '.$label.':</td><td>';
            print implode('<br>', array_map(fn($reason) => htmlspecialchars($reason, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'), $reasons));
            print '</td></tr>';
            continue;
        }
        print '<tr><td><span style="color:'.$color.'">&#9679;</span> '.htmlspecialchars($issue["label"]).'</td><td>'.($issue['label'] === 'Operations agent' ? operationsIssueHtml($issue['message'], $status['operationsAgent'] ?? null) : htmlspecialchars($issue['message'])).'</td></tr>';
    }
    print '</table>';
}

function unitsMore()
{
	/*if (!isAdmin())
	{
		print "You have to login as admin to view this info.";
		return;
	}*/

	$conn = getConnection();
	
	if (!isset($_GET["id"]) || !($_GET["id"]+0))
	{
		require_once("func/units.php");		//To get getNetworkStatusThisComputer()
		$row = getNetworkStatusThisComputer($conn);
	}
	else
	{
		$sql = "select routerId, name, partnerStatusReceived as time, TIMESTAMPDIFF(SECOND, partnerStatusReceived, NOW()) AS seconds_since, inet_ntoa(ip) as ip, status from partnerRouter r join partner p on p.partnerId = r.partnerId where routerId = ?";
		$stmt = $conn->prepare($sql);
		$stmt->bind_param("i", $_GET["id"]);
		$stmt->execute();
		$result = $stmt->get_result(); // get the mysqli result
		if ($result)
			$row = $result->fetch_assoc();
		else
			$row = 0;
	}

	if ($row)
	{
        $serverName = trim((string)($row['name'] ?? ''));
        if ($serverName === '') $serverName = 'Unnamed server';
        print '<h1>'.htmlspecialchars($serverName, ENT_QUOTES, 'UTF-8').'</h1>';
        if (!empty($row['ip']))
            print '<p>'.htmlspecialchars((string)$row['ip'], ENT_QUOTES, 'UTF-8').'</p>';
		$status = $row["status"];
		//$status = '{"ld":"0.00 0.00 0.00","knl":"1","df":"19G 9.8G 8.6G","updates":"3;0","boot":1000000,"cron":1,"mem":"552Mi/1.9Gi","sqlThrds":"3","nett":0,"dmesg":1,"msg":null,"lnk":1,"usr":0,"rsyslog":"log:1,byte:360,log:10,burst:20,prefix:TARASEC_tomato,rsyslog:active,setup:@100.68.181.35","trfc":58,"bootReq":0,"ip":0,"lstUp":885}';

		$status = json_decode($status, true);
        // Read before the issue list is replaced (admin) or hidden (others) below:
        // whatever the red dot in the units list says must also be shown here.
        $intervention = unitInterventionForViewer(unitInterventionReasons($status), (bool)isAdmin());
        $showAllIssues = isAdmin() && (($_GET['issues'] ?? '') === 'all');
        $issuePage = max(0, min(1000000, (int)($_GET['issuePage'] ?? 0)));
        $hasMoreIssues = false;
        if (isAdmin() && is_array($status) && !empty($row['ip'])) {
            $storedIssues = operationsStoredIssues($conn, (string)$row['ip'], $showAllIssues, $issuePage * 64);
            $hasMoreIssues = count($storedIssues) > 64;
            $storedIssues = array_slice($storedIssues, 0, 64);
            if ($storedIssues) {
                $liveIssues = [];
                foreach (($status['operationsAgent']['issues'] ?? []) as $item)
                    if (is_array($item) && isset($item['key'])) $liveIssues[$item['key']] = $item;
                foreach ($storedIssues as &$item)
                    foreach (['status_explanation','verification_needed','last_attempt','maintenance_blockers','maintenance_status'] as $field)
                        if (isset($liveIssues[$item['key']][$field]) && (float)($liveIssues[$item['key']]['checked_at'] ?? 0) >= (float)$item['checked_at'])
                            $item[$field] = $liveIssues[$item['key']][$field];
                unset($item);
                $status['operationsAgent']['issues'] = $storedIssues;
            } else {
                $status['operationsAgent']['issues'] = [];
            }
        }
        if (!isAdmin()) unset($status['operationsAgent']['issues']);
        $nickname = $status['aiAgent']['nickname'] ?? '';
        if (is_string($nickname) && preg_match('/^[A-Za-z][A-Za-z0-9 _-]{2,31}$/D', $nickname)) {
            $sshUrl = 'https://tarasec.org/ops/agent/?'.http_build_query(['node'=>$nickname]);
            print '<p><a href="'.htmlspecialchars($sshUrl, ENT_QUOTES, 'UTF-8').'">Open SSH temporarily for this node</a> — Google sign-in and authenticator approval required.</p>';
        }

        if (isAdmin() && isset($status['operationsAgent'])) {
            $issueParams = ['f'=>'unitsMore', 'view'=>($_GET['view'] ?? 'all')];
            if (!empty($row['routerId'])) $issueParams['id'] = (int)$row['routerId'];
            print '<h2>'.($showAllIssues ? 'All maintenance issues' : 'Open maintenance issues').'</h2>';
            // Another machine's issues link to that machine's own Gatekeeper, where they are settled.
            $remote = unitRemoteGatekeeper($row);
            $listUrl = unitIssueListUrl($remote, $issueParams, !$showAllIssues);
            print '<p><a href="'.htmlspecialchars($listUrl, ENT_QUOTES, 'UTF-8').'">'.($showAllIssues ? 'Show open issues only' : 'Full list of issues, including solved').'</a>'
                .($remote !== null ? ' (on '.htmlspecialchars($serverName, ENT_QUOTES, 'UTF-8').')' : '').'</p>';
            $issueAgent = $status['operationsAgent'];
            if (!$showAllIssues) $issueAgent['issues'] = array_values(array_filter($issueAgent['issues'] ?? [], fn($item)=>($item['status'] ?? '') !== 'solved'));
            print operationsMaintenanceDetails($issueAgent, false, $remote, $remote !== null ? $serverName : null);
            $issueParams['issues'] = $showAllIssues ? 'all' : 'open';
            if ($issuePage > 0) print '<p><a href="index.php?'.htmlspecialchars(http_build_query($issueParams + ['issuePage'=>$issuePage-1]),ENT_QUOTES,'UTF-8').'">Previous issues</a></p>';
            if ($hasMoreIssues) print '<p><a href="index.php?'.htmlspecialchars(http_build_query($issueParams + ['issuePage'=>$issuePage+1]),ENT_QUOTES,'UTF-8').'">Next issues</a></p>';
        }

		// Show the issue summary only when there is something to act on.
		// Healthy units open directly to the complete status list.
		$unitIp = !empty($row['routerId']) ? ($row['ip'] ?? null) : 'local';
		$issues = collectUnitIssues($status, $row["seconds_since"]+0, $unitIp, $intervention);
		if (count($issues))
			printUnitIssues($status, $row["seconds_since"]+0, $unitIp, $intervention, (bool)isAdmin());
		$routerId = isset($row["routerId"]) ? (int)$row["routerId"] : 0;
		$allStatusUrl = "index.php?f=unitsMore".($routerId > 0 ? "&id=".$routerId : "")."&view=all";
		if (count($issues) && (!isset($_GET["view"]) || $_GET["view"] !== "all"))
		{
			print '<h2><a href="'.htmlspecialchars($allStatusUrl, ENT_QUOTES, "UTF-8").'">All status details</a></h2>';
			$conn->close();
			return;
		}
		print "<h2>All status details</h2>";
		print "<table>";

		print '<tr><td>Name</td><td>'.htmlspecialchars($serverName, ENT_QUOTES, 'UTF-8').'</td></tr>';
		$upgrade = taraSecUpgradeView($status);
		print '<tr><td>TaraSec upgrade</td><td>'.htmlspecialchars($upgrade['message'], ENT_QUOTES, 'UTF-8').'</td></tr>';
		unset($status['software'], $status['upgradeNotice']);
		if (array_key_exists('aiAgent', $status)) {
			print '<tr><td>Server manager</td><td>'.agentStatusDetails($status['aiAgent']).'</td></tr>';
			unset($status['aiAgent']);
		}

		if (array_key_exists('operationsAgent', $status)) {
			print '<tr><td>Operations agent</td><td>'.(isAdmin() ? operationsStatusDetails($status['operationsAgent'], false) : adminLoginLink('Log in as admin').' to see the full info.').'</td></tr>';
			unset($status['operationsAgent']);
		}

		$nSecondsSince = $row["seconds_since"]+0;
		print '<tr><td>Reported</td><td>'.($nSecondsSince > 65?'<font color="red">':'').$nSecondsSince.($nSecondsSince > 65?'</font>':'').'</td></tr>';

	//	print '<tr><td>Status</td><td>'.$row["status"].'</td></tr>';
		print '<tr><td>Kernel</td><td>'.getBitStatus($status["knl"]).'</td></tr>';
		unset($status["knl"]);

		print '<tr><td>Taralink</td><td>'.getBitStatus($status["lnk"]).'</td></tr>';
		unset($status["lnk"]);

		print '<tr><td>Cron task</td><td>'.getBitStatus($status["cron"]).'</td></tr>';
		unset($status["cron"]);

		checkPrint($status, "dmesg", "Seconds since dmesg");
		checkPrint($status, "ld", "Load avg");

		print '<tr><td>Memory (used/total)</td><td>'.$status["mem"].'</td></tr>';
		unset($status["mem"]);

		print '<tr><td>Disk free (tot/used/free)</td><td>'.$status["df"].'</td></tr>';
		unset($status["df"]);

		checkPrint($status, "trfc", "Seconds since traffic");
		checkPrint($status, "usr", "Active users");
		checkPrint($status, "msg", "Msg (??)");

		print '<tr><td>Seconds since boot<br>(Not working)</td><td>'.$status["boot"].'</td></tr>';
		unset($status["boot"]);

		print '<tr><td>Internal IP</td><td>'.$status["ip"].'</td></tr>';
		unset($status["ip"]);
		print '<tr><td>Nettmask</td><td>'.$status["nett"].'</td></tr>';
		unset($status["nett"]);

		print '<tr><td>Running SQL threads</td><td>'.(isset($status["sqlThrds"]) ? (int)$status["sqlThrds"] : "Not set (old version)").'</td></tr>';
		unset($status["sqlThrds"]);
		print '<tr><td>Open SQL connections</td><td>'.(isset($status["sqlConns"]) ? (int)$status["sqlConns"] : "Not set (old version)").'</td></tr>';
		unset($status["sqlConns"]);
		checkPrint($status, "sqlActive", "Active SQL thread states");

		//*********** rsyslog ***************** */
		$szRsyslog = $status["rsyslog"];
		$data = [];
		print "<tr><td>rsyslog</td><td><table>";

		foreach (explode(',', $szRsyslog) as $item) {
    		[$key, $value] = explode(':', $item, 2); // limit to 2 in case value contains ':'
    		$data[$key] = $value;
			print '<tr><td>'.$key.'</td><td>'.$value.'</td></tr>';
		}
		print "</table></td></tr>";

		unset($status["rsyslog"]);

		//********** unattended updates ************/
		$szUpdates = $status["updates"];
		$cUpdates = explode(";", $szUpdates);
		$szSecUpdates = ($cUpdates[1]? '<font color="red">'.$cUpdates[1].' security updates</font>':'no security update');
		print "<tr><td>Unattended updates</td><td>$cUpdates[0] regular updates and $szSecUpdates are waiting. ";
		print ($status["bootReq"]?"<font color=\"red\">System requires a boot after updates</font>. ":"");
		print "Last update was ".$status["lstUp"]." seconds ago.";
		unset($status["updates"]);
		unset($status["bootReq"]);
		unset($status["lstUp"]);

		//*********** Services not running ******************/
		print "<tr><td>Services</td><td>";
		if (!isset($status["srvcNtOk"]))
			print "Please upgrade to newest version of tarasec";
		else
		{
			$szServices = $status["srvcNtOk"];
			if (strlen($szServices))
				print 'Services that are not running: <font color="red">'.$szServices.'</font>';
			else
				print "All listed services are running.";

			print "<br>sudo nano tarasec.conf and list additional services to check: SERVICES=list,of,services";
		}
		print "</td><tr>";


		unset($status["srvcNtOk"]);
		

		//************ remaining (unhandled) */

		foreach (array('role' => 'Node role', 'trfcOk' => 'Traffic reporting', 'dmesgOk' => 'Kernel log collection', 'sshListen' => 'Administrative SSH listener', 'cpu' => 'CPU usage', 'cpuWait' => 'CPU I/O wait', 'dbScan' => 'DB scan rate', 'err' => 'System error', 'errSev' => 'Error severity', 'errAge' => 'Error age', 'mailCfg' => 'Mail configured', 'mailRelay' => 'Mail relay', 'mailSend' => 'Mail delivery', 'mailChecked' => 'Mail checked', 'mailErr' => 'Mail error') as $field => $label) {
			if (array_key_exists($field, $status)) {
				print '<tr><td>'.agentStatusEscape($label).'</td><td>'.agentStatusEscape($status[$field] === '' ? 'none' : $status[$field]).'</td></tr>';
				unset($status[$field]);
			}
		}
		if (count($status)) {
			print '<tr><td>Other reported data</td><td><table>';
			foreach ($status as $field => $value)
				print '<tr><td>'.agentStatusEscape($field).'</td><td>'.agentStatusEscape(is_scalar($value) || $value === null ? ($value ?? 'null') : json_encode($value, JSON_INVALID_UTF8_SUBSTITUTE)).'</td></tr>';
			print '</table></td></tr>';
		}

	/*	print '<td>'.sjekk($status["lnk"]).'</td>';
		$szLoad = $status["ld"];
		print '<td>'.$szLoad.'</td>';
		$szMem = $status["mem"];
		print '<td>'.$szMem.'</td>';
		$szDisk = $status["df"];
		print '<td>'.$szDisk.'</td>';
		print '<td><a href="index.php?f=unitsMore&id='.$row["routerId"].'">[More info]</a></td></tr>'; 
	*/

		// The raw report holds everything hidden above, so it is for admins only.
		if (!isAdmin())
			print '<tr><td colspan="2">'.adminLoginLink('Log in as admin').' to see the full JSON.</td></tr>';
		elseif (isset($_GET["json"]))
			print '<tr><td colspan="2"><pre style="white-space:pre-wrap;word-break:break-word">'.htmlspecialchars(json_encode(json_decode($row["status"], true), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), ENT_QUOTES, "UTF-8").'</pre></td></tr>';
		else {
			$jsonUrl = "index.php?f=unitsMore".($routerId > 0 ? "&id=".$routerId : "")."&view=all&json=1";
			print '<tr><td colspan="2"><a href="'.htmlspecialchars($jsonUrl, ENT_QUOTES, "UTF-8").'">See full JSON</a></td></tr>';
		}

		//if (isset($row["len"]) && $row["len"]+0 > 200)	//NOTE! Field is being changed to text so this test will soon be obsolete
		//	print '<tr><td colspan="2"><font color="red">'.$row["len"].' characters of 255 available used for status! Consider switch to text field.</font></td></tr>';

		print "</table>";
		$conn->close();

	}
}
?>

