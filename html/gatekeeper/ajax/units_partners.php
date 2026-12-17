<?php
require_once __DIR__.'/../../script/upgradeNotices.php';
require_once __DIR__.'/../func/unitActivity.php';
require_once __DIR__.'/../func/agentStatusView.php';
require_once __DIR__.'/../func/diskStatusView.php';
require_once __DIR__.'/../func/managedServerView.php';
require_once __DIR__.'/../func/operationsStatusView.php';
error_reporting( E_ALL );
ini_set('display_errors', '1');
ini_set('display_startup_errors', 1); 

$szLib = "XmlCommand.class.php";
if (file_exists($szLib))
	require_once $szLib;	//So that can test call the php file directly for debugging
else
	require_once("../".$szLib);	



function getDot($bOk)
{
	return '<img src="img/'.($bOk?"green":"red").'_dot.png">';
}

function getTitledDot($bOk, $szTitleOk, $szTitleNotOk)
{
	return '<span title="'.($bOk?$szTitleOk:$szTitleNotOk).'"><img src="img/'.($bOk?"green":"red").'_dot.png"></span>';
}

function getWarningDot($title)
{
	return '<span title="'.htmlspecialchars($title, ENT_QUOTES, 'UTF-8').'"><img src="img/yellow_dot.png"></span>';
}

function getDotByInterval($json, $szTag, $nOk, $nError, $szTitleOk, $szTitleWarn, $szTitleError)
{
//	$json = json_decode($status, true);

 /*   echo "<pre>";
    var_dump($szTag);
    var_dump($status);
    var_dump($json);
    var_dump(json_last_error_msg());
    var_dump(isset($json[$szTag]));
    echo "</pre>";
*/


	if (!isset($json[$szTag]))
		return '<span title="Old version. Script not yet checking '.$szTag.'"><img src="img/yellow_dot.png"></span>';

	$nValue = $json[$szTag]+0;
	if ($nValue <= $nOk)
	{
		$szDot = "green";
		$szTitle = $szTitleOk;
	}
	else
		if ($nValue < $nError)
		{
			$szDot = "yellow";
			$szTitle = $szTitleWarn;
		}
		else
		{
			$szDot = "red";
			$szTitle = $szTitleError;
		}

	return '<span title="'.$szTitle.'"><img src="img/'.$szDot.'_dot.png"></span>';
}


function check($json, $field, $ifTrue, $ifFalse)
{
	if (!isset($json[$field]))
		return '<span title="Old version. Scripts is not yet checking &quot;'.$field.'&quot;"><img src="img/yellow_dot.png"></span>';

	return '<span title="'.($json[$field] == "1" ? $ifTrue : $ifFalse).'">'.getDot($json[$field] == "1").'</span>';
}

function getGatewayIP()
{
	//Don't know if we should make this more advanced.. It's printed when this machine has not received status from a partner.
	return "100.68.165.190";//10.100.0.1
}

function getServerStatus($seconds_since, $status, $nId)
{
	if (!isset($status) || !strlen($status))
		return '<a href="http://'.getGatewayIP().'/gatekeeper/index.php?f=demo">Check status on router</a>';

	$missingStatusFields = array();


	//ØT 260720 - enable this...
	//if ($seconds_since+0 > 65)
	//	return '<font color="red">Server is troubled. Better use another. Status: '.$status.'</font>';

	$cTemp = array();
	$cTemp["secSince"] = $seconds_since;

	$szServerStatus = getDotByInterval($cTemp, "secSince", 130, 200, 		//May skip one round because crontasks.pl didn't finish on time.. This is normal, hence 130
					"Receiving status messages",
					"A bit long since received status message. There may be communication problems.", 
					"Not been sending status messages for ".age($seconds_since).". Please inform tech team");

	$json = json_decode($status, true);
	$isGlobalDbServer = (($json["role"] ?? "") === "global_db");
	$na = statusNotApplicable($json);	// fields this server says do not apply: no dot for them


	if (!isset($na["knl"])) {
	$szServerStatus .= check($json, "knl", "tarakernel is running", "tarakernel is NOT running");
	}

	if (!isset($na["lnk"])) {
	$szServerStatus .= check($json, "lnk", "taralink is running", "taralink is NOT running");
	}

	if (!isset($na["cron"])) {
	$szServerStatus .= check($json, "cron", "crontask.pl (perl task) is running", "crontask.pl (perl task) is NOT running");
	}

	if (!isset($na["sshListen"])) {
	$szServerStatus .= check($json, "sshListen", "Administrative SSH is listening", "Administrative SSH is NOT listening");
	}

	if (!isset($na["dmesgOk"])) {
	$nSeconds = $json["dmesg"] ?? null;
	if (isset($json["dmesgOk"])) {
		$dmesgAge = ($nSeconds === null ? "no kernel event recorded" : "last kernel event ".$nSeconds." seconds ago");
		$szServerStatus .= check($json, "dmesgOk",
					"dmesg collection is running; ".$dmesgAge,
					"dmesg collection worker is NOT running");
	} elseif ($isGlobalDbServer) {
		$szServerStatus .= getTitledDot(true, "dmesg ingestion is not required on the global DB server", "");
	} else {
		$szServerStatus .= check($json, "dmesgOk",
					"dmesg collection is running",
					"dmesg collection worker is NOT running");
	}
	}

	if (!isset($na["trfcOk"])) {
	$nSeconds = $json["trfc"] ?? null;
	if (isset($json["trfcOk"])) {
		$trafficAge = ($nSeconds === null ? "no traffic record yet" : "last traffic record ".$nSeconds." seconds ago");
		$szServerStatus .= check($json, "trfcOk",
					"Traffic reporting pipeline is running; ".$trafficAge,
					"Traffic reporting pipeline is NOT running");
	} else {
		$szServerStatus .= check($json, "trfcOk",
					"Traffic reporting pipeline is running",
					"Traffic reporting pipeline is NOT running");
	}
	}

	if (!isset($na["sqlThrds"])) {
	// Running SQL work and total open connections are different signals.
	$szServerStatus .= getDotByInterval($json, "sqlThrds", 12, 25,
					"Normal number of actively running SQL threads",
					"A bit too many SQL threads are actively running",
					"Too many SQL threads are actively running");
	}
	if (!isset($na["sqlConns"])) {
	if (isset($json["sqlConns"]))
		$szServerStatus .= getDotByInterval($json, "sqlConns", 75, 120,
					"Normal number of open SQL connections",
					"Many SQL connections are open, including sleeping connections",
					"Too many SQL connections are open");
	}

	if (!isset($na["bootReq"])) {
	//Boot required and updates
	$cTemp = array();
	$cTemp["bootOk"] = (isset($json["bootReq"]) && ($json["bootReq"]==1) ? 0:1);
	$szServerStatus .= check($cTemp, "bootOk", "boot is not required", "the system requires a boot after upgrading");
	}

	if (!isset($na["updates"])) {
	if (isset($json["updates"]))
	{
		$cTemp = explode(";",$json["updates"]);
		$cUpdates = array();
		$cUpdates["total"] = $cTemp[0];
		$cUpdates["security"] = $cTemp[1];

		$szServerStatus .= getDotByInterval($cUpdates, "total", 15, PHP_INT_MAX,
					$cUpdates["total"]." updates available",
					$cUpdates["total"]." updates available", 
					$cUpdates["total"]." updates available. Review the package backlog.");

		$szServerStatus .= getDotByInterval($cUpdates, "security", 0, PHP_INT_MAX,
					$cUpdates["security"]." security updates available",
					$cUpdates["security"]." security updates available", 
					$cUpdates["security"]." security updates available. Review the package backlog.");
	}
	else
		$missingStatusFields[] = 'updates';
	}

	if (!isset($na["upgrade"])) {
	$upgrade = taraSecUpgradeView(is_array($json) ? $json : []);
	$szServerStatus .= '<span title="'.htmlspecialchars($upgrade['message'], ENT_QUOTES, 'UTF-8').'"><img src="img/'.$upgrade['color'].'_dot.png" alt="TaraSec upgrades"></span>';
	}

	// Keep the two status-dot rows balanced: update counts finish the first row.
	$szServerStatus .= "<br>";
	if (!isset($na["aiAgent"])) {
	if (array_key_exists('aiAgent', $json)) {
		$agentView = agentStatusView($json['aiAgent']);
		$szServerStatus .= '<span title="'.agentStatusEscape('Server manager: '.$agentView['label'].'. '.$agentView['reason']).'"><img src="img/'.$agentView['color'].'_dot.png" alt="Server manager: '.agentStatusEscape($agentView['label']).'"></span>';
	}
	}

	if (!isset($na["lstUp"])) {
	if (isset($json["lstUp"]))
	{
		//Last update run
		$nDays = round($json["lstUp"] / (60*60*24));
		$szServerStatus .= getDotByInterval($json, "lstUp", 60*60*24*7, 60*60*24*30, 
					$nDays." days since update",
					$nDays." days since update. You should run sudo apt update", 
					$nDays." days since update. You should run sudo apt update");
	}
	else
		$missingStatusFields[] = 'lstUp';
	}

	if (!isset($na["ld"])) {
	//Load, disk and memory
	if (isset($json["ld"]))
	{
		$cRes = explode(" ", $json["ld"]);
		unset($cRes[2]);	//Remove 15 minutes load.. present is more interesting than history
		$cpuCount = isset($json["cpuCount"]) && is_numeric($json["cpuCount"])
			? max(1, (int)$json["cpuCount"]) : 1;
		$cMax["max"] = max($cRes) / $cpuCount;
		$szServerStatus .= getDotByInterval($cMax, "max", 0.7, 2, 
					"Server load is ".$cMax["max"]." per CPU. This is normal",
					"Server load is ".$cMax["max"]." per CPU. This is a bit high but may be temporary",
					"Server load is ".$cMax["max"]." per CPU. This is high and should be checked");
	}
	else
		$missingStatusFields[] = 'ld';
	}

	// CPU and database activity are minute averages calculated from cumulative
	// counters, so collecting them does not delay the heartbeat.
	if (!isset($na["cpu"])) {
	if (isset($json["cpu"])) {
		$szServerStatus .= getDotByInterval($json, "cpu", 70, 90,
					"CPU usage is ".$json["cpu"]."%. This is normal",
					"CPU usage is ".$json["cpu"]."%. This should be monitored",
					"CPU usage is ".$json["cpu"]."%. This is high and should be checked");
	} else {
		$szServerStatus .= getTitledDot(false, "N/A", "CPU usage has not been reported by this node");
	}
	}
	if (!isset($na["cpuWait"])) {
	if (isset($json["cpuWait"])) {
		$szServerStatus .= getDotByInterval($json, "cpuWait", 10, 25,
					"CPU I/O wait is ".$json["cpuWait"]."%. This is normal",
					"CPU I/O wait is ".$json["cpuWait"]."%. Storage may be busy",
					"CPU I/O wait is ".$json["cpuWait"]."%. Storage is a bottleneck");
	} else {
		$szServerStatus .= getTitledDot(false, "N/A", "CPU I/O wait has not been reported by this node");
	}
	}
	if (!isset($na["dbScan"])) {
	if (isset($json["dbScan"])) {
		$szServerStatus .= getDotByInterval($json, "dbScan", 100, 1000,
					"This unit's DB session scans ".$json["dbScan"]." rows/second. This is normal",
					"This unit's DB session scans ".$json["dbScan"]." rows/second. Check its query indexes",
					"This unit's DB session scans ".$json["dbScan"]." rows/second. Its queries likely need indexes");
	} else {
		$szServerStatus .= getTitledDot(false, "N/A", "This unit's DB session scan rate has not been reported");
	}
	}

	if (!isset($na["df"])) {
	if (isset($json["df"]))
	{

		$nPercentUsed = diskStatusPercent($json['df']);
		$cMax = array();
		$cMax["max"] = $nPercentUsed;
		$szServerStatus .= getDotByInterval($cMax, "max", min(90, diskStatusThreshold($json)) - 0.001, 90,
					$nPercentUsed."% of disk used. This is normal",
					$nPercentUsed."% of disk used. Automatic disk maintenance threshold reached",
					$nPercentUsed."% of disk used. Consider freeing space or upgrading.");
		//$szServerStatus .= "<br>Disk: $nUsed of $nTotal ($cRes[1]/$cRes[0])<br>";
	}
	else
		$missingStatusFields[] = 'df';
	}

	if (!isset($na["mem"])) {
	//Memory usage
	if (isset($json["mem"]))
	{
		// crontasks.pl sends "used/total" (free -h columns 3 and 2).
		$cRes = explode("/", $json["mem"]);
		$szUsage = $cRes[0]." of ".$cRes[1]." in use";
		//$szMem = str_replace("Gi","000000", $json["mem"]);	//E.g: "mem":"7.2Gi/30Gi"
		//$szMem = str_replace("Mi","000", $szMem);	//If given in M, also change..
		//$cRes = explode("/", $json["mem"]);
		$nUsed = sizeToKB($cRes[0]);
		$nTotal = max(1, sizeToKB($cRes[1] ?? ''));
		$nPercentUsed = round(($nUsed / $nTotal) * 100);
		$cMax = array();
		$cMax["max"] = $nPercentUsed;
		$szServerStatus .= getDotByInterval($cMax, "max", 80, 95, 
					"$nPercentUsed% of memory used ($szUsage). This is normal",
					"$nPercentUsed% of memory used ($szUsage). This should be monitored",
					"$nPercentUsed% of memory used ($szUsage). Consider relieving tasks or upgrading. Used $nUsed of $nTotal.");

	}
	else
		$missingStatusFields[] = 'mem';
	}

	if (!isset($na["rsyslog"])) {
	// Rsyslog forwarding is not applicable to the global DB server, which is
	// the destination for reports rather than a forwarding node.
	if ($isGlobalDbServer)
		$szServerStatus .= getTitledDot(true, "Rsyslog forwarding is not required on the global DB server", "");
	else
	{
		//rsyslog activated. When set up: "log:0,rsyslog:active,setup:@100.68.181.35"
		if (isset($json["rsyslog"]))
		{
			$data = [];
	
			foreach (explode(',', $json["rsyslog"]) as $item) 
			{
			    [$key, $value] = explode(':', $item, 2); // limit to 2 in case value contains ':'
		    	$data[$key] = $value;
			}
			$logApplicable = (($data["log"] ?? "") !== "n/a");
			$bForwardingOk = (!strcmp(($data["rsyslog"] ?? ""), "active") && strlen($data["setup"] ?? ""));
			$bLogOk = (!$logApplicable || ($data["log"] ?? 0) == 1);
			$bOk = ($bForwardingOk && $bLogOk);
	
			$szMainDbServer = "100.68.126.0";
	
			if (strlen($data["setup"] ?? "") && !strstr($data["setup"], $szMainDbServer))
				$szServerStatus .= getWarningDot("Rsyslog is configured, but not to primary DB server: $szMainDbServer");
			else
				$szServerStatus .= $bOk
					? getTitledDot(true,
						($logApplicable ? "Firewall logging and rsyslog forwarding are set up: " : "Rsyslog forwarding is set up; firewall LOG rule is not applicable on this node: ").$data["setup"], '')
					: getWarningDot($logApplicable ? "Firewall logging or rsyslog forwarding is not set up" : "Rsyslog forwarding is not set up");
		}
		else
			$missingStatusFields[] = 'rsyslog';
	}
	}

	if (!isset($na["srvcNtOk"])) {
	//Services
	if (!isset($json["srvcNtOk"])) {
		//$szServerStatus .= getTitledDot(false, "N/A", "Check of services not implemented. Please upgrade tarasec systems");
		$missingStatusFields[] = 'srvcNtOk';
	} else {
		$servicesNotOk = array_values(array_filter(
			array_map('trim', explode(',', $json["srvcNtOk"])),
			function ($service) { return $service !== "" && $service !== "tarasec-gateway.service"; }
		));
		$szServerStatus .= getTitledDot(count($servicesNotOk) == 0,
				"All specified services are running",
				"Services not running: ".implode(',', $servicesNotOk));
	}
	}

	//Maintenance issues that need someone to step in
	if (isset($json["operationsAgent"]["issues"])) {
		$notRunning = array_map('trim', explode(',', (string)($json["srvcNtOk"] ?? '')));
		$intervention = operationsInterventionNeeded($json["operationsAgent"], null, $notRunning);
		$szServerStatus .= getTitledDot(count($intervention) == 0, "No maintenance issue needs intervention",
			htmlspecialchars("Needs intervention: ".implode(' | ', $intervention), ENT_QUOTES, 'UTF-8'));
	}

	// Gateway maintenance uses authenticated hotspot accounting; the generic
	// routed-flow counter is not a required status field for gateway nodes.
	if (!isset($na["usr"]) && ($json["role"] ?? "") !== "gateway") {
	//Active users
	if (isset($json["unitActivity"]["clients"]))
	{
		$szServerStatus .= getDotByInterval($json, "usr", 1, 3, 
					$json["usr"]." routed client active in the last five minutes",
					$json["usr"]." routed clients active in the last five minutes",
					$json["usr"]." routed clients active in the last five minutes. Consider choosing one less congested.");

		//$nActiveUsers = isset($json["usr"])?$json["usr"]:"?";
		//$szServerStatus .= "&nbsp;$nActiveUsers";
	}
	else
		$missingStatusFields[] = 'unitActivity.clients';
	}

	// A special server's own checks (AI, mail, ...), one dot each.
	$szServerStatus .= managedServerDots($json);

	if ($missingStatusFields)
		$szServerStatus .= getWarningDot('Status reporter is missing or has unavailable data for: '.implode(', ', $missingStatusFields));

	//if ($nId)
	return '<a href="index.php?f=unitsMore&id='.$nId.'">'.$szServerStatus.'</a>';
	//else
	//	print $szServerStatus;
}//getServerStatus();

function getNetworkStatusThisComputer($conn)
{
	$szSQL = "select networkStatus as status, TIMESTAMPDIFF(SECOND, networkStatusChecked, NOW()) AS seconds_since, nickname as name, length(networkStatus) as len from setup";
	$conn->query($szSQL) or die(mysql_error());
	$result = $conn->query($szSQL);
	$setupRow = false;

	if ($result)
	{
		if ($result->num_rows > 0) 
			$setupRow = $result->fetch_assoc();
		$result->free();
	}
	return $setupRow;
}


function units_partners()
{

	$conn=getConnection();
	$hotspots = unitActivityHotspotReports($conn);
	if (unitActivityIsAdmin()) {
		CXmlCommand::setInnerHTML("unitActivityOverview", "", unitActivityOverview($conn, $hotspots));
	}

	$setupRow = getNetworkStatusThisComputer($conn);
	$status = getServerStatus($setupRow["seconds_since"], $setupRow["status"], 0);
	
   	//CXmlCommand::addTableRow("dmesgTbl", "top", $nRowId, $cArr, "", $nRowId);//$szHTML)
    CXmlCommand::setInnerHTML("s0", "", $status);//, $cMoreParamsArr = array())
	//CXmlCommand::alert("Er her nå");

	$szWhere = unitActivityIsAdmin() ? "" : "WHERE R.showToAdminsOnly = b'0'";
	$szSQL = "select routerId, name, inet_ntoa(ip) as ip, partnerStatusReceived, status, TIMESTAMPDIFF(SECOND, partnerStatusReceived, NOW()) AS seconds_since from partnerRouter R join partner P on P.partnerId = R.partnerId $szWhere";
	//print "<br>$szSQL<br>";
	$conn->query($szSQL) or die(mysql_error());
	$result = $conn->query($szSQL);

	if ($result->num_rows > 0) 
	{
		while($row = $result->fetch_assoc()) 
		{
			[$status, $reportedAt, $age, $isHotspot] = unitActivityLatestReport(
				$row["status"], $row["partnerStatusReceived"], $row["seconds_since"], $hotspots[$row["ip"]] ?? null
			);
			$szDots = $isHotspot
				? 'Last report: '.htmlspecialchars($reportedAt, ENT_QUOTES, 'UTF-8')
				: getServerStatus($age, $status, $row["routerId"]);
		    CXmlCommand::setInnerHTML("s".$row["routerId"], "", $szDots);//, $cMoreParamsArr = array())

		}
	}
}


?>
