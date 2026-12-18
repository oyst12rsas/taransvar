<?php

function renderPentestStatus()
{
	print '<section class="tarasec-pentest-status" aria-labelledby="tarasec-pentest-title">';
	print '<h2 id="tarasec-pentest-title">Pentest status</h2>';
	print '<p>Phone bot connectivity and observed gateway tagging. Campaign pass/fail is tracked in the <a href="https://github.com/oyst12rsas/taransvar/blob/main/docs/PENETRATION_TESTING.md">pentest plan and campaign issues</a>.</p>';
	try {
		$conn = getConnection();
		$sql = "SELECT b.botId, b.nickname, CAST(b.active AS UNSIGNED) AS active, b.requestCount, p.created AS pollCreated, " .
			"TIMESTAMPDIFF(SECOND,p.created,NOW()) AS pollAgeSeconds, p.requestId, p.sourceIp, " .
			"p.taggingStatus " .
			"FROM appBot b LEFT JOIN appBotRequest p ON p.requestId=(" .
			"SELECT r.requestId FROM appBotRequest r WHERE r.botId=b.botId AND r.action='poll' " .
			"ORDER BY r.created DESC,r.requestId DESC LIMIT 1) ORDER BY b.lastSeen DESC LIMIT 20";
		$result = $conn->query($sql);
		$bots = $result ? $result->fetch_all(MYSQLI_ASSOC) : [];
		if ($result) $result->free();
		$conn->close();
		if (!$bots) {
			print '<p>No phone test bots have enrolled. Enable one from the app Setup page.</p>';
		} else {
			print '<table><thead><tr><th>Bot</th><th>State</th><th>Requests</th><th>Last poll</th><th>Observed source</th><th>Gateway tagging</th><th>Request ID</th></tr></thead><tbody>';
			foreach ($bots as $bot) {
				$age = $bot['pollAgeSeconds'] === null ? null : max(0, (int)$bot['pollAgeSeconds']);
				if (!(int)$bot['active']) $state = 'Off';
				elseif ($age === null) $state = 'Enabled; waiting for first poll';
				elseif ($age <= 45) $state = 'Polling';
				else $state = 'Enabled; no recent poll';
				$lastPoll = $bot['pollCreated'] ? htmlspecialchars((string)$bot['pollCreated'], ENT_QUOTES, 'UTF-8') : '—';
				if ($age !== null && $bot['pollCreated']) $lastPoll .= ' (' . (int)$age . 's ago)';
				$source = $bot['sourceIp'] ? htmlspecialchars((string)$bot['sourceIp'], ENT_QUOTES, 'UTF-8') : '—';
				$tagging = $bot['taggingStatus'] ? htmlspecialchars((string)$bot['taggingStatus'], ENT_QUOTES, 'UTF-8') : 'unknown';
				$requestId = $bot['requestId'] ? '<code>' . htmlspecialchars((string)$bot['requestId'], ENT_QUOTES, 'UTF-8') . '</code>' : '—';
				$botId = htmlspecialchars(substr((string)$bot['botId'], 0, 8), ENT_QUOTES, 'UTF-8');
				$nickname = trim((string)($bot['nickname'] ?? ''));
				$botName = $nickname !== '' ? htmlspecialchars($nickname, ENT_QUOTES, 'UTF-8') : $botId;
				print '<tr><td>' . $botName . '</td><td>' . htmlspecialchars($state, ENT_QUOTES, 'UTF-8') . '</td>' .
					'<td>' . (int)$bot['requestCount'] . '</td><td>' . $lastPoll . '</td><td>' . $source . '</td>' .
					'<td>' . $tagging . '</td><td>' . $requestId . '</td></tr>';
			}
			print '</tbody></table>';
		}
	} catch (Throwable $error) {
		print '<p>Pentest bot status is unavailable. Upgrade the CCC to install the bot status tables.</p>';
	}
	print '</section>';
}

function pentestCccEnabled(): bool
{
	$path = '/etc/tarasec/pentest.conf';
	if (!is_readable($path)) return false;
	$settings = parse_ini_file($path, false, INI_SCANNER_RAW);
	if (!is_array($settings)) return false;
	return in_array(strtolower(trim((string)($settings['PENTEST_CCC'] ?? ''))),
		['1', 'yes', 'true', 'on'], true);
}

function main()
{
	global $setupRow;
	if (!isset($setupRow))
	{
		print "**** ERROR ***** Couldn't check if db server";
		return;
	}

	// Keep Home focused on operational information. Demo activity belongs under
	// the existing top-level Demo menu choice.
	$bIsDbServer = ((int)$setupRow['isDbServer'] === 1);
	if ($bIsDbServer)
	{
		require_once("func/dbServer.php");
		dbServer();
	}

	// Show only this server's status on Home. Units owns the network-wide list.
	if (isAdmin()) {
		print '<h2>This computer</h2>';
		if ((int)($setupRow['isGlobalDbServer'] ?? 0) === 1 || pentestCccEnabled()) renderPentestStatus();
        if ($bIsDbServer) {
            print '<p><a href="index.php?f=partnerObservation">Partner observation and alarms</a></p>';
            try {
                $alarmDb=getConnection();
                $alarm=$alarmDb->query("SELECT COUNT(*) n FROM partnerObservation WHERE status='alarm' AND created>DATE_SUB(NOW(),INTERVAL 1 DAY)")->fetch_assoc();
                if ((int)$alarm['n']>0) print '<p><a href="index.php?f=partnerObservation"><img src="img/red_dot.png" alt="Alarm"> Partner tagging alarms require review</a></p>';
                $alarmDb->close();
            } catch(Throwable $e) {}
        }
		print '<p><a href="index.php?f=aiStatus">AI status report</a> · <a href="https://tarasec.org/ops/agent/">Agent approvals</a> · <a href="index.php?f=units">All units</a></p>';
		require_once 'ajax/units_partners.php';
		require_once 'func/unitsMore.php';
		$conn = getConnection();
		$result = $conn->query('SELECT networkStatus AS status, TIMESTAMPDIFF(SECOND, networkStatusChecked, NOW()) AS seconds_since FROM setup LIMIT 1');
		$local = $result ? $result->fetch_assoc() : null;
		if ($result) $result->free();
		$conn->close();
		if ($local && is_string($local['status']) && $local['status'] !== '') {
			$age = (int)$local['seconds_since'];
			print '<table><tr><td><a href="index.php?f=unitsMore">Status details</a></td><td>'.getServerStatus($age, $local['status'], 0).'</td></tr></table>';
			$status = json_decode($local['status'], true);
			if (is_array($status) && count(collectUnitIssues($status, $age, 'local')))
				printUnitIssues($status, $age, 'local');
		} else {
			print '<p><a href="index.php?f=unitsMore"><img src="img/yellow_dot.png" alt="Status unavailable"> Status unavailable for this computer</a></p>';
		}
	}

	// Administrators can see recent manager requests on Home, including
	// completed requests, so approval results remain visible.
	if (isAdmin())
	{
		$conn = getConnection();
		$result = $conn->query("SELECT COUNT(*) AS total FROM managerRequest");
		$row = $result ? $result->fetch_assoc() : null;
		$total = $row ? (int)$row['total'] : 0;
		if ($result) $result->free();
		$conn->close();

		if ($total > 0)
		{
			require_once("func/managerApprovals.php");
			managerApprovals();
		}
	}
}

?>

