<?php

function pentestProbeTargets(): array
{
	$path = '/etc/tarasec/pentest.conf';
	if (!is_file($path) || is_link($path) || fileowner($path) !== 0 || !is_readable($path)) return [];
	$settings = parse_ini_file($path, false, INI_SCANNER_RAW);
	if (!is_array($settings)) return [];
	$targets = [];
	foreach (explode(',', (string)($settings['PENTEST_PROBE_TARGETS'] ?? '')) as $entry) {
		$entry = trim($entry);
		if (!preg_match('/^(100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]?[0-9])\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]?[0-9])):([0-9]{1,5})$/D', $entry, $match)) continue;
		$port = (int)$match[2];
		if ($port < 1 || $port > 65535) continue;
		$targets[$entry] = ['ip' => $match[1], 'port' => $port];
	}
	return $targets;
}

function pentestBotUuid(): string
{
	$bytes = random_bytes(16);
	$bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
	$bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
	$hex = bin2hex($bytes);
	return substr($hex,0,8).'-'.substr($hex,8,4).'-'.substr($hex,12,4).'-'.substr($hex,16,4).'-'.substr($hex,20,12);
}

function startBotProbeCampaign(string $target, string $issueUrl, int $userId): string
{
	$targets = pentestProbeTargets();
	if (!isset($targets[$target])) return 'That target is not in the root-owned pentest allowlist.';
	if (!preg_match('~^https://github\.com/oyst12rsas/taransvar/issues/[1-9][0-9]*$~D', $issueUrl)) {
		return 'Link the operator-approved pentest issue in the taransvar repository.';
	}
	$db = getConnection();
	$lockName = 'pentest-probe-' . md5($targets[$target]['ip'] . ':' . $targets[$target]['port']);
	$lockStmt = $db->prepare('SELECT GET_LOCK(?,10)');
	$lockStmt->bind_param('s', $lockName);
	$lockStmt->execute();
	$haveLock = (int)$lockStmt->get_result()->fetch_row()[0] === 1;
	$lockStmt->close();
	if (!$haveLock) {
		$db->close();
		return 'Another campaign is being prepared for this target. Try again shortly.';
	}
	try {
		$db->begin_transaction();
		$ip = $targets[$target]['ip'];
		$port = $targets[$target]['port'];
		$activeCampaign = $db->prepare("SELECT COUNT(*) AS n FROM appBotCampaign WHERE targetIp=? AND targetPort=? AND state IN ('queued','running') AND expiresAt>NOW()");
		$activeCampaign->bind_param('si', $ip, $port);
		$activeCampaign->execute();
		$activeCount = (int)$activeCampaign->get_result()->fetch_assoc()['n'];
		$activeCampaign->close();
		if ($activeCount > 0) {
			$db->rollback();
			return 'A campaign is already active for this target.';
		}
		$recent = $db->prepare("SELECT COUNT(*) AS n FROM appBotCommand c JOIN appBotCampaign p ON p.campaignId=c.campaignId WHERE p.targetIp=? AND p.targetPort=? AND c.commandType='tcp_probe' AND c.created>=NOW()-INTERVAL 24 HOUR");
		$recent->bind_param('si', $ip, $port);
		$recent->execute();
		$recentCount = (int)$recent->get_result()->fetch_assoc()['n'];
		$recent->close();
		$available = 3 - $recentCount;
		if ($available <= 0) {
			$db->rollback();
			return 'Daily target probe limit reached (3 attempts per target in 24 hours).';
		}
		$eligible = $db->query("SELECT b.botId FROM appBot b JOIN appBotRequest p ON p.requestId=(SELECT r.requestId FROM appBotRequest r WHERE r.botId=b.botId AND r.action='poll' ORDER BY r.created DESC,r.requestId DESC LIMIT 1) WHERE b.active=b'1' AND b.lastSeen>=NOW()-INTERVAL 45 SECOND AND p.created>=NOW()-INTERVAL 45 SECOND AND p.gatewayTaggingStatus='untagged' AND p.gatewayReportSource IN ('phone','simulator') AND NOT EXISTS (SELECT 1 FROM appBotCommand x WHERE x.botId=b.botId AND x.state IN ('pending','delivered') AND x.expiresAt>NOW()) AND NOT EXISTS (SELECT 1 FROM appBotCommand h WHERE h.botId=b.botId AND h.commandType='tcp_probe' AND h.created>=NOW()-INTERVAL 24 HOUR) AND NOT EXISTS (SELECT 1 FROM appBotCampaignParticipant cp JOIN appBotCampaign cc ON cc.campaignId=cp.campaignId WHERE cp.botId=b.botId AND cp.state IN ('queued','running') AND cc.state IN ('queued','running') AND cc.expiresAt>NOW()) ORDER BY b.lastSeen DESC,b.botId LIMIT 3 FOR UPDATE");
		$bots = $eligible ? $eligible->fetch_all(MYSQLI_ASSOC) : [];
		if ($eligible) $eligible->free();
		$bots = array_slice($bots, 0, min(3, $available));
		if (!$bots) {
			$db->rollback();
			return 'No fresh, untagged, idle bots are eligible. Keep the bot page open on a connected phone and check its gateway status.';
		}
		$campaignId = pentestBotUuid();
		$insertCampaign = $db->prepare("INSERT INTO appBotCampaign(campaignId,issueUrl,targetIp,targetPort,state,requestedByUserId,expiresAt) VALUES(?,?,?,?,'running',?,NOW()+INTERVAL 10 MINUTE)");
		$insertCampaign->bind_param('sssii', $campaignId, $issueUrl, $ip, $port, $userId);
		$insertCampaign->execute();
		$insertCampaign->close();
		$firstBotId = '';
		foreach ($bots as $index => $bot) {
			$botId = (string)$bot['botId'];
			if ($index === 0) $firstBotId = $botId;
			$ordinal = $index + 1;
			$participant = $db->prepare("INSERT INTO appBotCampaignParticipant(campaignId,botId,participantOrder,state) VALUES(?,?,?,'queued')");
			$participant->bind_param('ssi', $campaignId, $botId, $ordinal);
			$participant->execute();
			$participant->close();
		}
		$commandId = pentestBotUuid();
		$task = $db->prepare("INSERT INTO appBotCommand(commandId,botId,commandType,campaignId,targetIp,targetPort,requestedByUserId,expiresAt) SELECT ?,?,'tcp_probe',campaignId,targetIp,targetPort,requestedByUserId,expiresAt FROM appBotCampaign WHERE campaignId=?");
		$task->bind_param('sss', $commandId, $firstBotId, $campaignId);
		$task->execute();
		$task->close();
		$running = $db->prepare("UPDATE appBotCampaignParticipant SET state='running',commandId=?,startedAt=NOW() WHERE campaignId=? AND botId=?");
		$running->bind_param('sss', $commandId, $campaignId, $firstBotId);
		$running->execute();
		$running->close();
		$db->commit();
		return 'One-shot probe campaign '.substr($campaignId,0,8).' queued for '.count($bots).' bot(s). Each bot can make one connection only; the next bot waits for the prior result.';
	} catch (Throwable $error) {
		try { $db->rollback(); } catch (Throwable $ignored) {}
		throw $error;
	} finally {
		$release = $db->prepare('SELECT RELEASE_LOCK(?)');
		$release->bind_param('s', $lockName);
		$release->execute();
		$release->close();
		$db->close();
	}
}

function renderPentestStatus()
{
	$message = '';
	if (empty($_SESSION['pentestBotCsrf'])) $_SESSION['pentestBotCsrf'] = bin2hex(random_bytes(32));
	if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_POST['pentest_action'] ?? '') === 'start_probe_campaign') {
		if (!loggedIn() || !isAdmin()) {
			$message = 'Administrator login required.';
		} elseif (!is_string($_POST['csrf'] ?? null) || !hash_equals($_SESSION['pentestBotCsrf'], $_POST['csrf'])) {
			$message = 'The request token expired. Reload the page and try again.';
		} else {
			try {
				$message = startBotProbeCampaign((string)($_POST['target'] ?? ''), trim((string)($_POST['issue_url'] ?? '')), (int)($_SESSION['userid'] ?? 0));
			} catch (Throwable $error) {
				$message = 'Unable to start the campaign. Check the database migration and bot status.';
			}
		}
	}
	if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_POST['pentest_action'] ?? '') === 'stop_probe_campaign') {
		if (!loggedIn() || !isAdmin()) {
			$message = 'Administrator login required.';
		} elseif (!is_string($_POST['csrf'] ?? null) || !hash_equals($_SESSION['pentestBotCsrf'], $_POST['csrf'])) {
			$message = 'The request token expired. Reload the page and try again.';
		} else {
			$campaignId = strtolower(trim((string)($_POST['campaign_id'] ?? '')));
			if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D', $campaignId)) {
				$message = 'Invalid campaign identity.';
			} else {
				try {
					$stopDb = getConnection();
					$stopDb->begin_transaction();
					$stop = $stopDb->prepare("UPDATE appBotCampaign SET state='stopped',stopReason='operator_stop',completedAt=NOW() WHERE campaignId=? AND state IN ('queued','running')");
					$stop->bind_param('s', $campaignId);
					$stop->execute();
					$changed = $stop->affected_rows;
					$stop->close();
					$expire = $stopDb->prepare("UPDATE appBotCommand SET state='expired',result='campaign_stopped',completedAt=NOW() WHERE campaignId=? AND state IN ('pending','delivered')");
					$expire->bind_param('s', $campaignId);
					$expire->execute();
					$expire->close();
					$participants = $stopDb->prepare("UPDATE appBotCampaignParticipant SET state='withheld',result='operator_stop',completedAt=NOW() WHERE campaignId=? AND state IN ('queued','running')");
					$participants->bind_param('s', $campaignId);
					$participants->execute();
					$participants->close();
					$stopDb->commit();
					$stopDb->close();
					$message = $changed ? 'Campaign stopped; pending bot probes were cancelled.' : 'Campaign was already finished.';
				} catch (Throwable $error) {
					if (isset($stopDb) && $stopDb instanceof mysqli) { try { $stopDb->rollback(); $stopDb->close(); } catch (Throwable $ignored) {} }
					$message = 'Unable to stop the campaign.';
				}
			}
		}
	}
	if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_POST['pentest_action'] ?? '') === 'clear_demo_tag') {
		if (!loggedIn() || !isAdmin()) {
			$message = 'Administrator login required.';
		} elseif (!is_string($_POST['csrf'] ?? null) || !hash_equals($_SESSION['pentestBotCsrf'], $_POST['csrf'])) {
			$message = 'The request token expired. Reload the page and try again.';
		} else {
			$botId = strtolower(trim((string)($_POST['bot_id'] ?? '')));
			if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D', $botId)) {
				$message = 'Invalid bot identity.';
			} else {
				try {
					$commandDb = getConnection();
					$commandDb->begin_transaction();
					$check = $commandDb->prepare("SELECT b.botId FROM appBot b WHERE b.botId=? AND b.active=b'1' AND b.lastSeen>=NOW()-INTERVAL 45 SECOND AND EXISTS (SELECT 1 FROM appBotRequest r WHERE r.requestId=(SELECT latest.requestId FROM appBotRequest latest WHERE latest.botId=b.botId AND latest.action='poll' ORDER BY latest.created DESC,latest.requestId DESC LIMIT 1) AND r.gatewayTaggingStatus='tagged' AND r.created>=NOW()-INTERVAL 45 SECOND) FOR UPDATE");
					$check->bind_param('s', $botId);
					$check->execute();
					$eligible = (bool)$check->get_result()->fetch_assoc();
					$check->close();
					if (!$eligible) {
						$commandDb->rollback();
						$message = 'This bot is not actively polling with a fresh tagged observation.';
					} else {
						$pending = $commandDb->prepare("SELECT commandId FROM appBotCommand WHERE botId=? AND state IN ('pending','delivered') AND expiresAt>NOW() LIMIT 1 FOR UPDATE");
						$pending->bind_param('s', $botId);
						$pending->execute();
						$hasPending = (bool)$pending->get_result()->fetch_assoc();
						$pending->close();
						if ($hasPending) {
							$commandDb->rollback();
							$message = 'A bot command is already waiting for acknowledgement.';
						} else {
							$uuidBytes = random_bytes(16);
							$uuidBytes[6] = chr((ord($uuidBytes[6]) & 0x0f) | 0x40);
							$uuidBytes[8] = chr((ord($uuidBytes[8]) & 0x3f) | 0x80);
							$uuidHex = bin2hex($uuidBytes);
							$commandId = substr($uuidHex,0,8).'-'.substr($uuidHex,8,4).'-'.substr($uuidHex,12,4).'-'.substr($uuidHex,16,4).'-'.substr($uuidHex,20,12);
							$userId = (int)($_SESSION['userid'] ?? 0);
							$insert = $commandDb->prepare("INSERT INTO appBotCommand(commandId,botId,requestedByUserId,expiresAt) VALUES(?,?,?,NOW()+INTERVAL 10 MINUTE)");
							$insert->bind_param('ssi', $commandId, $botId, $userId);
							$insert->execute();
							$insert->close();
							$commandDb->commit();
							$message = 'Clear-test-tag command queued for this active bot. It expires in 10 minutes.';
						}
					}
					$commandDb->close();
				} catch (Throwable $error) {
					if (isset($commandDb) && $commandDb instanceof mysqli) { try { $commandDb->rollback(); $commandDb->close(); } catch (Throwable $ignored) {} }
					$message = 'Unable to queue the bot command. Check that the CCC database is upgraded.';
				}
			}
		}
	}
	print '<section class="tarasec-pentest-status" aria-labelledby="tarasec-pentest-title">';
	print '<h2 id="tarasec-pentest-title">Pentest status</h2>';
	print '<p>Phone bots report their own Wi-Fi gateway tag state. A one-shot campaign makes one bare TCP connection per bot, sequentially, to an exact root-configured test target. It sends no login, password, payload or retry. A fresh tagged, unverified or disconnected bot stops the campaign. Each target and bot is capped at three and one probe respectively per 24 hours. The campaign must link an operator-approved issue. A fresh tagged bot can separately receive a command to clear only its own active demo/test tag; genuine findings remain intact. <a href="https://github.com/oyst12rsas/taransvar/blob/main/docs/PENETRATION_TESTING.md">Pentest plan</a>.</p>';
	if ($message !== '') print '<p role="status">' . htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . '</p>';
	try {
		$conn = getConnection();
		$conn->query("UPDATE appBotCommand SET state='expired', result='command_expired', completedAt=NOW() WHERE state IN ('pending','delivered') AND expiresAt<=NOW()");
		$conn->query("UPDATE appBotCampaign SET state='expired',stopReason='campaign_expired',completedAt=NOW() WHERE state IN ('queued','running') AND expiresAt<=NOW()");
		$conn->query("UPDATE appBotCampaignParticipant p JOIN appBotCampaign c ON c.campaignId=p.campaignId SET p.state='withheld',p.result='campaign_expired',p.completedAt=NOW() WHERE p.state IN ('queued','running') AND c.state='expired'");
		$sql = "SELECT b.botId, b.nickname, CAST(b.active AS UNSIGNED) AS active, b.requestCount, p.created AS pollCreated, " .
			"TIMESTAMPDIFF(SECOND,p.created,NOW()) AS pollAgeSeconds, p.requestId, p.sourceIp, " .
			"p.gatewayTaggingStatus, p.gatewayReportSource, p.gatewayAddress, p.gatewayClientIp, c.state commandState, c.result commandResult, c.created commandCreated, c.requestedByUserId commandBy " .
			"FROM appBot b LEFT JOIN appBotRequest p ON p.requestId=(" .
			"SELECT r.requestId FROM appBotRequest r WHERE r.botId=b.botId AND r.action='poll' " .
			"ORDER BY r.created DESC,r.requestId DESC LIMIT 1) " .
			"LEFT JOIN appBotCommand c ON c.commandId=(SELECT x.commandId FROM appBotCommand x WHERE x.botId=b.botId ORDER BY x.created DESC,x.commandId DESC LIMIT 1) " .
			"ORDER BY b.lastSeen DESC LIMIT 20";
		$result = $conn->query($sql);
		$bots = $result ? $result->fetch_all(MYSQLI_ASSOC) : [];
		if ($result) $result->free();
		if (!$bots) {
			print '<p>No phone test bots have enrolled. Enable one from the app Setup page.</p>';
		} else {
			print '<table><thead><tr><th>Bot</th><th>State</th><th>Requests</th><th>Last poll</th><th>CCC source</th><th>Phone gateway/client</th><th>Gateway tagging</th><th>Request ID</th><th>CCC action</th></tr></thead><tbody>';
			foreach ($bots as $bot) {
				$age = $bot['pollAgeSeconds'] === null ? null : max(0, (int)$bot['pollAgeSeconds']);
				if (!(int)$bot['active']) $state = 'Off';
				elseif ($age === null) $state = 'Enabled; waiting for first poll';
				elseif ($age <= 45) $state = 'Polling';
				else $state = 'Enabled; no recent poll';
				$lastPoll = $bot['pollCreated'] ? htmlspecialchars((string)$bot['pollCreated'], ENT_QUOTES, 'UTF-8') : '—';
				if ($age !== null && $bot['pollCreated']) $lastPoll .= ' (' . (int)$age . 's ago)';
				$source = $bot['sourceIp'] ? htmlspecialchars((string)$bot['sourceIp'], ENT_QUOTES, 'UTF-8') : '—';
				$gateway = trim((string)($bot['gatewayReportSource'] ?? 'unknown')) . ' · ' . trim((string)($bot['gatewayAddress'] ?? '')) . ' / ' . trim((string)($bot['gatewayClientIp'] ?? ''));
				$gateway = trim($gateway, ' /');
				$gateway = $gateway !== '' ? htmlspecialchars($gateway, ENT_QUOTES, 'UTF-8') : '—';
				$tagging = htmlspecialchars((string)($bot['gatewayTaggingStatus'] ?? 'unknown'), ENT_QUOTES, 'UTF-8');
				$requestId = $bot['requestId'] ? '<code>' . htmlspecialchars((string)$bot['requestId'], ENT_QUOTES, 'UTF-8') . '</code>' : '—';
				$botId = htmlspecialchars(substr((string)$bot['botId'], 0, 8), ENT_QUOTES, 'UTF-8');
				$nickname = trim((string)($bot['nickname'] ?? ''));
				$botName = $nickname !== '' ? htmlspecialchars($nickname, ENT_QUOTES, 'UTF-8') : $botId;
				$commandState = trim((string)($bot['commandState'] ?? ''));
				$commandText = $commandState !== ''
					? htmlspecialchars($commandState . ((string)($bot['commandResult'] ?? '') !== '' ? ': ' . (string)$bot['commandResult'] : '') .
						' · by admin ' . (int)($bot['commandBy'] ?? 0) . ' · ' . (string)($bot['commandCreated'] ?? ''), ENT_QUOTES, 'UTF-8')
					: '—';
				$commandControl = '—';
				if ((int)$bot['active'] && $age !== null && $age <= 45 && (string)($bot['gatewayTaggingStatus'] ?? '') === 'tagged' && !in_array($commandState, ['pending', 'delivered'], true)) {
					$commandControl = '<form method="post" action="index.php?f=main"><input type="hidden" name="pentest_action" value="clear_demo_tag"><input type="hidden" name="bot_id" value="' . htmlspecialchars((string)$bot['botId'], ENT_QUOTES, 'UTF-8') . '"><input type="hidden" name="csrf" value="' . htmlspecialchars($_SESSION['pentestBotCsrf'], ENT_QUOTES, 'UTF-8') . '"><button onclick="return confirm(\'Ask this active test bot to clear only its own demo/test tag? Genuine security findings will remain.\')">Clear test tag</button></form>';
				} elseif (in_array($commandState, ['pending', 'delivered'], true)) {
					$commandControl = 'Waiting for the app bot to confirm';
				}
				print '<tr><td>' . $botName . '</td><td>' . htmlspecialchars($state, ENT_QUOTES, 'UTF-8') . '</td>' .
					'<td>' . (int)$bot['requestCount'] . '</td><td>' . $lastPoll . '</td><td>' . $source . '</td><td>' . $gateway . '</td>' .
					'<td>' . $tagging . '</td><td>' . $requestId . '</td><td>' . $commandText . '<br>' . $commandControl . '</td></tr>';
			}
			print '</tbody></table>';
		}
		$targets = pentestProbeTargets();
		if (loggedIn() && isAdmin() && $targets) {
			print '<h3>Start a bounded connectivity campaign</h3><p>Only untagged bots that polled in the last 45 seconds are eligible. The bots run one at a time; any non-verifying result stops the remaining bots.</p>';
			print '<form method="post" action="index.php?f=main"><input type="hidden" name="pentest_action" value="start_probe_campaign"><input type="hidden" name="csrf" value="' . htmlspecialchars($_SESSION['pentestBotCsrf'], ENT_QUOTES, 'UTF-8') . '"><label>Allowlisted test target <select name="target" required>';
			foreach ($targets as $key => $value) print '<option value="' . htmlspecialchars($key, ENT_QUOTES, 'UTF-8') . '">' . htmlspecialchars($key, ENT_QUOTES, 'UTF-8') . '</option>';
			print '</select></label> <label>Approved pentest issue <input name="issue_url" type="url" required pattern="https://github\\.com/oyst12rsas/taransvar/issues/[0-9]+" size="60" placeholder="https://github.com/oyst12rsas/taransvar/issues/123"></label> <button onclick="return confirm(\'Start at most one connection per eligible bot, with no authentication or retries?\')">Start one-shot campaign</button></form>';
		} elseif (loggedIn() && isAdmin()) {
			print '<p>One-shot probes are disabled. Add exact NetBird IPv4:port targets to root-owned <code>/etc/tarasec/pentest.conf</code> under <code>PENTEST_PROBE_TARGETS</code>; leave it empty to disable campaigns. Use only a dedicated honeypot/test listener, never a real management SSH listener.</p>';
		}
		$campaignSql = "SELECT c.campaignId,c.issueUrl,c.targetIp,c.targetPort,c.state,c.stopReason,c.created,c.completedAt, " .
			"GROUP_CONCAT(CONCAT(COALESCE(NULLIF(b.nickname,''),LEFT(b.botId,8)),': ',p.state,IF(p.result='', '', CONCAT(' (',p.result,')'))) ORDER BY p.participantOrder SEPARATOR '; ') AS participants " .
			"FROM appBotCampaign c LEFT JOIN appBotCampaignParticipant p ON p.campaignId=c.campaignId LEFT JOIN appBot b ON b.botId=p.botId " .
			"GROUP BY c.campaignId ORDER BY c.created DESC LIMIT 5";
		$campaignResult = $conn->query($campaignSql);
		$campaigns = $campaignResult ? $campaignResult->fetch_all(MYSQLI_ASSOC) : [];
		if ($campaignResult) $campaignResult->free();
		if ($campaigns) {
			print '<h3>Recent campaigns</h3><table><thead><tr><th>Started</th><th>Target</th><th>State</th><th>Bots</th><th>Issue</th><th>Action</th></tr></thead><tbody>';
			foreach ($campaigns as $campaign) {
				$campaignId = htmlspecialchars((string)$campaign['campaignId'], ENT_QUOTES, 'UTF-8');
				$issue = htmlspecialchars((string)$campaign['issueUrl'], ENT_QUOTES, 'UTF-8');
				$stateText = (string)$campaign['state'] . ((string)$campaign['stopReason'] !== '' ? ' · ' . (string)$campaign['stopReason'] : '');
				$stopControl = in_array((string)$campaign['state'], ['queued','running'], true)
					? '<form method="post" action="index.php?f=main"><input type="hidden" name="pentest_action" value="stop_probe_campaign"><input type="hidden" name="campaign_id" value="' . $campaignId . '"><input type="hidden" name="csrf" value="' . htmlspecialchars($_SESSION['pentestBotCsrf'], ENT_QUOTES, 'UTF-8') . '"><button>Stop</button></form>'
					: '—';
				print '<tr><td>' . htmlspecialchars((string)$campaign['created'], ENT_QUOTES, 'UTF-8') . '</td><td>' . htmlspecialchars($campaign['targetIp'] . ':' . $campaign['targetPort'], ENT_QUOTES, 'UTF-8') . '</td><td>' . htmlspecialchars($stateText, ENT_QUOTES, 'UTF-8') . '</td><td>' . htmlspecialchars((string)($campaign['participants'] ?? ''), ENT_QUOTES, 'UTF-8') . '</td><td><a href="' . $issue . '">issue</a></td><td>' . $stopControl . '</td></tr>';
			}
			print '</tbody></table>';
		}
		$conn->close();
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

