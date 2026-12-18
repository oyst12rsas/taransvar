<?php

function renderPentestStatus()
{
	$message = '';
	if (empty($_SESSION['pentestBotCsrf'])) $_SESSION['pentestBotCsrf'] = bin2hex(random_bytes(32));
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
					$check = $commandDb->prepare("SELECT b.botId FROM appBot b WHERE b.botId=? AND b.active=b'1' AND b.lastSeen>=NOW()-INTERVAL 45 SECOND AND EXISTS (SELECT 1 FROM appBotRequest r WHERE r.requestId=(SELECT latest.requestId FROM appBotRequest latest WHERE latest.botId=b.botId AND latest.action='poll' ORDER BY latest.created DESC,latest.requestId DESC LIMIT 1) AND r.taggingStatus='tagged' AND r.created>=NOW()-INTERVAL 45 SECOND) FOR UPDATE");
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
	print '<p>Phone bot connectivity and observed gateway tagging. A fresh tagged test bot can receive a command to clear only its own active demo/test tag on the connected gateway. Genuine security findings are left intact. Commands expire after 10 minutes and record the administrator and result. Campaign pass/fail is tracked in the <a href="https://github.com/oyst12rsas/taransvar/blob/main/docs/PENETRATION_TESTING.md">pentest plan and campaign issues</a>.</p>';
	if ($message !== '') print '<p role="status">' . htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . '</p>';
	try {
		$conn = getConnection();
		$conn->query("UPDATE appBotCommand SET state='expired', result='command_expired', completedAt=NOW() WHERE state IN ('pending','delivered') AND expiresAt<=NOW()");
		$sql = "SELECT b.botId, b.nickname, CAST(b.active AS UNSIGNED) AS active, b.requestCount, p.created AS pollCreated, " .
			"TIMESTAMPDIFF(SECOND,p.created,NOW()) AS pollAgeSeconds, p.requestId, p.sourceIp, " .
			"p.taggingStatus, c.state commandState, c.result commandResult, c.created commandCreated, c.requestedByUserId commandBy " .
			"FROM appBot b LEFT JOIN appBotRequest p ON p.requestId=(" .
			"SELECT r.requestId FROM appBotRequest r WHERE r.botId=b.botId AND r.action='poll' " .
			"ORDER BY r.created DESC,r.requestId DESC LIMIT 1) " .
			"LEFT JOIN appBotCommand c ON c.commandId=(SELECT x.commandId FROM appBotCommand x WHERE x.botId=b.botId ORDER BY x.created DESC,x.commandId DESC LIMIT 1) " .
			"ORDER BY b.lastSeen DESC LIMIT 20";
		$result = $conn->query($sql);
		$bots = $result ? $result->fetch_all(MYSQLI_ASSOC) : [];
		if ($result) $result->free();
		$conn->close();
		if (!$bots) {
			print '<p>No phone test bots have enrolled. Enable one from the app Setup page.</p>';
		} else {
			print '<table><thead><tr><th>Bot</th><th>State</th><th>Requests</th><th>Last poll</th><th>Observed source</th><th>Gateway tagging</th><th>Request ID</th><th>CCC action</th></tr></thead><tbody>';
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
				$commandState = trim((string)($bot['commandState'] ?? ''));
				$commandText = $commandState !== ''
					? htmlspecialchars($commandState . ((string)($bot['commandResult'] ?? '') !== '' ? ': ' . (string)$bot['commandResult'] : '') .
						' · by admin ' . (int)($bot['commandBy'] ?? 0) . ' · ' . (string)($bot['commandCreated'] ?? ''), ENT_QUOTES, 'UTF-8')
					: '—';
				$commandControl = '—';
				if ((int)$bot['active'] && $age !== null && $age <= 45 && (string)($bot['taggingStatus'] ?? '') === 'tagged' && !in_array($commandState, ['pending', 'delivered'], true)) {
					$commandControl = '<form method="post" action="index.php?f=main"><input type="hidden" name="pentest_action" value="clear_demo_tag"><input type="hidden" name="bot_id" value="' . htmlspecialchars((string)$bot['botId'], ENT_QUOTES, 'UTF-8') . '"><input type="hidden" name="csrf" value="' . htmlspecialchars($_SESSION['pentestBotCsrf'], ENT_QUOTES, 'UTF-8') . '"><button onclick="return confirm(\'Ask this active test bot to clear only its own demo/test tag? Genuine security findings will remain.\')">Clear test tag</button></form>';
				} elseif (in_array($commandState, ['pending', 'delivered'], true)) {
					$commandControl = 'Waiting for the app bot to confirm';
				}
				print '<tr><td>' . $botName . '</td><td>' . htmlspecialchars($state, ENT_QUOTES, 'UTF-8') . '</td>' .
					'<td>' . (int)$bot['requestCount'] . '</td><td>' . $lastPoll . '</td><td>' . $source . '</td>' .
					'<td>' . $tagging . '</td><td>' . $requestId . '</td><td>' . $commandText . '<br>' . $commandControl . '</td></tr>';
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

