<?php
// Consent-based phone bots support only audited tag cleanup and one-shot TCP
// connectivity checks from an operator-approved pentest campaign.
ini_set('display_errors', '0');
error_reporting(E_ALL);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
require_once __DIR__ . '/../dbfunc.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function appBotReply(int $status, array $body): never {
    http_response_code($status);
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function isNetbirdAddress(string $ip): bool {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) return false;
    $number = ip2long($ip);
    return $number !== false && (($number & 0xFFC00000) === (ip2long('100.64.0.0') & 0xFFC00000));
}

function appBotUuid(): string {
    $bytes = random_bytes(16);
    $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
    $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
    $hex = bin2hex($bytes);
    return substr($hex,0,8).'-'.substr($hex,8,4).'-'.substr($hex,12,4).'-'.substr($hex,16,4).'-'.substr($hex,20,12);
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') appBotReply(405, ['ok' => false, 'error' => 'post_required']);
$contentLength = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($contentLength > 4096) appBotReply(413, ['ok' => false, 'error' => 'request_too_large']);
$body = json_decode(file_get_contents('php://input') ?: '', true);
if (!is_array($body) || (int)($body['schema_version'] ?? 0) !== 1) {
    appBotReply(400, ['ok' => false, 'error' => 'invalid_request']);
}
$botId = strtolower(trim((string)($body['bot_id'] ?? '')));
$requestId = strtolower(trim((string)($body['request_id'] ?? '')));
$token = (string)($body['token'] ?? '');
$action = strtolower(trim((string)($body['action'] ?? '')));
$commandId = strtolower(trim((string)($body['command_id'] ?? '')));
$commandResult = strtolower(trim((string)($body['command_result'] ?? '')));
$gateway = is_array($body['gateway'] ?? null) ? $body['gateway'] : [];
$gatewayTagging = in_array(($gateway['tagging_status'] ?? ''), ['tagged','untagged'], true)
    ? (string)$gateway['tagging_status'] : 'unknown';
$gatewaySource = in_array(($gateway['report_source'] ?? ''), ['phone','simulator'], true)
    ? (string)$gateway['report_source'] : 'unknown';
$gatewayAddress = trim((string)($gateway['gateway_address'] ?? ''));
$gatewayClientIp = trim((string)($gateway['client_ip'] ?? ''));
if (filter_var($gatewayAddress, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) $gatewayAddress = '';
if (filter_var($gatewayClientIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) $gatewayClientIp = '';
$nicknameValue = $body['nickname'] ?? '';
if (!is_string($nicknameValue)) appBotReply(400, ['ok' => false, 'error' => 'invalid_nickname']);
$nickname = trim($nicknameValue);
$nickname = preg_replace('/[\x00-\x1F\x7F]/u', '', $nickname) ?? '';
if (mb_strlen($nickname, 'UTF-8') > 40) {
    appBotReply(400, ['ok' => false, 'error' => 'nickname_too_long']);
}
$headerRequestId = strtolower(trim((string)($_SERVER['HTTP_X_REQUEST_ID'] ?? '')));
if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $botId) ||
    !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $requestId) ||
    strlen($token) < 48 || strlen($token) > 128 ||
    !in_array($action, ['activate', 'poll', 'deactivate', 'ack'], true)) {
    appBotReply(400, ['ok' => false, 'error' => 'invalid_request']);
}
if ($action === 'ack' &&
    (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $commandId) ||
     !in_array($commandResult, [
         'applied', 'gateway_unavailable', 'gateway_rejected',
         'probe_connected', 'probe_refused', 'probe_timeout', 'probe_failed',
         'probe_skipped_tagged', 'probe_skipped_unknown', 'probe_skipped_gateway_unavailable'
     ], true))) {
    appBotReply(400, ['ok' => false, 'error' => 'invalid_command_ack']);
}
if ($headerRequestId !== '' && !hash_equals($requestId, $headerRequestId)) {
    appBotReply(400, ['ok' => false, 'error' => 'request_id_mismatch']);
}
$serverIp = trim((string)($_SERVER['SERVER_ADDR'] ?? ''));
if (empty($_SERVER['HTTPS']) || strtolower((string)$_SERVER['HTTPS']) === 'off') {
    // Cleartext is supported only when the CCC itself is addressed over NetBird.
    if (!isNetbirdAddress($serverIp)) appBotReply(426, ['ok' => false, 'error' => 'https_required']);
}
$sourceIp = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
if (!filter_var($sourceIp, FILTER_VALIDATE_IP)) appBotReply(400, ['ok' => false, 'error' => 'source_unavailable']);
$sourcePort = (int)($_SERVER['REMOTE_PORT'] ?? 0);
$serverPort = (int)($_SERVER['SERVER_PORT'] ?? 0);
$tagging = 'unknown';

try {
    $db = getConnection();
    $db->set_charset('utf8mb4');
    $db->begin_transaction();
    $tokenHash = hash('sha256', $token, true);

    $stmt = $db->prepare('SELECT tokenHash, active, requestCount FROM appBot WHERE botId=? FOR UPDATE');
    $stmt->bind_param('s', $botId);
    $stmt->execute();
    $registered = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if ($registered === null && $action === 'activate') {
        $insert = $db->prepare('INSERT INTO appBot (botId, nickname, tokenHash, active, activatedAt, lastSeen) VALUES (?, ?, ?, b\'1\', NOW(), NOW())');
        $insert->bind_param('sss', $botId, $nickname, $tokenHash);
        $insert->execute();
        $insert->close();
        $registered = ['tokenHash' => $tokenHash, 'active' => 1, 'requestCount' => 0];
    }
    if ($registered === null || !hash_equals((string)$registered['tokenHash'], $tokenHash)) {
        $db->rollback();
        appBotReply(403, ['ok' => false, 'error' => 'bot_not_enrolled']);
    }
    if (in_array($action, ['poll', 'ack'], true) && (string)$registered['active'] === "\x00") {
        $db->rollback();
        appBotReply(409, ['ok' => false, 'error' => 'bot_inactive']);
    }

    $existingStmt = $db->prepare('SELECT botId, action, taggingStatus,gatewayTaggingStatus,gatewayReportSource,gatewayAddress,gatewayClientIp FROM appBotRequest WHERE requestId=?');
    $existingStmt->bind_param('s', $requestId);
    $existingStmt->execute();
    $existing = $existingStmt->get_result()->fetch_assoc();
    $existingStmt->close();
    if ($existing !== null) {
        if ($existing['botId'] !== $botId || $existing['action'] !== $action) {
            $db->rollback();
            appBotReply(409, ['ok' => false, 'error' => 'request_id_conflict']);
        }
        $db->commit();
        appBotReply(200, [
            'ok' => true, 'request_id' => $requestId, 'request_count' => (int)$registered['requestCount'],
            'source_ip' => $sourceIp, 'tagging_status' => (string)$existing['taggingStatus'],
            'gateway' => [
                'tagging_status' => (string)$existing['gatewayTaggingStatus'],
                'report_source' => (string)$existing['gatewayReportSource'],
                'gateway_address' => $existing['gatewayAddress'],
                'client_ip' => $existing['gatewayClientIp']
            ]
        ]);
    }

    if ($action === 'poll' && $sourcePort > 0 && $serverPort > 0 &&
        filter_var($sourceIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) &&
        filter_var($serverIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $flow = $db->prepare('SELECT tag FROM traffic WHERE ipFrom=INET_ATON(?) AND portFrom=? AND ipTo=INET_ATON(?) AND portTo=? AND (lastSeen >= DATE_SUB(NOW(), INTERVAL 5 MINUTE) OR (lastSeen IS NULL AND created >= DATE_SUB(NOW(), INTERVAL 5 MINUTE))) ORDER BY COALESCE(lastSeen,created) DESC, trafficId DESC LIMIT 1');
        $flow->bind_param('sisi', $sourceIp, $sourcePort, $serverIp, $serverPort);
        $flow->execute();
        $flowRow = $flow->get_result()->fetch_assoc();
        $flow->close();
        if ($flowRow !== null) $tagging = $flowRow['tag'] === null ? 'untagged' : 'tagged';
    }
    if ($action === 'poll' && $gatewayTagging !== 'unknown') $tagging = $gatewayTagging;

    if ($action === 'activate') {
        $update = $db->prepare('UPDATE appBot SET nickname=?, active=b\'1\', activatedAt=NOW(), deactivatedAt=NULL, lastSeen=NOW(), requestCount=requestCount+1 WHERE botId=?');
        $update->bind_param('ss', $nickname, $botId);
    } elseif ($action === 'deactivate') {
        $expire = $db->prepare("UPDATE appBotCommand SET state='expired', result='bot_deactivated', completedAt=NOW() WHERE botId=? AND state IN ('pending','delivered')");
        $expire->bind_param('s', $botId);
        $expire->execute();
        $expire->close();
        $stop = $db->prepare("UPDATE appBotCampaign c JOIN appBotCampaignParticipant p ON p.campaignId=c.campaignId SET c.state='stopped',c.stopReason='bot_deactivated',c.completedAt=NOW(),p.state='stopped',p.result='bot_deactivated',p.completedAt=NOW() WHERE p.botId=? AND p.state IN ('queued','running') AND c.state IN ('queued','running')");
        $stop->bind_param('s', $botId);
        $stop->execute();
        $stop->close();
        $withheld = $db->prepare("UPDATE appBotCampaignParticipant p JOIN appBotCampaign c ON c.campaignId=p.campaignId SET p.state='withheld',p.result='campaign_stopped',p.completedAt=NOW() WHERE p.botId<>? AND p.state='queued' AND c.state='stopped' AND c.stopReason='bot_deactivated' AND c.completedAt>=NOW()-INTERVAL 1 MINUTE");
        $withheld->bind_param('s', $botId);
        $withheld->execute();
        $withheld->close();
        $expireCampaign = $db->prepare("UPDATE appBotCommand cm JOIN appBotCampaign c ON c.campaignId=cm.campaignId SET cm.state='expired',cm.result='campaign_stopped',cm.completedAt=NOW() WHERE cm.state IN ('pending','delivered') AND c.state='stopped' AND c.stopReason='bot_deactivated' AND c.completedAt>=NOW()-INTERVAL 1 MINUTE");
        $expireCampaign->execute();
        $expireCampaign->close();
        $update = $db->prepare('UPDATE appBot SET nickname=?, active=b\'0\', deactivatedAt=NOW(), lastSeen=NOW(), requestCount=requestCount+1 WHERE botId=?');
        $update->bind_param('ss', $nickname, $botId);
    } elseif ($action === 'ack') {
        $commandLookup = $db->prepare("SELECT commandType,campaignId FROM appBotCommand WHERE commandId=? AND botId=? AND state IN ('pending','delivered') AND expiresAt>NOW() FOR UPDATE");
        $commandLookup->bind_param('ss', $commandId, $botId);
        $commandLookup->execute();
        $commandRow = $commandLookup->get_result()->fetch_assoc();
        $commandLookup->close();
        if (!$commandRow) {
            $db->rollback();
            appBotReply(409, ['ok' => false, 'error' => 'command_expired_or_already_completed']);
        }
        $commandType = (string)$commandRow['commandType'];
        $campaignId = (string)($commandRow['campaignId'] ?? '');
        $successfulResults = ['applied','probe_connected'];
        $state = in_array($commandResult, $successfulResults, true) ? 'applied' : 'failed';
        $command = $db->prepare("UPDATE appBotCommand SET state=?, result=?, completedAt=NOW() WHERE commandId=? AND botId=? AND state IN ('pending','delivered') AND expiresAt>NOW()");
        $command->bind_param('ssss', $state, $commandResult, $commandId, $botId);
        $command->execute();
        $acknowledged = $command->affected_rows;
        $command->close();
        if (!$acknowledged) {
            $db->rollback();
            appBotReply(409, ['ok' => false, 'error' => 'command_expired_or_already_completed']);
        }
        if ($commandType === 'tcp_probe' && $campaignId !== '') {
            $participantState = $commandResult === 'probe_connected' ? 'completed' : 'stopped';
            $participant = $db->prepare('UPDATE appBotCampaignParticipant SET state=?,result=?,completedAt=NOW() WHERE campaignId=? AND botId=?');
            $participant->bind_param('ssss', $participantState, $commandResult, $campaignId, $botId);
            $participant->execute();
            $participant->close();
            if ($participantState === 'stopped') {
                $stop = $db->prepare("UPDATE appBotCampaign SET state='stopped',stopReason=?,completedAt=NOW() WHERE campaignId=? AND state IN ('queued','running')");
                $stop->bind_param('ss', $commandResult, $campaignId);
                $stop->execute();
                $stop->close();
                $expire = $db->prepare("UPDATE appBotCommand SET state='expired',result='campaign_stopped',completedAt=NOW() WHERE campaignId=? AND state IN ('pending','delivered')");
                $expire->bind_param('s', $campaignId);
                $expire->execute();
                $expire->close();
                $withheld = $db->prepare("UPDATE appBotCampaignParticipant SET state='withheld',result='campaign_stopped',completedAt=NOW() WHERE campaignId=? AND state='queued'");
                $withheld->bind_param('s', $campaignId);
                $withheld->execute();
                $withheld->close();
            } else {
                $next = $db->prepare("SELECT botId FROM appBotCampaignParticipant WHERE campaignId=? AND state='queued' ORDER BY participantOrder LIMIT 1 FOR UPDATE");
                $next->bind_param('s', $campaignId);
                $next->execute();
                $nextBot = $next->get_result()->fetch_assoc();
                $next->close();
                if ($nextBot) {
                    $nextCommandId = appBotUuid();
                    $insert = $db->prepare("INSERT INTO appBotCommand(commandId,botId,commandType,campaignId,targetIp,targetPort,requestedByUserId,expiresAt) SELECT ?,?, 'tcp_probe',campaignId,targetIp,targetPort,requestedByUserId,expiresAt FROM appBotCampaign WHERE campaignId=? AND state='running' AND expiresAt>NOW()");
                    $nextBotId = (string)$nextBot['botId'];
                    $insert->bind_param('sss', $nextCommandId, $nextBotId, $campaignId);
                    $insert->execute();
                    $inserted = $insert->affected_rows;
                    $insert->close();
                    if ($inserted) {
                        $running = $db->prepare("UPDATE appBotCampaignParticipant SET state='running',commandId=?,startedAt=NOW() WHERE campaignId=? AND botId=? AND state='queued'");
                        $running->bind_param('sss', $nextCommandId, $campaignId, $nextBotId);
                        $running->execute();
                        $running->close();
                    }
                } else {
                    $done = $db->prepare("UPDATE appBotCampaign SET state='completed',completedAt=NOW() WHERE campaignId=? AND state='running'");
                    $done->bind_param('s', $campaignId);
                    $done->execute();
                    $done->close();
                }
            }
        }
        $update = $db->prepare('UPDATE appBot SET nickname=?, lastSeen=NOW(), requestCount=requestCount+1 WHERE botId=?');
        $update->bind_param('ss', $nickname, $botId);
    } else {
        $update = $db->prepare('UPDATE appBot SET nickname=?, lastSeen=NOW(), requestCount=requestCount+1 WHERE botId=?');
        $update->bind_param('ss', $nickname, $botId);
    }
    $update->execute();
    $update->close();
    $commandReply = null;
    if ($action === 'poll') {
        $expireCampaigns = $db->prepare("UPDATE appBotCampaign SET state='expired',stopReason='campaign_expired',completedAt=NOW() WHERE state IN ('queued','running') AND expiresAt<=NOW()");
        $expireCampaigns->execute();
        $expireCampaigns->close();
        $expireCampaignTasks = $db->prepare("UPDATE appBotCommand cm JOIN appBotCampaign c ON c.campaignId=cm.campaignId SET cm.state='expired',cm.result='campaign_expired',cm.completedAt=NOW() WHERE c.state='expired' AND cm.state IN ('pending','delivered')");
        $expireCampaignTasks->execute();
        $expireCampaignTasks->close();
        $expireParticipants = $db->prepare("UPDATE appBotCampaignParticipant p JOIN appBotCampaign c ON c.campaignId=p.campaignId SET p.state='withheld',p.result='campaign_expired',p.completedAt=NOW() WHERE c.state='expired' AND p.state IN ('queued','running')");
        $expireParticipants->execute();
        $expireParticipants->close();
        if ($gatewayTagging !== 'untagged') {
            $reason = $gatewayTagging === 'tagged' ? 'probe_skipped_tagged' : 'probe_skipped_unknown';
            $stop = $db->prepare("UPDATE appBotCampaign c JOIN appBotCampaignParticipant p ON p.campaignId=c.campaignId SET c.state='stopped',c.stopReason=?,c.completedAt=NOW(),p.state='stopped',p.result=?,p.completedAt=NOW() WHERE p.botId=? AND p.state IN ('queued','running') AND c.state IN ('queued','running')");
            $stop->bind_param('sss', $reason, $reason, $botId);
            $stop->execute();
            $stop->close();
            $withheld = $db->prepare("UPDATE appBotCampaignParticipant p JOIN appBotCampaign c ON c.campaignId=p.campaignId SET p.state='withheld',p.result='campaign_stopped',p.completedAt=NOW() WHERE p.botId<>? AND p.state='queued' AND c.state='stopped' AND c.stopReason IN ('probe_skipped_tagged','probe_skipped_unknown') AND c.completedAt>=NOW()-INTERVAL 1 MINUTE");
            $withheld->bind_param('s', $botId);
            $withheld->execute();
            $withheld->close();
            $expireProbe = $db->prepare("UPDATE appBotCommand cm JOIN appBotCampaign c ON c.campaignId=cm.campaignId SET cm.state='expired',cm.result='campaign_stopped',cm.completedAt=NOW() WHERE cm.state IN ('pending','delivered') AND c.state='stopped' AND c.stopReason IN ('probe_skipped_tagged','probe_skipped_unknown') AND c.completedAt>=NOW()-INTERVAL 1 MINUTE");
            $expireProbe->execute();
            $expireProbe->close();
        }
        $expire = $db->prepare("UPDATE appBotCommand SET state='expired', result='command_expired', completedAt=NOW() WHERE botId=? AND state IN ('pending','delivered') AND expiresAt<=NOW()");
        $expire->bind_param('s', $botId);
        $expire->execute();
        $expire->close();
        $next = $db->prepare("SELECT c.commandId,c.commandType,c.campaignId,c.targetIp,c.targetPort FROM appBotCommand c LEFT JOIN appBotCampaign ca ON ca.campaignId=c.campaignId WHERE c.botId=? AND c.state IN ('pending','delivered') AND (c.commandType<>'tcp_probe' OR c.state='pending') AND c.expiresAt>NOW() AND (c.campaignId IS NULL OR ca.state='running') ORDER BY c.created,c.commandId LIMIT 1 FOR UPDATE");
        $next->bind_param('s', $botId);
        $next->execute();
        $pending = $next->get_result()->fetch_assoc();
        $next->close();
        if ($pending) {
            $commandReply = ['id' => (string)$pending['commandId'], 'action' => (string)$pending['commandType']];
            if ((string)$pending['commandType'] === 'tcp_probe') {
                $commandReply['campaign_id'] = (string)$pending['campaignId'];
                $commandReply['target_ip'] = (string)$pending['targetIp'];
                $commandReply['target_port'] = (int)$pending['targetPort'];
            }
            $delivered = $db->prepare("UPDATE appBotCommand SET state='delivered', deliveredAt=COALESCE(deliveredAt,NOW()) WHERE commandId=? AND botId=? AND state='pending'");
            $delivered->bind_param('ss', $pending['commandId'], $botId);
            $delivered->execute();
            $delivered->close();
        }
    }
    $gatewayAddressValue = $gatewayAddress;
    $gatewayClientIpValue = $gatewayClientIp;
    $log = $db->prepare('INSERT INTO appBotRequest (requestId, botId, action, sourceIp, taggingStatus, gatewayTaggingStatus, gatewayReportSource, gatewayAddress, gatewayClientIp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
    $log->bind_param('sssssssss', $requestId, $botId, $action, $sourceIp, $tagging, $gatewayTagging, $gatewaySource, $gatewayAddressValue, $gatewayClientIpValue);
    $log->execute();
    $log->close();
    $countStmt = $db->prepare('SELECT requestCount FROM appBot WHERE botId=?');
    $countStmt->bind_param('s', $botId);
    $countStmt->execute();
    $requestCount = (int)$countStmt->get_result()->fetch_assoc()['requestCount'];
    $countStmt->close();
    $db->commit();
    $db->close();
    appBotReply(200, [
        'ok' => true, 'request_id' => $requestId, 'request_count' => $requestCount,
        'source_ip' => $sourceIp, 'tagging_status' => $tagging,
        'gateway' => [
            'tagging_status' => $gatewayTagging, 'report_source' => $gatewaySource,
            'gateway_address' => $gatewayAddressValue, 'client_ip' => $gatewayClientIpValue
        ],
        'command' => $commandReply
    ]);
} catch (Throwable $error) {
    if (isset($db) && $db instanceof mysqli) {
        try { $db->rollback(); $db->close(); } catch (Throwable $ignored) {}
    }
    error_log('appBot endpoint failed: ' . $error->getMessage());
    appBotReply(503, ['ok' => false, 'error' => 'bot_service_unavailable']);
}
