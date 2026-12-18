<?php
// Consent-based phone bot presence and one narrowly scoped CCC command:
// clear the active DEMO tag on this bot's own connected gateway unit.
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
     !in_array($commandResult, ['applied', 'gateway_unavailable', 'gateway_rejected'], true))) {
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

    $existingStmt = $db->prepare('SELECT botId, action, taggingStatus FROM appBotRequest WHERE requestId=?');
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
            'source_ip' => $sourceIp, 'tagging_status' => (string)$existing['taggingStatus']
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

    if ($action === 'activate') {
        $update = $db->prepare('UPDATE appBot SET nickname=?, active=b\'1\', activatedAt=NOW(), deactivatedAt=NULL, lastSeen=NOW(), requestCount=requestCount+1 WHERE botId=?');
        $update->bind_param('ss', $nickname, $botId);
    } elseif ($action === 'deactivate') {
        $expire = $db->prepare("UPDATE appBotCommand SET state='expired', result='bot_deactivated', completedAt=NOW() WHERE botId=? AND state IN ('pending','delivered')");
        $expire->bind_param('s', $botId);
        $expire->execute();
        $expire->close();
        $update = $db->prepare('UPDATE appBot SET nickname=?, active=b\'0\', deactivatedAt=NOW(), lastSeen=NOW(), requestCount=requestCount+1 WHERE botId=?');
        $update->bind_param('ss', $nickname, $botId);
    } elseif ($action === 'ack') {
        $command = $db->prepare("UPDATE appBotCommand SET state=?, result=?, completedAt=NOW() WHERE commandId=? AND botId=? AND state IN ('pending','delivered') AND expiresAt>NOW()");
        $state = $commandResult === 'applied' ? 'applied' : 'failed';
        $command->bind_param('ssss', $state, $commandResult, $commandId, $botId);
        $command->execute();
        $acknowledged = $command->affected_rows;
        $command->close();
        if (!$acknowledged) {
            $db->rollback();
            appBotReply(409, ['ok' => false, 'error' => 'command_expired_or_already_completed']);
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
        $expire = $db->prepare("UPDATE appBotCommand SET state='expired', result='command_expired', completedAt=NOW() WHERE botId=? AND state IN ('pending','delivered') AND expiresAt<=NOW()");
        $expire->bind_param('s', $botId);
        $expire->execute();
        $expire->close();
        $next = $db->prepare("SELECT commandId FROM appBotCommand WHERE botId=? AND state IN ('pending','delivered') AND expiresAt>NOW() ORDER BY created,commandId LIMIT 1 FOR UPDATE");
        $next->bind_param('s', $botId);
        $next->execute();
        $pending = $next->get_result()->fetch_assoc();
        $next->close();
        if ($pending) {
            $commandReply = ['id' => (string)$pending['commandId'], 'action' => 'clear_demo_tag'];
            $delivered = $db->prepare("UPDATE appBotCommand SET state='delivered', deliveredAt=COALESCE(deliveredAt,NOW()) WHERE commandId=? AND botId=? AND state='pending'");
            $delivered->bind_param('ss', $pending['commandId'], $botId);
            $delivered->execute();
            $delivered->close();
        }
    }
    $log = $db->prepare('INSERT INTO appBotRequest (requestId, botId, action, sourceIp, taggingStatus) VALUES (?, ?, ?, ?, ?)');
    $log->bind_param('sssss', $requestId, $botId, $action, $sourceIp, $tagging);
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
        'source_ip' => $sourceIp, 'tagging_status' => $tagging, 'command' => $commandReply
    ]);
} catch (Throwable $error) {
    if (isset($db) && $db instanceof mysqli) {
        try { $db->rollback(); $db->close(); } catch (Throwable $ignored) {}
    }
    error_log('appBot endpoint failed: ' . $error->getMessage());
    appBotReply(503, ['ok' => false, 'error' => 'bot_service_unavailable']);
}
