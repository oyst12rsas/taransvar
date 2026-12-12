<?php
ini_set('display_errors', '0');
error_reporting(E_ALL);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

include '../dbfunc.php';
require_once __DIR__.'/managerGoogleSession.php';
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function overviewReply(int $status, array $data): never
{
    http_response_code($status);
    echo json_encode($data, JSON_UNESCAPED_SLASHES);
    exit;
}

function startOverviewManagerSession(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) return;
    $secure = !empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off';
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => $secure,
        'httponly' => true,
        'samesite' => 'Strict'
    ]);
    session_start();
}

function decodeStatus(?string $raw): array
{
    if (!$raw) return [];
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

startOverviewManagerSession();
if (!managerGoogleSessionActive()) {
    overviewReply(401, ['ok' => false, 'error' => 'manager_session_required']);
}

try {
    $conn = getConnection();
    $requestId = (int)($_SESSION['tarasec_manager_request_id'] ?? 0);
    if ($requestId <= 0) {
        $conn->close();
        overviewReply(401, ['ok' => false, 'error' => 'manager_session_invalid']);
    }

    $stmt = $conn->prepare("SELECT 1 FROM managerRequest WHERE managerRequestId=? AND active=b'1' AND rejectedTime IS NULL AND (expires IS NULL OR expires>NOW()) LIMIT 1");
    $stmt->bind_param('i', $requestId);
    $stmt->execute();
    $activeManager = (bool)$stmt->get_result()->fetch_row();
    $stmt->close();
    if (!$activeManager) {
        $conn->close();
        overviewReply(401, ['ok' => false, 'error' => 'manager_access_no_longer_active']);
    }

    $local = [
        'name' => 'Gateway',
        'ip' => '',
        'secondsSince' => null,
        'status' => []
    ];
    $result = $conn->query("SELECT COALESCE(nickname,'Gateway') AS name, INET_NTOA(adminIP) AS ip, INET_NTOA(publicIP) AS publicIp, networkStatus, TIMESTAMPDIFF(SECOND, networkStatusChecked, NOW()) AS secondsSince FROM setup LIMIT 1");
    if ($row = $result->fetch_assoc()) {
        $local = [
            'name' => (string)$row['name'],
            'ip' => (string)($row['ip'] ?? ''),
            'publicIp' => (string)($row['publicIp'] ?? ''),
            'secondsSince' => isset($row['secondsSince']) ? (int)$row['secondsSince'] : null,
            'status' => decodeStatus($row['networkStatus'] ?? null)
        ];
    }
    $result->free();
    require_once __DIR__.'/managerOverviewIssues.php';
    // null means the issue list could not be computed, never "no issues".
    $local['issues'] = $local['status'] ? managerOverviewIssues($local['status'], $local['secondsSince']) : null;

    // Only an AI server (flowise) has this snapshot; other nodes get no `ai` key.
    require_once __DIR__.'/managerAiServerStatus.php';
    $ai = managerAiServerStatus();
    if ($ai !== null) $local['ai'] = $ai;

    $sites = [];
    // This is the selected installation's pane, not a partner-server directory.

    require_once __DIR__.'/managerActiveUnits.php';
    $units = managerActiveUnits($conn);

    require_once __DIR__ . '/sshLoginReportLib.php';
    $sshLogins = managerSshLoginReport();
    $conn->close();
    overviewReply(200, [
        'ok' => true,
        'local' => $local,
        'sites' => $sites,
        'activeUnits' => $units,
        // Observed TCP peer, never a caller-supplied forwarded/client address.
        'requestSourceIp' => (string)($_SERVER['REMOTE_ADDR'] ?? ''),
        'sshLogins' => $sshLogins,
        'server_time' => gmdate('c')
    ]);
} catch (Throwable $e) {
    error_log('managerOverview.php: '.$e->getMessage());
    overviewReply(503, ['ok' => false, 'error' => 'manager_overview_unavailable']);
}
