<?php
declare(strict_types=1);

require_once __DIR__ . '/hotspotRegistrationIdentity.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function hotspotRegistrationReply(int $status, string $result): never
{
    http_response_code($status);
    echo json_encode($status === 200 ? ['ok' => true, 'registration' => $result] :
        ['ok' => false, 'error' => $result]);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    hotspotRegistrationReply(405, 'post_required');
}

try {
    $peer = hotspotRegistrationIdentity();
    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    require_once __DIR__ . '/../dbfunc.php';
    $db = getConnection();
    $db->begin_transaction();
    // The registration row lock serialises concurrent registrations of one peer,
    // so it cannot get two "Auto registered" partners.
    $stmt = $db->prepare(
        'INSERT INTO hotspotRegistration (overlayIp) VALUES (INET_ATON(?))
         ON DUPLICATE KEY UPDATE lastRegisteredAt=CURRENT_TIMESTAMP'
    );
    $stmt->bind_param('s', $peer);
    $stmt->execute();
    $stmt->close();
    $created = hotspotEnsurePartnerRouter($db, $peer);
    $db->commit();
    hotspotRegistrationReply(200, $created ? 'auto_registered_partner' : 'self_registered');
} catch (Throwable $error) {
    if (in_array($error->getCode(), [403, 503], true)) {
        hotspotRegistrationReply($error->getCode(), $error->getMessage());
    }
    error_log('Hotspot gateway registration failed');
    hotspotRegistrationReply(503, 'gateway_registration_unavailable');
}
