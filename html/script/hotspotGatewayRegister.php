<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function hotspotRegistrationReply(int $status, string $result): never
{
    http_response_code($status);
    echo json_encode($status === 200 ? ['ok' => true, 'registration' => $result] :
        ['ok' => false, 'error' => $result]);
    exit;
}

function hotspotOverlayIp(string $address): bool
{
    return str_starts_with($address, '100.68.') &&
        filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    hotspotRegistrationReply(405, 'post_required');
}

$peer = preg_replace('/^::ffff:/i', '', (string)($_SERVER['REMOTE_ADDR'] ?? ''));
if (!hotspotOverlayIp($peer)) {
    hotspotRegistrationReply(403, 'netbird_peer_required');
}

$path = '/etc/tarasec/hotspot-gateway-registration.php';
$config = is_readable($path) ? require $path : null;
$api = is_array($config) ? rtrim((string)($config['netbird_api'] ?? ''), '/') : '';
$token = (string)($config['netbird_token'] ?? '');
$server = (string)($config['server_ip'] ?? '');
$group = (string)($config['approved_group'] ?? '');
$bootstrap = (string)($config['bootstrap_group'] ?? '');
$partner = filter_var($config['partner_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
if (parse_url($api, PHP_URL_SCHEME) !== 'https' || !parse_url($api, PHP_URL_HOST)
    || !preg_match('/^[!-~]+$/D', $token) || !hotspotOverlayIp($server)
    || $group === '' || $bootstrap === '' || $group === $bootstrap || $partner === false) {
    hotspotRegistrationReply(503, 'gateway_registration_not_configured');
}

$local = preg_replace('/^::ffff:/i', '', (string)($_SERVER['SERVER_ADDR'] ?? ''));
if ($local !== $server) {
    hotspotRegistrationReply(403, 'netbird_listener_required');
}

try {
    $curl = curl_init($api . '/api/peers?' . http_build_query(['ip' => $peer]));
    curl_setopt_array($curl, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_TIMEOUT => 8,
        CURLOPT_HTTPHEADER => ['Accept: application/json', 'Authorization: Token ' . $token],
    ]);
    $body = curl_exec($curl);
    $code = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
    curl_close($curl);
    $peers = is_string($body) ? json_decode($body, true) : null;
    if ($code !== 200 || !is_array($peers) || !array_is_list($peers)) {
        hotspotRegistrationReply(503, 'netbird_identity_unavailable');
    }
    $matches = array_values(array_filter($peers, static fn ($item) =>
        is_array($item) && ($item['ip'] ?? null) === $peer));
    $identity = count($matches) === 1 ? $matches[0] : [];
    $groups = is_array($identity['groups'] ?? null) ? array_column($identity['groups'], 'id') : [];
    if (($identity['connected'] ?? false) !== true || !in_array($group, $groups, true)
        || !empty($identity['approval_required']) || !empty($identity['login_expired'])) {
        hotspotRegistrationReply(403, 'approved_hotspot_peer_required');
    }

    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    require_once __DIR__ . '/../dbfunc.php';
    $db = getConnection();
    $db->begin_transaction();

    // Serialize this installer's registrations for the same partner.
    $stmt = $db->prepare('SELECT partnerId FROM partner WHERE partnerId=? FOR UPDATE');
    $stmt->bind_param('i', $partner);
    $stmt->execute();
    if (!$stmt->get_result()->fetch_row()) {
        $db->rollback();
        hotspotRegistrationReply(503, 'registration_partner_missing');
    }

    $stmt = $db->prepare(
        "INSERT INTO partnerRouter (partnerId, ip, nettmask)
         SELECT ?, INET_ATON(?), INET_ATON('255.255.255.255')
         WHERE NOT EXISTS (SELECT 1 FROM partnerRouter WHERE ip=INET_ATON(?))"
    );
    $stmt->bind_param('iss', $partner, $peer, $peer);
    $stmt->execute();
    $created = $stmt->affected_rows === 1;
    $db->commit();
    hotspotRegistrationReply(200, $created ? 'registered' : 'already_registered');
} catch (Throwable $error) {
    error_log('Hotspot gateway registration failed');
    hotspotRegistrationReply(503, 'gateway_registration_unavailable');
}
