<?php
declare(strict_types=1);

function hotspotOverlayIp(string $address): bool
{
    return str_starts_with($address, '100.68.') &&
        filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
}

function hotspotRegistrationIdentity(): array
{
    $peer = preg_replace('/^::ffff:/i', '', (string)($_SERVER['REMOTE_ADDR'] ?? ''));
    if (!hotspotOverlayIp($peer)) {
        throw new RuntimeException('netbird_peer_required', 403);
    }

    $path = '/etc/tarasec/hotspot-gateway-registration.php';
    $config = is_readable($path) ? require $path : null;
    $api = is_array($config) ? rtrim((string)($config['netbird_api'] ?? ''), '/') : '';
    $token = (string)($config['netbird_token'] ?? '');
    $server = (string)($config['server_ip'] ?? '');
    $group = (string)($config['approved_group'] ?? '');
    $bootstrap = (string)($config['bootstrap_group'] ?? '');
    if (parse_url($api, PHP_URL_SCHEME) !== 'https' || !parse_url($api, PHP_URL_HOST)
        || !preg_match('/^[!-~]+$/D', $token) || !hotspotOverlayIp($server)
        || $bootstrap === '' || $group === $bootstrap) {
        throw new RuntimeException('gateway_registration_not_configured', 503);
    }

    $local = preg_replace('/^::ffff:/i', '', (string)($_SERVER['SERVER_ADDR'] ?? ''));
    if ($local !== $server) {
        throw new RuntimeException('netbird_listener_required', 403);
    }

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
        throw new RuntimeException('netbird_identity_unavailable', 503);
    }
    $matches = array_values(array_filter($peers, static fn ($item) =>
        is_array($item) && ($item['ip'] ?? null) === $peer));
    $identity = count($matches) === 1 ? $matches[0] : [];
    $groups = is_array($identity['groups'] ?? null) ? array_column($identity['groups'], 'id') : [];
    $peerId = (string)($identity['id'] ?? '');
    $knownGroup = in_array($bootstrap, $groups, true) ||
        ($group !== '' && in_array($group, $groups, true));
    if (($identity['connected'] ?? false) !== true || !$knownGroup
        || !preg_match('/^[a-zA-Z0-9_-]{1,64}$/D', $peerId)
        || !empty($identity['approval_required']) || !empty($identity['login_expired'])) {
        throw new RuntimeException('enrolled_hotspot_peer_required', 403);
    }
    return [$peerId, $peer];
}
