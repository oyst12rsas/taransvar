<?php
declare(strict_types=1);

function hotspotOverlayIp(string $address): bool
{
    return str_starts_with($address, '100.68.') &&
        filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
}

/** Access to this listener is restricted to TaraSec hotspots by NetBird policy. */
function hotspotRegistrationIdentity(): string
{
    $peer = preg_replace('/^::ffff:/i', '', (string)($_SERVER['REMOTE_ADDR'] ?? ''));
    if (!hotspotOverlayIp($peer)) {
        throw new RuntimeException('netbird_peer_required', 403);
    }

    $path = '/etc/tarasec/hotspot-gateway-registration.php';
    $config = is_readable($path) ? require $path : null;
    $server = (string)($config['server_ip'] ?? '');
    if (!hotspotOverlayIp($server)) {
        throw new RuntimeException('gateway_registration_not_configured', 503);
    }

    $local = preg_replace('/^::ffff:/i', '', (string)($_SERVER['SERVER_ADDR'] ?? ''));
    if ($local !== $server || (string)($_SERVER['SERVER_PORT'] ?? '') !== '8091') {
        throw new RuntimeException('netbird_listener_required', 403);
    }

    return $peer;
}
