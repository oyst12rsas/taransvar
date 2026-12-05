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

/**
 * Hotspots tag traffic, so each needs a partner and a partnerRouter record.
 * A self-registered hotspot gets its own partner named "Auto registered" (an
 * admin renames or moves it later) and an administrative /32 row for its
 * NetBird address. Existing rows are never changed. Call inside a transaction.
 * Returns true when the records were created now.
 */
function hotspotEnsurePartnerRouter(mysqli $db, string $peer): bool
{
    $stmt = $db->prepare('SELECT routerId FROM partnerRouter WHERE ip=INET_ATON(?) LIMIT 1 FOR UPDATE');
    $stmt->bind_param('s', $peer);
    $stmt->execute();
    $existing = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if ($existing) {
        return false;
    }

    $name = 'Auto registered';
    $info = 'Hotspot self-registered via NetBird ' . $peer . ' on ' . date('Y-m-d H:i');
    $stmt = $db->prepare('INSERT INTO partner (name, infoAdmin) VALUES (?, ?)');
    $stmt->bind_param('ss', $name, $info);
    $stmt->execute();
    $partnerId = (int)$db->insert_id;
    $stmt->close();

    // ipCategory arrives with install.sql version 103; before that the row is public.
    $schema = $db->query('SELECT dbVersion FROM setup LIMIT 1')->fetch_assoc();
    $sql = (int)($schema['dbVersion'] ?? 0) >= 103
        ? "INSERT INTO partnerRouter (partnerId, ip, nettmask, ipCategory)
           VALUES (?, INET_ATON(?), INET_ATON('255.255.255.255'), 'administrative')"
        : "INSERT INTO partnerRouter (partnerId, ip, nettmask)
           VALUES (?, INET_ATON(?), INET_ATON('255.255.255.255'))";
    $stmt = $db->prepare($sql);
    $stmt->bind_param('is', $partnerId, $peer);
    $stmt->execute();
    $stmt->close();
    return true;
}
