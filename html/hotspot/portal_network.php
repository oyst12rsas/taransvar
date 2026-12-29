<?php
// The openNDS installer writes this file. Never take the network from HTTP input.
// Legacy installs without the file used setup.internalIP and a /24.
function taraPortalGateway($db, $path = '/etc/tarasec/hotspot-dns.conf')
{
    if (!file_exists($path)) {
        $setup = $db->fetch('select inet_ntoa(internalIP) as internalIP from setup limit 1', array());
        $ip = !empty($setup['internalIP']) ? (string)$setup['internalIP'] : '192.168.50.1';
    } else {
        $lines = @file($path, FILE_IGNORE_NEW_LINES);
        if ($lines === false) return '';
        $values = preg_grep('/^HOTSPOT_IP=/', $lines);
        if (count($values) !== 1) return '';
        $ip = substr(reset($values), strlen('HOTSPOT_IP='));
    }
    return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false ? '' : $ip;
}

function taraPortalClient($gateway, $client)
{
    if (!filter_var($gateway, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
        !filter_var($client, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) return false;
    $parts = explode('.', $client);
    return $gateway !== $client && $parts[3] !== '0' && $parts[3] !== '255' &&
        array_slice(explode('.', $gateway), 0, 3) === array_slice($parts, 0, 3);
}
