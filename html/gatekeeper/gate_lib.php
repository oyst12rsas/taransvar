<?php
//gate_lib.php
function lan_ipv4(): ?string
{
    $cmd = "ip -4 route get 1.1.1.1 2>/dev/null";
    $output = shell_exec($cmd);

    if (!$output) {
        return null;
    }

    if (preg_match('/\bsrc\s+([0-9.]+)/', $output, $matches)) {
        return filter_var($matches[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
            ? $matches[1]
            : null;
    }

    return null;
}

function netbird_ipv4(): ?string
{
    $output = shell_exec('ip -j -4 address show dev wt0 2>/dev/null');
    $rows = is_string($output) ? json_decode($output, true) : null;
    if (!is_array($rows)) return null;
    foreach ($rows as $row) {
        foreach (($row['addr_info'] ?? []) as $address) {
            $ip = (string)($address['local'] ?? '');
            if (($address['family'] ?? '') === 'inet'
                && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
                && ip2long($ip) >= ip2long('100.64.0.0')
                && ip2long($ip) <= ip2long('100.127.255.255')) return $ip;
        }
    }
    return null;
}

?>
