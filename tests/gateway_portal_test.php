<?php
require_once __DIR__.'/../html/hotspot/portal_network.php';
$db = new class {
    function fetch($sql, $args) { return ['internalIP'=>'10.100.1.4']; }
};
$file = tempnam(sys_get_temp_dir(), 'portal');
try {
    file_put_contents($file, "HOTSPOT_IF=wlx088af12de289\nHOTSPOT_IP=192.168.50.1\n");
    $gw = taraPortalGateway($db, $file);
    if (!taraPortalClient($gw, '192.168.50.130')) throw new Exception('phone rejected');
    foreach (['192.168.50.1','192.168.50.255','10.100.1.8','100.68.126.0','::1'] as $ip) {
        if (taraPortalClient($gw, $ip)) throw new Exception("accepted $ip");
    }
    foreach (["", "HOTSPOT_IP=invalid", "HOTSPOT_IP=192.168.50.1\nHOTSPOT_IP=10.100.1.4"] as $bad) {
        file_put_contents($file, $bad);
        if (taraPortalGateway($db, $file) !== '') throw new Exception('invalid config accepted');
    }
} finally { unlink($file); }
if (taraPortalGateway($db, $file) !== '10.100.1.4') throw new Exception('legacy gateway lost');
echo "Portal subnet checks passed\n";
