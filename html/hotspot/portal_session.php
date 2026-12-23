<?php
// Shared by the password and Google logins of the captive portal.
require_once __DIR__ . '/google_usage.php';

function portalReply($title, $message, $success = false, $fas = '')
{
    if ($success && $fas !== '') {
        // openNDS ThemeSpec/FAS is served by the openNDS MHD listener on 2050.
        header('Location: http://status.client:2050/opennds_preauth/?fas=' . rawurlencode($fas) . '&continue=clicked', true, 303);
        exit;
    }
    http_response_code($success ? 200 : 403);
    $titleEsc = htmlspecialchars($title, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $messageEsc = htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $class = $success ? 'ok' : 'bad';
    echo '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>TaraSec hotspot</title><style>body{font-family:sans-serif;background:#f4f6f8;margin:0;padding:24px}.card{max-width:560px;margin:auto;background:white;padding:24px;border-radius:14px;box-shadow:0 2px 12px #0002}.ok{color:#087a35}.bad{color:#a51d1d}.btn{display:inline-block;margin-top:18px;padding:12px 18px;background:#222;color:#fff;text-decoration:none;border-radius:8px}</style></head><body><div class="card">';
    echo '<h2 class="'.$class.'">'.$titleEsc.'</h2><p>'.$messageEsc.'</p><a class="btn" href="http://status.client:2050/">Return to hotspot access</a></div></body></html>';
    exit;
}

// Call only after the subscriber has been authenticated.
function portalStartSession($db, $clientIp, $username, $remember, $fas, $google = false)
{
    // Authentication ends here. Access policy is owned by tarasec-access-refresh,
    // the same producer used by tarasec-access.service. The portal creates the
    // subscriber session and asks that authority to reconcile access. A client
    // disconnect does not revoke this login unless local policy enables it.
    $db->execute('update session set active=0, logouttime=NOW() where ip=:ip and active=1 and logouttime is null',array(':ip'=>$clientIp));
    $db->execute('insert into session (ip,username,logintime,lastrequest,active) values (:ip,:username,NOW(),NOW(),1)',array(':ip'=>$clientIp,':username'=>$username));

    // Remember this authenticated device by its hotspot-side MAC. Phones
    // use a stable per-SSID private address, so this survives DHCP address changes
    // without exposing the subscriber password to the device or portal JavaScript.
    if ($remember) {
        $hotspotIf = '';
        $hotspotConfig = '/etc/tarasec/hotspot-dns.conf';
        if (is_readable($hotspotConfig)) {
            foreach (file($hotspotConfig, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: array() as $line) {
                if (preg_match('/^HOTSPOT_IF=([A-Za-z0-9_.:-]+)$/', $line, $match)) {
                    $hotspotIf = $match[1];
                    break;
                }
            }
        }
        $neighborCommand = '/usr/sbin/ip neigh show to ' . escapeshellarg($clientIp);
        if ($hotspotIf !== '') $neighborCommand .= ' dev ' . escapeshellarg($hotspotIf);
        $neighborOutput = array();
        $neighborStatus = 1;
        exec($neighborCommand . ' 2>/dev/null', $neighborOutput, $neighborStatus);
        $neighborText = implode("\n", $neighborOutput);
        if ($neighborStatus === 0 && preg_match('/\blladdr\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b/i', $neighborText, $macMatch)) {
            $mac = strtolower($macMatch[1]);
            try {
                $deviceSessionId = (int)$db->getString('select max(sessionid) from session where ip=:ip and username=:username and active=1 and logouttime is null', array(':ip'=>$clientIp, ':username'=>$username));
                if ($deviceSessionId > 0) {
                    $db->execute('insert into hotspotSubscriberDevice(deviceKey,sessionId,boundTime,lastSeen) values(:mac,:session,NOW(),NOW()) on duplicate key update sessionId=values(sessionId),boundTime=NOW(),lastSeen=NOW()', array(':mac'=>$mac, ':session'=>$deviceSessionId));
                }
            } catch (Throwable $e) {
                error_log('Unable to remember authenticated hotspot device: ' . $e->getMessage());
            }
        }
    }

    $output=[];
    $status=1;
    exec('/usr/bin/sudo -n /usr/local/sbin/tarasec-access-refresh 2>&1',$output,$status);
    if ($status!==0) {
        $db->execute('update session set active=0,logouttime=NOW() where ip=:ip and active=1 and logouttime is null',array(':ip'=>$clientIp));
        portalReply('Access unavailable','The hotspot access service could not evaluate this account. Please try again.');
    }

    $access=$db->fetch('select hasaccess from access where ip=:ip and hasaccess=1 limit 1',array(':ip'=>$clientIp),PDO::FETCH_ASSOC);
    if (!$access) {
        $db->execute('update session set active=0,logouttime=NOW() where ip=:ip and active=1 and logouttime is null',array(':ip'=>$clientIp));
        exec('/usr/bin/sudo -n /usr/local/sbin/tarasec-access-refresh >/dev/null 2>&1');
        portalReply('Access unavailable','This account does not currently have hotspot access. Please contact the hotspot operator to renew or add access.');
    }

    $db->execute('update hotspotSubscriber set lastLogin=NOW() where username=:name',array(':name'=>$username));
    if ($google) googleUsageRecord($db, $username);
    portalReply('Access confirmed','Your account is valid. Continue to authorize Internet access.',true,$fas);
}
