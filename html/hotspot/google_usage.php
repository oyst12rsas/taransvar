<?php
// When a subscriber logged in to the hotspot with Google, shown on the user card.
// Web pages can be upgraded before the database, and a failed query ends the
// request, so check for the table before using it.
function googleUsageReady($db)
{
    $row = $db->fetch("select count(*) as found from information_schema.tables where table_schema=database() and table_name='hotspotGoogleLogin'", array(), PDO::FETCH_ASSOC);
    return $row && (int)$row['found'] === 1;
}

function googleUsageRecord($db, $username)
{
    if (!googleUsageReady($db)) return;
    $db->execute('insert into hotspotGoogleLogin (subscriberId,firstLogin,lastLogin,logins) select subscriberId,NOW(),NOW(),1 from hotspotSubscriber where username=:name on duplicate key update lastLogin=NOW(),logins=logins+1', array(':name'=>$username));
}

function googleUsage($db, $username)
{
    if (!googleUsageReady($db)) return null;
    return $db->fetch('select g.firstLogin,g.lastLogin,g.logins from hotspotGoogleLogin g join hotspotSubscriber h on h.subscriberId=g.subscriberId where h.username=:name', array(':name'=>$username), PDO::FETCH_ASSOC) ?: null;
}
