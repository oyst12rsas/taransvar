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

// An account without a password can only be used through Google login.
function googleEmail($email)
{
    $email = strtolower(trim((string)$email));
    return strlen($email) <= 100 && filter_var($email, FILTER_VALIDATE_EMAIL) ? $email : '';
}

// Google login needs exactly one account per email. Returns an error, or ''.
function googleEmailProblem($db, $email)
{
    if (googleEmail($email) === '') return 'Enter a valid email address to register a user without a password.';
    $row = $db->fetch('select username from hotspotSubscriber where lower(email)=:email limit 1', array(':email'=>googleEmail($email)), PDO::FETCH_ASSOC);
    return $row ? 'This email is already registered for user ' . $row['username'] . '.' : '';
}

// Usage records hold at most 30 characters, so the whole address does not fit.
function googleUsername($db, $email)
{
    $base = substr(preg_replace('/[^a-z0-9._-]/', '', strstr(googleEmail($email), '@', true)), 0, 20) ?: 'guest';
    for ($n = 1; ; $n++) {
        $name = $n === 1 ? $base : $base . $n;
        $row = $db->fetch('select (select count(*) from hotspotSubscriber where username=:name)+(select count(*) from user where username=:name2) as used',
            array(':name'=>$name, ':name2'=>$name), PDO::FETCH_ASSOC);
        if (!$row) throw new RuntimeException('Could not check the user name');
        if (!(int)$row['used']) return $name;
    }
}
