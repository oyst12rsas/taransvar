<?php
// php tests/hotspot_google_usage_test.php. No live database.
require __DIR__.'/../html/hotspot/google_usage.php';
function check($ok, $what) { if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } }
class CDb {
    static $table = true; static $use = null; static $writes = array(); static $email = 'guest@example.com';
    function fetch($sql, $p, $style = null) {
        if (str_contains($sql, 'information_schema')) return array('found'=>self::$table ? 1 : 0);
        if (str_contains($sql, 'hotspotGoogleLogin')) { check(self::$table, 'no query without the table'); return self::$use ?: false; }
        return array('username'=>'guest', 'email'=>self::$email, 'lastLogin'=>'2026-12-23 14:00:07', 'confirmedTime'=>'2026-12-22',
            'subscriptionType'=>'expiry', 'expiryTime'=>null, 'quotaMB'=>0, 'usageMB'=>0, 'quotaLeft'=>0, 'enabled'=>1);
    }
    function execute($sql, $p) { self::$writes[] = $sql; }
}
function isSuperUser() { return true; }
function request($n) { return 'guest'; }
function red($t) { return $t; }
function td($t, $c = -1, $a = '') { return "<td>$t</td>"; }
function tr($t) { return "<tr>$t</tr>"; }
function table($t) { return "<table>$t</table>"; }
function a($t, $u) { return "<a href=\"$u\">$t</a>"; }
function func($f) { return $f; }
function showUsageHistoryFor($u) { }
require __DIR__.'/../html/hotspot/xxx/users_show.php';
function card() { ob_start(); users_show(); return ob_get_clean(); }

$db = new CDb;
$html = card();
check(str_contains($html, '<td>guest@example.com</td>') && str_contains($html, 'No use recorded'), 'email without Google use');
check(strpos($html, 'Change password') < strpos($html, '<table>'), 'password link for password users');
CDb::$use = array('firstLogin'=>'2026-12-20 10:00:00', 'lastLogin'=>'2026-12-23 14:00:07', 'logins'=>3);
$html = card();
check(str_contains($html, 'Last used 2026-12-23 14:00:07 (3 in total)'), 'Google use shown');
check(strpos($html, 'Change password') > strpos($html, '<table>') && substr_count($html, 'Change password') === 1, 'password link moved');
CDb::$email = '<b>x';
check(str_contains(card(), '&lt;b&gt;x'), 'email escaped');
googleUsageRecord($db, 'guest');
check(count(CDb::$writes) === 1, 'login recorded');
CDb::$table = false;
googleUsageRecord($db, 'guest');
check(count(CDb::$writes) === 1 && str_contains(card(), 'No use recorded'), 'works before the database upgrade');
echo "Hotspot Google usage tests passed\n";
