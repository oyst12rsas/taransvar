<?php
// php tests/hotspot_google_usage_test.php. No live database.
require __DIR__.'/../html/hotspot/google_usage.php';
function check($ok, $what) { if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } }
class CDb {
    static $table = true; static $use = null; static $writes = array(); static $email = 'guest@example.com'; static $only = 0; static $used = array(); static $taken = false;
    function fetch($sql, $p, $style = null) {
        if (str_contains($sql, 'information_schema')) return array('found'=>self::$table ? 1 : 0);
        if (str_contains($sql, 'hotspotGoogleLogin')) { check(self::$table, 'no query without the table'); return self::$use ?: false; }
        if (str_contains($sql, 'googleOnly')) return array('username'=>'guest', 'googleOnly'=>self::$only);
        if (str_contains($sql, 'as used')) return array('used'=>(int)in_array($p[':name'], self::$used, true));
        if (str_contains($sql, 'lower(email)')) return self::$taken ? array('username'=>'other') : false;
        return array('username'=>'guest', 'email'=>self::$email, 'lastLogin'=>'2026-12-23 14:00:07', 'confirmedTime'=>'2026-12-22',
            'subscriptionType'=>'expiry', 'expiryTime'=>null, 'quotaMB'=>0, 'usageMB'=>0, 'quotaLeft'=>0, 'enabled'=>1);
    }
    function execute($sql, $p) { self::$writes[] = $sql; self::$params[] = $p; }
    static $params = array();
    static function getString($sql, $p) { return ''; }
}
$super = true; $form = array('nm'=>'guest');
function isSuperUser() { return $GLOBALS['super']; }
function request($n) { return $GLOBALS['form'][$n] ?? ''; }
function selfRegistrationEnabled() { return true; }
function loggedIn() { return true; }
function h1($t) { return $t; }
function okQuota($q, $s) { return 0; }
function verifyDate($d) { return true; }
function addUser() { echo 'FORM'; }
function red($t) { return $t; }
function td($t, $c = -1, $a = '') { return "<td>$t</td>"; }
function tr($t) { return "<tr>$t</tr>"; }
function table($t) { return "<table>$t</table>"; }
function a($t, $u) { return "<a href=\"$u\">$t</a>"; }
function func($f) { return $f; }
function showUsageHistoryFor($u) { }
require __DIR__.'/../html/hotspot/xxx/users_show.php';
require __DIR__.'/../html/hotspot/xxx/users_chpw.php';
// Load only the two registration functions; the file needs a full installation.
$source = file_get_contents(__DIR__.'/../html/hotspot/funcs.php');
$from = strpos($source, 'function userSubmitted()');
eval(substr($source, $from, strpos($source, 'function showAuthenticationLog()') - $from));
function out($f) { ob_start(); $f(); return ob_get_clean(); }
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

// Google-only accounts have no password to change.
CDb::$only = 1;
check(str_contains(card(), 'No, Google only') && !str_contains(card(), 'Change password'), 'no password change offered');
$form = array('nm'=>'guest', 'submit'=>'1', 'pwd'=>'secret', 'pwd2'=>'secret'); $_POST['submit'] = '1'; CDb::$writes = array();
check(str_contains(out('users_chpw'), 'no password') && !CDb::$writes, 'password change refused');

// Registering with only an email.
$base = array('f'=>'users_addSub', 'f2'=>'users_add', 'email'=>'New.Guest+x@Example.com', 'subtype'=>'expiry', 'expiry'=>'2027-01-01 00:00:00', 'quota'=>'0');
$form = $base; CDb::$used = array('new.guestx');
$html = out('userSubmitted');
check(str_contains($html, 'name=new.guestx2&pass=&email=New.Guest%2Bx%40Example.com') && str_contains($html, 'Google login only'), 'email is enough');
$form = array('name'=>'new.guestx2', 'pass'=>'') + $base; CDb::$writes = CDb::$params = array();
check(str_contains(out('confUserSubmitted'), 'User registered'), 'registered');
check(count(CDb::$writes) === 2 && !str_contains(implode(CDb::$writes), 'radcheck'), 'no blank RADIUS password');
check(CDb::$params[0][':pass'] === '' && CDb::$params[0][':email'] === 'new.guest+x@example.com', 'stored without password');
foreach (array('taken'=>1, 'bad email'=>1, 'not operator'=>1) as $case=>$_) {
    CDb::$writes = array(); CDb::$taken = $case === 'taken'; $super = $case !== 'not operator';
    $form = array('name'=>'x', 'pass'=>'') + ($case === 'bad email' ? array('email'=>'nope') : array()) + $base;
    check(str_contains(out('userSubmitted'), 'FORM') && str_contains(out('confUserSubmitted'), 'FORM') && !CDb::$writes, $case);
}
CDb::$taken = false; $super = true;
$form = array('name'=>'x', 'pass'=>'abc', 'conf'=>'abc') + $base;
check(str_contains(out('userSubmitted'), 'FORM'), 'short password still refused');
$form = array('name'=>'x', 'pass'=>'abcd', 'conf'=>'abcd') + $base; CDb::$writes = array();
check(str_contains(out('userSubmitted'), 'pass=abcd') && str_contains(out('confUserSubmitted'), 'registered') && str_contains(implode(CDb::$writes), 'radcheck'), 'password users unchanged');
echo "Hotspot Google usage tests passed\n";
