<?php
// TaraSec captive-portal account login.
// Hotspot access is deliberately separate from back-office administration:
//   user               = TaraSec administrator/operator identities
//   hotspotSubscriber  = captive-portal subscriber identities
// Captive login MUST NOT fall back to user or legacy radcheck credentials.
session_start();
error_reporting(E_ALL);
ini_set('display_errors', '0');

require_once __DIR__ . '/basics.php';
require_once __DIR__ . '/genlib.php';
require_once __DIR__ . '/funcs.php';
require_once __DIR__ . '/funcs2.php';
require_once __DIR__ . '/portal_session.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') portalReply('Invalid request', 'Use the TaraSec captive portal to log in.');
$username = trim((string)($_POST['name'] ?? ''));
$password = (string)($_POST['pass'] ?? '');
$postedClientIp = trim((string)($_POST['client_ip'] ?? ''));
$clientIp = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
$fas = trim((string)($_POST['fas'] ?? ''));
if ($username === '' || $password === '' || filter_var($clientIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) portalReply('Login failed', 'Missing or invalid hotspot login information.');
if ($postedClientIp !== '' && (!filter_var($postedClientIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !hash_equals($clientIp, $postedClientIp))) portalReply('Login failed', 'The hotspot client address did not match this connection. Please reconnect and try again.');

$db = new CDb();
require_once __DIR__ . '/portal_network.php';
if (!taraPortalClient(taraPortalGateway($db), $clientIp)) portalReply('Login failed', 'This login request did not originate from a TaraSec hotspot client address.');

// Administrator identities are never hotspot identities. This explicit guard also
// gives a clear error if somebody tries an administrator username.
try {
    $admin = $db->fetch('select userId from user where username=:name and cast(isAdmin as unsigned)=1 limit 1', array(':name'=>$username), PDO::FETCH_ASSOC);
    if ($admin) portalReply('Login failed', 'This is an administrator account, not a hotspot subscriber account.');
} catch (Throwable $e) { }

try {
    $user = $db->fetch("select username,password,confirmedTime,subscriptionType,expiryTime,giveHoursAfterLogin,quotaMB,coalesce(usageMB,0) usageMB,cast(enabled as unsigned) enabled from hotspotSubscriber where username=:name limit 1", array(':name'=>$username), PDO::FETCH_ASSOC);
} catch (Throwable $e) {
    $user = null;
}

if (!$user || !hash_equals((string)$user['password'], $password)) portalReply('Login failed', 'Incorrect username or password.');
if (!(int)$user['enabled']) portalReply('Account disabled', 'This hotspot account is currently disabled. Please contact the hotspot operator.');
if (empty($user['confirmedTime'])) portalReply('Account not confirmed', 'This hotspot account must be confirmed before it can be used.');

portalStartSession($db, $clientIp, $username, ($_POST['remember_device'] ?? '') === '1', $fas);
