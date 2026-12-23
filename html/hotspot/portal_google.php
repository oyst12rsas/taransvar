<?php
// Captive-portal login with Google. The central sign-in page proves the guest's
// email address; it must belong to an active subscriber on this hotspot. This
// never creates a back-office login, not even for a manager's Google account.
session_start();
error_reporting(E_ALL);
ini_set('display_errors', '0');
header('Cache-Control: no-store');

require_once __DIR__ . '/basics.php';
require_once __DIR__ . '/genlib.php';
require_once __DIR__ . '/funcs.php';
require_once __DIR__ . '/funcs2.php';
require_once __DIR__ . '/portal_session.php';
require_once __DIR__ . '/portal_network.php';

$configPath = '/etc/tarasec/gatekeeper-google.php';
$cfg = is_readable($configPath) ? include $configPath : null;
if (!is_array($cfg) || !preg_match('/^[a-z0-9_-]{2,32}$/D', (string)($cfg['client_id'] ?? ''))
    || !preg_match('/^[a-f0-9]{64}$/D', (string)($cfg['shared_secret'] ?? ''))
    || !preg_match('~^https://[^\s?#]+/gatekeeper\.php$~D', (string)($cfg['sign_in_url'] ?? '')))
    portalReply('Google login unavailable', 'This hotspot is not set up for Google login. Use your username and password.');
$service = substr($cfg['sign_in_url'], 0, -strlen('gatekeeper.php')) . 'hotspot.php';

$db = new CDb();
$clientIp = (string)($_SERVER['REMOTE_ADDR'] ?? '');
$gateway = taraPortalGateway($db);
if (!taraPortalClient($gateway, $clientIp)) portalReply('Login failed', 'This login request did not originate from a TaraSec hotspot client address.');
$returnUrl = 'http://' . $gateway . ':8080/hotspot/portal_google.php';

if (!isset($_GET['code'])) {
    $fas = is_string($_GET['fas'] ?? null) ? trim($_GET['fas']) : '';
    // Google returns to the gateway address, so the session cookie must be set there.
    if (($_SERVER['HTTP_HOST'] ?? '') !== $gateway . ':8080') {
        header('Location: ' . $returnUrl . ($fas !== '' ? '?fas=' . rawurlencode($fas) : ''), true, 303);
        exit;
    }
    $state = bin2hex(random_bytes(24));
    $until = (string)(time() + 600);
    $_SESSION['portal_google'] = array('state'=>$state, 'until'=>(int)$until, 'ip'=>$clientIp, 'fas'=>$fas);
    $signed = implode('|', array('hotspot', $cfg['client_id'], $state, $returnUrl, $until));
    header('Location: ' . $service . '?' . http_build_query(array('id'=>$cfg['client_id'], 'state'=>$state,
        'return'=>$returnUrl, 'until'=>$until,
        'sig'=>hash_hmac('sha256', $signed, hash('sha256', $cfg['shared_secret'])))), true, 303);
    exit;
}

$started = $_SESSION['portal_google'] ?? null;
unset($_SESSION['portal_google']);
$state = is_string($_GET['state'] ?? null) ? $_GET['state'] : '';
$code = is_string($_GET['code']) ? $_GET['code'] : '';
if (!is_array($started) || !preg_match('/^[a-f0-9]{64}$/D', $code) || !hash_equals($started['state'], $state)
    || $started['until'] < time() || $started['ip'] !== $clientIp)
    portalReply('Login failed', 'The Google login expired. Please try again.');

$curl = curl_init($service . '?action=redeem');
curl_setopt_array($curl, array(CURLOPT_POST=>true, CURLOPT_RETURNTRANSFER=>true, CURLOPT_TIMEOUT=>8, CURLOPT_FOLLOWLOCATION=>false,
    CURLOPT_HTTPHEADER=>array('Authorization: Bearer ' . $cfg['shared_secret'], 'Content-Type: application/json'),
    CURLOPT_POSTFIELDS=>json_encode(array('id'=>$cfg['client_id'], 'state'=>$state, 'code'=>$code))));
$response = curl_exec($curl);
$http = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
curl_close($curl);
$identity = is_string($response) ? json_decode($response, true) : null;
if ($http !== 200 || !is_array($identity) || ($identity['ok'] ?? false) !== true
    || !filter_var($identity['email'] ?? null, FILTER_VALIDATE_EMAIL))
    portalReply('Login failed', 'Google login could not be verified. Please try again.');

$rows = $db->fetchAll("select username from hotspotSubscriber where lower(email)=:email and cast(enabled as unsigned)=1 and confirmedTime is not null limit 2",
    array(':email'=>strtolower($identity['email'])), PDO::FETCH_ASSOC);
if (!$rows) portalReply('No account found', 'No active account on this hotspot is registered with ' . $identity['email'] . '. Please contact the hotspot operator.');
if (count($rows) > 1) portalReply('Login failed', 'More than one account uses this email. Log in with your username and password, or contact the hotspot operator.');

portalStartSession($db, $clientIp, (string)$rows[0]['username'], true, $started['fas'], true);
