<?php
declare(strict_types=1);
require_once __DIR__.'/../script/serviceDiscoveryCommon.php';
session_start();
header('Cache-Control: no-store');
function gatekeeperGoogleFail(string $message): never {
    http_response_code(403);
    exit(htmlspecialchars($message, ENT_QUOTES, 'UTF-8'));
}
$state = (string)($_GET['state'] ?? '');
$code = (string)($_GET['code'] ?? '');
if (!preg_match('/^[a-f0-9]{48}$/D', $state) || !preg_match('/^[a-f0-9]{64}$/D', $code)
    || !hash_equals((string)($_SESSION['google_admin_state'] ?? ''), $state)
    || (int)($_SESSION['google_admin_until'] ?? 0) < time())
    gatekeeperGoogleFail('Sign-in request expired. Please try again.');
$startedService = $_SESSION['google_admin_service'] ?? null;
$returnTo = $_SESSION['google_admin_return'] ?? 'gatekeeper';
unset($_SESSION['google_admin_state'], $_SESSION['google_admin_until'], $_SESSION['google_admin_service'], $_SESSION['google_admin_return']);
$cfgPath = '/etc/tarasec/gatekeeper-google.php';
$cfg = is_readable($cfgPath) ? require $cfgPath : null;
if (!is_array($cfg) || !preg_match('/^[a-f0-9]{64}$/D', (string)($cfg['shared_secret'] ?? '')))
    gatekeeperGoogleFail('Google sign-in is not configured.');
try { $provider = taraAdminServices($cfg); }
catch (Throwable $e) { gatekeeperGoogleFail('Administrator identity service is not configured.'); }
if (($cfg['agent_api'] ?? '') !== $provider['agent_api']) { gatekeeperGoogleFail('Administrator service credential configuration changed.'); }
if ($startedService !== $provider) gatekeeperGoogleFail('Administrator identity service changed. Start sign-in again.');
$curl = curl_init($provider['agent_api'].'?action=gatekeeper_redeem');
curl_setopt_array($curl, [CURLOPT_POST=>true, CURLOPT_HTTPHEADER=>[
    'Authorization: Bearer '.$cfg['shared_secret'], 'Content-Type: application/json'
], CURLOPT_POSTFIELDS=>json_encode(['id'=>$cfg['client_id'],'state'=>$state,'code'=>$code]),
    CURLOPT_RETURNTRANSFER=>true, CURLOPT_TIMEOUT=>8, CURLOPT_FOLLOWLOCATION=>false]);
$response = curl_exec($curl);
$http = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
curl_close($curl);
$identity = is_string($response) ? json_decode($response, true) : null;
if ($http !== 200 || !is_array($identity) || ($identity['ok'] ?? false) !== true
    || !filter_var($identity['email'] ?? null, FILTER_VALIDATE_EMAIL))
    gatekeeperGoogleFail('Google sign-in could not be verified.');
require __DIR__.'/dbfunc.php';
$conn = getConnection();
$email = strtolower((string)$identity['email']);
if (($cfg['authorization'] ?? '') === 'local_managers') {
    require_once __DIR__.'/google_local_managers.php';
    if (!gatekeeperLocalManager($email))
        gatekeeperGoogleFail('This Google account is not authorized by this unit.');
    // Keep a real local user ID for audit/account references, without persisting
    // an administrator password grant. Google session authority comes from the
    // root-owned manager list, independently of the legacy DB admin flag.
    $stmt = $conn->prepare('SELECT userId FROM user WHERE LOWER(username) = ? ORDER BY userId LIMIT 1');
    $stmt->bind_param('s', $email);
    $stmt->execute();
    $user = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if (!$user) {
        $password = bin2hex(random_bytes(64));
        $stmt = $conn->prepare("INSERT INTO user(username,password,isAdmin) VALUES (?, ?, b'0')");
        $stmt->bind_param('ss', $email, $password);
        $stmt->execute();
        $user = ['userId'=>$conn->insert_id];
        $stmt->close();
    }
} else {
    // Legacy manually configured clients retain the existing local DB check.
    $stmt = $conn->prepare('SELECT userId FROM user WHERE LOWER(username) = ? AND CAST(isAdmin AS UNSIGNED) = 1 LIMIT 1');
    $stmt->bind_param('s', $email);
    $stmt->execute();
    $user = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if (!$user) gatekeeperGoogleFail('This Google account is not an existing Gatekeeper administrator.');
}
$conn->close();
session_regenerate_id(true);
$_SESSION['userid'] = (int)$user['userId'];
$_SESSION['isAdmin'] = 1;
$_SESSION['hold'] = 0;
if ($returnTo === 'hotspot') {
    // The hotspot back office shares this PHP session but has its own login keys.
    $_SESSION['loggedin'] = true;
    $_SESSION['user'] = $email;
    $_SESSION['superuser'] = true;
    header('Location: ../hotspot/index.php?f=main', true, 303);
    exit;
}
header('Location: index.php?f=main', true, 303);
