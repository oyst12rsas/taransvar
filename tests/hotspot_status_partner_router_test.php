<?php
// Run only against a disposable MariaDB:
//   HOTSPOT_STATUS_TEST_PORT=... php tests/hotspot_status_partner_router_test.php
// Hotspots tag traffic, so they must be in partner/partnerRouter. Checks that
// NetBird self-registration creates an "Auto registered" partner with an
// administrative partnerRouter row, and that 8091 heartbeats update partnerRouter
// (which Gatekeeper units and tagging read).
declare(strict_types=1);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

$port = (int)getenv('HOTSPOT_STATUS_TEST_PORT');
if (!$port) throw new RuntimeException('HOTSPOT_STATUS_TEST_PORT must identify a disposable DB');
$password = getenv('HOTSPOT_STATUS_TEST_PASSWORD') ?: '';
$dbName = 'tarasec_hotspot_status_test';

function sqlAll(mysqli $db, string $text): void
{
    $db->multi_query($text);
    do { if ($r = $db->store_result()) $r->free(); } while ($db->more_results() && $db->next_result());
}

function check(bool $ok, string $label): void
{
    if (!$ok) throw new RuntimeException("FAIL: $label");
    echo "PASS: $label\n";
}

function scalar(mysqli $db, string $sql)
{
    return $db->query($sql)->fetch_row()[0];
}

$db = new mysqli('127.0.0.1', 'root', $password, '', $port);
$db->query("DROP DATABASE IF EXISTS $dbName");
$db->query("CREATE DATABASE $dbName");
$db->select_db($dbName);
sqlAll($db, "
    CREATE TABLE setup(dbVersion INT);
    INSERT INTO setup VALUES(102);
    CREATE TABLE partner(partnerId INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100) NOT NULL,
        adminEmail VARCHAR(150) NULL, infoAdmin VARCHAR(255) NULL);
    INSERT INTO partner(partnerId, name) VALUES(1, 'Student owner');
    CREATE TABLE partnerRouter(routerId INT AUTO_INCREMENT PRIMARY KEY, partnerId INT NOT NULL,
        ip INT UNSIGNED NOT NULL, nettmask INT UNSIGNED NOT NULL, status TEXT,
        partnerStatusReceived TIMESTAMP NULL DEFAULT NULL);
    CREATE TABLE partnerRouterStatusLog(ip INT UNSIGNED NOT NULL, created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        status TEXT NULL, PRIMARY KEY(ip, created));
" . file_get_contents(__DIR__ . '/../db/migrate_hotspot_registration.sql'));

// Apply the real install.sql version 103 block twice: an upgrade may re-run it.
$install = file_get_contents(__DIR__ . '/../misc/install.sql');
if (!preg_match('/#version 103[^\n]*\n(.*?)(?=#\*\*\*\*\*\*\*\*|#version 104)/s', $install, $migration))
    throw new RuntimeException('install.sql version 103 not found');
$migration = preg_replace('/^#.*$/m', '', $migration[1]);
sqlAll($db, $migration);
sqlAll($db, $migration);

// Student: admin-registered public range plus administrative NetBird address.
$db->query("INSERT INTO partnerRouter(partnerId, ip, nettmask) VALUES(1, INET_ATON('81.0.0.0'), INET_ATON('255.255.255.0'))");
$db->query("INSERT INTO partnerRouter(partnerId, ip, nettmask, ipCategory)
    VALUES(1, INET_ATON('100.68.10.20'), INET_ATON('255.255.255.255'), 'administrative')");

// Copy the endpoints into a temp tree with a test DB connection. The identity
// file is the real one with only the /etc-based listener check replaced.
$temp = sys_get_temp_dir() . '/tarasec-hotspot-status-' . bin2hex(random_bytes(5));
mkdir($temp . '/script', 0700, true);
$src = __DIR__ . '/../html/script';
foreach (['statusReport.php', 'hotspotGatewayRegister.php', 'operationsIssues.php', 'upgradeNotices.php'] as $file) {
    copy("$src/$file", "$temp/script/$file");
}
file_put_contents("$temp/dbfunc.php", '<?php function getConnection() { return new mysqli("127.0.0.1", "root", '
    . var_export($password, true) . ', ' . var_export($dbName, true) . ', ' . $port . '); }');
$identity = file_get_contents("$src/hotspotRegistrationIdentity.php");
$identity = preg_replace(
    '/function hotspotRegistrationIdentity\(\): string\s*\{.*?\n\}\n/s',
    "function hotspotRegistrationIdentity(): string {\n"
    . "    \$peer = preg_replace('/^::ffff:/i', '', (string)(\$_SERVER['REMOTE_ADDR'] ?? ''));\n"
    . "    if (!hotspotOverlayIp(\$peer)) throw new RuntimeException('netbird_peer_required', 403);\n"
    . "    return \$peer;\n}\n",
    $identity, 1, $replaced);
if ($replaced !== 1) throw new RuntimeException('could not stub hotspotRegistrationIdentity');
file_put_contents("$temp/script/hotspotRegistrationIdentity.php", $identity);

function call(string $temp, string $script, string $peer, string $body = ''): string
{
    $runner = $temp . '/run.php';
    file_put_contents($runner, '<?php
$_SERVER["REMOTE_ADDR"] = ' . var_export($peer, true) . ';
$_SERVER["SERVER_PORT"] = "8091";
$_SERVER["REQUEST_METHOD"] = "POST";
$GLOBALS["__body"] = ' . var_export($body, true) . ';
stream_wrapper_unregister("php");
stream_wrapper_register("php", "BodyStream");
class BodyStream {
    private int $pos = 0; public $context;
    function stream_open($p, $m, $o, &$x) { return true; }
    function stream_read($n) { $s = substr($GLOBALS["__body"], $this->pos, $n); $this->pos += strlen($s); return $s; }
    function stream_eof() { return $this->pos >= strlen($GLOBALS["__body"]); }
    function stream_stat() { return []; }
    function stream_write($d) { fwrite(STDOUT, $d); return strlen($d); }
}
chdir(__DIR__ . "/script");
require __DIR__ . "/script/' . $script . '";');
    return trim((string)shell_exec('php ' . escapeshellarg($runner) . ' 2>&1'));
}

function report(string $temp, string $peer, string $marker): string
{
    return call($temp, 'statusReport.php', $peer, json_encode(['cron' => 1, 'marker' => $marker]));
}

function routerRow(mysqli $db, string $ip): ?array
{
    return $db->query("SELECT R.partnerId, P.name, R.ipCategory, INET_NTOA(R.nettmask) mask, R.status,
        R.partnerStatusReceived FROM partnerRouter R JOIN partner P ON P.partnerId=R.partnerId
        WHERE R.ip=INET_ATON('$ip')")->fetch_assoc();
}

try {
    check((int)scalar($db, 'SELECT dbVersion FROM setup') === 103, 'install.sql version 103 is applied (and re-runnable)');
    check(scalar($db, "SELECT ipCategory FROM partnerRouter WHERE ip=INET_ATON('81.0.0.0')") === 'public',
        'ipCategory defaults to public');

    // Admin-registered hotspot (Student).
    $reply = report($temp, '100.68.10.20', 'student');
    check($reply === 'ok', "admin-registered hotspot heartbeat accepted (reply: $reply)");
    $row = routerRow($db, '100.68.10.20');
    check(str_contains((string)$row['status'], 'student') && $row['partnerStatusReceived'] !== null,
        'Student heartbeat updates partnerRouter status and partnerStatusReceived');
    check((int)scalar($db, "SELECT COUNT(*) FROM partnerRouterStatusLog WHERE ip=INET_ATON('100.68.10.20')") === 1,
        'Student heartbeat is logged in partnerRouterStatusLog');
    check((int)scalar($db, 'SELECT COUNT(*) FROM partner') === 1, 'admin-registered hotspot gets no extra partner');

    // New hotspot self-registers over NetBird.
    $reply = call($temp, 'hotspotGatewayRegister.php', '100.68.30.40');
    check(str_contains($reply, '"auto_registered_partner"'), "registration creates partner records (reply: $reply)");
    $row = routerRow($db, '100.68.30.40');
    check($row !== null && $row['name'] === 'Auto registered', 'partner is named "Auto registered"');
    check($row['ipCategory'] === 'administrative' && $row['mask'] === '255.255.255.255',
        'partnerRouter row is an administrative /32 for the NetBird address');
    $reply = call($temp, 'hotspotGatewayRegister.php', '100.68.30.40');
    check(str_contains($reply, '"self_registered"'), "re-registration is accepted (reply: $reply)");
    check((int)scalar($db, "SELECT COUNT(*) FROM partner WHERE name='Auto registered'") === 1
        && (int)scalar($db, "SELECT COUNT(*) FROM partnerRouter WHERE ip=INET_ATON('100.68.30.40')") === 1,
        're-registration creates no duplicates');
    $reply = report($temp, '100.68.30.40', 'auto');
    $row = routerRow($db, '100.68.30.40');
    check($reply === 'ok' && str_contains((string)$row['status'], 'auto') && $row['partnerStatusReceived'] !== null,
        'auto-registered hotspot heartbeat updates partnerRouter');

    // Hotspot that self-registered before this change (registration row only).
    $db->query("INSERT INTO hotspotRegistration(overlayIp) VALUES(INET_ATON('100.68.50.60'))");
    $reply = report($temp, '100.68.50.60', 'legacy');
    $row = routerRow($db, '100.68.50.60');
    check($reply === 'ok' && $row !== null && $row['name'] === 'Auto registered'
        && str_contains((string)$row['status'], 'legacy'),
        "earlier self-registered hotspot gets partner records on its next heartbeat (reply: $reply)");

    // Unknown NetBird peer.
    $before = (int)scalar($db, 'SELECT COUNT(*) FROM partnerRouter');
    $reply = report($temp, '100.68.70.80', 'unknown');
    check($reply === 'unregistered hotspot' && (int)scalar($db, 'SELECT COUNT(*) FROM partnerRouter') === $before,
        "unregistered NetBird peer is rejected without creating records (reply: $reply)");
} finally {
    array_map('unlink', glob("$temp/script/*") ?: []);
    array_map('unlink', glob("$temp/*.php") ?: []);
    @rmdir("$temp/script");
    @rmdir($temp);
    $db->query("DROP DATABASE IF EXISTS $dbName");
}
