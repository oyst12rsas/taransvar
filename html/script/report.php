<?php
ini_set('display_errors', '0');
error_reporting(E_ALL);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

include '../dbfunc.php';
include '../taraLib.php';

header('Content-Type: text/plain; charset=utf-8');

// A repeat of the same incident within this many minutes of its lastSeen
// refreshes the existing hack report instead of adding a new one.
// Keep in step with HACK_REPORT_INCIDENT_WINDOW_MINUTES in taralink.
const HACK_REPORT_INCIDENT_WINDOW_MINUTES = 60;

function reportFail(int $status, string $message): void
{
    http_response_code($status);
    echo 'error: ' . $message;
    exit;
}

// Reports authorize the observed peer, not caller-supplied forwarding headers.
$sender = (string)($_SERVER['REMOTE_ADDR'] ?? '');
if (strncasecmp($sender, '::ffff:', 7) === 0) {
    $sender = substr($sender, 7);
}

if (!filter_var($sender, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
    reportFail(403, 'invalid sender');
}

if (!isset($_GET['ip'], $_GET['port'])) {
    reportFail(400, 'missing ip or port');
}

$ip = trim((string)$_GET['ip']);
if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
    reportFail(400, 'invalid ip');
}

$port = filter_var($_GET['port'], FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 0, 'max_range' => 65535]
]);
if ($port === false) {
    reportFail(400, 'invalid port');
}

$why = isset($_GET['wt']) ? trim((string)$_GET['wt']) : 'hack';
if ($why === '') {
    $why = 'hack';
}
$why = substr($why, 0, 255);

$category = isset($_GET['code']) ? trim((string)$_GET['code']) : 'other';
$allowedCategories = [
    'login_fail', 'tagged_traffic', 'from_dbserver', 'from_partner',
    'ssh_fail', 'ssh_when_blocked', 'iptables', 'attack_severity_1',
    'attack_severity_3', 'attack_severity_7', 'unverified_threat_info',
    'other', 'demo'
];
if (!in_array($category, $allowedCategories, true)) {
    $category = 'other';
}

// Demo provenance is deliberately carried in the explanatory text because
// that text already travels with ELABORATED_THREAT_INFO and through partner
// forwarding. Never let an intermediate node's generic code=from_partner
// erase the fact that this report originated from the TaraSec demo control.
if (strncmp($why, 'DEMO:', 5) === 0) {
    $category = 'demo';
}

// Older senders did not include severity. Preserve their historical threat
// meaning, while allowing an explicit zero to carry a clean notification.
$severity = isset($_GET['severity'])
    ? filter_var($_GET['severity'], FILTER_VALIDATE_INT, [
        'options' => ['min_range' => 0, 'max_range' => 15]
    ])
    : 7;
if ($severity === false) {
    reportFail(400, 'invalid severity');
}

$observedTag = isset($_GET['observed_tag']) ? filter_var($_GET['observed_tag'], FILTER_VALIDATE_INT,
    ['options'=>['min_range'=>0,'max_range'=>65535]]) : null;
$observedAt = isset($_GET['observed_at']) ? filter_var($_GET['observed_at'], FILTER_VALIDATE_INT,
    ['options'=>['min_range'=>1,'max_range'=>time()+5]]) : null;
if ($observedTag === false || $observedAt === false) reportFail(400, 'invalid tag observation');

function recordPartnerIncident(mysqli $conn,int $reportId,string $ip,int $port,string $sender,?int $tag,?int $at): void {
    // Installing the report endpoint before the optional migration must not break
    // ordinary incident ingestion. Failure is logged, and the demo cannot succeed.
    try {
        require_once __DIR__.'/partnerIncidentLib.php';
        partnerIncidentRecord($conn,$reportId,$ip,$port,$sender,$tag,$at);
        require_once __DIR__.'/partnerObservationLib.php';
        global $severity,$category,$why;
        partnerObservationStart($conn,$reportId,$ip,$tag,$at,(int)$severity,$category,$why);
    } catch(Throwable $e) { error_log('Partner incident processing failed: '.$e->getMessage()); }
}

$ourId = isset($_GET['ourid']) ? (int)$_GET['ourid'] : 0;
$fromPort = isset($_SERVER['REMOTE_PORT']) ? (int)$_SERVER['REMOTE_PORT'] : 0;

try {
    $conn = getConnection();

    // A hack report is a control-plane message. Accept it only from a known
    // partner router or one of this node's configured global DB servers.
    $sql = "SELECT 1 FROM partnerRouter WHERE ip = INET_ATON(?) LIMIT 1";
    $stmt = $conn->prepare($sql);
    $stmt->bind_param('s', $sender);
    $stmt->execute();
    $trustedSender = (bool)$stmt->get_result()->fetch_row();
    $stmt->close();

    if (!$trustedSender) {
        $sql = "SELECT 1 FROM setup
                WHERE globalDb1ip = INET_ATON(?)
                   OR globalDb2ip = INET_ATON(?)
                   OR globalDb3ip = INET_ATON(?)
                LIMIT 1";
        $stmt = $conn->prepare($sql);
        $stmt->bind_param('sss', $sender, $sender, $sender);
        $stmt->execute();
        $trustedSender = (bool)$stmt->get_result()->fetch_row();
        $stmt->close();
    }

    if (!$trustedSender) {
        $conn->close();
        reportFail(403, 'untrusted sender');
    }

    // First resolve the race where the owner confession reached the global DB
    // before the victim's report. A confession-created row is deliberately
    // incomplete (sentByIp is NULL) and is only eligible for five seconds.
    // ownerConfirmedTime, rather than remoteUnitId, is the authoritative marker:
    // the owner may have confirmed responsibility before resolving the exact unit.
    $sql = "SELECT reportId
            FROM hackReport
            WHERE ip = INET_ATON(?)
              AND port = ?
              AND ownerConfirmedTime IS NOT NULL
              AND sentByIp IS NULL
              AND created >= NOW() - INTERVAL 5 SECOND
            ORDER BY created DESC
            LIMIT 1";
    $stmt = $conn->prepare($sql);
    $stmt->bind_param('si', $ip, $port);
    $stmt->execute();
    $confessedRow = $stmt->get_result()->fetch_assoc();
    $stmt->close();

    if ($confessedRow) {
        $reportId = (int)$confessedRow['reportId'];
        $sql = "UPDATE hackReport
                SET partnerIp = INET_ATON(?), partnerPort = ?, hrCategory = ?, why = ?, severity = ?,
                    sentByIp = INET_ATON(?), ipOwnerId = ?, lastSeen = NOW(), count = count + 1
                WHERE reportId = ?";
        $stmt = $conn->prepare($sql);
        $stmt->bind_param('sissisii', $sender, $fromPort, $category, $why, $severity, $sender, $ourId, $reportId);
        $stmt->execute();
        $stmt->close();
        recordPartnerIncident($conn,$reportId,$ip,(int)$port,$sender,$observedTag,$observedAt);
        $conn->close();
        error_log('Hack report completed confession-first reportId=' . $reportId . ' sender=' . $sender);
        echo 'ok';
        exit;
    }

    // One report per incident: the same reporter reporting the same source in
    // the same category is one incident while it keeps recurring. Source ports
    // change with every connection, so they are not part of the key, except
    // when the source is this unit's own address (adminIP): then the port is
    // what identifies the NAT'ed device, which taralink later records in
    // hackReport.unitId, so reports about different devices stay separate.
    // A repeat within the window refreshes lastSeen on the existing report;
    // after the window without a repeat, a new report starts a new incident.
    $sql = "SELECT reportId
            FROM hackReport
            WHERE ip = INET_ATON(?)
              AND sentByIp = INET_ATON(?)
              AND hrCategory = ?
              AND lastSeen >= NOW() - INTERVAL " . HACK_REPORT_INCIDENT_WINDOW_MINUTES . " MINUTE
              AND (ip <> (SELECT adminIP FROM setup LIMIT 1) OR port = ?)
            ORDER BY lastSeen DESC
            LIMIT 1";
    $stmt = $conn->prepare($sql);
    $stmt->bind_param('sssi', $ip, $sender, $category, $port);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();

    if ($row) {
        $reportId = (int)$row['reportId'];
        $stmt = $conn->prepare('UPDATE hackReport SET count = count + 1, severity = GREATEST(severity, ?), lastSeen = NOW() WHERE reportId = ?');
        $stmt->bind_param('ii', $severity, $reportId);
        $stmt->execute();
        $stmt->close();
    } else {
        $sql = "INSERT INTO hackReport
                    (ip, port, partnerIp, partnerPort, hrCategory, why, sentByIp, ipOwnerId, severity)
                VALUES
                    (INET_ATON(?), ?, INET_ATON(?), ?, ?, ?, INET_ATON(?), ?, ?)";
        $stmt = $conn->prepare($sql);
        $stmt->bind_param('sisisssii', $ip, $port, $sender, $fromPort, $category, $why, $sender, $ourId, $severity);
        $stmt->execute();
        $reportId = (int)$conn->insert_id;
        $stmt->close();
    }

    recordPartnerIncident($conn,$reportId,$ip,(int)$port,$sender,$observedTag,$observedAt);
    $conn->close();
    error_log('Hack report accepted reportId=' . $reportId . ' sender=' . $sender . ' source=' . $ip . ':' . $port . ' category=' . $category);
    echo 'ok';
} catch (Throwable $e) {
    error_log('Hack report endpoint failed. Sender=' . $sender . ' IP=' . $ip . ':' . $port . ' Error=' . $e->getMessage());
    reportFail(500, 'database failure');
}

