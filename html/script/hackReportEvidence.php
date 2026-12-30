<?php

/* Is this connection tagged? hackReport decides; traffic is history only.
 * No record means clean. */

// A connection, or a report that only describes one, counts for this long
// after it was last seen: its port will be reused by something else.
const HACK_REPORT_CONNECTION_SECONDS = 3600;

/* The newest evidence about $ip:$port, or null when there is none (clean).
 * hackReportConnection holds the current severity per connection. A hackReport
 * row counts by itself only when it has no connection recorded: reports from
 * partners and local detectors, or from a taralink older than that table. */
function hackReportEvidence($conn, $ip, $port)
{
	$port = (int)$port;
	// Only explicit demo evidence expires after five minutes. Filter before
	// LIMIT so an expired demo cannot hide an older genuine report.
	// NULL/unknown provenance is treated as non-demo; real reports do not age out.
	$szSQL = "SELECT reportId, severity, infoSharePartners, why, reportedByIp,
	                 TIMESTAMPDIFF(SECOND, seenAt, NOW()) AS seconds_since
	            FROM (
	              SELECT R.reportId, C.severity, R.infoSharePartners, R.why, R.hrCategory,
	                     INET_NTOA(R.partnerIp) AS reportedByIp, C.lastSeen AS seenAt, 1 AS perConnection
	                FROM hackReportConnection C JOIN hackReport R ON R.reportId = C.reportId
	               WHERE C.ip = INET_ATON(?) AND (C.port = 0 OR C.port = ?)
	              UNION ALL
	              SELECT R.reportId, R.severity, R.infoSharePartners, R.why, R.hrCategory,
	                     INET_NTOA(R.partnerIp), COALESCE(R.lastSeen, R.created),
	                     CASE WHEN R.hrCategory IN ('unverified_threat_info', 'tagged_traffic') THEN 1 ELSE 0 END
	                FROM hackReport R
	               WHERE R.ip = INET_ATON(?) AND (R.port = 0 OR R.port = ?)
	                 AND NOT EXISTS (SELECT 1 FROM hackReportConnection X WHERE X.reportId = R.reportId)
	            ) E
	           WHERE (perConnection = 0
	                  OR TIMESTAMPDIFF(SECOND, seenAt, NOW()) < " . HACK_REPORT_CONNECTION_SECONDS . ")
	             AND (
	                 NOT (COALESCE(hrCategory, '') = 'demo' OR COALESCE(why, '') LIKE 'DEMO:%')
	                 OR TIMESTAMPDIFF(SECOND, seenAt, NOW()) BETWEEN 0 AND 299
	             )
	           ORDER BY seenAt DESC, reportId DESC LIMIT 1";
	$stmt = $conn->prepare($szSQL);
	$stmt->bind_param("sisi", $ip, $port, $ip, $port);
	$stmt->execute();
	$row = $stmt->get_result()->fetch_assoc();
	$stmt->close();
	return $row ?: null;
}
