<?php
// Operator guidance is delivered only to the registered reporting node that owns the issue.
function queueOperationsAssessmentRequest($conn, bool $admin, array &$session, array $post): string
{
    if (!$admin) throw new RuntimeException('Administrator login required.');
    if (!is_string($post['csrf'] ?? null) || !is_string($session['operationsAssessmentCsrf'] ?? null)
        || !hash_equals($session['operationsAssessmentCsrf'], $post['csrf']))
        throw new RuntimeException('The form expired. Reload and try again.');
    $schema = $conn->query('SELECT dbVersion FROM setup LIMIT 1')->fetch_assoc();
    if ((int)($schema['dbVersion'] ?? 0) < 106)
        throw new RuntimeException('Update the central database to version 106 before requesting AI assistance.');
    $issueKey = is_string($post['key'] ?? null) ? $post['key'] : '';
    $nodeIp = is_string($post['node_ip'] ?? null) ? $post['node_ip'] : '';
    if (!filter_var($nodeIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4))
        throw new RuntimeException('Invalid target node.');
    $guidance = trim(is_string($post['guidance'] ?? null) ? $post['guidance'] : '');
    if (strlen($guidance) < 10 || strlen($guidance) > 900 || preg_match('//u', $guidance) !== 1
        || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $guidance))
        throw new RuntimeException('Choose one proposed action or enter 10–900 bytes for the AI follow-up.');
    $conn->begin_transaction();
    try {
        $stmt = $conn->prepare('SELECT nodeIp FROM issue WHERE nodeIp=INET_ATON(?) AND issueKey=? AND status="awaiting_operator" FOR UPDATE');
        $stmt->bind_param('ss', $nodeIp, $issueKey); $stmt->execute();
        $issue = $stmt->get_result()->fetch_assoc(); $stmt->close();
        if (!$issue) throw new RuntimeException('This issue is no longer awaiting operator action. Reload the issue details.');
        $nodeIp = (int)$issue['nodeIp'];
        $stmt = $conn->prepare('SELECT requestId FROM operationsAssessmentRequest WHERE nodeIp=? AND acknowledgedAt IS NULL LIMIT 1 FOR UPDATE');
        $stmt->bind_param('i', $nodeIp); $stmt->execute();
        $pending = $stmt->get_result()->fetch_assoc(); $stmt->close();
        if ($pending) throw new RuntimeException('An AI follow-up is already waiting for this node to check in.');
        $requestId = bin2hex(random_bytes(16)); $createdAt = microtime(true);
        $createdBy = (int)($session['userid'] ?? 0);
        $stmt = $conn->prepare('INSERT INTO operationsAssessmentRequest (requestId,nodeIp,issueKey,guidance,createdBy,createdAt) VALUES (?,?,?,?,?,?)');
        $stmt->bind_param('sissid', $requestId, $nodeIp, $issueKey, $guidance, $createdBy, $createdAt);
        $stmt->execute(); $stmt->close();
        $conn->commit();
        return 'AI follow-up queued. It will reach the node on its next status report.';
    } catch (Throwable $error) { $conn->rollback(); throw $error; }
}

function acknowledgeOperationsAssessmentRequest($conn, string $sender, $agent): void
{
    if (!is_array($agent)) return;
    $schema = $conn->query('SELECT dbVersion FROM setup LIMIT 1')->fetch_assoc();
    if ((int)($schema['dbVersion'] ?? 0) < 106) return;
    $requestId = $agent['accepted_request_id'] ?? $agent['completed_request_id'] ?? null;
    if (!is_string($requestId) || !preg_match('/^[a-f0-9]{32}$/', $requestId)) return;
    $stmt = $conn->prepare('UPDATE operationsAssessmentRequest SET acknowledgedAt=COALESCE(acknowledgedAt,?) WHERE requestId=? AND nodeIp=INET_ATON(?)');
    $now = microtime(true);
    $stmt->bind_param('dss', $now, $requestId, $sender);
    $stmt->execute();
    $stmt->close();
}

function pendingOperationsAssessmentRequest($conn, string $sender): ?array
{
    $schema = $conn->query('SELECT dbVersion FROM setup LIMIT 1')->fetch_assoc();
    if ((int)($schema['dbVersion'] ?? 0) < 106) return null;
    $stmt = $conn->prepare('SELECT requestId,issueKey,guidance FROM operationsAssessmentRequest WHERE nodeIp=INET_ATON(?) AND acknowledgedAt IS NULL ORDER BY createdAt LIMIT 1');
    $stmt->bind_param('s', $sender);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if (!$row) return null;
    $request = ['id'=>$row['requestId'], 'issue_key'=>$row['issueKey'], 'operator_guidance'=>$row['guidance']];
    $json = json_encode($request, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    return is_string($json) && strlen($json) <= 4096 ? $request : null;
}
