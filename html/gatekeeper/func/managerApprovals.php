<?php
require_once __DIR__ . '/../../managerRequestState.php';
function managerApprovals()
{
    if (!loggedIn() || !isAdmin()) {
        print '<h3>Administrator access required.</h3>';
        return;
    }

    $conn = getConnection();

    if (empty($_SESSION['managerApprovalCsrf'])) {
        $_SESSION['managerApprovalCsrf'] = bin2hex(random_bytes(24));
    }

    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        $csrf = (string)($_POST['csrf'] ?? '');
        if (!hash_equals((string)$_SESSION['managerApprovalCsrf'], $csrf)) {
            print '<p><font color="red">Invalid request token.</font></p>';
        } else {
            $id = (int)($_POST['requestId'] ?? 0);
            $decision = (string)($_POST['decision'] ?? '');
            $userId = (int)($_SESSION['userid'] ?? 0);

            if ($id > 0 && $decision === 'approve') {
                $stmt = $conn->prepare("UPDATE managerRequest SET gatewayApprovedTime=COALESCE(gatewayApprovedTime,NOW()), approvedByUserId=?, rejectedTime=NULL, expires=IF(credentialHash IS NOT NULL,NULL,expires), active=IF(credentialHash IS NOT NULL,b'1',active) WHERE managerRequestId=? AND rejectedTime IS NULL AND (expires IS NULL OR expires>NOW())");
                $stmt->bind_param('ii', $userId, $id);
                $stmt->execute();
                print $stmt->affected_rows > 0
                    ? '<p><font color="green">Manager request approved by this gateway.</font></p>'
                    : '<p><font color="red">This request must be unexpired and its email confirmed before approval.</font></p>';
                $stmt->close();
            } elseif ($id > 0 && $decision === 'reject') {
                $stmt = $conn->prepare("UPDATE managerRequest SET rejectedTime=NOW(), active=b'0' WHERE managerRequestId=?");
                $stmt->bind_param('i', $id);
                $stmt->execute();
                $stmt->close();
                print '<p>Manager request rejected.</p>';
            } elseif ($id > 0 && $decision === 'revoke') {
                // Revocation is intentionally different from rejection: the existing
                // verified request and credential remain known, but every manager API
                // immediately rejects it because active=0.
                $stmt = $conn->prepare("UPDATE managerRequest SET active=b'0' WHERE managerRequestId=? AND rejectedTime IS NULL");
                $stmt->bind_param('i', $id);
                $stmt->execute();
                $stmt->close();
                print '<p><font color="orange">App manager authorization revoked. Existing App credentials can no longer access this installation.</font></p>';
            } elseif ($id > 0 && $decision === 'reenable') {
                // Re-enable only an already fully verified and credentialled manager.
                $stmt = $conn->prepare("UPDATE managerRequest SET active=b'1', expires=NULL, approvedByUserId=? WHERE managerRequestId=? AND rejectedTime IS NULL AND gatewayApprovedTime IS NOT NULL AND credentialHash IS NOT NULL");
                $stmt->bind_param('ii', $userId, $id);
                $stmt->execute();
                print $stmt->affected_rows > 0
                    ? '<p><font color="green">App manager authorization re-enabled.</font></p>'
                    : '<p><font color="red">This manager cannot be re-enabled: its verification/approval/credential state is incomplete or it was rejected.</font></p>';
                $stmt->close();
            }
        }
    }

    print '<h2>Manager access approvals</h2>';
    print '<p>An app becomes an active manager once a gateway administrator approves the request. Every management login also needs a Google sign-in with the requested email address. Active managers can be revoked immediately from this page.</p>';

    $history = (string)($_GET['managerHistory'] ?? '') === '1';
    print $history
        ? '<p>Expired and rejected requests are shown as read-only history. <a href="?f=main">Back to current requests</a></p>'
        : '<p>Only current requests and unexpired manager grants are shown. <a href="?f=main&amp;managerHistory=1">View expired and rejected history</a></p>';
    $filter = $history
        ? " WHERE rejectedTime IS NOT NULL OR (expires IS NOT NULL AND expires<=NOW())"
        : " WHERE rejectedTime IS NULL AND (expires IS NULL OR expires>NOW())";
    $sql = "SELECT (expires IS NOT NULL AND expires<=NOW()) AS requestExpired,managerRequestId,created,email,credentialHash,credentialCreatedTime,emailVerifiedTime,gatewayApprovedTime,rejectedTime,CAST(active AS UNSIGNED) active,lastUsedTime,expires FROM managerRequest"
        . $filter . " ORDER BY managerRequestId DESC LIMIT 20";
    $result = $conn->query($sql);
    print '<table border="1" cellpadding="6" cellspacing="0"><tr><th>ID</th><th>Email</th><th>Created</th><th>Gateway admin</th><th>Credential</th><th>Status</th><th>Last used</th><th>Action</th></tr>';
    while ($row = $result->fetch_assoc()) {
        $id = (int)$row['managerRequestId'];
        $requestState = tarasecManagerRequestState($row);
        $active = $requestState['active'];
        $gatewayState = $row['gatewayApprovedTime'] ? 'Confirmed' : 'Waiting';
        $credentialState = $row['credentialCreatedTime'] ? 'Ready' : 'Generating';
        $fullyApproved = $row['gatewayApprovedTime'] && $row['credentialCreatedTime'];
        $status = strtoupper(str_replace('_', ' ', $requestState['state']));

        print '<tr>';
        print '<td>'.$id.'</td><td>'.htmlspecialchars($row['email']).'</td><td>'.htmlspecialchars($row['created']).'</td>';
        print '<td>'.$gatewayState.'</td><td>'.$credentialState.'</td><td><b>'.$status.'</b></td>';
        print '<td>'.htmlspecialchars((string)($row['lastUsedTime'] ?? '')).'</td><td>';

        if (!$history && !$requestState['expired'] && !$row['rejectedTime']) {
            print '<form method="post" style="display:inline"><input type="hidden" name="f" value="main"><input type="hidden" name="requestId" value="'.$id.'"><input type="hidden" name="csrf" value="'.htmlspecialchars($_SESSION['managerApprovalCsrf']).'">';
            if ($active) {
                print '<button name="decision" value="revoke" onclick="return confirm(\'Revoke this App manager immediately?\')">Revoke</button>';
            } elseif ($fullyApproved) {
                print '<button name="decision" value="reenable">Re-enable</button>';
            } elseif (!$row['gatewayApprovedTime']) {
                print '<button name="decision" value="approve">Approve</button> ';
                print '<button name="decision" value="reject">Reject</button>';
            }
            print '</form>';
        } else {
            print '&nbsp;';
        }
        print '</td></tr>';
    }
    print '</table>';
    $result->free();
    $conn->close();
}
