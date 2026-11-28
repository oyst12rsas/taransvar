<?php
// Failure messages must name the failing hop without leaking secrets or reply text.
require __DIR__.'/../misc/gateway_app_poll.php';
function checkPoll(bool $ok, string $message) { if (!$ok) throw new RuntimeException($message); }
$node = str_repeat('a', 32);
$observed = gatewayAccountFailure(502, ['ok'=>false, 'reason'=>'central_service_unavailable'], $node);
checkPoll($observed === 'Hosted account service call failed: HTTP 502, reason central_service_unavailable.', 'Observed wt-gw1 failure must show status and reason');
checkPoll(strpos(gatewayAccountFailure(0, null, $node), 'no HTTP response') !== false, 'Transport failure must be distinct');
checkPoll(strpos(gatewayAccountFailure(500, null, $node), 'not JSON') !== false, 'Non-JSON reply must be distinct');
checkPoll(strpos(gatewayAccountFailure(200, ['ok'=>true, 'service_node_id'=>'other'], $node), 'different service node') !== false, 'Identity mismatch must be distinct');
$hostile = gatewayAccountFailure(403, ['ok'=>false, 'reason'=>'secret=<script>abc', 'node_secret'=>'S3CRET'], $node);
checkPoll($hostile === 'Hosted account service call failed: HTTP 403.', 'Unexpected reason text must not be logged');
checkPoll(gatewayPollFailure(new UnitLinkException($observed)) === 'Hosted app collection failed. '.$observed, 'Link failure must carry its reason');
$db = gatewayPollFailure(new mysqli_sql_exception("Access denied for user 'x'@'db.internal'", 1045));
checkPoll($db === 'Hosted app collection failed: local database error 1045.', 'Database errors must not leak host or user');
checkPoll(strpos(gatewayPollFailure(new RuntimeException('token=SECRET')), 'SECRET') === false, 'Other exception text must not be logged');
echo "Gateway app poll checks passed.\n";
