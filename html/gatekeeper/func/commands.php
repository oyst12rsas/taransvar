<?php
/*
 * Operations command approvals (docs/OPERATIONS_COMMAND_APPROVALS.md).
 * Gatekeeper is an unverified channel: it records choices, the operations
 * worker verifies them against its own root-only record before anything runs.
 * It can never grant "Always run", and it can only make rules stricter.
 */

const COMMANDS_CHOICE_LABELS = [
    'no' => ['No', 'Do not run it now. It will be asked again next time.'],
    'run' => ['Run', 'Run it once. It will be asked again next time.'],
    'always_ask' => ['Always ask', 'Run it once and keep asking each time.'],
    'never' => ['Never', 'Do not run it, and never run or ask about it again.'],
];
const COMMANDS_STRICTER = ['always_run' => ['always_ask', 'never'], 'always_ask' => ['never'], 'never' => []];

function commandsIsIpv6OwnerQuestion(?string $json): bool
{
    return json_decode((string)$json, true) === ['/usr/local/lib/tarasec-operations/owner-choice', 'vpn-ipv6-input'];
}

function commandsEscape($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function commandsArgvText(?string $json): string
{
    $argv = json_decode((string)$json, true);
    if (!is_array($argv)) return '(unreadable)';
    return implode(' ', array_map(function ($part) {
        $part = (string)$part;
        return preg_match('/^[A-Za-z0-9_@%+=:,.\/{}*-]+$/', $part) ? $part : "'".str_replace("'", "'\\''", $part)."'";
    }, $argv));
}

function commandsAdminName(mysqli $conn): string
{
    $id = (int)($_SESSION['userid'] ?? 0);
    $stmt = $conn->prepare('SELECT username FROM user WHERE userId=?');
    $stmt->bind_param('i', $id); $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc(); $stmt->close();
    return 'gatekeeper:'.($row['username'] ?? ('user'.$id));
}

function commandsSubmit(mysqli $conn, array &$session, array $post): string
{
    if (!is_string($post['csrf'] ?? null) || !is_string($session['commandsCsrf'] ?? null)
        || !hash_equals($session['commandsCsrf'], $post['csrf']))
        throw new RuntimeException('The form expired. Reload and try again.');
    $now = microtime(true);
    $by = commandsAdminName($conn);
    if (($post['action'] ?? '') === 'decide') {
        $ask = is_string($post['ask'] ?? null) ? $post['ask'] : '';
        $choice = is_string($post['choice'] ?? null) ? $post['choice'] : '';
        if (!isset(COMMANDS_CHOICE_LABELS[$choice])) throw new RuntimeException('Unknown choice.');
        $conn->begin_transaction();
        try {
            $stmt = $conn->prepare("SELECT argv,allowedChoices,outcome FROM operationsCommandAsk WHERE askId=? AND decision='pending' AND deadline>? AND consumedAt IS NULL FOR UPDATE");
            $stmt->bind_param('sd', $ask, $now); $stmt->execute();
            $row = $stmt->get_result()->fetch_assoc(); $stmt->close();
            if (!$row) throw new RuntimeException('This question is no longer open.');
            $allowed = json_decode((string)$row['allowedChoices'], true);
            if ((commandsIsIpv6OwnerQuestion($row['argv']) && !in_array($choice, ['run', 'no'], true))
                || !in_array($choice, (array)($allowed['gatekeeper'] ?? []), true)
                || ($row['outcome'] === 'reopened' && !in_array($choice, ['no', 'run'], true)))
                throw new RuntimeException('That choice is not available in Gatekeeper for this command.');
            $stmt = $conn->prepare("UPDATE operationsCommandAsk SET decision=?, decidedBy=?, decidedVia='gatekeeper', decidedAt=? WHERE askId=? AND decision='pending'");
            $stmt->bind_param('ssds', $choice, $by, $now, $ask); $stmt->execute(); $stmt->close();
            $conn->commit();
        } catch (Throwable $e) { $conn->rollback(); throw $e; }
        if (commandsIsIpv6OwnerQuestion($row['argv']))
            return $choice === 'run' ? 'Recorded: keep broad VPN IPv6 access.' : 'Recorded: restrict VPN IPv6 access manually.';
        return 'Recorded "'.COMMANDS_CHOICE_LABELS[$choice][0].'". The operations worker applies it on its next check, within about a minute.';
    }
    if (($post['action'] ?? '') === 'reopen') {
        $ask = is_string($post['ask'] ?? null) ? $post['ask'] : '';
        $stmt = $conn->prepare("UPDATE operationsCommandAsk SET decision='pending', decidedBy=NULL, decidedVia=NULL, decidedAt=NULL, consumedAt=NULL, outcome='reopened' WHERE askId=? AND decision='no' AND outcome='declined_reopenable' AND consumedAt IS NOT NULL AND deadline>? AND JSON_CONTAINS(allowedChoices, '\"run\"', '$.gatekeeper')");
        $stmt->bind_param('sd', $ask, $now); $stmt->execute();
        $updated = $stmt->affected_rows; $stmt->close();
        if ($updated !== 1) throw new RuntimeException('This command can no longer be reopened.');
        return 'Command reopened for review. Choose Run to approve it once.';
    }
    if (($post['action'] ?? '') === 'tighten') {
        $key = is_string($post['rule'] ?? null) ? $post['rule'] : '';
        $flag = is_string($post['flag'] ?? null) ? $post['flag'] : '';
        $conn->begin_transaction();
        try {
            $stmt = $conn->prepare('SELECT flag FROM operationsCommand WHERE ruleKey=? FOR UPDATE');
            $stmt->bind_param('s', $key); $stmt->execute();
            $row = $stmt->get_result()->fetch_assoc(); $stmt->close();
            if (!$row) throw new RuntimeException('Rule not found.');
            if (!in_array($flag, COMMANDS_STRICTER[$row['flag']] ?? [], true))
                throw new RuntimeException('Gatekeeper can only make a rule stricter.');
            $stmt = $conn->prepare("UPDATE operationsCommand SET flag=?, flagChangedBy=?, flagChangedVia='gatekeeper', flagChangedAt=? WHERE ruleKey=?");
            $stmt->bind_param('ssds', $flag, $by, $now, $key); $stmt->execute(); $stmt->close();
            $conn->commit();
        } catch (Throwable $e) { $conn->rollback(); throw $e; }
        return 'Rule changed to "'.str_replace('_', ' ', $flag).'".';
    }
    throw new RuntimeException('Unknown action.');
}

function commands()
{
    if (!isAdmin()) { print '<p>Administrator login required.</p>'; return; }
    $conn = getConnection();
    $_SESSION['commandsCsrf'] ??= bin2hex(random_bytes(32));
    print '<style>
        .operations-commands { max-width: 70rem; margin: 1.5rem auto; padding: 0 1rem; text-align: left; }
        .operations-commands h1, .operations-commands h2 { text-align: left; }
        .operations-commands h1 { color: inherit; }
        .operations-commands .command-ask { border: 1px solid #777d6d; border-radius: 6px; background: #f6f7f2; color: #1d241a; padding: 1rem; margin: .75rem 0; }
        .operations-commands .command-ask h3 { margin: 0 0 .5rem; text-align: left; overflow-wrap: anywhere; }
        .operations-commands .command-meta { display: block; margin-top: .75rem; overflow-wrap: anywhere; }
        .operations-commands .command-actions { display: flex; flex-wrap: wrap; gap: .5rem; margin-top: .75rem; }
        .operations-commands button { padding: .35rem .65rem; cursor: pointer; }
        .operations-commands .command-table { overflow-x: auto; }
        .operations-commands .command-table table { width: 100%; }
    </style><section class="operations-commands"><h1>Operations decisions</h1>';
    try {
        $version = (int)($conn->query('SELECT dbVersion FROM setup LIMIT 1')->fetch_assoc()['dbVersion'] ?? 0);
        if ($version < 101) {
            print '<p>Command approvals need database version 101 or later (this server has '.$version.'). Run the standard upgrade.</p></section>';
            $conn->close();
            return;
        }
        if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
            try { $message = commandsSubmit($conn, $_SESSION, $_POST); }
            catch (RuntimeException $e) { $message = $e->getMessage(); }
            $_SESSION['commandsCsrf'] = bin2hex(random_bytes(32));
            print '<p><strong>'.commandsEscape($message).'</strong></p>';
        }
        $csrf = commandsEscape($_SESSION['commandsCsrf']);
        $now = microtime(true);

        print '<h2>Waiting for a decision</h2>';
        print '<p>Review each question or command before choosing.</p>';
        $stmt = $conn->prepare("SELECT askId,argv,approverRole,allowedChoices,outcome,reason,expectedResult,recoveryPlan,createdAt,deadline,issueKey FROM operationsCommandAsk WHERE decision='pending' AND deadline>? AND consumedAt IS NULL ORDER BY createdAt LIMIT 100");
        $stmt->bind_param('d', $now); $stmt->execute();
        $asks = $stmt->get_result()->fetch_all(MYSQLI_ASSOC); $stmt->close();
        if (!$asks) print '<p>No commands are waiting.</p>';
        foreach ($asks as $ask) {
            $allowed = (array)(json_decode((string)$ask['allowedChoices'], true)['gatekeeper'] ?? []);
            print '<article class="command-ask">';
            $ipv6Question = commandsIsIpv6OwnerQuestion($ask['argv']);
            if ($ipv6Question) {
                $allowed = array_intersect($allowed, ['run', 'no']);
                print '<h3>Allow all inbound IPv6 traffic from the VPN interface?</h3>';
                print '<p>Yes records your decision to keep broad access. No records that access should be restricted manually. The firewall stays as it is when you answer.</p>';
            } else {
                print '<h3><code>'.commandsEscape(commandsArgvText($ask['argv'])).'</code></h3>';
                print '<p>Why: '.commandsEscape($ask['reason']).'<br>Expected result: '.commandsEscape($ask['expectedResult'])
                    .'<br>Recovery: '.commandsEscape($ask['recoveryPlan']).'</p>';
            }
            print '<small class="command-meta">Issue: '.commandsEscape($ask['issueKey'])
                .' · Routed to: '.commandsEscape($ask['approverRole']).' · Open until '.commandsEscape(gmdate('Y-m-d H:i', (int)$ask['deadline'])).' UTC</small>';
            if ($ask['outcome'] === 'reopened') $allowed = array_intersect($allowed, ['no', 'run']);
            if (!$allowed) print '<p>This command cannot be answered from Gatekeeper.</p>';
            else {
                print '<form class="command-actions" method="post" action="index.php?f=commands"><input type="hidden" name="csrf" value="'.$csrf.'">'
                    .'<input type="hidden" name="action" value="decide"><input type="hidden" name="ask" value="'.commandsEscape($ask['askId']).'">';
                $labels = $ipv6Question ? [
                    'run' => ['Yes, keep broad access', 'Record the decision and keep the finding visible.'],
                    'no' => ['No, restrict access manually', 'Record the decision and wait for a fresh check after manual remediation.'],
                ] : COMMANDS_CHOICE_LABELS;
                foreach ($labels as $choice => [$label, $help])
                    if (in_array($choice, $allowed, true))
                        print '<button name="choice" value="'.$choice.'" title="'.commandsEscape($help).'">'.commandsEscape($label).'</button> ';
                print '</form>';
            }
            print '</article>';
        }

        print '<h2>Recent decisions</h2>';
        $rows = $conn->query("SELECT askId,argv,decision,decidedBy,decidedVia,decidedAt,outcome,exitCode,deadline,consumedAt,allowedChoices FROM operationsCommandAsk WHERE decision<>'pending' ORDER BY COALESCE(decidedAt,createdAt) DESC LIMIT 20")->fetch_all(MYSQLI_ASSOC);
        if (!$rows) print '<p>None yet.</p>';
        else {
            print '<div class="command-table"><table><tr><th>Command</th><th>Choice</th><th>By</th><th>Outcome</th><th>Review</th></tr>';
            foreach ($rows as $row) {
                print '<tr><td><code>'.commandsEscape(commandsArgvText($row['argv'])).'</code></td><td>'.commandsEscape(str_replace('_', ' ', $row['decision']))
                    .'</td><td>'.commandsEscape(trim(($row['decidedBy'] ?? '').' '.($row['decidedVia'] ? 'via '.$row['decidedVia'] : '')))
                    .'</td><td>'.commandsEscape(trim(($row['outcome'] === 'declined_reopenable' ? 'declined' : ($row['outcome'] ?? 'pending')).($row['exitCode'] !== null ? ' (exit '.$row['exitCode'].')' : ''))).'</td><td>';
                if ($row['decision'] === 'no' && $row['outcome'] === 'declined_reopenable' && $row['consumedAt'] !== null
                    && $row['deadline'] > $now && in_array('run', (array)(json_decode($row['allowedChoices'], true)['gatekeeper'] ?? []), true))
                    print '<form method="post" action="index.php?f=commands"><input type="hidden" name="csrf" value="'.$csrf.'">'
                        .'<input type="hidden" name="ask" value="'.commandsEscape($row['askId']).'">'
                        .'<button name="action" value="reopen">Reopen for review</button></form>';
                print '</td></tr>';
            }
            print '</table></div>';
        }

        print '<h2>Command rules</h2>';
        print '<p>Rules decide what happens when the agent proposes a matching command. <code>{name}</code> parts match a pattern; <code>{*}</code> matches any remaining arguments. You can make a rule stricter here. Loosening a rule to "always run" needs the verified app.</p>';
        $rules = $conn->query('SELECT ruleKey,argvTemplate,params,flag,source,timesProposed,timesRun,lastProposed,flagChangedBy FROM operationsCommand ORDER BY source, flag DESC, timesProposed DESC LIMIT 500')->fetch_all(MYSQLI_ASSOC);
        if (!$rules) print '<p>No rules yet. They appear when the agent proposes commands, and after the next worker check.</p>';
        else {
            print '<div class="command-table"><table><tr><th>Command</th><th>Rule</th><th>From</th><th>Proposed / run</th><th>Make stricter</th></tr>';
            foreach ($rules as $rule) {
                $params = json_decode((string)$rule['params'], true);
                $paramText = is_array($params) && $params ? ' <small>'.commandsEscape(json_encode($params, JSON_UNESCAPED_SLASHES)).'</small>' : '';
                print '<tr><td><code>'.commandsEscape(commandsArgvText($rule['argvTemplate'])).'</code>'.$paramText.'</td><td>'.commandsEscape(str_replace('_', ' ', $rule['flag']))
                    .'</td><td>'.commandsEscape($rule['source']).'</td><td>'.(int)$rule['timesProposed'].' / '.(int)$rule['timesRun'].'</td><td>';
                foreach (COMMANDS_STRICTER[$rule['flag']] ?? [] as $flag)
                    print '<form method="post" action="index.php?f=commands" style="display:inline"><input type="hidden" name="csrf" value="'.$csrf.'">'
                        .'<input type="hidden" name="action" value="tighten"><input type="hidden" name="rule" value="'.commandsEscape($rule['ruleKey']).'">'
                        .'<button name="flag" value="'.$flag.'">'.commandsEscape(str_replace('_', ' ', $flag)).'</button></form> ';
                print '</td></tr>';
            }
            print '</table></div>';
        }
    } catch (Throwable $e) {
        error_log('Command approvals page unavailable: '.get_class($e));
        print '<p>Command approvals are unavailable right now.</p>';
    }
    print '</section>';
    $conn->close();
}
