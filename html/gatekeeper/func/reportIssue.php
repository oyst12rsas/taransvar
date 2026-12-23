<?php
require_once __DIR__.'/manualIssues.php';
require_once __DIR__.'/agentStatusView.php';
require_once __DIR__.'/operationsStatusView.php';

function reportIssue()
{
    renderLocalIssues(true);
}

function renderLocalIssues(bool $newReport = false)
{
    if (!isAdmin()) { print '<p>Administrator login required.</p>'; return; }
    $conn = getConnection();
    $_SESSION['manualIssueCsrf'] ??= bin2hex(random_bytes(32));
    try {
        $server = manualIssueServer($conn);
        if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
            $message = manualIssueSubmit($conn, isAdmin(), $_SESSION, $_POST);
            $_SESSION['manualIssueCsrf'] = bin2hex(random_bytes(32));
            print '<p>'.agentStatusEscape($message).'</p>';
            $newReport = false;
        }
        $selectedKey = is_string($_GET['key'] ?? null) ? $_GET['key'] : null;
        $showAll = (($_GET['history'] ?? '') === 'all');
        $page = max(0, min(1000000, (int)($_GET['page'] ?? 0)));
        $listUrl = 'index.php?f=issues'.($showAll ? '&amp;history=all' : '');
        print '<h1>'.($newReport ? 'Report a new issue' : ($selectedKey !== null ? 'Issue details' : ($showAll ? 'Full issue history' : 'Open issues'))).'</h1><p>Server: '.agentStatusEscape($server['nickname']).' ('.agentStatusEscape($server['ip']).')</p>';
        print '<p><a href="index.php?f=issues">Open issues</a> · <a href="index.php?f=issues&amp;history=all">Full history, including solved issues</a> · <a href="index.php?f=reportIssue">Report a new issue</a></p>';
        if ($newReport) {
            print '<p>Describe what happened and what you expected. Avoid passwords, tokens and private data. Reports stay open until a fresh check verifies resolution. Repairs follow this server’s existing permissions.</p>';
            print '<form method="post" action="index.php?f=reportIssue"><input type="hidden" name="csrf" value="'.agentStatusEscape($_SESSION['manualIssueCsrf']).'">';
            print '<label>Problem and expected behaviour<br><textarea name="description" rows="6" cols="70" maxlength="4000" required></textarea></label><br><button name="action" value="report">Report issue</button></form>';
            $conn->close();
            return;
        }
        $issues = operationsStoredIssues($conn, $server['ip'], $showAll || $selectedKey !== null, $selectedKey !== null ? 0 : $page * 64, $selectedKey);
        $more = count($issues) > 64;
        $snapshot = $conn->query('SELECT networkStatus FROM setup LIMIT 1')->fetch_assoc();
        $status = json_decode((string)($snapshot['networkStatus'] ?? ''), true);
        $agent = is_array($status['operationsAgent'] ?? null) ? $status['operationsAgent'] : [];
        if (!$agent) print '<p>Worker status is unavailable in this server’s latest status report.</p>';
        $liveIssues = [];
        foreach (($agent['issues'] ?? []) as $item)
            if (is_array($item) && isset($item['key'])) $liveIssues[$item['key']] = $item;
        $agent['issues'] = array_slice($issues, 0, 64);
        foreach ($agent['issues'] as &$item)
            foreach (['status_explanation', 'verification_needed', 'last_attempt'] as $field)
                if (isset($liveIssues[$item['key']][$field]) && (float)($liveIssues[$item['key']]['checked_at'] ?? 0) >= (float)$item['checked_at'])
                    $item[$field] = $liveIssues[$item['key']][$field];
        unset($item);
        if ($selectedKey === null) {
            if (!$issues) print '<p>No issues in this list.</p>';
            else {
                print '<ul class="issue-list">';
                foreach (array_slice($issues, 0, 64) as $issue) {
                    $url = 'index.php?f=issue&amp;key='.rawurlencode($issue['key']);
                    $label = array('with_owner' => 'with you: settle it when done', 'settle_requested' => 'settled, being recorded')[$issue['status']] ?? str_replace('_', ' ', $issue['status']);
                    if ($issue['key'] === 'ssh_policy:closed_honeypot' && $issue['status'] === 'with_owner')
                        $label = 'optional decision';
                    print '<li><a href="'.$url.'">'.agentStatusEscape($issue['description']).'</a> — '.agentStatusEscape($label).'</li>';
                }
                print '</ul>';
            }
        } else {
            if (!$issues) print '<p>Issue not found on this server.</p>';
            else print operationsMaintenanceDetails($agent, true);
        }
        foreach (array_slice($issues, 0, 64) as $issue) {
            if ($selectedKey === null || $issue['status'] !== 'with_owner') continue;
            if ($issue['key'] === 'ssh_policy:closed_honeypot') {
                renderClosedSshChoice($issue, $_SESSION['manualIssueCsrf']);
                continue;
            }
            print '<details open><summary>This case is with you: settle it when it is done</summary><form method="post" action="index.php?f=issue&amp;key='.rawurlencode($issue['key']).'">';
            print '<p>The AI could not take it further and will not be asked about it again. Once you settle it, it is closed; if its check finds the problem again, it starts as a new issue.</p>';
            print '<input type="hidden" name="csrf" value="'.agentStatusEscape($_SESSION['manualIssueCsrf']).'"><input type="hidden" name="key" value="'.agentStatusEscape($issue['key']).'">';
            print '<label>What was done, or why it can stay as it is<br><textarea name="description" rows="3" cols="70" maxlength="4000" required></textarea></label><br><button name="action" value="settle">Mark as settled</button></form></details>';
        }
        foreach (array_slice($issues, 0, 64) as $issue) {
            if ($selectedKey === null || $issue['verification'] !== 'manual' || $issue['status'] === 'solved') continue;
            print '<details><summary>Verify resolution: '.agentStatusEscape($issue['description']).'</summary><form method="post" action="index.php?f=issue&amp;key='.rawurlencode($issue['key']).'">';
            print '<input type="hidden" name="csrf" value="'.agentStatusEscape($_SESSION['manualIssueCsrf']).'"><input type="hidden" name="key" value="'.agentStatusEscape($issue['key']).'">';
            print '<label>Fresh check performed and observed result<br><textarea name="description" rows="3" cols="70" maxlength="4000" required></textarea></label><br><button name="action" value="verify">Confirm verified resolution</button></form></details>';
        }
        if ($selectedKey === null && $page) print '<p><a href="'.$listUrl.'&amp;page='.($page-1).'">Previous issues</a></p>';
        if ($selectedKey === null && $more) print '<p><a href="'.$listUrl.'&amp;page='.($page+1).'">Next issues</a></p>';
    } catch (Throwable $e) { print '<p>'.agentStatusEscape($e->getMessage()).'</p>'; }
    $conn->close();
}

function renderClosedSshChoice(array $issue, string $csrf): void
{
    $answer = '';
    foreach (array_reverse($issue['history']) as $event) {
        if ($event['kind'] === 'discovered' || $event['kind'] === 'reopened') break;
        if (in_array($event['kind'], ['decoy_yes', 'decoy_ai'], true)) {
            $answer = $event['kind'];
            break;
        }
    }
    print '<h2>Optional SSH routing</h2><p>When the Google window is closed, new connections could reach the honeypot instead of being refused. These choices never change SSH or firewall rules.</p>';
    print '<form method="post" action="index.php?f=issue&amp;key=ssh_policy%3Aclosed_honeypot">';
    print '<input type="hidden" name="csrf" value="'.agentStatusEscape($csrf).'"><input type="hidden" name="key" value="ssh_policy:closed_honeypot">';
    print '<button name="action" value="decoy_yes">Yes, show setup</button> <button name="action" value="decoy_no">No, keep current behaviour</button> <button name="action" value="decoy_ai">Handle manually with AI</button></form>';
    if ($answer === 'decoy_yes') {
        print '<h3>Set up redirection on this server</h3><p>Keep your current session open. Verify independent console access and a new Google-approved login first. From a current, trusted TaraSec checkout, follow <code>docs/SSH_PORT_MIGRATION.md</code>.</p>';
        print '<p>Run <code>sudo python3 misc/ssh_port_setup.py</code> interactively. Enter the existing management port explicitly and retain your intended decoy ports. Blank answers can change ports or expand the range. Choose automatic rollback.</p>';
        print '<p>Open a fresh Google window and confirm from a new real SSH session within ten minutes as instructed. After expiry verify the honeypot without entering real credentials. An explicit policy setting resolves this question on the next check.</p>';
    } elseif ($answer === 'decoy_ai') {
        print '<h3>Copy this request to your AI assistant</h3><p>No data has been sent. Keep credentials and tokens private.</p>';
        print '<textarea readonly rows="6" cols="75">Help me review closed-window SSH honeypot routing on this TaraSec server. Start with read-only checks. Preserve my existing SSH port, decoy range and Google approval requirements. Explain console recovery, automatic rollback and how to test closed and approved connections safely. Wait for my confirmation before making changes.</textarea>';
    }
}
