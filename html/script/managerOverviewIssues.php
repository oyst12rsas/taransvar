<?php
// The app's Server status panel used to compute its own dots from raw status
// fields and never saw operations-agent, AI or firewall problems. Send the
// issue list Gatekeeper computes (unitsMore.php) so both show the same rules
// and new checks reach the app without an app release.
require_once __DIR__.'/../gatekeeper/func/unitsMore.php';

function managerOverviewIssues(array $status, ?int $secondsSince): ?array
{
    try {
        $issues = array();
        foreach (collectUnitIssues($status, $secondsSince ?? 0, 'local') as $issue) {
            // Information rows (green) are not issues: the app shows only red and yellow.
            if (($issue['severity'] ?? '') === 'green') continue;
            $severity = ($issue['severity'] ?? '') === 'red' ? 'red' : 'yellow';
            $issues[] = array('severity' => $severity,
                'label' => substr(strip_tags((string)($issue['label'] ?? '')), 0, 80),
                'message' => substr(strip_tags((string)($issue['message'] ?? '')), 0, 600));
        }
        return array_slice($issues, 0, 40);
    } catch (Throwable $e) {
        // Unknown is not healthy: the app must show "issues unavailable".
        error_log('managerOverviewIssues: '.get_class($e));
        return null;
    }
}
