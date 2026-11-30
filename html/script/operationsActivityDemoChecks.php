<?php
declare(strict_types=1);
/**
 * Named central checks for "is a demo exercise active?". Any match blocks
 * disruptive maintenance (such as reboots) on all pilot nodes.
 *
 * Every check is time-bounded: one abandoned row must not block reboots on
 * every demo node forever. Checks without their own expiry column count only
 * while the row was updated or seen within TARA_DEMO_STALE_HOURS.
 */
const TARA_DEMO_STALE_HOURS = 24;

function operationsActivityDemoChecks(): array {
    $stale = (int)TARA_DEMO_STALE_HOURS;
    return [
        'demoSshSession' => "SELECT EXISTS(SELECT 1 FROM demoSshSession WHERE state IN ('awaiting_node_a','demo_infected','awaiting_node_b','owner_clear_required') AND expires>NOW()) active",
        'demoAssistanceSession' => "SELECT EXISTS(SELECT 1 FROM demoAssistanceSession WHERE state IN ('active','contained','releasing') AND updatedAt>NOW()-INTERVAL $stale HOUR) active",
        'demo4Session' => 'SELECT EXISTS(SELECT 1 FROM demo4Session WHERE expiresAt>NOW()) active',
        'demo5Session' => "SELECT EXISTS(SELECT 1 FROM demo5Session WHERE state NOT IN ('released','expired') AND expiresAt>NOW()) active",
        'demoInfection' => "SELECT EXISTS(SELECT 1 FROM internalInfections WHERE active=b'1' AND why LIKE 'DEMO:%' AND lastSeen>NOW()-INTERVAL $stale HOUR) active",
    ];
}

/** Run all checks; returns the names of those that matched. Missing tables/columns throw (fail closed). */
function operationsActivityActiveDemoSources(mysqli $db): array {
    $sources = [];
    foreach (operationsActivityDemoChecks() as $name => $sql) {
        $row = $db->query($sql)->fetch_assoc();
        if ((bool)$row['active']) $sources[] = $name;
    }
    return $sources;
}
