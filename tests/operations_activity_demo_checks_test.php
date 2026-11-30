<?php
declare(strict_types=1);
require __DIR__.'/../html/script/operationsActivityDemoChecks.php';
$checks = operationsActivityDemoChecks();
$fail = 0;
$expect = function (bool $ok, string $what) use (&$fail) { if (!$ok) { $fail++; echo "FAIL: $what\n"; } };
$expect(array_keys($checks) === ['demoSshSession','demoAssistanceSession','demo4Session','demo5Session','demoInfection'], 'fixed check names');
foreach ($checks as $name => $sql) {
    // Every check must be time-bounded: an expiry column or a staleness window.
    $expect((bool)preg_match('/(expires|expiresAt)>NOW\(\)|>NOW\(\)-INTERVAL \d+ HOUR/', $sql), "$name is time-bounded");
    $expect(str_starts_with($sql, 'SELECT EXISTS(') && str_ends_with($sql, ') active'), "$name returns one active column");
}
$expect(str_contains($checks['demoAssistanceSession'], 'updatedAt>NOW()-INTERVAL 24 HOUR'), 'assistance sessions go stale after 24h without updates');
$expect(str_contains($checks['demoInfection'], 'lastSeen>NOW()-INTERVAL 24 HOUR'), 'demo infections go stale after 24h unseen');
echo $fail ? "FAILED ($fail)\n" : "OK\n";
exit($fail ? 1 : 0);
