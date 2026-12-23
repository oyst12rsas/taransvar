<?php
declare(strict_types=1);
require __DIR__.'/../html/gatekeeper/func/commands.php';
$fail = 0;
$expect = function (bool $ok, string $what) use (&$fail) { if (!$ok) { $fail++; echo "FAIL: $what\n"; } };
$expect(!isset(COMMANDS_CHOICE_LABELS['always_run']), 'Gatekeeper never offers Always run');
$order = ['always_run' => 0, 'always_ask' => 1, 'never' => 2];
foreach (COMMANDS_STRICTER as $from => $targets)
    foreach ($targets as $to) $expect($order[$to] > $order[$from], "$from -> $to is stricter");
$expect(COMMANDS_STRICTER['never'] === [], 'never cannot be changed from Gatekeeper');
$expect(commandsArgvText('["/usr/bin/systemctl","restart","x.service"]') === '/usr/bin/systemctl restart x.service', 'plain argv');
$expect(commandsArgvText('["/bin/sh","-c","a; b"]') === "/bin/sh -c 'a; b'", 'quoted argv');
$expect(commandsArgvText('not json') === '(unreadable)', 'unreadable argv');
$expect(commandsEscape('<b>') === '&lt;b&gt;', 'escaping');
echo $fail ? "FAILED ($fail)\n" : "OK\n";
exit($fail ? 1 : 0);
