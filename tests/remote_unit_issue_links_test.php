<?php
// On the DB server, another machine's issues link to that machine's own Gatekeeper.
require __DIR__.'/../html/script/managerOverviewIssues.php';   // loads unitsMore.php and the status views
function checkLinks(bool $ok, string $message) { if (!$ok) throw new RuntimeException($message); }

$roquefort = ['routerId'=>7, 'ip'=>'100.68.176.110', 'name'=>'Roquefort'];
$remote = unitRemoteGatekeeper($roquefort);
checkLinks($remote === 'http://100.68.176.110/gatekeeper/index.php', 'Another machine has its own Gatekeeper URL');
checkLinks(unitRemoteGatekeeper(['ip'=>'100.68.126.0']) === null, 'This machine (no routerId) stays local');
checkLinks(unitRemoteGatekeeper(['routerId'=>7, 'ip'=>'0.0.0.0']) === null, 'No usable address: stays local');
checkLinks(unitRemoteGatekeeper(['routerId'=>7, 'ip'=>'evil.example/x']) === null, 'Only an IPv4 address becomes a link');

$local = ['f'=>'unitsMore', 'view'=>'all', 'id'=>7];
checkLinks(unitIssueListUrl($remote, $local, true) === 'http://100.68.176.110/gatekeeper/index.php?f=unitsMore&view=all&issues=all',
    'Full list of a remote machine opens on that machine');
checkLinks(unitIssueListUrl($remote, $local, false) === 'http://100.68.176.110/gatekeeper/index.php?f=unitsMore&view=all&issues=open',
    'Open-only list of a remote machine opens on that machine');
checkLinks(unitIssueListUrl(null, ['f'=>'unitsMore', 'view'=>'all'], true) === 'index.php?f=unitsMore&view=all&issues=all',
    'This machine keeps its local link');

$agent = ['issues'=>[['key'=>'service:tarasec-node-firewall.service', 'description'=>'Service failed', 'status'=>'with_owner']]];
$html = operationsMaintenanceDetails($agent, false, $remote, 'Roquefort');
checkLinks(strpos($html, 'href="http://100.68.176.110/gatekeeper/index.php?f=issue&amp;key=service%3Atarasec-node-firewall.service"') !== false,
    'Each issue links to its page on the machine');
checkLinks(strpos($html, 'Open on Roquefort') !== false, 'The link names the machine');
checkLinks(strpos(operationsMaintenanceDetails($agent), 'Open on') === false, 'No machine link on this machine');
echo "Remote unit issue link checks passed.\n";
