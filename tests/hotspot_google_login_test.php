<?php
require __DIR__.'/../html/hotspot/googleLogin.php';
function check($ok, $what) { if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } }
function config($c) {
    $f = tempnam(sys_get_temp_dir(), 'glogin');
    file_put_contents($f, '<?php return '.var_export($c, true).';');
    $url = hotspotGoogleLoginUrl($f);
    unlink($f);
    return $url;
}
$c = ['client_id'=>'gk-test', 'shared_secret'=>str_repeat('a', 64)];
check(hotspotGoogleLoginUrl('/nonexistent') === '', 'no config');
check(config(['client_id'=>'gk-test', 'shared_secret'=>'']) === '', 'incomplete config');
check(config($c) === '../gatekeeper/google_start.php?return=hotspot', 'relative fallback');
check(config($c + ['return_url'=>'http://100.64.0.1/gatekeeper/google_callback.php'])
    === 'http://100.64.0.1/gatekeeper/google_start.php?return=hotspot', 'registered address');
check(config($c + ['return_url'=>'javascript:alert(1)//google_callback.php'])
    === '../gatekeeper/google_start.php?return=hotspot', 'unsafe address ignored');
check(hotspotLoginChoices('', '<form>', false) === '<form>', 'password only');
$html = hotspotLoginChoices('g?a=1&b=2', '<form>', false);
check(strpos($html, 'Continue with Google') < strpos($html, '<form>'), 'Google first');
check(str_contains($html, '<details><summary'), 'password folded');
check(str_contains($html, 'g?a=1&amp;b=2'), 'escaped link');
check(str_contains(hotspotLoginChoices('g', '<form>', true), '<details open>'), 'open after failure');
echo "Hotspot Google login tests passed\n";

// No URL parameter may grant a login.
foreach (['index.php', 'funcs.php', 'content.php'] as $f)
    check(!str_contains(file_get_contents(__DIR__.'/../html/hotspot/'.$f), 'hereIam'), "$f has no login bypass");
echo "No login bypass\n";
