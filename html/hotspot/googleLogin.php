<?php
// Address that starts Google sign-in, or "" when this unit has no Google login.
function hotspotGoogleLoginUrl($szPath = '/etc/tarasec/gatekeeper-google.php')
{
	$cCfg = is_readable($szPath) ? include $szPath : null;
	if (!is_array($cCfg) || !preg_match('/^[a-z0-9_-]{2,32}$/D', (string)($cCfg['client_id'] ?? ''))
		|| !preg_match('/^[a-f0-9]{64}$/D', (string)($cCfg['shared_secret'] ?? '')))
		return "";

	// Google returns to one registered address. Start there too, or the session
	// cookie is missing on return when this page was opened on another address.
	$szBase = "../gatekeeper/";
	$szSuffix = "google_callback.php";
	$szReturn = (string)($cCfg['return_url'] ?? '');
	if (preg_match('~^https?://[^\s"\'<>?#]+/google_callback\.php$~D', $szReturn))
		$szBase = substr($szReturn, 0, -strlen($szSuffix));
	return $szBase."google_start.php?return=hotspot";
}

// Google first when registered. The password form stays available, folded away,
// for when Google or the Internet is down, and opens after a failed attempt.
function hotspotLoginChoices($szGoogleUrl, $szForm, $bShowPassword)
{
	if ($szGoogleUrl == "")
		return $szForm;
	return '<p><a href="'.htmlspecialchars($szGoogleUrl, ENT_QUOTES, 'UTF-8').'" style="display:inline-block;padding:10px 18px;border-radius:4px;background:#1a73e8;color:#fff;text-decoration:none;font-weight:bold">Continue with Google</a></p>'
		.'<details'.($bShowPassword ? ' open' : '').'><summary style="cursor:pointer">Use username and password instead</summary>'.$szForm.'</details>';
}
