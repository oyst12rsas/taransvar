#!/bin/bash
# TaraSec captive portal ThemeSpec for openNDS 10.x.
# Self-contained for captive portal mini-browsers.

title="TaraSec Hotspot"
download_data_files() { :; }
download_image_files() { :; }

generate_splash_sequence() {
    if access_allowed; then
        authenticated_status_page
    else
        denied_page
    fi
}

header() {
    echo "<!doctype html>
<html lang=\"en\"><head>
<meta http-equiv=\"Cache-Control\" content=\"no-cache, no-store, must-revalidate\">
<meta http-equiv=\"Pragma\" content=\"no-cache\"><meta http-equiv=\"Expires\" content=\"0\">
<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<title>TaraSec Hotspot</title>
<style>*{box-sizing:border-box}body{margin:0;font-family:Arial,Helvetica,sans-serif;background:#eef3f8;color:#172233;line-height:1.45}.top{background:#17212d;color:#fff;padding:15px 20px;font-weight:700;font-size:20px}.top span{font-weight:400;color:#b8c5d3;font-size:13px;margin-left:8px}.hero{background:linear-gradient(135deg,#1265ad,#268bc7);color:#fff;padding:28px 18px}.wrap{max-width:760px;margin:auto}.hero h1{font-size:30px;margin:0 0 8px}.hero p{margin:0;opacity:.95}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-top:18px}.status{background:#17212d;border-radius:10px;padding:14px}.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:#35c96f;margin-right:7px}.card{background:#fff;margin:18px auto;padding:22px;border-radius:12px;box-shadow:0 4px 16px rgba(22,43,67,.12)}h2{margin-top:0;color:#1265ad}.lead{font-size:17px}.note{background:#eef7ff;border-left:4px solid #268bc7;padding:12px;margin:15px 0}.research{background:#f6f8fa;border-radius:9px;padding:13px;margin:15px 0;font-size:14px}.btn{display:block;width:100%;border:0;border-radius:8px;padding:14px 18px;background:#1265ad;color:#fff;font-size:17px;font-weight:700;cursor:pointer;text-align:center;text-decoration:none;margin-top:10px}.btn2{background:#fff;color:#1265ad;border:1px solid #1265ad}.btnlogout{background:#a43737}.field{width:100%;padding:12px;border:1px solid #b9c7d5;border-radius:7px;font-size:16px;margin:5px 0 12px}.small{font-size:12px;color:#68788a;margin-top:15px}.ok{font-size:24px;color:#168b4a;font-weight:700}.bad{font-size:22px;color:#a43737;font-weight:700}code{font-size:15px;background:#fff;padding:2px 5px;border-radius:4px}@media(max-width:520px){.grid{grid-template-columns:1fr}.hero h1{font-size:25px}.card{margin:12px;padding:17px}}</style>
</head><body><div class=\"top\">TaraSec <span>Hotspot</span></div>
<div class=\"hero\"><div class=\"wrap\"><h1>Security &amp; connectivity</h1><p>Internet access through a TaraSec-enabled hotspot.</p><div class=\"grid\"><div class=\"status\"><span class=\"dot\"></span><b>Connectivity</b><br>Hotspot available</div><div class=\"status\"><span class=\"dot\"></span><b>TaraSec</b><br>Protection active</div></div></div></div><div class=\"wrap\"><div class=\"card\">"
}

footer() {
    year=$(date +'%Y')
    echo "<div class=\"small\">TaraSec / Taransvar &middot; $year<br>This page is served locally by the hotspot.</div></div></div></body></html>"
    exit 0
}

access_allowed() {
    /usr/local/sbin/tarasec-access-check "$clientip"
}

hotspot_web_base() {
    local host="${gatewayaddress%%:*}"
    [ -n "$host" ] || host="192.168.50.1"
    printf 'http://%s:8080/hotspot' "$host"
}

authenticated_status_page() {
    # Shown while openNDS has yet to let the device through, so leaving too soon
    # leads straight back here. Wait, and stay once the guest uses the page.
    local loginbase
    loginbase="$(hotspot_web_base)"
    echo "<div class=\"ok\">Internet access active</div>
<p class=\"lead\">This device is already authorized on this TaraSec hotspot.</p>
<div class=\"note\">Connecting this device. This can take a few seconds, and no confirmation is needed.</div>
<script>(function(){var t=setTimeout(function(){window.location.replace('http://neverssl.com/');},6000);function stay(){clearTimeout(t);}['touchstart','mousedown','keydown','wheel'].forEach(function(e){window.addEventListener(e,stay);});})();</script>
<a class=\"btn\" href=\"http://neverssl.com/\">Open Internet</a>
<a class=\"btn btnlogout\" href=\"$loginbase/portal_status.php\">Log out</a>
<a class=\"btn btn2\" href=\"$loginbase/portal_status.php\">My access / account information</a>
<div class=\"note\"><b>Get the TaraSec app</b><br>The TaraSec app is the recommended way to use TaraSec hotspots, manage your TaraSec identity and participate in TaraSec demos.</div>
<a class=\"btn btn2\" href=\"https://tarasec.org/app\">TaraSec app</a>
<div class=\"note\"><b>About this hotspot</b><br>Learn about TaraSec and Taransvar, hotspot security, acceptable use and privacy from the information links below.</div>
<form action=\"/opennds_preauth/\" method=\"get\"><input type=\"hidden\" name=\"fas\" value=\"$fas\">$custom_passthrough<input type=\"hidden\" name=\"terms\" value=\"yes\"><input class=\"btn btn2\" type=\"submit\" value=\"TaraSec / Taransvar information\"></form>"
    footer
}

denied_page() {
    local loginbase test_setup
    loginbase="$(hotspot_web_base)"
    test_setup="$(/usr/local/sbin/tarasec-single-subscriber 2>/dev/null || true)"
    echo "<div class=\"bad\">Internet access is not active</div><p>This device does not currently have access on this hotspot.</p>
<div class=\"note\"><b>Recommended: TaraSec app</b><br>The TaraSec app is the easiest way to use TaraSec hotspots, manage your TaraSec identity and participate in TaraSec demos.</div>
<a class=\"btn\" href=\"https://tarasec.org/app\">Get the TaraSec app</a>
<div class=\"note\"><b>Already using the app?</b><br>Open the TaraSec app and choose <b>Use this account on current hotspot</b>.</div>
<a class=\"btn btn2\" href=\"tarasec://identity\">Open the TaraSec app</a>"

    if [ "$test_setup" = "1" ]; then
        echo "<div class=\"note\"><b>Hotspot test setup</b><br>This hotspot is currently configured with a local test account. Its username and password are intentionally not displayed on the captive portal.<br><br><b>Hotspot operator:</b> use the enrolled Google manager account and its authenticator to sign in to the administration system. No local hotspot administrator is created automatically.</div>
<a class=\"btn btn2\" href=\"$loginbase/index.php?f=main_login\">Hotspot administration</a>"
    fi

    # Only gateways enrolled for Google login have this file.
    if [ -s /etc/tarasec/gatekeeper-google.php ]; then
        echo "<h2 style=\"margin-top:24px\">Log in with Google</h2>
<p>Use the Google account whose email is registered with the hotspot operator.</p>
<form action=\"$loginbase/portal_google.php\" method=\"get\"><input type=\"hidden\" name=\"fas\" value=\"$fas\"><input class=\"btn\" type=\"submit\" value=\"Continue with Google\"></form>
<p class=\"small\">If Google does not open here, open <code>$loginbase/portal_google.php</code> in your normal browser.</p>"
    fi

    echo "<h2 style=\"margin-top:24px\">Local hotspot account</h2>
<p>Log in with a local hotspot username and password supplied by the hotspot operator. Your local subscription or quota determines whether hotspot access is authorized.</p>
<form id=\"tslogin\" action=\"$loginbase/portal_login.php\" method=\"post\">
<input type=\"hidden\" name=\"client_ip\" value=\"$clientip\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
$custom_inputs
<label for=\"tsuser\"><b>Username</b></label><input id=\"tsuser\" class=\"field\" name=\"name\" autocomplete=\"username\" required>
<label for=\"tspass\"><b>Password</b></label><input id=\"tspass\" class=\"field\" name=\"pass\" type=\"password\" autocomplete=\"current-password\" required>
<label class=\"small\" style=\"display:block;margin:0 0 12px\"><input id=\"tsremember\" type=\"checkbox\" checked> Remember username on this device</label>
<label class=\"small\" style=\"display:block;margin:0 0 12px\"><input type=\"checkbox\" name=\"remember_device\" value=\"1\" checked> Keep me logged in on this device</label>
<input class=\"btn\" type=\"submit\" value=\"Log in\"></form>
<script>(function(){try{var f=document.getElementById('tslogin'),u=document.getElementById('tsuser'),r=document.getElementById('tsremember'),k='tarasec_hotspot_username';var v=localStorage.getItem(k);if(v){u.value=v;}f.addEventListener('submit',function(){if(r.checked){localStorage.setItem(k,u.value);}else{localStorage.removeItem(k);}});}catch(e){}})();</script>
<div class=\"note\"><b>Need access?</b><br>Available plans and payment options are shown below when online payment is configured. You can also ask the hotspot operator for access.</div>"
    read_terms
    footer
}

thankyou_page() { authenticated_status_page; }

landing_page() {
    configure_log_location; . "$mountpoint/ndscids/ndsinfo"; auth_log
    if [ "$ndsstatus" = "authenticated" ]; then
        echo "<div class=\"ok\">Hotspot access authorized</div><p>This hotspot has authorized this device. This does not verify that the public Internet is reachable.</p><p>You can close this window and try browsing. The TaraSec app performs a separate Internet connectivity check.</p>"
        footer
    else
        echo "<div class=\"bad\">Connection was not authorized</div><p>The request may have timed out. Please try again.</p><form><input class=\"btn\" type=\"button\" value=\"Try again\" onClick=\"location.href='http://$gatewayfqdn'\"></form>"
        footer
    fi
}

read_terms() { echo "<form action=\"/opennds_preauth/\" method=\"get\"><input type=\"hidden\" name=\"fas\" value=\"$fas\">$custom_passthrough<input type=\"hidden\" name=\"terms\" value=\"yes\"><input class=\"btn btn2\" type=\"submit\" value=\"Terms &amp; privacy\"></form>"; }

display_terms() {
    echo "<h2>TaraSec / Taransvar</h2><p><b>TaraSec</b> provides the hotspot connectivity and security functions used on this network. <b>Taransvar</b> is the wider collaborative approach behind the project.</p><p><b>Acceptable use.</b> Do not use this connection to attack systems, distribute malware, send abusive automated traffic, evade access controls, or otherwise misuse the service.</p><p><b>Security.</b> The hotspot may restrict or report network traffic when necessary to operate the service or protect networks. Security indicators are technical signals and can have innocent explanations, including accidental infection.</p><p><b>Connection data.</b> The hotspot necessarily handles technical information required to route and authorize your connection. TaraSec should avoid collecting unnecessary personal information from clean devices.</p><p><b>Optional participation.</b> Research participation, precise geographic location and other optional contributions require separate explanation and user choice. They are not implied by accepting basic hotspot access.</p><p><b>No guarantee.</b> Internet and security services can fail or be interrupted. Users remain responsible for protecting important data and devices.</p><form><input class=\"btn\" type=\"button\" value=\"Return\" onClick=\"history.go(-1);return true;\"></form>"
    footer
}

session_length="0"; upload_rate="0"; download_rate="0"; upload_quota="0"; download_quota="0"
quotas="$session_length $upload_rate $download_rate $upload_quota $download_quota"
ndscustomparams=""; ndscustomimages=""; ndscustomfiles=""; ndsparamlist="$ndsparamlist"; additionalthemevars=""; fasvarlist="$fasvarlist"; userinfo="$title"
