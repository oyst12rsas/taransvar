#!/usr/bin/env bash
# Phone-app linking on every TaraSec machine with Gatekeeper (the upgrade's
# gatekeeper step runs this). A new machine gets account-service linking
# (hosted_gateway) with its own stable identity; a machine that already has
# a linking configuration keeps its gateway ID and subject key, because new
# ones would invalidate every phone already linked to it. Only an existing
# hosted configuration is refreshed: an older mode is reported, not migrated,
# since setup_gateway_app_account.sh is the owner's migration step.
#
# The app can always reach the public discovery reply (GET
# /script/unitGatewayLink.php); anything more needs the account service's
# Google sign-in and a Gatekeeper administrator's approval.
set -euo pipefail
# Exit codes name the failed step; managed_upgrade.py reports them by name:
#   2 no address for this machine, 3 phone-app account setup failed,
#   4 discovery page does not answer, 5 link schema update failed.
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
config=/etc/tarasec/unit-link.php
common="$repo_dir/html/script/unitLinkCommon.php"

if [[ ! -f /var/www/html/dbfunc.php ]]; then
    echo 'App linking skipped: Gatekeeper is not installed on this machine.'
    exit 0
fi

# The address shown for this machine: its HTTPS certificate name when it has
# one, else its NetBird address. Hosted linking does not depend on reaching it.
default_origin() {
    local name ip
    for name in /etc/letsencrypt/live/*/fullchain.pem; do
        [[ -f $name ]] || continue
        name=${name%/fullchain.pem}; name=${name##*/}
        [[ $name =~ ^[A-Za-z0-9.-]+$ ]] && { echo "https://$name"; return; }
    done
    for ip in $(hostname -I 2>/dev/null); do
        [[ $ip == 100.68.* ]] && { echo "http://$ip"; return; }
    done
    return 1
}

if [[ -f $config ]]; then
    mode=$(php -r '$c=require $argv[1]; echo is_array($c) ? ($c["mode"] ?? "google_https") : "invalid";' "$config")
    if [[ $mode != hosted_gateway ]]; then
        echo "App linking kept in its existing $mode configuration; migrate it with misc/setup_gateway_app_account.sh."
        exit 0
    fi
    origin=$(php -r '$c=require $argv[1]; echo $c["base_url"];' "$config")
else
    origin=$(default_origin) || { echo 'App linking needs an HTTPS certificate name or a NetBird address.' >&2; exit 2; }
    install -d -m 0750 -o root -g www-data /etc/tarasec
    umask 0027
    php -r 'require $argv[2];
        $c=["mode"=>"hosted_gateway","transport"=>"account_service","base_url"=>rtrim($argv[1],"/"),
            "gateway_id"=>bin2hex(random_bytes(16)),"subject_key"=>bin2hex(random_bytes(32))];
        unitLinkValidateConfig($c);
        file_put_contents($argv[3],"<?php\nreturn ".var_export($c,true).";\n");' "$origin" "$common" "$config"
    chown root:www-data "$config"; chmod 0640 "$config"
    echo "App linking configured for $origin."
fi

# Already current: same files installed and the collector timer running.
current=1
for name in unitLinkCommon unitLinkRequestCommon gatewayAppLinkCommon serviceDiscoveryCommon nodePublicMetadata; do
    cmp -s "$repo_dir/html/script/$name.php" "/usr/local/share/tarasec/gateway-app/html/script/$name.php" || current=0
done
cmp -s "$repo_dir/misc/gateway_app_poll.php" /usr/local/share/tarasec/gateway-app/misc/gateway_app_poll.php || current=0
[[ -f /var/lib/tarasec-node/public-node.json ]] || current=0
systemctl is-enabled --quiet tarasec-gateway-app.timer 2>/dev/null || current=0
if [[ $current == 1 ]]; then
    mysql taransvar < "$repo_dir/misc/gateway_app_link.sql" || { echo 'App-link schema update failed.' >&2; exit 5; }
    echo 'App linking is current.'
else
    bash "$repo_dir/misc/setup_gateway_app_account.sh" "$origin" || { echo 'Phone-app account setup failed.' >&2; exit 3; }
fi

# Discovery must answer without sign-in, or the app cannot connect at all.
# The web server may still be reloading after this upgrade's Gatekeeper step: retry briefly.
for attempt in 1 2 3 4 5 6; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1/script/unitGatewayLink.php || true)
    [[ $code == 200 ]] && break
    (( attempt < 6 )) && sleep "${TARASEC_APP_LINK_RETRY_SECONDS:-5}"
done
[[ $code == 200 ]] || { echo "App-link discovery answers HTTP $code, expected 200." >&2; exit 4; }
