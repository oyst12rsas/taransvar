#!/bin/bash
# Included by openNDS stock binauth_log.sh. Preserve the stock wrapper so
# auth_restore and normal openNDS accounting continue to work.
#
# A Wi-Fi/openNDS disconnect is not a subscriber logout. Preserve the TaraSec
# account session so openNDS auth_restore and access refresh can reconnect the
# same client without asking for credentials again. Explicit logout, quota
# exhaustion and account revocation close the account session themselves.

custombinauth_title="TaraSec access policy"
custombinauth_description="Access-table authorization and per-client quota overrides"
POLICY=/usr/lib/opennds/access_policy.pl
SESSION_CONFIG="${TARASEC_SESSION_CONFIG:-/etc/tarasec/hotspot-session.conf}"
if [ -r "$SESSION_CONFIG" ]; then
    # shellcheck disable=SC1090
    source "$SESSION_CONFIG"
fi
LOGOUT_ON_DISCONNECT="${TARASEC_LOGOUT_ON_DISCONNECT:-0}"

if [ "${action:-}" = "auth_client" ] && [ -n "${clientip:-}" ] && [ -x "$POLICY" ]; then
    IFS=$'\t' read -r ts_access ts_session ts_up_rate ts_down_rate ts_up_quota ts_down_quota < <("$POLICY" "$clientip")
    if [ "${ts_access:-0}" != "1" ]; then
        exitlevel=1
    else
        sessiontimeout="${ts_session:-0}"
        upload_rate="${ts_up_rate:-0}"
        download_rate="${ts_down_rate:-0}"
        upload_quota="${ts_up_quota:-0}"
        download_quota="${ts_down_quota:-0}"
        exitlevel=0
    fi
fi

if [ "${action:-}" = "client_deauth" ] && [ -n "${clientip:-}" ] && [ "$LOGOUT_ON_DISCONNECT" = "1" ]; then
    /usr/local/sbin/tarasec-subscriber-logout "$clientip" >/dev/null 2>&1 || true
fi
