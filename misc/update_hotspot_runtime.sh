#!/bin/bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: sudo bash misc/update_hotspot_runtime.sh" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ ! -d "$REPO_ROOT/html/hotspot" ]; then
    echo "ERROR: $REPO_ROOT/html/hotspot is missing." >&2
    exit 1
fi

if ! command -v mysql >/dev/null 2>&1; then
    echo "ERROR: mysql client is not installed." >&2
    exit 1
fi

echo "=== Updating TaraSec hotspot runtime ==="

echo "Deploying hotspot web/API files..."
mkdir -p /var/www/html/hotspot
cp -a "$REPO_ROOT/html/hotspot/." /var/www/html/hotspot/
chown -R root:root /var/www/html/hotspot
find /var/www/html/hotspot -type d -exec chmod 0755 {} +
find /var/www/html/hotspot -type f -exec chmod 0644 {} +

for migration in \
    "$REPO_ROOT/db/migrate_hotspot_pricing.sql" \
    "$REPO_ROOT/db/migrate_hotspot_earnings.sql" \
    "$REPO_ROOT/db/migrate_hotspot_device_sessions.sql"
do
    if [ -s "$migration" ]; then
        echo "Applying $(basename "$migration")..."
        mysql taransvar < "$migration"
    fi
done

if [ -f "$REPO_ROOT/hotspot/opennds/tarasec-global-bind" ]; then
    echo "Updating global bind helper..."
    install -m 0755 "$REPO_ROOT/hotspot/opennds/tarasec-global-bind" /usr/local/sbin/tarasec-global-bind
fi

if [ -f "$REPO_ROOT/hotspot/opennds/tarasec-hotspot-accounting" ]; then
    echo "Updating hotspot accounting helper..."
    install -m 0755 "$REPO_ROOT/hotspot/opennds/tarasec-hotspot-accounting" /usr/local/sbin/tarasec-hotspot-accounting
fi
install -m 0755 "$REPO_ROOT/hotspot/opennds/custombinauth.sh" /usr/lib/opennds/custombinauth.sh
install -m 0755 "$REPO_ROOT/hotspot/opennds/theme_tarasec.sh" /usr/lib/opennds/theme_tarasec.sh
install -m 0755 "$REPO_ROOT/hotspot/opennds/tarasec-access-refresh" /usr/local/sbin/tarasec-access-refresh
install -m 0755 "$REPO_ROOT/hotspot/opennds/tarasec-subscriber-logout" /usr/local/sbin/tarasec-subscriber-logout

update_identity_walled_garden() {
    if ! command -v ndsctl >/dev/null 2>&1; then
        echo "openNDS not installed; skipping pre-login identity access."
        return
    fi

    local hotspot_if=""
    if [ -r /etc/config/opennds ]; then
        hotspot_if="$(sed -n "s/^[[:space:]]*option[[:space:]]\+gatewayinterface[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" /etc/config/opennds | head -1)"
    fi
    if [ -z "$hotspot_if" ] && [ -r /etc/opennds/opennds.conf ]; then
        hotspot_if="$(awk '$1 == "GatewayInterface" {print $2; exit}' /etc/opennds/opennds.conf)"
    fi
    if [ -z "$hotspot_if" ]; then
        echo "Unable to determine openNDS hotspot interface; skipping pre-login identity access." >&2
        return
    fi

    echo "Configuring pre-login TaraSec/Google identity access on $hotspot_if..."

    # These parent domains intentionally cover only TaraSec and the resources
    # required by Google's identity UI. dnsmasq domain matching includes
    # subdomains, so gstatic.com also covers ssl.gstatic.com, etc. General
    # google.com is deliberately not opened.
    local fqdn_list="tarasec.org accounts.google.com oauth2.googleapis.com googleapis.com gstatic.com googleusercontent.com apis.google.com"

    # NetworkManager shared mode starts its own dnsmasq. Resolved A records for
    # the identity domains are inserted into the openNDS nftables walledgarden
    # set. Cigar's dnsmasq 2.90 supports nftset directly.
    local dnsmasq_dir=/etc/NetworkManager/dnsmasq-shared.d
    local dnsmasq_file="$dnsmasq_dir/tarasec-walledgarden.conf"
    local dnsmasq_tmp
    local dnsmasq_changed=0
    local opennds_config_changed=0
    mkdir -p "$dnsmasq_dir"
    dnsmasq_tmp="$(mktemp)"
    cat > "$dnsmasq_tmp" <<'EOF'
nftset=/tarasec.org/accounts.google.com/oauth2.googleapis.com/googleapis.com/gstatic.com/googleusercontent.com/apis.google.com/4#ip#nds_filter#walledgarden
EOF
    if [ ! -f "$dnsmasq_file" ] || ! cmp -s "$dnsmasq_tmp" "$dnsmasq_file"; then
        install -m 0644 "$dnsmasq_tmp" "$dnsmasq_file"
        dnsmasq_changed=1
    fi
    rm -f "$dnsmasq_tmp"

    if [ -r /etc/config/opennds ]; then
        local uci_tmp
        uci_tmp="$(mktemp)"
        grep -vE '^[[:space:]]*list[[:space:]]+walledgarden_(fqdn|port)_list|^[[:space:]]*#[[:space:]]*TaraSec identity bootstrap only; normal Internet remains captive\.' /etc/config/opennds > "$uci_tmp"
        cat >> "$uci_tmp" <<EOF
    # TaraSec identity bootstrap only; normal Internet remains captive.
    list walledgarden_fqdn_list '$fqdn_list'
    list walledgarden_port_list '443'
EOF
        if ! cmp -s "$uci_tmp" /etc/config/opennds; then
            install -m 0644 "$uci_tmp" /etc/config/opennds
            opennds_config_changed=1
        fi
        rm -f "$uci_tmp"
    fi

    if [ -r /etc/opennds/opennds.conf ]; then
        local nds_tmp
        nds_tmp="$(mktemp)"
        grep -vE '^[[:space:]]*walledgarden_(fqdn|port)_list[[:space:]]|^[[:space:]]*#[[:space:]]*TaraSec identity bootstrap only; normal Internet remains captive\.' /etc/opennds/opennds.conf > "$nds_tmp"
        cat >> "$nds_tmp" <<EOF
# TaraSec identity bootstrap only; normal Internet remains captive.
walledgarden_fqdn_list $fqdn_list
walledgarden_port_list 443
EOF
        if ! cmp -s "$nds_tmp" /etc/opennds/opennds.conf; then
            install -m 0644 "$nds_tmp" /etc/opennds/opennds.conf
            opennds_config_changed=1
        fi
        rm -f "$nds_tmp"
    fi

    # dnsmasq reads nftset directives only at startup. Cycling the NetworkManager
    # hotspot also causes openNDS/systemd to stop and start. Do not immediately
    # issue a second restart or it can race the first openNDS shutdown/startup.
    if [ "$dnsmasq_changed" -eq 0 ] && [ "$opennds_config_changed" -eq 0 ]; then
        echo "Hotspot bootstrap settings are unchanged; leaving openNDS running."
    elif [ "$dnsmasq_changed" -eq 1 ] && command -v nmcli >/dev/null 2>&1; then
        local connection=""
        connection="$(nmcli -g GENERAL.CONNECTION device show "$hotspot_if" 2>/dev/null | head -1 || true)"
        if [ -n "$connection" ] && [ "$connection" != "--" ]; then
            echo "Restarting hotspot DNS for identity bootstrap..."
            nmcli connection down "$connection" >/dev/null
            nmcli connection up "$connection" >/dev/null
            for _ in $(seq 1 30); do
                if ip link show "$hotspot_if" 2>/dev/null | grep -q 'state UP' && \
                   systemctl is-active --quiet opennds; then
                    break
                fi
                sleep 1
            done
            if ! systemctl is-active --quiet opennds; then
                echo "openNDS has not returned yet; retrying its systemd start..."
                for _ in $(seq 1 10); do
                    systemctl start opennds >/dev/null 2>&1 || true
                    systemctl is-active --quiet opennds && break
                    sleep 1
                done
            fi
        else
            echo "WARNING: could not identify active NetworkManager hotspot connection; DNS mapping will take effect on its next restart." >&2
            systemctl restart opennds
        fi
    else
        if systemctl is-active --quiet opennds; then
            systemctl restart opennds || true
            for _ in $(seq 1 10); do
                systemctl is-active --quiet opennds && break
                systemctl start opennds >/dev/null 2>&1 || true
                sleep 1
            done
        else
            for _ in $(seq 1 10); do
                systemctl start opennds >/dev/null 2>&1 || true
                systemctl is-active --quiet opennds && break
                sleep 1
            done
        fi
    fi

    if ! systemctl is-active --quiet opennds; then
        echo "ERROR: openNDS did not become active after identity-bootstrap update." >&2
        systemctl status opennds --no-pager -l >&2 || true
        return 1
    fi

    # Prime the hotspot dnsmasq after openNDS has recreated its walledgarden
    # set. Without this, the set starts empty and the first captive browser can
    # stall before enough identity DNS lookups have populated it.
    if command -v getent >/dev/null 2>&1; then
        echo "Priming identity DNS entries into the openNDS walled garden..."
        for host in \
            tarasec.org \
            accounts.google.com \
            oauth2.googleapis.com \
            apis.google.com \
            www.googleapis.com \
            ssl.gstatic.com \
            www.gstatic.com \
            lh3.googleusercontent.com
        do
            if command -v dig >/dev/null 2>&1; then
                dig +time=2 +tries=1 +short @192.168.50.1 "$host" A >/dev/null 2>&1 || true
            elif command -v nslookup >/dev/null 2>&1; then
                nslookup "$host" 192.168.50.1 >/dev/null 2>&1 || true
            else
                getent ahostsv4 "$host" >/dev/null 2>&1 || true
            fi
        done
    fi

    echo "Pre-login identity access configured."
}

update_identity_walled_garden

# Keep VPN-originated local traffic on explicit service rules on gateway hosts.
if [ -r /etc/tarasecfw.conf ]; then
    # shellcheck disable=SC1091
    source /etc/tarasecfw.conf
    source "$REPO_ROOT/misc/firewall_interfaces.sh"
    tarasec_resolve_firewall_interfaces
    if [ "${IS_GATEWAY:-0}" = "1" ] && command -v ip >/dev/null 2>&1 && \
       ip link show "$CONTROL_INTERFACE" >/dev/null 2>&1; then
        bash "$REPO_ROOT/misc/install_vpn_input_guard.sh"
    fi
fi

# Existing hotspot hosts may predate the Wi-Fi session accounting watcher.
# The one-time interface setup installs it, but runtime updates must also
# activate it so local sessions produce per-IP usage records.
if command -v ndsctl >/dev/null 2>&1; then
    echo "Ensuring hotspot session accounting is installed and active..."
    bash "$REPO_ROOT/misc/install_wifi_session_watch.sh"
fi

if systemctl is-active --quiet apache2; then
    systemctl reload apache2
fi

echo "Verifying pricing endpoint file..."
test -r /var/www/html/hotspot/tarasec_hotspot_info.php

echo "TaraSec hotspot runtime update complete."
