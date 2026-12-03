#!/bin/bash
set -euo pipefail

CONF="/etc/tarasecfw.conf"

REFRESH_ONLY=false
UPDATE_ONLY=false
DEBUG_OVERRIDE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --start-after-migration) REFRESH_ONLY=true ;;
        --refresh-only) REFRESH_ONLY=true; UPDATE_ONLY=true ;;
        --debug-shell) REFRESH_ONLY=true; UPDATE_ONLY=true; DEBUG_OVERRIDE=yes ;;
        --reject-logins) REFRESH_ONLY=true; UPDATE_ONLY=true; DEBUG_OVERRIDE=no ;;
        *) echo "Usage: sudo bash $0 [--refresh-only|--start-after-migration|--debug-shell|--reject-logins]" >&2; exit 1 ;;
    esac
    shift
done
REPO_DIR="${TARASEC_REPO_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
HONEYPOT_SRC="$REPO_DIR/misc/tarasec_ssh_honeypot.py"
SERVICE_SRC="$REPO_DIR/misc/tarasec-ssh-honeypot.service"
SSHD_DROPIN_DIR="/etc/ssh/sshd_config.d"
SSHD_DROPIN="$SSHD_DROPIN_DIR/90-tarasec.conf"
ROLLBACK_DIR="/var/lib/tarasec/ssh-rollback"
ROLLBACK_SCRIPT="/usr/local/lib/tarasec/ssh-rollback.sh"
ROLLBACK_SERVICE="tarasec-ssh-rollback.service"
ROLLBACK_TIMER="tarasec-ssh-rollback.timer"
HONEYPOT_SERVICE="tarasec-ssh-honeypot.service"

if [ "$(id -u)" -ne 0 ]; then echo "Run as root: sudo bash $0" >&2; exit 1; fi
if [ ! -r "$CONF" ]; then echo "Missing firewall configuration: $CONF" >&2; exit 1; fi

# shellcheck disable=SC1090
source "$CONF"
SSH_PORT="${SSH_PORT:-48222}"
SSH_HONEYPOT="${SSH_HONEYPOT:-on}"
SSH_HONEYPOT_PORT="${SSH_HONEYPOT_PORT:-22}"
SSH_HONEYPOT_PORTS="${SSH_HONEYPOT_PORTS:-$SSH_HONEYPOT_PORT}"
SSH_HONEYPOT_DEBUG_SHELL="${DEBUG_OVERRIDE:-${SSH_HONEYPOT_DEBUG_SHELL:-no}}"
case "${SSH_HONEYPOT_DEBUG_SHELL,,}" in
    1|yes|true|on) SSH_HONEYPOT_AUTH_MODE=accept-all; SSH_HONEYPOT_DEBUG_SHELL=yes ;;
    0|no|false|off) SSH_HONEYPOT_AUTH_MODE=reject-all; SSH_HONEYPOT_DEBUG_SHELL=no ;;
    *) echo "SSH_HONEYPOT_DEBUG_SHELL must be yes or no" >&2; exit 1 ;;
esac
SSH_HONEYPOT_PASSWORD_HASH="${SSH_HONEYPOT_PASSWORD_HASH:-}"
SSH_HONEYPOT_DEMO_PORT="${SSH_HONEYPOT_DEMO_PORT:-0}"
SSH_PYTHON_SIMULATOR_PORT="${SSH_PYTHON_SIMULATOR_PORT:-0}"
SSH_PYTHON_SIMULATOR_SOURCE="${SSH_PYTHON_SIMULATOR_SOURCE:-}"
SSH_HONEYPOT_DEMO_DB_URL="${SSH_HONEYPOT_DEMO_DB_URL:-}"
SSH_HONEYPOT_DEMO_NODE_TOKEN="${SSH_HONEYPOT_DEMO_NODE_TOKEN:-}"
SSH_FAILSAFE="${SSH_FAILSAFE:-on}"
SSH_FAILSAFE_MINUTES="${SSH_FAILSAFE_MINUTES:-10}"
SSH_ALLOWED_SOURCES="${SSH_ALLOWED_SOURCES:-}"
SSH_RECOVERY_SOURCES="${SSH_RECOVERY_SOURCES:-}"

case "$SSH_PORT" in ''|*[!0-9]*) echo "Invalid SSH_PORT=$SSH_PORT" >&2; exit 1 ;; esac
case "$SSH_HONEYPOT_PORT" in ''|*[!0-9]*) echo "Invalid SSH_HONEYPOT_PORT=$SSH_HONEYPOT_PORT" >&2; exit 1 ;; esac
case "$SSH_FAILSAFE_MINUTES" in ''|*[!0-9]*) echo "Invalid SSH_FAILSAFE_MINUTES=$SSH_FAILSAFE_MINUTES" >&2; exit 1 ;; esac
if [ "$SSH_PORT" -lt 1 ] || [ "$SSH_PORT" -gt 65535 ]; then echo "SSH_PORT must be 1..65535" >&2; exit 1; fi
if [ "$SSH_HONEYPOT_PORT" -lt 1 ] || [ "$SSH_HONEYPOT_PORT" -gt 65535 ]; then echo "SSH_HONEYPOT_PORT must be 1..65535" >&2; exit 1; fi
if [ "$SSH_FAILSAFE_MINUTES" -lt 1 ] || [ "$SSH_FAILSAFE_MINUTES" -gt 120 ]; then echo "SSH_FAILSAFE_MINUTES must be 1..120" >&2; exit 1; fi
case "$SSH_HONEYPOT_AUTH_MODE" in
    accept-all|reject-all) ;;
    password)
        [[ "$SSH_HONEYPOT_PASSWORD_HASH" =~ ^[0-9A-Fa-f]{64}$ ]] || {
            echo "password mode requires SSH_HONEYPOT_PASSWORD_HASH as SHA-256" >&2; exit 1;
        }
        ;;
    *) echo "SSH_HONEYPOT_AUTH_MODE must be accept-all, reject-all or password" >&2; exit 1 ;;
esac

is_on() { case "${1,,}" in 1|yes|true|on) return 0 ;; *) return 1 ;; esac; }
parse_honeypot_ports() {
    local spec="${SSH_HONEYPOT_PORTS// /,}" item first last port
    local -A seen_specs=()
    SSH_HONEYPOT_PORT_SPECS=()
    IFS=',' read -ra items <<< "$spec"
    for item in "${items[@]}"; do
        [ -z "$item" ] && continue
        if [[ "$item" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            first=$((10#${BASH_REMATCH[1]})); last=$((10#${BASH_REMATCH[2]}))
            [ "$first" -le "$last" ] || { echo "Descending honeypot range: $item" >&2; exit 1; }
            [ "$first" -ge 1 ] && [ "$last" -le 65535 ] || { echo "Invalid honeypot range: $item" >&2; exit 1; }
            if (( SSH_PORT >= first && SSH_PORT <= last )) && ! is_on "${SSH_CLOSED_HONEYPOT:-no}"; then
                echo "A honeypot range containing real SSH requires SSH_CLOSED_HONEYPOT=yes" >&2; exit 1
            fi
            item="$first-$last"
        elif [[ "$item" =~ ^[0-9]+$ ]] && [ "$((10#$item))" -ge 1 ] && [ "$((10#$item))" -le 65535 ]; then
            port=$((10#$item))
            if [ "$port" -eq "$SSH_PORT" ] && ! is_on "${SSH_CLOSED_HONEYPOT:-no}"; then
                echo "A real SSH port in the honeypot list requires SSH_CLOSED_HONEYPOT=yes" >&2; exit 1
            fi
            item="$port"
        else
            echo "Invalid SSH_HONEYPOT_PORTS entry: $item" >&2; exit 1
        fi
        if [ -z "${seen_specs[$item]:-}" ]; then
            seen_specs[$item]=1
            SSH_HONEYPOT_PORT_SPECS+=("$item")
        fi
        [ "${#SSH_HONEYPOT_PORT_SPECS[@]}" -le 64 ] || { echo "At most 64 honeypot port entries are allowed" >&2; exit 1; }
    done
    [ "${#SSH_HONEYPOT_PORT_SPECS[@]}" -gt 0 ] || { echo "No honeypot ports configured" >&2; exit 1; }
}
honeypot_specs_include_port() {
    local wanted="$1" item first last
    for item in "${SSH_HONEYPOT_PORT_SPECS[@]}"; do
        if [[ "$item" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            first=${BASH_REMATCH[1]}; last=${BASH_REMATCH[2]}
            (( wanted >= first && wanted <= last )) && return 0
        elif [ "$wanted" -eq "$item" ]; then
            return 0
        fi
    done
    return 1
}
parse_honeypot_ports
if [ "$SSH_PYTHON_SIMULATOR_PORT" != 0 ]; then
    if ! [[ "$SSH_PYTHON_SIMULATOR_PORT" =~ ^[1-9][0-9]{0,4}$ ]] ||
        [ "$SSH_PYTHON_SIMULATOR_PORT" -gt 65535 ] ||
        [ "$SSH_PYTHON_SIMULATOR_PORT" -eq "$SSH_PORT" ] ||
        [ "$SSH_PYTHON_SIMULATOR_PORT" -eq "$SSH_HONEYPOT_PORT" ] ||
        [ "$SSH_PYTHON_SIMULATOR_PORT" -eq "$SSH_HONEYPOT_DEMO_PORT" ] ||
        ! honeypot_specs_include_port "$SSH_PYTHON_SIMULATOR_PORT"; then
        echo "Choose an unused pilot port in SSH_HONEYPOT_PORTS, separate from SSH and other honeypot listeners." >&2
        exit 1
    fi
    if ! SSH_PYTHON_SIMULATOR_SOURCE=$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_address(sys.argv[1]))' "$SSH_PYTHON_SIMULATOR_SOURCE" 2>/dev/null); then
        echo "SSH_PYTHON_SIMULATOR_SOURCE must be the pilot client's IP as seen by this node." >&2
        exit 1
    fi
fi
if [ "$SSH_HONEYPOT_DEMO_PORT" != "0" ]; then
    [[ "$SSH_HONEYPOT_DEMO_PORT" =~ ^[0-9]+$ ]] && [ "$SSH_HONEYPOT_DEMO_PORT" -ge 1 ] && [ "$SSH_HONEYPOT_DEMO_PORT" -le 65535 ] || { echo "Invalid SSH_HONEYPOT_DEMO_PORT" >&2; exit 1; }
    honeypot_specs_include_port "$SSH_HONEYPOT_DEMO_PORT" || { echo "Demo port must be included in SSH_HONEYPOT_PORTS" >&2; exit 1; }
    # Plain HTTP is permitted only to a literal NetBird/CGNAT address.
    # This preserves the observed NetBird sender identity used for Demo 2
    # correlation without allowing credentials over arbitrary public HTTP.
    [[ "$SSH_HONEYPOT_DEMO_DB_URL" == https://* || "$SSH_HONEYPOT_DEMO_DB_URL" =~ ^http://100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}([/:]|$) ]] || {
        echo "Demo mode requires HTTPS or HTTP to a literal NetBird address in 100.64.0.0/10" >&2
        exit 1
    }
    [ "${#SSH_HONEYPOT_DEMO_NODE_TOKEN}" -ge 32 ] || { echo "Demo mode requires a node token of at least 32 characters" >&2; exit 1; }
fi
SSH_HONEYPOT_LISTEN_PORTS="$SSH_HONEYPOT_PORT"
if [ "$SSH_HONEYPOT_DEMO_PORT" != "0" ] && [ "$SSH_HONEYPOT_DEMO_PORT" != "$SSH_HONEYPOT_PORT" ]; then
    SSH_HONEYPOT_LISTEN_PORTS+=",$SSH_HONEYPOT_DEMO_PORT"
fi
if ! command -v sshd >/dev/null 2>&1; then echo "OpenSSH server is not installed." >&2; exit 1; fi
# Socket activation can leave ssh.service inactive and its runtime directory absent.
# Standalone sshd -T/-t checks need it before selecting refresh or migration.
[[ ! -L /run/sshd ]] || { echo "Unsafe SSH privilege separation directory" >&2; exit 1; }
install -d -o root -g root -m 0755 /run/sshd

# Ubuntu 22.10+ may use systemd ssh.socket activation. In that mode the
# socket generator derives ListenStream entries from sshd_config during
# daemon-reload, so merely restarting ssh.service leaves the old port bound.
restart_sshd() {
    if systemctl list-unit-files ssh.socket >/dev/null 2>&1 \
       && systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
        # ssh.socket owns new listeners. Restarting ssh.service here kills
        # established administrative sessions, so leave it running.
        systemctl daemon-reload
        systemctl restart ssh.socket
    elif systemctl list-unit-files ssh.service >/dev/null 2>&1; then
        systemctl reload ssh.service
    elif systemctl list-unit-files sshd.service >/dev/null 2>&1; then
        systemctl reload sshd.service
    else
        echo "Could not identify ssh.socket/ssh.service/sshd.service." >&2
        return 1
    fi
}
tcp_port_listening() {
    local listeners
    listeners=$(ss -H -ltn "sport = :$1" 2>/dev/null) || return 1
    [[ -n $listeners ]]
}

wait_for_tcp_port() {
    local attempt
    for attempt in {1..50}; do
        tcp_port_listening "$1" && return 0
        sleep 0.1
    done
    return 1
}
sshd_only_admin_port() {
    local ports
    ports=$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' | sort -u) || return 1
    [[ $ports == "$SSH_PORT" ]] && tcp_port_listening "$SSH_PORT"
}
# Never replace a known-good recovery snapshot with an interrupted migration.
if systemctl is-active --quiet "$ROLLBACK_TIMER" 2>/dev/null; then
    echo "An SSH rollback is already armed. Restore/verify that migration from the console before rerunning; its snapshot is preserved." >&2
    exit 1
fi
if sshd_only_admin_port; then
    REFRESH_ONLY=true
    echo "Administrator SSH is already configured and listening on TCP/$SSH_PORT; refreshing the honeypot without changing SSH or firewall rules."
elif $REFRESH_ONLY; then
    echo "Refresh-only requires sshd's sole effective port and a listener on TCP/$SSH_PORT. No SSH/firewall changes made." >&2
    exit 1
fi
if ! $REFRESH_ONLY && { iptables -S TARASEC_SSH_GOOGLE >/dev/null 2>&1 || ip6tables -S TARASEC_SSH_GOOGLE >/dev/null 2>&1; }; then
    echo "Existing Google SSH gate detected. Refusing temporary ACCEPT rules that could bypass it; use the console recovery procedure." >&2
    exit 1
fi
if ! $REFRESH_ONLY && [[ -r /etc/tarasec-server-manager.conf ]]; then
    google_gate=$(sed -nE "s/^[[:space:]]*SSH_GOOGLE_REOPEN_ENABLED[[:space:]]*=[[:space:]]*['\"]?([[:alnum:]]+).*$/\1/p" /etc/tarasec-server-manager.conf | tail -n 1)
    if is_on "$google_gate"; then
        echo "Google-controlled SSH is enabled. Refusing port migration that could bypass its temporary opening requirement; use the console recovery procedure." >&2
        exit 1
    fi
fi

if ! $REFRESH_ONLY; then
mkdir -p "$SSHD_DROPIN_DIR" "$ROLLBACK_DIR" /usr/local/lib/tarasec
# /run is temporary and /run/sshd may disappear after reboot or rollback.
# OpenSSH requires this root-owned directory even for configuration tests.
install -d -o root -g root -m 0755 /run/sshd
if [ -f "$SSHD_DROPIN" ]; then
    # A previous interrupted run may have left our temporary two-port sshd
    # phase in place. Never promote that transitional file to the known-good
    # rollback state: doing so can restore OpenSSH onto the honeypot port and
    # prevent the simulator from starting after a reboot.
    if grep -Fxq "Port $SSH_HONEYPOT_PORT" "$SSHD_DROPIN" \
       && grep -Fxq "Port $SSH_PORT" "$SSHD_DROPIN" \
       && grep -Fq 'Managed by TaraSec' "$SSHD_DROPIN"; then
        echo "Existing two-port TaraSec migration state detected; preserving the earlier rollback snapshot."
    else
        cp -a "$SSHD_DROPIN" "$ROLLBACK_DIR/90-tarasec.conf.previous"
    fi
else
    rm -f "$ROLLBACK_DIR/90-tarasec.conf.previous"
fi
if command -v iptables-save >/dev/null 2>&1; then iptables-save > "$ROLLBACK_DIR/iptables.previous"; else rm -f "$ROLLBACK_DIR/iptables.previous"; fi
if command -v ip6tables-save >/dev/null 2>&1; then ip6tables-save > "$ROLLBACK_DIR/ip6tables.previous"; else rm -f "$ROLLBACK_DIR/ip6tables.previous"; fi

# A rerun may start while the TaraSec honeypot already owns TCP/22.
# Snapshot that state and stop it before the temporary two-port sshd phase.
if systemctl is-active --quiet "$HONEYPOT_SERVICE" 2>/dev/null; then
    touch "$ROLLBACK_DIR/honeypot.was-active"
else
    rm -f "$ROLLBACK_DIR/honeypot.was-active"
fi
cat > "$ROLLBACK_SCRIPT" <<'EOF'
#!/bin/bash
set -e
DROPIN="/etc/ssh/sshd_config.d/90-tarasec.conf"
STATE="/var/lib/tarasec/ssh-rollback"
HONEYPOT_SERVICE="tarasec-ssh-honeypot.service"
if [ -s "$STATE/iptables.previous" ] && command -v iptables-restore >/dev/null 2>&1; then iptables-restore < "$STATE/iptables.previous"; fi
if [ -s "$STATE/ip6tables.previous" ] && command -v ip6tables-restore >/dev/null 2>&1; then ip6tables-restore < "$STATE/ip6tables.previous" || true; fi
if [ -f "$STATE/90-tarasec.conf.previous" ]; then cp -a "$STATE/90-tarasec.conf.previous" "$DROPIN"; else rm -f "$DROPIN"; fi
install -d -o root -g root -m 0755 /run/sshd
sshd -t
if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload
    systemctl restart ssh.socket
elif systemctl list-unit-files ssh.service >/dev/null 2>&1; then
    systemctl reload ssh.service
else
    systemctl reload sshd.service
fi
if [ -f "$STATE/honeypot.was-active" ]; then
    systemctl start "$HONEYPOT_SERVICE" 2>/dev/null || true
else
    systemctl stop "$HONEYPOT_SERVICE" 2>/dev/null || true
fi
logger -t tarasec "TARASEC_SSH_ROLLBACK restored previous firewall, sshd and honeypot state"
EOF
chmod 0755 "$ROLLBACK_SCRIPT"

cat > "/etc/systemd/system/$ROLLBACK_SERVICE" <<EOF
[Unit]
Description=TaraSec SSH and firewall migration rollback
[Service]
Type=oneshot
ExecStart=$ROLLBACK_SCRIPT
EOF
cat > "/etc/systemd/system/$ROLLBACK_TIMER" <<EOF
[Unit]
Description=TaraSec SSH and firewall migration rollback timer
[Timer]
OnActiveSec=${SSH_FAILSAFE_MINUTES}min
Unit=$ROLLBACK_SERVICE
AccuracySec=5s
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
if is_on "$SSH_FAILSAFE"; then systemctl stop "$ROLLBACK_TIMER" 2>/dev/null || true; systemctl start "$ROLLBACK_TIMER"; echo "Failsafe rollback armed for ${SSH_FAILSAFE_MINUTES} minutes."; fi
systemctl stop "$HONEYPOT_SERVICE" 2>/dev/null || true

# Keep the proposed administrative port reachable even if a later setup step
# fails before firewall.sh is run. The rollback snapshot above removes these
# temporary rules, and firewall.sh replaces them with the final policy.
temporary_sources="$SSH_ALLOWED_SOURCES,$SSH_RECOVERY_SOURCES"
temporary_rule_count=0
IFS=',' read -ra temporary_source_list <<< "$temporary_sources"
declare -A temporary_source_seen=()
for source in "${temporary_source_list[@]}"; do
    source="${source//[[:space:]]/}"
    [ -z "$source" ] && continue
    [ -n "${temporary_source_seen[$source]:-}" ] && continue
    temporary_source_seen[$source]=1
    iptables -I INPUT 1 -p tcp -s "$source" --dport "$SSH_PORT" -j ACCEPT
    temporary_rule_count=$((temporary_rule_count + 1))
done
if [ "$temporary_rule_count" -eq 0 ]; then
    iptables -I INPUT 1 -p tcp --dport "$SSH_PORT" -j ACCEPT
fi
echo "Temporary firewall access installed for TCP/$SSH_PORT until final firewall policy or rollback."



cat > "$SSHD_DROPIN" <<EOF
# Managed by TaraSec. Firewall/SSH policy is in $CONF.
Port $SSH_HONEYPOT_PORT
Port $SSH_PORT
EOF
if ! sshd -t; then echo "Two-port sshd configuration test failed; rollback remains armed." >&2; exit 1; fi
restart_sshd
if ! wait_for_tcp_port "$SSH_PORT"; then
    echo "New SSH port $SSH_PORT is not listening; rollback remains armed. Check sshd -T, ssh.socket ListenStream overrides, and sshd_config Include from the console." >&2
    exit 1
fi
echo "Phase 1 OK: sshd is listening on both TCP/$SSH_HONEYPOT_PORT and TCP/$SSH_PORT."

cat > "$SSHD_DROPIN" <<EOF
# Managed by TaraSec. Firewall/SSH policy is in $CONF.
Port $SSH_PORT
EOF
if ! sshd -t; then echo "Final sshd configuration test failed; rollback remains armed." >&2; exit 1; fi
restart_sshd
if ! wait_for_tcp_port "$SSH_PORT" || ! sshd_only_admin_port; then echo "Final SSH port/listener configuration does not match TCP/$SSH_PORT; rollback remains armed." >&2; exit 1; fi
echo "Real SSH configured for TCP/$SSH_PORT."
fi # No SSH, firewall, snapshot or rollback changes on refresh-only runs.

# Persist the shared normal policy and its explicit debug override. Older
# accept-all settings do not silently leave ordinary honeypots accepting logins.
python3 - "$CONF" "$SSH_HONEYPOT_AUTH_MODE" "$SSH_HONEYPOT_DEBUG_SHELL" <<'HONEYPOT_POLICY'
from pathlib import Path
import os, re, shutil, stat, sys, tempfile
path = Path(sys.argv[1])
info = path.lstat()
if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
    raise SystemExit('Unsafe honeypot policy configuration')
old = path.read_text()
text = old
for key, value in [('SSH_HONEYPOT_AUTH_MODE', sys.argv[2]), ('SSH_HONEYPOT_DEBUG_SHELL', sys.argv[3])]:
    text = re.sub(r'(?m)^[ \t]*' + key + r'[ \t]*=[^\n]*(?:\n|$)', '', text)
    text = text.rstrip('\n') + '\n' + key + '="' + value + '"\n'
if text != old:
    fd, temporary = tempfile.mkstemp(prefix='.tarasec-honeypot-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as handle:
            os.fchown(handle.fileno(), info.st_uid, info.st_gid)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        shutil.copystat(path, temporary, follow_symlinks=False)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
HONEYPOT_POLICY
install -d -o root -g root -m 0755 /usr/local/lib/tarasec
if ! python3 -c 'import paramiko' >/dev/null 2>&1; then
    apt-get update
    apt-get install -y python3-paramiko
fi
install -d -m 0750 /var/lib/tarasec-ssh-honeypot
if [ ! -s /var/lib/tarasec-ssh-honeypot/ssh_host_ed25519_key ]; then
    ssh-keygen -q -t ed25519 -N '' -f /var/lib/tarasec-ssh-honeypot/ssh_host_ed25519_key
fi
install -m 0755 "$HONEYPOT_SRC" /usr/local/lib/tarasec/tarasec_ssh_honeypot.py
install -m 0644 "$SERVICE_SRC" /etc/systemd/system/tarasec-ssh-honeypot.service
mkdir -p /etc/systemd/system/tarasec-ssh-honeypot.service.d
cat > /etc/systemd/system/tarasec-ssh-honeypot.service.d/10-port.conf <<EOF
[Service]
Environment=TARASEC_SSH_HONEYPOT_PORT=$SSH_HONEYPOT_PORT
Environment="TARASEC_SSH_HONEYPOT_PORTS=$SSH_HONEYPOT_LISTEN_PORTS"
Environment=TARASEC_SSH_HONEYPOT_AUTH_MODE=$SSH_HONEYPOT_AUTH_MODE
Environment=TARASEC_SSH_HONEYPOT_DEBUG_SHELL=$SSH_HONEYPOT_DEBUG_SHELL
Environment=TARASEC_SSH_HONEYPOT_PASSWORD_HASH=$SSH_HONEYPOT_PASSWORD_HASH
Environment=TARASEC_SSH_PYTHON_SIMULATOR_PORT=$SSH_PYTHON_SIMULATOR_PORT
Environment=TARASEC_SSH_PYTHON_SIMULATOR_SOURCE=$SSH_PYTHON_SIMULATOR_SOURCE
Environment=TARASEC_SSH_HONEYPOT_DEMO_PORT=$SSH_HONEYPOT_DEMO_PORT
Environment=TARASEC_SSH_HONEYPOT_DEMO_DB_URL=$SSH_HONEYPOT_DEMO_DB_URL
Environment=TARASEC_SSH_HONEYPOT_DEMO_NODE_TOKEN=$SSH_HONEYPOT_DEMO_NODE_TOKEN
EOF
systemctl daemon-reload
case "${SSH_HONEYPOT,,}" in
    1|yes|true|on)
        if $REFRESH_ONLY; then
            if ! systemctl is-active --quiet "$HONEYPOT_SERVICE"; then
                if $UPDATE_ONLY; then
                    echo "Honeypot files updated; existing inactive service remains inactive. SSH/firewall unchanged."
                    exit 0
                fi
                systemctl start "$HONEYPOT_SERVICE"
            else
                systemctl restart "$HONEYPOT_SERVICE"
            fi
        else
            systemctl enable --now "$HONEYPOT_SERVICE"
        fi
        if ! systemctl is-active --quiet "$HONEYPOT_SERVICE"; then
            echo "SSH honeypot service failed to start:" >&2
            journalctl -u "$HONEYPOT_SERVICE" -n 25 --no-pager >&2 || true
            exit 1
        fi
        # systemctl may report active before Python has loaded Paramiko and
        # bound the socket. Allow up to five seconds for listener startup.
        honeypot_ready=0
        for _ in {1..50}; do
            if tcp_port_listening "$SSH_HONEYPOT_PORT"; then
                honeypot_ready=1
                break
            fi
            sleep 0.1
        done
        if [ "$honeypot_ready" -ne 1 ]; then
            echo "SSH honeypot service is active but TCP/$SSH_HONEYPOT_PORT is not listening." >&2
            journalctl -u "$HONEYPOT_SERVICE" -n 25 --no-pager >&2 || true
            exit 1
        fi
        echo "TaraSec SSH honeypot verified on TCP/$SSH_HONEYPOT_PORT. Decoy ranges are redirected by the firewall."
        ;;
    *)
        systemctl disable --now "$HONEYPOT_SERVICE" 2>/dev/null || true
        echo "TaraSec SSH honeypot disabled by firewall policy."
        ;;
esac

if [ -n "${DBSERVER:-}" ] && [ -r "$REPO_DIR/misc/setup_backoffice_ai.sh" ]; then
    bash "$REPO_DIR/misc/setup_backoffice_ai.sh" sensor "$DBSERVER"
    echo "Honeypot telemetry forwarding configured for DB server $DBSERVER (TCP/5514)."
else
    echo "WARNING: DBSERVER is unset; events remain in the local system journal only."
fi

if $REFRESH_ONLY; then
    echo "Honeypot refresh completed. Administrator SSH, firewall and rollback state were unchanged."
elif is_on "$SSH_FAILSAFE"; then
    echo "IMPORTANT: SSH/firewall rollback is still ARMED."
    echo "Apply the TaraSec firewall, then confirm a NEW SSH connection on TCP/$SSH_PORT."
    echo "Only after successful reconnection cancel rollback with: systemctl stop $ROLLBACK_TIMER"
else
    echo "WARNING: SSH_FAILSAFE is disabled by firewall policy."
fi

echo
if $REFRESH_ONLY; then echo "Honeypot refreshed from $CONF; administrator SSH policy unchanged."; else echo "SSH policy staged from $CONF."; fi
echo "  Real SSH: TCP/$SSH_PORT"
echo "  Honeypot:  $SSH_HONEYPOT on TCP ports $SSH_HONEYPOT_PORTS ($SSH_HONEYPOT_AUTH_MODE)"
echo "  Rollback:  sshd + IPv4/IPv6 firewall + honeypot state snapshot"

NETBIRD_IP=$(ip -4 -o addr show 2>/dev/null | awk '
    {
        split($4, address, "/")
        split(address[1], octet, ".")
        if (octet[1] == 100 && octet[2] >= 64 && octet[2] <= 127) {
            print address[1]
            exit
        }
    }
')
if [ -n "$NETBIRD_IP" ]; then
    echo
    echo "Test real SSH from another computer:"
    echo "  ssh -p $SSH_PORT ${SUDO_USER:-<user>}@$NETBIRD_IP"
    if is_on "$SSH_HONEYPOT"; then
        echo "Test the honeypot:"
        echo "  ssh -p $SSH_HONEYPOT_PORT test@$NETBIRD_IP"
        if [ "$SSH_HONEYPOT_AUTH_MODE" = "reject-all" ]; then
            echo "Expected result: password attempts end with Permission denied; no shell is opened."
        fi
    fi
else
    echo "WARNING: No NetBird IPv4 address in 100.64.0.0/10 was found; test commands were not generated."
fi

