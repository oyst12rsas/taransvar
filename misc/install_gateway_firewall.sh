#!/usr/bin/env bash
# Replace a hand-made gateway firewall with the shared firewall.sh.
# Every setting, including the SSH port, comes from /etc/tarasecfw.conf.
# Manual only: try the rules, then confirm from a NEW login. Unconfirmed rules
# are rolled back, and a reboot during the trial starts the previous firewall.
set -euo pipefail
umask 077
conf=${TARASEC_FW_CONF:-/etc/tarasecfw.conf}
runtime=${TARASEC_RUNTIME:-/root/taransvar/perl}
state=${TARASEC_FW_STATE:-/var/lib/tarasec/gateway-firewall}
saved=${TARASEC_SAVED_RULES:-/etc/iptables}
units=${TARASEC_UNIT_DIR:-/etc/systemd/system}
sbin=${TARASEC_SBIN:-/usr/local/sbin}
timer=tarasec-gateway-firewall-rollback
trial=$state/trial
die() { echo "$*" >&2; exit 1; }
(( EUID == 0 )) || die 'Run with sudo.'

later() { echo "Gateway firewall not changed: $*"; echo "Later: sudo bash $runtime/install_gateway_firewall.sh try"; exit 0; }
# Called by install.sh. Sets up new gateways only and never replaces a service.
if [[ "${1:-}" == install ]]; then
    self=${BASH_SOURCE[0]}
    [[ ! -e $units/tarasec-gateway.service ]] || later 'a gateway firewall service already exists.'
    [[ -t 0 || -n ${TARASEC_TEST_TTY:-} ]] || later 'this needs someone to test a new SSH login.'
    # Early owner enrollment may have written only the public nickname.
    if [[ ! -e $conf ]] || ! grep -Evq '^[[:space:]]*(#|$|AGENT_PUBLIC_NICKNAME[[:space:]]*=)' "$conf"; then
        read -r -p 'Is this computer a TaraSec gateway (router for other devices)? [y/N]: ' answer || answer=
        [[ $answer == [yY] || $answer == [yY][eE][sS] ]] || exit 0
        ports=$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}')
        [[ $ports =~ ^[0-9]+$ ]] || later "cannot find a single SSH port; create $conf first."
        read -r -p 'Network interface toward your devices (LAN): ' lan || lan=
        read -r -p 'Network interface toward the TaraSec network [wt0]: ' wan || wan=
        wan=${wan:-wt0}
        for name in "$lan" "$wan"; do
            [[ $name =~ ^[a-zA-Z0-9_.-]+$ ]] && ip link show "$name" >/dev/null 2>&1 || later "network interface '$name' not found; no conf file written."
        done
        [[ $lan != "$wan" ]] || later 'LAN and TaraSec interfaces must differ; no conf file written.'
        printf '\nIS_GATEWAY=1\nSSH_PORT="%s"\nLAN_INTERFACE="%s"\nWAN_INTERFACE="%s"\n' "$ports" "$lan" "$wan" >> "$conf"
        chmod 0644 "$conf"
        echo "Wrote gateway settings to $conf"
    fi
    # shellcheck disable=SC1090
    [[ $(source "$conf"; echo "${IS_GATEWAY:-}") == 1 ]] || exit 0
    # firewall.sh clears filter rules, including a running captive portal's.
    ! systemctl is-active --quiet opennds.service || later 'the hotspot portal is running.'
    bash "$self" check || later 'the check above failed.'
    bash "$self" try || later 'the trial did not start.'
    read -r -t 540 -p 'Open a NEW SSH login (or use the console). Did it work? Type yes to keep the firewall: ' answer || answer=
    if [[ $answer == yes ]] && bash "$self" confirm; then exit 0; fi
    bash "$self" rollback
    later 'the new rules were not confirmed.'
fi

install -d -m 0700 "$state"
exec 8>"$state/lock"
flock -n 8 || die 'Another firewall trial step is running.'

restore_saved() {
    local f
    for f in rules.v4 rules.v6; do
        if [[ -f $trial/saved/$f ]]; then cp -p "$trial/saved/$f" "$saved/$f"; else rm -f "$saved/$f"; fi
    done
}
rollback() {
    [[ -d $trial ]] || die 'No firewall trial to roll back.'
    local failed=0
    iptables-restore < "$trial/live.v4" || failed=1
    ip6tables-restore < "$trial/live.v6" || failed=1
    restore_saved || failed=1
    (( failed == 0 )) || die "Rollback incomplete; previous rules are in $trial"
    mv "$trial" "$state/rolled-back-$(date +%s)"
    echo 'Previous firewall rules restored.'
}

case "${1:-}" in
check|try)
    [[ ! -d $trial ]] || die 'A trial already exists: confirm it or roll it back first.'
    [[ -r $conf ]] || die "Missing $conf"
    for f in firewall.sh firewall_ipv6.sh; do
        [[ -f $runtime/$f && ! -L $runtime/$f && $(stat -c %u "$runtime/$f") == 0 ]] ||
            die "Missing root-owned $runtime/$f; run the standard upgrade first."
    done
    # shellcheck disable=SC1090
    port=$(source "$conf"; echo "${SSH_PORT:-}")
    role=$(source "$conf"; echo "${IS_GATEWAY:-}")
    [[ $role == 1 ]] || die "Set IS_GATEWAY=1 in $conf; this is for gateways only."
    [[ $port =~ ^[0-9]+$ ]] || die "Set SSH_PORT in $conf"
    ss -H -ltn | awk '{print $4}' | grep -Eq ":$port\$" || die "Nothing listens on SSH_PORT=$port; applying this could lock you out."
    echo "Check passed: shared firewall.sh, SSH port $port from $conf."
    [[ $1 == check ]] && exit 0
    work=$(mktemp -d "$state/.new.XXXXXX")
    install -d "$work/saved"
    iptables-save > "$work/live.v4"
    ip6tables-save > "$work/live.v6"
    for f in rules.v4 rules.v6; do [[ ! -f $saved/$f ]] || cp -p "$saved/$f" "$work/saved/$f"; done
    cp "${BASH_SOURCE[0]}" "$work/rollback.sh"
    mv "$work" "$trial"
    # Arm the rollback before changing any rule.
    if ! systemd-run --quiet --collect --unit="$timer" --on-active=10min /bin/bash "$trial/rollback.sh" rollback; then
        mv "$trial" "$state/not-started-$(date +%s)"
        die 'Could not arm the automatic rollback; nothing was changed.'
    fi
    if ! bash "$runtime/firewall.sh" "$conf" 8>&-; then
        echo 'firewall.sh failed; restoring the previous rules.' >&2
        rollback
        systemctl stop "$timer.timer" || true
        exit 1
    fi
    restore_saved   # A reboot during the trial must start the previous rules.
    echo 'New rules are on trial for 10 minutes. Keep this session open, test a NEW login, then run: confirm'
    ;;
confirm)
    [[ -d $trial ]] || die 'No firewall trial to confirm.'
    systemctl is-active --quiet "$timer.timer" || die 'The trial has expired.'
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
    [[ -f $here/tarasec-gateway.service ]] || die 'Missing tarasec-gateway.service beside this script.'
    systemctl stop "$timer.timer"
    keep=$state/replaced-$(date +%s)
    install -d -m 0700 "$keep"
    [[ ! -f $units/tarasec-gateway.service ]] || cp -p "$units/tarasec-gateway.service" "$keep/"
    install -m 0644 "$here/tarasec-gateway.service" "$units/tarasec-gateway.service"
    netfilter-persistent save
    systemctl daemon-reload
    systemctl enable tarasec-gateway.service
    for f in tarasec-firewall.sh tarasec-ssh-source-guard.sh; do
        [[ ! -e $sbin/$f ]] || mv "$sbin/$f" "$keep/"
    done
    mv "$trial" "$keep/trial"
    systemctl reset-failed tarasec-gateway.service 2>/dev/null || true
    echo "Confirmed. Replaced files are kept in $keep"
    ;;
rollback)
    rollback
    systemctl stop "$timer.timer" 2>/dev/null || true
    ;;
*) die "Usage: sudo bash $0 {check|try|confirm|rollback|install}" ;;
esac
