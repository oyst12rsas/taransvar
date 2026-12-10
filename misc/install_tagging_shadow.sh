#!/bin/bash
# Install the shadow-mode tagging assessment on this gateway.
# It only scores and logs (taggingEvidence, taggingShadowScore); it changes no tags.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME_DIR=/root/taransvar/perl
SYSTEMD_DIR=/etc/systemd/system

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo: sudo bash misc/install_tagging_shadow.sh" >&2
    exit 1
fi

mkdir -p "$RUNTIME_DIR"
install -m 0755 "$ROOT_DIR/tagging_shadow.pl" "$RUNTIME_DIR/tagging_shadow.pl"
install -m 0644 "$ROOT_DIR/tagging_shadow.pm" "$RUNTIME_DIR/tagging_shadow.pm"
install -m 0644 "$ROOT_DIR/tagging_policy.json" "$RUNTIME_DIR/tagging_policy.json"
install -m 0644 "$ROOT_DIR/systemd/tarasec-tagging-shadow.service" "$SYSTEMD_DIR/tarasec-tagging-shadow.service"
install -m 0644 "$ROOT_DIR/systemd/tarasec-tagging-shadow.timer" "$SYSTEMD_DIR/tarasec-tagging-shadow.timer"

# The tables come from the numbered database migration.
perl "$RUNTIME_DIR/tagging_shadow.pl" --dry-run

systemctl daemon-reload
systemctl enable --now tarasec-tagging-shadow.timer

echo "Installed the shadow tagging assessment (every 5 minutes, changes no tags)."
echo "See what it would tag: sudo perl $RUNTIME_DIR/tagging_shadow.pl --report"
echo "Local overrides (same keys as tagging_policy.json): /etc/tarasec/tagging_policy.json"
