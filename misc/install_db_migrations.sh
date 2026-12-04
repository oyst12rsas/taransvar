#!/usr/bin/env bash
# Install and run the local, reviewed schema migration service.
set -euo pipefail

if (( EUID != 0 )); then
    echo "Run as root: sudo bash misc/install_db_migrations.sh" >&2
    exit 1
fi

refresh_only=0
[[ "${1:-}" == "--refresh-only" ]] && refresh_only=1
unit_dir=${TARASEC_UNIT_DIR:-/etc/systemd/system}
lib_dir=${TARASEC_DB_MIGRATE_LIB:-/usr/local/lib/tarasec-db-migrate}
# An upgrade refreshes an existing installation; it never adds the service.
if (( refresh_only )) && [[ ! -f "$unit_dir/tarasec-db-migrate.service" ]]; then
    exit 0
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
test -f "$repo_root/misc/install.sql"
test -f "$repo_root/misc/upgrade_db.pl"
test -f "$repo_root/misc/upgrade_policy.pm"

# Run a root-owned copy. A service pointing into a checkout would run whatever
# branch is checked out there, as root, against the live database.
install -d -m 0755 "$lib_dir"
for file in upgrade_policy.pm install.sql upgrade_db.pl check_db_version.pl func.pm; do
    install -m 0644 "$repo_root/misc/$file" "$lib_dir/.$file.new"
    mv -f "$lib_dir/.$file.new" "$lib_dir/$file"
done

cat > "$unit_dir"/tarasec-db-migrate.service <<EOF
[Unit]
Description=Apply reviewed TaraSec local database migrations
After=mariadb.service mysql.service

[Service]
Type=oneshot
ExecStart=/usr/bin/perl $lib_dir/upgrade_db.pl
EOF

# taralink's diagnostic version check ran from the checkout too; use the same copy.
dropin="$unit_dir/taralink.service.d/20-db-version-check.conf"
if [[ -f "$dropin" && ! -L "$dropin" ]]; then
    printf '[Service]\nExecStartPre=-/usr/bin/perl %s/check_db_version.pl\n' "$lib_dir" > "$dropin"
fi

cat > "$unit_dir"/tarasec-db-migrate.timer <<'EOF'
[Unit]
Description=Retry TaraSec database migration after startup

[Timer]
OnBootSec=2min
OnUnitInactiveSec=5min
Persistent=true
Unit=tarasec-db-migrate.service

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
if (( refresh_only )); then
    echo 'Local database migration files refreshed; timer state unchanged.'
    exit 0
fi
if [[ -f /etc/tarasec-deployment-mode ]] && [[ $(cat /etc/tarasec-deployment-mode) == production ]]; then
    systemctl disable --now tarasec-db-migrate.timer
    echo 'Production requires confirmation for every migration. Run: sudo tarasec upgrade'
    exit 0
fi
systemctl enable --now tarasec-db-migrate.timer
systemctl start tarasec-db-migrate.service
echo "Local database migration is current; timer will check for new reviewed versions."
