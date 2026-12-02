#!/bin/bash
# Preserve the existing engine even if its service package was removed.
db_package_present() {
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -qx 'install ok installed'
}
if db_package_present mysql-server || db_package_present mysql-server-core || [ -f /var/lib/mysql/mysql.ibd ]; then
    DB_SERVER=mysql-server
    DB_SERVICE=mysql
elif db_package_present mariadb-server || db_package_present mariadb-server-core || [ -f /var/lib/mysql/aria_log_control ]; then
    DB_SERVER=mariadb-server
    DB_SERVICE=mariadb
elif [ -d /var/lib/mysql ] && [ -n "$(ls -A /var/lib/mysql 2>/dev/null)" ]; then
    echo "ERROR: Existing database engine cannot be identified safely." >&2
    exit 1
else
    DB_SERVER=mariadb-server
    DB_SERVICE=mariadb
fi
if [ "$DB_SERVER" = mysql-server ]; then
    DB_DEV=libmysqlclient-dev
else
    DB_DEV=libmariadb-dev
fi
apt-get install -y "$DB_SERVER" "$DB_DEV" || exit 1
if ! command -v mariadb_config >/dev/null && ! command -v mysql_config >/dev/null; then
    echo "ERROR: Database development build helper missing." >&2
    exit 1
fi
systemctl enable --now "$DB_SERVICE" || exit 1
mysql --protocol=socket -NBe 'SELECT 1' >/dev/null || {
    echo "ERROR: Local database is not accepting SQL connections." >&2
    exit 1
}

# Never stop existing DNS services automatically. Report conflicts with the
# standalone daemon; hotspot-specific DNS is configured separately.
if systemctl is-failed --quiet dnsmasq.service; then
    echo "WARNING: standalone dnsmasq failed; existing DNS listeners are preserved." >&2
    ss -lntup 'sport = :53' >&2 || true
fi
