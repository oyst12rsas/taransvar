#!/bin/bash
#Taransvar Cyber Security
#To install: sudo bash install.sh
if [ "$(id -u)" -ne 0 ]; then
        echo 'This script must be run by root.\nStart with: sudo bash install.sh' >&2
        exit 1
fi

#Uses these because some scripts are also run from crontab (can't relate to current user while installing)
mkdir -p /root/setup/log

SCRIPT_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )
echo $SCRIPT_DIR
cd $SCRIPT_DIR
printf "\nInstalling Taransvar Cyber Solution\n"
read -t 5 -p "Continuing in 5 seconds..."
printf "Installing required linux packages...\n"

apt-get update -y || exit 1
apt-get install -y debconf-utils || exit 1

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
apt-get install -y "$DB_SERVER" || exit 1
systemctl enable --now "$DB_SERVICE" || exit 1
mysql --protocol=socket -NBe 'SELECT 1' >/dev/null || {
    echo "ERROR: Local database is not accepting SQL connections." >&2
    exit 1
}

apt-get install -y apache2 perl libdbd-mysql-perl libmnl-dev || exit 1
apt-get install -y php libapache2-mod-php php-mysql php-curl php-mbstring || exit 1
apt-get install -y gcc make pkg-config curl libcurl4-openssl-dev libcjson-dev dhcpdump net-tools conntrack || exit 1
apt-get install -y libdbi-perl libdbd-mysql-perl libjson-perl conntrack dhcpdump isc-dhcp-server || exit 1
apt-get install -y whois iptables ipset python3 logrotate || exit 1
python3 "$SCRIPT_DIR/misc/configure_log_retention.py"

echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections
DEBIAN_FRONTEND=noninteractive apt-get install -y tshark || exit 1

# Hotspot packages are installed by hotspot/distro/install.sh only if the owner opts in.

#260307 - install for get() used in lib_cron.pm
apt-get install -y libwww-perl || exit 1

apt-get update -y || exit 1
 # OS upgrades are managed separately.

PERL_MM_USE_DEFAULT=1
perl -MCPAN -e "URI"
perl -MCPAN -e "LWP"

printf "Installing the database\n"
mysql -e 'CREATE DATABASE IF NOT EXISTS taransvar' || exit 1
table_count=$(mysql -NBe "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'taransvar'") || exit 1
if [[ $table_count == 0 ]]; then
    mariadb taransvar < db/taransvar.sql || exit 1
    mariadb taransvar < db/postcreate.sql || exit 1
fi
expected_version=$(awk '/^#version[[:space:]]+[0-9]+/ { if ($2 > max) max = $2 } END { print max }' misc/install.sql) || exit 1
installed_version=$(mysql -NB taransvar -e 'SELECT dbVersion FROM setup') || exit 1
if [[ ! $expected_version =~ ^[0-9]+$ || $installed_version != "$expected_version" ]]; then
    printf 'TaraSec schema is %s, but this checkout requires %s. Existing tables were kept.\n' \
        "$installed_version" "$expected_version" >&2
    exit 1
fi

printf "The install routine may now generate some error message while trying to create DB user.\n"
(
    cd misc
    perl createUsers.pl >/dev/null 2>&1
)

if [ $? -eq 0 ]; then
    printf "Able to create users...\n"
else
    echo "ERROR: Unable to create database users." >&2
    exit 1
fi

printf "Now checking if user successfully created.. This sould not generate error..\n"
(
    cd misc
    perl connect.pl
)

if [ $? -eq 0 ]; then
    printf "Successfully connected (database and user seems correct installed)..\n"
else
    echo "ERROR: Application database connection failed." >&2
    exit 1
fi

mkdir -p /var/spool/cron/crontabs
touch /var/spool/cron/crontabs/root
if ! grep -q crontasks "/var/spool/cron/crontabs/root" ; then
  echo "* * * * * /bin/perl /root/taransvar/perl/crontasks.pl cron" >> /var/spool/cron/crontabs/root
fi

if ! grep -q startup.pl "/var/spool/cron/crontabs/root" ; then
  echo "@reboot /bin/perl /root/taransvar/perl/startup.pl > /root/wifi/log/startup.txt" >> /var/spool/cron/crontabs/root
fi
service cron reload


echo "Database created. Copying files/"
mkdir -p /root/taransvar/perl
rsync -a --exclude '.git' misc/ /root/taransvar/perl/ || exit 1

echo "Copying (rsync) html files..."
rsync -a --exclude '.git' html/ /var/www/html/ || exit 1

(
    cd misc
    perl compile.pl install
)

if [ $? -eq 0 ]; then
    printf "Successfully compiled..\n"
    cp taralink/taralink /root/taransvar || exit 1
else
    printf "******* ERROR ****** Could not compile taralink...\n"
    exit 1
fi

printf "**** Gatekeeper is now installed ****\n\n"
printf "TaraSec can also use a spare Wi-Fi adapter as a protected hotspot.\n"
printf "The active Internet/uplink interface will not be converted into the hotspot.\n\n"
read -p "Do you want this computer to provide TaraSec Wi-Fi/hotspot access? [y/N]: " answer

case "$answer" in
    [yY][eE][sS]|[yY])
        echo "Installing TaraSec hotspot..."
        # This is an explicit owner opt-in from the general installer. The
        # hotspot-specific installer therefore goes straight to hotspot setup
        # and only asks about an optional test subscriber/quota.
        TARASEC_HOTSPOT_REQUESTED=1 bash "$SCRIPT_DIR/hotspot/distro/install.sh" || exit 1
        ;;
    *)
        echo "Skipping hotspot installation."
        ;;
esac

# Join NetBird before starting the systemd-owned Taralink runtime.
bash "$SCRIPT_DIR/misc/install_netbird_management.sh" || exit 1
bash "$SCRIPT_DIR/misc/install_taralink_service.sh" --core-install || exit 1
systemctl is-active --quiet taralink.service || exit 1

(
    cd misc
    perl startup.pl
) || exit 1

if [[ -f /etc/tarasec/agent-enrollment.json ]]; then
    bash "$SCRIPT_DIR/misc/install_agent_approvals.sh" --sync || exit 1
else
    echo 'To enable Google-controlled management later, run sudo bash misc/install_agent_approvals.sh --install-secret from the repository checkout.'
fi

echo "Next: review and verify your node security at https://tarasec.org/safety/#deployment"
echo "Hardening priorities: https://tarasec.org/safety/#hardening-priorities"
echo "Ask your AI assistant to check the next missing control, test it and fix in-scope routine failures."

# Upgrades run as root from a root-owned checkout so the operations agent may
# apply them; a home-directory checkout gets a root-owned clone in /opt/tarasec/src.
bash "$SCRIPT_DIR/misc/setup_upgrade_source.sh" "$SCRIPT_DIR" || exit 1
echo 'Future updates: sudo tarasec upgrade'


printf '\nTaraSec installation complete.\n'
if [[ -t 0 ]] &&
    read -r -p 'Set up SSH protection now? [y/N]: ' ssh_setup_answer &&
    [[ $ssh_setup_answer == [yY] || $ssh_setup_answer == [yY][eE][sS] ]]; then
    if bash "$SCRIPT_DIR/misc/ssh_setup_preview.sh" --stage --configure; then
        exit 0
    fi
    printf '\nSSH setup did not finish.\n' >&2
fi
printf 'To start SSH protection setup later, run from this checkout:\n'
printf '  sudo bash misc/ssh_setup_preview.sh --stage\n'
