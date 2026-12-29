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
INSTALL_HOTSPOT=0
bash "$SCRIPT_DIR/misc/install_deployment_mode.sh" /etc/tarasec-deployment-mode "$@" || exit 1
echo $SCRIPT_DIR
cd $SCRIPT_DIR
printf "\nInstalling Taransvar Cyber Solution\n"
read -t 5 -p "Continuing in 5 seconds..."
printf "Installing required linux packages...\n"

apt-get update -y
apt-get install -y debconf-utils

if [ -d /var/lib/mysql ] && [ "$(ls -A /var/lib/mysql 2>/dev/null)" ]; then
    echo "Existing database data detected — skipping MariaDB install"
else
    apt-get install -y mariadb-server
fi

apt-get install -y apache2 perl libdbd-mysql-perl libmariadb-dev libmnl-dev
apt-get install -y php libapache2-mod-php php-mysql php-curl php-mbstring
apt-get install -y gcc make dkms linux-headers-generic "linux-headers-$(uname -r)" pkg-config curl libcurl4-openssl-dev libcjson-dev dhcpdump net-tools conntrack
apt-get install -y libdbi-perl libdbd-mysql-perl libjson-perl conntrack dhcpdump isc-dhcp-server
# Ubuntu enables the DHCP server on install; without a hotspot it has no subnet and fails
# at every boot. Only a gateway uses it: the hotspot setup enables it when it configures it.
if ! grep -Eq '^[[:space:]]*IS_GATEWAY[[:space:]]*=[[:space:]]*["'"'"']?1' /etc/tarasecfw.conf 2>/dev/null; then
    systemctl disable --now isc-dhcp-server.service isc-dhcp-server6.service 2>/dev/null || true
    systemctl reset-failed isc-dhcp-server.service isc-dhcp-server6.service 2>/dev/null || true
fi
apt-get install -y whois iptables ipset python3 logrotate
python3 "$SCRIPT_DIR/misc/configure_log_retention.py"
# Nodes under 2 GiB RAM: swap (disk or zram) and a small database profile.
python3 "$SCRIPT_DIR/misc/configure_small_node_memory.py" ||
    echo 'Small-node memory baseline incomplete. Check: sudo python3 misc/configure_small_node_memory.py --report'

echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections
DEBIAN_FRONTEND=noninteractive apt-get install -y tshark

# Hotspot packages are installed by hotspot/distro/install.sh only if the owner opts in.

#260307 - install for get() used in lib_cron.pm
apt-get install -y libwww-perl

apt-get update -y
apt-get upgrade -y

PERL_MM_USE_DEFAULT=1
perl -MCPAN -e "URI"
perl -MCPAN -e "LWP"

printf "Installing the database\n"
mariadb -e 'CREATE DATABASE IF NOT EXISTS taransvar' || exit 1
table_count=$(mariadb -NBe "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'taransvar'") || exit 1
if [[ $table_count == 0 ]]; then
    mariadb taransvar < db/taransvar.sql || exit 1
    mariadb taransvar < db/postcreate.sql || exit 1
fi
expected_version=$(awk '/^#version[[:space:]]+[0-9]+/ { if ($2 > max) max = $2 } END { print max }' misc/install.sql) || exit 1
installed_version=$(mariadb -NB taransvar -e 'SELECT dbVersion FROM setup') || exit 1
if [[ ! $expected_version =~ ^[0-9]+$ || $installed_version != "$expected_version" ]]; then
    printf 'TaraSec schema is %s, but this checkout requires %s. Existing tables were kept.\n' \
        "$installed_version" "$expected_version" >&2
    exit 1
fi

printf "The install routine may now generate some error message while trying to create DB user.\n"
(
    cd misc
    perl createUsers.pl
)

if [ $? -eq 0 ]; then
    printf "Able to create users...\n"
else
    read -n 1 -s -p "Unable to create users... "
    printf "\n"
fi

printf "Now checking if user successfully created.. This sould not generate error..\n"
(
    cd misc
    perl connect.pl
)

if [ $? -eq 0 ]; then
    printf "Successfully connected (database and user seems correct installed)..\n"
else
    read -n 1 -s -p "Unable to connect to DB (probably because failed to create user. (please check)... Press a key to continue (or Ctrl-C to abort)."
    echo ""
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
bash misc/remove_apache_default_page.sh /var/www/html || exit 1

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
        INSTALL_HOTSPOT=1
        ;;
    *)
        echo "Skipping hotspot installation."
        ;;
esac

# Join NetBird before starting the systemd-owned Taralink runtime.
bash "$SCRIPT_DIR/misc/install_netbird_management.sh" || exit 1
bash "$SCRIPT_DIR/misc/install_taralink_service.sh" --core-install || exit 1
systemctl is-active --quiet taralink.service || exit 1

# Register the current TaraSec kernel source with DKMS and prepare both the
# running and newest installed kernels before a later OS update/reboot.
bash "$SCRIPT_DIR/misc/install_tarakernel_dkms.sh" || exit 1

(
    cd misc
    perl startup.pl
) || exit 1

# The status reporter checks these collectors on every non-central node. Install
# them only after the local database and TaraSec runtime are ready so the helper
# can verify the central-server role before starting either service.
python3 "$SCRIPT_DIR/misc/install_telemetry_workers.py" || exit 1
bash "$SCRIPT_DIR/misc/install_pentest_config.sh" || exit 1

if [[ -f /etc/tarasec/agent-enrollment.json ]]; then
    bash "$SCRIPT_DIR/misc/install_agent_approvals.sh" --sync || exit 1
elif [[ "$INSTALL_HOTSPOT" == "1" ]]; then
    # The first Google manager must be enrolled before the hotspot packages,
    # captive portal or Wi-Fi access point are installed.
    bash "$SCRIPT_DIR/misc/install_agent_approvals.sh" || exit 1
else
    echo 'To enable Google-controlled management later, run sudo bash misc/install_agent_approvals.sh --install-secret from the repository checkout.'
fi

if [[ "$INSTALL_HOTSPOT" == "1" ]]; then
    if [[ ! -s /etc/tarasec/agent-enrollment.json || ! -s /etc/tarasec/gatekeeper-google.php ]]; then
        echo "ERROR: Google manager enrollment is incomplete; hotspot installation stopped." >&2
        exit 1
    fi
    if [[ ! -s /etc/tarasec/hotspot-manager-auth-ready ]]; then
        echo
        echo "Complete Google sign-in and authenticator setup for this manager at the approval site before installing the hotspot."
        echo "The enrollment output above shows the sign-in address."
        read -r -p "Have you completed authenticator setup for the enrolled Google account? [y/N]: " AUTHENTICATOR_READY
        case "$AUTHENTICATOR_READY" in
            [yY]|[yY][eE][sS])
                printf 'Confirmed by installer operator at %s\n' "$(date -u +%FT%TZ)" > /etc/tarasec/hotspot-manager-auth-ready
                chmod 0600 /etc/tarasec/hotspot-manager-auth-ready
                ;;
            *) echo "Hotspot installation paused. Re-run install.sh after completing Google and authenticator setup."; exit 1 ;;
        esac
    fi
    echo "Installing TaraSec hotspot..."
    TARASEC_HOTSPOT_REQUESTED=1 bash "$SCRIPT_DIR/hotspot/distro/install.sh" || exit 1
fi

# Gateways need a current ruleset saved for netfilter-persistent to restore at
# boot. The hotspot installer has already applied it; this is a no-op when the
# saved rules match the configured firewall.
if [[ -r /etc/tarasecfw.conf ]] && grep -Eq '^[[:space:]]*IS_GATEWAY[[:space:]]*=[[:space:]]*[" ]?1[" ]?([[:space:]]|$)' /etc/tarasecfw.conf; then
    bash "$SCRIPT_DIR/misc/install_gateway_firewall.sh" || exit 1
fi

# Keep the database small. See docs/USER_MANUAL.md.
bash "$SCRIPT_DIR/misc/install_retention.sh" --automatic ||
    echo 'Automatic database cleanup is NOT on. Retry: sudo bash misc/install_retention.sh --automatic'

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
