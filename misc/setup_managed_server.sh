#!/bin/bash
# Connect a special TaraSec server (AI dispatcher, mail server, log archive, ...) to the owner's app.
# It does not install the mail server or dispatcher itself. See docs/MANAGED_SERVER.md.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lib=/usr/local/lib/tarasec-server
units=(tarasec-server-collect.service tarasec-server-collect.timer tarasec-server-web.service
       tarasec-server-operations.service tarasec-server-operations.timer)

usage() {
    cat <<'USAGE'
Usage: sudo bash misc/setup_managed_server.sh --role ROLE [--role ROLE ...] [options]
  --list-roles         show the roles and their settings
  --name NAME          name shown in the app (default: host name)
  --bind ADDRESS       private address to listen on: NetBird, local network or hotspot. Repeat for
                       several (default: this server's NetBird address)
  --port PORT          default 8450
  --report-to URL      send the minute status to the TaraSec DB server, shown there as status dots:
                       http://DB-SERVER/script/statusReport.php (none stops it). The DB server must
                       list this server's address as a router (Administrative).
  --set ROLE.KEY=VALUE change a setting of a role
  --unset ROLE.KEY     go back to the default
  --remove             stop and remove the service; keeps configuration and paired phones
Run it again without options to upgrade; the configuration is kept.
USAGE
}

args=(); bind=false; remove=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --list-roles) TARASEC_SERVER_LIB="$root/managed_server" exec python3 -I "$root/managed_server/managed_server.py" roles ;;
        --role|--name|--port|--set|--unset|--bind|--report-to)
            [[ $# -ge 2 ]] || { echo "Missing value for $1" >&2; exit 2; }
            [[ $1 != --bind ]] || bind=true
            args+=("$1=$2"); shift 2 ;;
        --remove) remove=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done
[[ $EUID -eq 0 ]] || { echo "Run with sudo" >&2; exit 1; }

if $remove; then
    systemctl disable --now tarasec-server-collect.timer tarasec-server-web.service \
        tarasec-server-operations.timer 2>/dev/null || true
    for unit in "${units[@]}"; do rm -f "/etc/systemd/system/$unit"; done
    rm -f /usr/local/sbin/tarasec-server
    rm -rf "$lib"
    systemctl daemon-reload
    echo "Removed. Configuration and paired phones are kept in /etc/tarasec-server and /var/lib/tarasec-server*."
    exit 0
fi

for tool in python3 openssl systemctl ip; do
    command -v "$tool" >/dev/null || { echo "Missing: $tool" >&2; exit 1; }
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "Python 3.9 or newer is needed" >&2; exit 1; }
python3 - "$root"/managed_server/*.py <<'CHECK'
import sys
for path in sys.argv[1:]:
    compile(open(path, encoding="utf-8").read(), path, "exec")
CHECK

if ! $bind && [[ ! -f /etc/tarasec-server/config.json ]]; then
    address=$(ip -4 -o addr show dev wt0 2>/dev/null | awk '{split($4, a, "/"); print a[1]; exit}' || true)
    if [[ -z $address ]]; then
        echo "No NetBird address found. Connect NetBird, or choose the address your phone can reach with --bind:" >&2
        ip -4 -o addr show scope global | awk '{split($4, a, "/"); print "  --bind " a[1] "   (" $2 ")"}' >&2
        exit 1
    fi
    args+=("--bind=$address")
fi

getent group tarasec-server >/dev/null || groupadd --system tarasec-server
id tarasec-server >/dev/null 2>&1 || useradd --system --gid tarasec-server --home-dir /nonexistent --no-create-home \
    --shell /usr/sbin/nologin tarasec-server
install -d -o root -g tarasec-server -m 0750 /etc/tarasec-server /var/lib/tarasec-server
install -d -o root -g root -m 0755 "$lib" "$lib/roles" /etc/tarasec-server/roles

# Check the configuration with the new program before replacing a working installation.
TARASEC_SERVER_LIB="$root/managed_server" python3 -I "$root/managed_server/managed_server.py" configure "${args[@]}"

install -o root -g root -m 0755 "$root/managed_server/managed_server.py" "$lib/managed_server.py"
install -o root -g root -m 0755 "$root/managed_server/server_operations.py" "$lib/server_operations.py"
install -d -o root -g root -m 0700 /var/lib/tarasec-server-operations
install -o root -g root -m 0644 "$root"/managed_server/roles/*.json "$lib/roles/"
install -d -m 0755 /usr/local/sbin
printf '#!/bin/sh\nexec /usr/bin/python3 -I %s/managed_server.py "$@"\n' "$lib" > /usr/local/sbin/tarasec-server
chmod 0755 /usr/local/sbin/tarasec-server

# Phones are pinned to this certificate, so an existing one is never replaced.
if [[ ! -f /etc/tarasec-server/server.crt ]]; then
    (umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=tarasec-server" -keyout /etc/tarasec-server/server.key.new -out /etc/tarasec-server/server.crt.new 2>/dev/null)
    chown root:tarasec-server /etc/tarasec-server/server.key.new /etc/tarasec-server/server.crt.new
    chmod 0640 /etc/tarasec-server/server.key.new /etc/tarasec-server/server.crt.new
    mv -f /etc/tarasec-server/server.key.new /etc/tarasec-server/server.key
    mv -f /etc/tarasec-server/server.crt.new /etc/tarasec-server/server.crt
fi

for unit in "${units[@]}"; do install -o root -g root -m 0644 "$root/systemd/$unit" /etc/systemd/system/; done
systemctl daemon-reload
systemctl start tarasec-server-collect.service
systemctl enable --now tarasec-server-collect.timer
systemctl enable tarasec-server-web.service
systemctl restart tarasec-server-web.service
# Off until the owner turns it on; an upgrade keeps the owner's choice.
if grep -q '"operations"' /etc/tarasec-server/config.json; then
    systemctl enable --now tarasec-server-operations.timer
fi

# Configuration alone proves nothing: the service must answer, and must refuse an unknown caller.
mapfile -t addresses < <(python3 -I -c 'import json
c = json.load(open("/etc/tarasec-server/config.json"))
for a in c["bind"]: print("%s:%s" % (a, c["port"]))')
answering=0
for address in "${addresses[@]}"; do
    code=000
    for _ in 1 2 3 4 5; do
        code=$(python3 -I - "$address" <<'PROBE'
import ssl, sys, urllib.error, urllib.request
context = ssl._create_unverified_context()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
try:
    print(opener.open(f"https://{sys.argv[1]}/server-status", timeout=3).status)
except urllib.error.HTTPError as error:
    print(error.code)
except OSError:
    print("000")
PROBE
)
        [[ $code == 000 ]] || break
        sleep 1
    done
    if [[ $code == 401 ]]; then answering=$((answering + 1))
    else echo "Not answering yet: $address (answer: $code). It is tried again every 10 seconds." >&2; fi
done
[[ $answering -gt 0 ]] || { echo "The status service does not work. See: journalctl -u tarasec-server-web" >&2; exit 1; }

echo
/usr/local/sbin/tarasec-server status
echo
echo "Installed. The firewall was not changed. Your phone must be able to reach one of: ${addresses[*]} (TCP)"
echo "Connect your phone with: sudo tarasec-server pair"
echo "Find problems and suggest repairs: sudo tarasec-server operations inspect"
