#!/usr/bin/env bash
# Runs the archive job against a private temporary MariaDB. Never touches the system database.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t=$(mktemp -d); sock=$t/s; mkdir "$t/bin" "$t/remote" "$t/data"
trap 'kill $(cat "$t/pid" 2>/dev/null) 2>/dev/null || true; sleep 1; rm -rf "$t"' EXIT
mariadb-install-db --no-defaults --datadir="$t/data" --auth-root-authentication-method=normal --skip-test-db >/dev/null 2>&1
server=$(command -v mariadbd || echo /usr/sbin/mariadbd)
"$server" --no-defaults --user="$(id -un)" --datadir="$t/data" --socket="$sock" --pid-file="$t/pid" --skip-networking >"$t/log" 2>&1 &
for i in {1..30}; do mariadb --no-defaults -uroot -S "$sock" -e 'SELECT 1' >/dev/null 2>&1 && break; sleep 1; done
real=$(command -v mariadb); realdump=$(command -v mariadb-dump)
printf '#!/bin/bash\nexec %s --no-defaults -uroot -S %s "$@"\n' "$real" "$sock" >"$t/bin/mariadb"
printf '#!/bin/bash\nexec %s --no-defaults -uroot -S %s "$@"\n' "$realdump" "$sock" >"$t/bin/mariadb-dump"
# Stand-in for the archive server: /uploads is a local folder. SFTP_CORRUPT damages downloads.
cat >"$t/bin/sftp" <<EOF
#!/bin/bash
set -e
r=$t/remote
while read -r c a b; do case \$c in
  mkdir) mkdir -p "\$r\$a";; put) cp "\$a" "\$r\$b";; rename) mv "\$r\$a" "\$r\$b";;
  get) cp "\$r\$a" "\$b"; [[ -z \${SFTP_CORRUPT:-} ]] || echo x >>"\$b";; esac; done
EOF
chmod +x "$t"/bin/*
export PATH="$t/bin:$PATH" TARASEC_ARCHIVE_STATE="$t/state" ARCHIVE_TARGET=user@archive.example
mariadb -e 'CREATE DATABASE taransvar'
awk '/^CREATE TABLE `traffic` /{on=1} on{print} on&&/;$/{exit}' "$root/db/taransvar.sql" | mariadb taransvar
q() { mariadb -NB taransvar -e "$1"; }
fill() { q "INSERT INTO traffic(ipFrom,ipTo,created,lastSeen,count) VALUES
 (1,2,NOW()-INTERVAL 3 DAY,NOW()-INTERVAL 2 DAY,5),(1,2,NOW()-INTERVAL 3 DAY,NULL,6),
 (1,2,NOW()-INTERVAL 3 DAY,NOW(),7),(1,2,NOW(),NOW(),8)"; }
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got $2, expected $3"; exit 1; }; }
run() { "$root/misc/tarasec-traffic-archive" >"$t/out" 2>&1; }

fill; run || { cat "$t/out"; exit 1; }
is 'old rows removed, active and new kept' "$(q 'SELECT GROUP_CONCAT(count ORDER BY count) FROM traffic')" 7,8
is 'one batch archived' "$(ls "$t/remote/uploads" | wc -l)" 1
is 'temporary databases removed' "$(q "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'ts_archive%'")" 0

q 'TRUNCATE traffic; ALTER TABLE traffic ADD observedBytes BIGINT UNSIGNED NULL'; fill
q 'UPDATE traffic SET observedBytes=123456 WHERE count=5'; run || { cat "$t/out"; exit 1; }
is 'a new column does not stop archiving' "$(q 'SELECT COUNT(*) FROM traffic')" 2
d=$(ls -d "$t"/remote/uploads/* | xargs -n1 sh -c 'zgrep -l 123456 "$0/traffic.sql.gz" || true' | wc -l)
is 'the new column is in the archive' "$d" 1

q 'TRUNCATE traffic'; fill
if SFTP_CORRUPT=1 run; then echo 'FAIL - damaged copy accepted'; exit 1; fi
is 'damaged copy deletes nothing' "$(q 'SELECT COUNT(*) FROM traffic')" 4
if run; then echo 'FAIL - ran over unfinished batch'; exit 1; fi
is 'unfinished batch stops later runs' "$(q 'SELECT COUNT(*) FROM traffic')" 4
rm -rf "$t/state/pending"

for bad in RETENTION_DAYS=0 BATCH_ROWS=9999 ARCHIVE_TARGET= ARCHIVE_TARGET=-oProxyCommand=x@h; do
  if env "$bad" "$root/misc/tarasec-traffic-archive" >/dev/null 2>&1; then echo "FAIL - accepted $bad"; exit 1; fi
done
is 'bad settings rejected, nothing deleted' "$(q 'SELECT COUNT(*) FROM traffic')" 4
