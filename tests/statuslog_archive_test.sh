#!/usr/bin/env bash
# Runs the status-log archive job against a private temporary MariaDB. Never touches the system database.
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
export PATH="$t/bin:$PATH" TARASEC_STATUSLOG_ARCHIVE_STATE="$t/state" TARASEC_ARCHIVE_LOCK="$t/run.lock" ARCHIVE_TARGET=user@archive.example
mariadb -e 'CREATE DATABASE taransvar'
awk '/^CREATE TABLE `partnerRouterStatusLog` /{on=1} on{print} on&&/;$/{exit}' "$root/db/taransvar.sql" | mariadb taransvar
q() { mariadb -NB taransvar -e "$1"; }
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got $2, expected $3"; exit 1; }; }
run() { "$root/misc/tarasec-statuslog-archive" >"$t/out" 2>&1; }
fill() { q "INSERT INTO partnerRouterStatusLog(ip,created,status) VALUES
 (1,NOW()-INTERVAL 9 DAY,'old-a'),(2,NOW()-INTERVAL 8 DAY,NULL),
 (1,NOW()-INTERVAL 6 DAY,'recent'),(2,NOW(),'new')"; }

fill
if run; then echo 'FAIL - ran without the created index'; exit 1; fi
is 'missing created index deletes nothing' "$(q 'SELECT COUNT(*) FROM partnerRouterStatusLog')" 4
# Migration 109 adds the index; take it from install.sql so the test follows the migration.
grep -m1 'idx_statuslog_created' "$root/misc/install.sql" | mariadb taransvar

run || { cat "$t/out"; exit 1; }
is 'rows older than 7 days removed, newer kept' "$(q "SELECT GROUP_CONCAT(status ORDER BY created) FROM partnerRouterStatusLog")" recent,new
is 'one batch archived' "$(ls "$t/remote/uploads" | wc -l)" 1
is 'archive holds the old rows' "$(zgrep -c old-a "$t"/remote/uploads/statuslog_*/statuslog.sql.gz)" 1
is 'temporary databases removed' "$(q "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'ts_archive%'")" 0

q 'TRUNCATE partnerRouterStatusLog'; fill
if SFTP_CORRUPT=1 run; then echo 'FAIL - damaged copy accepted'; exit 1; fi
is 'damaged copy deletes nothing' "$(q 'SELECT COUNT(*) FROM partnerRouterStatusLog')" 4
if run; then echo 'FAIL - ran over unfinished batch'; exit 1; fi
is 'unfinished batch stops later runs' "$(q 'SELECT COUNT(*) FROM partnerRouterStatusLog')" 4
rm -rf "$t/state/pending"

for bad in RETENTION_DAYS=0 BATCH_ROWS=9999 ARCHIVE_TARGET= ARCHIVE_TARGET=-oProxyCommand=x@h; do
  if env "$bad" "$root/misc/tarasec-statuslog-archive" >/dev/null 2>&1; then echo "FAIL - accepted $bad"; exit 1; fi
done
is 'bad settings rejected, nothing deleted' "$(q 'SELECT COUNT(*) FROM partnerRouterStatusLog')" 4
RETENTION_DAYS=1 run || { cat "$t/out"; exit 1; }
is 'a shorter configured retention is honoured' "$(q 'SELECT COUNT(*) FROM partnerRouterStatusLog')" 1
