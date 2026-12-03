#!/usr/bin/env bash
# Runs db_consolidate.py against a private temporary MariaDB. Never touches the system database.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t=$(mktemp -d); sock=$t/s; mkdir "$t/bin" "$t/data"
trap 'kill $(cat "$t/pid" 2>/dev/null) 2>/dev/null || true; sleep 1; rm -rf "$t"' EXIT
mariadb-install-db --no-defaults --datadir="$t/data" --auth-root-authentication-method=normal --skip-test-db >/dev/null 2>&1
server=$(command -v mariadbd || echo /usr/sbin/mariadbd)
"$server" --no-defaults --datadir="$t/data" --socket="$sock" --pid-file="$t/pid" --skip-networking >"$t/log" 2>&1 &
for i in {1..30}; do mariadb --no-defaults -uroot -S "$sock" -e 'SELECT 1' >/dev/null 2>&1 && break; sleep 1; done
for c in mariadb mariadb-dump; do
  printf '#!/bin/bash\nexec %s --no-defaults -uroot -S %s "$@"\n' "$(command -v $c)" "$sock" >"$t/bin/$c"; done
chmod +x "$t"/bin/*
export PATH="$t/bin:$PATH" TARASEC_CONSOLIDATE_STATE="$t/state"
q() { mariadb -NB taransvar -e "$1"; }
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got $2, expected $3"; cat "$t/out"; exit 1; }; }
run() { set +e; python3 "$root/misc/db_consolidate.py" --checkout "$@" >"$t/out" 2>&1; rc=$?; set -e; }
shot() { mariadb-dump --skip-comments --skip-dump-date taransvar | sha256sum; }

mariadb -e 'CREATE DATABASE taransvar'; mariadb taransvar <"$root/db/taransvar.sql"; mariadb taransvar <"$root/db/postcreate.sql"
run; is 'a fresh database has nothing missing' $rc 0

q "DROP TABLE demo4BulkAssessment; ALTER TABLE traffic DROP COLUMN tag, DROP KEY idx_traffic_whois_pending;
   ALTER TABLE traffic MODIFY count BIGINT; CREATE TABLE onlyHere(id INT); ALTER TABLE unit ADD onlyHereCol INT;
   INSERT INTO traffic(ipFrom,ipTo,count) VALUES(1,2,77); INSERT INTO onlyHere VALUES(5); UPDATE setup SET dbVersion=102"
before=$(shot); run --write-extras "$t/extras.sql"
is 'report finds missing parts' $rc 1
is 'report changes nothing' "$(shot)" "$before"
for x in 'MISSING table demo4BulkAssessment' 'MISSING column traffic.tag' 'MISSING index traffic.idx_traffic_whois_pending' \
         'CHECK different column traffic.count' 'EXTRA table onlyHere' 'EXTRA column unit.onlyHereCol'; do
  grep -qF "$x" "$t/out" && echo "ok - reports: $x" || { echo "FAIL - $x"; cat "$t/out"; exit 1; }; done
is 'draft SQL for extras' "$(grep -c 'CREATE TABLE IF NOT EXISTS `onlyHere`' "$t/extras.sql")" 1
run --apply; is 'apply adds what is missing' $rc 0
is 'table added' "$(q "SHOW TABLES LIKE 'demo4BulkAssessment'")" demo4BulkAssessment
is 'data and extras kept' "$(q 'SELECT CONCAT((SELECT MAX(count) FROM traffic),(SELECT id FROM onlyHere))')" 775
is 'different column left alone' "$(q "SELECT column_type FROM information_schema.columns WHERE table_schema='taransvar' AND table_name='traffic' AND column_name='count'")" 'bigint(20)'
is 'the script does not set the version' "$(q 'SELECT dbVersion FROM setup')" 102
is 'schema backup made' "$(ls "$t/state" | wc -l)" 1
before=$(shot); run --apply; is 'second run changes nothing' "$(shot)" "$before"
is 'no temporary databases left' "$(q "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name LIKE 'ts_consolidate%'")" 0
