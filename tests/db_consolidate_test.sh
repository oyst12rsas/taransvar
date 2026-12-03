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
run --apply; is 'apply still fails on a different column' $rc 1
is 'reason has names only' "$(grep ^REASON "$t/out")" 'REASON different column traffic.count'
is 'table added' "$(q "SHOW TABLES LIKE 'demo4BulkAssessment'")" demo4BulkAssessment
is 'data and extras kept' "$(q 'SELECT CONCAT((SELECT MAX(count) FROM traffic),(SELECT id FROM onlyHere))')" 775
is 'different column left alone' "$(q "SELECT column_type FROM information_schema.columns WHERE table_schema='taransvar' AND table_name='traffic' AND column_name='count'")" 'bigint(20)'
is 'the script does not set the version' "$(q 'SELECT dbVersion FROM setup')" 102
is 'schema backup made' "$(ls "$t/state" | wc -l)" 1
before=$(shot); run --apply; is 'second run changes nothing' "$(shot)" "$before"
is 'no temporary databases left' "$(q "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name LIKE 'ts_consolidate%'")" 0

# upgrade_db.pl: stops before 103, keeps a log and leaves a short reason for the status report.
mkdir "$t/up" "$t/lib"
cat >"$t/lib/DBI.pm" <<'P'
package DBI; # Sends the fixed local connection to the private test server.
use strict; use warnings; no warnings 'once';
BEGIN { my $self = delete $INC{'DBI.pm'}; local @INC = grep { $_ ne $ENV{TEST_LIB} } @INC;
  no warnings 'redefine'; my ($real) = grep { -f } map { "$_/DBI.pm" } @INC; do $real or die $@ || $!; $INC{'DBI.pm'} = $real; }
my $connect = \&DBI::connect;
{ no warnings 'redefine'; *DBI::connect = sub { my ($c, $dsn, @r) = @_; $dsn =~ s/host=localhost/mysql_socket=$ENV{TEST_SOCK}/; $connect->($c, $dsn, @r) }; }
1;
P
up() { set +e; TEST_LIB="$t/lib" TEST_SOCK="$sock" TARASEC_UPGRADE_STATE="$t/up" TARASEC_DB_UPGRADE_LOG="$t/up.log" \
  perl -I "$t/lib" "$root/misc/upgrade_db.pl" --confirmed >"$t/out" 2>&1; rc=$?; set -e; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$t/up/db-upgrade.json" "$1"; }
[[ -e /etc/tarasec-deployment-mode ]] && echo "note: this computer has a deployment mode file" || true
up; is 'upgrade stops on a difference' "$(( rc != 0 ))" 1
is 'version kept' "$(q 'SELECT dbVersion FROM setup')" 102
is 'status saved' "$(field status)" failed
is 'reason saved' "$(field reason)" 'Database stayed at 102, different column traffic.count'
is 'full details in the log' "$(( $(grep -c 'CHECK different column traffic.count: here bigint' "$t/up.log") > 0 ))" 1
is 'log is private' "$(stat -c %a "$t/up.log")" 600
def=$(grep -A40 'CREATE TABLE.*`traffic`' "$root/db/taransvar.sql" | grep -m1 '`count`' | sed 's/,$//')
q "ALTER TABLE traffic MODIFY $def"
up; is 'upgrade succeeds once fixed' $rc 0
is 'version is 103, extras kept' "$(q 'SELECT CONCAT(dbVersion,(SELECT id FROM onlyHere)) FROM setup')" 1035
is 'failure cleared' "$(field status)" ok
# A raw database error must never reach the report.
q 'RENAME TABLE setup TO setupAway'; up
is 'raw error stays in the log' "$(field reason)" 'Database not upgraded, database error while reading the version'
grep -q "setup' doesn't exist" "$t/up.log" && echo 'ok - log has the raw error'
