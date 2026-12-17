#!/usr/bin/env bash
# The installers' --automatic mode adopts archive jobs copied onto machines before the repo had them.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got '$2', expected '$3'"; exit 1; }; }
. "$root/misc/archive_job_lib.sh"
legacy() { printf '#!/bin/bash\nsftp -f -b - \\\n    -i /root/.ssh/key \\\n    archive-upload@192.0.2.7 <<SFTP\nput x\nSFTP\n' >"$1"; }

legacy "$t/old-statuslog"
printf 'RETENTION_DAYS=30\nBATCH_ROWS=5000\nMAX_BATCHES=4\n' >"$t/statuslog.conf"
adopt_archive_conf "$t/statuslog.conf" "$t/old-statuslog" 30 7 "$t/none.conf" >/dev/null
is 'server taken from the old script' "$(conf_value "$t/statuslog.conf" ARCHIVE_TARGET)" archive-upload@192.0.2.7
is 'old forced minimum becomes the policy' "$(conf_value "$t/statuslog.conf" RETENTION_DAYS)" 7
is 'other settings kept' "$(conf_value "$t/statuslog.conf" MAX_BATCHES)" 4

printf 'RETENTION_DAYS=14\n' >"$t/owner.conf"
adopt_archive_conf "$t/owner.conf" "$t/old-statuslog" 30 7 >/dev/null
is "an owner's other choice is kept" "$(conf_value "$t/owner.conf" RETENTION_DAYS)" 14

cp "$root/misc/tarasec-traffic-archive" "$t/new-traffic"
printf 'RETENTION_DAYS=7\nARCHIVE_TARGET=a@b.example\n' >"$t/traffic.conf"
adopt_archive_conf "$t/traffic.conf" "$t/new-traffic" 7 1 >/dev/null
is 'a repo script means 7 days was chosen, not forced' "$(conf_value "$t/traffic.conf" RETENTION_DAYS)" 7

printf 'RETENTION_DAYS=7\n' >"$t/traffic2.conf"
adopt_archive_conf "$t/traffic2.conf" "$t/new-traffic" 7 1 "$t/statuslog.conf" >/dev/null
is 'server taken from the other archive job' "$(conf_value "$t/traffic2.conf" ARCHIVE_TARGET)" archive-upload@192.0.2.7

printf '#!/bin/bash\nsftp a@one.example <<X\nsftp b@two.example <<X\n' >"$t/ambiguous"
printf 'RETENTION_DAYS=30\n' >"$t/amb.conf"
adopt_archive_conf "$t/amb.conf" "$t/ambiguous" 30 7 >/dev/null
is 'two servers in an old script: none guessed' "$(conf_value "$t/amb.conf" ARCHIVE_TARGET)" ''

# The installer itself, into temporary directories.
mkdir -p "$t/etc" "$t/units" "$t/bin"
legacy "$t/bin/tarasec-statuslog-archive"
printf 'RETENTION_DAYS=30\n' >"$t/etc/tarasec-statuslog-archive.conf"
run_installer() { TARASEC_CONF_DIR="$t/etc" TARASEC_UNIT_DIR="$t/units" TARASEC_BIN_DIR="$t/bin" \
    bash "$root/misc/install_${1}_archive.sh" --automatic >/dev/null; }
EUID_CHECK=$(id -u)
if [[ $EUID_CHECK == 0 ]]; then
    run_installer statuslog
    cmp -s "$root/misc/tarasec-statuslog-archive" "$t/bin/tarasec-statuslog-archive"; is 'repo script installed' $? 0
    is 'unit reads the configuration' "$(grep -c "EnvironmentFile=$t/etc/tarasec-statuslog-archive.conf" "$t/units/tarasec-statuslog-archive.service")" 1
    run_installer traffic
    is 'no traffic configuration: nothing installed' "$(ls "$t/units" | grep -c traffic || true)" 0
    printf 'ENABLED=0\n' >"$t/etc/tarasec-traffic-archive.conf"; run_installer traffic
    is 'ENABLED=0: nothing installed' "$(ls "$t/units" | grep -c traffic || true)" 0
else
    echo 'skip - installer run needs root'
fi

printf 'RETENTION_DAYS=7\nARCHIVE_TARGET=a@b.example\n' >"$t/old-default.conf"
lower_old_default "$t/old-default.conf" RETENTION_DAYS 7 3 test-marker >/dev/null
is 'old default 7 lowered to 3' "$(conf_value "$t/old-default.conf" RETENTION_DAYS)" 3
set_conf_value "$t/old-default.conf" RETENTION_DAYS 7
lower_old_default "$t/old-default.conf" RETENTION_DAYS 7 3 test-marker >/dev/null
is 'owner setting 7 again is kept' "$(conf_value "$t/old-default.conf" RETENTION_DAYS)" 7
printf 'RETENTION_DAYS=14\n' >"$t/owner14.conf"
lower_old_default "$t/owner14.conf" RETENTION_DAYS 7 3 test-marker >/dev/null
is 'other owner value kept' "$(conf_value "$t/owner14.conf" RETENTION_DAYS)" 14
