#!/usr/bin/env bash
# Failed tarasec-* units reach the status report; the report service may write its evidence.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
is() { [[ $2 == "$3" ]] && echo "ok - $1" || { echo "FAIL - $1: got '$2', expected '$3'"; exit 1; }; }

# failedTaraSecUnits() against a stand-in systemctl.
mkdir "$t/bin"
cat >"$t/bin/systemctl" <<'STUB'
#!/bin/bash
[[ "$*" == *"--state=failed"* ]] || exit 1
printf 'tarasec-server-ai-report.service loaded failed failed Submit report\n'
printf 'tarasec-ssh-window-ab12.timer loaded failed failed x\n'
printf 'bad;name loaded failed failed y\n'
STUB
chmod +x "$t/bin/systemctl"
perl -ne 'print if /^sub failedTaraSecUnits/../^}/' "$root/misc/crontasks.pl" >"$t/f.pl"
echo 'print join(",", failedTaraSecUnits());' >>"$t/f.pl"
is 'failed tarasec units are listed, odd names dropped' "$(PATH="$t/bin:$PATH" perl "$t/f.pl")" \
    'tarasec-server-ai-report.service,tarasec-ssh-window-ab12.timer'

# The report service installer, into temporary directories.
if [[ $(id -u) != 0 ]]; then echo 'skip - installer run needs root'; exit 0; fi
mkdir -p "$t/units" "$t/lib"
run() { TARASEC_UNIT_DIR="$t/units" TARASEC_OPERATIONS_LIB="$t/lib" TARASEC_REPORT_EVIDENCE="$t/evidence" \
    bash "$root/misc/install_server_ai_report.sh" "$@" >/dev/null 2>&1; }
run --automatic
is 'automatic: nothing installed where the report was never set up' "$(ls "$t/units" | wc -l)" 0
touch "$t/units/tarasec-server-ai-report.service"
if run --automatic; then echo 'FAIL - installed without the client'; exit 1; fi
touch "$t/lib/server_ai_report_client.py"
run --automatic
is 'evidence folder is writable for the service' \
    "$(grep -c "^ReadWritePaths=$t/evidence$" "$t/units/tarasec-server-ai-report.service")" 1
is 'evidence folder exists' "$([[ -d $t/evidence ]] && echo yes)" yes
is 'wrapper installed' "$([[ -x $t/lib/run-server-ai-report ]] && echo yes)" yes
