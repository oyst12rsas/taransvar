#!/bin/bash
# Run vm_test.sh on two git refs of tarakernel in a disposable Multipass VM
# and compare. Run on your workstation (Linux, macOS, or Git Bash on Windows)
# from anywhere inside the repository:
#
#   tests/tarakernel_vm/compare.sh [base-ref] [test-ref]     # default: main HEAD
#
# Needs git and Multipass (https://multipass.run). The VM ($TK_VM, default
# tarakernel-test) is created on first use and restarted before each run, so
# memory leaked by one build cannot affect the other. Both refs are tested
# with the harness from your working tree, so the checks are identical.

set -u
export MSYS_NO_PATHCONV=1           # Git Bash: don't rewrite /home/... arguments
BASE=${1:-main}
TEST=${2:-HEAD}
VM=${TK_VM:-tarakernel-test}
MP=${MULTIPASS:-multipass}
command -v "$MP" >/dev/null || MP="/c/Program Files/Multipass/bin/multipass.exe"
[ -x "$MP" ] || command -v "$MP" >/dev/null || { echo "Multipass not found (set MULTIPASS=/path/to/multipass)"; exit 2; }

ROOT=$(git rev-parse --show-toplevel) || exit 2
cd "$ROOT"
for ref in "$BASE" "$TEST"; do
    git rev-parse --verify -q "$ref^{commit}" >/dev/null || { echo "unknown git ref: $ref"; exit 2; }
done

if ! "$MP" info "$VM" >/dev/null 2>&1; then
    echo "== creating VM $VM (Ubuntu 24.04)"
    "$MP" launch --name "$VM" --cpus 2 --memory 2G --disk 10G 24.04 || exit 2
fi
"$MP" start "$VM" >/dev/null 2>&1
until "$MP" exec "$VM" -- true >/dev/null 2>&1; do sleep 3; done
echo "== installing build and test tools in $VM (first run only)"
"$MP" exec "$VM" -- bash -c 'test -f /var/tmp/.tk-deps || { sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq &&
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential "linux-headers-$(uname -r)" python3-scapy iperf3 hping3 >/dev/null &&
    sudo touch /var/tmp/.tk-deps; }' || { echo "dependency install failed"; exit 2; }

# Bundle: base/tarakernel, test/tarakernel, harness/ (from the working tree).
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/b/base" "$TMP/b/test" "$TMP/b/harness"
git archive "$BASE" tarakernel | tar -x -C "$TMP/b/base"
git archive "$TEST" tarakernel | tar -x -C "$TMP/b/test"
cp tests/tarakernel_vm/*.sh tests/tarakernel_vm/*.py "$TMP/b/harness/"
(cd "$TMP/b" && tar -czf ../bundle.tgz .)
# Relative path: Multipass reads "C:" in a Windows path as an instance name.
(cd "$TMP" && "$MP" transfer bundle.tgz "$VM:/home/ubuntu/tk-bundle.tgz") || exit 2

# Stop + start (restart can return before SSH is up), then wait until the VM answers.
fresh_vm() {
    "$MP" stop "$VM" >/dev/null 2>&1
    "$MP" start "$VM" >/dev/null 2>&1
    for _ in $(seq 60); do
        "$MP" exec "$VM" -- true >/dev/null 2>&1 && return 0
        sleep 3
    done
    echo "VM $VM did not come back"; return 1
}

declare -A RESULT
for side in base test; do
    ref=$BASE; [ "$side" = test ] && ref=$TEST
    label="$side: $ref ($(git rev-parse --short "$ref"))"
    echo; echo "== restarting $VM for a clean kernel"
    fresh_vm || exit 2
    "$MP" exec "$VM" -- bash -c 'rm -rf ~/tk && mkdir ~/tk && tar -xzf ~/tk-bundle.tgz -C ~/tk'
    "$MP" exec "$VM" -- timeout 900 sudo bash /home/ubuntu/tk/harness/vm_test.sh \
        "/home/ubuntu/tk/$side/tarakernel" "$label" | tee "$TMP/$side.log"
    status=${PIPESTATUS[0]}
    case $status in
        0) RESULT[$side]="all checks passed" ;;
        1) RESULT[$side]="$(grep -c '  FAIL ' "$TMP/$side.log") check(s) failed" ;;
        *) RESULT[$side]="did not complete (exit $status: VM crash, hang or setup error)" ;;
    esac
done

echo
echo "################ summary ################"
echo "base $BASE: ${RESULT[base]}"
echo "test $TEST: ${RESULT[test]}"
echo "Failed checks:"
for side in base test; do grep '  FAIL ' "$TMP/$side.log" | sed "s/^/  [$side]/"; done
"$MP" stop "$VM" >/dev/null 2>&1
[[ ${RESULT[test]} == "all checks passed" ]]
