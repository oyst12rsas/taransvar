#!/usr/bin/env bash
# The forced-install branch must recognise DKMS 2 and DKMS 3 wording for a stale installed module.
set -euo pipefail
script="$(dirname "$0")/../misc/install_tarakernel_dkms.sh"
eval "$(sed -n '/^dkms_installed_differs() {/,/^}/p' "$script")"
fail() { echo "FAIL: $1" >&2; exit 1; }
dkms_installed_differs 'tarakernel/1.0, 6.8.0-151-generic, x86_64: installed (WARNING! Diff between built and installed module!)' || fail 'DKMS 3 wording'
dkms_installed_differs 'tarakernel/1.0, 6.8.0-151-generic, x86_64: installed (Differences between built and installed modules)' || fail 'DKMS 2 wording'
! dkms_installed_differs 'tarakernel/1.0, 6.8.0-151-generic, x86_64: installed' || fail 'plain installed is not a difference'
! dkms_installed_differs 'tarakernel/1.0, 6.8.0-151-generic, x86_64: built' || fail 'built is not installed'
echo "tarakernel DKMS status checks passed"
