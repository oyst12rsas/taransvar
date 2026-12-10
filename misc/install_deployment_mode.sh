#!/bin/bash
set -euo pipefail

mode_file=$1
shift

if [[ $# -eq 0 ]]; then
    mode=demo
    explicit=false
elif [[ $# -eq 2 && $1 == --mode && ( $2 == demo || $2 == production ) ]]; then
    mode=$2
    explicit=true
else
    echo 'Usage: install.sh [--mode demo|production]' >&2
    exit 2
fi

if ! "$explicit" && [[ -e "$mode_file" || -L "$mode_file" ]]; then
    exit 0
fi

temporary=$(mktemp "${mode_file}.XXXXXX")
trap 'if [[ -e "$temporary" ]]; then unlink "$temporary"; fi' EXIT
printf '%s\n' "$mode" > "$temporary"
chmod 0644 "$temporary"
if "$explicit"; then
    mv -T -- "$temporary" "$mode_file"
elif ! ln -T -- "$temporary" "$mode_file"; then
    [[ -e "$mode_file" || -L "$mode_file" ]]
fi
