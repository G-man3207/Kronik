#!/usr/bin/env bash
set -euo pipefail

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
python3 -m unittest discover "$@" 2>&1 | tee "$log"
if ! awk '/^Ran [0-9]+ tests? in / { ran = $2; summary = NR + 2 } NR == summary { result = $0 }
    END { exit !(ran > 0 && result == "OK") }' "$log"; then
    echo "error: no test ran, or one was skipped: python3 -m unittest discover $*" >&2
    exit 1
fi
