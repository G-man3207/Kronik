#!/usr/bin/env bash
set -euo pipefail

names=()
if [ "${1:-}" = -run ]; then
    IFS='|' read -ra names <<<"${2:?usage: scripts/go-test-ran.sh [-run NAME[|NAME...]] [GO TEST ARGUMENTS...]}"
    set -- -run "^($2)\$" "${@:3}"
fi
set -- -v -count=1 "$@"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
go test "$@" 2>&1 | tee "$log"
status=0
for name in "${names[@]}"; do
    if ! grep -Eq "^--- PASS: $name \(" "$log"; then
        echo "error: $name did not pass: go test $*" >&2
        status=1
    fi
done
if [ "${#names[@]}" -eq 0 ] && ! grep -q '^--- PASS: ' "$log"; then
    echo "error: no test passed: go test $*" >&2
    status=1
fi
if grep -q -- '--- SKIP: ' "$log"; then
    echo "error: a test was skipped: go test $*" >&2
    status=1
fi
exit "$status"
