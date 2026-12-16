#!/usr/bin/env bash
set -euo pipefail

filter="${1:?usage: scripts/cargo-test-ran.sh FILTER [CARGO TEST ARGUMENTS...]}"
shift
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
cargo test --locked "$@" "$filter" 2>&1 | tee "$log"
if ! grep -Eq "^test [^ ]*${filter}[^ ]* \.\.\. ok$" "$log"; then
    echo "error: no test matching $filter ran: cargo test --locked $* $filter" >&2
    exit 1
fi
