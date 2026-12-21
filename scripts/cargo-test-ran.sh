#!/usr/bin/env bash
set -euo pipefail

filter=
if (( $# )); then
    filter="${1:?usage: scripts/cargo-test-ran.sh [FILTER [CARGO TEST ARGUMENTS...]]}"
    shift
    set -- "$@" "$filter"
fi
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
cargo test --locked "$@" 2>&1 | tee "$log"
if ! grep -Eq "^test [^ ]*${filter}[^ ]* \.\.\. ok$" "$log"; then
    echo "error: no test${filter:+ matching $filter} ran: cargo test --locked $*" >&2
    exit 1
fi
