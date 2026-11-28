#!/usr/bin/env bash
# Sourced from the repository root by the scripts and demos below it; never
# run: it only defines helpers.

# wait_healthy SOCKET LOG: wait up to 60 s for the daemon on SOCKET to answer
# GET /v1/health (a shared CI runner can be slow to start one); otherwise
# print the end of LOG and exit 1.
wait_healthy() {
    local _
    for _ in $(seq 1 1200); do
        curl -sf --unix-socket "$1" http://kronik/v1/health >/dev/null 2>&1 && return 0
        sleep 0.05
    done
    echo "FAIL: daemon did not become healthy in 60 s" >&2
    tail -n 40 "$2" >&2 || true
    exit 1
}

# expect WHAT WANT GOT: print "ok: WHAT = GOT", or fail the script unless
# GOT is WANT.
expect() {
    if [ "$2" != "$3" ]; then
        echo "FAIL: $1: want '$2', got '$3'" >&2
        exit 1
    fi
    echo "ok: $1 = $3"
}

# json EXPR: print the Python expression EXPR of d, the JSON on standard input.
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
