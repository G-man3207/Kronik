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

check_workdir() {
    local dir=${1:?a work directory is required} real top
    real=$(realpath -m -- "$dir")
    case "$real" in
    /*/*) ;;
    *)
        echo "refusing work directory $dir: it is / or a directory right below it" >&2
        exit 2
        ;;
    esac
    for top in "${HOME:-/}" "$PWD"; do
        top=$(realpath -m -- "$top")
        case "$top/" in
        "$real"/*)
            echo "refusing work directory $dir: it is or holds $top" >&2
            exit 2
            ;;
        esac
    done
}

acceptance_workdir() {
    local dir=$1 marker=.kronik-${0##*/}
    check_workdir "$dir"
    if [[ -e $dir || -L $dir ]]; then
        if [[ -L $dir || ! -O $dir || ! -f $dir/$marker || -L $dir/$marker || ! -O $dir/$marker ]]; then
            echo "refusing to delete $dir: choose a new work directory or remove the old one yourself" >&2
            exit 2
        fi
        echo "removing $dir and everything in it" >&2
        rm -rf -- "$dir"
    fi
    mkdir -p -- "$(dirname -- "$dir")"
    mkdir -m 700 -- "$dir"
    touch -- "$dir/$marker"
}

demo_workdir() {
    local dir=$1
    check_workdir "$dir"
    if [ -e "$dir" ]; then
        if [ ! -e "$dir/.kronik-demo" ] && [ "${KRONIK_DEMO_RESET:-}" != 1 ]; then
            echo "refusing to delete $dir: no demo made it; remove it or set KRONIK_DEMO_RESET=1 to delete it" >&2
            exit 2
        fi
        echo "removing $dir and everything in it" >&2
        umount "$dir/run/runsc/null-netns" 2>/dev/null || true
        rm -rf -- "$dir"
    fi
    mkdir -p -- "$dir"
    touch -- "$dir/.kronik-demo"
}
