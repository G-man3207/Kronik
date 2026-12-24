#!/usr/bin/env bash
# Rebuilds the test guest components committed under tests/guests/*.wasm
# (test-actor builds, the leaky, room and media guests, plus webhook-relay-rs copied
# from the examples build).
# They are checked in so `cargo test` needs no wasm toolchain; rerun this after
# changing tests/guests/test-actor or wit/kronik-actor.wit.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if (( $# > 1 )) || [[ $# == 1 && $1 != --check ]]; then
    echo "usage: $0 [--check]" >&2
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export CARGO_TARGET_DIR="$work/target"
mkdir "$work/rebuilt"

build() {
    local crate=$1 name=$2 features=${3:-}
    cargo build --locked --release --target wasm32-wasip2 \
        --manifest-path "tests/guests/$crate/Cargo.toml" --features "$features"
    cp "$CARGO_TARGET_DIR/wasm32-wasip2/release/kronik_test_${crate#test-}.wasm" "$work/rebuilt/$name.wasm"
}

build test-actor counter
build test-actor notes notes
build test-actor fs-probe fs-probe
for v in step2 relay body-v2 fail-get fetch-extra schema1 calls-tally route-tally respond fail-line budget wasi-http wasi-http-blobs describe-self-ref describe-random wasi-probe; do
    build test-actor "counter-$v" "$v"
done
for v in tally route-tally sql-call untagged secret-ddl; do
    build test-actor "notes-$v" "notes,$v"
done
# leaky (I8 scrubbing tests): its own crate, kind `leaky`.
build leaky leaky
# room (M24 connections): its own crate, kind `room`, the world
# actor-connections; fmt2 changes only the message format, frame-v2 appends
# ` v2` to send-now tokens, refuse refuses every open (replay tests), bare
# declares the same routes without the connection export (deploy check).
build room room
for v in fmt2 refuse bare frame-v2; do
    build room "room-$v" "$v"
done
# media (M25/M26 blobs): its own crate, kind `media`, the world actor with
# the blobs import.
build media media
build media media-alt alternate
# Rollback via replay (M13): a schema-1 build that migrates and also makes
# the extra GET, so the rolled-back code had a migration and effects the old
# code would not make.
build test-actor counter-schema1-extra schema1,fetch-extra
# Standard fetch (M22): the wasi:http build that also GETs <url>/extra.
build test-actor counter-wasi-http-extra wasi-http,fetch-extra
# webhook-relay-rs (DST webhook workload) and its body-v2 build (replay
# tests), from the examples build.
scripts/build-examples.sh
cp examples/dist/webhook-relay.wasm examples/dist/webhook-relay-body-v2.wasm "$work/rebuilt/"

if [[ ${1:-} == --check ]]; then
    mkdir "$work/committed"
    cp tests/guests/*.wasm "$work/committed/"
    if ! diff -qr "$work/committed" "$work/rebuilt"; then
        echo 'error: tests/guests/*.wasm differ; run scripts/build-test-guests.sh and remove obsolete guests' >&2
        exit 1
    fi
else
    cp "$work/rebuilt/"*.wasm tests/guests/
fi
