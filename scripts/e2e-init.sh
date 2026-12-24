#!/usr/bin/env bash
# What a new user does first, per language: `kronik init` in an empty
# directory, the new project's own tests (`npm test`, `cargo test`, `python3
# -m unittest`, `go test`), which run its actor in a test host, and `kronik
# build`. The projects get their SDK from the kronik binary; TypeScript and
# Rust get their toolchain from the public registries, Python and Go from
# the pinned tools (scripts/install-sdk-tools.sh, $KRONIK_SDK_TOOLS).
#
# Usage: [KRONIK_BIN=path] [E2E_INIT_LANGS="ts rust python go"] scripts/e2e-init.sh [WORKDIR]
# Defaults: /var/tmp/kronik-e2e-init, E2E_INIT_LANGS "ts rust", KRONIK_BIN
# $CARGO_TARGET_DIR/release/kronik or target/release/kronik. TypeScript
# needs npm (Node.js 22.20 or later) and network access to npm; Rust needs
# rustup and crates.io; Python needs python3 3.11 or later.
set -euo pipefail

selection="${E2E_INIT_LANGS-ts rust}"
read -ra langs <<<"${selection//[[:space:]]/ }"
if (( ${#langs[@]} == 0 )); then
    echo "error: E2E_INIT_LANGS must name at least one of ts rust python go" >&2
    exit 2
fi
for lang in "${langs[@]}"; do
    case "$lang" in
        ts|rust|python|go) ;;
        *) echo "error: unknown language in E2E_INIT_LANGS: $lang" >&2; exit 2 ;;
    esac
done
has() { [[ " ${langs[*]} " == *" $1 "* ]]; }

cd "$(dirname "${BASH_SOURCE[0]}")/.."
. scripts/lib.sh
scripts="$PWD/scripts"

bin="$(realpath "${KRONIK_BIN:-${CARGO_TARGET_DIR:-target}/release/kronik}")"
dir="${1:-/var/tmp/kronik-e2e-init}"
acceptance_workdir "$dir"
CDPATH='' cd -P -- "$dir/"

tools="${KRONIK_SDK_TOOLS:-$HOME/.cache/kronik/sdk-tools}"

if has ts; then
"$bin" init --lang ts shop-ts
(
    cd shop-ts
    npm install --no-audit --no-fund
    KRONIK_BIN="$bin" NODE_OPTIONS="${NODE_OPTIONS:-} --test-reporter=tap" npm test |
        awk '{ print } /^ok [0-9]+ - every key counts on its own$/ { passed = 1 }
            END { exit !passed }' || {
            echo "error: the generated TypeScript actor test did not pass" >&2
            exit 1
        }
    "$bin" build
)
# --json (docs/reference/json.md): unchanged inputs keep the component.
(cd shop-ts && "$bin" --json build) | python3 -c '
import json, sys
b = json.load(sys.stdin)
assert b["wasm"] == "dist/shop-ts.wasm" and b["cached"] is True, b
assert b["code_hash"].startswith("b3:") and b["bytes"] > 0 and b["imports"], b
'
fi

if has rust; then
"$bin" --json init --lang rust shop-rs | python3 -c '
import json, sys
c = json.load(sys.stdin)
assert c["kind"] == "shop-rs" and c["lang"] == "rust" and "Cargo.toml" in c["files"], c
assert c["next"][-2:] == ["kronik build", "kronik deploy dist/shop-rs.wasm --reason '"'"'first deploy'"'"'"], c
'
(
    unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR
    artifact=wasm32-wasip2/release/shop_rs.wasm
    dist=shop-rs/dist/shop-rs.wasm
    sed -i.bak '/^\[workspace\]$/a default-members = ["vendor/kronik-sdk"]' shop-rs/Cargo.toml
    mkdir shop-rs/.cargo
    printf '[build]\ntarget-dir = "target-v2"\n' >shop-rs/.cargo/config.toml
    "$bin" build --dir shop-rs
    cmp "$dist" "shop-rs/target-v2/$artifact"

    CARGO_TARGET_DIR=target "$bin" build --dir shop-rs
    cmp "$dist" "shop-rs/target/$artifact"
    sed -i.bak 's/Output::json(200,/Output::json(201,/' shop-rs/src/lib.rs
    "$bin" build --dir shop-rs
    cmp "$dist" "shop-rs/target-v2/$artifact"
    if cmp -s "$dist" "shop-rs/target/$artifact"; then
        echo "build --dir packaged the old Rust component" >&2
        exit 1
    fi

    rm "$dist"
    printf 'compile_error!("actor not buildable");\n' >shop-rs/src/lib.rs
    if output=$("$bin" --json build --dir shop-rs) || [[ -e "$dist" ]]; then
        echo "error: build accepted a stale Rust component: $output" >&2
        exit 1
    fi
    expect "Rust actor compile error" "cargo build failed" "$(json 'd["error"]["message"]' <<<"$output")"

    mv shop-rs/Cargo.toml.bak shop-rs/Cargo.toml
    mv shop-rs/src/lib.rs.bak shop-rs/src/lib.rs
    rm shop-rs/.cargo/config.toml
    (cd shop-rs && KRONIK_BIN="$bin" "$scripts/cargo-test-ran.sh" && "$bin" build)
    cmp "$dist" "shop-rs/target/$artifact"

    mkdir -p workspace/member/src
    cp shop-rs/rust-toolchain.toml workspace/
    cd workspace
    printf '[workspace]\nresolver = "3"\nmembers = ["member"]\n' >Cargo.toml
    printf '[package]\nname = "member"\nversion = "0.1.0"\nedition = "2024"\n' >member/Cargo.toml
    printf '\n[lib]\ncrate-type = ["cdylib"]\n' >>member/Cargo.toml
    touch member/src/lib.rs
    "$bin" build --dir member
    cp Cargo.lock Cargo.lock.before
    sed -i.bak 's/^version = .*/version = "0.2.0"/' member/Cargo.toml
    if output=$("$bin" build --dir member 2>&1) || [[ $output != *"--locked"* ]]; then
        echo "error: expected Cargo to refuse a stale workspace lockfile: $output" >&2
        exit 1
    fi
    cmp Cargo.lock.before Cargo.lock
    mv member/Cargo.toml.bak member/Cargo.toml
    "$bin" build --dir member
)
fi

if has python; then
"$bin" --json init --lang python shop-py | python3 -c '
import json, sys
c = json.load(sys.stdin)
assert c["kind"] == "shop-py" and c["lang"] == "python" and "pyproject.toml" in c["files"], c
assert c["next"][1].endswith("install-sdk-tools.sh  # once: the pinned toolchains"), c
assert c["next"][2] == "python3 -m unittest discover -s tests", c
'
(cd shop-py && KRONIK_BIN="$bin" KRONIK_SDK_TOOLS="$tools" "$scripts/unittest-ran.sh" -s tests &&
    KRONIK_SDK_TOOLS="$tools" "$bin" build && test -s dist/shop-py.wasm)
fi

if has go; then
"$bin" --json init --lang go shop-go | python3 -c '
import json, sys
c = json.load(sys.stdin)
assert c["kind"] == "shop-go" and c["lang"] == "go" and "go.mod" in c["files"], c
assert c["next"][2] == "go test ./test", c
'
(
    export KRONIK_BIN="$PWD/go-host" KRONIK_SDK_TOOLS="$tools" PATH="$tools/bin:$PATH" GOTOOLCHAIN=local
    ln -s "$bin" "$KRONIK_BIN"
    cd shop-go
    "$scripts/go-test-ran.sh" ./test

    rm "$KRONIK_BIN"
    printf '%s\n' '#!/bin/sh' 'echo "replacement Go host ran" >&2' 'exit 1' >"$KRONIK_BIN"
    chmod +x "$KRONIK_BIN"
    if output=$("$scripts/go-test-ran.sh" ./test 2>&1) || [[ $output != *"replacement Go host ran"* ]]; then
        echo "error: the Go test did not fail against the replacement host: $output" >&2
        exit 1
    fi
    rm "$KRONIK_BIN"
)
(cd shop-go && KRONIK_SDK_TOOLS="$tools" "$bin" build && test -s dist/shop-go.wasm)
(
    cd shop-go
    export GOWORK=off
    mkdir ../shared external target
    printf 'package target\nconst Value = 0\n' >target/helper.go
    printf 'package dist\nimport _ "embed"\n//go:embed target\nvar Step string\n' >dist/step.go
    printf 0 >dist/target
    printf 'module example.com/step\n\ngo 1.27\n' >../shared/go.mod
    printf '\nrequire example.com/step v0.0.0\nreplace example.com/step => ../shared\n' >>go.mod
    sed -e 's|^import "kronik.dev/sdk"|&\nimport "example.com/step"\nimport "shop-go/target"\nimport "shop-go/dist"|' \
        -e "s/n++/n += step.Value + target.Value + int64(dist.Step[0] - '0')/" main.go >external/main.go

    check_step() {
        local cached
        cached=$("$bin" --json build --entry ./external | json 'd["cached"]')
        expect "Go build with step $1: cached" "$2" "$cached"
        "$bin" test-host --wasm dist/shop-go-external.wasm \
            <<<'{"op":"http","method":"POST","path":"/shop-go/alice/increment"}' | python3 -c '
import json, sys
ready, response = map(json.loads, sys.stdin)
assert ready["ready"] and response["status"] == 200, response
assert json.loads(response["body"]) == {"n": int(sys.argv[1])}, response
' "$1"
    }

    printf 'package step\nconst Value = 2\n' >../shared/step.go
    check_step 2 False
    printf 'package step\nconst Value = 3\n' >../shared/step.go
    check_step 3 False
    check_step 3 True

    cp -R ../shared ../alternate
    printf 'go 1.27\nuse ./shop-go\nreplace example.com/step => ./alternate\n' >../go.work
    export GOWORK=auto
    printf 'package step\nconst Value = 4\n' >../alternate/step.go
    check_step 4 False
    printf 'package step\nconst Value = 5\n' >../alternate/step.go
    check_step 5 False
    check_step 5 True
    mv ../alternate/step.go ../alternate/step.go.off
    if result=$("$bin" --json build --entry ./external); then
        echo "error: the Go build accepted a missing workspace dependency" >&2
        exit 1
    fi
    python3 -c '
import json, sys
error = json.load(sys.stdin)["error"]
assert "example.com/step" in error["message"], error
' <<<"$result"
    mv ../alternate/step.go.off ../alternate/step.go

    printf 'package target\nconst Value = 1\n' >target/helper.go
    check_step 6 False
    check_step 6 True
    printf 2 >dist/target
    check_step 8 False
    check_step 8 True
)
fi

echo "PASS: kronik init, the projects' tests and kronik build, for ${langs[*]} (in $dir)"
