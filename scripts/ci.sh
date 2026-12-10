#!/usr/bin/env bash
# Runs the checks that CI runs (.github/workflows/ci.yml), with the same
# commands. Exits non-zero as soon as a step fails.
#
# Usage: scripts/ci.sh [STEP...]
# Steps: fmt, clippy, keyhelper, hygiene, test, docs, book, examples, ui, ts,
# sdks, dst, deny,
# musl (the release target, linked against the release's zig and musl),
# foreign (needs root and runsc; skipped with a message otherwise, a failure
# with KRONIK_FOREIGN_TESTS=require; the trusted actor also needs runc at
# /usr/bin/runc, and under require that absence fails the foreign test),
# s3 (needs docker; skipped with a message otherwise, a failure with
# KRONIK_TEST_S3=require),
# identity (without libfaketime, todo-ts is skipped with a message too, a
# failure with KRONIK_TEST_FAKETIME=require),
# ui (the admin UI's Node+Chrome scripts; Chrome comes with the runner
# image, and KRONIK_CHROME names another binary),
# action.
# Without arguments, all steps run in order.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# rustup may be installed without being added to PATH.
if ! command -v cargo >/dev/null 2>&1 && [ -f "${CARGO_HOME:-$HOME/.cargo}/env" ]; then
    # shellcheck source=/dev/null
    . "${CARGO_HOME:-$HOME/.cargo}/env"
fi

# Fails when the generated files under the given paths differ from the
# commit: a tracked file changed or was deleted (git diff), or the generator
# wrote a file git does not track (#1403). Leaves the index alone.
check_generated() {
    local untracked
    git diff --exit-code -- "$@" || return
    untracked="$(git ls-files --others --exclude-standard -- "$@")"
    if [ -n "$untracked" ]; then
        printf 'generated but not committed:\n%s\n' "$untracked" >&2
        return 1
    fi
}

step_fmt() {
    cargo fmt --all --check
}

step_clippy() {
    cargo clippy --workspace --all-targets --locked -- -D warnings
    # The isolation drivers are `test = false`, which --all-targets skips, and
    # they compile the binary's own sources; only the `isolation` workflow
    # builds them otherwise.
    cargo clippy --locked -p kronik --test isolation_fixture --test rootless_boundary -- -D warnings
}

# The optional GNU/Linux PKCS#11 key helper is a separate binary behind the
# `pkcs11` feature, outside the daemon's dependency graph. The workspace clippy
# and test steps do not build it, and a plain `cargo deny check` does not see
# its `cryptoki` tree; releases ship it when selected (ADR 0093, ADR 0100).
step_keyhelper() {
    if [ "$(uname -s)" != Linux ]; then
        echo "skipped: the PKCS#11 key helper is built for Linux GNU only"
        return 0
    fi
    cargo clippy --locked -p kronik-keyhelper --features pkcs11 --all-targets -- -D warnings
    cargo test --locked -p kronik-keyhelper --features pkcs11
}

# ADR 0004 §3: only the binary, the hyper servers (kronik-gateway,
# kronik-api), kronik-core's `real` Env and kronik-foreign (the real sandbox
# boundary, outside DST: docs/design/m7-foreign.md §1) may enable tokio's
# runtime, time, net, fs, process or signal features; daemon code uses only
# `sync` and `macros`. kronik-cluster has only its exact opt-in server boundary.
# Every `select!` must be `biased;`. And the Definition
# of done's rules: `unsafe` code only in the files that
# scripts/unsafe-allowlist.txt lists with a reason (and no stale entries),
# and no `unwrap`/`expect` in the daemon's code paths: every crate inherits
# the workspace lints that deny them, and `allow`s of those lints appear
# only in test code (tests/, examples/, #[cfg(test)] modules).
step_hygiene() {
    cargo metadata --format-version 1 --no-deps --locked | python3 -c '
import json, sys
allowed = {"kronik", "kronik-gateway", "kronik-api", "kronik-core", "kronik-foreign"}
banned = {"rt", "rt-multi-thread", "time", "net", "fs", "process", "signal", "full"}
server_deps = {"h2", "http-body-util", "hyper", "hyper-util", "rustls", "tokio-rustls"}
cluster_server = {"dep:" + name for name in server_deps} | {"tokio/io-util", "tokio/net", "tokio/rt", "tokio/time"}
bad = []
for p in json.load(sys.stdin)["packages"]:
    if p["name"] in allowed:
        continue
    cluster = p["name"] == "kronik-cluster"
    if cluster and (set(p["features"].get("server", [])) != cluster_server or
                    p["features"].get("default") or
                    any("server" in items for name, items in p["features"].items() if name != "server")):
        bad.append("kronik-cluster: server must be the exact opt-in transport boundary")
    for d in p["dependencies"]:
        if d["name"] == "tokio" and d["kind"] is None:
            if cluster and (set(d["features"]) != {"sync", "macros"} or d["uses_default_features"]):
                bad.append("kronik-cluster: normal tokio dependency must use only sync/macros")
            bad += [f"{p["name"]}: tokio feature {f}" for f in banned & set(d["features"])]
        if cluster and d["kind"] is None and d["name"] in server_deps and not d["optional"]:
            bad.append(f"kronik-cluster: {d["name"]} must be optional behind server")
    for feature, items in p["features"].items():
        bad += [f"{p["name"]}[{feature}]: {i}" for i in items
                if i.split("/")[0] == "tokio" and i.split("/")[-1] in banned
                and not (cluster and feature == "server" and i in cluster_server)]
for b in bad:
    print("error: " + b, file=sys.stderr)
sys.exit(1 if bad else 0)
'
    python3 - <<'PY'
import pathlib, re, sys
bad = []
for f in pathlib.Path("crates").rglob("*.rs"):
    lines = f.read_text().splitlines()
    for i, line in enumerate(lines):
        if re.search(r"\bselect!\s*\{", line):
            nxt = next((l.strip() for l in lines[i + 1:] if l.strip()), "")
            if nxt != "biased;":
                bad.append(f"{f}:{i + 1}: select! without biased;")
for b in bad:
    print("error: " + b, file=sys.stderr)
sys.exit(1 if bad else 0)
PY
    python3 - <<'PY'
import pathlib, re, sys


def code(text):
    """The text without comments, strings and char literals."""
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif (m := re.match(r'b?r(#*)"', text[i:i + 300])) and not (i and (text[i - 1].isalnum() or text[i - 1] == "_")):
            j = text.find('"' + m.group(1), i + m.end())
            i = n if j < 0 else j + 1 + len(m.group(1))
            out.append('""')
        elif text[i] == '"' or text.startswith('b"', i):
            j = i + (2 if text[i] == "b" else 1)
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            out.append('""')
        elif m := re.match(r"'(\\u\{[0-9a-fA-F]+\}|\\.|[^\\'\n])'", text[i:i + 12]):
            i += m.end()
            out.append("' '")
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def line(text, pos):
    return text.count("\n", 0, pos) + 1


bad = []
allowed = {}
for entry in pathlib.Path("scripts/unsafe-allowlist.txt").read_text().splitlines():
    if entry.strip() and not entry.startswith("#"):
        path, _, why = entry.partition(" ")
        if not why.strip():
            bad.append(f"scripts/unsafe-allowlist.txt: {path} has no reason")
        allowed[path] = why.strip()
files = [f for root in ("crates", "sdk/rust/src",
                        "examples/foreign-probe/src")
         for f in pathlib.Path(root).rglob("*.rs") if "target" not in f.parts]
for f in sorted(files):
    src = code(f.read_text())
    uses = [m.start() for m in re.finditer(r"\bunsafe\s*(\{|fn\b|impl\b|extern\b|trait\b)|\ballow\s*\([^)]*\bunsafe_code\b", src)]
    if uses and str(f) not in allowed:
        bad.append(f"{f}:{line(src, uses[0])}: unsafe code in a file that scripts/unsafe-allowlist.txt does not list")
    if not uses and str(f) in allowed:
        bad.append(f"scripts/unsafe-allowlist.txt: {f} has no unsafe code any more; remove its entry")
    allowed.pop(str(f), None)
    # A `tests.rs` / `*_tests.rs` module file is test code: its parent module
    # includes it under `#[cfg(test)]`, so an inner allow attribute is legal.
    test_module = f.name == "tests.rs" or f.name.endswith("_tests.rs")
    if f.parts[0] == "crates" and not {"tests", "examples", "benches"} & set(f.parts) and not test_module:
        for m in re.finditer(r"allow\s*\([^)]*clippy::(unwrap_used|expect_used)", src):
            before = src[max(0, m.start() - 300):m.start()]
            if not re.search(r"#\[cfg\(test\)\]\s*(mod\s+\w+\s*\{\s*#!\[|#\[)\s*$", before):
                bad.append(f"{f}:{line(src, m.start())}: allow(clippy::{m.group(1)}) outside test code")
for path in allowed:
    bad.append(f"scripts/unsafe-allowlist.txt: {path} does not exist")
for manifest in sorted(pathlib.Path("crates").glob("*/Cargo.toml")):
    if not re.search(r"^\[lints\]\s*\nworkspace\s*=\s*true", manifest.read_text(), re.M):
        bad.append(f"{manifest}: no [lints] workspace = true, so unwrap/expect are not denied")
# The Security model must name the enforced list, not repeat a count that
# drifts: a reader sizes the daemon's unsafe surface from this bullet.
security = pathlib.Path("docs/guides/security.md").read_text()
host = re.search(r"^- \*\*Host code\.\*\*(.*?)(?:\n[ \t]*\n|\Z)", security, re.M | re.S)
if not host:
    bad.append("docs/guides/security.md: no 'Host code' bullet in the security model")
elif "scripts/unsafe-allowlist.txt" not in host.group(1):
    bad.append("docs/guides/security.md: the 'Host code' bullet must name "
               "scripts/unsafe-allowlist.txt as the authority")
for b in bad:
    print("error: " + b, file=sys.stderr)
sys.exit(1 if bad else 0)
PY
    # The workflow must run all default steps, including multi-step calls.
    python3 scripts/check-ci-steps.py
    # Every commit in the history is authored and committed as the project
    # (AGENTS.md). GitHub's merge button and `gh pr merge` record the person
    # who merges. The error names the commit, never the identity: hosted CI
    # logs are public. A shallow clone checks only the commits it has.
    git log --format='%h%x1f%an <%ae>%x1f%cn <%ce>%x1f%(trailers:only,unfold)%x1e' HEAD | python3 -c '
import sys
project = "Kronik Maintainers <maintainers@users.noreply.github.com>"
bad = []
for rec in sys.stdin.read().split("\x1e"):
    if not rec.strip():
        continue
    commit, author, committer, trailers = rec.strip("\n").split("\x1f")
    if author != project:
        bad.append(commit + ": the author is not the project identity")
    if committer != project:
        bad.append(commit + ": the committer is not the project identity")
    for trailer in trailers.splitlines():
        key, _, value = trailer.partition(":")
        if key.lower().endswith("-by") and value.strip() != project:
            bad.append(commit + ": its " + key + " trailer names someone else")
for b in bad:
    print("error: " + b, file=sys.stderr)
if bad:
    print("error: rewrite the history as AGENTS.md describes", file=sys.stderr)
sys.exit(1 if bad else 0)
'
}

# The OIDC tests run the pinned Python runtime of CONTRIBUTING.md and fail
# without it rather than skip (ADR 0104), so it is checked before the long run.
step_test() {
    "${KRONIK_TEST_PYTHON:?Prepare the pinned Python runtime in CONTRIBUTING.md}" -I -c 'from cryptography import x509'
    # --no-fail-fast: one failing test binary must not hide the others' results.
    cargo test --workspace --locked --no-fail-fast
}

# The error catalog (docs/errors.md) and the concepts page
# (docs/concepts/glossary.md) are generated from kronik-core and must match
# what their generators print.
step_docs() {
    local pair example file generated status=0
    generated="$(mktemp)"
    for pair in errors_md:docs/errors.md concepts_md:docs/concepts/glossary.md; do
        example="${pair%%:*}"
        file="${pair#*:}"
        if ! cargo run --quiet --locked -p kronik-core --example "$example" >"$generated"; then
            status=1
        elif ! diff -u "$file" "$generated"; then
            echo "error: $file is out of date; regenerate it with: cargo run -p kronik-core --example $example > $file" >&2
            status=1
        fi
    done
    rm -f "$generated"
    return "$status"
}

# The book (docs/book.toml), built into target/book with the mdBook version
# that scripts/install-mdbook.sh pins and verifies. mdBook reports problems
# such as a missing include or an unclosed HTML tag only as WARN or ERROR
# log lines and still exits 0, so any such line fails the step. Then every
# internal link and anchor of the built book must resolve.
step_book() {
    local mdbook log status=0
    mdbook="$(scripts/install-mdbook.sh)"
    log="$(mktemp)"
    "$mdbook" build docs 2>&1 | tee "$log" || status=$?
    if [ "$status" -eq 0 ] && grep -Eq '^ *(WARN|ERROR) ' "$log"; then
        echo "error: mdbook reported problems (WARN or ERROR lines above)" >&2
        status=1
    fi
    rm -f "$log"
    if [ "$status" -eq 0 ]; then
        python3 scripts/check-book-links.py target/book || status=$?
    fi
    return "$status"
}

# The example actors (examples/) are a workspace of their own, built for
# wasm32-wasip2, with the Rust SDK as a member (examples/kronik-sdk is a
# symlink to sdk/rust): formatting, lints and the SDK's unit tests, then the
# brief's check that builds the example actors, lists their imports and fails
# if one is outside the deploy allowlist (the same check kronik deploy runs).
step_examples() {
    cargo fmt --manifest-path examples/Cargo.toml --all --check
    cargo clippy --manifest-path examples/Cargo.toml --locked -p kronik-sdk --all-targets -- -D warnings
    cargo clippy --manifest-path examples/Cargo.toml --locked --workspace --target wasm32-wasip2 -- -D warnings
    cargo test --manifest-path examples/Cargo.toml --locked -p kronik-sdk
    scripts/build-examples.sh
    cargo run --quiet --locked -p kronik-runtime --example check_imports -- examples/dist/*.wasm
    cargo test --locked --manifest-path tools/loadgen/Cargo.toml
}

# The TypeScript SDK (sdk/ts): its types (the guest code and the Node.js
# testkit), its unit tests, and the types/ that `jco guest-types` generates
# from the WIT, which must be up to date. Then the TypeScript examples, built
# with kronik build, which type-checks them and fails on an import outside
# the deploy allowlist; their imports are listed with the same check as the
# Rust examples', and their tests run them in test hosts. They pass M1's to
# M3's acceptance commands, as the Python and Go examples do in the sdks
# step (M4's criterion 2). Last, new projects from kronik init, in both
# languages, pass their own tests and build (scripts/e2e-init.sh). Also in
# this step, M24's criteria 2 and 4 run end to end
# (docs/design/m24-connections.md §18): identity replay of a recorded chat-ts
# WebSocket and SSE session, and reconnecting clients across a graceful
# restart and a SIGKILL. Criterion 1's 1,000 clients are the test VPS run,
# not this step. The binary is a release build: a debug build's Cranelift
# takes a minute to compile a JavaScript component for a test host, and the
# release dependencies are shared with the dst step. Needs Node.js 22.20 or
# later and network access.
step_ts() {
    local kronik compatibility_root
    npm ci --prefix sdk/ts --no-audit --no-fund
    (cd sdk/ts && npm run --silent check && node --test test/*.test.ts && npm run --silent types && check_generated types)
    cargo build --locked --release -p kronik
    # Where cargo put it, also with CARGO_TARGET_DIR set.
    kronik="$(cd "${CARGO_TARGET_DIR:-target}" && pwd)/release/kronik"
    # The SDK's blobs (M25) in an actor the test kit builds and runs.
    (cd sdk/ts && KRONIK_BIN="$kronik" node --test test/e2e/*.test.ts)
    KRONIK_BIN="$kronik" scripts/build-examples-ts.sh
    python3 -B scripts/check-doc-surface.py --binary "$kronik"
    compatibility_root="$(mktemp -d)"
    printf 'Released compatibility fixture: %s\n' "$compatibility_root"
    python3 -B scripts/verify-compatibility.py \
        --index tests/compatibility/releases.json --binary "$kronik" \
        --revision "$(git rev-parse HEAD)" \
        --workdir "$compatibility_root/corpus" --port 47831 || return
    rm -rf -- "$compatibility_root"
    cargo run --quiet --locked -p kronik-runtime --example check_imports -- examples/dist/*-ts*.wasm
    (cd examples && KRONIK_BIN="$kronik" npm test --workspaces)
    # M4's criterion 2: the M1 to M3 commands of scripts/acceptance-m15.sh
    # with the TypeScript examples. DST over webhook-relay-ts runs in the
    # nightly workflow, with 10,000 seeds.
    M1_GUESTS=ts KRONIK_BIN="$kronik" scripts/e2e-m1.sh
    M1_GUESTS=ts KRONIK_BIN="$kronik" scripts/acceptance-m1.sh
    RELAY=examples/dist/webhook-relay-ts.wasm KRONIK_BIN="$kronik" scripts/e2e-webhook-relay.sh
    COUNTER=examples/dist/counter-ts.wasm COUNTER_NEW=examples/dist/counter-ts-step2.wasm \
        KRONIK_BIN="$kronik" demo/verify-change.sh
    # M24 criteria 2 and 4 end to end (docs/design/m24-connections.md §18).
    # NO_BUILD: the release binary and both chat-ts components are above, and
    # loadgen is the only other artifact the driver needs.
    cargo build --locked --release --manifest-path tools/loadgen/Cargo.toml
    KRONIK_BIN="$kronik" NO_BUILD=1 scripts/acceptance-m24.sh replay
    KRONIK_BIN="$kronik" NO_BUILD=1 scripts/acceptance-m24.sh restart
    KRONIK_BIN="$kronik" E2E_INIT_LANGS="ts rust" scripts/e2e-init.sh
}

# M15: the Python and Go SDKs (ADR 0030, docs/design/m15-sdks.md). Installs
# the pinned toolchains (scripts/install-sdk-tools.sh, once per version),
# checks that the Go SDK carries the actor WIT unchanged (Go module zips
# leave out symbolic links; the Python SDK's `wit` links to `wit/`) and that
# the Go bindings are generated from it, runs the SDKs' unit tests, builds
# the examples with kronik build, lists their imports against the allowlist,
# runs the examples' tests in test hosts and the determinism test on them,
# and new projects from kronik init in both languages (scripts/e2e-init.sh).
# Then scripts/acceptance-m15.sh runs the M1 to M3 commands in
# docs/design/m15-sdks.md section 5 for both languages. That script skips
# with a message when the pinned tools are absent; after the install below
# they are present, so this step does not skip. Needs Linux x86_64, python3
# with pip, and network access for the first install and Go's module
# downloads.
step_sdks() {
    local kronik tools
    tools="${KRONIK_SDK_TOOLS:-$HOME/.cache/kronik/sdk-tools}"
    scripts/install-sdk-tools.sh "$tools"
    export KRONIK_SDK_TOOLS="$tools"
    cmp wit/kronik-actor.wit sdk/go/wit/deps/kronik-actor/kronik-actor.wit
    (cd sdk/go && PATH="$tools/bin:$PATH" ./generate.sh && check_generated internal/wit)
    python3 -m unittest discover -s sdk/python/tests
    # The SDK package's own tests (sdk_test.go, host_test.go) and testkit.
    (cd sdk/go && PATH="$tools/bin:$PATH" GOTOOLCHAIN=local go vet . ./testkit/... &&
        PATH="$tools/bin:$PATH" GOTOOLCHAIN=local go test . ./testkit/...)
    # A blob body's size where int has 32 bits, as in a wasm32 guest. Only
    # this test: the cm bindings' variants are not pointer-safe under gc on 386.
    (cd sdk/go && PATH="$tools/bin:$PATH" GOTOOLCHAIN=local GOARCH=386 go test -run '^TestABlobBodyLargerThanAnIntFails$' .)
    cargo build --locked --release -p kronik
    # Where cargo put it, also with CARGO_TARGET_DIR set.
    kronik="$(cd "${CARGO_TARGET_DIR:-target}" && pwd)/release/kronik"
    # The testkits' WebSocket and SSE connections (M24) against a test host
    # and the room guest (tests/guests/room), in Python, Go and Rust (the
    # TypeScript testkit's run as chat-ts's tests in the ts step), and the
    # SDKs' blobs (M25) in actors the test kits build and run.
    KRONIK_BIN="$kronik" python3 -m unittest discover -s sdk/python/host_tests
    (cd sdk/go && KRONIK_BIN="$kronik" PATH="$tools/bin:$PATH" GOTOOLCHAIN=local go test -tags kronikhost -run 'TestATestPlaysTheClient|TestBlobsInAnActor|TestBlobHoldsAndMessages' .)
    KRONIK_BIN="$kronik" cargo test --manifest-path examples/Cargo.toml --locked -p kronik-sdk --test testkit_connections --test testkit_blobs -- --ignored
    KRONIK_BIN="$kronik" scripts/build-examples-py-go.sh py
    KRONIK_BIN="$kronik" scripts/build-examples-py-go.sh go
    cargo run --quiet --locked -p kronik-runtime --example check_imports -- examples/dist/*-py*.wasm examples/dist/*-go*.wasm
    local example
    for example in counter-py notes-py webhook-relay-py; do
        (cd "examples/$example" && KRONIK_BIN="$kronik" python3 -m unittest discover -s tests)
    done
    for example in counter-go notes-go webhook-relay-go; do
        (cd "examples/$example/test" && KRONIK_BIN="$kronik" PATH="$tools/bin:$PATH" GOTOOLCHAIN=local go test ./...)
    done
    # Absolute: cargo runs the test in the crate's directory.
    KRONIK_DETERMINISM_COMPONENTS="$(printf '%s:' "$PWD"/examples/dist/{counter,notes,webhook-relay}-{py,go}.wasm)" \
        cargo test --locked -p kronik-sched --test sdk_determinism
    KRONIK_BIN="$kronik" E2E_INIT_LANGS="python go" scripts/e2e-init.sh
    # M1 to M3 for the Python and Go examples (docs/design/m15-sdks.md
    # section 5). Not a new step name: hygiene checks the step inventory.
    KRONIK_BIN="$kronik" scripts/acceptance-m15.sh
}

# The simulator's acceptance run: 200 seeds of the counter workload (M1) and
# of the effects workload against a simulated external service (M2), also
# through wasi:http (M22), with crashes, each run twice to check determinism;
# then 200 seeds of the rebuild workload (tiny bulk-replay thresholds; every
# start's recovered state against a rebuild from the log). The default
# scenarios include the M24 connections workload (properties C1 to C9,
# identity replay of every 10th seed). Then 200 seeds of the blob workload
# (M25, M26 §14: writers, streamed effects, the collector, full-store windows
# and targeted crashes). The two M23 secret workloads also run each seed
# twice. Last the mutation suite (ADR 0004 §7): each deliberate bug must make
# the check that is there for it fail for some seed.
step_dst() {
    cargo test --locked --release -p kronik-sim --test dst -- --seeds 0..200 --twice
    cargo test --locked --release -p kronik-sim --test dst -- --seeds 0..200 --scenario rebuild --twice
    cargo test --locked --release -p kronik-sim --test dst -- --seeds 0..200 --scenario blobs --twice
    cargo test --locked --release -p kronik-sim --test dst -- --seeds 0..200 --scenario allocator --twice
    cargo test --locked --release -p kronik-sim --test dst -- --seeds 0..200 --scenario secret-outage --twice
    cargo test --locked --release -p kronik-sim --test dst -- --mutants --seeds 0..100
    # The cluster simulations (#1195), which the harness above does not run.
    scripts/cluster-sim.sh 0..200
}

step_deny() {
    if ! cargo deny --version >/dev/null 2>&1; then
        echo "error: cargo-deny is not installed; install it with: cargo install --locked cargo-deny" >&2
        return 1
    fi
    # Both unmaintained exceptions must be recorded with a reason. A bare id,
    # or an exception for only one of the two, is not enough (ADR 0154).
    python3 - <<'PY'
import pathlib, re, sys
text = pathlib.Path("deny.toml").read_text()
if not re.search(r'^unmaintained\s*=\s*"all"', text, re.M):
    sys.exit("error: deny.toml must keep unmaintained = \"all\"")
# A new duplicate version fails. The baseline is exact older versions
# with a reason, and a stale entry fails cargo deny (ADR 0163).
if not re.search(r'^multiple-versions\s*=\s*"deny"', text, re.M):
    sys.exit('error: deny.toml must keep multiple-versions = "deny"')
skips = re.findall(
    r'\{\s*crate\s*=\s*"([^"]+)"\s*,\s*reason\s*=\s*"([^"]*)"',
    text,
)
if len(skips) < 1:
    sys.exit("error: deny.toml has no duplicate-version baseline")
for spec, reason in skips:
    if "@=" not in spec or len(reason.strip()) < 20:
        sys.exit(f"error: duplicate skip {spec!r} needs an exact version and a reason")
for advisory in ("RUSTSEC-2026-0542", "RUSTSEC-2026-0543"):
    match = re.search(
        r'\{\s*id\s*=\s*"' + advisory + r'"\s*,\s*reason\s*=\s*"([^"]+)"',
        text,
    )
    if not match or len(match.group(1).strip()) < 20:
        sys.exit(f"error: deny.toml has no reasoned exception for {advisory}")
PY
    # unmatched-skip / unnecessary-skip: a baseline entry whose version has
    # left the graph, or which now applies to a crate with one version.
    cargo deny --locked --all-features check \
        -D unmatched-skip -D unnecessary-skip
    # The examples (with the Rust SDK) have a lockfile of their own, and their
    # few dependencies use only some of the licenses deny.toml allows. They
    # also do not resolve chrono or humantime, so the exceptions above are
    # unused in that graph. The duplicate baseline is for the daemon graph, so
    # its skips are absent or single-version here.
    cargo deny --manifest-path examples/Cargo.toml --locked check \
        -A license-not-encountered -A advisory-not-detected \
        -A unmatched-skip -A unnecessary-skip
    # The same graph with an empty ignore list must still fail both
    # advisories. Reintroducing either crate without its exception fails
    # this step.
    local stripped out status advisory
    stripped=$(mktemp)
    python3 -c '
import pathlib, sys
text = pathlib.Path("deny.toml").read_text()
start = text.index("ignore = [")
end = text.index("]", start)
pathlib.Path(sys.argv[1]).write_text(text[:start] + "ignore = []" + text[end + 1:])
' "$stripped"
    set +e
    out=$(cargo deny --locked --all-features --config "$stripped" check advisories 2>&1)
    status=$?
    set -e
    rm -f "$stripped"
    if [ "$status" -eq 0 ]; then
        echo "error: deny passed with an empty advisory ignore list" >&2
        return 1
    fi
    for advisory in RUSTSEC-2026-0542 RUSTSEC-2026-0543; do
        if ! printf '%s\n' "$out" | grep -q "$advisory"; then
            echo "error: empty ignore list did not fail $advisory" >&2
            printf '%s\n' "$out" >&2
            return 1
        fi
    done
}

# M7: foreign actors in real gVisor sandboxes. Needs root and runsc
# (docs/design/m7-foreign.md §14); elsewhere it says why and skips, unless
# KRONIK_FOREIGN_TESTS=require (as in CI), which makes every skip, here and
# in the tests, a failure. The trusted actor needs runc at /usr/bin/runc;
# under require that absence fails the foreign test (CI installs it). M14's
# Postgres fork test also needs docker, for the foreign-pg image's base, and
# the registry test docker and skopeo; under require their absence fails too.
step_foreign() {
    local runsc="${KRONIK_RUNSC:-/usr/local/bin/runsc}"
    if [ "$(id -u)" != 0 ] || [ ! -x "$runsc" ]; then
        local why="the foreign step needs root and runsc at $runsc (scripts/install-runsc.sh installs gVisor)"
        if [ "${KRONIK_FOREIGN_TESTS:-}" = require ]; then
            echo "error: KRONIK_FOREIGN_TESTS=require, but $why" >&2
            return 1
        fi
        echo "skipped: $why"
        return 0
    fi
    # The isolation harness's own regressions: the oracles of
    # scripts/isolation-conformance.py against fake /proc and log input, and
    # against real listeners, inotify watches and files. The suite stays out
    # of scripts/tests because the owner audit of a separate actor root needs
    # root and fails without it instead of skipping (#295).
    python3 -B scripts/isolation-conformance-test.py
    scripts/build-foreign-examples.sh
    # The hostile actor (M21's malicious foreign actor, bounded for CI): the
    # foreign tests run it, root in a gVisor sandbox, against the host's
    # listeners, files, processes and devices and a neighbouring sandbox
    # (a_hostile_actor_reaches_nothing_of_the_host_or_its_neighbour). The full
    # proof under the installed nonroot service is the isolation workflow.
    scripts/build-foreign-examples.sh --only foreign-probe
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik --test foreign -- --test-threads=1
    # The isolation work's tests that need root or user and mount namespaces,
    # which an unprivileged run skips: the rehearsals of the microVM launcher
    # (all of `sys::tests` of kronik-foreign: what the launcher does in
    # namespaces of its own), the nonroot installer's hand-over of a data
    # directory to another user, and root's work in a tree that another user
    # owns (the key source), and a restore as root that gives up root before it
    # writes. With require, a host that cannot run them fails here instead of
    # leaving them absent from every run.
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik-foreign --lib sys::tests
    # A microVM's busy cgroup is killed before its jail is removed (#1338): the
    # test makes a cgroup of its own, which needs root.
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik-foreign --lib microvm::tests::a_busy_cgroup_is_killed_before_its_jail_is_removed
    # A new actor of the name, after a declaration change, reclaims that busy
    # cgroup before it starts (#1498): the test makes a threaded cgroup, as root.
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik-foreign --lib supervisor::tests::a_new_actor_of_the_name_reclaims_a_busy_microvm_first
    # The startup sweep goes past a leftover microVM it cannot reclaim, killing
    # the VMMs after it, and holds back only that actor's name (#1499): the
    # tests put a process in a cgroup and make a threaded one, as root.
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik-foreign --lib microvm::tests::stale_ownership_state_cannot_target_the_daemon_cgroup_or_stop_the_sweep
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik-foreign --lib supervisor::tests::a_leftover_the_startup_sweep_keeps_holds_back_its_actor_only
    # A microVM guest's final flush returns a failed writeback (#1483): the
    # test mounts a drive on a loop device that cannot write back, as root.
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik-guest-init --lib sys::tests::a_flush_whose_writeback_fails_returns_the_error
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik --bin kronik data_directory_tests
    # A root client's refusal of a swapped API socket in a directory that
    # another user owns: it needs root and a second uid.
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik --bin kronik cli::http::tests::root_
    # `serve --rootless` fails closed as root, which docs/guides/security.md
    # and ADR 0060 rely on. Its test skips on a non-root host, so run it here
    # and fail when libtest did not run it: a filter that matches nothing
    # exits 0.
    local privilege_log
    privilege_log="$(mktemp)"
    if ! KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik \
        --test serve_privilege serve_rootless_refuses_to_run_as_root \
        -- --test-threads=1 2>&1 | tee "$privilege_log"; then
        rm -f "$privilege_log"
        return 1
    fi
    if ! grep -Eq '^test serve_rootless_refuses_to_run_as_root \.\.\. ok$' "$privilege_log"; then
        rm -f "$privilege_log"
        echo "error: serve_rootless_refuses_to_run_as_root did not run" >&2
        return 1
    fi
    rm -f "$privilege_log"
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik-privacy --lib key_source::tests
    # `kronik restore` as root into the nonroot service's directory, with the
    # real drop of privileges: it needs root, a second uid and a private
    # mount namespace in which /etc is a small tree the test writes with that
    # user (no copy of the host's /etc).
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik --bin kronik restore::tests
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik --test restore_drop
    # Cluster members under the nonroot service (#1078): `cluster init` and
    # `join` as root over that user's directories, and two members as
    # `serve --rootless`, in the same kind of mount namespace.
    KRONIK_FOREIGN_TESTS=require cargo test --locked -p kronik --test cluster_nonroot
    # Issue #136: payments-platform dogfood scenarios need billing-ts WASM and
    # fake-payments in gVisor (same root + runsc gate as the tests above).
    local kronik
    kronik="$(cd "${CARGO_TARGET_DIR:-target}" && pwd)/release/kronik"
    if ! command -v npm >/dev/null 2>&1; then
        if [ "${KRONIK_FOREIGN_TESTS:-}" = require ]; then
            echo "error: KRONIK_FOREIGN_TESTS=require, but npm is missing for build-examples-ts.sh" >&2
            return 1
        fi
        echo "skipped: npm missing for payments-platform dogfood demos"
        return 0
    fi
    cargo build --locked --release -p kronik
    KRONIK_BIN="$kronik" scripts/build-examples-ts.sh
    KRONIK_BIN="$kronik" demo/payments-platform-pure-refactor.sh
    KRONIK_BIN="$kronik" demo/payments-platform-eu-vat.sh
    KRONIK_BIN="$kronik" demo/payments-platform-reorder.sh
}

# The S3 variants of the shipping, restore, blob and audit-sink tests, against
# moto's S3 server in docker (scripts/s3.sh): the release's backup path to a
# real bucket, which the directory-bucket variants in the test step do not
# reach (multipart uploads, ranged GETs, conditional creates, listing by
# prefix). Every test whose name has `s3` in these binaries runs, and each
# binary must have run one at least. Without docker the step says why and
# skips, unless KRONIK_TEST_S3=require (as in CI), which makes every skip,
# here and in the tests, a failure.
S3_TESTS=(
    "kronik-ship ship"
    "kronik-ship blobs"
    "kronik-otel audit_export"
)

step_s3() {
    if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
        local why="the s3 step needs docker for scripts/s3.sh"
        if [ "${KRONIK_TEST_S3:-}" = require ]; then
            echo "error: KRONIK_TEST_S3=require, but $why" >&2
            return 1
        fi
        echo "skipped: $why"
        return 0
    fi
    local entry package test log
    for entry in "${S3_TESTS[@]}"; do
        read -r package test <<<"$entry"
        cargo test --locked -p "$package" --test "$test" --no-run
    done
    for entry in "${S3_TESTS[@]}"; do
        read -r package test <<<"$entry"
        log="$(mktemp)"
        if ! KRONIK_TEST_S3=require scripts/s3.sh \
            cargo test --locked -p "$package" --test "$test" -- s3 --test-threads=1 2>&1 | tee "$log"; then
            rm -f "$log"
            return 1
        fi
        if ! grep -Eq '^test [a-z0-9_:]*s3[a-z0-9_:]* \.\.\. ok$' "$log"; then
            rm -f "$log"
            echo "error: no S3 test of $package --test $test ran" >&2
            return 1
        fi
        rm -f "$log"
    done
}

# Identity replay of every example app (the Definition of done: "Identity
# replay empty for all example apps"): each example runs on a fresh daemon,
# is driven, forked and replayed in both modes (scripts/identity-examples.sh),
# and both behavior diffs must be empty. The binary is a release build: a
# debug build takes minutes per example, and the release dependencies are
# shared with the dst step. todo-ts restarts its daemon under libfaketime
# for its day-later sweep; without the library the run covers the other
# examples and says why (as the foreign step does), or fails with
# KRONIK_TEST_FAKETIME=require.
step_identity() {
    cargo build --locked --release -p kronik
    # Where cargo put it, also with CARGO_TARGET_DIR set.
    local kronik
    kronik="$(cd "${CARGO_TARGET_DIR:-target}" && pwd)/release/kronik"
    KRONIK_BIN="$kronik" scripts/identity-examples.sh
}

# The static release binary's target, linked as scripts/release.sh links it:
# cargo-zigbuild with the release's pinned zig and its musl, in a debug build,
# which links the same symbols as the release's at a fraction of its time. A
# libc function that zig's musl does not have, which compiles against the
# libc crate and works on glibc, is an undefined symbol here (renameat2 was
# one). x86_64 only: musl's set of functions does not depend on the
# architecture.
step_musl() {
    local tools zig_dir
    tools="$(mkdir -p "${CARGO_TARGET_DIR:-target}/tools" && cd "${CARGO_TARGET_DIR:-target}/tools" && pwd)"
    zig_dir="$(scripts/install-zig.sh "$tools")"
    rustup target add x86_64-unknown-linux-musl
    PATH="$zig_dir:$tools/bin:$PATH" cargo zigbuild --locked -p kronik --target x86_64-unknown-linux-musl
}

# The admin UI: app.js must parse, and its Node+Chrome test scripts must
# pass. The scripts need Node.js 22.20 or later (a global WebSocket, as the
# ts step's tools) and a Chrome the runner image ships; KRONIK_CHROME names
# another binary.
step_ui() {
    node --check ui/app.js
    node scripts/test-ui-session-retry.cjs
    node scripts/test-ui-paging-focus.cjs
    node scripts/test-ui-paging-end.cjs
    node scripts/test-ui-proposal-view.cjs
    node scripts/test-ui-approve-diff.cjs
    node scripts/test-ui-oidc-refusal.cjs
    node scripts/test-ui-fork-turn-link.cjs
    node scripts/test-ui-cluster-null.cjs
    node scripts/test-ui-stale-response.cjs
}

# The GitHub Action and pure-Python boundary tests. Install the pinned,
# checksum-verified actionlint rather than silently skipping it.
step_action() {
    local actionlint
    actionlint="$(scripts/install-actionlint.sh)"
    "$actionlint"
    PATH="$(dirname "$actionlint"):$PATH" python3 -B -m unittest discover -v -s action/tests
    python3 -B -m unittest discover -s scripts/tests -p 'test_*.py'
    python3 -B scripts/e2e-release-signatures.py
}

if [ "$#" -eq 0 ]; then
    set -- fmt clippy keyhelper hygiene test docs book examples ui ts sdks dst deny musl foreign s3 identity action
fi

for step in "$@"; do
    declare -F "step_$step" >/dev/null ||
        { echo "error: unknown step '$step'; the steps are listed at the top of scripts/ci.sh" >&2; exit 2; }
    echo "==> $step"
    "step_$step"
done

echo "==> passed: $*"
