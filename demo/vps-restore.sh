#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
. scripts/lib.sh

usage() {
    cat <<'EOF'
A node ships to a bucket, its machine is lost, and another machine restores
it from the bucket alone (docs/design/m6-storage.md §6, §8).

Usage: scripts/s3.sh demo/vps-restore.sh [WORKDIR]
       demo/vps-restore.sh --hosts SOURCE RESTORED [WORKDIR]

Without --hosts both machines are directories of this one: the format and
the flow, not an off-host backup. With --hosts they are two machines that
this one reaches as `ssh SOURCE` and `ssh RESTORED`, and the bucket must be
one that both reach. Each gets the binary, this script and the counter in
/var/tmp/<name of WORKDIR>, which must not exist there.

WORKDIR here must not exist unless a demo made it, and then it is deleted
first. With KRONIK_DEMO_RESET=1 any other WORKDIR is deleted too, except /,
a directory right below it, and $HOME, this checkout or a directory that
holds one of them.

The source serves with shipping on, stores a secret, counts INCREMENTS
(300) requests, takes a snapshot, stores the secret's second version and
counts on. One request before the snapshot and one after it carry the
secret's value of the time, so two turns have something to scrub. Once the
bucket holds the log's end, this machine keeps the source's reference
(integrity, counter, the newest page of history and those two turns) and
its master key, which is never shipped. Then the source's daemon is killed
and its directory deleted, and nothing of it is read again. The other
machine gets the key, restores from the bucket and serves. It must have the
source's state hash, its log through its applied LSN and one `restore`
audit event after it, and answer the same counter, history and turns, with
`[secret:drill-token]` where the requests had the values.

Needs KRONIK_TEST_S3_URL (a prefix that holds nothing yet),
KRONIK_TEST_S3_ENDPOINT and the AWS_* variables (scripts/s3.sh exports them
for a server on this machine), a binary (KRONIK_BIN, else
target/release/kronik, else target/debug/kronik) that runs on the machines,
and bash, curl and python3 here and on them.
EOF
}

case "${1:-}" in
-h | --help)
    usage
    exit 0
    ;;
source | restore)
    phase=$1
    dir=${2:?the phase needs its directory}
    ;;
--hosts)
    [ $# -ge 3 ] || { usage >&2; exit 2; }
    phase=drill
    source_host=$2
    restored_host=$3
    dir=$(realpath -m "${4:-/var/tmp/kronik-vps-restore-$$}")
    ;;
*)
    phase=drill
    source_host=""
    restored_host=""
    dir=$(realpath -m "${1:-/var/tmp/kronik-vps-restore-$$}")
    ;;
esac

if [ -f "$dir/env" ]; then
    . "$dir/env"
fi
if [ -z "${KRONIK_TEST_S3_URL:-}" ] || [ -z "${KRONIK_TEST_S3_ENDPOINT:-}" ]; then
    echo "KRONIK_TEST_S3_URL and KRONIK_TEST_S3_ENDPOINT are unset." >&2
    echo "Run: scripts/s3.sh demo/vps-restore.sh" >&2
    exit 2
fi

started=$(date +%s)
increments="${INCREMENTS:-300}"
guest=tests/guests/counter.wasm
if [ -n "${KRONIK_BIN:-}" ]; then
    bin="$KRONIK_BIN"
elif [ -x target/release/kronik ]; then
    bin=target/release/kronik
elif [ -x target/debug/kronik ]; then
    bin=target/debug/kronik
else
    echo "missing kronik binary; set KRONIK_BIN or cargo build -p kronik" >&2
    exit 2
fi
for f in "$bin" "$guest"; do
    [ -e "$f" ] || { echo "missing $f" >&2; exit 2; }
done

data="$dir/data"
sock="$dir/api.sock"
log="$dir/serve.log"
pid=""

step() { printf '\n== %s (%ss)\n' "$1" "$(( $(date +%s) - started ))"; }
fail() {
    echo "FAIL: $*" >&2
    if [ -f "$log" ]; then
        echo "--- serve log ---" >&2
        tail -40 "$log" >&2 || true
    fi
    exit 1
}
free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}

# Bucket object for the snapshot manifest: s3://bucket/prefix + main/snapshots/<lsn>/manifest.json
manifest_url() { # LSN
    local rest bucket prefix lsn
    rest=${KRONIK_TEST_S3_URL#s3://}
    bucket=${rest%%/*}
    prefix=${rest#*/}
    lsn=$(printf '%020d' "$1")
    if [ "$prefix" = "$rest" ]; then
        printf '%s/%s/main/snapshots/%s/manifest.json' "$KRONIK_TEST_S3_ENDPOINT" "$bucket" "$lsn"
    else
        printf '%s/%s/%s/main/snapshots/%s/manifest.json' "$KRONIK_TEST_S3_ENDPOINT" "$bucket" "$prefix" "$lsn"
    fi
}
in_bucket() { # LSN
    curl -fsS --aws-sigv4 "aws:amz:${AWS_REGION:-us-east-1}:s3" \
        --user "${AWS_ACCESS_KEY_ID:?}:${AWS_SECRET_ACCESS_KEY:?}" \
        -o /dev/null -I "$(manifest_url "$1")" 2>/dev/null
}

write_config() { # PATH DATA_DIR SOCKET HTTP SHIP
    local ship="enabled = false"
    if [ "$5" = yes ]; then
        ship=$(printf 'enabled = true\nurl = "%s"\nendpoint = "%s"' \
            "$KRONIK_TEST_S3_URL" "$KRONIK_TEST_S3_ENDPOINT")
    fi
    cat >"$1" <<EOF
[server]
data_dir = "$2"
api_socket = "$3"
http_listen = "127.0.0.1:$4"

[ship]
$ship
EOF
}

start_serve() {
    setsid "$bin" serve --config "$dir/kronik.toml" >>"$log" 2>&1 </dev/null &
    pid=$!
    echo "$pid" >"$dir/pid"
    wait_healthy "$sock" "$log"
}

stop_serve() {
    if [ -n "$pid" ]; then
        kill -9 "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        pid=""
    fi
}

count() {
    local i
    for i in $(seq "$1" "$2"); do
        curl -sf -X POST ${3:+--data-binary "$3"} "$gw/counter/alice/increment" >/dev/null ||
            fail "increment $i"
    done
}

newest_turn() {
    "$bin" --socket "$sock" --json history counter/alice --limit 1 | json 'd["turns"][0]["turn_id"]'
}

newest_snapshot() {
    "$bin" --socket "$sock" --json snapshot list | json 'max(s["lsn"] for s in d["snapshots"])'
}

caught_up() {
    python3 - "$data" <<'PY'
import json, pathlib, sys
data = pathlib.Path(sys.argv[1])
ship = data / "ship.json"
if not ship.exists():
    sys.exit(1)
v = json.loads(ship.read_text())
active = v.get("active")
if not active or not v.get("code"):
    sys.exit(1)
start, size = active
seg = data / "branches/main/log" / f"{int(start):020}.seg"
sys.exit(0 if seg.exists() and seg.stat().st_size == int(size) else 1)
PY
}

observe() {
    local turn view
    "$bin" --socket "$sock" --json integrity ${2:+--through "$2"} >"$1/integrity.json" ||
        fail "integrity: $(cat "$1/integrity.json")"
    "$bin" --socket "$sock" --json history counter/alice --limit 100 >"$1/history.json" ||
        fail "history: $(cat "$1/history.json")"
    while read -r turn; do
        view="$1/turn-${turn##*:}.json"
        curl -sS --fail-with-body --unix-socket "$sock" "http://kronik/v1/turns/$turn" >"$view" ||
            fail "turn $turn: $(cat "$view")"
    done <"$dir/reference/turns"
}

source_phase() {
    local port first lsn newest
    : "${VPS_RESTORE_SECRET_1:?}" "${VPS_RESTORE_SECRET_2:?}"
    trap '[ $? -eq 0 ] || stop_serve' EXIT
    port=$(free_port)
    gw="http://127.0.0.1:$port"
    first=$(( increments / 2 ))
    mkdir "$dir/reference"

    step "serve, shipping on"
    write_config "$dir/kronik.toml" "$data" "$sock" "$port" yes
    start_serve

    step "deploy the counter, store a secret and record $increments increments"
    "$bin" --socket "$sock" deploy "$guest" --reason "vps-restore" >/dev/null
    printf %s "$VPS_RESTORE_SECRET_1" |
        "$bin" --socket "$sock" secret set drill-token --reason "vps-restore" >/dev/null
    count 1 $(( first - 1 ))
    count "$first" "$first" "token=$VPS_RESTORE_SECRET_1"
    newest_turn >"$dir/reference/turns"

    step "snapshot, then the secret's second version and the other increments"
    lsn=$("$bin" --socket "$sock" --json snapshot create --reason "before the move" |
        json 'd["snapshot"]["lsn"]')
    echo "snapshot lsn $lsn"
    printf %s "$VPS_RESTORE_SECRET_2" |
        "$bin" --socket "$sock" secret set drill-token --reason "vps-restore" >/dev/null
    count $(( first + 1 )) $(( increments - 1 ))
    count "$increments" "$increments" "token=$VPS_RESTORE_SECRET_2"
    newest_turn >>"$dir/reference/turns"
    curl -sf "$gw/counter/alice" >"$dir/reference/n" || fail "read counter"
    [ "$(cat "$dir/reference/n")" = "$increments" ] ||
        fail "counter is $(cat "$dir/reference/n"), want $increments"

    step "wait until the bucket holds the log's end and a snapshot with the second version"
    # The shipper runs every 10s. The manifest is uploaded last, so its presence
    # means the snapshot's files are in the bucket. Wait for the active segment
    # to be caught up too, so the log hash can match.
    newest=$lsn
    for _ in $(seq 1 90); do
        newest=$(newest_snapshot)
        if [ "$newest" -gt "$lsn" ] && in_bucket "$newest" && caught_up; then
            break
        fi
        sleep 1
    done
    [ "$newest" -gt "$lsn" ] || fail "no snapshot followed the secret's second version"
    in_bucket "$newest" || fail "snapshot $newest was not in the bucket after 90s"
    caught_up || fail "the shipper had not caught up with the log"
    echo "the bucket has snapshot $newest and the log's end"

    step "record integrity, history and the two turns"
    echo "$newest" >"$dir/reference/snapshot_lsn"
    "$bin" --version >"$dir/reference/version"
    observe "$dir/reference"
    caught_up || fail "the log grew after the bucket had its end"
    cat "$dir/reference/integrity.json"
    echo
}

restore_phase() {
    local port applied
    [ -f "$dir/reference/integrity.json" ] || fail "missing $dir/reference"
    [ "$("$bin" --version)" = "$(cat "$dir/reference/version")" ] ||
        fail "this binary is not the source's"
    trap stop_serve EXIT
    port=$(free_port)
    gw="http://127.0.0.1:$port"
    mkdir "$dir/restored"

    step "restore from the bucket"
    write_config "$dir/kronik.toml" "$data" "$sock" "$port" no
    "$bin" restore --from "$KRONIK_TEST_S3_URL" --endpoint "$KRONIK_TEST_S3_ENDPOINT" \
        --data-dir "$data" --config "$dir/kronik.toml" --dry-run >/dev/null ||
        fail "the bucket cannot be listed from here"
    "$bin" restore --from "$KRONIK_TEST_S3_URL" --endpoint "$KRONIK_TEST_S3_ENDPOINT" \
        --data-dir "$data" --config "$dir/kronik.toml"

    step "serve and compare"
    start_serve
    applied=$(json 'd["applied_lsn"]' <"$dir/reference/integrity.json")
    observe "$dir/restored" "$applied"
    "$bin" --socket "$sock" --json audit show --from "$((applied + 1))" >"$dir/restored/after.json" ||
        fail "audit show: $(cat "$dir/restored/after.json")"
    curl -sf "$gw/counter/alice" >"$dir/restored/n" || fail "read restored counter"
    python3 - "$dir/reference" "$dir/restored" <<'PY' || fail "restored node does not match"
import json, os, pathlib, sys
a, b = (pathlib.Path(p) for p in sys.argv[1:])
secrets = [os.environ["VPS_RESTORE_SECRET_1"], os.environ["VPS_RESTORE_SECRET_2"]]
def refuse(text):
    print(text, file=sys.stderr)
    sys.exit(1)
ia, ib = (json.loads((d / "integrity.json").read_text()) for d in (a, b))
lsn = int((a / "snapshot_lsn").read_text())
for key in ("state_hash", "log_first_lsn"):
    if ia[key] != ib[key]:
        refuse(f"{key}: {ia[key]} != {ib[key]}")
if ib["through_lsn"] != ia["applied_lsn"] or ia["log_hash"] != ib["log_hash"]:
    refuse(f"log through {ia['applied_lsn']}: {ia['log_hash']} != {ib['log_hash']}")
lines = json.loads((b / "after.json").read_text())["lines"]
if int(ib["applied_lsn"]) != int(ia["applied_lsn"]) + 1 or [
    (l["lsn"], l["action"]) for l in lines
] != [(int(ia["applied_lsn"]) + 1, "restore")]:
    refuse(f"after lsn {ia['applied_lsn']}: applied {ib['applied_lsn']}, lines {lines}")
for name, node in (("the source", ia), ("the restored node", ib)):
    if not 0 < lsn <= int(node["applied_lsn"]):
        refuse(f"snapshot lsn {lsn} is outside the applied lsn {node['applied_lsn']} of {name}")
if ib["keys_missing_count"]:
    refuse(f"{ib['keys_missing_count']} sealed values have no key")
turns = sorted(p.name for p in a.glob("turn-*.json"))
for name in ["n", "history.json", *turns]:
    if (a / name).read_bytes() != (b / name).read_bytes():
        refuse(f"{name} differs from the source's")
if len(turns) != len(secrets):
    refuse(f"want {len(secrets)} turns that carried the secret, got {turns}")
for name in ["history.json", *turns]:
    text = (b / name).read_text()
    if any(secret in text for secret in secrets):
        refuse(f"{name} shows a value of the secret")
    if name != "history.json" and "token=[secret:drill-token]" not in text:
        refuse(f"{name} lacks token=[secret:drill-token]")
ids = (a / "turns").read_text().split()
history = json.loads((b / "history.json").read_text())["turns"]
print(f"engine   {(a / 'version').read_text().split()[-1]}")
print(f"state    {ia['state_hash']}")
print(f"log      {ia['log_hash']}")
print(f"n        {(b / 'n').read_text()}")
print(f"lsn      {lsn} (the source applied {ia['applied_lsn']}; the restored node adds its restore event at {ib['applied_lsn']})")
print(f"history  {len(history)} turns, from {history[0]['turn_id']} back")
print(f"scrubbed token=[secret:drill-token] in {' and '.join(ids)}")
PY
}

quoted() { printf %q "$1"; }

on() {
    if [ -n "$1" ]; then
        ssh -o BatchMode=yes "$1" "$2"
    else
        bash -c "$2"
    fi
}

equip() {
    local there v
    there=$(quoted "$2")
    on "$1" "[ ! -e $there ] && umask 077 && mkdir -p $there/kit" ||
        fail "${1:-this machine} cannot be reached or already has $2"
    tar -cf - demo/vps-restore.sh scripts/lib.sh "$guest" | on "$1" "tar -xf - -C $there/kit"
    on "$1" "cat >$there/kit/kronik && chmod 700 $there/kit/kronik" <"$bin"
    {
        printf 'export KRONIK_BIN=%q\n' "$2/kit/kronik"
        for v in KRONIK_TEST_S3_URL KRONIK_TEST_S3_ENDPOINT AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY \
            AWS_REGION AWS_SESSION_TOKEN INCREMENTS VPS_RESTORE_SECRET_1 VPS_RESTORE_SECRET_2; do
            if [ -n "${!v:-}" ]; then
                printf 'export %s=%q\n' "$v" "${!v}"
            fi
        done
    } | on "$1" "umask 077 && cat >$there/env"
}

drill() {
    local there
    if [ -n "$source_host" ]; then
        source_dir="/var/tmp/$(basename "$dir")"
        restored_dir=$source_dir
    else
        source_dir="$dir/source"
        restored_dir="$dir/restored"
    fi
    demo_workdir "$dir"
    export VPS_RESTORE_SECRET_1 VPS_RESTORE_SECRET_2
    VPS_RESTORE_SECRET_1="drill-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    VPS_RESTORE_SECRET_2="drill-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    trap 'on "$source_host" "kill -9 \$(cat $(quoted "$source_dir")/pid)" 2>/dev/null || true; echo "kept: $dir${source_host:+, and $source_dir on $source_host and $restored_host}" >&2' EXIT

    step "the source${source_host:+ ($source_host)}"
    equip "$source_host" "$source_dir"
    there=$(quoted "$source_dir")
    on "$source_host" "$there/kit/demo/vps-restore.sh source $there"

    step "keep the source's reference and its master key"
    on "$source_host" "tar -cf - -C $there reference" | tar -xf - -C "$dir"
    (umask 077 && on "$source_host" "cat $there/data/keys/master.key" >"$dir/master.key")
    [ -s "$dir/reference/integrity.json" ] || fail "the source gave no reference"
    [ -s "$dir/master.key" ] || fail "the source gave no master key"

    step "the source is lost"
    on "$source_host" "pid=\$(cat $there/pid) && kill -9 \$pid && while kill -0 \$pid 2>/dev/null; do sleep 0.1; done && rm -rf $there" ||
        fail "the source's daemon could not be killed"
    on "$source_host" "[ ! -e $there ]" || fail "the source still has $source_dir"
    echo "daemon killed, $source_dir deleted"

    step "the new machine${restored_host:+ ($restored_host)}"
    equip "$restored_host" "$restored_dir"
    there=$(quoted "$restored_dir")
    tar -cf - -C "$dir" reference | on "$restored_host" "tar -xf - -C $there"
    on "$restored_host" "umask 077 && mkdir -p $there/data/keys && cat >$there/data/keys/master.key" <"$dir/master.key"
    on "$restored_host" "$there/kit/demo/vps-restore.sh restore $there"

    trap - EXIT
    on "$restored_host" "rm -rf $there"
    rm -f "$dir/master.key"
    printf '\nPASS: vps-restore in %ss\n' "$(( $(date +%s) - started ))"
}

case "$phase" in
source) source_phase ;;
restore) restore_phase ;;
drill) drill ;;
esac
