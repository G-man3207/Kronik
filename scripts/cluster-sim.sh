#!/usr/bin/env bash
# kronik-sim's cluster simulations (crates/kronik-sim/tests/cluster.rs,
# shards.rs and shard_connections.rs) over a range of seeds, split across
# parallel processes (#1195). Each seed is still a single-threaded
# deterministic run, so the split changes nothing but the wall time.
#
# Usage: scripts/cluster-sim.sh [SEEDS] [JOBS]
#   SEEDS   A..B, default 0..200
#   JOBS    processes, default the number of CPUs
#
# Builds the simulations in release first and exits non-zero if any slice
# failed, printing the failed slices' output; a failure names its seed, which
# KRONIK_SIM_SEED=N cargo test --release -p kronik-sim --test <name> re-runs.
# The planted bug's test (`planted` in its name) runs in `cargo test`, not
# once per slice.
# The slices' output is kept in a directory under $TMPDIR (default /var/tmp).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# rustup may be installed without being added to PATH.
if ! command -v cargo >/dev/null 2>&1 && [ -f "${CARGO_HOME:-$HOME/.cargo}/env" ]; then
    # shellcheck source=/dev/null
    . "${CARGO_HOME:-$HOME/.cargo}/env"
fi

seeds="${1:-0..200}"
jobs="${2:-$(nproc)}"
start="${seeds%..*}"
end="${seeds#*..}"
if ! [[ $seeds =~ ^(0|[1-9][0-9]*)\.\.[1-9][0-9]*$ ]] || ((start >= end)); then
    echo "cluster-sim.sh: SEEDS must be A..B in decimal with A < B, not $seeds" >&2
    exit 2
fi
# Slices small enough that the heaviest simulation (shards, about 2 s a
# seed) spreads over every process.
slice=20

mapfile -t bins < <(
    cargo test --locked --release -p kronik-sim --test cluster --test shards --test shard_connections \
        --no-run --message-format=json |
        python3 -c '
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable") \
            and m["target"]["name"] in ("cluster", "shards", "shard_connections"):
        print(m["executable"])
'
)
[ "${#bins[@]}" -eq 3 ] || {
    echo "cluster-sim.sh: expected 3 simulations, built ${#bins[@]}" >&2
    exit 1
}

logs="$(mktemp -d "${TMPDIR:-/var/tmp}/kronik-cluster-sim.XXXXXX")"
SECONDS=0
status=0
for bin in "${bins[@]}"; do
    for ((a = start; a < end; a += slice)); do
        echo "$bin" "$a..$((a + slice < end ? a + slice : end))"
    done
done | LOGS="$logs" xargs -P "$jobs" -L 1 sh -c '
    name="$(basename "$1" | sed "s/-[0-9a-f]*$//")"
    KRONIK_SIM_SEEDS="$2" "$1" --skip planted --test-threads 1 --nocapture >"$LOGS/$name.$2.log" 2>&1 ||
        { echo "cluster-sim.sh: $name seeds $2 failed"; exit 1; }
' _ || status=1
if [ "$status" -ne 0 ]; then
    grep -l '^test result: FAILED' "$logs"/*.log | while read -r f; do
        echo "==> $f"
        grep -E -A30 'panicked|^failures:' "$f" | head -60
    done
fi
# A seed's summary line; the first of a slice follows libtest's test name.
seeded=$(cat "$logs"/*.log | grep -cE '^(test [a-z_]+ \.\.\. )?seed [0-9]+: [0-9a-z]' || true)
echo "cluster-sim.sh: seeds $seeds of 3 simulations in $jobs processes: $seeded seeds reported, ${SECONDS} s; logs in $logs"
expected=$((3 * (end - start)))
if [ "$seeded" -ne "$expected" ]; then
    echo "cluster-sim.sh: the simulations reported $seeded seeds of $expected" >&2
    status=1
fi
exit "$status"
