# Performance

Measurements of the daemon against the build brief's targets. Every number here
comes from a script in the repository; rerun it before quoting a number.

The public history starts with the first `v0.1.0` release candidate
(`ac93821c`, 2026-10-28). The development commits before it are not in the
repository, so a result measured before it names its date and the change it
measured instead of a commit, and the file that holds the change where that
helps.

## Method

- `scripts/perf-m1.sh [WORKDIR] [PORT] [SECONDS]` starts the release
  binary on a fresh data directory on a real disk (`/var/tmp`, not tmpfs),
  deploys the counter test guest (`tests/guests/counter.wasm`, a WIT-level
  stand-in for `counter-rs`), and runs `tools/loadgen` once per row below:
  2 s warm-up, then 10 s measured.
- `tools/loadgen` is a dependency-free HTTP/1.1 client with one keep-alive
  connection per worker. Each request is `POST /counter/k<key>/increment`
  and counts only when it returns 2xx, that is, after its `TurnRecord` is
  fsynced and applied. With `--keys >= --concurrency` no two workers share
  an actor. Closed-loop rows send back to back; the 200 req/s row is
  open-loop and measures latency from the scheduled send time (no
  coordinated omission).
- The load generator runs on the same machine as the daemon and competes
  for its CPUs.
- Fsync cost per write, for reference: `dd if=/dev/zero of=/var/tmp/f
  bs=4k count=500 oflag=dsync`.

## Machines

| | development machine | test VPS | test machine (since v0.5.0) | gate machine (v0.6.0) |
| --- | --- | --- | --- | --- |
| CPU | AMD EPYC 9354P, 8 vCPU | Intel Xeon Skylake, 2 vCPU | Intel Xeon Skylake, 4 vCPU (a KVM guest) | AMD EPYC Genoa, 4 vCPU (a KVM guest) |
| Memory | 31 GB | 4 GB | 7.6 GiB | 7.6 GiB |
| OS | Debian 13 | Debian 13, no `/dev/kvm` | Ubuntu 22.04, Linux 5.15, no `/dev/kvm` | Debian 13, Linux 6.12, no `/dev/kvm` |
| 4 KiB `O_DSYNC` write | 1.08 ms | 0.85 ms | 1.07 to 1.23 ms | 0.37 to 0.40 ms |

The v0.5.0 runs on the test machine stand in for the 2-vCPU test VPS: the
daemon runs in a systemd scope confined to two of its CPUs and 4 GiB
(`systemd-run --scope -p AllowedCPUs=0-1 -p MemoryMax=4G kronik serve ...`),
and the load generator in a scope on the other two
(`-p AllowedCPUs=2-3`), so the two do not share CPUs as they did on the VPS.

## Results (M1, 2026-10-25)

Committed turns per second, and request latency in ms:

| Workload | development turns/s | development p50 / p99 | VPS turns/s | VPS p50 / p99 |
| --- | ---: | --- | ---: | --- |
| 1 actor, 1 client | 181 | 4.9 / 12.8 | 174 | 5.2 / 12.7 |
| 1 actor, 16 clients | 206 | 76.9 / 97.2 | 190 | 82.7 / 114.3 |
| 64 actors, 64 clients | 7 842 | 7.6 / 17.6 | 2 769 | 21.9 / 49.6 |
| 256 actors, 256 clients | 7 995 | 29.8 / 72.0 | 2 774 | 91.6 / 167.9 |
| 256 actors, open loop 200 req/s | 200 | 5.1 / 11.8 | 200 | 5.7 / 22.9 |

`scripts/acceptance-m1.sh` (10 000 sequential-per-actor increments from 16
clients to one actor) took 45.9 s on the development machine and 58.4 s on the VPS.

### Trace export with retained secrets (2026-12-06, #1174)

The table compares two rows of `scripts/perf-m1.sh`: equal offered load and
closed-loop saturation. For each inventory size, start a fresh release build
on disk, enable `[otel] traces`, disable OTLP metrics and leave `batch_spans`
at 512 and `interval` at 5 s. After deploying the counter, set the indicated
number of local secrets (distinct 64-byte values, one version each) before
starting the load. The daemon, load generator and a loopback OTLP/HTTP
receiver that decodes and acknowledges each request share four development
machine vCPUs. The receiver does not persist spans.

Sample `/v1/export` for the `traces` stream every 100 ms during each 10 s
measurement, after the 2 s warm-up. Lag is `applied_lsn - cursor` in log
records; p95 is the nearest-rank percentile. Drain time is from load-generator
exit until the cursor reaches the final applied LSN. Wait for zero lag before
starting each workload.

| Retained secrets | 200 req/s: turns/s | p95 lag (records) | Drain (s) | 256 clients: turns/s | p95 lag (records) | Drain (s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 200 | 499 | 3.45 | 4,882 | 42,153 | 11.76 |
| 10 | 200 | 514 | 3.45 | 5,415 | 44,665 | 13.95 |
| 100 | 200 | 499 | 3.45 | 5,842 | 47,294 | 12.85 |

Across all five script workloads, including warm-up, the receiver counted
139,579, 141,452 and 123,882 distinct counter spans respectively, matching
the cursor advances. All three measured runs drained without dropped records,
export errors or gaps. At 200 req/s the lag was about one batch; under
saturation the exporter still fell behind. These are individual runs at
different achieved rates, not a before/after speedup or a throughput guarantee.

## Against the build brief's targets

- **At least 1 000 committed turns/s for the Rust counter with group
  commit.** The target is across actors, not per actor, and it is met
  ([ADR 0111](adr/0111-cross-actor-throughput.md)): about 7 900/s on the
  development machine and 2 770/s on the 2-vCPU VPS, with no errors. The
  per-actor rate is not a gate. One actor commits about 180 to 210 turns/s.
  - Why: an actor runs one turn at a time, and its next turn starts only
    after the previous turn record is fsynced and applied (the turn must
    read its own committed state). Each turn therefore waits for the group
    commit window (2 ms, which tokio's millisecond timer rounds up to 2 to
    3 ms), one fsync (about 1 ms on both machines), and the apply. That is
    4 to 5 ms per turn, matching the measured p50 of 4.9 to 5.2 ms with one
    client. More clients on the same actor only queue (p50 77 to 83 ms).
  - Across actors, one fsync covers every turn in the window, so
    throughput scales until the CPU is the limit: the 64- and 256-actor rows
    give the same rate, and on the VPS the load generator and daemon share
    two vCPUs.
  - Not required for this target. A shorter or adaptive window (commit
    immediately when the writer is idle), and pipelining an actor's next
    turn on top of its uncommitted state while still answering only after
    fsync, remain unmeasured options and are not a gate.
- **Gateway p99 below 25 ms at 200 req/s.** Met: 11.8 ms on the development
  machine and 22.9 ms on the VPS, where the margin is small (the load
  generator runs on the same two vCPUs).

## Replay speed (M3)

The build brief's target: replay of the reference workload at 20x real time or
more on the test VPS, measured as the production wall time of the window
divided by the replay wall time (docs/design/m3-fork.md §10). The test VPS is
gone. Since [ADR 0167](adr/0167-replay-target-on-the-gate-machine.md) the
target is checked on the gate machine, with the test machine as the floor.

### Method

- `cargo run --release -p kronik-fork --example replay_speed --
  [--requests N] [--rate R] [--actors A] [--workers W]` starts a node on a
  fresh data directory under `/var/tmp`, deploys the counter test guest,
  and records the reference workload open loop: N `POST
  /counter/k<i mod A>/increment` root inputs at R per second through
  `Node::ingress`, each acknowledged after its `TurnRecord` is fsynced
  (production wall time = first send to last acknowledgement). The
  reference is the open-loop row above: 200 req/s over 256 actors, here for
  60 s (12 000 requests).
- It then replays the window with the same code (an identity replay; it
  checks the diff is empty) and times, each from reading the log: isolated
  replay of every root input on W workers (default: all cores), continuous
  replay, and both (continuous on its own task next to W-1 isolated
  workers), each including the diff build. It also reports isolated
  replay without the diff and the diff build alone. A continuous or both
  run rebuilds production's store from the index for the diff, as
  `propose` does: a continuous run next to the replay since #611, a both
  run after it. The rebuild is inside the timed run.
- `scripts/acceptance-m3.sh` runs it with 12 000 requests at 200 req/s.

  Before #402, the benchmark instead took production's live store when its
  actor and kv rows matched a rebuild. That skipped the rebuild a proposal
  pays, so the continuous and both figures up to 2026-10-26 are shortcut
  figures, not production-path figures. Isolated is unaffected.

### Results (development machine, 2026-10-25)

The numbers move by a factor of up to two between runs.

| Mode, 12 000 inputs at 200 req/s (60 s window) | Replay | Speed |
| --- | --- | --- |
| Isolated, 8 workers | 1.3 to 2.4 s | 25x to 47x |
| Continuous | 1.4 to 2.6 s | 23x to 42x |
| Both | 1.9 to 3.0 s | 20x to 31x |

- Per input, one thread replays about 7 000 to 9 000 root inputs/s:
  each is a full turn (the guest runs again) plus its apply into an
  in-memory store.
- Isolated replay scales to about 1.6x on 2 workers and 1.85x on 4, and
  not beyond: 1.5 s, 0.95 s, 0.83 s and 1.03 s for 1, 2, 4 and 8 workers
  (12 000 inputs). The workers share no locks in Kronik; the likely limit is
  instance allocation and teardown in the Wasm runtime under concurrency
  (the same as production turns across actors). Not investigated yet.

### Results (VPS, 2026-10-25)

test VPS, 2 vCPU, release, `replay_speed --workers 2`. 12 000 requests
at 200 req/s, 60.01 s production window. Identity diff empty. These runs
used the shortcut: the continuous diff read production's live `state.db`
after its actor and kv rows matched a rebuilt store. Index time is building
the root and causal maps.

| Run | Isolated | Continuous | Both | Index |
| --- | --- | --- | --- | --- |
| 1 | 1.70 s, 35.3x | 2.09 s, 28.8x | 3.14 s, 19.1x | 0.06 s |
| 2 | 1.71 s, 35.1x | 2.00 s, 30.0x | 3.09 s, 19.4x | 0.05 s |

Isolated and continuous meet 20x. Both does not. The target is not lowered.
An earlier bulk `turn_index` catch-up (1.73 s / 2.26 s / 3.26 s) is not this code.

### Results (VPS, 2026-10-26, with the changes below)

test VPS, release, `replay_speed --workers 2`, 12 000 requests at
200 req/s, 60.01 s production window, identity diff empty in every run.
The load average is the 1-minute value from `uptime` before each run.

| Run | Binary | Load | Isolated | Continuous | Both |
| --- | --- | --- | --- | --- | --- |
| before | without the changes | 1.49 | 1.87 s, 32.0x | 2.30 s, 26.1x | 3.43 s, 17.5x |
| before | without the changes | 1.45 | 1.99 s, 30.2x | 2.34 s, 25.6x | 3.33 s, 18.0x |
| 1 | with the changes | 2.22 | 1.47 s, 40.9x | 2.20 s, 27.2x | 2.54 s, 23.6x |
| 2 | with the changes | 1.55 | 1.49 s, 40.4x | 2.10 s, 28.6x | 2.68 s, 22.4x |
| 3 | with the changes | 1.45 | 1.72 s, 34.8x | 2.22 s, 27.1x | 2.47 s, 24.3x |

**Both met 20x** in three consecutive runs with the benchmark shortcut;
isolated and continuous got faster too. The shortcut is gone (#402), so
these Both figures do not measure the production path.

What the profile showed:

- **Both modes were already balanced on two cores.** An instrumented run
  had the continuous task finish after 2.86 s and the one isolated worker
  after 2.88 s (running alone, continuous takes 2.2 s: the two slow each
  other down). So there was little idle core to give back; the two cores
  were simply busy for about 5.7 s.
- **Per turn, the kernel took a fifth** (perf on the development machine,
  isolated replay on one core): page faults and `madvise` from the Wasm
  pooling allocator, which zeroed 64 KiB of a reused memory slot and
  returned the rest, so every
  instance faulted its stack and heap (about 1 MiB for the counter) back
  in. SQLite took another quarter, malloc and memcpy a fifth.

What changed:

- The pooling allocator keeps up to 2 MiB of a reused linear memory
  resident and zeroes it with memset (`crates/kronik-runtime/src/engine.rs`).
  The kernel's share fell to 3%; isolated replay on the VPS went from 1.9 s
  to 1.4 to 1.7 s. Production turns gain the same; a slot keeps at most what
  its instances used resident.
- Each applied turn no longer writes the never-read `turn_actor` table,
  and a batch no longer rewrites an unchanged `config_epoch`.
- Isolated replay splits ranges for idle workers, and in both modes the
  continuous task joins once it is done. On this workload the
  two halves finish close together, so the split rarely triggers; it pays
  when continuous replay is much shorter than isolated replay.
- Measured and not kept: caching the overlay's `SAVEPOINT` and
  `ROLLBACK TO` statements made isolated replay 2.3 times slower (5.0 to
  5.6 s on the VPS); the split alone, without the memory change, left both
  at 3.38 and 3.40 s. The two statements pushed each root input's statements
  past rusqlite's 16-statement cache, the regression #611 found (below).

### Results (development machine, 2 vCPUs, 2026-11-26, production path)

#402 removed the shortcut. Each continuous and both run now rebuilds
production's store from the index before the diff, as a proposal does. The
"before" rows are `13fcca95` (main before #402); the rest are this change. The
development machine has eight vCPUs, so these runs confine the whole release
process to two of them (`taskset -c 0,1`), as the test VPS has two. 12 000
requests at 200 req/s, 60.0 s production window, both-mode diff empty in every
run. The load average is the 1-minute value from `uptime` before each run.

| Run | Binary | Load | Isolated | Continuous | Both |
| --- | --- | --- | --- | --- | --- |
| before 1 | shortcut | 1.58 | 3.75 s, 16.0x | 1.46 s, 41.2x | 3.66 s, 16.4x |
| before 2 | shortcut | 1.59 | 3.54 s, 17.0x | 1.39 s, 43.0x | 3.76 s, 16.0x |
| 1 | production path | 4.05 | 3.80 s, 15.8x | 1.56 s, 38.5x | 3.80 s, 15.8x |
| 2 | production path | 1.83 | 3.52 s, 17.1x | 1.51 s, 39.6x | 3.40 s, 17.7x |
| 3 | production path | 1.46 | 3.36 s, 17.8x | 1.58 s, 38.0x | 3.86 s, 15.6x |
| 1 | statement cache (#611) | 3.05 | 0.94 s, 63.7x | 3.70 s, 16.2x | 2.98 s, 20.1x |
| 2 | statement cache (#611) | 2.27 | 1.08 s, 55.7x | 1.61 s, 37.3x | 1.63 s, 36.8x |
| 3 | statement cache (#611) | 1.62 | 1.15 s, 52.0x | 1.98 s, 30.3x | 2.00 s, 29.9x |

The timed rebuild took 0.123 and 0.127 s in the two shortcut runs. Continuous
on the production path is 0.1 to 0.2 s above the shortcut time; Both moves
less than its run-to-run spread. Both did not meet 20x on this control before
#611, with or without the shortcut, because isolated replay had regressed
(15.8x to 17.8x here, against 34.8x to 40.9x on the 2026-10-26 test VPS).
With the statement cache of #611 (the last three rows; run 1 started right
after a build), Both is 20.1x to 36.8x on this control. The test machine's
results follow.

### Results (test machine, 2 CPUs, 2026-11-26, production path, #611)

The test VPS host is now the 4-vCPU test machine of the Machines table. As for
v0.5.0, the process runs in a scope confined to two of its CPUs and 4 GiB
(`systemd-run --scope -p AllowedCPUs=0-1 -p MemoryMax=4G replay_speed
--workers 2`), release, 12 000 requests at 200 req/s, 60.01 s production
window, diff empty in every run. "v0.1" is `ac93821c`, the code the
2026-10-26 VPS rows measured (its continuous and both runs still take the
shortcut); "main" is `3acea904`; "#611" is the statement cache.

| Run | Binary | Load | Isolated | Continuous | Both |
| --- | --- | --- | --- | --- | --- |
| 1 | v0.1 | 3.49 | 2.24 s, 26.7x | 3.64 s, 16.5x | 3.99 s, 15.0x |
| 2 | v0.1 | 1.39 | 2.16 s, 27.7x | 3.45 s, 17.4x | 4.17 s, 14.4x |
| 1 | main | 1.84 | 12.75 s, 4.7x | 4.50 s, 13.3x | 15.35 s, 3.9x |
| 2 | main | 1.35 | 13.37 s, 4.5x | 4.29 s, 14.0x | 15.19 s, 3.9x |
| 1 | #611 | 1.57 | 3.33 s, 18.0x | 4.75 s, 12.6x | 6.51 s, 9.2x |
| 2 | #611 | 1.48 | 2.72 s, 22.1x | 4.90 s, 12.2x | 5.06 s, 11.8x |
| 3 | #611 | 1.44 | 3.12 s, 19.2x | 4.92 s, 12.2x | 4.80 s, 12.5x |

Unconfined (all four CPUs, still two workers), main measured 12.1 to 13.0 s
isolated and 12.8 to 15.5 s both (3.9x to 4.7x), and #611 2.58 to 2.89 s
isolated (20.8x to 23.3x), 4.09 to 4.77 s continuous and 5.00 to 5.36 s both
(11.2x to 12.0x).

- **Isolated replay had regressed about six times.** A `git bisect` of main
  on the development machine (two cores, 4 000 requests at 1 000 req/s,
  isolated replay without the diff) went from 0.24 s at `4db45ba4` to
  0.91 s at `28546909` (the blob index, M25 slice B11), and 1.2 s at main.
  rusqlite keeps 16 prepared statements per connection, least recently used
  out. Since the blob index, applying a record runs more distinct statements
  than that, so each `prepare_cached` found its statement evicted and SQLite
  compiled the SQL again: in the profile, the parser instead of the
  statements. Isolated replay pays it twice per root input (production's
  record, then the fork turn in an overlay, with reads between); continuous
  replay's bulk apply uses fewer statements. A `state.db` connection now
  keeps 256 (`crates/kronik-store/src/db.rs`), more than the store has, and
  a test counts the statements an apply-and-overlay cycle compiles.
  Production's applier runs the same statements.
- **Both does not meet 20x on the test machine.** Continuous replay alone
  takes 4.3 to 4.9 s there (12.2x to 14.0x), and Both waits for it. v0.1,
  the code that met 20x on the 2026-10-26 VPS with the shortcut, measures
  continuous 3.45 to 3.64 s and Both 14.4x to 15.0x here: this machine is
  slower than that VPS for this workload, so the 2026-10-26 figures do not
  carry over to it. Continuous replay on the production path is 0.7 to
  1.5 s above v0.1's shortcut runs, of which about 0.25 s is the rebuild
  (v0.1 applied the window to a fresh cursor in 0.24 to 0.25 s). Both at
  20x here needs continuous replay about 1.5 times faster. The target is
  not lowered and the shortcut does not come back; #611 stays open for
  continuous replay.

### Results (development machine, 2 CPUs, 2026-11-26, continuous replay, #611)

A `perf` profile of continuous replay alone (development machine, two CPUs)
showed SQLite compiling a statement for every fork turn. Continuous replay
applies each fork turn on its own, inside a bulk replay, through
`StateDb::apply_rows`. That function asked whether `open_turns` or
`open_effects` held a row with `query_row`, which prepares its statement
outside the statement cache, so every turn compiled it again. The probe now
takes a cached statement (`crates/kronik-store/src/db/catchup.rs`), and a test counts
the statements a bulk replay compiles turn by turn. The probe dates from v0.1,
so it is not the regression since v0.1. The savepoint around each apply is
still compiled each time, as before.

`replay_speed --workers 2`, release, the whole process confined to two CPUs
(`taskset -c 0,1`), 12 000 requests at 200 req/s, 60.0 s production window,
both-mode diff empty in every run. "before" is `90ed77b9` (main with the
statement cache); "after" is this change. Each pair ran back to back. The
load is the 1-minute value before each run and includes other work on the
machine; that work disturbed "before" run 1, whose isolated replay took twice
its usual time.

| Run | Binary | Load | Isolated | Continuous | Both |
| --- | --- | --- | --- | --- | --- |
| 1 | before | 5.33 | 2.50 s, 24.0x | 3.12 s, 19.2x | 3.52 s, 17.1x |
| 1 | after | 13.00 | 1.05 s, 57.0x | 1.52 s, 39.4x | 2.43 s, 24.7x |
| 2 | before | 12.08 | 1.13 s, 53.2x | 1.78 s, 33.8x | 1.81 s, 33.1x |
| 2 | after | 5.26 | 1.12 s, 53.7x | 1.48 s, 40.6x | 1.74 s, 34.4x |
| 3 | before | 2.51 | 1.34 s, 44.8x | 1.84 s, 32.6x | 2.25 s, 26.7x |
| 3 | after | 2.98 | 1.21 s, 49.5x | 1.57 s, 38.2x | 2.20 s, 27.3x |
| 4 | before | 14.57 | 1.10 s, 54.5x | 1.66 s, 36.2x | 1.83 s, 32.8x |
| 4 | after | 6.44 | 1.02 s, 59.0x | 1.46 s, 41.0x | 1.63 s, 36.9x |
| 5 | before | 2.63 | 1.04 s, 58.0x | 1.56 s, 38.5x | 1.72 s, 34.9x |
| 5 | after | 2.19 | 1.06 s, 56.5x | 1.44 s, 41.7x | 1.81 s, 33.2x |

- **Continuous replay is faster in every pair.** Leaving out the disturbed
  run, it took 1.56 to 1.84 s before (32.6x to 38.5x) and 1.44 to 1.57 s
  after (38.2x to 41.7x), 0.12 to 0.30 s less per pair. Isolated replay does
  not use the bulk applier, and it and Both stay within their run-to-run
  spread here.
- **The test machine was not re-measured with this change.**
- **Both is bound by the two modes' work together.** Both runs continuous
  replay next to one isolated worker, and the continuous task joins the
  isolated work once it is done, so both CPUs stay busy until the end. Both
  is then about (2 × isolated + continuous) / 2, using the two-worker isolated
  time. The test machine's rows above fit this within 0.8 s: v0.1 run 2,
  (2 × 2.16 + 3.45) / 2 = 3.89 s against 4.17 s; #611 run 2, (2 × 2.72 +
  4.90) / 2 = 5.17 s against 5.06 s. 20x there means Both at 3.0 s, so
  2 × isolated + continuous at about 6 s, where #611 measured 10.3 to 11.4 s.
  Continuous replay alone 1.5 times faster would therefore not be enough, and
  isolated replay has to get faster too.

### Results (test machine, 2 CPUs, 2026-11-30, after v0.6.0, #611)

`main` at `acf85299`, after v0.6.0, in the same scope as on 2026-11-26
(`systemd-run --scope -p AllowedCPUs=0-1 -p MemoryMax=4G replay_speed
--requests 12000 --rate 200 --workers 2`), 60.00 to 60.02 s production
window, diff empty in every run. "musl" is the static build the release
makes, with musl's allocator (`cargo zigbuild --locked --release -p
kronik-fork --example replay_speed --target x86_64-unknown-linux-musl`);
"glibc" is the same with `--target x86_64-unknown-linux-gnu.2.35`, run
against the machine's glibc 2.39. Runs 1 to 3 ran back to back, and runs 4
to 6 alternate the two builds. The load is the 1-minute value before each
run.

| Run | Build | Load | Isolated | Continuous | Both |
| --- | --- | --- | --- | --- | --- |
| 1 | musl | 0.04 | 2.35 s, 25.5x | 3.95 s, 15.2x | 4.60 s, 13.0x |
| 2 | musl | 0.81 | 2.33 s, 25.7x | 3.99 s, 15.0x | 4.47 s, 13.4x |
| 3 | musl | 1.03 | 2.25 s, 26.7x | 4.09 s, 14.7x | 4.46 s, 13.4x |
| 4 | glibc | 0.00 | 2.56 s, 23.4x | 4.04 s, 14.9x | 4.56 s, 13.2x |
| 4 | musl | 0.93 | 2.26 s, 26.5x | 3.75 s, 16.0x | 4.43 s, 13.6x |
| 5 | glibc | 0.93 | 2.56 s, 23.4x | 4.23 s, 14.2x | 5.49 s, 10.9x |
| 5 | musl | 1.21 | 2.19 s, 27.4x | 3.60 s, 16.7x | 4.10 s, 14.6x |
| 6 | glibc | 0.77 | 2.61 s, 23.0x | 3.78 s, 15.9x | 4.22 s, 14.2x |
| 6 | musl | 1.02 | 2.21 s, 27.1x | 4.00 s, 15.0x | 4.19 s, 14.3x |

- **Faster than the #611 rows of 2026-11-26** (isolated 2.72 to 3.33 s,
  continuous 4.75 to 4.92 s, both 4.80 to 6.51 s): isolated and continuous
  replay with either build, and both with the musl build. Those rows do not
  record which build they ran. Among the changes since then is the probe of
  the section above, which the test machine had not been measured with.
- **musl's allocator is not the cost.** In each pair, the musl build was
  0.3 to 0.4 s faster than the glibc build in isolated replay, and the two
  are within their spread in continuous replay.
- **Both does not meet 20x on the test machine:** 13.0x to 14.6x with the
  release's build. `main` is now close to v0.1's shortcut runs on this
  machine (isolated 2.16 to 2.24 s, continuous 3.45 to 3.64 s, both 3.99 to
  4.17 s), which did not meet 20x here either. Both is still about
  (2 × isolated + continuous) / 2: 3.99 to 4.33 s for the musl runs, against
  4.10 to 4.60 s measured. 20x needs that sum at about 6.0 s, where it is
  8.0 to 8.7 s, so replay as a whole has to be about 1.3 to 1.4 times faster
  on this machine. The target is not lowered, and #611 stays open.

### Results (test and gate machines, 2 CPUs, 2026-11-30, #611 closed)

`main` at `84cf2465` against #611's change (`3c70d93c`), release musl builds,
in the scope of the section above (`systemd-run --scope -p AllowedCPUs=0-1
-p MemoryMax=4G replay_speed --requests 12000 --rate 200 --workers 2`), 60.00
or 60.01 s production window, diff empty in every run. The two builds
alternate, four rounds per machine. "gate 1" and "gate 2" are two gate
machines of the type in the Machines table. The load is the 1-minute value
before each run.

| Machine | Round | Build | Load | Isolated | Continuous | Both |
| --- | --- | --- | --- | --- | --- | --- |
| test | 1 | main | 0.83 | 2.52 s, 23.8x | 4.07 s, 14.7x | 4.72 s, 12.7x |
| test | 1 | #611 | 1.13 | 2.48 s, 24.2x | 3.83 s, 15.6x | 4.37 s, 13.7x |
| test | 2 | main | 1.20 | 2.39 s, 25.1x | 4.35 s, 13.8x | 4.75 s, 12.6x |
| test | 2 | #611 | 1.20 | 2.41 s, 24.9x | 3.68 s, 16.3x | 4.55 s, 13.2x |
| test | 3 | main | 1.36 | 2.45 s, 24.5x | 4.39 s, 13.7x | 4.51 s, 13.3x |
| test | 3 | #611 | 1.23 | 2.60 s, 23.1x | 3.83 s, 15.7x | 4.44 s, 13.5x |
| test | 4 | main | 1.22 | 2.55 s, 23.5x | 4.10 s, 14.6x | 5.30 s, 11.3x |
| test | 4 | #611 | 1.03 | 2.52 s, 23.8x | 3.52 s, 17.0x | 4.18 s, 14.3x |
| gate 1 | 1 | main | 0.53 | 0.54 s, 111.0x | 0.87 s, 69.1x | 1.09 s, 54.8x |
| gate 1 | 1 | #611 | 0.49 | 0.60 s, 99.6x | 0.80 s, 75.2x | 1.08 s, 55.4x |
| gate 1 | 2 | main | 0.59 | 0.64 s, 93.8x | 0.94 s, 63.5x | 1.09 s, 55.0x |
| gate 1 | 2 | #611 | 0.38 | 0.57 s, 105.1x | 0.82 s, 73.5x | 1.27 s, 47.2x |
| gate 1 | 3 | main | 0.57 | 0.61 s, 99.1x | 0.90 s, 67.0x | 1.10 s, 54.8x |
| gate 1 | 3 | #611 | 0.45 | 0.61 s, 99.0x | 0.78 s, 76.6x | 1.11 s, 54.1x |
| gate 1 | 4 | main | 0.27 | 0.72 s, 83.4x | 0.90 s, 66.6x | 1.20 s, 50.2x |
| gate 1 | 4 | #611 | 0.36 | 0.56 s, 106.7x | 0.76 s, 79.1x | 1.10 s, 54.3x |
| gate 2 | 1 | main | 0.36 | 0.59 s, 101.4x | 0.88 s, 67.8x | 1.12 s, 53.4x |
| gate 2 | 1 | #611 | 0.52 | 0.58 s, 103.1x | 0.81 s, 73.8x | 1.10 s, 54.3x |
| gate 2 | 2 | main | 0.45 | 0.62 s, 96.1x | 0.81 s, 74.2x | 1.08 s, 55.5x |
| gate 2 | 2 | #611 | 0.31 | 0.59 s, 101.1x | 0.71 s, 84.0x | 1.08 s, 55.5x |
| gate 2 | 3 | main | 0.30 | 0.54 s, 111.2x | 0.80 s, 75.1x | 1.06 s, 56.6x |
| gate 2 | 3 | #611 | 0.35 | 0.51 s, 117.9x | 0.69 s, 87.2x | 0.97 s, 62.1x |
| gate 2 | 4 | main | 0.32 | 0.53 s, 112.2x | 0.80 s, 75.1x | 1.02 s, 58.6x |
| gate 2 | 4 | #611 | 0.39 | 0.51 s, 118.0x | 0.73 s, 82.0x | 1.05 s, 57.2x |

- **Continuous replay is faster in every pair:** by 0.24 to 0.67 s on the
  test machine (3.52 to 3.83 s, 15.6x to 17.0x) and by 0.07 to 0.14 s on
  the gate machines. Two changes:
  - rusqlite's `Savepoint` compiles `SAVEPOINT` and `RELEASE` for every
    apply, and the overlay compiled its three statements for every root
    input. They now come from the statement cache (`CachedSavepoint` in
    `crates/kronik-store/src/db.rs`), and the statement-count tests count
    them. The cache has held 256 statements since #611's first change, so
    they no longer push the apply's statements out as on 2026-10-26.
  - A continuous-only replay is one sequential task, and production's store
    was rebuilt after it while the other CPU idled. `kronik_fork::run` and
    proposals now rebuild it on a blocking thread from the start of the
    replay (`replay::production_store_meanwhile`). Both does not: its
    isolated worker and the continuous task use both CPUs.
- **Both and isolated replay stay within their spread.** On the test machine
  Both was faster in every pair of these rounds (4.18 to 4.55 s, against
  4.51 to 5.30 s), but not in an earlier A/B of the same change (4.43 to
  4.68 s, against 4.27 to 4.79 s).
- **The target ([ADR 0167](adr/0167-replay-target-on-the-gate-machine.md)).**
  Both runs at 47.2x to 62.1x on the gate machines, so the target is met
  there. The test machine stays in this document as the floor, at 13.2x to
  14.3x.

Where the time goes, from a `perf` profile of continuous replay alone on the
test machine (an unstripped release musl build):

- Dropping each turn's instance took 29 % of the CPU, and 85 % of that
  zeroed the guest's 1 MiB stack for the next turn (I3).
- Instantiating took 13 %.
- Applying the fork turn took 26 %.

In isolated replay, the fork turn's Wasm took 44 % (dropping 21 %,
instantiating 13 %), and applying production's records took 35 %.

Measured and not kept:

- **Dropping each turn's instance on the second CPU** while the runner
  applies the turn, in continuous-only replay. Next to the rebuild it gained
  about 0.07 s on the test machine (medians, within the spread) and nothing
  on the gate machines.
- **`linear_memory_keep_resident` at 0 or 64 KiB instead of 2 MiB**, on the
  test machine (replay phase only, two rounds each):

  | Setting | Isolated | Both |
  | --- | --- | --- |
  | 2 MiB | 1.92 to 2.08 s | 3.46 to 3.56 s |
  | 0 | 2.19 to 2.26 s | 3.67 to 3.75 s |
  | 64 KiB | 2.07 to 2.23 s | 4.03 to 4.11 s |

  Continuous replay's phase ran 2.61 to 3.11 s in every setting. Less kept
  resident slowed isolated replay and Both, as ADR 0140 found.
- **Wasmtime 50's `pagemap_scan`**, which zeroes only the pages a turn wrote.
  On the development machine (Linux 6.12, two CPUs, one run each) it cut
  continuous replay's phase from 1.05 to 0.87 s and Both's from 1.32 to
  1.06 s. It
  needs Linux 6.7, and the test machine runs 5.15. It is also off by default
  upstream and changes how I3's reset works, so it stays off (ADR 0167).

### Memory cost of the resident Wasm memories

The pool has `2 × concurrency` linear memory slots per engine (one engine
per daemon; forks and replays share it, and `kronik upgrade check` built
its own of `2 × workers`; since v0.5.0 both have room for the instances a
replay's calls hold, see the operations guide's "Memory"). Each reused
slot now keeps up to 2 MiB resident instead of 64 KiB, so the worst case
on top of running instances is 128 × 2 MiB = 256 MiB at `--concurrency
64` (512 MiB at 128), 248 MiB more than before. 64 was then the default
everywhere; since [ADR 0140](adr/0140-default-concurrency-follows-the-cpus.md)
it is the default from eight CPUs, and less below them.

Measured on the test VPS (4 GB): `kronik serve` from the same tree with
64 KiB (before) and 2 MiB (after), the guest deployed, 20 s of 64 clients
on 64 actors, then 30 s of 256 clients on 256 actors (`tools/loadgen`, as
`scripts/perf-m1.sh`), VmRSS / VmHWM of the daemon:

| Guest | Before | After |
| --- | --- | --- |
| Rust counter, after deploy | 41 / 42 MiB | 43 / 43 MiB |
| Rust counter, after the 256-actor load and 10 s idle | 64 / 64 MiB | 66 / 68 MiB |
| TypeScript counter, after deploy | 334 / 479 MiB | 337 / 477 MiB |
| TypeScript counter, after the 256-actor load and 10 s idle | 428 / 600 MiB | 563 / 708 MiB |

The Rust counter's memory is about 1 MiB and few instances run at once, so
little stays resident. The TypeScript counter's turns are slower (458 and
436 req/s), more slots get used, and each keeps the full 2 MiB: 135 MiB
more. The worst case fits a 4 GB VPS; `docs/guides/operations.md` has it
for operators.

The code store's in-memory caches are a smaller term of the same kind:
until v0.6.0 every deploy kept the component bytes and the compiled
program resident for the process's lifetime, so a deploy-heavy node
with multi-MB TypeScript components lost headroom until restart. A
switch that installs new code now drops the cache entries of every hash
that is not live, bounding the caches to the live kinds; a rerun or a
fork replay that needs switched-away code reloads it from the code
directory (`crates/kronik-runtime/src/engine.rs`, #274). Dry-run code —
a proposal that was only checked, never deployed — exists only in
memory and stays cached.



## Cluster replay (M18)

This is the relative replay gate, not M32's real-time rate. Use three
separate four-vCPU Linux VPSs with at least 8 GB of memory each. Set `A`,
`B` and `C` to root SSH destinations on the same private IPv4 network.
They need synchronized clocks, systemd, Python 3, OpenSSL, a writable
executable `/var/tmp` and TCP 32206 free on loopback and reachable between
their private interfaces. Use a release build compatible with all three.

```sh
cargo build --locked --release -p kronik
python3 scripts/cluster-m18.py --binary target/release/kronik --hosts "$A" "$B" "$C"
```

The script checks distinct kernel boot IDs, forms a fresh six-shard cluster
with three voters per shard and keeps it intact for both measurements.
It uses only its own temporary directories, sockets and transient services
(6 GiB per daemon, concurrency 24). It never restarts an installed service.
The last control kills its own third daemon. Cleanup runs on exit, including
a failed check.

The recording mixes messaging, calls, recorded HTTP and CPU-bound Wasm.
A held HTTP request blocks a receiver. The fork starts after the send but
before its delivery and excludes the open fetch. Two senders then write
different values to the same receiver, in the opposite order at receipt.
The script checks the send and receive histories, replies, cut positions,
final values and the upstream's single request. Twelve rounds each run
`spin` (85 million iterations) and overwrite `last` on one actor per
member, in three independent replay groups. This is a compute-heavy
workload with parallelism, not a prediction for one connected shard group.

For the unchanged fork, time the complete `replay` CLI request and response
over an established SSH connection, including both modes, comparison and
persistence. Exclude recording, evidence inspection and policy checks.
Warm up once at each width, then measure 1/3, 3/1, 1/3 participating members
in that order. Divide the median of the three one-member wall times by
the median of the three three-member times; below 2.5 fails. No outliers
are removed. Only `--threads` changes within a comparison. The same saved
window, fork ID, binary, code and 100% sample keep the sampling inputs fixed.
Pass the final shard-0 probe's LSN as `--to` every time: otherwise replay's
own audit records would move the end of the next comparison.

Every run checks worker completion counts, coverage of every shard and
the entire saved `diff.json` byte string and reported BLAKE3 hash against
the first one-member result for that mode and code. Unchanged isolated,
continuous and combined replay must have no behavior change. A broken
read on shard 5 must be denied, and two changed deliveries between nonzero
shards must require approval. A separate `propose --mode both --sample 50%`
must report both changed sends in its saved diff, require approval and
verify every shard through the end of the window. A further read after
approval must prevent promotion even with shard 0 idle. Losing a worker
during replay must leave the previous evidence untouched. None of these
checks alone accepts M18.

### Three-VPS result (2026-12-21, #2206)

The v0.7.0-dev release build (Wasmtime 50.0.5) passed on three separate
Linux x86-64 VPSs with four shared vCPUs and 8 GB RAM each. The coordinator
(Skylake class) also did the one-member replay; the other two were EPYC
Genoa class. The machines and resource limits stayed fixed. The difference
in CPU models, shared CPU time and network latency limit how far the ratio
generalizes.

| Participating members | Warm-up (s) | Pair 1 (s) | Pair 2 (s) | Pair 3 (s) | Median (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 22.059477 | 22.684299 | 22.435225 | 21.823956 | 22.435225 |
| 3 | 7.711206 | 7.536151 | 7.607941 | 7.807122 | 7.607941 |

**2.948922×**. Both widths replayed all 81 roots and 87 turns over the
same cut, `[31, 11, 11, 11, 10, 11]` through `[57, 19, 47, 13, 34, 13]`
in shard order. The inherited delivery accounts for the extra isolated
tree. Worker completion logs showed 82 trees and six continuous shards
on the coordinator alone, versus 28/27/27 trees and 2/3/1 shards on the
three members. The receiver ended with `last=2`, not `1`; the changed
interaction produced `3`. Only the recording contacted the upstream.

| Code and mode | Identical bytes | BLAKE3 of both files |
| --- | ---: | --- |
| Unchanged, isolated | 3,930 | `c70063f57f8a74f7bfb226326627c2b763d155118d0ba44aee7a8c5f020acb66` |
| Unchanged, continuous | 3,932 | `3e5d853f54f069a087fd4f0e4a485681fe7eba81df50fd8fc1e6ed6a295925b7` |
| Unchanged, both | 3,926 | `222378d1e5f4438655bf8905c22b9d6313cc34935008817522003d625e52bf0c` |
| Broken read, both | 4,416 | `83704a76020f6c8f43dfd26c8285d0a975069e41073730afc709ff0d45d096f0` |
| Changed delivery, both | 9,409 | `898d46fd450590c2f7383ad2ca625b1aa29c8aea7359a94e8c2264a841caee17` |

All unchanged diffs were empty of behavior changes. The two changed
cases produced `deny` and `require_approval` respectively. A new read on
shard 5 turned an approved proposal into `POLICY_DENIED` with a different
hash and no deployment. Killing the third worker during replay returned
`UNAVAILABLE`; neither the saved diff nor its coverage advanced. The hashes
above compare participants within this recording, not different recordings.

## Startup after a crash (M6)

The build brief: "start with 1 GB of log after the latest snapshot: under 30
seconds" (docs/design/m6-storage.md §9).

### Snapshot apply-lock hold

`Store::snapshot_to` holds the apply lock for ingress expiry, the SQL
actor list and the first read of `state.db`, not for the file copies or
hashing. `a_writer_and_an_erasure_finish_during_the_state_backup` pauses
SQLite between backup steps until another thread has applied both a
turn and an erasure. It checks the original cut and the next snapshot.
`a_snapshot_of_two_hundred_sql_actors_copies_state_once_under_writes`
in `crates/kronik-store/src/snapshot.rs` commits a SQL turn on another
thread at every actor step, in reverse actor order. It checks the copy
count and the restored hash at the original LSN. The actor backup and
hash paths assert that they run outside the apply lock. Wall-clock
`snapshot_ms` from `scripts/benchmark-single-node.py` still measures the public CLI path on a
small fixture only.

### Integrity apply-lock hold

`GET /v1/integrity` does not hold the apply lock across the state hash or
an actor-database copy (ADR 0153). It hashes a private copy taken while
the apply epoch is even, and resumes the log hash from the last LSN hashed
in this process. `state_hash_does_not_hold_the_apply_lock_across_the_hash`
fails if that hash holds the lock across a pause another thread is waiting
on. The log-hash check is
`integrity_log_hash_resumes_instead_of_scanning_from_lsn_1`.

Since v0.4.0 a start also certifies the secret inventory before it serves
([ADR 0108](adr/0108-durable-secret-coverage-watermark.md)); the results
below were measured before that. The certification runs after the replay,
not alongside it, and reads the log appended since the coverage watermark,
or the whole retained log when there is none: on the first start after an
upgrade from v0.4.0, after a restore, or when retention cut the log below
the watermark. Measured on 135 996 records in 5 segments (68 MB in the
first) without a watermark: 1.8 to 3.0 s, 1.05 to 1.93 s of CPU for the
whole start, and a peak resident set of 91 MiB against 26 MiB with a
watermark, at a load average of 41 to 44. That is about 10 us of CPU per
record, the decode speed of the results below. It decodes up to 4 segments
at a time, so its transient memory is at most 4 segments (256 MiB at the
default 64 MiB). With 1 GiB of log it took 1 to 4 s on four vCPUs, about a
sixth of the replay of the same log:
[the first certification](#the-first-certification-vps-2026-12-04) below.
The estimate that stood here, 24 to 43 s of CPU at 3 million records, took
the CPU time of whole starts on a loaded machine for the scan's, and was
far too high.

### Method

`cargo run --release -p kronik-sched --example startup_speed -- [--gib 1.0]
[--secrets 1000] [--apply-batch N] [--reuse] [--read-only]`:

1. It deploys the counter, sets `--secrets` secret versions over at most 100
   names (from 2026-12-04; earlier runs set none), takes a snapshot, copies
   `state.db` as it was at the snapshot, then writes counter turns (HTTP
   root inputs over 4 096 actors, 64 concurrent turns) until the log after
   the snapshot holds 1 GiB, and drops the runtime, as a crash would.
2. It times `start_local` until it returns, which is after replay and the
   secret certification, when the node serves. This runs twice: without
   `state.db` and `sql/` (the start installs the snapshot, then replays
   everything after it), and with `state.db` as it was at the snapshot (a
   crash with 1 GiB unapplied).
3. With the log applied to its end, so that nothing is replayed, it times a
   start with the secret-coverage watermark and one without it (from
   2026-12-04). The second certifies the whole retained log before it
   serves, as after a restore; the difference is the first certification.
4. `--read-only` times reading and decoding the same records without
   applying them. `--reuse` measures an existing directory again, for
   example with another `--apply-batch`, the size of the batches that
   startup replay applies in one transaction (`NodeConfig.apply_batch`).

### Results (development machine, 2026-10-26)

The log after the snapshot: 3 072 001 records, 1.00 GiB, about 350 bytes
per counter turn record. Absolute times are pessimistic; the ratios between
rows hold.

| | 0.1 GiB | 1 GiB |
| --- | --- | --- |
| Reading and decoding only | 3.6 s (87 000 records/s) | 30.6 s (100 000 records/s) |
| Start, `apply_batch` 512 (default), without `state.db` | 19.3 s | 445.5 s |
| Start, `apply_batch` 512, `state.db` at the snapshot | 19.1 s | 361.1 s |
| Start, `apply_batch` 8 192 | 9.1 to 9.7 s | |
| Start, `apply_batch` 65 536, without `state.db` | 7.2 s | 140.4 s |
| Start, `apply_batch` 65 536, `state.db` at the snapshot | 6.8 s | 145.9 s |

**The target is not met: 140 s at best against 30 s.** What the numbers
show:

- **Reading alone takes the whole budget.** At 100 000 records/s, decoding
  1 GiB of records (protobuf, one allocation per field) takes about 30 s.
  CRC checking and reading the 64 MiB segments are a small part of it.
  Reading and applying run one after the other: the reader decodes a
  segment, then the batch is applied inside its callback.
- **Applying gets slower as the state grows**: about 23 µs per record at
  0.1 GiB and 36 µs at 1 GiB with batches of 65 536. Every record inserts
  into two indexes at scattered places, `trees` (keyed by the random root
  id of the causal tree) and `turn_index_actor` (one hot spot per actor),
  so each commit writes many separate pages to the WAL. A 256 MiB SQLite
  page cache made no difference, since the OS page cache already holds the
  file.
- **Batch size is the cheap lever**: 512 records per transaction is right
  for the live applier (latency) but costs startup 2.5 to 3 times more
  than 65 536.

Changes that would close the gap, for the store and the scheduler (all
four are in the code now; the VPS results below say how):

1. Startup replay applies in batches of about 65 536 records (or 32 MiB),
   separately from the live applier's `apply_batch`: 361 s to 146 s
   measured.
2. Reading the next segment overlaps applying the previous batch, so a
   start takes about the longer of the two, not their sum: about 30 s
   less.
3. Segments are decoded in parallel (a segment's entries split over the
   blocking pool), so reading no longer takes the whole budget on 8 vCPUs.
4. The derived indexes are built in bulk during long replays, for example
   by inserting each batch's `trees` rows in sorted order, or by
   rebuilding the indexes after replay, instead of scattered inserts per
   record.

### Results (VPS, 2026-10-25, prepared-insert catch-up)

test VPS, release, `startup_speed --reuse`, 1.00 GiB log, `state.db`
removed. File catch-up inserts each `turn_index` row with a prepared
statement and builds the `(kind, key, lsn)` index when the replay finishes.

| Run | Without `state.db` |
| --- | --- |
| best | 30.8 s |
| typical | 31–32 s |
| confirmation | 32.81 s |

**The 30 s target is not met.**

Buffering `turn_index` and loading it in one transaction was slower
(37.33 s, 33.48 s, 33.30 s) and is not this code.

### Results (VPS, 2026-10-26, streamed catch-up)

test VPS, release, `startup_speed --gib 1.0 --reuse` on a log this
tool wrote the same day (3 002 369 records, 1.00 GiB after the snapshot).
Three consecutive runs; the load average is the 1-minute value from
`uptime` right before each run.

| Run | Load | Without `state.db` | `state.db` at the snapshot |
| --- | --- | --- | --- |
| before | 1.54 | 32.73 s | 30.66 s |
| before | 2.03 | 32.95 s | 33.82 s |
| 1 | 0.07 | 19.71 s | 17.19 s |
| 2 | 1.18 | 18.84 s | 16.85 s |
| 3 | 1.61 | 19.43 s | 16.94 s |
| 1, later build | 0.00 | 20.09 s | 16.76 s |
| 2, later build | 1.13 | 18.76 s | 16.70 s |
| 3, later build | 1.75 | 19.01 s | 16.92 s |

**The 30 s target is met.** (The load average before runs 2 and 3 is the
previous run's own work.) The later-build rows include the crash marker, the
actor index on every node and the default page size (below); later commits
do not change startup replay.

What the profile showed (perf on the development machine pinned to two
cores, then timers in an instrumented VPS build):

- **The apply thread set the pace, not decoding.** In a 20.4 s replay it
  spent 9.7 s applying, 4.4 s freeing the decoded records (allocated on
  the decode thread, freed on the apply thread) and about 1.3 s moving
  them (a `Committed` is 1 KiB) into batches, and waited 5 s for decode.
  Applying ran three prepared-statement cache lookups per record (two
  DELETEs on the empty `open_turns` and `open_effects`, the `turn_index`
  insert) and cloned keys into hash maps.
- **Decoding a segment into a vector touched fresh memory every time.** A
  segment decoded into 190 000 records holds about 200 MiB; on the
  development machine a quarter of decode time was the kernel faulting pages
  in, and on the VPS a cold segment decoded in 1.1 s against 0.7 s warm.
- **The rebuild after replay took 8.5 to 10 s**: `CREATE INDEX
  turn_index_actor` sorted in memory on one thread (5.6 to 9.2 s), and the
  `trees` build sorted 3 million strings through pointers (3 to 4 s),
  inserted them into a scratch table and copied them with a decoding
  `INSERT ... SELECT` (1.2 to 2.6 s).

What changed:

- A decode task streams its segment's records into `CatchupRows`
  (kronik-store) and drops each record as soon as it is added, so the heap
  stays small and warm and nothing is freed on the apply thread. The apply
  thread only writes the prepared rows, one transaction per segment, with
  `applied_lsn` and `time_hwm` in it. A segment with any record that is
  not a simple HTTP turn (or turn begin) is applied record by record as
  before. Every core decodes: two segments are in flight on two cores.
- `trees` rows are sorted by an 8-byte prefix, the scratch table has the
  final shape (so the copy is SQLite's row transfer) and lives beside
  `state.db` instead of `/dev/shm`, and `CREATE INDEX` runs with
  `temp_store = FILE` so its sorter spills runs and sorts them on worker
  threads (4.6 to 5.0 s against 6.4 to 7.3 s in memory, A/B on the VPS).

With these, a 1 GiB start on the VPS is about 11.5 s of replay (the apply
thread busy about 7 s) plus 6 to 7 s of rebuild.

**`state.db` keeps SQLite's default page size.** The bulk replay used to
rebuild `state.db` with 64 KiB pages first (a `VACUUM`), which stayed for
the node's life and would have changed what the live applier writes per
commit. Measured on the VPS on 2026-10-26, `KRONIK_STARTUP_ONCE=1
startup_speed --reuse`, alternating binaries: 20.65, 21.00 and 19.88 s with
64 KiB pages, 20.53, 20.70 and 19.41 s without (load average 0.1 to 1.8).
The larger page bought nothing once `trees` is copied with SQLite's row
transfer, so the replay no longer changes the page size.

**A crash during the replay** (journaling is off) cannot leave a torn or
double-counted `state.db` behind: the replay keeps a marker file beside it,
fsynced before journaling goes off and removed after `state.db` is fsynced
at the end; a start that finds the marker discards `state.db` and rebuilds
it from the snapshot and the log. The final fsync is part of the times
above (about 1 s more than with the streamed catch-up alone).

### The first certification (VPS, 2026-12-04)

A start without a valid secret-coverage watermark certifies the whole
retained log before it serves
([ADR 0108](adr/0108-durable-secret-coverage-watermark.md), amendment of
2026-12-04). `startup_speed --gib 1.0 --secrets 1000`, a release build, then
`--reuse` twice, on two VPSs with four vCPUs and 8 GB each, one with Intel
Xeon (Skylake) cores and one with AMD EPYC (Genoa) cores, and nothing else
running (load average 0.5 to 2.1 before a run, the previous run's own work).
The log: 1,000 secret versions over 100 names, the snapshot, then 1.00 GiB of
counter turn records, 2,971,603 and 2,975,699 records in all. Seconds until
the node serves, in the order of the runs:

| Start | Xeon | EPYC |
| --- | --- | --- |
| Without `state.db` (the snapshot is installed) | 24.48, 23.28, 23.29 | 8.41, 7.33, 7.80 |
| `state.db` at the snapshot (a crash) | 21.41, 20.51, 21.07 | 6.23, 6.24, 6.54 |
| Nothing to replay, with the watermark | 1.13, 1.30, 0.94 | 0.19, 0.19, 0.18 |
| Nothing to replay, without the watermark | 5.16, 5.21, 4.87 | 1.20, 1.18, 1.15 |
| **The first certification** (the difference) | **4.03, 3.91, 3.94** | **1.01, 1.00, 0.96** |

- **The node's own log agrees.** In the two `--reuse` runs, with the tool
  built to print the `secret inventory certified` line, the start without
  the watermark read `from=1 through=2971603 records=2971603` in 4,115 and
  3,870 ms on the Xeon, and all 2,975,699 records in 989 and 969 ms on the
  EPYC. Every start with the watermark read no record (`records=0`), in 30
  to 42 ms and 7 to 9 ms, the check of the 1,000 values included.
- **About a sixth of the replay.** The scan decodes up to four segments at
  once: 1.3 µs a record on the Xeon and 0.33 µs on the EPYC, so about 4 s
  and 1 s per GiB of retained log, against 21 to 24 s and 6 to 8 s for the
  replay of the same log. It grows with the whole retained log, not with the
  log after the snapshot.
- **What the log lacks.** Counter turns cite no secret and carry no sealed
  request. The scan opens every sealed request of an effect that can carry a
  secret (ADR 0108, item 8), so in privacy mode each such request costs an
  unseal more; that was not measured.
- **A start that cannot certify scanned 50 times.** Before 2026-12-04 a
  start retried a failed certification up to 49 times, and a certification
  refused after its scan, as on a node that cannot certify, read the whole
  retained log each time: by the times above, about 200 s for 1 GiB on the
  Xeon. Now it reads it once and leaves the retries to the secret cycle.


## Privacy mode overhead (M8)

The build brief: "The `off` mode has no measurable overhead compared to M6.
Measure and document" (docs/design/m8-privacy.md §13).

### Method

`NICE=-10 scripts/bench-privacy.sh BASE NEW [RUNS] [SECONDS]` builds both
commits in release mode and measures them alternately: per run, BASE, then
NEW in `off` mode, then NEW in `on` mode, each on a fresh data directory
with `privacy.subject_from = "header:x-user-id"`. Three workloads, 2 s
warm-up and 10 s measured each, through `tools/loadgen`:

- **counter**: the gateway, `POST /counter/k<key>/increment`, 64 keys, 16
  clients; requests for even keys carry the header, so half the turns have
  a subject.
- **send**: the API over TCP with a bearer token, `POST
  /v1/actors/counter/s<key>/messages` with a `subject`, 64 keys, 16 clients.
- **notes**: the gateway, `POST /notes/n<key>` with a body, 16 keys, 16
  clients, all with the header: every turn writes an SQL row with
  `_subject`, so the log holds one changeset per subject.

Besides throughput and latency the script reports the daemon's CPU time
(user + system from `/proc`) per log record and the log bytes per record.
"No measurable overhead" means that for throughput, p99 and CPU per record
the difference is under 2 standard deviations or under 3 %.

### Results (development machine, 2026-10-25)

BASE is the development tree of 2026-10-25 just before M8's sealing. NEW is
BASE with only the M8 changes on top: sealing, unsealing, erasure and
`--no-pii` forks, a fix of the OpenAPI document, the recovery of an erasure
without its record, and the change that keeps `off` mode free of copies. 5
runs, niceness -10, on a loaded development machine:

| Workload | Build | turns/s | p50 ms | p99 ms | CPU µs/record | log B/record |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| counter | base | 1 717 ± 185 | 8.0 ± 0.7 | 29.5 ± 8.6 | 627 ± 224 | 425 |
| counter | off | 1 782 ± 139 | 7.7 ± 0.9 | 27.5 ± 4.2 | 479 ± 174 | 425 |
| counter | on | 1 831 ± 342 | 7.7 ± 1.4 | 27.1 ± 11.1 | 532 ± 94 | 562 |
| send | base | 1 805 ± 418 | 7.8 ± 1.3 | 29.0 ± 9.5 | 520 ± 103 | 407 |
| send | off | 1 842 ± 337 | 7.5 ± 1.1 | 28.6 ± 9.4 | 525 ± 146 | 407 |
| send | on | 1 688 ± 176 | 7.9 ± 0.6 | 30.6 ± 7.3 | 612 ± 158 | 547 |
| notes | base | 1 018 ± 211 | 14.2 ± 2.9 | 45.8 ± 10.7 | 971 ± 84 | 484 |
| notes | off | 1 217 ± 176 | 11.8 ± 1.6 | 37.8 ± 10.9 | 1 097 ± 188 | 484 |
| notes | on | 1 150 ± 311 | 12.6 ± 2.7 | 46.5 ± 34.3 | 1 374 ± 334 | 759 |

- **`off` against M6: no measurable overhead.** Every difference is within
  the run-to-run noise: throughput +2 % to +20 %, p99 -18 % to -2 %, CPU per
  record -24 % to +13 %, against standard deviations of 8 % to 36 %. The
  log is byte for byte the same size. On a machine this busy the bound is
  loose; the quiet test VPS should narrow it (owed).
- **Why off costs nothing, by construction.** `off` adds no encryption, no
  key lookup, no copy and no allocation per turn: one relaxed atomic load
  per appended record (`Node::seal`), a walk over the input's few values
  looking for a sealed one, an integer column written and read with each
  state value (`kv.sealed`), and the subject tag on fetch and call effect
  records. A guest's state read moves the stored bytes out as before M8,
  and plain SQL changesets are applied as before.
- **`on` costs log size more than time.** Each sealed value carries a key
  version, a 24-byte nonce and a 16-byte tag: +32 % log bytes per record
  for counter, +34 % for send, +57 % for notes (every tagged value of a turn
  is sealed: the header, the body and the changeset). Throughput stayed
  within the noise; CPU per record rose by up to 42 %, for notes (1 374 ±
  334 µs against 971 ± 84).

## Streaming bodies and blobs (M25)

The build brief: a 300 MB upload, a 40 MB fetched document and a 1 GB
response pass through a node with constant memory
(docs/design/m25-streaming-bodies.md §17).

### Method

`crates/kronik/tests/blobs_streaming.rs` runs a real `kronik serve` with
the test guest `media`. Memory is the daemon's
peak RSS (`VmHWM` in `/proc/<pid>/status`) after a warm-up request of 2 MiB:
for two sizes a factor of ten apart, each must grow it by at most the blob
threshold (1 MiB) + 48 MiB, and both by the same amount within 16 MiB. The
upload is streamed by the client and answered with its blob's identity,
checked against the client's BLAKE3; the fetch is a generated PDF served by
a local server, replayed by a fork in both modes with no difference and no
second request; the response is a fetched document answered as the
response, streamed and hashed by the client. `cargo test` runs CI's sizes;
`scripts/acceptance-m25.sh` runs the VPS's (`--confine`: two CPUs and
4 GiB, as the VPS).

### Results (development machine, 2026-11-14, CI sizes, debug build)

| What | Sizes | Peak RSS growth |
| --- | --- | --- |
| Upload | 8 MB, 80 MB | +1.6 MiB, +7.5 MiB |
| Fetch | 4 MB, 40 MB | +4.7 MiB, +7.4 MiB |
| Response | 12 MB, 120 MB | +3.1 MiB, +5.2 MiB |

The four tests took 17 s together.

### Results (VPS sizes, 2026-11-14)

The test VPS's sizes (`KRONIK_M25_FULL=1`), on the development machine
(debug build) and on the test machine (4 vCPU, 7 GiB; the daemon confined to
two CPUs and 4 GiB as on the 2-vCPU VPS, the client on the other two). The
test machine ran the release's static musl build, with musl's allocator, of
the M25 work based on `main` at `f725254a` (`cargo zigbuild --locked --release -p
kronik --target x86_64-unknown-linux-musl --config 'profile.release.strip =
"symbols"'`, the pins of `scripts/install-zig.sh`; SHA-256
`d15e3efa031cbe33de72f290c0ac030e79fbe5d408927dc05ca905133a42bdd1`), at 19:01
UTC:

| What | Sizes | Development machine | Test machine |
| --- | --- | --- | --- |
| Upload | 30 MB, 300 MB | +1.5 MiB, +4.2 MiB | +1.6 MiB, +1.6 MiB |
| Fetch | 4 MB, 40 MB | +3.9 MiB, +6.4 MiB | +0.4 MiB, +0.4 MiB |
| Response | 100 MB, 1 GB | +1.5 MiB, +5.3 MiB | +1.4 MiB, +1.4 MiB |

All four tests passed, in 34 s and 28 s. A gigabyte streamed through one
frame at a time: the peak grew no more than for 100 MB. An earlier run on
the test machine with a glibc 2.35 build of the same work grew the peak by
at most 2.9 MiB.

### Results with v0.6.0's candidate (2026-11-29)

The VPS sizes on the test machine, with everything confined to two CPUs and
4 GiB as `scripts/acceptance-m25.sh --confine` does. The daemon was a
`0.6.0-dev` candidate built as the release builds it (`main` at `1d86959f`,
SHA-256 `c833fa0f1b1983d26d1b2feda92039779f4364ee41b058183f1d7b14c44d03ef`),
and the test binary was built for musl from `main` with #994. In two runs
all four tests passed, in 33 s each. The larger size of each grew the peak
RSS by:

| What | Size | Run 1 | Run 2 |
| --- | --- | ---: | ---: |
| Upload | 300 MB | +0.5 MiB | +0.6 MiB |
| Fetch | 40 MB | +0.3 MiB | +0.3 MiB |
| Response | 1 GB | +0.2 MiB | +1.0 MiB |

Before #994 the 1 GB response failed on this machine with the v0.5.0
release binary and with the candidate. The test's media actor fetches the
gigabyte in one effect, which on two CPUs takes about the default 10 s
`effect_timeout`, so the fetch ended with `timeout`. With everything
confined, both binaries failed three runs of three. With only the daemon
confined and the client on the other two CPUs, v0.5.0 failed one run of
two and the candidate none. The criterion is memory, not speed, so the
test now gives that actor 600 s.

## Nightly checks (Definition of done)

The Definition of done asks for a crash test of 1 000 `kill -9` cycles and
for DST over 10 000 seeds plus a long run of at least 1 000 000 steps,
all without violations. `.github/workflows/nightly.yml` is started by hand
and runs these checks, the retention crash test, the runbook drills and the
acceptance scripts at the end of the list with the commands below. It does not run on a schedule.

### Method

The crash, retention and runbook drills check that the daemon is still
running before sending `SIGKILL` and that the operating system reports
`SIGKILL` as the cause of death. An early exit or a different termination
status fails the drill before restart, even if the state would recover.

- **Crash test:** the `chaos` job runs `python3 scripts/chaos.py [--cycles N] [--dir DIR]`.
  The defaults are 1 000 cycles in `/var/tmp/kronik-chaos`, on a real disk.
  - Each cycle, 12 clients send 40 to 200 HTTP requests with an
    `Idempotency-Key`, and retry them until acknowledged. The requests go to
    four counters and four `notes` actors (SQL).
  - It also sends one to four pairs of `fetch` messages to a local target:
    one to an unsafe grant and one to an idempotency-keyed grant. 30% of the
    target's answers are slow.
  - The daemon is killed at a random moment and restarted.
  - After every restart it checks:
    - no acknowledged turn is lost or applied twice;
    - every acknowledgement has a nonempty `Kronik-Turn-Id`. Retrying a
      request with the same `Idempotency-Key` returns the same answer and turn id;
    - the first turn after the restart is later in logical time than every
      turn in the recovered log;
    - no unsafe request is sent twice;
    - each unsafe turn that ends `EFFECT_OUTCOME_UNKNOWN` has exactly one
      dead letter with the same turn id, actor and error code, and there are
      no other letters. The test reads every page after each restart.
      `unsafe_dead_letters` counts the verified letters once across all cycles;
    - every keyed delivery carries an `Idempotency-Key` of 64 lowercase
      hexadecimal digits. Retries must repeat both the key and the body.
  - Both targets must receive at least one request over the run.
    `unsafe_reached_target` and `keyed_reached_target` count effects seen
    by the target, not messages attempted or individual retries. A run of
    1 000 cycles or more fails unless it verifies at least one unsafe
    `EFFECT_OUTCOME_UNKNOWN` dead letter and observes at least one keyed
    retry. A shorter run that reaches both targets but misses either
    recovery path finishes the remaining checks and exits non-zero. Its
    JSON `effect_coverage` says `not exercised` and names the missing
    paths instead of reporting `complete`.
  - Every 50 cycles and at the end, the recovered state (`state.db` and every
    SQL database) must equal the state rebuilt from the log alone.
  - At the end, the identity replay since setup must give an empty diff
    with no divergent turns. `root_inputs` must be positive and at least
    `acknowledged`: probes and effect messages can add roots beyond the
    acknowledged HTTP requests. `replayed` must equal `root_inputs`.
    With `--skip-identity-replay`, the JSON report shows
    `"identity_replay": {"skipped": true}` instead of replay counts.
  - In each privacy cycle (`--privacy-cycles`, 2 by default), one actor
    sends two distinct requests for two subjects. The test checks the
    target's receipts, the echoed replies and both turns before erasing
    one subject and killing the daemon. After each restart, including one
    without the coverage watermark and one rebuilt from the log alone,
    history must show every successful fetch without its sealed request.
    `GET /v1/turns/{id}` with `pii:read` must show `[erased]` for the
    erased input and reply and the original values for the retained pair,
    in both text and base64. The test checks the rebuilt daemon before
    restoring the original databases and compares both states as above.
  - The details are in `scripts/chaos.py`.
- **Crash test under retention:** the `chaos-retention` job runs
  `scripts/chaos-retention.py --bin PATH --dir WORKDIR [--cycles 60]` with the
  release binary. `chaos.py` keeps every actor busy and the log
  whole, so it cannot meet an actor with an SQL database that has not changed
  for longer than `[retention] history`. This script runs the daemon with a
  history of 4 s, 1 s segments and a snapshot every second, writes a dozen
  `notes` actors once and never again, and kills the daemon with `SIGKILL`
  under counter load. After every restart the daemon must be healthy, every
  idle actor must still have its one row, and the log's first LSN must not go
  down. The run needs at least one idle actor (`--idle`) and one successful
  counter increment. The script reads the first retained segment's LSN before
  restarting. At the last crash it must satisfy
  `log_first_lsn_at_crash > last_idle_lsn + 1`. If the log still includes
  the record immediately after the last idle write, recovery can replay
  from that write and the run has not tested the gap. A start that
  stops at the log's start (`STORAGE_CORRUPT: state is at lsn N, but the log
  starts at M`) is a violation. So is a read that answers 503
  `SECRET_UNAVAILABLE`, as in `chaos.py`; `--read-retry-budget SECONDS` lets
  a run against an older release retry it that long and counts the retries.
  About three minutes for 60 cycles.
- **DST:** the `dst-seeds` and `dst-relay-ts` jobs run
  `scripts/dst.sh [SEEDS] [JOBS] [harness options]`; it drives kronik-sim's
  harness over a range of seeds, split across processes. `SEEDS` is `A..B`
  with A < B, and the harness's `--seeds` refuses an empty range too. The
  script fails unless the shards report every seed of the range and a run
  of each seed in each of their scenarios, so a shard that ran fewer seeds
  or runs than it was given fails the run (#1960).
  - `--twice` runs every seed twice and compares the traces.
  - `--scenario wasi-http`, part of the default, is the effects workload
    through `wasi:http` (ADR 0070). It replays every run's log.
  - `--scenario connections` replays every tenth seed, or every seed with
    `--identity-replay`. For both this workload and `wasi-http`, isolated
    and continuous replay must each verify every recorded root and turn
    through the final applied LSN. No roots, skipped inputs, masked or
    unverifiable turns, non-exact HTTP answers and modeled `send-now`
    answers all fail the check, even if the diff reports no change.
  - `--scenario sql` writes to two `notes` actors. Each seed crashes twice:
    first `state.db` is ahead of both actors' applied LSNs, then behind both.
    Each database survives at a different commit at or after the
    simulated checkpoint. On each restart the rows must contain every
    acknowledged note exactly once and the state must match a clean rebuild
    from the surviving log. This tests recovery, not SQLite's WAL durability.
  - With `--scenario webhook` and
    `KRONIK_DST_RELAY=examples/dist/webhook-relay-ts.wasm`, the webhook
    workload uses the TypeScript relay.
  - `dst-seeds` explicitly runs `--scenario allocator` (secret version
    allocation under crashes) and `--scenario secret-outage` (turns while a
    backend hangs), each with `--twice` over 10,000 seeds.
  - `--scenario blobs` is the blob workload (M26 §14).
  - `KRONIK_DST_TRACE=1` prints every line of a seed's trace as it happens.
- **DST mutation suite:** the `dst-seeds` job also runs
  `cargo test --release -p kronik-sim --test dst -- --mutants --seeds 0..1000`
  ([ADR 0004](adr/0004-deterministic-simulation.md), §7). It plants each
  deliberate bug in turn and fails when no seed reports the violation that
  must catch it. `--mutation NAME --expect-violation TEXT` runs one of them;
  `--mutation` without a name lists them.
- **Cluster simulations:** the `cluster-sim` job runs
  `scripts/cluster-sim.sh 0..1000`, and the `dst` step of `scripts/ci.sh`
  runs it over seeds 0..200. It runs kronik-sim's `tests/cluster.rs` (Raft
  groups on simulated disks), `tests/shards.rs` and
  `tests/shard_connections.rs` over a range of seeds, split across
  processes. `KRONIK_SIM_SEEDS=A..B` gives one of them a range and
  `KRONIK_SIM_SEED=N` one seed. The script refuses an empty range and fails
  unless each of the three simulations reports every seed of it, so a
  simulation that a filter or a rename leaves out fails the run (#1960).
  The planted bug makes a replica answer an append before its fsync.
  One of the first 16 seeds of `tests/cluster.rs` must identify an acknowledged
  LSN whose entry is missing or different in the recovered logs. Too few
  acknowledgements, a timeout or disagreement between replicas cannot
  satisfy this check. Each `tests/shards.rs` seed
  also checks compensated calls across power loss, both when the callee
  committed but its answer was lost and when the request arrived after a
  “not run” receipt. With the callee answering before fsync, a planted-bug
  test must catch a delayed call running despite that receipt.
- **DST long run:** the `dst-long` job runs
  `cargo test --release -p kronik-sim --test dst -- --long 1000000 --twice`.
  This runs the counter workload as one run of at least 1 000 000 executor
  steps, with a crash about every 0.3 to 1 s of virtual time.
- **Runbook drills:** the `runbook-drills` job runs
  `scripts/runbook-drills.py --binary PATH --counter tests/guests/counter.wasm
  --notes tests/guests/notes.wasm --revision REVISION --workdir WORKDIR
  --port PORT` with the release binary. It follows the
  [backup](https://github.com/G-man3207/Kronik/wiki/Backup) and [restore](https://github.com/G-man3207/Kronik/wiki/Restore) procedures
  on a disposable fixture: known key-value and SQL state, a `SIGKILL` and
  restart, a dummy key-backed secret and reader-token rotation (the old token
  must be refused), a snapshot shipped to a same-host `file://` bucket,
  refusal of a wrong master key, and a restore alongside the running source.
  With the source as the default, the drill checks the recovered node's
  state, log through the source's applied LSN, next `restore` audit event,
  gateway reads and identity replay in both modes. After it stops only the
  recovered node, the recovery socket must fail while the default still
  answers for the source. It writes `WORKDIR/proof.json`, which the job
  keeps as an artifact. The file target proves the format flow, not
  off-host availability, cross-node revocation or cluster node loss;
  the proof records those limits.
- **A lost source and an S3 bucket:** the same job then runs
  `scripts/s3.sh demo/vps-restore.sh WORKDIR`: a node ships to moto's S3
  server, is killed and deleted, and a second directory of the runner
  restores it from the bucket with the master key that was kept. The state
  hash, the log through the source's applied LSN with one `restore` audit
  event after it, and reads of the history that replace a secret's values
  must match the source's ([m6-storage.md](design/m6-storage.md) §8). Both
  are directories of one runner: `demo/vps-restore.sh --hosts` on two
  machines is run by hand (`CONTRIBUTING.md`).
- **ACME against Pebble:** the `acme-pebble` job runs
  `scripts/e2e-acme-pebble.sh target/release/kronik` with
  `KRONIK_PEBBLE_CACHE` in the runner's temporary directory. The gateway
  gets a certificate from Pebble by TLS-ALPN-01 and `*.preview.kronik.test`
  by DNS-01 through the hook, which must not see `KRONIK_MASTER_KEY`.
  Adding a name and restarting gets one certificate for both main names.
  Restarting with those names in reverse order reuses both cached certificates
  ([ADR 0009](adr/0009-acme-instant-acme.md),
  [ADR 0026](adr/0026-dns01-exec-hook.md)). Pebble is a test CA: this is
  not a run against a public certificate authority.
- **M3 acceptance:** the `acceptance-m3` job runs `scripts/build-examples.sh`
  and then `scripts/acceptance-m3.sh`: the replay and proposal tests with the
  ignored 10 000-request identity replay, the M3 API tests,
  `demo/verify-change.sh` with the example actors and with the test guests,
  and the replay speed workload. A hosted runner's replay speed is not the
  brief's measurement (#611); the job fails only on a failed test, a failed
  demo or a non-empty identity diff.
- **M10 hold:** the `m10-hold` job runs `scripts/acceptance-m10-hold.sh`,
  which runs `a_proposal_outlives_its_client_and_wait_shows_progress` with
  `KRONIK_TEST_HOLD_SECS=1800`: a replay held for 30 minutes survives the CLI
  that started it, and `kronik proposal wait` stays attached until the hold
  ends (M10 criterion 2, [m10-remote.md](design/m10-remote.md)).
- **OTel in Jaeger:** the `otel-jaeger` job runs
  `scripts/s3.sh scripts/jaeger.sh demo/vps-otel.sh` with the release build
  and `KRONIK_TEST_S3=require`. A call through three actors, once with a
  caller's W3C `traceparent`, must be one connected trace in Jaeger's query
  API, and `kronik audit verify` must find the audit export to S3 complete
  (M28, [m28-otel.md](design/m28-otel.md) §8).
- **OTel in a Collector:** the same job then runs `scripts/e2e-otelcol.py`: an
  OpenTelemetry Collector, pinned by digest, receives the spans and the metrics
  on its `otlp` receiver and the audit lines on its `webhook_event` receiver.
  What it wrote must be whole, what it accepted and logged must be the same, it
  must have refused nothing, and the golden sample of the span tests must still
  be its encoding
  ([ADR 0081](adr/0081-otlp-over-http-without-otel-crates.md)).
- **PKCS#11 master key:** the `pkcs11` job installs Ubuntu's `softhsm2` and
  `opensc`, builds `kronik` and `kronik-keyhelper --features pkcs11`, and runs
  `scripts/e2e-pkcs11.py` as root: `keys enroll` refuses an extractable key,
  a start writes only the envelope, a secret survives a restart and a
  `keys rewrap`, the seed is found nowhere on disk or in the output, and a
  wrong PIN fails the start closed. The envelope is shipped and restored, a
  `file` seed is migrated with `keys wrap`, and a wrong key version, AAD or
  tag, a replaced module, token or key, a duplicate token or key and a
  helper that hangs each fail the start closed, with nothing written and no
  helper left (M23 B6, ADR 0093).
- **KMS master key:** the `kms` job builds the static musl `kronik` with the
  release's pinned zig and runs `scripts/e2e-keys.py` as root against OpenBao,
  moto and the GCP and Azure emulators, pinned by digest: the master key is
  wrapped by the KMS and never written to disk, and survives a rewrap, an
  outage of the KMS, a restore from the bucket and a migration (M23 B1,
  [ADR 0092](adr/0092-master-key-wrapped-by-a-kms.md)). It is not a run
  against a real cloud.
- **External secrets:** the `secret-backends` job runs `scripts/e2e-secrets.py`
  as root with the release build against OpenBao (token and AppRole), moto and
  the GCP and Azure emulators: criteria 2 and 3 and the outages of M23 (B4 and
  B5, [m23-secret-backends.md](design/m23-secret-backends.md) §9). It first
  reserves the script's fixed ports, 47100 to 47199, from the kernel's
  ephemeral range. `--cloud` runs by hand only. Both jobs keep `results.json`
  and the logs as an artifact.
- **Admin UI in Chrome:** the `ui-oidc` job runs `scripts/e2e-ui-oidc.py`
  with the release build, `ui/`'s pinned `@playwright/test` and `axe-core`
  and the runner's Chrome, through `scripts/e2e-ui-oidc-sandbox.sh`: a
  transient systemd service with a private loopback-only network. The
  browser signs in through the embedded UI against the script's own OIDC
  provider and may call only generated OpenAPI operations; axe-core WCAG 2.2
  AA, keyboard and focus are checked. A single node stops at the last gate, a
  cluster member in the cluster view, which needs M16, and
  `KRONIK_M27_SINGLE_NODE=1` accepts that failure only (M27, ADR 0104).
- **Cluster:** the `cluster` job runs `scripts/cluster-docker.py` as root with
  the release build. For each of the eleven `scripts/cluster-*.py` (partition,
  slow call, failover, lists, secrets, connections without a foreign actor,
  retention, privacy, leave, drain and balance) it forms a 16-shard cluster of
  three members, each a Debian 13 container with systemd and the root service,
  as the operations guide's [A cluster](guides/operations.md#a-cluster) says,
  and runs the script against it through `docker exec`; the balance script
  also gets a fourth container, which it joins. A cluster of its own per script
  keeps what one script leaves behind from deciding another's result. The
  members share the runner's kernel, clock, disk and CPUs, so a pass says
  nothing about timing between real hosts. The job keeps each script's output
  and every member's configuration, cluster status and journal as the run's
  `cluster` artifact (30 days).

### Results (development machine, 2026-10-25)

The development machine was loaded during these runs, and the runs
overlapped. Wall times are therefore upper bounds.

| Check | Result | Wall time |
| --- | --- | --- |
| Crash test, 1 000 cycles | No violations. Details below the table. | 49 min |
| DST, seeds 0 to 9 999, counter, effects and webhook, each twice | 30 000 runs: no violation, no nondeterminism | 735 s, 8 processes |
| DST, seeds 0 to 9 999, webhook with webhook-relay-ts, each twice | 10 000 runs: no violation, no nondeterminism | 1 253 s, 8 processes |
| DST long run, seed 0, twice | 1 003 063 steps: no violation, the same trace both times | 362 s per run |

Crash test details:

- 118 915 acknowledged requests, and 20 000 of them sent again with their
  key.
- 20 rebuild comparisons, all equal.
- 2 451 unsafe effects, none sent twice. 469 of them were cut off by the
  kill and ended in the dead letters as outcome unknown.
- 477 keyed effects were redone after a restart.
- The final identity replay of 124 782 root inputs was empty.
- The daemon was healthy again after a median of 0.22 s, p99 0.71 s, at
  most 1.52 s.

DST long run details: 68 147 requests, 109 582 turns, 273 crashes and
188.8 s of virtual time.

### Restart time in the crash test since v0.4.0

The 0.22 s median above predates v0.4.0, whose start also certifies the
secret inventory before the daemon serves
([ADR 0108](adr/0108-durable-secret-coverage-watermark.md)). The nightly of
2026-11-06 (hosted runner, v0.4.0, seed 1) shows what that cost when the
certification read the log again at every start: the time from `kill -9` to a
healthy daemon rose in steps of about 1 800 acknowledged requests (2 048
records), and the run ended after cycle 326 on a history read that answered
503 `SECRET_UNAVAILABLE` for longer than the harness retried.

| Cycle | Acknowledged so far | Healthy again after |
| --- | --- | --- |
| 1 | 74 | 0.04 s |
| 50 | 6 015 | 1.28 s |
| 100 | 12 307 | 3.20 s |
| 150 | 18 141 | 5.94 s |
| 200 | 23 839 | 10.53 s |
| 250 | 30 123 | 15.32 s |
| 300 | 36 184 | 20.57 s |
| 326 | 39 499 | 24.42 s |

Three things made the step: a second scan from the first retained record at
every certification, in windows of 2 048 records; a read of a segment that
checks every record before the first one asked for, with two blocking-pool
round trips per record, so each window cost time in proportion to the
segment; and a checkpoint after each window that replaced the last valid
watermark. The secret cycle that follows a start then did the same again with
the certificate cleared, which is the 503. The fix reads only the records
after the watermark, from whole segment images, and keeps the certificate the
start made.

The same run, 150 cycles with seed 1, with the v0.4.0 binary and the fixed
binary side by side on one machine (8 vCPUs, load average 15 to 35). The
cells are the median and, in brackets, the maximum of the seconds until
healthy:

| Cycles | v0.4.0 | Fixed |
| --- | --- | --- |
| 1 to 10 | 0.15 (0.47) | 0.07 (0.19) |
| 11 to 25 | 0.52 (1.65) | 0.07 (0.24) |
| 26 to 50 | 1.98 (5.05) | 0.15 (0.58) |
| 51 to 75 | 5.44 (11.58) | 0.15 (0.40) |
| 76 to 100 | 8.96 (14.10) | 0.16 (0.31) |
| 101 to 125 | 10.93 (17.41) | 0.18 (0.34) |
| 126 to 150 | 17.42 (21.08) | 0.23 (0.54) |

The run took 2 319 s with v0.4.0 and 315 s with the fix. v0.4.0 repeated a
history read 4 538 times after a 503; the fix never did.

The fixed binary then ran all 1 000 cycles in 75.5 minutes, on a machine at a
load average of 15 to 56: no violation, 20 rebuild comparisons equal, an empty
identity replay of 126 145 root inputs, and no history read answered 503. The
median restart rose from 0.13 s (cycles 1 to 100) to 1.12 s (cycles 801 to
900, 108 000 acknowledged requests); the last 100 cycles ran while other work
kept the load average at 35 to 56 (median 2.37 s, maximum 9.10 s).

What is left grows with the active log segment, which rolled at 68 MB after
132 643 records. A start does three things with it. `Log::open` reads it,
checks every CRC and decodes every turn record to rebuild the footer index
(`crates/kronik-log/src/lib.rs`); the replay reads the whole image to reach
its unapplied tail; and the certification reads it to reach the records after
the watermark. In a traced start of a segment of 40 321 records on the loaded
machine, the first took about 0.8 s from the read to its next system call, the
second about 0.5 s for 28 records, and a certification of all the records
0.6 s; the index decode is most of the first. A certification of about 125
new records took a median of 6 ms while the segment held fewer than 20 000
records, 25 ms up to 60 000, 67 ms up to 100 000 and 123 ms beyond (load
average 15 to 40).

Audit export used to repeat that walk on every batch: it opened the log from
LSN 1 and CRC-checked the active segment up to the head, then again up to
the cursor, while holding the snapshot lock. It now resumes at the last
consumed file offset, opens only that segment, and reads the applied head
with one `read_at`. The snapshot lock is not held across those reads.

A start from a copy of the data directory of cycle 104 (14 056 records, with
the invalid manifest v0.4.0 had left), measured on the same machine:

| | v0.4.0 (two starts) | Fixed (four starts) |
| --- | --- | --- |
| Healthy after | 7.3 and 9.6 s | 0.13 to 0.27 s |
| A scrubbed read answers 200 after | 12.0 and 19.2 s (88 and 178 retries) | 0.01 s after healthy (no retry) |
| Read system calls (process) | 261 865 (one start) | 5 132 to 5 162 |
| CPU time of the daemon | 6.6 and 7.0 s | 0.10 to 0.14 s |
| Certification | 7.2 s (one logged start) | 71 and 167 ms (two logged starts) |
| Restart with a valid watermark | | 0.15 to 0.26 s, no record read |

The absolute times depend on the machine, the counts and the ratios much
less. `scripts/chaos.py` now fails a restart that takes more than
`--max-recovery` (10 s), a run whose last 50 restarts have a median
`--max-recovery-growth` (5 s) above that of the first 50, and a history read
that answers 503 after a restart. Every certification logs `secret inventory
certified` with the LSN range, the number of records read and the time it
took.

## Long-lived connections (M24)

The build brief's criterion: the chat app `chat-ts` handles 1,000 concurrent
WebSocket clients on the test VPS. The acceptance plan
([M24 design](design/m24-connections.md) §18) passes a run when all 1,000
connections are accepted with no refusal and no unexpected close; every
delivery arrives once, in order (no gap, duplicate or loss); the end-to-end
latency has p50 ≤ 50 ms and p99 ≤ 250 ms; the daemon's `VmHWM` stays at or
below 1.5 GiB and its `VmRSS` grows less than 10 % over the steady phase;
`kronik connections list` counts 1,000 open connections during it and none
after; there is no dead letter; and a sample room's history has one open
and one close per member.

### Method

- `scripts/acceptance-m24.sh load` builds the release `kronik`,
  `tools/loadgen` and `chat-ts`, then runs `scripts/acceptance_m24.py load`:
  a fresh `kronik serve` with `[connections] max_open = 4096` and
  `max_per_client = 2048`, `chat-ts` deployed, and `kronik-loadgen chat`
  with 1,000 clients in 50 rooms of 20, connecting over 20 s, then every
  client sending a message every 10 s (±20 % jitter) for the steady phase
  (`SECONDS`, 600 by default), about 100 incoming and 2,000 outgoing frames
  per second, then every client closing.
- The driver samples the daemon's `VmRSS`, `RssAnon`, `RssFile`, `VmHWM`
  and CPU time from `/proc` every 10 s by default. The growth is from the
  first sample 60 s into the steady phase to the last steady sample.
- `scripts/acceptance_m24.py restart` (criterion 4) runs 200 clients in 10
  rooms for 90 s, with a graceful restart after a third of it and a
  `SIGKILL` after two thirds; the clients reconnect.
- The November runs used the test machine, confined as above, and each
  run's daemon flags came from the driver's defaults plus, where the table
  says so, `--concurrency 8`.

To separate delays in the daemon from delays on the host, run
`M24_DIAGNOSTICS=1 scripts/acceptance-m24.sh load` on Linux with CPUs 0–3,
cgroup v2 with CPU pressure accounting and permission to start systemd
scopes. This confines the daemon to CPUs 0–1 and 4 GiB and the clients to
CPUs 2–3. It does not reserve the underlying physical CPUs. To alternate
binaries without rebuilding, set `NO_BUILD=1`, `KRONIK_BIN`, `LOADGEN` and
`CHAT` to use the same load generator and component. Give each run a fresh
`WORKDIR`: the driver removes the previous contents.

This mode samples every second. In `WORKDIR/report.json`, each steady
sample's `host` gives the wall time (`unix_s`), the cumulative CPU pressure
of each scope (`daemon_some_us` and `loadgen_some_us`, PSI `some`), the
guest's cumulative steal ticks from `/proc/stat` and the time to hash
1 MiB with SHA-256 on CPU 3 (`probe_us`). `turns` and `over_250_ms` are
cumulative counts from the chat turn histogram at `/metrics`, not client
latencies. Subtract adjacent samples to place slow turns in time. A 503
appears as `metrics_status` instead of counts; it is not a second with
zero slow turns. The pass thresholds are unchanged.

### Results with the release build (2026-11-14)

`kronik` from `main` at `3c29fa42` (every M24 slice), the static musl build
the release makes (`cargo zigbuild --locked --release -p kronik --target
x86_64-unknown-linux-musl` with the pins of `scripts/install-zig.sh`,
stripped; SHA-256 `04454936d6d236dd6369b1bce14633b17f45e527d3d34467f966b04844684d4c`).
`tools/loadgen` and `chat-ts` built from the same sources. Every run
delivered every message (no gap, duplicate or loss, no unexpected close), had
1,000 connections open in the steady phase and none after the close, no dead
letter, and used about 1.3 of the daemon's two CPUs.

| Start (UTC) | `--concurrency` | Steady phase | Deliveries | p50 / p99 / max | `VmHWM` | `VmRSS` growth (heap) | Result |
| --- | ---: | ---: | ---: | --- | ---: | --- | --- |
| 13:48 | 64 (then the default) | 10 min | 1,200,260 | 29.4 / 247 / 2,850 ms | 557 MiB | +25.6 % (+95 MiB) | fails the growth condition |
| 14:18 | 8 | 10 min | 1,200,500 | 29.9 / 168 / 536 ms | 492 MiB | +4.3 % (+7 MiB) | passes |
| 14:29 | 64 (then the default) | 30 min | 3,601,520 | 28.3 / 319 / 2,818 ms | 575 MiB | +34.1 % (+119 MiB) | fails growth and p99 |
| 15:22 | 8 | 30 min | 3,600,300 | 27.8 / 172 / 1,242 ms | 490 MiB | +6.8 % (+26 MiB) | passes |

Opening the 1,000 connections (the 20-s ramp and 5-s settle, including the
rooms' first turns) raised the daemon's `VmRSS` by 16 to 23 MiB in these
four runs: 16 to 24 KiB per connection.

The heap (`RssAnon`) is where the growth is; mapped files stay flat. At
concurrency 64 it grows in steps (+34 MiB and +74 MiB in the first ten
minutes) and then slowly: 278, 311, 367, 401, 416 and 425 MiB at 12, 300,
500, 1,000, 1,500 and 1,827 s of the 30-minute run. The steps fit the Wasm
instance pool's warm slots: two linear-memory slots per unit of
concurrency, each keeping up to 2 MiB resident once used
([Memory cost of the resident Wasm memories](#memory-cost-of-the-resident-wasm-memories)),
up to 256 MiB at 64 and 32 MiB at 8. At concurrency 8 the heap was flat
from 256 s to 976 s and then grew about 1.6 MiB per minute to the end, the
same slope as the end of the run at 64; that slower growth is not explained
yet (no log segment was removed during that run, so it is not compaction).
The leading explanation is the room actors' SQLite page caches: each actor
database is opened with a 512 KiB cache and kept open in a pool
(`crates/kronik-store/src/sql/actor.rs`), so the growth would stop at about
25 MiB for 50 rooms. A 60-minute run at the default concurrency of
[ADR 0140](adr/0140-default-concurrency-follows-the-cpus.md) bears it out:
the heap levels off (see [the default turn concurrency](#the-default-turn-concurrency-adr-0140)).
In the first run the daemon recorded no turn over 0.5 s and no fsync over
0.1 s: the latency maxima come from the delivery path.

Criterion 4 on the same build passed every check: 200 clients, a graceful
restart (the daemon down 0.97 s) and a `SIGKILL` (0.48 s), 400 reconnects,
the slowest after 5.8 s, every client closed with 1012 `kronik: restart` by
the graceful restart, and 290,800 of 290,800 deliveries after resync.

### Earlier runs with glibc builds (2026-11-14)

Before the release's static musl link worked again, the same runs used
builds of the M24 work before it landed, linked against glibc 2.35 (`cargo
zigbuild --target x86_64-unknown-linux-gnu.2.35`). Every delivery arrived in
each of them. Two 10-minute runs at the default concurrency grew `VmRSS` by
23 % and 20 % (p99 128 and 155 ms); with the hub's drained-queue shrink
added, 28.6 %. With `MALLOC_ARENA_MAX=2` the growth fell to 9.2 %, and with
it and `--concurrency 8` to 7.7 % (p99 134 and 147 ms): with glibc, most of
the growth was malloc's per-thread arenas, sized for the machine's four
CPUs, not the scope's two. The release build uses musl's allocator, hence
the reruns above. A criterion 4 run passed every check with a slowest
reconnect of 3.2 s. Two checks that failed in the first runs (a room's
history read and the count after the close) were the driver's and were fixed
in it.

The run directories (the driver's log, `report.json` with every sample, the
daemon's log and configuration, `vmstat` and `iostat`, and metric scrapes
every 30 s) are kept with the project's release evidence, outside the
repository.

### Results with v0.6.0's candidates (2026-11-29)

The published v0.5.0 binary
(`d8995ed9b7219dcb4ae1d7932c111a56ff3fd9d4e9e255555f25d356eebfc215`) and
two `0.6.0-dev` candidates built as the release builds it, on the test
machine confined as above, with the driver's defaults, the daemon's default
concurrency (16 turns at once on two CPUs,
[ADR 0140](adr/0140-default-concurrency-follows-the-cpus.md)) and 10-minute
steady phases. The first candidate was `main` at `ee3e046f`
(`50f7a919dfa235b7b5fc1718a8104c578b1421878125c1d6dbc73f5cc288469d`); the
second was `main` at `1d86959f`
(`c833fa0f1b1983d26d1b2feda92039779f4364ee41b058183f1d7b14c44d03ef`).
`tools/loadgen` and `chat-ts` were built from the candidate's sources. Every
run had 1,000 connections open in the steady phase and none after the close,
no gap, duplicate, loss or unexpected close, and no dead letter. The daemon
used about 1.3 of its two CPUs.

| Binary | Deliveries | p50 / p99 / max | `VmHWM` | `VmRSS` growth | Result |
| --- | ---: | --- | ---: | ---: | --- |
| v0.5.0 | 1,200,680 | 29.4 / 151.0 / 470 ms | 494 MiB | +3.0 % | passes |
| first candidate | 1,199,660 | 27.8 / 134.2 / 539 ms | 476 MiB | +2.3 % | passes |
| v0.5.0 | 1,199,540 | 29.4 / 188.7 / 1,543 ms | 496 MiB | +2.6 % | fails the history check (below) |
| first candidate | 1,200,400 | 28.8 / 222.3 / 1,810 ms | 473 MiB | +2.2 % | passes |
| second candidate | 1,199,680 | 28.8 / 247.5 / 1,412 ms | 474 MiB | -0.6 % | passes |
| second candidate | 1,200,400 | 28.8 / 243.3 / 1,709 ms | 476 MiB | +2.7 % | passes |
| first candidate | 1,200,220 | 29.4 / 155.2 / 1,550 ms | 471 MiB | +1.9 % | passes |
| second candidate | 1,200,980 | 28.8 / 255.9 / 2,372 ms | 479 MiB | +1.8 % | fails the p99 (255.9 ms) |
| second candidate | 1,200,420 | 28.3 / 146.8 / 766 ms | 475 MiB | -0.7 % | passes |
| first candidate | 1,201,560 | 29.4 / 318.8 / 2,181 ms | 478 MiB | -0.3 % | fails the p99 (318.8 ms) |

The last four rows ran one after another, in the order first, second,
second, first candidate, with one driver for both: the harness of `main` at
`66c31533` and the same `tools/loadgen` and `chat-ts`, which no commit
between the candidates changed.

On this machine the p99 is close to the criterion's 250 ms, and it varies
more from run to run than between the candidates: 134 to 319 ms over the
candidates' eight runs, while the p50 stayed at 27.8 to 29.4 ms in every
run. Two of those runs missed the criterion, one with each candidate (318.8
and 255.9 ms). v0.5.0's two runs had 151.0 and 188.7 ms, too few to tell
whether its tail differs. The maximum was 0.5 to 1.5 s with v0.5.0 and 0.5
to 2.4 s with the candidates.

The second v0.5.0 run failed only on reading the sample room's history. The
read answered 503 `SECRET_UNAVAILABLE`, which every node answers to such a
read while it rebuilds its secret inventory, every few minutes for the
rebuild's length ([#990](https://github.com/G-man3207/Kronik/issues/990)).
The driver now retries such a read for up to 30 s and counts the retries in
its report (`secret_unavailable_retries`, #991). Every run from the fifth
row on used it, and none of them needed a retry.

### The slow seconds at the start of each minute (2026-11-29)

Whether v0.6.0 misses criterion 1 more often than v0.5.0: a series
interleaved with the published v0.5.0 binary, with one driver for both (the
harness of `main` at `66c31533` and the same `tools/loadgen` and `chat-ts`),
on the test machine confined as above
([#1012](https://github.com/G-man3207/Kronik/issues/1012)):

| Run | Binary | p50 / p90 / p99 / max | CPUs used | Criterion 1 |
| ---: | --- | --- | ---: | --- |
| 1 | v0.5.0 | 28.8 / 60.8 / 138.4 / 978 ms | 1.31 | passes |
| 2 | second candidate | 28.3 / 62.9 / 142.6 / 600 ms | 1.29 | passes |
| 3 | second candidate | 29.4 / 73.4 / 377.5 / 1,498 ms | 1.32 | fails the p99 |
| 4 | v0.5.0 | 31.5 / 73.4 / 302.0 / 1,531 ms | 1.35 | fails the p99 |
| 5 | v0.5.0 | 30.9 / 73.4 / 478.2 / 1,699 ms | 1.34 | fails the p99 |
| 6 | second candidate | 27.8 / 60.8 / 276.8 / 2,228 ms | 1.28 | fails the p99 |

Each binary passed once and failed twice: the misses are not new in v0.6.0.

Then the release build of v0.6.0, whose ELF is the published binary
(`ae42c5abb7fd885b7fc202662b8d3a0c146261b8f01a4adad5efc49cefb4faab`), with a
sampler that read the daemon's `/metrics`, the CPU pressure of the daemon's
and the load generator's scopes, the daemon's threads and an unrelated probe
once a second. One run passed (p99 192.9 ms, max 762 ms) and one failed (p99
721.4 ms, max 3,023 ms):

- In the passing run, 88 of the 89 turns over 250 ms fell in the first five
  seconds of a wall-clock minute, whatever second the run started at. In the
  failing run, 605 did, and most of the other 390 fell in the four seconds
  after the top of the hour, while the backlog drained.
- In those seconds the daemon got the same input as in the others (about 100
  frames, turns and records a second), but its two runtime workers used
  about 880 ms of CPU a second each instead of 580, so both its CPUs were
  busy and turns queued.
- Nothing else in the virtual machine used more CPU then, and an unrelated
  probe on a CPU the daemon cannot use (SHA-256 of 1 MiB every 50 ms) took 30
  to 65 % longer in the same seconds.

The machine itself runs slower for a few seconds at the start of each
minute, more at five-minute marks and most at the half and full hour. Its
steal counter cannot show it: the guest never enabled KVM steal-time
accounting, so it reads 0.

The periodic secret-inventory rebuild
([#990](https://github.com/G-man3207/Kronik/issues/990)) is a smaller,
separate cost: in the passing run its seconds had mean turns of 37 and 64 ms,
against up to 183 ms at the starts of minutes.

More CPU for the daemon does not absorb the slowdown. Two more runs of the
same build, with the daemon on three CPUs and the load generator on the
fourth, both failed (p99 302.0 and 738.2 ms, max 1,344 and 3,281 ms) with the
same pattern, although their median was lower (22.5 and 23.6 ms). In the
slow seconds the daemon used 2.7 to 2.8 of its three CPUs for the same input,
and the load generator's CPU rose by about the same factor: the virtual
machine as a whole ran at about 40 % of its speed.

So on this machine criterion 1 passes or fails with the host's load, for
either release. On 2026-11-14 a 10-minute and a 60-minute run at the default
concurrency passed
([the default turn concurrency](#the-default-turn-concurrency-adr-0140));
on 2026-11-29, 7 of the 18 runs on two CPUs (the ten above and the eight
here) missed the p99. This led to the request for a comparison on CPUs
that are not shared ([#1018](https://github.com/G-man3207/Kronik/issues/1018)).

### M24 on shared cloud CPUs (2026-12-20)

**Verdict: all 18 runs met the latency limits, but only 17 passed the
whole criterion.** All 21,607,300 expected deliveries arrived once, in
order. `v0.5.0` passed nine of nine runs and `v0.6.5` eight of nine. On
G2 run 3, `VmRSS` grew from 369.3 to 408.0 MiB (+10.47 %, against a limit
of less than 10 %). Of the 38.7 MiB increase, 36.9 MiB was anonymous
memory and 1.8 MiB file-backed. No other check failed. A single miss does
not establish a leak or a regression.

These are [shared-cloud measurements](https://github.com/G-man3207/Kronik/issues/1018#issuecomment-7893505221),
not dedicated CPUs or the brief's test VPS. Each machine was a separate
KVM guest with four vCPUs, 7.6 GiB of RAM and the data directory on disk:

- S: Intel Xeon (Skylake IBRS), Ubuntu 26.04.1 LTS, Linux 7.0.0-44-generic.
- G1 and G2: AMD EPYC Genoa, Debian 13, Linux 6.12.122+deb13-cloud-amd64.

Each guest ran the [load method](#long-lived-connections-m24) above with
`M24_DIAGNOSTICS=1`, a fresh data directory per run and the default turn
concurrency (16 on CPUs 0–1). Each run held 1,000 WebSockets in 50 rooms
for 600 s after ramp and settle. Only the daemon changed: the published
`x86_64-unknown-linux-musl` binaries alternated three times per guest,
starting with the older release on G1 and the newer one on S and G2.
The release load generator and `chat-ts` came from `0d9191cdcc`;
`v0.6.5` built the component (`b3:d27b0d2347ec`).

UTC is the first steady sample. Latencies are end to end. HWM is `VmHWM`
in MiB, growth is `VmRSS` from steady second 60 to 600, CPU is the
daemon's mean use in cores and slow counts chat turns over 250 ms.

| VM, run | UTC | Daemon | Deliveries | p50 / p99 / max (ms) | HWM | Growth | CPU | Slow | Result |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| S 1 | 19:57:12 | v0.6.5 | 1,200,840 | 29.4 / 117.4 / 609 | 483.8 | +0.1% | 1.22 | 8 | pass |
| S 2 | 20:08:20 | v0.5.0 | 1,200,820 | 31.5 / 125.8 / 418 | 490.8 | +2.2% | 1.26 | 2 | pass |
| S 3 | 20:19:29 | v0.6.5 | 1,200,480 | 29.4 / 119.5 / 691 | 485.1 | -0.4% | 1.23 | 28 | pass |
| S 4 | 20:30:44 | v0.5.0 | 1,200,860 | 33.6 / 201.3 / 654 | 490.6 | +1.5% | 1.30 | 13 | pass |
| S 5 | 20:41:56 | v0.6.5 | 1,199,560 | 29.4 / 127.9 / 506 | 484.3 | -0.2% | 1.23 | 4 | pass |
| S 6 | 20:53:05 | v0.5.0 | 1,200,220 | 31.5 / 163.6 / 689 | 480.8 | -0.03% | 1.26 | 8 | pass |
| G1 1 | 19:56:53 | v0.5.0 | 1,200,440 | 10.0 / 24.6 / 73 | 489.8 | +7.6% | 0.49 | 0 | pass |
| G1 2 | 20:07:39 | v0.6.5 | 1,199,940 | 9.7 / 23.6 / 104 | 475.2 | +8.0% | 0.47 | 0 | pass |
| G1 3 | 20:18:27 | v0.5.0 | 1,199,900 | 10.2 / 24.1 / 91 | 500.1 | +3.5% | 0.49 | 0 | pass |
| G1 4 | 20:30:24 | v0.6.5 | 1,200,760 | 9.7 / 23.6 / 241 | 474.6 | +3.3% | 0.47 | 0 | pass |
| G1 5 | 20:41:11 | v0.5.0 | 1,200,780 | 9.7 / 22.5 / 128 | 480.7 | +5.9% | 0.47 | 0 | pass |
| G1 6 | 20:51:57 | v0.6.5 | 1,198,940 | 10.0 / 24.6 / 358 | 483.1 | +3.3% | 0.48 | 6 | pass |
| G2 1 | 19:56:53 | v0.6.5 | 1,200,500 | 10.0 / 23.6 / 95 | 480.9 | +5.8% | 0.49 | 0 | pass |
| G2 2 | 20:07:40 | v0.5.0 | 1,200,040 | 10.2 / 24.1 / 123 | 496.3 | +2.8% | 0.50 | 0 | pass |
| G2 3 | 20:18:27 | v0.6.5 | 1,201,380 | 10.2 / 25.2 / 256 | 482.9 | +10.5% | 0.51 | 0 | fail |
| G2 4 | 20:30:24 | v0.5.0 | 1,201,280 | 10.2 / 23.6 / 109 | 492.9 | +3.1% | 0.49 | 0 | pass |
| G2 5 | 20:41:11 | v0.6.5 | 1,200,640 | 10.0 / 23.1 / 93 | 483.8 | +5.1% | 0.49 | 0 | pass |
| G2 6 | 20:51:58 | v0.5.0 | 1,199,920 | 10.2 / 24.1 / 79 | 498.3 | +2.9% | 0.50 | 0 | pass |

All 10,818 samples (601 per run) had turn counts. All three guests
reported zero steal ticks throughout; this does not rule out contention
outside the guest. The table pools the 3,600 one-second intervals per
guest. The first three columns after the VM give median / p99 / maximum:
CPU pressure in ms stalled per elapsed second and the probe in ms.
The last two give median probe time in ms / total slow turns, split by
whether the interval midpoint fell in the first five seconds of a UTC
minute (300 intervals) or the remaining 55 (3,300 intervals).

| VM | Daemon pressure | Client pressure | Probe | First 5 s | Other 55 s |
| --- | ---: | ---: | ---: | ---: | ---: |
| S | 24.26 / 37.00 / 512.69 | 16.94 / 68.92 / 107.18 | 4.95 / 11.59 / 21.53 | 5.22 / 11 | 4.92 / 52 |
| G1 | 9.52 / 23.49 / 107.82 | 7.36 / 11.92 / 16.03 | 0.65 / 0.81 / 3.80 | 0.65 / 0 | 0.65 / 6 |
| G2 | 9.71 / 24.41 / 135.37 | 7.22 / 11.74 / 13.87 | 0.65 / 0.82 / 3.86 | 0.65 / 0 | 0.65 / 0 |

The November pattern was not consistent across these guests. On S the
median probe took about 6 % longer at the start of the minute; on G1 and
G2 the medians barely changed. The largest burst on S (28 slow turns
in the second ending at 20:26:54 UTC) coincided with 513 ms of daemon
CPU pressure, but the probe took only 4.19 ms. The probe alone would
have missed that delay.

## The default turn concurrency (ADR 0140)

[ADR 0140](adr/0140-default-concurrency-follows-the-cpus.md) makes the
default `--concurrency` follow the CPUs the daemon may use: 8 per CPU, from
8 to 64 (16 on two CPUs, 32 on four, 64 from eight); an explicit
`--concurrency` is unchanged, and `kronik is serving` logs the value. It
follows from M24's criterion 1 above, which passes at a concurrency of 8
and fails its memory condition at 64. These runs check that the lower
default costs no throughput and that M24 passes at it.

Method: `scripts/perf-m1.sh` as in [Method](#method), 10 s per row, on the
test machine (2026-11-14, 17:05 to 17:45 UTC, with no other workload), both
confined (the daemon on two CPUs, the load generator on the other two) and
on all four CPUs shared with the load generator, each at the new default
and at `--concurrency 64`. The build: the ADR 0140 change on `main` at
`f725254a`, static musl as the release builds it (SHA-256
`06b6583a41b86c7837bc6228ee1e9511f6b5debc7d82000c77dadd1403429f84`).

Committed turns/s (p50 / p99 in ms); no row had an error:

| Workload | 2 CPUs, default 16 | 2 CPUs, 64 | 4 CPUs, default 32 | 4 CPUs, 64 |
| --- | ---: | ---: | ---: | ---: |
| 1 actor, 1 client | 140 (6.9 / 14.7) | 142 (6.9 / 12.6) | 139 (7.1 / 12.8) | 139 (7.1 / 12.1) |
| 1 actor, 16 clients | 158 (101 / 126) | 160 (99 / 128) | 158 (101 / 126) | 159 (99 / 124) |
| 64 actors, 64 clients | 2 656 (22.5 / 50.3) | 2 612 (22.5 / 53.5) | 3 016 (18.9 / 48.2) | 3 022 (18.9 / 49.3) |
| 256 actors, 256 clients | 2 644 (96.5 / 172.0) | 2 624 (96.5 / 167.8) | 2 782 (90.2 / 192.9) | 2 797 (90.2 / 201.3) |
| 256 actors, open loop 200 req/s | 200 (7.3 / 28.8) | 200 (7.6 / 31.5) | 200 (7.7 / 31.5) | 200 (7.7 / 30.4) |

- The lower default costs no throughput: every row is within 2 % of the
  same row at 64, and the across-actor rate stays far above the brief's
  1 000 turns/s.
- The open-loop p99 at 200 req/s, 28.8 to 31.5 ms, is above the brief's
  25 ms at every concurrency, and one actor's turn takes about 7 ms (p50)
  against about 5 ms on the earlier machines (the M1 results above), though
  this machine's fsync costs the same. That is the machine:
  [a glibc build and `v0.4.1` give the same](#the-release-build-against-glibc-and-v041).

M24 at the new default (16 on the confined two CPUs), with the same build:
criterion 1 passed every condition (1,199,600 of 1,199,600 deliveries,
p50 27.8 ms, p99 151 ms, max 1.0 s, `VmHWM` 487 MiB, `VmRSS` +6.1 % over the
10-minute steady phase, the heap +12.4 MiB), and criterion 4 passed every
check (400 reconnects, the slowest after 3.1 s).

Criterion 1 for 60 minutes at the new default (17:59 to 19:01 UTC, the same
build) passed every condition too: 7,200,160 of 7,200,160 deliveries, p50
27.8 ms, p99 197 ms, max 3.0 s, `VmHWM` 485 MiB and `VmRSS` +9.4 % over the
hour. The heap (`RssAnon`, MiB) every 10 minutes: 261, 307, 314, 331, 336,
338 and 339, growing 0.1 MiB per minute at the end. It levels off about
31 MiB above where the warm-up left it, which fits the room actors' SQLite
page caches (50 rooms of at most 512 KiB, 25 MiB) and the allocator's own
share. The run was on the test machine, confined to two CPUs, not on the
test VPS itself.

## The release build against glibc and v0.4.1

Whether M1's latency on the test machine above comes from the release's
static musl build, the machine or a change since `v0.4.1`: three builds ran
`scripts/perf-m1.sh` on the test machine, confined as above, in three
interleaved rounds at `--concurrency 64` (2026-11-14, 19:02 to 19:20 UTC):

- `main` at `7e87e5ce` built as the release builds it, static musl (SHA-256
  `26fc7274158d52e385544c78723bee27d7c75db0d7e8f8b862dafa019c323eba`);
- the same commit for glibc 2.35 (`cargo zigbuild --locked --release -p
  kronik --target x86_64-unknown-linux-gnu.2.35`;
  `cb252344df1a7891ae183a4a2c51f3d68c69f0052d299222b840563af07f6866`);
- the published `v0.4.1` release binary
  (`fdeb2a6c198d78417bf3dbdeb9193e33bca0d54d8e7d45d2d186058de6ef61a9`), which
  the same pinned zig, cargo-zigbuild and Rust built.

Medians of the three rounds, committed turns/s (p50 / p99 in ms); no errors:

| Workload | `main`, musl | `main`, glibc | `v0.4.1`, musl |
| --- | ---: | ---: | ---: |
| 1 actor, 1 client | 138 (7.0 / 14.2) | 144 (6.7 / 12.3) | 144 (6.8 / 13.6) |
| 1 actor, 16 clients | 158 (101 / 132) | 154 (101 / 143) | 160 (99 / 134) |
| 64 actors, 64 clients | 2 501 (23.6 / 56.6) | 2 846 (19.9 / 52.4) | 2 691 (21.5 / 52.4) |
| 256 actors, 256 clients | 2 565 (96.5 / 230.7) | 2 778 (90.2 / 192.9) | 2 654 (94.4 / 201.3) |
| 256 actors, open loop 200 req/s | 200 (7.9 / 27.3) | 200 (7.9 / 27.3) | 200 (7.7 / 29.4) |

- **The latency is the machine's.** The three builds give the same
  open-loop p99 and the same single-actor turn of about 7 ms; the first
  round's open-loop p99 was 41 to 53 ms in every build. The brief's 25 ms
  was met on the 2-vCPU test VPS (above), not on this machine with any
  build.
- **The release build costs throughput.** Against glibc, the static musl
  build commits 12 % fewer turns/s at 64 actors and 8 % fewer at 256.
- **A modest change since `v0.4.1`.** With the same toolchain, `main`
  commits 7 % fewer turns/s than `v0.4.1` at 64 actors (2 473 to 2 514
  against 2 680 to 2 771 over the three rounds) and 3 % fewer at 256: within
  the 10 % gate below, and not investigated.

Where the release build's time goes, from a flat `perf` profile of a copy
with symbols at the 64-actor row: its C library is zig's, whose `malloc` is
zig's own allocator and whose `memset` and `memcpy` come from zig's
compiler runtime. `memset` took 12 % of the daemon's CPU time, `memcpy` 8 %,
`malloc` and `free` 6 %, and the kernel's page faults, page clearing and TLB
shootdowns about 10 %. Over 10 s under the same load (`strace -c`) the musl
build made 4 866 `mmap` and 4 875 `munmap` calls and the glibc build none:
the allocator maps and unmaps large blocks each time instead of reusing
them. Part of the `memset` is likely the Wasm pool zeroing the 2 MiB it
keeps resident per reused slot ([Memory cost of the resident Wasm
memories](#memory-cost-of-the-resident-wasm-memories)), a trade-off measured
with glibc's faster `memset`.

## Allocations on the turn path (2026-11-14)

The profile above traced the release build's `mmap` and `munmap` calls to
one block per turn: the boxed task of an actor's worker, spawned whenever a
job reaches an idle actor. An async block in the task spawner kept that
future twice (rust-lang/rust#62958), and the worker's future had grown to
37 KiB on its own, so the box was about 74 KiB, well above the 32 KiB from
which zig's allocator maps and unmaps every block. Three changes: the
spawner boxes a task at the size of its future; five awaits of rare
branches on the turn path (a full blob store, an open turn that cannot run
again, a recorded secret version that is gone) await boxed futures, which
leaves the worker's future under the line (28 400 bytes in the build
measured below, 29 808 with M26;
`crates/kronik-sched/tests/worker_size.rs` keeps it under 31 KiB); and the
log writer reuses one batch for every group commit instead of growing a new
one.

Measured on the test machine, confined as above (2026-11-14, 20:49 to 21:22
UTC), with static musl builds as the release builds them of `main` at
`f6048eb0` (SHA-256
`b29077683a9ccd3790474b622ef5e9cbb6357cc065ce846d5678d75ff83ef277`) and of
the same commit with the three changes
(`7e26b5232c68b7d443702ef359a6e50d0863212456478965d009eba09e989741`), at the
default concurrency of [ADR 0140](adr/0140-default-concurrency-follows-the-cpus.md)
(16 on two CPUs). `scripts/perf-m1.sh`, medians of three interleaved
rounds, committed turns/s (p50 / p99 in ms), no errors:

| Workload | Before | After | Change |
| --- | ---: | ---: | ---: |
| 1 actor, 1 client | 129 (7.6 / 15.2) | 133 (7.3 / 13.4) | +4 % |
| 1 actor, 16 clients | 145 (109 / 138) | 145 (109 / 138) | 0 % |
| 64 actors, 64 clients | 2 450 (24.1 / 52.4) | 2 968 (18.9 / 50.3) | +21 % |
| 256 actors, 256 clients | 2 596 (98.6 / 155.2) | 3 021 (83.9 / 146.8) | +16 % |
| 256 actors, open loop 200 req/s | 200 (8.1 / 29.4) | 200 (8.1 / 31.5) | |

- The open-loop p99 is noisy on this machine (28.3 to 39.8 ms over the six
  runs above). Six more interleaved runs of that row alone, each on a fresh
  daemon, gave a median p99 of 19.7 ms before and 16.5 ms after.
- Over 10 s at the 64-actor row (`strace -c`), the release build made
  4 932 `mmap` and 4 949 `munmap` calls before and 160 and 161 after.
- M24's criterion 1 for 10 minutes at the default concurrency passed every
  condition with both builds: before, p99 172 ms, `VmHWM` 481 MiB and
  `VmRSS` +0.9 % (the heap +4.5 MiB); after, p99 124 ms, `VmHWM` 487 MiB and
  `VmRSS` +3.2 % (the heap +10.7 MiB). The worker's boxes now come from the
  allocator's size classes and are kept for reuse instead of returned, a few
  MiB.

## The footprint of idle SQL actors

[ADR 0005](adr/0005-sql-state.md) §7 keeps one database file and one WAL per
SQL actor, and closing a connection does not checkpoint. Since #1117 the daemon
empties the WAL of every actor that did not change in the last
`[retention] snapshot_interval`.

### Method

The release build (glibc, of `main` at `b51d4a91` with the change) on two
machines of the gate machine's type, a fresh data directory on their disk, and
`tests/guests/notes.wasm` deployed. `tools/loadgen` creates notes
(`--path '/notes/k{key}' --body '{"title":"a","body":"hello"}'`).

- Footprint: `snapshot_interval = "90s"`; notes for 10,000 actors, then for 100
  others, then nothing until the next pass but one. The sizes are the disk
  blocks of the files under `branches/main/sql`. The row of one turn per actor
  is a run of an earlier build of the change that stopped after 5,395 actors.
- Latency: 200 requests/s (open loop) to 64 other actors in windows of 5 s,
  while a pass empties the WALs of 10,000 idle ones.
- First turn after a pass: `snapshot_interval = "100s"`; bursts of 2.5 s of 32
  connections over 10,000 actors, before a pass and after one that emptied
  every WAL.

### Results (gate machine type, 4 CPUs, 2026-12-03)

| | database files | WALs | per actor |
| --- | ---: | ---: | ---: |
| 5,395 actors, one turn each | 21 MiB | 316 MiB | 64 KiB |
| 10,000 actors, 4 turns each | 39 MiB | 1,069 MiB | 113 KiB |
| and 100 actors, 634 turns each | 45 MiB | 1,462 MiB | 153 KiB |
| the same 10,100 actors, idle, after the pass | 202 MiB | 0 | 21 KiB |

- The 100 busier actors held 3.9 MiB of WAL each: SQLite checkpoints a WAL at
  1,000 pages and does not shorten it. Before #1117 that stayed until the
  actor's last change was older than `[retention] history`.
- The one pass that emptied all 10,100 WALs (1,429 MiB) took 7.3 s, 0.7 ms per
  database, with integrity requests running beside it.
- The state hash of `GET /v1/integrity` was the same before, during and after
  the passes (4 requests), and after a `kill -9` and a start.
- Latency: a pass over 10,000 databases took 5.7 s. The window wholly inside it
  had a p99 of 9.7 ms, and the quiet windows 8.7 to 9.7 ms.
- The first turn of an actor after a pass is dearer: SQLite syncs the header of
  the WAL it begins, and the applier waits for that. A burst over actors that
  all kept their WAL reached 3,437 and 3,459 turns/s (p99 18.9 ms), one burst
  per machine; ten bursts over actors whose WALs were all empty reached 2,040
  to 2,921 (p99 20.4 to 28.8 ms, and 100.7 ms in one). The turns after the
  first do not pay it.

## Allocator and Wasm memory retention (issue #78)

The static musl release build still uses zig's allocator (`SmpAllocator`). A
C allocator (`mimalloc` or `jemalloc`) through `#[global_allocator]` would be
a new C dependency beyond SQLite and needs a maintainer decision with
measurements before it ships.

The other lever is Wasmtime’s `linear_memory_keep_resident`
(`LINEAR_MEMORY_KEEP_RESIDENT_BYTES`, 2 MiB): less resident memory means less
`memset` on the turn path, but more page faults on replay (see [Memory cost of
the resident Wasm
memories](#memory-cost-of-the-resident-wasm-memories)). Any change must be
re-measured against M24 criterion 1.

To measure another value, change `LINEAR_MEMORY_KEEP_RESIDENT_BYTES` in
`crates/kronik-runtime/src/engine.rs`, run the 64-actor `perf-m1` row, and
record the numbers in this file before changing the default.

## The metrics registry (issue #273)

Every turn, connection frame, log write and HTTP request records a metric,
about 5 000 recordings a second at M24's load. Until 2026-11-22 each one
built an owned key (a vector and a string per label), locked the registry's
one mutex and looked the key up in a map ordered by strings. Each catalog
entry's series now sit behind a lock of their own, on a cache line of their
own, sorted by a hash of the label set that does not depend on the order
of the labels: a recording probes with the caller's labels as they are and
allocates only on the first use of a label set.
`crates/kronik-metrics/tests/allocations.rs` counts the heap allocations
of every recorder with a global allocator of its own: none after the first
use.

### Method

- Time per recording, in a release build of `kronik-metrics` alone: a
  three-label counter and one without labels in a tight loop on one
  thread, then two and eight threads recording eight different metrics at
  once, with the time each thread took per recording.
- M24 criterion 1 as in [Long-lived connections
  (M24)](#long-lived-connections-m24), from glibc release builds of `main`
  at `997e3807` and of the same commit with the change, a run of each
  build in turn. On the development machine, with other workloads running,
  the daemon and the load generator ran in one systemd scope confined to
  four of its eight CPUs (so the daemon's default concurrency was 32) with
  CPU weight over the rest. Three pairs wrote the log to the disk as
  usual, with a 4 KiB `O_DSYNC` write sampled every two seconds next to
  the run; two pairs wrote it to tmpfs, so that no turn waits on that disk.

### Results (2026-11-22)

| Recording | Before | After |
| --- | ---: | ---: |
| Heap allocations after the first use of a label set with three labels | 4 | 0 |
| One thread, three labels | 102 to 136 ns | 113 to 150 ns |
| One thread, no label | 33 to 40 ns | 15 to 22 ns |
| Two threads on different metrics | 478 to 496 ns | 110 to 147 ns |
| Eight threads on different metrics | 2.8 to 3.0 µs | 163 to 251 ns |

On one thread a recording with labels takes the same time: hashing the
label set costs what the four allocations cost. The mutex is the convoy:
with the one lock, two threads recording different metrics each took four
times longer per recording than one, and eight took twenty-five times
longer.

M24 criterion 1, a run of each build in turn. Every run delivered every
message, kept the 1 000 connections open and left no dead letter. Neither
build meets the p99 or the growth condition on this machine: during the
first table's runs its disk answered the 4 KiB `O_DSYNC` write in 15 to
21 ms on average (1.08 ms in [Machines](#machines)), and other workloads
kept the load average between 3 and 13.

| Build | p50 / p90 / p99 / max | `VmHWM` | Heap growth (`RssAnon`) | Daemon CPU | 4 KiB `O_DSYNC` write |
| --- | --- | ---: | ---: | ---: | --- |
| Before | 21.0 / 67 / 4 027 / 8 046 ms | 772 MiB | +152 MiB | 1.17 cores | 7 ms, after the run |
| After | 28.3 / 90 / 2 282 / 4 463 ms | 713 MiB | +91 MiB | 1.14 cores | 21 ms, max 406 ms |
| Before | 22.0 / 61 / 2 349 / 5 622 ms | 698 MiB | +98 MiB | 1.14 cores | 15 ms, max 196 ms |
| After | 22.0 / 66 / 2 617 / 6 047 ms | 711 MiB | +135 MiB | 1.08 cores | 17 ms, max 346 ms |
| Before | 21.5 / 52 / 1 309 / 4 728 ms | 688 MiB | +64 MiB | 1.02 cores | 16 ms, max 495 ms |
| After | 20.4 / 61 / 4 429 / 8 924 ms | 757 MiB | +141 MiB | 1.12 cores | 19 ms, max 675 ms |

| Build | p50 / p90 / p99 / max | `VmHWM` | Heap growth (`RssAnon`) | Daemon CPU |
| --- | --- | ---: | ---: | ---: |
| Before | 14.9 / 28 / 1 040 / 2 783 ms | 748 MiB | +121 MiB | 1.05 cores |
| After | 15.5 / 30 / 1 074 / 3 578 ms | 707 MiB | +88 MiB | 1.13 cores |
| Before | 15.5 / 53 / 1 510 / 4 293 ms | 680 MiB | +156 MiB | 1.16 cores |
| After | 14.9 / 28 / 755 / 3 087 ms | 703 MiB | +83 MiB | 1.10 cores |

The second table is the tmpfs pairs. p99 and the heap growth move as much
between two runs of one build as between the builds, on the disk and on
tmpfs: at this load the registry is a few microseconds of a turn, and the
run cannot tell the change from the machine's noise. The runs of the change
are not worse: on the disk they overlap the unchanged build's (p99 1.3 to
4.0 s before and 2.3 to 4.4 s after; the slowest run of the change is the
one with the slowest disk write, 675 ms), and on tmpfs both had the lower
p99 and the smaller heap growth.

## An event page's cost (issue #1908)

Every page of the native event source (`GET /v1/events`, and the streams
behind `/v1/events/stream`, `/v1/events/ws` and `kronik events tail`)
captured a reader from LSN 1. The capture listed the log directory twice
and opened, measured and header-read every retained segment, whatever the
cursor. The stream pump repeated that every 100 ms for each client while
its cursor was at the head, where the page itself reads nothing. At the
default segment age of 60 s a node with a week of retention keeps about
10 000 segments.

That change captured from the cursor's next LSN: one listing, one head read
and only the segments from that LSN to the head. Issues #2064 and #2621
below bound the opens and share the listing. A
stream whose cursor is at the applied head captures no reader. At rest it
waits for the applied LSN to advance, and after a round that read records it
keeps the 100 ms tick, so traffic does not speed it up.

### Results (2026-12-15)

Debug builds of `main` at `17f71987` and of the same commit with the change.
Each served 27 000 turns of `counter` at 300 turns/s over 90 s with
`segment_max_age_s = 1`, which leaves about 90 segments, 11 MB in all.
`strace` counted
the daemon's opens of a segment and of the log directory.

| | Before | After |
| --- | ---: | ---: |
| One `kronik events list` page at the head: segments opened | 91 | 1 |
| The same page: log-directory listings | 2 | 1 |
| An idle `kronik events tail` at the head, 5 s: segments opened | 1 001 | 0 |
| The same 5 s: log-directory listings | 22 | 0 |
| A record applied under that tail: printed after the command answered | 2.6 s | 6 ms |

Before the change the traced tail polled eleven times in those 5 s: each
poll opened every segment before it found nothing to read, which is also why
it printed the record 2.6 s later. With 300 turns/s flowing under a stream
at the head, the stream received 58 cursor frames in 11 s before the change
and 49 after.

`crates/kronik-api/src/event_stream.rs` counts opens and listings through the
test `Env`'s file system: over 200 segments a page at the head opens one
without another listing, a page from a cursor opens no segment before it,
and a stream at the head captures no reader until a record is applied.

## A secret-scrub matcher per item (issue #1914)

#1174 kept one secret-scrub matcher per export batch. Two paths still built
one for each item. `project` built one for every record of an event page
(`GET /v1/events`, and the streams behind `/v1/events/stream`,
`/v1/events/ws` and `kronik events tail`) and of every webhook delivery,
which is one record. Every scrubbed answer of the admin API, such as an
actor's state, its history, a turn or its trace, built one from the whole
retained inventory. Building the output matcher costs more than scrubbing
the item, and it grows with the inventory.

A page now shares one `LogScrubber` across its records. The node keeps the
output matcher of its certified inventory under the coverage fingerprint,
and the webhook and the API reuse it while the publication is unchanged:
one matcher per secrets publication, not one per consumer. A matcher that
cannot be built is not kept, and the answer is the same as before,
`SECRET_UNAVAILABLE` from the API and a withheld field in a webhook.

### Results (2026-12-16)

Debug builds of `main` at `f56f1d0d` and of the same commit with the
change, on a development machine with eight vCPUs. Each time is a median,
of 31 pages, of 51 responses or of 60 builds. These are individual runs on
a shared machine, not a throughput guarantee.

| | Before | After |
| --- | ---: | ---: |
| A page of 100 audited records, one secret: matchers built | 100 | 1 |
| The same page: time | 39 ms | 6.5 to 8.4 ms |
| Ten webhook deliveries, one secret: matchers built | 10 | 1 |
| Fifty answers of `GET /v1/actors/counter/a7`, one secret: matchers built | 50 | 1 |
| The same answer, one secret: time | 0.70 ms | 0.46 ms |
| The same answer, 100 secrets: time | 23 ms | 13 to 14 ms |

Building the matcher alone took 0.4 ms for one secret, 1.1 ms for ten, 7
to 9 ms for a hundred, 65 ms for a thousand and 0.65 s for ten thousand,
about 65 µs a secret. A page with an empty inventory took 5 to 7 ms before
the change and after it: that is the projection of its records.

`crates/kronik-fleet/tests/events.rs`,
`crates/kronik-api/tests/free_output_scrubbing.rs` and
`crates/kronik-sched/src/scrub/tests.rs` count the builds with
kronik-effects' `test-util` counter: a page of 100 records and ten webhook
deliveries each build one, fifty responses under one inventory build one,
and a kept matcher is rebuilt only for another coverage fingerprint.

Event pages and export batches now reuse the node's matcher too (#2620).
Each page or batch still uses the certified inventory captured for that
read. If the matcher cannot be built, the scrubber withholds text rather
than using the previous inventory. `crates/kronik-api/tests/audit.rs`
checks that ten event pages and the audit reads share one build.
`crates/kronik-otel/src/sink.rs` checks that the trace and audit exporters
share one build across batches and scrub with the new value after rotation.

## A keystore check per sealed value (issue #1915)

A sealer keeps unwrapped subject keys in a cache bound to the keystore's
revision ([M8 §2](design/m8-privacy.md#2-keystore)). Before it used a cached
key it checked that revision: the custody of `keys/keystore.db`, the master
check, `data_version` and the semantic revision, three statements compiled
anew each time, under the keystore's connection lock. Every value a turn
sealed and every value an event page, a state read or a turn's input
opened paid for that check.

The daemon's sealers now check at most once a second (`RECHECK`,
[ADR 0198](adr/0198-check-the-keystore-once-a-second.md)) and answer from
the cache in between. A commit through the keystore in the daemon, such as
an erasure, and a new keystore copy in a shard node's slot are still seen at
once. The statements of the check are prepared once per connection.

### Results (2026-12-16)

Release builds of `kronik-privacy`'s unit tests at `main` (`ee63d778`) and
of the same commit with the change, on a machine of the gate machine's type
(AMD EPYC Genoa, 4 vCPU). A throwaway test sealed the values of one subject
or of 64, opened each once to warm the cache, then timed 200 000 opens;
each time is the median of five alternating runs. `strace -f -c` counted
the system calls of 1 000 and of 21 000 opens, and the table gives the
difference per open.

| | Before | After |
| --- | ---: | ---: |
| An open of a sealed value, one subject | 25.4 µs | 1.9 µs |
| The same, 64 subjects in turn | 25.4 µs | 1.9 µs |
| System calls per open | 15 | 0 |
| Keystore checks in 1 000 opens of one value | 1 000 | 1 |

Of the 15 system calls, eight were `fcntl` locks of the WAL index around
SQLite's reads, and seven were the custody check: four `statx`, an
`openat`, a `close` and a `newfstatat`.

`crates/kronik-privacy/src/keystore/revision_tests/recheck.rs` counts the
checks and key reads: a thousand opens of one value check the keystore once
and read its key once, and 64 subjects opened again after a warm-up read no
key.

## A secret-scrub matcher per audit record and field (issue #1938)

#1914 kept the output matcher of the certified inventory on the node for the
API's answers and the webhooks. The audit paths still built one from the
whole retained inventory for each item. `GET /v1/audit`, behind
`kronik audit show`, built one for every record of a page. An audit event
built one for its reason, its target and each detail field, and a mutation
one for its audit reason. Every `/metrics` scrape and every OTLP metrics
push built one for its label values.

They now share the matcher the node keeps while the secrets publication is
unchanged: one per publication. An audit event scrubbed against a value the
inventory does not hold yet, the candidate of a `secret restore`, builds
one matcher for all its fields. What is written and read is the same as
before. A matcher that cannot be built withholds every field. Without a
certified inventory the page and the scrape answer `SECRET_UNAVAILABLE`, an
operator's audit event is refused, and a system event withholds its reason
and keeps its target.

### Results (2026-12-16)

Release builds of `main` at `66d2826a` and of the same commit with the
change, on a machine of the gate machine's type (AMD EPYC Genoa, 4 vCPU). A
throwaway test read `GET /v1/audit` pages of 100 audited records, each with
a secret in a detail field, and recorded audit events with a reason, a
target and three detail fields. Each time is the median of 31 pages, after
the first, or of 31 events, and the range is that of three alternating
runs.

| | Before | After |
| --- | ---: | ---: |
| A page of 100 audited records: matchers built | 100 | 1 |
| The same page, one secret: time | 1.9 to 2.1 ms | 0.79 to 0.92 ms |
| The same page, 100 secrets: time | 25 to 27 ms | 1.7 to 1.9 ms |
| An audit event with a reason, a target and three details: matchers built | 5 | 1 |
| The same event, 100 secrets, with its commit: time | 5.2 to 5.5 ms | 4.1 to 4.7 ms |
| Fifty `POST /v1/tokens` under one inventory: matchers built | 251 | 1 |
| Fifty `/metrics` scrapes, or fifty OTLP metrics pushes: matchers built | 50 | 1 |

The first page after a publication builds the matcher: 2.0 to 2.7 ms with
100 secrets, against 27 to 30 ms before. Under 100 secrets a page and an
event still cost about 1 ms more than under one. That is the certified read
they start with, which loads the store row of every retained value
(`probe_store_identity`): alone it took 0.83 ms for 100 secrets and 8 µs
for one.

`crates/kronik-api/tests/audit.rs`, `crates/kronik/src/admin.rs` and
`crates/kronik-otel/src/metrics.rs` count the builds with kronik-effects'
`test-util` counter. A page of 100 records builds one matcher and the pages
after it none, and an audit event with a reason, a target and three detail
fields builds one. Fifty audit events, fifty token creations, fifty scrapes
and fifty pushes under one inventory build one each.

### Certified reads with many retained versions (issue #2622)

The timings above and those for blob downloads below predate batching.
A certificate now holds one shared snapshot, its values and the ordered
physical versions to check. A read with built-in secrets takes the store's
connection lock once and runs one ordered query, including deleted versions.
It releases the lock before decrypting. A delete that names the same physical
version as a set does not cause a second decryption.

The check still reads and decrypts every required version on every read.
Its work and the temporary ciphertext it holds grow with the retained bytes.
An in-memory snapshot alone cannot tell whether the backing file has been
replaced or a single row damaged. Either must stop the read, even while the
snapshot is warm ([ADR 0108](adr/0108-durable-secret-coverage-watermark.md)).
`a_retained_probe_takes_one_lock_and_one_statement_for_the_whole_inventory`
counts connection locks and SQLite statements for 1, 112 and 128 versions.

## A segment open per turn of a history or a trace (issue #1947)

`GET /v1/actors/{kind}/{key}/history`, behind `kronik history`, and
`GET /v1/turns/{id}/trace`, behind `kronik trace`, read each turn at the
position `state.db` gives it. Every read opened the turn's segment, read
the entry's envelope, took the file's length and read the body: four trips
to the blocking pool, the open among them. A page of 100 turns made 400,
and a history filtered to one connection, which reads up to 5 000 turns,
20 000. A trace did the same for its turn and every turn of its causal
tree, and looked each one up in `state.db` again first.

A request now reads through one `PositionReader`, which keeps the segment
it read last open, with the length it had then: one open and one length
per segment, then two reads per turn. History reads newest first across
its pages, and a trace reads the turns in its turn's segment first and
then the others in log order, so each comes to a segment once.

### Results (2026-12-17)

Release builds of `main` at `d06533fa` and of the same commit with the
change, on a machine of the gate machine's type (AMD EPYC Genoa, 4 vCPU). A
throwaway test wrote 6 000 turns of one actor, each with a 200-byte state
write, 500 to a segment, on ext4, started a node over them and timed the
requests. Each time is the median of 31 requests after the first, and the
range is that of three alternating runs. The calls are those of one
request on segment files.

| | Before | After |
| --- | ---: | ---: |
| A history page of 100 turns in one segment: opens, lengths, reads | 100, 100, 200 | 1, 1, 200 |
| The same page: time | 7.0 to 9.9 ms | 3.6 to 4.3 ms |
| A history filtered to a connection, 5 000 turns in 10 segments: opens, lengths, reads | 5 000, 5 000, 10 000 | 10, 10, 10 000 |
| The same history: time | 334 to 358 ms | 160 to 170 ms |
| A trace of a tree of 4 turns in one segment: opens | 5 | 1 |
| The same trace: time | 0.38 to 0.71 ms | 0.25 to 0.33 ms |
| A trace of a tree of 998 turns in 12 segments: opens | 999 | 12 |
| The same trace: time | 70 to 82 ms | 34 to 39 ms |

Each read that remains, a turn's envelope and then its body, is still a
trip to the blocking pool: about 16 µs each here, and most of what the
scan of 5 000 turns still takes.

`crates/kronik-api/tests/positional_reads.rs` counts the same calls through
the test `Env`'s file system: a page of 100 turns across two segments, a
history filtered to a connection that reads 5 000 turns and a trace whose
turn is in a later segment than its root each open every segment they read
once and take its length once, and read each turn twice.
`crates/kronik-log/src/tests.rs` checks the reader alone, and that it reads
a turn appended to the segment it holds and one a rewrite moved.

## A segment's prefix read again for every audit page (issue #1948)

`GET /v1/audit`, behind `kronik audit show`, reads a page with one buffered
scan of the log from the page's `from` LSN (#1878). The scan started at the
header of the segment that holds `from`: every record before it was read
again in 64 KiB chunks and its CRC checked, though the page made no line
of it. A page 90% into a full segment read about 59 MB before its first
record, and paging through a segment read its prefix again for every page,
so the cost grew with the square of the segment.

The API now keeps, for the 16 most recent pages, where the record after the
last one each read is, while no reseal rewrites a segment. A page that
starts at one of those LSNs, the `next` of a page or the LSN after its
`applied_lsn`, reads the segment's header and then its own records from
there, each still CRC-checked. Bytes there that are not the record are not
trusted: the segment is then read from its start. A page from any other LSN
reads its segment from the start, as before.

### Results (2026-12-17)

Release builds of `main` at `4017468f` and of the same commit with the
change, on a machine of the gate machine's type (AMD EPYC Genoa, 4 vCPU). A
throwaway test wrote one 63 MiB segment of 551 429 audit events, on ext4,
started a node over it and read pages of 1 000 lines. The next page starts
at the `next` of the page before it, and a first page at an LSN no page
stopped at. Each time is the median of 31 requests after the first, and the
range is that of three alternating runs.

| | Before | After |
| --- | ---: | ---: |
| The next page, 10% into the segment | 13.7 to 17.1 ms | 6.0 to 6.2 ms |
| The next page, 50% in | 48.7 to 48.9 ms | 6.0 to 6.8 ms |
| The next page, 90% in | 80.6 to 88.9 ms | 5.8 to 6.2 ms |
| A first page, 90% in | 86.3 to 92.1 ms | 85.1 to 86.3 ms |
| All 552 pages of the segment, from LSN 1 | 27.9 to 28.4 s | 3.6 to 3.8 s |

What a page still costs is its own 1 000 records: reading, checking and
decoding them and making their lines, wherever they are in the segment.

`crates/kronik-api/tests/audit.rs` counts the reads through the test `Env`'s
file system: the page after one that stopped 100 000 records into a segment
reads the segment's header and then nothing before its first record.
`crates/kronik-log/src/tests.rs` checks the reader alone: a read from a
record's position reads nothing before it and still checks the CRC of the
records it reads, and one from a position that does not hold the record
reads the segment from its start.

## A blob download read twice (issue #1949)

`GET /v1/blobs/{hash}/content`, behind `kronik blobs get`, answers with the
exact `Content-Length` of the blob as the secret output matcher scrubs it.
It read the whole blob to count that length and then read it again to send
it: each pass read every frame, checked its CRC or opened its seal, and
scrubbed it. A part named by `offset` and `len` was counted the same way,
so 64 KiB at the start of a 100 MiB blob read all its 1 600 frames before
it sent a byte. Each request also built the output matcher from the whole
secret inventory twice, once for each pass.

A download now uses the matcher the node keeps for its certified inventory
(#1914), which both passes share without building it. The counting pass
stops at the frame that completes the part, and it keeps a part of at most
1 MiB, which is then sent without a second pass. A larger part, and so a
whole blob larger than 1 MiB, is still read again as it is sent: the
response keeps its exact `Content-Length`, and a frame that fails then
still cuts the body short of it. What a download holds still does not grow
with the blob: the part it keeps is at most 1 MiB.

### Results (2026-12-17)

Release builds of `main` at `5d717095` and of the same commit with the
change, on a machine of the gate machine's type (AMD EPYC Genoa, 4 vCPU). A
throwaway test had the `media` guest write blobs of 10 MiB and 100 MiB,
which hold no secret value, on ext4, registered 100 secrets and timed
downloads through the API after a first one: the whole blob 11 times, and
64 KiB at its start, in its middle and at its end 51 times each. Each time
is a median, the CPU time is the process's user and system time per
request, and the range is that of three alternating runs. The frame reads,
the reads of the blob's file after its header, were the same in every run.

| Download | Frame reads before | Frame reads after | Time before | Time after | CPU before | CPU after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 MiB, whole | 320 | 320 | 194 to 205 ms | 194 to 219 ms | 195 to 208 ms | 195 to 221 ms |
| 10 MiB, 64 KiB at the start | 162 | 2 | 101 to 103 ms | 1.6 to 1.7 ms | 101 to 103 ms | 1.6 to 1.8 ms |
| 10 MiB, 64 KiB in the middle | 242 | 82 | 151 to 152 ms | 51 to 61 ms | 151 to 152 ms | 51 to 61 ms |
| 10 MiB, 64 KiB at the end | 320 | 160 | 199 to 204 ms | 99 to 122 ms | 200 to 204 ms | 99 to 121 ms |
| 100 MiB, whole | 3 200 | 3 200 | 1.99 to 2.01 s | 1.97 to 2.27 s | 1.99 to 2.00 s | 1.98 to 2.26 s |
| 100 MiB, 64 KiB at the start | 1 602 | 2 | 0.97 to 1.00 s | 1.6 to 2.2 ms | 0.96 to 0.99 s | 1.6 to 2.2 ms |
| 100 MiB, 64 KiB in the middle | 2 402 | 802 | 1.45 to 1.55 s | 487 to 592 ms | 1.45 to 1.54 s | 485 to 590 ms |
| 100 MiB, 64 KiB at the end | 3 200 | 1 600 | 1.94 to 2.02 s | 0.98 to 1.20 s | 1.93 to 2.01 s | 0.97 to 1.19 s |

Each download built two matchers before the change and none after it: the
first download under the inventory built the one the node keeps. The
second run with the change was the slowest of the three in every case,
which widens its ranges. A whole download of a blob larger than 1 MiB still
reads it twice and takes as long as before: the two matchers it no longer
builds took little next to its frames.

With 1 000 secrets, in two alternating runs on a second machine of the same
type, 64 KiB at the start of the 10 MiB blob took 111 to 112 ms before the
change and 9.3 ms after it, and at the start of the 100 MiB blob 0.98 to
1.01 s and 9.9 to 10.0 ms. A request still takes a snapshot of the
inventory and checks it against the secret store, as it did before the
change, and that grows with the inventory: about 8 ms more for 1 000
secrets than for 100.

`crates/kronik-api/tests/blob_content.rs` counts the matchers with
kronik-effects' `test-util` counter and the frame reads through the test
`Env`'s file system: fifty downloads under one inventory build one matcher.
In a blob of 31 frames, the first 16 bytes read at most the first two
frames and the last 16 bytes each frame once, and the whole blob, which is
larger than 1 MiB, reads each frame twice. Every part, kept or sent by a
second pass, is that part of the whole output, and a frame that fails in
the second pass leaves the body short of its `Content-Length`.
`crates/kronik-effects/src/http.rs` checks that streams over a shared
matcher scrub as its source does and count their own values.

## A fork turn or trace scanned the whole fork log (issue #1950)

`GET /v1/turns/{fork}:{lsn}`, behind `kronik trace` and MCP `trace_turn`
for a fork's turns, read the whole segment that holds the turn to find it.
Its trace read the turn so, then read, checked and decoded every record of
the fork's log to keep the turns of one causal tree. The trace of an
isolated turn read all of `isolated.jsonl` and decoded every line. What a
fork turn or trace cost grew with the fork, not with the tree.

A fork now keeps `log/turns.db`, each turn's position and causal root, and
`isolated.idx`, the byte range of each isolated tree's lines in
`isolated.jsonl` ([ADR 0200](adr/0200-index-a-forks-turns.md)). A turn
reads its own record, a trace its tree's records with one open per segment,
as production's traces do (#1947), and an isolated trace its tree's lines.

### Results (2026-12-17)

Release builds of `main` at `037cb576` and of the same commit with the
change, on a machine of the gate machine's type (AMD EPYC Genoa, 4 vCPU). A
throwaway test wrote a fork log of 10 000 and one of 100 000 turns of about
325 bytes each, in appends of 10 000 records, which fit one segment, and an
`isolated.jsonl` of 1 000 trees of 4 turns (1.8 MB), on ext4. It then
called `Proposals::fork_turn` and `fork_tree`, which the API's handlers
call, for a turn of a tree of 4 near the log's end, and for an isolated
turn. Each time is the median of 31 calls after the first ones, and the
range is that of three alternating runs. The bytes are those one call read
from the fork's segments and `isolated.jsonl`.

| | Before | After |
| --- | ---: | ---: |
| A fork turn among 10 000: bytes read | 3.25 MB | 343 B |
| The same turn: time | 1.3 to 1.5 ms | 0.16 to 0.27 ms |
| A fork turn among 100 000: bytes read | 32.5 MB | 343 B |
| The same turn: time | 11.3 to 14.3 ms | 0.17 ms |
| A trace of 4 turns among 10 000: opens, bytes read | 2, 6.50 MB | 1, 1 711 B |
| The same trace: time | 9.7 to 10.0 ms | 0.31 to 0.34 ms |
| A trace of 4 turns among 100 000: opens, bytes read | 2, 65.0 MB | 1, 1 711 B |
| The same trace: time | 102 to 106 ms | 0.32 to 0.35 ms |
| An isolated trace of 4 turns among 1 000 trees: bytes read | 1.83 MB | 1 828 B |
| The same trace: time | 1.4 to 1.7 ms | 0.10 to 0.13 ms |

An isolated trace also reads `isolated.idx` whole: 18 KB for 1 000 trees.

The index costs its writes. Indexing 10 000 turns as they were appended
took 14 to 17 ms on top of the 57 to 68 ms of the appends, and 100 000
turns 117 to 132 ms on top of 807 to 938 ms. A write of one turn took 1.3
to 1.9 ms more, the index's transaction; the write itself took 13.6 to
14.1 ms with 10 000 turns in the log and 97 to 100 ms with 100 000, and
grows with the log's active segment, before the change as after it. The
index takes about 100 bytes a turn: 0.97 MB for 10 000 turns and 9.9 MB
for 100 000.

`crates/kronik-fork/src/proposal/turn_index.rs` counts the calls through
the test `Env`'s file system: a fork turn near the newest of 1 000 and of
10 000 opens its segment once and reads its record twice, its trace opens
each segment of its tree once and reads each of its records twice, and an
isolated trace reads its tree's lines with one read, the same bytes at both
lengths. `crates/kronik-fork/tests/proposals.rs` checks that a replay and
its catch-up leave an index of every turn of the fork's log, of the length
of its newest segment, which reads then use.

## A trace read its whole causal tree (issue #2052)

`GET /v1/turns/{id}/trace`, behind `kronik trace`, MCP `trace_turn` and the
admin UI's turn view, read and decoded every turn of the turn's causal tree
that `state.db` lists, then showed at most 1 000 descendants. An actor that
reschedules a timer keeps one tree, so opening any of its turns read every
turn it ever ran in the retained log.

A trace of a main turn now reads at most the 2 000 turns of its tree nearest
it in the log, 1 000 on each side when both have more, and, when the tree is
larger, the root input's actor's two oldest turns in it, which hold the root
input ([ADR 0205](adr/0205-bound-a-trace-by-the-turns-nearest-it.md)). The
queries walk `trees` from the turn's LSN, and the turn itself is no longer
read twice.

### Results (2026-12-20)

Release builds of `main` at `f133b3ac` and of the same commit with the
change, on a machine of the gate machine's type (AMD EPYC Genoa, 4 vCPU). A
throwaway test wrote 101 000 turns of one actor, each with a 200-byte state
write, 500 to a segment, on ext4: a tree of 100 000 turns, its root at LSN 1
and every other turn a child of it, then 1 000 turns of a tree each. It
started a node over them and timed the traces. Each time is the median of 11
requests after the first, and the range is that of three alternating runs.
The records and opens are those of one request on segment files.

| | Before | After |
| --- | ---: | ---: |
| A trace of the root of the 100 000-turn tree: records, opens | 100 001, 200 | 2 001, 5 |
| The same trace: time | 3 775 to 4 285 ms | 69 to 73 ms |
| A trace of the tree's middle child: records, opens | 100 001, 200 | 2 003, 6 |
| The same trace: time | 3 755 to 3 872 ms | 65 to 74 ms |
| A trace of the tree's newest child: records, opens | 100 001, 200 | 2 003, 6 |
| The same trace: time | 3 738 to 3 842 ms | 65 to 72 ms |
| A trace of a tree of one turn: records | 2 | 1 |
| The same trace: time | 0.16 to 0.31 ms | 0.12 to 0.13 ms |

Before and after, the root's answer had 1 000 descendants and each child's
one ancestor. After the change the answers also have `truncated_by`:
`["descendants", "turns"]` for the root and `["turns"]` for the children.

`crates/kronik-api/tests/positional_reads.rs` counts the calls through the
test `Env`'s file system: a trace of a child in the middle of a tree of
4 001 turns reads the 1 000 turns on each side of it and the root's first
two, and one of the root its first 2 000 children, each segment opened
once; a trace of a tree of four turns reads each of them once.

## A first sighting read each table twice per column and value (issue #2051)

The first write that presents a secret value replaces it in every user cell
of the actor's SQL database, inside the turn
([ADR 0158](adr/0158-sql-secret-scrub-scans-once.md)). That scan ran two
`UPDATE` statements per column and value, one for text cells and one for
blob cells, and `instr` cannot use an index, so each statement read the
whole table: a table of 8 columns was read 16 times for one secret. The
scan runs at SQL end of the turn, on the turn's task, with the actor's
connection held.

The scan now reads each table once per value to find the columns that hold
it in a text cell or a blob cell, and runs only those columns' statements
for that cell type. A statement over cells that hold no value changes no
row, so the replaced bytes and the changeset are the same, its rows in the
same order (ADR 0158, amendment of 2026-12-20). A table whose probe would
be longer than SQLite's 1 MiB statement limit, or would have more than
about 1 000 columns, runs every statement as before.

### Results (2026-12-20)

Release builds of `kronik-store`'s unit tests at `main` (`01f7fac0`) and of
the same commit with the change, on a machine of the gate machine's type
(AMD EPYC Genoa, 4 vCPU). A throwaway test filled a table of 8 columns, 6
text and 2 blob, with 200 000 rows in an actor database on tmpfs (53 MiB,
and a WAL of the same size). It then timed SQL end of a turn that inserted
one row and revealed new secrets: the scrub and the capture of the
changeset. Each time is the median of 9 turns, and the range is that of
three alternating runs.

| | Before | After |
| --- | ---: | ---: |
| One secret, in no cell: reads of the table | 16 | 1 |
| The same: time | 352 to 367 ms | 111 to 113 ms |
| One secret, in one text cell: reads of the table | 16 | 2 |
| The same: time | 356 to 367 ms | 137 to 139 ms |
| Five secrets, in no cell: reads of the table | 80 | 5 |
| The same: time | 1.80 to 1.82 s | 0.54 to 0.56 s |

The database was in memory, so a read cost its tests of the cells more than
its pages: the probe still runs `typeof` and `instr` on every text and blob
cell, once per value, and that is most of what the turn still takes. A
table that does not fit in memory was not measured.

`crates/kronik-store/src/sql/tests.rs` counts the rows the scan reads with
SQLite's full-scan step counter: a table of 8 columns is read once for one
new secret, not 16 times, twice for two, and twice for a secret in one text
cell, the probe and that column's text statement. It also scrubs the same
tables with and without the probe and compares the cells and the
changesets byte for byte, and checks that a table too wide for the probe
still runs every statement.

## A secret matcher per effect and frame of a turn (issue #2053)

#1914, #1938, #1949 and #1174 kept one matcher per secrets publication for
the API, the audit, the export and OpenTelemetry. A turn still built the
matchers of the secrets it had revealed or used at every site that needed
one: the literal matcher for each fetch, twice for a streamed one, and for
each call, and the output matcher for each `send-now` frame, the turn's
logs and its output. A fork turn built the literal one for each fetch and
call. #1914 measured a build at 0.4 ms for one secret and 7 to 9 ms for a
hundred.

A turn now keeps both matchers in its effect state: each is built the first
time the turn needs it and again only once the turn has revealed or used
another secret, and its fetches, calls, frames, logs and output share it. A
fork turn keeps its literal matcher the same way, and builds it again when
the model simulator's secret snapshot is another publication. What a turn
records, sends and logs is the same.

### Results (2026-12-20)

Debug builds of `kronik-sched`'s integration tests at `main` (`5a062d42`)
and of the same commit with the change, on a development machine with
eight vCPUs (AMD EPYC 9354P) that other builds shared. A throwaway test
started a node on one thread with the secret `k1` set, ran each turn of the
`counter` kind 61 times and each connection turn of the `room` kind 31
times, and counted the builds with kronik-effects' `test-util` counters.
Each time is the median of the turns, and the range is that of three
alternating runs. The builds are the turn's own, without those of the
turns it called or sent a message to.

| | Before | After |
| --- | ---: | ---: |
| A turn that reveals `k1`, fetches with it, computes an HMAC and logs: literal, output matchers built | 1, 2 | 1, 1 |
| The same turn: time | 34 to 39 ms | 31 to 34 ms |
| A turn that fetches, reveals `k1`, then makes four fetches and two calls: literal, output matchers built | 7, 1 | 2, 1 |
| The same turn and its two callee turns: time | 84 to 93 ms | 76 to 80 ms |
| A connection turn that sends 100 `send-now` frames: literal, output matchers built | 0, 101 | 0, 1 |
| The same turn: time | 554 to 582 ms | 482 to 530 ms |
| A connection turn that reveals a secret and sends it with `send-now` and `send`: literal, output matchers built | 0, 2 | 0, 1 |
| The same turn: time | 31 to 32 ms | 32 to 34 ms |

The second turn builds its literal matcher twice: once for its first fetch,
before the reveal, and once after it. A turn saves the builds it no longer
makes: the turn of 100 frames about 0.5 ms a frame, close to #1914's build
time. One build fewer, as in the last turn, is within the noise of the
shared machine.

`crates/kronik-sched/tests/effects.rs` and
`crates/kronik-sched/tests/connections.rs` count the builds on a node that
runs on the test's thread: five fetches and two calls build one literal
matcher, two when the turn reveals a secret after its first fetch, and
twenty `send-now` frames or the frame of a revealed value one output
matcher with the turn's output.

## A page from an old cursor opened every segment after it (issue #2064)

#1908 made a page capture its reader from the cursor's next LSN, but the
readset still held every segment from there to the applied head. A page
reads at most 256 records for the event feed, 64 for a stream round and
the batch for an export or a webhook, yet a page from an old cursor opened,
measured and header-read every segment after it, and the next page did the
same for the rest. An export follower without a resume point held every
retained segment. Catching up across `M` segments cost `O(M)` opens a page.

A reader holds no segment: it reads the head with one `read_at` and keeps
the segment listing. A page opens the segments that can hold its records,
from that listing, and closes them when it returns.

### Results (2026-12-20)

Debug builds of `kronik` at `main` (`e4944619`) and of the same commit with
the change, on a development machine with eight vCPUs (AMD EPYC 9354P) that
other builds shared. Each daemon ran with `segment_max_age_s = 1` and
served `counter` turns from 16 parallel clients for 60 s, which left about
60 segments. A throwaway script then paged `GET /v1/events` with
`limit=256` from no cursor until `more` was false, and `strace` counted
the daemon's opens of a segment during each page.

| | Before | After |
| --- | ---: | ---: |
| Segments | 59 | 60 |
| Pages to the head | 85 | 64 |
| Segment opens over the catch-up | 2 649 | 187 |
| Segment opens of the largest page | 60 | 4 |

The runs served a different number of turns, so the page counts differ.
Before the change the first page opened every segment and each later page
every segment from its cursor on; after it a page opens the head's segment,
which the capture reads, and the one or two that hold its records.

`crates/kronik-sched/src/node/records/export_reads.rs` counts the same
through the test `Env`'s file system: catching up across 301 segments with a
reader per page, every capture opens only the head's segment and every page
only the segments of its records.

## An export batch listed the log to find a retention gap (issue #2066)

Before each batch, and every second while a sink asked for a retry, the
export follower listed and sorted every retained segment only to compare
the oldest with its cursor. A webhook exports one record a batch, so the
node listed the log once a record for each webhook, on top of the listing
of the batch's own reader (#2064).

The follower now keeps the oldest segment of its last listing and looks
that one file up. Retention deletes the oldest segment first, so while it is
there and starts at or before the next record, no record after the cursor
went. The follower lists the log again only when the file is gone or the
cursor is before it, and only a listing reports a gap.

### Results (2026-12-20)

Debug builds of `kronik` at `main` (`f1be7915`) and of the same commit with
the change, on a development machine with eight vCPUs that other builds
shared. Each daemon ran with `segment_max_age_s = 1` and a `file://` audit
sink with `batch_records = 1`, so every record is a batch, as for a
webhook. A throwaway script sent 400 `counter` turns over about 40 s, which
left about 50 segments, waited for the export to catch up, then counted
with `strace` the daemon's listings of the log directory while the export
sent 200 more records. Two runs of each gave the same counts.

| | Before | After |
| --- | ---: | ---: |
| Segments | 48 to 50 | 50 to 51 |
| Records exported | 200 | 200 |
| Listings of the log | 400 | 200 |

The remaining listing was the one each batch's reader took to find the
segments of its records. Issue #2621 removes that repeated work.

## Event pages and exports share the segment listing (issue #2621)

For an unchanged log, readers on a node share one sorted list of segment
starts. A page searches it for the first segment it needs. A capture checks
that the oldest segment still exists, since retention deletes oldest first.
It refreshes the list after a deletion, when the applied head reaches a new
segment, or after a reseal. A reader already in use keeps its own cut.

The node resolves the owned data and log directories once, on first use.
The retention probe checks their identities against the held directories.
The deploy lock protects the epoch and applied position, not filesystem work.
Each capture still checks the head record and the original execution and
epoch before returning.

`crates/kronik-sched/src/node/records/export_reads.rs` counts one listing
across hundreds of segments with a reader per page, one more for two readers
after a roll and one more after deletion. The follower's separate gap check
and the reader each list once for a backlog of one-record batches
(`the_gap_check_lists_the_log_once_and_again_after_retention`).

## Every export cursor save rewrote the manifest on its own (issue #2065)

Every export stream of a data directory keeps its cursor in
`<data>/export.json`. Each save replaced the whole file, with a file fsync
and a directory fsync, under one lock that all streams shared. A webhook
saves twice per record, its pending page before the POST and its cursor
after the acknowledgement, so W webhooks at R records a second needed
2·W·R replacements a second, one at a time.

A save is now queued, and the writer that holds the lock takes every
queued save as one round and replaces the file once for all of them
(ADR 0208). A save still returns only once a durable file holds it.

### Results (2026-12-20)

Debug builds of `kronik` at `main` (`2cc85c36`) and of the same commit with
the change, on a development machine with eight vCPUs that other builds
shared. The data directory was on the machine's ext4 disk. A throwaway
script ran each daemon with eight webhooks to a local receiver that
acknowledged every POST, and counted the renames onto `export.json` with
inotify. Each record was a token created through the API.

- **Backlog:** eight parallel clients committed 200 records with no
  webhook configured, then the daemon restarted with the eight webhooks,
  which each delivered the 204 events from the start of the log.
- **Live:** the eight webhooks were configured while the clients committed
  the 200 records.

| | Before | After |
| --- | ---: | ---: |
| Backlog: POSTs | 1 632 | 1 632 |
| Backlog: replacements of `export.json` (three runs) | 3 304 each | 1 592 to 1 682 |
| Backlog: time to catch up | 14.6 to 17.1 s | 7.7 to 11.9 s |
| Live: POSTs | 1 600 | 1 600 |
| Live: replacements of `export.json` (two runs) | 3 200 each | 1 552 and 1 638 |

Before the change every save was a replacement: two for each POST, and the
saves of the webhooks' start. After it, a round held two saves on average
in these runs, because a debug build's follower spends most of a record
preparing and posting it rather than waiting for its save. With more
streams or a slower disk, more saves wait while a replacement runs, and
the next round takes all of them.

`concurrent_streams_share_manifest_replacements` in
`crates/kronik-otel/tests/cursor.rs` counts the same through the test
`Env`'s file system: eight streams that each save 25 checkpoints at once
take at most 26 replacements, each with one file fsync and one directory
fsync. Before the change they took 200.

## Input copies on every turn for rare branches (issue #2147)

Besides the copy its guest gets, the scheduler copied the whole input of
every turn up to three more times: for the retry of a job that meets a
full blob store, on every turn of a node with blobs, as production runs;
into the `TurnBegin` of every new turn, which only a turn with an effect
writes; and, for a connection turn, the whole connection input after the
guest ran, which only an open turn uses to settle its open. Each copy is
a pass over the turn's body, message or frame.

A turn now shares its input with its effects and gives it to its record
without a copy. Its `TurnBegin` copies the input only when it is written;
a turn that meets a full blob store gives the input back for the retry;
and only an open turn copies its connection event. The guest still gets a
copy of its own: the runtime takes its request by value. What a turn runs
and records is the same.

### Results (2026-12-20)

Builds of `kronik-sched`'s integration tests at `main` (`d1c2a247`) and of
the same commit with the change, on a development machine with eight
vCPUs (AMD EPYC 9354P) that other builds shared (load average 11 to 13).
Each turn ran on a node with a blob store, on a runtime of two workers,
and had a payload of 512 KiB: a `probe` message to the `counter` kind,
which commits without an effect, and a text frame to the `room` kind,
which answers a command it does not know with a short frame. The counts
are of a debug build's allocations of at least 512 KiB while the turn ran.
The times are those of a release build: the median of 61 turns of each
kind, and the range of three alternating runs.

| | Before | After |
| --- | ---: | ---: |
| A message turn: payload-sized allocations | 6 | 4 |
| A message turn: time | 7.8 to 9.0 ms | 6.5 to 6.9 ms |
| A frame turn: payload-sized allocations | 8 | 5 |
| A frame turn: time | 7.6 to 8.3 ms | 5.9 to 6.4 ms |

The four allocations of a message turn are the guest's copy, the runtime's
lowering of it into the guest's types, and the log's encoding of the
record and then of its entry. The runtime lowers a text frame in two
steps. `crates/kronik-sched/tests/input_copies.rs` counts both turns with
the same allocator, and fails on a fifth allocation of the message turn
or a sixth of the frame turn.

## A copy of a broadcast per connection (issue #2151)

The hub queues one frame for all the connections of a broadcast, but the
gateway made every connection's bytes from it. Each WebSocket connection
copied the payload into a message of its own. Each SSE stream converted
the data to text, replaced its line ends in two passes and encoded the
event: four allocations of the payload's size. A broadcast allocated and
copied in proportion to its connections times its payload.

A queued frame now carries its bytes on the wire: the first writer of a
protocol makes the payload of the WebSocket message, or the chunk of the
SSE event, and the broadcast's other connections send the same buffer.
Text is checked to be UTF-8 once, and data without a CR is encoded without
the two passes. A client gets the bytes it got before.

### Results (2026-12-20)

Release builds of `kronik-gateway`'s integration tests at `main`
(`3e216e99`) and of the same commit with the change, on a machine with
four vCPUs (AMD EPYC-Genoa) that ran nothing else. A `room` actor
broadcast an event with 64 KiB of text to its 1,000 connections, whose
drivers ran on a runtime of four workers: WebSocket connections over
in-memory sockets whose clients read, and SSE streams whose response
bodies took every chunk. The counts are the allocations of at least
64 KiB from the message that asks for the broadcast until every client
has the event. The times are of the same span: the median of eight
broadcasts, and the range of three alternating runs.

| | Before | After |
| --- | ---: | ---: |
| WebSocket: payload-sized allocations | 1,011 | 12 |
| WebSocket: time | 26.9 to 31.6 ms | 20.8 to 26.1 ms |
| SSE: payload-sized allocations | 4,011 | 12 |
| SSE: time | 23.0 to 29.0 ms | 11.9 to 14.2 ms |
| SSE: held for 1,000 clients that have not taken the event | 62.6 MiB | 64 KiB |

Eleven of the allocations are the broadcasting turn's and the hub's, which
copies the frame once for its targets; the twelfth is the payload or the
chunk that the connections share. An SSE stream holds its chunk until the
client takes it: with 1,000 clients that had not, resident memory grew by
61 to 62 MiB before and by less than 1 MiB after.

The WebSocket library keeps a write buffer for each connection and copies
every frame into it. A connection's first frame of 64 KiB grows that
buffer, so the first broadcast made 1,000 more allocations and added about
66 MiB of resident memory, before and after; the table has the broadcasts
that follow it. Every WebSocket connection still copies the frame into its
buffer and writes it to its socket, whereas the SSE bodies of these runs
took their chunks and wrote them nowhere.

`crates/kronik-gateway/tests/fanout_copies.rs` counts a broadcast to 100
connections of each protocol with the same allocator, and fails when it
makes as many as 25 allocations of the payload's size, or when two SSE
streams send different buffers. The runs above had that test's rooms with
1,000 connections, nine broadcasts each, a clock, and an allocator that
also adds up the bytes live.

## A secret-scrub matcher per read of another shard (issue #2150)

#1914 kept the output matcher of a node's own certified inventory. On a
cluster of several shards, a read of another shard's actor, its history, a
turn, a trace or a page of dead letters is answered by the node that leads
that shard. That node has no secret store: shard 0's API sends its scrub
inventory with the read, and the node built an output matcher from the
whole inventory for every answer.

The shard's node now keeps the matcher with the inventory it was built
from, and uses it while the names and values it is sent are the same
([ADR 0214](adr/0214-a-shard-keeps-the-matcher-of-the-inventory-it-is-sent.md)).
A secret set or set again builds the next one. A deleted secret's value
stays in the inventory, so its delete builds none. The answers are the
same, and the read still carries the whole inventory: its 64 MiB limit
(#1740) is unchanged.

### Results (2026-12-20)

Debug builds of `main` at `74c3e9a3` with the change and of the same tree
without it.

**Two nodes in one process.** kronik-api's shard tests stand two local
nodes in for shards 0 and 1, with no cluster port between them. A throwaway
test set the secrets on shard 0, then timed 51 reads of
`GET /v1/actors/counter/one`, an actor of shard 1, through shard 0's API,
on a machine with four vCPUs (AMD EPYC Genoa). Each time is the median of a
run's reads. The rows of 1, 10 and 100 secrets give two alternating runs of
each build, and the row of 1,000 one run of each, during which other builds
shared the machine.

| | Before | After |
| --- | ---: | ---: |
| Fifty reads of another shard's actor, one secret: matchers built | 50 | 1 |
| The same read, one secret: time | 0.69 to 0.71 ms | 0.29 to 0.30 ms |
| The same read, 10 secrets: time | 2.2 ms | 0.95 to 0.99 ms |
| The same read, 100 secrets: time | 16.3 to 16.7 ms | 8.0 ms |
| The same read, 1,000 secrets: time | 161 ms | 75 ms |

After the change the read takes what a read of shard 0's own actor takes,
which was the same before the change and after it: 0.28 ms with one secret,
0.95 to 0.98 ms with 10, 7.8 to 8.1 ms with 100 and 77 to 78 ms with 1,000.

**Three members.** A cluster of three members and four shards on three
machines of four vCPUs each, which other builds shared during the runs.
Member 1 led shards 0 and 3, member 2 shard 1 and member 3 shard 2, for
both builds. With 301 secrets set, a throwaway script on member 1 timed 101
reads of `GET /v1/actors/counter/<key>` through the API socket for an actor
of each shard. Each time is the median of a run, and the table gives the
range of three runs.

| A read of an actor of | Before | After |
| --- | ---: | ---: |
| shard 0, the API's own node | 23.2 to 23.8 ms | 23.6 to 24.4 ms |
| shard 3, which member 1 leads too | 45.8 to 48.0 ms | 22.7 to 24.6 ms |
| shard 1, over the cluster port to member 2 | 63.5 to 66.7 ms | 32.9 to 33.3 ms |
| shard 2, over the cluster port to member 3 | 152 to 161 ms | 38.1 to 39.3 ms |

A secret set, set again and deleted on that cluster showed in the next read
of each of the four actors, scrubbed as shard 0's own answer.

`reads_of_another_shard_under_one_inventory_compile_one_matcher` in
`crates/kronik-api/tests/shards.rs` counts the builds with kronik-effects'
`test-util` counter: fifty reads of another shard's actor build at most one
matcher, also after a secret is set, set again or deleted, and each answer
is scrubbed as shard 0's own. Before the change the fifty reads built
fifty. `crates/kronik-sched/src/scrub/tests.rs` checks that the kept
matcher is rebuilt only for other names or values, and that an empty or
oversized inventory does not replace it.

## Appending to a continuous fork (issue #2263)

A message into a live fork and a proposal catching up with production
used to copy all retained turns before selecting the ones to log. The
writer now finds the first turn past the last logged LSN by binary search
and borrows the suffix. It releases the turn list before sealing or
writing any records. The cursor is an LSN, not a count: a preview may
already have discarded some logged turns.

`proposal::log_tests` in `kronik-fork` counts copies of four large inputs
while appending zero turns and one small turn. The inputs are SQL messages
in a `--no-pii` fork: they stay in memory but are concealed in the log,
so reopening the active segment cannot allocate their bodies. A snapshot
of the retained turns is the positive control. The test also reads the
log back and compares every record and LSN. This measures copies from
memory, not the cost of reopening the segment or building a diff.

## Staging a rollback by replay (issue #2678)

On a single node, staging looks up the last staged fork LSN and copies
at most 512 new records at a time. It releases the turn list before
writing each batch. The disk estimate still covers the whole replay,
but reads the records in place.

`proposal::log_tests::staging_copies_no_staged_inputs` stages 513 messages
across a batch boundary. Copying the retained turns allocates 4,196,672
bytes for the 64 large inputs. The test counts zero such bytes when
staging no new turns or one small turn, estimating space or comparing a
matching plaintext prefix. It writes the fork log before measuring the
one-turn case to exclude reopening that log. These are allocation counts,
not timings of the switch.

## Log point reads (issue #2705)

On Linux, run `cargo test --locked -p kronik-log --test point_reads -- --nocapture`.
The test appends a small policy record, batches of 64 policies with 16 KiB
of rules each, then another small record. It counts bytes requested from
the segment and all heap allocations, including the blocking pool's file
buffers. These are not physical disk reads or timings.

For the last record immediately after append, **each** of `read(lsn, lsn)`
and `lookup(lsn)` measured:

| Segment bytes | LSN | Bytes read | Heap bytes | Allocations |
| ---: | ---: | ---: | ---: | ---: |
| 1,050,114 | 66 | 47 | 5,174 | 39 |
| 67,203,138 | 4,098 | 16,454 | 21,581 | 39 |

The difference is the alignment of the last frame. With the writer's
[sparse positions](adr/0236-bounded-log-point-reads.md), the reader needs
the header, less than 32 KiB before the target, the target itself and at
most one chunk of read-ahead. For these small targets the test allows two
32 KiB chunks plus the header, under 128 KiB allocated and fewer than 128
allocations. It also checks the first record with a fresh reader, repeated
late reads after validation, active recovery and a segment roll.

The node uses `LogReader::with_writer`. Without a verified position, a
first late lookup must still check the prefix in chunks. This includes
standalone readers, replaced or evicted segments and files without change
tracking. Total I/O for that validation depends on the prefix length.
Listing the directory still depends on the number of segments.

## M32 benchmark and regression contract

The M32 targets are unchanged:

| Scenario | Required physical test environment and target |
| --- | --- |
| Counter | Three separate nodes, each 4 vCPU and 8 GB: at least 20,000 committed turns/s |
| Gateway | 5,000 requests/s with p99 below 50 ms |
| Distributed replay | At least 50 times the recorded production window's real duration |
| Leader replacement | A replacement leader within 10 s of node loss |
| State | 100 GB per node, including working snapshots and compaction |

Three processes on one host are not three machines or failure zones. The
historical single-node results above and the runner below do not close these
targets. No target is adjusted without an ADR and actual measurements.

### Reproducible public single-node control

`scripts/benchmark-single-node.py` exercises an already-built real daemon via
its public CLI/API and HTTP gateway. It starts only its own fresh fixture
directory and process group; it never installs a service, deletes an existing
data directory or loads an unrelated application. It measures committed
counter throughput, open-loop gateway p99, an identity replay in both modes,
and snapshot creation. Replay timing includes the public CLI round trip and
diff construction, and its production window is the fixed open-loop row,
not a faster release's variable-throughput row. This is **single-node
replay**, not distributed replay, and no leader-replacement or 100-GB result
is synthesized from it.

Example after building the binary and dependency-free load generator:

```sh
python3 scripts/benchmark-single-node.py \
  --binary target/release/kronik \
  --loadgen tools/loadgen/target/release/kronik-loadgen \
  --guest tests/guests/counter.wasm \
  --revision <exact-40-hex-source-commit> --rig-id <stable-test-rig-id> \
  --workdir /var/tmp/kronik-benchmark --port 47813
```

Run it in an isolated test environment with explicit resource limits. The
offline sandbox supplies a read-only source/toolchain container with 3 CPUs,
8 GiB memory, 128 processes, 6 GiB bounded scratch and a 900-s wall deadline;
its scratch is **tmpfs**. That setup is suitable for a functional smoke, not
disk/fsync or physical M32 acceptance. It only uses an already-local image
and cached dependencies; it never pulls an image or fetches a tool. Source,
toolchain and local image are explicit arguments. It runs with all
capabilities dropped and no host home, socket or host process/network
namespace.

The emitted `benchmark.json` is `kronik.benchmark/v1`. It records the exact
binary and guest SHA-256, source revision, rig id, placement, kernel,
architecture, filesystem, CPU/memory limits, generator and harness SHA-256, and
workload settings. Raw command results remain in the run directory. Repeated samples
use their median; errors, a missing result, a changed identity diff or omitted
root input fail the run. Preserve the binary, revision and raw results when
publishing a measurement. Do not publish a partial/failed run as a benchmark.

The maintained load generator keeps a fixed histogram instead of every
request's latency. Its path/header/body templates are parsed once per worker;
constant values remain borrowed and key substitutions reuse preallocated
buffers rather than allocating on every request. Quantiles conservatively
round upward by no more than 3.125%, with an exact maximum; response bodies are
drained through a bounded buffer. Numeric loopback/IP endpoints avoid unbounded DNS time. A complete
request has a five-second deadline. Unsupported framing, capped responses,
network failures, worker failures and unsent open-loop slots are errors, not
successful requests omitted from the denominator. `elapsed_seconds` is actual
measurement time including in-flight drain, and throughput uses that value,
not an invented duration.

### Between-release regression enforcement

```sh
python3 scripts/check-performance.py baseline/benchmark.json candidate/benchmark.json
```

The comparator fails a decrease greater than 10% for a higher-is-better
measurement or an increase greater than 10% for a lower-is-better measurement.
Exactly 10% is allowed. It refuses invalid/nonfinite numbers, duplicate or
missing scenarios, error-bearing measurements, incompatible units/directions,
changed guests, and changed rig/profile/workload configuration. A smoke
artifact cannot be compared to a physical-cluster artifact. Source/binary
provenance may differ between releases; the workload and generator must not.
It does not download, invent or silently skip a missing release baseline.

The comparator's synthetic tests are checks of enforcement, not performance
measurements. Current proof: the bounded offline sandbox invocation of
`python3 -B -m unittest discover -s scripts/tests -p test_check_performance.py`
passed 25 tests on 2026-10-31. This is not a physical benchmark result.
The comparator and its required test hook are on `main` at `425cc3fd`.
The broader Python suite now runs in the same existing CI step; the existing
examples step tests the standalone generator, and the existing SDK/product
step gates actual documentation and compatibility.
Comparing real release artifacts still requires the actual baseline/candidate
measurements from the same provisioned rig and workload.

The full public cluster benchmark depends on the cluster's actual startup,
join, routing, distributed replay and lifecycle consumers, which the cluster
track (M16–M19) will provide; a private RawNode fixture is not substituted.
Provisioning the three physical nodes and space for 100-GB state plus
snapshots/compaction remains necessary. The runner and comparator above
preserve that distinction rather than reducing M32's scope.

### Exercised local control, 2026-10-31

The real public-binary runner completed with exit 0 in the bounded offline
sandbox. This is a **debug-build functional smoke on tmpfs**, not an M32
hardware measurement or release-regression baseline. Source was commit
`d9b946f29e3152fe94f34da32a40ef35983ed302`; the exact executing binary digest
is retained rather than calling it a release build.

| Actual smoke setting/result | Observed |
| --- | --- |
| Resources | 3 CPU quota, 8 GiB memory, one process/node, tmpfs |
| Rows | 0.5 s requested, 0.1 s warmup, 4 clients, 8 keys, one repetition |
| Counter acknowledged throughput | 726.298 turns/s |
| Gateway | 20 requests/s; p99 8.912895 ms |
| Single-node identity replay, both modes | 5.378978928170382x; complete and unchanged |
| Snapshot creation through public CLI | 32.470348989591 ms |
| Load-generator boundary tests | 5 passed, 0 failed, 0 ignored |

The recorded result is summarized on the
[performance evidence](https://github.com/G-man3207/Kronik/wiki/Performance-evidence) page. Binary SHA-256:
`149fe62fe088267992a1eec40853947c89daab9c38b58acb44cf0bf6a1fc5408`;
load generator:
`d5694ef72b0dc6158eea937af9c9aa2fda5e615c06de33010135f895095cfb25`;
counter guest:
`747c8630dfe34766b8b29f81787145b0c5061acef875be5c2c04c8da4ea70fb5`.

The exercised inner commands were:

```sh
cargo test --locked --offline --manifest-path tools/loadgen/Cargo.toml
cargo build --locked --offline --manifest-path tools/loadgen/Cargo.toml
cargo build --locked --offline -p kronik
python3 -B scripts/benchmark-single-node.py \
  --binary target/debug/kronik \
  --loadgen target/debug/kronik-loadgen \
  --guest tests/guests/counter.wasm \
  --revision d9b946f29e3152fe94f34da32a40ef35983ed302 \
  --rig-id docker-3cpu-8g-tmpfs \
  --workdir /var/tmp/kronik-benchmark --port 47813 \
  --seconds 0.5 --warmup 0.1 --gateway-rate 20 \
  --repetitions 1 --concurrency 4 --keys 8
```

The build took 2 min 52 s and the complete group 237.34 s. These are
resource and proof-command timings, **not** substituted production/replay durations. The
runner measured those scenarios with actual monotonic clocks.

### Request-buffer and caller regression proof, 2026-10-31

The later bounded run used the actual published v0.3.0 musl binary
`1681833ad84da60622a6c196b8084bbe52a2deb8f6860a26c81dc9ea4f4a3947`
and the optimized, updated generator
`e9cebaee012ee0b000ef5c3c7055326ba62a2b4a6b0d4ae65dc6a69b2ce378b4`.
All seven generator boundary tests passed, including borrowed constant
templates and stable buffers across multiple key substitutions. The actual
public single-node smoke recorded 1002.206 committed turns/s, gateway p99
4.718591 ms at 20 requests/s, complete unchanged replay at
18.446705178995746x, and a snapshot in 16.251779161393642 ms. Its exact
result is summarized on the
[performance evidence](https://github.com/G-man3207/Kronik/wiki/Performance-evidence) page.
Different binary/build and generator provenance make it **not comparable**
to the earlier debug smoke as a between-release regression baseline, and
neither is physical M32 acceptance.

The same run reproduced the existing shell caller's failure masking using
its actual committed `d9b946f2` source, SHA-256
`7a5ff7ed8c8956ff49cea7cf65f852e04bcc6717e93adbaf6f49d0dafd6d3d19`.
With the real daemon and generator under the configured process limit, it printed
HTTP 503 and worker-spawn failures but returned **0** after all five rows.
The changed caller printed its first failing 64-client row, returned **1**,
and did not run the later rows. This is observed failing-before/passing-after
error propagation, not a fabricated success or a throughput result. Retained
raw measurements and statuses are summarized on the
[performance evidence](https://github.com/G-man3207/Kronik/wiki/Performance-evidence)
page.

That combined group's outer exit was 1: 60 of 61 Python tests passed and the
new source-dispatch inventory exposed six missing comma-less block arms in
its parser; its book command also selected the wrong directory, and the
historical v0.3 binary lacks the modern bounded-integrity candidate API.
Those separate failures were not hidden by the successful generator, caller
and benchmark checks. The dispatch parser was corrected with a permanent
block-arm regression case; book invocation and candidate prerequisites were
corrected without weakening the checks or regenerating the old corpus.

### Actual historical between-release gate, 2026-10-31

The final generator formats only the first recorded failure cause, rather
than allocating another diagnostic for every subsequent failed request.
All **eight** generator boundary tests passed, with no failed/ignored tests.
Its optimized binary SHA-256 is
`04ef44c2d970eaf9232ffa6f4ff43a92fd8174bc473a406ec94cbf8a6d878ef9`.

The real v0.1.0 and v0.3.0 published musl binaries then ran the same public
harness, guest, generator and isolated rig: 3 CPUs, 8 GiB, tmpfs, four clients,
eight keys, 2 s per measured row, 0.25 s warmup, 100 gateway requests/s, three
repetitions. Both completed with zero request errors. The actual comparator
returned **1**, correctly refusing the greater-than-10% gateway regression:

| Measured control | v0.1.0 | v0.3.0 | Gate |
| --- | ---: | ---: | --- |
| Committed counter turns/s | 996.503 | 926.867 | -6.98804%, pass |
| Gateway p99, ms | 5.111807 | 6.160383 | +20.5128%, **regression** |
| Single-node replay ratio | 19.80287999354438 | 19.604726621660145 | -1.00063%, pass |
| Snapshot creation, ms | 16.411247896030545 | 16.480289865285158 | +0.420699%, pass |

The comparator scans a baseline and a candidate report with
`python3 scripts/check-performance.py BASELINE CANDIDATE`; the recorded
reports for this comparison are summarized on the
[performance evidence](https://github.com/G-man3207/Kronik/wiki/Performance-evidence)
page and are not part of the repository.

This is an exercised historical release comparison, **not a causal diagnosis,
latest-product regression baseline or physical M32 acceptance**. The short
same-host control does not explain the latency difference. It was not rerun
until green, and neither the threshold nor workload was relaxed. The
recorded gate report on the
[performance evidence](https://github.com/G-man3207/Kronik/wiki/Performance-evidence)
page records `comparator_status: 1` and `gate_passed: false`; the combined
outer group also returned 1 rather than hiding that failure.

The retained `d9b946f2`-based debug binary separately completed the final
generator smoke: 701.484 committed turns/s, p99 8.257535 ms at 20 requests/s,
complete unchanged single-node replay at 5.350388559264805x, and a snapshot in
32.40831685252488 ms. Its exact result on the
[performance evidence](https://github.com/G-man3207/Kronik/wiki/Performance-evidence)
page has different workload settings and is not compared to the historical
pair.


### Between-release gate, v0.5.0 against v0.6.0's candidate (2026-11-29)

`scripts/benchmark-single-node.py` ran the published v0.5.0 binary
(`d8995ed9…`) and the second `0.6.0-dev` candidate (`c833fa0f…`, see the
M24 results) on the gate machine, alternating v0.5.0, candidate, v0.5.0,
candidate. They used the same counter guest and generator, with profile
`single-node-public`: 64 clients, 256 keys, 10 s per row after 2 s of
warm-up, three repetitions, 2,000 gateway requests/s, and replay mode `both`
with three threads. No request failed. Both pairs passed
`scripts/check-performance.py`:

| Measurement | v0.5.0, a / b | Candidate, a / b | Change, a / b |
| --- | ---: | ---: | ---: |
| Committed counter turns/s | 6,004.6 / 5,823.0 | 6,169.4 / 6,137.9 | +2.7 % / +5.4 % |
| Gateway p99, ms | 20.45 / 20.97 | 19.92 / 20.45 | -2.6 % / -2.5 % |
| Single-node replay ratio | 1.518 / 1.325 | 2.217 / 2.178 | +46.1 % / +64.4 % |
| Snapshot creation, ms | 114.44 / 114.47 | 114.45 / 114.50 | +0.0 % / +0.0 % |

Replay is faster because applying a record no longer compiles its SQL again
(#611). The comparator also flags this machine's noise: v0.5.0's first run
against its second fails the replay row (-12.7 %), so one pair can fail
that row with no change at all. The gate was not rerun until green, and the
threshold was not relaxed.

The first candidate (`ee3e046f`) failed the snapshot row on a second gate
machine of the same type, by +43.9 % and +44.0 %. The `trees_lsn` index
(#162) had grown the snapshot from 31.75 to 44.51 MB, at the same 3.6 ms
per MB. [ADR 0165](adr/0165-causal-trees-without-an-lsn-index.md) dropped it
(#981), and the second candidate's snapshot row is v0.5.0's.

### Adoption boundary and latest semantic tests

These reports preserve observations made on `d9b946f2`-based and historical
release builds, not on the current integrated binary.
Since `58644b12`, the seven tests of `tools/loadgen` no longer assert
implementation-only pointer, borrow or call counts; they check rendered bytes
across all slots and shrinking substitutions, failure totals and first cause,
histogram bounds, HTTP framing, invalid settings and missed slots.
Current-product compatibility, documentation generation and real
release-regression results must use the final coherent built product;
physical M32 targets remain open.
