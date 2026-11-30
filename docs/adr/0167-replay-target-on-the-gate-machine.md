# 0167. The replay target is checked on the gate machine

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

The build brief sets its performance targets "for the test VPS with 2 vCPU,
4 GB and NVMe" and calls them a first version: "measure, record in
`docs/perf.md` and adjust via ADR". One target is replay of the reference
workload at 20 times real time or more (M3, `docs/design/m3-fork.md` §10).
`docs/perf.md` measures it with `replay_speed`: the production window's wall
time divided by the replay's, on the production path. Both, the default mode,
is the figure that has to reach 20x.

The test VPS that measured M3 (Intel Xeon Skylake, 2 vCPU, Debian 13) is
gone. Two machines have stood in for it since, each in a scope of two CPUs
and 4 GiB (`docs/perf.md`, Machines):

- the test machine, a Skylake KVM guest at 2.1 GHz with Ubuntu 22.04 and
  Linux 5.15, measured M3 from v0.5.0;
- the gate machine type, an AMD EPYC Genoa KVM guest with Debian 13 and
  Linux 6.12, gated v0.6.0. `scripts/check-performance.py` compares releases
  on it, replay included.

Neither runs this workload at the old VPS's speed. v0.1 ran Both at 22.4x to
24.3x on the test VPS and at 14.4x to 15.0x on the test machine, 1.5 to 1.7
times slower. On 2026-11-30, main ran Both at 11.3x to 13.3x on the test
machine and at 50x to 59x on two gate machines (`docs/perf.md`).

Replay of the counter workload is CPU-bound, and the largest part of each
turn's cost is fixed. I3 gives every turn a fresh instance. On the test
machine, dropping the instance took 29 % of continuous replay's CPU, mostly
zeroing the guest's 1 MiB stack for the next turn, and instantiating took
another 13 %. Applying each turn's record to SQLite took about a quarter.
Wasmtime 50's `pagemap_scan` zeroes only the pages a turn wrote. It needs
Linux 6.7, the test machine runs 5.15, and it is off by default upstream.
Keeping less of the memory resident measured no better (`docs/perf.md`).
#611 removed the parts that were not fixed: the compiled-again statements,
and production's store rebuilt after continuous replay instead of next to
it.

## Decision

1. The M3 replay target is checked on the gate machine type. The process
   runs in a scope of two CPUs and 4 GiB (`systemd-run --scope -p
   AllowedCPUs=0-1 -p MemoryMax=4G`) and runs `replay_speed --workers 2` as
   `docs/perf.md` describes, on the production path. Both has to reach 20x.
   With #611 it ran at 47x to 62x there. The target is met.
2. The test machine stays in `docs/perf.md` as the floor. A change to replay
   records both machines. A change that is slower than its baseline on either,
   beyond the run-to-run spread, is a regression. Both does not reach 20x on
   the test machine (13.2x to 14.3x), and the project does not claim it does.
3. If the gate machine type is retired, its successor is chosen before it is
   measured: a current-generation VPS type with a current Linux
   distribution, in the same scope. This ADR is amended to name it.

## Alternatives

- **Keep the test machine as the reference and leave the target open.** The
  target names a VPS size, not a CPU. On this workload the test machine is
  slower than the test VPS the target was set on, by 1.5 to 1.7 times on the
  same code.
- **Lower the target to what the test machine reaches.** That would make
  the target a statement about one older CPU, not about the product. The
  release gate already runs on the gate machine.
- **Scale the test machine's results by 1.5 to 1.7.** That gives an estimate
  of about 20x to 24x, not a measurement. The factor came from v0.1's code and
  moves with the work mix.
- **Read the target per mode.** Each mode alone does reach 20x on the gate
  machine. But a proposal runs Both unless asked otherwise, and waits for it.
- **Make the test machine reach 20x.** Both there needs about 1.4 to 1.5
  times less CPU. The fixed costs above leave no such margin without giving
  up I3, turning on `pagemap_scan` (which that kernel lacks), or changing the
  reference guest. The last of these changes the workload the target
  measures.

## Consequences

- #611 closes. `docs/perf.md`, `docs/design/m3-fork.md` §10 and the wiki's
  performance evidence and compliance audit record the gate machine's
  figure next to the test machine's.
- A release's performance gate and the M3 target run on the same machine
  type.
- Revisit if Both on the gate machine falls below 20x. Also revisit if the
  test machine's Both falls below its 2026-11-30 rows, or if Wasmtime turns
  `pagemap_scan` on by default.
