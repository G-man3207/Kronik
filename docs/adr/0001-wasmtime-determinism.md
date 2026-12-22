# 0001. Wasmtime configuration for deterministic, fresh-instance turns

- **Status:** Accepted
- **Date:** 2026-10-24
- **Updated:** 2026-10-30 (security patch and upgrade contract), 2026-11-25
  (engine version literal), 2026-11-27 (security patch to 50.0.3), 2026-11-30
  (the import allowlist since M22 and M24), 2026-12-04 (the upgrade check
  from 50.0.1 to 50.0.3 on a real binary's data), 2026-12-06 (security patch
  to 50.0.4 and upgrade check on v0.6.5 data), 2026-12-08 (one table-element
  cap), 2026-12-18 (security patch to 50.0.5)

## Current decision

- The five Wasmtime packages (`wasmtime`, `wasmtime-environ`,
  `wasmtime-wasi`, `wasmtime-wasi-io` and `wasmtime-wasi-http`) are pinned at
  exactly `=50.0.5`, `wasmtime-environ` transitively through `wasmtime`, and
  share the exact linked version, checked against the lockfile (§1; §3;
  amendments 2026-11-25 and 2026-12-18).
- The `threads`, `component-model-async` and `gc` features are not compiled
  in, and the engine configuration sets `cranelift_nan_canonicalization`,
  `wasm_relaxed_simd`, `relaxed_simd_deterministic` and `consume_fuel` to
  `true` and `wasm_shared_everything_threads` and `epoch_interruption` to
  `false` (§1; §2).
- The engine version has the format
  `kronik-<kronik semver>+wasmtime-<wasmtime semver>`, and `WASMTIME_VERSION`
  and the Wasmtime part of `ENGINE_VERSION` are the literal `"50.0.5"`,
  guarded by tests rather than read from `wasmtime_environ::VERSION` (§3;
  amendments 2026-11-25 and 2026-12-18).
- Any change to the engine configuration ships as a new Kronik version and
  therefore as a new engine version; a Wasmtime patch follows the same
  contract, because patch versions are not replay-compatible by assumption,
  and permits no advisory ignore, engine-name alias, feature change or
  determinism relaxation (§3; amendment 2026-11-27).
- Before serving data last written by another engine, even after a patch,
  the new binary must pass `kronik upgrade check` with the same code hashes
  in both replay modes, and startup requires a passing report for the exact
  old/new pair and records `EngineUpgrade` before serving (§3; amendment
  2026-12-04).
- Precompiled artifacts are `code/<blake3-hex>.<engine-version>.cwasm` files
  that must come from Kronik's own data directory, never from user input or
  object storage, and snapshots and shipping never include `.cwasm` files
  (§4).
- Each turn creates a new `Store` with new per-turn host data and
  instantiates from the `InstancePre` created once per code hash at deploy or
  load, and nothing guest-side survives a turn (§5).
- Fuel is 50M per turn by default, `Trap::OutOfFuel` maps to
  `FUEL_EXHAUSTED` and `fuel_used` is part of the canonical outcome, and a
  `ResourceLimiter` caps the *sum* of all linear memories of the instance at
  64 MiB by default and refuses growth with `Ok(false)`, and a table holds
  at most 100,000 elements (§6; amendment 2026-12-08).
- WASI's clocks and randomness are Kronik host code: the wall clock is the
  turn's logical time, the monotonic clock is constant within the turn and
  its pollables are always ready, the `wasi:random` interfaces draw from
  ChaCha20 seeded with the 32-byte turn seed on streams 1 to 3, apart from
  `context.random-bytes` on stream 0, and `wasi:cli/*` has an empty
  environment, no arguments, no cwd and empty stdin, stdout and stderr
  becoming log events and `exit` a trap (§7).
- A component whose top-level imports include anything outside the
  allowlist, such as `wasi:filesystem`, `wasi:sockets`,
  `wasi:clocks/timezone` or WASI 0.3, is rejected before compilation with
  `IMPORT_NOT_ALLOWED`, and the linker contains only the allowlisted
  interfaces (§7; §8; amendment 2026-11-30).

## Context

Every turn must be a deterministic function of code hash, engine version,
input, recorded effect results, logical time, seed and starting state (I1).
All non-determinism must reach the guest through host calls (I2), and the
guest's linear memory must never be state: every turn runs in a new instance
(I3). The brief ("Aktörs-ABI (WIT)", "Turn-semantik", milestone M0) asks for:
NaN canonicalization, deterministic or disabled relaxed SIMD, no threads, fuel
instead of epochs, a `ResourceLimiter` for memory, `InstancePre`, the pooling
allocator, precompiled code per hash and engine version, and a deterministic
WASI allowlist (`wasi:clocks`, `wasi:random`, `wasi:cli`, `wasi:io`), with
everything else rejected at deploy with `IMPORT_NOT_ALLOWED`.

Spike A tested this:

- `wit/kronik-actor.wit`: the brief's WIT draft, `package kronik:actor@0.1.0`.
- A host harness CLI (`imports`, `describe`,
  `handle`, `demo`, `bench`) that can load any component targeting the
  `kronik:actor` world. It implements every import and prints the result plus
  an ordered trace of host calls, including WASI clock, random and stdio
  calls.
- A Rust guest built for `wasm32-wasip2` with
  `wit-bindgen` 0.63. It uses Kronik state, `now-ms` and `random-bytes`, and it
  also uses std-level WASI: `SystemTime::now`, `Instant::now`, a `HashMap` with
  `RandomState`, `println!`/`eprintln!`, NaN arithmetic and a `static` counter.
  It has extra modes that spin forever (fuel), allocate N MiB (memory), panic
  (trap), call the denied effects, and `messaging.call` another actor (nested
  turn).

Toolchain: Rust 1.99.1 (from `rust-toolchain.toml`), wasm-tools 1.262.0,
Wasmtime 50.0.0 (the latest stable release on crates.io on 2026-10-24).

## Decision

### 1. Wasmtime version and features

`wasmtime`, `wasmtime-environ`, `wasmtime-wasi`, `wasmtime-wasi-io` and
`wasmtime-wasi-http` are pinned together (now `=50.0.5`; see the amendment
of 2026-12-18). `wasmtime` uses `default-features = false` with
these features: `runtime`, `cranelift`, `component-model`, `async`,
`pooling-allocator`, `parallel-compilation` and `std` (`addr2line` and
`demangle` are only for diagnostics). The `threads`, `component-model-async`
and `gc` features are **not** compiled in. Without the `threads` feature the
threads proposal (shared memories, `memory.atomic.wait`/`notify`) cannot be
turned on at all.

### 2. Engine configuration

| Setting | Value | Why |
| --- | --- | --- |
| `cranelift_nan_canonicalization` | `true` | NaN bit patterns are identical on every host. The guest observed `nan_bits=7ff8000000000000` on AMD and on Intel. |
| `wasm_relaxed_simd` + `relaxed_simd_deterministic` | `true` + `true` | Toolchains such as StarlingMonkey may emit relaxed SIMD. Deterministic mode picks the same semantics on every architecture, so we accept it instead of rejecting those modules. |
| `wasm_shared_everything_threads` | `false` | Threads off. The base threads proposal is excluded at compile time (see 1). |
| `consume_fuel` | `true` | CPU limit. Fuel is a deterministic function of the executed code. |
| `epoch_interruption` | `false` | Epochs depend on wall-clock time. |
| `fuel_async_yield_interval` (per store) | 1,000,000 | A CPU-heavy turn yields to the executor every 1M fuel, so one turn cannot starve a single-threaded executor (the DST executor in particular). The yield points depend only on fuel. |
| Allocation strategy | Pooling | Slots are reset before reuse. 2-3x faster instantiation than on-demand (see measurements). |
| Pool limits (spike values) | 64 component instances, 512 core instances, 128 memories, 512 tables, 64 stacks, 32 core instances / 8 memories / 32 tables per component, 100,000 table elements, 1 GiB max per linear memory | Generous enough for wasip2 and JS components. The daemon derives these from worker count × maximum call depth. Since M15 (ADR 0030) the per-component limit is 64 core instances and the pool holds 48 per turn slot: a Python component instantiates 38. |
| `cranelift_opt_level` | `Speed` | |

### 3. Engine version

The format is `kronik-<kronik semver>+wasmtime-<wasmtime semver>`, for example
`kronik-0.1.0-dev+wasmtime-50.0.0`. `crates/kronik-runtime` already defines
`ENGINE_VERSION` in exactly this format and reads the Wasmtime version from
`wasmtime_environ::VERSION`. The spike now uses the same source, and the two
agree. (Since the amendment of 2026-11-25 the Wasmtime part is a literal,
guarded by tests, and no longer read from `wasmtime_environ::VERSION`.)
The engine configuration above is code inside the Kronik binary, so any
change to it ships as a new Kronik version and therefore as a new engine
version.

The 2026-10-30 patch from 50.0.0 to 50.0.1 follows the same contract; patch
versions are not replay-compatible by assumption. 50.0.1 is the first
patched 50.x release for
[RUSTSEC-2026-0420](https://rustsec.org/advisories/RUSTSEC-2026-0420),
[0421](https://rustsec.org/advisories/RUSTSEC-2026-0421),
[0422](https://rustsec.org/advisories/RUSTSEC-2026-0422),
[0423](https://rustsec.org/advisories/RUSTSEC-2026-0423) and
[0424](https://rustsec.org/advisories/RUSTSEC-2026-0424). No advisory ignore,
engine-name alias, feature change or determinism relaxation is permitted.
All five packages share the exact linked version, checked against the
lockfile. Existing records keep their original identity, and precompiled
artifacts remain separated by engine version.

Before serving data last written by another engine, the new binary must
pass `kronik upgrade check` with the same code hashes in both replay modes;
fuel is not compared across engines. Startup requires a passing report for
the exact old/new pair and records `EngineUpgrade` before serving. A patch
does not bypass this gate (see [M6 §7](../design/m6-storage.md#7-upgrades-kronik-upgrade-check)).
The original 50.0.0 spike measurements below and archived spike projects
remain historical evidence, not claims about 50.0.1.

An engine check selects each matched turn's recorded code hash and
configuration epoch, including deployments, grants and revocations inside
the window. It preloads only used code and reuses cached `ConfigHistory`.
This is upgrade-only: ordinary forks keep the fork-point/candidate policy
and code, including explicit overrides.

Observed on 2026-10-30: actual directories produced by the previous
50.0.0 static binary, with file and environment master keys, both passed
the 50.0.1 check over all 36 roots (11 effects and seven SQL-write turns).
Startup first refused the unchecked pair, then appended exactly one
`EngineUpgrade`; restart did not append another. State and the old log
prefix hashes, sealed values, secret HMACs and key-source behavior stayed
unchanged. Post-upgrade ordinary identity replay was empty in both modes,
with 13 roots, 10 exact effects and no live effects. The expanded fixture
initially exposed the old check's frozen configuration; the check was
repaired, not narrowed or forced to pass. Focused regressions also cover
grant/revoke within the window, fixed fork override precedence and a real
same-kind code switch with distinct hashes (`kronik-fork/tests/upgrade.rs`).

### 4. Code store and precompiled cache

- Code identity: `b3:` + BLAKE3 of the component bytes, shown as 12 hex
  characters.
- Precompiled artifact: `code/<blake3-hex>.<engine-version>.cwasm`, produced by
  `Engine::precompile_component` and loaded with `Component::deserialize_file`.
  Loading is `unsafe` in Wasmtime: the file must come from Kronik's own data
  directory, never from user input or object storage.
- Wasmtime embeds an engine and target fingerprint (including host CPU
  features) in the artifact and refuses mismatches. Observed: a `.cwasm` built
  on the AMD EPYC development machine was refused on the Intel Skylake VPS
  ("failed to load code"). Kronik treats a refused file as a cache miss,
  recompiles and overwrites it. The cache is derived data (I4) and specific
  to one machine. Snapshots and shipping never include `.cwasm` files, and
  `restore`
  recompiles.

### 5. Fresh instance per turn

The `Linker` is built once per engine. For each code hash, `InstancePre` (the
bindgen `ActorPre`) is created once at deploy or load. Each turn creates a new
`Store` with new per-turn host data and instantiates from the `InstancePre`, so
no import resolution happens per turn. Nothing guest-side survives a turn: the
guest's `static` counter read 1 in every turn, and state carried over only
through the host's buffered writes.

### 6. Limits and outcome classification

- **Fuel:** 50M per turn by default. `Trap::OutOfFuel` → `FUEL_EXHAUSTED`.
  `fuel_used` (budget minus remaining) is deterministic and is part of the
  canonical outcome.
- **Memory:** a `ResourceLimiter` caps the *sum* of all linear memories of the
  instance (64 MiB by default; up to the 1 GiB pool ceiling per kind). The
  limiter is also consulted when memories are created. It refuses growth with
  `Ok(false)`, so `memory.grow` returns -1 as the spec requires and a guest
  allocator may recover. The limiter records the refusal, and a trap that
  follows is classified as a memory-limit failure (`TURN_FAILED` with that
  detail). Tables are capped at 100,000 elements each, the pool's table
  slot (§2; amendment 2026-12-08).
- **Values:** state values and message bodies over 1 MiB, and random requests
  over 1 MiB, trap in the host.
- **Canonical outcome:** a trap is recorded by its Wasmtime trap code, and a
  host-raised error by its root-cause message. Backtraces, addresses and
  timings are never part of the outcome.
- **Observed:** Wasmtime 50 charges bulk-memory instructions (`memory.fill`,
  `memory.copy`) fuel proportional to their length (`pre_translate_bulk_op` in
  `wasmtime-internal-cranelift`). Zeroing 100 MiB cost about 106M fuel and 40
  MiB about 42M. With the defaults (50M fuel, 64 MiB memory), a turn runs out
  of fuel before it can touch all of its memory. This is deterministic and
  acceptable, but the per-kind limits docs must say it.

### 7. Deterministic WASI

The linker contains *only* the allowlisted interfaces. A component that
somehow bypassed the deploy check still cannot instantiate.

| Interface | Implementation |
| --- | --- |
| `wasi:clocks/wall-clock` | Kronik host code. `now` = the turn's logical time, resolution 1 ms. |
| `wasi:clocks/monotonic-clock` | Kronik host code. `now` = logical time in ns, constant within the turn. `subscribe-instant` and `subscribe-duration` return an always-ready pollable: a guest sleep returns immediately, and no real time passes inside a turn. |
| `wasi:random/random`, `insecure`, `insecure-seed` | Kronik host code. ChaCha20 seeded with the 32-byte turn seed, using domain-separated ChaCha20 stream ids: 0 = `context.random-bytes`, 1 = `wasi:random/random`, 2 = `wasi:random/insecure`, 3 = `insecure-seed`. |
| `wasi:cli/*` | `wasmtime-wasi` with an empty environment, no arguments, no cwd and empty stdin. stdout and stderr are custom streams that turn every write into a log event (an ordered trace entry). `exit` becomes a trap. |
| `wasi:io/error`, `poll`, `streams` | `wasmtime-wasi-io`. |

The streams are separated so that a language runtime drawing randomness at
startup (hash map seeds, `Math.random` state) does not shift the bytes the
actor gets from `context.random-bytes`. All four streams still come from the
single recorded seed.

### 8. Import allowlist (`IMPORT_NOT_ALLOWED`)

`allowlist::disallowed_imports(bytes: &[u8]) -> Result<Vec<String>, _>` reads
the top-level import section of the outer component with `wasmparser`, before
compilation, and returns every import that is not allowed. Imports of nested
core modules and components are satisfied inside the component and are not
host imports. An import is allowed when it is:

- `kronik:actor/{types,state,sql,context,messaging,timers,http-client,crypto,secrets,log,privacy}@0.1.x`;
- `wasi:io/{error,poll,streams}@0.2.x`;
- `wasi:clocks/{wall-clock,monotonic-clock}@0.2.x`;
- `wasi:random/{random,insecure,insecure-seed}@0.2.x`;
- `wasi:cli/{environment,exit,stdin,stdout,stderr,terminal-input,terminal-output,terminal-stdin,terminal-stdout,terminal-stderr}@0.2.x`.

Everything else is rejected: `wasi:filesystem`, `wasi:sockets`, `wasi:http`,
`wasi:clocks/timezone`, WASI 0.3, other packages, unversioned names and bare
function imports. Error text:
`IMPORT_NOT_ALLOWED: the component imports interfaces outside the allowlist: <list>`.

### 9. Rust guests: what `wasm32-wasip2` actually imports, and the SDK target

A Rust 1.99.1 `wasm32-wasip2` `cdylib` built with `wit-bindgen` 0.63, which
uses `println!`, `SystemTime`, `Instant`, `HashMap`/`RandomState` and panics,
imports exactly this (release and debug builds alike):

```text
kronik:actor/{state,sql,types,context,http-client,crypto,secrets,log,messaging}@0.1.0   (only the ones used)
wasi:io/{poll,error,streams}@0.2.12
wasi:clocks/{monotonic-clock,wall-clock}@0.2.12
wasi:cli/{stdout,stderr,stdin,environment,exit}@0.2.12
wasi:cli/{terminal-input,terminal-output,terminal-stdin,terminal-stdout,terminal-stderr}@0.2.12
wasi:random/insecure-seed@0.2.12
```

There is no `wasi:filesystem` and no `wasi:sockets`. `HashMap`'s
`RandomState` takes its keys from `wasi:random/insecure-seed`, not from
`wasi:random/random`. Only using `std::fs` (the `fs-probe` build) adds
`wasi:filesystem/types` and `wasi:filesystem/preopens`, and that component is
rejected with `IMPORT_NOT_ALLOWED`. Using `std::net` would add `wasi:sockets`
in the same way.

**Decision:** the Rust SDK targets `wasm32-wasip2` with `wit-bindgen`, as the
brief says. No `wasm32-unknown-unknown` build, trimmed adapter or WASI
virtualization is needed. Implication for the SDK: `kronik build` (and the CI
test from the brief) runs the same allowlist check after building, so that use
of `std::fs` or `std::net` fails at build time with the list of offending
imports instead of at deploy.

### 10. Host functions are async

All `kronik:actor` imports are generated with `imports: { default: async |
trappable }`, and exports with `exports: { default: async }`. The guest still
sees synchronous functions: Wasmtime runs the guest on a fiber and suspends it
while a host future is pending.

- `messaging.call` must run the callee's whole turn before returning. With
  async host functions the caller's host call simply awaits the callee's turn,
  which runs on its own fresh instance and store while the caller's fiber is
  suspended. The spike does this (`nested-call/async-host`), and the result is
  deterministic.
- `http.fetch` does network I/O. As a future it runs on the daemon's executor
  instead of blocking a worker thread.
- Spike D needs to drive the whole daemon on a single-threaded deterministic
  executor. With async host functions, every place where a turn waits (a
  callee's turn, a simulated network reply with simulated latency, a log
  fsync for `TurnBegin`) is an await point that the simulator controls. A
  synchronous host function would have to block the only thread, so the
  simulator could neither run the callee nor advance virtual time.
- What the guest observes does not depend on when a future completes, only on
  its value. Async scheduling therefore cannot break I1. Fuel-based yields keep
  long turns cooperative.

The cost of fibers is included in the measurements below. The spike harness
uses a tokio current-thread runtime, which has the same shape as the DST
executor.

## Alternatives

- **Epoch interruption for CPU limits.** Wall-clock based, so where a turn
  stops would differ between production and replay. Rejected (the brief also
  says fuel).
- **Disable relaxed SIMD.** Would reject components that use it.
  `relaxed_simd_deterministic` gives the same determinism without that cost.
- **`wasmtime-wasi` clocks with custom `HostWallClock`/`HostMonotonicClock`.**
  The values would be deterministic, but `subscribe-*` would still sleep in
  real time on tokio. That sleep has nondeterministic length and cannot be
  driven by a simulator, so we implement the clock interfaces ourselves.
- **One ChaCha20 stream for all randomness.** Simpler, but then a language
  runtime's start-up draws would shift `context.random-bytes`. Rejected in
  favour of stream ids from the same seed.
- **`ResourceLimiter` returning `Err` (immediate trap) on growth past the
  limit.** It gives a crisper error but violates the spec's `memory.grow`
  failure semantics and prevents allocator recovery (JS engines GC and retry).
  Rejected.
- **`wasm32-unknown-unknown` + `wasm-tools component new`, a trimmed
  wasip1 adapter, or wasi-virt.** Unnecessary, because `wasm32-wasip2` already
  stays inside the allowlist. `wasm32-unknown-unknown` would also lose
  `println!` and std time.
- **Synchronous host functions.** About one fiber switch cheaper per call, but
  `call` and `fetch` would block threads and the daemon could not run under a
  single-threaded deterministic simulator (see 10).
- **On-demand instance allocator.** 2.5-3.5x slower instantiation on both
  machines.

## Consequences

- `crates/kronik-runtime` takes over the spike's engine builder, code cache,
  allowlist check, deterministic WASI and turn runner in M1. Its `wasmtime`
  dependency (currently `default-features = false` with no features) must
  enable the features listed in 1, and must never enable `threads`.
- Every host function is async. Production drives turns on tokio, and
  `kronik-sim` drives the same futures on its deterministic executor. `Store`
  is `Send`, so turns can run on a worker pool.
- Each nested `call` holds an extra instance slot, so pool sizes must cover
  workers × maximum call depth. Exhausting the pool is a host error, not a turn
  outcome.
- Guests cannot measure time or sleep inside a turn: `Instant` never advances
  and sleeps return immediately. The SDK docs must say this, and timers are the
  way to wait.
- Precompiled code is per machine. A restore or a move to a different CPU
  recompiles once per hash: 83 ms (development machine) to 175 ms (VPS) for
  the 110 KB Rust guest.
- The defaults for fuel and memory interact through the per-byte fuel cost of
  bulk memory operations (6).
- Open for spike B: how much memory, fuel and how many table elements
  ComponentizeJS/StarlingMonkey components need. The harness's `--memory-mib`
  and `--fuel` flags exist for that.
- Revisit on any Wasmtime upgrade (through `kronik upgrade check`) and for WASI
  0.3 (M22).

### WIT deviations

None. `wasm-tools component wit wit/kronik-actor.wit` parses the brief's draft
unchanged, and its encoded form validates (`wasm-tools validate --features
all`). Both the guest (`wit-bindgen` 0.63) and the host (`wasmtime` bindgen)
generate bindings from it without changes.

### Measurements

Development machine: AMD EPYC 9354P (8 vCPUs visible). Test VPS: Intel Xeon
Skylake (IBRS, no TSX), 2 vCPUs, 4 GB, KVM guest
without `/dev/kvm`, Debian 13, idle. The guest is the 110-116 KB Rust
component. "Whole turn" includes creating the store and the per-turn WASI
context, instantiating, calling `handle`, and reading fuel.

| Measurement | Development machine (EPYC 9354P) | Test VPS (Skylake, 2 vCPU) |
| --- | --- | --- |
| Compile (Cranelift, parallel), p50 | 83 ms | 175 ms |
| Deserialize `.cwasm` (cache hit), p50 | 155 µs | 333 µs |
| Instantiate, pooling + `InstancePre`, p50 / p99 | 11.2 / 26.4 µs | 14.8 / 35.3 µs |
| Instantiate, on-demand, p50 / p99 | 36.7 / 91.8 µs | 52.5 / 93.8 µs |
| `handle` call, trivial (`noop`, 1,875 fuel), p50 / p99 | 11.5 / 27.2 µs | 12.8 / 27.3 µs |
| Whole trivial turn, pooling, p50 / p99 | 38.1 / 103.9 µs (~23k turns/s per thread) | 45.6 / 96.6 µs (~19.6k turns/s per thread) |
| Whole `probe` turn (14 host calls, 176k fuel), pooling, p50 / p99 | 87.9 µs / 1.0 ms | 129.3 / 244.5 µs |

The brief's target of 1,000 committed turns per second for the Rust counter on
the VPS leaves Wasm execution well under 10% of the budget; logging and fsync
will dominate.

### Verification

```sh
wasm-tools component wit wit/kronik-actor.wit
```

The M0 spike notes are in the project wiki:
https://github.com/G-man3207/Kronik/wiki/Spikes.

Observed on both machines: `0 check(s) failed`. The checks cover the
allowlist, `IMPORT_NOT_ALLOWED` for synthetic and `std::fs` components, the
code cache, `describe`, byte-identical outcomes over four fresh instances (two
engines, compiled and deserialized code), std clocks equal to logical time,
`Instant` constant, the seed and the logical time driving the values, the
static counter reset (I3), `FUEL_EXHAUSTED`, the memory limit, a per-kind
memory limit, trap classification with stderr capture, denied effects, pool
slot reuse, and nested `call`. Cross-machine: `handle --msg probe` gave the
digest
`b3:0cef2655a32d2d62a9b35c9af917d712682bf65f743a959a058bab5e841e571e` on the
AMD development machine and on the Intel VPS, and `handle --msg call` gave
`b3:2e3fd2b69e2a24b8f3454e37026f8f2861a545396f96e02c11c9ca10adb0ef41` on both.

## Amendment (2026-11-25): the engine version's Wasmtime part is a literal

`crates/kronik-runtime` no longer reads `wasmtime_environ::VERSION`.
`WASMTIME_VERSION` is the literal `"50.0.1"`, and `ENGINE_VERSION` is
`concat!("kronik-", env!("CARGO_PKG_VERSION"), "+wasmtime-", "50.0.1")`, so
the format and value of §3 are unchanged. `wasmtime-environ` is no longer a
direct dependency of the crate; `wasmtime` still pins it at the same version
transitively.

The literal is guarded rather than derived. The §1 lockfile test checks
`WASMTIME_VERSION` against the five Wasmtime packages named there, including
the transitive `wasmtime-environ`, and
`engine_version_names_the_kronik_and_wasmtime_versions` checks that
`ENGINE_VERSION` names `KRONIK_VERSION` and `WASMTIME_VERSION`. A Wasmtime
upgrade that moves the lockfile past the literal therefore fails the first
test, and an edit to only one of the two literals fails the second.

## Amendment (2026-11-27): security patch to Wasmtime 50.0.3

The five Wasmtime packages move from 50.0.1 to 50.0.3, the first 50.x release
for [RUSTSEC-2026-0566](https://rustsec.org/advisories/RUSTSEC-2026-0566)
through [0573](https://rustsec.org/advisories/RUSTSEC-2026-0573) and
[RUSTSEC-2026-0587](https://rustsec.org/advisories/RUSTSEC-2026-0587). It
follows the §3 contract: the workspace pins and both literals above become
`"50.0.3"`, features and the engine configuration are unchanged, and no
advisory is ignored. The lockfile change is the Wasmtime and Cranelift
families only; `wasmparser` stays at 0.261.0.

The recorded engine identity changes with it, so data written by a 50.0.1
engine needs a passing `kronik upgrade check` for the exact pair before the
new daemon serves it. That check against data from a real 50.0.1 binary had
not been run for this patch then; it was required before the next release.
The amendment of 2026-12-04 records it.

## Amendment (2026-11-30): the import allowlist since M22 and M24

Section 8 lists the allowlist of M1. Later decisions extended it, and
`crates/kronik-runtime/src/allowlist.rs` (`KRONIK_INTERFACES` and
`WASI_INTERFACES`) holds the current list:

- `wasi:http/types` and `wasi:http/outgoing-handler` at 0.2.x are allowed
  since M22, because standard `fetch` is the `http.fetch` effect
  ([ADR 0070](0070-wasi-http-outgoing-handler.md)). The other `wasi:http`
  interfaces are still rejected.
- `kronik:actor/connections` (M24) and `kronik:actor/blobs` (M25,
  [ADR 0121](0121-blob-interface-and-wasi-0-3.md)) are `kronik:actor`
  interfaces of the additive 0.1.1 ABI
  ([ADR 0113](0113-v05-actor-abi.md)), allowed at any 0.1.x like the others.

The rest of section 8 holds. The check reads the outer component's
top-level imports before compilation, and `wasi:filesystem`,
`wasi:sockets`, `wasi:clocks/timezone`, WASI 0.3, other packages,
unversioned names and bare function imports are rejected with
`IMPORT_NOT_ALLOWED`.

## Amendment (2026-12-04): the upgrade check from 50.0.1 to 50.0.3 on a real binary's data

The amendment of 2026-11-27 required `kronik upgrade check` on data that a
real 50.0.1 binary wrote before the next release. Before v0.6.0, a
`0.6.0-dev` build passed it on the v0.5.0 case of the compatibility corpus
and on a test host's root service that the v0.5.0 release binary ran
([Upgrading from v0.5.0](../guides/operations.md#upgrading-from-v050)), but
this ADR did not record it, and no published binary had run it.

On 2026-12-04 the published v0.6.1 binary (engine
`kronik-0.6.1+wasmtime-50.0.3`, SHA-256 `02ef6c5f7f23…`) ran it on data that
the published v0.5.0 binary (engine `kronik-0.5.0+wasmtime-50.0.1`, SHA-256
`d8995ed9b721…`) wrote. Both digests are the corpus index's pins, and each
binary came from its own release's `install.sh`, which verifies the
attestation. The host was a Debian 13 x86_64 machine with 4 vCPUs.

1. v0.5.0 ran as the root service (`kronik serve --init`), with privacy mode
   on and `[privacy] subject_from = "header:x-user-id"` from a listed
   loopback proxy. It recorded operator messages with and without a subject,
   HTTP requests with a subject and idempotency keys, a key-backed `hmac`
   effect, a `forward` and a `call`, SQL rows of three subjects, a dead
   letter, and three timers (one fired, two stayed pending). It also ran the
   corpus's blob and connection scenarios: an upload, a fetch, a written
   blob, a hold passed on a message, a blob on a pending timer, a reply
   blob, two WebSocket members (one with a subject) and an SSE follower. On
   top of that came a fork with a message and a replay of its own, a
   proposal of new `counter` code that was promoted (a deployment inside the
   check's window), a proposal of `notes` code that stayed unpromoted, the
   erasure of `user:2`, and a snapshot.
2. With v0.6.1 installed over `/usr/local/bin/kronik` and the old daemon
   still running, `kronik --json upgrade check --config
   /etc/kronik/kronik.toml --workers 2 --dry-run` passed and wrote nothing.
   `systemctl restart kronik` then stopped with `ENGINE_VERSION_MISMATCH`,
   naming the exact pair, and a WebSocket held open across the restart
   closed with `1012`.
3. `kronik upgrade check --config /etc/kronik/kronik.toml --workers 2`
   passed: `kronik-0.5.0+wasmtime-50.0.1 -> kronik-0.6.1+wasmtime-50.0.3`,
   window 6h, fork lsn 13 through 96, 50 root inputs and 56 turns. 7 of the
   turns were unverifiable: those that met `user:2`'s erased data
   ([ADR 0109](0109-erased-input-is-unverifiable.md)). The check wrote its
   report.
4. The start appended one `engine.upgrade` audit line (LSN 97), and a
   second restart appended none. `kronik integrity --through 95` gave
   v0.5.0's log hash. The state of every actor read as before, as did the
   blobs, the dead letters, the pending timers, the deployments, the
   proposals and the keystore's erased count. The `hmac` effect gave its
   recorded result, and a retried idempotency key without a subject got its
   saved response without a turn. The key of `user:2` ran a new turn,
   because the erasure had removed that subject's saved response. Forks at
   the promotion's LSN 84 replayed 11 of 11 root inputs with no change in
   both modes, and a dry-run proposal replayed 55 root inputs that 50.0.1
   had recorded.
5. The v0.5.0 case of the corpus also passed `scripts/compatibility-corpus.py
   verify` with the same binary: 32 root inputs and 35 turns, none of them
   unverifiable, identity replays without a change in both modes, 6 blobs
   and 3 connections read back, and the state hash unchanged.

The two timers that v0.5.0 had scheduled 20 minutes ahead fired on v0.6.1:
the plain one as a committed turn, and the one of `user:2` as a
`SUBJECT_ERASED` dead letter.

`scripts/ci.sh ts` repeats item 5 for every released corpus case on every
build, so the 50.0.1 data of v0.4.0, v0.4.1 and v0.5.0 stays checked against
the current engine. Each release also runs a drill like the one above from
the previous release's data, and `CONTRIBUTING.md` lists it next to the
hosted `ci` run.

## Amendment (2026-12-06): security patch to Wasmtime 50.0.4

Wasmtime, its WASI crates and Cranelift move together to the first patched
50.x release for the 18 advisories in [#1169](https://github.com/G-man3207/Kronik/issues/1169).
The Unreleased entry in `CHANGELOG.md` distinguishes the affected
configurations. The engine features, determinism settings and comparison
rules stay as in §1–3. No advisory is ignored and old records and compiled
artifacts keep their original engine identities.

The `0.7.0-dev` binary reported `kronik-0.7.0-dev+wasmtime-50.0.4`.
On a copy of the frozen `tests/compatibility/v0.6.5` data, written by the
published `kronik-0.6.5+wasmtime-50.0.3`, `kronik upgrade check --window 6h
--workers 2` passed for that exact pair: fork LSN 12, checked through LSN 66,
33 root inputs, 37 turns, none unverifiable. This checks released data
against the development binary; a release candidate still needs its own
upgrade drill under the release procedure.

## Amendment (2026-12-08): one table-element cap

§6 capped tables at 1M elements, and the limiter allowed a grow to
1,000,000, but the pool's table slot (§2) holds 100,000. Wasmtime reports a
pooled table's maximum as the length of its slot, so `table.grow` past
100,000 already returned -1, and a module whose table starts larger already
failed to compile, with an error that names the limit
([#1319](https://github.com/G-man3207/Kronik/issues/1319)).

The cap is 100,000 elements per table. `TABLE_ELEMENTS` sizes the pool's
table slot and bounds the limiter, so the two cannot differ again. The
engine configuration is unchanged and a guest sees what it saw before, so
recorded turns replay as recorded. A cap of 1M would make every pooled
table slot ten times larger and let a grow succeed that a recorded turn saw
refused.

## Amendment (2026-12-14) for concurrent code publication

Two deploys or two turns recovering the same code hash could open the
same temporary file (#1772). One writer could rename the file while the
other still held it open for writing. Wasmtime's compatibility checks in
§4 cannot establish that the file is a complete, unmodified output of
`Engine::precompile_component`. It must also stay unchanged for as long
as Wasmtime maps it.

`CodeStore` admits one publisher per hash through the file checks,
compilation, publication, loading and insertion of the linked program.
The same guard covers recompilation when Wasmtime refuses a cached file.
Other hashes can load during a long compile. A dry run still writes
nothing. A later deploy persists both files even when it reuses the
program that the dry run loaded.

Each write of a `.wasm` or `.cwasm` file exclusively creates its own
temporary file in the code directory, syncs and closes it, renames it
into place and syncs the directory. Replacing a cache entry leaves any
earlier mapping on its original inode. The engine configuration, file
names and trust boundary in §4 are unchanged.

## Amendment (2026-12-18): security patch to Wasmtime 50.0.5

Wasmtime, its WASI crates and Cranelift move together to the first patched
50.x release for the three advisories in
[#2023](https://github.com/G-man3207/Kronik/issues/2023): RUSTSEC-2026-0691,
0692 and 0693. None was found to reach the daemon as §1 and §2 build and
configure it, and the Unreleased entry in `CHANGELOG.md` says why for each.
0691 depends on the stack sizes: it applies when `max_wasm_stack` is more than
about half of `async_stack_size`. Kronik sets neither and keeps Wasmtime's
defaults, 512 KiB and 2 MiB.

The engine features, determinism settings and comparison rules stay as in
§1–3, and no advisory is ignored. The sources of `cranelift-codegen` and of
the WASI crates are the same in both patch versions.

One limit that a guest can see changes. A host call's result is lowered
through the guest's `realloc`, on the turn's own fiber. 50.0.4 gave that nested
call another 512 KiB of native stack; 50.0.5 gives it what is left of the
turn's. A recorded turn that needed more than 512 KiB in all traps in a
replay. `kronik upgrade check` replays the turns of its window and finds such a
turn there.

The `0.7.0-dev` binary reported `kronik-0.7.0-dev+wasmtime-50.0.5`. On a copy
of the frozen `tests/compatibility/v0.6.5` data, written by the published
`kronik-0.6.5+wasmtime-50.0.3`, it stopped with `ENGINE_VERSION_MISMATCH`.
`kronik upgrade check --window 6h --workers 2` then passed for that exact pair:
fork LSN 12, checked through LSN 66, 33 root inputs, 37 turns, none
unverifiable. The daemon started after it. The corpus cases of the other seven
releases passed `scripts/verify-compatibility.py` with the same binary. A
release candidate still needs its own upgrade drill. The amendment of
2026-12-22 records it.

## Amendment (2026-12-22): the upgrade check from 50.0.3 to 50.0.5 on a release build

The release build of v0.7.0's commit (`db6366ff`, x86_64 glibc, engine
`kronik-0.7.0+wasmtime-50.0.5`, SHA-256 `e0fc29111e44…`) ran the upgrade
drill on data that the published v0.6.5 binary (engine
`kronik-0.6.5+wasmtime-50.0.3`, SHA-256 `7dd5fd8a9c6f…`, the corpus index's
pin) wrote with privacy mode on (#2406). Builds of `de5e566a` and
`6d6fd85d`, which differ from that commit only in tests and scripts, were
identical to it byte for byte.

1. A start before the check stopped with `ENGINE_VERSION_MISMATCH`.
2. `kronik upgrade check` passed: `kronik-0.6.5+wasmtime-50.0.3 ->
   kronik-0.7.0+wasmtime-50.0.5`, fork lsn 12 through 90, 49 root inputs and
   54 turns, none of them unverifiable.
3. The first start appended one `engine.upgrade` audit line (LSN 91), and a
   second start appended none. Isolated and continuous replays of the 49
   root inputs had no divergent turn, retried idempotency keys made no new
   turn, and a timer that v0.6.5 had scheduled fired. An erasure of `user:1`
   removed the values that v0.6.5 had written for it, and `kronik privacy
   reseal` ran.
4. v0.6.5 took the data back after its own check passed, and the release
   build took it forward again after its check.
5. In a cluster of three v0.6.5 members and 16 shards, `kronik upgrade roll`
   and `kronik node drain` refused a v0.6.5 member and changed nothing. Each
   member's check covered 737 root inputs and 741 turns, none unverifiable.
   With every member changed at once, and again with one member started on
   the new binary after the other two led every shard, no shard was left
   without a leader, no member exited, and each member's copy of each shard
   held one `EngineUpgrade`.
