//! DST entry point with a custom harness (`harness = false`), so a failing
//! seed can be re-run exactly:
//!
//!   cargo test -p kronik-sim --release --test dst -- --seed 12345
//!   cargo test -p kronik-sim --release --test dst -- --seeds 0..200
//!   cargo test -p kronik-sim --test dst          (default: seeds 0..4)
//!
//! `--scenario counter|effects|wasi-http|webhook|connections|all` (default
//! all) picks the workload: the M1 counter workload, the M2 effects workload
//! against a simulated external service, the same through `wasi:http`
//! (ADR 0070), webhook-relay-rs against the same service, the M24
//! connections workload (WebSocket and SSE clients of the room guest,
//! properties C1 to C9 of docs/design/m24-connections.md §14), or all five
//! for every seed. `--scenario rebuild` (not part of `all`)
//! runs the effects workload with tiny startup-replay thresholds and
//! segments, and checks every start's recovered state against a rebuild
//! from the log. `--scenario sql` crashes with `state.db` ahead of two SQL
//! actors and then behind both. `--scenario allocator` and `--scenario
//! secret-outage` (not part of `all`) are M23's workloads against a simulated OpenBao:
//! one allocator of version numbers under concurrent first uses, refreshes
//! and crashes, and turns while the backend hangs. `--scenario blobs` (not part
//! of `all`) is the blob workload (M25, M26 §14): the `media` guest writes,
//! fetches, posts and discards blobs under the collector, full-store windows
//! and targeted crashes.
//! `--long STEPS` runs the counter workload, with connection clients in the
//! mix, as one long run per seed (default seed 0) of at least STEPS executor
//! steps, with crashes throughout; the
//! Definition of done asks for at least 1 000 000 (`--long 1000000`).
//! `KRONIK_DST_RELAY=<component>` runs the webhook workload with another
//! relay (e.g. webhook-relay-ts) instead of webhook-relay-rs.
//! `--twice` runs every seed twice and fails if the traces differ
//! (determinism check). `--identity-replay` replays the log of every
//! connections run (C8), not only every 10th seed's.
//!
//! `--mutation NAME` plants a deliberate bug ([`MUTANTS`]); the run is then
//! expected to report violations for some seeds, and `--expect-violation
//! TEXT` makes it pass only when some seed reports a violation that contains
//! TEXT, where that seed's run ends. `--mutants` is the mutation suite
//! (ADR 0004 §7): it runs every deliberate bug over the seeds (default
//! 0..100), in the workload that meets it, and fails unless the check that is
//! there for the bug catches it for at least one seed.
//!
//! A run line shows `start-failures=N` after its wall time when a node's
//! start failed on an injected fsync error and the node was restarted; the
//! lines under it say what failed.
//! libtest rejects unknown flags such as `--seed`, hence the custom harness.

// The harness reports on stdout like libtest does.
#![allow(clippy::print_stdout)]

use std::process::ExitCode;

use kronik_sim::scenario::{BlobMutation, Mutation, Report, ScenarioConfig, run};

/// A deliberate bug that the harness must catch (ADR 0004 §7).
struct Mutant {
    name: &'static str,
    mutation: Mutation,
    /// The workload that meets the bug.
    scenario: &'static str,
    /// Text of the violation that some seed must report.
    caught_by: &'static str,
}

/// What a second run of a seed whose trace differs is reported as.
const NONDETERMINISM: &str = "nondeterminism";

/// Every deliberate bug: what `--mutation` accepts and `--mutants` runs.
const MUTANTS: &[Mutant] = &[
    Mutant {
        name: "retry-status",
        mutation: Mutation::RetryStatus,
        scenario: "webhook",
        caught_by: "differs from committed turn",
    },
    Mutant {
        name: "retry-body",
        mutation: Mutation::RetryBody,
        scenario: "counter",
        caught_by: "first response was",
    },
    Mutant {
        name: "retry-turn-id",
        mutation: Mutation::RetryTurnId,
        scenario: "effects",
        caught_by: "first response was",
    },
    Mutant {
        name: "effect-before-turn-begin",
        mutation: Mutation::Node(kronik_sched::Mutation::EffectBeforeTurnBegin),
        scenario: "effects",
        caught_by: "without a durable TurnBegin",
    },
    Mutant {
        name: "ack-before-fsync",
        mutation: Mutation::Log(kronik_log::Mutation::AckBeforeFsync),
        scenario: "counter",
        caught_by: "were acknowledged",
    },
    Mutant {
        name: "no-truncate-tail",
        mutation: Mutation::Log(kronik_log::Mutation::NoTruncateTail),
        scenario: "counter",
        // The records appended after the torn tail leave a hole below the
        // applied LSN, which the read for the rebuild refuses (#1409).
        caught_by: "to rebuild the live state: STORAGE_CORRUPT",
    },
    Mutant {
        name: "no-dir-sync",
        mutation: Mutation::Log(kronik_log::Mutation::NoDirSync),
        scenario: "effects",
        caught_by: "without a durable TurnBegin",
    },
    Mutant {
        name: "wall-clock-time",
        mutation: Mutation::Node(kronik_sched::Mutation::WallClockTime),
        scenario: "counter",
        caught_by: ": logical time",
    },
    Mutant {
        name: "no-rerun",
        mutation: Mutation::Node(kronik_sched::Mutation::NoRerun),
        scenario: "effects",
        caught_by: "unsafe effect",
    },
    Mutant {
        name: "hash-map-rerun-order",
        mutation: Mutation::Node(kronik_sched::Mutation::HashMapRerunOrder),
        scenario: "effects",
        caught_by: NONDETERMINISM,
    },
    Mutant {
        name: "deliver-before-fsync",
        mutation: Mutation::Node(kronik_sched::Mutation::DeliverBeforeFsync),
        scenario: "connections",
        caught_by: "C3: ",
    },
    Mutant {
        name: "skip-secret-version",
        mutation: Mutation::Node(kronik_sched::Mutation::SkipSecretVersion),
        scenario: "allocator",
        caught_by: "versions are not dense after the fence",
    },
    Mutant {
        name: "no-secret-timeout-fallback",
        mutation: Mutation::Node(kronik_sched::Mutation::NoSecretTimeoutFallback),
        scenario: "secret-outage",
        caught_by: "a cached secret was not used",
    },
    Mutant {
        name: "blob-skip-ensure-durable",
        mutation: Mutation::Blob(BlobMutation::SkipEnsureDurable),
        scenario: "blobs",
        caught_by: "which is not whole",
    },
    Mutant {
        name: "blob-sweep-ignores-leases",
        mutation: Mutation::Blob(BlobMutation::SweepIgnoresLeases),
        scenario: "blobs",
        caught_by: "is not in the blob store",
    },
    Mutant {
        name: "blob-sweep-ignores-touches",
        mutation: Mutation::Blob(BlobMutation::SweepIgnoresTouches),
        scenario: "blobs",
        caught_by: "is not in the blob store",
    },
    Mutant {
        name: "blob-sweep-ignores-timers",
        mutation: Mutation::Blob(BlobMutation::SweepIgnoresTimers),
        scenario: "blobs",
        caught_by: "which is not whole",
    },
    Mutant {
        name: "blob-sweep-ignores-erasures",
        mutation: Mutation::Blob(BlobMutation::SweepIgnoresErasures),
        scenario: "blobs",
        caught_by: "is a file of",
    },
    Mutant {
        name: "blob-erasure-keeps-files",
        mutation: Mutation::Blob(BlobMutation::ErasureKeepsFiles),
        scenario: "blobs",
        caught_by: "still has its file",
    },
];

impl Mutant {
    /// Plants the bug in a run that ends when it is caught.
    fn plant(&self, cfg: &mut ScenarioConfig, caught_by: Option<&str>) {
        cfg.mutation = Some(self.mutation);
        cfg.stop_at = caught_by.map(str::to_owned);
        if let (Mutation::Blob(mutation), Some(blobs)) = (self.mutation, cfg.blobs.as_mut()) {
            blobs.set_mutation(Some(mutation));
        }
    }
}

/// The workload `scenario` for `seed`.
fn config(seed: u64, scenario: &str) -> ScenarioConfig {
    match scenario {
        "effects" => ScenarioConfig::effects_for_seed(seed),
        "wasi-http" => ScenarioConfig::wasi_http_for_seed(seed),
        "webhook" => ScenarioConfig::webhook_for_seed(seed),
        "rebuild" => ScenarioConfig::rebuild_for_seed(seed),
        "sql" => ScenarioConfig::sql_for_seed(seed),
        "allocator" => ScenarioConfig::allocator_for_seed(seed),
        "secret-outage" => ScenarioConfig::outage_for_seed(seed),
        "connections" => ScenarioConfig::connections_for_seed(seed),
        "blobs" => ScenarioConfig::blobs_for_seed(seed),
        _ => ScenarioConfig::for_seed(seed),
    }
}

/// Runs `seed`; with `twice`, a second run whose trace differs is a violation.
fn run_checked(seed: u64, cfg: ScenarioConfig, twice: bool) -> Report {
    let again = twice.then(|| cfg.clone());
    let mut r = run(seed, cfg);
    if let Some(cfg) = again {
        let again = run(seed, cfg).trace_hash;
        if again != r.trace_hash {
            r.violations.push(format!(
                "{NONDETERMINISM}: trace {} then {again}",
                r.trace_hash
            ));
        }
    }
    r
}

/// Runs every deliberate bug over `seeds` (`--mutants`): each must be caught
/// by its check for at least one seed.
fn mutants(seeds: std::ops::Range<u64>) -> ExitCode {
    let mut missed = Vec::new();
    for m in MUTANTS {
        let mut caught = 0;
        let mut first = None;
        for seed in seeds.clone() {
            let mut cfg = config(seed, m.scenario);
            m.plant(&mut cfg, Some(m.caught_by));
            let r = run_checked(seed, cfg, m.caught_by == NONDETERMINISM);
            if let Some(v) = r.violations.iter().find(|v| v.contains(m.caught_by)) {
                caught += 1;
                first.get_or_insert_with(|| format!("seed {seed}: {v}"));
            }
        }
        println!(
            "{:<28} {:<12} caught by {caught} of {} seeds; {}",
            m.name,
            m.scenario,
            seeds.end - seeds.start,
            first.as_deref().unwrap_or("NOT CAUGHT")
        );
        if caught == 0 {
            missed.push(m.name);
        }
    }
    println!(
        "dst: {} mutants, {} not caught {missed:?}",
        MUTANTS.len(),
        missed.len()
    );
    if missed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn parse_range(s: &str) -> Option<std::ops::Range<u64>> {
    let (a, b) = s.split_once("..")?;
    Some(a.parse().ok()?..b.parse().ok()?).filter(|r| !r.is_empty())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut seeds = 0..4u64;
    let mut twice = false;
    let mut identity_replay = false;
    let mut expect: Option<String> = None;
    let mut mutant = None;
    let mut all_mutants = false;
    let mut scenarios = vec!["counter", "effects", "wasi-http", "webhook", "connections"];
    let mut long = None;
    let mut seeds_given = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => match args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                Some(s) => {
                    seeds = s..s + 1;
                    seeds_given = true;
                    i += 1;
                }
                None => {
                    eprintln!("--seed needs a number");
                    return ExitCode::FAILURE;
                }
            },
            "--seeds" => match args.get(i + 1).and_then(|r| parse_range(r)) {
                Some(r) => {
                    seeds = r;
                    seeds_given = true;
                    i += 1;
                }
                None => {
                    eprintln!("--seeds needs A..B with A < B");
                    return ExitCode::FAILURE;
                }
            },
            "--twice" => twice = true,
            "--long" => match args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                Some(steps) => {
                    long = Some(steps);
                    scenarios = vec!["long"];
                    i += 1;
                }
                None => {
                    eprintln!("--long needs a number of steps");
                    return ExitCode::FAILURE;
                }
            },
            "--scenario" => match args.get(i + 1).map(String::as_str) {
                Some(
                    name @ ("counter" | "effects" | "wasi-http" | "webhook" | "rebuild" | "sql"
                    | "allocator" | "secret-outage" | "connections" | "blobs"),
                ) => {
                    scenarios = vec![name];
                    i += 1;
                }
                Some("all") => i += 1,
                _ => {
                    eprintln!(
                        "--scenario needs counter, effects, wasi-http, webhook, connections, \
                         rebuild, sql, allocator, secret-outage, blobs or all"
                    );
                    return ExitCode::FAILURE;
                }
            },
            "--mutation" => {
                let name = args.get(i + 1);
                mutant = MUTANTS.iter().find(|m| name.is_some_and(|n| n == m.name));
                if mutant.is_none() {
                    let names: Vec<&str> = MUTANTS.iter().map(|m| m.name).collect();
                    eprintln!("--mutation needs one of {}", names.join(", "));
                    return ExitCode::FAILURE;
                }
                i += 1;
            }
            "--mutants" => all_mutants = true,
            "--identity-replay" => identity_replay = true,
            "--expect-violation" => match args.get(i + 1) {
                Some(text) => {
                    expect = Some(text.clone());
                    i += 1;
                }
                None => {
                    eprintln!("--expect-violation needs a text, such as C3");
                    return ExitCode::FAILURE;
                }
            },
            // Flags cargo passes to every test binary.
            _ => {}
        }
        i += 1;
    }
    if long.is_some() && !seeds_given {
        seeds = 0..1;
    }
    if all_mutants {
        return mutants(if seeds_given { seeds } else { 0..100 });
    }
    let mut failed = Vec::new();
    let mut expected_seen = Vec::new();
    let config = |seed, scenario: &str| {
        let mut cfg = match long {
            Some(steps) => ScenarioConfig::long(seed, steps),
            None => config(seed, scenario),
        };
        if let Some(m) = mutant {
            m.plant(&mut cfg, expect.as_deref());
        }
        if let Some(w) = cfg.connections.as_mut() {
            w.identity_replay |= identity_replay;
        }
        cfg
    };
    let runs: Vec<(u64, &str)> = seeds
        .clone()
        .flat_map(|s| scenarios.iter().map(move |sc| (s, *sc)))
        .collect();
    if runs.is_empty() {
        eprintln!("dst: no run in seeds {seeds:?} x {scenarios:?}");
        return ExitCode::FAILURE;
    }
    for (seed, scenario) in runs {
        let r = run_checked(seed, config(seed, scenario), twice);
        println!("{scenario:<8} {}", r.line());
        if let Some(text) = &expect {
            // A mutation run: the seeds that catch it are what it is for.
            if let Some(v) = r.violations.iter().find(|v| v.contains(text.as_str())) {
                println!("  caught: {v}");
                expected_seen.push(seed);
            }
            continue;
        }
        for cause in &r.start_failures {
            println!("  start failed on an injected fsync, node restarted: {cause}");
        }
        let mut ok = r.ok();
        if let Some(steps) = long
            && r.polls < steps
        {
            println!(
                "  the long run ended after {} steps, before {steps}",
                r.polls
            );
            ok = false;
        }
        if !r.ok() {
            for v in &r.violations {
                println!("  violation: {v}");
            }
            for line in r.recent.iter().rev().take(20).rev() {
                println!("  | {line}");
            }
        }
        if !ok {
            let what = match long {
                Some(steps) => format!("--long {steps}"),
                None => format!("--scenario {scenario}"),
            };
            println!(
                "  reproduce: cargo test -p kronik-sim --release --test dst -- --seed {seed} {what}"
            );
            failed.push(seed);
        }
    }
    if let Some(text) = &expect {
        println!(
            "dst: {} seeds x {:?}, a violation with {text} in {} {expected_seen:?}",
            seeds.end - seeds.start,
            scenarios,
            expected_seen.len()
        );
        return if expected_seen.is_empty() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }
    println!(
        "dst: {} seeds x {:?}, {} failed {failed:?}",
        seeds.end - seeds.start,
        scenarios,
        failed.len()
    );
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
