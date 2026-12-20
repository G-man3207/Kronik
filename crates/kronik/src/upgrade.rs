//! `kronik upgrade check`: an identity replay of recent history with this
//! binary, before it replaces the one that is running (docs/design/m6-storage.md
//! §7). Offline and read-only apart from the report it writes. It takes no
//! `--reason`: it does not write a log record.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Args;
use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_fork::ReplayError;
use kronik_fork::upgrade::CheckError;
use kronik_sched::upgrade::UpgradeReport;
use schemars::JsonSchema;
use serde::Serialize;

use crate::cli::{self, field, next, shell_quote};

#[derive(Debug, clap::Subcommand)]
pub enum UpgradeCommand {
    /// Replay recent history with this binary and refuse a behavior change.
    ///
    /// On a cluster member this checks its copy of every shard, and writes
    /// one report for each. The reports are local to the member.
    Check(CheckArgs),
    /// Change every member of a cluster to the binary at --binary, one
    /// member at a time and the leader of shard 0 last.
    ///
    /// Each member is drained, checked with `kronik upgrade check`, switched
    /// and found healthy before its drain ends and the next one begins. A
    /// failed step stops the roll and rolls back the members it switched.
    /// Runs on a member whose daemon runs, as root, and reaches the other
    /// members' hosts with ssh. Needs --reason; --dry-run prints the plan.
    Roll(crate::cluster::roll::RollArgs),
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// How far back to replay, of logical time.
    #[arg(long, default_value = "6h", value_name = "DURATION")]
    window: String,
    /// Data directory to read [default: server.data_dir in the configuration
    /// file, else /var/lib/kronik].
    #[arg(long, env = "KRONIK_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// The configuration file [default: /etc/kronik/kronik.toml if it exists].
    #[arg(long, value_name = "PATH", env = "KRONIK_CONFIG")]
    config: Option<PathBuf>,
    /// The master key file `kronik serve` uses on this directory [default:
    /// keys.master_key_file in the configuration file, else
    /// <data-dir>/keys/master.key]. The check opens sealed values with it
    /// and the privacy keystore. `KRONIK_MASTER_KEY`, when set, is the key
    /// itself.
    #[arg(long, value_name = "PATH", env = "KRONIK_MASTER_KEY_FILE")]
    master_key_file: Option<PathBuf>,
    /// Replay workers [default: the machine's cores, at most 16].
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    workers: Option<u16>,
    /// Run the check and print the result; write neither the report nor the diff.
    #[arg(long)]
    dry_run: bool,
}

/// What `kronik upgrade check --json` prints: the report, plus the diff
/// path when one was written. `code` is set when the process exits 1.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct UpgradeCheckOutput {
    schema: String,
    from_engine: String,
    to_engine: String,
    window_ms: u64,
    fork_lsn: u64,
    checked_through_lsn: u64,
    /// The hash of the record at `checked_through_lsn`: the log the report
    /// is of. A start reads that record again before it takes the report.
    checked_through_hash: String,
    root_inputs: u64,
    turns: u64,
    /// Turns the identity replay could not verify because they met erased
    /// data: their recorded input, a state value they read, or an input or
    /// state that erased data shaped, and production turns missing below one
    /// (S-16, ADR 0109). Always present (0 when none): a passing check did
    /// not verify these turns.
    #[serde(default)]
    unverifiable: u64,
    diff_hash: String,
    /// No shard has a verified difference. With `shards`, the fields beside
    /// it are shard 0's and this one is of every shard.
    passed: bool,
    checked_wall_ms: u64,
    dry_run: bool,
    /// Set when the report file was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    /// Set when a diverging diff was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    diff_path: Option<String>,
    /// `ENGINE_UPGRADE_DIVERGED` when a verified difference remains.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    /// On a member of a cluster of several shards: the check of each shard
    /// whose log this member holds, shard 0 first. Each has a report of its
    /// own, which allows the engine for that shard only (ADR 0203).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    shards: Vec<ShardCheck>,
    /// On such a member: the shards it holds no log of yet. Nothing was
    /// replayed and no report was written for them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    shards_without_log: Vec<u32>,
}

/// One shard's check on a member of a cluster of several shards.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub(crate) struct ShardCheck {
    shard: u32,
    from_engine: String,
    to_engine: String,
    fork_lsn: u64,
    checked_through_lsn: u64,
    checked_through_hash: String,
    /// The inputs the replay started from: the shard's root inputs, and the
    /// messages and calls that arrived from other shards.
    root_inputs: u64,
    turns: u64,
    unverifiable: u64,
    diff_hash: String,
    passed: bool,
    /// Set when the shard's report file was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    /// Set when the shard's diverging diff was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    diff_path: Option<String>,
}

struct Done {
    text: String,
    value: UpgradeCheckOutput,
    error: Option<ApiError>,
    /// For stderr, whatever the output format: replay scope and first start.
    notes: Vec<String>,
}

pub fn check(args: CheckArgs, json: bool) -> ExitCode {
    let done = match execute(args) {
        Ok(done) => done,
        Err(e) => return cli::report_error(json, &e),
    };
    for note in &done.notes {
        eprintln!("{note}");
    }
    // The report is printed whatever came of the check; the JSON carries its code.
    let code = crate::project::emit(done.value, json, |_| print!("{}", done.text));
    match done.error {
        Some(e) if !json => cli::report_error(false, &e),
        Some(_) => ExitCode::FAILURE,
        None => code,
    }
}

fn execute(args: CheckArgs) -> Result<Done, ApiError> {
    let window_ms = crate::cli::parse_duration_ms(&args.window).map_err(|m| {
        ApiError::new(ErrorCode::BadRequest, format!("--window: {m}"))
            .with_hint("Give a duration with ms, s, m, h or d, e.g. 6h.")
    })?;
    let (configuration, selected_config) =
        crate::restore::key_config(args.config.as_deref(), args.master_key_file.clone())?;
    let data = args
        .data_dir
        .clone()
        .unwrap_or(configuration.server.data_dir);
    // Root opens nothing in a data directory that another user owns: its
    // databases are that user's, and the question about them is asked after
    // the drop, by that user (below). A root installation asks first, as it
    // always did.
    let drops = crate::cli::userns::data_dir_owner(&data)?.is_some();
    let early = if drops { None } else { Some(ask_state(&data)?) };
    let workers = args
        .workers
        .map(usize::from)
        .unwrap_or_else(default_workers);
    // Source validation is read-only and may require a root-only credential.
    let prepare_runtime = crate::restore::runtime()?;
    let source = if drops {
        // Over a directory that another user owns, root reads the key and
        // nothing else: whether there is a keystore, and whether the key
        // suits the directory's stores, are asked after the drop, by the
        // owner. A key that cannot be read is held until then, because
        // without a keystore none is needed.
        Key::Master(prepare_runtime.block_on(async {
            let env = Env::real(tokio::runtime::Handle::current());
            kronik_privacy::key_source::KeySource::load_master(&env, configuration.keys, &data)
                .await
        }))
    } else if data.join("keys/keystore.db").exists() {
        Key::Source(
            prepare_runtime
                .block_on(async {
                    let env = Env::real(tokio::runtime::Handle::current());
                    kronik_privacy::key_source::KeySource::load(
                        env,
                        configuration.keys,
                        &data,
                        false,
                    )
                    .await
                })
                .map_err(|e| e.api_error())?,
        )
    } else {
        Key::None
    };
    drop(prepare_runtime);
    let dropped = crate::cli::userns::as_data_dir_owner(&data);
    kronik_privacy::key_source::protect_process().map_err(|e| e.api_error())?;
    dropped?;
    let plan = match early {
        Some(plan) => plan,
        None => ask_state(&data)?,
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("kronik")
        .build()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("starting the runtime failed: {e}"),
            )
        })?;
    let shards = member_shards(&data)?;
    let window = Duration::from_millis(window_ms);
    let (checks, without_log) = rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let sealer = offline_sealer(&data, source)?;
        let Some(cluster) = &shards else {
            let checked = kronik_fork::upgrade::check(&env, &data, window, workers, sealer)
                .await
                .map_err(check_error)?;
            return Ok((vec![(data.clone(), checked)], Vec::new()));
        };
        let code = kronik_fork::upgrade::member_code(&data, workers).map_err(check_error)?;
        let mut checks = Vec::new();
        let mut without_log = Vec::new();
        for shard in 0..cluster.count {
            let dir = crate::cluster::shard_data(&data, shard);
            let of = kronik_fork::upgrade::Shard {
                view: kronik_fork::index::ShardView {
                    shard,
                    count: cluster.count,
                    pinned: cluster.pinned.clone(),
                },
                code: &code,
            };
            let checked =
                kronik_fork::upgrade::check_shard(&env, &dir, of, window, workers, sealer.clone());
            match checked.await {
                Ok(checked) => checks.push((dir, checked)),
                Err(CheckError::NoLog(_)) if shard > 0 => without_log.push(shard),
                Err(e) => return Err(of_shard(shard, check_error(e))),
            }
        }
        Ok((checks, without_log))
    })?;

    let mut outputs = Vec::with_capacity(checks.len());
    for (dir, checked) in &checks {
        let (report_path, diff_path) = if args.dry_run {
            (None, None)
        } else {
            write_report(dir, checked)?
        };
        let r = &checked.report;
        outputs.push(ShardCheck {
            shard: r.shard,
            from_engine: r.from_engine.clone(),
            to_engine: r.to_engine.clone(),
            fork_lsn: r.fork_lsn,
            checked_through_lsn: r.checked_through_lsn,
            checked_through_hash: r.checked_through_hash.clone(),
            root_inputs: r.root_inputs,
            turns: r.turns,
            unverifiable: r.unverifiable,
            diff_hash: r.diff_hash.clone(),
            passed: r.passed,
            report_path,
            diff_path,
        });
    }
    let Some(((_, first), zero)) = checks.first().zip(outputs.first().cloned()) else {
        return Err(ApiError::new(
            ErrorCode::Internal,
            "the check replayed nothing",
        ));
    };
    let passed = outputs.iter().all(|shard| shard.passed);
    let value = UpgradeCheckOutput {
        schema: first.report.schema.clone(),
        from_engine: zero.from_engine,
        to_engine: zero.to_engine,
        window_ms: first.report.window_ms,
        fork_lsn: zero.fork_lsn,
        checked_through_lsn: zero.checked_through_lsn,
        checked_through_hash: zero.checked_through_hash,
        root_inputs: zero.root_inputs,
        turns: zero.turns,
        unverifiable: zero.unverifiable,
        diff_hash: zero.diff_hash,
        passed,
        checked_wall_ms: first.report.checked_wall_ms,
        dry_run: args.dry_run,
        report_path: zero.report_path,
        diff_path: zero.diff_path,
        code: (!passed).then(|| ErrorCode::EngineUpgradeDiverged.as_str().to_owned()),
        shards: if shards.is_some() {
            outputs
        } else {
            Vec::new()
        },
        shards_without_log: without_log,
    };
    let error = (!passed).then(|| diverge_error(&value, &args.window));
    let text = render(&value, &args, &data, selected_config.as_deref());
    Ok(Done {
        text,
        value,
        error,
        notes: state_note(&plan).into_iter().collect(),
    })
}

/// Writes a check's report into the data directory it is of, and the diff
/// next to it when it diverged: the paths of what was written.
fn write_report(
    dir: &Path,
    checked: &kronik_fork::upgrade::Checked,
) -> Result<(Option<String>, Option<String>), ApiError> {
    let report_file = UpgradeReport::path(dir, &checked.report.to_engine);
    let diff_file = report_file.with_extension("diff.json");
    checked.report.write(dir).map_err(|e| {
        ApiError::new(
            ErrorCode::BadRequest,
            format!("could not write the upgrade report: {e}"),
        )
        .with_hint(format!("Check that {} is writable.", dir.display()))
    })?;
    let report = Some(report_file.display().to_string());
    if checked.report.passed {
        let _ = std::fs::remove_file(&diff_file);
        return Ok((report, None));
    }
    crate::project::build::write_output(&diff_file, &checked.diff_bytes).map_err(|e| {
        ApiError::new(
            ErrorCode::BadRequest,
            format!("could not write the diff: {e}"),
        )
    })?;
    Ok((report, Some(diff_file.display().to_string())))
}

/// A cluster of several shards, as an offline check of one of its members
/// needs it.
struct MemberShards {
    count: u32,
    pinned: std::sync::Arc<std::collections::BTreeSet<kronik_core::ids::ActorRef>>,
}

/// `Some` for a member of a cluster of several shards. A member whose shard
/// count or pinned actors cannot be read has no check: a pass of shard 0
/// alone would allow nothing (ADR 0203).
fn member_shards(data: &Path) -> Result<Option<MemberShards>, ApiError> {
    let unreadable = |what: &str, e: &dyn std::fmt::Display| {
        ApiError::new(
            ErrorCode::Unavailable,
            format!("could not read the member's {what}: {e}"),
        )
        .with_hint(
            "Nothing was compared and no report was written. The check of a cluster member \
             needs its shard count and its pinned actors, from the `cluster` directory of the \
             data directory.",
        )
    };
    let count = match crate::cluster::member_shards(data) {
        Ok(Some(count)) if count > 1 => count,
        Ok(_) => return Ok(None),
        Err(e) => return Err(unreadable("shard count", &e)),
    };
    let pinned =
        crate::cluster::member_pinned(data).map_err(|e| unreadable("pinned actors", &e))?;
    Ok(Some(MemberShards {
        count,
        pinned: std::sync::Arc::new(pinned),
    }))
}

/// `error` of the check of shard `shard`.
fn of_shard(shard: u32, mut error: ApiError) -> ApiError {
    error.message = format!("shard {shard}: {}", error.message);
    error
}

/// The key of the data directory, as far as it was read before the drop.
enum Key {
    /// A root installation with a keystore: the key source, loaded and
    /// checked against the stores in full, as always.
    Source(std::sync::Arc<kronik_privacy::key_source::KeySource>),
    /// A directory that another user owns: the key alone, or why it could
    /// not be read.
    Master(Result<kronik_privacy::MasterKey, kronik_privacy::key_source::KeySourceError>),
    /// A root installation without a keystore.
    None,
}

/// The sealer that opens the sealed values of the replay, from the keystore of
/// the data directory, if it has one. For a directory that another user owns
/// this runs after the drop: whether there is a keystore, the check of the
/// directory's stores against the key, and the opening of the keystore are all
/// the owner's.
fn offline_sealer(
    data: &Path,
    key: Key,
) -> Result<Option<std::sync::Arc<kronik_privacy::sealer::Sealer>>, ApiError> {
    match key {
        Key::None => Ok(None),
        Key::Source(source) => {
            kronik_sched::offline_sealer_with(data, source.master()).map_err(|e| e.api_error())
        }
        Key::Master(master) => {
            if !data.join("keys/keystore.db").exists() {
                return Ok(None);
            }
            let master = master.map_err(|e| e.api_error())?;
            kronik_privacy::key_source::validate_staged_stores(&master, &data.join("keys"))
                .map_err(|e| e.api_error())?;
            kronik_sched::offline_sealer_with(data, &master).map_err(|e| e.api_error())
        }
    }
}

/// The start refuses a data directory whose databases the log no longer
/// reaches, unless a snapshot repairs it: ask the question the start asks
/// (read-only, the old daemon may still run), so that the operator learns
/// before the restart and not at it.
fn ask_state(data: &Path) -> Result<kronik_sched::snapshots::StatePlan, ApiError> {
    kronik_sched::snapshots::plan_state(data, "main", true)
        .map_err(|text| ApiError::new(ErrorCode::StorageCorrupt, text))
}

/// What the first start does with the databases, when it is not nothing.
fn state_note(plan: &kronik_sched::snapshots::StatePlan) -> Option<String> {
    let mut parts = Vec::new();
    if let Some((_, manifest)) = &plan.install {
        let at = plan
            .state
            .map(|(state, lowest)| {
                format!(" (state at lsn {state}, an actor database at {lowest})")
            })
            .unwrap_or_default();
        parts.push(format!(
            "note: the first start installs the snapshot at lsn {} because the databases are \
             older than the log retention kept{at}; kronik explain STORAGE_CORRUPT",
            manifest.lsn
        ));
    }
    // A database that could not be read is an error from `plan_state`, not a
    // note on a passing check: ignoring it would report a pass the start may
    // refuse.
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// The report's count of turns an identity replay could not verify because
/// they met erased data (S-16, ADR 0109), shown right under the verdict
/// whatever it is: a passing check did not verify these turns.
fn unverifiable_text(turns: u64) -> String {
    match turns {
        0 => "0 turns (none met erased data)".to_owned(),
        1 => "1 turn met erased data and was not verified".to_owned(),
        n => format!("{n} turns met erased data and were not verified"),
    }
}

fn diverge_error(v: &UpgradeCheckOutput, window: &str) -> ApiError {
    let diverged: Vec<&ShardCheck> = v.shards.iter().filter(|s| !s.passed).collect();
    let (what, root_inputs, diff_hash, diff_path) = match diverged.as_slice() {
        [] => (String::new(), v.root_inputs, &v.diff_hash, &v.diff_path),
        [first, rest @ ..] => (
            format!(
                " on shard {}{}",
                first.shard,
                rest.iter()
                    .map(|s| format!(", {}", s.shard))
                    .collect::<String>()
            ),
            first.root_inputs,
            &first.diff_hash,
            &first.diff_path,
        ),
    };
    let where_ = diff_path
        .as_deref()
        .map(|p| format!(" The diff is {p}."))
        .unwrap_or_else(|| " Re-run without --dry-run to write the diff.".to_owned());
    ApiError::new(
        ErrorCode::EngineUpgradeDiverged,
        format!(
            "identity replay of the last {window} has a verified difference{what} \
             ({root_inputs} root inputs, diff {diff_hash})",
        ),
    )
    .with_hint(format!(
        "Keep the current binary.{where_} Report the diff with both engine versions. \
         Turns that met erased data are unverifiable, not divergent, as of v0.5.0 (the \
         report counts them in `unverifiable`), so this diff records a real difference in \
         verified behaviour - or a recording that could not be read. The fork point \
         comes from the root inputs, not from snapshots."
    ))
}

fn render(
    v: &UpgradeCheckOutput,
    args: &CheckArgs,
    data: &Path,
    config_path: Option<&Path>,
) -> String {
    let window = &args.window;
    let mut out = String::new();
    let verb = if v.passed { "passed" } else { "diverged" };
    let dry = if v.dry_run { "Dry run: " } else { "" };
    if v.shards.is_empty() {
        let _ = writeln!(
            out,
            "{dry}Upgrade check {verb}: {} -> {}, window {window}, fork lsn {} through {}",
            v.from_engine, v.to_engine, v.fork_lsn, v.checked_through_lsn
        );
        field(
            &mut out,
            "Unverifiable",
            &[unverifiable_text(v.unverifiable)],
            "",
        );
        field(&mut out, "Root inputs", &[v.root_inputs.to_string()], "");
        field(&mut out, "Turns", &[v.turns.to_string()], "");
        field(&mut out, "Diff", std::slice::from_ref(&v.diff_hash), "");
        if let Some(path) = &v.report_path {
            field(&mut out, "Report", std::slice::from_ref(path), "");
        }
        if let Some(path) = &v.diff_path {
            field(&mut out, "Diff file", std::slice::from_ref(path), "");
        }
    } else {
        let _ = writeln!(
            out,
            "{dry}Upgrade check {verb}: to {}, window {window}, {} shards",
            v.to_engine,
            v.shards.len() + v.shards_without_log.len()
        );
        for shard in &v.shards {
            field(
                &mut out,
                &format!("Shard {}", shard.shard),
                &shard_lines(shard),
                "",
            );
        }
        if !v.shards_without_log.is_empty() {
            let shards: Vec<String> = v.shards_without_log.iter().map(u32::to_string).collect();
            let none = format!(
                "{}: this member holds no log of them yet, and wrote no report",
                shards.join(", ")
            );
            field(&mut out, "Not checked", &[none], "");
        }
    }
    if v.dry_run {
        let _ = writeln!(out, "Nothing was written.");
    }
    let dir = shell_quote(&data.display().to_string());
    let mut next_cmd = if v.passed && !v.dry_run {
        format!("kronik serve --data-dir {dir}")
    } else if v.dry_run {
        format!(
            "kronik upgrade check --window {} --data-dir {dir}",
            shell_quote(window)
        )
    } else {
        "kronik explain ENGINE_UPGRADE_DIVERGED".to_owned()
    };
    if v.passed || v.dry_run {
        if let Some(path) = config_path {
            let _ = write!(
                next_cmd,
                " --config {}",
                shell_quote(&path.display().to_string())
            );
        }
        if let Some(path) = &args.master_key_file {
            let _ = write!(
                next_cmd,
                " --master-key-file {}",
                shell_quote(&path.display().to_string())
            );
        }
    }
    out.push_str(&next(&[next_cmd]));
    out
}

/// One shard's check, on a member of a cluster of several shards.
fn shard_lines(shard: &ShardCheck) -> Vec<String> {
    let verb = if shard.passed { "passed" } else { "diverged" };
    let mut lines = vec![format!(
        "{verb}: from {}, fork lsn {} through {}, {} root inputs, {} turns, {} unverifiable, \
         diff {}",
        shard.from_engine,
        shard.fork_lsn,
        shard.checked_through_lsn,
        shard.root_inputs,
        shard.turns,
        shard.unverifiable,
        shard.diff_hash
    )];
    lines.extend(
        shard
            .report_path
            .iter()
            .map(|path| format!("report {path}")),
    );
    lines.extend(
        shard
            .diff_path
            .iter()
            .map(|path| format!("diff file {path}")),
    );
    lines
}

fn default_workers() -> usize {
    kronik_sched::pool::replay_workers_for(kronik_sched::pool::available_cpus())
}

fn check_error(e: CheckError) -> ApiError {
    match e {
        e @ CheckError::NoLog(_) => ApiError::new(ErrorCode::BadRequest, e.to_string()).with_hint(
            "Point --data-dir at a data directory that has served, or start one with `kronik serve --data-dir <dir>`.",
        ),
        // Not a verdict on the upgrade: the report is not written.
        CheckError::Replay(e @ ReplayError::Unavailable(_)) => {
            ApiError::new(ErrorCode::Unavailable, e.to_string()).with_hint(
                "The check's Wasm instance pool had no room for a replayed turn (8 instances per \
                 worker, for the turn and the callees of its calls). Nothing was compared and no \
                 report was written. Run the check again, with fewer --workers if it persists.",
            )
        }
        CheckError::Replay(ReplayError::Erased) => ApiError::new(
            ErrorCode::SubjectErased,
            "SUBJECT_ERASED: a sealed value of an erased subject reached a fork turn",
        )
        .with_hint(
            "A sealed value of an erased subject reached a replayed turn; erased values cannot \
             be read again.",
        ),
        CheckError::Replay(ReplayError::KeyMissing(run)) => {
            ApiError::new(ErrorCode::KeystoreIncomplete, run.to_string()).with_hint(
                "The privacy keystore lacks a subject's key; `kronik integrity` lists the subjects.",
            )
        }
        CheckError::Replay(ReplayError::BlobMissing(missing)) => {
            ApiError::new(ErrorCode::BlobMissing, missing).with_hint(
                "Nothing was compared and no report was written. Restore the blob store from the \
                 backup the data directory came from, then run the check again.",
            )
        }
        CheckError::Replay(e @ ReplayError::Prerequisite(code)) => {
            ApiError::new(code, e.to_string())
        }
        e if e.is_corrupt() => ApiError::new(ErrorCode::StorageCorrupt, e.to_string()),
        e => ApiError::new(ErrorCode::Internal, e.to_string()),
    }
}

#[cfg(test)]
mod order_tests {
    /// Run as root over the data directory of another user, `execute` gives up
    /// root before it opens that user's databases or checks that user's stores.
    /// The root tests in `crates/kronik/tests/restore_drop.rs` rehearse the drop
    /// and are the authoritative check. They need root and run only in the
    /// `foreign` step, so this test is a quick tripwire for a developer without
    /// root: inside `execute`, the drop comes before both openings.
    #[test]
    fn the_drop_comes_before_another_users_databases_and_stores_are_opened() {
        let source = include_str!("upgrade.rs");
        let body = source
            .split("fn execute(")
            .nth(1)
            .and_then(|rest| rest.split("\nfn ").next())
            .expect("the source of execute");
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("`{needle}` is not in execute"))
        };
        let drop_call = at("as_data_dir_owner(&data)");
        assert!(
            drop_call < at("offline_sealer(&data, source)"),
            "the stores are checked only after the drop"
        );
        assert!(
            drop_call < at("None => ask_state(&data)?"),
            "another user's databases are asked about only after the drop"
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{CheckError, ReplayError, check_error, unverifiable_text};
    use kronik_core::error::ErrorCode;
    use kronik_log::LogError;

    /// A replay that meets a sealed value of an erased subject says so: the
    /// key is not missing from the keystore, the subject was erased.
    #[test]
    fn a_replays_erased_value_is_subject_erased_not_a_missing_key() {
        let erased = check_error(CheckError::Replay(ReplayError::Erased));
        assert_eq!(erased.code, ErrorCode::SubjectErased);
        assert!(!erased.message.contains("keystore"), "{}", erased.message);
        let missing = check_error(CheckError::Replay(ReplayError::KeyMissing(
            kronik_runtime::RunError::KeyMissing("user:1".into()),
        )));
        assert_eq!(missing.code, ErrorCode::KeystoreIncomplete);
        assert!(
            missing.message.starts_with("KEYSTORE_INCOMPLETE: "),
            "{}",
            missing.message
        );
    }

    /// The code comes from the error's variant, never from its text (#1178).
    #[test]
    fn the_code_is_the_variants_not_the_texts() {
        let code = |e| check_error(e).code;
        // A prerequisite the replay lacks keeps its own code.
        assert_eq!(
            code(CheckError::Replay(ReplayError::Prerequisite(
                ErrorCode::BlobMissing
            ))),
            ErrorCode::BlobMissing
        );
        assert_eq!(
            code(CheckError::Log(LogError::Corrupt("segment 1".into()))),
            ErrorCode::StorageCorrupt
        );
        assert_eq!(
            code(CheckError::NoLog("/srv/kronik".into())),
            ErrorCode::BadRequest
        );
        // Words in a message choose nothing.
        for text in [
            "a corrupt engine",
            "/srv/kronik holds no log",
            "replay could not run: ",
            "SUBJECT_ERASED: KEYSTORE_INCOMPLETE: BLOB_MISSING: ",
        ] {
            assert_eq!(code(CheckError::Other(text.into())), ErrorCode::Internal);
            assert_eq!(
                code(CheckError::Replay(ReplayError::Host(text.into()))),
                ErrorCode::Internal
            );
        }
    }

    /// A check that found its instance pool full could not run: no verdict
    /// on the upgrade (`UNAVAILABLE`, and no report is written), never
    /// `ENGINE_UPGRADE_DIVERGED`.
    #[test]
    fn a_check_without_room_in_its_pool_is_unavailable() {
        let e = check_error(CheckError::Replay(ReplayError::Unavailable(
            "maximum concurrent limit of 16 for component instances reached".into(),
        )));
        assert_eq!(e.code, ErrorCode::Unavailable);
        assert!(e.hint.is_some_and(|h| h.contains("--workers")));
    }

    /// The count is always shown, also when it is 0: a passing check did not
    /// verify the turns it counts (ADR 0109 point 5).
    #[test]
    fn the_unverifiable_count_is_always_shown() {
        assert_eq!(unverifiable_text(0), "0 turns (none met erased data)");
        assert_eq!(
            unverifiable_text(1),
            "1 turn met erased data and was not verified"
        );
        assert_eq!(
            unverifiable_text(7),
            "7 turns met erased data and were not verified"
        );
        let mut out = String::new();
        crate::cli::field(&mut out, "Unverifiable", &[unverifiable_text(7)], "");
        assert_eq!(
            out,
            "  Unverifiable  7 turns met erased data and were not verified\n"
        );
    }
}
