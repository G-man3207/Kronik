//! The M3 commands: forks, replay, behavior diffs, proposals, approval,
//! promote, rollback and policy, against the endpoints of
//! docs/design/m3-fork.md §9.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use clap::{Args, Subcommand};
use kronik_api::types::{
    ApproveRequest, ApproveResponse, DeployRequest, DeploymentKind, ForkCreateRequest,
    ForkCreateResponse, ForkDeleteResponse, ForkDeployResponse, ForkPoint, ForksResponse,
    PolicyResponse, PolicySetRequest, PolicySetResponse, PolicyTestRequest, PromoteResponse,
    ProposalInfo, ProposalsResponse, ProposeRequest, ProposeResponse, RebaseRequest, ReplayOptions,
    ReplayRequest, ReplayResponse, ResendRequest, RollbackResponse, SwitchInfo, WatchInfo,
    WatchRequest, WatchResponse, WatchTriggered, WatchesResponse,
};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::http::percent_encode;
use kronik_fork::diff::{ClusterCoverage, Diff, Summary};
use kronik_fork::stubs::StubRule;
use kronik_fork::watch::EVAL_ERROR;
use serde_json::Value;

use super::render::{field, field8, next, shell_quote, table};
use super::{
    Ctx, Error, Mutation, arg_value, read_file, read_text, reason, required_reason, units,
};

#[derive(Debug, Subcommand)]
pub enum ForkCommand {
    /// Create a fork: a branch of the history from an LSN, with its own
    /// state and log from there on.
    Create(ForkCreateArgs),
    /// List the forks, the forks of proposals included.
    List,
    /// Deploy a component in a fork, also over a kind's history.
    Deploy {
        /// The fork.
        fork: String,
        /// The component, a .wasm file.
        wasm: PathBuf,
        #[command(flatten)]
        mutation: Mutation,
    },
    /// Delete a fork and its state.
    Delete {
        /// The fork.
        fork: String,
        #[command(flatten)]
        mutation: Mutation,
    },
}

#[derive(Debug, Args)]
pub struct ForkCreateArgs {
    /// Where the fork starts: an LSN, `now`, or a logical time in RFC 3339,
    /// e.g. 2026-10-25T10:00:00Z. In a cluster an LSN anchors shard 0;
    /// `now` and times apply to every shard.
    #[arg(long, value_name = "LSN|now|TIME")]
    at: String,
    /// The fork's name [default: generated].
    #[arg(long)]
    name: Option<String>,
    /// The fork's actors read subject-tagged values as pseudonyms, even
    /// when privacy mode is off. Masking is automatic for tokens without
    /// pii:read.
    #[arg(long)]
    no_pii: bool,
    #[command(flatten)]
    mutation: Mutation,
}

/// Which replay runs.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Mode {
    /// Each root input on production's state at its own LSN.
    Isolated,
    /// The fork evolves its own state under the new code.
    Continuous,
    /// Both.
    Both,
}

/// The replay mode as words, e.g. "isolated and continuous".
fn mode_words(mode: &str) -> &'static str {
    match mode {
        "isolated" => "isolated",
        "continuous" => "continuous",
        _ => "isolated and continuous",
    }
}

/// The replay options of `replay` and `propose`.
#[derive(Debug, Args)]
pub struct ReplayOptionArgs {
    /// Which replay runs [default: [replay] default_mode in the config file, else both].
    #[arg(long, value_enum)]
    mode: Option<Mode>,
    /// The share of root inputs replayed in isolated mode, e.g. 10% or 0.1
    /// [default: [replay] sample in the config file, else 100%].
    #[arg(long, value_name = "SHARE", value_parser = units::parse_share)]
    sample: Option<f64>,
    /// A response header to leave out of the comparison; repeat for more.
    #[arg(long = "ignore-header", value_name = "NAME")]
    ignore_headers: Vec<String>,
    /// A part of JSON bodies to leave out of the comparison, as JSONPath
    /// ($.a.b[*].c); repeat for more.
    #[arg(long = "ignore-json-path", value_name = "PATH")]
    ignore_json_paths: Vec<String>,
    /// Isolated replay workers [default: the machine's cores, at most 16;
    /// clamped to the daemon's instance pool's room].
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    threads: Option<u16>,
    /// Canned answers for effects without a recording, which count as
    /// synthetic grounding: a TOML file of [[stub]] tables or a JSON array,
    /// each {method?, url_prefix, status?, headers?, body?} or {url_prefix,
    /// error: network|timeout|too-large|denied}. Repeatable; the first
    /// matching rule answers.
    #[arg(long = "stub", value_name = "FILE")]
    stubs: Vec<PathBuf>,
    /// Simulators for this replay only: TARGET=RULES (the TOML file
    /// `kronik stubs set` takes). Replaces main's configuration of TARGET
    /// as of the fork point and is recorded in the diff's options.
    /// Use `model = false` to prevent model provider calls for this
    /// target. An override cannot enable the model. Repeatable, one per target.
    #[arg(long = "simulators", value_name = "TARGET=FILE")]
    simulators: Vec<String>,
}

/// A `--stub` TOML file: `[[stub]]` tables.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StubFile {
    #[serde(default)]
    stub: Vec<StubRule>,
}

/// The rules of a `--stub` file: TOML when it ends in `.toml`, else JSON
/// (an array of rules, the API's shape).
fn read_stubs(path: &Path) -> Result<Vec<StubRule>, Error> {
    let text = read_text(path, "the stub rules file")?;
    let bad = |e: String| {
        Error::from(
            ApiError::new(
                ErrorCode::BadRequest,
                format!("{} is not a stub rules file: {e}", path.display()),
            )
            .with_hint(
                "Give [[stub]] tables in TOML, or a JSON array, of {method?, url_prefix, \
                 status?, headers?, body?} or {url_prefix, error}.",
            ),
        )
    };
    if path.extension().is_some_and(|e| e == "toml") {
        toml::from_str::<StubFile>(&text)
            .map(|f| f.stub)
            .map_err(|e| bad(e.to_string()))
    } else {
        serde_json::from_str::<Vec<StubRule>>(&text).map_err(|e| bad(e.to_string()))
    }
}

impl ReplayOptionArgs {
    fn api(&self) -> Result<ReplayOptions, Error> {
        let config = crate::config::CLIENT_CONFIG.as_ref().map_err(|e| {
            Error::from(ApiError::new(
                ErrorCode::BadRequest,
                format!("the configuration file is invalid: {e}"),
            ))
        })?;
        self.options_from(config)
    }

    /// Replay options for a request. An omitted `--mode` or `--sample`
    /// comes from `[replay]` in `config`; an explicit flag wins.
    pub(crate) fn options_from(
        &self,
        config: &crate::config::Config,
    ) -> Result<ReplayOptions, Error> {
        let mut stubs = Vec::new();
        for path in &self.stubs {
            stubs.extend(read_stubs(path)?);
        }
        let mut simulator_overrides = Vec::new();
        for spec in &self.simulators {
            let Some((target, path)) = spec.split_once('=') else {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!("--simulators {spec:?}: give TARGET=FILE"),
                )
                .with_hint("For example: --simulators http:payments.internal=payments.toml")
                .into());
            };
            let r = super::simulators::read_rules(Path::new(path))?;
            simulator_overrides.push(kronik_fork::simulators::SimulatorOverride {
                target: target.to_owned(),
                stubs: r.stubs,
                contract: r.contract,
                neighbor: r.neighbor,
                model: r.model,
            });
        }
        Ok(ReplayOptions {
            mode: self
                .mode
                .map(arg_value)
                .unwrap_or_else(|| config.replay.default_mode.as_str().to_owned()),
            sample: self.sample.unwrap_or(config.replay.sample.0 / 100.0),
            ignore_headers: self.ignore_headers.clone(),
            ignore_json_paths: self.ignore_json_paths.clone(),
            threads: self.threads.map(usize::from),
            stubs,
            no_pii: false,
            simulator_overrides,
        })
    }

    /// The options as flags, for a command that repeats them.
    fn flags(&self) -> String {
        let mut out = String::new();
        if let Some(m) = self.mode {
            let _ = write!(out, " --mode {}", arg_value(m));
        }
        if let Some(s) = self.sample {
            let _ = write!(out, " --sample {s}");
        }
        for h in &self.ignore_headers {
            let _ = write!(out, " --ignore-header {}", shell_quote(h));
        }
        for p in &self.ignore_json_paths {
            let _ = write!(out, " --ignore-json-path {}", shell_quote(p));
        }
        if let Some(t) = self.threads {
            let _ = write!(out, " --threads {t}");
        }
        for s in &self.stubs {
            let _ = write!(out, " --stub {}", shell_quote(&s.display().to_string()));
        }
        for s in &self.simulators {
            let _ = write!(out, " --simulators {}", shell_quote(s));
        }
        out
    }
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// The fork.
    fork: String,
    /// Replay up to this main LSN (shard 0 in a cluster) [default: HEAD].
    #[arg(long, value_name = "LSN")]
    to: Option<u64>,
    #[command(flatten)]
    options: ReplayOptionArgs,
    /// Why: recorded with the replay. Required.
    #[arg(long)]
    reason: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum DiffCommand {
    /// Show the behavior diff of a fork or a proposal.
    Show {
        /// The fork or the proposal, e.g. p-7h3k2a9c1d0e.
        name: String,
        /// Print the diff as Markdown, for a review.
        #[arg(long, conflicts_with = "summary")]
        md: bool,
        /// Print a short Markdown summary without bodies, state values or
        /// actor keys, for public pull requests (M10).
        #[arg(long)]
        summary: bool,
    },
}

#[derive(Debug, Args)]
pub struct ProposeArgs {
    /// The new components: .wasm files, or directories such as dist/ whose
    /// .wasm files are all proposed together. A component whose code main
    /// already runs (and ran at the fork point) is skipped.
    #[arg(required = true, value_name = "WASM_OR_DIR")]
    wasm: Vec<PathBuf>,
    /// How much recent traffic to replay, in logical time back from the
    /// newest root input across all shards [default: 1h].
    #[arg(long, value_name = "DURATION", value_parser = units::parse_duration_ms)]
    window: Option<u64>,
    /// Fork at this main LSN (shard 0 in a cluster) instead of a window.
    #[arg(long, value_name = "LSN", conflicts_with = "window")]
    at: Option<u64>,
    #[command(flatten)]
    options: ReplayOptionArgs,
    /// Return as soon as the replay has started in the daemon; follow it
    /// with `kronik proposal wait` (M10). Without it, propose follows the
    /// replay itself, printing its progress to stderr.
    #[arg(long = "async", conflicts_with = "dry_run")]
    run_async: bool,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Subcommand)]
pub enum ProposalCommand {
    /// Show where a proposal is: its replay's progress while it runs, else
    /// the proposal as `kronik proposals show` does. Exits 1 for a failed
    /// proposal, also with --json.
    Status {
        /// The proposal, e.g. p-7h3k2a9c1d0e.
        id: String,
    },
    /// Wait until a proposal's replay is done, printing its progress to
    /// stderr (also with --json), then show the proposal. A lost
    /// connection or a proxy's 502, 503 or 504 is retried until the
    /// timeout. Exits 1 when the proposal failed, the timeout runs out
    /// (PROPOSAL_RUNNING), or the daemon was never reached (UNAVAILABLE).
    Wait {
        /// The proposal, e.g. p-7h3k2a9c1d0e.
        id: String,
        /// Give up after this long [default: 1h].
        #[arg(long, value_name = "DURATION", value_parser = units::parse_duration_ms)]
        timeout: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProposalsCommand {
    /// List the proposals.
    List,
    /// Show a proposal: its status, its code, the policy outcome and the
    /// behavior diff in short; a running proposal's progress, a failed
    /// one's error (exit 1). The same as `kronik proposal status`.
    Show {
        /// The proposal, e.g. p-7h3k2a9c1d0e.
        id: String,
    },
}

#[derive(Debug, Args)]
pub struct ProposalArgs {
    /// The proposal, e.g. p-7h3k2a9c1d0e.
    proposal: String,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// The proposal, e.g. p-7h3k2a9c1d0e.
    proposal: String,
    /// The diff you read, by the hash `kronik diff show` prints for it. The
    /// approval is for that diff: when the proposal's diff is another one by
    /// now, as after a real promote caught it up, the approval is refused
    /// with APPROVAL_DIFF_MISMATCH and nothing is recorded. Without it, the
    /// approval is for the proposal's current diff.
    #[arg(long, value_name = "HASH")]
    diff_hash: Option<String>,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Args)]
pub struct RollbackArgs {
    /// The deployment to undo, by its epoch, which `kronik deploy` and
    /// `kronik promote` print.
    epoch: u64,
    /// Propose rolling back the newest deployment by replay (M13), even
    /// after a schema change. The fork replays every root input since the
    /// deployment through the old code. In a cluster, replay covers all
    /// shards. Review the resulting state and irreversible effects in the
    /// diff, then run `kronik approve` and `kronik promote` to switch.
    #[arg(long)]
    by_replay: bool,
    /// With --by-replay: `continuous` (default) or `both` (adds isolated
    /// replay to the diff).
    #[arg(long, requires = "by_replay", value_name = "MODE")]
    mode: Option<String>,
    /// With --by-replay and `--mode both`: isolated replay workers, clamped
    /// to the daemon's instance pool's room.
    #[arg(long, requires = "by_replay")]
    threads: Option<usize>,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    /// The deployment to watch, by its epoch, which `kronik promote` prints.
    epoch: u64,
    /// How long to watch after the deployment, at most 24h; the window
    /// before it that the metrics are compared with is as long.
    #[arg(long = "for", value_name = "DURATION", value_parser = units::parse_duration_ms)]
    for_ms: u64,
    /// Return at once; the watch runs on in the daemon
    /// (`kronik watches show <id>`).
    #[arg(long = "async")]
    run_async: bool,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Subcommand)]
pub enum WatchesCommand {
    /// List the watches.
    List,
    /// Show a watch: its status, the guards that fired and the last
    /// metrics.
    Show {
        /// The watch, e.g. w-3k9x2a7b1c0d.
        id: String,
    },
    /// Stop a watch: it alerts and rolls back no more.
    Stop {
        /// The watch, e.g. w-3k9x2a7b1c0d.
        id: String,
        #[command(flatten)]
        mutation: Mutation,
    },
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Show the policy rules in force, as TOML.
    Show,
    /// Replace the policy rules with the rules in a TOML file.
    Set {
        /// The rules file.
        file: PathBuf,
        #[command(flatten)]
        mutation: Mutation,
    },
    /// Evaluate rules against a proposal's or a fork's diff; changes
    /// nothing.
    Test {
        /// The proposal or the fork.
        proposal: String,
        /// Test the rules in this TOML file instead of the rules in force.
        #[arg(long, value_name = "FILE")]
        rules: Option<PathBuf>,
    },
}

pub fn fork(ctx: &Ctx, c: ForkCommand) -> Result<ExitCode, Error> {
    match c {
        ForkCommand::Create(a) => create(ctx, a),
        ForkCommand::List => list(ctx),
        ForkCommand::Deploy {
            fork,
            wasm,
            mutation,
        } => deploy(ctx, &fork, &wasm, &mutation),
        ForkCommand::Delete { fork, mutation } => delete(ctx, &fork, &mutation),
    }
}

fn fork_path(name: &str) -> String {
    format!("/v1/forks/{}", percent_encode(name))
}

fn proposal_path(id: &str) -> String {
    format!("/v1/proposals/{}", percent_encode(id))
}

fn create(ctx: &Ctx, a: ForkCreateArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    let at =
        a.at.parse::<u64>()
            .map_or_else(|_| ForkPoint::Text(a.at.clone()), ForkPoint::Lsn);
    let body = ctx.post(
        "/v1/forks",
        &ForkCreateRequest {
            at,
            name: a.name.clone(),
            no_pii: a.no_pii,
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
        },
    )?;
    let mut rerun = format!("kronik fork create --at {}", shell_quote(&a.at));
    if let Some(n) = &a.name {
        let _ = write!(rerun, " --name {}", shell_quote(n));
    }
    if a.no_pii {
        rerun.push_str(" --no-pii");
    }
    let _ = write!(rerun, " --reason {}", shell_quote(reason));
    ctx.show(&body, |r: ForkCreateResponse| {
        let f = &r.fork;
        let mut out = String::new();
        if r.dry_run {
            let _ = writeln!(
                out,
                "Dry run: main can be forked at {} {} as {}; nothing was written",
                lsn_label(f.cluster.is_some()),
                f.fork_lsn,
                f.name
            );
            cluster_lines(&mut out, f.cluster.as_ref(), None);
            out.push_str(&next(&[rerun]));
        } else {
            let _ = writeln!(
                out,
                "Forked main at {} {} -> fork {}",
                lsn_label(f.cluster.is_some()),
                f.fork_lsn,
                f.name
            );
            cluster_lines(&mut out, f.cluster.as_ref(), None);
            let name = shell_quote(&f.name);
            out.push_str(&next(&[
                format!("kronik fork deploy {name} <wasm> --reason \"...\""),
                format!("kronik replay {name} --reason \"...\""),
            ]));
        }
        out
    })
}

fn list(ctx: &Ctx) -> Result<ExitCode, Error> {
    ctx.get_show("/v1/forks", |r: ForksResponse| {
        let Some(first) = r.forks.first() else {
            let mut out = String::from("No forks.\n");
            out.push_str(&next(&[
                "kronik fork create --at now --reason \"...\"".to_owned()
            ]));
            return out;
        };
        let rows = r
            .forks
            .iter()
            .map(|f| {
                vec![
                    f.name.clone(),
                    list_position(f.fork_lsn, f.cluster.is_some()),
                    list_position(f.verified_through_lsn, f.cluster.is_some()),
                    f.proposal_id.clone().unwrap_or_else(|| "-".to_owned()),
                ]
            })
            .collect();
        let label = lsn_label(r.forks.iter().any(|f| f.cluster.is_some()));
        let mut out = format!("Main is at {label} {}.\n", first.head_lsn);
        out.push_str(&table(
            &["FORK", "FORK LSN", "VERIFIED THROUGH", "PROPOSAL"],
            rows,
        ));
        for f in &r.forks {
            if let Some(cluster) = &f.cluster {
                let _ = writeln!(out, "{}:", f.name);
                cluster_lines(&mut out, Some(cluster), f.diff_hash.as_deref());
            }
        }
        out.push_str(&next(&[format!(
            "kronik diff show {} --md",
            shell_quote(&first.name)
        )]));
        out
    })
}

fn deploy(ctx: &Ctx, fork: &str, wasm: &Path, m: &Mutation) -> Result<ExitCode, Error> {
    let reason = reason(m)?;
    let bytes = read_file(wasm, "the component")?;
    let body = ctx.post(
        &format!("{}/deployments", fork_path(fork)),
        &DeployRequest {
            wasm_base64: STANDARD.encode(&bytes),
            reason: reason.to_owned(),
            dry_run: m.dry_run,
        },
    )?;
    let rerun = format!(
        "kronik fork deploy {} {} --reason {}",
        shell_quote(fork),
        shell_quote(&wasm.to_string_lossy()),
        shell_quote(reason)
    );
    ctx.show(&body, |r: ForkDeployResponse| {
        let d = &r.deployment;
        let mut out = String::new();
        if r.dry_run {
            let _ = writeln!(
                out,
                "Dry run: {} {} (schema {}) can be deployed in fork {}; nothing was written",
                d.kind, d.code_hash, d.schema_version, r.fork
            );
            out.push_str(&next(&[rerun]));
        } else {
            let _ = writeln!(
                out,
                "Deployed {} {} (schema {}) in fork {}",
                d.kind, d.code_hash, d.schema_version, r.fork
            );
            out.push_str(&next(&[format!(
                "kronik replay {} --reason \"...\"",
                shell_quote(&r.fork)
            )]));
        }
        out
    })
}

fn delete(ctx: &Ctx, fork: &str, m: &Mutation) -> Result<ExitCode, Error> {
    let reason = reason(m)?;
    let body = ctx.send_json(
        "DELETE",
        &fork_path(fork),
        &ResendRequest {
            reason: reason.to_owned(),
            dry_run: m.dry_run,
        },
    )?;
    let rerun = format!(
        "kronik fork delete {} --reason {}",
        shell_quote(fork),
        shell_quote(reason)
    );
    ctx.show(&body, |r: ForkDeleteResponse| {
        let mut out = String::new();
        if r.dry_run {
            let _ = writeln!(
                out,
                "Dry run: fork {} can be deleted; nothing was written",
                r.deleted
            );
            out.push_str(&next(&[rerun]));
        } else {
            let _ = writeln!(out, "Deleted fork {}", r.deleted);
            out.push_str(&next(&["kronik fork list".to_owned()]));
        }
        out
    })
}

/// The JSON diff of a fork or a proposal, for human output.
fn fetch_diff(ctx: &Ctx, name: &str) -> Result<Diff, Error> {
    let body = ctx.get(&format!("{}/diff", fork_path(name)))?;
    ctx.decode(&body)
}

pub fn replay(ctx: &Ctx, a: ReplayArgs) -> Result<ExitCode, Error> {
    let reason = required_reason(a.reason.as_deref())?;
    let options = a.options.api()?;
    let mode = mode_words(&options.mode);
    let body = ctx.post(
        &format!("{}/replay", fork_path(&a.fork)),
        &ReplayRequest {
            to_lsn: a.to,
            options,
            reason: reason.to_owned(),
        },
    )?;
    let r: ReplayResponse = ctx.decode(&body)?;
    if ctx.json {
        ctx.print_raw(&body)?;
        return Ok(ExitCode::SUCCESS);
    }
    let diff = fetch_diff(ctx, &r.fork)?;
    let s = &r.summary;
    let mut out = format!(
        "Replayed {} of {} root inputs in fork {} ({}), verified through {} {}\n",
        int(&s["replayed"]),
        int(&s["root_inputs"]),
        r.fork,
        mode,
        lsn_label(r.cluster.is_some()),
        int(&s["verified_through_lsn"])
    );
    cluster_lines(&mut out, r.cluster.as_ref(), Some(&r.diff_hash));
    shards_line(&mut out, &diff);
    out.push_str(&diff_block(&diff));
    let name = shell_quote(&r.fork);
    out.push_str(&next(&[
        format!("kronik diff show {name} --md"),
        format!("kronik policy test {name}"),
    ]));
    ctx.print(&out)?;
    Ok(ExitCode::SUCCESS)
}

pub fn diff(ctx: &Ctx, c: DiffCommand) -> Result<ExitCode, Error> {
    let DiffCommand::Show { name, md, summary } = c;
    if (md || summary) && ctx.json {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "--md and --summary print Markdown, not --json",
        )
        .with_hint("Use --md or --summary for Markdown, or --json for the JSON diff.")
        .into());
    }
    if md || summary {
        let format = if md { "md" } else { "summary" };
        let body = ctx.get(&format!("{}/diff?format={format}", fork_path(&name)))?;
        ctx.print_raw(&body)?;
        return Ok(ExitCode::SUCCESS);
    }
    // A proposal's diff is what an approval names (#1187): its hash, read
    // before the diff itself, since one read after it could belong to a
    // later diff.
    let hash = diff_hash(ctx, &name)?;
    ctx.get_show(&format!("{}/diff", fork_path(&name)), |d: Diff| {
        let mut out = diff_header(&d);
        if let Some(hash) = &hash {
            field(
                &mut out,
                "Diff hash",
                &[format!("{hash}   (kronik approve --diff-hash <hash>)")],
                "",
            );
        }
        shards_line(&mut out, &d);
        cluster_lines(&mut out, d.base.cluster.as_ref(), None);
        out.push_str(&diff_block(&d));
        let mut nexts = vec![format!("kronik diff show {} --md", shell_quote(&name))];
        if let Some(hash) = &hash {
            nexts.push(format!(
                "kronik approve {} --diff-hash {} --reason \"...\"",
                shell_quote(&name),
                shell_quote(hash)
            ));
        }
        out.push_str(&next(&nexts));
        out
    })
}

/// A proposal's current `diff_hash`, which `kronik approve --diff-hash`
/// names (#1187). `None` for a fork that is no proposal, whose diff no
/// approval names, and before a proposal's first diff.
fn diff_hash(ctx: &Ctx, name: &str) -> Result<Option<String>, Error> {
    let hash = match ctx.get(&proposal_path(name)) {
        Ok(body) => ctx.decode::<ProposalInfo>(&body)?.diff_hash,
        Err(e) if e.api_error().code == ErrorCode::ProposalNotFound => String::new(),
        Err(e) => return Err(e),
    };
    Ok((!hash.is_empty()).then_some(hash))
}

/// The components to propose: each file as given, and the `.wasm` files
/// directly in each directory (not its subdirectories), in name order.
fn components(paths: &[PathBuf]) -> Result<Vec<PathBuf>, Error> {
    let unreadable = |p: &Path, e: std::io::Error| -> Error {
        ApiError::new(
            ErrorCode::BadRequest,
            format!("cannot read directory {}: {e}", p.display()),
        )
        .with_hint("Check the path.")
        .into()
    };
    let mut out = Vec::new();
    for p in paths {
        if !p.is_dir() {
            out.push(p.clone());
            continue;
        }
        let mut found = Vec::new();
        for entry in std::fs::read_dir(p).map_err(|e| unreadable(p, e))? {
            let f = entry.map_err(|e| unreadable(p, e))?.path();
            if f.is_file() && f.extension().is_some_and(|x| x == "wasm") {
                found.push(f);
            }
        }
        if found.is_empty() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("no .wasm files in {}", p.display()),
            )
            .with_hint("Build the components first: kronik build")
            .into());
        }
        found.sort();
        out.extend(found);
    }
    Ok(out)
}

/// The components a proposal skipped because main already runs them.
fn unchanged_lines(out: &mut String, unchanged: &[DeploymentKind]) {
    for u in unchanged {
        let _ = writeln!(
            out,
            "Skipped {}   {}: main already runs this code",
            u.kind, u.code_hash
        );
    }
}

/// What the reader must know about how the proposal was verified.
fn warning_lines(out: &mut String, warnings: &[String]) {
    for w in warnings {
        let _ = writeln!(out, "Warning: {w}");
    }
}

pub fn propose(ctx: &Ctx, a: ProposeArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    let files = components(&a.wasm)?;
    let wasm = files
        .iter()
        .map(|p| read_file(p, "the component").map(|b| STANDARD.encode(b)))
        .collect::<Result<Vec<_>, _>>()?;
    let options = a.options.api()?;
    let mode = mode_words(&options.mode);
    // Always a job (a dry run is the exception: the API answers it at
    // once), followed here: a broken connection loses no replay and still
    // names the proposal.
    let body = ctx.post(
        "/v1/proposals",
        &ProposeRequest {
            wasm_base64: wasm,
            names: files
                .iter()
                .map(|f| f.to_string_lossy().into_owned())
                .collect(),
            window_ms: a.window,
            at: a.at,
            options,
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
            run_async: !a.mutation.dry_run,
        },
    )?;
    let mut r: ProposeResponse = ctx.decode(&body)?;
    if r.dry_run != a.mutation.dry_run {
        return Err(super::invalid_response());
    }
    if !a.run_async && !r.dry_run {
        let (proposal, _) = wait_done(ctx, &r.proposal.id, None)?;
        if proposal.status == "failed" {
            return Err(failure(&proposal));
        }
        r.proposal = proposal;
        if ctx.json {
            super::print_json(ctx, &r)?;
            return Ok(ExitCode::SUCCESS);
        }
    } else if ctx.json {
        ctx.print_raw(&body)?;
        return Ok(ExitCode::SUCCESS);
    }
    let p = &r.proposal;
    let mut out = String::new();
    if r.dry_run {
        let mut rerun = String::from("kronik propose");
        for w in &a.wasm {
            let _ = write!(rerun, " {}", shell_quote(&w.to_string_lossy()));
        }
        if let Some(w) = a.window {
            let _ = write!(rerun, " --window {}", units::duration(w));
        }
        if let Some(at) = a.at {
            let _ = write!(rerun, " --at {at}");
        }
        rerun.push_str(&a.options.flags());
        let _ = write!(rerun, " --reason {}", shell_quote(reason));
        let _ = writeln!(
            out,
            "Dry run: the code can be proposed from {} {}; nothing was written",
            lsn_label(p.cluster.is_some()),
            p.fork_lsn
        );
        cluster_lines(&mut out, p.cluster.as_ref(), Some(&p.diff_hash));
        summary_lines(&mut out, &p.summary);
        unchanged_lines(&mut out, &p.unchanged);
        warning_lines(&mut out, &p.warnings);
        policy_lines(&mut out, &p.policy);
        out.push_str(&next(&[rerun]));
        ctx.print(&out)?;
        return Ok(ExitCode::SUCCESS);
    }
    if p.status == "running" {
        out.push_str(&running_lines(p));
        out.push_str(&next(&[
            format!("kronik proposal wait {}", shell_quote(&p.id)),
            format!("kronik proposal status {}", shell_quote(&p.id)),
        ]));
        ctx.print(&out)?;
        return Ok(ExitCode::SUCCESS);
    }
    let diff = fetch_diff(ctx, &p.fork)?;
    let label = lsn_label(p.cluster.is_some());
    let _ = writeln!(
        out,
        "Forked main at {label} {} -> fork {}",
        p.fork_lsn, p.fork
    );
    let s = &p.summary;
    let _ = writeln!(
        out,
        "Replayed {} of {} root inputs ({}), verified through {label} {}",
        int(&s["replayed"]),
        int(&s["root_inputs"]),
        mode,
        p.verified_through_lsn
    );
    out.push('\n');
    out.push_str(&proposal_report(p, &diff));
    ctx.print(&out)?;
    Ok(ExitCode::SUCCESS)
}

/// A running proposal: its fork point and how far its replay has come.
fn running_lines(p: &ProposalInfo) -> String {
    let mut out = format!(
        "Proposal {} is running: its replay of main from {} {} runs in the daemon\n",
        p.id,
        lsn_label(p.cluster.is_some()),
        p.fork_lsn
    );
    cluster_lines(&mut out, p.cluster.as_ref(), None);
    if let Some(line) = progress_line(p) {
        let _ = writeln!(out, "  Progress      {line}");
    }
    warning_lines(&mut out, &p.warnings);
    out
}

/// `isolated 12 of 40, continuous 30 of 40 root inputs`, or `None` before
/// the replay has counted its inputs.
fn progress_line(p: &ProposalInfo) -> Option<String> {
    let g = p.progress?;
    let mut parts = Vec::new();
    if g.isolated_total > 0 {
        parts.push(format!(
            "isolated {} of {}",
            g.isolated_done, g.isolated_total
        ));
    }
    if g.continuous_total > 0 {
        parts.push(format!(
            "continuous {} of {}",
            g.continuous_done, g.continuous_total
        ));
    }
    (!parts.is_empty()).then(|| format!("{} root inputs", parts.join(", ")))
}

/// The error a failed proposal ended with, as the daemon recorded it.
fn failure(p: &ProposalInfo) -> Error {
    match &p.error {
        Some(e) => Error::Remote {
            status: 409,
            body: e.to_string().into_bytes(),
        },
        None => ApiError::new(ErrorCode::Internal, format!("proposal {} failed", p.id)).into(),
    }
}

pub fn proposal(ctx: &Ctx, c: ProposalCommand) -> Result<ExitCode, Error> {
    match c {
        ProposalCommand::Status { id } => status(ctx, &id),
        ProposalCommand::Wait { id, timeout } => {
            let timeout = Duration::from_millis(timeout.unwrap_or(3_600_000));
            let (p, body) = wait_done(ctx, &id, Some(timeout))?;
            if p.status == "failed" {
                return Err(failure(&p));
            }
            if ctx.json {
                ctx.print_raw(&body)?;
            } else {
                ctx.print(&proposal_report(&p, &fetch_diff(ctx, &p.fork)?))?;
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// `proposal status` and `proposals show`: a running proposal's progress,
/// a failed one's error (exit 1, also with `--json`, which prints the
/// proposal), else the proposal with its diff in short.
fn status(ctx: &Ctx, id: &str) -> Result<ExitCode, Error> {
    let body = ctx.get(&proposal_path(id))?;
    let p: ProposalInfo = ctx.decode(&body)?;
    if ctx.json {
        ctx.print_raw(&body)?;
        return Ok(if p.status == "failed" {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        });
    }
    let out = match p.status.as_str() {
        "running" => {
            let mut out = running_lines(&p);
            out.push_str(&next(&[format!(
                "kronik proposal wait {}",
                shell_quote(&p.id)
            )]));
            out
        }
        "failed" => return Err(failure(&p)),
        _ => proposal_report(&p, &fetch_diff(ctx, &p.fork)?),
    };
    ctx.print(&out)?;
    Ok(ExitCode::SUCCESS)
}

/// How often a running proposal is polled, and the first retry's delay.
const POLL: Duration = Duration::from_millis(500);
/// The longest delay between retries of a failing poll.
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Polls a proposal until its replay is done (any status but `running`)
/// and returns it with the API's body, printing its progress to stderr.
///
/// With a timeout (`proposal wait`), a daemon that cannot be reached or
/// stays silent and a proxy's 502, 503 or 504 are retried with backoff;
/// the timeout bounds everything, a single stalled poll included. Without
/// one (`propose` following its own job), only the secret-coverage window
/// ([`secret_coverage_window`]) is retried, for [`COVERAGE_WINDOW_BUDGET`]
/// at a time; any other error ends the wait with the proposal's id and how
/// to follow it.
// The CLI client, not daemon code: `--timeout` is wall time (ADR 0004
// covers the daemon).
#[allow(clippy::disallowed_methods)]
fn wait_done(
    ctx: &Ctx,
    id: &str,
    timeout: Option<Duration>,
) -> Result<(ProposalInfo, Vec<u8>), Error> {
    let deadline = timeout.map(|t| Instant::now() + t);
    let mut shown = None;
    let mut polled = false;
    let mut failing: Option<Error> = None;
    let mut backoff = POLL;
    let mut window_ends: Option<Instant> = None;
    loop {
        let limit = deadline.map_or(super::REQUEST_TIMEOUT, |d| {
            d.saturating_duration_since(Instant::now())
                .min(super::REQUEST_TIMEOUT)
        });
        let delay = match ctx.request_within("GET", &proposal_path(id), None, None, limit) {
            Ok(body) => {
                let p: ProposalInfo = ctx.decode(&body)?;
                if p.status != "running" {
                    return Ok((p, body));
                }
                (polled, failing, backoff, window_ends) = (true, None, POLL, None);
                let line = progress_line(&p);
                if line.is_some() && line != shown {
                    if let Some(l) = &line {
                        let _ = writeln!(std::io::stderr(), "{}: {l}", p.id);
                    }
                    shown = line;
                }
                POLL
            }
            Err(e) => {
                let retry = match deadline {
                    Some(_) => super::transient(&e),
                    None => {
                        secret_coverage_window(&e).is_some()
                            && Instant::now()
                                < *window_ends
                                    .get_or_insert_with(|| Instant::now() + COVERAGE_WINDOW_BUDGET)
                    }
                };
                if !retry {
                    return Err(if deadline.is_none() {
                        follow_hint(e, id)
                    } else {
                        e
                    });
                }
                if failing.is_none() {
                    let _ = writeln!(std::io::stderr(), "{id}: {}; retrying", brief(&e));
                }
                failing = Some(e);
                let delay = backoff;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                delay
            }
        };
        let left = deadline.map_or(delay, |d| d.saturating_duration_since(Instant::now()));
        std::thread::sleep(delay.min(left));
        if let (Some(d), Some(t)) = (deadline, timeout)
            && Instant::now() >= d
        {
            // Never reached: the transport's error. Reached before: it was
            // still running then.
            if let Some(e) = failing
                && !polled
            {
                return Err(e);
            }
            return Err(ApiError::new(
                ErrorCode::ProposalRunning,
                format!(
                    "proposal {id} is still running after {}",
                    units::duration(u64::try_from(t.as_millis()).unwrap_or(u64::MAX))
                ),
            )
            .with_hint(format!(
                "Wait longer: kronik proposal wait {} --timeout 2h",
                shell_quote(id)
            ))
            .into());
        }
    }
}

/// A failed request in a few words, for the retry line.
fn brief(e: &Error) -> String {
    match e {
        Error::Local(e) | Error::Stdout(e) => e.message.clone(),
        Error::Remote { status, .. } => format!("the API answered HTTP {status}"),
    }
}

/// The error that ended `propose`'s wait for its own job, which runs on in
/// the daemon: the proposal's id and how to follow it.
fn follow_hint(e: Error, id: &str) -> Error {
    let e = e.api_error();
    ApiError::new(
        e.code,
        format!(
            "proposal {id} started, but following it failed: {}",
            e.message
        ),
    )
    .with_hint(format!(
        "Its replay runs on in the daemon; follow it with: kronik proposal wait {}",
        shell_quote(id)
    ))
    .into()
}

pub fn proposals(ctx: &Ctx, c: ProposalsCommand) -> Result<ExitCode, Error> {
    match c {
        ProposalsCommand::List => ctx.get_show("/v1/proposals", |r: ProposalsResponse| {
            let Some(first) = r.proposals.first() else {
                let mut out = String::from("No proposals.\n");
                out.push_str(&next(
                    &["kronik propose <wasm> --reason \"...\"".to_owned()],
                ));
                return out;
            };
            let rows = r
                .proposals
                .iter()
                .map(|p| {
                    vec![
                        p.id.clone(),
                        p.status.clone(),
                        text(&p.policy["outcome"]),
                        list_position(p.verified_through_lsn, p.cluster.is_some()),
                        kinds(&p.kinds),
                    ]
                })
                .collect();
            let mut out = table(
                &["PROPOSAL", "STATUS", "POLICY", "VERIFIED THROUGH", "CODE"],
                rows,
            );
            for p in &r.proposals {
                if let Some(cluster) = &p.cluster {
                    let _ = writeln!(out, "{}:", p.id);
                    cluster_lines(&mut out, Some(cluster), Some(&p.diff_hash));
                }
            }
            out.push_str(&next(&[format!(
                "kronik proposals show {}",
                shell_quote(&first.id)
            )]));
            out
        }),
        ProposalsCommand::Show { id } => status(ctx, &id),
    }
}

/// A proposal: its code, the diff in short, the policy and what to do
/// next, which depends on its status and the policy outcome.
fn proposal_report(p: &ProposalInfo, diff: &Diff) -> String {
    let mut out = String::new();
    let changes = code_changes(diff);
    let first = changes.first().cloned().unwrap_or_default();
    let _ = writeln!(out, "Proposal {}   {}   ({})", p.id, first, p.status);
    for c in changes.iter().skip(1) {
        let _ = writeln!(out, "{:width$}{c}", "", width = p.id.len() + 12);
    }
    unchanged_lines(&mut out, &p.unchanged);
    warning_lines(&mut out, &p.warnings);
    cluster_lines(&mut out, p.cluster.as_ref(), Some(&p.diff_hash));
    out.push_str(&diff_block(diff));
    out.push('\n');
    policy_lines(&mut out, &p.policy);
    // The requester's reason is its evidence for the human who decides: in full.
    for a in &p.approval_requests {
        let _ = writeln!(
            out,
            "Approval requested at {} {} by {} ({}):",
            lsn_label(p.cluster.is_some()),
            a.lsn,
            a.token_id,
            if a.pending { "pending" } else { "answered" }
        );
        for line in a.reason.lines() {
            let _ = writeln!(out, "  {line}");
        }
    }
    out.push_str(&proposal_next(p));
    out
}

fn proposal_next(p: &ProposalInfo) -> String {
    let id = shell_quote(&p.id);
    let rebase = p.rebase.is_some();
    let mut cmds = vec![format!("kronik diff show {id} --md")];
    match p.status.as_str() {
        "promoted" => cmds.push("kronik rollback <epoch> --reason \"...\"".to_owned()),
        "rejected" | "stale" => {
            cmds.push("kronik propose <wasm> --reason \"...\"".to_owned());
        }
        _ => {
            // Catch-up can replace the diff while the proposal still
            // records an approval of the previous one (#1798).
            if (rebase || p.policy["outcome"] == "require_approval")
                && !p.approvals.iter().any(|a| a.diff_hash == p.diff_hash)
            {
                cmds.push(format!(
                    "kronik approve {id} --diff-hash {} --reason \"...\"",
                    shell_quote(&p.diff_hash)
                ));
            }
            let hint = if rebase {
                "switches main's state and code"
            } else {
                "catches up to HEAD first"
            };
            cmds.push(format!("kronik promote {id} --reason \"...\"   ({hint})"));
        }
    }
    next(&cmds)
}

/// `kind  before -> after` per changed kind, from the diff's `code`.
fn code_changes(diff: &Diff) -> Vec<String> {
    diff.code
        .after
        .iter()
        .filter_map(|a| {
            let old = match diff.code.before.iter().find(|b| b.kind == a.kind) {
                Some(b) if b.code_hash == a.code_hash => return None,
                Some(b) => b.code_hash.as_str(),
                None => "(new)",
            };
            Some(format!("{}   {old} -> {}", a.kind, a.code_hash))
        })
        .collect()
}

/// The header of `diff show`: the fork, the window and the code.
fn diff_header(d: &Diff) -> String {
    let mut out = match &d.base.cluster {
        Some(cluster) => format!(
            "Diff of fork {}: main across {} shards\n",
            d.fork,
            cluster.windows.len()
        ),
        None => format!(
            "Diff of fork {}: main lsn {} to {}\n",
            d.fork, d.base.from_lsn, d.base.to_lsn
        ),
    };
    for c in code_changes(d) {
        let _ = writeln!(out, "  {c}");
    }
    out
}

/// ` (contract 2, fail-closed 1)`: synthetic answers per simulator (M12).
fn by_simulator(m: &BTreeMap<String, u64>) -> String {
    if m.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = m.iter().map(|(k, n)| format!("{k} {n}")).collect();
    format!(" ({})", parts.join(", "))
}

/// Text reports name live and forked answers only when present.
fn live_and_forked(live: u64, forked: u64) -> String {
    let mut out = String::new();
    if live > 0 {
        let _ = write!(out, ", {live} live");
    }
    if forked > 0 {
        let _ = write!(out, ", {forked} forked");
    }
    out
}

fn lsn_label(cluster: bool) -> &'static str {
    if cluster { "shard 0 lsn" } else { "lsn" }
}

fn list_position(lsn: u64, cluster: bool) -> String {
    if cluster {
        format!("shard 0: {lsn}")
    } else {
        lsn.to_string()
    }
}

fn cluster_lines(out: &mut String, cluster: Option<&ClusterCoverage>, hash: Option<&str>) {
    let Some(c) = cluster else { return };
    for w in &c.windows {
        let _ = writeln!(
            out,
            "  Shard {:<8}lsn ({}, {}], verified through {}",
            w.shard, w.fork_lsn, w.to_lsn, w.verified_through_lsn
        );
    }
    if c.start_shortened {
        out.push_str("  Window        start shortened for retention or consistency\n");
    }
    if c.end_shortened {
        out.push_str("  Window        end shortened for consistency\n");
    }
    if let Some(hash) = hash.filter(|h| !h.is_empty()) {
        let _ = writeln!(out, "  Diff hash     {hash}");
    }
}

fn cross_shard_messages(out: &mut String, s: &Summary) {
    if let Some(count) = s.inter_shard_messages_changed {
        let _ = writeln!(
            out,
            "  Cross-shard   {count} {} changed",
            plural(count, "message")
        );
    }
}

/// Which shards a diff covers, where no proposal's warnings say it.
fn shards_line(out: &mut String, d: &Diff) {
    if let Some(shards) = &d.base.shards {
        field(out, "Shards", &[shards.short()], "");
    }
}

/// The behavior diff in short, like the brief's `kronik propose` sample.
fn diff_block(d: &Diff) -> String {
    let s = &d.summary;
    let mut out = String::new();

    let kinds: Vec<String> = d
        .kinds
        .iter()
        .filter(|k| k.code != "unchanged" || k.divergent_turns + k.errors.introduced > 0)
        .map(|k| {
            format!(
                "{} ({} code): {} divergent {}, {} {} introduced",
                k.kind,
                k.code,
                k.divergent_turns,
                plural(k.divergent_turns, "turn"),
                k.errors.introduced,
                plural(k.errors.introduced, "error")
            )
        })
        .collect();
    if !kinds.is_empty() {
        field(&mut out, "Kinds", &kinds, "");
    }

    let mut causes = vec![format!(
        "{} {}, {} {}",
        s.origins,
        plural(s.origins, "origin"),
        s.consequences,
        plural(s.consequences, "consequence")
    )];
    for c in d.causes.iter().take(3) {
        causes.push(format!(
            "{} on {}: {} {} ({} roots)",
            c.kind,
            c.input,
            c.origins,
            plural(c.origins, "origin"),
            c.root_inputs
        ));
    }
    field(&mut out, "Causes", &causes, "");
    cross_shard_messages(&mut out, s);

    let unchanged = d.responses.unchanged;
    let changed = d.responses.changed;
    let responses = if unchanged + changed == 0 {
        "no HTTP root inputs".to_owned()
    } else {
        format!(
            "{} replayed, {unchanged} identical, {changed} changed",
            unchanged + changed
        )
    };
    field(&mut out, "Responses", &[responses], "");

    let e = &d.effects;
    let mut effects = vec![format!(
        "{} changed, {} added, {} removed",
        e.changed, e.added, e.removed
    )];
    let mut targets: Vec<(String, u64)> = Vec::new();
    for item in &e.items {
        let target = format!("{} {} {}{}", item.kind, item.method, item.host, item.route);
        match targets.iter_mut().find(|(t, _)| *t == target) {
            Some((_, n)) => *n += 1,
            None => targets.push((target, 1)),
        }
    }
    effects.extend(
        targets
            .iter()
            .take(3)
            .map(|(t, n)| format!("{t}: {n} {}", plural(*n, "change"))),
    );
    field(&mut out, "Effects", &effects, "");

    let mut actors: Vec<String> = Vec::new();
    for a in d
        .state
        .isolated
        .iter()
        .map(|e| &e.actor)
        .chain(d.state.continuous.iter().map(|e| &e.actor))
    {
        if !actors.contains(a) {
            actors.push(a.clone());
        }
    }
    let mut state = vec![format!(
        "{} {} changed",
        actors.len(),
        plural(actors.len() as u64, "actor")
    )];
    let cumulative = d.cumulative.actors_changed;
    if cumulative > 0 {
        state.push(format!(
            "{cumulative} {} drifting over the window (cumulative)",
            plural(cumulative, "actor")
        ));
    }
    field(&mut out, "State", &state, "");

    let er = &d.errors;
    let mut errors = format!(
        "{} introduced, {} fixed, {} new orphaned calls",
        er.introduced, er.fixed, er.new_orphans
    );
    if er.outcome_unknown > 0 {
        let _ = write!(errors, ", {} outcome unknown", er.outcome_unknown);
    }
    field(&mut out, "Errors", &[errors], "");
    pii_masked_field(&mut out, s, Some(d.options.no_pii));

    field(
        &mut out,
        "Resources",
        &[format!(
            "fuel p99 {}, memory p99 {}",
            percent(d.resources.fuel_p99_change),
            percent(d.resources.memory_p99_change)
        )],
        "",
    );

    let mut grounding = vec![format!(
        "{} exact, {} approximate, {} synthetic{}{} (confidence {})",
        s.exact,
        s.approximate,
        s.synthetic,
        by_simulator(&s.synthetic_by),
        live_and_forked(s.live, s.forked),
        ratio(s.confidence)
    )];
    for g in &d.grounding {
        if g.approximate + g.synthetic + g.live + g.forked > 0 {
            grounding.push(format!(
                "{} {} {}: {} exact, {} approximate, {} synthetic{}{}",
                g.host,
                g.method,
                g.route,
                g.exact,
                g.approximate,
                g.synthetic,
                by_simulator(&g.synthetic_by),
                live_and_forked(g.live, g.forked)
            ));
        }
    }
    field(&mut out, "Grounding", &grounding, "");
    let foreign: Vec<String> = d
        .options
        .foreign
        .iter()
        .map(|f| format!("{}: {}", f.name, kronik_fork::markdown::foreign_line(f)))
        .collect();
    if !foreign.is_empty() {
        field(&mut out, "Foreign", &foreign, "");
    }
    // Stub rules answered effects without a recording (synthetic).
    let stubs: Vec<String> = d
        .options
        .stubs
        .iter()
        .map(|r| {
            format!(
                "{} {} -> {}",
                r.method.as_deref().unwrap_or("any"),
                r.url_prefix,
                r.error.clone().unwrap_or_else(|| r.status.to_string())
            )
        })
        .collect();
    if !stubs.is_empty() {
        field(&mut out, "Stubs", &stubs, "");
    }
    if s.sample < 1.0 {
        field(
            &mut out,
            "Sample",
            &[format!(
                "{} of {} root inputs replayed in isolated mode",
                s.replayed, s.root_inputs
            )],
            "",
        );
    }
    out
}

/// The summary lines of a dry-run proposal, which has no stored diff.
/// `ProposalInfo::summary` is untyped JSON; the daemon stores a
/// `diff::Summary` in it, and one that does not parse (a daemon of another
/// version) prints zeros.
fn summary_lines(out: &mut String, summary: &Value) {
    let s = serde_json::from_value::<Summary>(summary.clone()).unwrap_or_default();
    field(
        out,
        "Replayed",
        &[format!(
            "{} of {} root inputs, {} divergent turns ({} origins, {} consequences)",
            s.replayed, s.root_inputs, s.divergent_turns, s.origins, s.consequences
        )],
        "",
    );
    field(
        out,
        "Grounding",
        &[format!(
            "{} exact, {} approximate, {} synthetic{} (confidence {})",
            s.exact,
            s.approximate,
            s.synthetic,
            live_and_forked(s.live, s.forked),
            ratio(s.confidence)
        )],
        "",
    );
    cross_shard_messages(out, &s);
    pii_masked_field(out, &s, None);
}

/// The turns the replay could not verify. `Unverifiable` counts those that
/// met erased data (`summary.unverifiable`, ADR 0109), as the upgrade check
/// names them: no token makes them verifiable. `PII-masked` counts the
/// turns of `summary.pii_masked`, and `pii_unverified` for those identical
/// to production, which ran on pseudonyms: a `pii:read` token verifies
/// them. A fork with personal data (`no_pii` false) ran none, so what it
/// masks met erased data and only the first line applies. In a `--no-pii`
/// fork, or when the fork is not known (a dry run's summary), the summary
/// does not tell the two apart: with erased data in the window, the second
/// line names both. Either needs the policy's approval (ADR 0031).
fn pii_masked_field(out: &mut String, s: &Summary, no_pii: Option<bool>) {
    let unverifiable = s.unverifiable;
    if unverifiable > 0 {
        let line = match unverifiable {
            1 => "1 turn met erased data and was not verified".to_owned(),
            n => format!("{n} turns met erased data and were not verified"),
        };
        field(out, "Unverifiable", &[line], "");
    }
    let identical = s.pii_unverified;
    let masked = s.pii_masked + identical;
    if masked == 0 || no_pii == Some(false) {
        return;
    }
    let ran = if unverifiable > 0 {
        "ran on pseudonyms or met erased data"
    } else {
        "ran on pseudonyms"
    };
    let mut line = format!(
        "{masked} {} {ran} and could not be verified",
        plural(masked, "turn")
    );
    if identical > 0 {
        let _ = write!(line, " ({identical} identical to production)");
    }
    line.push_str(if unverifiable > 0 {
        "; a re-run with a pii:read token verifies those that ran on pseudonyms"
    } else {
        "; re-run with a pii:read token"
    });
    field(out, "PII-masked", &[line], "");
}

/// `Policy   <rule> -> <ACTION>` for every fired rule, on the one line as
/// the Markdown diff lists them (the floor in code with its reason), else
/// the outcome; then a line per rule that could not be evaluated.
fn policy_lines(out: &mut String, policy: &Value) {
    let fired: Vec<String> = array(&policy["fired"])
        .iter()
        .map(|f| {
            let mut line = format!("{} -> {}", text(&f["name"]), action(&text(&f["action"])));
            if let Some(reason) = f["reason"].as_str() {
                let _ = write!(line, ": {reason}");
            }
            line
        })
        .collect();
    let mut lines = vec![if fired.is_empty() {
        action(&text(&policy["outcome"]))
    } else {
        fired.join(", ")
    }];
    for e in array(&policy["errors"]) {
        lines.push(format!(
            "rule {} failed, which counts as firing: {}",
            text(&e["name"]),
            text(&e["message"])
        ));
    }
    field8(out, "Policy", &lines);
}

/// A policy action as the brief prints it, e.g. APPROVAL REQUIRED.
fn action(a: &str) -> String {
    match a {
        "allow" => "ALLOW".to_owned(),
        "require_approval" => "APPROVAL REQUIRED".to_owned(),
        "deny" => "DENY".to_owned(),
        other => other.to_uppercase(),
    }
}

/// `kronik approve`. The hash of the diff approved is printed in full, in a
/// dry run too: it is what the caller can hold the approval to (#1187).
pub fn approve(ctx: &Ctx, a: ApproveArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    let body = ctx.post(
        &format!("{}/approve", proposal_path(&a.proposal)),
        &ApproveRequest {
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
            diff_hash: a.diff_hash,
        },
    )?;
    let id = shell_quote(&a.proposal);
    ctx.show(&body, |r: ApproveResponse| {
        let ap = &r.approval;
        let mut out = String::new();
        if r.dry_run {
            let _ = writeln!(
                out,
                "Dry run: proposal {} can be approved, for its diff {}; nothing was written",
                ap.proposal_id, ap.diff_hash
            );
            cluster_lines(&mut out, ap.cluster.as_ref(), None);
            // The real command names the diff the dry run validated, so it
            // is refused if the diff changes before it runs.
            out.push_str(&next(&[format!(
                "kronik approve {id} --diff-hash {} --reason {}",
                shell_quote(&ap.diff_hash),
                shell_quote(reason)
            )]));
        } else {
            let _ = writeln!(
                out,
                "Approved proposal {} at {} {}, for its diff {}",
                ap.proposal_id,
                lsn_label(ap.cluster.is_some()),
                ap.lsn,
                ap.diff_hash
            );
            if ap.cluster.is_some() {
                cluster_lines(&mut out, ap.cluster.as_ref(), None);
            } else {
                field(
                    &mut out,
                    "Verified",
                    &[format!("through lsn {}", ap.verified_through_lsn)],
                    "",
                );
            }
            out.push_str(&next(&[format!(
                "kronik promote {id} --reason \"...\"   (catches up to HEAD first)"
            )]));
        }
        out
    })
}

pub fn promote(ctx: &Ctx, a: ProposalArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    let body = ctx.post(
        &format!("{}/promote", proposal_path(&a.proposal)),
        &ResendRequest {
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
        },
    )?;
    let r: PromoteResponse = ctx.decode(&body)?;
    let d = &r.deployment;
    if r.dry_run != a.mutation.dry_run || (!r.dry_run && (d.epoch == 0 || d.lsn == 0)) {
        return Err(super::invalid_response());
    }
    ctx.print_response(&body, || {
        let mut out = String::new();
        if r.dry_run {
            let _ = writeln!(
                out,
                "Dry run: proposal {} can be promoted at epoch {}; nothing was written",
                a.proposal, d.epoch
            );
            cluster_lines(&mut out, d.cluster.as_ref(), d.diff_hash.as_deref());
            warning_lines(&mut out, &r.warnings);
            policy_lines(&mut out, &r.policy);
            out.push_str(&next(&[format!(
                "kronik promote {} --reason {}",
                shell_quote(&a.proposal),
                shell_quote(reason)
            )]));
            return out;
        }
        if let Some(rb) = &r.rebase {
            let _ = writeln!(
                out,
                "Rebased main at {} {}, epoch {}: the state is the old code's from {} {} on, and the old code runs",
                lsn_label(d.cluster.is_some()), rb.lsn, d.epoch, lsn_label(d.cluster.is_some()), rb.base_lsn
            );
            switch_fields(&mut out, d);
            cluster_lines(&mut out, d.cluster.as_ref(), d.diff_hash.as_deref());
            field(
                &mut out,
                "Rebased",
                &[format!(
                    "{} replayed {}, verified through {} {}; {} irreversible {}",
                    rb.turns,
                    plural(rb.turns, "turn"),
                    lsn_label(d.cluster.is_some()),
                    d.verified_through_lsn,
                    rb.irreversible_effects,
                    plural(rb.irreversible_effects, "effect")
                )],
                "",
            );
            out.push_str(&next(&[
                format!("kronik diff show {} --md", shell_quote(&a.proposal)),
                "kronik actors list".to_owned(),
            ]));
            return out;
        }
        let _ = writeln!(
            out,
            "Promoted proposal {} at {} {}, epoch {}",
            a.proposal, lsn_label(d.cluster.is_some()), d.lsn, d.epoch
        );
        warning_lines(&mut out, &r.warnings);
        switch_fields(&mut out, d);
        if d.cluster.is_some() {
            cluster_lines(&mut out, d.cluster.as_ref(), d.diff_hash.as_deref());
            let _ = writeln!(out, "  Shard 0 gap   {} root {} after verification ran on the old code only",
                             d.unverified_inputs, plural(d.unverified_inputs, "input"));
        } else {
            field(
                &mut out,
                "Verified",
                &[format!(
                    "through lsn {}; {} root {} after it ran on the old code only",
                    d.verified_through_lsn,
                    d.unverified_inputs,
                    plural(d.unverified_inputs, "input")
                )],
                "",
            );
        }
        // The switch happened, so an approval covered a require_approval.
        let mut policy = String::new();
        policy_lines(&mut policy, &r.policy);
        if r.policy["outcome"] == "require_approval" {
            policy = policy.replacen('\n', " (approved)\n", 1);
        }
        out.push_str(&policy);
        out.push_str(&next(&[
            format!("kronik rollback {} --reason \"...\"", d.epoch),
            "kronik actors list".to_owned(),
        ]));
        out
    })?;
    Ok(ExitCode::SUCCESS)
}

/// `kronik rollback <epoch> --by-replay`: the rebase proposal, its summary
/// and the effects that cannot be undone.
fn rollback_by_replay(ctx: &Ctx, a: &RollbackArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    let body = ctx.post(
        &format!("/v1/deployments/{}/rebase", a.epoch),
        &RebaseRequest {
            mode: a.mode.clone(),
            threads: a.threads,
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
        },
    )?;
    let r: ProposeResponse = ctx.decode(&body)?;
    if ctx.json {
        ctx.print_raw(&body)?;
        return Ok(ExitCode::SUCCESS);
    }
    let p = &r.proposal;
    let rb = p.rebase.as_ref();
    let mut out = String::new();
    if r.dry_run {
        let mut rerun = format!("kronik rollback {} --by-replay", a.epoch);
        if let Some(m) = &a.mode {
            let _ = write!(rerun, " --mode {}", shell_quote(m));
        }
        let _ = write!(rerun, " --reason {}", shell_quote(reason));
        let _ = writeln!(
            out,
            "Dry run: epoch {} can be rolled back by replay from {} {}; nothing was written",
            a.epoch,
            lsn_label(p.cluster.is_some()),
            p.fork_lsn
        );
        summary_lines(&mut out, &p.summary);
        cluster_lines(&mut out, p.cluster.as_ref(), Some(&p.diff_hash));
        warning_lines(&mut out, &p.warnings);
        let _ = writeln!(
            out,
            "Irreversible  {} external effects of the rolled-back code",
            rb.map_or(0, |r| r.irreversible_effects)
        );
        out.push_str(&next(&[rerun]));
        ctx.print(&out)?;
        return Ok(ExitCode::SUCCESS);
    }
    let diff = fetch_diff(ctx, &p.fork)?;
    let _ = writeln!(
        out,
        "Rebase proposal {} rolls back epoch {}: replayed main since {} {} through the old code, verified through {} {}",
        p.id,
        a.epoch,
        lsn_label(p.cluster.is_some()),
        p.fork_lsn,
        lsn_label(p.cluster.is_some()),
        p.verified_through_lsn
    );
    cluster_lines(&mut out, p.cluster.as_ref(), Some(&p.diff_hash));
    warning_lines(&mut out, &p.warnings);
    out.push('\n');
    out.push_str(&diff_block(&diff));
    let irreversible = diff.irreversible.unwrap_or_default();
    let items: Vec<String> = irreversible
        .items
        .iter()
        .take(10)
        .map(|e| {
            format!(
                "{} {} {}{} ({}, {}) in {}",
                e.kind, e.method, e.host, e.route, e.status, e.delivery, e.turn_prod
            )
        })
        .collect();
    let count = irreversible.count;
    let mut lines = vec![format!(
        "{count} external {} of the rolled-back code the old code would not have made (cannot be undone)",
        plural(count, "effect")
    )];
    lines.extend(items);
    field(&mut out, "Irreversible", &lines, "");
    out.push('\n');
    policy_lines(&mut out, &p.policy);
    out.push_str(&proposal_next(p));
    ctx.print(&out)?;
    Ok(ExitCode::SUCCESS)
}

pub fn rollback(ctx: &Ctx, a: RollbackArgs) -> Result<ExitCode, Error> {
    if a.by_replay {
        return rollback_by_replay(ctx, &a);
    }
    let reason = reason(&a.mutation)?;
    let body = ctx.post(
        &format!("/v1/deployments/{}/rollback", a.epoch),
        &ResendRequest {
            reason: reason.to_owned(),
            dry_run: a.mutation.dry_run,
        },
    )?;
    let rerun = format!(
        "kronik rollback {} --reason {}",
        a.epoch,
        shell_quote(reason)
    );
    ctx.show(&body, |r: RollbackResponse| {
        let d = &r.deployment;
        let mut out = String::new();
        if r.dry_run {
            let _ = writeln!(
                out,
                "Dry run: epoch {} can be rolled back at epoch {}; nothing was written",
                a.epoch, d.epoch
            );
            switch_fields(&mut out, d);
            out.push_str(&next(&[rerun]));
        } else {
            let _ = writeln!(
                out,
                "Rolled back epoch {} at lsn {}, epoch {}: the code before it runs again",
                a.epoch, d.lsn, d.epoch
            );
            switch_fields(&mut out, d);
            out.push_str(&next(&["kronik actors list".to_owned()]));
        }
        out
    })
}

/// `kronik watch <epoch> --for 10m`: starts a watch in the daemon and,
/// without `--async`, follows it until it is over, printing its metrics and
/// each guard that fires to stderr. Exits 1 when the watch rolled back or
/// failed, or a rollback guard fired and the rollback did not happen.
// The CLI client, not daemon code: it polls on wall time (ADR 0004 covers
// the daemon).
#[allow(clippy::disallowed_methods)]
pub fn watch(ctx: &Ctx, a: WatchArgs) -> Result<ExitCode, Error> {
    let reason = reason(&a.mutation)?;
    let dry_run = a.mutation.dry_run;
    let body = ctx.post(
        &format!("/v1/deployments/{}/watch", a.epoch),
        &WatchRequest {
            for_ms: a.for_ms,
            reason: reason.to_owned(),
            dry_run,
            run_async: !dry_run,
        },
    )?;
    if dry_run || a.run_async {
        let rerun = format!(
            "kronik watch {} --for {} --reason {}",
            a.epoch,
            units::duration(a.for_ms),
            shell_quote(reason)
        );
        return ctx.show(&body, |r: WatchResponse| {
            let w = &r.watch;
            if r.dry_run {
                let mut out = format!(
                    "Dry run: epoch {} can be watched for {}; nothing was written\n",
                    w.epoch,
                    units::duration(w.for_ms),
                );
                field(
                    &mut out,
                    "Metrics",
                    &w.metrics.iter().map(metrics_line).collect::<Vec<_>>(),
                    "none",
                );
                let fire: Vec<String> = w
                    .triggered
                    .iter()
                    .map(|t| format!("{} ({}): {}", t.guard, t.action, t.outcome))
                    .collect();
                field(&mut out, "Would fire", &fire, "no guard, now");
                out.push_str(&next(&[rerun]));
                out
            } else {
                format!(
                    "Watching epoch {} as {} in the daemon\n{}",
                    w.epoch,
                    w.id,
                    next(&[format!("kronik watches show {}", shell_quote(&w.id))])
                )
            }
        });
    }
    let r: WatchResponse = ctx.decode(&body)?;
    let id = r.watch.id;
    let _ = writeln!(
        std::io::stderr(),
        "{id}: watching epoch {} for {}",
        a.epoch,
        units::duration(a.for_ms)
    );
    let mut shown = None;
    let mut fired = 0;
    loop {
        let body = watch_status(ctx, &id)?;
        let w: WatchInfo = ctx.decode(&body)?;
        if w.status != "watching" {
            ctx.print_response(&body, || watch_report(&w))?;
            return Ok(watch_exit(&w));
        }
        let line = w.metrics.as_ref().map(metrics_line);
        if line.is_some() && line != shown {
            if let Some(l) = &line {
                let _ = writeln!(std::io::stderr(), "{id}: {l}");
            }
            shown = line;
        }
        for t in w.triggered.iter().skip(fired) {
            let _ = writeln!(std::io::stderr(), "{id}: {}", triggered_line(t));
        }
        fired = w.triggered.len();
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// A deployment switch publishes its new epoch by retiring the certified
/// secret cache (crates/kronik-sched/src/secrets.rs
/// `publish_secret_config_epoch`) and recertifying it: from the cached
/// catalogue as the switch finishes or, when that cannot be reused, by the
/// background rebuild, which retries a failed build within seconds. A
/// scrubbed read can briefly answer 503 `SECRET_UNAVAILABLE` or
/// `UNAVAILABLE` in between. A watch status poll and `propose`'s poll of its
/// proposal hold no secret and are read-only, and the daemon's own hint says
/// to retry that window; retry exactly those two codes within a bounded
/// budget, and return every other error unchanged.
const COVERAGE_WINDOW_BUDGET: Duration = Duration::from_secs(30);
const WATCH_TRANSIENT_BACKOFF: Duration = Duration::from_millis(100);

// The watch follower runs on the operator's terminal, not the daemon: its
// wall-clock retry budget is the client's own, not ADR 0004's Env.
#[allow(clippy::disallowed_methods)]
fn watch_status(ctx: &Ctx, id: &str) -> Result<Vec<u8>, Error> {
    let target = format!("/v1/watches/{id}");
    let mut deadline = None;
    loop {
        match ctx.get(&target) {
            Ok(body) => return Ok(body),
            Err(error) => {
                let Some(transient) = secret_coverage_window(&error) else {
                    return Err(watch_follow_error(error, id));
                };
                let first = deadline.is_none();
                let limit =
                    *deadline.get_or_insert_with(|| Instant::now() + COVERAGE_WINDOW_BUDGET);
                if Instant::now() >= limit {
                    return Err(Error::from(
                        ApiError::new(
                            ErrorCode::Unavailable,
                            format!(
                                "watch {id} started, but following it failed: HTTP 503 {}: {}",
                                transient.code.as_str(),
                                transient.message
                            ),
                        )
                        .with_hint(transient.hint.clone().unwrap_or_else(|| {
                            format!(
                                "It runs on in the daemon; see it with: kronik watches show {id}"
                            )
                        })),
                    ));
                }
                if first {
                    let _ = writeln!(std::io::stderr(), "{id}: {}; retrying", transient.message);
                }
                std::thread::sleep(WATCH_TRANSIENT_BACKOFF);
            }
        }
    }
}

/// The 503 body, but only inside the transient secret-coverage window: never
/// select another status or another error code for a retry.
fn secret_coverage_window(error: &Error) -> Option<ApiError> {
    let Error::Remote { status: 503, body } = error else {
        return None;
    };
    let error: ApiError = serde_json::from_slice(body).ok()?;
    matches!(
        error.code,
        ErrorCode::SecretUnavailable | ErrorCode::Unavailable
    )
    .then_some(error)
}

/// The failure that ends `watch`'s follow loop for a non-transient error.
fn watch_follow_error(error: Error, id: &str) -> Error {
    Error::from(
        ApiError::new(
            ErrorCode::Unavailable,
            format!(
                "watch {id} started, but following it failed: {}",
                brief(&error)
            ),
        )
        .with_hint(format!(
            "It runs on in the daemon; see it with: kronik watches show {id}"
        )),
    )
}

fn watch_exit(w: &WatchInfo) -> ExitCode {
    let rollback_missed = w.triggered.iter().any(|t| {
        matches!(
            t.outcome.as_str(),
            "rollback_refused_schema" | "rollback_failed"
        )
    });
    if rollback_missed || matches!(w.status.as_str(), "rolled_back" | "failed") {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

pub fn watches(ctx: &Ctx, c: WatchesCommand) -> Result<ExitCode, Error> {
    match c {
        WatchesCommand::List => ctx.get_show("/v1/watches", |r: WatchesResponse| {
            if r.watches.is_empty() {
                return format!(
                    "No watches\n{}",
                    next(&["kronik watch <epoch> --for 10m --reason \"...\"".to_owned()])
                );
            }
            let rows = r
                .watches
                .iter()
                .map(|w| {
                    vec![
                        w.id.clone(),
                        w.epoch.to_string(),
                        units::duration(w.for_ms),
                        w.status.clone(),
                        w.triggered
                            .iter()
                            .map(|t| match t.reason.strip_prefix(EVAL_ERROR) {
                                Some(_) => format!("{} (error)", t.guard),
                                None => format!("{} ({})", t.guard, t.outcome),
                            })
                            .collect::<Vec<_>>()
                            .join(", "),
                    ]
                })
                .collect();
            table(&["ID", "EPOCH", "FOR", "STATUS", "FIRED"], rows)
        }),
        WatchesCommand::Show { id } => {
            let body = ctx.get(&format!("/v1/watches/{id}"))?;
            let w: WatchInfo = ctx.decode(&body)?;
            ctx.print_response(&body, || watch_report(&w))?;
            Ok(watch_exit(&w))
        }
        WatchesCommand::Stop { id, mutation } => {
            let reason = reason(&mutation)?;
            let body = ctx.post(
                &format!("/v1/watches/{}/stop", percent_encode(&id)),
                &ResendRequest {
                    reason: reason.to_owned(),
                    dry_run: mutation.dry_run,
                },
            )?;
            let rerun = format!(
                "kronik watches stop {} --reason {}",
                shell_quote(&id),
                shell_quote(reason)
            );
            ctx.show(&body, |r: WatchResponse| {
                if r.dry_run {
                    format!(
                        "Dry run: watch {id} of epoch {} can be stopped; nothing was written\n{}",
                        r.watch.epoch,
                        next(&[rerun])
                    )
                } else {
                    format!(
                        "Stopped watch {id} of epoch {}: it alerts and rolls back no more\n{}",
                        r.watch.epoch,
                        next(&["kronik watches list".to_owned()])
                    )
                }
            })
        }
    }
}

/// The last metrics in one line: after against before.
fn metrics_line(m: &kronik_api::types::GuardMetrics) -> String {
    let side = |s: &kronik_api::types::GuardWindowMetrics| {
        format!(
            "{} turns, {} failed ({:.1}%), p99 {:.1} ms",
            s.turns,
            s.failed,
            s.error_rate * 100.0,
            s.latency_p99_ms
        )
    };
    format!("after {}; before {}", side(&m.after), side(&m.before))
}

/// The streamed line of a guard that fired. A guard whose `when` could not
/// be evaluated also alerts, but it did not fire: say so, with the error.
fn triggered_line(t: &WatchTriggered) -> String {
    match t.reason.strip_prefix(EVAL_ERROR) {
        Some(e) => format!(
            "guard {} ({}) could not be evaluated: {e}",
            t.guard, t.action
        ),
        None => format!("guard {} ({}) fired: {}", t.guard, t.action, t.outcome),
    }
}

fn watch_report(w: &WatchInfo) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Watch {} of epoch {}: {}", w.id, w.epoch, w.status);
    field(&mut out, "For", &[units::duration(w.for_ms)], "");
    field(&mut out, "Reason", std::slice::from_ref(&w.reason), "");
    field(
        &mut out,
        "Metrics",
        &w.metrics.iter().map(metrics_line).collect::<Vec<_>>(),
        "none yet",
    );
    let fired: Vec<String> = w
        .triggered
        .iter()
        .map(|t| {
            let epoch = if t.rollback_epoch == 0 {
                String::new()
            } else {
                format!(", epoch {}", t.rollback_epoch)
            };
            match t.reason.strip_prefix(EVAL_ERROR) {
                Some(e) => format!(
                    "{} ({}) could not be evaluated at lsn {}: {e}",
                    t.guard, t.action, t.lsn
                ),
                None => format!(
                    "{} ({}): {} at lsn {}{epoch}",
                    t.guard, t.action, t.outcome, t.lsn
                ),
            }
        })
        .collect();
    field(&mut out, "Fired", &fired, "no guard");
    if let Some(e) = &w.error {
        field(
            &mut out,
            "Error",
            &[e["error"]["message"].as_str().unwrap_or("").to_owned()],
            "",
        );
    }
    let cmd = match w.status.as_str() {
        "watching" => format!("kronik watches show {}", shell_quote(&w.id)),
        _ => "kronik deployments list".to_owned(),
    };
    out.push_str(&next(&[cmd]));
    out
}

/// The code a deployment switches to.
fn switch_fields(out: &mut String, d: &SwitchInfo) {
    let kinds: Vec<String> = d
        .kinds
        .iter()
        .map(|k| format!("{} {} (schema {})", k.kind, k.code_hash, k.schema_version))
        .collect();
    field(out, "Code", &kinds, "");
}

pub fn policy(ctx: &Ctx, c: PolicyCommand) -> Result<ExitCode, Error> {
    match c {
        PolicyCommand::Show => ctx.get_show("/v1/policy", |r: PolicyResponse| {
            let mut out = if r.default {
                String::from("The default policy rules (no policy has been set):\n\n")
            } else {
                format!("The policy rules set at epoch {}:\n\n", r.epoch)
            };
            out.push_str(&r.rules_toml);
            if !r.rules_toml.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
            if r.default_guards {
                out.push_str("The default guards apply (the policy has no `guard` key):\n\n");
                for g in &r.guards {
                    // Debug quoting: a TOML basic string for this text.
                    let _ = writeln!(
                        out,
                        "[[guard]]\nname = {:?}\nwhen = {:?}\naction = {:?}\n",
                        g.name, g.when, g.action
                    );
                }
            } else if r.guards.is_empty() {
                out.push_str("No guards: `kronik watch` measures and does not act.\n\n");
            }
            out.push_str(&next(&[
                "kronik policy test <proposal> --rules <rules.toml>".to_owned(),
                "kronik policy set <rules.toml> --reason \"...\"".to_owned(),
            ]));
            out
        }),
        PolicyCommand::Set { file, mutation } => {
            let reason = reason(&mutation)?;
            let rules = read_text(&file, "the rules file")?;
            let body = ctx.send_json(
                "PUT",
                "/v1/policy",
                &PolicySetRequest {
                    rules_toml: rules,
                    reason: reason.to_owned(),
                    dry_run: mutation.dry_run,
                },
            )?;
            let rerun = format!(
                "kronik policy set {} --reason {}",
                shell_quote(&file.to_string_lossy()),
                shell_quote(reason)
            );
            ctx.show(&body, |r: PolicySetResponse| {
                let mut out = String::new();
                if r.dry_run {
                    let _ = writeln!(
                        out,
                        "Dry run: the rules are valid and would apply from epoch {}; nothing was written",
                        r.epoch
                    );
                    out.push_str(&next(&[rerun]));
                } else {
                    let _ = writeln!(out, "Set the policy at lsn {}, epoch {}", r.lsn, r.epoch);
                    out.push_str(&next(&["kronik policy show".to_owned()]));
                }
                out
            })
        }
        PolicyCommand::Test { proposal, rules } => {
            let rules_toml = rules
                .as_deref()
                .map(|f| read_text(f, "the rules file"))
                .transpose()?;
            let body = ctx.post(
                "/v1/policy/test",
                &PolicyTestRequest {
                    rules_toml,
                    proposal: proposal.clone(),
                },
            )?;
            let v: Value = ctx.decode(&body)?;
            if !matches!(
                v["outcome"].as_str(),
                Some("allow" | "require_approval" | "deny")
            ) || !v["fired"].is_array()
                || !v["errors"].is_array()
            {
                return Err(super::invalid_response());
            }
            ctx.print_response(&body, || {
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "{} for {proposal}",
                    match &rules {
                        Some(f) => format!("The rules in {}", f.display()),
                        None => "The rules in force".to_owned(),
                    }
                );
                policy_lines(&mut out, &v);
                out.push_str(&next(&[match &rules {
                    Some(f) => format!(
                        "kronik policy set {} --reason \"...\"",
                        shell_quote(&f.to_string_lossy())
                    ),
                    None => format!("kronik diff show {} --md", shell_quote(&proposal)),
                }]));
                out
            })?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Code hashes per kind, e.g. `counter b3:…`.
fn kinds(k: &[DeploymentKind]) -> String {
    k.iter()
        .map(|k| format!("{} {}", k.kind, k.code_hash))
        .collect::<Vec<_>>()
        .join(", ")
}

fn int(v: &Value) -> u64 {
    v.as_u64().unwrap_or_default()
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}

fn array(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

/// A change as a signed percentage, e.g. `+3.1%`; one that rounds to zero
/// is `0.0%`, never `-0.0%`.
fn percent(v: f64) -> String {
    match format!("{:+.1}", v * 100.0).as_str() {
        "+0.0" | "-0.0" => "0.0%".to_owned(),
        s => format!("{s}%"),
    }
}

/// A ratio with two decimals, e.g. `0.99`.
fn ratio(v: f64) -> String {
    format!("{v:.2}")
}

fn plural(n: u64, word: &str) -> String {
    if n == 1 {
        word.to_owned()
    } else {
        format!("{word}s")
    }
}

#[cfg(test)]
mod tests {

    // The remote-mode fixtures drive real sockets, threads and wall-clock
    // deadlines: the direct std/tokio calls are the harness, not daemon paths.
    #![allow(clippy::disallowed_methods)]

    use super::*;
    use crate::cli::http;
    use serde_json::json;

    /// A guard that could not be evaluated is shown as an error, not as an
    /// alert that fired (watch stream, report).
    #[test]
    fn a_guard_that_could_not_be_evaluated_is_shown_as_an_error() {
        let w: WatchInfo = serde_json::from_value(json!({
            "id": "w-1", "epoch": 3, "deployment_lsn": 9, "for_ms": 60000,
            "deployment_time_ms": 0, "status": "watching", "reason": "r",
            "token_id": "t", "created_ms": 0, "metrics": null,
            "triggered": [
                {"guard": "typo", "action": "rollback", "outcome": "alerted", "lsn": 12,
                 "rollback_epoch": 0, "reason": format!("{EVAL_ERROR}no such key")},
                {"guard": "slow", "action": "alert", "outcome": "alerted", "lsn": 13,
                 "rollback_epoch": 0, "reason": "guard.after.p99 > 1"},
            ],
        }))
        .unwrap();
        assert_eq!(
            triggered_line(&w.triggered[0]),
            "guard typo (rollback) could not be evaluated: no such key"
        );
        assert_eq!(
            triggered_line(&w.triggered[1]),
            "guard slow (alert) fired: alerted"
        );
        let report = watch_report(&w);
        assert!(
            report.contains("typo (rollback) could not be evaluated at lsn 12: no such key"),
            "{report}"
        );
        assert!(
            report.contains("slow (alert): alerted at lsn 13"),
            "{report}"
        );
    }

    fn fixture(name: &str) -> Diff {
        let path = format!(
            "{}/../../docs/design/fixtures/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn diff_block_reads_like_the_brief() {
        let d = fixture("diff-approximate-payments");
        let shown = diff_block(&d);
        for want in [
            "  Causes        4 origins, 0 consequences\n",
            "  Responses     100 replayed, 100 identical, 0 changed\n",
            "  Effects       4 changed, 0 added, 0 removed\n",
            "                http.fetch POST payments.internal/v1/charges/{}: 1 change\n",
            "  Errors        0 introduced, 0 fixed, 0 new orphaned calls\n",
            "  Resources     fuel p99 0.0%, memory p99 0.0%\n",
            "  Grounding     120 exact, 4 approximate, 0 synthetic (confidence 0.97)\n",
            "                payments.internal POST /v1/charges/{}: 120 exact, 4 approximate, 0 synthetic\n",
        ] {
            assert!(shown.contains(want), "{want}: {shown}");
        }
        assert_eq!(
            code_changes(&d),
            ["billing   b3:aaaaaaaaaaaa -> b3:bbbbbbbbbbbb"]
        );
    }

    #[test]
    fn a_system_diff_shows_each_changed_kind() {
        let d = fixture("diff-system-caller-alone");
        let shown = diff_block(&d);
        for want in [
            "  Kinds         counter (changed code): 4 divergent turns, 4 errors introduced\n",
            "                notes (unchanged code): 8 divergent turns, 4 errors introduced\n",
        ] {
            assert!(shown.contains(want), "{want}: {shown}");
        }
        assert_eq!(
            code_changes(&d),
            ["counter   b3:bf34162595e6 -> b3:06d907243ec0"]
        );
    }

    #[test]
    fn cluster_review_distinguishes_the_end_from_the_verified_cut() {
        let mut d = fixture("diff-cluster");
        let mut shown = diff_header(&d);
        let c = d.base.cluster.as_mut().unwrap();
        c.start_shortened = true;
        c.end_shortened = true;
        for w in &mut c.windows {
            w.verified_through_lsn = w.fork_lsn;
        }
        cluster_lines(&mut shown, Some(c), Some("b3:1234"));
        shown.push_str(&diff_block(&d));
        for line in [
            "main across 3 shards",
            "Shard 0       lsn (0, 2], verified through 0",
            "Shard 1       lsn (0, 1], verified through 0",
            "Shard 2       lsn (0, 1], verified through 0",
            "start shortened",
            "end shortened",
            "Diff hash     b3:1234",
            "2 messages changed",
        ] {
            assert!(shown.contains(line), "{shown}");
        }
        assert!(!shown.contains("only shard"), "{shown}");
    }

    #[test]
    fn a_diff_of_a_cluster_of_several_shards_names_the_one_it_covers() {
        let mut d = fixture("diff-system-caller-alone");
        d.base.shards = Some(kronik_fork::diff::ShardCoverage {
            count: 16,
            replayed: vec![0],
        });
        let mut shown = String::new();
        shards_line(&mut shown, &d);
        assert_eq!(
            shown,
            "  Shards        the replay covers only shard 0 of the cluster's 16 shards\n"
        );
        // A proposal's report says it in its warnings.
        assert!(!diff_block(&d).contains("Shards"), "{}", diff_block(&d));
        d.base.shards = None;
        let mut shown = String::new();
        shards_line(&mut shown, &d);
        assert_eq!(shown, "");
    }

    #[test]
    fn policy_denied_example_tests_the_rules_file_against_the_proposal() {
        use crate::Command::Client;
        use crate::cli::Command::Policy;
        use clap::Parser as _;

        let example = ErrorCode::PolicyDenied
            .explain()
            .lines()
            .find(|line| line.trim_start().starts_with("kronik policy test "))
            .unwrap();
        let cli = crate::Cli::try_parse_from(example.split_whitespace()).unwrap();
        let Client(Policy(PolicyCommand::Test { proposal, rules })) = cli.command else {
            panic!("expected a policy test: {example}");
        };
        assert_eq!(proposal, "p-7h3k");
        assert_eq!(rules.as_deref(), Some(Path::new("rules.toml")));
    }

    #[test]
    fn policy_lines_name_every_fired_rule_or_the_outcome() {
        let mut out = String::new();
        policy_lines(
            &mut out,
            &json!({"outcome": "require_approval", "fired": [
                {"name": "any-change", "action": "require_approval"},
                {"name": "pii-masked-needs-approval", "action": "require_approval",
                 "reason": "8 turns could not be verified without personal data"}
            ], "errors": []}),
        );
        assert_eq!(
            out,
            "Policy   any-change -> APPROVAL REQUIRED, pii-masked-needs-approval -> \
             APPROVAL REQUIRED: 8 turns could not be verified without personal data\n"
        );
        let mut out = String::new();
        policy_lines(
            &mut out,
            &json!({"outcome": "allow", "fired": [], "errors": []}),
        );
        assert_eq!(out, "Policy   ALLOW\n");
    }

    /// Turns that met erased data are `Unverifiable`, as the upgrade check
    /// says, not turns that ran on pseudonyms: a `pii:read` token cannot
    /// verify them (the privacy upgrade drill's identity replay printed
    /// "9 turns ran on pseudonyms" for an operator's fork with personal
    /// data). A fork with personal data ran no pseudonyms; a `--no-pii` one
    /// keeps its pseudonym line, naming erased data as well when there is
    /// some.
    #[test]
    fn turns_that_met_erased_data_are_unverifiable_not_pseudonymous() {
        let shown = |summary: Summary, no_pii: Option<bool>| {
            let mut out = String::new();
            pii_masked_field(&mut out, &summary, no_pii);
            out
        };
        let erased = Summary {
            pii_masked: 9,
            pii_unverified: 0,
            unverifiable: 9,
            ..Summary::default()
        };
        assert_eq!(
            shown(erased.clone(), Some(false)),
            "  Unverifiable  9 turns met erased data and were not verified\n"
        );
        // A dry run's summary does not say which fork it was.
        assert_eq!(
            shown(erased, None),
            "  Unverifiable  9 turns met erased data and were not verified\n  PII-masked    9 \
             turns ran on pseudonyms or met erased data and could not be verified; a re-run \
             with a pii:read token verifies those that ran on pseudonyms\n"
        );
        assert_eq!(
            shown(
                Summary {
                    pii_masked: 8,
                    pii_unverified: 0,
                    unverifiable: 0,
                    ..Summary::default()
                },
                Some(true)
            ),
            "  PII-masked    8 turns ran on pseudonyms and could not be verified; re-run with a \
             pii:read token\n"
        );
        assert_eq!(
            shown(
                Summary {
                    pii_masked: 5,
                    pii_unverified: 2,
                    unverifiable: 1,
                    ..Summary::default()
                },
                Some(true)
            ),
            "  Unverifiable  1 turn met erased data and was not verified\n  PII-masked    7 \
             turns ran on pseudonyms or met erased data and could not be verified (2 identical \
             to production); a re-run with a pii:read token verifies those that ran on \
             pseudonyms\n"
        );
        assert_eq!(
            shown(
                Summary {
                    pii_masked: 0,
                    pii_unverified: 0,
                    unverifiable: 0,
                    ..Summary::default()
                },
                None
            ),
            ""
        );
    }

    #[test]
    fn a_change_that_rounds_to_zero_has_no_sign() {
        // Walk 3: 2 420 074 fuel at p99 against 2 420 306 printed -0.0%.
        assert_eq!(percent(-232.0 / 2_420_306.0), "0.0%");
        assert_eq!(percent(0.0), "0.0%");
        assert_eq!(percent(0.0004), "0.0%");
        assert_eq!(percent(0.554), "+55.4%");
        assert_eq!(percent(-0.031), "-3.1%");
    }

    #[test]
    fn omitted_replay_flags_come_from_the_file_and_explicit_flags_win() {
        let config = crate::config::Config::parse(
            "[replay]\ndefault_mode = \"isolated\"\nsample = \"10%\"\n",
            std::path::Path::new("kronik.toml"),
        )
        .unwrap();
        let omitted = ReplayOptionArgs {
            mode: None,
            sample: None,
            ignore_headers: vec![],
            ignore_json_paths: vec![],
            threads: None,
            stubs: vec![],
            simulators: vec![],
        }
        .options_from(&config);
        let omitted = must_options(omitted);
        assert_eq!(omitted.mode, "isolated");
        assert!((omitted.sample - 0.1).abs() < 1e-9, "{}", omitted.sample);
        let explicit = ReplayOptionArgs {
            mode: Some(Mode::Both),
            sample: Some(1.0),
            ignore_headers: vec![],
            ignore_json_paths: vec![],
            threads: None,
            stubs: vec![],
            simulators: vec![],
        }
        .options_from(&config);
        let explicit = must_options(explicit);
        assert_eq!(explicit.mode, "both");
        assert_eq!(explicit.sample, 1.0);
        let defaults = crate::config::Config::default();
        let from_defaults = ReplayOptionArgs {
            mode: None,
            sample: None,
            ignore_headers: vec![],
            ignore_json_paths: vec![],
            threads: None,
            stubs: vec![],
            simulators: vec![],
        }
        .options_from(&defaults);
        let from_defaults = must_options(from_defaults);
        assert_eq!(from_defaults.mode, "both");
        assert_eq!(from_defaults.sample, 1.0);
    }

    fn must_options(r: Result<ReplayOptions, Error>) -> ReplayOptions {
        match r {
            Ok(o) => o,
            Err(Error::Local(e) | Error::Stdout(e)) => panic!("{e}"),
            Err(Error::Remote { status, .. }) => panic!("remote status {status}"),
        }
    }

    /// A unix-socket API that answers one request per connection, in order,
    /// and then watches for an unexpected extra request for a moment.
    fn fake_api(
        socket: &std::path::Path,
        responses: Vec<(u16, &'static str)>,
    ) -> (
        http::Endpoint,
        std::sync::Arc<std::sync::Mutex<usize>>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;

        let listener = UnixListener::bind(socket).unwrap();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(0));
        let counted = requests.clone();
        let server = std::thread::spawn(move || {
            for (status, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                *counted.lock().unwrap() += 1;
                let reason = if (200..300).contains(&status) {
                    "OK"
                } else {
                    "Service Unavailable"
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.flush();
            }
            listener.set_nonblocking(true).ok();
            let deadline = Instant::now() + Duration::from_millis(300);
            while Instant::now() < deadline {
                if listener.accept().is_ok() {
                    *counted.lock().unwrap() += 1;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        (http::Endpoint::Unix(socket.to_path_buf()), requests, server)
    }

    fn fake_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kronik-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(dir.join("api.sock"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_ctx(endpoint: http::Endpoint) -> Ctx {
        Ctx {
            endpoint: Ok(endpoint),
            json: false,
            token: Ok(None),
            explicit_endpoint: false,
        }
    }

    /// A deployment switch briefly retires the certified secret cache, so a
    /// read-only follow poll may answer 503 SECRET_UNAVAILABLE; the watch poll
    /// retries exactly that window instead of ending the follow.
    #[test]
    fn a_watch_poll_retries_the_transient_secret_coverage_window() {
        let dir = fake_dir("watch-retry");
        let (endpoint, requests, server) = fake_api(
            &dir.join("api.sock"),
            vec![
                (
                    503,
                    r#"{"error":{"code":"SECRET_UNAVAILABLE","message":"The retained secret identity or value is unavailable","hint":"retry after complete secret coverage is restored"}}"#,
                ),
                (200, r#"{"id":"w-1"}"#),
            ],
        );
        let body = watch_status(&fake_ctx(endpoint), "w-1").unwrap();
        assert_eq!(body, br#"{"id":"w-1"}"#.to_vec());
        server.join().unwrap();
        assert_eq!(*requests.lock().unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only the secret-coverage window is transient: another 503 code ends the
    /// follow at once and is not retried.
    #[test]
    fn a_watch_poll_does_not_retry_another_503() {
        let dir = fake_dir("watch-no-retry");
        let (endpoint, requests, server) = fake_api(
            &dir.join("api.sock"),
            vec![(
                503,
                r#"{"error":{"code":"KEY_PROTECTION_UNAVAILABLE","message":"the key is unavailable","hint":"check the key source"}}"#,
            )],
        );
        let error = watch_status(&fake_ctx(endpoint), "w-1").unwrap_err();
        server.join().unwrap();
        assert_eq!(*requests.lock().unwrap(), 1);
        let Error::Local(error) = error else {
            panic!("a non-transient 503 is a follow failure");
        };
        assert_eq!(error.code, ErrorCode::Unavailable);
        assert!(
            error.message.contains("the API answered HTTP 503"),
            "{}",
            error.message
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `propose` follows its own job through the window in which the secret
    /// inventory is certified again (#2126): the proposal's poll is retried,
    /// and the command prints the finished proposal.
    #[test]
    fn propose_follows_its_proposal_through_the_secret_coverage_window() {
        let dir = fake_dir("propose-retry");
        let (endpoint, requests, server) = fake_api(
            &dir.join("api.sock"),
            vec![
                (
                    503,
                    r#"{"error":{"code":"SECRET_UNAVAILABLE","message":"The retained secret identity or value is unavailable"}}"#,
                ),
                (
                    200,
                    r#"{"id":"p-1","fork":"proposal-p-1","status":"evaluated","fork_lsn":1,"verified_through_lsn":1,"diff_hash":"","policy":null,"summary":null,"kinds":[]}"#,
                ),
            ],
        );
        let (proposal, _) = wait_done(&fake_ctx(endpoint), "p-1", None).unwrap();
        server.join().unwrap();
        assert_eq!(proposal.status, "evaluated");
        assert_eq!(*requests.lock().unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Any other error still ends `propose`'s follow at once, with the
    /// proposal's id and how to follow it.
    #[test]
    fn propose_does_not_retry_another_503_of_its_proposal() {
        let dir = fake_dir("propose-no-retry");
        let (endpoint, requests, server) = fake_api(
            &dir.join("api.sock"),
            vec![(
                503,
                r#"{"error":{"code":"KEY_PROTECTION_UNAVAILABLE","message":"the key is unavailable","hint":"check the key source"}}"#,
            )],
        );
        let error = wait_done(&fake_ctx(endpoint), "p-1", None).unwrap_err();
        server.join().unwrap();
        assert_eq!(*requests.lock().unwrap(), 1);
        let Error::Local(error) = error else {
            panic!("a follow failure names the proposal");
        };
        assert_eq!(error.code, ErrorCode::KeyProtectionUnavailable);
        assert!(
            error
                .message
                .starts_with("proposal p-1 started, but following it failed"),
            "{}",
            error.message
        );
        assert_eq!(
            error.hint.as_deref(),
            Some("Its replay runs on in the daemon; follow it with: kronik proposal wait p-1")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
