//! `kronik upgrade roll` (M19, #2003, ADR 0212): changes the binary of every
//! member of a cluster to one of another engine, one member at a time and
//! the leader of shard 0 last. Each member is drained (`kronik node drain`),
//! checked with the new binary (`kronik upgrade check`), switched, and found
//! healthy before its drain ends and the next member begins. A step that
//! fails stops the roll, which then rolls back the members it switched by
//! the same steps with the old binary.
//!
//! The command runs on a member, as root. It reads every member's `/status`
//! over the cluster port, and runs the host's part of a step on the member's
//! host: on this one with `sh`, on the others with `ssh` to the host that
//! the member advertises.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use kronik_cluster::raft::NodeId;
use kronik_core::error::{ApiError, ErrorCode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::drain::{Members, View, leader, led, newest, shards};
use super::{
    ConfigArg, MemberFile, audit_of, cluster_dir, cluster_error, load_config, require_member,
    runtime,
};
use crate::cli::{Mutation, shell_quote};

/// The unit that `kronik serve --init` installs, which runs a member.
const SERVICE: &str = "kronik";
/// Appended to the binary that a member's service runs, the path where the
/// roll keeps the binary it replaced.
const BEFORE: &str = ".before-roll";
const UNVERIFIED: &str = "unverified";
/// How long a step may wait for the cluster to be healthy.
const GIVE_UP: Duration = Duration::from_secs(180);
/// The time between two rounds of questions to the members.
const ROUND: Duration = Duration::from_secs(1);
/// How many rounds in a row a health check has to pass: a daemon that
/// restarts in a loop answers now and then.
const HEALTHY_ROUNDS: u32 = 5;
/// How many rounds may find the cluster unhealthy before the roll refuses
/// to begin: during an election a shard has, for a moment, no leader.
const REFUSALS: u32 = 5;

#[derive(Debug, clap::Args)]
pub struct RollArgs {
    #[command(flatten)]
    config: ConfigArg,
    /// The new kronik, by its path on every member's host. Copy it there
    /// first: the roll copies no binary between hosts.
    #[arg(long, value_name = "PATH")]
    binary: PathBuf,
    /// How far back each member's `kronik upgrade check` replays, of logical
    /// time.
    #[arg(long, default_value = "6h", value_name = "DURATION")]
    window: String,
    #[command(flatten)]
    mutation: Mutation,
}

/// `kronik upgrade roll`'s `--json` output.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct RollOutput {
    /// Whether this was a dry run, which changed nothing.
    dry_run: bool,
    cluster_id: String,
    /// The engine of the members that the roll changes, when it began.
    from_engine: String,
    /// The engine of `binary`.
    to_engine: String,
    /// The new binary, at this path on every member's host.
    binary: String,
    /// The binary that every member's service runs, which the roll
    /// replaces. The binary it replaced stays next to it, with
    /// `.before-roll` appended to its name.
    installed: String,
    outcome: RollOutcome,
    /// The members in the roll's order, the leader of shard 0 last.
    members: Vec<RollMember>,
    /// What the roll did, in order, its rollback included.
    steps: Vec<RollStep>,
    /// The failure that stopped the roll, as the error JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "kronik_api::openapi::error_schema")]
    error: Option<serde_json::Value>,
    /// The failure that stopped the rollback, as the error JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "kronik_api::openapi::error_schema")]
    rollback_error: Option<serde_json::Value>,
}

/// How the roll ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RollOutcome {
    /// A dry run: nothing was changed.
    Planned,
    /// Every member runs `to_engine`.
    Completed,
    /// A step failed, and every member that the roll had switched runs
    /// `from_engine` again. No member is drained.
    RolledBack,
    /// A step of the rollback failed too: `members` says where each member
    /// is, and `rollback_error` why.
    Stopped,
}

/// A member of the cluster, as the roll found it and left it.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct RollMember {
    member_id: NodeId,
    /// Where the roll runs the member's commands: `local`, or the host that
    /// `ssh` reaches.
    host: String,
    /// The engine of its daemon when the roll began.
    engine_before: String,
    /// The engine confirmed by the member, or `unverified` if a switch
    /// was attempted but its health check has not passed.
    engine: String,
    /// Whether the roll leaves it drained. Only a roll that `stopped` does.
    drained: bool,
    /// The shards it led when the roll began.
    led_shards: Vec<u64>,
}

/// One step on one member.
#[derive(Debug, Serialize, JsonSchema)]
pub(crate) struct RollStep {
    member_id: NodeId,
    action: RollAction,
    /// Whether the step belongs to the rollback.
    rollback: bool,
    ok: bool,
    /// What came of it, or why it failed.
    detail: String,
}

/// What a step does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RollAction {
    /// `kronik node drain`.
    Drain,
    /// `kronik upgrade check` on the member's host, with the binary that the
    /// step switches to.
    Check,
    /// The service stops, its binary is replaced, and it starts.
    Switch,
    /// Every member answers, the member runs the engine, and every shard
    /// has a leader that every voter has caught up with, for five seconds.
    Health,
    /// `kronik node drain --end`.
    Undrain,
}

pub fn run(args: RollArgs, json: bool) -> ExitCode {
    let (output, error) = match execute(args, json) {
        Ok(done) => done,
        Err(e) => return crate::cli::report_error(json, &cluster_error(e)),
    };
    let code = crate::project::emit(&output, json, |o| print!("{}", summary(o)));
    match error {
        Some(e) if !json => crate::cli::report_error(false, &e),
        Some(_) => ExitCode::FAILURE,
        None => code,
    }
}

fn execute(args: RollArgs, json: bool) -> anyhow::Result<(RollOutput, Option<ApiError>)> {
    audit_of(&args.mutation)?;
    crate::cli::parse_duration_ms(&args.window).map_err(|m| {
        bad(
            format!("--window: {m}"),
            "Give a duration with ms, s, m, h or d, e.g. 6h.",
        )
    })?;
    if !args.binary.is_absolute() {
        return Err(bad(
            format!("--binary {} is not an absolute path", args.binary.display()),
            "Name the new kronik by its absolute path, the same on every member's host.",
        ));
    }
    let installed = std::env::current_exe()?.canonicalize()?;
    let config = load_config(&args.config.config)?;
    let remote_config = remote_config(&args.config.config)?;
    let dir = cluster_dir(&config);
    let me = require_member(&dir)?;
    let rt = runtime()?;
    let members = rt.block_on(Members::new(&dir, &me))?;
    let mut live = Live {
        rt,
        members,
        hosts: BTreeMap::new(),
        me,
        mutation: args.mutation,
    };
    let seen = live.settled()?;
    let book = newest(&seen).map_or(&[][..], |v| &v.members);
    live.hosts = book
        .iter()
        .filter(|m| !m.removed() && m.member_id != live.me.node)
        .map(|m| Ok((m.member_id, ssh_host(m.member_id, &m.advertise)?)))
        .collect::<anyhow::Result<_>>()?;
    let binary = path_text(&args.binary)?;
    let installed = path_text(&installed)?;
    let mut facts = BTreeMap::new();
    for m in book.iter().filter(|m| !m.removed()) {
        let ran = live.host(m.member_id, &facts_script(&installed, &binary))?;
        facts.insert(m.member_id, host_facts(m.member_id, &ran)?);
    }
    let mut out = plan(&seen, &facts, &live.hosts, binary, installed)?;
    out.cluster_id = live.me.cluster_id.clone();
    if live.mutation.dry_run {
        return Ok((out, None));
    }
    let roll = Roll {
        ops: &mut live,
        out,
        window: args.window,
        config: remote_config,
        json,
        replaced: Vec::new(),
    };
    Ok(roll.run())
}

fn bad(message: String, hint: &str) -> anyhow::Error {
    super::coded(ApiError::new(ErrorCode::BadRequest, message).with_hint(hint))
}

fn path_text(path: &Path) -> anyhow::Result<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        bad(
            format!("{} is not UTF-8", path.display()),
            "Use a path of UTF-8 characters.",
        )
    })
}

/// `--config` for the members' hosts: absolute, since a command over `ssh`
/// starts in the login's home directory and not in this one (#2135). Not
/// canonical: the path is the same on every host, its symlinks need not be.
fn remote_config(path: &Path) -> anyhow::Result<String> {
    path_text(&std::path::absolute(path)?)
}

/// The host that `ssh` reaches a member on: the host of its advertised
/// address. The book may hold a record that no join checked (#2136).
fn ssh_host(member: NodeId, advertise: &str) -> anyhow::Result<String> {
    super::advertised_host(advertise)
        .map(str::to_owned)
        .ok_or_else(|| {
            bad(
                format!(
                    "member {member} advertises {advertise:?}, which is not host:port of a DNS \
                     name or an IP address"
                ),
                &format!(
                    "A join refuses that address. Fence the member, retire it with `kronik \
                     cluster leave --lost {member} --reason <REASON>` and join its node again. \
                     Nothing was changed."
                ),
            )
        })
}

/// `ssh` to `host`, to run the shell line `script` there. `--` ends the
/// options: the host is never one (#2136).
fn ssh(host: &str, script: &str) -> Command {
    let mut c = Command::new("ssh");
    c.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "--",
        host,
        script,
    ]);
    c
}

/// What a command on a member's host printed, and whether it succeeded.
struct Ran {
    ok: bool,
    stdout: String,
    stderr: String,
}

impl Ran {
    /// The end of what the command printed on stderr, for an error.
    fn said(&self) -> String {
        let lines: Vec<&str> = self.stderr.trim().lines().collect();
        lines[lines.len().saturating_sub(3)..].join(" / ")
    }
}

/// The steps of a roll and what they need of the cluster. [`Live`] is the
/// real cluster; the tests have their own.
trait Ops {
    /// Drains `member`, or ends its drain, as `kronik node drain` does.
    fn drain(&mut self, member: NodeId, end: bool) -> Result<String, ApiError>;
    /// Waits until the cluster is healthy with `member` on `engine`, drained
    /// or not.
    fn health(&mut self, member: NodeId, engine: &str, drained: bool) -> Result<String, ApiError>;
    /// Runs the shell line `script` on `member`'s host.
    fn host(&mut self, member: NodeId, script: &str) -> Result<Ran, ApiError>;
}

/// The cluster this command runs in.
struct Live {
    rt: tokio::runtime::Runtime,
    members: Members,
    /// Every member but this one, by the host that `ssh` reaches it on.
    hosts: BTreeMap<NodeId, String>,
    me: MemberFile,
    mutation: Mutation,
}

impl Live {
    /// The members' answers, once they show a cluster that a roll can
    /// begin on.
    fn settled(&mut self) -> anyhow::Result<Vec<View>> {
        let mut round = 1;
        loop {
            let seen = self.rt.block_on(self.members.ask(self.me.node));
            match refusal(&seen, self.me.shards) {
                None => return Ok(seen),
                Some(e) if round == REFUSALS => return Err(super::coded(e)),
                Some(_) => round += 1,
            }
            std::thread::sleep(ROUND);
        }
    }
}

impl Ops for Live {
    fn drain(&mut self, member: NodeId, end: bool) -> Result<String, ApiError> {
        let audit = audit_of(&self.mutation).map_err(cluster_error)?;
        let output = self
            .rt
            .block_on(super::drain::apply(
                &mut self.members,
                &self.me,
                member,
                end,
                audit,
                false,
                |_| {},
            ))
            .map_err(cluster_error)?;
        Ok(if end {
            "its drain ended".to_owned()
        } else {
            format!("drained; it handed over {}", shards(&output.led_shards))
        })
    }

    fn health(&mut self, member: NodeId, engine: &str, drained: bool) -> Result<String, ApiError> {
        let until = Instant::now() + GIVE_UP;
        let (mut good, mut why) = (0, String::new());
        loop {
            let seen = self.rt.block_on(self.members.ask(member));
            match unhealthy(&seen, member, engine, drained, self.me.shards) {
                None if good + 1 == HEALTHY_ROUNDS => {
                    return Ok(format!(
                        "healthy on {engine}: every shard has a leader and every voter has \
                         caught up"
                    ));
                }
                None => good += 1,
                Some(w) => (good, why) = (0, w),
            }
            if Instant::now() > until {
                return Err(ApiError::new(
                    ErrorCode::Unavailable,
                    format!(
                        "the cluster was not healthy with member {member} on {engine} within {} \
                         minutes: {why}",
                        GIVE_UP.as_secs() / 60
                    ),
                )
                .with_hint(format!(
                    "`kronik cluster status` on each member, and `journalctl -u {SERVICE}` on \
                     member {member}'s host, show what is wrong."
                )));
            }
            std::thread::sleep(ROUND);
        }
    }

    fn host(&mut self, member: NodeId, script: &str) -> Result<Ran, ApiError> {
        let mut command = match self.hosts.get(&member) {
            Some(host) => ssh(host, script),
            None => {
                let mut c = Command::new("sh");
                c.args(["-c", script]);
                c
            }
        };
        let out = command.stdin(Stdio::null()).output().map_err(|e| {
            ApiError::new(
                ErrorCode::Unavailable,
                format!("could not run a command for member {member}: {e}"),
            )
            .with_hint("The roll needs `sh`, and `ssh` for the other members' hosts.")
        })?;
        Ok(Ran {
            ok: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Why a roll cannot begin on these answers, if it cannot: every member has
/// to answer and none be drained, and every shard needs a leader that every
/// voter has caught up with.
fn refusal(seen: &[View], count: u32) -> Option<ApiError> {
    let unavailable = |message: String| {
        Some(ApiError::new(ErrorCode::Unavailable, message).with_hint(
            "A roll begins on a healthy cluster: start the members that are away and wait for \
             those that are behind, then run the command again. Nothing was changed.",
        ))
    };
    let Some(book) = newest(seen) else {
        return unavailable("no member answers".to_owned());
    };
    for m in book.members.iter().filter(|m| !m.removed()) {
        let id = m.member_id;
        if !seen.iter().any(|v| v.local_member_id == id) {
            return unavailable(format!("member {id} does not answer at {}", m.advertise));
        }
        let (message, hint) = match m.drained {
            Some(false) => continue,
            Some(true) => (
                format!("member {id} is drained"),
                format!(
                    "End its drain with `kronik node drain {id} --end --reason <REASON>` once \
                     its maintenance is over, then run the command again. Nothing was changed."
                ),
            ),
            None => (
                format!("member {id} is seen by a version of kronik that does not know drains"),
                "Change that member's binary by hand, as the operations guide says. Nothing was \
                 changed."
                    .to_owned(),
            ),
        };
        return Some(ApiError::new(ErrorCode::BadRequest, message).with_hint(hint));
    }
    unhealthy_shard(seen, count, None).and_then(unavailable)
}

/// Why the cluster is not healthy with `member` on `engine`, drained or not,
/// if it is not.
fn unhealthy(
    seen: &[View],
    member: NodeId,
    engine: &str,
    drained: bool,
    count: u32,
) -> Option<String> {
    let Some(book) = newest(seen) else {
        return Some("no member answers".to_owned());
    };
    for m in book.members.iter().filter(|m| !m.removed()) {
        if !seen.iter().any(|v| v.local_member_id == m.member_id) {
            return Some(format!(
                "member {} does not answer at {}",
                m.member_id, m.advertise
            ));
        }
    }
    let runs = seen
        .iter()
        .find(|v| v.local_member_id == member)
        .and_then(|v| v.member(member))
        .and_then(|m| m.engine_version.as_deref());
    if runs != Some(engine) {
        return Some(format!(
            "member {member} runs {}",
            runs.unwrap_or("a version that does not say its engine")
        ));
    }
    let behind = seen
        .iter()
        .find(|v| v.member(member).and_then(|m| m.drained) != Some(drained));
    if let Some(v) = behind {
        return Some(format!(
            "member {} has not read that member {member} is {}drained",
            v.local_member_id,
            if drained { "" } else { "no longer " }
        ));
    }
    unhealthy_shard(seen, count, drained.then_some(member))
}

/// The first shard without a leader, whose leader has not replicated it to
/// every voter, or that `drained` leads.
fn unhealthy_shard(seen: &[View], count: u32, drained: Option<NodeId>) -> Option<String> {
    for shard in 0..u64::from(count) {
        let Some(l) = leader(seen, shard) else {
            return Some(format!("shard {shard} has no leader"));
        };
        if drained == Some(l) {
            return Some(format!("member {l} still leads shard {shard}"));
        }
        let replicated = seen
            .iter()
            .find(|v| v.local_member_id == l)
            .and_then(|v| v.replica(shard))
            .and_then(|r| r.under_replicated);
        if replicated != Some(false) {
            return Some(format!(
                "member {l}, which leads shard {shard}, does not have every voter caught up"
            ));
        }
    }
    None
}

/// The shell line that prints, on a member's host, the binary that its
/// service runs and the engines of `installed` and `binary`.
fn facts_script(installed: &str, binary: &str) -> String {
    format!(
        "readlink -f /proc/\"$(systemctl show --property=MainPID --value {SERVICE})\"/exe && {} \
         --version && {} --version",
        shell_quote(installed),
        shell_quote(binary)
    )
}

/// What a member's host says about its binaries.
#[derive(Debug, PartialEq, Eq)]
struct HostFacts {
    /// The binary that its service runs.
    service: String,
    /// The engine of the installed binary.
    installed: String,
    /// The engine of the new binary.
    binary: String,
}

fn host_facts(member: NodeId, ran: &Ran) -> anyhow::Result<HostFacts> {
    let mut lines = ran.stdout.lines();
    let service = lines.next().unwrap_or_default().trim().to_owned();
    let engines: Vec<&str> = lines.filter_map(|l| l.strip_prefix("engine ")).collect();
    match (ran.ok, &engines[..]) {
        (true, [installed, binary]) if !service.is_empty() => Ok(HostFacts {
            service,
            installed: (*installed).to_owned(),
            binary: (*binary).to_owned(),
        }),
        _ => Err(bad(
            format!(
                "member {member}'s host did not say which binary its service runs and which \
                 engines the binaries have: {}",
                ran.said()
            ),
            &format!(
                "Run the roll as root. Every member's host needs the new binary at --binary, and \
                 its daemon running as `{SERVICE}.service`."
            ),
        )),
    }
}

/// The roll's plan, from the members' answers and what their hosts say:
/// every member's service runs `installed`, of the engine its daemon runs,
/// and every host has `binary`, of one engine.
fn plan(
    seen: &[View],
    facts: &BTreeMap<NodeId, HostFacts>,
    hosts: &BTreeMap<NodeId, String>,
    binary: String,
    installed: String,
) -> anyhow::Result<RollOutput> {
    let mut engines = BTreeMap::new();
    for (&id, fact) in facts {
        let runs = seen
            .iter()
            .find(|v| v.local_member_id == id)
            .and_then(|v| v.member(id))
            .and_then(|m| m.engine_version.clone());
        let Some(runs) = runs else {
            return Err(bad(
                format!("member {id} runs a version of kronik that does not say its engine"),
                "Change that member's binary by hand, as the operations guide says.",
            ));
        };
        if fact.service != installed {
            return Err(bad(
                format!(
                    "member {id}'s service runs {}, and this command is {installed}",
                    fact.service
                ),
                "Run the roll with the binary that every member's service runs, at the same \
                 path on every member's host.",
            ));
        }
        if fact.installed != runs {
            return Err(bad(
                format!(
                    "member {id}'s daemon runs {runs}, and {installed} on its host is {}",
                    fact.installed
                ),
                "Restart that member's service so that it runs its binary, then run the command \
                 again.",
            ));
        }
        engines.insert(id, runs);
    }
    let mut new: Vec<&str> = facts.values().map(|f| f.binary.as_str()).collect();
    new.sort_unstable();
    new.dedup();
    let [to] = new[..] else {
        return Err(bad(
            format!("the binaries at {binary} are of engines {}", new.join(", ")),
            "Copy the same new kronik to every member's host.",
        ));
    };
    let mut old: Vec<&str> = engines
        .values()
        .map(String::as_str)
        .filter(|e| *e != to)
        .collect();
    old.sort_unstable();
    old.dedup();
    let from = match old[..] {
        [] => to,
        [from] => from,
        _ => {
            return Err(bad(
                format!(
                    "the members run engines {}, and a roll changes one engine to {to}",
                    old.join(", ")
                ),
                "Bring the members to one engine first: run the roll with each engine's binary, \
                 or change them by hand.",
            ));
        }
    };
    let (from, to) = (from.to_owned(), to.to_owned());
    let first = leader(seen, 0);
    let mut order: Vec<(NodeId, String)> = engines.into_iter().collect();
    order.sort_by_key(|(id, _)| (Some(*id) == first, *id));
    let members = order
        .into_iter()
        .map(|(id, engine)| RollMember {
            member_id: id,
            host: hosts
                .get(&id)
                .cloned()
                .unwrap_or_else(|| "local".to_owned()),
            engine_before: engine.clone(),
            engine,
            drained: false,
            led_shards: led(seen, id),
        })
        .collect();
    Ok(RollOutput {
        dry_run: true,
        cluster_id: String::new(),
        from_engine: from,
        to_engine: to,
        binary,
        installed,
        outcome: RollOutcome::Planned,
        members,
        steps: Vec::new(),
        error: None,
        rollback_error: None,
    })
}

/// `binary --json upgrade check` on a member's host.
fn check_script(binary: &str, window: &str, config: &str) -> String {
    format!(
        "{} --json upgrade check --window {} --config {}",
        shell_quote(binary),
        shell_quote(window),
        shell_quote(config)
    )
}

/// Stops the member's service, installs `binary` as `installed` and starts
/// it again, also when systemd gave up restarting a daemon that failed.
/// Going forward, `installed` is first kept with [`BEFORE`].
fn switch_script(binary: &str, installed: &str, forward: bool) -> String {
    let (binary, kept, installed) = (
        shell_quote(binary),
        shell_quote(&format!("{installed}{BEFORE}")),
        shell_quote(installed),
    );
    let keep = if forward {
        format!("cp -p {installed} {kept} && ")
    } else {
        String::new()
    };
    format!(
        "{keep}systemctl stop {SERVICE} && install -m 0755 {binary} {installed} && {{ systemctl \
         reset-failed {SERVICE} || true; }} && systemctl start {SERVICE}"
    )
}

/// A member's `upgrade check --json`, as far as the roll reads it.
#[derive(Deserialize)]
struct CheckReport {
    to_engine: String,
    passed: bool,
    turns: u64,
    #[serde(default)]
    diff_path: Option<String>,
    #[serde(default)]
    shards: Vec<ShardReport>,
}

#[derive(Deserialize)]
struct ShardReport {
    shard: u32,
    passed: bool,
    turns: u64,
    #[serde(default)]
    diff_path: Option<String>,
}

/// What a member's `upgrade check` with `engine` found: its summary, or
/// why it did not pass.
fn verdict(ran: &Ran, engine: &str) -> Result<String, ApiError> {
    let text = ran.stdout.trim();
    if let Ok(error) = serde_json::from_str::<ApiError>(text) {
        return Err(error);
    }
    let Ok(report) = serde_json::from_str::<CheckReport>(text) else {
        return Err(ApiError::new(
            ErrorCode::Unavailable,
            format!("`kronik upgrade check` printed no report: {}", ran.said()),
        )
        .with_hint("Run the same check on the member's host to see why."));
    };
    if report.to_engine != engine {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            format!("the check ran engine {}, not {engine}", report.to_engine),
        ));
    }
    if report.passed && !ran.ok {
        return Err(ApiError::new(
            ErrorCode::Unavailable,
            format!("`kronik upgrade check` failed: {}", ran.said()),
        )
        .with_hint("Run the same check on the member's host to see why."));
    }
    if !report.passed {
        let at = |diff: Option<&str>| diff.map(|d| format!(" ({d})")).unwrap_or_default();
        let diverged: Vec<String> = if report.shards.is_empty() {
            vec![format!("its log{}", at(report.diff_path.as_deref()))]
        } else {
            report
                .shards
                .iter()
                .filter(|s| !s.passed)
                .map(|s| format!("shard {}{}", s.shard, at(s.diff_path.as_deref())))
                .collect()
        };
        return Err(ApiError::new(
            ErrorCode::EngineUpgradeDiverged,
            format!(
                "`kronik upgrade check` with {engine} found a behavior change on {}",
                diverged.join(", ")
            ),
        )
        .with_hint(
            "The diff is on the member's host, next to the report. Keep the old binary, and \
             report the diff.",
        ));
    }
    let (count, turns) = if report.shards.is_empty() {
        (1, report.turns)
    } else {
        let turns = report.shards.iter().map(|s| s.turns).sum();
        (report.shards.len(), turns)
    };
    Ok(format!(
        "`kronik upgrade check` passed for {count} shard{}: {turns} turns replayed",
        if count == 1 { "" } else { "s" }
    ))
}

/// A roll under way.
struct Roll<'a, O: Ops> {
    ops: &'a mut O,
    out: RollOutput,
    window: String,
    config: String,
    json: bool,
    /// The members whose binary this roll replaced, in order.
    replaced: Vec<NodeId>,
}

type Stop = (NodeId, ApiError);

impl<O: Ops> Roll<'_, O> {
    fn run(mut self) -> (RollOutput, Option<ApiError>) {
        self.out.dry_run = false;
        let Err((member, error)) = self.forward() else {
            self.out.outcome = RollOutcome::Completed;
            return (self.out, None);
        };
        self.out.error = Some(error.to_json());
        let back = self.back(member).err();
        self.out.outcome = if back.is_some() {
            RollOutcome::Stopped
        } else {
            RollOutcome::RolledBack
        };
        if let Some((_, e)) = &back {
            self.out.rollback_error = Some(e.to_json());
        }
        let error = stopped(&self.out, member, error, back);
        (self.out, Some(error))
    }

    fn forward(&mut self) -> Result<(), Stop> {
        let (from, to) = (self.out.from_engine.clone(), self.out.to_engine.clone());
        let todo: Vec<NodeId> = self
            .out
            .members
            .iter()
            .filter(|m| m.engine_before == from && from != to)
            .map(|m| m.member_id)
            .collect();
        let check = check_script(&self.out.binary, &self.window, &self.config);
        let switch = switch_script(&self.out.binary, &self.out.installed, true);
        for m in todo {
            self.drain(m, false, false)?;
            self.check(m, &check, &to, false)?;
            self.replaced.push(m);
            self.switch(m, &switch, &to, false)?;
            self.health(m, &to, true, false)?;
            self.drain(m, true, false)?;
            self.health(m, &to, false, false)?;
        }
        Ok(())
    }

    /// Switches back the members this roll replaced, the last first, after
    /// the members still on the old engine have checked the shards that
    /// switched, so that they can lead them again.
    fn back(&mut self, failed: NodeId) -> Result<(), Stop> {
        let from = self.out.from_engine.clone();
        let replaced = std::mem::take(&mut self.replaced);
        let led = self.out.steps.iter().any(|s| {
            s.action == RollAction::Undrain && !s.rollback && replaced.contains(&s.member_id)
        });
        if led {
            let check = check_script(&self.out.installed, &self.window, &self.config);
            let old: Vec<NodeId> = self
                .out
                .members
                .iter()
                .filter(|m| m.engine_before == from && !replaced.contains(&m.member_id))
                .map(|m| m.member_id)
                .collect();
            for y in old {
                self.check(y, &check, &from, true)?;
            }
        }
        let drained = self
            .out
            .members
            .iter()
            .any(|m| m.member_id == failed && m.drained);
        if drained && !replaced.contains(&failed) {
            self.drain(failed, true, true)?;
        }
        let kept = format!("{}{BEFORE}", self.out.installed);
        let check = check_script(&kept, &self.window, &self.config);
        let switch = switch_script(&kept, &self.out.installed, false);
        for &x in replaced.iter().rev() {
            self.drain(x, false, true)?;
            self.check(x, &check, &from, true)?;
            self.switch(x, &switch, &from, true)?;
            self.health(x, &from, true, true)?;
            self.drain(x, true, true)?;
            self.health(x, &from, false, true)?;
        }
        Ok(())
    }

    fn set(&mut self, id: NodeId, change: impl FnOnce(&mut RollMember)) {
        if let Some(m) = self.out.members.iter_mut().find(|m| m.member_id == id) {
            change(m);
        }
    }

    /// A drain may be recorded when its command fails, and the end of one
    /// not: until an end succeeds, the member counts as drained.
    fn drain(&mut self, m: NodeId, end: bool, back: bool) -> Result<(), Stop> {
        self.set(m, |m| m.drained = true);
        let done = self.ops.drain(m, end);
        if done.is_ok() && end {
            self.set(m, |m| m.drained = false);
        }
        let action = if end {
            RollAction::Undrain
        } else {
            RollAction::Drain
        };
        self.record(m, action, back, done)
    }

    fn check(&mut self, m: NodeId, script: &str, engine: &str, back: bool) -> Result<(), Stop> {
        let done = self
            .ops
            .host(m, script)
            .and_then(|ran| verdict(&ran, engine));
        self.record(m, RollAction::Check, back, done)
    }

    /// A switch that fails may have replaced the binary: the member counts
    /// as switched.
    fn switch(&mut self, m: NodeId, script: &str, engine: &str, back: bool) -> Result<(), Stop> {
        self.set(m, |m| UNVERIFIED.clone_into(&mut m.engine));
        let installed = self.out.installed.clone();
        let done = self.ops.host(m, script).and_then(|ran| {
            if ran.ok {
                Ok(format!("{installed} is {engine}, and the service started"))
            } else {
                Err(ApiError::new(
                    ErrorCode::Unavailable,
                    format!("the switch of member {m}'s binary failed: {}", ran.said()),
                )
                .with_hint(format!(
                    "`systemctl status {SERVICE}` on member {m}'s host shows the service."
                )))
            }
        });
        self.record(m, RollAction::Switch, back, done)
    }

    fn health(&mut self, m: NodeId, engine: &str, drained: bool, back: bool) -> Result<(), Stop> {
        let done = self.ops.health(m, engine, drained);
        if drained && done.is_ok() {
            self.set(m, |m| engine.clone_into(&mut m.engine));
        }
        self.record(m, RollAction::Health, back, done)
    }

    fn record(
        &mut self,
        m: NodeId,
        action: RollAction,
        rollback: bool,
        done: Result<String, ApiError>,
    ) -> Result<(), Stop> {
        let (ok, detail) = match &done {
            Ok(detail) => (true, detail.clone()),
            Err(e) => (false, format!("{}: {}", e.code.as_str(), e.message)),
        };
        if !self.json {
            let back = if rollback { " (rollback)" } else { "" };
            let failed = if ok { "" } else { " failed" };
            println!(
                "member {m}{back}: {}{failed}: {detail}",
                action_name(action)
            );
        }
        self.out.steps.push(RollStep {
            member_id: m,
            action,
            rollback,
            ok,
            detail,
        });
        done.map(drop).map_err(|e| (m, e))
    }
}

fn action_name(action: RollAction) -> &'static str {
    match action {
        RollAction::Drain => "drain",
        RollAction::Check => "check",
        RollAction::Switch => "switch",
        RollAction::Health => "health check",
        RollAction::Undrain => "end of the drain",
    }
}

/// The error of a roll that stopped at `member`'s step: `error`, and where
/// the rollback stopped, if it did.
fn stopped(out: &RollOutput, member: NodeId, error: ApiError, back: Option<Stop>) -> ApiError {
    let step = |rollback: bool| {
        out.steps
            .iter()
            .rfind(|s| !s.ok && s.rollback == rollback)
            .map_or("step", |s| action_name(s.action))
    };
    let mut message = format!(
        "the roll stopped at member {member}'s {}: {}",
        step(false),
        error.message
    );
    let hint = match back {
        None if out
            .steps
            .iter()
            .any(|s| s.rollback && s.action == RollAction::Switch) =>
        {
            format!(
                "The roll was rolled back: every member it had switched runs {} again, and no \
             member is drained. Fix what the message names, then run the roll again.",
                out.from_engine
            )
        }
        None => "No member was switched, and no member is drained. Fix what the message names, \
                 then run the roll again."
            .to_owned(),
        Some((at, e)) => {
            message += &format!(
                "; its rollback stopped at member {at}'s {}: {}",
                step(true),
                e.message
            );
            format!(
                "{} Check `systemctl status {SERVICE}` on the affected host. If the service is \
                 down, restore it with a checked binary. On that host, read `engine_version` in \
                 the member's own row of `kronik cluster status`. See \
                 docs/guides/operations.md#cluster-members before ending drains or retrying.",
                state(out)
            )
        }
    };
    ApiError::new(error.code, message).with_hint(hint)
}

/// Where each member is: `Member 1 runs <engine>, drained.`
fn state(out: &RollOutput) -> String {
    let lines: Vec<String> = out
        .members
        .iter()
        .map(|m| {
            let drained = if m.drained { ", drained" } else { "" };
            if m.engine == UNVERIFIED {
                format!("Member {}: engine unverified{drained}.", m.member_id)
            } else {
                format!("Member {} runs {}{drained}.", m.member_id, m.engine)
            }
        })
        .collect();
    lines.join(" ")
}

/// The human output: the plan of a dry run, or how the roll ended.
fn summary(o: &RollOutput) -> String {
    let ids = |all: bool| {
        let ids: Vec<String> = o
            .members
            .iter()
            .filter(|m| all || m.engine_before == o.from_engine)
            .map(|m| m.member_id.to_string())
            .collect();
        ids.join(", ")
    };
    if o.from_engine == o.to_engine {
        return format!(
            "Every member of cluster {} runs {} already: nothing to do.\n",
            o.cluster_id, o.to_engine
        );
    }
    match o.outcome {
        RollOutcome::Planned => {
            let mut text = format!(
                "Dry run: members {} of cluster {} would change from {} to {}, one at a time:\n",
                ids(false),
                o.cluster_id,
                o.from_engine,
                o.to_engine
            );
            for m in &o.members {
                let skip = if m.engine_before == o.to_engine {
                    ", already on the new engine: skipped"
                } else {
                    ""
                };
                text += &format!(
                    "  member {} ({}): leads {}{skip}\n",
                    m.member_id,
                    m.host,
                    shards(&m.led_shards)
                );
            }
            text += &format!(
                "For each: `kronik node drain`, `kronik upgrade check` with {}, the switch of {} \
                 (kept as {}{BEFORE}), a health check, and the end of the drain.\nNothing was \
                 written.\n",
                o.binary, o.installed, o.installed
            );
            text
        }
        RollOutcome::Completed => format!(
            "Every member of cluster {} runs {} (members {}, in that order). The old binary is \
             kept at {}{BEFORE} on each member's host that the roll switched.\n",
            o.cluster_id,
            o.to_engine,
            ids(true),
            o.installed
        ),
        RollOutcome::RolledBack | RollOutcome::Stopped => format!("{}\n", state(o)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use serde_json::{Value, json};

    use super::*;

    const A: &str = "kronik-1.0.0+wasmtime-1.0.0";
    const B: &str = "kronik-1.1.0+wasmtime-1.0.0";

    /// `/status` of member `id` of three: `engine` is its own, every shard's
    /// leader is `leaders[shard]`, and every voter has caught up.
    fn view(id: NodeId, engine: &str, drained: &[NodeId], leaders: &[NodeId]) -> View {
        serde_json::from_value(status(id, engine, drained, leaders)).unwrap()
    }

    fn status(id: NodeId, engine: &str, drained: &[NodeId], leaders: &[NodeId]) -> Value {
        let shards: Vec<_> = (0..)
            .zip(leaders)
            .map(|(shard, &leader): (u32, _)| {
                json!({"shard_id": shard, "local": {
                    "term": 4,
                    "role": if leader == id { "LEADER" } else { "FOLLOWER" },
                    "leader_member_id": (leader > 0).then_some(leader),
                    "voters": [1, 2, 3],
                    "learners": [],
                    "configuration_index": 0,
                    "commit_index": 100,
                    "persisted_index": 100,
                }, "under_replicated": (leader == id).then_some(false)})
            })
            .collect();
        let members = [1, 2, 3].map(|m| {
            json!({
                "member_id": m,
                "advertise": format!("192.0.2.{m}:7480"),
                "persisted_phase": "ACTIVE",
                "drained": drained.contains(&m),
                "engine_version": (m == id).then_some(engine),
            })
        });
        json!({"local_member_id": id, "shards": shards, "members": members})
    }

    fn views(engines: [&str; 3], drained: &[NodeId], leaders: &[NodeId]) -> Vec<View> {
        (1..=3)
            .zip(engines)
            .map(|(id, e)| view(id, e, drained, leaders))
            .collect()
    }

    fn facts(service: &str, installed: &str, binary: &str) -> HostFacts {
        HostFacts {
            service: service.into(),
            installed: installed.into(),
            binary: binary.into(),
        }
    }

    fn planned(seen: &[View], binaries: [&str; 3]) -> anyhow::Result<RollOutput> {
        let facts = seen
            .iter()
            .zip(binaries)
            .map(|(v, b)| {
                let id = v.local_member_id;
                let runs = v.member(id).unwrap().engine_version.clone().unwrap();
                (id, facts("/usr/local/bin/kronik", &runs, b))
            })
            .collect();
        let hosts = [(2, "192.0.2.2".to_owned()), (3, "192.0.2.3".to_owned())].into();
        plan(
            seen,
            &facts,
            &hosts,
            "/opt/new".into(),
            "/usr/local/bin/kronik".into(),
        )
    }

    /// #2406: v0.6.5's `/status` names neither a configuration index nor a
    /// drain. It is read, and the roll refuses it as a version without
    /// drains instead of failing on the missing field.
    #[test]
    fn a_member_of_v0_6_5_is_refused_as_a_version_without_drains() {
        let seen: Vec<View> = (1..=3)
            .map(|id| {
                let mut old = status(id, A, &[], &[1, 2, 3]);
                for shard in old["shards"].as_array_mut().unwrap() {
                    shard["local"]
                        .as_object_mut()
                        .unwrap()
                        .remove("configuration_index");
                }
                for member in old["members"].as_array_mut().unwrap() {
                    let member = member.as_object_mut().unwrap();
                    member.remove("drained");
                    member.remove("engine_version");
                }
                serde_json::from_value(old).unwrap()
            })
            .collect();
        let refused = refusal(&seen, 3).unwrap();
        assert_eq!(refused.code, ErrorCode::BadRequest);
        assert_eq!(
            refused.message,
            "member 1 is seen by a version of kronik that does not know drains"
        );
    }

    /// #2003: the members go in the order of their ids and the leader of
    /// shard 0 last, so that shard 0 stays on the old engine while members
    /// that would refuse it remain. One that runs the new engine already is
    /// skipped: a roll that stopped can be run again.
    #[test]
    fn the_leader_of_shard_0_goes_last() {
        let seen = views([A, A, A], &[], &[2, 1, 3]);
        let out = planned(&seen, [B, B, B]).unwrap();
        let order: Vec<NodeId> = out.members.iter().map(|m| m.member_id).collect();
        assert_eq!(order, [1, 3, 2]);
        assert_eq!((out.from_engine.as_str(), out.to_engine.as_str()), (A, B));
        assert_eq!(out.members[0].host, "local");
        assert_eq!(out.members[2].host, "192.0.2.2");
        assert_eq!(out.members[2].led_shards, [0]);

        let seen = views([B, A, A], &[], &[2, 1, 3]);
        let out = planned(&seen, [B, B, B]).unwrap();
        assert_eq!(out.from_engine, A);
        let text = summary(&RollOutput {
            cluster_id: "c".into(),
            ..out
        });
        assert!(
            text.starts_with("Dry run: members 3, 2 of cluster c"),
            "{text}"
        );
        assert!(
            text.contains("member 1 (local): leads shard 1, already on"),
            "{text}"
        );
    }

    /// #2003: the roll changes one engine to one other, with the binary that
    /// every member's service runs and the same new binary on every host.
    #[test]
    fn a_plan_needs_one_engine_to_one_other_and_the_service_binary() {
        let says = |result: anyhow::Result<RollOutput>, text: &str| {
            let e = cluster_error(result.err().unwrap());
            assert_eq!(e.code, ErrorCode::BadRequest);
            assert!(e.message.contains(text), "{}", e.message);
        };
        let seen = views([A, A, A], &[], &[1, 2, 3]);
        says(
            planned(&seen, [B, "kronik-1.2.0+wasmtime-1.0.0", B]),
            "are of engines",
        );
        let other = "kronik-0.9.0+wasmtime-1.0.0";
        says(
            planned(&views([A, other, B], &[], &[1, 2, 3]), [B, B, B]),
            &format!("the members run engines {other}, {A}"),
        );
        let installed = "/usr/local/bin/kronik";
        let mut hosts_say: BTreeMap<NodeId, HostFacts> =
            (1..=3).map(|id| (id, facts(installed, A, B))).collect();
        hosts_say.insert(2, facts("/opt/old/kronik", A, B));
        let with = |hosts_say: &BTreeMap<NodeId, HostFacts>| {
            plan(
                &seen,
                hosts_say,
                &BTreeMap::new(),
                "/opt/new".into(),
                installed.into(),
            )
        };
        says(
            with(&hosts_say),
            "member 2's service runs /opt/old/kronik, and this command is /usr/local/bin/kronik",
        );
        hosts_say.insert(2, facts(installed, B, B));
        says(with(&hosts_say), &format!("member 2's daemon runs {A}"));

        let out = planned(&views([B, B, B], &[], &[1, 2, 3]), [B, B, B]).unwrap();
        assert_eq!(out.from_engine, out.to_engine);
    }

    /// #2003: a roll begins only when every member answers, none is drained
    /// and every shard has a leader that every voter has caught up with.
    #[test]
    fn a_roll_begins_on_a_healthy_cluster_only() {
        let seen = views([A, A, A], &[], &[1, 2, 3]);
        assert!(refusal(&seen, 3).is_none());
        let says = |seen: &[View], code: ErrorCode, text: &str| {
            let e = refusal(seen, 3).unwrap();
            assert_eq!(e.code, code);
            assert_eq!(e.message, text);
            assert!(e.hint.unwrap().ends_with("Nothing was changed."));
        };
        let mut away = views([A, A, A], &[], &[1, 2, 1]);
        away.remove(2);
        says(
            &away,
            ErrorCode::Unavailable,
            "member 3 does not answer at 192.0.2.3:7480",
        );
        says(
            &views([A, A, A], &[2], &[1, 3, 3]),
            ErrorCode::BadRequest,
            "member 2 is drained",
        );
        says(
            &views([A, A, A], &[], &[1, 0, 3]),
            ErrorCode::Unavailable,
            "shard 1 has no leader",
        );
        let mut behind = views([A, A, A], &[], &[1, 2, 3]);
        behind[2].shards[2].under_replicated = Some(true);
        says(
            &behind,
            ErrorCode::Unavailable,
            "member 3, which leads shard 2, does not have every voter caught up",
        );
    }

    /// #2003: after its switch a member is healthy once it runs the new
    /// engine, every member knows whether it is drained, it leads nothing
    /// while it is, and every shard has a leader with every voter caught up.
    #[test]
    fn health_needs_the_engine_the_drain_and_every_shard() {
        let ok = views([A, B, A], &[2], &[1, 3, 3]);
        assert_eq!(unhealthy(&ok, 2, B, true, 3), None);
        assert_eq!(
            unhealthy(&ok, 2, A, true, 3).unwrap(),
            format!("member 2 runs {B}")
        );
        assert_eq!(
            unhealthy(&ok, 2, B, false, 3).unwrap(),
            "member 1 has not read that member 2 is no longer drained"
        );
        let leads = views([A, B, A], &[2], &[1, 2, 3]);
        assert_eq!(
            unhealthy(&leads, 2, B, true, 3).unwrap(),
            "member 2 still leads shard 1"
        );
        let mut away = views([A, B, A], &[2], &[1, 3, 3]);
        away.remove(1);
        assert_eq!(
            unhealthy(&away, 2, B, true, 3).unwrap(),
            "member 2 does not answer at 192.0.2.2:7480"
        );
        let mut old = views([A, A, A], &[], &[1, 3, 3]);
        old[1].members[1].engine_version = None;
        assert_eq!(
            unhealthy(&old, 2, B, false, 3).unwrap(),
            "member 2 runs a version that does not say its engine"
        );
    }

    /// #2003: the check's own verdict decides, and a check that did not pass
    /// names the shards that diverged and where their diffs are.
    #[test]
    fn a_check_passes_only_on_its_own_verdict() {
        let ran = |ok: bool, stdout: serde_json::Value| Ran {
            ok,
            stdout: stdout.to_string(),
            stderr: String::new(),
        };
        let shard = |s: u32, passed: bool| {
            json!({"shard": s, "passed": passed, "turns": 10,
                   "diff_path": (!passed).then(|| format!("/d/{s}.diff.json"))})
        };
        let report = |passed: bool| {
            json!({"to_engine": B, "passed": passed, "turns": 10,
                   "shards": [shard(0, true), shard(1, passed)]})
        };
        assert_eq!(
            verdict(&ran(true, report(true)), B).unwrap(),
            "`kronik upgrade check` passed for 2 shards: 20 turns replayed"
        );
        let e = verdict(&ran(false, report(false)), B).unwrap_err();
        assert_eq!(e.code, ErrorCode::EngineUpgradeDiverged);
        assert!(
            e.message.ends_with("on shard 1 (/d/1.diff.json)"),
            "{}",
            e.message
        );
        assert_eq!(
            verdict(&ran(false, report(true)), B).unwrap_err().code,
            ErrorCode::Unavailable
        );
        assert_eq!(
            verdict(&ran(true, report(true)), A).unwrap_err().code,
            ErrorCode::BadRequest
        );
        let refused = ApiError::new(ErrorCode::BlobMissing, "blob b3:00 is missing");
        let e = verdict(&ran(false, refused.to_json()), B).unwrap_err();
        assert_eq!(e, refused);
        let e = verdict(
            &Ran {
                ok: false,
                stdout: String::new(),
                stderr: "sh: 1: /opt/new: not found\n".into(),
            },
            B,
        )
        .unwrap_err();
        assert!(
            e.message.ends_with("sh: 1: /opt/new: not found"),
            "{}",
            e.message
        );
    }

    /// #2003: a host's answer names the binary its service runs, then the
    /// engines of the installed binary and of the new one.
    #[test]
    fn a_host_says_its_service_binary_and_both_engines() {
        let version = |e: &str| format!("kronik 1\nwasmtime 1\nengine {e}\n");
        let ran = Ran {
            ok: true,
            stdout: format!("/usr/local/bin/kronik\n{}{}", version(A), version(B)),
            stderr: String::new(),
        };
        assert_eq!(
            host_facts(2, &ran).unwrap(),
            facts("/usr/local/bin/kronik", A, B)
        );
        let missing = Ran {
            ok: false,
            stdout: format!("/usr/local/bin/kronik\n{}", version(A)),
            stderr: "sh: 1: /opt/new: not found".into(),
        };
        let e = cluster_error(host_facts(2, &missing).unwrap_err());
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(
            e.message.ends_with("sh: 1: /opt/new: not found"),
            "{}",
            e.message
        );
    }

    /// #2136: `ssh` reaches a member at the host of its address, after a
    /// `--` that ends the options, and a member whose address is not
    /// host:port is refused before any command runs.
    #[test]
    fn ssh_takes_the_host_after_its_options() {
        for (advertise, host) in [
            ("192.0.2.2:7480", "192.0.2.2"),
            ("[2001:db8::2]:7480", "2001:db8::2"),
            ("m2.example:7480", "m2.example"),
        ] {
            assert_eq!(ssh_host(2, advertise).unwrap(), host);
            let command = ssh(host, "true");
            assert_eq!(command.get_program(), "ssh");
            assert_eq!(
                command.get_args().collect::<Vec<_>>(),
                [
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=10",
                    "--",
                    host,
                    "true"
                ]
            );
        }
        let e = cluster_error(ssh_host(2, "-oProxyCommand=touch x:7480").unwrap_err());
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(
            e.message.starts_with("member 2 advertises"),
            "{}",
            e.message
        );
    }

    /// #2135: every host checks with the configuration by its absolute path,
    /// a relative `--config` taken from the directory the roll runs in.
    #[test]
    fn the_hosts_check_with_the_config_by_its_absolute_path() {
        let config = remote_config(Path::new("./kronik.toml")).unwrap();
        let file = std::env::current_dir().unwrap().join("kronik.toml");
        assert_eq!(config, file.to_str().unwrap());
        assert_eq!(
            check_script("/opt/new", "6h", &config),
            format!(
                "/opt/new --json upgrade check --window 6h --config {}",
                shell_quote(&config)
            )
        );
        let absolute = "/etc/kronik/kronik.toml";
        assert_eq!(remote_config(Path::new(absolute)).unwrap(), absolute);
    }

    /// The cluster of a test: what each step answers, and what was asked.
    #[derive(Default)]
    struct Fake {
        /// `(member, what)` that fail, where `what` is `drain`, `undrain`,
        /// `check <engine>`, `switch <engine>` or `health <engine>`.
        fail: Vec<(NodeId, String)>,
        asked: VecDeque<(NodeId, String)>,
    }

    impl Fake {
        fn answer(&mut self, m: NodeId, what: String) -> Result<String, ApiError> {
            let failed = self.fail.contains(&(m, what.clone()));
            self.asked.push_back((m, what.clone()));
            if failed {
                Err(ApiError::new(
                    ErrorCode::Unavailable,
                    format!("{what} failed"),
                ))
            } else {
                Ok(what)
            }
        }
    }

    impl Ops for Fake {
        fn drain(&mut self, member: NodeId, end: bool) -> Result<String, ApiError> {
            self.answer(member, if end { "undrain" } else { "drain" }.into())
        }

        fn health(
            &mut self,
            member: NodeId,
            engine: &str,
            drained: bool,
        ) -> Result<String, ApiError> {
            let what = format!("health {engine}{}", if drained { " drained" } else { "" });
            self.answer(member, what)
        }

        fn host(&mut self, member: NodeId, script: &str) -> Result<Ran, ApiError> {
            let new = script.starts_with("/opt/new ") || script.contains("0755 /opt/new ");
            let engine = if new { B } else { A };
            let what = if script.contains("upgrade check") {
                format!("check {engine}")
            } else {
                format!("switch {engine}")
            };
            let done = self.answer(member, what.clone());
            let stdout = if what.starts_with("check") {
                json!({"to_engine": engine, "passed": done.is_ok(), "turns": 3}).to_string()
            } else {
                String::new()
            };
            Ok(Ran {
                ok: done.is_ok(),
                stdout,
                stderr: "injected".into(),
            })
        }
    }

    fn roll(fail: &[(NodeId, &str)]) -> (RollOutput, Option<ApiError>, Vec<String>) {
        let seen = views([A, A, A], &[], &[1, 2, 3]);
        let out = planned(&seen, [B, B, B]).unwrap();
        let mut fake = Fake {
            fail: fail.iter().map(|(m, w)| (*m, (*w).to_owned())).collect(),
            ..Fake::default()
        };
        let (out, error) = Roll {
            ops: &mut fake,
            out,
            window: "6h".into(),
            config: "/etc/kronik/kronik.toml".into(),
            json: true,
            replaced: Vec::new(),
        }
        .run();
        let asked = fake
            .asked
            .into_iter()
            .map(|(m, w)| format!("{m} {w}"))
            .collect();
        (out, error, asked)
    }

    #[test]
    fn every_roll_outcome_matches_its_json_schema() {
        let schema = kronik_api::openapi::generator().into_root_schema_for::<RollOutput>();
        let url = "file:///kronik/RollOutput.json";
        let mut schemas = boon::Schemas::new();
        let mut compiler = boon::Compiler::new();
        compiler.set_default_draft(boon::Draft::V2020_12);
        compiler.add_resource(url, schema.to_value()).unwrap();
        let index = compiler.compile(url, &mut schemas).unwrap();

        let validate = |outcome: &str, out: RollOutput| {
            let value = serde_json::to_value(out).unwrap();
            assert_eq!(value["outcome"], outcome);
            assert_eq!(
                value.get("error").is_some(),
                matches!(outcome, "rolled_back" | "stopped")
            );
            assert_eq!(value.get("rollback_error").is_some(), outcome == "stopped");
            if let Err(e) = schemas.validate(&value, index) {
                panic!("{outcome} does not match the roll schema:\n{e:#}");
            }
        };
        let seen = views([A; 3], &[], &[1, 2, 3]);
        let failed_check = format!("check {B}");
        let failed_switch = format!("switch {A}");
        validate("planned", planned(&seen, [B; 3]).unwrap());
        validate("completed", roll(&[]).0);
        validate("rolled_back", roll(&[(3, &failed_check)]).0);
        validate(
            "stopped",
            roll(&[(3, &failed_check), (2, &failed_switch)]).0,
        );

        let example = include_str!("../../../../docs/reference/cli.md")
            .split_once("### Failed rollout\n")
            .unwrap()
            .1
            .split_once("```json\n")
            .unwrap()
            .1
            .split_once("\n```")
            .unwrap()
            .0;
        let result: Value = serde_json::from_str(example).unwrap();
        schemas.validate(&result, index).unwrap();
        let stopped = json!(roll(&[(2, &failed_check), (2, "undrain")]).0);
        assert_eq!(result["outcome"], stopped["outcome"]);
        for field in ["error", "rollback_error"] {
            assert_eq!(
                result[field]["error"]["code"],
                stopped[field]["error"]["code"]
            );
        }
        assert_eq!(result["members"][0]["drained"], true);
        assert_eq!(result["steps"][2]["rollback"], true);
    }

    fn forward(m: NodeId) -> Vec<String> {
        [
            "drain".to_owned(),
            format!("check {B}"),
            format!("switch {B}"),
            format!("health {B} drained"),
            "undrain".to_owned(),
            format!("health {B}"),
        ]
        .map(|w| format!("{m} {w}"))
        .into()
    }

    fn backward(m: NodeId) -> Vec<String> {
        [
            "drain".to_owned(),
            format!("check {A}"),
            format!("switch {A}"),
            format!("health {A} drained"),
            "undrain".to_owned(),
            format!("health {A}"),
        ]
        .map(|w| format!("{m} {w}"))
        .into()
    }

    /// #2003: one member at a time, and each one's switch only after its own
    /// check passed: the next member is drained only once the one before is
    /// healthy on the new engine with its drain ended.
    #[test]
    fn a_roll_changes_one_member_at_a_time() {
        let (out, error, asked) = roll(&[]);
        assert!(error.is_none());
        assert_eq!(out.outcome, RollOutcome::Completed);
        assert_eq!(asked, [forward(2), forward(3), forward(1)].concat());
        assert!(out.members.iter().all(|m| m.engine == B && !m.drained));
        assert!(out.steps.iter().all(|s| s.ok && !s.rollback));
    }

    /// #2003: a check that fails stops the roll before that member's
    /// switch. The members still on the old engine check the shards that
    /// switched, and the members already switched go back, the last first.
    #[test]
    fn a_failed_check_rolls_back_the_members_already_switched() {
        let (out, error, asked) = roll(&[(3, &format!("check {B}"))]);
        let error = error.unwrap();
        assert_eq!(out.outcome, RollOutcome::RolledBack);
        let expected = [
            forward(2),
            vec!["3 drain".into(), format!("3 check {B}")],
            vec![
                format!("3 check {A}"),
                format!("1 check {A}"),
                "3 undrain".into(),
            ],
            backward(2),
        ]
        .concat();
        assert_eq!(asked, expected);
        assert!(!asked.contains(&format!("3 switch {B}")));
        assert_eq!(error.code, ErrorCode::EngineUpgradeDiverged);
        assert!(
            error
                .message
                .starts_with("the roll stopped at member 3's check: "),
            "{}",
            error.message
        );
        assert!(error.hint.unwrap().starts_with("The roll was rolled back"));
        assert!(out.members.iter().all(|m| m.engine == A && !m.drained));
        assert!(out.error.is_some() && out.rollback_error.is_none());
    }

    /// #2003: a member that is not healthy after its switch goes back first,
    /// and alone when no other member was switched: the others never led a
    /// switched shard, so they need no check of their own.
    #[test]
    fn a_failed_health_check_rolls_back_that_member() {
        let (out, error, asked) = roll(&[(2, &format!("health {B} drained"))]);
        assert_eq!(out.outcome, RollOutcome::RolledBack);
        let expected = [forward(2)[..4].to_vec(), backward(2)].concat();
        assert_eq!(asked, expected);
        let error = error.unwrap();
        assert!(
            error.message.contains("member 2's health check"),
            "{}",
            error.message
        );

        let (out, _, asked) = roll(&[(3, &format!("health {B}"))]);
        assert_eq!(out.outcome, RollOutcome::RolledBack);
        let expected = [
            forward(2),
            forward(3),
            vec![format!("1 check {A}")],
            backward(3),
            backward(2),
        ]
        .concat();
        assert_eq!(asked, expected);
        assert!(out.members.iter().all(|m| m.engine == A && !m.drained));
    }

    #[test]
    fn a_switch_needs_a_passing_health_check_to_confirm_the_engine() {
        for failure in [format!("switch {B}"), format!("health {B} drained")] {
            for rollback in [format!("check {A}"), format!("health {A} drained")] {
                let (out, _, asked) = roll(&[(2, &failure), (2, &rollback)]);
                assert_eq!(out.outcome, RollOutcome::Stopped);
                assert_eq!(asked.last().unwrap(), &format!("2 {rollback}"));
                assert_eq!(out.members[0].engine, "unverified");
                assert!(out.members[0].drained);
            }
        }

        let (out, _, _) = roll(&[(2, &format!("switch {B}"))]);
        assert_eq!(out.outcome, RollOutcome::RolledBack);
        assert!(out.members.iter().all(|m| m.engine == A && !m.drained));
    }

    /// #2003: when the rollback fails too, the roll stops where it is and
    /// says where each member is and why it stopped.
    #[test]
    fn a_failed_rollback_stops_and_says_where_each_member_is() {
        let (out, error, asked) = roll(&[(3, &format!("check {B}")), (2, &format!("switch {A}"))]);
        assert_eq!(out.outcome, RollOutcome::Stopped);
        assert_eq!(asked.last().unwrap(), &format!("2 switch {A}"));
        let error = error.unwrap();
        assert!(
            error
                .message
                .contains("; its rollback stopped at member 2's switch: "),
            "{}",
            error.message
        );
        let hint = error.hint.unwrap();
        let members =
            format!("Member 2: engine unverified, drained. Member 3 runs {A}. Member 1 runs {A}.");
        assert_eq!(summary(&out), format!("{members}\n"));
        assert!(hint.starts_with(&members), "{hint}");
        assert!(hint.contains("systemctl status kronik"), "{hint}");
        assert!(hint.contains("kronik cluster status"), "{hint}");
        assert!(hint.contains("engine_version"), "{hint}");
        let result = json!(out);
        assert_eq!(result["members"][0]["engine"], "unverified");
        assert_eq!(result["members"][0]["engine_before"], A);
        assert_eq!(result["members"][0]["drained"], true);
        assert!(out.rollback_error.is_some());
    }
}
