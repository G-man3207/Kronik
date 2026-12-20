//! `kronik node drain` (M17, #1999, ADR 0201): moves all leadership off a
//! member that returns with the same id.
//!
//! Shard 0 records that the member is drained, and the leaders then keep
//! their shards away from it (`kronik_cluster::member`). The command asks
//! every member for its `/status`: before the record, whether another voter
//! can take over each shard the member leads, and after it, until no member
//! sees it lead one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, anyhow};
use bytes::Bytes;
use kronik_cluster::member::Member;
use kronik_cluster::raft::NodeId;
use kronik_cluster::transport::{self, REQUEST_TIMEOUT};
use kronik_core::error::{ApiError, ErrorCode};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{
    ConfigArg, LeaveGroup, LeaveReplica, MemberFile, audit_of, cluster_dir, cluster_error, coded,
    identity, leaving_audit, load_config, loopback, member_status, ranges, require_member, runtime,
};
use crate::cli::Mutation;

/// How long the command waits for the members before it gives up.
const GIVE_UP: Duration = Duration::from_secs(180);
/// The time between two rounds of questions to the members.
const ROUND: Duration = Duration::from_secs(1);
/// How many rounds may refuse a drain before the command does: during an
/// election or a move a shard has, for a moment, no voter that follows.
const REFUSALS: u32 = 5;

#[derive(Debug, clap::Subcommand)]
pub enum NodeCommand {
    /// Moves all leadership off a member before its maintenance. The member
    /// keeps its id, data and vote, and leads no shard that another can
    /// lead until --end. Runs on any member whose daemon runs. Needs
    /// --reason; --dry-run checks the drain and prints the shards that
    /// would move.
    Drain(DrainArgs),
}

#[derive(Debug, clap::Args)]
pub struct DrainArgs {
    #[command(flatten)]
    config: ConfigArg,
    /// The member, by the id that `kronik cluster status` shows.
    #[arg(value_name = "MEMBER_ID", value_parser = clap::value_parser!(u64).range(1..))]
    node: NodeId,
    /// End the drain once the maintenance is over: the member may lead
    /// shards again.
    #[arg(long)]
    end: bool,
    #[command(flatten)]
    mutation: Mutation,
}

/// `kronik node drain`'s `--json` output.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub(crate) struct DrainOutput {
    /// Whether this was a dry run, which wrote nothing.
    dry_run: bool,
    cluster_id: String,
    member_id: NodeId,
    /// Whether the command leaves the member drained: `false` with `--end`. Of
    /// a dry run, whether it would.
    drained: bool,
    /// The shards the member led when the command began. A drain that has
    /// succeeded has moved them all.
    led_shards: Vec<u64>,
}

pub fn run(cmd: NodeCommand, json: bool) -> std::process::ExitCode {
    let NodeCommand::Drain(args) = cmd;
    let done = runtime().and_then(|rt| {
        let output = rt.block_on(drain(args, json))?;
        if json {
            println!("{}", serde_json::to_string(&output)?);
        }
        Ok(())
    });
    match done {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => crate::cli::report_error(json, &cluster_error(e)),
    }
}

async fn drain(args: DrainArgs, json: bool) -> anyhow::Result<DrainOutput> {
    use prost::Message as _;
    let audit = audit_of(&args.mutation)?;
    let config = load_config(&args.config.config)?;
    let dir = cluster_dir(&config);
    let me = require_member(&dir)?;
    let mut members = Members::new(&dir, &me).await?;
    let node = args.node;
    let mut seen = Vec::new();
    for round in 1.. {
        seen = members.ask(node).await;
        in_cluster(&seen, node, &me.cluster_id)?;
        let why = leaderless(&seen).or_else(|| refusal(&seen, node).filter(|_| !args.end));
        match why {
            None => break,
            Some(why) if round == REFUSALS => return Err(coded(why)),
            Some(_) => tokio::time::sleep(ROUND).await,
        }
    }
    let output = DrainOutput {
        dry_run: args.mutation.dry_run,
        cluster_id: me.cluster_id.clone(),
        member_id: node,
        drained: !args.end,
        led_shards: led(&seen, node),
    };
    let tell = |line: &str| {
        if !json {
            println!("{line}");
        }
    };
    if output.dry_run {
        tell(&plan(&output));
        return Ok(output);
    }
    let answered = seen.iter().any(|v| v.local_member_id == node);
    let path = format!("/{}/{node}", if args.end { "undrain" } else { "drain" });
    let body = Bytes::from(audit.encode_to_vec());
    let until = Instant::now() + GIVE_UP;
    let (mut recorded, mut complete, mut said) = (false, false, String::new());
    loop {
        let wait = if recorded {
            waiting_for(&seen, node, me.shards, answered)
        } else {
            let wait = members.record(&seen, &path, &body).await?;
            recorded = wait.is_none();
            if recorded && args.end {
                break;
            }
            Some(wait.unwrap_or_else(|| format!("the drain of member {node} is recorded")))
        };
        match &wait {
            None if complete => break,
            None => {}
            Some(why) if Instant::now() > until => {
                let stuck = stuck(&seen, node).filter(|_| recorded);
                let why = stuck.as_ref().unwrap_or(why);
                return Err(coded(gave_up(node, args.end, recorded, why)));
            }
            Some(why) if *why != said => {
                tell(why);
                said.clone_from(why);
            }
            Some(_) => {}
        }
        complete = wait.is_none();
        tokio::time::sleep(ROUND).await;
        seen = members.ask(node).await;
        in_cluster(&seen, node, &me.cluster_id)?;
    }
    tell(&result(&output));
    Ok(output)
}

/// A drain of `node`, or its end, for `kronik upgrade roll`, which reports
/// it itself: the shards the member led when it began.
pub(super) async fn quietly(
    config: PathBuf,
    node: NodeId,
    end: bool,
    reason: String,
) -> anyhow::Result<Vec<u64>> {
    let args = DrainArgs {
        config: ConfigArg { config },
        node,
        end,
        mutation: Mutation {
            reason: Some(reason),
            dry_run: false,
        },
    };
    Ok(drain(args, true).await?.led_shards)
}

/// What `--dry-run` prints.
fn plan(o: &DrainOutput) -> String {
    let what = if o.drained {
        format!(
            "member {} of cluster {} would be drained: it would hand over {} and lead none until \
             `kronik node drain {} --end`",
            o.member_id,
            o.cluster_id,
            shards(&o.led_shards),
            o.member_id
        )
    } else {
        format!(
            "member {} of cluster {} could lead shards again",
            o.member_id, o.cluster_id
        )
    };
    format!("Dry run: {what}.\nNothing was written.")
}

fn result(o: &DrainOutput) -> String {
    if o.drained {
        format!(
            "member {node} of cluster {} is drained: it leads no shard, and keeps its id, its \
             data and its vote. Before you stop it, check that its other members are live: they \
             need a majority without it. After the maintenance run `kronik node drain {node} \
             --end --reason <REASON>`.",
            o.cluster_id,
            node = o.member_id,
        )
    } else {
        format!(
            "member {} of cluster {} may lead shards again; those that prefer it return within \
             seconds.",
            o.member_id, o.cluster_id
        )
    }
}

fn gave_up(node: NodeId, end: bool, recorded: bool, why: &str) -> ApiError {
    let minutes = GIVE_UP.as_secs() / 60;
    let e = |message| ApiError::new(ErrorCode::Unavailable, message);
    if recorded {
        return e(format!(
            "member {node} is drained, but not every shard has moved after {minutes} minutes: \
             {why}"
        ))
        .with_hint(format!(
            "The drain stays, and the members go on with it. Run the same command again to wait \
             for it, or end it with `kronik node drain {node} --end --reason <REASON>`."
        ));
    }
    let what = if end { "the drain's end" } else { "the drain" };
    e(format!(
        "could not confirm within {minutes} minutes that {what} was recorded: {why}"
    ))
    .with_hint(
        "Shard 0 needs a leader, and so a majority of its voters; `kronik cluster status` on each \
         member shows what it sees. Then run the same command again.",
    )
}

/// The members' addresses, and how to ask them.
pub(super) struct Members {
    tls: Arc<rustls::ClientConfig>,
    /// The member this command runs on, which is asked over loopback.
    local: (NodeId, String),
    addresses: BTreeMap<NodeId, String>,
}

impl Members {
    /// The members that this member's daemon knows of, with the identity in
    /// `dir`, its cluster directory.
    pub(super) async fn new(dir: &Path, me: &MemberFile) -> anyhow::Result<Members> {
        let mut members = Members {
            tls: transport::client_config(&identity(dir)?)?,
            local: (me.node, loopback(&me.listen)),
            addresses: BTreeMap::new(),
        };
        let here = member_status(&members.local.1, members.tls.clone()).await?;
        members.learn(&[serde_json::from_value(here).context("this member's status")?]);
        Ok(members)
    }

    fn learn(&mut self, seen: &[View]) {
        let Some(book) = newest(seen) else { return };
        self.addresses = book
            .members
            .iter()
            .filter(|m| !m.removed())
            .map(|m| (m.member_id, m.advertise.clone()))
            .collect();
        let (me, local) = &self.local;
        if let Some(address) = self.addresses.get_mut(me) {
            address.clone_from(local);
        }
    }

    /// The status of every member that answers: `first`'s, and then those of
    /// the others, so that one of them that keeps up with `first` shows at
    /// least what `first` had committed.
    pub(super) async fn ask(&mut self, first: NodeId) -> Vec<View> {
        let ask = |address: &str| {
            let (address, tls) = (address.to_owned(), self.tls.clone());
            async move {
                let status =
                    tokio::time::timeout(REQUEST_TIMEOUT / 2, member_status(&address, tls));
                serde_json::from_value::<View>(status.await.ok()?.ok()?).ok()
            }
        };
        let mut seen = Vec::new();
        if let Some(address) = self.addresses.get(&first) {
            seen.extend(ask(address).await);
        }
        let mut calls = tokio::task::JoinSet::new();
        for (_, address) in self.addresses.iter().filter(|(id, _)| **id != first) {
            calls.spawn(ask(address));
        }
        while let Some(answer) = calls.join_next().await {
            seen.extend(answer.ok().flatten());
        }
        self.learn(&seen);
        seen
    }

    /// Has the leader of shard 0 record the drain or its end. `Some` is why
    /// it has not, if asking again can help.
    async fn record(
        &self,
        seen: &[View],
        path: &str,
        body: &Bytes,
    ) -> anyhow::Result<Option<String>> {
        let leader = leader(seen, 0).and_then(|id| self.addresses.get(&id));
        let Some(leader) = leader else {
            return Ok(Some("shard 0 has no leader now".to_owned()));
        };
        match transport::call(leader, self.tls.clone(), path, body.clone()).await {
            Ok((200, _)) => Ok(None),
            Ok((code @ 400..500, why)) => Err(coded(
                ApiError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "the leader of shard 0 at {leader} refused the command ({code}): {}",
                        String::from_utf8_lossy(&why).trim()
                    ),
                )
                .with_hint("Run the same version of kronik on every member."),
            )),
            Ok((code, why)) => Ok(Some(format!(
                "the leader of shard 0 has not recorded it ({code}: {})",
                String::from_utf8_lossy(&why).trim()
            ))),
            Err(e) => Ok(Some(format!(
                "the leader of shard 0 at {leader} does not answer ({e})"
            ))),
        }
    }
}

/// `/drain/<id>` and `/undrain/<id>` on the leader of shard 0, for a command
/// on any member. The record keeps the command's audit.
pub(super) async fn serve(
    member: &Member,
    id: &str,
    drained: bool,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    let (Ok(node), Some(audit)) = (id.parse::<NodeId>(), leaving_audit(&body)?) else {
        return Ok((
            400,
            Bytes::from_static(b"expected a member id and an audit"),
        ));
    };
    member
        .drain(node, drained, audit)
        .await
        .map_err(|e| anyhow!(e))?;
    tracing::info!(member = node, drained, "a member's drain changed");
    Ok((200, Bytes::new()))
}

/// One member's `/status`, as far as a drain or a roll reads it.
#[derive(Debug, Deserialize)]
pub(super) struct View {
    pub(super) local_member_id: NodeId,
    pub(super) shards: Vec<LeaveReplica>,
    pub(super) members: Vec<Seen>,
}

impl View {
    fn group(&self, shard: u64) -> Option<&LeaveGroup> {
        Some(&self.replica(shard)?.local)
    }

    pub(super) fn replica(&self, shard: u64) -> Option<&LeaveReplica> {
        let at = self
            .shards
            .binary_search_by_key(&shard, |s| s.shard_id.into());
        self.shards.get(at.ok()?)
    }

    pub(super) fn member(&self, id: NodeId) -> Option<&Seen> {
        self.members.iter().find(|m| m.member_id == id)
    }
}

/// A member in another's members book.
#[derive(Debug, Deserialize)]
pub(super) struct Seen {
    pub(super) member_id: NodeId,
    pub(super) advertise: String,
    persisted_phase: String,
    /// `None` from a version that does not know drains.
    pub(super) drained: Option<bool>,
    /// The engine of the member's daemon, in its own answer only.
    #[serde(default)]
    pub(super) engine_version: Option<String>,
}

impl Seen {
    pub(super) fn removed(&self) -> bool {
        self.persisted_phase == "REMOVED"
    }
}

/// The view that has read the most of shard 0's log, where the members are.
pub(super) fn newest(seen: &[View]) -> Option<&View> {
    seen.iter()
        .max_by_key(|v| v.group(0).map(|g| g.commit_index))
}

/// Who leads `shard` in the latest term that any of the answers know.
pub(super) fn leader(seen: &[View], shard: u64) -> Option<NodeId> {
    let groups = || seen.iter().filter_map(|v| v.group(shard));
    let term = groups().map(|g| g.term).max()?;
    groups()
        .filter(|g| g.term == term)
        .find_map(|g| g.leader_member_id)
}

/// The shards that `node` leads to itself or to any member that answers.
pub(super) fn led(seen: &[View], node: NodeId) -> Vec<u64> {
    let shards: BTreeSet<u64> = seen
        .iter()
        .flat_map(|v| &v.shards)
        .filter(|s| s.local.leader_member_id == Some(node))
        .map(|s| s.shard_id.into())
        .collect();
    shards.into_iter().collect()
}

/// `shard 4`, `shards 0-3, 7` or `no shard`.
pub(super) fn shards(ids: &[u64]) -> String {
    match ids {
        [] => "no shard".to_owned(),
        [one] => format!("shard {one}"),
        _ => format!("shards {}", ranges(ids)),
    }
}

/// `BAD_REQUEST` when the cluster never had `node`, or it has left.
fn in_cluster(seen: &[View], node: NodeId, cluster: &str) -> anyhow::Result<()> {
    let book = newest(seen);
    if book.is_none_or(|b| b.member(node).is_some_and(|m| !m.removed())) {
        return Ok(());
    }
    Err(coded(
        ApiError::new(
            ErrorCode::BadRequest,
            format!("cluster {cluster} has no member {node}"),
        )
        .with_hint("`kronik cluster status` lists its members."),
    ))
}

fn refuse(message: String, hint: &str) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, message).with_hint(format!(
        "{hint} Then run the command again. Nothing was written."
    ))
}

/// Why neither a drain nor its end can be recorded now, if so.
fn leaderless(seen: &[View]) -> Option<ApiError> {
    if leader(seen, 0).is_some() {
        return None;
    }
    let mut message = "shard 0, which records drains, has no leader".to_owned();
    for m in newest(seen).map_or(&[][..], |book| &book.members) {
        if !m.removed() && !seen.iter().any(|v| v.local_member_id == m.member_id) {
            message += &format!(
                "; member {} does not answer at {}",
                m.member_id, m.advertise
            );
        }
    }
    Some(refuse(
        message,
        "It needs a majority of its voters: start the members that are away.",
    ))
}

/// Why a drain of `node` is refused, if it is. One that is recorded is not:
/// the command goes on waiting for it.
fn refusal(seen: &[View], node: NodeId) -> Option<ApiError> {
    let me = newest(seen)?.member(node)?;
    if me.drained == Some(true) {
        return None;
    }
    if let Some(old) = seen
        .iter()
        .find(|v| v.members.iter().any(|m| m.drained.is_none()))
    {
        return Some(refuse(
            format!(
                "member {} runs a version of kronik that does not know drains, and could give \
                 member {node} its shards back",
                old.local_member_id
            ),
            "Update that member first.",
        ));
    }
    let led = led(seen, node);
    if !led.is_empty() && seen.iter().all(|v| v.local_member_id != node) {
        return Some(refuse(
            format!(
                "member {node} does not answer at {}, and other members follow it on {}",
                me.advertise,
                shards(&led)
            ),
            "Run the command where its cluster port can be reached, or, if it has stopped, wait \
             for the others to elect new leaders.",
        ));
    }
    Some(refuse(
        stuck(seen, node)?,
        "Start a member that does not answer, wait for one that is behind, end another member's \
         drain, or join a member.",
    ))
}

/// Which shards that `node` leads no other member can take over, if any, and
/// what is wrong with each of the others. `node` has to answer.
fn stuck(seen: &[View], node: NodeId) -> Option<String> {
    let view = |id: NodeId| seen.iter().find(|v| v.local_member_id == id);
    let (book, own) = (newest(seen)?, view(node)?);
    let takes = |m: &Seen, shard: u64| {
        let follows = view(m.member_id).and_then(|v| v.group(shard));
        m.drained != Some(true)
            && own.group(shard).zip(follows).is_some_and(|(l, f)| {
                l.voters.contains(&m.member_id)
                    && f.term == l.term
                    && f.leader_member_id == Some(node)
                    && f.persisted_index >= l.commit_index
            })
    };
    let others: Vec<&Seen> = book
        .members
        .iter()
        .filter(|m| m.member_id != node && !m.removed())
        .collect();
    let stuck: Vec<u64> = led(seen, node)
        .into_iter()
        .filter(|s| !others.iter().any(|m| takes(m, *s)))
        .collect();
    if stuck.is_empty() {
        return None;
    }
    let why: Vec<String> = others
        .iter()
        .map(|m| {
            let id = m.member_id;
            if m.drained == Some(true) {
                format!("member {id} is drained")
            } else if view(id).is_none() {
                format!("member {id} does not answer at {}", m.advertise)
            } else {
                format!("member {id} has not caught up on {}", shards(&stuck))
            }
        })
        .collect();
    Some(format!(
        "no other member can take over {} from member {node}: {}",
        shards(&stuck),
        if why.is_empty() {
            "the cluster has no other member".to_owned()
        } else {
            why.join("; ")
        }
    ))
}

/// What the drain of `node` still waits for, or `None` if these answers show
/// none of the cluster's `shards` with it. `answered` is whether `node` did
/// when the drain began: if so it has to be back.
fn waiting_for(seen: &[View], node: NodeId, count: u32, answered: bool) -> Option<String> {
    let led = led(seen, node);
    if !led.is_empty() {
        return Some(format!("member {node} still leads {}", shards(&led)));
    }
    if answered && !seen.iter().any(|v| v.local_member_id == node) {
        return Some(format!(
            "member {node} does not answer; waiting for it to come back"
        ));
    }
    let unread = seen
        .iter()
        .find(|v| v.member(node).and_then(|m| m.drained) != Some(true));
    if let Some(v) = unread {
        return Some(format!(
            "member {} has not read the drain yet",
            v.local_member_id
        ));
    }
    let without: Vec<u64> = (0..count.into())
        .filter(|s| leader(seen, *s).is_none())
        .collect();
    (!without.is_empty()).then(|| {
        let has = if without.len() == 1 { "has" } else { "have" };
        format!("{} {has} no leader now", shards(&without))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// `/status` of member `id` of three that all vote: each shard's term,
    /// its leader and how far this member's log goes. 100 has committed.
    fn view(id: NodeId, drained: &[NodeId], shards: &[(u64, NodeId, u64)]) -> View {
        let shards: Vec<_> = (0..)
            .zip(shards)
            .map(|(shard, &(term, leader, persisted)): (u32, _)| {
                json!({"shard_id": shard, "local": {
                    "term": term,
                    "role": if leader == id { "LEADER" } else { "FOLLOWER" },
                    "leader_member_id": (leader > 0).then_some(leader),
                    "voters": [1, 2, 3],
                    "learners": [],
                    "configuration_index": 0,
                    "commit_index": 100,
                    "persisted_index": persisted,
                }})
            })
            .collect();
        let members = [1, 2, 3].map(|m| {
            json!({
                "member_id": m,
                "advertise": format!("192.0.2.{m}:7480"),
                "persisted_phase": "ACTIVE",
                "drained": drained.contains(&m),
            })
        });
        serde_json::from_value(json!({"local_member_id": id, "shards": shards, "members": members}))
            .unwrap()
    }

    fn views(drained: &[NodeId], shards: &[(u64, NodeId, u64)]) -> Vec<View> {
        [1, 2, 3].map(|id| view(id, drained, shards)).into()
    }

    const LED_BY_2: [(u64, NodeId, u64); 3] = [(7, 2, 100), (7, 2, 100), (9, 1, 100)];

    /// #1999: a shard can move when one other voter that is not drained
    /// answers, follows the member and has what the member had committed.
    #[test]
    fn one_other_voter_that_is_caught_up_is_enough_for_a_shard() {
        assert!(refusal(&views(&[], &LED_BY_2), 2).is_none());
        assert!(refusal(&views(&[3], &LED_BY_2), 2).is_none());
        let mut seen = views(&[], &LED_BY_2);
        seen[0].shards[0].local.persisted_index = 99;
        seen[2].shards[1].local.persisted_index = 99;
        assert!(refusal(&seen, 2).is_none());
        seen.remove(2);
        seen[0].shards[0].local.persisted_index = 100;
        assert!(refusal(&seen, 2).is_none());
    }

    /// #1999: the refusal names the shards, why each other member cannot
    /// take them, and what to do.
    #[test]
    fn a_refusal_says_why_no_other_member_can_take_a_shard() {
        let says = |seen: &[View], message: &str| {
            let e = refusal(seen, 2).unwrap();
            assert_eq!(e.code, ErrorCode::Unavailable);
            assert_eq!(e.message, message);
            assert!(e.hint.unwrap().ends_with("Nothing was written."));
        };
        let mut seen = views(&[1], &LED_BY_2);
        seen.remove(2);
        says(
            &seen,
            "no other member can take over shards 0-1 from member 2: member 1 is drained; \
             member 3 does not answer at 192.0.2.3:7480",
        );
        let mut seen = views(&[3], &LED_BY_2);
        seen[0].shards[1].local.persisted_index = 99;
        says(
            &seen,
            "no other member can take over shard 1 from member 2: member 1 has not caught up on \
             shard 1; member 3 is drained",
        );
        let mut seen = views(&[], &LED_BY_2);
        for other in [0, 2] {
            seen[other].shards[0].local.leader_member_id = None;
            seen[other].members[2].persisted_phase = "REMOVED".into();
        }
        seen[1].members[2].persisted_phase = "REMOVED".into();
        says(
            &seen,
            "no other member can take over shard 0 from member 2: member 1 has not caught up on \
             shard 0",
        );
        let mut seen = views(&[], &LED_BY_2);
        seen.retain(|v| v.local_member_id == 2);
        seen[0].members.retain(|m| m.member_id == 2);
        says(
            &seen,
            "no other member can take over shards 0-1 from member 2: the cluster has no other \
             member",
        );
    }

    /// #1999: only a leader of shard 0 records a drain or its end, so a plan
    /// without one would promise what the command cannot do.
    #[test]
    fn nothing_can_be_recorded_without_a_leader_of_shard_0() {
        assert!(leaderless(&views(&[], &LED_BY_2)).is_none());
        let lost = [(8, 0, 100), (8, 1, 100), (9, 1, 100)];
        let mut seen = views(&[], &lost);
        let says = |seen: &[View], message: &str| {
            let e = leaderless(seen).unwrap();
            assert_eq!(e.code, ErrorCode::Unavailable);
            assert_eq!(e.message, message);
            assert!(e.hint.unwrap().ends_with("Nothing was written."));
        };
        says(&seen, "shard 0, which records drains, has no leader");
        seen.retain(|v| v.local_member_id == 2);
        seen[0].members[0].persisted_phase = "REMOVED".into();
        says(
            &seen,
            "shard 0, which records drains, has no leader; member 3 does not answer at \
             192.0.2.3:7480",
        );
        says(&[], "shard 0, which records drains, has no leader");
    }

    /// #1999: a drain that is recorded is not refused when nobody can take a
    /// shard over, as the command says that it can be run again to go on
    /// waiting.
    #[test]
    fn a_drain_that_is_recorded_is_waited_for() {
        let mut seen = views(&[2], &LED_BY_2);
        seen.retain(|v| v.local_member_id == 2);
        assert!(refusal(&seen, 2).is_none());
        let wait = waiting_for(&seen, 2, 3, true).unwrap();
        assert_eq!(wait, "member 2 still leads shards 0-1");
    }

    /// #1999: a learner is no destination, however far its log goes.
    #[test]
    fn a_shard_does_not_move_to_a_learner() {
        let mut seen = views(&[3], &LED_BY_2);
        for v in &mut seen {
            v.shards[0].local.voters = vec![2, 3];
        }
        let e = refusal(&seen, 2).unwrap();
        assert!(e.message.contains("shard 0 from member 2"), "{e:?}");
    }

    /// #1999: a member that has stopped leads nothing and can be drained
    /// before it returns, but one that the others still follow has to answer.
    #[test]
    fn a_member_that_does_not_answer_is_drained_only_if_it_leads_nothing() {
        let mut seen = views(&[], &LED_BY_2);
        seen.remove(1);
        let e = refusal(&seen, 2).unwrap();
        assert_eq!(e.code, ErrorCode::Unavailable);
        assert_eq!(
            e.message,
            "member 2 does not answer at 192.0.2.2:7480, and other members follow it on shards 0-1"
        );
        let mut seen = views(&[], &[(8, 1, 100), (8, 3, 100), (9, 1, 100)]);
        seen.remove(1);
        assert!(refusal(&seen, 2).is_none());
    }

    /// #1999: a member of a version without drains would give the drained
    /// one its shards back.
    #[test]
    fn a_member_that_does_not_know_drains_refuses_one() {
        let mut seen = views(&[], &LED_BY_2);
        for m in &mut seen[2].members {
            m.drained = None;
        }
        let e = refusal(&seen, 2).unwrap();
        assert_eq!(e.code, ErrorCode::Unavailable);
        assert!(e.message.starts_with("member 3 runs a version"), "{e:?}");
    }

    /// #1999: complete is when every shard has another leader and no member
    /// that answers could still give the drained one a shard.
    #[test]
    fn a_drain_is_complete_once_no_member_sees_the_drained_one_lead() {
        let moved = [(8, 1, 100), (8, 3, 100), (9, 1, 100)];
        let wait = |seen: &[View]| waiting_for(seen, 2, 3, true);
        assert_eq!(wait(&views(&[2], &moved)), None);

        let mut seen = views(&[2], &moved);
        seen[1] = view(2, &[2], &[(7, 2, 100), (8, 3, 100), (9, 1, 100)]);
        assert_eq!(wait(&seen).unwrap(), "member 2 still leads shard 0");
        let mut seen = views(&[2], &moved);
        seen[2] = view(3, &[2], &[(7, 2, 100), (8, 3, 100), (7, 2, 100)]);
        assert_eq!(wait(&seen).unwrap(), "member 2 still leads shards 0, 2");

        let mut seen = views(&[2], &moved);
        seen[2] = view(3, &[], &moved);
        assert_eq!(wait(&seen).unwrap(), "member 3 has not read the drain yet");

        let mut seen = views(&[2], &moved);
        seen[2] = view(3, &[2], &[(8, 1, 100), (8, 3, 100), (10, 0, 100)]);
        assert_eq!(wait(&seen).unwrap(), "shard 2 has no leader now");
    }

    /// #1999: a member that hands over shard 0 restarts. The drain ends with
    /// its answer if it answered before, and other members may be away.
    #[test]
    fn a_drained_member_that_answered_has_to_be_back() {
        let moved = [(8, 1, 100), (8, 3, 100), (9, 1, 100)];
        let mut seen = views(&[2], &moved);
        seen.remove(1);
        let wait = waiting_for(&seen, 2, 3, true).unwrap();
        assert!(wait.contains("member 2 does not answer"), "{wait}");
        assert_eq!(waiting_for(&seen, 2, 3, false), None);
        let mut seen = views(&[2], &moved);
        seen.remove(2);
        assert_eq!(waiting_for(&seen, 2, 3, true), None);
        assert!(waiting_for(&[], 2, 3, false).is_some());
    }
}
