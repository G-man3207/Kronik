//! Whole-window comparison on the one-member runner (ADR 0219).

use super::*;
use crate::index::ShardView;
use crate::replay::cluster::{ClusterReplay, ClusterTree, ShardResult};
use crate::replay::production_store;
use kronik_policy::{Evaluation, RuleSet};

/// The two closed cuts, in shard number order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterCoverage {
    pub start_shortened: bool,
    pub end_shortened: bool,
    pub windows: Vec<ShardWindow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardWindow {
    pub shard: u32,
    pub fork_lsn: Lsn,
    pub to_lsn: Lsn,
    pub verified_through_lsn: Lsn,
}

/// A comparison and the policy evaluated on its canonical bytes.
pub struct ClusterDiff {
    pub diff: Diff,
    pub bytes: Vec<u8>,
    pub hash: String,
    pub policy: Evaluation,
}

impl ClusterReplay {
    /// Run the requested modes, sampling isolated roots across the entire window.
    /// The window determines privacy and the runner uses recorded-only dispatch.
    pub async fn diff(
        &self,
        options: DiffOptions,
        rules: &RuleSet,
    ) -> Result<ClusterDiff, ReplayError> {
        self.check_cluster_options(&options)?;
        let trees = if options.mode.isolated() {
            self.sampled(options.sample).await?
        } else {
            Vec::new()
        };
        let shards = if options.mode.continuous() {
            self.continuous().await?
        } else {
            Vec::new()
        };
        self.compare(options, rules, trees, shards)
    }

    pub(crate) fn check_cluster_options(&self, options: &DiffOptions) -> Result<(), ReplayError> {
        check_options(options).map_err(ReplayError::Host)?;
        if options.no_pii && !self.setups[0].index.no_pii {
            return Err(ReplayError::Host(
                "no_pii requires a masked cluster window".into(),
            ));
        }
        if !options.stubs.is_empty()
            || !options.live_allowlist.is_empty()
            || !options.simulator_overrides.is_empty()
            || !options.foreign.is_empty()
        {
            return Err(ReplayError::Host(
                "cluster replay requires recorded-only dispatch".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn compare(
        &self,
        options: DiffOptions,
        rules: &RuleSet,
        trees: Vec<ClusterTree>,
        shards: Vec<ShardResult>,
    ) -> Result<ClusterDiff, ReplayError> {
        self.compare_with(options, rules, trees, shards, |_| {})
    }

    pub(crate) fn compare_with(
        &self,
        mut options: DiffOptions,
        rules: &RuleSet,
        mut trees: Vec<ClusterTree>,
        mut shards: Vec<ShardResult>,
        mut retain: impl FnMut(&mut Vec<ForkTurn>),
    ) -> Result<ClusterDiff, ReplayError> {
        let first = &self.setups[0];
        options.no_pii = first.index.no_pii;
        options.simulators = first.simulators.options();
        let mode = options.mode;
        let indexes: Vec<_> = self.setups.iter().map(|s| s.index.as_ref()).collect();
        let masks: Vec<_> = indexes.iter().map(|i| masked_production(i)).collect();
        let mut acc = Acc::new(&options, first.index.sealer.clone());
        acc.routing = Some(self.routing.clone());
        let roots: u64 = indexes.iter().map(|i| i.roots.len() as u64).sum();
        let mut replayed = if mode.isolated() { 0 } else { roots };
        let mut prod = Vec::new();
        let mut fork = Vec::new();
        trees.sort_unstable_by_key(|t| t.anchor);
        if trees
            .windows(2)
            .any(|pair| pair[0].anchor == pair[1].anchor)
            || trees.iter().any(|tree| tree.shards.len() != indexes.len())
        {
            return Err(ReplayError::Unavailable(
                "inconsistent cluster trees".into(),
            ));
        }
        for tree in trees {
            let (shard, lsn) = tree.anchor;
            let anchor = Position {
                shard: Some(shard),
                lsn,
            };
            prod.clear();
            fork.clear();
            for (i, turns) in tree.shards.into_iter().enumerate() {
                let index = indexes[i];
                for &l in index.tree_lsns(&tree.root).into_iter().flatten() {
                    if l <= index.fork_lsn {
                        continue;
                    }
                    if let Some(Record::TurnRecord(t)) = index.record(l).map(|c| &c.record) {
                        if t.causal_key.as_ref().is_some_and(|k| k.path.is_empty()) {
                            replayed += 1;
                        }
                        prod.push((
                            Position {
                                shard: Some(i as u32),
                                lsn: l,
                            },
                            masks[i].get(&l).unwrap_or(t),
                        ));
                    }
                }
                append_turns(&mut fork, turns, index);
            }
            acc.compare(&prod, &sql_tagged(&fork), Some(anchor), true);
            retain(&mut fork);
        }
        if mode.isolated() && options.sample == 1.0 && replayed != roots {
            return Err(ReplayError::Unavailable(
                "incomplete isolated replay".into(),
            ));
        }
        let mut state = Vec::new();
        let mut irreversible = first.rebase.then(Irreversible::default);
        if mode.continuous() {
            shards.sort_unstable_by_key(|s| s.shard);
            if shards.len() != indexes.len()
                || shards.iter().enumerate().any(|(i, s)| {
                    s.shard as usize != i || !Arc::ptr_eq(&s.index, &self.setups[i].index)
                })
            {
                return Err(ReplayError::Unavailable("incomplete cluster replay".into()));
            }
            prod.clear();
            fork.clear();
            for s in &mut shards {
                let pos = |lsn| Position {
                    shard: Some(s.shard),
                    lsn,
                };
                acc.skipped(s.skipped.iter().copied().map(pos));
                let mask = &masks[s.shard as usize];
                for c in s.index.records.iter().filter(|c| c.lsn > s.index.fork_lsn) {
                    if let Record::TurnRecord(t) = &c.record {
                        prod.push((pos(c.lsn), mask.get(&c.lsn).unwrap_or(t)));
                    }
                }
                if let Some(out) = &mut irreversible {
                    collect_irreversible(out, Some(s.shard), &s.index, &s.turns);
                }
                append_turns(&mut fork, std::mem::take(&mut s.turns), &s.index);
            }
            acc.compare(&prod, &sql_tagged(&fork), None, !mode.isolated());
            let excluded = excluded_touches(&prod, &fork);
            for s in &shards {
                let main = production_store(&s.index)?;
                state.extend(continuous_state(
                    &s.store,
                    &main,
                    &s.index.sealer,
                    &excluded,
                )?);
            }
            state.sort_unstable_by(|a, b| a.actor.cmp(&b.actor));
            retain(&mut fork);
        }
        let verified = mode.continuous() || replayed == roots;
        let windows = indexes
            .iter()
            .enumerate()
            .map(|(i, index)| ShardWindow {
                shard: i as u32,
                fork_lsn: index.fork_lsn,
                to_lsn: index.to_lsn,
                verified_through_lsn: if verified {
                    index.to_lsn
                } else {
                    index.fork_lsn
                },
            })
            .collect();
        let report = Report {
            fork: &first.fork,
            proposal_id: (first.rebase || first.fork.starts_with("p-")).then_some(&first.fork),
            indexes: &indexes,
            code: self.code.clone(),
            options,
            isolated: mode.isolated(),
            continuous: mode.continuous(),
            irreversible,
            cluster: Some(ClusterCoverage {
                start_shortened: self.start.shortened,
                end_shortened: self.end_shortened,
                windows,
            }),
        };
        let diff = finish(report, acc, replayed, state);
        let bytes = diff.to_bytes();
        let hash = diff_hash(&bytes);
        let policy = rules.evaluate(
            &serde_json::from_slice(&bytes).map_err(|e| ReplayError::Host(e.to_string()))?,
        );
        Ok(ClusterDiff {
            diff,
            bytes,
            hash,
            policy,
        })
    }
}

fn append_turns(out: &mut Vec<ForkTurn>, mut turns: Vec<ForkTurn>, index: &ProductionIndex) {
    if !index.erased_outputs.is_empty() {
        for f in &mut turns {
            if let Some(subjects) = f.prod_lsn.and_then(|l| index.erased_outputs.get(&l)) {
                mask_subjects(&mut f.record, subjects);
            }
        }
    }
    out.append(&mut turns);
}

pub(super) fn changed_sends(change: &Change<'_>, routing: &ShardView) -> impl Iterator<Item = u32> {
    let (prod, fork) = match change {
        Change::Changed { prod, fork, .. } => (Some(prod.1), Some(&fork.record)),
        Change::New { fork } => (None, Some(&fork.record)),
        Change::Missing { prod } => (Some(prod.1), None),
    };
    let mut sends = BTreeMap::<u32, [Option<_>; 2]>::new();
    for (side, turn) in [prod, fork].into_iter().enumerate() {
        let Some(t) = turn else { continue };
        let Some(actor) = &t.actor else { continue };
        let from = routing.owner(&ActorRef::from_pb(actor));
        for m in t.messages.iter().chain(&t.compensations) {
            if let Some(to) = &m.to
                && from != routing.owner(&ActorRef::from_pb(to))
            {
                sends.entry(m.ordinal).or_default()[side] = Some((actor, to, &m.msg));
            }
        }
    }
    sends
        .into_iter()
        .filter_map(|(ordinal, [a, b])| (a != b).then_some(ordinal))
}

pub(super) fn return_paths(
    changes: &BTreeMap<Vec<u8>, Change<'_>>,
    origins: &BTreeSet<Vec<u8>>,
) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut paths = BTreeMap::new();
    for key in origins {
        let Change::Changed { prod, fork, .. } = &changes[key] else {
            continue;
        };
        let (Some(actor), Some(parent)) = (&prod.1.actor, &prod.1.causal_key) else {
            continue;
        };
        for (p, f) in prod.1.effects.iter().zip(&fork.record.effects) {
            if p.ordinal != f.ordinal
                || p.target != f.target
                || p.kind != f.kind
                || p.fingerprint != f.fingerprint
            {
                break;
            }
            if p.kind != "actor.call" {
                continue;
            }
            let child = causal::child(parent, &ActorRef::from_pb(actor), p.ordinal);
            let child = causal::encode(&child);
            if origins.contains(&child) && (p.status != f.status || reply(p) != reply(f)) {
                paths.insert(key.clone(), child);
                break;
            }
        }
    }
    paths
}

fn reply(e: &pb::EffectRecord) -> Option<pb::Message> {
    pb::CallEffectResponse::decode(e.response.as_ref()?.plain()?)
        .ok()?
        .reply
}
