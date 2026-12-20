//! Privacy mode and erasure in a cluster of several shards (M16, ADR 0181).
//! Shard 0's node has the keystore. The node of another shard reads its
//! member's copy of it and seals only with the keys shard 0's leader grants
//! it: the leader makes a key, and answers once a majority of shard 0's
//! members have it. It grants none to a shard that has not copied the
//! subject's erasure yet, so a value is sealed under a key newer than an
//! erasure only where the erasure is known.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Duration;

use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::Lsn;
use kronik_core::sync::lock;
use kronik_privacy::sealer::{KeyGrant, Sealer};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;

use crate::node::cluster::transient;
use crate::node::{internal, store_err};
use crate::{ClusterLink, Node, ResealDone, ResealProgress};

/// What a node asks the node that leads another shard about privacy.
#[derive(Clone, PartialEq, prost::Message)]
pub struct PrivacyQuery {
    #[prost(oneof = "Ask", tags = "1, 2, 3, 4, 5, 6")]
    pub ask: Option<Ask>,
}

impl PrivacyQuery {
    /// Shard 0's keystore as it is now.
    pub fn keystore() -> PrivacyQuery {
        PrivacyQuery {
            ask: Some(Ask::Keystore(())),
        }
    }

    /// Whether the answer needs no more than a commit: the others read the
    /// shard's log.
    pub fn is_short(&self) -> bool {
        matches!(self.ask, Some(Ask::Key(_) | Ask::Keystore(())))
    }
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Ask {
    /// Shard 0: the keys of a subject to seal with.
    #[prost(message, tag = "1")]
    Key(KeyAsk),
    /// Shard 0: the keystore as it is now.
    #[prost(message, tag = "2")]
    Keystore(()),
    /// Whether the shard can erase this subject, and how many plain values
    /// of it the shard's log has.
    #[prost(string, tag = "3")]
    Erase(String),
    /// The shard's pending erasures.
    #[prost(message, tag = "4")]
    Pending(()),
    /// The progress of the shard's reseal.
    #[prost(message, tag = "5")]
    Progress(()),
    /// Reseal the shard, which has this epoch.
    #[prost(message, tag = "6")]
    Reseal(ResealAsk),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct KeyAsk {
    #[prost(string, tag = "1")]
    pub subject: String,
    /// The asking shard's configuration epoch: the erasures it has copied.
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
}

#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct ResealAsk {
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    #[prost(bool, tag = "2")]
    pub dry_run: bool,
}

/// The answer to a [`PrivacyQuery`].
#[derive(Clone, PartialEq, prost::Message)]
pub struct PrivacyAnswer {
    /// Empty when there is an answer; else why there is none.
    #[prost(string, tag = "1")]
    error_code: String,
    #[prost(string, tag = "2")]
    error_message: String,
    /// Of shard 0's keys: the asking member's copy of the keystore has them
    /// once it has shard 0's log through this LSN.
    #[prost(uint64, tag = "3")]
    pub lsn: Lsn,
    #[prost(uint32, tag = "4")]
    newest: u32,
    #[prost(uint32, tag = "5")]
    oldest: u32,
    #[prost(uint64, tag = "6")]
    plain_values: u64,
    /// The subjects with a pending erasure.
    #[prost(string, repeated, tag = "7")]
    pending: Vec<String>,
    #[prost(message, optional, tag = "8")]
    progress: Option<ResealProgress>,
    #[prost(message, optional, tag = "9")]
    reseal: Option<ResealDone>,
}

impl PrivacyAnswer {
    fn of(result: Result<PrivacyAnswer, ApiError>) -> PrivacyAnswer {
        result.unwrap_or_else(|e| PrivacyAnswer {
            error_code: e.code.as_str().to_owned(),
            error_message: e.message,
            ..PrivacyAnswer::default()
        })
    }

    /// The answer, or the error it is.
    pub fn result(self) -> Result<PrivacyAnswer, ApiError> {
        if self.error_code.is_empty() {
            return Ok(self);
        }
        let code = ErrorCode::parse(&self.error_code).unwrap_or(ErrorCode::Internal);
        Err(ApiError::new(code, self.error_message))
    }
}

async fn ask(link: &dyn ClusterLink, shard: u32, ask: Ask) -> Result<PrivacyAnswer, ApiError> {
    let query = PrivacyQuery { ask: Some(ask) };
    link.privacy(shard, query).await?.result()
}

fn unavailable(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, message)
}

impl Node {
    /// The member's link on a node of a shard above 0.
    fn key_link(&self) -> Result<Arc<dyn ClusterLink>, ApiError> {
        self.sharded()
            .filter(|_| self.cfg.shard != 0)
            .ok_or_else(|| internal("this node has its own keystore"))
    }

    /// Waits until shard 0 has granted this shard a key of `subject` and
    /// this member's copy of the keystore has it.
    pub async fn grant_key(&self, subject: &str) -> Result<(), ApiError> {
        let link = self.key_link()?;
        let mut wait = Duration::from_millis(20);
        loop {
            self.check_alive()?;
            match self.ask_key(&*link, subject).await {
                Err(e) if transient(&e) => {
                    tracing::debug!(shard = self.cfg.shard, error = %e.message, "shard 0 granted no key; asking again");
                    self.env.clock.sleep(wait).await;
                    wait = (wait * 2).min(Duration::from_secs(1));
                }
                Err(e) => return Err(e),
                Ok(grant) => {
                    self.sealer().grant(subject, grant);
                    return Ok(());
                }
            }
        }
    }

    /// Asks shard 0 once for a key of `subject`, as [`Node::grant_key`].
    async fn ask_key(&self, link: &dyn ClusterLink, subject: &str) -> Result<KeyGrant, ApiError> {
        let key = KeyAsk {
            subject: subject.to_owned(),
            epoch: self.epoch(),
        };
        let a = ask(link, 0, Ask::Key(key)).await?;
        Ok(KeyGrant {
            newest: a.newest,
            oldest: a.oldest,
        })
    }

    /// Answers another shard's node.
    pub async fn answer_privacy(&self, query: PrivacyQuery) -> PrivacyAnswer {
        let answer = async {
            self.check_alive()?;
            match query.ask {
                Some(Ask::Key(key)) => self.key_for_shard(key).await,
                Some(Ask::Keystore(())) => Ok(PrivacyAnswer {
                    lsn: self.settle_keys(true).await?,
                    ..PrivacyAnswer::default()
                }),
                Some(Ask::Erase(subject)) => {
                    self.check_erasure(&subject)?;
                    Ok(PrivacyAnswer {
                        plain_values: self.plain_values_of(&subject).await?,
                        ..PrivacyAnswer::default()
                    })
                }
                Some(Ask::Pending(())) => Ok(PrivacyAnswer {
                    pending: self.pending_subjects().await?.into_iter().collect(),
                    ..PrivacyAnswer::default()
                }),
                Some(Ask::Progress(())) => Ok(PrivacyAnswer {
                    progress: Some(self.own_reseal_progress().await),
                    ..PrivacyAnswer::default()
                }),
                Some(Ask::Reseal(r)) => Ok(PrivacyAnswer {
                    reseal: Some(self.reseal_shard(r).await?),
                    ..PrivacyAnswer::default()
                }),
                None => Err(ApiError::new(ErrorCode::BadRequest, "no such question")),
            }
        };
        PrivacyAnswer::of(answer.await)
    }

    /// The keys of a subject for another shard's node.
    async fn key_for_shard(&self, key: KeyAsk) -> Result<PrivacyAnswer, ApiError> {
        let grant = {
            // No erasure of the subject begins between the check and the
            // key.
            let _fence = self.erase_lock.read().await;
            if !lock(&self.erasure_marks).known_at(&key.subject, key.epoch) {
                return Err(unavailable(
                    "the shard has not copied the subject's erasure yet",
                ));
            }
            let entropy = self.env.entropy.clone();
            self.sealer()
                .key_grant(
                    &key.subject,
                    &|b: &mut [u8]| entropy.fill(b),
                    self.env.clock.wall_ms(),
                )
                .map_err(internal)?
        };
        Ok(PrivacyAnswer {
            lsn: self.settle_keys(false).await?,
            newest: grant.newest,
            oldest: grant.oldest,
            ..PrivacyAnswer::default()
        })
    }

    /// Waits until a majority of shard 0's members have the keystore as it
    /// is now: a follower copies it before it writes an entry. Returns the
    /// entry's LSN. `lead`: the entry is a new one, which only a leader
    /// commits.
    pub async fn settle_keys(&self, lead: bool) -> Result<Lsn, ApiError> {
        let Some(keystore) = self.sealer().keystore().cloned() else {
            return Err(ApiError::new(
                ErrorCode::NotLeader,
                "the keystore is shard 0's",
            ));
        };
        let wanted = keystore.revision().map_err(internal)?;
        let mut settled = self.keys_settled.lock().await;
        if !lead
            && let Some((revision, lsn)) = *settled
            && revision >= wanted
        {
            return Ok(lsn);
        }
        // What was asked for meanwhile is settled too.
        let revision = keystore.revision().map_err(internal)?;
        let lsn = self
            .append_cluster_record(Record::ClusterMeta(pb::ClusterMeta {
                change: Some(pb::cluster_meta::Change::Keys(pb::ClusterKeys { revision })),
            }))
            .await?;
        *settled = Some((revision, lsn));
        Ok(lsn)
    }

    /// Asks every other shard, on shard 0's node: their answers, or
    /// `UNAVAILABLE` naming the first that could not be asked.
    async fn ask_shards(&self, what: Ask) -> Result<Vec<PrivacyAnswer>, ApiError> {
        let Some(link) = self.sharded() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for shard in (0..link.shards()).filter(|s| *s != self.cfg.shard) {
            match ask(&*link, shard, what.clone()).await {
                Ok(a) => out.push(a),
                Err(e) => {
                    let code = match transient(&e) {
                        true => ErrorCode::Unavailable,
                        false => e.code,
                    };
                    return Err(ApiError::new(code, format!("shard {shard}: {}", e.message)));
                }
            }
        }
        Ok(out)
    }

    /// `ERASURE_BLOCKED` when this shard cannot erase `subject`.
    pub(crate) fn check_erasure(&self, subject: &str) -> Result<(), ApiError> {
        match self.store().erasure_blocked(subject).map_err(store_err)? {
            Some(why) => Err(ApiError::new(ErrorCode::ErasureBlocked, why)),
            None => Ok(()),
        }
    }

    /// That every other shard can erase `subject`, and how many plain values
    /// of it their logs have.
    pub(super) async fn check_erasure_elsewhere(&self, subject: &str) -> Result<u64, ApiError> {
        let answers = self.ask_shards(Ask::Erase(subject.to_owned())).await?;
        Ok(answers.iter().map(|a| a.plain_values).sum())
    }

    /// The other shards' pending erasures, and those that are not on every
    /// shard yet.
    pub(super) async fn pending_elsewhere(&self) -> Result<HashSet<String>, ApiError> {
        let Some(link) = self.sharded() else {
            return Ok(HashSet::new());
        };
        let mut pending: HashSet<String> = self
            .ask_shards(Ask::Pending(()))
            .await?
            .into_iter()
            .flat_map(|a| a.pending)
            .collect();
        let barrier = link.barrier_epoch();
        let records = self.store().db().erasure_records().map_err(store_err)?;
        pending.extend(
            records
                .into_iter()
                .filter(|(.., epoch)| *epoch > barrier)
                .map(|(subject, ..)| subject),
        );
        Ok(pending)
    }

    /// Adds the other shards' reseal progress. A shard that cannot be asked
    /// is left out.
    pub(super) async fn reseal_elsewhere(&self, mut sum: ResealProgress) -> ResealProgress {
        let answers = self.ask_shards(Ask::Progress(())).await.unwrap_or_default();
        for p in answers.into_iter().filter_map(|a| a.progress) {
            sum.segments_done += p.segments_done;
            sum.segments_total += p.segments_total;
            sum.values_sealed += p.values_sealed;
            sum.tombstones += p.tombstones;
            sum.pending_segments += p.pending_segments;
            sum.blobs_sealed += p.blobs_sealed;
            sum.pending_blobs += p.pending_blobs;
        }
        sum
    }

    /// A sealer that has the grants of `subjects`, for a reseal of one
    /// segment. It asks once, unlike [`Node::grant_key`]: the reseal holds the
    /// deploy lock, and a shard that waits for an erasure's copy would never
    /// get it.
    pub(crate) async fn granted_sealer(
        &self,
        subjects: BTreeSet<String>,
    ) -> Result<Sealer, ApiError> {
        let link = self.key_link()?;
        let mut grants = BTreeMap::new();
        for subject in subjects {
            let grant = self.ask_key(&*link, &subject).await?;
            grants.insert(subject, grant);
        }
        self.sealer()
            .with_grants(grants)
            .ok_or_else(|| internal("a shard's node without shard 0's keystore"))
    }

    /// Reseals every other shard, on shard 0's node, which holds its deploy
    /// lock: no shard copies an erasure meanwhile.
    pub(crate) async fn reseal_shards(
        &self,
        epoch: u64,
        dry_run: bool,
    ) -> Result<ResealDone, ApiError> {
        let mut sum = ResealDone::default();
        let answers = self
            .ask_shards(Ask::Reseal(ResealAsk { epoch, dry_run }))
            .await?;
        for done in answers.into_iter().filter_map(|a| a.reseal) {
            sum.add(done);
        }
        Ok(sum)
    }

    /// This shard's part of a reseal that shard 0's node runs.
    async fn reseal_shard(&self, r: ResealAsk) -> Result<ResealDone, ApiError> {
        self.check_running()?;
        if r.dry_run {
            return self.reseal_dry_run().await;
        }
        let node = self.arc()?;
        // A task of its own: the asking member may go away.
        let task = self.env.spawn("reseal", async move {
            let _held = node.deploy_lock.clone().lock_owned().await;
            if node.epoch() < r.epoch {
                return Err(unavailable(
                    "the shard has not copied the reseal's configuration yet",
                ));
            }
            let active = node.wait_closed_applied().await?;
            let mut todo = node.segments_to_reseal().await?;
            todo.retain(|s| *s != active);
            node.reseal_now(todo).await
        });
        task.await
            .unwrap_or_else(|| Err(unavailable("the node is stopping")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::released;

    /// #2048: the questions of `/privacy/<shard>` and their answer as v0.6.5
    /// encoded them.
    #[test]
    fn reads_the_v0_6_5_privacy_messages() {
        let query = |ask| PrivacyQuery { ask: Some(ask) };
        released(
            "privacy-query-key",
            query(Ask::Key(KeyAsk {
                subject: "user-7".into(),
                epoch: 6,
            })),
        );
        released("privacy-query-keystore", PrivacyQuery::keystore());
        released("privacy-query-erase", query(Ask::Erase("user-8".into())));
        released("privacy-query-pending", query(Ask::Pending(())));
        released("privacy-query-progress", query(Ask::Progress(())));
        released(
            "privacy-query-reseal",
            query(Ask::Reseal(ResealAsk {
                epoch: 7,
                dry_run: true,
            })),
        );
        released(
            "privacy-answer",
            PrivacyAnswer {
                error_code: "NOT_LEADER".into(),
                error_message: "moved".into(),
                lsn: 40,
                newest: 3,
                oldest: 2,
                plain_values: 12,
                pending: vec!["user-9".into()],
                progress: Some(ResealProgress {
                    segments_done: 21,
                    segments_total: 22,
                    values_sealed: 23,
                    tombstones: 24,
                    pending_segments: 25,
                    blobs_sealed: 26,
                    pending_blobs: 27,
                }),
                reseal: Some(ResealDone {
                    started: true,
                    segments: 31,
                    values_sealed: 32,
                    tombstones: 33,
                    blobs_sealed: 34,
                }),
            },
        );
    }
}
