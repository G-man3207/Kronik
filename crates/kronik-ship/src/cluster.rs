use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures_util::{StreamExt as _, stream};
use kronik_core::env::Env;
use kronik_core::ids::{ActorRef, Lsn};
use kronik_sched::{Node, snapshots};
use serde::{Deserialize, Serialize};

use crate::{
    Bucket, Key, MANIFEST_MAX_BYTES, Remote, SHIP_INTERVAL, ShipError, ShipState, Source, blobs,
};

const MANIFEST: &str = "cluster.json";
const HEAD: &str = "head.json";
const SHARD: &str = "shard.json";
const UPLOADING: &[u8] = br#"{"published":false}"#;
const PUBLISHED: &[u8] = br#"{"published":true}"#;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u32,
    pub cluster_id: String,
    pub shards: u32,
    pub pinned: Vec<String>,
}

impl Manifest {
    fn validate(&self) -> Result<(), ShipError> {
        let mut actors = BTreeSet::new();
        if self.version != 1
            || !(2..=4096).contains(&self.shards)
            || self.cluster_id.is_empty()
            || self.cluster_id.chars().any(char::is_control)
            || self
                .pinned
                .iter()
                .any(|a| ActorRef::parse(a).is_err() || !actors.insert(a))
        {
            return Err(ShipError::Damaged("invalid cluster.json".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct Inventory {
    pub manifest: Manifest,
    pub shards: Vec<Coverage>,
}

impl Inventory {
    pub fn complete(&self) -> bool {
        self.shards.len() == self.manifest.shards as usize
            && self.shards.iter().all(|s| s.error.is_none())
    }
}

#[derive(Debug, Serialize)]
pub struct Coverage {
    pub shard: u32,
    pub term: u64,
    pub first_lsn: Lsn,
    pub shipped_lsn: Lsn,
    pub age_ms: u64,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    manifest: String,
    shard: u32,
    term: u64,
    first_lsn: Lsn,
    shipped_lsn: Lsn,
    wall_ms: u64,
    objects: String,
    keystore: Option<u64>,
    wrapped: bool,
}

pub fn shard_remote(remote: &Remote, shard: u32, term: u64) -> Remote {
    let mut scoped = remote.clone();
    if !scoped.prefix.is_empty() {
        scoped.prefix.push('/');
    }
    scoped.prefix.push_str(&format!("shards/{shard}/{term}"));
    scoped
}

pub(super) async fn require_single(remote: &Remote) -> Result<(), ShipError> {
    let (files, dirs) = remote.list("").await?;
    if files
        .iter()
        .any(|f| matches!(f.as_str(), MANIFEST | SHARD | HEAD))
        || dirs.iter().any(|d| d == "shards")
    {
        return Err(ShipError::Config(
            "the target holds a multi-shard backup".into(),
        ));
    }
    Ok(())
}

async fn stored_manifest(remote: &Remote) -> Result<Option<(Manifest, String)>, ShipError> {
    let (files, dirs) = remote.list("").await?;
    if files.iter().any(|f| matches!(f.as_str(), SHARD | HEAD)) {
        return Err(ShipError::Damaged(
            "a shard is not a standalone backup; use the cluster prefix".into(),
        ));
    }
    if !files.iter().any(|f| f == MANIFEST) {
        if dirs.iter().any(|d| d == "shards") {
            return Err(ShipError::Damaged(
                "shard objects without cluster.json".into(),
            ));
        }
        return Ok(None);
    }
    if dirs
        .iter()
        .any(|d| matches!(d.as_str(), "main" | "blobs" | "code"))
    {
        return Err(ShipError::Damaged(
            "mixed cluster and single-shard backups".into(),
        ));
    }
    let bytes = remote.get_bounded(MANIFEST, MANIFEST_MAX_BYTES).await?;
    let manifest: Manifest = serde_json::from_slice(&bytes)
        .map_err(|_| ShipError::Damaged("invalid cluster.json".into()))?;
    manifest.validate()?;
    Ok(Some((manifest, blake3::hash(&bytes).to_string())))
}

async fn claim(remote: &Remote, manifest: &Manifest, shard: u32) -> Result<String, ShipError> {
    manifest.validate()?;
    if shard == 0 {
        let (files, dirs) = remote.list("").await?;
        if files.is_empty() && dirs.is_empty() {
            let bytes = serde_json::to_vec(manifest).map_err(io::Error::from)?;
            if bytes.len() as u64 > MANIFEST_MAX_BYTES {
                return Err(ShipError::Config(
                    "cluster.json exceeds its size limit".into(),
                ));
            }
            remote.put_create(MANIFEST, bytes.into()).await?;
        }
    }
    let (stored, hash) = stored_manifest(remote).await?.ok_or_else(|| {
        ShipError::Config("the ship target needs shard 0's cluster.json in a fresh prefix".into())
    })?;
    if stored.cluster_id != manifest.cluster_id
        || stored.shards != manifest.shards
        || shard >= stored.shards
        || (shard == 0 && stored.pinned != manifest.pinned)
    {
        return Err(ShipError::Config(
            "another cluster owns this ship target".into(),
        ));
    }
    Ok(hash)
}

async fn begin(
    remote: &Remote,
    target: &Remote,
    data: &Path,
    manifest: &Manifest,
    shard: u32,
) -> Result<String, ShipError> {
    let hash = claim(remote, manifest, shard).await?;
    target.put_create(SHARD, UPLOADING.into()).await?;
    blobs::Shipped::reset(data)?;
    ShipState::default().save(data)?;
    Ok(hash)
}

async fn terms(remote: &Remote, shard: u32) -> Result<Vec<u64>, ShipError> {
    let (_, dirs) = remote.list(&format!("shards/{shard}")).await?;
    let mut terms: Vec<u64> = dirs
        .into_iter()
        .filter_map(|dir| {
            let term = dir.parse::<u64>().ok()?;
            (term != 0 && term.to_string() == dir).then_some(term)
        })
        .collect();
    terms.sort_unstable();
    Ok(terms)
}

#[derive(Default)]
struct Objects(Vec<[u8; 32]>);

impl Objects {
    fn add(&mut self, name: &str) {
        self.0.push(*blake3::hash(name.as_bytes()).as_bytes());
    }

    fn digest(mut self) -> String {
        self.0.sort_unstable();
        blake3::hash(self.0.as_flattened()).to_string()
    }

    async fn stored(remote: &Remote) -> Result<String, ShipError> {
        let mut names = Self::default();
        remote
            .list_each("", |name| {
                if name != HEAD {
                    names.add(name);
                }
                Ok(())
            })
            .await?;
        Ok(names.digest())
    }

    fn required(
        data: &Path,
        state: &ShipState,
        local: &[(PathBuf, snapshots::Manifest)],
        starts: &[Lsn],
        through: Lsn,
    ) -> Result<(Lsn, String), ShipError> {
        let mut names = Self::default();
        names.add(SHARD);
        let Some(&first) = starts.first().filter(|&&s| s <= through) else {
            return Err(ShipError::LogShort(
                "no committed segment to publish".into(),
            ));
        };
        for (i, &start) in starts.iter().enumerate() {
            if start > through {
                break;
            }
            let closed = starts
                .get(i + 1)
                .is_some_and(|&n| n <= through.saturating_add(1));
            if !state.segments.contains(&start)
                && (closed || state.active.map(|a| a.0) != Some(start))
            {
                return Err(ShipError::LogShort(
                    "a committed segment was not shipped".into(),
                ));
            }
            names.add(&format!(
                "main/segments/{}.zst",
                kronik_log::segment_name(start)
            ));
        }
        if state
            .snapshots
            .range(first.saturating_sub(1)..=through)
            .next()
            .is_none()
        {
            return Err(ShipError::NoSnapshot(
                "no snapshot covers the retained log".into(),
            ));
        }
        for (_, m) in local {
            if !state.snapshots.contains(&m.lsn) || m.lsn > through {
                return Err(ShipError::NoSnapshot(
                    "a retained snapshot was not shipped".into(),
                ));
            }
            let base = format!("main/snapshots/{:020}", m.lsn);
            names.add(&format!("{base}/manifest.json"));
            for f in &m.files {
                names.add(Key::from(format!("{base}/{}.zst", f.path)).as_ref());
            }
        }
        for name in &state.code {
            names.add(&format!("code/{name}.zst"));
        }
        for name in crate::shipped_blob_names(data)? {
            let id = kronik_blob::BlobId::from_file_name(&name)
                .ok_or_else(|| ShipError::Config("invalid shipped blob name".into()))?;
            names.add(&blobs::remote_name(&id));
        }
        Ok((first, names.digest()))
    }
}

async fn check_shard(
    remote: &Remote,
    manifest: &str,
    now_ms: u64,
    coverage: &mut Coverage,
) -> Result<Option<&'static str>, ShipError> {
    let shard = coverage.shard;
    for term in terms(remote, shard).await?.into_iter().rev() {
        let target = shard_remote(remote, shard, term);
        let bucket = Bucket::Remote(&target);
        let Some(bytes) = bucket.get(HEAD, 4096).await? else {
            if bucket.get(SHARD, 64).await?.as_deref() == Some(UPLOADING) {
                continue;
            }
            coverage.term = term;
            return Ok(Some("missing shard head"));
        };
        coverage.term = term;
        let Ok(head) = serde_json::from_slice::<Head>(&bytes) else {
            return Ok(Some("invalid shard head"));
        };
        if head.manifest != manifest
            || head.shard != shard
            || head.term != term
            || head.first_lsn == 0
            || head.first_lsn > head.shipped_lsn
            || head.keystore.is_some() != (shard == 0)
            || (head.wrapped && shard != 0)
        {
            return Ok(Some("shard head does not match the cluster publication"));
        }
        coverage.first_lsn = head.first_lsn;
        coverage.shipped_lsn = head.shipped_lsn;
        coverage.age_ms = now_ms.saturating_sub(head.wall_ms);
        if let Some(name) = head.keystore {
            let newest = remote
                .list("keystore")
                .await?
                .0
                .iter()
                .filter_map(|n| n.strip_suffix(".bin")?.parse::<u64>().ok())
                .max();
            if newest != Some(name) || !remote.exists(&format!("keystore/{name}.bin")).await? {
                return Ok(Some("missing keystore backup"));
            }
            if head.wrapped
                && (!remote.exists("wrapped/current.wrapped").await?
                    || !remote.exists(&format!("keystore/{name}.wrapped")).await?)
            {
                return Ok(Some("missing wrapped key"));
            }
        }
        if Objects::stored(&target).await? != head.objects {
            return Ok(Some("missing or unexpected shard objects"));
        }
        return Ok(None);
    }
    Ok(Some("no published shard head"))
}

pub async fn inspect(remote: &Remote, now_ms: u64) -> Result<Option<Inventory>, ShipError> {
    let Some((manifest, hash)) = stored_manifest(remote).await? else {
        return Ok(None);
    };
    let hash = hash.as_str();
    let shards = stream::iter(0..manifest.shards)
        .map(|shard| async move {
            let mut coverage = Coverage {
                shard,
                term: 0,
                first_lsn: 0,
                shipped_lsn: 0,
                age_ms: 0,
                error: None,
            };
            coverage.error = match check_shard(remote, hash, now_ms, &mut coverage).await {
                Ok(reason) => reason.map(str::to_owned),
                Err(error) => Some(error.code().to_owned()),
            };
            coverage
        })
        .buffered(32)
        .collect()
        .await;
    Ok(Some(Inventory { manifest, shards }))
}

pub(super) struct Leader {
    env: Env,
    remote: Remote,
    target: Remote,
    pub(super) member: PathBuf,
    data: PathBuf,
    manifest: String,
    shard: u32,
    term: u64,
    node: Weak<Node>,
    published: bool,
}

impl Leader {
    pub(super) fn live(&self) -> Result<Arc<Node>, ShipError> {
        self.node
            .upgrade()
            .filter(|n| n.fatal().is_none())
            .ok_or_else(|| io::Error::other("the shipping leader stopped").into())
    }

    async fn round(&mut self) -> Result<(), ShipError> {
        let mut state = ShipState::load(&self.data)?;
        if state.snapshots.is_empty() {
            self.live()?
                .ensure_shipping_snapshot()
                .await
                .map_err(|e| ShipError::NoSnapshot(e.message))?;
        }
        crate::ship_round(
            &self.env,
            &self.target,
            &self.data,
            "main",
            &mut state,
            Source::Cluster(self),
            &|_| Ok(()),
        )
        .await?;
        self.published = true;
        Ok(())
    }

    async fn keys(&self, state: &mut ShipState) -> Result<(), ShipError> {
        let live = self.live()?;
        let source = live
            .key_source()
            .cloned()
            .ok_or_else(|| ShipError::Config("the leader has no loaded key source".into()))?;
        let keystore = live
            .sealer()
            .keystore()
            .cloned()
            .ok_or_else(|| ShipError::Config("the leader has no keystore".into()))?;
        drop(live);
        crate::backup_keystore(
            &self.env,
            &self.remote,
            &self.data,
            state,
            self.env.clock.wall_ms(),
            Duration::from_millis(kronik_sched::keystore_retention_ms(&self.data)),
            self.env.random_bytes().map_err(io::Error::from)?,
            &source,
            &keystore,
        )
        .await?;
        Ok(())
    }

    pub(super) async fn publish(
        &self,
        state: &mut ShipState,
        local: &[(PathBuf, snapshots::Manifest)],
        starts: &[Lsn],
        through: Lsn,
        sampled_ms: u64,
    ) -> Result<(), ShipError> {
        let (first_lsn, objects) = Objects::required(&self.data, state, local, starts, through)?;
        let terms = terms(&self.remote, self.shard).await?;
        if terms.last().is_some_and(|&t| t > self.term) {
            return Err(ShipError::Config(
                "a newer term is shipping this shard".into(),
            ));
        }
        if self.shard == 0 {
            self.keys(state).await?;
        }
        let head = Head {
            manifest: self.manifest.clone(),
            shard: self.shard,
            term: self.term,
            first_lsn,
            shipped_lsn: through,
            wall_ms: sampled_ms,
            objects,
            keystore: state.keystore_name,
            wrapped: state.wrapped_hash.is_some(),
        };
        self.live()?;
        if !self.published {
            self.target.put(SHARD, PUBLISHED.to_vec()).await?;
        }
        self.target
            .put(HEAD, serde_json::to_vec(&head).map_err(io::Error::from)?)
            .await?;
        self.live()?
            .ship_hold()
            .set(state.through(&self.data, "main")?, sampled_ms);
        for term in terms.into_iter().filter(|&t| t < self.term) {
            let base = format!("shards/{}/{term}", self.shard);
            self.remote.delete_tree(&self.env, &base).await?;
        }
        Ok(())
    }
}

pub async fn ship_loop(
    env: Env,
    remote: Remote,
    data: PathBuf,
    manifest: Manifest,
    shard: u32,
    term: u64,
    node: Weak<Node>,
) {
    let Some(live) = node.upgrade() else { return };
    if live.shard() != shard || term == 0 {
        tracing::error!(shard, term, "invalid leader for shard backup");
        return;
    }
    live.ship_hold().set(0, env.clock.wall_ms());
    drop(live);
    let local = if shard == 0 {
        data.clone()
    } else {
        data.join("shards").join(shard.to_string())
    };
    let target = shard_remote(&remote, shard, term);
    let manifest = loop {
        if node.upgrade().is_none_or(|n| n.fatal().is_some()) {
            return;
        }
        match begin(&remote, &target, &local, &manifest, shard).await {
            Ok(hash) => break hash,
            Err(error) => tracing::warn!(
                shard,
                term,
                code = error.code(),
                "cannot start shard backup"
            ),
        }
        env.clock.sleep(SHIP_INTERVAL).await;
    };
    let mut leader = Leader {
        env,
        remote,
        target,
        member: data,
        data: local,
        manifest,
        shard,
        term,
        node,
        published: false,
    };
    while leader.live().is_ok() {
        if let Err(error) = leader.round().await {
            tracing::warn!(
                shard,
                term,
                code = error.code(),
                "shard backup failed; retrying next round"
            );
        }
        leader.env.clock.sleep(SHIP_INTERVAL).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn manifest() -> Manifest {
        Manifest {
            version: 1,
            cluster_id: "01ab".into(),
            shards: 2,
            pinned: vec!["counter/a".into()],
        }
    }

    #[tokio::test]
    async fn a_v1_prefix_keeps_its_shard_map_and_pinned_actors() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::open(&format!("file://{}", dir.path().display()), None).unwrap();
        let bytes = include_bytes!("../tests/fixtures/cluster-v1.json");
        remote.put(MANIFEST, bytes.to_vec()).await.unwrap();
        let set = inspect(&remote, 0).await.unwrap().unwrap();
        assert_eq!(set.manifest, manifest());
        assert_eq!(
            claim(&remote, &manifest(), 0).await.unwrap(),
            blake3::hash(bytes).to_string()
        );
        assert!(!set.complete());
    }

    #[tokio::test]
    async fn only_shard_zero_can_claim_a_fresh_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::open(&format!("file://{}", dir.path().display()), None).unwrap();
        let mut other = manifest();
        other.pinned.clear();
        assert!(claim(&remote, &other, 1).await.is_err());
        assert!(!remote.exists(MANIFEST).await.unwrap());
        remote.put("main/segments/one", vec![1]).await.unwrap();
        assert!(claim(&remote, &manifest(), 0).await.is_err());
        assert!(inspect(&remote, 0).await.unwrap().is_none());
        std::fs::remove_dir_all(dir.path().join("main")).unwrap();
        let hash = claim(&remote, &manifest(), 0).await.unwrap();
        assert_eq!(claim(&remote, &other, 1).await.unwrap(), hash);
        assert!(claim(&remote, &other, 0).await.is_err());
        other.cluster_id = "02cd".into();
        assert!(claim(&remote, &other, 1).await.is_err());
        assert!(require_single(&remote).await.is_err());
    }

    async fn publish(env: &Env, remote: &Remote, member: &Path, shard: u32) -> (Arc<Node>, Leader) {
        let data = if shard == 0 {
            member.to_owned()
        } else {
            member.join("shards").join(shard.to_string())
        };
        let node = kronik_sched::start_local(env.clone(), &data, Default::default())
            .await
            .unwrap();
        let target = shard_remote(remote, shard, 2);
        let hash = begin(remote, &target, &data, &manifest(), shard)
            .await
            .unwrap();
        let mut leader = Leader {
            env: env.clone(),
            remote: remote.clone(),
            target,
            member: member.to_owned(),
            data,
            manifest: hash,
            shard,
            term: 2,
            node: Arc::downgrade(&node),
            published: false,
        };
        leader.round().await.unwrap();
        (node, leader)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_interrupted_active_segment_upload_preserves_the_published_prefix() {
        let env = Env::real(tokio::runtime::Handle::current());
        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("member");
        let remote =
            Remote::open(&format!("file://{}/bucket", dir.path().display()), None).unwrap();
        let (node, mut leader) = publish(&env, &remote, &member, 0).await;
        publish(&env, &remote, &member, 1).await;
        let before = node.committed_head();
        let segment = format!("main/segments/{}.zst", kronik_log::segment_name(1));
        let original = leader.target.get(&segment).await.unwrap();
        let after = node
            .record_audit_event_authorized(
                "test.note",
                "next",
                Default::default(),
                Default::default(),
                node.local_operator_authority().unwrap(),
            )
            .await
            .unwrap();
        assert!(after > before);
        let fault = crate::ship_round(
            &env,
            &leader.target,
            &leader.data,
            "main",
            &mut ShipState::load(&leader.data).unwrap(),
            Source::Cluster(&leader),
            &|step| match step {
                "segment" => Err(io::Error::other("interrupted")),
                _ => Ok(()),
            },
        )
        .await;
        assert!(matches!(fault, Err(ShipError::Io(e)) if e.to_string() == "interrupted"));
        let inventory = inspect(&remote, 0).await.unwrap().unwrap();
        assert!(inventory.complete());
        let head = &inventory.shards[0];
        assert_eq!(head.shipped_lsn, before);
        let keys = crate::root_phase(
            &remote,
            &member,
            &env,
            &Default::default(),
            crate::KeystoreMode::Require,
        )
        .await
        .unwrap();
        let stage = crate::recovery::Stage {
            remote: &remote,
            destination: dir.path(),
            env: &env,
            keys: &keys,
        };
        let data = dir.path().join("before");
        let report = stage.restore_shard(&data, head, before).await.unwrap();
        assert_eq!(report.log_last_lsn, before);
        let log = data
            .join("branches/main/log")
            .join(kronik_log::segment_name(1));
        let prefix = zstd::decode_all(original.as_slice()).unwrap();
        assert_eq!(std::fs::read(log).unwrap(), prefix);

        let mut image =
            zstd::decode_all(leader.target.get(&segment).await.unwrap().as_slice()).unwrap();
        assert!(image.len() > prefix.len());
        image.pop();
        leader
            .target
            .put(&segment, crate::compress(&image).unwrap())
            .await
            .unwrap();
        let bad = dir.path().join("bad");
        assert!(matches!(
            stage.restore_shard(&bad, head, before).await,
            Err(ShipError::Damaged(_))
        ));
        let mut erased = prefix;
        let erase = kronik_proto::Record::Erasure(kronik_proto::log::v1::Erasure {
            epoch: 1,
            subject: "user:1".into(),
            key_version: 1,
            ..Default::default()
        });
        kronik_log::encode_entry(before + 1, &erase, &mut erased);
        leader
            .target
            .put(&segment, crate::compress(&erased).unwrap())
            .await
            .unwrap();
        let error = stage.restore_shard(&bad, head, before).await.unwrap_err();
        assert!(error.to_string().contains("erasure"), "{error}");

        leader.round().await.unwrap();
        let inventory = inspect(&remote, 0).await.unwrap().unwrap();
        let head = &inventory.shards[0];
        assert_eq!(head.shipped_lsn, after);
        let report = stage
            .restore_shard(&dir.path().join("after"), head, after)
            .await
            .unwrap();
        assert_eq!(report.log_last_lsn, after);
        leader.target.put(&segment, original).await.unwrap();
        assert!(matches!(
            stage.restore_shard(&bad, head, after).await,
            Err(ShipError::LogShort(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_leaders_publish_and_inventory_requires_the_newest_term_and_keys() {
        let env = Env::real(tokio::runtime::Handle::current());
        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("member");
        let remote =
            Remote::open(&format!("file://{}/bucket", dir.path().display()), None).unwrap();
        for shard in 0..2 {
            let (node, mut leader) = publish(&env, &remote, &member, shard).await;
            let head: Head =
                serde_json::from_slice(&leader.target.get(HEAD).await.unwrap()).unwrap();
            let inventory = inspect(&remote, head.wall_ms + 50).await.unwrap().unwrap();
            let current = &inventory.shards[shard as usize];
            assert_eq!(current.error, None);
            assert_eq!(current.shipped_lsn, node.committed_head());
            assert_eq!(current.first_lsn, 1);
            assert_eq!(current.age_ms, 50);
            assert_eq!(inventory.complete(), shard == 1);
            assert!(inspect(&leader.target, 0).await.is_err());
            if shard == 1 {
                leader.term = 3;
                leader.target = shard_remote(&remote, shard, leader.term);
                leader.published = false;
                begin(&remote, &leader.target, &leader.data, &manifest(), shard)
                    .await
                    .unwrap();
                leader.round().await.unwrap();
                assert_eq!(terms(&remote, shard).await.unwrap(), [3]);
            }
        }
        let next = shard_remote(&remote, 1, 10);
        next.put(SHARD, UPLOADING.to_vec()).await.unwrap();
        assert!(inspect(&remote, 0).await.unwrap().unwrap().complete());
        next.put(SHARD, PUBLISHED.to_vec()).await.unwrap();
        let lost = inspect(&remote, 0).await.unwrap().unwrap();
        assert!(!lost.complete());
        assert_eq!(lost.shards[1].term, 10);
        assert!(inspect(&next, 0).await.is_err());
        remote.delete_tree(&env, "shards/1/10").await.unwrap();
        let target = shard_remote(&remote, 1, 3);
        let snapshots = target.list("main/snapshots").await.unwrap().1;
        target
            .delete_object(&format!("main/snapshots/{}/state.db.zst", snapshots[0]))
            .await
            .unwrap();
        remote.delete_tree(&env, "keystore").await.unwrap();
        let damaged = inspect(&remote, 0).await.unwrap().unwrap();
        assert_eq!(
            damaged.shards[0].error.as_deref(),
            Some("missing keystore backup")
        );
        assert_eq!(
            damaged.shards[1].error.as_deref(),
            Some("missing or unexpected shard objects")
        );
        remote.delete_object(MANIFEST).await.unwrap();
        assert!(inspect(&remote, 0).await.is_err());
    }
}
