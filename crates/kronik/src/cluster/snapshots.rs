//! Snapshots between the members of a cluster (M16, #1072, ADR 0179).
//!
//! Each shard's leader takes the shard's snapshots and deletes its log past
//! retention. A follower asks it for both, every [`EVERY`]: it copies the
//! snapshots that a start within the retained history can need
//! ([`kronik_sched::snapshots::copied_snapshots`]), checked file by file as
//! `kronik restore` checks a downloaded one, and then deletes the segments
//! of its log that the leader has deleted. A member that was away past
//! retention lacks entries that the leader no longer has: it copies a
//! snapshot, and what goes with it, and its log goes on after it
//! ([`Member::install`]).

use std::collections::{BTreeSet, HashMap};
use std::os::unix::fs::FileExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use bytes::Bytes;
use kronik_cluster::member::Member;
use kronik_cluster::raft::{Base, Membership};
use kronik_cluster::transport;
use kronik_core::ids::Lsn;
use kronik_proto::log::v1 as pb;
use kronik_sched::secrets::coverage;
use kronik_sched::snapshots::{self, Manifest, SnapshotFile, SnapshotPoint, StorageConfig};
use prost::Message as _;

use super::{Ctx, Running, blobs, locked, shard_dir};

/// How often a follower asks a shard's leader for its snapshots.
const EVERY: Duration = Duration::from_secs(15);
pub(super) const BRANCH: &str = "main";

/// What a shard's node here holds while it runs: the shard's files, which
/// the copying follows, and its state ([`super::Prerequisites`]).
pub(super) type Files = [tokio::sync::OwnedMutexGuard<()>; 2];

/// A shard's snapshots, and those among them that followers choose from.
type Window = (BTreeSet<Lsn>, Vec<SnapshotPoint>);

/// Each shard's [`Window`]: worked out from the manifests when a snapshot is
/// taken or deleted, not for each follower's request.
#[derive(Default)]
pub(super) struct Windows(std::sync::Mutex<HashMap<u32, Window>>);

/// A leader's answer to `/snapshots/<shard>`.
#[derive(Clone, PartialEq, prost::Message)]
struct Listing {
    /// Where the leader's log starts: after entry `base_index`.
    #[prost(uint64, tag = "1")]
    base_index: u64,
    #[prost(uint64, tag = "2")]
    base_term: u64,
    #[prost(uint64, repeated, tag = "3")]
    voters: Vec<u64>,
    #[prost(uint64, repeated, tag = "4")]
    learners: Vec<u64>,
    /// The snapshots a follower chooses its copies from, oldest first, and
    /// how far apart ([`snapshots::copied_snapshots`]).
    #[prost(message, repeated, tag = "5")]
    snapshots: Vec<Point>,
    #[prost(uint64, tag = "6")]
    step_ms: u64,
    /// Shard 0's: the cluster's members and configuration
    /// ([`Member::book`]).
    #[prost(bytes = "bytes", tag = "7")]
    book: Bytes,
    /// Shard 0's: how far the leader has certified its secret inventory
    /// (`secret-coverage.json`), empty when it has not.
    #[prost(bytes = "bytes", tag = "8")]
    coverage: Bytes,
}

/// A [`SnapshotPoint`].
#[derive(Clone, Copy, PartialEq, prost::Message)]
struct Point {
    #[prost(uint64, tag = "1")]
    lsn: u64,
    #[prost(uint64, tag = "2")]
    logical_time_ms: u64,
}

/// `/snapshot`: a part of one file of a leader's snapshot.
#[derive(Clone, PartialEq, prost::Message)]
struct FileRequest {
    #[prost(uint32, tag = "1")]
    shard: u32,
    #[prost(uint64, tag = "2")]
    lsn: u64,
    #[prost(string, tag = "3")]
    path: String,
    #[prost(uint64, tag = "4")]
    offset: u64,
}

/// The directory of shard `s`, 0 or above, in a member's data directory.
pub(super) fn data_of(data: &Path, s: u32) -> PathBuf {
    if s == 0 {
        data.to_owned()
    } else {
        shard_dir(data, s)
    }
}

/// `/snapshots/<shard>`, on the shard's leader: from its node, or from its
/// files with `retention`'s settings while its node does not run. The node
/// starts once the first entry of the leader's term commits, which can wait
/// for a voter that needs one of these snapshots (#2406).
pub(super) async fn serve_list(
    member: &Member,
    running: &Running,
    windows: &Windows,
    data: &Path,
    retention: Option<&StorageConfig>,
    shard: &str,
) -> anyhow::Result<(u16, Bytes)> {
    let shard: u32 = shard.parse().context("shard")?;
    let Some(node) = running.node(shard) else {
        let Some(retention) = retention.filter(|_| leads(member, shard)) else {
            return Ok((503, Bytes::from_static(b"not the shard's leader")));
        };
        let storage = StorageConfig {
            data_dir: data_of(data, shard),
            ..retention.clone()
        };
        let first = snapshots::log_first_in(&storage.data_dir, BRANCH)?;
        let base = member
            .trim(shard, first)
            .await
            .map_err(anyhow::Error::msg)?;
        let window = snapshots::window_at_rest(&storage, BRANCH)?;
        return listing(member, shard, &storage, base, window).await;
    };
    let storage = node.storage_config().context("no snapshots")?;
    // The log's start before the snapshots: a pass in between leaves an
    // answer that keeps more of the log.
    let first = node.log_first(storage)?;
    let base = member
        .trim(shard, first)
        .await
        .map_err(anyhow::Error::msg)?;
    let all = snapshots::complete(&storage.data_dir, BRANCH);
    let known = locked(&windows.0)
        .get(&shard)
        .filter(|(a, _)| *a == all)
        .map(|(_, window)| window.clone());
    let window = match known {
        Some(window) => window,
        None => {
            let window = node.window_snapshots()?;
            locked(&windows.0).insert(shard, (all, window.clone()));
            window
        }
    };
    listing(member, shard, storage, base, window).await
}

/// Whether this member leads `shard`, its node running or not.
fn leads(member: &Member, shard: u32) -> bool {
    member.group(shard).is_some_and(|g| g.status().leads())
}

/// The answer to `/snapshots/<shard>` of a leader whose log starts after
/// `base` and whose followers choose from `window`.
async fn listing(
    member: &Member,
    shard: u32,
    storage: &StorageConfig,
    base: Base,
    window: Vec<SnapshotPoint>,
) -> anyhow::Result<(u16, Bytes)> {
    let coverage = match shard {
        0 => std::fs::read(storage.data_dir.join(coverage::FILE)).unwrap_or_default(),
        _ => Vec::new(),
    };
    let listing = Listing {
        base_index: base.index,
        base_term: base.term,
        voters: base.membership.voters.into_iter().collect(),
        learners: base.membership.learners.into_iter().collect(),
        snapshots: window
            .into_iter()
            .map(|p| Point {
                lsn: p.lsn,
                logical_time_ms: p.logical_time_ms,
            })
            .collect(),
        step_ms: snapshots::thinning_step(storage),
        book: match shard {
            0 => Bytes::from(member.book().await),
            _ => Bytes::new(),
        },
        coverage: Bytes::from(coverage),
    };
    Ok((200, Bytes::from(listing.encode_to_vec())))
}

/// `/snapshot`: up to [`blobs::CHUNK`] bytes of a file of one of the
/// shard's snapshots, on its leader, its node running or not; 404 when
/// there is none. Fewer bytes end the file.
pub(super) fn serve_file(
    member: &Member,
    data: &Path,
    running: &Running,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    let r = FileRequest::decode(body).context("snapshot")?;
    let path = Path::new(&r.path);
    if !path.components().all(|c| matches!(c, Component::Normal(_))) {
        return Ok((400, Bytes::new()));
    }
    if running.node(r.shard).is_none() && !leads(member, r.shard) {
        return Ok((503, Bytes::from_static(b"not the shard's leader")));
    }
    let dir = snapshots::snapshots_dir(&data_of(data, r.shard), BRANCH);
    blobs::chunk_of(&dir.join(format!("{:020}", r.lsn)).join(path), r.offset)
}

/// A file of a leader's snapshot, part by part: what `get` answers from an
/// offset on.
struct Reader<G>(G);

impl<G, F> Reader<G>
where
    G: Fn(String, u64) -> F,
    F: Future<Output = Result<(u16, Bytes), String>>,
{
    /// Hands the parts of `path` to `take`, in order, up to `most` bytes.
    async fn read(
        &self,
        path: &str,
        most: u64,
        mut take: impl FnMut(&[u8], u64) -> std::io::Result<()>,
    ) -> Result<(), String> {
        let mut at = 0;
        loop {
            let (status, part) = (self.0)(path.to_owned(), at).await?;
            if status != 200 {
                return Err(format!("{path}: the leader answered {status}"));
            }
            take(&part, at).map_err(|e| format!("{path}: {e}"))?;
            at += part.len() as u64;
            if at > most {
                return Err(format!("{path} is longer than {most} bytes"));
            }
            if (part.len() as u64) < blobs::CHUNK {
                return Ok(());
            }
        }
    }

    /// Fetches `file` to `dest` and checks it against the manifest, as a
    /// restore does.
    async fn fetch(&self, file: &SnapshotFile, dest: &Path) -> Result<(), String> {
        let out = blobs::private_file(dest).map_err(|e| format!("{}: {e}", file.path))?;
        let (mut hash, mut size) = (blake3::Hasher::new(), 0);
        self.read(&file.path, file.size, |part, at| {
            hash.update(part);
            size = at + part.len() as u64;
            out.write_all_at(part, at)
        })
        .await?;
        if size != file.size || hash.finalize().to_hex().as_str() != file.blake3 {
            return Err(format!("{} does not match the manifest", file.path));
        }
        Ok(())
    }

    /// Fetches the snapshot at `lsn` into `data`, a follower's, which has
    /// `room` bytes for it, with what `beside` brings for its files before
    /// it counts as fetched.
    async fn snapshot<B>(
        &self,
        data: &Path,
        lsn: Lsn,
        room: u64,
        beside: impl FnOnce(PathBuf) -> B,
    ) -> Result<(), String>
    where
        B: Future<Output = Result<(), String>>,
    {
        let mut manifest = Vec::new();
        self.read("manifest.json", u64::MAX, |part, _| {
            manifest.extend_from_slice(part);
            Ok(())
        })
        .await?;
        let manifest: Manifest =
            serde_json::from_slice(&manifest).map_err(|e| format!("manifest.json: {e}"))?;
        if (manifest.format, manifest.lsn, manifest.branch.as_str()) != (1, lsn, BRANCH) {
            return Err(format!("manifest.json is of {}", manifest.id));
        }
        if manifest.bytes() > room {
            return Err(format!(
                "it takes {} MiB, and [log] disk_reserve leaves {} MiB",
                manifest.bytes() >> 20,
                room >> 20
            ));
        }
        let dir = snapshots::begin_fetch(data, BRANCH).map_err(|e| e.to_string())?;
        let fetched = async {
            let paths = kronik_ship::snapshot_destinations(&dir, &manifest.files)
                .map_err(|e| e.to_string())?;
            for (file, path) in manifest.files.iter().zip(&paths) {
                if let Some(above) = path.parent() {
                    std::fs::create_dir_all(above).map_err(|e| e.to_string())?;
                }
                self.fetch(file, path).await?;
            }
            beside(dir.clone()).await?;
            snapshots::finish_fetch(data, BRANCH, &dir, &manifest).map_err(|e| e.to_string())
        };
        if let Err(e) = fetched.await {
            // Not in the way of the log on a full disk until the next one.
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        tracing::info!(
            lsn,
            bytes = manifest.bytes(),
            "fetched a snapshot from the leader"
        );
        Ok(())
    }
}

impl Ctx {
    /// Waits for the copying of shard `s`'s snapshots, which ends when this
    /// member leads the shard, and takes its place: the shard's files are
    /// its node's, from its snapshots on. Those fetched are adopted first,
    /// the log having committed through `commit`.
    pub(super) async fn take_files(&self, s: u32, commit: Lsn) -> Files {
        let files = self.files[s as usize].clone().lock_owned().await;
        let data = data_of(&self.data, s);
        if let Err(e) = snapshots::adopt(&self.env, &data, BRANCH, commit).await {
            // The node starts from the state it has, or says what is missing.
            tracing::warn!(shard = s, error = %e, "a fetched snapshot is not used");
        }
        let state = self.prerequisites.followers[s as usize].state.clone();
        [files, state.lock_owned().await]
    }

    /// Follows the snapshots and the retention of shard `s`'s leader while
    /// another member is it.
    pub(super) async fn follow_snapshots(self: Arc<Self>, s: u32) {
        loop {
            tokio::time::sleep(EVERY).await;
            let Ok(_files) = self.files[s as usize].try_lock() else {
                continue;
            };
            let Some(leader) = self.member.leader_of(s) else {
                continue;
            };
            if leader.node == self.member.id {
                continue;
            }
            let copying = self.copy_snapshots(s, &leader);
            if let Some(Err(e)) = self.member.while_leads(s, leader.node, copying).await {
                tracing::warn!(shard = s, leader = leader.node, error = %e, "copying the leader's snapshots");
            }
        }
    }

    async fn fetch_part(
        channel: &transport::Channel,
        shard: u32,
        lsn: Lsn,
        path: String,
        offset: u64,
    ) -> Result<(u16, Bytes), String> {
        let request = FileRequest {
            shard,
            lsn,
            path,
            offset,
        };
        channel
            .call(
                "/snapshot",
                Bytes::from(request.encode_to_vec()),
                transport::REQUEST_TIMEOUT,
            )
            .await
            .map_err(|e| e.to_string())
    }

    async fn copy_snapshots(&self, s: u32, leader: &pb::ClusterMember) -> Result<(), String> {
        let channel = transport::Channel::new(leader.address.clone(), self.links.client_config());
        let path = format!("/snapshots/{s}");
        let (status, body) = channel
            .call(&path, Bytes::new(), transport::REQUEST_TIMEOUT)
            .await
            .map_err(|e| e.to_string())?;
        match status {
            200 => {}
            // Its node starts, or it runs a version without snapshots.
            404 | 503 => return Ok(()),
            _ => return Err(format!("the leader answered {status}")),
        }
        let listing = Listing::decode(body).map_err(|e| e.to_string())?;
        let base = Base {
            index: listing.base_index,
            term: listing.base_term,
            membership: Membership {
                voters: listing.voters.into_iter().collect(),
                learners: listing.learners.into_iter().collect(),
            },
        };
        let data = data_of(&self.data, s);
        let group = self.member.group(s).ok_or("no such shard")?;
        let p = &self.prerequisites;
        // A leader that trimmed its log less than the one before it can have
        // snapshots that this log no longer goes on after.
        let log = data.join("branches").join(BRANCH).join("log");
        let starts = kronik_log::segment_starts(&log).map_err(|e| e.to_string())?;
        let mine = starts.first().copied().unwrap_or(1);
        let kept: Vec<SnapshotPoint> = listing
            .snapshots
            .iter()
            .filter(|s| mine <= 1 || s.lsn + 1 >= mine)
            .map(|s| SnapshotPoint {
                lsn: s.lsn,
                logical_time_ms: s.logical_time_ms,
            })
            .collect();
        // A node that starts on a log without its first records needs it
        // (ADR 0164): before this one is trimmed.
        let known = data.join(coverage::FILE);
        if !listing.coverage.is_empty()
            && !std::fs::read(&known).is_ok_and(|b| b == listing.coverage)
        {
            replace_coverage(&data, &listing.coverage).map_err(|e| format!("{e:#}"))?;
        }
        let fetch = async |lsn: Lsn| {
            let reader = Reader(|path, offset| Self::fetch_part(&channel, s, lsn, path, offset));
            let beside = async |dir: PathBuf| {
                let needs = snapshots::needs(&dir).map_err(|e| e.to_string())?;
                p.followers[s as usize].snapshot(needs.erasures)?;
                p.copy_code(leader.node, needs.code).await?;
                p.followers[s as usize]
                    .copy(leader.node, blobs::metas(&needs.blobs))
                    .await
            };
            let _one = self.fetching.lock().await;
            let free = self.env.fs.available(data.clone()).await;
            let room = free
                .map_err(|e| format!("the free disk space: {e}"))?
                .saturating_sub(self.template.disk_reserve);
            reader
                .snapshot(&data, lsn, room, beside)
                .await
                .map_err(|e| format!("the snapshot at lsn {lsn}: {e}"))
        };
        let held = snapshots::held(&data, BRANCH);
        let wanted = snapshots::copied_snapshots(&kept, &held, listing.step_ms);
        // With one snapshot that the leader's log goes on after, this log
        // can start where the leader's does: the newest, the shortest replay
        // should this member lead soon.
        let mut missing: Vec<Lsn> = wanted.difference(&held).copied().collect();
        let away = group.commit() < base.index;
        if away
            && !held
                .iter()
                .any(|lsn| *lsn >= base.index && wanted.contains(lsn))
        {
            let newest = missing.pop().filter(|lsn| *lsn >= base.index);
            let newest = newest.ok_or("the leader has no snapshot that its log goes on after")?;
            tracing::info!(
                shard = s,
                commit = group.commit(),
                base = base.index,
                lsn = newest,
                "behind what the leader's log holds: fetching a snapshot"
            );
            fetch(newest).await?;
        }
        if away {
            if s == 0 {
                p.copy_keystore(leader.node).await?;
                p.copy_secrets(leader.node).await?;
                p.copy_tokens(leader.node).await?;
            }
            // Erasures can be among what the log goes on after.
            p.followers[s as usize].discard_state().await?;
            let book = Some(&listing.book[..]);
            self.member.install(s, base.clone(), book).await?;
        }
        // One that fails is asked for again; what can be deleted is, or a
        // full disk would keep the next one out too.
        let mut copied = Ok(());
        for lsn in missing {
            copied = copied.and(fetch(lsn).await);
        }
        let adopted = snapshots::adopt(&self.env, &data, BRANCH, group.commit()).await;
        // The rest goes, as it went at the leader (an erasure deletes the
        // snapshots before it, M8), and the log's start, once a snapshot
        // that the log goes on after is here.
        let here = match &adopted {
            Ok(()) => snapshots::held(&data, BRANCH),
            Err(_) => snapshots::complete(&data, BRANCH),
        };
        let here = &here & &wanted;
        let usable = |first: Lsn| first <= 1 || here.iter().any(|lsn| lsn + 1 >= first);
        if usable(mine) {
            snapshots::drop_held(&data, BRANCH, &wanted).map_err(|e| e.to_string())?;
        }
        if usable(base.index + 1) {
            self.member.trim(s, base.index + 1).await?;
        }
        copied.and(adopted)
    }
}

/// Replaces the shard's secret-coverage watermark with the leader's. Its
/// node writes the file with the service's umask, group-readable under the
/// root unit's `UMask=0007`, which `write_private` refuses to replace: a
/// member that had led the shard could copy no snapshot of it again
/// (#2406). The copy is written privately beside it and renamed over it.
fn replace_coverage(data: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let copy = data.join(format!("{}.copy", coverage::FILE));
    super::write_private(&copy, bytes)?;
    std::fs::rename(&copy, data.join(coverage::FILE))?;
    std::fs::File::open(data)?.sync_all()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// #2406: the node's own watermark, group-readable, is replaced by the
    /// leader's, which is private.
    #[test]
    fn a_group_readable_coverage_watermark_is_replaced() {
        let data = tempfile::tempdir().unwrap();
        let known = data.path().join(coverage::FILE);
        std::fs::write(&known, b"mine").unwrap();
        std::fs::set_permissions(&known, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(super::super::write_private(&known, b"leader's").is_err());
        replace_coverage(data.path(), b"leader's").unwrap();
        assert_eq!(std::fs::read(&known).unwrap(), b"leader's");
        let mode = std::fs::metadata(&known).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(data.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn a_snapshot_and_a_blob_each_use_one_private_connection_for_all_chunks() {
        use super::super::{Handler, WireMessage, blob_from, tests};
        use kronik_blob::{BlobStore, Space};
        use kronik_core::env::{BoxFuture, Env};

        struct Source(Arc<Member>, PathBuf);
        impl Handler for Source {
            fn raft(&self, _: u64, _: Vec<WireMessage>) {}
            fn call(
                &self,
                from: Option<u64>,
                path: String,
                body: Bytes,
            ) -> BoxFuture<'static, (u16, Bytes)> {
                assert_eq!(from, Some(2));
                let part = match path.strip_prefix("/blob/") {
                    Some(name) => blobs::serve(&self.1, name, &body),
                    None => {
                        assert_eq!(path, "/snapshot");
                        serve_file(&self.0, &self.1, &Running::default(), body)
                    }
                };
                Box::pin(std::future::ready(part.unwrap()))
            }
        }

        let src = tempfile::tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let data = src.path();
        let (member, _) = tests::first_member(data).await;
        let bytes = vec![7; 2 * blobs::CHUNK as usize + 1];
        snapshot(
            &snapshots::snapshots_dir(data, BRANCH),
            8,
            "state.db",
            &bytes,
        );
        let env = Env::real(tokio::runtime::Handle::current());
        let store = BlobStore::open(env, data, Default::default())
            .await
            .unwrap();
        let mut writer = store
            .writer(Space::Main, None, u64::MAX, store.leases().take("test"))
            .await
            .unwrap();
        writer.write(&bytes).await.unwrap();
        let meta = writer.finish().await.unwrap();
        store
            .ensure_durable(&Space::Main, &[meta.id])
            .await
            .unwrap();

        let source = Arc::new(Source(member, data.to_owned()));
        let (leader, links, accepted) = tests::counted_peer(source).await;
        let channel = transport::Channel::new(leader.address.clone(), links.client_config());
        let reader = Reader(|path, offset| Ctx::fetch_part(&channel, 0, 8, path, offset));
        reader
            .snapshot(dest.path(), 8, bytes.len() as u64, async |_| Ok(()))
            .await
            .unwrap();
        assert_eq!(accepted.len(), 1);
        let get = blob_from(leader.address, links.client_config());
        let part = dest.path().join("blob.part");
        assert!(
            blobs::download(|at| get(&meta, at), &meta, &part)
                .await
                .unwrap()
        );
        assert_eq!(accepted.len(), 2);
    }

    /// #2048: the answer of `/snapshots/<shard>` and the body of `/snapshot`
    /// as v0.6.5 encoded them.
    #[test]
    fn reads_the_v0_6_5_snapshot_messages() {
        use super::super::tests::released;
        released(
            "snapshot-listing",
            Listing {
                base_index: 1 << 32,
                base_term: 7,
                voters: vec![1, 2],
                learners: vec![3],
                snapshots: vec![
                    Point {
                        lsn: 100,
                        logical_time_ms: 5000,
                    },
                    Point {
                        lsn: 200,
                        logical_time_ms: 9000,
                    },
                ],
                step_ms: 60_000,
                book: Bytes::from_static(b"book"),
                coverage: Bytes::from_static(b"{}"),
            },
        );
        released(
            "snapshot-file-request",
            FileRequest {
                shard: 1,
                lsn: 200,
                path: "state.db".into(),
                offset: 65_536,
            },
        );
    }

    /// A leader's snapshot at `lsn` of one file, named `name`, in `dir`.
    fn snapshot(dir: &Path, lsn: Lsn, name: &str, bytes: &[u8]) -> PathBuf {
        let manifest = Manifest {
            format: 1,
            id: format!("{lsn}"),
            branch: BRANCH.into(),
            lsn,
            engine_version: String::new(),
            created_wall_ms: 1,
            logical_time_ms: 1,
            segments: Vec::new(),
            files: vec![SnapshotFile {
                path: name.into(),
                size: bytes.len() as u64,
                blake3: blake3::hash(bytes).to_hex().to_string(),
            }],
            state_hash: String::new(),
            reason: "manual".into(),
            blobs: Default::default(),
        };
        let dir = dir.join(format!("{lsn:020}"));
        let file = dir.join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, bytes).unwrap();
        let manifest = serde_json::to_vec(&manifest).unwrap();
        std::fs::write(dir.join("manifest.json"), manifest).unwrap();
        dir
    }

    async fn fetch(from: &Path, data: &Path, lsn: Lsn) -> Result<(), String> {
        let reader = Reader(|path: String, at| {
            let answer = blobs::chunk_of(&from.join(path), at);
            std::future::ready(answer.map_err(|e| e.to_string()))
        });
        reader.snapshot(data, lsn, 1 << 30, async |_| Ok(())).await
    }

    /// A snapshot is fetched whole, checked, and private; one that differs
    /// from its manifest, or whose manifest names files elsewhere, is not.
    #[tokio::test]
    async fn a_fetched_snapshot_is_what_its_manifest_says() {
        let (leader, member) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (leader, data) = (leader.path(), member.path());
        // Three parts, the last one empty.
        let big: Vec<u8> = (0..blobs::CHUNK * 2).map(|i| (i % 251) as u8).collect();
        let from = snapshot(leader, 7, "actors/a/b.db", &big);
        fetch(&from, data, 7).await.unwrap();
        assert_eq!(snapshots::held(data, BRANCH), BTreeSet::from([7]));
        let name = format!(".in-{:020}/actors/a/b.db", 7);
        let copy = snapshots::snapshots_dir(data, BRANCH).join(name);
        assert_eq!(std::fs::read(&copy).unwrap(), big);
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // No room, another snapshot's manifest, a longer file, a flipped
        // byte, a file that is gone, and a path out of the snapshot.
        let reader = Reader(|path: String, at| {
            let answer = blobs::chunk_of(&from.join(path), at);
            std::future::ready(answer.map_err(|e| e.to_string()))
        });
        let no_room = reader.snapshot(data, 7, big.len() as u64 - 1, async |_| Ok(()));
        let e = no_room.await.unwrap_err();
        assert!(e.contains("[log] disk_reserve leaves"), "{e}");
        let e = fetch(&from, data, 8).await.unwrap_err();
        assert!(e.contains("manifest.json is of 7"), "{e}");
        let from = snapshot(leader, 8, "state.db", &big);
        std::fs::write(from.join("state.db"), [&big[..], &[1]].concat()).unwrap();
        let e = fetch(&from, data, 8).await.unwrap_err();
        assert!(e.contains("state.db is longer"), "{e}");
        let mut other = big.clone();
        other[0] ^= 1;
        std::fs::write(from.join("state.db"), other).unwrap();
        let e = fetch(&from, data, 8).await.unwrap_err();
        assert!(e.contains("state.db does not match"), "{e}");
        std::fs::remove_file(from.join("state.db")).unwrap();
        let e = fetch(&from, data, 8).await.unwrap_err();
        assert!(e.contains("state.db: the leader answered 404"), "{e}");
        let from = snapshot(leader, 9, "../state.db", &big);
        let e = fetch(&from, data, 9).await.unwrap_err();
        assert!(e.contains("not a plain relative path"), "{e}");
        let left = std::fs::read_dir(snapshots::snapshots_dir(data, BRANCH)).unwrap();
        assert_eq!(left.count(), 1, "a failed fetch leaves nothing");
        assert_eq!(snapshots::held(data, BRANCH), BTreeSet::from([7]));
    }

    /// Only the files in a snapshot are asked for, and only the shard's
    /// leader answers, also before its node runs (#2406): the node starts
    /// once the first entry of the leader's term commits, which can wait for
    /// a voter that needs one of these snapshots. A member whose group of
    /// the shard stopped answers 503.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_leader_serves_its_snapshots_before_its_node_runs() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let (member, _) = super::super::tests::first_member(data).await;
        let (running, windows) = (Running::default(), Windows::default());
        let retention = StorageConfig::new(PathBuf::new());
        let list = || serve_list(&member, &running, &windows, data, Some(&retention), "0");
        let (status, body) = list().await.unwrap();
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let listing = Listing::decode(body).unwrap();
        assert!(listing.snapshots.is_empty(), "{listing:?}");
        assert_eq!(listing.step_ms, snapshots::thinning_step(&retention));
        snapshot(
            &snapshots::snapshots_dir(data, BRANCH),
            7,
            "state.db",
            b"state",
        );
        let asked = |path: &str| {
            let r = FileRequest {
                shard: 0,
                lsn: 7,
                path: path.into(),
                offset: 0,
            };
            let body = Bytes::from(r.encode_to_vec());
            serve_file(&member, data, &running, body).unwrap()
        };
        for path in ["../../../keys/keystore.db", "/etc/hostname", "./state.db"] {
            assert_eq!(asked(path).0, 400, "{path}");
        }
        assert_eq!(asked("state.db"), (200, Bytes::from_static(b"state")));
        let group = member.group(0).unwrap();
        group.stop();
        group.wait_for(|s| s.fatal.is_some()).await;
        assert_eq!(asked("state.db").0, 503);
        assert_eq!(list().await.unwrap().0, 503);
    }
}
