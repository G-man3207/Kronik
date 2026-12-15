//! A real follower log and blob store, with control over which probes reach
//! the three voters and when a new leader replaces an uncommitted suffix.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use crate::cluster::{Prerequisites, TokenCopy, before_write, issue, new_ca, transport};
use kronik_blob::{BlobKeys, BlobStore, KeyAccess, KeyAnswer, Space};
use kronik_cluster::group::{Group, GroupConfig, Outbox};
use kronik_cluster::raft::{Config, Envelope, Membership, Msg, Persistent};
use kronik_cluster::wire;
use kronik_log::{LogConfig, Replica};
use tokio::sync::mpsc;

use super::super::{object, serve};
use super::*;

struct Port(mpsc::UnboundedSender<(Envelope, Bytes)>);

impl Outbox for Port {
    fn send(&self, _: u32, env: Envelope, bytes: Bytes) {
        let _ = self.0.send((env, bytes));
    }

    fn recall(&self, _: u32, _: Lsn, _: Lsn) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn withdraw_timeout_now(&self, _: u32) {}
}

fn reference(meta: &BlobMeta) -> Record {
    Record::EffectResult(pb::EffectResult {
        execution_id: "0".repeat(32),
        effect: Some(pb::EffectRecord {
            kind: "http.fetch".into(),
            fingerprint: vec![7; 32],
            status: pb::EffectStatus::Ok as i32,
            grounding: pb::Grounding::Live as i32,
            blobs: vec![meta.to_pb()],
            ..Default::default()
        }),
    })
}

fn erasure() -> Record {
    Record::Erasure(pb::Erasure {
        epoch: 1,
        subject: "s".into(),
        key_version: 1,
        ..Default::default()
    })
}

struct Keys;

impl KeyAccess for Keys {
    fn identity_key(&self, _: &str, _: u32) -> KeyAnswer {
        KeyAnswer::Found([7; 32].into())
    }
    fn seal_key(&self, _: &str, _: u32) -> KeyAnswer {
        KeyAnswer::Found([8; 32].into())
    }
}

struct Voters {
    dir: tempfile::TempDir,
    env: Env,
    meta: BlobMeta,
    followers: Vec<Arc<Follower>>,
    port: Arc<Port>,
    messages: mpsc::UnboundedReceiver<(Envelope, Bytes)>,
}

impl Voters {
    /// All three have the same committed reference at LSN 1 and a copy of
    /// its sealed bytes. Voter 1 leads term 1.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let store = BlobStore::open(env.clone(), &dir.path().join("1"), Default::default())
            .await
            .unwrap();
        let keys = BlobKeys {
            subject: "s".into(),
            key_version: 1,
            identity: [7; 32].into(),
            seal: Some([8; 32].into()),
        };
        let mut writer = store
            .writer(
                Space::Main,
                Some(keys),
                u64::MAX,
                store.leases().take("test"),
            )
            .await
            .unwrap();
        writer.write(b"a private value").await.unwrap();
        let meta = writer.finish().await.unwrap();
        store
            .ensure_durable(&Space::Main, &[meta.id])
            .await
            .unwrap();
        let (tx, messages) = mpsc::unbounded_channel();
        let mut voters = Self {
            dir,
            env,
            meta,
            followers: Vec::new(),
            port: Arc::new(Port(tx)),
            messages,
        };
        for id in 1..=3 {
            let root = voters.dir.path().to_owned();
            let data = root.join(id.to_string());
            let f = Follower::new(voters.env.clone(), data.clone(), move |from| {
                let leader = root.join(from.to_string());
                Ok(Arc::new(move |m, at| {
                    let result = serve(&leader, &m.id.file_name(), &at.to_le_bytes())
                        .map_err(|e| e.to_string());
                    Box::pin(async move { result })
                }))
            });
            f.copy(1, vec![voters.meta.clone()]).await.unwrap();
            voters.followers.push(f);
            let (mut log, _) = Replica::open(&voters.env, voters.log(id)).await.unwrap();
            log.append_record(&reference(&voters.meta)).await.unwrap();
            let state = Persistent {
                term: 1,
                runs: vec![(1, 1)],
                configs: vec![(0, Membership::voters(1..=3))],
                ..Default::default()
            };
            wire::save_state(&voters.env, &data.join("raft.state"), &state)
                .await
                .unwrap();
        }
        voters
    }

    fn voter(&self, id: u64) -> &Arc<Follower> {
        &self.followers[id as usize - 1]
    }

    fn log(&self, id: u64) -> LogConfig {
        LogConfig::new(self.voter(id).data.join("branches/main/log"), BRANCH)
    }

    fn file(&self, id: u64) -> PathBuf {
        object(&self.voter(id).data.join("blobs"), &self.meta.id)
    }

    async fn read(&self, id: u64) {
        let store = BlobStore::open(self.env.clone(), &self.voter(id).data, Default::default())
            .await
            .unwrap();
        let reader = store.reader(&Space::Main, &self.meta, &Keys).await.unwrap();
        let bytes = reader.read_at(0, self.meta.size as usize).await.unwrap();
        assert_eq!(bytes.as_ref(), b"a private value");
    }

    async fn open(&self, id: u64) -> Group {
        let f = self.voter(id);
        let (ca, ca_key) = new_ca("cluster").unwrap();
        let (cert, key) = issue("cluster", &ca_key, id).unwrap();
        let identity = transport::Identity { ca, cert, key };
        let prerequisites = Arc::new(Prerequisites {
            code: f.data.join("code"),
            data: f.data.clone(),
            links: transport::Links::new(transport::client_config(&identity).unwrap()),
            keystore: Arc::default(),
            slot: Arc::default(),
            ownership: Arc::default(),
            master: Default::default(),
            env: self.env.clone(),
            keys: Default::default(),
            followers: vec![f.clone()],
            secrets: Mutex::default(),
            tokens: Arc::new(TokenCopy::new(f.data.join("keys/tokens.db"))),
            code_files: Mutex::default(),
            copies: Default::default(),
        });
        Group::open(
            &self.env,
            GroupConfig {
                id: 0,
                log: self.log(id),
                state: f.data.join("raft.state"),
                raft: Config::new(id, 42),
                committed: 1,
                deliver_from: None,
                before_write: Some(before_write(prerequisites, 0)),
                follower_log: Some(f.clone()),
                cache_bytes: 0,
            },
            self.port.clone(),
        )
        .await
        .unwrap()
    }

    async fn next(&mut self) -> (Envelope, Bytes) {
        tokio::time::timeout(Duration::from_secs(5), self.messages.recv())
            .await
            .unwrap()
            .unwrap()
    }

    async fn append(&mut self, group: &Group, prev: Lsn, commit: Lsn) -> bool {
        let mut bytes = Vec::new();
        kronik_log::encode_entry(prev + 1, &erasure(), &mut bytes);
        group.deliver(
            Envelope {
                from: 1,
                to: 2,
                term: 1,
                msg: Msg::Append {
                    prev_index: prev,
                    prev_term: 1,
                    terms: vec![1],
                    configs: vec![],
                    commit,
                    probe: 0,
                    matched: 0,
                },
            },
            Bytes::from(bytes),
        );
        let Msg::AppendReply { ok, .. } = self.next().await.0.msg else {
            panic!("expected an append reply")
        };
        ok
    }
}

#[tokio::test]
async fn a_refused_probe_leaves_the_blob_on_the_next_leader() {
    let mut v = Voters::new().await;
    let (b, c) = (v.open(2).await, v.open(3).await);
    let (mut a, _) = Replica::open(&v.env, v.log(1)).await.unwrap();
    a.append_record(&Record::ClusterTerm(pb::ClusterTerm {
        term: 1,
        leader: 1,
        wall_time_ms: 0,
    }))
    .await
    .unwrap();
    a.append_record(&erasure()).await.unwrap();
    assert!(!v.append(&b, 2, 1).await);
    assert!(v.file(2).exists());
    assert!(!locked(&v.voter(2).erased).covers(&v.meta));
    // No corrected append from 1. Voter 2 campaigns and wins with 3.
    drop(a);
    for _ in 0..20 {
        b.tick();
    }
    loop {
        let (env, bytes) = v.next().await;
        if env.to == 3 {
            c.deliver(env, bytes);
        } else if env.to == 2 {
            let elected = matches!(env.msg, Msg::AppendReply { ok: true, .. });
            b.deliver(env, bytes);
            if elected {
                break;
            }
        }
    }
    tokio::time::timeout(Duration::from_secs(5), b.wait_for(|s| s.ready))
        .await
        .unwrap();
    v.read(2).await;
    b.stop();
    c.stop();
}

#[tokio::test]
async fn replacing_a_durable_erasure_repairs_a_reference_in_the_retained_prefix() {
    let mut v = Voters::new().await;
    let b = v.open(2).await;
    assert!(v.append(&b, 1, 1).await);
    assert!(!v.file(2).exists());
    assert!(locked(&v.voter(2).erased).covers(&v.meta));
    b.deliver(
        Envelope {
            from: 3,
            to: 2,
            term: 2,
            msg: Msg::Heartbeat {
                commit: 1,
                commit_term: 1,
            },
        },
        Bytes::new(),
    );
    assert!(matches!(v.next().await.0.msg, Msg::HeartbeatReply));
    let mut bytes = Vec::new();
    kronik_log::encode_entry(
        2,
        &Record::ClusterTerm(pb::ClusterTerm {
            term: 2,
            leader: 3,
            wall_time_ms: 0,
        }),
        &mut bytes,
    );
    b.deliver(
        Envelope {
            from: 3,
            to: 2,
            term: 2,
            msg: Msg::Append {
                prev_index: 1,
                prev_term: 1,
                terms: vec![2],
                configs: vec![],
                commit: 2,
                probe: 0,
                matched: 1,
            },
        },
        Bytes::from(bytes),
    );
    assert!(matches!(
        v.next().await.0.msg,
        Msg::AppendReply { ok: true, .. }
    ));
    v.read(2).await;
    assert!(!locked(&v.voter(2).erased).covers(&v.meta));
    b.stop();
}

#[tokio::test]
async fn recovery_finishes_a_delete_only_if_the_erasure_survived() {
    for truncated in [false, true] {
        let v = Voters::new().await;
        let (mut log, _) = Replica::open(&v.env, v.log(2)).await.unwrap();
        log.append_record(&erasure()).await.unwrap();
        if truncated {
            log.truncate(2).await.unwrap();
        }
        drop(log); // crash after the fsync, before the hook
        assert!(v.file(2).exists());
        let tmp = v.voter(2).data.join("blobs/tmp");
        let staged = tmp.join("repair.cluster.part");
        std::fs::copy(v.file(2), &staged).unwrap();
        let group = v.open(2).await;
        assert!(!staged.exists());
        assert_eq!(v.file(2).exists(), truncated);
        v.voter(2).copy(1, vec![v.meta.clone()]).await.unwrap();
        assert_eq!(v.file(2).exists(), truncated);
        group.stop();
    }
}

#[tokio::test]
async fn a_committed_erasure_blocks_later_copies() {
    let mut v = Voters::new().await;
    let b = v.open(2).await;
    assert!(v.append(&b, 1, 2).await);
    assert!(!v.file(2).exists());
    v.voter(2).copy(1, vec![v.meta.clone()]).await.unwrap();
    assert!(!v.file(2).exists());
    b.stop();
}

#[tokio::test]
async fn dropping_a_prepared_repair_keeps_the_erasure_and_discards_the_download() {
    let mut v = Voters::new().await;
    let b = v.open(2).await;
    assert!(v.append(&b, 1, 1).await);
    let mut bytes = Vec::new();
    // The append also repeats the matching first entry.
    kronik_log::encode_entry(1, &reference(&v.meta), &mut bytes);
    kronik_log::encode_entry(2, &reference(&v.meta), &mut bytes);
    let repair = v
        .voter(2)
        .clone()
        .prepare_truncate(3, 2, Some((1, bytes.into())))
        .await
        .unwrap()
        .unwrap();
    let tmp = v.voter(2).data.join("blobs/tmp");
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 1);
    assert!(!v.file(2).exists());
    drop(repair);
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
    assert!(locked(&v.voter(2).erased).covers(&v.meta));
    b.stop();
}

#[test]
fn a_cut_keeps_earlier_versions_and_snapshot_erasures() {
    let mut known = Erased::default();
    known.snapshot.insert("a".into(), 1);
    known.log.insert(2, ("b".into(), 2));
    known.log.insert(3, ("a".into(), 3));
    known.log.insert(4, ("b".into(), 4));
    known.log.insert(5, ("c".into(), 5));
    assert_eq!(
        known.prefix(3),
        HashMap::from([("a".into(), 1), ("b".into(), 2)])
    );
}
