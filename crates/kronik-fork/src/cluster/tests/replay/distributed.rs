use super::*;
use crate::replay::Progress;
use crate::replay::cluster::distributed::{Pool, Purpose, Work};
use kronik_blob::{BlobStore, StoreConfig};
use kronik_core::authority::{AuthLease, Authority, Principal};
use kronik_core::env::BoxFuture;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use tokio::sync::{Barrier, Notify, mpsc, oneshot};

struct Operator {
    principal: Principal,
    revoked: Mutex<bool>,
    changed: Arc<Notify>,
}

fn operator(principal: Principal) -> (AuthLease, Arc<Operator>) {
    let lease = Arc::new(Operator {
        principal,
        revoked: Mutex::new(false),
        changed: Arc::new(Notify::new()),
    });
    (lease.clone(), lease)
}

impl Operator {
    fn revoke(&self) {
        *self.revoked.lock().unwrap() = true;
        self.changed.notify_waiters();
    }
}

impl Authority for Operator {
    fn principal(&self) -> Option<Principal> {
        Some(self.principal.clone())
    }

    fn check(&self) -> Result<(), ApiError> {
        self.admit(&mut || Ok(()))
    }

    fn cancelled(&self) -> BoxFuture<'static, ()> {
        let changed = self.changed.clone().notified_owned();
        if self.check().is_err() {
            Box::pin(std::future::ready(()))
        } else {
            Box::pin(changed)
        }
    }

    fn admit(&self, effect: &mut dyn FnMut() -> Result<(), ApiError>) -> Result<(), ApiError> {
        let revoked = self.revoked.lock().unwrap();
        if *revoked {
            Err(ApiError::new(ErrorCode::Unauthenticated, "revoked"))
        } else {
            effect()
        }
    }
}

fn pool<'a>(h: &'a History, members: &'a [u64], authority: &'a AuthLease) -> Pool<'a> {
    Pool {
        env: &h.env,
        leader: 1,
        term: 7,
        members,
        authority,
        current: &|| true,
    }
}

async fn execute(
    h: &History,
    code: &CodeStore,
    pool: &Pool<'_>,
    member: u64,
    body: Vec<u8>,
) -> Result<Vec<u8>, ReplayError> {
    let work = Work::decode(&body)?;
    assert_eq!(work.member(), member);
    assert_eq!(work.purpose(), Purpose::Replay);
    assert_eq!((work.leader(), work.term()), (pool.leader, pool.term));
    assert_eq!(work.no_pii(), h.privacy.no_pii);
    work.execute(
        &h.source(&|s| Some(h.heads[s as usize])),
        code,
        None,
        |_| None,
        pool.authority,
    )
    .await
}

pub(super) fn continuous(actual: &[ShardResult], expected: &[ShardResult]) {
    assert_eq!(actual.len(), expected.len());
    for (a, b) in actual.iter().zip(expected) {
        assert_eq!(a.shard, b.shard);
        assert_eq!(a.index.fork_lsn, b.index.fork_lsn);
        assert_eq!(a.index.to_lsn, b.index.to_lsn);
        assert_eq!(a.skipped, b.skipped);
        assert_eq!(a.turns, b.turns);
        assert_eq!(a.store.applied.get(), b.store.applied.get());
        assert_eq!(a.store.state_hash().unwrap(), b.store.state_hash().unwrap());
    }
}

pub(super) fn isolated(actual: &[ClusterTree], expected: &[ClusterTree]) {
    assert_eq!(actual.len(), expected.len());
    for (a, b) in actual.iter().zip(expected) {
        assert_eq!(a.root, b.root);
        assert_eq!(a.anchor, b.anchor);
        assert_eq!(a.shards, b.shards);
    }
}

pub(super) async fn assert_both(
    h: &History,
    code: &CodeStore,
    fork: &ClusterReplay,
    shards: &[ShardResult],
    trees: &[ClusterTree],
) {
    let (authority, _) = operator(Principal::Local);
    let pool = pool(h, &[3, 1, 2], &authority);
    let result = fork
        .distributed(&pool, code, Mode::Both, |member, body| {
            execute(h, code, &pool, member, body)
        })
        .await
        .unwrap();
    continuous(&result.continuous.unwrap(), shards);
    isolated(&result.isolated.unwrap(), trees);
}

pub(super) async fn erase_before_reply(
    h: &History,
    code: &CodeStore,
    fork: &ClusterReplay,
    subject: &str,
) -> u32 {
    let (authority, _) = operator(Principal::Local);
    let pool = &pool(h, &[2], &authority);
    let version = &OnceLock::new();
    let result = fork
        .distributed(pool, code, Mode::Continuous, |member, body| async move {
            let reply = execute(h, code, pool, member, body).await?;
            version
                .set(h.privacy.sealer.erase(subject, 2).unwrap())
                .unwrap();
            Ok(reply)
        })
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(_))));
    *version.get().unwrap()
}

async fn independent(code: &CodeStore) -> History {
    let mut inputs = Vec::new();
    for time in [1, 2] {
        for shard in 0..3 {
            inputs.push(input(&actor(shard), time, "increment", ""));
        }
    }
    history(inputs, &[], code).await
}

#[tokio::test]
async fn a_masked_worker_reply_is_bound_to_the_original_pseudonyms() {
    use crate::replay::cluster::distributed::check_privacy;
    use kronik_privacy::{MasterKey, keystore::Pseudonyms, sealer::Sealer};

    let privacy = |key| {
        let master = MasterKey::from_bytes([key; 32]).unwrap();
        ForkPrivacy {
            sealer: Arc::new(Sealer::plain().with_pseudonyms(Pseudonyms::new(&master).unwrap())),
            no_pii: true,
        }
    };
    let code = &code();
    let mut h = independent(code).await;
    h.privacy = privacy(1);
    let h = &h;
    let fork = replay(h, code, "counter", Point::Lsn(0)).await;
    let (authority, _) = operator(Principal::Local);
    let pool = &pool(h, &[2], &authority);
    let result = fork
        .distributed(pool, code, Mode::Continuous, |member, body| async move {
            let work = Work::decode(&body)?;
            let expected = work.privacy_stamp()?;
            let sealing = work.sealing();
            assert_eq!(work.member(), member);
            let reply = work
                .execute(
                    &h.source(&|s| Some(h.heads[s as usize])),
                    code,
                    None,
                    |_| None,
                    pool.authority,
                )
                .await?;
            check_privacy(&h.privacy, expected, sealing)?;
            check_privacy(&privacy(2), expected, sealing)?;
            Ok(reply)
        })
        .await;
    assert!(
        matches!(result, Err(ReplayError::Unavailable(e)) if e == "cluster replay privacy changed")
    );
}

#[tokio::test]
async fn a_snapshot_expiring_ingress_changes_neither_the_window_nor_the_worker_result() {
    let a = actor(1);
    let request = |time, key: &str| {
        let mut t = root(&a, time);
        t.input = Some(pb::Input {
            kind: Some(pb::input::Kind::Http(pb::HttpInput {
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(None, b""))),
                }),
                idempotency_key: key.into(),
                ..Default::default()
            })),
        });
        Record::TurnRecord(t)
    };
    let mut records = [
        request(1, "old"),
        request(20, "new"),
        Record::TurnRecord(input(&a, 21, "increment", "")),
    ];
    let h = History::new([0, 3, 0]);
    let worker = History::new(h.heads);
    for member in [&h, &worker] {
        log(member.data.path(), 0, &[]);
        log(member.data.path(), 1, &records);
        log(member.data.path(), 2, &[]);
    }
    let heads = |s: u32| Some(h.heads[s as usize]);
    let source = h.source(&heads);
    let dir = tempfile::tempdir().unwrap();
    let window = h.capture(Start::At(Point::Time(20)), Point::Head).await;
    assert_eq!(window.start.positions, [0, 2, 0]);
    window.save(dir.path()).unwrap();
    let before = source.reopen(dir.path()).await.unwrap();
    let index = &before.shards[1];
    assert!(index.base.is_none());
    let store = cursor(index).unwrap();
    advance(&store, index, index.fork_lsn).unwrap();
    let full = store.state_hash().unwrap();
    assert!(
        store
            .db()
            .ingress("counter", &a.key, "old")
            .unwrap()
            .is_some()
    );
    let snap = snapshots::snapshots_dir(&source.data_at(1), "main").join(format!("{:020}", 2));
    let copy = store.snapshot_to_with_ingress_ttl(&snap, Some(10)).unwrap();
    assert_ne!(copy.state_hash, full);
    assert!(
        store
            .db()
            .ingress("counter", &a.key, "old")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .db()
            .ingress("counter", &a.key, "new")
            .unwrap()
            .is_some()
    );
    publish_snapshot(&snap, copy);

    let after = source.reopen(dir.path()).await.unwrap();
    assert_eq!(after.shards[1].base.as_ref().unwrap().lsn, 2);
    assert_eq!(after.saved, before.saved);
    let code = code();
    let fork = after
        .into_replay("trial", &code, &[guest(&code, "counter")], None, |_| None)
        .unwrap();
    let shards = fork.continuous().await.unwrap();
    assert_eq!(response(&shards[1].turns[0]), "1");
    assert_both(
        &worker,
        &code,
        &fork,
        &shards,
        &fork.isolated().await.unwrap(),
    )
    .await;

    let Record::TurnRecord(turn) = &mut records[2] else {
        unreachable!()
    };
    turn.fuel_used += 1;
    log(worker.data.path(), 1, &records);
    let error = worker
        .source(&heads)
        .reopen(dir.path())
        .await
        .err()
        .unwrap();
    assert!(error.message.contains("different history"));
}

#[tokio::test]
async fn sampled_jobs_match_the_whole_diff_and_verify_only_replayed_windows() {
    let code = &code();
    let h = &independent(code).await;
    let fork = replay(h, code, "counter-step2", Point::Lsn(0)).await;
    let sample = fork.sampled(0.5).await.unwrap();
    assert_eq!(sample.len(), 3);
    let rules = RuleSet::defaults();
    let (authority, _) = operator(Principal::Token("reviewer".into()));
    for (mode, purpose) in [
        (Mode::Isolated, Purpose::Fork),
        (Mode::Both, Purpose::Propose),
        (Mode::Continuous, Purpose::Promote),
    ] {
        let options = DiffOptions {
            mode,
            sample: 0.5,
            ..Default::default()
        };
        let expected = fork.diff(options.clone(), &rules).await.unwrap();
        for members in [&[1][..], &[3, 1, 2]] {
            let pool = &pool(h, members, &authority);
            let progress = Progress::default();
            let results = fork
                .distributed_job(
                    pool,
                    code,
                    &options,
                    purpose,
                    Some(&progress),
                    |member, body| async move {
                        let work = Work::decode(&body)?;
                        assert_eq!(work.purpose(), purpose);
                        assert_eq!(work.principal(), Principal::Token("reviewer".into()));
                        assert_eq!(work.member(), member);
                        assert_eq!(work.ends()?, h.heads);
                        work.execute(
                            &h.source(&|s| Some(h.heads[s as usize])),
                            code,
                            None,
                            |_| None,
                            pool.authority,
                        )
                        .await
                    },
                )
                .await
                .unwrap();
            let n = |value: &AtomicU64| value.load(Ordering::Relaxed);
            let trees = results.isolated.unwrap_or_default();
            if mode.isolated() {
                isolated(&trees, &sample);
            }
            let selected = if mode.isolated() { 3 } else { 0 };
            let full = if mode.continuous() { 6 } else { 0 };
            assert_eq!(
                (n(&progress.isolated_done), n(&progress.isolated_total)),
                (selected, selected)
            );
            assert_eq!(
                (n(&progress.continuous_done), n(&progress.continuous_total)),
                (full, full)
            );
            let actual = fork
                .compare(
                    options.clone(),
                    &rules,
                    trees,
                    results.continuous.unwrap_or_default(),
                )
                .unwrap();
            assert_eq!(actual.bytes, expected.bytes);
            assert_eq!(actual.hash, expected.hash);
            assert_eq!(actual.policy, expected.policy);
            assert!(actual.diff.base.shards.is_none());
            for window in actual.diff.base.cluster.unwrap().windows {
                assert_eq!(
                    window.verified_through_lsn,
                    if mode.continuous() {
                        window.to_lsn
                    } else {
                        window.fork_lsn
                    }
                );
            }
        }
    }
}

#[tokio::test]
async fn revoking_the_original_authority_stops_a_partly_merged_sample() {
    let code = &code();
    let h = &independent(code).await;
    let fork = replay(h, code, "counter-step2", Point::Lsn(0)).await;
    let (authority, issuer) = operator(Principal::Token("reviewer".into()));
    let pool = &pool(h, &[2, 3], &authority);
    let progress = Progress {
        gate: Some(Arc::new(tokio::sync::Semaphore::new(1))),
        ..Default::default()
    };
    let options = DiffOptions {
        mode: Mode::Isolated,
        sample: 0.5,
        ..Default::default()
    };
    let run = fork.distributed_job(
        pool,
        code,
        &options,
        Purpose::Propose,
        Some(&progress),
        |_, body| async move {
            Work::decode(&body)?
                .execute(
                    &h.source(&|s| Some(h.heads[s as usize])),
                    code,
                    None,
                    |_| None,
                    pool.authority,
                )
                .await
        },
    );
    let revoke = async {
        while progress.isolated_done.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(progress.isolated_total.load(Ordering::Relaxed), 3);
        assert_eq!(progress.isolated_done.load(Ordering::Relaxed), 1);
        issuer.revoke();
    };
    let (result, ()) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(run, revoke) })
            .await
            .unwrap();
    assert!(matches!(result, Err(ReplayError::Unavailable(_))));
}

#[tokio::test]
async fn dry_run_code_reaches_a_cold_worker_and_inherited_sends_need_no_root_permits() {
    let h = &reversed(&code()).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = build_engine(PoolSize::instances(8)).unwrap();
    let coordinator = CodeStore::new(engine.clone(), Some(dir.path().into())).unwrap();
    let worker = &CodeStore::new(engine, Some(dir.path().into())).unwrap();
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/guests/counter-relay.wasm"
    ))
    .unwrap();
    let (hash, program) = coordinator.check(&bytes).unwrap();
    let fork = h
        .capture(Start::At(Point::Time(10)), Point::Head)
        .await
        .into_replay(
            "trial",
            &coordinator,
            &[(
                "counter".into(),
                ForkKind {
                    hash,
                    program,
                    schema_version: 0,
                },
            )],
            None,
            |_| None,
        )
        .unwrap();
    let expected = fork.sampled(0.5).await.unwrap();
    assert!(!expected.is_empty());
    let progress = Progress {
        gate: Some(Arc::new(tokio::sync::Semaphore::new(0))),
        ..Default::default()
    };
    let (authority, _) = operator(Principal::Local);
    let pool = &pool(h, &[2], &authority);
    let options = DiffOptions {
        mode: Mode::Isolated,
        sample: 0.5,
        ..Default::default()
    };
    let run = fork.distributed_job(
        pool,
        &coordinator,
        &options,
        Purpose::Propose,
        Some(&progress),
        |_, body| async move {
            Work::decode(&body)?
                .execute(
                    &h.source(&|s| Some(h.heads[s as usize])),
                    worker,
                    None,
                    |_| None,
                    pool.authority,
                )
                .await
        },
    );
    let results = tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .unwrap()
        .unwrap();
    isolated(&results.isolated.unwrap(), &expected);
    assert_eq!(progress.isolated_total.load(Ordering::Relaxed), 0);
    assert_eq!(progress.isolated_done.load(Ordering::Relaxed), 0);
    assert!(worker.bytes(&hash).is_err());
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
}

#[tokio::test]
async fn placement_and_completion_order_do_not_change_either_mode() {
    let coordinator = code();
    let workers = &[code(), code(), code()];
    let h = &independent(&coordinator).await;
    let fork = replay(h, &coordinator, "counter-step2", Point::Lsn(0)).await;
    let shards = fork.continuous().await.unwrap();
    let trees = fork.isolated().await.unwrap();
    assert_eq!(response(&shards[0].turns[1]), "4");
    let (authority, _) = operator(Principal::Token("reviewer".into()));
    for (members, order) in [
        (&[1][..], &[1][..]),
        (&[3, 1], &[1, 3]),
        (&[1, 2, 3], &[3, 2, 1]),
        (&[2, 3, 1], &[3, 1, 2]),
    ] {
        let pool = &pool(h, members, &authority);
        for mode in [Mode::Continuous, Mode::Isolated] {
            let admitted = &Barrier::new(members.len());
            let slots = &Vec::from_iter(order.iter().map(|_| Notify::new()));
            slots[0].notify_one();
            let run = fork.distributed(pool, &coordinator, mode, |member, body| async move {
                let slot = order.iter().position(|&id| id == member).unwrap();
                admitted.wait().await;
                let worker = &workers[member as usize - 1];
                let reply = execute(h, worker, pool, member, body).await?;
                slots[slot].notified().await;
                if let Some(next) = slots.get(slot + 1) {
                    next.notify_one();
                }
                Ok(reply)
            });
            let result = tokio::time::timeout(Duration::from_secs(10), run)
                .await
                .expect("all members must be admitted together")
                .unwrap();
            assert_eq!(result.continuous.is_some(), mode.continuous());
            assert_eq!(result.isolated.is_some(), mode.isolated());
            if let Some(actual) = result.continuous {
                continuous(&actual, &shards);
            }
            if let Some(actual) = result.isolated {
                isolated(&actual, &trees);
            }
        }
    }
}

#[tokio::test]
async fn a_refusal_restarts_the_whole_assignment_once_in_the_same_term() {
    let code = &code();
    let h = &independent(code).await;
    let fork = replay(h, code, "counter-step2", Point::Lsn(0)).await;
    let (authority, _) = operator(Principal::Local);
    let pool = &pool(h, &[1, 2], &authority);
    let attempts = &Mutex::new(Vec::new());
    let result = fork
        .distributed(pool, code, Mode::Continuous, |member, body| {
            let mut sent = attempts.lock().unwrap();
            sent.push((member, blake3::hash(&body)));
            let refuse = member == 2 && sent.len() == 2;
            async move {
                if refuse {
                    return Err(ReplayError::LeaderUnconfirmed(member));
                }
                execute(h, code, pool, member, body).await
            }
        })
        .await
        .unwrap();
    continuous(
        &result.continuous.unwrap(),
        &fork.continuous().await.unwrap(),
    );
    let sent = attempts.lock().unwrap();
    assert_eq!(sent.iter().map(|s| s.0).collect::<Vec<_>>(), [1, 2, 1, 2]);
    assert_ne!(sent[0].1, sent[2].1);
    assert_ne!(sent[1].1, sent[3].1);
}

#[tokio::test]
async fn a_persistent_refusal_is_unavailable_but_a_new_term_stops_replay() {
    let code = &code();
    let h = &independent(code).await;
    let fork = replay(h, code, "counter-step2", Point::Lsn(0)).await;
    let (authority, _) = operator(Principal::Local);
    for step_down in [false, true] {
        let current = AtomicBool::new(true);
        let calls = AtomicU64::new(0);
        let pool = &Pool {
            current: &|| current.load(Ordering::Relaxed),
            ..pool(h, &[2], &authority)
        };
        let result = fork
            .distributed(pool, code, Mode::Isolated, |member, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                current.store(!step_down, Ordering::Relaxed);
                std::future::ready(Err(ReplayError::LeaderUnconfirmed(member)))
            })
            .await;
        if step_down {
            assert!(matches!(
                result,
                Err(ReplayError::Prerequisite(ErrorCode::NotLeader))
            ));
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        } else {
            assert!(matches!(
                result,
                Err(ReplayError::Unavailable(e)) if e.contains("member 2") && e.contains("409")
            ));
            assert_eq!(calls.load(Ordering::Relaxed), 2);
        }
    }
}

#[tokio::test]
async fn one_good_reply_cannot_mask_a_lost_stale_or_invalid_second_reply() {
    #[derive(Debug, Clone, Copy)]
    enum Fault {
        Lost,
        Transfer,
        MissingShard,
        WrongPrincipal,
        Duplicate,
        Late,
        OtherFork,
    }

    let code = &code();
    let h = &independent(code).await;
    let fork = replay(h, code, "counter-step2", Point::Lsn(0)).await;
    let other = h
        .capture(Start::At(Point::Lsn(0)), Point::Head)
        .await
        .into_replay(
            "another",
            code,
            &[guest(code, "counter-step2")],
            None,
            |_| None,
        )
        .unwrap();
    let local = fork.continuous().await.unwrap();
    let (authority, _) = operator(Principal::Token("reviewer".into()));
    let (wrong, _) = operator(Principal::Local);
    let saved = &OnceLock::new();
    let original = &pool(h, &[1, 2], &authority);
    let first = fork
        .distributed(
            original,
            code,
            Mode::Continuous,
            |member, body| async move {
                let reply = execute(h, code, original, member, body).await?;
                if member == 2 {
                    saved.set(reply.clone()).unwrap();
                }
                Ok(reply)
            },
        )
        .await
        .unwrap();
    continuous(&first.continuous.unwrap(), &local);
    for fault in [
        Fault::Lost,
        Fault::Transfer,
        Fault::MissingShard,
        Fault::WrongPrincipal,
        Fault::Duplicate,
        Fault::Late,
        Fault::OtherFork,
    ] {
        let term = &AtomicU64::new(original.term);
        let pool = &Pool {
            current: &|| term.load(Ordering::Relaxed) == original.term,
            ..pool(h, original.members, &authority)
        };
        let target = if matches!(fault, Fault::OtherFork) {
            &other
        } else {
            &fork
        };
        let ready = &Notify::new();
        let duplicate = &OnceLock::new();
        let wrong = &wrong;
        let run = target.distributed(pool, code, Mode::Continuous, |member, body| async move {
            if member == 1 {
                let good = execute(h, code, pool, member, body).await.unwrap();
                if matches!(fault, Fault::Duplicate) {
                    duplicate.set(good.clone()).unwrap();
                }
                ready.notify_one();
                return Ok(good);
            }
            ready.notified().await;
            match fault {
                Fault::Lost => Err(ReplayError::Unavailable("worker lost".into())),
                Fault::Transfer => {
                    let reply = execute(h, code, pool, member, body).await.unwrap();
                    term.fetch_add(1, Ordering::Relaxed);
                    Ok(reply)
                }
                Fault::MissingShard | Fault::WrongPrincipal => {
                    let missing = matches!(fault, Fault::MissingShard);
                    let head = |s| {
                        if missing && s == 1 {
                            None
                        } else {
                            Some(h.heads[s as usize])
                        }
                    };
                    Work::decode(&body)
                        .unwrap()
                        .execute(
                            &h.source(&head),
                            code,
                            None,
                            |_| None,
                            if missing { pool.authority } else { wrong },
                        )
                        .await
                }
                Fault::Duplicate => Ok(duplicate.get().unwrap().clone()),
                Fault::Late | Fault::OtherFork => Ok(saved.get().unwrap().clone()),
            }
        });
        assert!(run.await.is_err(), "accepted {fault:?}");
    }
    let successor = Pool {
        leader: 2,
        term: original.term + 1,
        ..pool(h, &[2, 1], &authority)
    };
    let retried = fork
        .distributed(&successor, code, Mode::Continuous, |member, body| {
            execute(h, code, &successor, member, body)
        })
        .await
        .unwrap();
    continuous(&retried.continuous.unwrap(), &local);
}

#[tokio::test]
async fn cancellation_drops_worker_leases_and_never_publishes_the_first_mode_alone() {
    #[derive(Clone, Copy)]
    enum Stop {
        Drop,
        Revoke,
        RevokeDuringWork,
    }

    let code = &code();
    let h = &independent(code).await;
    let leader = BlobStore::open(h.env.clone(), h.data.path(), StoreConfig::default())
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let worker = &BlobStore::open(h.env.clone(), dir.path(), StoreConfig::default())
        .await
        .unwrap();
    let fork = h
        .capture(Start::At(Point::Lsn(0)), Point::Head)
        .await
        .into_replay("trial", code, &[guest(code, "counter")], None, |_| {
            Some(leader.clone())
        })
        .unwrap();
    for stop in [Stop::Drop, Stop::Revoke, Stop::RevokeDuringWork] {
        let (authority, issuer) = operator(Principal::Local);
        let issuer = &issuer;
        let pool = &pool(h, &[2], &authority);
        let first_done = &AtomicBool::new(false);
        let (parked, mut pending) = mpsc::unbounded_channel();
        let parked = &parked;
        let mut run = Box::pin(
            fork.distributed(pool, code, Mode::Both, |_, body| async move {
                let reply = Work::decode(&body)?
                    .execute(
                        &h.source(&|s| Some(h.heads[s as usize])),
                        code,
                        None,
                        |_| {
                            if matches!(stop, Stop::RevokeDuringWork)
                                && first_done.load(Ordering::Relaxed)
                                && worker.leases().lowest_floor().is_some()
                            {
                                issuer.revoke();
                            }
                            Some(worker.clone())
                        },
                        pool.authority,
                    )
                    .await?;
                if !first_done.swap(true, Ordering::Relaxed) {
                    return Ok(reply);
                }
                let (release, wait) = oneshot::channel::<()>();
                parked.send(release).unwrap();
                wait.await.unwrap();
                Ok(reply)
            }),
        );
        tokio::select! {
            biased;
            result = &mut run => {
                assert!(matches!(stop, Stop::RevokeDuringWork));
                assert!(authority.check().is_err());
                assert!(result.is_err());
            }
            held = pending.recv() => {
                let release = held.unwrap();
                if matches!(stop, Stop::Drop) {
                    drop(run);
                } else {
                    assert!(matches!(stop, Stop::Revoke));
                    issuer.revoke();
                    assert!(
                        tokio::time::timeout(Duration::from_secs(5), run)
                            .await
                            .unwrap()
                            .is_err()
                    );
                }
                assert!(release.is_closed());
            }
        }
        assert!(worker.leases().holders().is_empty());
        assert_eq!(leader.leases().lowest_floor(), Some(0));
    }
    drop(fork);
    assert!(leader.leases().holders().is_empty());
}
