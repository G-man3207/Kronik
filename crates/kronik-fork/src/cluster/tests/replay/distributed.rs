use super::*;
use crate::replay::cluster::distributed::{Pool, Work};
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

fn continuous(actual: &[ShardResult], expected: &[ShardResult]) {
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

fn isolated(actual: &[ClusterTree], expected: &[ClusterTree]) {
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
