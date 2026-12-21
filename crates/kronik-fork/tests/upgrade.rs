//! `kronik upgrade check` and the startup gate (docs/design/m6-storage.md
//! §7).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use common::{audit, msg, subject_msg, tempdir};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kronik_core::env::Env;
use kronik_core::ids::ActorRef;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_runtime::ENGINE_VERSION;
use kronik_sched::upgrade::{REPORT_SCHEMA, UpgradeReport};
use kronik_sched::{Node, NodeConfig, StartError, start_local};
use tokio::runtime::Runtime;

fn guest(name: &str) -> Vec<u8> {
    std::fs::read(common::guest(name)).unwrap()
}

fn rt() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn start(rt: &Runtime, dir: &Path) -> Result<Arc<Node>, StartError> {
    rt.block_on(async {
        start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir,
            NodeConfig::default(),
        )
        .await
    })
}

/// A stopped node's background workers keep the data-directory lock's file
/// descriptor until they wind down (admitted capabilities share the owner
/// `File`, native_execution.rs), so an immediate restart can briefly answer
/// `KeySource(DataInUse)`. Await exactly that window — the CLI retries the
/// deployment-epoch recertification window the same way (known
/// gaps) — and treat any other start error, or a wait that runs out, as
/// fatal: a genuinely owned directory still fails here.
fn start_when_released(rt: &Runtime, dir: &Path) -> Arc<Node> {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        match start(rt, dir) {
            Ok(node) => return node,
            Err(error @ StartError::KeySource(_))
                if error.to_string().contains("the data directory is owned by") =>
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the stopped node's data lock was not released: {error}"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => panic!("start failed: {error}"),
        }
    }
}

/// The local operator's original node-lifetime authority.
fn owner(node: &Node) -> kronik_core::authority::AuthLease {
    node.local_operator_authority().unwrap()
}

/// A data directory with counter and notes turns, and a snapshot halfway.
fn workload(dir: &Path) -> u64 {
    let rt = rt();
    let node = start(&rt, dir).unwrap();
    rt.block_on(async {
        node.deploy(&guest("counter"), audit(), false, owner(&node))
            .await
            .unwrap();
        node.deploy(&guest("notes"), audit(), false, owner(&node))
            .await
            .unwrap();
        for i in 0..40 {
            if i == 20 {
                node.snapshot("manual", owner(&node)).await.unwrap();
            }
            let (actor, name, body) = if i % 2 == 0 {
                (format!("counter/c{}", i % 3), "increment", String::new())
            } else {
                (format!("notes/n{}", i % 4), "add", format!("note {i}"))
            };
            let r = node
                .send(
                    ActorRef::parse(&actor).unwrap(),
                    msg(name, &body),
                    audit(),
                    false,
                    owner(&node),
                )
                .await
                .unwrap()
                .unwrap();
            assert!(r.committed(), "{r:?}");
        }
    });
    node.applied_lsn()
}

#[test]
fn the_check_replays_the_window_with_this_engine_and_passes() {
    let dir = tempdir();
    let head = workload(dir.path());
    let rt = rt();
    let checked = rt
        .block_on(async {
            let env = Env::real(tokio::runtime::Handle::current());
            kronik_fork::upgrade::check(&env, dir.path(), Duration::from_secs(6 * 3600), 2, None)
                .await
        })
        .unwrap();
    let r = &checked.report;
    assert!(r.passed, "{}", String::from_utf8_lossy(&checked.diff_bytes));
    assert_eq!(r.schema, REPORT_SCHEMA);
    assert_eq!(
        (r.from_engine.as_str(), r.to_engine.as_str()),
        (ENGINE_VERSION, ENGINE_VERSION)
    );
    assert_eq!(r.checked_through_lsn, head);
    // Six hours back covers the whole run: the window starts before the
    // first turn, and the replay reads from the log's start.
    assert_eq!(r.root_inputs, 40);
    assert!(r.fork_lsn < head);
    // A short window starts later; the snapshot serves as its base.
    let short = rt
        .block_on(async {
            let env = Env::real(tokio::runtime::Handle::current());
            kronik_fork::upgrade::check(&env, dir.path(), Duration::ZERO, 2, None).await
        })
        .unwrap();
    assert!(short.report.passed);
    assert_eq!(short.report.root_inputs, 1);
}

#[test]
fn the_check_compares_a_dead_letter_even_after_its_kind_is_deployed() {
    let dir = tempdir();
    let p = common::Proc::open(dir.path(), NodeConfig::default());
    p.deploy("counter-relay");
    let sent = p.send("counter/a", "relay", "notes/key add one");
    assert!(sent.committed(), "{sent:?}");
    p.rt.block_on(settle(&p.node, sent.turn_id.lsn));
    let letters = p.node.store().db().dead_letters(0, 10).unwrap();
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].actor, ActorRef::parse("notes/key").unwrap());
    assert_eq!(letters[0].error_code, "ACTOR_NOT_FOUND");

    let check = || {
        let checked =
            p.rt.block_on(kronik_fork::upgrade::check(
                p.node.env(),
                dir.path(),
                Duration::from_secs(3600),
                2,
                None,
            ))
            .unwrap();
        assert!(checked.report.passed, "{:?}", checked.diff);
        let s = &checked.diff.summary;
        assert_eq!((s.root_inputs, s.turns_prod, s.turns_fork), (1, 2, 2));
        assert_eq!(s.unverifiable, 0);
    };
    check();
    p.deploy("notes");
    check();
}

#[test]
fn the_check_rejects_missing_or_malformed_hashes_for_turns_that_ran() {
    let rt = rt();
    let env = Env::real(rt.handle().clone());
    for (op, len) in [("increment", 0), ("fail", 0), ("increment", 31)] {
        let dir = tempdir();
        let p = common::Proc::start(dir.path());
        p.send("counter/a", op, "");
        drop(p);
        let mut turn = recorded_turn(&rt, dir.path(), "counter/a", op);
        turn.causal_key.as_mut().unwrap().root = "damaged".into();
        turn.code_hash.truncate(len);
        append(&rt, dir.path(), turn);

        let error = rt
            .block_on(kronik_fork::upgrade::check(
                &env,
                dir.path(),
                Duration::from_secs(3600),
                2,
                None,
            ))
            .err()
            .expect("invalid code hash accepted");
        assert!(error.is_corrupt(), "{op} with a {len}-byte hash: {error}");
    }
}

/// Sealed values in the window (privacy mode on, a message with a subject)
/// open with the data directory's keystore and master key, as the daemon
/// opens them; without them the replay cannot read its inputs.
#[test]
fn the_check_opens_sealed_values_with_the_directorys_keystore() {
    let dir = tempdir();
    workload(dir.path());
    let rt = rt();
    let node = start(&rt, dir.path()).unwrap();
    rt.block_on(async {
        node.set_privacy_mode(pb::PrivacyState::On, audit(), false, owner(&node))
            .await
            .unwrap();
        let mut m = msg("increment", "");
        m.body.as_mut().unwrap().subject = Some("user:1".into());
        let r = node
            .send(
                ActorRef::parse("counter/c9").unwrap(),
                m,
                audit(),
                false,
                owner(&node),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(r.committed(), "{r:?}");
    });
    drop(node);
    let check = |sealer| {
        rt.block_on(async {
            let env = Env::real(tokio::runtime::Handle::current());
            kronik_fork::upgrade::check(&env, dir.path(), Duration::from_secs(6 * 3600), 2, sealer)
                .await
        })
    };
    let err = check(None).err().unwrap();
    assert!(
        matches!(
            err,
            kronik_fork::upgrade::CheckError::Replay(kronik_fork::ReplayError::KeyMissing(_))
        ),
        "{err}"
    );
    let sealer = rt
        .block_on(offline_sealer(Env::real(rt.handle().clone()), dir.path()))
        .unwrap();
    assert!(sealer.is_some());
    let checked = check(sealer).unwrap();
    assert!(
        checked.report.passed,
        "{}",
        String::from_utf8_lossy(&checked.diff_bytes)
    );
    assert_eq!(checked.report.root_inputs, 41);
}

#[test]
fn another_engine_needs_a_passing_report_and_records_the_upgrade() {
    let dir = tempdir();
    let head = workload(dir.path());
    let old = "kronik-0.0.1+wasmtime-1.0.0";
    {
        let db = rusqlite::Connection::open(dir.path().join("branches/main/state.db")).unwrap();
        db.execute("UPDATE meta SET v = ?1 WHERE k = 'engine_version'", [old])
            .unwrap();
    }
    let rt = rt();
    let err = start(&rt, dir.path()).err().unwrap();
    assert!(matches!(err, StartError::EngineMismatch(_)), "{err}");
    assert!(
        err.to_string().contains("kronik upgrade check --window 6h"),
        "{err}"
    );

    let report = UpgradeReport {
        schema: REPORT_SCHEMA.into(),
        from_engine: old.into(),
        to_engine: ENGINE_VERSION.into(),
        window_ms: 6 * 3_600_000,
        fork_lsn: 1,
        checked_through_lsn: head,
        shard: 0,
        checked_through_hash: String::new(),
        root_inputs: 40,
        turns: 40,
        diff_hash: "b3:00".into(),
        unverifiable: 0,
        passed: true,
        checked_wall_ms: 0,
    };
    report.write(dir.path()).unwrap();
    let err = start(&rt, dir.path()).err().unwrap();
    assert!(
        err.to_string().contains("does not name the log it checked"),
        "{err}"
    );
    let other = UpgradeReport {
        checked_through_hash: format!("b3:{}", blake3::hash(b"another log").to_hex()),
        ..report.clone()
    };
    other.write(dir.path()).unwrap();
    let err = start(&rt, dir.path()).err().unwrap();
    assert!(matches!(err, StartError::EngineMismatch(_)), "{err}");
    assert!(
        err.to_string()
            .contains("checked another log than this one"),
        "{err}"
    );
    let log = dir.path().join("branches/main/log");
    let reader = kronik_log::LogReader::new(Env::real(rt.handle().clone()), log, "main");
    let hash = rt.block_on(kronik_sched::upgrade::hash_at(&reader, head));
    let report = UpgradeReport {
        checked_through_hash: hash.unwrap().unwrap(),
        ..report
    };
    let path = report.write(dir.path()).unwrap();
    let node = start_when_released(&rt, dir.path());
    let mut upgrades = Vec::new();
    rt.block_on(node.reader().read(1, node.applied_lsn(), |c| {
        if let Record::EngineUpgrade(u) = c.record {
            upgrades.push(u);
        }
        Ok(())
    }))
    .unwrap();
    assert_eq!(upgrades.len(), 1);
    let u = &upgrades[0];
    assert_eq!(u.from_engine_version, old);
    assert_eq!(u.to_engine_version, ENGINE_VERSION);
    assert_eq!(u.checked_through_lsn, head);
    assert_eq!(
        u.check_report_hash,
        blake3::hash(&std::fs::read(&path).unwrap())
            .as_bytes()
            .to_vec()
    );
    // The record stays in the append-only log and in every audit export: its
    // reason names the report relative to the data directory, never by the
    // path of this machine.
    let reason = &u.audit.as_ref().unwrap().reason;
    assert_eq!(
        reason,
        &format!("engine upgrade checked by the upgrade report upgrade/{ENGINE_VERSION}.json")
    );
    assert!(
        !reason.contains(dir.path().to_str().unwrap()),
        "the reason holds the data directory: {reason}"
    );
    assert!(
        !reason
            .split_whitespace()
            .any(|word| Path::new(word).is_absolute()),
        "the reason holds an absolute path: {reason}"
    );
    assert_eq!(
        node.store().db().engine_version().unwrap().as_deref(),
        Some(ENGINE_VERSION)
    );
    drop(node);
    // From now on the data is this engine's: no second record.
    let node = start_when_released(&rt, dir.path());
    assert_eq!(node.applied_lsn(), head + 1);
    drop(node);
    {
        let db = rusqlite::Connection::open(dir.path().join("branches/main/state.db")).unwrap();
        db.execute("UPDATE meta SET v = ?1 WHERE k = 'engine_version'", [old])
            .unwrap();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let err = loop {
        match start(&rt, dir.path()) {
            Err(error @ StartError::KeySource(_)) if std::time::Instant::now() < deadline => {
                drop(error);
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => break error,
            Ok(_) => panic!("the report allowed a second change of engines"),
        }
    };
    assert!(matches!(err, StartError::EngineMismatch(_)), "{err}");
    let said = format!(
        "and the engine changed after that, at lsn {}: a check allows one change of engines",
        head + 1
    );
    assert!(err.to_string().contains(&said), "{err}");
}

#[test]
fn upgrade_replays_grant_and_revoke_but_fork_overrides_stay_fixed() {
    let dir = tempdir();
    let rt = rt();
    let node = start(&rt, dir.path()).unwrap();
    rt.block_on(async {
        node.deploy(&guest("counter"), audit(), false, owner(&node))
            .await
            .unwrap();
        node.secret_set(
            "key",
            b"upgrade-policy-test-key".to_vec(),
            &audit(),
            false,
            owner(&node),
        )
        .await
        .unwrap();
        let fork_lsn = node.applied_lsn();
        let actor = ActorRef::parse("counter/policy").unwrap();
        let denied = node
            .send(
                actor.clone(),
                msg("hmac", "key\ndata"),
                audit(),
                false,
                owner(&node),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(!denied.committed());
        node.grant(
            "counter",
            "secret:key",
            None,
            None,
            kronik_effects::InForks::Recorded,
            audit(),
            false,
            owner(&node),
        )
        .await
        .unwrap();
        let allowed = node
            .send(
                actor.clone(),
                msg("hmac", "key\ndata"),
                audit(),
                false,
                owner(&node),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(allowed.committed());
        node.revoke("counter", "secret:key", audit(), false, owner(&node))
            .await
            .unwrap();
        let revoked = node
            .send(
                actor,
                msg("hmac", "key\ndata"),
                audit(),
                false,
                owner(&node),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(!revoked.committed());
        let checked = kronik_fork::upgrade::check(
            node.env(),
            dir.path(),
            Duration::from_secs(6 * 3600),
            2,
            None,
        )
        .await
        .unwrap();
        assert!(checked.report.passed, "{:?}", checked.diff);
        assert_eq!(checked.report.root_inputs, 3);
        assert_eq!(checked.diff.summary.live, 0);

        let index = Arc::new(
            kronik_fork::ProductionIndex::load_from(
                node.reader(),
                None,
                fork_lsn,
                node.applied_lsn(),
            )
            .await
            .unwrap(),
        );
        let code = kronik_fork::fork_kinds(
            &index,
            fork_lsn,
            |hash| node.code().get(hash).map_err(|e| e.to_string()),
            &[],
        )
        .unwrap();
        let mut config = kronik_fork::config_at(&index, fork_lsn);
        config.apply(&Record::Grant(pb::Grant {
            epoch: 99,
            op: pb::GrantOp::Revoke as i32,
            kind: "counter".into(),
            capability: "secret:key".into(),
            ..Default::default()
        }));
        let setup = Arc::new(kronik_fork::ReplaySetup::recorded(
            "fixed-policy".into(),
            index,
            code.kinds,
            config,
            None,
        ));
        let replay = kronik_fork::run(
            node.env(),
            setup,
            &kronik_fork::diff::DiffOptions::default(),
            2,
            None,
            code.before,
            code.after,
            &[],
        )
        .await
        .unwrap();
        assert!(replay.diff.summary.changed);
        assert_eq!(replay.diff.summary.live, 0);
        let turns = replay.continuous.unwrap().turns();
        assert!(turns.iter().all(|t| t.record.config_epoch == 99));
        let effects: Vec<_> = turns.iter().flat_map(|t| &t.record.effects).collect();
        assert_eq!(effects.len(), 3);
        assert!(
            effects
                .iter()
                .all(|e| e.status == pb::EffectStatus::Denied as i32)
        );
    });
}

#[test]
fn upgrade_replays_recorded_code_across_a_same_kind_deployment() {
    let dir = tempdir();
    let rt = rt();
    let node = start(&rt, dir.path()).unwrap();
    rt.block_on(async {
        node.deploy(&guest("counter"), audit(), false, owner(&node))
            .await
            .unwrap();
        let actor = ActorRef::parse("counter/code").unwrap();
        let first = node
            .send(
                actor.clone(),
                msg("increment", ""),
                audit(),
                false,
                owner(&node),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(first.committed());
        let bytes = guest("counter-step2");
        let (hash, _, manifest) = node.prepare_code(&bytes, true, owner(&node)).await.unwrap();
        assert_ne!(node.deployed("counter").unwrap().code_hash, hash.0);
        node.switch_code(
            kronik_sched::CodeSwitch {
                kinds: vec![pb::KindVersion {
                    kind: manifest.kind.clone(),
                    code_hash: hash.0.to_vec(),
                    schema_version: manifest.schema_version,
                    manifest: Some(manifest),
                    code_size: bytes.len() as u64,
                }],
                pinned: vec![node.deployed("counter").unwrap()],
                cause: pb::DeploymentCause::Promote,
                verified_through_lsn: node.applied_lsn(),
                proposal_id: "checked-code-transition".into(),
                rollback_of_epoch: 0,
            },
            audit(),
            false,
            owner(&node),
        )
        .await
        .unwrap();
        let second = node
            .send(actor, msg("increment", ""), audit(), false, owner(&node))
            .await
            .unwrap()
            .unwrap();
        assert!(second.committed());
        let checked = kronik_fork::upgrade::check(
            node.env(),
            dir.path(),
            Duration::from_secs(6 * 3600),
            2,
            None,
        )
        .await
        .unwrap();
        assert!(checked.report.passed, "{:?}", checked.diff);
        assert_eq!(checked.report.root_inputs, 2);
        assert_eq!(checked.diff.summary.live, 0);
    });
}

/// Privacy mode on; one turn whose `http.fetch` request is sealed for
/// `user:1` (the target refuses the connection, so nothing listens), the
/// subject erased, then one new turn with no subject.
fn erased_workload(rt: &Runtime, dir: &Path) {
    let node = start(rt, dir).unwrap();
    rt.block_on(async {
        node.deploy(&guest("counter"), audit(), false, owner(&node))
            .await
            .unwrap();
        node.grant(
            "counter",
            "http:127.0.0.1",
            None,
            None,
            kronik_effects::InForks::Recorded,
            audit(),
            false,
            owner(&node),
        )
        .await
        .unwrap();
        node.set_privacy_mode(pb::PrivacyState::On, audit(), false, owner(&node))
            .await
            .unwrap();
        let r = node
            .send(
                ActorRef::parse("counter/bob").unwrap(),
                subject_msg("fetch-ok", "GET http://127.0.0.1:1/hook", "user:1"),
                audit(),
                false,
                owner(&node),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(r.committed(), "{r:?}");
        node.erase_subject("user:1", audit(), false, owner(&node))
            .await
            .unwrap();
        // The window is chosen against the gap between the erased turn and
        // this one, so make it unambiguous.
        std::thread::sleep(Duration::from_millis(50));
        let r = node
            .send(
                ActorRef::parse("counter/k9").unwrap(),
                msg("increment", ""),
                audit(),
                false,
                owner(&node),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(r.committed(), "{r:?}");
    });
    drop(node);
}

/// Evidence hook: `KRONIK_S16_KEEP=<directory>` keeps the S-16 fixture instead
/// of deleting it with the temporary directory (drafts/16 §7 reproduction).
fn keep(dir: &tempfile::TempDir, name: &str) {
    let Ok(root) = std::env::var("KRONIK_S16_KEEP") else {
        return;
    };
    let dest = Path::new(&root).join(name);
    let _ = std::fs::remove_dir_all(&dest);
    std::fs::rename(dir.path(), &dest).unwrap();
}

fn check_dir(rt: &Runtime, dir: &Path, window: Duration) -> kronik_fork::upgrade::Checked {
    rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let sealer = offline_sealer(env.clone(), dir).await.unwrap();
        assert!(sealer.is_some(), "privacy mode left no keystore");
        kronik_fork::upgrade::check(&env, dir, window, 2, sealer)
            .await
            .unwrap()
    })
}

/// The daemon's offline sealer path, as `kronik upgrade` walks it: load the
/// key source as the directory's owner, then open the keystore read-only.
async fn offline_sealer(
    env: Env,
    dir: &Path,
) -> Result<
    Option<std::sync::Arc<kronik_privacy::sealer::Sealer>>,
    kronik_privacy::key_source::KeySourceError,
> {
    if !dir.join("keys/keystore.db").exists() {
        return Ok(None);
    }
    let source =
        kronik_privacy::key_source::KeySource::load(env, Default::default(), dir, false).await?;
    kronik_sched::offline_sealer_with(dir, source.master())
}

/// S-16 (1): a sealed request whose subject was erased is replayed from its
/// recording and reported, not declared divergent. A window shorter than the
/// gap to the erased turn skips it and reports nothing - that is the v0.4.1
/// workaround, still passing. S-16 (5): the replay serves the recorded outcome
/// of the erased request - an exact effect, not a synthetic denial the guest
/// has to handle.
#[test]
fn an_erased_request_is_unverifiable_not_divergence() {
    let dir = tempdir();
    let rt = rt();
    erased_workload(&rt, dir.path());

    let long = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    assert!(
        long.report.passed,
        "{}",
        String::from_utf8_lossy(&long.diff_bytes)
    );
    assert_eq!(long.report.root_inputs, 2);
    assert_eq!(long.diff.summary.divergent_turns, 0);
    assert_eq!(long.report.unverifiable, 1);
    assert_eq!(long.diff.summary.unverifiable, 1);
    assert_eq!(long.diff.effects.removed, 0);
    assert_eq!(long.diff.effects.added, 0);
    let fetch = long
        .diff
        .grounding
        .iter()
        .find(|g| g.kind == "http.fetch")
        .expect("no http.fetch grounding row");
    assert_eq!(fetch.exact, 1, "{fetch:?}");
    assert_eq!((fetch.approximate, fetch.synthetic, fetch.live), (0, 0, 0));
    assert_eq!(long.diff.summary.synthetic, 0);
    assert_eq!(long.diff.summary.exact, 1);

    let short = check_dir(&rt, dir.path(), Duration::from_millis(10));
    assert!(short.report.passed, "{:?}", short.report);
    assert_eq!(short.report.root_inputs, 1);
    assert_eq!(short.report.unverifiable, 0);
    keep(&dir, "erased-only");
}

/// Issue #16 (ADR 0109 points 3-5): an erased turn that committed a state or
/// SQL write in production and does not reproduce it from `[erased]` is
/// unverifiable, not a behavior change. The write is not counted in either
/// state section, so the check passes and `serve` keeps accepting the
/// directory.
#[test]
fn an_erased_turns_state_write_is_not_a_change() {
    let dir = tempdir();
    let rt = rt();
    // The note's body is sealed for user:1, so the turn's recorded input is
    // erased with the subject; production commits the insert. The pause makes
    // the default window unambiguous about the gap.
    privacy_workload(
        &rt,
        dir.path(),
        &["counter", "notes"],
        &[
            Step::Send("notes/n1", "add", "note text", Some("user:1")),
            Step::Erase("user:1"),
            Step::Pause(Duration::from_millis(50)),
            Step::Send("counter/k9", "increment", "", None),
        ],
    );
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    assert!(
        checked.report.passed,
        "{}",
        String::from_utf8_lossy(&checked.diff_bytes)
    );
    assert_eq!(checked.report.root_inputs, 2);
    assert_eq!(checked.report.unverifiable, 1);
    assert_eq!(checked.diff.summary.unverifiable, 1);
    assert_eq!(checked.diff.summary.divergent_turns, 0);
    assert!(!checked.diff.summary.changed);
    assert!(
        checked.diff.state.isolated.is_empty(),
        "{:?}",
        checked.diff.state.isolated
    );
    assert!(
        checked.diff.state.continuous.is_empty(),
        "{:?}",
        checked.diff.state.continuous
    );
    keep(&dir, "erased-state");
}

/// One step of a privacy workload (the erasure tests, issue #48).
enum Step<'a> {
    /// A message to `actor` running `op` on `body`, sealed for `subject`
    /// when there is one. It must commit, and every message it sends is
    /// consumed before the next step, so production holds its whole tree.
    Send(&'a str, &'a str, &'a str, Option<&'a str>),
    /// `privacy erase <subject>`.
    Erase(&'a str),
    /// Logical time passes: a window can start after the steps before.
    Pause(Duration),
}

/// Waits until the turn at `lsn` is applied and every message committed so
/// far is consumed: the mailbox holds a message from its sender's apply to
/// its receiver's, in the same transaction as the receiver's own sends.
async fn settle(node: &Node, lsn: u64) {
    node.store().applied.wait(lsn).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let idle = {
            let db = node.store().db();
            db.mailbox().unwrap().is_empty() && db.open_turns().unwrap().is_empty()
        };
        if idle {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the workload's messages were not consumed"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Deploys `guests`, turns privacy mode on and runs `steps`.
fn privacy_workload(rt: &Runtime, dir: &Path, guests: &[&str], steps: &[Step<'_>]) {
    let node = start(rt, dir).unwrap();
    rt.block_on(async {
        for g in guests {
            node.deploy(&guest(g), audit(), false, owner(&node))
                .await
                .unwrap();
        }
        node.set_privacy_mode(pb::PrivacyState::On, audit(), false, owner(&node))
            .await
            .unwrap();
        for step in steps {
            match step {
                Step::Send(actor, op, body, subject) => {
                    let m = match subject {
                        Some(s) => subject_msg(op, body, s),
                        None => msg(op, body),
                    };
                    let r = node
                        .send(
                            ActorRef::parse(actor).unwrap(),
                            m,
                            audit(),
                            false,
                            owner(&node),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(r.committed(), "{actor} {op}: {r:?}");
                    settle(&node, r.turn_id.lsn).await;
                }
                Step::Erase(subject) => {
                    let done = node
                        .erase_subject(subject, audit(), false, owner(&node))
                        .await
                        .unwrap();
                    settle(&node, done.lsn.unwrap()).await;
                }
                Step::Pause(d) => tokio::time::sleep(*d).await,
            }
        }
    });
    drop(node);
}

/// Appends `record` to the log of the stopped node in `dir`.
fn append(rt: &Runtime, dir: &Path, record: pb::TurnRecord) {
    rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (fatal, _fatal_rx) = tokio::sync::oneshot::channel();
        let (log, _) = kronik_log::Log::open(
            &env,
            kronik_log::LogConfig::new(dir.join("branches").join("main").join("log"), "main"),
            tx,
            fatal,
        )
        .await
        .unwrap();
        log.append(Record::TurnRecord(record)).await.unwrap();
        drop(log);
        drop(rx);
    });
}

/// The first recorded turn of `actor` that ran the message `op`.
fn recorded_turn(rt: &Runtime, dir: &Path, actor: &str, op: &str) -> pb::TurnRecord {
    let node = start_when_released(rt, dir);
    let head = node.applied_lsn();
    let found = rt.block_on(async {
        let mut found = None;
        node.reader()
            .read(1, head, |c| {
                if let Record::TurnRecord(t) = &c.record
                    && found.is_none()
                    && t.actor
                        .as_ref()
                        .is_some_and(|a| format!("{}/{}", a.kind, a.key) == actor)
                    && matches!(
                        t.input.as_ref().and_then(|i| i.kind.as_ref()),
                        Some(pb::input::Kind::Message(m))
                            if m.msg.as_ref().is_some_and(|m| m.name == op)
                    )
                {
                    found = Some(t.clone());
                }
                Ok(())
            })
            .await
            .unwrap();
        found
    });
    drop(node);
    found.unwrap_or_else(|| panic!("no recorded {op} of {actor}"))
}

/// A crafted recording of a root turn like the recorded `op` of `actor`,
/// under its own root, that claims to have failed: the replay of it, which
/// commits, is a verified difference (S-16 (2)).
fn forge_failed(rt: &Runtime, dir: &Path, actor: &str, op: &str) {
    let mut t = recorded_turn(rt, dir, actor, op);
    t.execution_id = String::new();
    t.causal_key = Some(pb::CausalKey {
        root: format!("forged-{op}"),
        path: Vec::new(),
    });
    t.effects.clear();
    t.writes.clear();
    t.messages.clear();
    t.timers.clear();
    t.sql_changes.clear();
    t.sql_schema.clear();
    t.outcome = Some(pb::Outcome {
        kind: pb::OutcomeKind::Failed as i32,
        error_code: "TURN_FAILED".into(),
        message: "forged: the recording says this failed".into(),
        output: None,
    });
    append(rt, dir, t);
}

/// Issue #27 (workload d4b): an erased turn that wrote a state value sealed
/// for the subject is unverifiable; its write is no change in either state
/// section, so the check passes. A real divergence next to it still fails.
#[test]
fn an_erased_turns_state_value_is_no_change_but_a_real_divergence_fails() {
    let dir = tempdir();
    let rt = rt();
    privacy_workload(
        &rt,
        dir.path(),
        &["counter"],
        &[
            // `s` sealed for user:1 and `t` for user:2.
            Step::Send("counter/a", "subject", "", Some("user:1")),
            Step::Erase("user:1"),
            Step::Send("counter/k9", "increment", "", None),
        ],
    );
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(checked.report.passed, "{text}");
    assert_eq!(checked.report.root_inputs, 2);
    assert_eq!(checked.report.unverifiable, 1, "{text}");
    assert_eq!(checked.diff.summary.divergent_turns, 0, "{text}");
    assert!(!checked.diff.summary.changed);
    assert!(checked.diff.state.isolated.is_empty(), "{text}");
    assert!(checked.diff.state.continuous.is_empty(), "{text}");

    forge_failed(&rt, dir.path(), "counter/k9", "increment");
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(!checked.report.passed, "{text}");
    assert!(checked.diff.summary.changed);
    assert_eq!(checked.diff.summary.unverifiable, 1, "{text}");
    assert_eq!(checked.diff.summary.divergent_turns, 1, "{text}");
    keep(&dir, "erased-kv-and-real");
}

/// Issue #28 (workload d3): the erased body of `fanout` decided how many
/// messages production sent. The replay sends none, and the five production
/// turns missing below the erased root are unverifiable like it: no
/// divergence, no origin, no consequence, no cause.
#[test]
fn production_turns_missing_below_an_erased_turn_are_unverifiable() {
    let dir = tempdir();
    let rt = rt();
    privacy_workload(
        &rt,
        dir.path(),
        &["counter"],
        &[
            Step::Send("counter/src", "fanout", "5", Some("user:1")),
            Step::Erase("user:1"),
            Step::Send("counter/k9", "increment", "", None),
        ],
    );
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let d = &checked.diff;
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(checked.report.passed, "{text}");
    assert_eq!(d.summary.turns_prod, 7, "{text}");
    assert_eq!(d.summary.divergent_turns, 0, "{text}");
    assert_eq!(
        (d.summary.origins, d.summary.consequences),
        (0, 0),
        "{text}"
    );
    assert!(d.causes.is_empty(), "{text}");
    assert!(d.samples.origins.is_empty() && d.samples.consequences.is_empty());
    assert_eq!(d.summary.unverifiable, 6, "{text}");
    assert_eq!(checked.report.unverifiable, 6);
    assert_eq!(d.effects.removed + d.effects.added + d.effects.changed, 0);
    keep(&dir, "erased-fanout");
}

/// A timer of the erased subject is pending at the fork point. Its body in
/// the fork's store is a tombstone since the erasure, which the replay
/// handed to the guest still sealed: the check failed for a missing key.
/// The body reads `[erased]` now, and the timer's turn (a SUBJECT_ERASED
/// dead letter in production) is unverifiable.
#[test]
fn a_timer_of_an_erased_subject_pending_at_the_fork_point_is_unverifiable() {
    let dir = tempdir();
    let rt = rt();
    privacy_workload(
        &rt,
        dir.path(),
        &["counter"],
        &[
            Step::Send(
                "counter/t",
                "schedule",
                "2500 store\nNEEDLE",
                Some("user:1"),
            ),
            Step::Erase("user:1"),
            Step::Pause(Duration::from_millis(800)),
            Step::Send("counter/k1", "increment", "", None),
            // The timer fires here.
            Step::Pause(Duration::from_millis(2500)),
            Step::Send("counter/k9", "increment", "", None),
        ],
    );
    // The window starts at `counter/k1`: after the erasure, before the timer.
    let checked = check_dir(&rt, dir.path(), Duration::from_millis(3000));
    let d = &checked.diff;
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert_eq!(checked.report.root_inputs, 2, "{text}");
    assert!(checked.report.passed, "{text}");
    assert_eq!(d.summary.unverifiable, 1, "the timer's turn: {text}");
    assert_eq!(d.summary.divergent_turns, 0, "{text}");
    keep(&dir, "erased-pending-timer");
}

/// Issue #29 (workload d2, SQL): the replay skips the erased subject's
/// changeset, so until the erasure the actor database lacks a row that
/// production's `count` read. That `count` is unverifiable, not divergent;
/// the `count` after the erasure reads what production read and is verified.
#[test]
fn rows_an_erasure_removed_do_not_make_a_reader_diverge() {
    let dir = tempdir();
    let rt = rt();
    privacy_workload(
        &rt,
        dir.path(),
        &["notes"],
        &[
            Step::Send("notes/n1", "add", "note text", Some("user:1")),
            Step::Send("notes/n1", "count", "", None),
            Step::Erase("user:1"),
            Step::Send("notes/n1", "count", "", None),
        ],
    );
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let d = &checked.diff;
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(checked.report.passed, "{text}");
    assert_eq!(checked.report.root_inputs, 3);
    assert_eq!(d.summary.divergent_turns, 0, "{text}");
    assert_eq!(d.summary.origins, 0, "{text}");
    assert_eq!(d.responses.changed, 0, "{text}");
    // The erased `add` and the `count` that read its row.
    assert_eq!(d.summary.unverifiable, 2, "{text}");
    assert!(d.state.isolated.is_empty() && d.state.continuous.is_empty());
    keep(&dir, "erased-sql-reader");
}

/// Issue #29 (KV): the erased body of `forward` named the actor production
/// incremented. The replay increments another one, so production's write
/// to `counter/k2` is missing from the fork's state, and the `get` that read
/// it is unverifiable rather than a verified divergence, in both modes.
#[test]
fn a_reader_of_state_an_erased_turn_shaped_is_unverifiable() {
    let dir = tempdir();
    let rt = rt();
    privacy_workload(
        &rt,
        dir.path(),
        &["counter"],
        &[
            Step::Send("counter/w", "forward", "k2", Some("user:1")),
            Step::Send("counter/k2", "get", "", None),
            Step::Erase("user:1"),
            Step::Send("counter/k9", "increment", "", None),
        ],
    );
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let d = &checked.diff;
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(checked.report.passed, "{text}");
    assert_eq!(d.summary.divergent_turns, 0, "{text}");
    assert_eq!(d.responses.changed, 0, "{text}");
    // `forward`, the turn its message started (on another actor in the
    // replay) and the `get`.
    assert_eq!(d.summary.unverifiable, 3, "{text}");
    keep(&dir, "erased-kv-reader");
}

/// Issue #49: an erased state value reads as absent in a fork and marks the
/// turn that read it, also when the value was written inside the replayed
/// log: the writer and the reader are unverifiable (before, the reader got
/// the 8 bytes `[erased]` as present data, as long as the value it had read).
#[test]
fn a_reader_of_an_erased_state_value_is_unverifiable() {
    let dir = tempdir();
    let rt = rt();
    privacy_workload(
        &rt,
        dir.path(),
        &["counter-fetch-extra"],
        &[
            // `s` is "personal", sealed for user:1; `read` replies its length.
            Step::Send("counter/a", "subject", "", Some("user:1")),
            Step::Send("counter/a", "read", "", None),
            Step::Erase("user:1"),
            Step::Send("counter/k9", "increment", "", None),
        ],
    );
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let d = &checked.diff;
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(checked.report.passed, "{text}");
    assert_eq!(d.summary.divergent_turns, 0, "{text}");
    assert_eq!(d.summary.unverifiable, 2, "{text}");
    keep(&dir, "erased-value-reader");
}

/// Issue #29: the window starts after a turn wrote a value of the subject
/// and before its erasure. Production's erasure deletes the value; the
/// continuous replay follows that erasure, so the final states agree.
#[test]
fn an_erasure_in_the_window_removes_state_written_before_it() {
    let dir = tempdir();
    let rt = rt();
    privacy_workload(
        &rt,
        dir.path(),
        &["counter"],
        &[
            Step::Send("counter/a", "subject", "", Some("user:1")),
            Step::Pause(Duration::from_secs(4)),
            Step::Send("counter/k1", "increment", "", None),
            Step::Erase("user:1"),
            Step::Send("counter/k9", "increment", "", None),
        ],
    );
    // The window holds the last two root inputs, not the write. Between
    // them the erasure takes its snapshot: on a loaded machine that can
    // take a while, so the window is wide and the pause wider.
    let checked = check_dir(&rt, dir.path(), Duration::from_millis(2500));
    let d = &checked.diff;
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert_eq!(checked.report.root_inputs, 2, "{text}");
    assert!(checked.report.passed, "{text}");
    assert!(d.state.continuous.is_empty(), "{text}");
    assert_eq!(d.summary.unverifiable, 0, "{text}");
    keep(&dir, "erased-before-window");
}

/// S-16 (3): an erased request whose recorded outcome was a failure does not
/// become a divergence: the failure is replayed, not recomputed.
#[test]
fn an_erased_request_with_a_recorded_failure_is_not_divergence() {
    let dir = tempdir();
    let rt = rt();
    {
        let node = start(&rt, dir.path()).unwrap();
        rt.block_on(async {
            node.deploy(&guest("counter"), audit(), false, owner(&node))
                .await
                .unwrap();
            node.grant(
                "counter",
                "http:127.0.0.1",
                None,
                None,
                kronik_effects::InForks::Recorded,
                audit(),
                false,
                owner(&node),
            )
            .await
            .unwrap();
            node.set_privacy_mode(pb::PrivacyState::On, audit(), false, owner(&node))
                .await
                .unwrap();
            // `fetch` fails its turn on a fetch error; the target refuses, so
            // the turn and the recorded outcome both fail.
            let r = node
                .send(
                    ActorRef::parse("counter/bob").unwrap(),
                    subject_msg("fetch", "GET http://127.0.0.1:1/hook", "user:1"),
                    audit(),
                    false,
                    owner(&node),
                )
                .await
                .unwrap()
                .unwrap();
            assert!(!r.committed(), "{r:?}");
            node.erase_subject("user:1", audit(), false, owner(&node))
                .await
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
            let r = node
                .send(
                    ActorRef::parse("counter/k9").unwrap(),
                    msg("increment", ""),
                    audit(),
                    false,
                    owner(&node),
                )
                .await
                .unwrap()
                .unwrap();
            assert!(r.committed(), "{r:?}");
        });
    }
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    assert!(
        checked.report.passed,
        "{}",
        String::from_utf8_lossy(&checked.diff_bytes)
    );
    assert_eq!(checked.report.root_inputs, 2);
    assert_eq!(checked.report.unverifiable, 1);
    assert_eq!(checked.diff.summary.divergent_turns, 0);
}

/// S-16 (2): the erased turn is unverifiable, but it is not amnesty: a second
/// turn whose recording and replay genuinely differ still fails the check.
#[test]
fn a_real_divergence_still_fails_next_to_an_unverifiable_turn() {
    let dir = tempdir();
    let rt = rt();
    erased_workload(&rt, dir.path());
    let passed = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    assert!(passed.report.passed);
    assert_eq!(passed.report.unverifiable, 1);
    forge_failed(&rt, dir.path(), "counter/k9", "increment");

    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    assert!(!checked.report.passed, "{:?}", checked.report);
    assert!(
        checked.report.unverifiable >= 1,
        "the erased turn is still unverifiable: {:?}",
        checked.report
    );
    assert_eq!(checked.diff.summary.unverifiable, 1);
    assert!(checked.diff.summary.changed);
    assert!(
        checked.diff.summary.divergent_turns >= 1,
        "{}",
        String::from_utf8_lossy(&checked.diff_bytes)
    );
    keep(&dir, "erased-and-real");
}

/// Issue #73 (a), ADR 0109 point 7: notes/n1's
/// database has a table without `_subject`, and user:1's rows in its `notes`
/// table were erased in the window. This engine refuses a subject's write
/// to a table without `_subject`, so the erasure leaves both sides equal:
/// the actor's later SQL turns are verified, and a real change in one fails
/// the check. Before, every later SQL turn of the actor was unverifiable,
/// and the check passed.
#[test]
fn a_real_change_in_a_later_sql_turn_of_an_actor_with_an_erased_subject_fails() {
    let dir = tempdir();
    let rt = rt();
    privacy_workload(
        &rt,
        dir.path(),
        &["notes-untagged"],
        &[
            Step::Send("notes/n1", "add", "note text", Some("user:1")),
            Step::Erase("user:1"),
            Step::Send("notes/n1", "count", "", None),
        ],
    );
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(checked.report.passed, "{text}");
    // Only the turn whose input was erased.
    assert_eq!(checked.report.unverifiable, 1, "{text}");
    assert_eq!(checked.diff.summary.divergent_turns, 0, "{text}");

    forge_failed(&rt, dir.path(), "notes/n1", "count");
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(!checked.report.passed, "{text}");
    assert_eq!(checked.diff.summary.divergent_turns, 1, "{text}");
    assert_eq!(checked.diff.summary.unverifiable, 1, "{text}");
    keep(&dir, "erased-sql-untagged-table");
}

/// Issue #73 (b), ADR 0109 point 9: a turn
/// whose input is intact wrote `s` sealed for user:1, erased later. Its
/// guest read nothing erased, so it is replayed and compared like any other
/// turn, except for user:1's values, which no one can read again: it is not
/// unverifiable, and a real change in it (here its reply) fails the check.
/// Before, the erased write made the whole turn unverifiable, and the check
/// passed.
#[test]
fn a_turn_whose_outputs_alone_hold_an_erased_value_is_compared() {
    let dir = tempdir();
    let rt = rt();
    privacy_workload(
        &rt,
        dir.path(),
        &["counter"],
        &[
            // No subject on the input: `s` is sealed for user:1, `t` for
            // user:2.
            Step::Send("counter/a", "subject", "", None),
            Step::Erase("user:1"),
            Step::Send("counter/k9", "increment", "", None),
        ],
    );
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(checked.report.passed, "{text}");
    assert_eq!(checked.report.unverifiable, 0, "{text}");
    assert_eq!(checked.diff.summary.divergent_turns, 0, "{text}");

    // The same turn, recorded with a reply the code does not give.
    let mut t = recorded_turn(&rt, dir.path(), "counter/a", "subject");
    t.execution_id = String::new();
    t.causal_key = Some(pb::CausalKey {
        root: "forged-reply".into(),
        path: Vec::new(),
    });
    let Some(pb::outcome::Output::Reply(reply)) =
        t.outcome.as_mut().and_then(|o| o.output.as_mut())
    else {
        panic!("no reply: {:?}", t.outcome)
    };
    reply.body = Some(pb::Sealable::new_plain(None, b"forged"));
    append(&rt, dir.path(), t);
    let checked = check_dir(&rt, dir.path(), Duration::from_secs(6 * 3600));
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(!checked.report.passed, "{text}");
    assert_eq!(checked.diff.summary.divergent_turns, 1, "{text}");
    assert_eq!(checked.diff.summary.unverifiable, 0, "{text}");
    keep(&dir, "erased-output-only");
}

/// A data directory whose window holds calls: one to another actor, and a
/// chain (counter/a calls counter/b, whose `call` calls counter/x) whose
/// three turns run at once.
fn call_workload(dir: &Path) {
    let rt = rt();
    let node = start(&rt, dir).unwrap();
    rt.block_on(async {
        node.deploy(&guest("counter"), audit(), false, owner(&node))
            .await
            .unwrap();
        for (actor, body) in [
            ("counter/c", "counter/ledger increment"),
            ("counter/a", "counter/b call"),
        ] {
            let r = node
                .send(
                    ActorRef::parse(actor).unwrap(),
                    msg("call", body),
                    audit(),
                    false,
                    owner(&node),
                )
                .await
                .unwrap()
                .unwrap();
            assert!(r.committed(), "{r:?}");
        }
    });
}

/// F5: the check with one worker, the default on a one-CPU machine, over a
/// window with calls. Its instance pool had one instance per worker, but a
/// replayed call keeps its caller's instance while the callee runs, and the
/// check runs its continuous replay next to the worker: the fork's turn
/// failed with "maximum concurrent limit of 1 for component instances
/// reached", the check reported a divergence, and the startup gate refused
/// the new engine.
#[test]
fn a_check_with_one_worker_over_calls_passes() {
    let dir = tempdir();
    call_workload(dir.path());
    let rt = rt();
    let checked = rt
        .block_on(async {
            let env = Env::real(tokio::runtime::Handle::current());
            kronik_fork::upgrade::check(&env, dir.path(), Duration::from_secs(6 * 3600), 1, None)
                .await
        })
        .unwrap();
    let text = String::from_utf8_lossy(&checked.diff_bytes);
    assert!(checked.report.passed, "{text}");
    let s = &checked.diff.summary;
    assert_eq!(
        (s.root_inputs, s.divergent_turns, s.unverifiable),
        (2, 0, 0),
        "{text}"
    );
}

/// A pool without room for the window's calls stops the check as one that
/// could not run (the CLI says `UNAVAILABLE` and writes no report), never as
/// a divergence that would call the upgrade unsafe.
#[test]
fn a_check_without_room_for_its_calls_could_not_run() {
    let dir = tempdir();
    call_workload(dir.path());
    let rt = rt();
    let error = rt
        .block_on(async {
            let env = Env::real(tokio::runtime::Handle::current());
            kronik_fork::upgrade::check_with_pool(
                &env,
                dir.path(),
                Duration::from_secs(6 * 3600),
                1,
                None,
                kronik_runtime::PoolSize { concurrency: 2 },
            )
            .await
        })
        .err()
        .expect("the check could not run");
    assert!(
        matches!(
            error,
            kronik_fork::upgrade::CheckError::Replay(kronik_fork::ReplayError::Unavailable(_))
        ),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .starts_with("replay could not run: maximum concurrent limit of 2 for"),
        "{error}"
    );
}

/// #2063, #2123: the erasure and rebase floors that keep the check off a
/// snapshot that cannot start it come from the branch's `state.db`. A member
/// that follows a shard holds its snapshots and its log but no `state.db`,
/// which only the shard's leader writes: it reads the floors from its newest
/// snapshot and the log after it, and its check starts from that snapshot
/// and has the leader's verdict. A `state.db` that is there and cannot be
/// read stops the check with the read error; it does not take the floors as
/// absent and replay from the snapshot.
#[test]
fn a_check_without_state_db_reads_the_floors_of_the_newest_snapshot() {
    let dir = tempdir();
    let head = workload(dir.path());
    let rt = rt();
    let check = || {
        rt.block_on(async {
            let env = Env::real(tokio::runtime::Handle::current());
            kronik_fork::upgrade::check(&env, dir.path(), Duration::ZERO, 2, None).await
        })
    };
    let leader = check().unwrap().report;
    assert!(leader.passed);
    kronik_sched::snapshots::discard_state(dir.path(), "main").unwrap();
    let state = dir.path().join("branches/main/state.db");
    assert!(!state.exists());
    let (_, snapshot) = kronik_sched::snapshots::list(dir.path(), "main")
        .pop()
        .unwrap();
    let base = kronik_fork::pick_base(dir.path(), "main", head, false, None).unwrap();
    assert_eq!(base.map(|b| b.lsn), Some(snapshot.lsn));
    let follower = check().unwrap().report;
    assert_eq!(
        follower,
        UpgradeReport {
            checked_wall_ms: follower.checked_wall_ms,
            ..leader
        }
    );
    std::fs::write(&state, b"not a SQLite database").unwrap();
    let error = check().err().expect("a check with a corrupt state.db");
    assert!(
        matches!(
            error,
            kronik_fork::upgrade::CheckError::Base(kronik_fork::BaseError::Store(_))
        ),
        "{error}"
    );
}

/// #2123: a follower holds the snapshots from before an erasure until it has
/// fetched the leader's snapshot after it. With the erasure in the log after
/// its newest snapshot, its check does not start from one of them, which
/// still hold the erased subject's rows, also when that snapshot's own state
/// names an earlier erasure: it replays the log from its start instead. The
/// snapshot the follower keeps is taken between the two erasures, and a turn
/// after the second puts the window of the check after it.
#[test]
fn a_followers_check_does_not_start_before_an_erasure_after_its_snapshots() {
    let dir = tempdir();
    let aside = tempdir();
    let rt = rt();
    let node = start(&rt, dir.path()).unwrap();
    let snapshots = kronik_sched::snapshots::snapshots_dir(dir.path(), "main");
    let (kept, erased) = rt.block_on(async {
        let owner = || owner(&node);
        node.deploy(&guest("counter"), audit(), false, owner())
            .await
            .unwrap();
        node.set_privacy_mode(pb::PrivacyState::On, audit(), false, owner())
            .await
            .unwrap();
        let (mut kept, mut erased) = (0, 0);
        for subject in ["user:1", "user:2"] {
            for (actor, m) in [
                ("counter/a", subject_msg("increment", "", subject)),
                ("counter/b", msg("increment", "")),
            ] {
                let actor = ActorRef::parse(actor).unwrap();
                let r = node.send(actor, m, audit(), false, owner()).await;
                let r = r.unwrap().unwrap();
                assert!(r.committed(), "{r:?}");
                settle(&node, r.turn_id.lsn).await;
            }
            if subject == "user:2" {
                kept = node.snapshot("manual", owner()).await.unwrap().lsn;
                let copy = aside.path().join("kept");
                std::fs::create_dir(&copy).unwrap();
                let from = snapshots.join(format!("{kept:020}"));
                kronik_store::snapshot::copy_tree(&from, &copy).unwrap();
            }
            let done = node
                .erase_subject(subject, audit(), false, owner())
                .await
                .unwrap();
            erased = done.lsn.unwrap();
        }
        let b = ActorRef::parse("counter/b").unwrap();
        let r = node.send(b, msg("increment", ""), audit(), false, owner());
        assert!(r.await.unwrap().unwrap().committed());
        (kept, erased)
    });
    drop(node);

    let held = kronik_sched::snapshots::list(dir.path(), "main");
    assert!(held.iter().all(|(_, m)| m.lsn >= erased), "{held:?}");
    for (snapshot, _) in held {
        std::fs::remove_dir_all(snapshot).unwrap();
    }
    let copy = aside.path().join("kept");
    std::fs::rename(copy, snapshots.join(format!("{kept:020}"))).unwrap();
    kronik_sched::snapshots::discard_state(dir.path(), "main").unwrap();
    let floor = kronik_sched::snapshots::erasure_floor(dir.path(), "main").unwrap();
    assert_eq!(floor, Some(erased));
    let base = kronik_fork::pick_base(dir.path(), "main", erased, false, None).unwrap();
    assert!(base.is_none(), "started from the snapshot at {kept}");
    let checked = check_dir(&rt, dir.path(), Duration::ZERO);
    assert!(checked.report.fork_lsn > erased);
    assert!(
        checked.report.passed,
        "{}",
        String::from_utf8_lossy(&checked.diff_bytes)
    );
}
