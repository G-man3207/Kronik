//! I8 in forks (v0.1 security review H4, H5): a fork never gets a secret's
//! value, and its turns are scrubbed exactly like production's, so fork
//! logs, diff.json and diffs never hold a revealed value.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::*;
use kronik_core::error::ErrorCode;
use kronik_fork::diff::{DiffOptions, Mode};
use kronik_fork::proposal::Proposals;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;

const SECRET: &str = "VALUE-fork-8e31d0";

#[test]
fn a_fork_reveals_only_the_placeholder_and_writes_no_secret_value() {
    let (addr, _) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.rt.block_on(p.node.deploy(
        &std::fs::read(guest("leaky")).unwrap(),
        audit(),
        false,
        p.owner(),
    ))
    .unwrap();
    p.rt.block_on(
        p.node
            .secret_set("k1", SECRET.as_bytes().to_vec(), &audit(), false, p.owner()),
    )
    .unwrap();
    for cap in ["secret-reveal:k1", "http:127.0.0.1"] {
        p.rt.block_on(p.node.grant(
            "leaky",
            cap,
            None,
            None,
            kronik_effects::InForks::Recorded,
            audit(),
            false,
            p.owner(),
        ))
        .unwrap();
    }
    let fork_lsn = p.settle();
    let r = p.send("leaky/a", "reveal-fetch", &format!("k1 http://{addr}/x"));
    assert!(r.committed(), "{r:?}");
    p.settle();

    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    new_fork(&p, &props, "probe", fork_lsn, false, None);
    for mode in [Mode::Isolated, Mode::Continuous] {
        let d: serde_json::Value = serde_json::from_slice(&replay_fork(
            &p,
            &props,
            "probe",
            DiffOptions {
                mode,
                ..DiffOptions::default()
            },
            None,
        ))
        .unwrap();
        // The placeholder rebuilds production's (scrubbed) requests: every
        // effect is answered exactly, nothing changed.
        let s = &d["summary"];
        assert_eq!(
            (&s["changed"], &s["approximate"], &s["synthetic"]),
            (&false.into(), &0.into(), &0.into()),
            "{mode:?}: {d}"
        );
        assert!(!d.to_string().contains(SECRET), "{mode:?}: {d}");
        let md =
            String::from_utf8(p.rt.block_on(props.diff("probe", true, false)).unwrap()).unwrap();
        assert!(!md.contains(SECRET), "{md}");
    }
    drop(props);
    drop(p);
    let hits = files_with(dir.path(), SECRET.as_bytes());
    assert!(hits.is_empty(), "the secret value is in {hits:?}");
}

/// A turn whose secret it did not get recorded an error for the effect that
/// asked for it: a secret that does not exist, or, with a secret backend, one
/// that cannot be reached (the same recording, with another error). A fork
/// replays the recorded error exactly, whatever kind of effect asked.
///
/// `text` is sent as `name` to a counter whose secret `nokey` does not exist;
/// the guest of `fetch-ok` answers with the error, the others fail with it
/// (`committed` says which). Every effect of the replay must be answered from
/// the recording, in both modes, and no request is sent by anyone.
fn replay_of_an_effect_without_its_secret(name: &str, text: &str, committed: bool) {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for cap in ["secret:nokey", "secret-reveal:nokey", "http:127.0.0.1"] {
        p.grant(cap);
    }
    let fork_lsn = p.settle();
    let text = text.replace("ADDR", &addr);
    let turn = p.send("counter/a", name, &text);
    assert_eq!(turn.committed(), committed, "{name}: {turn:?}");
    p.settle();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the request had no credential"
    );

    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    new_fork(&p, &props, "probe", fork_lsn, false, None);
    for mode in [Mode::Isolated, Mode::Continuous] {
        let d: serde_json::Value = serde_json::from_slice(&replay_fork(
            &p,
            &props,
            "probe",
            DiffOptions {
                mode,
                ..DiffOptions::default()
            },
            None,
        ))
        .unwrap();
        let s = &d["summary"];
        assert_eq!(
            (
                &s["changed"],
                &s["divergent_turns"],
                &s["approximate"],
                &s["synthetic"]
            ),
            (&false.into(), &0.into(), &0.into(), &0.into()),
            "{name} {mode:?}: {d}"
        );
        assert!(s["exact"].as_u64() >= Some(1), "{name} {mode:?}: {d}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a fork sent a request");
}

#[test]
fn a_fork_replays_a_fetch_whose_secret_header_got_no_secret() {
    replay_of_an_effect_without_its_secret(
        "fetch-ok",
        "POST http://ADDR/x\nS x-api-key nokey {}\n\nbody",
        true,
    );
}

#[test]
fn a_fork_replays_an_hmac_whose_secret_does_not_exist() {
    replay_of_an_effect_without_its_secret("hmac", "nokey\ndata", false);
}

#[test]
fn a_fork_replays_a_reveal_whose_secret_does_not_exist_as_the_failure_it_was() {
    replay_of_an_effect_without_its_secret("reveal", "nokey", false);
}

/// Applies `edit` to the request of every `http.fetch` record in the log of a
/// node that is stopped: the effect result and the turn record that hold it.
/// Returns how many records changed.
fn rewrite_the_fetch_records(
    data: &std::path::Path,
    mut edit: impl FnMut(&mut pb::EffectRecord, &mut pb::HttpEffectRequest) -> bool,
) -> usize {
    let log = data.join("branches/main/log");
    let mut rewritten = 0;
    for start in kronik_log::segment_starts(&log).unwrap() {
        let path = log.join(kronik_log::segment_name(start));
        kronik_log::rewrite_segment(&path, |_lsn, record| {
            let effects: Vec<&mut pb::EffectRecord> = match record {
                Record::EffectResult(result) => result.effect.iter_mut().collect(),
                Record::TurnRecord(turn) => turn.effects.iter_mut().collect(),
                _ => return Ok(false),
            };
            let mut changed = false;
            for effect in effects.into_iter().filter(|e| e.kind == "http.fetch") {
                let Some(pb::sealable::Value::Plain(bytes)) = effect
                    .request
                    .as_ref()
                    .and_then(|request| request.value.as_ref())
                else {
                    continue;
                };
                let mut request =
                    pb::HttpEffectRequest::decode(bytes.as_slice()).map_err(|e| e.to_string())?;
                if !edit(effect, &mut request) {
                    continue;
                }
                if let Some(pb::sealable::Value::Plain(bytes)) = effect
                    .request
                    .as_mut()
                    .and_then(|request| request.value.as_mut())
                {
                    *bytes = request.encode_to_vec();
                }
                changed = true;
            }
            rewritten += usize::from(changed);
            Ok(changed)
        })
        .unwrap();
    }
    rewritten
}

#[test]
fn a_fork_matches_each_headers_own_template_for_the_same_secret() {
    use kronik_effects::http::{fingerprint_v2, prepared_target};

    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.rt.block_on(
        p.node
            .secret_set("k1", SECRET.as_bytes().to_vec(), &audit(), false, p.owner()),
    )
    .unwrap();
    p.grant("secret:k1");
    p.grant("http:127.0.0.1");
    let fork_lsn = p.settle();
    let spec = format!("POST http://{addr}/x\nS x-first k1 Bearer {{}}\nS x-second k1 Key {{}}");
    assert_eq!(http_body(&p.http("a", "fetch", &spec)), "200 charged 1");

    let same = replay(&p, None, fork_lsn, &opts(Mode::Both), 1).diff;
    assert!(!same.summary.changed);
    assert_eq!(same.summary.exact, 1);
    drop(p);

    let rewritten = rewrite_the_fetch_records(dir.path(), |effect, request| {
        let Some(pb::http_effect_header::Value::Secret(second)) = &mut request.headers[1].value
        else {
            panic!("expected a second secret header");
        };
        assert_eq!(second.template, "Key {}");
        second.template = "Bearer {}".into();
        effect.fingerprint = fingerprint_v2(request, &prepared_target(request).unwrap()).unwrap();
        true
    });
    assert!(rewritten >= 2);

    let p = Proc::reopen(dir.path());
    let changed = replay(&p, None, fork_lsn, &opts(Mode::Both), 1).diff;
    assert_eq!((changed.summary.exact, changed.summary.approximate), (0, 1));
    assert_eq!(changed.effects.changed, 1);
    assert_eq!(changed.effects.items[0].grounding, "approximate");
    assert_eq!(changed.responses.changed, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "a fork sent a request");
}

/// Damages every `http.fetch` record in the log of a node that is stopped: the
/// effect becomes a timeout (no response, an error text) and its secret
/// reference loses its version and hash, the name and the template staying.
/// Returns how many records changed.
fn damage_the_fetch_records(data: &std::path::Path) -> usize {
    rewrite_the_fetch_records(data, |effect, request| {
        let mut changed = false;
        for header in &mut request.headers {
            if let Some(pb::http_effect_header::Value::Secret(reference)) = &mut header.value {
                reference.version = 0;
                reference.wide_version = 0;
                reference.version_hash.clear();
                changed = true;
            }
        }
        effect.status = pb::EffectStatus::Timeout as i32;
        effect.error = "no response within 2000 ms".into();
        effect.response = None;
        changed
    })
}

/// A fork at `lsn`, replayed in isolation: its diff, or why it could not be made.
fn replay_probe(
    p: &Proc,
    dir: &std::path::Path,
    name: &str,
    lsn: u64,
) -> Result<serde_json::Value, kronik_core::error::ApiError> {
    let props = Arc::new(Proposals::open(p.node.clone(), dir.to_path_buf()).unwrap());
    new_fork(p, &props, name, lsn, false, None);
    p.rt.block_on(props.fork_replay(
        name,
        None,
        DiffOptions {
            mode: Mode::Isolated,
            ..DiffOptions::default()
        },
        None,
        p.owner(),
    ))?;
    Ok(diff_json(p, &props, name))
}

/// Production records a secret header without a version only for an effect that
/// did not get its secret: the secret does not exist, the backend could not be
/// had, or an unsafe effect was ended as outcome unknown without asking. A
/// fetch record that has one and another status is damaged, and a fork must
/// refuse it, not replay it as if it matched.
///
/// A real turn with a real secret is replayed (it matches). Then its records
/// are damaged on disk, while the node is stopped: a timeout, with the version
/// of the secret gone. The node still certifies its inventory, because its scan
/// takes an unresolved reference of an effect that did not succeed, so the
/// replay of the same fork point is stopped by the fork's own check and by
/// nothing else. (A *successful* record with one is stopped earlier: the scan
/// refuses it, the inventory cannot be certified, and every read that scrubs,
/// replays included, answers 503; the unit test of `may_lack_its_secret` has it.)
#[test]
fn a_fork_refuses_a_fetch_record_that_lacks_its_secret_version_without_a_reason() {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.rt.block_on(
        p.node
            .secret_set("k1", SECRET.as_bytes().to_vec(), &audit(), false, p.owner()),
    )
    .unwrap();
    for cap in ["secret:k1", "http:127.0.0.1"] {
        p.grant(cap);
    }
    let fork_lsn = p.settle();
    let turn = p.send(
        "counter/a",
        "fetch-ok",
        &format!("POST http://{addr}/x\nS x-api-key k1 {{}}\n\nbody"),
    );
    assert!(turn.committed(), "{turn:?}");
    p.settle();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let d = replay_probe(&p, dir.path(), "control", fork_lsn).unwrap();
    let s = &d["summary"];
    assert_eq!(
        (&s["changed"], &s["approximate"], &s["synthetic"]),
        (&false.into(), &0.into(), &0.into()),
        "{d}"
    );
    assert!(s["exact"].as_u64() >= Some(1), "{d}");
    drop(p);

    // The damage, on disk. The state is derived from the log, so it goes and is
    // rebuilt at the next start.
    assert!(damage_the_fetch_records(dir.path()) >= 2);
    let branch = dir.path().join("branches/main");
    for name in ["state.db", "state.db-wal", "state.db-shm"] {
        let _ = std::fs::remove_file(branch.join(name));
    }
    let _ = std::fs::remove_dir_all(branch.join("sql"));
    let _ = std::fs::remove_dir_all(dir.path().join("snapshots"));
    let p = Proc::reopen(dir.path());
    // A 503 for a certificate that is not there yet is not the answer under test.
    p.rt.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(60),
            p.node.secret_cycle_settled(),
        )
        .await
    })
    .expect("the secret cycle never settled");
    let error = replay_probe(&p, dir.path(), "damaged", fork_lsn).unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretUnavailable, "{error}");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "a fork sent a request");
}

/// A fork finds the recorded reference of a secret header by the live gate's
/// rule (`saved_header_reference`, #883). A recording that carries one secret
/// in two headers at different versions is ambiguous, and the fork refuses it
/// as a rerun in production does, instead of taking each header's reference
/// by its exact name.
///
/// A real turn sends `k1` in two headers, both at its first version. After a
/// rotation another turn records the second version. The first turn's second
/// header is then pointed at that version on disk, while the node is stopped:
/// a version the ledger holds, so the node still certifies its inventory and
/// the fork's own rule is what stops the replay.
#[test]
fn a_fork_refuses_an_ambiguous_recorded_secret_header() {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let set = |p: &Proc, value: &str| {
        p.rt.block_on(p.node.secret_set(
            "k1",
            value.as_bytes().to_vec(),
            &audit(),
            false,
            p.owner(),
        ))
        .unwrap();
    };
    set(&p, SECRET);
    for cap in ["secret:k1", "http:127.0.0.1"] {
        p.grant(cap);
    }
    let fork_lsn = p.settle();
    let first = p.send(
        "counter/a",
        "fetch-ok",
        &format!("POST http://{addr}/first\nS x-api-key k1 {{}}\nS x-other-key k1 {{}}\n\nbody"),
    );
    assert!(first.committed(), "{first:?}");
    set(&p, "VALUE-fork-rotated-41c7");
    let second = p.send(
        "counter/a",
        "fetch-ok",
        &format!("POST http://{addr}/second\nS x-api-key k1 {{}}\n\nbody"),
    );
    assert!(second.committed(), "{second:?}");
    p.settle();
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let d = replay_probe(&p, dir.path(), "control", fork_lsn).unwrap();
    let s = &d["summary"];
    assert_eq!(
        (&s["changed"], &s["approximate"], &s["synthetic"]),
        (&false.into(), &0.into(), &0.into()),
        "{d}"
    );
    drop(p);

    let secret_reference = |request: &mut pb::HttpEffectRequest, index: usize| match request.headers
        [index]
        .value
        .as_mut()
    {
        Some(pb::http_effect_header::Value::Secret(reference)) => reference.clone(),
        other => panic!("header {index} records no secret: {other:?}"),
    };
    let mut rotated = None;
    rewrite_the_fetch_records(dir.path(), |_, request| {
        if request.url.ends_with("/second") {
            rotated = Some(secret_reference(request, 0));
        }
        false
    });
    let rotated = rotated.expect("the second turn's recorded reference");
    let rewritten = rewrite_the_fetch_records(dir.path(), |_, request| {
        if !request.url.ends_with("/first") {
            return false;
        }
        assert_eq!(request.headers.len(), 2, "{request:?}");
        let original = secret_reference(request, 1);
        assert_ne!(original.version_hash, rotated.version_hash);
        if let Some(pb::http_effect_header::Value::Secret(reference)) =
            request.headers[1].value.as_mut()
        {
            reference.version = rotated.version;
            reference.wide_version = rotated.wide_version;
            reference.version_hash = rotated.version_hash.clone();
        }
        true
    });
    assert!(rewritten >= 2, "{rewritten} records rewritten");
    let branch = dir.path().join("branches/main");
    for name in ["state.db", "state.db-wal", "state.db-shm"] {
        let _ = std::fs::remove_file(branch.join(name));
    }
    let _ = std::fs::remove_dir_all(branch.join("sql"));
    let _ = std::fs::remove_dir_all(dir.path().join("snapshots"));
    let p = Proc::reopen(dir.path());
    p.rt.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(60),
            p.node.secret_cycle_settled(),
        )
        .await
    })
    .expect("the secret cycle never settled");
    // The live gate's host failure: the turn is abandoned, so the replay is.
    let error = replay_probe(&p, dir.path(), "ambiguous", fork_lsn).unwrap_err();
    assert!(
        error
            .message
            .contains("The recorded header reference is ambiguous"),
        "{error}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2, "a fork sent a request");
}
