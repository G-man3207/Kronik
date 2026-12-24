//! Replay and diff tests against a real node's recorded history
//! (docs/design/m3-fork.md §10).

// Test helpers may unwrap; the test HTTP server uses plain std threads.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use kronik_core::authority::AuthLease;
use kronik_core::env::{BoxFuture, Clock, HttpRequest, HttpResponse, Net, NetError};
use kronik_fork::diff::{DiffOptions, Mode};
use kronik_fork::replay::{Continuous, Progress};
use kronik_fork::{ForkKind, ProductionIndex, ReplayOutput, ReplaySetup, config_at, fork_kinds};
use kronik_runtime::TurnLimits;
use serde_json::Value;

/// The progress counters of `kronik proposal status` advance in both modes
/// and end equal to their totals (review L7).
#[test]
fn progress_counters_end_at_their_totals() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    for i in 0..6 {
        p.http("a", "increment", "");
        p.send(&format!("counter/m{}", i % 2), "increment", "");
    }
    let progress = Arc::new(Progress::default());
    let out = replay_with(
        &p,
        Some("counter-step2"),
        fork_lsn,
        &opts(Mode::Both),
        2,
        None,
        Some(progress.clone()),
    );
    let roots = out.diff.summary.root_inputs;
    let n = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
    assert_eq!(roots, 12);
    assert_eq!(n(&progress.isolated_total), roots);
    assert_eq!(n(&progress.isolated_done), roots);
    assert_eq!(n(&progress.continuous_total), roots);
    assert_eq!(n(&progress.continuous_done), roots);
}

/// A clock whose every sleep ends once the replay finished `root` root
/// inputs.
struct DeadlineAtRoot {
    progress: Arc<Progress>,
    root: u64,
}

impl Clock for DeadlineAtRoot {
    fn wall_ms(&self) -> u64 {
        0
    }

    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }

    fn sleep(&self, _: Duration) -> BoxFuture<'static, ()> {
        let (progress, root) = (self.progress.clone(), self.root);
        Box::pin(std::future::poll_fn(move |cx| {
            if progress.continuous_done.load(Ordering::Relaxed) >= root {
                return std::task::Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }))
    }
}

/// #1992: a rebase's last round stops at the turn where the pause's
/// deadline passes, also when no turn waits for anything.
#[test]
fn a_deadline_stops_a_rebase_replay_between_turns() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    for _ in 0..40 {
        p.http("a", "increment", "");
    }
    let to = p.settle();
    let progress = Arc::new(Progress::default());
    let mut env = p.node.env().clone();
    env.clock = Arc::new(DeadlineAtRoot {
        progress: progress.clone(),
        root: 10,
    });
    p.rt.block_on(async {
        let index = Arc::new(
            ProductionIndex::load_from(p.node.reader(), None, fork_lsn, to)
                .await
                .unwrap(),
        );
        let code = p.node.code().clone();
        let kinds = fork_kinds(
            &index,
            fork_lsn,
            |h| code.get(h).map_err(|e| e.to_string()),
            &[],
        )
        .unwrap()
        .kinds;
        let mut setup = ReplaySetup::new(
            "r-test".into(),
            index.clone(),
            kinds,
            config_at(&index, fork_lsn),
            p.node.secrets().cloned(),
            p.owner(),
        );
        setup.rebase = true;
        setup.progress = Some(progress.clone());
        let mut replay = Continuous::start(Arc::new(setup), &[]).unwrap();
        let stopped = env.timeout(Duration::from_secs(1), replay.run()).await;
        assert!(stopped.is_err(), "the replay ran past its deadline");
    });
    assert_eq!(progress.continuous_total.load(Ordering::Relaxed), 40);
    assert_eq!(progress.continuous_done.load(Ordering::Relaxed), 10);
}

#[test]
fn identity_step2_isolation_drift_workers_and_sampling() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    let keys = ["a", "b", "c"];
    for i in 0..10 {
        for k in keys {
            p.http(k, "increment", "");
        }
        p.send(&format!("counter/m{}", i % 2), "increment", "");
    }
    assert_eq!(http_body(&p.http("a", "increment", "")), "11");
    let http_inputs = 31;

    let same = replay(&p, None, fork_lsn, &opts(Mode::Both), 2);
    let s = &same.diff.summary;
    assert!(!s.changed, "{}", String::from_utf8_lossy(&same.bytes));
    assert_eq!((s.root_inputs, s.replayed, s.divergent_turns), (41, 41, 0));
    assert_eq!(s.turns_prod, s.turns_fork);
    assert_eq!(same.diff.responses.unchanged, http_inputs);
    assert_eq!(s.confidence, 1.0);

    let both = replay(&p, Some("counter-step2"), fork_lsn, &opts(Mode::Both), 2);
    let d = &both.diff;
    assert!(d.summary.changed);
    assert_eq!(d.responses.changed, http_inputs);
    assert_eq!(d.summary.synthetic, 0);
    assert_eq!(d.summary.origins, 41);
    assert_eq!(d.state.isolated.len(), 41);
    // Isolation: the last request on counter/a ran on production's state
    // (n = 10), so the fork answers 12, not 22.
    let last = d.responses.items.last().unwrap();
    assert_eq!(last.route, "POST /counter/{key}/{op}");
    let v = serde_json::to_value(&last.body).unwrap();
    // The bodies parse as JSON numbers: one replace at the root.
    assert_eq!(v[0]["op"], "replace");
    assert_eq!(v[0]["path"], "");
    assert_eq!(v[0]["prod"], 11);
    assert_eq!(v[0]["fork"], 12);
    // Continuous: counter/a drifts to 22 (production 11).
    let a = d
        .state
        .continuous
        .iter()
        .find(|s| s.actor == "counter/a")
        .unwrap();
    assert_eq!(
        (a.keys[0].prod.as_str(), a.keys[0].fork.as_str()),
        (Some("11"), Some("22"))
    );
    assert_eq!(d.cumulative.actors_changed, 5);
    let j = json(&both);
    assert_eq!(j["schema"], "kronik.diff/v1");
    assert_eq!(j["causes"][0]["input"], "POST /counter/{key}/{op}");
    assert_eq!(j["causes"][0]["origins"], 31);
    assert_eq!(j["causes"][1]["input"], "message increment");
    assert_eq!(j["causes"][1]["origins"], 10);

    // Same fork and code twice: identical bytes; 1, 4 and 16 workers too.
    let iso = |w| {
        replay(
            &p,
            Some("counter-step2"),
            fork_lsn,
            &opts(Mode::Isolated),
            w,
        )
    };
    let one = iso(1);
    assert_eq!(one.bytes, iso(1).bytes);
    assert_eq!(one.bytes, iso(4).bytes);
    assert_eq!(one.bytes, iso(16).bytes);
    assert_eq!(one.hash, kronik_fork::diff::diff_hash(&one.bytes));

    // Sampling: deterministic, stratified, coverage in the summary.
    let sampled = DiffOptions {
        mode: Mode::Isolated,
        sample: 0.25,
        ..DiffOptions::default()
    };
    let s1 = replay(&p, Some("counter-step2"), fork_lsn, &sampled, 2);
    let s2 = replay(&p, Some("counter-step2"), fork_lsn, &sampled, 3);
    assert_eq!(s1.bytes, s2.bytes);
    // Strata: POST /counter/{key}/{op} (31 -> 8), message increment (10 -> 3).
    assert_eq!(s1.diff.summary.replayed, 11);
    assert_eq!(s1.diff.summary.sample, kronik_fork::diff::r6(11.0 / 41.0));
    // Issue #1351: a sample is not a prefix of the window, so an isolated
    // replay of one verifies no root input of it. Continuous replay runs
    // every root, sample or not: `both` verifies the whole window.
    assert_eq!(s1.diff.summary.verified_through_lsn, fork_lsn);
    assert_eq!(
        both.diff.summary.verified_through_lsn,
        both.diff.base.to_lsn
    );
    let both_sampled = replay(
        &p,
        Some("counter-step2"),
        fork_lsn,
        &DiffOptions {
            mode: Mode::Both,
            ..sampled.clone()
        },
        2,
    );
    assert_eq!(both_sampled.diff.summary.replayed, 11);
    assert_eq!(
        both_sampled.diff.summary.verified_through_lsn,
        both_sampled.diff.base.to_lsn
    );
    assert!(both_sampled.diff.base.to_lsn > fork_lsn);

    let md = kronik_fork::markdown::render(&both.diff, None);
    assert!(md.contains("41 origins"), "{md}");
    assert_eq!(md, kronik_fork::markdown::render(&both.diff, None));
}

/// Isolated replay where a second worker splits the first worker's range
/// mid-chunk (as the continuous replay's task does in both modes once it is
/// done) gives the same diff bytes as one worker without a split.
#[test]
fn isolated_split_mid_chunk_gives_the_same_diff() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    for i in 0..60 {
        p.http(["a", "b", "c"][i % 3], "increment", "");
        if i % 4 == 0 {
            p.send(&format!("counter/m{}", i % 2), "increment", "");
        }
    }
    let to = p.settle();
    let node = p.node.clone();
    let (split, whole) = p.rt.block_on(async move {
        let index = Arc::new(
            ProductionIndex::load_from(node.reader(), None, fork_lsn, to)
                .await
                .unwrap(),
        );
        let bytes = std::fs::read(guest("counter-step2")).unwrap();
        let (hash, program) = node.code().add(&bytes).unwrap();
        let m = program.describe(TurnLimits::default()).await.unwrap();
        let new = [(
            m.kind.clone(),
            ForkKind {
                hash,
                program,
                schema_version: m.schema_version,
            },
        )];
        let code = node.code().clone();
        let fc = fork_kinds(
            &index,
            fork_lsn,
            |h| code.get(h).map_err(|e| e.to_string()),
            &new,
        )
        .unwrap();
        let setup = Arc::new(ReplaySetup::recorded(
            "f-test".into(),
            index.clone(),
            fc.kinds,
            config_at(&index, fork_lsn),
            node.secrets().cloned(),
        ));
        let env = node.env();
        let roots = index.roots.clone();
        let options = opts(Mode::Isolated);
        let diff = |trees: &[kronik_fork::replay::TreeResult]| {
            kronik_fork::diff::build(kronik_fork::diff::DiffInput {
                fork: "f-test",
                proposal_id: None,
                index: &index,
                before: fc.before.clone(),
                after: fc.after.clone(),
                options: &options,
                isolated: Some(trees),
                continuous: None,
                rebase: false,
            })
            .unwrap()
            .to_bytes()
        };
        let whole = kronik_fork::replay::isolated(env, setup.clone(), roots.clone(), 1)
            .await
            .unwrap();
        // One range of every root; a second worker splits it at once.
        let split = kronik_fork::replay::isolated_split(env, setup, roots, 1, 1, 2)
            .await
            .unwrap();
        (diff(&split), diff(&whole))
    });
    assert!(serde_json::from_slice::<Value>(&whole).unwrap()["summary"]["changed"] == true);
    assert_eq!(split, whole);
}

#[test]
fn one_origin_with_1000_consequences() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    assert_eq!(http_body(&p.http("src", "fanout", "1000")), "1");
    p.wait_kv("counter/f999", "last");
    let out = replay(
        &p,
        Some("counter-step2"),
        fork_lsn,
        &opts(Mode::Isolated),
        2,
    );
    let d = &out.diff;
    assert_eq!((d.summary.origins, d.summary.consequences), (1, 1000));
    assert_eq!(d.summary.turns_prod, 1001);
    assert_eq!(d.causes.len(), 1);
    let c = &d.causes[0];
    assert_eq!(
        (c.kind.as_str(), c.input.as_str()),
        ("counter", "POST /counter/{key}/{op}")
    );
    assert_eq!((c.origins, c.consequences, c.root_inputs), (1, 1000, 1));
    assert!(c.samples[0].starts_with("f-test:r") && c.samples[0].ends_with(".0"));
}

#[test]
fn approximate_effects_and_no_live_requests() {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:127.0.0.1");
    let fork_lsn = p.settle();
    for i in 0..5 {
        let spec = format!("POST http://{addr}/v1/charges/{}\n\namount=10", 1000 + i);
        assert_eq!(
            http_body(&p.http("pay", "fetch-ok", &spec)),
            format!("200 charged {}", i + 1)
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 5);

    let same = replay(&p, None, fork_lsn, &opts(Mode::Both), 2);
    let s = &same.diff.summary;
    assert!(!s.changed);
    // Both modes ran, the isolated part counts groundings.
    assert_eq!(
        (s.exact, s.approximate, s.synthetic, s.confidence),
        (5, 0, 0, 1.0)
    );

    let v2 = replay(&p, Some("counter-body-v2"), fork_lsn, &opts(Mode::Both), 2);
    let d = &v2.diff;
    assert_eq!(
        (d.summary.exact, d.summary.approximate, d.summary.synthetic),
        (0, 5, 0)
    );
    assert!(d.summary.confidence < 1.0);
    assert_eq!(d.grounding.len(), 1);
    let g = &d.grounding[0];
    assert_eq!(
        (
            g.kind.as_str(),
            g.method.as_str(),
            g.host.as_str(),
            g.route.as_str(),
            g.approximate
        ),
        ("http.fetch", "POST", "127.0.0.1", "/v1/charges/{}", 5)
    );
    assert_eq!(d.effects.changed, 5);
    let f = &d.effects.items[0].fields;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].field, "body");
    assert_eq!(f[0].fork, "amount=10 v2");
    assert_eq!(d.responses.changed, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 5);
}

#[test]
fn introduced_errors() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    p.http("a", "increment", "");
    for _ in 0..3 {
        p.send("counter/a", "get", "");
    }
    let out = replay(&p, Some("counter-fail-get"), fork_lsn, &opts(Mode::Both), 2);
    let e = &out.diff.errors;
    assert_eq!((e.introduced, e.fixed), (3, 0));
    assert_eq!(e.items[0].error_code, "TURN_FAILED");
    assert_eq!(e.items[0].message, "get is broken in this build");
    assert_eq!(e.items[0].input, "message get");
    assert_eq!(out.diff.samples.errors_introduced.len(), 3);
}

/// Identity replay of 10 000 recorded requests (slow in debug builds; run
/// with `cargo test --release -p kronik-fork -- --ignored`).
#[test]
#[ignore]
fn identity_replay_of_10k_requests() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    for i in 0..10_000 {
        p.http(&format!("k{}", i % 100), "increment", "");
    }
    for mode in [Mode::Isolated, Mode::Continuous] {
        let out = replay(&p, None, fork_lsn, &opts(mode), 4);
        let s = &out.diff.summary;
        assert!(!s.changed, "{mode:?}");
        assert_eq!((s.root_inputs, s.divergent_turns), (10_000, 0));
    }
}

/// The webhook-relay-rs scenario of M3: four webhooks relayed (each signed
/// with `crypto.hmac-sha256`, then sent with `http.fetch`), an identity
/// replay that must be unchanged, and a replay of the `body-v2` build, which
/// forwards a changed body. `signing` is the in-forks mode of the signing
/// key's grant (ADR 0112). Returns the `body-v2` replay and the test
/// server's request count.
fn webhook_relay_body_v2(signing: kronik_effects::InForks) -> (ReplayOutput, Arc<AtomicUsize>) {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let a = audit();
    let wasm = std::fs::read(guest("webhook-relay")).unwrap();
    p.rt.block_on(p.node.deploy(&wasm, a.clone(), false, p.owner()))
        .unwrap();
    p.rt.block_on(p.node.secret_set(
        "relay-signing-key",
        b"test-signing-key".to_vec(),
        &a,
        false,
        p.owner(),
    ))
    .unwrap();
    // The mode matters only for the secret: fork crypto is the only reader.
    for (cap, mode) in [
        ("http:127.0.0.1", kronik_effects::InForks::Recorded),
        ("secret:relay-signing-key", signing),
    ] {
        p.rt.block_on(p.node.grant(
            "webhook-relay",
            cap,
            None,
            None,
            mode,
            a.clone(),
            false,
            p.owner(),
        ))
        .unwrap();
    }
    let target = format!("{{\"target\":\"http://{addr}/relay\"}}");
    let m = kronik_proto::log::v1::Message {
        name: "configure".into(),
        content_type: "application/json".into(),
        body: plain(&target),
        blobs: vec![],
        retained_compensation_source: None,
    };
    let r = p.rt.block_on(p.node.send(
        kronik_core::ids::ActorRef::parse("webhook-relay/shop").unwrap(),
        m,
        a,
        false,
        p.owner(),
    ));
    assert!(r.unwrap().unwrap().committed());
    let fork_lsn = p.settle();
    for i in 0..4 {
        let http = kronik_proto::log::v1::HttpInput {
            method: "POST".into(),
            path: "/hooks/shop".into(),
            params: vec![kronik_proto::log::v1::Param {
                name: "key".into(),
                value: "shop".into(),
                sealed_value: None,
            }],
            body: Some(kronik_proto::log::v1::Body {
                value: Some(kronik_proto::log::v1::body::Value::Inline(
                    plain(&format!("{{\"order\":{i}}}")).unwrap(),
                )),
            }),
            route: "/hooks/{key}".into(),
            ..Default::default()
        };
        let actor = kronik_core::ids::ActorRef::parse("webhook-relay/shop").unwrap();
        let w = match p.node.ingress(actor, http, None).unwrap() {
            kronik_sched::Ingress::Started(w) => w,
            _ => panic!("expected a new root input"),
        };
        let t = p.rt.block_on(w.wait()).unwrap();
        assert!(t.committed());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    // The same code signs the same bodies: every call matches its
    // recording, in either mode.
    let same = replay(&p, None, fork_lsn, &opts(Mode::Both), 2);
    assert!(
        !same.diff.summary.changed,
        "{}",
        String::from_utf8_lossy(&same.bytes)
    );
    let v2 = replay(
        &p,
        Some("webhook-relay-body-v2"),
        fork_lsn,
        &opts(Mode::Both),
        2,
    );
    (v2, hits)
}

/// webhook-relay-rs with a changed request body: changed effects,
/// approximate grounding, confidence below 1, grounding per target; the
/// signature is recomputed on the host (exact).
///
/// The signing key's grant is pinned to `compute`. New grants default to
/// `recorded` (ADR 0112), which denies the signature of a changed body in
/// the fork, so no request is sent and nothing is approximate (see the next
/// test). This test keeps proving the M3 acceptance scenario, which needs
/// the fork to sign the changed body.
#[test]
fn webhook_relay_with_a_changed_body() {
    let (v2, hits) = webhook_relay_body_v2(kronik_effects::InForks::Compute);
    let d = &v2.diff;
    assert!(d.summary.confidence < 1.0, "{:?}", d.summary);
    assert_eq!(d.summary.synthetic, 0);
    let fetch = d.grounding.iter().find(|g| g.kind == "http.fetch").unwrap();
    assert_eq!(
        (
            fetch.method.as_str(),
            fetch.host.as_str(),
            fetch.route.as_str(),
            fetch.approximate
        ),
        ("POST", "127.0.0.1", "/relay", 4)
    );
    let hmac = d
        .grounding
        .iter()
        .find(|g| g.kind == "crypto.hmac-sha256")
        .unwrap();
    assert_eq!(
        (hmac.host.as_str(), hmac.exact, hmac.approximate),
        ("relay-signing-key", 4, 0)
    );
    let fetches: Vec<_> = d
        .effects
        .items
        .iter()
        .filter(|e| e.kind == "http.fetch")
        .collect();
    assert_eq!(fetches.len(), 4);
    let fields: Vec<&str> = fetches[0].fields.iter().map(|f| f.field.as_str()).collect();
    assert!(
        fields.contains(&"body") && fields.contains(&"header:x-signature"),
        "{fields:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 4);
}

/// The same changed body with the default mode of a new grant, `recorded`
/// (ADR 0112). The fork does not sign the changed body: its HMAC has no
/// recording, so the call is denied with `replay: no recording` and graded
/// synthetic (`fail-closed`). webhook-relay-rs then fails the delivery
/// without sending it, so production's four `http.fetch` effects are
/// missing from the fork (removed, not approximate), each webhook's answer
/// turns from 200 into 502, and with no exact or approximate answer left
/// the confidence is 0.
#[test]
fn webhook_relay_with_a_changed_body_and_a_recorded_grant() {
    let (v2, hits) = webhook_relay_body_v2(kronik_effects::InForks::Recorded);
    let d = &v2.diff;
    let s = &d.summary;
    assert_eq!((s.exact, s.approximate, s.synthetic), (0, 0, 4), "{s:?}");
    assert_eq!(s.synthetic_by.get("fail-closed"), Some(&4), "{s:?}");
    assert_eq!(s.confidence, 0.0, "{s:?}");
    assert_eq!(s.divergent_turns, 4, "{s:?}");
    // The denied signatures are the only grounding: the fork sent nothing.
    let rows: Vec<_> = d
        .grounding
        .iter()
        .map(|g| {
            (
                g.kind.as_str(),
                g.host.as_str(),
                g.exact,
                g.approximate,
                g.synthetic,
            )
        })
        .collect();
    assert_eq!(rows, [("crypto.hmac-sha256", "relay-signing-key", 0, 0, 4)]);
    let e = &d.effects;
    assert_eq!((e.added, e.removed, e.changed), (0, 4, 4), "{e:?}");
    for item in &e.items {
        match item.change.as_ref() {
            // Signed data changed, so the fingerprint did.
            "changed" => assert_eq!(
                (
                    item.kind.as_str(),
                    item.grounding.as_ref(),
                    item.simulator.as_deref()
                ),
                ("crypto.hmac-sha256", "synthetic", Some("fail-closed")),
                "{item:?}"
            ),
            "removed" => assert_eq!(
                (
                    item.kind.as_str(),
                    item.method.as_str(),
                    item.host.as_str(),
                    item.route.as_str()
                ),
                ("http.fetch", "POST", "127.0.0.1", "/relay"),
                "{item:?}"
            ),
            other => panic!("unexpected {other} effect: {item:?}"),
        }
    }
    // The relay answers with the failed delivery record.
    assert_eq!(d.responses.changed, 4);
    let r = &d.responses.items[0];
    assert_eq!((r.status.prod, r.status.fork), (Some(200), Some(502)));
    let error = r.body.iter().find(|op| op.path == "/error").unwrap();
    assert!(
        error
            .fork
            .as_str()
            .is_some_and(|text| text.contains("replay: no recording")),
        "{error:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 4);
}

/// Effects without a recording: FailClosed by default, a stub rule's
/// canned answer (synthetic), or a live GET to an allowlisted host; nothing
/// else reaches the network (I7).
#[test]
fn stub_rules_and_the_live_allowlist() {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:127.0.0.1");
    let fork_lsn = p.settle();
    for i in 0..3 {
        let spec = format!("POST http://{addr}/v1/charges/{i}\n\namount=10");
        p.http("pay", "fetch-ok", &spec);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    let hits_now = || hits.load(Ordering::SeqCst);

    // The fetch-extra build also GETs <url>/extra, never recorded:
    // FailClosed, the guest sees denied.
    let closed = replay(
        &p,
        Some("counter-fetch-extra"),
        fork_lsn,
        &opts(Mode::Both),
        2,
    );
    let s = &closed.diff.summary;
    assert_eq!((s.exact, s.synthetic, s.live), (3, 3, 0));
    assert_eq!(closed.diff.responses.changed, 3);
    assert!(
        serde_json::to_string(&closed.diff.responses.items[0].body)
            .unwrap()
            .contains("replay: no recording"),
        "{:?}",
        closed.diff.responses.items[0].body
    );
    assert_eq!(hits_now(), 3);

    // A stub rule answers it; still synthetic, and recorded in the options.
    let stubbed = DiffOptions {
        mode: Mode::Both,
        stubs: vec![kronik_fork::stubs::StubRule {
            method: Some("GET".into()),
            url_prefix: format!("http://{addr}/v1/charges/"),
            status: 200,
            headers: vec![],
            body: "stubbed".into(),
            error: None,
        }],
        ..DiffOptions::default()
    };
    let out = replay(&p, Some("counter-fetch-extra"), fork_lsn, &stubbed, 2);
    assert_eq!((out.diff.summary.synthetic, out.diff.summary.live), (3, 0));
    assert!(
        serde_json::to_string(&out.diff.responses.items[0].body)
            .unwrap()
            .contains("200 stubbed"),
        "{:?}",
        out.diff.responses.items[0].body
    );
    assert_eq!(json(&out)["options"]["stubs"][0]["body"], "stubbed");
    assert_eq!(hits_now(), 3);

    // An allowlist for another host lets nothing out.
    let elsewhere = DiffOptions {
        mode: Mode::Isolated,
        live_allowlist: vec!["example.com".into()],
        ..DiffOptions::default()
    };
    let out = replay(&p, Some("counter-fetch-extra"), fork_lsn, &elsewhere, 2);
    assert_eq!((out.diff.summary.synthetic, out.diff.summary.live), (3, 0));
    assert_eq!(hits_now(), 3);

    // Allowlisted: the three GETs go out live (grounding live, below 1).
    let live = DiffOptions {
        mode: Mode::Isolated,
        live_allowlist: vec!["127.0.0.1".into()],
        ..DiffOptions::default()
    };
    let out = replay(&p, Some("counter-fetch-extra"), fork_lsn, &live, 2);
    let s = &out.diff.summary;
    assert_eq!((s.exact, s.synthetic, s.live), (3, 0, 3));
    assert!(s.confidence < 1.0);
    assert_eq!(hits_now(), 6);
    let row = out
        .diff
        .grounding
        .iter()
        .find(|g| g.route == "/v1/charges/{}/extra")
        .unwrap();
    assert_eq!((row.method.as_str(), row.live), ("GET", 3));
}

/// One production POST per root input, whose fork build then makes an
/// unrecorded GET the live allowlist could admit.
fn extra_get_with_delivery(delivery: kronik_effects::Delivery) -> (ReplayOutput, Arc<AtomicUsize>) {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant_with_delivery("http:127.0.0.1", Some(delivery));
    let fork_lsn = p.settle();
    for i in 0..3 {
        let spec = format!("POST http://{addr}/v1/charges/{i}\n\namount=10");
        p.http("pay", "fetch-ok", &spec);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    // Isolated: a live branch in both modes would send the same GET twice.
    let options = DiffOptions {
        mode: Mode::Isolated,
        live_allowlist: vec!["127.0.0.1".into()],
        ..DiffOptions::default()
    };
    let out = replay(&p, Some("counter-fetch-extra"), fork_lsn, &options, 2);
    (out, hits)
}

fn assert_extra_get_denied(out: &ReplayOutput, hits: &Arc<AtomicUsize>) {
    let s = &out.diff.summary;
    assert_eq!(
        (s.exact, s.synthetic, s.live),
        (3, 3, 0),
        "{}",
        String::from_utf8_lossy(&out.bytes)
    );
    assert_eq!(out.diff.responses.changed, 3);
    for item in &out.diff.responses.items {
        assert!(
            serde_json::to_string(&item.body)
                .unwrap()
                .contains("replay: no recording"),
            "{:?}",
            item.body
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

/// The live allowlist admits an unrecorded GET only when the matching
/// grant's effective delivery class is replay-safe (I7, m3-fork §11): an
/// operator who declared the target unsafe said a repeat is not harmless.
#[test]
fn an_unsafe_granted_get_is_not_live_even_when_its_host_is_allowlisted() {
    let (out, hits) = extra_get_with_delivery(kronik_effects::Delivery::Unsafe);
    assert_extra_get_denied(&out, &hits);
}

/// An idempotency-keyed target tolerates a repeat only with production's
/// key, which the live path does not send: it stays in the fork.
#[test]
fn an_idempotency_keyed_granted_get_is_not_live_even_when_its_host_is_allowlisted() {
    let (out, hits) = extra_get_with_delivery(kronik_effects::Delivery::IdempotencyKeyed);
    assert_extra_get_denied(&out, &hits);
}

/// The control: the same unrecorded GET does go out when the grant (or the
/// GET default) says replay-safe.
#[test]
fn a_replay_safe_granted_get_is_live_when_its_host_is_allowlisted() {
    let (out, hits) = extra_get_with_delivery(kronik_effects::Delivery::ReplaySafe);
    let s = &out.diff.summary;
    assert_eq!(
        (s.exact, s.synthetic, s.live),
        (3, 0, 3),
        "{}",
        String::from_utf8_lossy(&out.bytes)
    );
    assert_eq!(hits.load(Ordering::SeqCst), 6);
    let row = out
        .diff
        .grounding
        .iter()
        .find(|g| g.route == "/v1/charges/{}/extra")
        .unwrap();
    assert_eq!((row.method.as_str(), row.live), ("GET", 3));
}

/// A network that answers every request `200 ok` and keeps its URLs: it
/// stands for hosts beyond loopback, which no local test server can be.
#[derive(Default)]
struct Answering(std::sync::Mutex<Vec<String>>);

impl Net for Answering {
    fn http(&self, req: HttpRequest) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        self.0.lock().unwrap().push(req.url);
        Box::pin(async {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: "ok".into(),
            })
        })
    }

    fn http_authorized(
        &self,
        req: HttpRequest,
        _original: AuthLease,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        self.http(req)
    }
}

/// One production POST per URL on a node whose network is an [`Answering`],
/// then an isolated replay with `allowlist` in force, whose fetch-extra
/// build also GETs each `<url>/extra`. The URLs the network saw.
fn extra_gets(grants: &[&str], urls: &[&str], allowlist: &[&str]) -> (ReplayOutput, Vec<String>) {
    let net = Arc::new(Answering::default());
    let dir = tempdir();
    let node_net = net.clone();
    let p = Proc::start_env(
        dir.path(),
        kronik_sched::NodeConfig {
            concurrency: 8,
            ..Default::default()
        },
        |env| env.net = node_net,
    );
    for grant in grants {
        p.grant(grant);
    }
    let fork_lsn = p.settle();
    for url in urls {
        p.http("pay", "fetch-ok", &format!("POST {url}\n\namount=10"));
    }
    let options = DiffOptions {
        mode: Mode::Isolated,
        live_allowlist: allowlist.iter().map(|host| (*host).to_owned()).collect(),
        ..DiffOptions::default()
    };
    let out = replay(&p, Some("counter-fetch-extra"), fork_lsn, &options, 2);
    let seen = net.0.lock().unwrap().clone();
    (out, seen)
}

/// #1508: a live GET passes production's fetch gate first. Beyond loopback
/// an explicit port is `HTTP_PORT_REFUSED` (#269), on an allowlisted host
/// with a replay-safe grant too: the fork denies it in production's words
/// and connects nowhere, and the same GET without the port still goes out.
#[test]
fn a_live_allowlisted_get_with_an_explicit_port_beyond_loopback_is_refused() {
    let (out, seen) = extra_gets(
        &["http:api.example.test"],
        &[
            "http://api.example.test:8443/v1/charges/0",
            "http://api.example.test/v1/charges/1",
        ],
        &["api.example.test"],
    );
    let diff = String::from_utf8_lossy(&out.bytes);
    // Production refused the first POST and sent the second; the fork sent
    // the second's GET and nothing to the port.
    assert_eq!(
        seen,
        [
            "http://api.example.test/v1/charges/1",
            "http://api.example.test/v1/charges/1/extra"
        ],
        "{diff}"
    );
    // The refusals are denials, neither live nor synthetic.
    let s = &out.diff.summary;
    assert_eq!((s.exact, s.synthetic, s.live), (1, 0, 1), "{diff}");
    // The guest sees production's refusal of the POST and of the GET.
    let fork = out
        .diff
        .responses
        .items
        .iter()
        .flat_map(|item| &item.body)
        .map(|op| op.fork.to_string())
        .find(|fork| fork.contains("HTTP_PORT_REFUSED"))
        .unwrap_or_else(|| panic!("{diff}"));
    assert_eq!(
        fork.matches("HTTP_PORT_REFUSED: api.example.test:8443")
            .count(),
        2,
        "{fork}"
    );
    assert!(!fork.contains("replay: no recording"), "{fork}");
}

/// #1508: the allowlist names a host as an `http:` grant does, without an
/// IPv6 literal's brackets and in any letter case: `::1` admits a GET of
/// `http://[::1]/`, and `Example.COM` one of `http://example.com/`.
#[test]
fn the_live_allowlist_matches_a_host_as_its_grant_spells_it() {
    let (out, seen) = extra_gets(
        &["http:[::1]", "http:example.com"],
        &[
            "http://[::1]/v1/charges/0",
            "http://example.com/v1/charges/1",
        ],
        &["::1", "Example.COM"],
    );
    let diff = String::from_utf8_lossy(&out.bytes);
    let s = &out.diff.summary;
    assert_eq!((s.exact, s.synthetic, s.live), (2, 0, 2), "{diff}");
    // Production's two POSTs, then the fork's GETs in either order.
    let mut live = seen[2..].to_vec();
    live.sort();
    assert_eq!(
        live,
        [
            "http://[::1]/v1/charges/0/extra",
            "http://example.com/v1/charges/1/extra"
        ],
        "{diff}"
    );
}

/// A fork denies a call to a foreign actor that is not declared in
/// production's words (review of the integration branch, item 6): the guest
/// sees the same error, so the identity replay is empty, and the effect
/// costs the turn's record the same bytes, so the record budget decides the
/// same. The fork used to add "no foreign actor <name>" to the code.
#[test]
fn identity_replay_over_a_call_to_an_undeclared_foreign_actor_is_empty() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("foreign:ghost");
    let fork_lsn = p.settle();
    let r = p.http("f", "fetch-ok", "GET foreign://ghost/x");
    let body = http_body(&r);
    assert!(body.contains("FOREIGN_NOT_FOUND"), "{body} {:?}", r.outcome);
    let out = replay(&p, None, fork_lsn, &opts(Mode::Both), 1);
    let s = &out.diff.summary;
    assert!(!s.changed, "{}", String::from_utf8_lossy(&out.bytes));
    assert_eq!(s.divergent_turns, 0);
}

/// The same for a fetch production's gate refused (#269): its denial has no
/// request to match, and the fork refuses it in production's words, not as
/// `replay: no recording` (#1508).
#[test]
fn identity_replay_over_a_fetch_to_a_refused_port_is_empty() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:example.com");
    let fork_lsn = p.settle();
    let r = p.http("f", "fetch-ok", "GET https://example.com:8443/x");
    let body = http_body(&r);
    assert!(body.contains("HTTP_PORT_REFUSED"), "{body} {:?}", r.outcome);
    let out = replay(&p, None, fork_lsn, &opts(Mode::Both), 1);
    let s = &out.diff.summary;
    assert!(!s.changed, "{}", String::from_utf8_lossy(&out.bytes));
    assert_eq!(s.divergent_turns, 0);
}

/// The same for a `Host` header naming another authority (#2058).
#[test]
fn identity_replay_over_a_fetch_with_another_host_header_is_empty() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:example.com");
    let fork_lsn = p.settle();
    let r = p.http(
        "f",
        "fetch-ok",
        "GET https://example.com/x\nH Host admin.internal",
    );
    let body = http_body(&r);
    assert!(
        body.contains("HTTP_HOST_REFUSED: example.com"),
        "{body} {:?}",
        r.outcome
    );
    let out = replay(&p, None, fork_lsn, &opts(Mode::Both), 1);
    let s = &out.diff.summary;
    assert!(!s.changed, "{}", String::from_utf8_lossy(&out.bytes));
    assert_eq!(s.divergent_turns, 0);
}

/// A capability the actor type lacks is denied in production's words
/// (#1951): a reveal, a fetch to a host without a grant, a secret header
/// and an HMAC each record `CAPABILITY_NOT_GRANTED` with the capability,
/// and the fork records the same error bytes, so the identity replay is
/// empty.
#[test]
fn identity_replay_over_capabilities_not_granted_is_empty() {
    use kronik_proto::log::v1 as pb;
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:example.com");
    let fork_lsn = p.settle();
    p.send("counter/a", "exfiltrate", "api-key https://example.org/x");
    p.send("counter/b", "exfiltrate", "api-key https://example.com/x");
    let denied = |t: &pb::TurnRecord| -> Vec<String> {
        t.effects
            .iter()
            .filter(|e| e.status == pb::EffectStatus::Denied as i32)
            .map(|e| e.error.clone())
            .collect()
    };
    let prod = turns_after(&p, fork_lsn);
    assert_eq!(
        prod.iter().flat_map(|(_, t)| denied(t)).collect::<Vec<_>>(),
        [
            "CAPABILITY_NOT_GRANTED: secret-reveal:api-key",
            "CAPABILITY_NOT_GRANTED: http:example.org",
            "CAPABILITY_NOT_GRANTED: secret:api-key",
            "CAPABILITY_NOT_GRANTED: secret-reveal:api-key",
            "CAPABILITY_NOT_GRANTED: secret:api-key",
            "CAPABILITY_NOT_GRANTED: secret:api-key",
        ]
    );
    let out = replay(&p, None, fork_lsn, &opts(Mode::Continuous), 1);
    assert!(
        !out.diff.summary.changed,
        "{}",
        String::from_utf8_lossy(&out.bytes)
    );
    let turns = out.continuous.unwrap().turns();
    for (lsn, t) in &prod {
        let twin = turns.iter().find(|f| f.prod_lsn == Some(*lsn)).unwrap();
        assert_eq!(denied(&twin.record), denied(t), "{lsn}");
    }
}

/// An answer a fork makes up is fitted to what is left of the turn's record
/// as a live answer is (review of the integration branch, item 6): a stub
/// answer larger than that is `too-large` for the guest, which goes on,
/// instead of trapping the turn with TURN_TOO_LARGE when it is recorded.
#[test]
fn a_stub_answer_over_what_is_left_of_the_record_is_too_large() {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start_with(
        dir.path(),
        kronik_sched::NodeConfig {
            concurrency: 8,
            test_max_record_bytes: Some(512 << 10),
            ..kronik_sched::NodeConfig::default()
        },
    );
    p.grant("http:127.0.0.1");
    let fork_lsn = p.settle();
    p.http(
        "pay",
        "fetch-ok",
        &format!("POST http://{addr}/v1/charges/0\n\namount=10"),
    );
    let stubbed = DiffOptions {
        mode: Mode::Isolated,
        stubs: vec![kronik_fork::stubs::StubRule {
            method: Some("GET".into()),
            url_prefix: format!("http://{addr}/v1/charges/"),
            status: 200,
            headers: vec![],
            body: "s".repeat(600 << 10),
            error: None,
        }],
        ..DiffOptions::default()
    };
    let out = replay(&p, Some("counter-fetch-extra"), fork_lsn, &stubbed, 1);
    let body = serde_json::to_string(&out.diff.responses.items[0].body).unwrap();
    assert!(body.contains("error FetchError::TooLarge"), "{body}");
    assert!(!body.contains("TURN_TOO_LARGE"), "{body}");
    assert_eq!(out.diff.summary.synthetic, 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// A new schema version: `migrate(from)` runs in each isolated overlay
/// before the root input's turn, once per actor in continuous replay, and
/// the migration turns show in the diff.
#[test]
fn migrations_run_in_replay_and_show_in_the_diff() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    for _ in 0..3 {
        p.http("a", "increment", "");
        p.http("b", "increment", "");
    }
    let iso = replay(
        &p,
        Some("counter-schema1"),
        fork_lsn,
        &opts(Mode::Isolated),
        2,
    );
    let d = &iso.diff;
    assert_eq!((d.summary.turns_prod, d.summary.turns_fork), (6, 12));
    assert_eq!((d.summary.origins, d.summary.consequences), (0, 6));
    assert_eq!(d.errors.introduced, 0);
    // Every tree's overlay got the migration's write.
    let migrated = d
        .state
        .isolated
        .iter()
        .filter(|s| {
            s.keys
                .iter()
                .any(|k| k.key == "schema" && k.fork == "1" && k.prod.is_null())
        })
        .count();
    assert_eq!(migrated, 6);
    assert_eq!(d.code.after[0].schema_version, 1);

    let cont = replay(
        &p,
        Some("counter-schema1"),
        fork_lsn,
        &opts(Mode::Continuous),
        1,
    );
    let d = &cont.diff;
    assert_eq!((d.summary.turns_prod, d.summary.turns_fork), (6, 8));
    assert_eq!(d.summary.consequences, 2);
    for actor in ["counter/a", "counter/b"] {
        let s = d
            .state
            .continuous
            .iter()
            .find(|s| s.actor == actor)
            .unwrap();
        let k = s.keys.iter().find(|k| k.key == "schema").unwrap();
        assert_eq!((k.op.as_ref(), &k.fork), ("set", &serde_json::json!("1")));
    }
}

/// Replay that starts from a snapshot gives the same diff as replay from
/// LSN 1 (m6-storage §3), with SQL actors in the snapshot.
#[test]
fn replay_from_a_snapshot_equals_replay_from_the_start() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let notes = std::fs::read(guest("notes")).unwrap();
    p.rt.block_on(p.node.deploy(&notes, audit(), false, p.owner()))
        .unwrap();
    let note = |key: &str, text: &str| {
        let m = msg("add", text);
        let actor = kronik_core::ids::ActorRef::parse(&format!("notes/{key}")).unwrap();
        p.rt.block_on(p.node.send(actor, m, audit(), false, p.owner()))
            .unwrap()
            .unwrap();
    };
    for i in 0..6 {
        p.http(&format!("k{}", i % 3), "increment", "");
        note(&format!("n{}", i % 2), &format!("before {i}"));
    }
    p.settle();
    let snap = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    for i in 0..4 {
        p.http(&format!("k{}", i % 3), "increment", "");
        note("n0", &format!("between {i}"));
    }
    let fork_lsn = p.settle();
    for i in 0..6 {
        p.http(&format!("k{}", i % 4), "increment", "");
        note(&format!("n{}", i % 3), &format!("window {i}"));
    }
    let base = kronik_fork::pick_base(dir.path(), "main", fork_lsn, false, None)
        .unwrap()
        .unwrap();
    assert_eq!(base.lsn, snap.lsn);
    let full = replay(&p, Some("counter-step2"), fork_lsn, &opts(Mode::Both), 2);
    assert!(full.diff.summary.changed);
    for workers in [1, 4, 16] {
        let based = replay_with(
            &p,
            Some("counter-step2"),
            fork_lsn,
            &opts(Mode::Both),
            workers,
            Some(base.clone()),
            None,
        );
        assert_eq!(
            full.bytes, based.bytes,
            "{workers} workers give other bytes"
        );
    }
}

/// Identity replay is empty when production holds turns that failed with
/// EFFECT_OUTCOME_UNKNOWN (an unsafe request cut off by a crash): the fork
/// reuses the unknown outcome and fails the same way (reported by
/// fast-foundation's crash test).
#[test]
fn identity_replay_over_outcome_unknown_turns_is_empty() {
    use std::io::{BufRead, BufReader};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming().flatten() {
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            s2.fetch_add(1, Ordering::SeqCst);
            held.push(stream);
        }
    });
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:127.0.0.1");
    let fork_lsn = p.settle();
    let node = p.node.clone();
    let spec = format!("POST http://{addr}/charge\n\nx");
    let authority = p.node.local_operator_authority().unwrap();
    p.rt.spawn(async move {
        let m = msg("fetch", &spec);
        let _ = node
            .send(
                kronik_core::ids::ActorRef::parse("counter/u").unwrap(),
                m,
                audit(),
                false,
                authority,
            )
            .await;
    });
    while seen.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    drop(p); // the crash: the unsafe request's outcome is unknown
    let p = Proc::start(dir.path());
    p.http("a", "increment", "");
    let to = p.settle();
    let unknown = (fork_lsn..=to).any(|l| {
        let r = p.rt.block_on(p.node.read_record(l)).unwrap();
        matches!(r.map(|c| c.record), Some(kronik_proto::Record::TurnRecord(t))
            if t.outcome.as_ref().is_some_and(|o| o.error_code == "EFFECT_OUTCOME_UNKNOWN"))
    });
    assert!(unknown, "production should hold an outcome-unknown turn");
    let out = replay(&p, None, fork_lsn, &opts(Mode::Both), 2);
    let s = &out.diff.summary;
    assert!(!s.changed, "{}", String::from_utf8_lossy(&out.bytes));
    assert_eq!(s.divergent_turns, 0);
    assert!(out.diff.errors.outcome_unknown >= 1);
}

/// Identity replay is empty over turns that failed because their record
/// did not fit (#26): one whose output was too large, and one whose second
/// effect was refused before it happened. The fork keeps production's
/// record budget and decides the same.
#[test]
fn identity_replay_over_turns_too_large_for_their_record_is_empty() {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start_with(
        dir.path(),
        kronik_sched::NodeConfig {
            concurrency: 8,
            test_max_record_bytes: Some(512 << 10),
            ..kronik_sched::NodeConfig::default()
        },
    );
    p.grant("http:127.0.0.1");
    let fork_lsn = p.settle();
    let big = p.send("counter/a", "big", &(600 << 10).to_string());
    assert_eq!(
        big.outcome.error_code, "TURN_TOO_LARGE",
        "{:?}",
        big.outcome
    );
    let body = "a".repeat(150 << 10);
    let spec = format!("POST http://{addr}/one\n\n{body}\n---\nPOST http://{addr}/two\n\n{body}");
    let two = p.send("counter/b", "fetch2", &spec);
    assert_eq!(
        two.outcome.error_code, "TURN_TOO_LARGE",
        "{:?}",
        two.outcome
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    p.http("c", "increment", "");
    let out = replay(&p, None, fork_lsn, &opts(Mode::Both), 2);
    let s = &out.diff.summary;
    assert!(!s.changed, "{}", String::from_utf8_lossy(&out.bytes));
    assert_eq!(s.divergent_turns, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// The only effect the turn `r` recorded.
fn only_effect(p: &Proc, r: &kronik_sched::TurnResult) -> kronik_proto::log::v1::EffectRecord {
    match p
        .rt
        .block_on(p.node.read_record(r.turn_id.lsn))
        .unwrap()
        .unwrap()
        .record
    {
        kronik_proto::Record::TurnRecord(t) => {
            assert_eq!(t.effects.len(), 1, "{:?}", t.effects);
            t.effects[0].clone()
        }
        other => panic!("not a turn record: {other:?}"),
    }
}

/// An identity replay from `fork_lsn`, in each of `modes` with two
/// workers, changes nothing and has a twin for every production turn.
fn assert_identity(p: &Proc, fork_lsn: u64, modes: &[Mode]) {
    for &mode in modes {
        let out = replay(p, None, fork_lsn, &opts(mode), 2);
        let s = &out.diff.summary;
        assert!(
            !s.changed,
            "{mode:?}: {}",
            String::from_utf8_lossy(&out.bytes)
        );
        assert_eq!(
            (s.turns_prod, s.divergent_turns),
            (s.turns_fork, 0),
            "{mode:?}"
        );
    }
}

/// Identity replay is empty over turns whose effects hit the actor type's
/// effect bytes (ADR 0145, issue #74): a response that would pass them
/// (sent, not recorded), a request that would pass them (not sent), and a
/// second fetch refused after a first one took most of them. The failures
/// are recorded as the effects' results, the fork keeps production's count
/// and decides the same, and the replay sends nothing.
#[test]
fn identity_replay_over_turns_past_their_effect_bytes_is_empty() {
    use kronik_proto::log::v1 as pb;
    use prost::Message as _;
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:127.0.0.1");
    let fork_lsn = p.settle();
    let body = "a".repeat(20 << 10);
    let post = |path: &str, body: &str| format!("POST http://{addr}{path}\n\n{body}");
    // Measured under the default limit: the request, and with its response.
    let first = p.send("counter/a", "fetch", &post("/one", &body));
    assert!(first.committed(), "{:?}", first.outcome);
    let effect = only_effect(&p, &first);
    let request = effect.request.as_ref().unwrap().encoded_len() as u64;
    let total = kronik_sched::record_budget::effect_bytes(&effect);
    assert!(total > request);
    // Room for the request, not for its response.
    let owner = p.owner();
    p.rt.block_on(p.node.set_limits(
        pb::Limits {
            kind: "counter".into(),
            effect_bytes_per_turn: Some(request + (total - request) / 2),
            ..Default::default()
        },
        audit(),
        false,
        owner,
    ))
    .unwrap();
    let response = p.send("counter/b", "fetch", &post("/one", &body));
    assert!(!response.committed());
    let refused = only_effect(&p, &response);
    assert_eq!(refused.status, pb::EffectStatus::TooLarge as i32);
    assert!(refused.response.is_none() && refused.request.is_some());
    assert!(
        refused.error.starts_with("EFFECT_BYTES_EXCEEDED:")
            && refused.error.contains("not recorded"),
        "{}",
        refused.error
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let larger = "a".repeat(40 << 10);
    let request_over = p.send("counter/c", "fetch", &post("/one", &larger));
    assert!(!request_over.committed());
    let refused = only_effect(&p, &request_over);
    assert!(refused.request.is_none() && refused.response.is_none());
    assert!(refused.error.contains("not sent"), "{}", refused.error);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    // Two fetches: the first takes most of what a turn may record.
    let half = "a".repeat(12 << 10);
    let two = p.send(
        "counter/d",
        "fetch2",
        &format!("{}\n---\n{}", post("/one", &half), post("/two", &half)),
    );
    assert!(!two.committed());
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    p.http("e", "increment", "");
    let out = replay(&p, None, fork_lsn, &opts(Mode::Both), 2);
    let s = &out.diff.summary;
    assert!(!s.changed, "{}", String::from_utf8_lossy(&out.bytes));
    assert_eq!(s.divergent_turns, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[test]
fn an_independent_input_after_a_synchronous_call_sees_its_write() {
    replay_overlapping_call(false);
}

#[test]
fn a_synchronous_call_sees_an_independent_input_that_committed_after_the_caller_began() {
    replay_overlapping_call(true);
}

fn replay_overlapping_call(independent_first: bool) {
    use kronik_core::ids::ActorRef;
    use kronik_fork::cluster::{ClusterHistory, Point, Start};
    use kronik_fork::privacy::ForkPrivacy;
    use kronik_sched::{NodeConfig, SwitchHold};

    let dir = tempdir();
    let hold = Arc::new(SwitchHold::default());
    hold.release.add_permits(1);
    let p = Proc::start_with(
        dir.path(),
        NodeConfig {
            concurrency: 8,
            test_hold_switch: Some(hold.clone()),
            ..NodeConfig::default()
        },
    );
    let fork_lsn = p.node.applied_lsn();
    let send = |actor: &str, name: &str, body: &str| {
        let actor = ActorRef::parse(actor).unwrap();
        let message = msg(name, body);
        let node = p.node.clone();
        let owner = p.owner();
        p.rt.spawn(async move {
            node.send(actor, message, audit(), false, owner)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let parked = |n| {
        wait_until("the turn to park before commit", || {
            hold.turn_commit_parked.load(Ordering::SeqCst) == n
        });
    };
    hold.park_turn_commit.store(true, Ordering::SeqCst);
    let (caller, expected) = if independent_first {
        let allow = send("counter/b", "allow", "");
        parked(1);
        let caller = send("counter/a", "call", "counter/b flaky");
        wait_until("A to begin while B is busy", || {
            !p.node.store().db().open_turns().unwrap().is_empty()
        });
        hold.park_turn_commit.store(false, Ordering::SeqCst);
        hold.turn_commit_release.add_permits(1);
        assert_eq!(reply(&p.rt.block_on(allow).unwrap().outcome), "allowed");
        (caller, "reply 1")
    } else {
        let caller = send("counter/a", "call", "counter/b allow");
        parked(1);
        hold.turn_commit_release.add_permits(1);
        parked(2);
        hold.park_turn_commit.store(false, Ordering::SeqCst);
        assert_eq!(reply(&p.send("counter/b", "flaky", "").outcome), "1");
        hold.turn_commit_release.add_permits(1);
        (caller, "reply allowed")
    };
    assert_eq!(reply(&p.rt.block_on(caller).unwrap().outcome), expected);

    let index =
        p.rt.block_on(ProductionIndex::load_from(
            p.node.reader(),
            None,
            fork_lsn,
            p.node.applied_lsn(),
        ))
        .unwrap();
    let [independent, caller] = index.roots.as_slice() else {
        panic!("expected two roots");
    };
    let callee = index.tree(caller)[0].0;
    let first = independent.lsn.min(callee);
    let second = independent.lsn.max(callee);
    assert!(caller.start_lsn < first && second < caller.lsn);
    assert_eq!(independent.lsn < callee, independent_first);

    let assert_order = |turns: &[kronik_fork::ForkTurn]| {
        assert_eq!(
            turns.iter().map(|t| t.prod_lsn).collect::<Vec<_>>(),
            [Some(first), Some(second), Some(caller.lsn)]
        );
        assert_eq!(fork_reply(&turns[0]), "allowed");
        assert_eq!(fork_reply(&turns[1]), "1");
        assert_eq!(fork_reply(&turns[2]), expected);
    };
    for mode in [Mode::Continuous, Mode::Both] {
        let out = replay(&p, None, fork_lsn, &opts(mode), 2);
        assert!(!out.diff.summary.changed, "{mode:?}: {}", json(&out));
        let fork = out.continuous.unwrap();
        assert_order(&fork.turns());
        assert_eq!(
            fork.store
                .db()
                .kv_get("counter", "b", "n")
                .unwrap()
                .as_deref(),
            Some(b"1".as_slice())
        );
    }

    let checked =
        p.rt.block_on(kronik_fork::upgrade::check(
            p.node.env(),
            dir.path(),
            Duration::from_secs(3600),
            2,
            None,
        ))
        .unwrap();
    let report = checked.report;
    assert!(
        report.passed,
        "{}",
        String::from_utf8_lossy(&checked.diff_bytes)
    );
    assert_eq!(report.fork_lsn, caller.start_lsn - 1);
    assert_eq!(
        (report.root_inputs, report.turns, report.unverifiable),
        (2, 3, 0)
    );

    let other = Proc::start(&dir.path().join("shards/1"));
    let remote = (0..)
        .map(|n| ActorRef::new("counter", format!("other-{n}")).unwrap())
        .find(|a| kronik_core::ids::shard_of(a, 2) == 1)
        .unwrap();
    let sent = other.send(&remote.to_string(), "increment", "");
    let heads = [p.node.applied_lsn(), sent.turn_id.lsn];
    let history = ClusterHistory {
        env: p.node.env(),
        data: dir.path(),
        cluster_id: "two",
        shards: 2,
        pinned: &["counter/a", "counter/b"]
            .map(|s| ActorRef::parse(s).unwrap())
            .into(),
        history: Duration::from_secs(3600),
        privacy: &ForkPrivacy::plain(),
        committed: &|i| heads.get(i as usize).copied(),
    };
    p.rt.block_on(async {
        let fork = history
            .capture(Start::At(Point::Lsn(fork_lsn)), Point::Head)
            .await
            .unwrap()
            .into_replay("trial", p.node.code(), &[], None, |_| None)
            .unwrap();
        let shards = fork.continuous().await.unwrap();
        assert_eq!(fork_reply(&shards[1].turns[0]), "1");
        assert_order(&shards[0].turns);
        let result = fork
            .diff(opts(Mode::Both), &kronik_policy::RuleSet::defaults())
            .await
            .unwrap();
        assert!(!result.diff.summary.changed, "{:?}", result.diff);
    });
}

/// F5: a fork replay with one worker over calls (one to another actor, and
/// counter/a calling counter/b, whose `call` calls counter/x) on a daemon
/// that runs one turn at a time. Its instance pool was sized by
/// `--concurrency` alone, but a replayed call keeps its caller's instance
/// while the callee runs: the callee's turn failed with "maximum concurrent
/// limit of 1 for component instances reached", and the replay reported it
/// as a difference. The pool has room for a replay's workers and their
/// calls whatever the concurrency, so the replay is empty in every mode.
#[test]
fn a_replay_with_one_worker_over_calls_is_empty_at_any_concurrency() {
    let dir = tempdir();
    let fork_lsn = {
        let p = Proc::start(dir.path());
        let fork_lsn = p.settle();
        p.send("counter/c", "call", "counter/ledger increment");
        p.send("counter/a", "call", "counter/b call");
        p.settle();
        fork_lsn
    };
    let p = Proc::open(
        dir.path(),
        kronik_sched::NodeConfig {
            concurrency: 1,
            ..kronik_sched::NodeConfig::default()
        },
    );
    for mode in [Mode::Isolated, Mode::Continuous, Mode::Both] {
        let out = replay(&p, None, fork_lsn, &opts(mode), 1);
        let s = &out.diff.summary;
        assert!(
            !s.changed,
            "{mode:?}: {}",
            String::from_utf8_lossy(&out.bytes)
        );
        assert_eq!(
            (s.root_inputs, s.replayed, s.divergent_turns),
            (2, 2, 0),
            "{mode:?}"
        );
    }
}

fn timed_roots(times: impl IntoIterator<Item = u64>) -> ProductionIndex {
    use kronik_log::{Committed, Position};
    use kronik_proto::log::v1 as pb;

    let records = (1..)
        .zip(times)
        .map(|(lsn, logical_time_ms)| Committed {
            lsn,
            pos: Position {
                segment: 1,
                offset: 0,
            },
            record: kronik_proto::Record::TurnRecord(pb::TurnRecord {
                actor: Some(pb::ActorRef {
                    kind: "counter".into(),
                    key: lsn.to_string(),
                }),
                causal_key: Some(kronik_core::causal::root(lsn.to_string())),
                input: Some(pb::Input {
                    kind: Some(pb::input::Kind::Message(pb::MessageInput::default())),
                }),
                logical_time_ms,
                ..Default::default()
            }),
        })
        .collect();
    ProductionIndex::from_records(records, 0, u64::MAX)
}

#[test]
fn timer_deadlines_use_the_first_qualifying_root_in_commit_order() {
    assert!(timed_roots([]).first_root_at_or_after(0).is_none());
    let index = timed_roots([0, 10, 4, 10, 9, 15, 11]);
    let at = |due| index.first_root_at_or_after(due).map(|r| r.lsn);
    assert_eq!(at(0), Some(1));
    assert_eq!(at(4), Some(2));
    assert_eq!(at(10), Some(2));
    assert_eq!(at(11), Some(6));
    assert_eq!(at(15), Some(6));
    assert_eq!(at(16), None);
}

#[test]
fn future_timer_deadlines_scale_with_the_replay_window() {
    use std::{hint::black_box, time::Instant};

    for n in [3_000, 6_000, 12_000] {
        let index = timed_roots(1..=n);
        let start = Instant::now();
        for due in n + 1..=2 * n {
            assert!(
                black_box(&index)
                    .first_root_at_or_after(black_box(due))
                    .is_none()
            );
        }
        eprintln!("{n} roots and {n} future timers: {:?}", start.elapsed());
        assert_eq!(index.first_root_at_or_after(n).unwrap().lsn, n);
    }
}

#[tokio::test]
async fn fork_only_timers_keep_scheduling_order_across_catch_up() {
    use kronik_fork::diff::{ContinuousView, DiffInput, build};
    use kronik_fork::index::input_label;
    use kronik_fork::replay::production_store;
    use kronik_log::{Committed, Position};
    use kronik_proto::log::v1 as pb;
    use kronik_runtime::{CodeStore, PoolSize, build_engine};

    let code = CodeStore::new(build_engine(PoolSize::instances(1)).unwrap(), None).unwrap();
    let (hash, program) = code.add(&std::fs::read(guest("counter")).unwrap()).unwrap();
    let counter = ForkKind {
        hash,
        program,
        schema_version: 0,
    };
    let root = |lsn: u64, logical_time_ms, name, body| Committed {
        lsn,
        pos: Position {
            segment: 1,
            offset: 0,
        },
        record: kronik_proto::Record::TurnRecord(pb::TurnRecord {
            actor: Some(pb::ActorRef {
                kind: "counter".into(),
                key: "t".into(),
            }),
            causal_key: Some(kronik_core::causal::root(lsn.to_string())),
            logical_time_ms,
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Message(pb::MessageInput {
                    source: pb::MessageSource::Operator as i32,
                    msg: Some(msg(name, body)),
                    ..Default::default()
                })),
            }),
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    for second in ["10 flaky", "19 flaky"] {
        let records = [
            root(1, 100, "schedule", "20 allow"),
            root(2, 101, "schedule", second),
            root(3, 130, "get", ""),
        ];
        let setup = |end: usize| {
            let index = ProductionIndex::from_records(records[..end].to_vec(), 0, end as u64);
            Arc::new(ReplaySetup::recorded(
                "f-test".into(),
                Arc::new(index),
                [("counter".into(), counter.clone())].into(),
                Default::default(),
                None,
            ))
        };
        let full = setup(3);
        let prod = production_store(&full.index).unwrap();
        let diff = |replay: &Continuous| {
            build(DiffInput {
                fork: &full.fork,
                proposal_id: None,
                index: &full.index,
                before: vec![],
                after: vec![],
                options: &opts(Mode::Continuous),
                isolated: None,
                continuous: Some(ContinuousView {
                    turns: &replay.turns(),
                    fork: &replay.store,
                    prod: &prod,
                    skipped: &replay.skipped(),
                }),
                rebase: false,
            })
            .unwrap()
            .to_bytes()
        };
        let mut whole = Continuous::start(full.clone(), &[]).unwrap();
        whole.run().await.unwrap();
        let turns = whole.turns();
        assert_eq!(input_label(turns[2].record.input.as_ref()), "timer allow");
        assert_eq!(input_label(turns[3].record.input.as_ref()), "timer flaky");
        assert_eq!(fork_reply(&turns[4]), "1");
        let state = whole.store.state_hash().unwrap();
        let bytes = diff(&whole);
        for cuts in [&[1][..], &[2], &[1, 2]] {
            let mut split = Continuous::start(setup(cuts[0]), &[]).unwrap();
            split.run().await.unwrap();
            for &end in &cuts[1..] {
                split.extend(setup(end)).await.unwrap();
            }
            split.extend(full.clone()).await.unwrap();
            assert_eq!(split.turns(), turns, "{second}, cuts {cuts:?}");
            assert_eq!(split.store.state_hash().unwrap(), state);
            assert_eq!(diff(&split), bytes);
        }
    }
}

#[test]
fn extending_replay_fires_pending_timers_in_order_and_keeps_recorded_matches() {
    use kronik_core::ids::ActorRef;
    use kronik_proto::log::v1 as pb;

    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork = p.node.applied_lsn();
    let scheduled = p.send("counter/t", "schedule", "1 increment").turn_id.lsn;
    p.wait_kv("counter/t", "n");
    let fired = p.settle();
    let next = p.send("counter/t", "increment", "").turn_id.lsn;
    let setup = |index: ProductionIndex| {
        let kinds = fork_kinds(
            &index,
            fork,
            |h| p.node.code().get(h).map_err(|e| e.to_string()),
            &[],
        )
        .unwrap()
        .kinds;
        Arc::new(ReplaySetup::recorded(
            "f-test".into(),
            Arc::new(index),
            kinds,
            Default::default(),
            None,
        ))
    };
    p.rt.block_on(async {
        let index = ProductionIndex::load_from(p.node.reader(), None, fork, scheduled)
            .await
            .unwrap();
        let now = index.roots[0].logical_time_ms;
        let mut replay = Continuous::start(setup(index), &[]).unwrap();
        replay.run().await.unwrap();
        for key in ["a", "b"] {
            replay
                .send(
                    ActorRef::new("counter", key).unwrap(),
                    msg("schedule", "1 increment"),
                    key.into(),
                    now,
                    p.owner(),
                )
                .await
                .unwrap();
        }
        assert_eq!(replay.store.db().timers(None).unwrap().len(), 3);
        let initial = replay.setup();
        let extended = initial
            .index
            .extended(p.node.reader(), next, &initial.privacy)
            .await
            .unwrap();
        replay.extend(setup(extended)).await.unwrap();
        let turns = replay.turns();
        assert_eq!(
            turns.iter().map(|t| t.prod_lsn).collect::<Vec<_>>(),
            [
                Some(scheduled),
                None,
                None,
                Some(fired),
                None,
                None,
                Some(next)
            ]
        );
        for (timer, source) in turns[3..6].iter().zip(&turns[..3]) {
            let Some(pb::input::Kind::Timer(input)) =
                timer.record.input.as_ref().and_then(|i| i.kind.as_ref())
            else {
                panic!("expected timer, got {:?}", timer.record.input)
            };
            assert_eq!(input.scheduled_by, source.id);
        }
        assert!(replay.store.db().timers(None).unwrap().is_empty());
    });
}

#[test]
fn isolated_identity_over_timers_and_calls_is_empty() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    // A timer set by a root input fires inside the window: the isolated
    // tree fires it where production did.
    p.send("counter/t", "schedule", "1 increment");
    p.wait_kv("counter/t", "n");
    // Calls: a callee commits before its caller's record, so the tree
    // starts at the caller's TurnBegin.
    for i in 0..3 {
        p.send(&format!("counter/c{i}"), "call", "counter/ledger increment");
    }
    let turns = turns_after(&p, fork_lsn);
    let lsn_of = |actor: &str| {
        turns.iter().find_map(|(lsn, t)| {
            (t.actor
                .as_ref()
                .is_some_and(|a| format!("{}/{}", a.kind, a.key) == actor))
            .then_some(*lsn)
        })
    };
    assert!(lsn_of("counter/ledger").unwrap() < lsn_of("counter/c0").unwrap());
    assert_identity(&p, fork_lsn, &[Mode::Isolated, Mode::Both]);
    // One worker: the trees share a cursor, in order of their first record.
    let out = replay(&p, None, fork_lsn, &opts(Mode::Isolated), 1);
    assert!(
        !out.diff.summary.changed,
        "{}",
        String::from_utf8_lossy(&out.bytes)
    );
}

/// A root input whose turn fails after a successful call must run the
/// call's compensation message as a consequence turn in the fork exactly
/// as in production, and the compensation must read the state the callee
/// wrote (billing-ts's declined charge: the ledger `reverse` turn saw no
/// posting to reverse and committed without a write).
#[test]
fn isolated_identity_over_a_failed_call_compensation_is_empty() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    // The compensation is `increment`, which reads the counter state the
    // called turn wrote: production books 2 per ledger, once for the call
    // and once for the compensation.
    for i in 0..3 {
        p.send(
            &format!("counter/c{i}"),
            "call-fail",
            &format!("counter/l{i} increment increment"),
        );
    }
    p.settle();
    for i in 0..3 {
        let n = p
            .node
            .store()
            .db()
            .kv_get("counter", &format!("l{i}"), "n")
            .unwrap();
        assert_eq!(n.as_deref(), Some(b"2".as_slice()), "counter/l{i}");
    }
    let comps = turns_after(&p, fork_lsn)
        .iter()
        .filter(|(_, t)| {
            t.input
                .as_ref()
                .and_then(|i| i.kind.as_ref())
                .is_some_and(|k| {
                    matches!(k, kronik_proto::log::v1::input::Kind::Message(m)
                    if m.source == kronik_proto::log::v1::MessageSource::Compensation as i32)
                })
        })
        .count();
    assert_eq!(comps, 3, "production should hold three compensation turns");
    assert_identity(&p, fork_lsn, &[Mode::Isolated, Mode::Both]);
    // One worker: the trees share a cursor, in order of their first record.
    let out = replay(&p, None, fork_lsn, &opts(Mode::Isolated), 1);
    assert!(
        !out.diff.summary.changed,
        "{}",
        String::from_utf8_lossy(&out.bytes)
    );
}

/// A timer consequence must see root inputs that committed after the turn
/// that scheduled it. Without that, identity replay reports the later root's
/// write as a difference of the scheduling turn.
#[test]
fn isolated_timer_sees_state_from_later_roots() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.settle();
    // Long enough that the increment commits before the timer is due.
    p.send("counter/t", "schedule", "1500 increment");
    p.send("counter/t", "increment", "");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let n = p.node.store().db().kv_get("counter", "t", "n").unwrap();
        if n.as_deref() == Some(b"2".as_slice()) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timer never incremented past the intervening write: {n:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let turns = turns_after(&p, fork_lsn);
    let lsn_of = |want: fn(&kronik_proto::log::v1::input::Kind) -> bool| {
        turns.iter().find_map(|(lsn, t)| {
            t.input
                .as_ref()
                .and_then(|i| i.kind.as_ref())
                .is_some_and(want)
                .then_some(*lsn)
        })
    };
    let message = |name: &str| {
        turns.iter().find_map(|(lsn, t)| {
            t.input
                .as_ref()
                .is_some_and(|i| {
                    matches!(&i.kind, Some(kronik_proto::log::v1::input::Kind::Message(m)) if m.msg.as_ref().is_some_and(|msg| msg.name == name))
                })
                .then_some(*lsn)
        })
    };
    let scheduled = message("schedule").unwrap();
    let incremented = message("increment").unwrap();
    let fired = lsn_of(|k| matches!(k, kronik_proto::log::v1::input::Kind::Timer(_))).unwrap();
    assert!(
        scheduled < incremented && incremented < fired,
        "the timer must fire after the intervening increment (schedule {scheduled}, increment {incremented}, timer {fired})"
    );
    let out = replay(&p, None, fork_lsn, &opts(Mode::Isolated), 1);
    assert!(
        !out.diff.summary.changed,
        "{}",
        String::from_utf8_lossy(&out.bytes)
    );
    assert_eq!(out.diff.summary.divergent_turns, 0);
}

/// A call whose reply is over what the caller may take: production
/// withholds it, records HOST_REDACTION_FAILURE with the callee's committed
/// status and its source, fails the caller's turn and delivers the call's
/// compensation. The fork names its own callee turn as the source and
/// decides the same, where it used to fail the whole replay as a missing
/// prerequisite (UNAVAILABLE): identity replay is empty.
#[test]
fn identity_replay_over_a_withheld_call_reply_is_empty() {
    use kronik_proto::log::v1 as pb;
    let dir = tempdir();
    let p = Proc::start(dir.path());
    // No reply fits in one byte: every reply is withheld.
    p.rt.block_on(p.node.set_limits(
        pb::Limits {
            kind: "counter".into(),
            effect_response_bytes: Some(1),
            ..Default::default()
        },
        audit(),
        false,
        p.owner(),
    ))
    .unwrap();
    let fork_lsn = p.settle();
    let r = p.send("counter/a", "call", "counter/b increment increment");
    assert_eq!(
        r.outcome.error_code, "HOST_REDACTION_FAILURE",
        "{:?}",
        r.outcome
    );
    // The call and its compensation both incremented counter/b.
    p.settle();
    let n = p.node.store().db().kv_get("counter", "b", "n").unwrap();
    assert_eq!(n.as_deref(), Some(b"2".as_slice()));
    let call_of = |t: &pb::TurnRecord| {
        t.effects
            .iter()
            .find(|e| e.kind == "actor.call")
            .cloned()
            .unwrap()
    };
    let is = |t: &pb::TurnRecord, actor: &str| {
        t.actor
            .as_ref()
            .is_some_and(|a| format!("{}/{}", a.kind, a.key) == actor)
    };
    let prod = turns_after(&p, fork_lsn)
        .into_iter()
        .map(|(_, t)| t)
        .find(|t| is(t, "counter/a"))
        .unwrap();
    let recorded = call_of(&prod);
    assert_eq!(
        recorded.status,
        pb::EffectStatus::HostRedactionFailure as i32
    );
    assert_eq!(
        recorded.observed_callee_status,
        Some(pb::EffectStatus::Ok as i32)
    );
    assert_eq!(recorded.callee_source.unwrap().branch, "main");
    assert_identity(&p, fork_lsn, &[Mode::Both, Mode::Isolated]);
    // The fork's record names the fork's callee turn, and the fork delivers
    // the compensation as production did.
    let out = replay(&p, None, fork_lsn, &opts(Mode::Continuous), 1);
    let turns = out.continuous.unwrap().turns();
    let caller = turns.iter().find(|t| is(&t.record, "counter/a")).unwrap();
    assert_eq!(
        caller.record.outcome.as_ref().unwrap().error_code,
        "HOST_REDACTION_FAILURE"
    );
    let call = call_of(&caller.record);
    assert_eq!(call.status, pb::EffectStatus::HostRedactionFailure as i32);
    assert_eq!(
        call.observed_callee_status,
        Some(pb::EffectStatus::Ok as i32)
    );
    let source = call.callee_source.unwrap();
    source.validate().unwrap();
    assert_eq!(source.branch, "f-test");
    let callee = turns.iter().find(|t| t.lsn == source.lsn).unwrap();
    assert!(is(&callee.record, "counter/b"), "{:?}", callee.record);
    assert_eq!(caller.record.compensations.len(), 1);
    let sources: Vec<i32> = turns
        .iter()
        .filter(|t| is(&t.record, "counter/b"))
        .filter_map(|t| match t.record.input.as_ref()?.kind.as_ref()? {
            pb::input::Kind::Message(m) => Some(m.source),
            _ => None,
        })
        .collect();
    assert_eq!(
        sources,
        [
            pb::MessageSource::Call as i32,
            pb::MessageSource::Compensation as i32
        ]
    );
}

/// ADR 0134 (#39): turns recorded before and after an actor type's
/// fingerprint rules change replay exactly, each under the rules of its own
/// epoch that its recording holds, and the replay sends nothing.
#[test]
fn identity_replay_across_a_fingerprint_rules_change_is_exact() {
    use kronik_proto::log::v1 as pb;
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:127.0.0.1");
    let fork_lsn = p.settle();
    let spec = |n: &str| format!("GET http://{addr}/ok?ts={n}&a=b\nH x-api-key key-{n}");
    let r = p.send("counter/a", "fetch-ok", &spec("1"));
    assert!(r.committed(), "{:?}", r.outcome);
    p.rt.block_on(p.node.set_limits(
        pb::Limits {
            kind: "counter".into(),
            fingerprint_exclude_headers: Some(pb::NameList {
                names: vec!["x-api-key".into()],
            }),
            fingerprint_exclude_query: Some(pb::NameList {
                names: vec!["ts".into()],
            }),
            ..Default::default()
        },
        audit(),
        false,
        p.owner(),
    ))
    .unwrap();
    let r = p.send("counter/b", "fetch-ok", &spec("2"));
    assert!(r.committed(), "{:?}", r.outcome);
    let sent = hits.load(Ordering::SeqCst);
    assert_eq!(sent, 2);
    for mode in [Mode::Both, Mode::Isolated] {
        let out = replay(&p, None, fork_lsn, &opts(mode), 2);
        let s = &out.diff.summary;
        assert!(
            !s.changed,
            "{mode:?}: {}",
            String::from_utf8_lossy(&out.bytes)
        );
        assert_eq!(s.divergent_turns, 0, "{mode:?}");
        assert_eq!(
            (s.exact >= 2, s.approximate),
            (true, 0),
            "{mode:?}: {}",
            String::from_utf8_lossy(&out.bytes)
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), sent, "the replay sent nothing");
    // The fork records each turn's request under its turn's rules, as
    // production did: version 2 before the change, 3 with the names after.
    let out = replay(&p, None, fork_lsn, &opts(Mode::Continuous), 1);
    let turns = out.continuous.unwrap().turns();
    let request_of = |key: &str| {
        let turn = turns
            .iter()
            .find(|t| t.record.actor.as_ref().is_some_and(|a| a.key == key))
            .unwrap();
        let Some(pb::sealable::Value::Plain(bytes)) = turn.record.effects[0]
            .request
            .as_ref()
            .and_then(|r| r.value.as_ref())
        else {
            panic!("a plain request");
        };
        <pb::HttpEffectRequest as prost::Message>::decode(bytes.as_slice()).unwrap()
    };
    assert_eq!(request_of("a").fingerprint_version, 2);
    let after = request_of("b");
    assert_eq!(after.fingerprint_version, 3);
    assert_eq!(after.fingerprint_excluded_headers, ["x-api-key"]);
    assert_eq!(after.fingerprint_excluded_query, ["ts"]);
}

/// Calls that timed out in production: the fork serves the recorded timeout
/// to the caller, as it serves other recorded effects, and runs the callee's
/// turn where production ran it, so identity replay over them is empty. One
/// caller gave up on its call and committed; one failed, and its call's
/// compensation went out once the callee committed (#30).
#[test]
fn identity_replay_over_timed_out_calls_is_empty() {
    use kronik_proto::log::v1 as pb;
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.rt.block_on(p.node.set_limits(
        pb::Limits {
            kind: "counter".into(),
            effect_timeout_ms: Some(100),
            fuel: Some(5_000_000_000),
            ..Default::default()
        },
        audit(),
        false,
        p.owner(),
    ))
    .unwrap();
    let fork_lsn = p.settle();
    // Keeps `key` busy for about 0.75 s, so a call to it times out.
    let busy = |key: &str| {
        let started = p.node.probe.turns_run.load(Ordering::SeqCst);
        p.http_detached(key, "spin", "250000000");
        while p.node.probe.turns_run.load(Ordering::SeqCst) == started {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };
    busy("b");
    let r = p.send("counter/a", "call", "counter/b increment");
    assert!(r.committed(), "{:?}", r.outcome);
    busy("d");
    let r = p.send("counter/c", "call-fail", "counter/d increment increment");
    assert!(!r.committed(), "{:?}", r.outcome);
    // The callees run the calls after their spins (d also the compensation);
    // settling alone may return while they still spin.
    let n = |key: &str| p.node.store().db().kv_get("counter", key, "n").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while (n("b").as_deref(), n("d").as_deref()) != (Some(b"1".as_slice()), Some(b"2".as_slice())) {
        assert!(
            std::time::Instant::now() < deadline,
            "the callees did not run: b {:?}, d {:?}",
            n("b"),
            n("d")
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let timed_out = turns_after(&p, fork_lsn)
        .into_iter()
        .flat_map(|(_, t)| t.effects)
        .filter(|e| e.timed_out_call())
        .count();
    assert_eq!(timed_out, 2);
    assert_identity(&p, fork_lsn, &[Mode::Both, Mode::Isolated]);
}

/// A call that timed out and was then lost with its process: the next start
/// closed it as a callee turn that never ran (`UNAVAILABLE`), and the
/// failed caller's compensation was dropped (#30). The fork serves the
/// caller its recorded timeout and records the callee's turn as production
/// did, without running it, so identity replay is empty.
#[test]
fn identity_replay_over_a_call_lost_to_a_restart_is_empty() {
    use kronik_proto::log::v1 as pb;
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.rt.block_on(p.node.set_limits(
        pb::Limits {
            kind: "counter".into(),
            effect_timeout_ms: Some(100),
            fuel: Some(5_000_000_000),
            ..Default::default()
        },
        audit(),
        false,
        p.owner(),
    ))
    .unwrap();
    let fork_lsn = p.settle();
    let started = p.node.probe.turns_run.load(Ordering::SeqCst);
    p.http_detached("e", "spin", "250000000");
    while p.node.probe.turns_run.load(Ordering::SeqCst) == started {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let r = p.send("counter/c", "call-fail", "counter/e increment increment");
    assert!(!r.committed(), "{:?}", r.outcome);
    // The queued call goes with the process.
    drop(p);
    let p = Proc::reopen(dir.path());
    let closed: Vec<pb::TurnRecord> = turns_after(&p, fork_lsn)
        .into_iter()
        .map(|(_, t)| t)
        .filter(|t| t.actor.as_ref().is_some_and(|a| a.key == "e"))
        .collect();
    assert_eq!(closed.len(), 1, "{closed:?}");
    assert_eq!(
        closed[0].outcome.as_ref().unwrap().error_code,
        "UNAVAILABLE"
    );
    assert!(closed[0].random_seed.is_empty(), "it never ran");
    let n = p.node.store().db().kv_get("counter", "e", "n").unwrap();
    assert_eq!(n, None, "neither the call nor its compensation ran");
    assert_identity(&p, fork_lsn, &[Mode::Both, Mode::Isolated]);
}

/// A failed call's compensation runs in a fork with the caller's subject,
/// as live delivery does. The compensation message body carries that tag.
/// The compensation turn's KV writes, SQL rows and the call it sends are
/// attributed the same way on main and in the fork. A body with no subject
/// still runs with no default subject. A timed-out call whose callee
/// commits later releases its compensation the same way.
#[test]
fn fork_replay_keeps_a_compensation_turns_caller_subject() {
    use kronik_core::ids::ActorRef;
    use kronik_proto::log::v1 as pb;
    use prost::Message as _;

    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.rt.block_on(p.node.deploy(
        &std::fs::read(guest("notes")).unwrap(),
        audit(),
        false,
        p.owner(),
    ))
    .unwrap();
    // Before the window, so the spin and its replay share one fuel limit.
    // A limit change inside the window moves fuel p99 and marks the diff
    // changed even when every turn matches.
    p.rt.block_on(p.node.set_limits(
        pb::Limits {
            kind: "counter".into(),
            effect_timeout_ms: Some(100),
            fuel: Some(5_000_000_000),
            ..Default::default()
        },
        audit(),
        false,
        p.owner(),
    ))
    .unwrap();
    let fork_lsn = p.settle();

    let send = |actor: &str, body: &str, subject: Option<&str>| {
        let m = pb::Message {
            name: "call-fail".into(),
            content_type: "text/plain".into(),
            body: Some(pb::Sealable::new_plain(
                subject.map(str::to_owned),
                body.as_bytes().to_vec(),
            )),
            blobs: vec![],
            retained_compensation_source: None,
        };
        let r =
            p.rt.block_on(p.node.send(
                ActorRef::parse(actor).unwrap(),
                m,
                audit(),
                false,
                p.owner(),
            ))
            .unwrap()
            .unwrap();
        assert!(!r.committed(), "{actor}: {:?}", r.outcome);
    };
    // The callee commits first, so the failed record queues the compensation.
    send(
        "counter/kv-caller",
        "counter/kv increment increment",
        Some("user:kv"),
    );
    send("counter/sql-caller", "notes/sql add add", Some("user:sql"));
    send(
        "counter/msg-caller",
        "counter/msg call call",
        Some("user:msg"),
    );
    send(
        "counter/none-caller",
        "counter/none increment increment",
        None,
    );

    let started = p.node.probe.turns_run.load(Ordering::SeqCst);
    p.http_detached("held", "spin", "250000000");
    while p.node.probe.turns_run.load(Ordering::SeqCst) == started {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    send(
        "counter/held-caller",
        "counter/held increment increment",
        Some("user:held"),
    );
    let n = |key: &str| p.node.store().db().kv_get("counter", key, "n").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while n("held").as_deref() != Some(b"2".as_slice()) {
        assert!(
            std::time::Instant::now() < deadline,
            "held compensation did not run: {:?}",
            n("held")
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let kv_subject = |key: &str| {
        p.node
            .store()
            .db()
            .kv_get_written("counter", key, "n")
            .unwrap()
            .and_then(|(s, _)| s.subject)
    };
    assert_eq!(kv_subject("kv").as_deref(), Some("user:kv"));
    assert_eq!(kv_subject("none").as_deref(), None);
    assert_eq!(kv_subject("held").as_deref(), Some("user:held"));
    assert_eq!(n("x").as_deref(), Some(b"2".as_slice()));
    assert_eq!(kv_subject("x").as_deref(), Some("user:msg"));
    let sql_rows = |store: &kronik_store::Store| -> Vec<(String, Option<String>)> {
        let db = store.sql.get("notes/sql").unwrap();
        let actor = db.lock().unwrap();
        actor.set_host();
        let mut st = actor
            .conn
            .prepare("SELECT body, _subject FROM notes ORDER BY id")
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let tagged_sql = vec![
        (String::new(), Some("user:sql".into())),
        (String::new(), Some("user:sql".into())),
    ];
    assert_eq!(sql_rows(p.node.store()), tagged_sql);

    let turns: Vec<pb::TurnRecord> = turns_after(&p, fork_lsn)
        .into_iter()
        .map(|(_, t)| t)
        .collect();
    let is_compensation = |t: &pb::TurnRecord| {
        matches!(
            t.input.as_ref().and_then(|i| i.kind.as_ref()),
            Some(pb::input::Kind::Message(m))
                if m.source == pb::MessageSource::Compensation as i32
        )
    };
    let compensation = |key: &str| {
        turns
            .iter()
            .find(|t| t.actor.as_ref().is_some_and(|a| a.key == key) && is_compensation(t))
    };
    let write_subject = |t: &pb::TurnRecord| {
        t.writes
            .iter()
            .find_map(|w| w.value.as_ref().and_then(|v| v.subject.clone()))
    };
    let sql_subject = |t: &pb::TurnRecord| {
        t.sql_changes
            .iter()
            .find_map(|c| c.changeset.as_ref().and_then(|s| s.subject.clone()))
    };
    let call_subject = |t: &pb::TurnRecord| -> Option<String> {
        let bytes = t
            .effects
            .iter()
            .find(|e| e.kind == "actor.call")
            .and_then(
                |e| match e.request.as_ref().and_then(|r| r.value.as_ref()) {
                    Some(pb::sealable::Value::Plain(b)) => Some(b.as_slice()),
                    _ => None,
                },
            )?;
        pb::CallEffectRequest::decode(bytes)
            .ok()?
            .msg
            .as_ref()
            .and_then(|m| m.body.as_ref())
            .and_then(|b| b.subject.clone())
    };
    assert_eq!(
        write_subject(compensation("kv").expect("kv compensation")).as_deref(),
        Some("user:kv")
    );
    assert_eq!(
        write_subject(compensation("none").expect("untagged compensation")),
        None
    );
    assert_eq!(
        sql_subject(compensation("sql").expect("sql compensation")).as_deref(),
        Some("user:sql")
    );
    assert_eq!(
        call_subject(compensation("msg").expect("call compensation")).as_deref(),
        Some("user:msg")
    );
    assert_eq!(
        write_subject(compensation("held").expect("released compensation")).as_deref(),
        Some("user:held")
    );

    let out = replay(&p, None, fork_lsn, &opts(Mode::Both), 2);
    assert!(
        !out.diff.summary.changed,
        "{}",
        String::from_utf8_lossy(&out.bytes)
    );
    assert_eq!(
        (
            out.diff.summary.turns_prod,
            out.diff.summary.divergent_turns
        ),
        (out.diff.summary.turns_fork, 0)
    );
    let cont = out.continuous.expect("continuous replay");
    assert_eq!(sql_rows(&cont.store), tagged_sql);
    let fork_kv = |key: &str| {
        cont.store
            .db()
            .kv_get_written("counter", key, "n")
            .unwrap()
            .and_then(|(s, _)| s.subject)
    };
    assert_eq!(fork_kv("kv").as_deref(), Some("user:kv"));
    assert_eq!(fork_kv("none").as_deref(), None);
    assert_eq!(fork_kv("held").as_deref(), Some("user:held"));
    assert_eq!(fork_kv("x").as_deref(), Some("user:msg"));
    let fork = cont.turns();
    let fork_comp = |key: &str| {
        fork.iter()
            .find(|t| {
                t.record.actor.as_ref().is_some_and(|a| a.key == key) && is_compensation(&t.record)
            })
            .unwrap_or_else(|| panic!("fork compensation {key}"))
    };
    assert_eq!(
        write_subject(&fork_comp("kv").record).as_deref(),
        Some("user:kv")
    );
    assert_eq!(write_subject(&fork_comp("none").record), None);
    assert_eq!(
        sql_subject(&fork_comp("sql").record).as_deref(),
        Some("user:sql")
    );
    assert_eq!(
        call_subject(&fork_comp("msg").record).as_deref(),
        Some("user:msg")
    );
    assert_eq!(
        write_subject(&fork_comp("held").record).as_deref(),
        Some("user:held")
    );
}
