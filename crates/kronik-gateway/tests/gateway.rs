//! Gateway service-function tests on the real environment.

// Test helpers outside #[test] functions may unwrap too, and a test spawns
// a request on the test runtime.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{code, header};
use kronik_core::env::BoxFuture;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{ActorRef, TurnId};
use kronik_gateway::subject::SubjectFrom;
use kronik_gateway::{
    Gateway, GatewayConfig, HttpRequest, HttpResponse, PreviewRouter, TURN_ID_HEADER,
};
use kronik_proto::log::v1 as pb;
use kronik_sched::{Node, NodeConfig, RouteEntry, TurnResult};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);

async fn node(dir: &std::path::Path) -> Arc<Node> {
    common::deployed(dir, COUNTER, NodeConfig::default()).await
}

fn post(path: &str, key: Option<&str>, body: &[u8]) -> HttpRequest {
    HttpRequest {
        method: "POST".into(),
        path: path.into(),
        query: String::new(),
        headers: key
            .map(|k| vec![("Idempotency-Key".to_string(), k.to_string())])
            .unwrap_or_default(),
        body: body.to_vec(),
        peer: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn routes_outcomes_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());

    let r = gw.handle(post("/counter/a/increment", None, b"")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"1");
    assert!(header(&r, TURN_ID_HEADER).unwrap().starts_with("main:"));

    let get = HttpRequest {
        method: "GET".into(),
        path: "/counter/a".into(),
        query: String::new(),
        headers: vec![],
        body: vec![],
        peer: None,
    };
    let r = gw.handle(get).await;
    assert_eq!((r.status, r.body.as_slice()), (200, b"1".as_slice()));

    let r = gw.handle(post("/counter/a/fail", None, b"")).await;
    assert_eq!(r.status, 500);
    assert_eq!(code(&r), "TURN_FAILED");
    let turn = header(&r, TURN_ID_HEADER).unwrap();
    let body = String::from_utf8(r.body.clone()).unwrap();
    assert!(body.contains(turn), "{body}");
    // HTTP failures are not dead letters (the client got the error).
    assert!(node.store().db().dead_letters(0, 10).unwrap().is_empty());

    let r = gw.handle(post("/nothing/here", None, b"")).await;
    assert_eq!((r.status, code(&r)), (404, "ROUTE_NOT_FOUND".to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_cookies_never_reach_the_guest_input_or_wal() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let mut req = post("/counter/a/increment", Some("cookie-boundary"), b"");
    req.headers.extend([
        (
            "Cookie".into(),
            "app=one; __Host-kronik-session=secret; other=two".into(),
        ),
        (
            "cOoKiE".into(),
            " \t__Host-kronik-login \t=private; app2=three".into(),
        ),
        ("COOKIE".into(), "__Host-kronik-session=only".into()),
        (
            "cookie".into(),
            "__host-kronik-session=case; __Host-kronik-session-extra=suffix".into(),
        ),
        ("Authorization".into(), "Bearer app-token".into()),
    ]);
    let response = gw.handle(req).await;
    assert_eq!(
        (response.status, response.body.as_slice()),
        (200, b"1".as_slice())
    );
    let lsn = header(&response, TURN_ID_HEADER)
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let record = node.read_record(lsn).await.unwrap().unwrap();
    let kronik_proto::Record::TurnRecord(turn) = record.record else {
        panic!("not a turn")
    };
    let Some(pb::input::Kind::Http(http)) = turn.input.and_then(|input| input.kind) else {
        panic!("not the guest HTTP input")
    };
    let headers: Vec<_> = http
        .headers
        .iter()
        .map(|header| {
            let Some(pb::sealable::Value::Plain(value)) =
                header.value.as_ref().and_then(|value| value.value.as_ref())
            else {
                panic!("not a plain header")
            };
            (header.name.as_str(), std::str::from_utf8(value).unwrap())
        })
        .collect();
    assert_eq!(
        headers,
        vec![
            ("Idempotency-Key", "cookie-boundary"),
            ("Cookie", "app=one; other=two"),
            ("cOoKiE", " app2=three"),
            (
                "cookie",
                "__host-kronik-session=case; __Host-kronik-session-extra=suffix"
            ),
            ("Authorization", "Bearer app-token"),
        ]
    );
    assert_eq!(http.idempotency_key, "cookie-boundary");
    assert!(!http.request_hash.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_admin_cookie_assignments_are_filtered_on_fresh_and_cached_responses() {
    let dir = tempfile::tempdir().unwrap();
    let node = common::deployed(
        dir.path(),
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/guests/counter-respond.wasm"
        ),
        NodeConfig::default(),
    )
    .await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let body = b"201\nSet-Cookie: __Host-kronik-session=guest; Secure; Path=/\nsEt-CoOkIe: \t__Host-kronik-login \t=guest; Secure; Path=/\nSet-Cookie: app=kept; HttpOnly\nSet-Cookie: __host-kronik-session=case\nSet-Cookie: __Host-kronik-session-extra=suffix\nX-App: kept\n\nfrom guest";
    let first = gw
        .handle(post("/counter/a/respond", Some("cookie-response"), body))
        .await;
    let cached = gw
        .handle(post("/counter/a/respond", Some("cookie-response"), body))
        .await;
    for response in [&first, &cached] {
        assert_eq!(
            (response.status, response.body.as_slice()),
            (201, b"from guest".as_slice())
        );
        let cookies: Vec<_> = response
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(
            cookies,
            [
                "app=kept; HttpOnly",
                "__host-kronik-session=case",
                "__Host-kronik-session-extra=suffix"
            ]
        );
        assert_eq!(header(response, "x-app"), Some("kept"));
    }
    assert_eq!(
        header(&first, TURN_ID_HEADER),
        header(&cached, TURN_ID_HEADER)
    );
    assert_eq!(
        node.store()
            .db()
            .actor("counter", "a")
            .unwrap()
            .unwrap()
            .turns,
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_subject_from_a_header_or_jwt_tags_the_root_input() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let recorded = |r: &HttpResponse| {
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let id = header(r, TURN_ID_HEADER).unwrap();
        let lsn: u64 = id.rsplit(':').next().unwrap().parse().unwrap();
        let node = node.clone();
        async move {
            let c = node.read_record(lsn).await.unwrap().unwrap();
            let kronik_proto::Record::TurnRecord(t) = c.record else {
                panic!("not a turn: {:?}", c.record)
            };
            let Some(pb::input::Kind::Http(http)) = t.input.and_then(|i| i.kind) else {
                panic!("not an HTTP input")
            };
            http
        }
    };
    let by_header = Gateway::new(
        node.clone(),
        GatewayConfig {
            subject_from: SubjectFrom::parse("header:x-user-id"),
            trusted_proxies: vec![kronik_gateway::IpNet::parse("10.0.0.0/8").unwrap()],
            ..GatewayConfig::default()
        },
    );
    let mut req = post("/counter/a/increment", Some("key"), b"hello");
    req.peer = Some("10.1.2.3".parse().unwrap());
    req.headers.push(("X-User-Id".into(), "user:123".into()));
    let http = recorded(&by_header.handle(req).await).await;
    assert!(http.idempotency_key.is_empty());
    assert_eq!(http.idempotency_key_text(), "key");
    let pb::body::Value::Inline(body) = http.body.unwrap().value.unwrap() else {
        panic!("not inline")
    };
    assert_eq!(body.subject.as_deref(), Some("user:123"));
    assert!(
        http.headers
            .iter()
            .all(|h| h.value.as_ref().unwrap().subject.as_deref() == Some("user:123"))
    );

    let http = recorded(
        &by_header
            .handle(post("/counter/a/increment", None, b""))
            .await,
    )
    .await;
    let pb::body::Value::Inline(body) = http.body.unwrap().value.unwrap() else {
        panic!("not inline")
    };
    assert_eq!(body.subject, None);

    // An unusable subject is the client's error.
    let mut req = post("/counter/a/increment", None, b"");
    req.peer = Some("10.1.2.3".parse().unwrap());
    req.headers.push(("x-user-id".into(), "two words".into()));
    let r = by_header.handle(req).await;
    assert_eq!((r.status, code(&r)), (400, "BAD_REQUEST".to_string()));

    // The JWT's claim is read, not verified.
    let by_jwt = Gateway::new(
        node.clone(),
        GatewayConfig {
            subject_from: SubjectFrom::parse("jwt:sub"),
            trusted_proxies: vec![kronik_gateway::IpNet::parse("10.0.0.0/8").unwrap()],
            ..GatewayConfig::default()
        },
    );
    let mut req = post("/counter/b/increment", None, b"x");
    req.peer = Some("10.1.2.3".parse().unwrap());
    // {"alg":"none"}.{"sub":"user:7"}.forged
    req.headers.push((
        "Authorization".into(),
        "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c2VyOjcifQ.forged".into(),
    ));
    let http = recorded(&by_jwt.handle(req).await).await;
    let pb::body::Value::Inline(body) = http.body.unwrap().value.unwrap() else {
        panic!("not inline")
    };
    assert_eq!(body.subject.as_deref(), Some("user:7"));
}

/// With `trusted_proxies`, only a trusted proxy may set the subject: a peer
/// outside them could choose any subject, so its request with a subject
/// header (or bearer claim) is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_trusted_proxies_set_the_subject_when_configured() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let subject_of = |r: HttpResponse| {
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let lsn: u64 = header(&r, TURN_ID_HEADER)
            .unwrap()
            .rsplit(':')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let node = node.clone();
        async move {
            let c = node.read_record(lsn).await.unwrap().unwrap();
            let kronik_proto::Record::TurnRecord(t) = c.record else {
                panic!("not a turn")
            };
            let Some(pb::input::Kind::Http(http)) = t.input.and_then(|i| i.kind) else {
                panic!("not HTTP")
            };
            let pb::body::Value::Inline(body) = http.body.unwrap().value.unwrap() else {
                panic!("not inline")
            };
            body.subject
        }
    };
    let gw = Gateway::new(
        node.clone(),
        GatewayConfig {
            subject_from: SubjectFrom::parse("header:x-user-id"),
            trusted_proxies: vec![kronik_gateway::IpNet::parse("10.0.0.0/8").unwrap()],
            ..GatewayConfig::default()
        },
    );
    let req = |peer: &str| {
        let mut r = post("/counter/a/increment", None, b"");
        r.headers.push(("x-user-id".into(), "user:1".into()));
        r.peer = Some(peer.parse().unwrap());
        r
    };
    assert_eq!(
        subject_of(gw.handle(req("10.1.2.3")).await)
            .await
            .as_deref(),
        Some("user:1")
    );
    assert_eq!(
        subject_of(gw.handle(req("::ffff:10.1.2.3")).await)
            .await
            .as_deref(),
        Some("user:1")
    );
    // From any other peer, a subject is refused, not dropped: dropped, the
    // data would be stored unsealed and could not be erased.
    let r = gw.handle(req("192.0.2.9")).await;
    assert_eq!((r.status, code(&r)), (400, "BAD_REQUEST".to_string()));
    assert!(String::from_utf8_lossy(&r.body).contains("trusted_proxies"));
    // Without a subject header, such a peer's request runs as before.
    let mut plain = post("/counter/a/increment", None, b"");
    plain.peer = Some("192.0.2.9".parse().unwrap());
    assert_eq!(subject_of(gw.handle(plain).await).await, None);
}

/// An empty proxy list trusts nobody, so a client cannot forge a subject and
/// take that subject's saved response. A listed proxy's own retry, with the
/// same subject and a rotated token, is still a replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untrusted_peer_cannot_replay_another_subjects_saved_response() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let proxies = vec![kronik_gateway::IpNet::parse("10.0.0.0/8").unwrap()];
    let by_header = Gateway::new(
        node.clone(),
        GatewayConfig {
            subject_from: SubjectFrom::parse("header:x-user-id"),
            trusted_proxies: proxies.clone(),
            ..GatewayConfig::default()
        },
    );
    let mut saved = post("/counter/a/increment", Some("k-subject"), b"x");
    saved.headers.push(("x-user-id".into(), "user:1".into()));
    saved
        .headers
        .push(("Authorization".into(), "Bearer victim".into()));
    saved.peer = Some("10.1.2.3".parse().unwrap());
    let first = by_header.handle(saved).await;
    assert_eq!(
        first.status,
        200,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    assert_eq!(first.body, b"1");

    let mut forged = post("/counter/a/increment", Some("k-subject"), b"x");
    forged.headers.push(("x-user-id".into(), "user:1".into()));
    forged.peer = Some("192.0.2.9".parse().unwrap());
    let stolen = by_header.handle(forged).await;
    assert_eq!(
        (stolen.status, code(&stolen)),
        (400, "BAD_REQUEST".to_string())
    );
    assert_ne!(stolen.body, first.body);
    assert!(String::from_utf8_lossy(&stolen.body).contains("trusted_proxies"));
    assert_eq!(
        node.store()
            .db()
            .actor("counter", "a")
            .unwrap()
            .unwrap()
            .turns,
        1
    );

    let mut retry = post("/counter/a/increment", Some("k-subject"), b"x");
    retry.headers.push(("x-user-id".into(), "user:1".into()));
    retry
        .headers
        .push(("Authorization".into(), "Bearer refreshed".into()));
    retry.peer = Some("10.9.9.9".parse().unwrap());
    let again = by_header.handle(retry).await;
    assert_eq!(again, first);
    assert_eq!(
        node.store()
            .db()
            .actor("counter", "a")
            .unwrap()
            .unwrap()
            .turns,
        1
    );

    let by_jwt = Gateway::new(
        node.clone(),
        GatewayConfig {
            subject_from: SubjectFrom::parse("jwt:sub"),
            trusted_proxies: proxies,
            ..GatewayConfig::default()
        },
    );
    let token = "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c2VyOjcifQ.forged";
    let mut jwt_saved = post("/counter/b/increment", Some("k-jwt"), b"x");
    jwt_saved
        .headers
        .push(("Authorization".into(), token.into()));
    jwt_saved.peer = Some("10.1.2.3".parse().unwrap());
    let jwt_first = by_jwt.handle(jwt_saved).await;
    assert_eq!(
        jwt_first.status,
        200,
        "{}",
        String::from_utf8_lossy(&jwt_first.body)
    );
    let mut jwt_forged = post("/counter/b/increment", Some("k-jwt"), b"x");
    jwt_forged
        .headers
        .push(("Authorization".into(), token.into()));
    jwt_forged.peer = Some("192.0.2.9".parse().unwrap());
    let jwt_stolen = by_jwt.handle(jwt_forged).await;
    assert_eq!(
        (jwt_stolen.status, code(&jwt_stolen)),
        (400, "BAD_REQUEST".to_string())
    );
    assert_ne!(jwt_stolen.body, jwt_first.body);
    assert_eq!(
        node.store()
            .db()
            .actor("counter", "b")
            .unwrap()
            .unwrap()
            .turns,
        1
    );
}

/// #1232: a member hop's subject is the appended client's, not the follower's.
/// A peer that is not that member cannot keep the header.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_forward_keeps_the_appended_clients_subject() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let follower: std::net::IpAddr = "192.0.2.2".parse().unwrap();
    let gw = Gateway::new(
        node.clone(),
        GatewayConfig {
            subject_from: SubjectFrom::parse("header:x-user-id"),
            trusted_proxies: vec![kronik_gateway::IpNet::parse("10.0.0.0/8").unwrap()],
            ..GatewayConfig::default()
        },
    )
    .with_member_forward(Arc::new(move |req| {
        let pinned = req.headers.iter().any(|(n, v)| {
            n.eq_ignore_ascii_case(kronik_gateway::MEMBER_FORWARD_HEADER) && v == "pin"
        });
        if !pinned || req.peer != Some(follower) {
            return None;
        }
        kronik_gateway::forwarded_peer(req)
    }));
    let hop = |peer: &str, xff: &str, pin: bool| {
        let mut r = post("/counter/a/increment", None, b"");
        r.headers.push(("x-user-id".into(), "user:1".into()));
        r.headers.push(("x-forwarded-for".into(), xff.into()));
        if pin {
            r.headers
                .push((kronik_gateway::MEMBER_FORWARD_HEADER.into(), "pin".into()));
        }
        r.peer = Some(peer.parse().unwrap());
        r
    };
    let admitted = gw
        .handle(hop("192.0.2.2", "203.0.113.5, 10.1.2.3", true))
        .await;
    assert_eq!(
        admitted.status,
        200,
        "{}",
        String::from_utf8_lossy(&admitted.body)
    );
    let lsn: u64 = header(&admitted, TURN_ID_HEADER)
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let c = node.read_record(lsn).await.unwrap().unwrap();
    let kronik_proto::Record::TurnRecord(t) = c.record else {
        panic!("not a turn")
    };
    let Some(pb::input::Kind::Http(http)) = t.input.and_then(|i| i.kind) else {
        panic!("not HTTP")
    };
    assert!(http.headers.iter().all(|h| {
        !h.name
            .eq_ignore_ascii_case(kronik_gateway::MEMBER_FORWARD_HEADER)
    }));
    let pb::body::Value::Inline(body) = http.body.unwrap().value.unwrap() else {
        panic!("not inline")
    };
    assert_eq!(body.subject.as_deref(), Some("user:1"));

    let direct = gw.handle(hop("192.0.2.2", "192.0.2.9", true)).await;
    assert_eq!(
        (direct.status, code(&direct)),
        (400, "BAD_REQUEST".to_string())
    );
    let bare = gw.handle(hop("192.0.2.2", "10.1.2.3", false)).await;
    assert_eq!(bare.status, 400);
    let stolen = gw.handle(hop("198.51.100.7", "10.1.2.3", true)).await;
    assert_eq!(stolen.status, 400);
    assert!(String::from_utf8_lossy(&stolen.body).contains("trusted_proxies"));
}

/// A library config can still omit the list. That must not mean every peer
/// is a proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_proxy_list_trusts_no_subject() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let gw = Gateway::new(
        node.clone(),
        GatewayConfig {
            subject_from: SubjectFrom::parse("header:x-user-id"),
            ..GatewayConfig::default()
        },
    );
    let mut req = post("/counter/a/increment", Some("k"), b"");
    req.headers.push(("x-user-id".into(), "user:1".into()));
    req.peer = Some("127.0.0.1".parse().unwrap());
    let r = gw.handle(req).await;
    assert_eq!((r.status, code(&r)), (400, "BAD_REQUEST".to_string()));
    assert_eq!(
        node.store()
            .db()
            .actor("counter", "a")
            .unwrap()
            .map(|a| a.turns)
            .unwrap_or(0),
        0
    );
    let mut plain = post("/counter/a/increment", None, b"");
    plain.peer = Some("127.0.0.1".parse().unwrap());
    let r = gw.handle(plain).await;
    assert_eq!((r.status, r.body.as_slice()), (200, b"1".as_slice()));
}

/// Without `subject_from`, a saved response is still bound to `Authorization`,
/// and an anonymous retry is still a replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_subject_from_authorization_still_binds_the_requester() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let gw = Gateway::new(node, GatewayConfig::default());
    let mut first = post("/counter/a/increment", Some("k-auth"), b"x");
    first
        .headers
        .push(("Authorization".into(), "Bearer a".into()));
    let a = gw.handle(first).await;
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    let mut other = post("/counter/a/increment", Some("k-auth"), b"x");
    other
        .headers
        .push(("Authorization".into(), "Bearer b".into()));
    let reused = gw.handle(other).await;
    assert_eq!(
        (reused.status, code(&reused)),
        (422, "IDEMPOTENCY_KEY_REUSED".to_string())
    );
    assert_ne!(reused.body, a.body);

    let anon = gw
        .handle(post("/counter/b/increment", Some("k-anon"), b"x"))
        .await;
    assert_eq!(anon.status, 200, "{}", String::from_utf8_lossy(&anon.body));
    let again = gw
        .handle(post("/counter/b/increment", Some("k-anon"), b"x"))
        .await;
    assert_eq!(again, anon);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_then_retry_gives_one_turn_and_the_same_response() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    // A zero timeout loses to the timer only while the turn is still
    // queued: the gateway's wait checks the result first, so a turn that
    // already finished would answer. Keep the actor busy with a turn that
    // spins until its fuel runs out, so the request waits behind it.
    let impatient = Gateway::new(
        node.clone(),
        GatewayConfig {
            timeout: Duration::ZERO,
            ..GatewayConfig::default()
        },
    );
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let busy = {
        let gw = Gateway::new(node.clone(), GatewayConfig::default());
        tokio::spawn(async move { gw.handle(post("/counter/a/spin", None, b"")).await })
    };
    while node
        .probe
        .turns_run
        .load(std::sync::atomic::Ordering::Relaxed)
        == 0
    {
        tokio::task::yield_now().await;
    }

    let first = impatient
        .handle(post("/counter/a/increment", Some("k1"), b"x"))
        .await;
    assert_eq!(first.status, 504);
    assert_eq!(code(&first), "GATEWAY_TIMEOUT");
    let error: ApiError = serde_json::from_slice(&first.body).unwrap();
    assert!(error.hint.unwrap().contains("Idempotency-Key"));
    let _ = busy.await;

    let retry = gw
        .handle(post("/counter/a/increment", Some("k1"), b"x"))
        .await;
    assert_eq!(retry.status, 200);
    assert_eq!(retry.body, b"1");
    let again = gw
        .handle(post("/counter/a/increment", Some("k1"), b"x"))
        .await;
    assert_eq!(again, retry);

    let reused = gw
        .handle(post("/counter/a/increment", Some("k1"), b"y"))
        .await;
    assert_eq!(
        (reused.status, code(&reused)),
        (422, "IDEMPOTENCY_KEY_REUSED".to_string())
    );

    // Exactly one turn ran for the key (plus the spinning one).
    let actor = node.store().db().actor("counter", "a").unwrap().unwrap();
    assert_eq!(actor.turns, 2);
    // The same key on another actor is a different request.
    let other = gw
        .handle(post("/counter/b/increment", Some("k1"), b"x"))
        .await;
    assert_eq!(other.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_advice_follows_the_key_used_for_admission() {
    let (_dir, node) = common::room_node(Default::default()).await;
    let gw = Gateway::new(
        node.clone(),
        GatewayConfig {
            timeout: Duration::ZERO,
            idempotency_header: "X-Idem".into(),
            subject_from: SubjectFrom::parse("header:x-user-id"),
            trusted_proxies: vec![kronik_gateway::IpNet::parse("10.0.0.0/8").unwrap()],
            ..GatewayConfig::default()
        },
    );
    let _hold = node.drain(Duration::from_secs(5)).await.unwrap();
    let mut request = common::request("/room/lobby/members", false);
    request.peer = Some("10.1.2.3".parse().unwrap());
    request
        .headers
        .push(("X-User-Id".into(), "user:123".into()));
    let mut keyed = request.clone();
    keyed.headers.push(("x-idem".into(), "private-key".into()));
    for (status, code) in [
        (504, ErrorCode::GatewayTimeout),
        (409, ErrorCode::IdempotencyInFlight),
    ] {
        let response = gw.handle(keyed.clone()).await;
        let error: ApiError = serde_json::from_slice(&response.body).unwrap();
        assert_eq!((response.status, error.code), (status, code));
        let hint = error.hint.unwrap();
        for expected in ["X-Idem", "same key", "same input"] {
            assert!(hint.contains(expected), "{hint}");
        }
        assert!(!hint.contains("Idempotency-Key") && !hint.contains("private-key"));
    }

    let check_history = |response: HttpResponse| {
        let error: ApiError = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(
            (response.status, error.code),
            (504, ErrorCode::GatewayTimeout)
        );
        let hint = error.hint.unwrap();
        assert!(hint.contains("history") && hint.contains("twice"), "{hint}");
        assert!(!hint.contains("X-Idem") && !hint.contains("Idempotency-Key"));
    };
    check_history(gw.handle(request.clone()).await);
    request
        .headers
        .push(("Idempotency-Key".into(), "ignored".into()));
    request.headers.push(("X-Idem".into(), String::new()));
    check_history(gw.handle(request).await);
    for (path, ws) in [("/room/lobby/ws", true), ("/room/lobby/events", false)] {
        let mut open = common::request(path, ws);
        open.headers.push(("X-Idem".into(), "open-key".into()));
        check_history(gw.open_connection(open).await.response);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configured_idempotency_header_is_the_only_one_read() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let gw = Gateway::new(
        node.clone(),
        GatewayConfig {
            idempotency_header: "X-Idem".into(),
            subject_from: SubjectFrom::parse("header:x-user-id"),
            trusted_proxies: vec![kronik_gateway::IpNet::parse("10.0.0.0/8").unwrap()],
            ..GatewayConfig::default()
        },
    );
    let request = |body: &[u8]| {
        let mut req = post("/counter/a/increment", Some("ignored"), body);
        req.peer = Some("10.1.2.3".parse().unwrap());
        req.headers.push(("X-User-Id".into(), "user:123".into()));
        req
    };
    let mut first = request(b"same");
    first.headers.push(("X-Idem".into(), "k".into()));
    let a = gw.handle(first).await;
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    let turns = node
        .store()
        .db()
        .actor("counter", "a")
        .unwrap()
        .unwrap()
        .turns;
    let mut again = request(b"same");
    again.headers.push(("x-idem".into(), "k".into()));
    let b = gw.handle(again).await;
    assert_eq!(b.body, a.body);
    assert_eq!(
        node.store()
            .db()
            .actor("counter", "a")
            .unwrap()
            .unwrap()
            .turns,
        turns,
        "a repeat with the configured header created another turn"
    );
    // The default name is not the configured header, so it is ignored.
    let ignored = gw.handle(request(b"other")).await;
    assert_eq!(
        ignored.status,
        200,
        "{}",
        String::from_utf8_lossy(&ignored.body)
    );
    assert_ne!(ignored.body, a.body);
    assert!(
        node.store()
            .db()
            .actor("counter", "a")
            .unwrap()
            .unwrap()
            .turns
            > turns
    );
}

fn plain(b: &[u8]) -> Option<pb::Sealable> {
    Some(pb::Sealable::new_plain(None, b))
}

/// One preview, `v-1`, whose code answers every request with a cookie and
/// headers acting on the origin; it keeps the inputs it gets.
#[derive(Default)]
struct CookiePreview(std::sync::Mutex<Vec<pb::HttpInput>>);

impl PreviewRouter for CookiePreview {
    fn routes(&self, id: &str) -> BoxFuture<'_, Result<Vec<RouteEntry>, ApiError>> {
        let found = id == "v-1";
        Box::pin(async move {
            if !found {
                return Err(ApiError::new(ErrorCode::PreviewNotFound, "no preview"));
            }
            Ok(vec![RouteEntry {
                kind: "counter".into(),
                method: "POST".into(),
                pattern: "/counter/{key}/{op}".into(),
            }])
        })
    }

    fn send(
        self: Arc<Self>,
        id: String,
        _actor: ActorRef,
        http: pb::HttpInput,
        _subject: Option<String>,
        _authority: kronik_core::authority::AuthLease,
    ) -> BoxFuture<'static, Result<TurnResult, ApiError>> {
        self.0.lock().unwrap().push(http);
        let h = |n: &str, v: &[u8]| pb::Header {
            name: n.into(),
            value: plain(v),
        };
        Box::pin(async move {
            Ok(TurnResult {
                turn_id: TurnId::new(id, 1),
                outcome: pb::Outcome {
                    kind: pb::OutcomeKind::Committed as i32,
                    output: Some(pb::outcome::Output::Http(pb::HttpResponse {
                        status: 200,
                        headers: vec![
                            h("Set-Cookie", b"session=preview"),
                            h("Strict-Transport-Security", b"max-age=0"),
                            h("Clear-Site-Data", b"\"*\""),
                            h("Location", b"https://evil.example/"),
                            h("Content-Type", b"text/html"),
                            h("ETag", b"\"1\""),
                        ],
                        body: Some(pb::Body {
                            value: plain(b"from the preview").map(pb::body::Value::Inline),
                        }),
                    })),
                    ..Default::default()
                },
                scrubbed_with: None,
            })
        })
    }
}

/// P-F1, P-F6, N1-N3: without a preview domain the prefix serves previews,
/// sandboxed, keeping only safe response headers and receiving neither
/// main's cookies nor its authorization; with one, only hosts under it do
/// (any case, port, trailing dot), and the prefix is main's path. No
/// preview input carries an idempotency key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn previews_answer_on_the_prefix_only_without_a_preview_domain() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let at = |path: &str, host: &str| {
        let mut r = post(path, Some("k1"), b"");
        r.headers.push(("Host".into(), host.into()));
        r.headers.push(("Cookie".into(), "main=secret".into()));
        r.headers.push(("AUTHORIZATION".into(), "Bearer t".into()));
        r.headers.push(("cookie".into(), "other=1".into()));
        r.headers
            .push(("Proxy-Authorization".into(), "Basic cA==".into()));
        r
    };
    let prefix = "/__preview/v-1/counter/a/increment";

    let seen = Arc::new(CookiePreview::default());
    let gw = Gateway::new(node.clone(), GatewayConfig::default()).with_preview(seen.clone());
    let r = gw.handle(at(prefix, "app.example")).await;
    assert_eq!(
        (r.status, r.body.as_slice()),
        (200, b"from the preview".as_slice())
    );
    for dropped in [
        "set-cookie",
        "strict-transport-security",
        "clear-site-data",
        "location",
    ] {
        assert_eq!(header(&r, dropped), None, "{dropped}");
    }
    assert_eq!(header(&r, "content-type"), Some("text/html"));
    assert_eq!(header(&r, "etag"), Some("\"1\""));
    assert!(header(&r, "kronik-turn-id").is_some());
    assert_eq!(header(&r, "content-security-policy"), Some("sandbox"));
    {
        let inputs = seen.0.lock().unwrap();
        let names: Vec<String> = inputs[0]
            .headers
            .iter()
            .map(|h| h.name.to_lowercase())
            .collect();
        assert!(names.contains(&"host".to_owned()), "{names:?}");
        assert!(!names.contains(&"cookie".to_owned()), "{names:?}");
        assert!(!names.contains(&"authorization".to_owned()), "{names:?}");
        assert!(
            !names.contains(&"proxy-authorization".to_owned()),
            "{names:?}"
        );
        assert_eq!(inputs[0].idempotency_key, "");
        assert!(inputs[0].request_hash.is_empty());
    }

    let gw = Gateway::new(
        node.clone(),
        GatewayConfig {
            preview_domain: Some("p.example".into()),
            ..GatewayConfig::default()
        },
    )
    .with_preview(seen.clone());
    let r = gw.handle(at(prefix, "app.example")).await;
    assert_eq!((r.status, code(&r).as_str()), (404, "ROUTE_NOT_FOUND"));
    let r = gw
        .handle(at("/counter/a/increment", "V-1.P.Example.:8443"))
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(header(&r, "set-cookie"), Some("session=preview"));
    assert_eq!(header(&r, "content-security-policy"), None);
    // Its own origin: credentials for it reach it.
    let last = seen.0.lock().unwrap().last().cloned().unwrap();
    assert!(last.headers.iter().any(|h| h.name == "Cookie"));
    assert!(last.headers.iter().any(|h| h.name == "AUTHORIZATION"));
    assert_eq!(last.idempotency_key, "");
    let r = gw
        .handle(at("/counter/a/increment", "x.v-1.p.example"))
        .await;
    assert_eq!((r.status, code(&r).as_str()), (404, "PREVIEW_NOT_FOUND"));
    assert!(node.store().db().actor("counter", "a").unwrap().is_none());
}

/// A shard router whose other shard's leader never answers.
struct Silent;

impl kronik_gateway::ShardRouter for Silent {
    fn remote(&self, actor: &ActorRef) -> Option<u32> {
        (actor.key == "far").then_some(1)
    }

    fn gateway(&self, _shard: u32) -> Option<Arc<Gateway>> {
        None
    }

    fn forward_limit(&self) -> u64 {
        u64::MAX
    }

    fn response_blob(
        &self,
        _shard: u32,
        _meta: kronik_blob::BlobMeta,
    ) -> BoxFuture<'static, Result<kronik_blob::BlobReader, ApiError>> {
        Box::pin(std::future::pending())
    }

    fn forward(&self, _shard: u32, _req: HttpRequest) -> BoxFuture<'static, HttpResponse> {
        Box::pin(std::future::pending())
    }
}

/// #1327: a kind whose code does not read blobs keeps the gateway's `max_body`
/// for a request bound for another shard, refused before it is forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inline_body_for_another_shard_keeps_max_body() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let cfg = GatewayConfig {
        max_body: 16,
        ..GatewayConfig::default()
    };
    let gw = Gateway::new(node, cfg).with_shards(Arc::new(Silent));
    let r = gw.handle(post("/counter/far/increment", Some("k1"), &[b'x'; 17]));
    let r = tokio::time::timeout(Duration::from_secs(5), r)
        .await
        .expect("refused, not forwarded");
    assert_eq!((r.status, code(&r)), (413, "PAYLOAD_TOO_LARGE".to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_held_when_the_leadership_goes_answers_not_leader() {
    // #1077: a member that stops leading answers what it holds then, so the
    // client retries at the new leader at once instead of at its timeout.
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path()).await;
    let gw = Arc::new(
        Gateway::new(node.clone(), GatewayConfig::default()).with_shards(Arc::new(Silent)),
    );
    let held = {
        let gw = gw.clone();
        tokio::spawn(async move {
            gw.handle(post("/counter/far/increment", Some("k1"), b""))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!held.is_finished());
    node.halt("shard 0's leadership went".into());
    let held = tokio::time::timeout(Duration::from_secs(5), held)
        .await
        .expect("answered when the node stopped")
        .unwrap();
    assert_eq!((held.status, code(&held)), (503, "NOT_LEADER".to_string()));
    let after = gw
        .handle(post("/counter/b/increment", Some("k2"), b""))
        .await;
    assert_eq!(
        (after.status, code(&after)),
        (503, "NOT_LEADER".to_string())
    );
}
