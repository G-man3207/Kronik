//! A handle response the gateway could not send, with a status outside 200
//! to 599 or a header such as one with a newline, fails the turn before it
//! is recorded (#1576), and so does a reply whose content type is such a
//! value (#1944): a client told that the turn failed finds none of its
//! writes or messages committed.

// Test helpers outside #[test] functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::{Map, request, store};
use kronik_proto::log::v1 as pb;
use kronik_runtime::{Program, TurnOutput};

const COUNTER_RESPOND: &[u8] = include_bytes!("../../../tests/guests/counter-respond.wasm");

/// `POST /counter/a/respond`: the guest increments its counter, sends itself
/// a `note`, then answers with the response `spelled` gives,
/// `<status>\n<name>: <value>\n...\n\n<body>`; the guest makes a `\n`
/// written in a value a newline. A status of `reply` answers with a message
/// of the spelled `content-type`.
async fn respond(program: &Program, spelled: &str) -> TurnOutput {
    let param = |name: &str, value: &str| pb::Param {
        name: name.into(),
        value: value.into(),
        sealed_value: None,
    };
    let input = pb::Input {
        kind: Some(pb::input::Kind::Http(pb::HttpInput {
            method: "POST".into(),
            path: "/counter/a/respond".into(),
            params: vec![param("key", "a"), param("op", "respond")],
            body: Some(pb::Body {
                value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                    None,
                    spelled.as_bytes().to_vec(),
                ))),
            }),
            route: "/counter/{key}/{op}".into(),
            ..Default::default()
        })),
    };
    program
        .run(
            request("counter/a", input),
            Arc::new(Map::default()),
            None,
            None,
        )
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_status_or_header_fails_the_turn_and_keeps_nothing() {
    let program = store().add(COUNTER_RESPOND).unwrap().1;
    for (spelled, why) in [
        (
            "100\n\nhi",
            "the response has status 100; answer with a status from 200 to 599",
        ),
        (
            "600\n\nhi",
            "the response has status 600; answer with a status from 200 to 599",
        ),
        (
            "200\nx-room: a\\nb\n\nhi",
            "the response has an invalid header \"x-room\"",
        ),
        (
            "200\nx-ok: 1\nx-room: a\u{7f}b\n\nhi",
            "the response has an invalid header \"x-room\"",
        ),
        (
            "reply\ncontent-type: text/plain\\nx-room: 1\n\nhi",
            "the reply has an invalid content type",
        ),
    ] {
        let out = respond(&program, spelled).await;
        assert_eq!(
            out.outcome.kind,
            pb::OutcomeKind::Trap as i32,
            "{spelled:?}: {:?}",
            out.outcome
        );
        assert_eq!(out.outcome.error_code, "TURN_FAILED", "{spelled:?}");
        assert_eq!(out.outcome.message, why, "{spelled:?}");
        assert!(out.outcome.output.is_none(), "{spelled:?}");
        assert!(out.writes.is_empty(), "{spelled:?}: {:?}", out.writes);
        assert!(out.messages.is_empty(), "{spelled:?}: {:?}", out.messages);
        assert!(out.timers.is_empty(), "{spelled:?}: {:?}", out.timers);
    }

    let out = respond(&program, "200\nx-room: ok\n\nhi").await;
    assert_eq!(
        out.outcome.kind,
        pb::OutcomeKind::Committed as i32,
        "{:?}",
        out.outcome
    );
    let Some(pb::outcome::Output::Http(http)) = &out.outcome.output else {
        panic!("{:?}", out.outcome);
    };
    assert_eq!(http.status, 200);
    assert_eq!(http.headers.len(), 1);
    assert_eq!(http.headers[0].name, "x-room");
    assert_eq!(out.writes.len(), 1, "{:?}", out.writes);
    assert_eq!(out.messages.len(), 1, "{:?}", out.messages);

    let out = respond(&program, "reply\ncontent-type: application/json\n\n{}").await;
    assert_eq!(
        out.outcome.kind,
        pb::OutcomeKind::Committed as i32,
        "{:?}",
        out.outcome
    );
    let Some(pb::outcome::Output::Reply(reply)) = &out.outcome.output else {
        panic!("{:?}", out.outcome);
    };
    assert_eq!(reply.content_type, "application/json");
    assert_eq!(out.writes.len(), 1, "{:?}", out.writes);
    assert_eq!(out.messages.len(), 1, "{:?}", out.messages);
}
