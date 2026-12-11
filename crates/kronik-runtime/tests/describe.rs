//! `describe` (#1578): only `log` may be used there. A `describe` that calls
//! `context` traps after its log line, and a normal turn of the same
//! component still gets its context.

// Test helpers outside #[test] functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::{Map, message, request, store};
use kronik_proto::log::v1 as pb;
use kronik_runtime::TurnLimits;

const SELF_REF: &[u8] = include_bytes!("../../../tests/guests/counter-describe-self-ref.wasm");
const RANDOM: &[u8] = include_bytes!("../../../tests/guests/counter-describe-random.wasm");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn context_traps_in_describe_and_not_in_a_turn() {
    let code = store();
    for bytes in [SELF_REF, RANDOM] {
        let (_, program) = code.add(bytes).unwrap();
        let err = program.describe(TurnLimits::default()).await.unwrap_err();
        assert!(err.contains("describe must not use context"), "{err}");

        let out = program
            .run(
                request("counter/a", message("probe", b"")),
                Arc::new(Map::default()),
                None,
                None,
            )
            .await
            .unwrap();
        let Some(pb::outcome::Output::Reply(m)) = &out.outcome.output else {
            panic!("no reply: {:?}", out.outcome);
        };
        let body = m.body.as_ref().and_then(|b| b.value.as_ref());
        let Some(pb::sealable::Value::Plain(body)) = body else {
            panic!("reply body {body:?}");
        };
        let body = String::from_utf8_lossy(body);
        assert!(body.contains(" now=1761300000000 random="), "{body}");
    }
}
