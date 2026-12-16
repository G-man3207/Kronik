//! Read-time I8 redaction of retained data through the actual API.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{start_node, wasm};
use kronik_api::Api;
use serde_json::{Value, json};

async fn call(api: &Api, method: &str, path: &str, body: Value) -> Value {
    let (status, value) = common::call(api, method, path, body).await;
    assert_eq!(status, 200, "{method} {path}: {value}");
    value
}

fn decoded(value: &Value) -> Vec<u8> {
    STANDARD.decode(value["base64"].as_str().unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_free_data_is_scrubbed_without_corrupting_typed_api_fields() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Api::new(node);

    call(
        &api,
        "POST",
        "/v1/deployments",
        json!({
            "wasm_base64": wasm("counter"),
            "reason": "install fixture"
        }),
    )
    .await;

    let original = b"a|true|false|null|7|\xce\xbb|\xff|secret";
    let sent = call(
        &api,
        "POST",
        "/v1/actors/counter/a7/messages",
        json!({
            "name": "store",
            "base64": STANDARD.encode(original),
            "reason": "retain original bytes"
        }),
    )
    .await;
    let turn_id = sent["turn_id"].as_str().unwrap().to_owned();
    assert_eq!(sent["outcome"]["kind"], "committed");

    for (name, bytes) in [
        ("letter", b"a".as_slice()),
        ("yes", b"true".as_slice()),
        ("no", b"false".as_slice()),
        ("nil", b"null".as_slice()),
        ("digit", b"7".as_slice()),
        ("utf8", "λ".as_bytes()),
        ("binary", b"\xff".as_slice()),
        ("word", b"secret".as_slice()),
    ] {
        call(
            &api,
            "PUT",
            &format!("/v1/secrets/{name}"),
            json!({
                "base64": STANDARD.encode(bytes),
                "reason": "register scrub value"
            }),
        )
        .await;
    }

    // The old byte remains required by retained state/turn data.
    call(
        &api,
        "PUT",
        "/v1/secrets/letter",
        json!({"text": "z", "reason": "rotate fixture"}),
    )
    .await;

    let expected = b"[secret:letter]|[secret:yes]|[secret:no]|[secret:nil]|\
          [secret:digit]|[secret:utf8]|[secret:binary]|[secret:word]";

    // Deletion must not remove scrub coverage for retained data.
    for delete_digit in [false, true] {
        if delete_digit {
            call(
                &api,
                "DELETE",
                "/v1/secrets/digit",
                json!({"reason": "delete operational fixture"}),
            )
            .await;
        }

        let inspect = call(&api, "GET", "/v1/actors/counter/a7", Value::Null).await;
        assert_eq!(inspect["actor"]["kind"], "counter");
        assert_eq!(inspect["actor"]["key"], "a7");
        assert_eq!(inspect["actor"]["last_turn_id"], turn_id);
        let stored = inspect["state"]
            .as_array()
            .unwrap()
            .iter()
            .find(|value| value["key"] == "stored")
            .unwrap();
        assert_eq!(decoded(stored), expected);

        let turn = call(&api, "GET", &format!("/v1/turns/{turn_id}"), Value::Null).await;
        assert_eq!(turn["turn_id"], turn_id);
        assert_eq!(turn["actor"], "counter/a7");
        assert_eq!(turn["input"]["type"], "message");
        assert_eq!(turn["outcome"]["kind"], "committed");
        assert_eq!(decoded(&turn["input"]["msg"]["body"]["value"]), expected);
        let stored_write = turn["writes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|value| value["key"] == "stored")
            .unwrap();
        assert_eq!(stored_write["op"], "set");
        assert_eq!(decoded(&stored_write["value"]["value"]), expected);

        let history = call(&api, "GET", "/v1/actors/counter/a7/history", Value::Null).await;
        let summary = history["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|value| value["turn_id"] == turn_id)
            .unwrap();
        assert_eq!(summary["lsn"], turn["lsn"]);
        assert_eq!(summary["code_hash"], turn["code_hash"]);
        assert_eq!(summary["input"]["type"], "message");
        assert_eq!(summary["outcome"]["kind"], "committed");

        let trace = call(
            &api,
            "GET",
            &format!("/v1/turns/{turn_id}/trace"),
            Value::Null,
        )
        .await;
        assert_eq!(trace["turn"]["turn_id"], turn_id);
        assert_eq!(trace["actor"], "counter/a7");
        assert_eq!(trace["root"]["root_id"], turn["causal_key"]["root"]);
        assert_eq!(trace["turn"]["outcome"]["kind"], "committed");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persisted_audit_reasons_withhold_ambiguous_markers_and_later_secret_matches() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let mut tokens =
        kronik_api::tokens::TokenStore::open_file(&dir.path().join("tokens.db")).unwrap();
    tokens
        .bind_before_any_issuer(node.publication_domain())
        .unwrap();
    let tokens = std::sync::Arc::new(tokens);
    let api = Api::new(node.clone()).with_tokens(tokens.clone()).unwrap();
    call(
        &api,
        "PUT",
        "/v1/secrets/short",
        json!({"base64": STANDARD.encode(b"a"), "reason": "register value"}),
    )
    .await;
    call(
        &api,
        "PUT",
        "/v1/secrets/candidate",
        json!({"base64": STANDARD.encode(b"new-needle"), "reason": "prefix|new-needle|suffix"}),
    )
    .await;
    let original = node.secret_history("candidate").await.unwrap();
    let audit = original[0].audit.as_ref().unwrap();
    assert_eq!(audit.reason, "prefix|[secret:candidate]|suffix");
    let mut admitted_phases = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |committed| {
            if let kronik_proto::Record::SecretVersion(version) = &committed.record
                && version.name == "candidate"
            {
                admitted_phases.push((version.phase, version.audit.clone().unwrap()));
            }
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        admitted_phases,
        vec![
            (
                kronik_proto::log::v1::secret_version::Phase::Reserved as i32,
                audit.clone()
            ),
            (
                kronik_proto::log::v1::secret_version::Phase::Active as i32,
                audit.clone()
            ),
        ]
    );
    let before_read = node.applied_lsn();
    let view = call(&api, "GET", "/v1/secrets/candidate/history", Value::Null).await;
    let version = &view["versions"][0];
    assert_eq!(version["reason"], kronik_sched::scrub::WITHHELD);
    assert_eq!(version["version"], original[0].version);
    assert_eq!(
        version["version_hash"],
        kronik_core::ids::hex(&original[0].version_hash)
    );
    assert_eq!(version["token_id"], audit.token_id);
    assert_eq!(version["created_wall_ms"], audit.wall_time_ms);
    assert_eq!(node.applied_lsn(), before_read);
    assert_eq!(node.secret_history("candidate").await.unwrap(), original);

    call(
        &api,
        "PUT",
        "/v1/secrets/seed",
        json!({"base64": STANDARD.encode(b"zz-secret"), "reason": "old-note"}),
    )
    .await;
    let original = node.secret_history("seed").await.unwrap();
    assert_eq!(original[0].audit.as_ref().unwrap().reason, "old-note");
    let clear = call(&api, "GET", "/v1/secrets/seed/history", Value::Null).await;
    assert_eq!(clear["versions"][0]["reason"], "old-note");
    call(
        &api,
        "POST",
        "/v1/tokens",
        json!({"name": "observer", "scopes": ["read"], "reason": "old-note"}),
    )
    .await;
    let clear_tokens = call(&api, "GET", "/v1/tokens", Value::Null).await;
    assert_eq!(clear_tokens["tokens"][0]["reason"], "old-note");
    call(
        &api,
        "PUT",
        "/v1/secrets/later",
        json!({"base64": STANDARD.encode(b"old-note"), "reason": "register value"}),
    )
    .await;
    let before_read = node.applied_lsn();
    let protected = call(&api, "GET", "/v1/secrets/seed/history", Value::Null).await;
    let mut expected = clear;
    expected["versions"][0]["reason"] = json!(kronik_sched::scrub::WITHHELD);
    assert_eq!(protected, expected);
    let protected_tokens = call(&api, "GET", "/v1/tokens", Value::Null).await;
    let mut expected_tokens = clear_tokens;
    expected_tokens["tokens"][0]["reason"] = json!(kronik_sched::scrub::WITHHELD);
    assert_eq!(protected_tokens, expected_tokens);
    assert_eq!(tokens.list().unwrap()[0].reason, "old-note");
    assert_eq!(node.applied_lsn(), before_read);
    assert_eq!(node.secret_history("seed").await.unwrap(), original);
}

/// An operator message to `notes/n`.
async fn send(api: &Api, name: &str, text: &str) -> (u16, Value) {
    let body = json!({"name": name, "text": text, "reason": "test"});
    common::call(api, "POST", "/v1/actors/notes/n/messages", body).await
}

async fn resend(api: &Api, id: &str, dry_run: bool) -> (u16, Value) {
    let body = json!({"reason": "retry", "dry_run": dry_run});
    common::call(api, "POST", &format!("/v1/dead-letters/{id}/resend"), body).await
}

/// An operator send or resend answers with the turn's reply and outcome
/// message scrubbed as `GET /v1/turns/{id}` scrubs them: a turn can echo a
/// secret value that it read from its state without revealing it (#1358).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_or_resend_answer_is_scrubbed_like_the_turn_view() {
    const SECRET: &str = "sesame-1358-value";
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Api::new(node.clone());
    call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("notes"), "reason": "install fixture"}),
    )
    .await;
    // Stored before it is a secret, so the state keeps it as it is.
    let (s, v) = send(&api, "add", SECRET).await;
    assert_eq!((s, v["reply"]["text"].as_str()), (200, Some("1")), "{v}");
    call(
        &api,
        "PUT",
        "/v1/secrets/word",
        json!({"text": SECRET, "reason": "register scrub value"}),
    )
    .await;

    // The reply echoes the stored value; the turn never revealed it.
    let (s, v) = send(&api, "list", "").await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["reply"]["text"], "[secret:word] [-]\n", "{v}");
    assert!(!v.to_string().contains(SECRET), "{v}");
    let id = v["turn_id"].as_str().unwrap();
    let turn = call(&api, "GET", &format!("/v1/turns/{id}"), Value::Null).await;
    assert!(!turn.to_string().contains(SECRET), "{turn}");
    // A reply without a secret value is unchanged.
    let (s, v) = send(&api, "count", "").await;
    assert_eq!((s, v["reply"]["text"].as_str()), (200, Some("1")), "{v}");

    // The outcome message, on the send and on a resend of its dead letter.
    let mut dead = Vec::new();
    for _ in 0..2 {
        let (s, v) = send(&api, SECRET, "").await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["outcome"]["kind"], "rejected", "{v}");
        assert_eq!(
            v["outcome"]["message"], "unknown operation [secret:word]",
            "{v}"
        );
        assert!(!v.to_string().contains(SECRET), "{v}");
        dead.push(v["turn_id"].as_str().unwrap().to_owned());
    }
    let (s, v) = resend(&api, &dead[0], false).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        v["outcome"]["message"], "unknown operation [secret:word]",
        "{v}"
    );
    assert!(!v.to_string().contains(SECRET), "{v}");

    // An uncertified inventory answers 503, never the reply in the clear
    // (the recipe of api.rs: the store's bytes and identity destroyed).
    rusqlite::Connection::open(dir.path().join("keys/secrets.db"))
        .unwrap()
        .execute(
            "UPDATE secrets SET ciphertext = x'00', version_hash = x'00'",
            [],
        )
        .unwrap();
    node.refresh_secret_inventory(node.local_operator_authority().unwrap())
        .await
        .unwrap_err();
    // A dry run has no reply to scrub, and still answers.
    let (s, v) = resend(&api, &dead[1], true).await;
    assert_eq!((s, &v["dry_run"]), (200, &json!(true)), "{v}");
    for (s, v) in [
        send(&api, "list", "").await,
        resend(&api, &dead[1], false).await,
    ] {
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (503, Some("SECRET_UNAVAILABLE")),
            "{v}"
        );
        // The turn has run: the answer says so, and not to send it again.
        let message = v["error"]["message"].as_str().unwrap();
        assert!(message.contains("has run"), "{v}");
        assert!(!v.to_string().contains(SECRET), "{v}");
    }
}

/// A send or resend whose turn has run, with a reply over the JSON output
/// limit, says that the turn has run and not to send it again: not
/// `PAYLOAD_TOO_LARGE`, whose hint is to send less data (#1716).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_or_resend_over_the_output_limit_says_its_turn_has_run() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Api::new(node.clone());
    call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "install fixture"}),
    )
    .await;
    let path = "/v1/actors/counter/a/messages";
    let big = |text: String, dry_run: bool| json!({"name": "big", "text": text, "reason": "test", "dry_run": dry_run});
    let over = common::OVER_OUTPUT_LIMIT.to_string();

    // A dry run over the 1 MiB message size is still refused before any
    // turn, and writes nothing.
    let applied = node.applied_lsn();
    let (s, v) = common::call(&api, "POST", path, big("7".repeat((1 << 20) + 1), true)).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (413, Some("PAYLOAD_TOO_LARGE")),
        "{v}"
    );
    assert_eq!(node.applied_lsn(), applied);

    // Under the default limits the reply fails its turn: a dead letter.
    let (s, v) = common::call(&api, "POST", path, big(over.clone(), false)).await;
    assert_eq!(s, 200, "{v}");
    assert_ne!(v["outcome"]["kind"], "committed", "{v}");
    let dead = v["turn_id"].as_str().unwrap().to_owned();
    common::room_for_big_replies(&api).await;
    let resent = common::ran_over_output_limit(resend(&api, &dead, false).await);
    let sent =
        common::ran_over_output_limit(common::call(&api, "POST", path, big(over, false)).await);

    // Each ran once, committed, and `kronik history` lists it.
    let history = call(&api, "GET", "/v1/actors/counter/a/history", Value::Null).await;
    let turns = history["turns"].as_array().unwrap();
    assert_eq!(turns.len(), 3, "{history}");
    for turn in [&resent, &sent] {
        let listed = turns.iter().find(|t| t["turn_id"] == **turn);
        assert_eq!(listed.unwrap()["outcome"]["kind"], "committed", "{history}");
    }
    // A reply under the limit is answered as before.
    let (s, v) = common::call(&api, "POST", path, big("3".into(), false)).await;
    assert_eq!((s, v["reply"]["text"].as_str()), (200, Some("xxx")), "{v}");
}

type SecretRows = Vec<(String, i64, Vec<u8>, Vec<u8>)>;

/// Destroys the stored bytes and identity of every secret and refreshes:
/// the inventory is not certified until [`repair_inventory`] puts the rows
/// back (the recipe of api.rs).
async fn break_inventory(dir: &std::path::Path, node: &kronik_sched::Node) -> SecretRows {
    let db = rusqlite::Connection::open(dir.join("keys/secrets.db")).unwrap();
    let rows = db
        .prepare("SELECT name, version, ciphertext, version_hash FROM secrets")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<SecretRows>>()
        .unwrap();
    assert!(!rows.is_empty(), "no secret to damage");
    db.execute(
        "UPDATE secrets SET ciphertext = x'00', version_hash = x'00'",
        [],
    )
    .unwrap();
    node.refresh_secret_inventory(node.local_operator_authority().unwrap())
        .await
        .unwrap_err();
    rows
}

async fn repair_inventory(dir: &std::path::Path, node: &kronik_sched::Node, rows: SecretRows) {
    let db = rusqlite::Connection::open(dir.join("keys/secrets.db")).unwrap();
    for (name, version, ciphertext, version_hash) in rows {
        db.execute(
            "UPDATE secrets SET ciphertext = ?3, version_hash = ?4 WHERE name = ?1 AND version = ?2",
            rusqlite::params![name, version, ciphertext, version_hash],
        )
        .unwrap();
    }
    node.refresh_secret_inventory(node.local_operator_authority().unwrap())
        .await
        .unwrap();
}

/// How many `action` audit events the node's log has.
async fn audit_events(node: &kronik_sched::Node, action: &str) -> usize {
    let mut n = 0;
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            if matches!(&c.record, kronik_proto::Record::AuditEvent(e) if e.action == action) {
                n += 1;
            }
            Ok(())
        })
        .await
        .unwrap();
    n
}

/// A fork send whose answer cannot be scrubbed is refused before the turn:
/// the 503 leaves no fork turn and no `fork.send` audit, and the retry is
/// the first attempt (#1360). With the inventory, the reply is scrubbed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_send_without_the_inventory_runs_no_turn() {
    const SECRET: &str = "sesame-1360-value";
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let proposals =
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf()).unwrap();
    let api = Api::new(node.clone()).with_proposals(std::sync::Arc::new(proposals));
    call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("notes"), "reason": "install fixture"}),
    )
    .await;
    // Stored before it is a secret, so the state keeps it as it is.
    let (s, v) = send(&api, "add", SECRET).await;
    assert_eq!(s, 200, "{v}");
    call(
        &api,
        "PUT",
        "/v1/secrets/word",
        json!({"text": SECRET, "reason": "register scrub value"}),
    )
    .await;
    call(
        &api,
        "POST",
        "/v1/forks",
        json!({"at": node.applied_lsn(), "name": "try", "reason": "r"}),
    )
    .await;
    let fork_send = |name: &'static str, text: &'static str| {
        let body = json!({"name": name, "text": text, "reason": "test"});
        common::call(&api, "POST", "/v1/forks/try/actors/notes/n/messages", body)
    };
    let lsn = |v: &Value| -> u64 {
        let id = v["turn_id"].as_str().unwrap();
        id.strip_prefix("try:").unwrap().parse().unwrap()
    };

    // The fork's reply echoes the stored value, scrubbed.
    let (s, v) = fork_send("list", "").await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["reply"]["text"], "[secret:word] [-]\n", "{v}");
    assert!(!v.to_string().contains(SECRET), "{v}");
    let first = lsn(&v);
    let audits = audit_events(&node, "fork.send").await;

    let rows = break_inventory(dir.path(), &node).await;
    let (s, v) = fork_send("add", "refused").await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (503, Some("SECRET_UNAVAILABLE")),
        "{v}"
    );
    assert!(!v.to_string().contains("has run"), "{v}");
    assert_eq!(audit_events(&node, "fork.send").await, audits);

    // Once the inventory loads, the retry is the fork's next turn, and the
    // refused note was never added.
    repair_inventory(dir.path(), &node, rows).await;
    let (s, v) = fork_send("list", "").await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["reply"]["text"], "[secret:word] [-]\n", "{v}");
    assert_eq!(lsn(&v), first + 1, "{v}");
    assert_eq!(audit_events(&node, "fork.send").await, audits + 1);
}

/// A foreign add whose answer cannot be scrubbed is refused before anything
/// else, the image included: no actor is declared, and the retry is the
/// first attempt rather than `FOREIGN_EXISTS` (#1360). The manager has no
/// runtime, so a retry that gets as far as the runtime fails there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_add_without_the_inventory_declares_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let foreign = kronik_foreign::Foreign::new(
        node.env().clone(),
        kronik_foreign::ForeignConfig {
            data_dir: dir.path().to_path_buf(),
            run_dir: dir.path().join("run"),
            runsc_path: "/nonexistent/runsc".into(),
            platform: kronik_foreign::Platform::Auto,
            insecure_registries: Vec::new(),
            microvm_dir: "/nonexistent/microvm".into(),
            disk_reserve: 0,
            privilege: kronik_foreign::Privilege::Root,
            layout_dirs: Vec::new(),
            pull_timeout: std::time::Duration::from_secs(5),
            start_timeout: std::time::Duration::from_secs(5),
            checkpoints_kept: 1,
        },
    );
    let api = Api::new(node.clone()).with_foreign(foreign);
    call(
        &api,
        "PUT",
        "/v1/secrets/word",
        json!({"text": "sesame-1360-value", "reason": "a value to scrub with"}),
    )
    .await;
    let add = || {
        let body = json!({"name": "echo", "image": "oci-layout:/nonexistent", "port": 8080,
                          "reason": "test"});
        common::call(&api, "POST", "/v1/foreign", body)
    };

    let rows = break_inventory(dir.path(), &node).await;
    let (s, v) = add().await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (503, Some("SECRET_UNAVAILABLE")),
        "{v}"
    );
    assert!(node.config_now().foreign("echo").is_none());

    repair_inventory(dir.path(), &node, rows).await;
    let (_, v) = add().await;
    assert_eq!(v["error"]["code"], "RUNSC_MISSING", "{v}");
    assert!(node.config_now().foreign("echo").is_none());
}

// #1914: every scrubbed response compiled its own matcher from the whole
// inventory, which changes only at a secrets publication.
#[tokio::test]
async fn fifty_responses_under_one_inventory_compile_one_matcher() {
    use kronik_effects::http::output_compiles_on_thread;

    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Api::new(node);
    call(
        &api,
        "POST",
        "/v1/deployments",
        json!({
            "wasm_base64": wasm("counter"),
            "reason": "install fixture"
        }),
    )
    .await;
    call(
        &api,
        "POST",
        "/v1/actors/counter/a7/messages",
        json!({
            "name": "store",
            "base64": STANDARD.encode(b"secret"),
            "reason": "retain original bytes"
        }),
    )
    .await;
    call(
        &api,
        "PUT",
        "/v1/secrets/word",
        json!({"base64": STANDARD.encode(b"secret"), "reason": "register scrub value"}),
    )
    .await;

    let before = output_compiles_on_thread();
    for _ in 0..50 {
        let inspect = call(&api, "GET", "/v1/actors/counter/a7", Value::Null).await;
        let stored = inspect["state"]
            .as_array()
            .unwrap()
            .iter()
            .find(|value| value["key"] == "stored")
            .unwrap();
        assert_eq!(decoded(stored), b"[secret:word]");
    }
    assert_eq!(output_compiles_on_thread() - before, 1);
}
