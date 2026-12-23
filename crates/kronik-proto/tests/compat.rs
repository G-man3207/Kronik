//! Compatibility fixtures (SPEC, "Format changes"): bytes written by a
//! format version must keep decoding to the same values, and re-encode to
//! the same bytes. Regenerate a fixture only for a new record or field,
//! with `KRONIK_WRITE_FIXTURES=1`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;

fn fixture(name: &str, record: &Record) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}.hex", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("KRONIK_WRITE_FIXTURES").is_some() {
        let hex: String = record.encode().iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(&path, hex + "\n").unwrap();
    }
    unhex(&std::fs::read_to_string(&path).unwrap())
}

fn unhex(text: &str) -> Vec<u8> {
    kronik_proto::unhex(text.trim()).unwrap()
}

/// The fixture `name`, decoded as `record`'s kind; it must decode to `record`.
fn decoded(name: &str, record: &Record) -> Record {
    wire_checked(name, &fixture(name, record), record)
}

/// `bytes` must decode to `record` and re-encode to `bytes`. Decoding drops
/// a tag the schema no longer has, and a value built from the current fields
/// lacks it too, so only the bytes show a removed or renumbered field (I16).
fn wire_checked(name: &str, bytes: &[u8], record: &Record) -> Record {
    let decoded = Record::decode(record.kind(), bytes).unwrap();
    assert_eq!(&decoded, record, "{name}");
    assert_eq!(
        decoded.encode(),
        bytes,
        "{name}: the fixture holds a field the schema does not re-encode"
    );
    decoded
}

/// A fixture field that the schema and the expected value both lost still
/// decodes to the expected value; the re-encoded bytes catch it.
#[test]
#[should_panic(expected = "the fixture holds a field the schema does not re-encode")]
fn a_fixture_field_the_schema_lost_fails() {
    use prost::encoding::{WireType, encode_key, encode_varint};
    let record = Record::ClusterTerm(pb::ClusterTerm {
        term: 3,
        leader: 2,
        wall_time_ms: 1_700_000_000_000,
    });
    let mut bytes = record.encode();
    encode_key(99, WireType::Varint, &mut bytes);
    encode_varint(7, &mut bytes);
    wire_checked("removed-field", &bytes, &record);
}

/// `SimulatorConfig`, kind 15 (M12, ADR 0014).
#[test]
fn simulator_config_v1() {
    let record = Record::SimulatorConfig(pb::SimulatorConfig {
        epoch: 7,
        target: "http:payments.internal".into(),
        stubs: vec![pb::StubRuleSpec {
            method: "GET".into(),
            url_prefix: "https://payments.internal/v1/charges/".into(),
            status: 200,
            headers: vec![pb::HeaderPair {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            body: br#"{"id":"ch_1"}"#.to_vec(),
            error: String::new(),
        }],
        contract: br#"{"openapi":"3.0.3"}"#.to_vec(),
        neighbor: true,
        model: false,
        audit: Some(pb::Audit {
            token_id: "admin".into(),
            reason: "payments contract".into(),
            wall_time_ms: 1_793_000_000_000,
        }),
    });
    decoded("simulator-config-v1", &record);
}

/// `EffectRecord.simulator` (field 13, M12) inside a `TurnRecord`; a record
/// without it still decodes with the field empty.
#[test]
fn effect_record_simulator_v1() {
    let record = Record::TurnRecord(pb::TurnRecord {
        execution_id: "00112233445566778899aabbccddeeff".into(),
        actor: Some(pb::ActorRef {
            kind: "billing".into(),
            key: "a".into(),
        }),
        causal_key: Some(pb::CausalKey {
            root: "r1".into(),
            path: vec![],
        }),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Http(pb::HttpInput {
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                        None,
                        vec![],
                    ))),
                }),
                ..Default::default()
            })),
        }),
        effects: vec![pb::EffectRecord {
            ordinal: 1,
            kind: "http.fetch".into(),
            status: pb::EffectStatus::Ok as i32,
            grounding: pb::Grounding::Synthetic as i32,
            target: "http:payments.internal".into(),
            simulator: "contract".into(),
            ..Default::default()
        }],
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        ..Default::default()
    });
    decoded("effect-record-simulator-v1", &record);
}

#[test]
fn cross_shard_call_receipts_v1() {
    let mut t = turn();
    let mut receipt = pb::CallReceipt {
        call_message_id: "00112233aabbccdd".into(),
        callee: t.actor.clone(),
        shard: 2,
        lsn: 71,
        state: pb::call_receipt::State::Committed as i32,
    };
    decoded("call-receipt-v1", &Record::CallReceipt(receipt.clone()));
    receipt.lsn = 0;
    assert!(Record::decode(54, &receipt.encode_to_vec()).is_err());
    receipt.state = pb::call_receipt::State::Fence as i32;
    decoded("call-fence-v1", &Record::CallReceipt(receipt.clone()));
    t.input = Some(pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Call as i32,
            message_id: receipt.call_message_id,
            remote_call: true,
            msg: Some(pb::Message {
                name: "increment".into(),
                body: Some(pb::Sealable::new_plain(None, Vec::new())),
                ..Default::default()
            }),
            ..Default::default()
        })),
    });
    decoded("remote-call-turn-v2", &Record::TurnRecord(t));
}

/// A small committed turn record, as a rebase fork records one.
fn turn() -> pb::TurnRecord {
    pb::TurnRecord {
        execution_id: "ffeeddccbbaa99887766554433221100".into(),
        actor: Some(pb::ActorRef {
            kind: "billing".into(),
            key: "a".into(),
        }),
        causal_key: Some(pb::CausalKey {
            root: "r2".into(),
            path: vec![],
        }),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Http(pb::HttpInput {
                method: "POST".into(),
                path: "/billing/a/increment".into(),
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                        None,
                        vec![],
                    ))),
                }),
                ..Default::default()
            })),
        }),
        writes: vec![pb::StateWrite {
            op: pb::StateOp::Set as i32,
            key: "n".into(),
            value: Some(pb::Sealable::new_plain(None, b"3")),
        }],
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        config_epoch: 4,
        ..Default::default()
    }
}

/// `StateRebase`, kind 16 (M13, ADR 0017): a rebased turn.
#[test]
fn state_rebase_turn_v1() {
    let record = Record::StateRebase(pb::StateRebase {
        rebase_id: "r-0123456789ab".into(),
        part: Some(pb::state_rebase::Part::Turn(pb::RebasedTurn {
            fork_lsn: 13,
            record: Some(turn()),
        })),
    });
    let decoded = decoded("state-rebase-turn-v1", &record);
    assert_eq!(decoded.turn(), Some(&turn()));
}

/// `StateRebase`, kind 16: the switch.
fn state_rebase_switch(epoch: u64) -> Record {
    Record::StateRebase(pb::StateRebase {
        rebase_id: "r-0123456789ab".into(),
        part: Some(pb::state_rebase::Part::Switch(pb::RebaseSwitch {
            base_lsn: 10,
            rolled_back_epoch: 3,
            verified_through_lsn: 40,
            first_turn_lsn: 41,
            last_turn_lsn: 70,
            turns: 30,
            deliveries: 0,
            deployment: Some(pb::Deployment {
                epoch,
                kinds: vec![pb::KindVersion {
                    kind: "billing".into(),
                    code_hash: vec![7; 32],
                    schema_version: 0,
                    manifest: Some(pb::Manifest {
                        kind: "billing".into(),
                        ..Default::default()
                    }),
                    code_size: 100,
                }],
                cause: pb::DeploymentCause::Rollback as i32,
                proposal_id: "r-0123456789ab".into(),
                rollback_of_epoch: 3,
                ..Default::default()
            }),
            diff_hash: "b3:00ff".into(),
            irreversible_effects: 2,
            audit: Some(pb::Audit {
                token_id: "admin".into(),
                reason: "undo the schema change".into(),
                wall_time_ms: 1_793_000_000_000,
            }),
        })),
    })
}

#[test]
fn state_rebase_switch_v1() {
    let decoded = decoded("state-rebase-switch-v1", &state_rebase_switch(5));
    assert!(decoded.turn().is_none());
    assert_eq!(
        decoded.rebase_switch().map(|(id, s)| (id, s.turns)),
        Some(("r-0123456789ab", 30))
    );
}

#[test]
fn cluster_rebase_v1() {
    use pb::state_rebase::Part;
    let record = state_rebase_switch(5);
    let mut sw = record.rebase_switch().unwrap().1.clone();
    sw.deployment.as_mut().unwrap().verified_shards = vec![40, 55];
    sw.deployment.as_mut().unwrap().verified_through_lsn = 40;
    sw.deliveries = 1;
    let ack = pb::RebaseDelivery {
        action: Some(pb::rebase_delivery::Action::Ack(pb::OutboxDelivered {
            shard: 1,
            message_ids: vec!["sent".into()],
        })),
    };
    for (name, part) in [
        ("state-rebase-prepare-v1", Part::Prepare(sw)),
        ("state-rebase-abort-v1", Part::Abort(true)),
        ("state-rebase-delivery-v1", Part::Delivery(ack)),
    ] {
        let record = Record::StateRebase(pb::StateRebase {
            rebase_id: "attempt".into(),
            part: Some(part),
        });
        assert!(decoded(name, &record).rebase_switch().is_none());
    }
}

/// `HttpInput.idempotency_header` (field 12, #1658). The earlier writer
/// put a subject's key in both the tagged header and the plain string.
#[test]
fn ingress_header_v1() {
    let mut r = Record::TurnRecord(turn());
    let h = r.http_input_mut().unwrap();
    h.headers.push(pb::Header {
        name: "Idempotency-Key".into(),
        value: Some(pb::Sealable::new_plain(Some("user:1".into()), "key")),
    });
    h.idempotency_key = "key".into();
    assert_eq!(decoded("ingress-key-legacy-v1", &r), r);
    let h = r.http_input_mut().unwrap();
    h.idempotency_key.clear();
    h.idempotency_header = Some(0);
    assert_eq!(decoded("ingress-header-v1", &r), r);
}

/// `TurnRecord.released_logical_time_ms` (field 35, #1653): when the turn
/// released the message it sends, after it started. A record from before
/// the field decodes with 0 (`turn-record-v1`, in the crate's unit tests).
#[test]
fn turn_record_released_v1() {
    let mut t = turn();
    t.logical_time_ms = 1_793_000_000_000;
    t.messages = vec![pb::OutboundMessage {
        to: Some(pb::ActorRef {
            kind: "billing".into(),
            key: "b".into(),
        }),
        msg: Some(pb::Message {
            name: "credit".into(),
            body: Some(pb::Sealable::new_plain(None, b"3")),
            ..Default::default()
        }),
        ordinal: 1,
        message_id: "00112233445566778899aabbccddeeff".into(),
    }];
    t.released_logical_time_ms = 1_793_000_000_250;
    decoded("turn-record-released-v1", &Record::TurnRecord(t));
}

/// `Grant.in_forks` (field 8, ADR 0112). A record that writes `recorded`
/// keeps that value. An older record without the field decodes with it
/// empty, which is compute.
#[test]
fn grant_in_forks_v1() {
    let record = Record::Grant(pb::Grant {
        epoch: 4,
        op: pb::GrantOp::Grant as i32,
        kind: "counter".into(),
        capability: "secret:signing-key".into(),
        in_forks: "recorded".into(),
        audit: Some(pb::Audit {
            token_id: "admin".into(),
            reason: "forks must not sign".into(),
            wall_time_ms: 1_793_000_000_000,
        }),
        ..Default::default()
    });
    decoded("grant-in-forks-v1", &record);
}

/// Bytes of a grant written before field 8. Decoding leaves `in_forks`
/// empty, and empty is compute (ADR 0112), not the default of a new grant.
#[test]
fn grant_without_in_forks_decodes_as_compute() {
    let older = Record::Grant(pb::Grant {
        epoch: 2,
        op: pb::GrantOp::Grant as i32,
        kind: "counter".into(),
        capability: "secret:signing-key".into(),
        ..Default::default()
    });
    let bytes = older.encode();
    let decoded = Record::decode(kronik_proto::kind::GRANT, &bytes).unwrap();
    let Record::Grant(grant) = decoded else {
        panic!("not a grant");
    };
    assert!(grant.in_forks.is_empty(), "{grant:?}");
    let mode = match grant.in_forks.as_str() {
        "" | "compute" => "compute",
        "recorded" => "recorded",
        other => other,
    };
    assert_eq!(mode, "compute");
}

/// `ForeignActor.fork_mode` (field 12, M14, ADR 0019); an older record
/// without it reads as empty (recorded).
#[test]
fn foreign_actor_fork_mode_v1() {
    let record = Record::ForeignActor(pb::ForeignActor {
        epoch: 3,
        op: pb::ForeignOp::Add as i32,
        name: "pg".into(),
        image: "oci-layout:/srv/foreign-pg.oci@sha256:".to_owned() + &"ab".repeat(32),
        port: 8080,
        cpu_millis: 1000,
        memory_bytes: 536_870_912,
        isolation: pb::Isolation::Gvisor as i32,
        platform: "systrap".into(),
        fork_mode: "sandbox".into(),
        ..Default::default()
    });
    decoded("foreign-actor-fork-mode-v1", &record);
}

/// `ForeignActor` with `isolation = MICROVM` (M20, ADR 0095). The value has
/// been in the schema since M7, but until M20 the daemon refused to declare
/// such an actor, so no log held one. No field and no format version change;
/// the fixture pins the bytes of the first records that carry the level, its
/// `firecracker` platform and `fork_mode = sandbox`.
#[test]
fn foreign_actor_microvm_v1() {
    assert_eq!(pb::Isolation::Microvm as i32, 3);
    let record = Record::ForeignActor(pb::ForeignActor {
        epoch: 4,
        op: pb::ForeignOp::Add as i32,
        name: "vm".into(),
        image: "oci-layout:/srv/foreign-echo.oci@sha256:".to_owned() + &"cd".repeat(32),
        port: 8080,
        cpu_millis: 2000,
        memory_bytes: 268_435_456,
        isolation: pb::Isolation::Microvm as i32,
        platform: "firecracker".into(),
        fork_mode: "sandbox".into(),
        ..Default::default()
    });
    let decoded = decoded("foreign-actor-microvm-v1", &record);
    let Record::ForeignActor(actor) = decoded else {
        panic!("not a ForeignActor record");
    };
    assert_eq!(actor.isolation, 3);
    assert_eq!(actor.platform, "firecracker");
}

/// `GROUNDING_FORKED` (5, M14, ADR 0020) on an effect of a fork turn.
#[test]
fn effect_record_forked_v1() {
    let mut t = turn();
    t.effects.push(pb::EffectRecord {
        ordinal: 1,
        kind: "foreign.http".into(),
        target: "foreign:pg".into(),
        status: pb::EffectStatus::Ok as i32,
        grounding: pb::Grounding::Forked as i32,
        ..Default::default()
    });
    let record = Record::TurnRecord(t);
    decoded("effect-record-forked-v1", &record);
}

fn secret_audit() -> Option<pb::Audit> {
    Some(pb::Audit {
        token_id: "system".into(),
        reason: "import".into(),
        wall_time_ms: 1,
    })
}

fn secret_version(version: u64, phase: pb::secret_version::Phase) -> pb::SecretVersion {
    pb::SecretVersion {
        name: "key".into(),
        version,
        version_hash: vec![0x55; 16],
        backend: "file".into(),
        source_version: version.to_string(),
        deleted: false,
        audit: secret_audit(),
        r#ref: "key".into(),
        binding: "file".into(),
        link_generation: 0,
        canonical_ref: "key".into(),
        phase: phase as i32,
        hash_revision: if version <= u32::MAX as u64 { 1 } else { 2 },
        epoch: 0,
        superseded: false,
    }
}

#[test]
fn secret_identity_committed_formats() {
    use pb::secret_version::Phase;
    let cases = [
        (
            "secret-version-legacy-v1",
            secret_version(4_294_967_295, Phase::Active),
        ),
        (
            "secret-version-wide-reserved-v1",
            secret_version(4_294_967_296, Phase::Reserved),
        ),
        (
            "secret-version-wide-active-v1",
            secret_version(4_294_967_296, Phase::Active),
        ),
        (
            "secret-version-wide-failed-v1",
            secret_version(4_294_967_296, Phase::Failed),
        ),
        (
            "secret-version-max-v1",
            secret_version(9_007_199_254_740_991, Phase::Active),
        ),
        (
            "secret-version-epoch-v1",
            pb::SecretVersion {
                epoch: 9,
                ..secret_version(3, Phase::Active)
            },
        ),
        (
            "secret-version-superseded-v1",
            pb::SecretVersion {
                superseded: true,
                ..secret_version(2, Phase::Active)
            },
        ),
        (
            "secret-fence-fresh-v1",
            pb::SecretVersion {
                audit: secret_audit(),
                phase: Phase::Fence as i32,
                ..Default::default()
            },
        ),
        (
            "secret-fence-legacy-v1",
            pb::SecretVersion {
                version: 4_294_967_295,
                audit: secret_audit(),
                phase: Phase::Fence as i32,
                ..Default::default()
            },
        ),
    ];
    for (name, m) in cases {
        let record = Record::SecretVersion(m);
        let bytes = fixture(name, &record);
        assert_eq!(record.encoded_len(), bytes.len());
        assert_eq!(record.encode(), bytes);
        assert_eq!(Record::decode(45, &bytes).unwrap(), record);
    }
    for (name, backend, reference, binding, canonical, generation, epoch) in [
        (
            "secret-link-v1",
            "vault",
            "kv/key",
            "trusted",
            "kv/data/key",
            1,
            7,
        ),
        ("secret-unlink-v1", "", "", "", "", 2, 8),
    ] {
        let record = Record::SecretLink(pb::SecretLink {
            name: "key".into(),
            backend: backend.into(),
            r#ref: reference.into(),
            audit: secret_audit(),
            binding: binding.into(),
            generation,
            epoch,
            canonical_ref: canonical.into(),
        });
        let bytes = fixture(name, &record);
        assert_eq!(record.encoded_len(), bytes.len());
        assert_eq!(record.encode(), bytes);
        assert_eq!(Record::decode(46, &bytes).unwrap(), record);
    }
}

#[test]
fn secret_identity_rejects_invalid_boundaries_and_provenance() {
    use pb::secret_version::Phase;
    let valid = secret_version(4_294_967_296, Phase::Reserved);
    let mut bad = Vec::new();
    for version in [0, 9_007_199_254_740_992, u64::MAX] {
        let mut m = valid.clone();
        m.version = version;
        bad.push(m);
    }
    for phase in [0, 5, -1] {
        let mut m = valid.clone();
        m.phase = phase;
        bad.push(m);
    }
    let mut m = valid.clone();
    m.audit = None;
    bad.push(m);
    let mut m = valid.clone();
    m.hash_revision = 1;
    bad.push(m);
    let mut m = valid.clone();
    m.version_hash.pop();
    bad.push(m);
    let mut m = valid.clone();
    m.canonical_ref.clear();
    bad.push(m);
    let mut m = valid.clone();
    m.binding.clear();
    bad.push(m);
    let mut m = valid.clone();
    m.source_version = "01".into();
    bad.push(m);
    let mut m = valid.clone();
    m.phase = Phase::Fence as i32;
    bad.push(m);
    for phase in [Phase::Reserved, Phase::Failed] {
        let mut m = secret_version(1, phase);
        m.epoch = 1;
        bad.push(m);
    }
    let mut m = secret_version(1, Phase::Active);
    m.epoch = 1;
    m.backend = "vault".into();
    m.link_generation = 1;
    bad.push(m);
    let mut m = secret_version(1, Phase::Active);
    m.epoch = i64::MAX as u64 + 1;
    bad.push(m);
    for phase in [Phase::Reserved, Phase::Failed] {
        let mut m = secret_version(1, phase);
        m.superseded = true;
        bad.push(m);
    }
    let mut m = secret_version(1, Phase::Active);
    m.superseded = true;
    m.epoch = 1;
    bad.push(m);
    let mut m = secret_version(1, Phase::Active);
    m.superseded = true;
    m.backend = "vault".into();
    m.link_generation = 1;
    bad.push(m);
    for m in bad {
        let record = Record::SecretVersion(m);
        assert!(Record::decode(45, &record.encode()).is_err(), "{record:?}");
    }
    let fence = pb::SecretVersion {
        audit: secret_audit(),
        phase: Phase::Fence as i32,
        ..Default::default()
    };
    for version in [1, 4_294_967_296, u64::MAX] {
        let mut m = fence.clone();
        m.version = version;
        assert!(Record::SecretVersion(m).validate().is_err());
    }
    let mut m = fence.clone();
    m.epoch = 1;
    assert!(Record::SecretVersion(m).validate().is_err());
    let mut m = fence.clone();
    m.superseded = true;
    assert!(Record::SecretVersion(m).validate().is_err());
    let mut m = fence.clone();
    m.audit.as_mut().unwrap().token_id = "admin".into();
    assert!(Record::SecretVersion(m).validate().is_err());
    let mut tombstone = valid.clone();
    tombstone.deleted = true;
    tombstone.version_hash.clear();
    assert!(Record::SecretVersion(tombstone.clone()).validate().is_ok());
    tombstone.backend = "vault".into();
    tombstone.link_generation = 1;
    assert!(Record::SecretVersion(tombstone).validate().is_err());
    let mut link = pb::SecretLink {
        name: "key".into(),
        generation: 1,
        epoch: 1,
        audit: secret_audit(),
        ..Default::default()
    };
    assert!(Record::SecretLink(link.clone()).validate().is_ok());
    for field in 0..4 {
        let mut bad = link.clone();
        match field {
            0 => bad.generation = 0,
            1 => bad.epoch = 0,
            2 => bad.audit = None,
            _ => bad.generation = u64::MAX,
        }
        assert!(Record::decode(46, &Record::SecretLink(bad).encode()).is_err());
    }
    link.r#ref = "not-an-unlink".into();
    assert!(Record::SecretLink(link.clone()).validate().is_err());
    link.backend = "vault".into();
    assert!(Record::SecretLink(link).validate().is_err());
}

#[test]
fn file_alias_records_preserve_distinct_logical_and_physical_identity() {
    let mut identity = secret_version(4_294_967_296, pb::secret_version::Phase::Active);
    identity.name = "alias-a".into();
    identity.r#ref = "physical-alt".into();
    identity.canonical_ref = "physical-alt".into();
    identity.source_version = "7".into();
    identity.link_generation = 3;
    let link = pb::SecretLink {
        name: identity.name.clone(),
        backend: "file".into(),
        r#ref: identity.r#ref.clone(),
        audit: secret_audit(),
        binding: "file".into(),
        generation: 3,
        epoch: 4,
        canonical_ref: identity.canonical_ref.clone(),
    };
    for record in [
        Record::SecretVersion(identity.clone()),
        Record::SecretLink(link.clone()),
    ] {
        let kind = if matches!(&record, Record::SecretVersion(_)) {
            45
        } else {
            46
        };
        assert_eq!(Record::decode(kind, &record.encode()).unwrap(), record);
    }
    for physical in ["", "Uppercase", "/path", "contains space", "_prefix"] {
        let mut bad_identity = identity.clone();
        bad_identity.r#ref = physical.into();
        bad_identity.canonical_ref = physical.into();
        assert!(Record::decode(45, &Record::SecretVersion(bad_identity).encode()).is_err());
        let mut bad_link = link.clone();
        bad_link.r#ref = physical.into();
        bad_link.canonical_ref = physical.into();
        assert!(Record::decode(46, &Record::SecretLink(bad_link).encode()).is_err());
    }
    let mut mismatched = link.clone();
    mismatched.canonical_ref = "different-physical".into();
    assert!(Record::SecretLink(mismatched).validate().is_err());
    let mut wrong_binding = link;
    wrong_binding.binding = "untrusted-file".into();
    assert!(Record::SecretLink(wrong_binding).validate().is_err());
    let mut self_link = identity;
    self_link.name = self_link.r#ref.clone();
    assert!(Record::SecretVersion(self_link).validate().is_ok());
}

#[test]
fn privacy_mode_and_explicit_reseal_request_formats() {
    for (name, reseal_requested) in [
        ("privacy-mode-v1", false),
        ("privacy-reseal-request-v1", true),
    ] {
        let record = Record::PrivacyMode(pb::PrivacyMode {
            epoch: 7,
            mode: pb::PrivacyState::On as i32,
            audit: None,
            reseal_requested,
        });
        let bytes = fixture(name, &record);
        assert_eq!(record.encode(), bytes);
        assert_eq!(
            Record::decode(kronik_proto::kind::PRIVACY_MODE, &bytes).unwrap(),
            record
        );
    }
    for mode in [pb::PrivacyState::Off, pb::PrivacyState::Unspecified] {
        let record = Record::PrivacyMode(pb::PrivacyMode {
            epoch: 7,
            mode: mode as i32,
            audit: None,
            reseal_requested: true,
        });
        assert!(Record::decode(kronik_proto::kind::PRIVACY_MODE, &record.encode()).is_err());
    }
}

/// A record that creates a configuration epoch needs one of at least 1: the
/// other shards copy only epochs above their own, which starts at 0 (#1443).
/// `SecretVersion` keeps 0 as "not an epoch" (`secret-version-legacy-v1`).
#[test]
fn configuration_records_need_a_positive_epoch() {
    let records = |epoch| {
        [
            Record::Deployment(pb::Deployment {
                epoch,
                cause: pb::DeploymentCause::Deploy as i32,
                ..Default::default()
            }),
            state_rebase_switch(epoch),
            Record::Grant(pb::Grant {
                epoch,
                op: pb::GrantOp::Grant as i32,
                ..Default::default()
            }),
            Record::Limits(pb::Limits {
                epoch,
                ..Default::default()
            }),
            Record::Policy(pb::Policy {
                epoch,
                ..Default::default()
            }),
            Record::ForeignActor(pb::ForeignActor {
                epoch,
                op: pb::ForeignOp::Remove as i32,
                ..Default::default()
            }),
            Record::SimulatorConfig(pb::SimulatorConfig {
                epoch,
                target: "http:api.example.com".into(),
                ..Default::default()
            }),
            Record::PrivacyMode(pb::PrivacyMode {
                epoch,
                mode: pb::PrivacyState::On as i32,
                ..Default::default()
            }),
            Record::Erasure(pb::Erasure {
                epoch,
                subject: "user:1".into(),
                ..Default::default()
            }),
        ]
    };
    for record in records(1) {
        assert_eq!(
            Record::decode(record.kind(), &record.encode()).unwrap(),
            record
        );
    }
    for record in records(0) {
        let err = Record::decode(record.kind(), &record.encode()).unwrap_err();
        assert!(
            matches!(err, kronik_proto::DecodeError::Invalid { what, .. } if what.ends_with(".epoch")),
            "{record:?}: {err}"
        );
    }
}

#[test]
fn portable_metadata_history_validators_read_real_record_bytes_in_their_own_namespace() {
    use kronik_proto::control;
    let audit = Some(pb::Audit {
        token_id: "system:metadata".into(),
        reason: "the exact registered metadata control request".into(),
        wall_time_ms: 17,
    });
    let fixtures = [
        pb::AuditEvent {
            action: "audit.gap".into(),
            details: [
                ("namespace".into(), "metadata".into()),
                ("stream".into(), "events-control:metadata".into()),
                ("from_index".into(), "1".into()),
                ("through_index".into(), "17".into()),
            ]
            .into(),
            audit: audit.clone(),
            ..Default::default()
        },
        pb::AuditEvent {
            action: "audit.config".into(),
            target: "events-control:metadata".into(),
            details: [
                ("change".into(), "webhook.signing_key".into()),
                ("source".into(), "metadata".into()),
                ("from_version".into(), "4294967296".into()),
                ("to_version".into(), "9007199254740991".into()),
            ]
            .into(),
            audit: audit.clone(),
            ..Default::default()
        },
        pb::AuditEvent {
            action: "events.webhook.replay".into(),
            target: "events-control:metadata".into(),
            details: [
                ("source".into(), "metadata".into()),
                ("position".into(), "9223372036854775807".into()),
            ]
            .into(),
            audit,
            ..Default::default()
        },
    ];
    for event in fixtures {
        let record = Record::AuditEvent(event.clone());
        let exact = record.encode();
        let decoded = Record::decode(record.kind(), &exact).unwrap();
        assert_eq!(decoded.encode(), exact);
        let Record::AuditEvent(mut decoded) = decoded else {
            panic!("actual Record40 fixture")
        };
        match event.action.as_str() {
            "audit.gap" => {
                control::validate_metadata_gap_event(&decoded).unwrap();
                assert_eq!(
                    control::metadata_audit_gap_details(&decoded.details).unwrap(),
                    ("events-control:metadata", 1, 17)
                );
                decoded.details.insert("from_lsn".into(), "1".into());
                assert!(control::validate_metadata_gap_event(&decoded).is_err());
            }
            "audit.config" => {
                control::validate_metadata_webhook_key_change_event(&decoded).unwrap();
                assert_eq!(
                    control::metadata_webhook_key_change_details(&decoded.details).unwrap(),
                    (4294967296, 9007199254740991)
                );
                decoded
                    .details
                    .insert("secret_value".into(), "not public metadata".into());
                assert!(control::validate_metadata_webhook_key_change_event(&decoded).is_err());
            }
            _ => {
                control::validate_metadata_webhook_replay_event(&decoded).unwrap();
                assert_eq!(
                    control::metadata_webhook_replay_details(&decoded.details).unwrap(),
                    i64::MAX as u64
                );
                decoded.details.insert("from_lsn".into(), "1".into());
                assert!(control::validate_metadata_webhook_replay_event(&decoded).is_err());
            }
        }
    }
}

#[test]
fn metadata_approval_read_domain_checks_all_fields_without_changing_native_record_bytes() {
    use prost::Message as _;
    let owner = format!("oidc:{}", "ab".repeat(32));
    let base = pb::Approval {
        proposal_id: "p-real-history".into(),
        diff_hash: vec![7; 32],
        verified_through_lsn: 17,
        audit: Some(pb::Audit {
            token_id: owner.clone(),
            reason: "actual protocol history fixture".into(),
            wall_time_ms: 19,
        }),
        ..Default::default()
    };
    kronik_proto::validate_proposal_approval(&base).unwrap();
    for (nonce, ciphertext) in [(vec![3; 24], vec![5; 16]), (vec![0; 24], Vec::new())] {
        let approval = pb::Approval {
            verified_identity: Some(pb::Sealable {
                subject: Some(owner.clone()),
                value: Some(pb::sealable::Value::Sealed(pb::Sealed {
                    key_version: 2,
                    nonce,
                    ciphertext,
                })),
            }),
            ..base.clone()
        };
        let record = Record::Approval(approval.clone());
        let exact = record.encode();
        let decoded = Record::decode(kronik_proto::kind::APPROVAL, &exact).unwrap();
        let Record::Approval(decoded) = decoded else {
            panic!("actual Record8 fixture")
        };
        kronik_proto::validate_proposal_approval(&decoded).unwrap();
        assert_eq!(Record::Approval(decoded).encode(), exact);
        for mutation in 0..7 {
            let mut invalid = approval.clone();
            match mutation {
                0 => invalid.proposal_id.clear(),
                1 => {
                    invalid.diff_hash.pop();
                }
                2 => invalid.audit = None,
                3 => invalid.audit.as_mut().unwrap().token_id.clear(),
                4 => {
                    invalid.verified_identity.as_mut().unwrap().subject =
                        Some("different-owner".into())
                }
                5 => {
                    invalid.verified_identity.as_mut().unwrap().value = Some(
                        pb::sealable::Value::Plain(b"not a protected identity".to_vec()),
                    )
                }
                _ => invalid.verified_identity.as_mut().unwrap().value = None,
            }
            assert!(kronik_proto::validate_proposal_approval(&invalid).is_err());
        }
    }
    let mut future = pb::Sealable {
        subject: Some(owner),
        value: None,
    }
    .encode_to_vec();
    future.extend_from_slice(&[0x22, 0]);
    let future = pb::Sealable::decode(future.as_slice()).unwrap();
    assert!(future.value.is_none());
    let invalid = pb::Approval {
        verified_identity: Some(future),
        ..base
    };
    assert!(kronik_proto::validate_proposal_approval(&invalid).is_err());
}

/// `Limits.fingerprint_exclude_headers` and `fingerprint_exclude_query`
/// (fields 11 and 12, ADR 0134). A record without them decodes with both
/// unset, which keeps a kind's lists.
#[test]
fn limits_fingerprint_rules_v1() {
    let names = |n: &[&str]| {
        Some(pb::NameList {
            names: n.iter().map(|s| (*s).to_owned()).collect(),
        })
    };
    let record = Record::Limits(pb::Limits {
        epoch: 9,
        kind: "billing".into(),
        fuel: Some(100_000_000),
        fingerprint_exclude_headers: names(&["x-api-key", "x-request-nonce"]),
        fingerprint_exclude_query: names(&[]),
        audit: Some(pb::Audit {
            token_id: "admin".into(),
            reason: "volatile headers".into(),
            wall_time_ms: 1_794_000_000_000,
        }),
        ..Default::default()
    });
    let decoded = decoded("limits-fingerprint-v1", &record);
    let Record::Limits(limits) = decoded else {
        unreachable!("a Limits record")
    };
    assert_eq!(limits.fingerprint_exclude_query, names(&[]));
    let older = Record::Limits(pb::Limits {
        epoch: 9,
        kind: "billing".into(),
        fuel: Some(100_000_000),
        ..Default::default()
    });
    let Record::Limits(older) =
        Record::decode(kronik_proto::kind::LIMITS, &older.encode()).unwrap()
    else {
        unreachable!("a Limits record")
    };
    assert!(older.fingerprint_exclude_headers.is_none());
    assert!(older.fingerprint_exclude_query.is_none());
}

/// An `http.fetch` effect whose request is fingerprint version 3 with the
/// names its actor type's rules left out (`HttpEffectRequest` fields 6 and
/// 7, ADR 0134), inside a `TurnRecord`.
#[test]
fn effect_record_http_v3_v1() {
    use prost::Message as _;
    let request = pb::HttpEffectRequest {
        method: "GET".into(),
        url: "https://payments.internal/v1/charges?ts=1&a=b".into(),
        headers: vec![pb::HttpEffectHeader {
            name: "x-api-key".into(),
            value: Some(pb::http_effect_header::Value::Text("k1".into())),
        }],
        body: Vec::new(),
        fingerprint_version: 3,
        fingerprint_excluded_headers: vec!["x-api-key".into()],
        fingerprint_excluded_query: vec!["nonce".into(), "ts".into()],
        body_blob: None,
    };
    let mut turn = turn();
    turn.effects = vec![pb::EffectRecord {
        ordinal: 1,
        kind: "http.fetch".into(),
        status: pb::EffectStatus::Ok as i32,
        target: "http:payments.internal".into(),
        fingerprint: vec![7; 32],
        grounding: pb::Grounding::Live as i32,
        request: Some(pb::Sealable::new_plain(None, request.encode_to_vec())),
        ..Default::default()
    }];
    let record = Record::TurnRecord(turn);
    let decoded = decoded("effect-record-http-v3-v1", &record);
    let Record::TurnRecord(turn) = decoded else {
        unreachable!("a TurnRecord")
    };
    let Some(pb::sealable::Value::Plain(inner)) = turn.effects[0]
        .request
        .as_ref()
        .and_then(|request| request.value.as_ref())
    else {
        unreachable!("a plain request")
    };
    assert_eq!(
        pb::HttpEffectRequest::decode(inner.as_slice()).unwrap(),
        request
    );
}

const CONN: &str = "c-00112233445566778899aabbccddeeff";

fn sealed_plain(subject: Option<&str>, bytes: &[u8]) -> Option<pb::Sealable> {
    Some(pb::Sealable::new_plain(subject.map(String::from), bytes))
}

fn connection_turn(event: pb::connection_input::Event) -> pb::TurnRecord {
    pb::TurnRecord {
        execution_id: "ffeeddccbbaa99887766554433221100".into(),
        actor: Some(pb::ActorRef {
            kind: "room".into(),
            key: "lobby".into(),
        }),
        code_hash: vec![7; 32],
        engine_version: "kronik-0.5.0+wasmtime-50.0.1".into(),
        causal_key: Some(pb::CausalKey {
            root: "00112233445566778899aabbccddeeff".into(),
            path: vec![],
        }),
        logical_time_ms: 1_793_000_000_000,
        random_seed: vec![1; 32],
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Connection(pb::ConnectionInput {
                connection: CONN.into(),
                protocol: pb::ConnectionProtocol::Websocket as i32,
                route: "/room/{key}/ws".into(),
                event: Some(event),
                ..Default::default()
            })),
        }),
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        config_epoch: 3,
        ..Default::default()
    }
}

/// M24: an open turn's `ConnectionInput` (Input case 5) with its request
/// (the offered subprotocols are its `sec-websocket-protocol` header;
/// `ConnectionOpen` field 2 is reserved), its accept (`Outcome.output` case 6) and its buffered
/// operations (`TurnRecord.connection_ops`, field 30): a welcome event and
/// a close.
#[test]
fn connection_open_v1() {
    let mut t = connection_turn(pb::connection_input::Event::Open(pb::ConnectionOpen {
        request: Some(pb::HttpInput {
            method: "GET".into(),
            path: "/room/lobby/ws".into(),
            query: "user=ada".into(),
            params: vec![pb::Param {
                name: "key".into(),
                value: "lobby".into(),
                sealed_value: None,
            }],
            headers: vec![
                pb::Header {
                    name: "origin".into(),
                    value: sealed_plain(None, b"https://example.com"),
                },
                pb::Header {
                    name: "sec-websocket-protocol".into(),
                    value: sealed_plain(None, b"room.v1, room.v0"),
                },
            ],
            body: Some(pb::Body {
                value: Some(pb::body::Value::Inline(
                    sealed_plain(None, b"").unwrap_or_default(),
                )),
            }),
            route: "/room/{key}/ws".into(),
            ..Default::default()
        }),
    }));
    if let Some(o) = t.outcome.as_mut() {
        o.output = Some(pb::outcome::Output::Accept(pb::ConnectionAccept {
            subprotocol_index: Some(0),
            headers: vec![pb::Header {
                name: "x-room".into(),
                value: sealed_plain(Some("user:ada"), b"lobby"),
            }],
            subject: Some("user:ada".into()),
        }));
    }
    t.connection_ops = vec![
        pb::ConnectionOp {
            connections: vec![CONN.into()],
            seqs: vec![0],
            op: Some(pb::connection_op::Op::Send(pb::Frame {
                kind: pb::frame::Kind::Event as i32,
                data: sealed_plain(Some("user:ada"), br#"{"type":"welcome"}"#),
                event: "welcome".into(),
                id: "0".into(),
            })),
            dropped: Vec::new(),
        },
        pb::ConnectionOp {
            connections: vec![CONN.into()],
            seqs: vec![],
            op: Some(pb::connection_op::Op::Close(pb::ConnectionCloseRequest {
                code: 4000,
                reason: sealed_plain(Some("user:ada"), b"kicked"),
            })),
            dropped: Vec::new(),
        },
    ];
    let record = Record::TurnRecord(t);
    decoded("connection-open-v1", &record);
}

/// M24: a frame turn (`ConnectionFrame`) with a `connection.send-now`
/// effect (`ConnectionSendRequest`, status OK, and one CLOSED, status 12)
/// and a broadcast to two connections with their seqs.
#[test]
fn connection_frame_v1() {
    use prost::Message as _;
    let mut t = connection_turn(pb::connection_input::Event::Frame(pb::ConnectionFrame {
        seq: 4,
        frame: Some(pb::Frame {
            kind: pb::frame::Kind::Text as i32,
            data: sealed_plain(Some("user:ada"), b"stream 2"),
            ..Default::default()
        }),
    }));
    let send_now = |ordinal: u32, seq: u64, status: pb::EffectStatus| pb::EffectRecord {
        ordinal,
        kind: "connection.send-now".into(),
        fingerprint: vec![9; 32],
        request: sealed_plain(
            Some("user:ada"),
            &pb::ConnectionSendRequest {
                connection: CONN.into(),
                seq,
                kind: pb::frame::Kind::Text as i32,
                data: format!("tok {ordinal}").into_bytes(),
                event: String::new(),
                id: String::new(),
            }
            .encode_to_vec(),
        ),
        delivery: "unsafe".into(),
        status: status as i32,
        grounding: pb::Grounding::Live as i32,
        target: format!("connection:{CONN}"),
        error: if status == pb::EffectStatus::Closed {
            "closed".into()
        } else {
            String::new()
        },
        ..Default::default()
    };
    t.effects = vec![
        send_now(0, 5, pb::EffectStatus::Ok),
        send_now(1, 0, pb::EffectStatus::Closed),
    ];
    t.connection_ops = vec![pb::ConnectionOp {
        connections: vec![CONN.into(), "c-ffeeddccbbaa99887766554433221100".into()],
        seqs: vec![6, 2],
        op: Some(pb::connection_op::Op::Send(pb::Frame {
            kind: pb::frame::Kind::Binary as i32,
            data: sealed_plain(Some("user:ada"), &[0, 1, 2]),
            ..Default::default()
        })),
        dropped: vec!["c-00000000000000000000000000000001".into()],
    }];
    let record = Record::TurnRecord(t);
    let decoded = decoded("connection-frame-v1", &record);
    let Some(turn) = decoded.turn() else {
        panic!("not a turn")
    };
    let Some(pb::sealable::Value::Plain(request)) = turn.effects[0]
        .request
        .as_ref()
        .and_then(|r| r.value.as_ref())
    else {
        panic!("no plain request")
    };
    let request = pb::ConnectionSendRequest::decode(request.as_slice()).unwrap();
    assert_eq!((request.connection.as_str(), request.seq), (CONN, 5));
    assert_eq!(turn.effects[1].status, pb::EffectStatus::Closed as i32);
}

/// M24: the close input after a restart (`ConnectionClose`, cause RESTART,
/// `frames_written` unknown, `restart_after_lsn`), and a client's close.
#[test]
fn connection_close_v1() {
    let restart = connection_turn(pb::connection_input::Event::Close(pb::ConnectionClose {
        cause: pb::CloseCause::Restart as i32,
        code: 1012,
        reason: None,
        frames_written: 0,
        frames_written_known: false,
        frames_received: 0,
        restart_after_lsn: 41,
    }));
    let client = connection_turn(pb::connection_input::Event::Close(pb::ConnectionClose {
        cause: pb::CloseCause::Client as i32,
        code: 1000,
        reason: sealed_plain(Some("user:ada"), b"tab closed"),
        frames_written: 7,
        frames_written_known: true,
        frames_received: 3,
        restart_after_lsn: 0,
    }));
    for (name, t) in [
        ("connection-close-restart-v1", restart),
        ("connection-close-client-v1", client),
    ] {
        let record = Record::TurnRecord(t);
        decoded(name, &record);
    }
}

fn blob_ref(byte: u8, size: u64) -> pb::BlobRef {
    pb::BlobRef {
        hash: format!("b3:{}", format!("{byte:02x}").repeat(32)),
        size,
        subject: None,
        key_version: 0,
    }
}

fn subject_blob_ref(byte: u8, size: u64) -> pb::BlobRef {
    pb::BlobRef {
        hash: format!("b3s:{}", format!("{byte:02x}").repeat(32)),
        size,
        subject: Some("user:7".into()),
        key_version: 1,
    }
}

/// M25: a turn whose upload and HTTP response are blobs, with a fetch whose
/// response is a blob. The log holds only references.
#[test]
fn blob_bodies_v1() {
    let upload = blob_ref(0x11, 314_572_800);
    let fetched = blob_ref(0x22, 41_943_040);
    let response = pb::HttpEffectResponse {
        status: 200,
        headers: vec![pb::HeaderPair {
            name: "content-type".into(),
            value: "application/pdf".into(),
        }],
        body: vec![],
        body_blob: Some(fetched.clone()),
    };
    let mut t = turn();
    t.input = Some(pb::Input {
        kind: Some(pb::input::Kind::Http(pb::HttpInput {
            method: "POST".into(),
            path: "/media/a/upload".into(),
            body: Some(pb::Body {
                value: Some(pb::body::Value::Blob(upload.clone())),
            }),
            route: "/media/{key}/upload".into(),
            ..Default::default()
        })),
    });
    t.effects = vec![pb::EffectRecord {
        ordinal: 0,
        kind: "http.fetch".into(),
        fingerprint: vec![9; 32],
        response: Some(pb::Sealable::new_plain(None, response.encode_to_vec())),
        status: pb::EffectStatus::Ok as i32,
        grounding: pb::Grounding::Live as i32,
        target: "http:files.example.com".into(),
        blobs: vec![fetched.clone()],
        ..Default::default()
    }];
    t.outcome = Some(pb::Outcome {
        kind: pb::OutcomeKind::Committed as i32,
        output: Some(pb::outcome::Output::Http(pb::HttpResponse {
            status: 200,
            headers: vec![],
            body: Some(pb::Body {
                value: Some(pb::body::Value::Blob(fetched.clone())),
            }),
        })),
        ..Default::default()
    });
    let record = Record::TurnRecord(t);
    let decoded = decoded("blob-bodies-v1", &record);
    assert_eq!(
        kronik_proto::blobs::refs(&decoded),
        [&upload, &fetched, &fetched]
    );
    let Some(pb::sealable::Value::Plain(payload)) = decoded.turn().unwrap().effects[0]
        .response
        .as_ref()
        .and_then(|r| r.value.clone())
    else {
        panic!("plain response")
    };
    let payload = pb::HttpEffectResponse::decode(payload.as_slice()).unwrap();
    kronik_proto::blobs::check_http_payload_blob(
        &payload.body,
        payload.body_blob.as_ref(),
        &decoded.turn().unwrap().effects[0].blobs,
    )
    .unwrap();
}

/// M25: an effect result whose request body and response are a subject's
/// blobs (`b3s:`, with subject and key version), payloads tagged with the
/// subject as production records them.
#[test]
fn subject_blob_effect_result_v1() {
    let sent = subject_blob_ref(0x33, 2_097_152);
    let received = subject_blob_ref(0x44, 5_242_880);
    let request = pb::HttpEffectRequest {
        method: "PUT".into(),
        url: "https://files.example.com/u/7".into(),
        headers: vec![],
        body: vec![],
        fingerprint_version: 2,
        fingerprint_excluded_headers: vec![],
        fingerprint_excluded_query: vec![],
        body_blob: Some(sent.clone()),
    };
    let response = pb::HttpEffectResponse {
        status: 201,
        headers: vec![],
        body: vec![],
        body_blob: Some(received.clone()),
    };
    let tagged = |bytes: Vec<u8>| pb::Sealable::new_plain(Some("user:7".into()), bytes);
    let record = Record::EffectResult(pb::EffectResult {
        execution_id: "00112233445566778899aabbccddeeff".into(),
        effect: Some(pb::EffectRecord {
            ordinal: 1,
            kind: "http.fetch".into(),
            fingerprint: vec![7; 32],
            request: Some(tagged(request.encode_to_vec())),
            response: Some(tagged(response.encode_to_vec())),
            idempotency_key: "k".into(),
            delivery: "idempotency-keyed".into(),
            status: pb::EffectStatus::Ok as i32,
            grounding: pb::Grounding::Live as i32,
            target: "http:files.example.com".into(),
            blobs: vec![sent.clone(), received.clone()],
            ..Default::default()
        }),
    });
    let decoded = decoded("subject-blob-effect-result-v1", &record);
    assert_eq!(kronik_proto::blobs::refs(&decoded), [&sent, &received]);
}

/// M25: the blob limits of a kind (Limits fields 11 to 13).
#[test]
fn blob_limits_v1() {
    let record = Record::Limits(pb::Limits {
        epoch: 12,
        kind: "media".into(),
        effect_response_bytes: Some(64 << 20),
        audit: Some(pb::Audit {
            token_id: "admin".into(),
            reason: "large media".into(),
            wall_time_ms: 1_793_000_000_000,
        }),
        blob_threshold_bytes: Some(1 << 20),
        upload_bytes: Some(512 << 20),
        blob_bytes_per_actor: Some(4 << 30),
        ..Default::default()
    });
    decoded("blob-limits-v1", &record);
}

/// References that break the rules of ADR 0118 do not decode.
#[test]
fn malformed_blob_references_are_corrupt() {
    let with = |r: pb::BlobRef| {
        let mut t = turn();
        t.blob_refs = vec![pb::BlobRefOp {
            kind: pb::blob_ref_op::Kind::Retain as i32,
            blob: Some(r),
        }];
        Record::decode(
            kronik_proto::kind::TURN_RECORD,
            &Record::TurnRecord(t).encode(),
        )
    };
    assert!(with(blob_ref(1, 1)).is_ok());
    assert!(with(subject_blob_ref(1, 1)).is_ok());
    let mut keyed_plain = blob_ref(1, 1);
    keyed_plain.key_version = 3;
    let mut short = blob_ref(1, 1);
    short.hash.pop();
    let mut no_subject = subject_blob_ref(1, 1);
    no_subject.subject = None;
    for bad in [keyed_plain, short, no_subject] {
        assert!(with(bad).is_err());
    }
    let mut t = turn();
    t.blob_refs = vec![pb::BlobRefOp {
        kind: 0,
        blob: Some(blob_ref(1, 1)),
    }];
    assert!(
        Record::decode(
            kronik_proto::kind::TURN_RECORD,
            &Record::TurnRecord(t).encode()
        )
        .is_err()
    );
}

#[test]
fn promotion_with_and_without_shard_positions_v1() {
    let mut deployment = pb::Deployment {
        epoch: 5,
        verified_through_lsn: 18,
        unverified_inputs: 2,
        cause: pb::DeploymentCause::Promote as i32,
        proposal_id: "p-1".into(),
        audit: Some(pb::Audit {
            token_id: "ops".into(),
            reason: "reviewed".into(),
            wall_time_ms: 42,
        }),
        ..Default::default()
    };
    pinned("promotion-v1", &Record::Deployment(deployment.clone()));
    deployment.verified_shards = vec![18, 0, 222];
    pinned(
        "promotion-cluster-v1",
        &Record::Deployment(deployment.clone()),
    );
    deployment.verified_through_lsn = 222;
    let copy = Record::Deployment(deployment.clone());
    assert_eq!(Record::decode(copy.kind(), &copy.encode()).unwrap(), copy);
    for (cause, positions) in [
        (pb::DeploymentCause::Rollback, vec![18, 222]),
        (pb::DeploymentCause::Promote, vec![222]),
        (pb::DeploymentCause::Promote, vec![18, 0]),
    ] {
        deployment.cause = cause as i32;
        deployment.verified_shards = positions;
        let invalid = Record::Deployment(deployment.clone());
        assert!(Record::decode(invalid.kind(), &invalid.encode()).is_err());
    }
}

/// The records of a replicated log (M16, ADR 0168): `ClusterTerm`, kind 50,
/// `ClusterConfig`, kind 51, `ClusterMeta`, kind 52, and `OutboxDelivered`,
/// kind 53.
#[test]
fn cluster_records_v1() {
    decoded(
        "cluster-term-v1",
        &Record::ClusterTerm(pb::ClusterTerm {
            term: 3,
            leader: 2,
            wall_time_ms: 1_700_000_000_000,
        }),
    );
    decoded(
        "cluster-config-v1",
        &Record::ClusterConfig(pb::ClusterConfig {
            voters: vec![1, 2, 3],
            learners: vec![4],
        }),
    );
    decoded(
        "cluster-meta-member-v1",
        &Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Member(pb::ClusterMember {
                node: 2,
                address: "192.0.2.2:7480".into(),
                labels: [("zone".to_owned(), "east".to_owned())].into(),
                removed: false,
                gateway: "192.0.2.2:80".into(),
                audit: None,
                drained: None,
            })),
        }),
    );
    decoded(
        "cluster-meta-member-audit-v1",
        &Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Member(pb::ClusterMember {
                node: 2,
                address: "192.0.2.2:7480".into(),
                removed: true,
                gateway: "192.0.2.2:80".into(),
                audit: Some(pb::Audit {
                    token_id: "unix:uid=0".into(),
                    reason: "decommission".into(),
                    wall_time_ms: 1_793_000_000_000,
                }),
                ..Default::default()
            })),
        }),
    );
    for (name, drained) in [
        ("cluster-meta-member-drained-v1", true),
        ("cluster-meta-member-drain-ended-v1", false),
    ] {
        decoded(
            name,
            &Record::ClusterMeta(pb::ClusterMeta {
                change: Some(pb::cluster_meta::Change::Member(pb::ClusterMember {
                    node: 2,
                    address: "192.0.2.2:7480".into(),
                    gateway: "192.0.2.2:80".into(),
                    audit: Some(pb::Audit {
                        token_id: "unix:uid=0".into(),
                        reason: "maintenance".into(),
                        wall_time_ms: 1_797_000_000_000,
                    }),
                    drained: Some(drained),
                    ..Default::default()
                })),
            }),
        );
    }
    decoded(
        "cluster-meta-shards-v1",
        &Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Shards(pb::ClusterShards {
                count: 256,
            })),
        }),
    );
    decoded(
        "cluster-meta-pinned-v1",
        &Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Pinned(pb::ClusterPinned {
                actors: vec![pb::ActorRef {
                    kind: "counter".into(),
                    key: "a".into(),
                }],
            })),
        }),
    );
    decoded(
        "cluster-meta-barrier-v1",
        &Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Barrier(pb::ClusterBarrier {
                source_lsn: 40,
                lsns: vec![40, 7, 9],
                epoch: 5,
            })),
        }),
    );
    decoded(
        "cluster-meta-tokens-v1",
        &Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Tokens(pb::ClusterTokens {
                revision: 3,
            })),
        }),
    );
    decoded(
        "cluster-meta-keys-v1",
        &Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Keys(pb::ClusterKeys {
                revision: 12,
            })),
        }),
    );
    decoded(
        "outbox-delivered-v1",
        &Record::OutboxDelivered(pb::OutboxDelivered {
            shard: 2,
            message_ids: vec!["00112233aabbccdd".into()],
        }),
    );
    for (kind, bytes) in [
        (50u8, pb::ClusterTerm::default().encode_to_vec()),
        (51, pb::ClusterConfig::default().encode_to_vec()),
        (52, pb::ClusterMeta::default().encode_to_vec()),
        (53, pb::OutboxDelivered::default().encode_to_vec()),
        (
            52,
            pb::ClusterMeta {
                change: Some(pb::cluster_meta::Change::Tokens(
                    pb::ClusterTokens::default(),
                )),
            }
            .encode_to_vec(),
        ),
    ] {
        assert!(
            Record::decode(kind, &bytes).is_err(),
            "kind {kind} without its fields"
        );
    }
}

/// Decodes the committed fixture for `record` and checks `validate` accepts
/// the sample. Kinds 11 to 14 have an empty field check; this is what still
/// accepts them.
fn pinned(name: &str, record: &Record) -> Record {
    record.validate().unwrap();
    decoded(name, record)
}

/// Kinds 1, 7 and 11 to 14 had no committed hex, so a field-number change on
/// them did not fail this suite. The identity fields are non-default, so they
/// are in the bytes.
#[test]
fn envelope_records_v1() {
    let audit = Some(pb::Audit {
        token_id: "admin".into(),
        reason: "recorded".into(),
        wall_time_ms: 1_793_000_000_000,
    });
    let actor = Some(pb::ActorRef {
        kind: "billing".into(),
        key: "a".into(),
    });
    let begin = Record::TurnBegin(pb::TurnBegin {
        execution_id: "00112233445566778899aabbccddeeff".into(),
        actor: actor.clone(),
        code_hash: vec![7; 32],
        engine_version: "kronik-0.6.0+wasmtime-50.0.4".into(),
        causal_key: Some(pb::CausalKey {
            root: "r1".into(),
            path: vec![],
        }),
        logical_time_ms: 1_700_000_000_000,
        random_seed: vec![9; 32],
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Migrate(pb::MigrateInput {
                from_schema_version: 1,
                to_schema_version: 2,
            })),
        }),
        config_epoch: 4,
    });
    let Record::TurnBegin(b) = pinned("turn-begin-v1", &begin) else {
        panic!("TurnBegin");
    };
    assert_eq!(b.execution_id, "00112233445566778899aabbccddeeff");
    assert_eq!(b.actor, actor);

    let rules = "[[rule]]\nname = \"floor\"\nwhen = \"true\"\naction = \"deny\"\n";
    let Record::Policy(p) = pinned(
        "policy-v1",
        &Record::Policy(pb::Policy {
            epoch: 3,
            rules_toml: rules.into(),
            rules_hash: vec![0xab; 32],
            audit: audit.clone(),
        }),
    ) else {
        panic!("Policy");
    };
    assert_eq!(p.rules_toml, rules);

    let Record::BranchCreated(created) = pinned(
        "branch-created-v1",
        &Record::BranchCreated(pb::BranchCreated {
            branch: "p-0123456789ab".into(),
            parent_branch: "main".into(),
            fork_lsn: 40,
            no_pii: true,
            proposal_id: "p-0123456789ab".into(),
            audit: audit.clone(),
        }),
    ) else {
        panic!("BranchCreated");
    };
    assert_eq!(
        (created.branch.as_str(), created.fork_lsn),
        ("p-0123456789ab", 40)
    );

    let Record::Erasure(erasure) = pinned(
        "erasure-v1",
        &Record::Erasure(pb::Erasure {
            epoch: 8,
            subject: "user:1".into(),
            key_version: 2,
            audit: audit.clone(),
        }),
    ) else {
        panic!("Erasure");
    };
    assert_eq!(erasure.subject, "user:1");

    let Record::EngineUpgrade(upgrade) = pinned(
        "engine-upgrade-v1",
        &Record::EngineUpgrade(pb::EngineUpgrade {
            epoch: 9,
            from_engine_version: "kronik-0.6.0+wasmtime-50.0.4".into(),
            to_engine_version: "kronik-0.7.0+wasmtime-50.0.4".into(),
            effective_lsn: 80,
            check_report_hash: vec![0xcd; 32],
            checked_through_lsn: 90,
            audit,
        }),
    ) else {
        panic!("EngineUpgrade");
    };
    assert_eq!(
        (
            upgrade.from_engine_version.as_str(),
            upgrade.to_engine_version.as_str()
        ),
        (
            "kronik-0.6.0+wasmtime-50.0.4",
            "kronik-0.7.0+wasmtime-50.0.4"
        )
    );

    let Record::SnapshotMarker(marker) = pinned(
        "snapshot-marker-v1",
        &Record::SnapshotMarker(pb::SnapshotMarker {
            snapshot_id: "s-0123456789ab".into(),
            lsn: 40,
            manifest_hash: vec![0x11; 32],
            engine_version: "kronik-0.7.0+wasmtime-50.0.4".into(),
        }),
    ) else {
        panic!("SnapshotMarker");
    };
    assert_eq!(marker.lsn, 40);
}
