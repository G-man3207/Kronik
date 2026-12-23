//! The Protobuf schema for the Kronik log and the Rust code generated from it
//! with prost.
//!
//! The schema lives in `proto/kronik/log/v1/`. [`Record`] is the closed set of
//! log record types with their envelope kind bytes, and [`Record::decode`]
//! validates what it decodes: a value 0 or an unknown value in any enum, or a
//! missing required field, is an error (the log treats it as
//! `STORAGE_CORRUPT`), never a default operation.

pub mod blobs;
pub mod connection;
pub mod control;
pub mod http;
pub mod sealables;
pub mod secret;

#[allow(clippy::all, missing_docs)]
pub mod log {
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/kronik.log.v1.rs"));
    }
}

use log::v1 as pb;
use prost::Message as _;

/// The canonical persisted actor-source shard domain.
pub const MAX_SHARD_COUNT: u32 = 4096;

/// Why a record failed to decode or validate.
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("unknown record kind {0}")]
    UnknownKind(u8),
    #[error("protobuf decode failed for record kind {kind}: {source}")]
    Protobuf {
        kind: u8,
        #[source]
        source: prost::DecodeError,
    },
    #[error("invalid {what}: {detail}")]
    Invalid { what: &'static str, detail: String },
}

fn invalid(what: &'static str, detail: impl Into<String>) -> DecodeError {
    DecodeError::Invalid {
        what,
        detail: detail.into(),
    }
}

macro_rules! records {
    ($($variant:ident = $kind:ident = $byte:literal),* $(,)?) => {
        /// One log record. The discriminant is the envelope `kind` byte.
        #[allow(clippy::large_enum_variant)]
        #[derive(Clone, Debug, PartialEq)]
        pub enum Record {
            $($variant(pb::$variant),)*
        }

        /// Envelope kind bytes. 0 and every value not listed here are invalid.
        pub mod kind {
            $(pub const $kind: u8 = $byte;)*
            /// All valid kinds, in order.
            pub const ALL: [u8; { [$($kind,)*].len() }] = [$($kind,)*];
        }

        impl Record {
            /// The envelope kind byte.
            pub fn kind(&self) -> u8 {
                match self {
                    $(Record::$variant(_) => kind::$kind,)*
                }
            }

            /// The protobuf encoding of the record body (without envelope).
            pub fn encode(&self) -> Vec<u8> {
                match self {
                    $(Record::$variant(m) => m.encode_to_vec(),)*
                }
            }

            /// Appends the protobuf body to an existing buffer, without an envelope.
            pub fn encode_into(&self, out: &mut Vec<u8>) {
                match self {
                    $(Record::$variant(m) => m.encode_raw(out),)*
                }
            }

            /// The length of [`Record::encode`], without encoding.
            pub fn encoded_len(&self) -> usize {
                match self {
                    $(Record::$variant(m) => m.encoded_len(),)*
                }
            }

            /// Decodes and validates a record body.
            pub fn decode(kind: u8, bytes: &[u8]) -> Result<Record, DecodeError> {
                fn de<M: prost::Message + Default>(kind: u8, bytes: &[u8]) -> Result<M, DecodeError> {
                    M::decode(bytes).map_err(|source| DecodeError::Protobuf { kind, source })
                }
                let record = match kind {
                    $(kind::$kind => Record::$variant(de(kind, bytes)?),)*
                    other => return Err(DecodeError::UnknownKind(other)),
                };
                record.validate()?;
                Ok(record)
            }
        }
    };
}

records! {
    TurnBegin = TURN_BEGIN = 1,
    EffectResult = EFFECT_RESULT = 2,
    TurnRecord = TURN_RECORD = 3,
    Deployment = DEPLOYMENT = 4,
    Grant = GRANT = 5,
    Limits = LIMITS = 6,
    Policy = POLICY = 7,
    Approval = APPROVAL = 8,
    PrivacyMode = PRIVACY_MODE = 9,
    ForeignActor = FOREIGN_ACTOR = 10,
    BranchCreated = BRANCH_CREATED = 11,
    Erasure = ERASURE = 12,
    EngineUpgrade = ENGINE_UPGRADE = 13,
    SnapshotMarker = SNAPSHOT_MARKER = 14,
    SimulatorConfig = SIMULATOR_CONFIG = 15,
    StateRebase = STATE_REBASE = 16,
    GuardTriggered = GUARD_TRIGGERED = 17,
    AuditEvent = AUDIT_EVENT = 40,
    SecretVersion = SECRET_VERSION = 45,
    SecretLink = SECRET_LINK = 46,
    ClusterTerm = CLUSTER_TERM = 50,
    ClusterConfig = CLUSTER_CONFIG = 51,
    ClusterMeta = CLUSTER_META = 52,
    OutboxDelivered = OUTBOX_DELIVERED = 53,
    CallReceipt = CALL_RECEIPT = 54,
}

impl Record {
    /// Checks enum values (0 and unknown are invalid), required fields and
    /// every blob reference ([`blobs::validate`]).
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.validate_fields()?;
        blobs::validate(self)
    }

    fn validate_fields(&self) -> Result<(), DecodeError> {
        match self {
            Record::TurnBegin(m) => {
                actor(m.actor.as_ref(), "TurnBegin.actor")?;
                causal(m.causal_key.as_ref(), "TurnBegin.causal_key")?;
                input(m.input.as_ref(), "TurnBegin.input")
            }
            Record::EffectResult(m) => effect(m.effect.as_ref(), "EffectResult.effect"),
            Record::TurnRecord(m) => turn_record(m),
            Record::Deployment(m) => deployment(m, false),
            Record::Grant(m) => {
                epoch(m.epoch, "Grant.epoch")?;
                enum_value::<pb::GrantOp>(m.op, "Grant.op")?;
                if let Some(delivery) = m.delivery {
                    enum_value::<pb::Delivery>(delivery, "Grant.delivery")?;
                }
                if !matches!(m.in_forks.as_str(), "" | "compute" | "recorded") {
                    return Err(invalid("Grant.in_forks", "compute or recorded required"));
                }
                Ok(())
            }
            Record::Limits(m) => epoch(m.epoch, "Limits.epoch"),
            Record::Policy(m) => epoch(m.epoch, "Policy.epoch"),
            Record::Approval(m) => validate_approval(m),
            Record::PrivacyMode(m) => {
                epoch(m.epoch, "PrivacyMode.epoch")?;
                enum_value::<pb::PrivacyState>(m.mode, "PrivacyMode.mode")?;
                if m.reseal_requested && m.mode != pb::PrivacyState::On as i32 {
                    return Err(invalid(
                        "PrivacyMode.reseal_requested",
                        "requires privacy mode on",
                    ));
                }
                Ok(())
            }
            Record::ForeignActor(m) => {
                epoch(m.epoch, "ForeignActor.epoch")?;
                enum_value::<pb::ForeignOp>(m.op, "ForeignActor.op")?;
                if m.op == pb::ForeignOp::Add as i32 {
                    enum_value::<pb::Isolation>(m.isolation, "ForeignActor.isolation")?;
                }
                if !matches!(m.fork_mode.as_str(), "" | "recorded" | "sandbox") {
                    return Err(invalid(
                        "ForeignActor.fork_mode",
                        "recorded or sandbox required",
                    ));
                }
                Ok(())
            }
            Record::Erasure(m) => epoch(m.epoch, "Erasure.epoch"),
            Record::BranchCreated(_) | Record::EngineUpgrade(_) | Record::SnapshotMarker(_) => {
                Ok(())
            }
            Record::ClusterTerm(m) => {
                if m.term == 0 || m.leader == 0 {
                    return Err(invalid("ClusterTerm", "needs a term and a leader"));
                }
                Ok(())
            }
            Record::ClusterConfig(m) => {
                if m.voters.is_empty()
                    || m.voters.contains(&0)
                    || m.learners.contains(&0)
                    || m.learners.iter().any(|l| m.voters.contains(l))
                {
                    return Err(invalid(
                        "ClusterConfig",
                        "needs voters, no member 0 and no voter that is a learner too",
                    ));
                }
                Ok(())
            }
            Record::ClusterMeta(m) => match &m.change {
                Some(pb::cluster_meta::Change::Member(member)) if member.node != 0 => Ok(()),
                Some(pb::cluster_meta::Change::Shards(s))
                    if (1..=MAX_SHARD_COUNT).contains(&s.count) =>
                {
                    Ok(())
                }
                Some(pb::cluster_meta::Change::Pinned(p))
                    if !p.actors.is_empty()
                        && p.actors
                            .iter()
                            .all(|a| !a.kind.is_empty() && !a.key.is_empty()) =>
                {
                    Ok(())
                }
                Some(pb::cluster_meta::Change::Barrier(b))
                    if b.epoch != 0
                        && b.source_lsn != 0
                        && b.lsns.first() == Some(&b.source_lsn)
                        && b.lsns.iter().all(|l| *l != 0) =>
                {
                    Ok(())
                }
                Some(pb::cluster_meta::Change::Tokens(t)) if t.revision != 0 => Ok(()),
                Some(pb::cluster_meta::Change::Keys(_)) => Ok(()),
                _ => Err(invalid(
                    "ClusterMeta",
                    format!(
                        "needs a member with a node id, a shard count from 1 to {MAX_SHARD_COUNT}, \
                         pinned actors, a barrier with shard 0's LSN first, a token store revision \
                         or a keystore's"
                    ),
                )),
            },
            Record::CallReceipt(r) => {
                enum_value::<pb::call_receipt::State>(r.state, "CallReceipt.state")?;
                if r.call_message_id.is_empty()
                    || r.shard >= MAX_SHARD_COUNT
                    || (r.lsn == 0) != (r.state() == pb::call_receipt::State::Fence)
                {
                    return Err(invalid("CallReceipt", "invalid call id or callee position"));
                }
                actor(r.callee.as_ref(), "CallReceipt.callee")
            }
            Record::OutboxDelivered(o) => {
                if o.message_ids.is_empty() || o.message_ids.iter().any(String::is_empty) {
                    return Err(invalid("OutboxDelivered.message_ids", "required"));
                }
                Ok(())
            }
            Record::SimulatorConfig(m) => {
                epoch(m.epoch, "SimulatorConfig.epoch")?;
                let ok = m.target.split_once(':').is_some_and(|(scheme, host)| {
                    matches!(scheme, "http" | "foreign") && !host.is_empty()
                });
                if !ok {
                    return Err(invalid(
                        "SimulatorConfig.target",
                        "http:<host> or foreign:<name> required",
                    ));
                }
                Ok(())
            }
            Record::StateRebase(m) => {
                if m.rebase_id.is_empty() {
                    return Err(invalid("StateRebase.rebase_id", "required"));
                }
                match &m.part {
                    Some(pb::state_rebase::Part::Turn(t)) => {
                        turn_record(some(t.record.as_ref(), "RebasedTurn.record")?)
                    }
                    Some(pb::state_rebase::Part::Abort(true)) => Ok(()),
                    Some(pb::state_rebase::Part::Abort(false)) => {
                        Err(invalid("StateRebase.abort", "true required"))
                    }
                    Some(pb::state_rebase::Part::Delivery(d)) => match &d.action {
                        Some(pb::rebase_delivery::Action::Ack(a))
                            if !a.message_ids.is_empty()
                                && a.message_ids.iter().all(|id| !id.is_empty()) =>
                        {
                            Ok(())
                        }
                        Some(pb::rebase_delivery::Action::Finish(f))
                            if f.actor.is_some()
                                && f.input.as_ref().is_some_and(|i| {
                                    !i.message_id.is_empty() && i.msg.is_none() && i.audit.is_none()
                                }) =>
                        {
                            Ok(())
                        }
                        _ => Err(invalid(
                            "RebaseDelivery.action",
                            "delivery or call identifiers required",
                        )),
                    },
                    Some(
                        pb::state_rebase::Part::Switch(s) | pb::state_rebase::Part::Prepare(s),
                    ) => {
                        let d = some(s.deployment.as_ref(), "RebaseSwitch.deployment")?;
                        deployment(d, true)?;
                        if matches!(m.part, Some(pb::state_rebase::Part::Prepare(_)))
                            && d.verified_shards.is_empty()
                        {
                            return Err(invalid(
                                "StateRebase.prepare",
                                "verified positions required",
                            ));
                        }
                        if !d.verified_shards.is_empty()
                            && (s.verified_through_lsn != d.verified_through_lsn
                                || d.rollback_of_epoch != s.rolled_back_epoch
                                || d.cause != pb::DeploymentCause::Rollback as i32
                                || d.proposal_id.is_empty())
                        {
                            return Err(invalid(
                                "StateRebase.prepare",
                                "cluster rollback deployment required",
                            ));
                        }
                        let range_ok = if s.turns == 0 {
                            s.first_turn_lsn == 0 && s.last_turn_lsn == 0
                        } else {
                            s.base_lsn < s.first_turn_lsn
                                && s.first_turn_lsn <= s.last_turn_lsn
                                && s.last_turn_lsn - s.first_turn_lsn + 1 >= s.turns
                        };
                        if !range_ok {
                            return Err(invalid(
                                "RebaseSwitch.turns",
                                "turn LSN range after base_lsn holding `turns` records required",
                            ));
                        }
                        Ok(())
                    }
                    None => Err(invalid("StateRebase.part", "missing rebase operation")),
                }
            }
            Record::GuardTriggered(m) => {
                enum_value::<pb::GuardAction>(m.action, "GuardTriggered.action")?;
                enum_value::<pb::GuardOutcome>(m.outcome, "GuardTriggered.outcome")
            }
            Record::AuditEvent(m) => control::validate_event(m),
            Record::SecretVersion(m) => validate_secret_version(m),
            Record::SecretLink(m) => validate_secret_link(m),
        }
    }

    /// The turn a record holds: a `TurnRecord`, or a rebased turn copied
    /// into main's log by a rollback via replay (ADR 0017).
    pub fn turn(&self) -> Option<&pb::TurnRecord> {
        match self {
            Record::TurnRecord(t) => Some(t),
            Record::StateRebase(pb::StateRebase {
                part: Some(pb::state_rebase::Part::Turn(t)),
                ..
            }) => t.record.as_ref(),
            _ => None,
        }
    }

    /// [`Record::turn`], mutable (reseal).
    pub fn turn_mut(&mut self) -> Option<&mut pb::TurnRecord> {
        match self {
            Record::TurnRecord(t) => Some(t),
            Record::StateRebase(pb::StateRebase {
                part: Some(pb::state_rebase::Part::Turn(t)),
                ..
            }) => t.record.as_mut(),
            _ => None,
        }
    }

    /// The switch of a rollback via replay, if this is one.
    pub fn rebase_switch(&self) -> Option<(&str, &pb::RebaseSwitch)> {
        match self {
            Record::StateRebase(pb::StateRebase {
                rebase_id,
                part: Some(pb::state_rebase::Part::Switch(s)),
            }) => Some((rebase_id, s)),
            _ => None,
        }
    }
}

/// Validates the protected historical identity envelope without opening it.
pub fn validate_approval(m: &pb::Approval) -> Result<(), DecodeError> {
    let Some(identity) = &m.verified_identity else {
        return Ok(());
    };
    let what = "Approval.verified_identity";
    let owner = some(m.audit.as_ref(), what)?.token_id.as_str();
    if m.request
        || owner.len() != 69
        || !owner.starts_with("oidc:")
        || !owner.as_bytes()[5..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        || identity.subject.as_deref() != Some(owner)
    {
        return Err(invalid(
            what,
            "requires the exact opaque approval audit owner",
        ));
    }
    match &identity.value {
        Some(pb::sealable::Value::Sealed(s))
            if s.key_version > 0
                && s.nonce.len() == 24
                && (s.ciphertext.len() >= 16
                    || (s.ciphertext.is_empty() && s.nonce.iter().all(|b| *b == 0)))
                && s.ciphertext.len() <= 8192 =>
        {
            Ok(())
        }
        _ => Err(invalid(
            what,
            "requires a bounded authenticated sealed value",
        )),
    }
}

/// Protocol/history approval structure in this reader's supported closed schema.
/// The native Record 8 validator and its stored bytes remain unchanged.
pub fn validate_proposal_approval(m: &pb::Approval) -> Result<(), DecodeError> {
    if m.proposal_id.is_empty() {
        return Err(invalid("Approval.proposal_id", "empty"));
    }
    if m.diff_hash.len() != 32 {
        return Err(invalid("Approval.diff_hash", "requires BLAKE3-256"));
    }
    if some(m.audit.as_ref(), "Approval.audit")?
        .token_id
        .is_empty()
    {
        return Err(invalid(
            "Approval.audit",
            "the actual caller audit is required",
        ));
    }
    validate_approval(m)
}

/// Validates a borrowed durable secret identity without cloning its protobuf.
pub fn validate_secret_version(m: &pb::SecretVersion) -> Result<(), DecodeError> {
    use pb::secret_version::Phase;
    enum_value::<Phase>(m.phase, "SecretVersion.phase")?;
    let audit = some(m.audit.as_ref(), "SecretVersion.audit")?;
    if m.phase == Phase::Fence as i32 {
        if !m.name.is_empty()
            || !matches!(m.version, 0 | secret::LEGACY_SECRET_VERSION_MAX)
            || !m.version_hash.is_empty()
            || !m.backend.is_empty()
            || !m.source_version.is_empty()
            || m.deleted
            || !m.r#ref.is_empty()
            || !m.binding.is_empty()
            || m.link_generation != 0
            || !m.canonical_ref.is_empty()
            || m.hash_revision != 0
            || m.epoch != 0
            || m.superseded
            || audit.token_id != "system"
        {
            return Err(invalid(
                "SecretVersion.fence",
                "system nonvalue format floor required",
            ));
        }
        return Ok(());
    }
    if m.name.is_empty() || !(1..=secret::MAX_SECRET_VERSION).contains(&m.version) {
        return Err(invalid(
            "SecretVersion.version",
            "name and exact positive version required",
        ));
    }
    let revision = if m.version <= secret::LEGACY_SECRET_VERSION_MAX {
        1
    } else {
        2
    };
    if m.hash_revision != revision
        || !(m.version_hash.len() == 16 || (m.deleted && m.version_hash.is_empty()))
    {
        return Err(invalid(
            "SecretVersion.hash",
            "value hash or tombstone and matching revision required",
        ));
    }
    if m.backend.is_empty()
        || m.binding.is_empty()
        || m.r#ref.is_empty()
        || m.canonical_ref.is_empty()
        || m.source_version.is_empty()
        || (m.backend != "file" && (m.link_generation == 0 || m.deleted))
        || m.link_generation > i64::MAX as u64
    {
        return Err(invalid(
            "SecretVersion.provenance",
            "complete immutable provenance required",
        ));
    }
    if m.epoch != 0
        && (m.phase != Phase::Active as i32 || m.backend != "file" || m.epoch > i64::MAX as u64)
    {
        return Err(invalid(
            "SecretVersion.epoch",
            "only an active built-in version is a configuration epoch",
        ));
    }
    if m.superseded && (m.phase != Phase::Active as i32 || m.backend != "file" || m.epoch != 0) {
        return Err(invalid(
            "SecretVersion.superseded",
            "only an active built-in version without an epoch is superseded",
        ));
    }
    if m.backend == "file" {
        let source = m.source_version.parse::<u64>().ok();
        if m.binding != "file"
            || m.r#ref != m.canonical_ref
            || !source.is_some_and(|v| (1..=secret::MAX_SECRET_VERSION).contains(&v))
            || !m.source_version.bytes().all(|b| b.is_ascii_digit())
            || m.source_version.starts_with('0')
        {
            return Err(invalid(
                "SecretVersion.file",
                "canonical file provenance required",
            ));
        }
        secret::peer_name(&m.canonical_ref)?;
    }
    Ok(())
}

/// Validates a borrowed durable secret link without cloning its protobuf.
pub fn validate_secret_link(m: &pb::SecretLink) -> Result<(), DecodeError> {
    some(m.audit.as_ref(), "SecretLink.audit")?;
    if m.name.is_empty()
        || m.generation == 0
        || m.epoch == 0
        || m.generation > i64::MAX as u64
        || m.epoch > i64::MAX as u64
    {
        return Err(invalid(
            "SecretLink.identity",
            "name and positive generation/epoch required",
        ));
    }
    let empty = m.r#ref.is_empty() && m.binding.is_empty() && m.canonical_ref.is_empty();
    let complete = !m.r#ref.is_empty() && !m.binding.is_empty() && !m.canonical_ref.is_empty();
    if (m.backend.is_empty() && !empty) || (!m.backend.is_empty() && !complete) {
        return Err(invalid(
            "SecretLink.provenance",
            "complete link or empty unlink required",
        ));
    }
    if m.backend == "file" {
        if m.binding != "file" || m.r#ref != m.canonical_ref {
            return Err(invalid(
                "SecretLink.file",
                "canonical file binding and reference required",
            ));
        }
        secret::peer_name(&m.canonical_ref)?;
    }
    Ok(())
}

fn deployment(m: &pb::Deployment, rebase: bool) -> Result<(), DecodeError> {
    epoch(m.epoch, "Deployment.epoch")?;
    enum_value::<pb::DeploymentCause>(m.cause, "Deployment.cause")?;
    if !m.verified_shards.is_empty()
        && (m.cause
            != if rebase {
                pb::DeploymentCause::Rollback
            } else {
                pb::DeploymentCause::Promote
            } as i32
            || m.verified_shards.len() < 2
            || !m.verified_shards.contains(&m.verified_through_lsn))
    {
        return Err(invalid(
            "Deployment.verified_shards",
            "expected a cluster promotion or rebase with this shard's verified LSN",
        ));
    }
    for k in &m.kinds {
        if k.kind.is_empty() || k.code_hash.len() != 32 {
            return Err(invalid(
                "Deployment.kinds",
                "kind and 32-byte code_hash required",
            ));
        }
        some(k.manifest.as_ref(), "KindVersion.manifest")?;
    }
    Ok(())
}

/// A configuration record that creates an epoch needs one of at least 1: a
/// shard copies only epochs above its own, which starts at 0, so an epoch of
/// 0 would apply on shard 0 alone (#1443). `SecretVersion` is not one of
/// these: there 0 means "not an epoch" (ADR 0178).
fn epoch(value: u64, what: &'static str) -> Result<(), DecodeError> {
    if value == 0 {
        return Err(invalid(
            what,
            "a configuration epoch of at least 1 required",
        ));
    }
    Ok(())
}

fn enum_value<E: TryFrom<i32>>(value: i32, what: &'static str) -> Result<(), DecodeError> {
    if value == 0 {
        return Err(invalid(what, "enum value 0 (UNSPECIFIED)"));
    }
    E::try_from(value)
        .map(|_| ())
        .map_err(|_| invalid(what, format!("unknown enum value {value}")))
}

fn some<'a, T>(value: Option<&'a T>, what: &'static str) -> Result<&'a T, DecodeError> {
    value.ok_or_else(|| invalid(what, "missing"))
}

fn actor(value: Option<&pb::ActorRef>, what: &'static str) -> Result<(), DecodeError> {
    let a = some(value, what)?;
    if a.kind.is_empty() || a.key.is_empty() {
        return Err(invalid(what, "empty kind or key"));
    }
    Ok(())
}

fn causal(value: Option<&pb::CausalKey>, what: &'static str) -> Result<(), DecodeError> {
    let c = some(value, what)?;
    if c.root.is_empty() {
        return Err(invalid(what, "empty root"));
    }
    for step in &c.path {
        actor(step.actor.as_ref(), "CausalStep.actor")?;
    }
    Ok(())
}

fn sealable(value: Option<&pb::Sealable>, what: &'static str) -> Result<(), DecodeError> {
    match some(value, what)?.value {
        Some(_) => Ok(()),
        None => Err(invalid(what, "neither plain nor sealed")),
    }
}

fn body(value: Option<&pb::Body>, what: &'static str) -> Result<(), DecodeError> {
    match &some(value, what)?.value {
        Some(pb::body::Value::Inline(s)) => sealable(Some(s), what),
        Some(pb::body::Value::Blob(_)) => Ok(()),
        None => Err(invalid(what, "neither inline nor blob")),
    }
}

fn headers(headers: &[pb::Header]) -> Result<(), DecodeError> {
    for h in headers {
        sealable(h.value.as_ref(), "Header.value")?;
    }
    Ok(())
}

/// Inspect the closed host-only whole-message cleanup reference.
/// Structure is not authority, a source factory, or permission to resolve a frame.
pub fn retained_compensation_source(
    message: &pb::Message,
) -> Result<Option<&pb::ActorSource>, DecodeError> {
    let Some(source) = &message.retained_compensation_source else {
        return Ok(None);
    };
    if !message.name.is_empty()
        || !message.content_type.is_empty()
        || message.body.is_some()
        || !message.blobs.is_empty()
    {
        return Err(invalid(
            "Message.retained_compensation_source",
            "ordinary message fields must be empty",
        ));
    }
    source.validate()?;
    Ok(Some(source))
}

fn message(
    value: Option<&pb::Message>,
    what: &'static str,
    retained_allowed: bool,
) -> Result<(), DecodeError> {
    let message = some(value, what)?;
    if retained_compensation_source(message)?.is_some() {
        return if retained_allowed {
            Ok(())
        } else {
            Err(invalid(
                what,
                "a retained cleanup reference is not allowed in this context",
            ))
        };
    }
    sealable(message.body.as_ref(), what)
}

fn http_input(h: &pb::HttpInput) -> Result<(), DecodeError> {
    let params = h
        .params
        .iter()
        .map(|p| (&p.sealed_value, &p.value, "Param.sealed_value"));
    for (s, plain, what) in [
        (&h.sealed_path, &h.path, "HttpInput.sealed_path"),
        (&h.sealed_query, &h.query, "HttpInput.sealed_query"),
    ]
    .into_iter()
    .chain(params)
    {
        if s.is_some() {
            sealable(s.as_ref(), what)?;
            if !plain.is_empty() {
                return Err(invalid(what, "the plain field must be empty"));
            }
        }
    }
    headers(&h.headers)?;
    if h.idempotency_header.is_some()
        && (h.ingress_header().is_none() || !h.idempotency_key.is_empty())
    {
        return Err(invalid(
            "HttpInput.idempotency_header",
            "expected a header index and no plain key",
        ));
    }
    body(h.body.as_ref(), "HttpInput.body")
}

fn frame(f: Option<&pb::Frame>, what: &'static str) -> Result<(), DecodeError> {
    let f = some(f, what)?;
    enum_value::<pb::frame::Kind>(f.kind, "Frame.kind")?;
    sealable(f.data.as_ref(), "Frame.data")
}

fn connection_id(id: &str, what: &'static str) -> Result<(), DecodeError> {
    if !connection::valid_id(id) {
        return Err(invalid(what, "c- and 32 lowercase hex characters required"));
    }
    Ok(())
}

/// A connection input (M24, docs/design/m24-connections.md §6.3).
fn connection_input(c: &pb::ConnectionInput) -> Result<(), DecodeError> {
    use pb::connection_input::Event;
    connection_id(&c.connection, "ConnectionInput.connection")?;
    enum_value::<pb::ConnectionProtocol>(c.protocol, "ConnectionInput.protocol")?;
    match &c.event {
        Some(Event::Open(o)) => http_input(some(o.request.as_ref(), "ConnectionOpen.request")?),
        Some(Event::Frame(f)) => {
            if c.protocol == pb::ConnectionProtocol::Sse as i32 {
                return Err(invalid(
                    "ConnectionInput.frame",
                    "an SSE connection has no incoming frames",
                ));
            }
            frame(f.frame.as_ref(), "ConnectionFrame.frame")?;
            if f.frame.as_ref().map(|f| f.kind) == Some(pb::frame::Kind::Event as i32) {
                return Err(invalid(
                    "ConnectionFrame.frame",
                    "an incoming frame is text or binary",
                ));
            }
            Ok(())
        }
        Some(Event::Close(close)) => {
            enum_value::<pb::CloseCause>(close.cause, "ConnectionClose.cause")?;
            if close.reason.is_some() {
                sealable(close.reason.as_ref(), "ConnectionClose.reason")?;
            }
            let host = !matches!(
                pb::CloseCause::try_from(close.cause),
                Ok(pb::CloseCause::Client | pb::CloseCause::Actor)
            );
            if host
                && matches!(
                    close.reason.as_ref().and_then(|r| r.value.as_ref()),
                    Some(pb::sealable::Value::Plain(b)) if !b.is_empty()
                )
            {
                return Err(invalid(
                    "ConnectionClose.reason",
                    "a host close has no reason of its own",
                ));
            }
            let restart = close.cause == pb::CloseCause::Restart as i32;
            if restart && close.frames_written_known {
                return Err(invalid(
                    "ConnectionClose.frames_written_known",
                    "after a restart the frames written are unknown",
                ));
            }
            if !restart && close.restart_after_lsn != 0 {
                return Err(invalid(
                    "ConnectionClose.restart_after_lsn",
                    "only a restart close has it",
                ));
            }
            Ok(())
        }
        None => Err(invalid(
            "ConnectionInput.event",
            "open, frame or close required",
        )),
    }
}

/// A turn's buffered connection operation (M24, §6.3): every target id is
/// well formed and appears once across the live `connections` and the
/// `dropped` ids (ADR 0114, amended); a send has a seq per live target, a
/// close exactly one target and no seqs.
fn connection_op(op: &pb::ConnectionOp) -> Result<(), DecodeError> {
    let mut seen = std::collections::HashSet::new();
    for id in op.connections.iter().chain(&op.dropped) {
        connection_id(id, "ConnectionOp.connections")?;
        if !seen.insert(id.as_str()) {
            return Err(invalid("ConnectionOp.connections", "a connection twice"));
        }
    }
    let targets = op.connections.len() + op.dropped.len();
    match &op.op {
        Some(pb::connection_op::Op::Send(f)) => {
            if targets == 0 || op.seqs.len() != op.connections.len() {
                return Err(invalid(
                    "ConnectionOp",
                    "a send needs targets and one seq per live connection",
                ));
            }
            frame(Some(f), "ConnectionOp.send")
        }
        Some(pb::connection_op::Op::Close(close)) => {
            if targets != 1 || !op.seqs.is_empty() {
                return Err(invalid(
                    "ConnectionOp",
                    "a close needs exactly one connection and no seqs",
                ));
            }
            if close.reason.is_some() {
                sealable(close.reason.as_ref(), "ConnectionCloseRequest.reason")?;
            }
            Ok(())
        }
        None => Err(invalid("ConnectionOp.op", "send or close required")),
    }
}

fn input(value: Option<&pb::Input>, what: &'static str) -> Result<(), DecodeError> {
    use pb::input::Kind;
    match &some(value, what)?.kind {
        Some(Kind::Http(h)) => http_input(h),
        Some(Kind::Message(m)) => {
            enum_value::<pb::MessageSource>(m.source, "MessageInput.source")?;
            if m.source == pb::MessageSource::Actor as i32 {
                actor(m.sender.as_ref(), "MessageInput.sender")?;
            }
            message(
                m.msg.as_ref(),
                "MessageInput.msg",
                m.source == pb::MessageSource::Compensation as i32,
            )
        }
        Some(Kind::Timer(t)) => message(t.msg.as_ref(), "TimerInput.msg", false),
        Some(Kind::Migrate(_)) => Ok(()),
        Some(Kind::Connection(c)) => connection_input(c),
        None => Err(invalid(what, "no input case set")),
    }
}

impl pb::TurnRecord {
    /// The input class and failure stored as a dead letter and reported as
    /// an operational event. Unknown or unspecified sources and outcomes
    /// never qualify, even before log validation.
    pub fn dead_letter_input(&self) -> Option<(&'static str, &pb::Outcome)> {
        use pb::{MessageSource, OutcomeKind, connection_input::Event, input::Kind};

        self.actor.as_ref()?;
        let outcome = self.outcome.as_ref()?;
        let kind = OutcomeKind::try_from(outcome.kind).ok()?;
        if matches!(kind, OutcomeKind::Committed | OutcomeKind::Unspecified) {
            return None;
        }
        let class = match self.input.as_ref()?.kind.as_ref()? {
            Kind::Message(m) => match MessageSource::try_from(m.source).ok()? {
                MessageSource::Actor => "message.actor",
                MessageSource::Operator => "message.operator",
                MessageSource::DeadLetterResend => "message.dead_letter_resend",
                MessageSource::Compensation => "message.compensation",
                MessageSource::Call | MessageSource::Unspecified => return None,
            },
            Kind::Timer(_) => "timer",
            Kind::Connection(c) => match c.event.as_ref()? {
                Event::Frame(_) => "connection.frame",
                Event::Close(_) => "connection.close",
                Event::Open(_) => return None,
            },
            Kind::Http(_) | Kind::Migrate(_) => return None,
        };
        Some((class, outcome))
    }
}

/// The guest-visible call error of a callee that committed but whose answer
/// belonged to an erased subject (ADR 0123, ADR 0124).
pub const ERASED_CALL_ERROR: &str =
    "SUBJECT_ERASED: the call's response belonged to an erased subject";

/// The words of [`ERASED_CALL_ERROR`] without its stable code, as a record
/// from before the code was prefixed may carry them.
pub const ERASED_CALL_MESSAGE: &str = "the call's response belonged to an erased subject";

fn erased_call_error(error: &str) -> bool {
    error == ERASED_CALL_ERROR || error == ERASED_CALL_MESSAGE
}

impl pb::EffectRecord {
    /// Whether a validated call observed a successful callee, even when the
    /// host subsequently failed to redact its result, or could not hand the
    /// callee's committed answer over at all (an erasure's tombstone, ADR
    /// 0123/0124). Source alone is not success.
    pub fn successful_call(&self) -> bool {
        self.kind == "actor.call"
            && (self.status == pb::EffectStatus::Ok as i32
                || (self.status == pb::EffectStatus::HostRedactionFailure as i32
                    && self.callee_source.is_some()
                    && self.observed_callee_status == Some(pb::EffectStatus::Ok as i32))
                || (self.status == pb::EffectStatus::Failed as i32
                    && self.callee_source.is_some()
                    && erased_call_error(&self.error)
                    && (self.observed_callee_status.is_none()
                        || self.observed_callee_status == Some(pb::EffectStatus::Ok as i32))))
    }

    /// Whether a call timed out: its callee's turn was queued and may still
    /// commit, before or after the caller learns of it (#30).
    pub fn timed_out_call(&self) -> bool {
        self.kind == "actor.call" && self.status == pb::EffectStatus::Timeout as i32
    }
}

fn effect(value: Option<&pb::EffectRecord>, what: &'static str) -> Result<(), DecodeError> {
    let e = some(value, what)?;
    enum_value::<pb::EffectStatus>(e.status, "EffectRecord.status")?;
    enum_value::<pb::Grounding>(e.grounding, "EffectRecord.grounding")?;
    if let Some(source) = &e.callee_source {
        if e.kind != "actor.call"
            || !matches!(
                pb::EffectStatus::try_from(e.status),
                Ok(pb::EffectStatus::Ok
                    | pb::EffectStatus::Rejected
                    | pb::EffectStatus::Failed
                    | pb::EffectStatus::HostRedactionFailure)
            )
        {
            return Err(invalid(
                "EffectRecord.callee_source",
                "requires committed actor.call outcome",
            ));
        }
        source.validate()?;
    }
    match e.observed_callee_status {
        Some(status)
            if e.kind == "actor.call"
                && e.status == pb::EffectStatus::HostRedactionFailure as i32
                && e.callee_source.is_some()
                && matches!(
                    pb::EffectStatus::try_from(status),
                    Ok(pb::EffectStatus::Ok
                        | pb::EffectStatus::Rejected
                        | pb::EffectStatus::Failed)
                ) => {}
        Some(status)
            if e.kind == "actor.call"
                && e.status == pb::EffectStatus::Failed as i32
                && e.callee_source.is_some()
                && erased_call_error(&e.error)
                && status == pb::EffectStatus::Ok as i32 => {}
        Some(_) => {
            return Err(invalid(
                "EffectRecord.observed_callee_status",
                "requires a withheld or erased committed callee outcome",
            ));
        }
        None if e.status == pb::EffectStatus::HostRedactionFailure as i32
            && e.callee_source.is_some() =>
        {
            return Err(invalid(
                "EffectRecord.observed_callee_status",
                "missing original committed callee outcome",
            ));
        }
        None => {}
    }
    if e.kind == "connection.send-now"
        && !e
            .target
            .strip_prefix("connection:")
            .is_some_and(connection::valid_id)
    {
        return Err(invalid(
            "EffectRecord.target",
            "connection.send-now needs the target connection:<id>",
        ));
    }
    match e.delivery.as_str() {
        "" | "replay-safe" | "idempotency-keyed" | "unsafe" => Ok(()),
        other => Err(invalid(
            "EffectRecord.delivery",
            format!("unknown delivery {other:?}"),
        )),
    }
}

impl pb::ActorSource {
    /// An original durable source position, never current sending authority.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.lsn == 0 || self.lsn > i64::MAX as u64 {
            return Err(invalid(
                "ActorSource.lsn",
                "outside positive persisted domain",
            ));
        }
        if self.shard.is_some_and(|shard| shard >= MAX_SHARD_COUNT) {
            return Err(invalid("ActorSource.shard", "outside shard domain"));
        }
        validate_source_branch(&self.branch)?;
        Ok(())
    }
}

/// Whether `branch` is a canonical original source-log namespace: non-empty,
/// at most 256 bytes and free of control bytes and of the `:`, `/` or `\`
/// separators that would alias another domain. This is the one rule the
/// committed [`pb::ActorSource`] envelope and every source-position consumer
/// share.
pub fn validate_source_branch(branch: &str) -> Result<(), DecodeError> {
    if branch.is_empty()
        || branch.len() > 256
        || branch
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b':' | b'/' | b'\\'))
    {
        return Err(invalid(
            "ActorSource.branch",
            "outside canonical source namespace",
        ));
    }
    Ok(())
}

fn outbound(
    m: &pb::OutboundMessage,
    what: &'static str,
    retained_allowed: bool,
) -> Result<(), DecodeError> {
    actor(m.to.as_ref(), what)?;
    message(m.msg.as_ref(), what, retained_allowed)
}

fn turn_record(m: &pb::TurnRecord) -> Result<(), DecodeError> {
    actor(m.actor.as_ref(), "TurnRecord.actor")?;
    causal(m.causal_key.as_ref(), "TurnRecord.causal_key")?;
    input(m.input.as_ref(), "TurnRecord.input")?;
    for e in &m.effects {
        effect(Some(e), "TurnRecord.effects")?;
    }
    for w in &m.writes {
        enum_value::<pb::StateOp>(w.op, "StateWrite.op")?;
        if w.op == pb::StateOp::Set as i32 {
            sealable(w.value.as_ref(), "StateWrite.value")?;
        }
    }
    for o in &m.messages {
        outbound(o, "TurnRecord.messages", false)?;
    }
    for o in &m.compensations {
        outbound(o, "TurnRecord.compensations", true)?;
    }
    for t in &m.timers {
        enum_value::<pb::TimerOpKind>(t.kind, "TimerOp.kind")?;
        if t.kind == pb::TimerOpKind::Schedule as i32 {
            message(t.msg.as_ref(), "TimerOp.msg", false)?;
        }
    }
    let outcome = some(m.outcome.as_ref(), "TurnRecord.outcome")?;
    enum_value::<pb::OutcomeKind>(outcome.kind, "Outcome.kind")?;
    match &outcome.output {
        Some(pb::outcome::Output::Reply(r)) => message(Some(r), "Outcome.reply", false)?,
        Some(pb::outcome::Output::Http(h)) => {
            headers(&h.headers)?;
            body(h.body.as_ref(), "Outcome.http.body")?;
        }
        Some(pb::outcome::Output::Accept(a)) => {
            headers(&a.headers)?;
            let sse = connection::input(m.input.as_ref())
                .is_some_and(|c| c.protocol == pb::ConnectionProtocol::Sse as i32);
            if sse && a.subprotocol_index.is_some() {
                return Err(invalid(
                    "ConnectionAccept.subprotocol_index",
                    "an SSE connection has no subprotocol",
                ));
            }
        }
        None => {}
    }
    for op in &m.connection_ops {
        connection_op(op)?;
    }
    for c in &m.sql_changes {
        sealable(c.changeset.as_ref(), "SqlChangeset.changeset")?;
    }
    for b in &m.blob_refs {
        enum_value::<pb::blob_ref_op::Kind>(b.kind, "BlobRefOp.kind")?;
    }
    Ok(())
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 15)] as char);
    }
    s
}

/// Parses lowercase or uppercase hex.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(bytes: &[u8]) -> Option<pb::Sealable> {
        Some(pb::Sealable::new_plain(None, bytes))
    }

    fn turn_record() -> pb::TurnRecord {
        pb::TurnRecord {
            execution_id: "e".into(),
            actor: Some(pb::ActorRef {
                kind: "counter".into(),
                key: "a".into(),
            }),
            causal_key: Some(pb::CausalKey {
                root: "r".into(),
                path: vec![],
            }),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Message(pb::MessageInput {
                    source: pb::MessageSource::Operator as i32,
                    msg: Some(pb::Message {
                        name: "inc".into(),
                        body: plain(b""),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }),
            writes: vec![pb::StateWrite {
                op: pb::StateOp::Set as i32,
                key: "n".into(),
                value: plain(b"1"),
            }],
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn enum_zero_and_unknown_are_invalid() {
        let mut t = turn_record();
        t.writes[0].op = 0;
        let err = Record::decode(kind::TURN_RECORD, &Record::TurnRecord(t).encode());
        assert!(matches!(err, Err(DecodeError::Invalid { .. })));

        let mut t = turn_record();
        t.writes[0].op = 99;
        let err = Record::decode(kind::TURN_RECORD, &Record::TurnRecord(t).encode());
        assert!(matches!(err, Err(DecodeError::Invalid { .. })));

        let mut t = turn_record();
        t.outcome = Some(pb::Outcome::default());
        let err = Record::decode(kind::TURN_RECORD, &Record::TurnRecord(t).encode());
        assert!(matches!(err, Err(DecodeError::Invalid { .. })));
    }

    #[test]
    fn missing_oneof_is_invalid() {
        let mut t = turn_record();
        t.input = Some(pb::Input { kind: None });
        let err = Record::decode(kind::TURN_RECORD, &Record::TurnRecord(t).encode());
        assert!(matches!(err, Err(DecodeError::Invalid { .. })));
    }

    #[test]
    fn unknown_kind_is_invalid() {
        assert!(matches!(
            Record::decode(0, &[]),
            Err(DecodeError::UnknownKind(0))
        ));
        assert!(matches!(
            Record::decode(18, &[]),
            Err(DecodeError::UnknownKind(18))
        ));
    }

    /// The envelope kind bytes are a persisted format, pinned here as a
    /// compatibility fixture would: the list a new kind is appended to.
    #[test]
    fn kind_bytes_are_unchanged() {
        assert_eq!(
            kind::ALL,
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 40, 45, 46, 50, 51, 52,
                53, 54
            ]
        );
    }

    /// The committed bytes of an M28 `EffectRecord` with `offset_us` (field
    /// 80) set decode, and the encoder still writes exactly them (I16).
    /// Fixture: `tests/fixtures/effect-record-v2.hex`, the v1 fixture plus
    /// field 80 = 250.
    #[test]
    fn effect_record_fixture_with_offset_us_round_trips() {
        use prost::Message as _;
        let bytes = unhex(include_str!("../tests/fixtures/effect-record-v2.hex").trim()).unwrap();
        let e = pb::EffectRecord::decode(bytes.as_slice()).unwrap();
        assert_eq!(
            (e.kind.as_str(), e.duration_us, e.offset_us),
            ("http.fetch", 1_500, 250)
        );
        assert_eq!(e.encode_to_vec(), bytes);
    }

    /// The committed bytes of an M28 `AuditEvent` decode, and the encoder
    /// still writes exactly them (I16). Fixture: `tests/fixtures/audit-event-v1.hex`.
    #[test]
    fn audit_event_fixture_decodes_and_requires_action_and_audit() {
        let bytes = unhex(include_str!("../tests/fixtures/audit-event-v1.hex").trim()).unwrap();
        let record = Record::decode(kind::AUDIT_EVENT, &bytes).unwrap();
        let Record::AuditEvent(e) = &record else {
            panic!("{record:?}")
        };
        assert_eq!((e.action.as_str(), e.target.as_str()), ("secret.set", "db"));
        assert_eq!(e.details.get("version").map(String::as_str), Some("2"));
        let audit = e.audit.as_ref().unwrap();
        assert_eq!(
            (audit.token_id.as_str(), audit.reason.as_str()),
            ("kronik", "rotate")
        );
        assert_eq!(record.encode(), bytes);

        let mut no_audit = e.clone();
        no_audit.audit = None;
        let mut no_action = e.clone();
        no_action.action.clear();
        for bad in [no_audit, no_action] {
            let err = Record::decode(kind::AUDIT_EVENT, &Record::AuditEvent(bad).encode());
            assert!(matches!(err, Err(DecodeError::Invalid { .. })), "{err:?}");
        }
    }

    /// A present sealable path, query or parameter value must hold a value,
    /// like a header or body (v0.1 re-review R4); absent ones are fine.
    #[test]
    fn the_sealable_request_line_is_validated() {
        let http = |path: Option<pb::Sealable>, param: Option<pb::Sealable>| {
            let mut t = turn_record();
            t.input = Some(pb::Input {
                kind: Some(pb::input::Kind::Http(pb::HttpInput {
                    method: "POST".into(),
                    body: Some(pb::Body {
                        value: Some(pb::body::Value::Inline(plain(b"").unwrap_or_default())),
                    }),
                    sealed_path: path,
                    params: vec![pb::Param {
                        name: "key".into(),
                        value: String::new(),
                        sealed_value: param,
                    }],
                    ..Default::default()
                })),
            });
            Record::decode(kind::TURN_RECORD, &Record::TurnRecord(t).encode())
        };
        let empty = Some(pb::Sealable {
            subject: Some("user:1".into()),
            value: None,
        });
        assert!(http(None, None).is_ok());
        assert!(http(plain(b"/notes/n1"), plain(b"n1")).is_ok());
        assert!(matches!(
            http(empty.clone(), None),
            Err(DecodeError::Invalid { .. })
        ));
        assert!(matches!(
            http(None, empty),
            Err(DecodeError::Invalid { .. })
        ));
    }

    /// A sealable path, query or parameter value leaves its plain field
    /// empty: erasure and reseal visit only the sealable, so a plain copy
    /// would outlive the subject's erasure (#1444).
    #[test]
    fn a_sealable_request_line_has_no_plain_copy() {
        let request = |path: &str, sealed_path, query: &str, sealed_query, value: &str, sealed| {
            pb::HttpInput {
                method: "GET".into(),
                path: path.into(),
                query: query.into(),
                params: vec![pb::Param {
                    name: "key".into(),
                    value: value.into(),
                    sealed_value: sealed,
                }],
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(plain(b"").unwrap_or_default())),
                }),
                sealed_path,
                sealed_query,
                ..Default::default()
            }
        };
        let decode = |h: pb::HttpInput| {
            let input = Some(pb::Input {
                kind: Some(pb::input::Kind::Http(h)),
            });
            let mut t = turn_record();
            t.input = input.clone();
            let begin = pb::TurnBegin {
                actor: t.actor.clone(),
                causal_key: t.causal_key.clone(),
                input,
                ..Default::default()
            };
            let a = Record::decode(kind::TURN_RECORD, &Record::TurnRecord(t).encode());
            let b = Record::decode(kind::TURN_BEGIN, &Record::TurnBegin(begin).encode());
            assert_eq!(a.is_ok(), b.is_ok(), "{a:?} {b:?}");
            a.map(|_| ())
        };
        let s = |v: &[u8]| Some(pb::Sealable::new_plain(Some("user:1".into()), v));
        let p = "/users/secret-token";
        for both in [
            request(p, s(p.as_bytes()), "", None, "", None),
            request("", None, "q=1", s(b"q=1"), "", None),
            request("", None, "", None, "v", s(b"v")),
        ] {
            assert!(
                matches!(decode(both), Err(DecodeError::Invalid { .. })),
                "a plain copy next to a sealable decoded"
            );
        }
        decode(request("", s(p.as_bytes()), "", s(b"q=1"), "", s(b"v"))).unwrap();
        decode(request(p, None, "q=1", None, "v", None)).unwrap();
        let old = unhex(include_str!("../tests/fixtures/http-input-v1.hex").trim()).unwrap();
        decode(<pb::HttpInput as prost::Message>::decode(old.as_slice()).unwrap()).unwrap();
    }
    /// A TurnRecord written before `duration_us` existed decodes with 0, and
    /// so does its release time (#1653); the encoder still writes exactly
    /// its bytes (I16). Fixture: `tests/fixtures/turn-record-v1.hex`.
    #[test]
    fn turn_records_from_before_duration_decode_with_zero() {
        let bytes = unhex(include_str!("../tests/fixtures/turn-record-v1.hex").trim()).unwrap();
        let Record::TurnRecord(t) = Record::decode(kind::TURN_RECORD, &bytes).unwrap() else {
            panic!("not a TurnRecord");
        };
        assert_eq!(t, turn_record());
        assert_eq!(t.duration_us, 0);
        assert_eq!(t.released_logical_time_ms, 0);
        assert_eq!(Record::TurnRecord(t).encode(), bytes);
    }

    fn guard_triggered() -> pb::GuardTriggered {
        let window = |from_lsn, to_lsn, from_time_ms, turns, failed| pb::GuardWindow {
            from_lsn,
            to_lsn,
            from_time_ms,
            to_time_ms: from_time_ms + 600_000,
            turns,
            failed,
            error_rate: failed as f64 / turns as f64,
            latency_p50_us: 1_200,
            latency_p99_us: 9_800,
        };
        pb::GuardTriggered {
            deployment_epoch: 7,
            deployment_lsn: 120,
            watch_id: "w-3k9x2a7b1c0d".into(),
            guard: "error-rate-up".into(),
            action: pb::GuardAction::Rollback as i32,
            outcome: pb::GuardOutcome::RolledBack as i32,
            before: Some(window(20, 119, 1_000, 40, 0)),
            after: Some(window(121, 180, 601_000, 20, 10)),
            observed_lsn: 181,
            rollback_epoch: 8,
            reason: "guard.after.error_rate > guard.before.error_rate + 0.05".into(),
            audit: Some(pb::Audit {
                token_id: "kronik".into(),
                reason: "watch w-3k9x2a7b1c0d".into(),
                wall_time_ms: 1_700_000_000_000,
            }),
        }
    }

    /// The first GuardTriggered format stays readable, and the encoder still
    /// writes exactly its bytes (I16).
    /// Fixture: `tests/fixtures/guard-triggered-v1.hex`.
    #[test]
    fn guard_triggered_v1_decodes() {
        let bytes = unhex(include_str!("../tests/fixtures/guard-triggered-v1.hex").trim()).unwrap();
        let record = Record::decode(kind::GUARD_TRIGGERED, &bytes).unwrap();
        assert_eq!(record, Record::GuardTriggered(guard_triggered()));
        assert_eq!(record.encode(), bytes);

        let mut g = guard_triggered();
        g.outcome = 0;
        let err = Record::decode(kind::GUARD_TRIGGERED, &Record::GuardTriggered(g).encode());
        assert!(matches!(err, Err(DecodeError::Invalid { .. })));
    }

    /// Decode is the check a restored log hits; init already refuses this range.
    #[test]
    fn cluster_shard_count_is_one_to_max() {
        let decode = |count| {
            Record::decode(
                kind::CLUSTER_META,
                &Record::ClusterMeta(pb::ClusterMeta {
                    change: Some(pb::cluster_meta::Change::Shards(pb::ClusterShards {
                        count,
                    })),
                })
                .encode(),
            )
        };
        for count in [1, MAX_SHARD_COUNT] {
            match decode(count) {
                Ok(Record::ClusterMeta(pb::ClusterMeta {
                    change: Some(pb::cluster_meta::Change::Shards(s)),
                })) if s.count == count => {}
                other => panic!("{count}: {other:?}"),
            }
        }
        for count in [0, MAX_SHARD_COUNT + 1, u32::MAX] {
            assert!(
                matches!(
                    decode(count),
                    Err(DecodeError::Invalid {
                        what: "ClusterMeta",
                        ..
                    })
                ),
                "{count}"
            );
        }
    }
}

#[cfg(test)]
mod successful_call_consumer_tests {
    use super::*;

    fn roundtrip(effect: &pb::EffectRecord) -> Result<Record, DecodeError> {
        let record = Record::EffectResult(pb::EffectResult {
            execution_id: "0".repeat(32),
            effect: Some(effect.clone()),
        });
        Record::decode(record.kind(), &record.encode())
    }

    #[test]
    fn legacy_success_needs_no_invented_callee_but_withheld_success_requires_qualified_source() {
        let mut effect = pb::EffectRecord {
            kind: "actor.call".into(),
            status: pb::EffectStatus::Ok as i32,
            fingerprint: vec![7; 32],
            grounding: pb::Grounding::Live as i32,
            ..Default::default()
        };
        assert!(effect.successful_call());
        assert!(roundtrip(&effect).is_ok());
        effect.status = pb::EffectStatus::HostRedactionFailure as i32;
        assert!(!effect.successful_call());
        assert!(roundtrip(&effect).is_ok());
        effect.observed_callee_status = Some(pb::EffectStatus::Ok as i32);
        assert!(!effect.successful_call());
        assert!(roundtrip(&effect).is_err());
        effect.callee_source = Some(pb::ActorSource {
            shard: Some(0),
            lsn: 7,
            branch: "main".into(),
        });
        assert!(effect.successful_call());
        let Record::EffectResult(decoded) = roundtrip(&effect).unwrap() else {
            unreachable!()
        };
        assert_eq!(
            decoded.effect.unwrap().callee_source.unwrap().shard,
            Some(0)
        );
        for status in [pb::EffectStatus::Rejected, pb::EffectStatus::Failed] {
            effect.observed_callee_status = Some(status as i32);
            assert!(!effect.successful_call());
            assert!(roundtrip(&effect).is_ok());
        }
        effect.observed_callee_status = None;
        assert!(roundtrip(&effect).is_err());
    }

    #[test]
    fn observed_callee_outcome_is_not_allowed_on_other_effects_or_nonwithheld_calls() {
        let mut effect = pb::EffectRecord {
            kind: "actor.call".into(),
            status: pb::EffectStatus::Ok as i32,
            callee_source: Some(pb::ActorSource {
                shard: None,
                lsn: 7,
                branch: "main".into(),
            }),
            observed_callee_status: Some(pb::EffectStatus::Ok as i32),
            ..Default::default()
        };
        assert!(roundtrip(&effect).is_err());
        effect.status = pb::EffectStatus::HostRedactionFailure as i32;
        effect.observed_callee_status = Some(pb::EffectStatus::NotFound as i32);
        assert!(!effect.successful_call());
        assert!(roundtrip(&effect).is_err());
        effect.observed_callee_status = Some(pb::EffectStatus::Ok as i32);
        effect.kind = "http.fetch".into();
        assert!(!effect.successful_call());
        assert!(roundtrip(&effect).is_err());
    }

    /// ADR 0124: a call whose callee committed but whose answer an erasure
    /// tombstoned is a standing call. A v0.5.0 record says so only in the
    /// error text (no new field); this release also records the observed
    /// `Ok`, and validation accepts exactly that pair.
    #[test]
    fn an_erased_committed_answer_is_a_successful_call() {
        let source = pb::ActorSource {
            shard: None,
            lsn: 11,
            branch: "main".into(),
        };
        let mut effect = pb::EffectRecord {
            kind: "actor.call".into(),
            status: pb::EffectStatus::Failed as i32,
            error: ERASED_CALL_ERROR.into(),
            callee_source: Some(source.clone()),
            grounding: pb::Grounding::Live as i32,
            ..Default::default()
        };
        assert!(effect.successful_call());
        assert!(roundtrip(&effect).is_ok(), "{:?}", roundtrip(&effect));
        effect.observed_callee_status = Some(pb::EffectStatus::Ok as i32);
        assert!(effect.successful_call());
        assert!(roundtrip(&effect).is_ok());
        effect.observed_callee_status = Some(pb::EffectStatus::Failed as i32);
        assert!(!effect.successful_call());
        assert!(roundtrip(&effect).is_err());
        effect.observed_callee_status = Some(pb::EffectStatus::Ok as i32);
        effect.error = "deliberate failure".into();
        assert!(!effect.successful_call());
        assert!(roundtrip(&effect).is_err());
        effect.error = ERASED_CALL_MESSAGE.into();
        assert!(effect.successful_call());
        assert!(roundtrip(&effect).is_ok());
        effect.callee_source = None;
        assert!(!effect.successful_call());
        assert!(roundtrip(&effect).is_err());
        effect.callee_source = Some(source);
        effect.status = pb::EffectStatus::Ok as i32;
        assert!(effect.successful_call());
        assert!(roundtrip(&effect).is_err());
    }
}

#[cfg(test)]
mod connection_tests {
    use super::*;

    const CONN: &str = "c-0123456789abcdef0123456789abcdef";

    fn plain(bytes: &[u8]) -> Option<pb::Sealable> {
        Some(pb::Sealable::new_plain(None, bytes))
    }

    fn text(t: &str) -> pb::Frame {
        pb::Frame {
            kind: pb::frame::Kind::Text as i32,
            data: plain(t.as_bytes()),
            ..Default::default()
        }
    }

    fn turn(input: pb::ConnectionInput) -> pb::TurnRecord {
        pb::TurnRecord {
            actor: Some(pb::ActorRef {
                kind: "room".into(),
                key: "a".into(),
            }),
            causal_key: Some(pb::CausalKey {
                root: "0123456789abcdef0123456789abcdef".into(),
                path: vec![],
            }),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Connection(input)),
            }),
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn frame_input(protocol: pb::ConnectionProtocol) -> pb::ConnectionInput {
        pb::ConnectionInput {
            connection: CONN.into(),
            protocol: protocol as i32,
            route: "/room/{key}/ws".into(),
            event: Some(pb::connection_input::Event::Frame(pb::ConnectionFrame {
                seq: 0,
                frame: Some(text("say hi")),
            })),
            ..Default::default()
        }
    }

    fn check(t: pb::TurnRecord) -> Result<Record, DecodeError> {
        Record::decode(kind::TURN_RECORD, &Record::TurnRecord(t).encode())
    }

    /// M24 §6.3: an enum value 0 or an unknown one, a bad id, a missing
    /// event and SSE frames are invalid.
    #[test]
    fn invalid_connection_inputs() {
        let ok = frame_input(pb::ConnectionProtocol::Websocket);
        assert!(check(turn(ok.clone())).is_ok());
        let cases: Vec<(&str, pb::ConnectionInput)> = vec![
            (
                "bad id",
                pb::ConnectionInput {
                    connection: "c-xyz".into(),
                    ..ok.clone()
                },
            ),
            (
                "protocol 0",
                pb::ConnectionInput {
                    protocol: 0,
                    ..ok.clone()
                },
            ),
            (
                "unknown protocol",
                pb::ConnectionInput {
                    protocol: 9,
                    ..ok.clone()
                },
            ),
            (
                "no event",
                pb::ConnectionInput {
                    event: None,
                    ..ok.clone()
                },
            ),
            ("sse frame", frame_input(pb::ConnectionProtocol::Sse)),
            (
                "frame kind 0",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Frame(pb::ConnectionFrame {
                        seq: 0,
                        frame: Some(pb::Frame {
                            kind: 0,
                            ..text("x")
                        }),
                    })),
                    ..ok.clone()
                },
            ),
            (
                "frame without data",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Frame(pb::ConnectionFrame {
                        seq: 0,
                        frame: Some(pb::Frame {
                            data: None,
                            ..text("x")
                        }),
                    })),
                    ..ok.clone()
                },
            ),
            (
                "frame missing",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Frame(pb::ConnectionFrame {
                        seq: 0,
                        frame: None,
                    })),
                    ..ok.clone()
                },
            ),
            (
                "open without request",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Open(
                        pb::ConnectionOpen::default(),
                    )),
                    ..ok.clone()
                },
            ),
            (
                "close cause 0",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Close(
                        pb::ConnectionClose::default(),
                    )),
                    ..ok.clone()
                },
            ),
            (
                "unknown close cause",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Close(pb::ConnectionClose {
                        cause: 99,
                        ..Default::default()
                    })),
                    ..ok.clone()
                },
            ),
            (
                "incoming event",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Frame(pb::ConnectionFrame {
                        seq: 0,
                        frame: Some(pb::Frame {
                            kind: pb::frame::Kind::Event as i32,
                            ..text("x")
                        }),
                    })),
                    ..ok.clone()
                },
            ),
            (
                "host close with a reason",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Close(pb::ConnectionClose {
                        cause: pb::CloseCause::PingTimeout as i32,
                        reason: plain(b"why"),
                        ..Default::default()
                    })),
                    ..ok.clone()
                },
            ),
            (
                "restart close with frames written",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Close(pb::ConnectionClose {
                        cause: pb::CloseCause::Restart as i32,
                        frames_written_known: true,
                        ..Default::default()
                    })),
                    ..ok.clone()
                },
            ),
            (
                "restart lsn on a client close",
                pb::ConnectionInput {
                    event: Some(pb::connection_input::Event::Close(pb::ConnectionClose {
                        cause: pb::CloseCause::Client as i32,
                        restart_after_lsn: 3,
                        ..Default::default()
                    })),
                    ..ok.clone()
                },
            ),
        ];
        for (what, input) in cases {
            assert!(
                matches!(check(turn(input)), Err(DecodeError::Invalid { .. })),
                "{what}"
            );
        }
        let open = pb::ConnectionInput {
            protocol: pb::ConnectionProtocol::Sse as i32,
            event: Some(pb::connection_input::Event::Open(pb::ConnectionOpen {
                request: Some(pb::HttpInput {
                    method: "GET".into(),
                    body: Some(pb::Body {
                        value: Some(pb::body::Value::Inline(plain(b"").unwrap())),
                    }),
                    ..Default::default()
                }),
            })),
            ..ok.clone()
        };
        assert!(check(turn(open)).is_ok());
        let close = pb::ConnectionInput {
            protocol: pb::ConnectionProtocol::Sse as i32,
            event: Some(pb::connection_input::Event::Close(pb::ConnectionClose {
                cause: pb::CloseCause::Restart as i32,
                code: 1012,
                restart_after_lsn: 7,
                ..Default::default()
            })),
            ..ok
        };
        assert!(check(turn(close)).is_ok());
    }

    #[test]
    fn invalid_connection_ops() {
        const OTHER: &str = "c-ffffffffffffffffffffffffffffffff";
        let base = turn(frame_input(pb::ConnectionProtocol::Websocket));
        let with = |op: pb::ConnectionOp| pb::TurnRecord {
            connection_ops: vec![op],
            ..base.clone()
        };
        let ids = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let send = |connections: &[&str], seqs: Vec<u64>, dropped: &[&str]| pb::ConnectionOp {
            connections: ids(connections),
            seqs,
            op: Some(pb::connection_op::Op::Send(text("x"))),
            dropped: ids(dropped),
        };
        let close = |connections: &[&str], seqs: Vec<u64>, dropped: &[&str]| pb::ConnectionOp {
            connections: ids(connections),
            seqs,
            op: Some(pb::connection_op::Op::Close(pb::ConnectionCloseRequest {
                code: 1000,
                reason: None,
            })),
            dropped: ids(dropped),
        };
        for op in [
            send(&[CONN], vec![0], &[]),
            send(&[CONN], vec![0], &[OTHER]),
            send(&[], vec![], &[OTHER]),
            close(&[CONN], vec![], &[]),
            close(&[], vec![], &[OTHER]),
        ] {
            assert!(check(with(op.clone())).is_ok(), "{op:?}");
        }
        for (what, op) in [
            (
                "no op",
                pb::ConnectionOp {
                    op: None,
                    ..send(&[CONN], vec![0], &[])
                },
            ),
            ("send without targets", send(&[], vec![], &[])),
            (
                "send with a seq missing",
                send(&[CONN, OTHER], vec![0], &[]),
            ),
            ("a seq for a dropped target", send(&[], vec![0], &[OTHER])),
            ("send to a bad id", send(&["x"], vec![0], &[])),
            ("a bad dropped id", send(&[CONN], vec![0], &["c-x"])),
            ("close with seqs", close(&[CONN], vec![1], &[])),
            (
                "send to one connection twice",
                send(&[CONN, CONN], vec![0, 1], &[]),
            ),
            ("live and dropped at once", send(&[CONN], vec![0], &[CONN])),
            ("dropped twice", send(&[], vec![], &[OTHER, OTHER])),
            ("close of two", close(&[CONN, OTHER], vec![], &[])),
            (
                "close of a live and a dropped",
                close(&[CONN], vec![], &[OTHER]),
            ),
            ("close of nothing", close(&[], vec![], &[])),
            (
                "send kind 0",
                pb::ConnectionOp {
                    op: Some(pb::connection_op::Op::Send(pb::Frame {
                        kind: 0,
                        ..text("x")
                    })),
                    ..send(&[CONN], vec![0], &[])
                },
            ),
        ] {
            assert!(
                matches!(check(with(op)), Err(DecodeError::Invalid { .. })),
                "{what}"
            );
        }
    }

    /// An accept's header values are sealables; a send-now names its
    /// connection target.
    #[test]
    fn accept_and_send_now() {
        let mut t = turn(frame_input(pb::ConnectionProtocol::Websocket));
        t.outcome = Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            output: Some(pb::outcome::Output::Accept(pb::ConnectionAccept {
                subprotocol_index: Some(0),
                headers: vec![pb::Header {
                    name: "x".into(),
                    value: plain(b"1"),
                }],
                subject: Some("user:1".into()),
            })),
            ..Default::default()
        });
        assert!(check(t.clone()).is_ok());
        let mut bad = t.clone();
        if let Some(pb::outcome::Output::Accept(a)) =
            bad.outcome.as_mut().and_then(|o| o.output.as_mut())
        {
            a.headers[0].value = None;
        }
        assert!(check(bad).is_err());
        let mut sse = t.clone();
        if let Some(pb::Input {
            kind: Some(pb::input::Kind::Connection(c)),
        }) = sse.input.as_mut()
        {
            c.protocol = pb::ConnectionProtocol::Sse as i32;
            c.event = Some(pb::connection_input::Event::Close(pb::ConnectionClose {
                cause: pb::CloseCause::Client as i32,
                ..Default::default()
            }));
        }
        assert!(check(sse.clone()).is_err());
        if let Some(pb::outcome::Output::Accept(a)) =
            sse.outcome.as_mut().and_then(|o| o.output.as_mut())
        {
            a.subprotocol_index = None;
        }
        assert!(check(sse).is_ok());
        let effect = |target: &str| pb::EffectRecord {
            ordinal: 0,
            kind: "connection.send-now".into(),
            status: pb::EffectStatus::Closed as i32,
            grounding: pb::Grounding::Live as i32,
            delivery: "unsafe".into(),
            target: target.into(),
            ..Default::default()
        };
        let mut good = t.clone();
        good.effects = vec![effect(&format!("connection:{CONN}"))];
        assert!(check(good).is_ok());
        let mut wrong = t.clone();
        wrong.effects = vec![effect("http:example.com")];
        assert!(check(wrong).is_err());
        let mut bad_id = t;
        bad_id.effects = vec![effect("connection:c-xyz")];
        assert!(check(bad_id).is_err());
    }
}
