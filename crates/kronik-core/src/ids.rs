//! Identifiers: actor references, code hashes, turn ids and random ids.

use std::fmt;

use crate::env::{EntropyError, Env};

/// A log sequence number. LSNs start at 1 and increase by 1 per record.
pub type Lsn = u64;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourcePos {
    Actor { shard: Option<u32>, lsn: Lsn },
    Metadata { index: u64 },
}

pub use kronik_proto::{hex, unhex};

/// Why an actor reference is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ActorRefError {
    #[error("actor kind {0:?} must match [a-z][a-z0-9-]{{0,62}}")]
    Kind(String),
    #[error("actor key {0:?} must be 1-256 bytes without '/', whitespace or control characters")]
    Key(String),
    #[error("actor reference {0:?} must be kind/key")]
    Format(String),
}

/// `kind/key`, for example `billing/acme`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActorRef {
    pub kind: String,
    pub key: String,
}

/// Whether `kind` is a valid actor kind name.
pub fn valid_kind(kind: &str) -> bool {
    let b = kind.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Whether `key` is a valid actor key.
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 256
        && key
            .chars()
            .all(|c| c != '/' && !c.is_whitespace() && !c.is_control())
}

impl ActorRef {
    pub fn new(kind: impl Into<String>, key: impl Into<String>) -> Result<ActorRef, ActorRefError> {
        let (kind, key) = (kind.into(), key.into());
        if !valid_kind(&kind) {
            return Err(ActorRefError::Kind(kind));
        }
        if !valid_key(&key) {
            return Err(ActorRefError::Key(key));
        }
        Ok(ActorRef { kind, key })
    }

    /// Parses `kind/key`.
    pub fn parse(s: &str) -> Result<ActorRef, ActorRefError> {
        let (kind, key) = s
            .split_once('/')
            .ok_or_else(|| ActorRefError::Format(s.to_owned()))?;
        ActorRef::new(kind, key)
    }

    pub fn to_pb(&self) -> kronik_proto::log::v1::ActorRef {
        kronik_proto::log::v1::ActorRef {
            kind: self.kind.clone(),
            key: self.key.clone(),
        }
    }

    /// From a validated record (the log validated it is non-empty).
    pub fn from_pb(a: &kronik_proto::log::v1::ActorRef) -> ActorRef {
        ActorRef {
            kind: a.kind.clone(),
            key: a.key.clone(),
        }
    }
}

impl fmt::Display for ActorRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.kind, self.key)
    }
}

/// BLAKE3 of a component's bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CodeHash(pub [u8; 32]);

impl CodeHash {
    pub fn of(bytes: &[u8]) -> CodeHash {
        CodeHash(*blake3::hash(bytes).as_bytes())
    }

    pub fn from_slice(bytes: &[u8]) -> Option<CodeHash> {
        Some(CodeHash(bytes.try_into().ok()?))
    }

    /// 64 hex characters, used in file names.
    pub fn hex(&self) -> String {
        hex(&self.0)
    }

    /// `b3:` + 12 hex characters, for humans.
    pub fn short(&self) -> String {
        format!("b3:{}", &self.hex()[..12])
    }
}

impl fmt::Debug for CodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.short())
    }
}

/// `<branch>:<lsn>` of a turn record on a single node or on a cluster's
/// shard 0, `<branch>:<shard>:<lsn>` on a cluster's shard above 0 (M16).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TurnId {
    pub branch: String,
    pub shard: u32,
    pub lsn: Lsn,
}

impl TurnId {
    /// A turn of shard 0, the only shard of a single node.
    pub fn new(branch: impl Into<String>, lsn: Lsn) -> TurnId {
        TurnId {
            branch: branch.into(),
            shard: 0,
            lsn,
        }
    }

    pub fn on(branch: impl Into<String>, shard: u32, lsn: Lsn) -> TurnId {
        TurnId {
            branch: branch.into(),
            shard,
            lsn,
        }
    }

    pub fn parse(s: &str) -> Option<TurnId> {
        let (head, lsn) = s.rsplit_once(':')?;
        let lsn = lsn.parse().ok()?;
        // Branch names have no ':' (`[a-z][a-z0-9-]*`), so a second one
        // separates the shard.
        let (branch, shard) = match head.split_once(':') {
            Some((branch, shard)) => (branch, shard.parse().ok()?),
            None => (head, 0),
        };
        if branch.is_empty() {
            return None;
        }
        Some(TurnId::on(branch, shard, lsn))
    }
}

impl fmt::Display for TurnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.shard == 0 {
            write!(f, "{}:{}", self.branch, self.lsn)
        } else {
            write!(f, "{}:{}:{}", self.branch, self.shard, self.lsn)
        }
    }
}

/// The shard of `actor` in a cluster of `shards` shards (M16): the first 8
/// bytes of BLAKE3(`kind/key`), little endian, modulo `shards`.
pub fn shard_of(actor: &ActorRef, shards: u32) -> u32 {
    if shards <= 1 {
        return 0;
    }
    let h = blake3::hash(format!("{}/{}", actor.kind, actor.key).as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&h.as_bytes()[..8]);
    (u64::from_le_bytes(first) % u64::from(shards)) as u32
}

/// 16 bytes from the entropy source as 32 hex characters (root ids,
/// execution ids).
pub fn random_id(env: &Env) -> Result<String, EntropyError> {
    Ok(hex(&env.random_bytes::<16>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_ids_name_their_shard_above_0() {
        let old = TurnId::parse("main:20").unwrap();
        assert_eq!(old, TurnId::new("main", 20));
        assert_eq!(old.to_string(), "main:20");
        let sharded = TurnId::parse("main:7:20").unwrap();
        assert_eq!(sharded, TurnId::on("main", 7, 20));
        assert_eq!(sharded.to_string(), "main:7:20");
        assert_eq!(TurnId::on("main", 0, 3).to_string(), "main:3");
        assert_eq!(TurnId::parse("main:0:3"), Some(TurnId::new("main", 3)));
        for bad in ["main", ":3", "main:x:3", "main:1:2:3", "main:-1:3"] {
            assert_eq!(TurnId::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn shards_are_stable_and_spread() {
        let a = ActorRef::parse("counter/a").unwrap();
        assert_eq!(shard_of(&a, 1), 0);
        assert_eq!(shard_of(&a, 256), shard_of(&a, 256));
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..2000 {
            let s = shard_of(&ActorRef::parse(&format!("counter/k{i}")).unwrap(), 16);
            assert!(s < 16);
            seen.insert(s);
        }
        assert_eq!(seen.len(), 16);
    }

    #[test]
    fn actor_ref_validation() {
        assert!(ActorRef::parse("billing/acme").is_ok());
        assert!(ActorRef::parse("billing/a/b").is_err());
        assert!(ActorRef::parse("Billing/a").is_err());
        assert!(ActorRef::parse("billing/").is_err());
        assert!(ActorRef::parse("billing").is_err());
        assert!(ActorRef::parse("b/a b").is_err());
    }

    #[test]
    fn hex_roundtrip_and_turn_id() {
        assert_eq!(
            unhex(&hex(&[0, 1, 0xab, 0xff])).unwrap(),
            vec![0, 1, 0xab, 0xff]
        );
        let t = TurnId::parse("main:42").unwrap();
        assert_eq!(t.to_string(), "main:42");
        assert!(TurnId::parse("main:x").is_none());
    }

    #[test]
    fn hex_is_two_lowercase_digits_per_byte() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x00, 0x0a, 0x10, 0xfe, 0xff]), "000a10feff");
        for byte in 0..=255u8 {
            assert_eq!(hex(&[byte]), format!("{byte:02x}"));
        }
    }
}
