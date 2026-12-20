//! The secret catalogue in `state.db`: the durable versions of each secret
//! (`secret_versions`), the allocator highwater (`secret_highwater`), the
//! global format fence (`secret_format`) and the link barriers
//! (`secret_links`, `secret_link_history`). The applier checks and writes
//! them in the transaction of each `SecretVersion` and `SecretLink` record.

use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;
use rusqlite::{Connection, OptionalExtension, params};

use super::{StateDb, corrupt, i};
use crate::StoreError;

fn secret_version_decode(bytes: &[u8]) -> Result<pb::SecretVersion, StoreError> {
    match Record::decode(kronik_proto::kind::SECRET_VERSION, bytes)
        .map_err(|e| corrupt(format!("secret version in state.db: {e}")))?
    {
        Record::SecretVersion(m) => Ok(m),
        _ => Err(corrupt("secret version decoder returned another kind")),
    }
}

fn secret_link_decode(bytes: &[u8]) -> Result<pb::SecretLink, StoreError> {
    match Record::decode(kronik_proto::kind::SECRET_LINK, bytes)
        .map_err(|e| corrupt(format!("secret link in state.db: {e}")))?
    {
        Record::SecretLink(m) => Ok(m),
        _ => Err(corrupt("secret link decoder returned another kind")),
    }
}

fn secret_format_floor(conn: &Connection) -> Result<Option<u64>, StoreError> {
    let floor: Option<i64> = conn
        .query_row("SELECT floor FROM secret_format WHERE id = 1", [], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(floor.map(|v| v as u64))
}

fn secret_highwater(conn: &Connection, name: &str) -> Result<u64, StoreError> {
    let own: Option<i64> = conn
        .prepare_cached("SELECT version FROM secret_highwater WHERE name = ?1")?
        .query_row([name], |r| r.get(0))
        .optional()?;
    Ok(own
        .map_or(0, |v| v as u64)
        .max(secret_format_floor(conn)?.unwrap_or(0)))
}

fn secret_link(conn: &Connection, name: &str) -> Result<Option<pb::SecretLink>, StoreError> {
    let bytes: Option<Vec<u8>> = conn
        .prepare_cached("SELECT record FROM secret_links WHERE name = ?1")?
        .query_row([name], |r| r.get(0))
        .optional()?;
    bytes.map(|b| secret_link_decode(&b)).transpose()
}

fn same_secret_identity(a: &pb::SecretVersion, b: &pb::SecretVersion) -> bool {
    a.name == b.name
        && a.version == b.version
        && a.version_hash == b.version_hash
        && a.backend == b.backend
        && a.source_version == b.source_version
        && a.deleted == b.deleted
        && a.r#ref == b.r#ref
        && a.binding == b.binding
        && a.link_generation == b.link_generation
        && a.canonical_ref == b.canonical_ref
        && a.hash_revision == b.hash_revision
        && a.audit == b.audit
}

fn check_secret_link(conn: &Connection, m: &pb::SecretVersion) -> Result<(), StoreError> {
    let bytes: Option<Vec<u8>> = conn
        .prepare_cached(
            "SELECT record FROM secret_link_history WHERE name = ?1 AND generation = ?2",
        )?
        .query_row(params![m.name, i(m.link_generation)], |r| r.get(0))
        .optional()?;
    let link = bytes.map(|b| secret_link_decode(&b)).transpose()?;
    let matches = if m.backend == "file" {
        m.link_generation == 0 || link.as_ref().is_some_and(|l| l.backend.is_empty())
    } else {
        link.as_ref().is_some_and(|l| {
            l.backend == m.backend
                && l.binding == m.binding
                && l.r#ref == m.r#ref
                && l.canonical_ref == m.canonical_ref
                && l.generation == m.link_generation
        })
    };
    if !matches {
        return Err(corrupt(
            "secret version does not match its historical link barrier",
        ));
    }
    Ok(())
}

/// Whether the record changed the catalogue: `false` when it holds it.
pub(super) fn apply_secret_version(
    conn: &Connection,
    m: &pb::SecretVersion,
) -> Result<bool, StoreError> {
    use pb::secret_version::Phase;
    if m.phase == Phase::Fence as i32 {
        let old: Option<Vec<u8>> = conn
            .query_row("SELECT record FROM secret_format WHERE id = 1", [], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(old) = old {
            if secret_version_decode(&old)? != *m {
                return Err(corrupt("secret format fence changed"));
            }
            return Ok(false);
        }
        if m.version == 0 {
            let exists: bool =
                conn.query_row("SELECT EXISTS(SELECT 1 FROM secret_versions)", [], |r| {
                    r.get(0)
                })?;
            if exists {
                return Err(corrupt("fresh secret fence over existing versions"));
            }
        }
        conn.execute(
            "INSERT INTO secret_format VALUES (1, ?1, ?2)",
            params![i(m.version), m.encode_to_vec()],
        )?;
        return Ok(true);
    }
    let old: Option<Vec<u8>> = conn
        .prepare_cached("SELECT record FROM secret_versions WHERE name = ?1 AND version = ?2")?
        .query_row(params![m.name, i(m.version)], |r| r.get(0))
        .optional()?;
    if let Some(old) = old {
        let old = secret_version_decode(&old)?;
        if old == *m {
            return Ok(false);
        }
        if !same_secret_identity(&old, m)
            || old.phase != Phase::Reserved as i32
            || !matches!(Phase::try_from(m.phase), Ok(Phase::Active | Phase::Failed))
        {
            return Err(corrupt(
                "secret version identity mismatch or phase regression",
            ));
        }
        if m.phase == Phase::Active as i32 {
            check_secret_link(conn, m)?;
        }
        conn.prepare_cached(
            "UPDATE secret_versions SET phase = ?3, record = ?4 WHERE name = ?1 AND version = ?2",
        )?
        .execute(params![m.name, i(m.version), m.phase, m.encode_to_vec()])?;
        return Ok(true);
    }
    let legacy_import = m.phase == Phase::Active as i32
        && m.backend == "file"
        && m.version <= kronik_proto::secret::LEGACY_SECRET_VERSION_MAX
        && m.link_generation == 0
        && m.source_version.parse::<u64>().ok() == Some(m.version)
        && m.audit.as_ref().is_some_and(|a| a.token_id == "system");
    if !legacy_import {
        if m.phase != Phase::Reserved as i32
            || secret_format_floor(conn)?.is_none()
            || m.version <= secret_highwater(conn, &m.name)?
        {
            return Err(corrupt("secret version lacks a new durable reservation"));
        }
        check_secret_link(conn, m)?;
    }
    conn.prepare_cached(
        "INSERT INTO secret_versions (name, version, phase, record) VALUES (?1, ?2, ?3, ?4)",
    )?
    .execute(params![m.name, i(m.version), m.phase, m.encode_to_vec()])?;
    conn.prepare_cached(
        "INSERT INTO secret_highwater (name, version) VALUES (?1, ?2) \
         ON CONFLICT(name) DO UPDATE SET version = max(version, excluded.version)",
    )?
    .execute(params![m.name, i(m.version)])?;
    Ok(true)
}

pub(super) fn apply_secret_link(
    conn: &Connection,
    m: &pb::SecretLink,
    epoch: u64,
) -> Result<bool, StoreError> {
    if secret_format_floor(conn)?.is_none() {
        return Err(corrupt(
            "secret link precedes durable format initialization",
        ));
    }
    if let Some(old) = secret_link(conn, &m.name)? {
        if old == *m {
            return Ok(false);
        }
        if m.generation <= old.generation || m.epoch <= old.epoch {
            return Err(corrupt("secret link generation or epoch regressed"));
        }
    }
    if m.epoch <= epoch {
        return Err(corrupt(
            "secret link did not advance the configuration epoch",
        ));
    }
    let bytes = m.encode_to_vec();
    conn.prepare_cached(
        "INSERT INTO secret_link_history (name, generation, epoch, record) VALUES (?1, ?2, ?3, ?4)",
    )?
    .execute(params![m.name, i(m.generation), i(m.epoch), bytes])?;
    conn.prepare_cached(
        "INSERT INTO secret_links (name, generation, epoch, record) VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT(name) DO UPDATE SET generation = excluded.generation, \
         epoch = excluded.epoch, record = excluded.record",
    )?
    .execute(params![m.name, i(m.generation), i(m.epoch), bytes])?;
    Ok(true)
}

impl StateDb {
    /// Whether the database has the version ledger: a snapshot from before
    /// v0.4 has none.
    pub fn has_secret_ledger(&self) -> Result<bool, StoreError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'secret_versions')",
            [],
            |r| r.get(0),
        )?)
    }

    /// Latest phase of every durable version, including pending/failed intents.
    /// FENCE is a global nonvalue and is returned only by `secret_format_floor`.
    pub fn secret_versions(
        &self,
        name: Option<&str>,
    ) -> Result<Vec<pb::SecretVersion>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT record FROM secret_versions WHERE (?1 IS NULL OR name = ?1) ORDER BY name, version",
        )?;
        let rows = st.query_map([name], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|row| secret_version_decode(&row?)).collect()
    }

    /// Consumed allocator highwater, including the explicit global format floor.
    pub fn secret_highwater(&self, name: &str) -> Result<u64, StoreError> {
        secret_highwater(&self.conn, name)
    }

    /// No format record is distinct from a fresh-format floor of zero.
    pub fn secret_format_floor(&self) -> Result<Option<u64>, StoreError> {
        secret_format_floor(&self.conn)
    }

    /// Current link/unlink barrier of each name. Exact historical generations
    /// remain in `secret_link_history` and the ordinary `config_records` stream.
    pub fn secret_links(&self) -> Result<Vec<pb::SecretLink>, StoreError> {
        let mut st = self
            .conn
            .prepare_cached("SELECT record FROM secret_links ORDER BY name")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|row| secret_link_decode(&row?)).collect()
    }

    pub fn secret_link(&self, name: &str) -> Result<Option<pb::SecretLink>, StoreError> {
        secret_link(&self.conn, name)
    }
}
