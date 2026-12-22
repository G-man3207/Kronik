//! Adapters from the store to the runtime's host traits, shared by the
//! node and by replay (kronik-fork).

use std::sync::{Arc, Mutex};

use kronik_core::ids::ActorRef;
use kronik_core::sync::lock;
use kronik_privacy::sealer::Opened;
use kronik_proto::log::v1 as pb;
use kronik_runtime::{
    ConnectionView, SqlError, SqlHost, SqlHostError, SqlRows, SqlValue, StateView,
};
use kronik_store::Store;
use kronik_store::sql::{self, SqlActor, TurnOpts, TurnSql};
use rusqlite::types::Value;

/// The actor's committed key-value state. The actor runs one turn at a time
/// and the previous turn is applied before the next starts, so reading
/// `state.db` during the turn sees exactly the state at turn start.
pub struct KvView {
    pub store: Arc<Store>,
    pub actor: ActorRef,
    pub sealer: Arc<kronik_privacy::sealer::Sealer>,
}

impl StateView for KvView {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let value = self
            .store
            .db()
            .kv_get_for_guest(&self.actor.kind, &self.actor.key, key)
            .map_err(|e| e.to_string())?;
        let value = match value {
            None => return Ok(None),
            // Off mode's case: the stored bytes, moved, as before M8.
            Some(pb::Sealable {
                value: Some(pb::sealable::Value::Plain(v)),
                ..
            }) => return Ok(Some(v)),
            Some(value) => value,
        };
        // The guest reads plaintext; an erased value reads as absent
        // (docs/design/m8-privacy.md §5).
        match self.sealer.open(&value) {
            Opened::Value(v) => Ok(Some(v.into_owned())),
            Opened::Erased { .. } => Ok(None),
            Opened::Unreadable { why, .. } => {
                Err(format!("state value {key:?} cannot be unsealed: {why}"))
            }
        }
    }

    fn keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        self.store
            .db()
            .kv_keys(
                &self.actor.kind,
                &self.actor.key,
                prefix,
                kronik_runtime::MAX_STATE_KEYS,
                kronik_runtime::MAX_STATE_KEY_BYTES,
            )
            .map_err(|e| e.to_string())
    }

    fn timer_pending(&self, id: u64) -> Result<bool, String> {
        self.store
            .db()
            .timer_pending(&self.actor.kind, &self.actor.key, id)
            .map_err(|e| e.to_string())
    }

    fn connection(&self, id: &str) -> Result<Option<ConnectionView>, String> {
        connection_view(&self.store, &self.actor, id)
    }
}

/// A connection's row as `actor`'s turn sees it (M24): the node's and a
/// fork's state views share it.
pub fn connection_view(
    store: &Store,
    actor: &ActorRef,
    id: &str,
) -> Result<Option<ConnectionView>, String> {
    let row = store.db().connection(id).map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(None);
    };
    let protocol = pb::ConnectionProtocol::try_from(row.protocol)
        .ok()
        .filter(|p| *p != pb::ConnectionProtocol::Unspecified)
        .ok_or_else(|| {
            format!(
                "STORAGE_CORRUPT: connection {id} has protocol {}",
                row.protocol
            )
        })?;
    Ok(Some(ConnectionView {
        owner_is_self: row.actor == *actor,
        protocol,
        next_seq: row.next_seq,
        closing: !row.open(),
    }))
}

/// The actor's SQL database for one turn, opened and begun on first use.
pub struct SqlTurn {
    store: Arc<Store>,
    name: String,
    opts: TurnOpts,
    db: Option<sql::SqlLease>,
}

impl SqlTurn {
    pub fn new(store: Arc<Store>, actor: &ActorRef, opts: TurnOpts) -> SqlTurn {
        SqlTurn {
            store,
            name: actor.to_string(),
            opts,
            db: None,
        }
    }

    fn begin(&mut self) -> Result<&sql::SqlLease, SqlHostError> {
        let slot = match &mut self.db {
            Some(db) => return Ok(db),
            slot @ None => slot,
        };
        let db = self
            .store
            .sql
            .get(&self.name)
            .map_err(|e| SqlHostError::Host(format!("open SQL of {}: {e}", self.name)))?;
        lock(&db)
            .begin_turn(&self.opts)
            .map_err(|e| SqlHostError::Host(format!("begin SQL turn of {}: {e}", self.name)))?;
        Ok(slot.insert(db))
    }

    /// Whether the turn has used its SQL database.
    pub fn used(&self) -> bool {
        self.db.is_some()
    }

    /// Ends the turn's SQL: the changes when `commit`, nothing otherwise.
    /// Values of `secrets` the turn wrote are scrubbed first. The first write
    /// that sees a secret value also scans that actor's cells once (ADR 0158).
    /// `Ok(None)` when the turn never used SQL. An error fails the turn.
    pub fn end<N: AsRef<str>, V: AsRef<[u8]>>(
        &mut self,
        commit: bool,
        secrets: &[(N, V)],
    ) -> Result<Option<TurnSql>, String> {
        let Some(db) = self.db.take() else {
            return Ok(None);
        };
        let mut g = lock(&db);
        if commit
            && !secrets.is_empty()
            && let Err(error) = g.scrub(secrets)
        {
            // Scrub reads the changeset before capture. If that read fails,
            // close the savepoint before the next turn uses this connection.
            g.end_turn(false)?;
            return Err(error);
        }
        g.end_turn(commit).map(Some)
    }
}

/// The handle given to the runtime; the scheduler keeps the other `Arc`.
pub struct SqlHandle(pub Arc<Mutex<SqlTurn>>);

fn to_value(v: SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(i) => Value::Integer(i),
        SqlValue::Real(r) => Value::Real(r),
        SqlValue::Text(t) => Value::Text(t),
        SqlValue::Blob(b) => Value::Blob(b),
    }
}

fn from_value(v: Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Integer(i) => SqlValue::Integer(i),
        Value::Real(r) => SqlValue::Real(r),
        Value::Text(t) => SqlValue::Text(t),
        Value::Blob(b) => SqlValue::Blob(b),
    }
}

fn map_err(e: sql::SqlError) -> Result<SqlError, SqlHostError> {
    Ok(match e {
        sql::SqlError::Syntax(m) => SqlError::Syntax(m),
        sql::SqlError::Constraint(m) => SqlError::Constraint(m),
        sql::SqlError::Denied(m) => SqlError::Denied(m),
        sql::SqlError::TooLarge => SqlError::TooLarge,
        sql::SqlError::FuelExhausted => return Err(SqlHostError::FuelExhausted),
    })
}

impl SqlHandle {
    fn with<T>(
        &mut self,
        subject: Option<&str>,
        f: impl FnOnce(&mut SqlActor) -> sql::SqlResult<T>,
    ) -> Result<Result<T, SqlError>, SqlHostError> {
        let mut turn = lock(&self.0);
        let mut g = lock(turn.begin()?);
        g.set_subject(subject);
        match f(&mut g) {
            Ok(v) => Ok(Ok(v)),
            Err(e) => map_err(e).map(Err),
        }
    }
}

impl SqlHost for SqlHandle {
    fn query(
        &mut self,
        statement: &str,
        params: Vec<SqlValue>,
        subject: Option<&str>,
    ) -> Result<Result<SqlRows, SqlError>, SqlHostError> {
        let params: Vec<Value> = params.into_iter().map(to_value).collect();
        Ok(self
            .with(subject, |db| db.query(statement, &params))?
            .map(|rows| SqlRows {
                columns: rows.columns,
                values: rows
                    .values
                    .into_iter()
                    .map(|r| r.into_iter().map(from_value).collect())
                    .collect(),
            }))
    }

    fn execute(
        &mut self,
        statement: &str,
        params: Vec<SqlValue>,
        subject: Option<&str>,
    ) -> Result<Result<u64, SqlError>, SqlHostError> {
        let params: Vec<Value> = params.into_iter().map(to_value).collect();
        self.with(subject, |db| db.execute(statement, &params))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scrub_error_discards_the_open_sql_turn() {
        let opts = TurnOpts {
            seed: [0; 32],
            time_ms: 0,
            default_subject: None,
            migrate: true,
            sql_budget: 1_000_000,
            max_bytes: 0,
        };
        let actor = ActorRef::parse("notes/n").unwrap();
        let mut turn = SqlTurn::new(Store::memory().unwrap(), &actor, opts);
        let db = turn.begin().unwrap().clone();
        let before = lock(&db).canonical_hash().unwrap();
        // Make scrub fail deterministically: the replacement breaks CHECK.
        lock(&db)
            .execute(
                "CREATE TABLE notes (body TEXT CHECK(length(body) = 5))",
                &[],
            )
            .unwrap();
        lock(&db)
            .execute("INSERT INTO notes VALUES ('value')", &[])
            .unwrap();
        let err = turn.end(true, &[("token", b"value")]).unwrap_err();
        assert!(err.contains("CHECK"), "{err}");
        let db = lock(&db);
        assert!(db.conn.is_autocommit());
        assert_eq!(db.canonical_hash().unwrap(), before);
    }
}
