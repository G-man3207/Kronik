//! Typed control state in `meta`: the current fleet state, installation
//! identity and authentication configuration, each with the LSN of the
//! audit event that set it, and the checks of login receipts and session
//! tombstones against the admitted authentication profile.

use kronik_core::ids::Lsn;
use kronik_proto::log::v1 as pb;
use prost::Message as _;
use rusqlite::{Connection, params};

use super::{StateDb, corrupt, decode};
use crate::StoreError;

fn control_position_key(kind: kronik_proto::control::ControlKind) -> &'static str {
    use kronik_proto::control::ControlKind;
    match kind {
        ControlKind::Fleet => "fleet.state.lsn",
        ControlKind::Installation => "installation.identity.lsn",
        ControlKind::Auth => "auth.config.lsn",
    }
}

fn current_control_state(
    conn: &Connection,
    kind: kronik_proto::control::ControlKind,
) -> Result<Option<(Lsn, pb::audit_event::Operation)>, StoreError> {
    use kronik_proto::control::ControlKind;
    use pb::audit_event::Operation;
    let (bytes, position): (Option<Vec<u8>>, Option<i64>) = conn.query_row(
        "SELECT (SELECT v FROM meta WHERE k=?1),(SELECT v FROM meta WHERE k=?2)",
        params![kind.action(), control_position_key(kind)],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    match (bytes, position) {
        (None, None) => Ok(None),
        (Some(bytes), Some(position)) if position > 0 => {
            let operation = match kind {
                ControlKind::Fleet => Operation::FleetState(decode(&bytes, "typed fleet state")?),
                ControlKind::Installation => {
                    Operation::InstallationIdentity(decode(&bytes, "typed installation identity")?)
                }
                ControlKind::Auth => {
                    Operation::AuthConfig(decode(&bytes, "typed auth configuration")?)
                }
            };
            operation
                .validate()
                .map_err(|error| corrupt(error.to_string()))?;
            Ok(Some((position as u64, operation)))
        }
        _ => Err(corrupt(
            "typed control state and its exact record position must be atomic",
        )),
    }
}

fn validate_native_session_revoked(
    conn: &Connection,
    session: &pb::AuthSessionRevoked,
) -> Result<(), StoreError> {
    kronik_proto::control::validate_auth_session_revoked(session)
        .map_err(|error| corrupt(error.to_string()))?;
    let Some(pb::auth_session_revoked::ConfigSource::NativeLsn(source)) =
        session.config_source.as_ref()
    else {
        return Err(corrupt(
            "metadata session tombstones require their metadata owner",
        ));
    };
    validate_native_auth_binding(
        conn,
        *source,
        &session.config_digest,
        &session.principal_hash,
        &session.token_name,
    )
}

fn validate_native_oidc_login(
    conn: &Connection,
    login: &pb::AuthOidcLogin,
) -> Result<(), StoreError> {
    kronik_proto::control::validate_auth_oidc_login(login)
        .map_err(|error| corrupt(error.to_string()))?;
    let Some(pb::auth_oidc_login::ConfigSource::NativeLsn(source)) = login.config_source.as_ref()
    else {
        return Err(corrupt(
            "metadata login receipts require their metadata owner",
        ));
    };
    validate_native_auth_binding(
        conn,
        *source,
        &login.config_digest,
        &login.principal_hash,
        &login.token_name,
    )
}

fn validate_native_auth_binding(
    conn: &Connection,
    source: Lsn,
    digest: &[u8],
    principal_hash: &[u8],
    token_name: &str,
) -> Result<(), StoreError> {
    use pb::audit_event::Operation;
    let Some((lsn, Operation::AuthConfig(profile))) =
        current_control_state(conn, kronik_proto::control::ControlKind::Auth)?
    else {
        return Err(corrupt(
            "session history requires its admitted authentication profile",
        ));
    };
    if source != lsn
        || !profile.enabled
        || digest != profile.digest
        || !profile.bindings.iter().any(|binding| {
            binding.principal_hash == principal_hash && binding.token_name == token_name
        })
    {
        return Err(corrupt(
            "session history differs from its admitted authentication binding",
        ));
    }
    Ok(())
}

pub(super) fn apply_control_operation(
    tx: &Connection,
    lsn: Lsn,
    event: &pb::AuditEvent,
) -> Result<(), StoreError> {
    use pb::audit_event::Operation;
    kronik_proto::control::validate_event(event).map_err(|e| corrupt(e.to_string()))?;
    let operation = event
        .operation
        .as_ref()
        .ok_or_else(|| corrupt("missing typed control operation"))?;
    match operation {
        Operation::AuthOidcLogin(login) => return validate_native_oidc_login(tx, login),
        Operation::AuthSessionRevoked(session) => {
            return validate_native_session_revoked(tx, session);
        }
        _ => {}
    }
    let kind = operation
        .kind()
        .ok_or_else(|| corrupt("session tombstones require their dedicated materializer"))?;
    let previous = current_control_state(tx, kind)?.map(|(_, operation)| operation);
    operation
        .validate_transition(previous.as_ref())
        .map_err(|e| corrupt(e.to_string()))?;
    if let Operation::FleetState(state) = operation {
        let identity = current_control_state(tx, kronik_proto::control::ControlKind::Installation)?
            .ok_or_else(|| corrupt("fleet state requires durable installation identity"))?;
        if !matches!(identity.1, Operation::InstallationIdentity(identity) if identity.installation == state.installation)
        {
            return Err(corrupt("fleet installation identity cannot change"));
        }
    }
    let bytes = match operation {
        Operation::FleetState(state) => state.encode_to_vec(),
        Operation::InstallationIdentity(identity) => identity.encode_to_vec(),
        Operation::AuthConfig(config) => config.encode_to_vec(),
        Operation::AuthSessionRevoked(_) | Operation::AuthOidcLogin(_) => {
            return Err(corrupt("session operations have no current control state"));
        }
    };
    tx.execute(
        "INSERT INTO meta(k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        params![operation.action(), bytes],
    )?;
    let position = i64::try_from(lsn)
        .ok()
        .filter(|position| *position > 0)
        .ok_or_else(|| corrupt("control record position is outside the SQLite domain"))?;
    tx.execute(
        "INSERT INTO meta(k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        params![control_position_key(kind), position],
    )?;
    Ok(())
}

impl StateDb {
    /// Latest typed fleet authority. Protobuf BLOBs share the snapshotted `meta`.
    pub fn fleet_state(&self) -> Result<Option<pb::FleetState>, StoreError> {
        match self.control_state(kronik_proto::control::ControlKind::Fleet)? {
            Some((_, pb::audit_event::Operation::FleetState(state))) => Ok(Some(state)),
            None => Ok(None),
            _ => Err(corrupt("fleet control family mismatch")),
        }
    }

    /// The same native self-session validation used by durable apply.
    pub fn validate_auth_session_revoked(
        &self,
        session: &pb::AuthSessionRevoked,
    ) -> Result<(), StoreError> {
        validate_native_session_revoked(&self.conn, session)
    }

    /// Current state of the incoming typed family, for the shared transition check.
    pub fn control_operation(
        &self,
        incoming: &pb::audit_event::Operation,
    ) -> Result<Option<pb::audit_event::Operation>, StoreError> {
        let kind = incoming
            .kind()
            .ok_or_else(|| corrupt("session tombstones are not a current control family"))?;
        Ok(self.control_state(kind)?.map(|(_, operation)| operation))
    }

    /// The last record in this family, never the unrelated current applied LSN.
    pub fn control_state(
        &self,
        kind: kronik_proto::control::ControlKind,
    ) -> Result<Option<(Lsn, pb::audit_event::Operation)>, StoreError> {
        current_control_state(&self.conn, kind)
    }

    /// Native login history is bound to its exact admitted authentication profile.
    pub fn validate_auth_oidc_login(&self, login: &pb::AuthOidcLogin) -> Result<(), StoreError> {
        validate_native_oidc_login(&self.conn, login)
    }
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
