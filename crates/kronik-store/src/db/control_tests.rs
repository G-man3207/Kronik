use super::*;
use crate::committed;
use crate::db::StateDb;
use kronik_proto::Record;
use rusqlite::Connection;

#[test]
fn login_receipt_preserves_profile_and_rejects_stale_or_foreign_bindings_atomically() {
    use kronik_proto::control::{
        AUTH_CONFIG_VERSION, AUTH_FLOW_TTL_MS, AUTH_SESSION_TTL_MS, ControlKind,
    };
    use pb::audit_event::Operation;
    let mut profile = pb::AuthConfig {
        version: AUTH_CONFIG_VERSION,
        enabled: true,
        issuer: "https://issuer.example".into(),
        client_id: "public-client".into(),
        redirect_uri: "https://app.example/v1/auth/callback".into(),
        system_roots: true,
        flow_ttl_ms: AUTH_FLOW_TTL_MS,
        session_ttl_ms: AUTH_SESSION_TTL_MS,
        bindings: vec![pb::AuthBinding {
            principal_hash: vec![0x22; 32],
            token_name: "reader".into(),
        }],
        ..Default::default()
    };
    profile.digest = kronik_proto::control::auth_config_digest(&profile).to_vec();
    let event = |operation: Operation, token_id: String| {
        Record::AuditEvent(pb::AuditEvent {
            action: operation.action().into(),
            target: operation.target().into(),
            audit: Some(pb::Audit {
                token_id,
                ..Default::default()
            }),
            operation: Some(operation),
            ..Default::default()
        })
    };
    let login = pb::AuthOidcLogin {
        principal_hash: vec![0x22; 32],
        config_digest: profile.digest.clone(),
        config_source: Some(pb::auth_oidc_login::ConfigSource::NativeLsn(1)),
        token_name: "reader".into(),
    };
    let principal = format!("oidc:{}", "22".repeat(32));
    let mut db = StateDb::open(Connection::open_in_memory().unwrap()).unwrap();
    assert!(db.validate_auth_oidc_login(&login).is_err());
    db.apply(&[committed(
        1,
        event(Operation::AuthConfig(profile.clone()), "admin".into()),
    )])
    .unwrap();
    assert!(
        db.control_operation(&Operation::AuthOidcLogin(login.clone()))
            .is_err()
    );
    db.apply(&[committed(
        2,
        event(Operation::AuthOidcLogin(login.clone()), principal.clone()),
    )])
    .unwrap();
    assert_eq!(
        db.control_state(ControlKind::Auth).unwrap(),
        Some((1, Operation::AuthConfig(profile.clone())))
    );
    for changed in 0..6 {
        let mut invalid = login.clone();
        let mut origin = principal.clone();
        match changed {
            0 => invalid.token_name = "other".into(),
            1 => invalid.config_digest[0] ^= 1,
            2 => invalid.config_source = Some(pb::auth_oidc_login::ConfigSource::MetadataIndex(1)),
            3 => invalid.config_source = Some(pb::auth_oidc_login::ConfigSource::NativeLsn(2)),
            4 => invalid.principal_hash[0] ^= 1,
            _ => origin = "admin".into(),
        }
        assert!(
            db.apply(&[committed(
                3,
                event(Operation::AuthOidcLogin(invalid), origin)
            )])
            .is_err()
        );
        assert_eq!(db.applied_lsn().unwrap(), 2);
        assert_eq!(
            db.control_state(ControlKind::Auth).unwrap(),
            Some((1, Operation::AuthConfig(profile.clone())))
        );
    }
    let mut replacement = profile.clone();
    replacement.previous_digest = profile.digest.clone();
    replacement.bindings[0].token_name = "replacement".into();
    replacement.digest = kronik_proto::control::auth_config_digest(&replacement).to_vec();
    db.apply(&[committed(
        3,
        event(Operation::AuthConfig(replacement.clone()), "admin".into()),
    )])
    .unwrap();
    assert!(
        db.apply(&[committed(
            4,
            event(Operation::AuthOidcLogin(login), principal)
        )])
        .is_err()
    );
    assert_eq!(db.applied_lsn().unwrap(), 3);
    assert_eq!(
        db.control_state(ControlKind::Auth).unwrap(),
        Some((3, Operation::AuthConfig(replacement)))
    );
    let dir = tempfile::tempdir().unwrap();
    let snapshot = dir.path().join("state.db");
    db.backup_to(&snapshot).unwrap();
    let restored = StateDb::open(Connection::open(snapshot).unwrap()).unwrap();
    assert_eq!(restored.applied_lsn().unwrap(), 3);
    assert_eq!(
        restored.control_state(ControlKind::Auth).unwrap(),
        db.control_state(ControlKind::Auth).unwrap()
    );
}
