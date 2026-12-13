//! A cluster member's copy of the API token store (M16, #1717): what a
//! shard checks an operator's forwarded send or resend against.
use std::path::PathBuf;

use super::*;
use kronik_core::authority::{AuthLease, Authority, Principal};

/// Each token's scopes by name, `None` once it is revoked.
type Tokens = HashMap<String, Option<BTreeSet<Scope>>>;

/// What this member's `keys/tokens.db` says of each token. Shard 0's API
/// checks a caller's token in the store itself; a shard that runs the
/// caller's send or resend for it checks the token's name here, before it
/// queues the turn and again until the turn commits (ADR 0186). The member
/// reloads it after each copy of the leader's store, and the leader of
/// shard 0 after each change before that change is answered.
pub struct TokenCopy {
    path: PathBuf,
    /// `None` until the copy has been read, and while it cannot be:
    /// every token is refused then.
    tokens: Mutex<Option<Tokens>>,
    changed: tokio::sync::Notify,
}

impl TokenCopy {
    /// The copy at `path`, unread: [`TokenCopy::reload`] reads it.
    pub fn new(path: PathBuf) -> TokenCopy {
        TokenCopy {
            path,
            tokens: Mutex::new(None),
            changed: tokio::sync::Notify::new(),
        }
    }

    /// Reads the copy again. A token it has revoked since ends the leases
    /// on it; a copy that cannot be read refuses every token until it can.
    pub fn reload(&self) -> Result<(), String> {
        let read = read(&self.path);
        let answer = read.as_ref().map(|_| ()).map_err(Clone::clone);
        *lock(&self.tokens) = read.ok();
        self.changed.notify_waiters();
        answer
    }

    /// Whether the copy has the token `name`, live or revoked.
    pub fn knows(&self, name: &str) -> bool {
        lock(&self.tokens)
            .as_ref()
            .is_some_and(|tokens| tokens.contains_key(name))
    }

    /// The lease of an operation that the token `name` asked for with the
    /// scope `required`, under `execution`, this node's own authority. It
    /// lasts while the copy has the token live with that scope (or
    /// `admin`).
    pub fn authority(
        self: &Arc<Self>,
        name: &str,
        required: Scope,
        execution: AuthLease,
    ) -> Result<AuthLease, ApiError> {
        let lease = Copied {
            copy: self.clone(),
            name: name.to_owned(),
            required,
            execution,
        };
        lease.check()?;
        Ok(Arc::new(lease))
    }
}

fn read(path: &Path) -> Result<Tokens, String> {
    if !path.exists() {
        return Ok(Tokens::new());
    }
    let reading = |e: rusqlite::Error| format!("reading {}: {e}", path.display());
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(reading)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(reading)?;
    let tokens = all(&conn).map_err(reading)?;
    Ok(tokens
        .into_iter()
        .map(|t| (t.name, t.revoked.is_none().then_some(t.scopes)))
        .collect())
}

/// Whether `tokens` has `name` live with `required` (or `admin`).
fn live(tokens: &Option<Tokens>, name: &str, required: Scope) -> Result<(), ApiError> {
    let tokens = tokens
        .as_ref()
        .ok_or_else(|| unauthenticated("this member's copy of the token store is unreadable"))?;
    match tokens.get(name) {
        Some(Some(scopes)) if scopes.contains(&required) || scopes.contains(&Scope::Admin) => {
            Ok(())
        }
        Some(Some(_)) => Err(ApiError::new(
            ErrorCode::ScopeMissing,
            "the operation's live token lacks its required scope",
        )),
        Some(None) => Err(unauthenticated("the operation's token is revoked")),
        None => Err(unauthenticated("the operation's token is unknown")),
    }
}

#[derive(Clone)]
struct Copied {
    copy: Arc<TokenCopy>,
    name: String,
    required: Scope,
    execution: AuthLease,
}

impl Authority for Copied {
    fn check(&self) -> Result<(), ApiError> {
        self.execution.check()?;
        live(&lock(&self.copy.tokens), &self.name, self.required)
    }

    fn cancelled(&self) -> kronik_core::env::BoxFuture<'static, ()> {
        let lease = self.clone();
        Box::pin(async move {
            loop {
                let notified = lease.copy.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if lease.check().is_err() {
                    return;
                }
                tokio::select! {
                    biased;
                    () = lease.execution.cancelled() => return,
                    () = notified => {}
                }
            }
        })
    }

    /// Under the copy's lock, which a reload takes to publish a revocation.
    fn admit(&self, effect: &mut dyn FnMut() -> Result<(), ApiError>) -> Result<(), ApiError> {
        self.execution.admit(&mut || {
            let tokens = lock(&self.copy.tokens);
            live(&tokens, &self.name, self.required)?;
            effect()
        })
    }

    fn principal(&self) -> Option<Principal> {
        Some(Principal::Token(self.name.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An execution lease that never ends.
    struct Open;

    impl Authority for Open {
        fn check(&self) -> Result<(), ApiError> {
            Ok(())
        }
        fn cancelled(&self) -> kronik_core::env::BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
        fn admit(&self, effect: &mut dyn FnMut() -> Result<(), ApiError>) -> Result<(), ApiError> {
            effect()
        }
    }

    fn change() -> Change<'static> {
        Change {
            wall_ms: 1,
            by: "unix:uid=0",
            reason: "test",
        }
    }

    /// The copy reads a store whose daemon has closed it, and follows its
    /// revocations: a lease on a revoked token ends and admits nothing.
    #[tokio::test]
    async fn a_copy_follows_the_store_it_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys/tokens.db");
        let copy = Arc::new(TokenCopy::new(path.clone()));
        let open: AuthLease = Arc::new(Open);
        let refused = copy.authority("ops", Scope::Operate, open.clone());
        assert_eq!(refused.err().unwrap().code, ErrorCode::Unauthenticated);
        copy.reload().unwrap();
        assert!(!copy.knows("ops"));

        let store = TokenStore::open_file(&path).unwrap();
        store
            .create("ops", [Scope::Operate].into(), [1; 32], &change(), false)
            .unwrap();
        store
            .create("reader", [Scope::Read].into(), [2; 32], &change(), false)
            .unwrap();
        drop(store);
        copy.reload().unwrap();
        assert!(copy.knows("ops"));
        let reader = copy.authority("reader", Scope::Operate, open.clone());
        assert_eq!(reader.err().unwrap().code, ErrorCode::ScopeMissing);
        let unknown = copy.authority("nobody", Scope::Operate, open.clone());
        assert_eq!(unknown.err().unwrap().code, ErrorCode::Unauthenticated);
        let lease = copy.authority("ops", Scope::Operate, open.clone()).unwrap();
        // What another shard is sent for each: a lease that names no
        // caller cannot be checked there.
        assert_eq!(kronik_sched::forwarded_token(&lease).unwrap(), "ops");
        let unnamed = kronik_sched::forwarded_token(&open).unwrap_err();
        assert_eq!(unnamed.code, ErrorCode::Unauthenticated);
        let mut admitted = 0;
        lease
            .admit(&mut || {
                admitted += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(admitted, 1);

        // The leader's store, open, revokes it; the copy reloads.
        let store = TokenStore::open_file(&path).unwrap();
        store.revoke("ops", &change(), false).unwrap();
        let cancelled = lease.cancelled();
        copy.reload().unwrap();
        cancelled.await;
        assert!(copy.knows("ops"));
        assert_eq!(lease.check().unwrap_err().code, ErrorCode::Unauthenticated);
        let refused = lease.admit(&mut || {
            admitted += 1;
            Ok(())
        });
        assert_eq!(refused.unwrap_err().code, ErrorCode::Unauthenticated);
        assert_eq!(admitted, 1);
    }

    /// A copy that cannot be read refuses every token until it can.
    #[test]
    fn an_unreadable_copy_refuses_every_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.db");
        let store = TokenStore::open_file(&path).unwrap();
        store
            .create("ops", [Scope::Operate].into(), [1; 32], &change(), false)
            .unwrap();
        drop(store);
        let copy = Arc::new(TokenCopy::new(path.clone()));
        copy.reload().unwrap();
        let lease = copy
            .authority("ops", Scope::Operate, Arc::new(Open))
            .unwrap();
        std::fs::write(&path, b"not a database").unwrap();
        assert!(copy.reload().is_err());
        assert_eq!(lease.check().unwrap_err().code, ErrorCode::Unauthenticated);
        assert!(!copy.knows("ops"));
    }
}
