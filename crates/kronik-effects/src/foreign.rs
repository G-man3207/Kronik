//! The transport to foreign actors (docs/design/m7-foreign.md §5, §7): the
//! daemon's effect gate sends `foreign://<name>/...` calls through a
//! [`ForeignHost`], and the node asks it to bring the sandboxes in line
//! with the declared foreign actors. `kronik-foreign` implements it; DST,
//! forks and the test host have none, so foreign calls there are never live
//! (I7).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use kronik_core::env::{BoxFuture, HttpRequest, HttpResponse, NetError};
use kronik_core::error::ApiError;
use kronik_proto::log::v1 as pb;
use zeroize::Zeroizing;

/// Where a foreign actor's start, and `foreign add`, get the value of a
/// secret (docs/design/m23-secret-backends.md §6): the node's secret
/// resolver, through the same cache as the effects of turns, with the
/// configuration of the moment. A name that is not linked is read from the
/// built-in store; a linked name is the cache's value, fetched from its
/// backend within `[secrets] fetch_timeout` when the cache holds none (and
/// recorded as a `SecretVersion` when that version is new). So a link or an
/// unlink made after an actor was declared is seen by its next start, and a
/// backend that is down stops only a start whose name has no cached value.
pub trait ForeignSecrets: Send + Sync + 'static {
    /// The current value of `name`; `Ok(None)` when it has none. An error
    /// carries its stable code (`SECRET_UNAVAILABLE`, `SECRET_VERSION_GONE`,
    /// ...) and never a value.
    fn current(
        &self,
        name: &str,
    ) -> BoxFuture<'static, Result<Option<Zeroizing<Vec<u8>>>, ApiError>>;
}

/// The resolver a node hands to its foreign host.
pub type SecretSource = Arc<dyn ForeignSecrets>;

/// Reads the node's current foreign actors by name, after the host has
/// serialized this reconcile with earlier ones.
pub type Declarations = Box<dyn FnOnce() -> BTreeMap<String, pb::ForeignActor> + Send>;

pub trait ForeignHost: Send + Sync + 'static {
    /// Starts every declared actor that is not running and stops every
    /// running actor that is no longer declared (I5: the declarations are
    /// the `ForeignActor` records of the current epoch). Resolves once each
    /// newly started actor is running or has failed its first start, so the
    /// node can call it before re-running open turns.
    /// `secrets` is `None` on a node without a secret store.
    fn reconcile(
        &self,
        declared: Declarations,
        secrets: Option<SecretSource>,
    ) -> BoxFuture<'static, ()>;

    /// Sends one request to `req.url` (`foreign://<name>/...`). Errors follow
    /// [`NetError`]: `Connect` when the request never reached the sandbox
    /// (the message starts with `FOREIGN_UNAVAILABLE:`), `Io` when the
    /// outcome is unknown, `TooLarge` past `max_response_bytes` or when
    /// the encoded request or response exceeds the cluster port's limit.
    fn http(
        &self,
        name: &str,
        req: HttpRequest,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>>;

    /// [`ForeignHost::http`] for a caller that gives up after `timeout`. A
    /// host that passes the call on to another process ends it there too.
    fn http_within(
        &self,
        name: &str,
        req: HttpRequest,
        timeout: std::time::Duration,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        let _ = timeout;
        self.http(name, req)
    }

    /// Checkpoints the running actor `name` at main's LSN `lsn` (M14, ADR
    /// 0019). `hold` keeps main's turns drained: the host drops it as soon
    /// as main's calls to `name` wait in the daemon, so main is not held
    /// for the copy of the data directory and the runsc steps. `budget`:
    /// the bytes free above `[log] disk_reserve` (None: no reserve); a
    /// checkpoint whose data would not fit is refused.
    fn checkpoint(
        &self,
        name: &str,
        lsn: u64,
        hold: Box<dyn std::any::Any + Send>,
        budget: Option<u64>,
    ) -> BoxFuture<'static, Result<Checkpoint, String>> {
        let _ = budget;
        drop(hold);
        let name = name.to_owned();
        Box::pin(async move { Err(format!("{name}: this host takes no checkpoints ({lsn})")) })
    }

    /// The checkpoints of `name`, oldest first.
    fn checkpoints(&self, _name: &str) -> Vec<Checkpoint> {
        Vec::new()
    }

    /// What each started actor uses of this machine now, for `/metrics`.
    fn usage(&self) -> Vec<Usage> {
        Vec::new()
    }

    /// Starts a fork's copy of an actor from a checkpoint (M14). With a
    /// disk reserve the host checks the room and writes the copy under
    /// the same admission lock as image fetches and unpacks. An error
    /// leaves the actor recorded and becomes the reason in the diff.
    fn start_copy(
        &self,
        spec: CopySpec,
    ) -> BoxFuture<'static, Result<Arc<dyn ForeignCopy>, String>> {
        Box::pin(async move { Err(format!("{}: this host runs no copies", spec.name)) })
    }
}

/// One checkpoint of a foreign actor: the sandbox's memory, its data
/// directory and its runtime spec at main's LSN `lsn` (M14, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub name: String,
    pub lsn: u64,
    pub dir: PathBuf,
    pub at_ms: u64,
    pub bytes: u64,
}

/// What a started foreign actor's sandbox uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    pub name: String,
    /// `gvisor`, `trusted` or `microvm`.
    pub isolation: &'static str,
    /// CPU time since the sandbox started, in microseconds.
    pub cpu_usec: u64,
    pub memory_bytes: u64,
    /// Processes and threads on this machine.
    pub pids: u64,
}

/// A fork's copy to start: the actor, the checkpoint, and the directory the
/// copy's disk lives in (deleted with the copy).
#[derive(Debug, Clone)]
pub struct CopySpec {
    pub fork: String,
    pub name: String,
    pub checkpoint: Checkpoint,
    pub dir: PathBuf,
}

/// A running copy of a foreign actor in a fork: no network out, its own
/// disk (M14).
pub trait ForeignCopy: Send + Sync + 'static {
    /// As [`ForeignHost::http`], to the copy.
    fn http(&self, req: HttpRequest) -> BoxFuture<'static, Result<HttpResponse, NetError>>;
    /// Stops the copy and deletes its disk.
    fn stop(&self) -> BoxFuture<'static, ()>;
}

/// The error text of a call that cannot reach a foreign actor.
pub fn unavailable(name: &str, why: &str) -> NetError {
    NetError::Connect(format!("FOREIGN_UNAVAILABLE: {name}: {why}"))
}

/// An optional [`ForeignHost`] for settings that are `Debug + Clone` (the
/// scheduler's `NodeConfig`). `None`: foreign calls are never live.
#[derive(Clone, Default)]
pub struct ForeignSlot(pub Option<Arc<dyn ForeignHost>>);

impl std::fmt::Debug for ForeignSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "ForeignSlot(host)"
        } else {
            "ForeignSlot(none)"
        })
    }
}

/// A foreign actor's name: DNS-style labels `[a-z0-9]([a-z0-9-]*[a-z0-9])?`
/// joined by dots, at most 63 characters (`echo`, `payments.internal`).
pub fn valid_name(name: &str) -> bool {
    name.len() <= 63
        && !name.is_empty()
        && name.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
        })
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_are_dns_style() {
        for ok in ["echo", "payments.internal", "a", "a-1.b2", &"x".repeat(63)] {
            assert!(super::valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "Echo",
            "-echo",
            "echo-",
            "a..b",
            ".a",
            "a.",
            "a_b",
            "a/b",
            &"x".repeat(64),
        ] {
            assert!(!super::valid_name(bad), "{bad}");
        }
    }
}
