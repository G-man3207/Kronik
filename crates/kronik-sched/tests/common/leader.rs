//! A cluster leader's side of a node's log (M16) that a test drives.

#![allow(dead_code, clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use kronik_core::env::BoxFuture;
use kronik_log::{Replicated, Replication, Reservation, Stop};
use tokio::sync::mpsc;

/// It commits what the writer fsynced until `hold` is set, and refuses every
/// reserve with `refuse` once that is set. An `Err` on `commits` ends the
/// leadership.
pub struct Leader {
    pub commits: mpsc::UnboundedSender<Result<u64, Stop>>,
    pub hold: AtomicBool,
    pub refuse: Mutex<Option<Stop>>,
    /// The last LSN the writer fsynced.
    pub persisted: AtomicU64,
}

impl Leader {
    /// With what `NodeConfig::replication` takes.
    pub fn new() -> (Arc<Leader>, Replicated) {
        let (commits, rx) = mpsc::unbounded_channel();
        let leader = Arc::new(Leader {
            commits,
            hold: AtomicBool::new(false),
            refuse: Mutex::default(),
            persisted: AtomicU64::new(0),
        });
        (leader.clone(), Replicated::new(leader, rx))
    }
}

impl Replication for Leader {
    fn reserve(
        &self,
        _first: u64,
        _count: u64,
        _entries: bytes::Bytes,
    ) -> BoxFuture<'static, Result<Reservation, Stop>> {
        let refused = self.refuse.lock().unwrap().clone();
        Box::pin(async move { refused.map_or(Ok(Reservation::Append), Err) })
    }

    fn persisted(&self, last: u64) {
        self.persisted.store(last, Ordering::SeqCst);
        if !self.hold.load(Ordering::SeqCst) {
            let _ = self.commits.send(Ok(last));
        }
    }
}
