//! Helpers the unit-test modules of this crate share.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use kronik_core::env::{EntropyError, EntropySource, Env};
use kronik_proto::log::v1 as pb;

#[path = "../tests/common/revocable.rs"]
pub(crate) mod revocable;

/// The counter test guest.
pub(crate) const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);

/// An operator audit for test operations.
pub(crate) fn audit() -> pb::Audit {
    pb::Audit {
        token_id: "test".into(),
        reason: "test".into(),
        wall_time_ms: 0,
    }
}

/// Checks a cluster-port message against its v0.6.5 bytes in
/// `kronik-cluster/tests/fixtures/v0.6.5/<name>.hex` (#2048): they decode
/// to `expected`, and `expected` encodes to them.
pub(crate) fn released<M>(name: &str, expected: M)
where
    M: prost::Message + Default + PartialEq + std::fmt::Debug,
{
    let path = format!(
        "{}/../kronik-cluster/tests/fixtures/v0.6.5/{name}.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = kronik_proto::unhex(std::fs::read_to_string(path).unwrap().trim()).unwrap();
    assert_eq!(M::decode(bytes.as_slice()).unwrap(), expected, "{name}");
    assert_eq!(expected.encode_to_vec(), bytes, "{name}");
}

/// The real environment on the current runtime.
pub(crate) fn env() -> Env {
    Env::real(tokio::runtime::Handle::current())
}

pub(crate) struct FailOnce {
    source: Arc<dyn EntropySource>,
    pub size: AtomicUsize,
}

impl EntropySource for FailOnce {
    fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
        if !buf.is_empty()
            && self
                .size
                .compare_exchange(buf.len(), 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            buf.fill(1);
            return Err(EntropyError);
        }
        self.source.fill(buf)
    }
}

pub(crate) fn entropy_fault() -> (Env, Arc<FailOnce>) {
    let mut env = env();
    let fault = Arc::new(FailOnce {
        source: env.entropy.clone(),
        size: AtomicUsize::new(0),
    });
    env.entropy = fault.clone();
    (env, fault)
}

/// Runs `future` on a runtime of its own, then drops the runtime with
/// everything the node spawned on it: the node is gone as a `kill -9` leaves it.
pub(crate) fn run<T>(future: impl Future<Output = T>) -> T {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let output = runtime.block_on(future);
    drop(runtime);
    output
}
