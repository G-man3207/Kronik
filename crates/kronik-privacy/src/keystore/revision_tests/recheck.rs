use super::*;
use crate::sealer::{KeystoreSlot, RECHECK};
use kronik_core::env::{BoxFuture, Clock};
use std::sync::Mutex;

#[derive(Default)]
struct Stepped(Mutex<Duration>);

impl Stepped {
    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for Stepped {
    fn wall_ms(&self) -> u64 {
        0
    }
    fn monotonic(&self) -> Duration {
        *self.0.lock().unwrap()
    }
    fn sleep(&self, _: Duration) -> BoxFuture<'static, ()> {
        Box::pin(std::future::pending())
    }
}

fn clocked(keystore: &Arc<Keystore>) -> (Arc<Stepped>, Sealer) {
    let clock = Arc::new(Stepped::default());
    let sealer = Sealer::new(keystore.clone()).with_clock(clock.clone());
    sealer.set_on(true);
    (clock, sealer)
}

fn probes(keystore: &Keystore) -> u64 {
    keystore.probes.load(Ordering::SeqCst)
}

fn key_reads(keystore: &Keystore) -> u64 {
    keystore.key_reads.load(Ordering::SeqCst)
}

#[test]
fn a_thousand_opens_of_one_value_probe_the_keystore_once() {
    let pair = Pair::new();
    let (_clock, sealer) = clocked(&pair.first);
    let value = pair.seal(&pair.a, b"opened a thousand times");
    let (probes_before, reads_before) = (probes(&pair.first), key_reads(&pair.first));
    for _ in 0..1000 {
        assert_eq!(
            sealer.open(&value).bytes(),
            Some(b"opened a thousand times".as_slice())
        );
    }
    assert_eq!(probes(&pair.first) - probes_before, 1);
    assert_eq!(key_reads(&pair.first) - reads_before, 1);
}

#[test]
fn sixty_four_active_subjects_stay_cached_after_warm_up() {
    let pair = Pair::new();
    let (_clock, sealer) = clocked(&pair.first);
    let values: Vec<pb::Sealable> = (0..64)
        .map(|subject| {
            let mut value = pb::Sealable::new_plain(Some(format!("user:{subject}")), b"active");
            pair.a
                .seal_value(&mut value, &|bytes| pair.fill(bytes), 1)
                .unwrap();
            value
        })
        .collect();
    for value in &values {
        assert_eq!(sealer.open(value).bytes(), Some(b"active".as_slice()));
    }
    let warm = key_reads(&pair.first);
    for value in &values {
        assert_eq!(sealer.open(value).bytes(), Some(b"active".as_slice()));
    }
    assert_eq!(key_reads(&pair.first), warm);
}

#[test]
fn an_erasure_through_another_handle_of_the_store_reaches_a_clocked_sealer_at_once() {
    let pair = Pair::new();
    let (_clock, sealer) = clocked(&pair.first);
    let old = pair.seal(&pair.a, b"erased in this process");
    assert!(sealer.open(&old).bytes().is_some());
    pair.second.erase("user:1", 2).unwrap();
    assert!(matches!(sealer.open(&old), Opened::Erased { .. }));
}

#[test]
fn a_clocked_sealer_refuses_a_replaced_keystore_once_the_recheck_interval_passes() {
    let pair = Pair::new();
    let (clock, sealer) = clocked(&pair.first);
    let old = warm(&pair);
    assert!(sealer.open(&old).bytes().is_some());
    let replacement_root = tempfile::tempdir().unwrap();
    let replacement_owner = crate::key_source::lock_data(replacement_root.path()).unwrap();
    drop(Keystore::open_owned(&replacement_owner, &pair.master).unwrap());
    std::fs::rename(replacement_root.path().join("keys/keystore.db"), &pair.path).unwrap();
    clock.advance(RECHECK);
    assert!(matches!(sealer.open(&old), Opened::Unreadable { .. }));
    let mut value = plain(b"never sealed with a key of a replaced file");
    assert!(
        sealer
            .seal_value(
                &mut value,
                &|_| panic!("replaced keystore must not allocate a nonce"),
                2
            )
            .is_err()
    );
}

#[test]
fn a_clocked_shard_sealer_reads_a_new_keystore_copy_at_once() {
    let master = MasterKey::from_bytes([1; 32]).unwrap();
    let own = Sealer::new(Arc::new(Keystore::open_memory(&master).unwrap()));
    own.set_on(true);
    let mut value = plain(b"erased on shard 0");
    own.seal_value(&mut value, &|bytes| bytes.fill(3), 1)
        .unwrap();
    let copy = || {
        let backup = own.keystore().unwrap().export_backup([9; 24]).unwrap();
        Arc::new(Keystore::copy_of_backup(&master, &backup).unwrap())
    };
    let slot = Arc::new(KeystoreSlot::default());
    slot.set(copy());
    let shard = Sealer::shared(slot.clone()).with_clock(Arc::new(Stepped::default()));
    assert!(shard.open(&value).bytes().is_some());
    own.erase("user:1", 2).unwrap();
    slot.set(copy());
    assert!(matches!(shard.open(&value), Opened::Erased { .. }));
}
