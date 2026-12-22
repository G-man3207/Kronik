//! Hashed actor keys (`[otel] actor_keys = "hashed"`, m28-otel §3.5, ADR
//! 0082): `kh:` + 12 hex of a keyed hash of `[kind, key]`, stable for
//! correlation and not reversible without the key. The key is the master
//! key's hash key when the node has one, else a node-local key (review M5).

use std::ffi::OsStr;
use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::sync::Arc;

use kronik_core::env::EntropyError;
use kronik_privacy::keystore::keyed_hash;
use kronik_privacy::owned_tree::Dir;
use kronik_privacy::sealer::Sealer;

use crate::spans::{ID_KEY_PURPOSE, IdKey, KEY_HASH_PURPOSE, key_label};

/// The node-local hash key, 32 random bytes, mode 0600.
pub const LOCAL_KEY_FILE: &str = "otel.key";

#[derive(Clone)]
pub enum KeyHasher {
    /// `Sealer::keyed_hash` with the master-derived key.
    Master(Arc<Sealer>),
    /// The same construction keyed with `<data>/otel.key`.
    Local([u8; 32]),
}

impl KeyHasher {
    /// The master key's hasher, else the local key, created at first use
    /// from `random`. A local key that others may have written or read is
    /// refused ([`Dir::private_file`]).
    pub fn open(
        sealer: Arc<Sealer>,
        data_dir: &Path,
        random: impl FnOnce() -> Result<[u8; 32], EntropyError>,
    ) -> io::Result<KeyHasher> {
        if sealer.keyed_hash(KEY_HASH_PURPOSE, &[]).is_some() {
            return Ok(KeyHasher::Master(sealer));
        }
        let dir = Dir::open(data_dir)?;
        let name = OsStr::new(LOCAL_KEY_FILE);
        if dir.private_file(name)? {
            let mut key = [0; 32];
            dir.open_regular(name, u64::MAX)?.read_exact(&mut key)?;
            return Ok(KeyHasher::Local(key));
        }
        let key = random()?;
        let mut f = dir.create_file(name, 0o600)?;
        f.write_all(&key)?;
        f.sync_all()?;
        dir.sync()?;
        Ok(KeyHasher::Local(key))
    }

    /// `kh:<12 hex>` of `[kind, key]`.
    pub fn label(&self, kind: &str, key: &str) -> String {
        let parts: [&[u8]; 2] = [kind.as_bytes(), key.as_bytes()];
        let hash = match self {
            KeyHasher::Master(s) => s.keyed_hash(KEY_HASH_PURPOSE, &parts),
            KeyHasher::Local(k) => Some(keyed_hash(k, KEY_HASH_PURPOSE, &parts)),
        };
        hash.map_or_else(String::new, |h| key_label(&h))
    }

    /// The key of exported span and trace ids, under its own purpose.
    pub fn id_key(&self) -> IdKey {
        IdKey(match self {
            // `open` makes `Master` only when the sealer hashes.
            KeyHasher::Master(s) => s.keyed_hash(ID_KEY_PURPOSE, &[]).unwrap_or_default(),
            KeyHasher::Local(k) => keyed_hash(k, ID_KEY_PURPOSE, &[]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_master_key_the_local_key_is_created_once_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let sealer = Arc::new(Sealer::plain());
        assert!(KeyHasher::open(sealer.clone(), dir.path(), || Err(EntropyError)).is_err());
        assert!(!dir.path().join(LOCAL_KEY_FILE).exists());
        let a = KeyHasher::open(sealer.clone(), dir.path(), || Ok([7; 32])).unwrap();
        let b = KeyHasher::open(sealer, dir.path(), || Err(EntropyError)).unwrap();
        let label = a.label("counter", "carol@example.com");
        assert_eq!(label, b.label("counter", "carol@example.com"));
        assert!(label.starts_with("kh:") && label.len() == 15, "{label}");
        assert_ne!(label, a.label("counter", "dave@example.com"));
        let meta = std::fs::metadata(dir.path().join(LOCAL_KEY_FILE)).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    /// #1905: whoever could have written `otel.key` can reverse the labels
    /// that leave the node.
    #[test]
    fn a_local_key_that_is_not_the_nodes_alone_is_refused() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let dir = tempfile::tempdir().unwrap();
        let theirs = dir.path().join("theirs");
        let key = dir.path().join(LOCAL_KEY_FILE);
        let chmod =
            |path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        let refused = |says: &str| {
            let opened = KeyHasher::open(Arc::new(Sealer::plain()), dir.path(), || Ok([9; 32]));
            let error = opened.err().unwrap_or_else(|| panic!("opened: {says}"));
            let error = error.to_string();
            assert!(
                error.contains("BAD_REQUEST") && error.contains(says),
                "{error}"
            );
        };
        std::fs::write(&theirs, [7; 32]).unwrap();
        chmod(&theirs, 0o600).unwrap();
        symlink(&theirs, &key).unwrap();
        refused("a symbolic link");
        std::fs::remove_file(&key).unwrap();
        std::fs::hard_link(&theirs, &key).unwrap();
        refused("link count 2");
        std::fs::remove_file(&theirs).unwrap();
        chmod(&key, 0o644).unwrap();
        refused("mode 0644");
        assert_eq!(std::fs::read(&key).unwrap(), [7; 32]);
    }

    #[test]
    fn the_local_key_hashes_with_the_master_keys_construction() {
        use kronik_core::ids::hex;
        let local = KeyHasher::Local([7; 32]);
        assert_eq!(
            local.label("counter", "carol@example.com"),
            "kh:e3035a08a182"
        );
        // Each part is length-prefixed: a byte moved across the boundary
        // changes the label.
        assert_eq!(
            local.label("counterc", "arol@example.com"),
            "kh:b0ae08679312"
        );
        assert_eq!(
            hex(&local.id_key().0),
            "b9640eba3e6838d976523ac2f2f34660158a3bd0fab87f2080a0c5aff41f4927"
        );
    }
}
