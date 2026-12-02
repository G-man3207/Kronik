//! A played `kronik` user for the tests that run as root against the nonroot
//! service's files: an `/etc` of the test's own, which the binary sees in a
//! private mount namespace, so nothing of the host's accounts changes.

#![allow(dead_code)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

/// The uid and the gid of the `kronik` user that the tests add to their `/etc`.
pub const OWNER: u32 = 64_999;

pub fn chown(path: &Path, uid: u32, gid: u32) {
    std::os::unix::fs::chown(path, Some(uid), Some(gid)).unwrap();
}

pub fn mkdir(path: &Path, mode: u32) {
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The CA bundles of the common distributions, relative to `/etc`: the TLS
/// client loads the system's roots when it starts, and finds them at one of
/// these.
pub const CA_BUNDLES: [&str; 4] = [
    "ssl/certs/ca-certificates.crt",
    "pki/tls/certs/ca-bundle.crt",
    "ssl/ca-bundle.pem",
    "ssl/cert.pem",
];

/// Makes the `/etc` that the binary sees in its mount namespace: the identity
/// files with the played `kronik` user and its ranges, `localhost`, a name
/// service that reads only those files, and two public files of the host's,
/// the dynamic loader's cache and the CA bundle. Root's and the played
/// user's alone (0750): the binary reads it before and after the drop, and
/// nobody else needs it.
pub fn synthetic_etc(etc: &Path) {
    mkdir(etc, 0o750);
    chown(etc, 0, OWNER);
    let write = |name: &str, bytes: &[u8]| {
        let path = etc.join(name);
        let parent = path.parent().unwrap();
        if !parent.exists() {
            mkdir(parent, 0o755);
        }
        std::fs::write(&path, bytes).unwrap();
        chown(&path, 0, 0);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    };
    write(
        "passwd",
        format!(
            "root:x:0:0:root:/root:/usr/sbin/nologin\n\
             kronik:x:{OWNER}:{OWNER}::/nonexistent:/usr/sbin/nologin\n"
        )
        .as_bytes(),
    );
    write(
        "group",
        format!("root:x:0:\nkronik:x:{OWNER}:\n").as_bytes(),
    );
    write("subuid", b"kronik:300000:65536\n");
    write("subgid", b"kronik:300000:65536\n");
    write("hosts", b"127.0.0.1 localhost\n::1 localhost\n");
    write(
        "nsswitch.conf",
        b"passwd: files\ngroup: files\nhosts: files\n",
    );
    for name in ["ld.so.cache"].into_iter().chain(CA_BUNDLES) {
        if let Ok(bytes) = std::fs::read(Path::new("/etc").join(name)) {
            write(name, &bytes);
        }
    }
    assert!(
        CA_BUNDLES.iter().any(|bundle| etc.join(bundle).is_file()),
        "no CA bundle found under /etc ({CA_BUNDLES:?})"
    );
}
