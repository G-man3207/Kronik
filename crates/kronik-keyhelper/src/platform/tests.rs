use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, chown, symlink};
use std::process::{Command, Stdio};

use super::*;

#[test]
fn pin_on_fd3_must_be_one_nonempty_bounded_line() {
    for (input, expected) in [
        (b"".as_slice(), "invalid"),
        (b"\n", "invalid"),
        (b"ab\0cd", "invalid"),
        (b"ab\ncd", "invalid"),
        (b"abcd\n\n", "invalid"),
        (b"abcd\r\n", "invalid"),
        (&[b'x'; 1025], "invalid"),
        (&[b'x'; 1024], "limit"),
        (b"abcd", "valid"),
        (b"abcd\n", "valid"),
    ] {
        let mut child = Command::new("/bin/sh")
            .args(["-c", r#"exec "$@" 3<&0 </dev/null"#, "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "platform::tests::pin_driver",
                "--ignored",
                "--nocapture",
            ])
            .env("KRONIK_PIN_DRIVER", expected)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("pin checked"),
            "{input:?}: {output:?}"
        );
        assert!(!stdout.contains("module output"));
        assert!(output.stderr.is_empty());
    }
}

#[test]
#[ignore = "runs in a child with its own fd 3, resource limits and output descriptors"]
fn pin_driver() {
    let expected = std::env::var("KRONIK_PIN_DRIVER").unwrap();
    protect().unwrap();
    let limits = fs::read_to_string("/proc/self/limits").unwrap();
    for (name, value) in [
        ("Max core file size", "0"),
        ("Max address space", "268435456"),
        ("Max cpu time", "5"),
        ("Max open files", "64"),
    ] {
        let row = limits
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap();
        assert!(
            row.split_whitespace().take(2).eq([value, value]),
            "{name}{row}"
        );
    }
    let mut output = private_output().unwrap();
    std::io::stdout().write_all(b"module output").unwrap();
    std::io::stderr().write_all(b"module output").unwrap();
    match expected.as_str() {
        "invalid" => assert_eq!(read_pin().unwrap_err(), Error::Pin),
        "limit" => assert_eq!(read_pin().unwrap().as_slice(), &[b'x'; 1024]),
        "valid" => assert_eq!(read_pin().unwrap().as_slice(), b"abcd"),
        _ => panic!("unknown case"),
    }
    output.write_all(b"pin checked\n").unwrap();
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap()
}

fn open_module(path: &Path, digest: &str) -> Result<File, Error> {
    let mut request = kronik_keyhelper_protocol::parse(crate::ENROLL).unwrap();
    request.module = path.to_str().unwrap().into();
    request.module_sha256 = digest;
    assert!(request.is_valid());
    module(&request)
}

#[test]
fn only_root_or_the_helper_can_own_the_module_or_its_ancestors() {
    assert_eq!(check_owner(0, 1000), Ok(()));
    assert_eq!(check_owner(1000, 1000), Ok(()));
    assert_eq!(check_owner(1001, 1000), Err(Error::Module));
    assert_eq!(check_owner(1001, 0), Err(Error::Module));
}

#[test]
fn module_requires_a_canonical_protected_path_and_matching_digest() {
    let root = private_dir();
    let dir = root.path().join("lib");
    fs::create_dir(&dir).unwrap();
    let path = dir.join("module.so");
    fs::write(&path, b"module").unwrap();
    let digest = protocol::encode(&Sha256::digest(b"module"));
    let refused = |path: &Path| assert_eq!(open_module(path, &digest).unwrap_err(), Error::Module);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    open_module(&path, &digest).unwrap();
    let alias = dir.join("alias.so");
    symlink(&path, &alias).unwrap();
    refused(&alias);
    refused(&dir);
    for writable in [0o020, 0o002] {
        for (target, mode) in [(&path, 0o600), (&dir, 0o700)] {
            fs::set_permissions(target, fs::Permissions::from_mode(mode | writable)).unwrap();
            refused(&path);
            fs::set_permissions(target, fs::Permissions::from_mode(mode)).unwrap();
        }
    }
    if path.metadata().unwrap().uid() == 0 {
        for target in [&path, &dir] {
            chown(target, Some(65_534), None).unwrap();
            refused(&path);
            chown(target, Some(0), None).unwrap();
        }
    }
    open_module(&path, &digest).unwrap();
    fs::write(&path, b"changed").unwrap();
    refused(&path);
}

#[test]
fn module_size_is_bounded_even_with_a_matching_digest() {
    let dir = private_dir();
    let path = dir.path().join("zeros.so");
    let file = File::create(&path).unwrap();
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    file.set_len(64 * 1024 * 1024).unwrap();
    open_module(
        &path,
        "3b6a07d0d404fab4e23b6d34bc6696a6a312dd92821332385e5af7c01c421351",
    )
    .unwrap();
    file.set_len(64 * 1024 * 1024 + 1).unwrap();
    assert_eq!(
        open_module(
            &path,
            "91990977345985aaf03af1358f4f989d7eaf985b58529efb72f613c588f6599a"
        )
        .unwrap_err(),
        Error::Module
    );
}
