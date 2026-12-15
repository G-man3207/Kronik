//! Descriptor-relative private custody; no path reopen or permission repair.

use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use crate::env::insecure_file;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Parents {
    Existing,
    PrivateLeaf,
    OwnedTree,
}

fn secure_parent(
    path: &Path,
    parents: Parents,
) -> io::Result<(rustix::fd::OwnedFd, std::ffi::OsString)> {
    use rustix::fs::{Mode, OFlags};
    use std::path::Component;
    let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut parent = rustix::fs::open(
        if path.is_absolute() { "/" } else { "." },
        directory,
        Mode::empty(),
    )?;
    let mut components = path.components().peekable();
    loop {
        let name = match components.next() {
            Some(Component::RootDir | Component::CurDir) => continue,
            Some(Component::Normal(name)) => name,
            _ => return Err(insecure_file()),
        };
        if components.peek().is_none() {
            return Ok((parent, name.to_owned()));
        }
        parent = match rustix::fs::openat(&parent, name, directory, Mode::empty()) {
            Err(rustix::io::Errno::NOENT)
                if parents == Parents::OwnedTree
                    || (parents == Parents::PrivateLeaf && components.clone().nth(1).is_none()) =>
            {
                match rustix::fs::mkdirat(&parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                    Ok(()) => rustix::fs::fsync(&parent)?,
                    Err(rustix::io::Errno::EXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                rustix::fs::openat(&parent, name, directory, Mode::empty())?
            }
            result => result?,
        };
    }
}

fn private_file_metadata(m: &std::fs::Metadata) -> bool {
    m.is_file()
        && m.nlink() == 1
        && m.uid() == rustix::process::geteuid().as_raw()
        && m.mode() & 0o077 == 0
}

fn unchanged_private_file(before: &std::fs::Metadata, after: &std::fs::Metadata) -> bool {
    private_file_metadata(after)
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

pub(super) fn read_secure_file(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    let (parent, name) = secure_parent(path, Parents::Existing)?;
    let mut file = std::fs::File::from(rustix::fs::openat(
        &parent,
        &name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let before = file.metadata()?;
    if !private_file_metadata(&before) {
        return Err(insecure_file());
    }
    if before.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private file exceeds limit",
        ));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(before.len() as usize));
    (&mut file)
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if !unchanged_private_file(&before, &after) {
        return Err(insecure_file());
    }
    if bytes.len() > max_bytes || bytes.len() as u64 != after.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private file exceeds limit or changed",
        ));
    }
    Ok(std::mem::take(&mut *bytes))
}

/// Atomically replace a private file, creating missing directories with mode
/// 0700. Older ACME caches and cluster directories may already be 0755: the
/// parent must be ours and nobody else may write to it. Never follow links,
/// repair permissions or replace anything but our own single-link private file.
/// The caller owns the borrowed bytes and is responsible for clearing them.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_file(path, bytes, true, Parents::OwnedTree)
}

/// Like [`write_private_file`], but never replace an existing destination.
pub fn create_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_file(path, bytes, false, Parents::OwnedTree)
}

/// `Fs` custody also requires a private parent and may only create that leaf.
pub(super) fn write_secure_file(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    write_file(path, bytes, replace, Parents::PrivateLeaf)
}

fn write_file(path: &Path, bytes: &[u8], replace: bool, parents: Parents) -> io::Result<()> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags};
    use std::io::Write as _;
    let (parent, name) = secure_parent(path, parents)?;
    let dir = rustix::fs::fstat(&parent)?;
    let forbidden = if parents == Parents::OwnedTree {
        0o022
    } else {
        0o077
    };
    if dir.st_uid != rustix::process::geteuid().as_raw() || dir.st_mode & forbidden != 0 {
        return Err(insecure_file());
    }
    match rustix::fs::statat(&parent, &name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) if !replace => return Err(io::ErrorKind::AlreadyExists.into()),
        Ok(m)
            if FileType::from_raw_mode(m.st_mode) == FileType::RegularFile
                && m.st_nlink == 1
                && m.st_uid == dir.st_uid
                && m.st_mode & 0o077 == 0 => {}
        Err(rustix::io::Errno::NOENT) => {}
        Ok(_) => return Err(insecure_file()),
        Err(error) => return Err(error.into()),
    }
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("OS entropy unavailable"))?;
    let mut temporary = std::ffi::OsString::from(".");
    temporary.push(&name);
    temporary.push(format!(".{:032x}.tmp", u128::from_le_bytes(nonce)));
    let mut file = std::fs::File::from(rustix::fs::openat(
        &parent,
        &temporary,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        if replace {
            rustix::fs::renameat(&parent, &temporary, &parent, &name)?;
        } else {
            rustix::fs::renameat_with(&parent, &temporary, &parent, &name, RenameFlags::NOREPLACE)?;
        }
        rustix::fs::fsync(&parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = rustix::fs::unlinkat(&parent, &temporary, AtFlags::empty());
    }
    result
}
