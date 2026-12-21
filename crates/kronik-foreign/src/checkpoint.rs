//! Checkpoints of foreign actors and the copies forks start from them
//! (docs/design/m14-foreign-forks.md, ADR 0019).
//!
//! A checkpoint is `<data>/foreign/actors/<name>/checkpoints/<lsn:020>/` with
//! `image/` (`runsc checkpoint`), `data/` (the data directory, copied while
//! the sandbox is paused), `config.json` (the sandbox's runtime spec) and
//! `meta.json`. A copy is a new container restored from it, with its own
//! data copy, network namespace (only `lo`), cgroup and bridge.

use std::io;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;

use kronik_core::env::{BoxFuture, Env, HttpRequest, HttpResponse, NetError};
use kronik_core::sync::lock;
use kronik_effects::foreign::{Checkpoint, CopySpec, ForeignCopy};
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, RwLockWriteGuard};

use crate::bridge::{Dialer, Pool};
use crate::layout::private_dir;
use crate::manager::Foreign;
use crate::microvm::RemoveDirOnDrop;
use crate::runtime::{Engine, Runtime, container_id, run_quick, wait_quick};
use crate::supervisor::{State, quick_failure};

const QUICK: Duration = Duration::from_secs(30);
/// How long a restored copy may take to answer its first connection.
const COPY_READY: Duration = Duration::from_secs(20);

/// `meta.json` of a checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Meta {
    pub(crate) name: String,
    pub(crate) lsn: u64,
    pub(crate) image: String,
    pub(crate) platform: String,
    /// The runsc release that took it (design §3); empty in older ones.
    #[serde(default)]
    pub(crate) runsc: String,
    pub(crate) port: u32,
    pub(crate) at_ms: u64,
    pub(crate) bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) microvm: Option<crate::microvm_checkpoint::MicrovmMeta>,
}

fn dir_name(lsn: u64) -> String {
    format!("{lsn:020}")
}

/// Retries resume, then asks runsc to stop the sandbox. Only the supervisor
/// can confirm its exit.
async fn resume(env: &Env, rt: &Runtime, id: &str, log: &Path) -> Result<(), String> {
    let mut last = String::new();
    for _ in 0..3 {
        match run_quick(env, rt.pause(id, true, log), QUICK).await {
            Ok(Some(0)) => return Ok(()),
            r => last = format!("runsc resume failed: {}", quick_failure(r)),
        }
    }
    let error = match run_quick(env, rt.kill(id, "KILL", log), QUICK).await {
        Ok(Some(0)) => format!("{last}; sent KILL to the sandbox"),
        r => format!(
            "{last}; runsc kill failed: {}; the sandbox may still be paused",
            quick_failure(r)
        ),
    };
    tracing::error!(id, %error, "a foreign actor did not resume");
    Err(error)
}

/// What an entry of a data directory, or of its copy, counts (`m` from
/// lstat): a file its length, and a directory or a symlink the blocks the
/// file system allocates for it (#1699), 4 KiB on ext4 for an empty
/// directory or for a symlink whose target does not fit in the inode. A
/// symlink counts at least its target's length, so one that takes no block
/// counts as before.
fn entry_bytes(m: &std::fs::Metadata) -> u64 {
    let blocks = m.blocks().saturating_mul(512);
    if m.is_dir() {
        blocks
    } else if m.is_symlink() {
        blocks.max(m.len())
    } else {
        m.len()
    }
}

/// What a copy of the tree under `dir` takes, each entry counted by
/// [`entry_bytes`] as it is here (`dir` itself is not). The copy fills its
/// directories in another order, so one of many entries can take more
/// blocks there, on ext4 up to about 1.6 times as many. An entry that
/// cannot be read fails it, never counts as 0 (#1597); one a running
/// sandbox removed while it was walked is gone and counts nothing.
fn dir_bytes(dir: &Path) -> io::Result<u64> {
    let gone = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Err(e) if d != dir && gone(&e) => continue,
            r => r?,
        };
        for e in entries {
            let e = e?;
            match e.metadata() {
                Ok(m) => {
                    if m.is_dir() {
                        stack.push(e.path());
                    }
                    total = total.saturating_add(entry_bytes(&m));
                }
                Err(e) if gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(total)
}

/// Refuses a checkpoint that takes up to `bytes` when `budget` is the room
/// above `[log] disk_reserve`.
fn within(name: &str, bytes: u64, budget: Option<u64>) -> Result<(), String> {
    match budget {
        Some(room) if bytes > room => Err(format!(
            "{name}'s data and memory take up to {bytes} bytes, more than the {room} \
             bytes free above [log] disk_reserve: no checkpoint"
        )),
        _ => Ok(()),
    }
}

/// Copies `from` to `to` (which must not exist) with modes, owners,
/// symlinks and file times; sockets, FIFOs and devices are skipped. Setuid
/// and setgid are cleared, as when images are unpacked (oci.rs): a setid
/// file a guest made in `/data` never reaches a checkpoint or a copy
/// (ADR 0027), and std::fs::copy would copy them. Returns what the copy
/// takes: its files' bytes and the blocks of the directories (not `to`
/// itself) and symlinks it made, each counted by [`entry_bytes`] once it
/// is complete. That is a checkpoint's `bytes`, which a fork's copy of it
/// is held to.
pub(crate) fn copy_tree(from: &Path, to: &Path) -> io::Result<u64> {
    let meta = std::fs::symlink_metadata(from)?;
    std::fs::create_dir(to)?;
    let mut bytes = 0;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let src = e.path();
        let dst = to.join(e.file_name());
        let m = std::fs::symlink_metadata(&src)?;
        let ft = m.file_type();
        if ft.is_dir() {
            bytes += copy_tree(&src, &dst)?;
            bytes += entry_bytes(&std::fs::symlink_metadata(&dst)?);
        } else if ft.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&src)?, &dst)?;
            std::os::unix::fs::lchown(&dst, Some(m.uid()), Some(m.gid()))?;
            bytes += entry_bytes(&std::fs::symlink_metadata(&dst)?);
        } else if ft.is_file() {
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&dst)?;
            bytes += io::copy(&mut std::fs::File::open(&src)?, &mut out)?;
            out.set_permissions(std::fs::Permissions::from_mode(m.mode() & 0o1777))?;
            std::os::unix::fs::chown(&dst, Some(m.uid()), Some(m.gid()))?;
            let f = std::fs::File::options().write(true).open(&dst)?;
            f.set_modified(m.modified()?)?;
        }
    }
    std::fs::set_permissions(to, std::fs::Permissions::from_mode(meta.mode() & 0o1777))?;
    std::os::unix::fs::chown(to, Some(meta.uid()), Some(meta.gid()))?;
    Ok(bytes)
}

/// Writes a file only the daemon's user can read (`config.json` holds
/// secret values): replaces a leftover, refuses to follow a link, and
/// removes a partial write so no half a secret stays on disk.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

fn err(what: &str, e: impl std::fmt::Display) -> String {
    format!("{what}: {e}")
}

/// The copy's container id: fixed length, so no id is a prefix of another
/// (runsc resolves ids by prefix), and new per start, so a copy being
/// stopped never takes a newer copy's id, namespace or disk with it.
pub(crate) fn copy_key(fork: &str, name: &str) -> String {
    static STARTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = STARTS.fetch_add(1, Ordering::Relaxed);
    let h = blake3::hash(format!("{fork}\0{name}\0{n}").as_bytes()).to_hex();
    h[..16].to_owned()
}

impl Foreign {
    pub(crate) fn checkpoints_dir(&self, name: &str) -> PathBuf {
        self.ctx.paths.actor(name).join("checkpoints")
    }

    /// The checkpoints of `name`, oldest first.
    pub fn checkpoints(&self, name: &str) -> Vec<Checkpoint> {
        let Ok(entries) = std::fs::read_dir(self.checkpoints_dir(name)) else {
            return Vec::new();
        };
        let mut out: Vec<Checkpoint> = entries
            .flatten()
            .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
            .filter_map(|e| {
                let m: Meta =
                    serde_json::from_slice(&std::fs::read(e.path().join("meta.json")).ok()?)
                        .ok()?;
                Some(Checkpoint {
                    name: m.name,
                    lsn: m.lsn,
                    dir: e.path(),
                    at_ms: m.at_ms,
                    bytes: m.bytes,
                })
            })
            .collect();
        out.sort_by_key(|c| c.lsn);
        out
    }

    /// Checkpoints the running gVisor actor `name` at main's LSN `lsn`
    /// (§3): pause, copy the data directory, `runsc checkpoint
    /// --leave-running`, resume. `hold` keeps main's turns drained; it is
    /// dropped once main's calls to `name` wait in the daemon (the actor's
    /// call gate), so main runs on during the copy. `budget`: the room
    /// above `[log] disk_reserve`; a data directory bigger than it is not
    /// copied (no checkpoint, never a full disk).
    pub async fn checkpoint(
        &self,
        name: &str,
        lsn: u64,
        hold: Box<dyn std::any::Any + Send>,
        budget: Option<u64>,
    ) -> Result<Checkpoint, String> {
        let actor = lock(&self.actors).get(name).cloned();
        let a = actor.ok_or_else(|| format!("{name} is not running in this daemon"))?;
        if a.runtime.engine == Engine::Runc {
            return Err(format!("{name} runs under runc, which has no checkpoints"));
        }
        if a.status().state != State::Running {
            return Err(format!("{name} is {}", a.status().state.as_str()));
        }
        if let Some(c) = self.checkpoints(name).into_iter().find(|c| c.lsn == lsn) {
            return Ok(c);
        }
        let Some(_calls) = close_gate(&a.calls, hold).await else {
            return Err(format!(
                "an earlier checkpoint of {name} is still running: none at lsn {lsn}"
            ));
        };
        // Measured with main running again (review M14 M1). The checkpoint
        // holds the data and the sandbox's memory, which its limit bounds
        // (review M14 M2). A gVisor sandbox still writes its data directory
        // here, so this is only a first refusal: what is copied is measured
        // again once it is paused (#1597).
        if budget.is_some() {
            let bytes = if a.runtime.engine == Engine::Firecracker {
                let rootfs = self.ctx.paths.bundle(name).join("root.ext4");
                let root_bytes = std::fs::metadata(rootfs).map_err(|e| e.to_string())?.len();
                crate::microvm::DATA_BYTES
                    .saturating_add(a.decl.memory_bytes)
                    .saturating_add(root_bytes)
            } else {
                self.checkpoint_bytes(&a, name).await?
            };
            within(name, bytes, budget)?;
        }
        let env = &self.ctx.env;
        let root = self.checkpoints_dir(name);
        let tmp = root.join(format!(".tmp-{}", dir_name(lsn)));
        let r = self.checkpoint_into(&a, name, lsn, &tmp, budget).await;
        if r.is_err() {
            let tmp = tmp.clone();
            let _ = env
                .blocking("foreign-checkpoint-clean", move || {
                    std::fs::remove_dir_all(tmp)
                })
                .await;
        }
        r
    }

    /// What a gVisor checkpoint of `name` takes up to: its data directory
    /// and the sandbox's memory limit.
    async fn checkpoint_bytes(
        &self,
        a: &crate::supervisor::Actor,
        name: &str,
    ) -> Result<u64, String> {
        let data = self.ctx.paths.data_dir(name);
        let bytes = self
            .ctx
            .env
            .blocking("foreign-checkpoint-size", move || dir_bytes(&data))
            .await
            .ok_or("checkpoint size task dropped")?
            .map_err(|e| err("measuring the data directory", e))?;
        Ok(bytes.saturating_add(a.decl.memory_bytes))
    }

    async fn checkpoint_into(
        &self,
        a: &crate::supervisor::Actor,
        name: &str,
        lsn: u64,
        tmp: &Path,
        budget: Option<u64>,
    ) -> Result<Checkpoint, String> {
        if a.runtime.engine == Engine::Firecracker {
            return self.checkpoint_microvm(a, name, lsn, tmp).await;
        }
        let env = &self.ctx.env;
        let root = self.checkpoints_dir(name);
        let final_dir = root.join(dir_name(lsn));
        let data = self.ctx.paths.data_dir(name);
        let log = self.ctx.paths.log(name);
        let id = container_id(name);
        {
            let (root, tmp) = (root.clone(), tmp.to_path_buf());
            env.blocking("foreign-checkpoint-dir", move || {
                // Leftovers of failed or interrupted checkpoints (memory
                // images, which hold secrets).
                for e in std::fs::read_dir(&root).into_iter().flatten().flatten() {
                    if e.file_name().to_string_lossy().starts_with(".tmp-") {
                        let _ = std::fs::remove_dir_all(e.path());
                    }
                }
                private_dir(&tmp.join("image"))
            })
            .await
            .ok_or("checkpoint directory task dropped")?
            .map_err(|e| err("checkpoint directory", e))?;
        }
        // No connection may hang across the checkpoint.
        a.pool.clear();
        let started = env.clock.monotonic();
        let rt = &a.runtime;
        let ok = |r: io::Result<Option<i32>>, what: &str| match r {
            Ok(Some(0)) => Ok(()),
            Ok(code) => Err(format!("runsc {what} exited with {code:?}")),
            Err(e) => Err(err(&format!("runsc {what}"), e)),
        };
        let version = tmp.join("runsc-version");
        let _ = run_quick(env, rt.version(&version), QUICK).await;
        let pause = env
            .procs
            .spawn(rt.pause(&id, false, &log))
            .await
            .map_err(|e| err("runsc pause", e))?;
        // From here every return goes through the resume: a pause that exits
        // non-zero or is killed at its timeout may have paused the sandbox.
        let paused = ok(
            wait_quick(env, pause.as_ref(), "pause", QUICK).await,
            "pause",
        );
        // Measured again now that the guest cannot write it: the copy is
        // what is compared with the room (#1597).
        let fits = match paused {
            Ok(()) if budget.is_some() => self
                .checkpoint_bytes(a, name)
                .await
                .and_then(|bytes| within(name, bytes, budget)),
            r => r,
        };
        let copied = match fits {
            Ok(()) => {
                let (data, to) = (data.clone(), tmp.join("data"));
                env.blocking("foreign-checkpoint-copy", move || copy_tree(&data, &to))
                    .await
                    .ok_or_else(|| "copy task dropped".to_owned())
                    .and_then(|r| r.map_err(|e| err("copying the data directory", e)))
            }
            Err(e) => Err(e),
        };
        let saved = match &copied {
            Ok(_) => ok(
                run_quick(env, rt.checkpoint(&id, &tmp.join("image"), &log), QUICK).await,
                "checkpoint",
            ),
            Err(e) => Err(e.clone()),
        };
        // Always resume, whatever failed.
        if let Err(error) = resume(env, rt, &id, &log).await {
            a.stop_after_checkpoint(env, &error);
            return Err(error);
        }
        saved?;
        let bytes = copied?;
        let paused_ms = env.clock.monotonic().saturating_sub(started).as_millis();
        let meta = Meta {
            name: name.to_owned(),
            lsn,
            image: a.decl.image.clone(),
            platform: match &a.runtime.engine {
                Engine::Runsc { platform } => platform.clone(),
                Engine::Runc | Engine::Firecracker => String::new(),
            },
            runsc: String::new(),
            port: a.decl.port,
            at_ms: env.clock.wall_ms(),
            bytes,
            microvm: None,
        };
        let keep = self.cfg.checkpoints_kept.max(1);
        let (root2, tmp) = (root.clone(), tmp.to_path_buf());
        let spec = lock(&a.spec).clone();
        if spec.is_empty() {
            return Err(format!("{name} has no runtime spec: it is not running"));
        }
        let done = env
            .blocking("foreign-checkpoint-finish", move || -> io::Result<()> {
                let mut meta = meta;
                meta.runsc = std::fs::read_to_string(&version)
                    .unwrap_or_default()
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .trim_start_matches("runsc version ")
                    .to_owned();
                let _ = std::fs::remove_file(&version);
                write_private(&tmp.join("config.json"), &spec)?;
                let meta = serde_json::to_vec_pretty(&meta).map_err(io::Error::other)?;
                write_private(&tmp.join("meta.json"), &meta)?;
                let _ = std::fs::remove_dir_all(&final_dir);
                std::fs::rename(&tmp, &final_dir)?;
                prune(&root2, keep);
                Ok(())
            })
            .await
            .ok_or("checkpoint task dropped")?;
        done.map_err(|e| err("writing the checkpoint", e))?;
        tracing::info!(name, lsn, bytes, paused_ms, "checkpointed a foreign actor");
        self.checkpoints(name)
            .into_iter()
            .find(|c| c.lsn == lsn)
            .ok_or_else(|| format!("checkpoint {lsn} of {name} is missing"))
    }

    /// Starts a fork's copy of `spec.name` from `spec.checkpoint` (§4):
    /// its own data copy in a new directory under `spec.dir`, network
    /// namespace and cgroup, `runsc restore`, and a bridge connection that
    /// proves it answers.
    pub async fn start_copy(&self, spec: CopySpec) -> Result<Arc<Copy>, String> {
        let env = self.ctx.env.clone();
        let ck = spec.checkpoint.dir.clone();
        let meta: Meta = serde_json::from_slice(
            &std::fs::read(ck.join("meta.json")).map_err(|e| err("checkpoint meta.json", e))?,
        )
        .map_err(|e| err("checkpoint meta.json", e))?;
        if meta.microvm.is_some() {
            return self.start_microvm_copy(spec, meta).await;
        }
        let key = copy_key(&spec.fork, &spec.name);
        let id = format!("kronik-copy-{key}");
        let netns = self.ctx.paths.netns_dir().join(format!("copy-{key}"));
        let sock_dir = self.ctx.paths.sock_root().join(format!("copy-{key}"));
        let cgroup = format!("{}/copy-{key}", self.ctx.cgroup_parent);
        let dir = spec.dir.join(&key);
        let bundle = dir.join("bundle");
        let log = dir.join("output.log");
        let runtime = Runtime {
            engine: Engine::Runsc {
                platform: if meta.platform.is_empty() {
                    "systrap".into()
                } else {
                    meta.platform.clone()
                },
            },
            program: self.cfg.runsc_path.clone(),
            root: self.ctx.paths.run.join("runsc"),
        };
        let admission = self.ctx.admit_image().await;
        if let Some(room) = self.ctx.write_budget(spec.dir.clone()).await?
            && meta.bytes > room
        {
            return Err(format!(
                "the copy needs {} bytes, more than the {room} bytes free above [log] disk_reserve",
                meta.bytes
            ));
        }
        let mut pending = {
            let (dir, bundle, netns, sock_dir) =
                (dir.clone(), bundle.clone(), netns.clone(), sock_dir.clone());
            let ck = ck.clone();
            let cgroup = cgroup.clone();
            env.blocking("foreign-copy-prepare", move || -> io::Result<_> {
                let _admission = admission;
                let _ = std::fs::remove_dir_all(&dir);
                private_dir(&dir)?;
                let pending = RemoveDirOnDrop(dir.clone());
                copy_tree(&ck.join("data"), &dir.join("data"))?;
                let mut spec: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(ck.join("config.json"))?)
                        .map_err(io::Error::other)?;
                copy_spec(&mut spec, &dir.join("data"), &netns, &cgroup);
                private_dir(&bundle)?;
                write_private(
                    &bundle.join("config.json"),
                    &serde_json::to_vec_pretty(&spec).map_err(io::Error::other)?,
                )?;
                let _ = crate::sys::delete_netns(&netns);
                std::fs::create_dir_all(netns.parent().unwrap_or(Path::new("/")))?;
                crate::sys::create_netns(&netns)?;
                let _ = std::fs::remove_dir_all(&sock_dir);
                private_dir(&sock_dir)?;
                Ok(pending)
            })
            .await
            .ok_or("copy preparation task dropped")?
            .map_err(|e| err("preparing the copy", e))?
        };
        let copy = Arc::new(CopyInner {
            env: env.clone(),
            name: spec.name.clone(),
            id: id.clone(),
            runtime: runtime.clone(),
            dialer: Dialer::PortForward {
                runtime: runtime.clone(),
                id: id.clone(),
                port: u16::try_from(meta.port).unwrap_or(0),
                sock_dir: sock_dir.clone(),
                log: log.clone(),
            },
            pool: Pool::default(),
            netns,
            sock_dir,
            dir,
            log: log.clone(),
            stopped: AtomicBool::new(false),
            vm: None,
        });
        pending.0.clear(); // CopyInner now owns cleanup, including failed restores.
        {
            let mut all = lock(&self.copies);
            all.retain(|c| c.strong_count() > 0);
            all.push(Arc::downgrade(&copy));
        }
        let restored = run_quick(
            &env,
            runtime.restore(&bundle, &id, &ck.join("image"), &log),
            QUICK,
        )
        .await;
        if !matches!(restored, Ok(Some(0))) {
            copy.stop_now().await;
            return Err(format!(
                "runsc restore of {} failed ({restored:?}); see {}",
                spec.name,
                log.display()
            ));
        }
        // runsc read the spec when it restored the container; the copy with
        // the secret values goes now, as production's does once it runs.
        {
            let config = bundle.join("config.json");
            let _ = env
                .blocking("foreign-copy-config", move || std::fs::remove_file(config))
                .await;
        }
        let started = env.clock.monotonic();
        loop {
            match crate::bridge::dial(&env, &copy.pool, &copy.dialer).await {
                Ok(sender) => {
                    copy.pool.put(sender);
                    break;
                }
                Err(e) if env.clock.monotonic().saturating_sub(started) > COPY_READY => {
                    copy.stop_now().await;
                    return Err(format!("the copy of {} does not answer: {e}", spec.name));
                }
                Err(_) => env.clock.sleep(Duration::from_millis(50)).await,
            }
        }
        tracing::info!(fork = %spec.fork, name = %spec.name, lsn = spec.checkpoint.lsn, id, "started a fork copy of a foreign actor");
        Ok(Arc::new(Copy(copy)))
    }
}

/// The checkpoint's runtime spec for a copy: its data directory, network
/// namespace and cgroup.
fn copy_spec(spec: &mut serde_json::Value, data: &Path, netns: &Path, cgroup: &str) {
    if let Some(mounts) = spec["mounts"].as_array_mut() {
        for m in mounts {
            if m["destination"] == "/data" {
                m["source"] = data.display().to_string().into();
            }
        }
    }
    if let Some(nss) = spec["linux"]["namespaces"].as_array_mut() {
        for n in nss {
            if n["type"] == "network" {
                n["path"] = netns.display().to_string().into();
            }
        }
    }
    spec["linux"]["cgroupsPath"] = cgroup.into();
}

/// Deletes the oldest checkpoints beyond `keep`.
pub(crate) fn prune(root: &Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .map(|e| e.path())
        .collect();
    dirs.sort();
    let excess = dirs.len().saturating_sub(keep);
    for d in dirs.into_iter().take(excess) {
        if let Err(e) = std::fs::remove_dir_all(&d) {
            tracing::warn!(path = %d.display(), error = %e, "could not delete an old checkpoint");
        }
    }
}

/// A fork's copy of a foreign actor.
pub struct Copy(pub(crate) Arc<CopyInner>);

pub(crate) struct CopyInner {
    pub(crate) env: Env,
    pub(crate) name: String,
    pub(crate) id: String,
    pub(crate) runtime: Runtime,
    pub(crate) dialer: Dialer,
    pub(crate) pool: Pool,
    pub(crate) netns: PathBuf,
    pub(crate) sock_dir: PathBuf,
    pub(crate) dir: PathBuf,
    pub(crate) log: PathBuf,
    pub(crate) stopped: AtomicBool,
    pub(crate) vm: Option<Arc<crate::microvm::Vm>>,
}

impl CopyInner {
    /// Kills and deletes the container, its namespace, sockets and disk.
    pub(crate) async fn stop_now(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        self.pool.clear();
        self.removal().await;
    }

    /// What stopping does once the copy is unreachable, as an owned future.
    fn removal(&self) -> impl Future<Output = ()> + Send + 'static {
        let (env, runtime, id, log) = (
            self.env.clone(),
            self.runtime.clone(),
            self.id.clone(),
            self.log.clone(),
        );
        let (name, netns, sock, dir) = (
            self.name.clone(),
            self.netns.clone(),
            self.sock_dir.clone(),
            self.dir.clone(),
        );
        let vm = self.vm.clone();
        async move {
            if let Some(vm) = &vm {
                // The whole cgroup, not only the process this daemon started:
                // another process of the VM that is still exiting keeps the
                // group busy, and `remove_files` refuses a busy group, which
                // left the copy's jail, cgroup and data behind for good.
                let _ = vm.child.kill().await;
                if let Err(error) = vm.kill(&env).await {
                    tracing::error!(name = %name, %error, "microVM copy did not exit; retaining its backing files");
                    return;
                }
                if env.timeout(QUICK, vm.child.wait()).await.is_err() {
                    tracing::error!(name = %name, "microVM copy did not reap; retaining its backing files");
                    return;
                }
            } else {
                let _ = run_quick(&env, runtime.kill(&id, "KILL", &log), QUICK).await;
                let _ = run_quick(&env, runtime.delete(&id, &log), QUICK).await;
            }
            let copy = name.clone();
            let _ = env
                .blocking("foreign-copy-cleanup", move || {
                    if let Some(vm) = vm {
                        if let Err(error) = vm.remove_files() {
                            tracing::warn!(name = %copy, %error, "deleting a microVM copy's jail failed");
                        }
                    } else {
                        let _ = crate::sys::delete_netns(&netns);
                        let _ = std::fs::remove_dir_all(&sock);
                    }
                    let _ = std::fs::remove_dir_all(&dir);
                })
                .await;
            tracing::info!(name = %name, id = %id, "stopped a fork copy of a foreign actor");
        }
    }
}

impl Drop for CopyInner {
    /// A copy nobody stopped, because the replay or proposal that started
    /// it was cancelled (review M14 M3), holds production data and secret
    /// values in its memory: stopped now.
    fn drop(&mut self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            self.env.spawn("fork-copy-stop", self.removal());
        }
    }
}

impl ForeignCopy for Copy {
    fn http(&self, req: HttpRequest) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        let c = self.0.clone();
        Box::pin(async move { crate::bridge::send(&c.env, &c.pool, &c.dialer, &c.name, req).await })
    }

    fn stop(&self) -> BoxFuture<'static, ()> {
        let c = self.0.clone();
        Box::pin(async move { c.stop_now().await })
    }
}

/// Closes an actor's call gate and drops `hold`, which keeps main's turns
/// drained: main has no call in flight, from here its calls wait for the
/// checkpoint, and its other turns run. In a cluster, calls of other shards'
/// actors can be in flight (ADR 0180): the gate closes behind them, which
/// end with their callers' timeouts, with main's later calls behind it.
/// `None`: an earlier checkpoint still holds it (its snapshot request gone,
/// H1), and waiting would hold main's calls for that one too (review M14
/// P1).
async fn close_gate(
    calls: &RwLock<()>,
    hold: Box<dyn std::any::Any + Send>,
) -> Option<RwLockWriteGuard<'_, ()>> {
    if calls.try_read().is_err() {
        return None;
    }
    let mut write = std::pin::pin!(calls.write());
    // The first poll takes the gate, or a place in its queue.
    let first = std::future::poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await;
    drop(hold);
    match first {
        Poll::Ready(gate) => Some(gate),
        Poll::Pending => Some(write.await),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR 0180: a call of another shard's actor in flight delays the
    /// checkpoint, not main's turns, whose calls wait behind the gate; a
    /// second checkpoint does not wait.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)] // spawn
    async fn the_gate_closes_behind_the_calls_in_flight() {
        let calls = Arc::new(RwLock::new(()));
        let call = calls.read().await;
        let hold = Arc::new(());
        let (gate, held) = (calls.clone(), hold.clone());
        let checkpoint = tokio::spawn(async move {
            let gate = close_gate(&gate, Box::new(held)).await;
            assert!(gate.is_some());
            std::future::pending::<()>().await;
        });
        while Arc::strong_count(&hold) > 1 {
            tokio::task::yield_now().await;
        }
        assert!(!checkpoint.is_finished());
        assert!(calls.try_read().is_err(), "main's calls wait");
        assert!(close_gate(&calls, Box::new(())).await.is_none());
        drop(call);
        while calls.try_write().is_ok() {
            tokio::task::yield_now().await;
        }
        assert!(close_gate(&calls, Box::new(())).await.is_none());
        checkpoint.abort();
        let _ = checkpoint.await;
        assert!(close_gate(&calls, Box::new(())).await.is_some());
    }

    /// The copy disk can be separate from both the log and the blobs. Check
    /// it under admission, and release admission even on a partial copy (#1901).
    #[tokio::test]
    async fn a_failed_copy_releases_admission_and_removes_its_data() {
        use kronik_core::env::test_fs::{FsCall, Then, hooked};
        use std::sync::OnceLock;

        for reserve in [0, 1, u64::MAX] {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = crate::test_support::config(tmp.path());
            cfg.disk_reserve = reserve;
            let dir = tmp.path().join("branch");
            let mut env = Env::real(tokio::runtime::Handle::current());
            let admission = Arc::new(OnceLock::<Arc<tokio::sync::Mutex<()>>>::new());
            let (expected, lock) = (dir.clone(), admission.clone());
            env.fs = hooked(env.fs, move |call| {
                if let FsCall::Available(path) = call {
                    assert_ne!(reserve, 0);
                    assert_eq!(path, &expected);
                    assert!(lock.get().unwrap().try_lock().is_err());
                }
                Then::Forward
            });
            let f = Foreign::new(env, cfg);
            admission.set(f.ctx.image_admission.clone()).unwrap();
            let ck = f.checkpoints_dir("echo").join(dir_name(1));
            std::fs::create_dir_all(ck.join("data")).unwrap();
            std::fs::write(ck.join("data/file"), [1]).unwrap();
            std::fs::write(
                ck.join("meta.json"),
                r#"{"name":"echo","lsn":1,"image":"","platform":"","port":80,"at_ms":0,"bytes":1}"#,
            )
            .unwrap();
            // No config.json: if there is room, fail after copying the data.
            let spec = CopySpec {
                fork: "test".into(),
                name: "echo".into(),
                checkpoint: f.checkpoints("echo").pop().unwrap(),
                dir: dir.clone(),
            };
            let why = f.start_copy(spec).await.err().unwrap();
            assert!(
                why.contains(if reserve == u64::MAX {
                    "disk_reserve"
                } else {
                    "preparing the copy"
                }),
                "{why}"
            );
            assert!(f.ctx.image_admission.try_lock().is_ok());
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
        }
    }

    /// As images are unpacked (oci.rs): a checkpoint's or a copy's data keeps
    /// modes and the sticky bit, never setuid or setgid.
    #[test]
    fn copied_data_keeps_modes_but_not_setid_bits() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let from = tmp.path().join("from");
        for (dir, mode) in [("shared", 0o2777), ("sticky", 0o1777)] {
            std::fs::create_dir_all(from.join(dir)).unwrap();
            std::fs::set_permissions(from.join(dir), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        std::fs::write(from.join("suid"), b"x").unwrap();
        std::fs::set_permissions(from.join("suid"), std::fs::Permissions::from_mode(0o4755))
            .unwrap();
        let to = tmp.path().join("to");
        let bytes = copy_tree(&from, &to).unwrap();
        // The file's byte and the blocks of the directories it made (#1699).
        let blocks = |p: &str| std::fs::symlink_metadata(to.join(p)).unwrap().blocks() * 512;
        assert_eq!(bytes, 1 + blocks("shared") + blocks("sticky"));
        let mode = |p: &str| std::fs::metadata(to.join(p)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode("shared"), 0o777);
        assert_eq!(mode("sticky"), 0o1777);
        assert_eq!(mode("suid"), 0o755);
        assert_eq!(std::fs::read(to.join("suid")).unwrap(), b"x");
    }

    #[test]
    fn a_copy_spec_gets_its_own_disk_namespace_and_cgroup() {
        let mut spec = serde_json::json!({
            "root": {"path": "/srv/foreign/pg/rootfs", "readonly": true},
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc"},
                {"destination": "/data", "type": "bind", "source": "/srv/foreign/pg/data"}
            ],
            "linux": {
                "namespaces": [{"type": "pid"}, {"type": "network", "path": "/run/kronik/netns/pg"}],
                "cgroupsPath": "kronik/pg"
            }
        });
        copy_spec(
            &mut spec,
            Path::new("/srv/branches/f-1/foreign/pg/data"),
            Path::new("/run/kronik/netns/copy-k"),
            "kronik/copy-k",
        );
        assert_eq!(spec["mounts"][0]["source"], "proc");
        assert_eq!(
            spec["mounts"][1]["source"],
            "/srv/branches/f-1/foreign/pg/data"
        );
        assert_eq!(
            spec["linux"]["namespaces"][0],
            serde_json::json!({"type": "pid"})
        );
        assert_eq!(
            spec["linux"]["namespaces"][1]["path"],
            "/run/kronik/netns/copy-k"
        );
        assert_eq!(spec["linux"]["cgroupsPath"], "kronik/copy-k");
        // The image's root filesystem is shared, read-only.
        assert_eq!(spec["root"]["path"], "/srv/foreign/pg/rootfs");
    }

    #[test]
    fn copy_ids_have_one_length_and_are_new_per_start() {
        let a = copy_key("f-1", "pg");
        assert_eq!(a.len(), 16);
        assert_ne!(a, copy_key("f-1", "pg"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_kill_after_resume_retries_reports_both_failures() {
        let dir = tempfile::tempdir().unwrap();
        let calls = dir.path().join("calls");
        let program = dir.path().join("runsc");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\necho \"$3 $4\" >> {}\n[ \"$3\" = resume ] && exit 1\nexit 2\n",
                calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let rt = Runtime {
            engine: Engine::Runsc {
                platform: "systrap".into(),
            },
            program,
            root: dir.path().join("root"),
        };
        let env = Env::real(tokio::runtime::Handle::current());
        let e = resume(&env, &rt, "x", &dir.path().join("log"))
            .await
            .unwrap_err();
        assert!(e.contains("runsc resume failed: exit status 1"), "{e}");
        assert!(e.contains("runsc kill failed: exit status 2"), "{e}");
        assert!(!e.contains("killed") && !e.contains("restart"), "{e}");
        assert_eq!(
            std::fs::read_to_string(&calls).unwrap(),
            "resume x\nresume x\nresume x\nkill x\n"
        );
    }

    /// A pause that fails may have paused the sandbox before it exited or
    /// was killed at its timeout: it is resumed too, with KILL as a last
    /// resort (#1340).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_pause_is_resumed() {
        let dir = tempfile::tempdir().unwrap();
        let (calls, resumed) = (dir.path().join("calls"), dir.path().join("resumed"));
        let program = dir.path().join("runsc");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nshift 2\necho \"$*\" >> {}\n[ \"$1\" = pause ] && exit 1\n\
                 [ \"$1\" = resume ] && exit \"$(cat {})\"\nexit 0\n",
                calls.display(),
                resumed.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let f = Foreign::new(env, crate::test_support::config(dir.path()));
        let runtime = Runtime {
            engine: Engine::Runsc {
                platform: "systrap".into(),
            },
            program,
            root: dir.path().join("root"),
        };
        let decl = kronik_proto::log::v1::ForeignActor {
            name: "echo".into(),
            ..Default::default()
        };
        let a = crate::supervisor::Actor::new(&f.ctx, decl, runtime, None);
        let tmp = f.checkpoints_dir("echo").join(".tmp-x");
        let id = container_id("echo");

        std::fs::write(&resumed, "0").unwrap();
        let e = f
            .checkpoint_into(&a, "echo", 5, &tmp, None)
            .await
            .unwrap_err();
        assert!(e.contains("runsc pause exited with Some(1)"), "{e}");
        assert_eq!(
            std::fs::read_to_string(&calls).unwrap(),
            format!("--version\npause {id}\nresume {id}\n")
        );

        std::fs::remove_file(&calls).unwrap();
        std::fs::write(&resumed, "1").unwrap();
        let e = f
            .checkpoint_into(&a, "echo", 5, &tmp, None)
            .await
            .unwrap_err();
        assert!(e.contains("sent KILL to the sandbox"), "{e}");
        assert_eq!(
            std::fs::read_to_string(&calls).unwrap(),
            format!(
                "--version\npause {id}\n{}kill {id} KILL\n",
                format!("resume {id}\n").repeat(3)
            )
        );
    }

    /// The data directory compared with the room is the paused one: a guest
    /// that grew it until `runsc pause` returned gets no checkpoint and is
    /// resumed, a paused tree that fits is copied, and one that cannot be
    /// read is not (#1597). A tree of regular files counts their lengths.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_data_compared_with_the_room_is_the_paused_one() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let f = Foreign::new(env, crate::test_support::config(dir.path()));
        let data = f.ctx.paths.data_dir("echo");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("small"), [1; 10]).unwrap();
        let calls = dir.path().join("calls");
        let program = dir.path().join("runsc");
        // The guest writes 4 KiB more before the pause takes effect.
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nshift 2\necho \"$*\" >> {}\n\
                 [ \"$1\" = pause ] && head -c 4096 /dev/zero > {}\nexit 0\n",
                calls.display(),
                data.join("grown").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let runtime = Runtime {
            engine: Engine::Runsc {
                platform: "systrap".into(),
            },
            program,
            root: dir.path().join("root"),
        };
        let decl = kronik_proto::log::v1::ForeignActor {
            name: "echo".into(),
            memory_bytes: 100,
            ..Default::default()
        };
        let a = crate::supervisor::Actor::new(&f.ctx, decl, runtime, None);
        *lock(&a.spec) = b"{}".to_vec();
        let tmp = f.checkpoints_dir("echo").join(".tmp-x");
        let id = container_id("echo");

        assert_eq!(f.checkpoint_bytes(&a, "echo").await.unwrap(), 110);
        let e = f
            .checkpoint_into(&a, "echo", 5, &tmp, Some(1000))
            .await
            .unwrap_err();
        assert!(
            e.contains("take up to 4206 bytes") && e.contains("disk_reserve"),
            "{e}"
        );
        assert_eq!(
            std::fs::read_to_string(&calls).unwrap(),
            format!("--version\npause {id}\nresume {id}\n")
        );
        assert!(!tmp.join("data").exists(), "nothing was copied");

        std::fs::remove_file(&calls).unwrap();
        let c = f
            .checkpoint_into(&a, "echo", 5, &tmp, Some(5000))
            .await
            .unwrap();
        assert_eq!(c.bytes, 4106);
        assert_eq!(std::fs::read(c.dir.join("data/small")).unwrap(), [1; 10]);
        assert!(
            std::fs::read_to_string(&calls)
                .unwrap()
                .contains("checkpoint --image-path=")
        );

        std::fs::remove_dir_all(&data).unwrap();
        std::fs::remove_file(&calls).unwrap();
        let e = f
            .checkpoint_into(&a, "echo", 6, &tmp, Some(u64::MAX))
            .await
            .unwrap_err();
        assert!(e.contains("measuring the data directory"), "{e}");
        assert_eq!(
            std::fs::read_to_string(&calls).unwrap(),
            format!("--version\npause {id}\nresume {id}\n")
        );
        assert!(!tmp.join("data").exists(), "nothing was copied");
    }

    /// A directory, and a symlink whose target does not fit in its inode,
    /// take a block of the file system, which the copy allocates again, but
    /// their lengths count nothing or the target (#1699). A paused tree that
    /// fits by those lengths and not by its blocks gets no checkpoint: pause
    /// and resume run, `runsc checkpoint` does not, and nothing is copied.
    /// With room for the blocks it is copied, and the checkpoint's bytes,
    /// which a fork's copy is refused by, are what the copy allocated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn directory_and_symlink_blocks_count_against_the_room() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        // What the file system allocates, measured beside the data directory.
        let long = "t".repeat(200);
        let probe = dir.path().join("probe");
        std::fs::create_dir(&probe).unwrap();
        symlink(&long, probe.join("long")).unwrap();
        let allocated = |p: &Path| std::fs::symlink_metadata(p).unwrap().blocks() * 512;
        let (dir_blocks, link_blocks) = (allocated(&probe), allocated(&probe.join("long")));
        let env = Env::real(tokio::runtime::Handle::current());
        let f = Foreign::new(env, crate::test_support::config(dir.path()));
        let data = f.ctx.paths.data_dir("echo");
        let calls = dir.path().join("calls");
        let program = dir.path().join("runsc");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nshift 2\necho \"$*\" >> {}\nexit 0\n",
                calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let runtime = Runtime {
            engine: Engine::Runsc {
                platform: "systrap".into(),
            },
            program,
            root: dir.path().join("root"),
        };
        let decl = kronik_proto::log::v1::ForeignActor {
            name: "echo".into(),
            memory_bytes: 100,
            ..Default::default()
        };
        let a = crate::supervisor::Actor::new(&f.ctx, decl, runtime, None);
        *lock(&a.spec) = b"{}".to_vec();
        let tmp = f.checkpoints_dir("echo").join(".tmp-x");
        let id = container_id("echo");

        for (links, blocks, lsn) in [(false, dir_blocks, 5), (true, link_blocks, 6)] {
            if blocks == 0 {
                eprintln!("skipped: the file system allocates no block (links: {links})");
                continue;
            }
            // Beside a 10-byte file, a directory holding 1024 empty ones (it
            // takes several blocks itself), or one holding 16 symlinks to the
            // 200-byte target: each entry and whether it is a symlink.
            let (top, inner, count) = if links {
                ("s", "l", 16)
            } else {
                ("d", "e", 1024)
            };
            let entries: Vec<(String, bool)> = std::iter::once((top.to_owned(), false))
                .chain((0..count).map(|i| (format!("{top}/{inner}{i}"), links)))
                .collect();
            let _ = std::fs::remove_dir_all(&data);
            std::fs::create_dir_all(&data).unwrap();
            std::fs::write(data.join("file"), [1; 10]).unwrap();
            for (n, link) in &entries {
                match link {
                    false => std::fs::create_dir(data.join(n)).unwrap(),
                    true => symlink(&long, data.join(n)).unwrap(),
                }
            }
            let taken = |root: &Path| {
                entries
                    .iter()
                    .map(|(n, _)| allocated(&root.join(n)))
                    .sum::<u64>()
            };
            let need = 10 + taken(&data) + 100;
            assert_eq!(f.checkpoint_bytes(&a, "echo").await.unwrap(), need);

            let _ = std::fs::remove_file(&calls);
            let e = f
                .checkpoint_into(&a, "echo", lsn, &tmp, Some(need - 1))
                .await
                .unwrap_err();
            assert!(
                e.contains(&format!("take up to {need} bytes")) && e.contains("disk_reserve"),
                "{e}"
            );
            assert_eq!(
                std::fs::read_to_string(&calls).unwrap(),
                format!("--version\npause {id}\nresume {id}\n")
            );
            assert!(!tmp.join("data").exists(), "nothing was copied");
            assert!(f.checkpoints("echo").iter().all(|c| c.lsn != lsn));

            std::fs::remove_file(&calls).unwrap();
            let c = f
                .checkpoint_into(&a, "echo", lsn, &tmp, Some(need))
                .await
                .unwrap();
            // What the copy allocated: its directories, filled in another
            // order, can take more blocks than the paused ones.
            let copied = c.dir.join("data");
            assert_eq!(c.bytes, 10 + taken(&copied));
            for (n, link) in &entries {
                let m = std::fs::symlink_metadata(copied.join(n)).unwrap();
                assert!(if *link { m.is_symlink() } else { m.is_dir() }, "{n}");
            }
            assert!(
                std::fs::read_to_string(&calls)
                    .unwrap()
                    .contains("checkpoint --image-path=")
            );
        }
    }

    #[test]
    fn prune_keeps_the_newest_checkpoints() {
        let dir = tempfile::tempdir().unwrap();
        for lsn in [5, 40, 300, 7] {
            std::fs::create_dir(dir.path().join(dir_name(lsn))).unwrap();
        }
        std::fs::create_dir(dir.path().join(".tmp-x")).unwrap();
        prune(dir.path(), 2);
        let left = crate::test_support::names(dir.path());
        assert_eq!(left, [".tmp-x", &dir_name(40), &dir_name(300)]);
    }
}
