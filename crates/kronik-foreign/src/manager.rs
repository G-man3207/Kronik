//! [`Foreign`]: the daemon's foreign actors (docs/design/m7-foreign.md).
//! The node calls it as a [`ForeignHost`] (reconcile at start and after
//! every add or remove, and the bridge for `foreign://`); the API calls it
//! to validate an add, to show status and to read logs.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kronik_core::env::{BoxFuture, Env, HttpRequest, HttpResponse, NetError};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::sync::lock;
use kronik_effects::foreign::{Declarations, ForeignHost, SecretSource, unavailable, valid_name};
use kronik_proto::log::v1 as pb;

use crate::blobs::BlobStore;
use crate::fetch::{FetchOptions, Resolved};
use crate::image::{ImageError, ImageRef};
use crate::runtime::{Engine, Runtime, find_runc, is_executable, run_quick};
use crate::supervisor::{Actor, Ctx, Paths, State, Status, secret_binding, supervise};

/// The tested gVisor release (ADR 0003).
pub const TESTED_RUNSC: &str = "release-20261019.0";
/// How long reconcile waits for newly started actors in total.
const RECONCILE_WAIT: Duration = Duration::from_secs(30);
/// How long a call waits for a starting or restarting actor.
const CALL_WAIT: Duration = Duration::from_secs(10);

/// `[foreign] platform`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// `systrap`, as the brief says; `kvm` only when chosen.
    Auto,
    Systrap,
    Kvm,
}

/// An actor's isolation level (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    Gvisor,
    Trusted,
    Microvm,
}

impl Isolation {
    pub fn parse(s: &str) -> Option<Isolation> {
        match s {
            "gvisor" => Some(Isolation::Gvisor),
            "trusted" => Some(Isolation::Trusted),
            "microvm" => Some(Isolation::Microvm),
            _ => None,
        }
    }

    pub fn from_pb(v: i32) -> Option<Isolation> {
        match pb::Isolation::try_from(v).ok()? {
            pb::Isolation::Gvisor => Some(Isolation::Gvisor),
            pb::Isolation::Trusted => Some(Isolation::Trusted),
            pb::Isolation::Microvm => Some(Isolation::Microvm),
            pb::Isolation::Unspecified => None,
        }
    }

    pub fn to_pb(self) -> i32 {
        (match self {
            Isolation::Gvisor => pb::Isolation::Gvisor,
            Isolation::Trusted => pb::Isolation::Trusted,
            Isolation::Microvm => pb::Isolation::Microvm,
        }) as i32
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Isolation::Gvisor => "gvisor",
            Isolation::Trusted => "trusted",
            Isolation::Microvm => "microvm",
        }
    }
}

/// The warning every `trusted` add carries.
pub const TRUSTED_WARNING: &str = "isolation trusted runs the image with plain runc and the host kernel: only use it for images you trust";

/// The foreign boundary established before the daemon starts any threads.
#[derive(Debug, Clone)]
pub enum Privilege {
    Root,
    Userns { cgroup: String },
    Unavailable(String),
}

/// The daemon's settings for foreign actors.
#[derive(Debug, Clone)]
pub struct ForeignConfig {
    /// Kronik's data directory; foreign actors live under `foreign/`.
    pub data_dir: PathBuf,
    /// `[foreign] run_dir` (default `/run/kronik`).
    pub run_dir: PathBuf,
    /// `[foreign] runsc_path`.
    pub runsc_path: PathBuf,
    pub platform: Platform,
    /// Registries (`host:port`) pulled over plain HTTP. Tests only; not in
    /// `kronik.toml`.
    pub insecure_registries: Vec<String>,
    /// Directory of the verified, pinned microVM tool bundle.
    pub microvm_dir: PathBuf,
    /// Minimum free bytes retained on persistent storage.
    pub disk_reserve: u64,
    pub privilege: Privilege,
    /// `[foreign] layout_dirs`: directories whose `oci-layout:` images an
    /// `operate` token may add; any other directory needs `admin` (§4).
    pub layout_dirs: Vec<PathBuf>,
    /// `[foreign] pull_timeout`: the longest one image fetch may take.
    pub pull_timeout: Duration,
    /// `[foreign] start_timeout`: how long a started sandbox may take to answer
    /// on its port.
    pub start_timeout: Duration,
    /// `[foreign] checkpoints_kept`: checkpoints per actor (M14).
    pub checkpoints_kept: usize,
}

/// `kronik foreign add` as the API received it.
#[derive(Debug, Clone, Default)]
pub struct AddRequest {
    pub name: String,
    pub image: String,
    pub port: u32,
    pub cpu_millis: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub isolation: Option<String>,
    pub secrets: Vec<String>,
    /// The caller may read an `oci-layout:` directory outside
    /// `layout_dirs` (the `admin` scope).
    pub any_layout_dir: bool,
    /// `recorded` (default) or `sandbox` (M14).
    pub fork_mode: Option<String>,
}

/// `dir` resolved, when it is inside one of `allowed`: first by its
/// components (no `..`), then after resolving symbolic links, so a link
/// inside an allowed directory cannot lead out of it. Only the second step
/// touches the file system.
// shortcut: checked once, then the import opens paths under the resolved
// directory again; a link swapped into the layout's directory chain after
// the check is followed (O_NOFOLLOW covers each file, not its parents).
// Blobs are digest-checked, read as regular files and bounded, so this
// reads at most a planted image; use openat2(RESOLVE_BENEATH) if the
// layout directories are writable by others.
fn allowed_layout_dir(dir: &std::path::Path, allowed: &[PathBuf]) -> Option<PathBuf> {
    use std::path::Component;
    if dir
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return None;
    }
    if !allowed.iter().any(|a| dir.starts_with(a)) {
        return None;
    }
    let real = dir.canonicalize().ok()?;
    allowed
        .iter()
        .filter_map(|a| a.canonicalize().ok())
        .any(|a| real.starts_with(a))
        .then_some(real)
}

/// A validated add: the record to write (without epoch and audit) and the
/// warnings to show. Its image is kept from garbage collection until the
/// plan is passed to [`Foreign::finish_add`] (or dropped).
#[derive(Debug, Clone)]
pub struct AddPlan {
    pub record: pb::ForeignActor,
    pub warnings: Vec<String>,
    pub hold: Arc<AddHold>,
}

/// Keeps an add's image out of garbage collection through reconciliation.
pub struct AddHold {
    ctx: Arc<Ctx>,
    digest: String,
}

impl std::fmt::Debug for AddHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddHold")
            .field("digest", &self.digest)
            .finish()
    }
}

impl AddHold {
    fn new(ctx: &Arc<Ctx>, digest: String) -> Arc<AddHold> {
        *lock(&ctx.adding).entry(digest.clone()).or_insert(0) += 1;
        Arc::new(AddHold {
            ctx: ctx.clone(),
            digest,
        })
    }
}

impl Drop for AddHold {
    fn drop(&mut self) {
        let mut adding = lock(&self.ctx.adding);
        if let Some(n) = adding.get_mut(&self.digest) {
            *n -= 1;
            if *n == 0 {
                adding.remove(&self.digest);
            }
        }
    }
}

/// The last lines of an actor's log.
#[derive(Debug, Clone)]
pub struct LogTail {
    pub lines: Vec<String>,
    pub truncated: bool,
}

/// What [`Foreign::cleanup`] removed, and how many it could not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cleaned {
    pub sandboxes: u64,
    pub namespaces: u64,
    /// `bundle/config.json` files, which hold injected secret values.
    pub configs: u64,
    /// Sandboxes, namespaces or runtime listings that could not be removed
    /// or read (each logged as a warning).
    pub failed: u64,
}

enum ReconcileState {
    New,
    Ready,
    Stopped,
}

/// The foreign actors of one daemon.
pub struct Foreign {
    pub(crate) ctx: Arc<Ctx>,
    pub(crate) cfg: ForeignConfig,
    pub(crate) actors: Mutex<BTreeMap<String, Arc<Actor>>>,
    /// Every copy started (M14), so shutdown stops the live ones.
    pub(crate) copies: Mutex<Vec<std::sync::Weak<crate::checkpoint::CopyInner>>>,
    reconcile: tokio::sync::Mutex<ReconcileState>,
    /// The lock on `run_dir` (held for the daemon's life), or why this
    /// daemon runs no foreign actors: another daemon holds it (§3).
    run_lock: Result<Option<std::fs::File>, String>,
    /// Why `foreign/` could not be prepared (the move to `actors/`): no
    /// actor starts and adds are refused, so none runs on an empty `/data`.
    layout: Result<(), String>,
}

/// How often a runtime's leftovers are listed before the listing counts as
/// failed.
const LIST_ATTEMPTS: usize = 3;

/// `<run_dir>/foreign.lock`: one daemon per run directory, because start
/// deletes every sandbox and namespace under it.
pub const RUN_LOCK: &str = "foreign.lock";

/// Takes the same runtime lock for a daemon or quiescent installer ownership handover.
///
/// The file is opened without following a link and must be a regular file with
/// one link that belongs to the caller. Its mode is not a reason to refuse it:
/// earlier versions created it with the process's umask, so under the root
/// unit's `UMask=0007` it is `0660`, and it survives a restart in `/run`
/// (`RuntimeDirectoryPreserve=restart`), so an upgraded installation has one.
/// It is set to `0600` on the descriptor instead.
pub fn lock_run_dir(run: &std::path::Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    let path = run.join(RUN_LOCK);
    std::fs::create_dir_all(run).map_err(|e| format!("creating {}: {e}", run.display()))?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| format!("opening {}: {e}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("checking {}: {e}", path.display()))?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.uid() != crate::sys::euid() {
        return Err(format!(
            "{} must be a single-link regular file that belongs to the user of this daemon",
            path.display()
        ));
    }
    if metadata.mode() & 0o777 != 0o600 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("making {} private: {e}", path.display()))?;
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(format!(
            "another kronik serve uses [foreign] run_dir {}; give each daemon its own run_dir",
            run.display()
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("locking {}: {e}", path.display())),
    }
}

fn image_error(e: ImageError) -> ApiError {
    match e {
        ImageError::Invalid(m) => ApiError::new(ErrorCode::ImageInvalid, m),
        ImageError::Io(m) => ApiError::new(ErrorCode::Internal, m),
        ImageError::NoSpace(m) => ApiError::new(ErrorCode::Unavailable, m).with_hint(
            "Free disk space on the foreign blob store's file system, or lower [log] \
             disk_reserve, then add the actor again.",
        ),
        ImageError::TimedOut(m) => ApiError::new(ErrorCode::ForeignUnavailable, m).with_hint(
            "The registry (or layout directory) did not answer within [foreign] pull_timeout: \
             check that it is reachable, or raise pull_timeout, then add the actor again.",
        ),
    }
}

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::BadRequest, m)
}

impl Drop for Foreign {
    fn drop(&mut self) {
        self.ctx.gc_wake.notify_one();
    }
}

/// Offline cleanup never recreates a lost runtime directory, migrates data or
/// starts background work. The CLI retains the daemon data-directory FD lock.
pub async fn cleanup(env: Env, cfg: ForeignConfig) -> Result<Cleaned, String> {
    Foreign::create(env, cfg, true).cleanup().await
}

/// `/kronik/<instance>`: the cgroup parent of sandboxes when the daemon has no
/// delegated cgroup, named after its runtime root.
fn instance_cgroup(run: &std::path::Path) -> String {
    let root = run.join("runsc");
    let instance = blake3::hash(root.as_os_str().as_encoded_bytes()).to_hex();
    format!("/kronik/{}", &instance.as_str()[..8])
}

impl Foreign {
    pub fn new(env: Env, cfg: ForeignConfig) -> Arc<Foreign> {
        Foreign::create(env, cfg, false)
    }

    fn create(env: Env, cfg: ForeignConfig, cleanup: bool) -> Arc<Foreign> {
        let paths = Paths {
            data: cfg.data_dir.join("foreign"),
            run: cfg.run_dir.clone(),
        };
        let ctx = Ctx {
            env,
            blobs: BlobStore::new(paths.blobs()),
            paths,
            fetch: FetchOptions {
                insecure_registries: cfg.insecure_registries.clone(),
                max_new_bytes: None,
            },
            microvm_dir: cfg.microvm_dir.clone(),
            disk_reserve: cfg.disk_reserve,
            image_admission: Arc::new(tokio::sync::Mutex::new(())),
            pull_timeout: cfg.pull_timeout,
            start_timeout: cfg.start_timeout,
            cgroup_parent: match &cfg.privilege {
                Privilege::Userns { cgroup } => cgroup.trim_end_matches('/').to_owned(),
                _ => crate::sys::own_cgroup()
                    .ok()
                    .and_then(|p| p.strip_suffix("/daemon").map(str::to_owned))
                    .unwrap_or_else(|| instance_cgroup(&cfg.run_dir)),
            },
            injected: Mutex::new(BTreeMap::new()),
            fetching: tokio::sync::RwLock::new(()),
            gc_pending: std::sync::atomic::AtomicBool::new(false),
            gc_wake: Arc::new(tokio::sync::Notify::new()),
            adding: Mutex::new(BTreeMap::new()),
            unlisted: Mutex::new(Vec::new()),
            microvms: Mutex::new(BTreeMap::new()),
        };
        let run_lock = if cleanup && !ctx.paths.run.exists() {
            Ok(None)
        } else {
            lock_run_dir(&ctx.paths.run).map(Some)
        };
        // Under the run lock: no other daemon moves or starts actors from
        // here meanwhile.
        let layout = if cleanup {
            Ok(())
        } else {
            match &run_lock {
            Err(_) => Ok(()),
            Ok(_) => crate::layout::migrate(&ctx.paths.data)
                // Before any runtime call (cleanup at start included).
                .and_then(|()| crate::layout::private_runtime_roots(&ctx.paths.run))
                .map_err(|e| {
                    format!(
                        "preparing {} failed: {e}; foreign actors stay stopped until it is fixed",
                        ctx.paths.data.display()
                    )
                }),
        }
        };
        if !cleanup && run_lock.is_ok() && layout.is_ok() {
            let n = ctx.blobs.remove_temps();
            if n > 0 {
                tracing::info!(files = n, "deleted partial image blobs");
            }
        }
        let foreign = Foreign {
            ctx: Arc::new(ctx),
            cfg,
            actors: Mutex::new(BTreeMap::new()),
            copies: Mutex::new(Vec::new()),
            reconcile: tokio::sync::Mutex::new(ReconcileState::New),
            run_lock,
            layout,
        };
        if let Some(why) = foreign.off() {
            tracing::error!(why, "foreign actors are off in this daemon");
        }
        let foreign = Arc::new(foreign);
        if cleanup {
            return foreign;
        }
        // Runs a garbage collection round that a fetch made skip, once the
        // fetch is over; ends with the manager (its `Drop` wakes it).
        let (weak, wake) = (Arc::downgrade(&foreign), foreign.ctx.gc_wake.clone());
        drop(foreign.ctx.env.spawn("foreign-gc", async move {
            loop {
                wake.notified().await;
                let Some(f) = weak.upgrade() else { break };
                if f.ctx
                    .gc_pending
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    f.collect_unused().await;
                }
            }
        }));
        foreign
    }

    /// Why this daemon runs no foreign actors, if it does not.
    pub fn off(&self) -> Option<String> {
        let lock = self.run_lock.as_ref().err();
        lock.or(self.layout.as_ref().err())
            .cloned()
            .or_else(|| match &self.cfg.privilege {
                Privilege::Unavailable(why) => Some(why.clone()),
                _ => None,
            })
    }

    fn runsc(&self, platform: &str) -> Runtime {
        Runtime {
            engine: Engine::Runsc {
                platform: platform.to_owned(),
            },
            program: self.cfg.runsc_path.clone(),
            root: self.ctx.paths.run.join("runsc"),
        }
    }

    fn runc(&self) -> Runtime {
        Runtime {
            engine: Engine::Runc,
            program: find_runc().unwrap_or_else(|| PathBuf::from("/usr/bin/runc")),
            root: self.ctx.paths.run.join("runc"),
        }
    }

    fn runtime_for(&self, decl: &pb::ForeignActor) -> Runtime {
        match Isolation::from_pb(decl.isolation) {
            Some(Isolation::Trusted) => self.runc(),
            Some(Isolation::Microvm) => Runtime {
                engine: Engine::Firecracker,
                program: self.cfg.microvm_dir.join("firecracker"),
                root: self.ctx.paths.run.join("microvm"),
            },
            _ => self.runsc(if decl.platform.is_empty() {
                "systrap"
            } else {
                &decl.platform
            }),
        }
    }

    /// Validates an add and resolves its image into the blob store
    /// (digests verified). Nothing is written to the log. Each secret must
    /// have a value now, as the actor's start reads it: through the node's
    /// resolver `secrets`, from the built-in store or, for a linked name,
    /// from the cache or its backend (m23 §6).
    pub async fn prepare_add(
        &self,
        req: AddRequest,
        secrets: Option<SecretSource>,
    ) -> Result<AddPlan, ApiError> {
        if let Some(why) = self.off() {
            return Err(ApiError::new(ErrorCode::ForeignUnavailable, why).with_hint(
                "Another daemon uses [foreign] run_dir (give each daemon its own), or the \
                 foreign actors' directory could not be prepared: the message says which.",
            ));
        }
        if !valid_name(&req.name) {
            return Err(bad(format!(
                "{:?} is not a foreign actor name (DNS-style labels of a-z, 0-9 and -, joined \
                 by dots, at most 63 characters)",
                req.name
            )));
        }
        if req.port == 0 || req.port > 65535 {
            return Err(bad(format!("port {} is not between 1 and 65535", req.port)));
        }
        let cpu_millis = req.cpu_millis.unwrap_or(1000);
        if !(10..=1_000_000).contains(&cpu_millis) {
            return Err(bad("cpu must be between 0.01 and 1000 CPUs"));
        }
        let memory_bytes = req.memory_bytes.unwrap_or(512 << 20);
        if memory_bytes < 16 << 20 {
            return Err(bad("memory must be at least 16Mi"));
        }
        let isolation = match req.isolation.as_deref() {
            None => Isolation::Gvisor,
            Some(s) => Isolation::parse(s).ok_or_else(|| {
                bad(format!(
                    "isolation {s:?} is not one of gvisor, trusted, microvm"
                ))
            })?,
        };
        let mut warnings = Vec::new();
        let platform = match isolation {
            Isolation::Microvm => {
                crate::microvm::Resources::new(cpu_millis, memory_bytes).map_err(bad)?;
                crate::microvm_sys::kvm().map_err(|e| {
                    ApiError::new(
                        ErrorCode::KvmUnavailable,
                        format!("isolation microvm needs a usable /dev/kvm: {e}"),
                    )
                    .with_hint("Use isolation gvisor, the default, on hosts without /dev/kvm.")
                })?;
                crate::microvm_assets::Assets::load(&self.cfg.microvm_dir)
                    .and_then(|assets| assets.require_exec_mount()).map_err(|e|
                    ApiError::new(ErrorCode::ForeignUnavailable, e)
                        .with_hint("Install the pinned microVM tool bundle built by scripts/build-microvm-tools.sh."))?;
                crate::microvm::require_leaf(&self.cfg.privilege, crate::sys::own_cgroup())
                    .map_err(|e| {
                        ApiError::new(ErrorCode::ForeignUnavailable, e)
                            .with_hint(crate::microvm::root_leaf_advice())
                    })?;
                "firecracker".to_owned()
            }
            Isolation::Trusted => {
                if find_runc().is_none() {
                    return Err(ApiError::new(
                        ErrorCode::RuncMissing,
                        "no runc in /usr/local/sbin, /usr/local/bin, /usr/sbin or /usr/bin",
                    ));
                }
                warnings.push(TRUSTED_WARNING.to_owned());
                String::new()
            }
            Isolation::Gvisor => {
                if !is_executable(&self.cfg.runsc_path) {
                    return Err(ApiError::new(
                        ErrorCode::RunscMissing,
                        format!(
                            "{} is not an executable file",
                            self.cfg.runsc_path.display()
                        ),
                    ));
                }
                match self.cfg.platform {
                    Platform::Auto | Platform::Systrap => "systrap".to_owned(),
                    Platform::Kvm => {
                        if let Err(e) = std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open("/dev/kvm")
                        {
                            return Err(ApiError::new(
                                ErrorCode::KvmUnavailable,
                                format!("[foreign] platform is kvm, but /dev/kvm: {e}"),
                            ));
                        }
                        "kvm".to_owned()
                    }
                }
            }
        };
        let fork_mode = match req.fork_mode.as_deref() {
            None | Some("recorded") => "recorded",
            Some("sandbox") if isolation != Isolation::Trusted => "sandbox",
            Some("sandbox") => {
                return Err(bad(
                    "fork_mode sandbox needs isolation gvisor or microvm: runc has no checkpoints",
                ));
            }
            Some(other) => {
                return Err(bad(format!(
                    "fork_mode must be recorded or sandbox, not {other:?}"
                )));
            }
        };
        let mut bindings: Vec<String> = Vec::new();
        let mut vars = std::collections::BTreeSet::new();
        for entry in &req.secrets {
            let (var, secret) = secret_binding(entry).map_err(bad)?;
            if !vars.insert(var.clone()) {
                return Err(bad(format!("two secrets set the variable {var}")));
            }
            let exists = match &secrets {
                Some(source) => source.current(&secret).await?.is_some(),
                None => false,
            };
            if !exists {
                return Err(ApiError::new(
                    ErrorCode::SecretNotFound,
                    format!("no secret {secret}; set it with `kronik secret set {secret}`"),
                ));
            }
            bindings.push(format!("{var}={secret}"));
        }
        let image = ImageRef::parse(&req.image).map_err(image_error)?;
        // The daemon reads a layout as root: outside the operator's
        // allowlist only an admin may make it read a host directory.
        let image = match image {
            ImageRef::Layout {
                dir,
                digest,
                reference,
            } if !req.any_layout_dir => {
                let Some(real) = self.allowed_layout_dir(dir.clone()).await? else {
                    return Err(ApiError::new(
                        ErrorCode::ScopeMissing,
                        format!(
                            "oci-layout:{} is outside [foreign] layout_dirs; images from other \
                             directories need the admin scope",
                            dir.display()
                        ),
                    )
                    .with_hint(
                        "Put the layout under a directory of [foreign] layout_dirs in \
                         kronik.toml, or add it with an admin token.",
                    ));
                };
                ImageRef::Layout {
                    dir: real,
                    digest,
                    reference,
                }
            }
            other => other,
        };
        let (resolved, hold) = match self.resolve(image).await {
            Ok(done) => done,
            Err(e) => {
                // What the failed fetch stored is no actor's: it goes now.
                self.collect_unused().await;
                return Err(e);
            }
        };
        Ok(AddPlan {
            record: pb::ForeignActor {
                name: req.name,
                image: resolved.pinned,
                port: req.port,
                cpu_millis,
                memory_bytes,
                isolation: isolation.to_pb(),
                secrets: bindings,
                platform,
                fork_mode: fork_mode.to_owned(),
                ..Default::default()
            },
            warnings,
            hold,
        })
    }

    /// Ends an add: its image is no longer held for it. When the record was
    /// not written (`kept` false: a dry run, a refused or failed write), the
    /// blobs no declared actor needs are deleted now.
    pub async fn finish_add(&self, plan: AddPlan, kept: bool) {
        drop(plan);
        if !kept {
            self.collect_unused().await;
        }
    }

    /// The declarations of the actors this daemon supervises.
    fn declared(&self) -> Vec<pb::ForeignActor> {
        lock(&self.actors)
            .values()
            .map(|a| a.decl.clone())
            .collect()
    }

    /// [`allowed_layout_dir`] on a blocking thread, given up after
    /// `pull_timeout` (resolving a path on a hung network mount blocks).
    async fn allowed_layout_dir(&self, dir: PathBuf) -> Result<Option<PathBuf>, ApiError> {
        let allowed = self.cfg.layout_dirs.clone();
        let check = self.ctx.env.blocking("foreign-layout-dir", move || {
            allowed_layout_dir(&dir, &allowed)
        });
        match self.ctx.env.timeout(self.ctx.pull_timeout, check).await {
            Ok(Some(r)) => Ok(r),
            Ok(None) => Err(ApiError::new(
                ErrorCode::Internal,
                "the check task was dropped",
            )),
            Err(_) => Err(ApiError::new(
                ErrorCode::ImageInvalid,
                format!(
                    "resolving the layout directory took longer than {} s ([foreign] pull_timeout)",
                    self.ctx.pull_timeout.as_secs()
                ),
            )),
        }
    }

    /// Fetches and verifies an image into the blob store and holds it from
    /// garbage collection for the add.
    async fn resolve(&self, image: ImageRef) -> Result<(Resolved, Arc<AddHold>), ApiError> {
        let ctx = self.ctx.clone();
        let _admission = ctx.admit_image().await;
        // Shared with other fetches, exclusive with garbage collection,
        // until the image is held.
        let _fetching = ctx.fetch_shared().await;
        let budget = ctx
            .write_budget(ctx.paths.blobs())
            .await
            .map_err(|e| ApiError::new(ErrorCode::Unavailable, e))?;
        let resolved = match image {
            ImageRef::Registry {
                registry,
                repository,
                digest,
            } => ctx
                .pull(&ctx.blobs, &registry, &repository, &digest, budget)
                .await
                .map_err(image_error)?,
            ImageRef::Layout {
                dir,
                digest,
                reference,
            } => {
                if !dir.is_absolute() {
                    return Err(ApiError::new(
                        ErrorCode::ImageInvalid,
                        format!(
                            "oci-layout:{} must be an absolute directory (the CLI makes it absolute)",
                            dir.display()
                        ),
                    ));
                }
                ctx.import_layout(&ctx.blobs, dir, digest, reference, budget)
                    .await
                    .map_err(image_error)?
            }
        };
        // The image must open (platform, config) before it is declared.
        let c = ctx.clone();
        let digest = resolved.manifest_digest.clone();
        ctx.env
            .blocking("foreign-image", move || {
                crate::oci::Image::open(&c.blobs, &digest).map(|_| ())
            })
            .await
            .ok_or_else(|| ApiError::new(ErrorCode::Internal, "the image task was dropped"))?
            .map_err(image_error)?;
        let hold = AddHold::new(&ctx, resolved.manifest_digest.clone());
        Ok((resolved, hold))
    }

    /// The supervision state of a running actor (`None`: not supervised
    /// here, e.g. removed).
    pub fn status(&self, name: &str) -> Option<Status> {
        lock(&self.actors).get(name).map(|a| a.status())
    }

    /// Waits until `name` has left `starting`, at most `timeout`.
    pub async fn settled(&self, name: &str, timeout: Duration) {
        let actor = lock(&self.actors).get(name).cloned();
        if let Some(a) = actor {
            a.settled(&self.ctx.env, timeout).await;
        }
    }

    /// The last `tail` lines of `name`'s log, with exact occurrences of
    /// `secrets` (and of the values injected into the actor) scrubbed.
    /// `None` when the actor never had a log.
    pub async fn logs(
        &self,
        name: &str,
        tail: usize,
        secrets: Vec<(String, Arc<zeroize::Zeroizing<Vec<u8>>>)>,
    ) -> Result<Option<LogTail>, ApiError> {
        if !valid_name(name) {
            return Ok(None);
        }
        let ctx = self.ctx.clone();
        let name = name.to_owned();
        let log = self.ctx.paths.log(&name);
        let log2 = log.clone();
        let r = self
            .ctx
            .env
            .blocking("foreign-logs", move || {
                if !log2.exists() && !crate::logs::rotated(&log2).exists() {
                    return Ok(None);
                }
                let injected = lock(&ctx.injected);
                let secrets: Vec<_> = secrets.iter()
                    .map(|(name, value)| (name.as_str(), value.as_slice()))
                    .chain(injected.get(&name).into_iter().flatten()
                        .map(|(name, value)| (name.as_str(), value.as_slice())))
                    .collect();
                crate::logs::tail(&log2, tail, &secrets).map(Some)
            })
            .await
            .ok_or_else(|| ApiError::new(ErrorCode::Internal, "the log task was dropped"))?
            .map_err(|error| match error {
                crate::logs::TailError::Redaction(error) => ApiError::new(
                    ErrorCode::SecretUnavailable,
                    format!("foreign log redaction failed: {error}; check `kronik doctor` and restore complete redaction within the existing log and secret inventory budgets before retrying"),
                ),
                crate::logs::TailError::Io(error) => ApiError::new(
                    ErrorCode::ForeignUnavailable,
                    format!("reading {}: {error}", log.display()),
                ),
            })?;
        Ok(r.map(|(lines, truncated)| LogTail { lines, truncated }))
    }

    /// Stops every sandbox and every fork's copy (daemon shutdown) and
    /// removes this daemon's cgroup parent once it is empty.
    pub async fn shutdown(&self) {
        *self.reconcile.lock().await = ReconcileState::Stopped;
        let actors: Vec<Arc<Actor>> = std::mem::take(&mut *lock(&self.actors))
            .into_values()
            .collect();
        for a in actors {
            tracing::info!(foreign = a.name(), "stopping foreign actor");
            a.stop().await;
        }
        let copies = std::mem::take(&mut *lock(&self.copies));
        for c in copies.iter().filter_map(std::sync::Weak::upgrade) {
            c.stop_now().await;
        }
        if self.run_lock.is_ok() {
            self.remove_cgroup_parent();
        }
    }

    /// Deletes the blobs no declared actor's image needs (after a remove, a
    /// failed or a dry-run add), so images do not pile up on the data disk.
    /// Exclusive with every fetch; the images of adds in progress are kept.
    /// While a fetch runs, this round is skipped rather than waited for (a
    /// stalled registry would hang the caller until `pull_timeout`): it runs
    /// when the last fetch ends, and every start collects once at its first
    /// reconcile.
    async fn collect_garbage(&self, declared: Vec<pb::ForeignActor>) {
        if self.off().is_some() {
            return;
        }
        let ctx = self.ctx.clone();
        use std::sync::atomic::Ordering::SeqCst;
        let _gc = match ctx.fetching.try_write() {
            Ok(gc) => gc,
            Err(_) => {
                // Pending first, then look again: a fetch ending in between
                // either sees the flag or leaves the lock free here.
                ctx.gc_pending.store(true, SeqCst);
                match ctx.fetching.try_write() {
                    Ok(gc) => {
                        ctx.gc_pending.store(false, SeqCst);
                        gc
                    }
                    Err(_) => {
                        tracing::debug!(
                            "image garbage collection deferred: a fetch is in progress"
                        );
                        return;
                    }
                }
            }
        };
        let mut digests: Vec<String> = declared
            .iter()
            .filter_map(|d| match ImageRef::parse(&d.image) {
                Ok(ImageRef::Registry { digest, .. }) => Some(digest),
                Ok(ImageRef::Layout {
                    digest: Some(digest),
                    ..
                }) => Some(digest),
                _ => None,
            })
            .collect();
        digests.extend(lock(&ctx.adding).keys().cloned());
        let c = ctx.clone();
        let deleted = ctx
            .env
            .clone()
            .blocking("foreign-gc", move || {
                let mut keep = std::collections::HashSet::new();
                for digest in &digests {
                    match crate::oci::Image::open(&c.blobs, digest) {
                        Ok(img) => keep.extend(img.blobs().map(str::to_owned)),
                        // Not complete: keep everything, the next start
                        // fetches the rest.
                        Err(_) => return 0,
                    }
                }
                c.blobs.collect_garbage(&keep)
            })
            .await
            .unwrap_or(0);
        if deleted > 0 {
            tracing::info!(blobs = deleted, "deleted image blobs no foreign actor uses");
        }
    }

    /// [`Foreign::collect_garbage`] outside a reconcile: serialized with
    /// reconciles (the supervised actors are the declared ones), and not
    /// before the first one.
    async fn collect_unused(&self) {
        let reconciled = self.reconcile.lock().await;
        if matches!(*reconciled, ReconcileState::Ready) {
            self.collect_garbage(self.declared()).await;
        }
    }

    /// `kronik foreign cleanup` (the unit's `ExecStopPost=`): after the
    /// daemon stopped, crashed or was killed, deletes what its sandboxes
    /// left: containers, network namespaces, bridge sockets, every
    /// `config.json` (which holds secret values) and the cgroup parent.
    /// Refused while a daemon holds `run_dir`; works when the layout of
    /// `foreign/` could not be prepared (it touches no actor's data).
    async fn cleanup(&self) -> Result<Cleaned, String> {
        if let Err(why) = &self.run_lock {
            return Err(why.clone());
        }
        let cleaned = self.cleanup_leftovers().await;
        self.remove_cgroup_parent();
        Ok(cleaned)
    }

    /// `rmdir` of `/sys/fs/cgroup/kronik/<instance>`: it fails, harmlessly,
    /// while a sandbox's cgroup is still in it.
    fn remove_cgroup_parent(&self) {
        // A delegated service cgroup belongs to systemd, not this manager.
        if self.ctx.cgroup_parent != instance_cgroup(&self.ctx.paths.run) {
            return;
        }
        let _ = std::fs::remove_dir(crate::sys::cgroup_dir(&self.ctx.cgroup_parent));
    }

    /// Kills and deletes every container under Kronik's runtime roots and
    /// removes leftover namespaces, sockets and `config.json` files (§5).
    pub(crate) async fn cleanup_leftovers(&self) -> Cleaned {
        let env = &self.ctx.env;
        let mut cleaned = Cleaned::default();
        for rt in [self.runsc("systrap"), self.runc()] {
            if !rt.root.exists() {
                continue;
            }
            if !is_executable(&rt.program) {
                let has_state = std::fs::read_dir(&rt.root)
                    .map(|mut entries| {
                        entries.any(|e| {
                            e.map_or(true, |e| {
                                e.file_name().to_str().is_some_and(|name| {
                                    name.starts_with("kronik-foreign-")
                                        || name.starts_with("kronik-copy-")
                                })
                            })
                        })
                    })
                    .unwrap_or(true);
                if has_state {
                    tracing::error!(runtime = %rt.program.display(), "runtime missing; retaining its sandbox state for diagnosis");
                    cleaned.failed += 1;
                }
                continue;
            }
            let out = self
                .ctx
                .paths
                .run
                .join(format!("list-{}.out", std::process::id()));
            // A listing that failed is not "nothing to delete": it is tried
            // again, and while it fails every id under the root may still be
            // registered, so its actors delete theirs before they start.
            let mut listed = Ok(None);
            for _ in 0..LIST_ATTEMPTS {
                let _ = std::fs::remove_file(&out);
                listed = run_quick(env, rt.list(&out), Duration::from_secs(10)).await;
                if matches!(listed, Ok(Some(0))) {
                    break;
                }
            }
            if !matches!(listed, Ok(Some(0))) {
                tracing::warn!(runtime = %rt.program.display(), result = ?listed, "listing leftover containers failed; each actor deletes its own before it starts");
                cleaned.failed += 1;
                lock(&self.ctx.unlisted).push(rt.root.clone());
                continue;
            }
            let ids = std::fs::read_to_string(&out).unwrap_or_default();
            let _ = std::fs::remove_file(&out);
            let mut ids: Vec<&str> = ids
                .lines()
                .map(str::trim)
                .filter(|i| i.starts_with("kronik-foreign-") || i.starts_with("kronik-copy-"))
                .collect();
            // Longest first: runsc refuses an id that is a prefix of another
            // still there, as `kronik-foreign-<name>` ids from before they
            // had one length can be.
            ids.sort_by_key(|i| std::cmp::Reverse(i.len()));
            for id in ids {
                tracing::warn!(id, "deleting a leftover foreign sandbox");
                let log = self.ctx.paths.run.join("leftovers.log");
                let _ = run_quick(env, rt.kill(id, "KILL", &log), Duration::from_secs(10)).await;
                match run_quick(env, rt.delete(id, &log), Duration::from_secs(10)).await {
                    Ok(Some(0)) => cleaned.sandboxes += 1,
                    other => {
                        tracing::warn!(id, result = ?other, "deleting a leftover foreign sandbox failed");
                        cleaned.failed += 1;
                    }
                }
            }
        }
        // The microVM instances the sweep could not reclaim, or `None` when
        // it could not list them: their outputs and copies stay (#1499).
        let kept = match crate::microvm::cleanup_stale(
            env,
            &self.ctx.paths.run.join("microvm"),
            &self.ctx.cgroup_parent,
        )
        .await
        {
            Ok((count, kept)) => {
                cleaned.sandboxes += count as u64;
                cleaned.failed += kept.len() as u64;
                Some(kept)
            }
            Err(error) => {
                tracing::error!(%error, "recovering leftover microVMs failed; backing files retained");
                cleaned.failed += 1;
                None
            }
        };
        let netns = self.ctx.paths.netns_dir();
        let sock = self.ctx.paths.sock_root();
        let actors = self.ctx.paths.actors();
        let branches = self.cfg.data_dir.join("branches");
        // runsc binds a namespace here for its sandboxes and leaves it
        // mounted after the last one; no sandbox of this run_dir is left.
        let null_netns = self.ctx.paths.run.join("runsc").join("null-netns");
        let files = env
            .blocking("foreign-cleanup", move || {
                let (mut namespaces, mut failed) = (0, 0);
                let mut held = Vec::new();
                if let Ok(entries) = std::fs::read_dir(&netns) {
                    for e in entries.flatten() {
                        match crate::sys::delete_netns(&e.path()) {
                            Ok(()) => namespaces += 1,
                            Err(err) => {
                                failed += 1;
                                tracing::warn!(path = %e.path().display(), error = %err, "removing a leftover network namespace failed");
                            }
                        }
                    }
                }
                if null_netns.exists()
                    && let Err(err) = crate::sys::delete_netns(&null_netns)
                {
                    failed += 1;
                    tracing::warn!(path = %null_netns.display(), error = %err, "removing runsc's null network namespace failed");
                }
                let _ = std::fs::remove_dir_all(&sock);
                // A config.json outlives its sandbox only when the daemon
                // did not stop it; it holds the injected secret values.
                let mut configs = 0;
                if let Ok(entries) = std::fs::read_dir(&actors) {
                    for e in entries.flatten() {
                        if e.file_type().is_ok_and(|kind| !kind.is_dir() && !kind.is_symlink()) {
                            continue;
                        }
                        if let Some(kept) = &kept {
                            let outputs = e.path().join(".microvm");
                            let outputs_of = std::fs::read_dir(&outputs).into_iter().flatten();
                            for output in outputs_of.flatten() {
                                // A kept instance's output stays, and the next
                                // start of this name reclaims it first.
                                let id = output.file_name();
                                let kept = kept.iter().find(|(kept, _)| id == kept.as_str());
                                if let Some((id, cgroup)) = kept {
                                    let name = e.file_name().to_string_lossy().into_owned();
                                    held.push((name, id.clone(), cgroup.clone()));
                                    continue;
                                }
                                match std::fs::remove_dir_all(output.path()) {
                                    Ok(()) => configs += 1,
                                    Err(error) => {
                                        failed += 1;
                                        tracing::warn!(path=%output.path().display(), %error, "removing interrupted microVM snapshot outputs failed");
                                    }
                                }
                            }
                            let _ = std::fs::remove_dir(&outputs);
                        }
                        if std::fs::remove_file(e.path().join("bundle/config.json")).is_ok() {
                            configs += 1;
                        }
                        // Partial checkpoints of a stopped daemon: memory
                        // images that hold the secret values (M14).
                        let checkpoints = e.path().join("checkpoints");
                        for c in std::fs::read_dir(&checkpoints).into_iter().flatten().flatten() {
                            if c.file_name().to_string_lossy().starts_with(".tmp-")
                                && std::fs::remove_dir_all(c.path()).is_ok()
                            {
                                configs += 1;
                            }
                        }
                    }
                }
                let dirs = |d: &std::path::Path| -> Vec<std::path::PathBuf> {
                    std::fs::read_dir(d)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_dir())
                        .collect()
                };
                for fork in dirs(&branches) {
                    for actor in dirs(&fork.join("foreign")) {
                        for copy in dirs(&actor) {
                            // A copy whose VMM the sweep kept stays whole.
                            let key = copy.file_name().unwrap_or_default().to_string_lossy();
                            let id = format!("kronik-copy-{key}");
                            let stopped = kept
                                .as_ref()
                                .is_some_and(|kept| kept.iter().all(|(kept, _)| *kept != id));
                            if stopped && copy.join("data.ext4").exists() {
                                match std::fs::remove_dir_all(&copy) {
                                    Ok(()) => configs += 1,
                                    Err(error) => {
                                        failed += 1;
                                        tracing::warn!(path=%copy.display(), %error, "removing a stopped microVM copy failed");
                                    }
                                }
                                continue;
                            }
                            if std::fs::remove_file(copy.join("bundle/config.json")).is_ok() {
                                configs += 1;
                            }
                        }
                    }
                }
                (namespaces, configs, failed, held)
            })
            .await;
        if let Some((namespaces, configs, failed, held)) = files {
            cleaned.namespaces = namespaces;
            cleaned.configs = configs;
            cleaned.failed += failed;
            let mut microvms = lock(&self.ctx.microvms);
            for (name, id, cgroup) in held {
                let jail = self.ctx.paths.run.join("microvm").join(&id).join("jail");
                let output = self.ctx.paths.actor(&name).join(".microvm").join(id);
                microvms
                    .entry(name)
                    .or_default()
                    .push((jail, output, cgroup));
            }
        }
        cleaned
    }

    async fn reconcile_now(self: Arc<Self>, declared: Declarations, secrets: Option<SecretSource>) {
        let mut state = self.reconcile.lock().await;
        if self.run_lock.is_err() || matches!(*state, ReconcileState::Stopped) {
            // Another daemon owns run_dir: touch none of its sandboxes.
            return;
        }
        let first = matches!(*state, ReconcileState::New);
        if first {
            // Also when the layout move failed: a killed daemon's
            // sandboxes go even if no actor of this one may start.
            self.cleanup_leftovers().await;
            *state = ReconcileState::Ready;
        }
        if let Some(why) = self.off() {
            tracing::error!(why, "no foreign actor starts");
            return;
        }
        let wanted = declared();
        let stale: Vec<Arc<Actor>> = {
            let mut actors = lock(&self.actors);
            let names: Vec<String> = actors
                .iter()
                .filter(|(n, a)| wanted.get(*n) != Some(&a.decl))
                .map(|(n, _)| n.clone())
                .collect();
            names.iter().filter_map(|n| actors.remove(n)).collect()
        };
        let removed = !stale.is_empty();
        for a in stale {
            tracing::info!(foreign = a.name(), "stopping foreign actor");
            a.stop().await;
            let bundle = self.ctx.paths.bundle(a.name());
            let checkpoints = self.ctx.paths.actor(a.name()).join("checkpoints");
            let _ = self
                .ctx
                .env
                .blocking("foreign-cleanup", move || {
                    let _ = std::fs::remove_dir_all(checkpoints);
                    std::fs::remove_dir_all(bundle)
                })
                .await;
        }
        // The first reconcile also collects what the last run left (a round
        // deferred by a fetch when it stopped).
        if removed || first {
            self.collect_garbage(wanted.values().cloned().collect())
                .await;
        }
        let mut started = Vec::new();
        {
            let mut actors = lock(&self.actors);
            for (name, decl) in wanted {
                if let Some(a) = actors.get(&name) {
                    *lock(&a.secrets) = secrets.clone();
                    continue;
                }
                let runtime = self.runtime_for(&decl);
                let a = match Actor::new(&self.ctx, decl, runtime, secrets.clone()) {
                    Ok(a) => a,
                    Err(error) => {
                        tracing::error!(foreign = %name, %error, "foreign actor cannot start");
                        continue;
                    }
                };
                actors.insert(name, a.clone());
                self.ctx
                    .env
                    .spawn("foreign-supervisor", supervise(self.ctx.clone(), a.clone()));
                started.push(a);
            }
        }
        let env = &self.ctx.env;
        let deadline = env.clock.monotonic() + RECONCILE_WAIT;
        for a in started {
            let left = deadline.saturating_sub(env.clock.monotonic());
            a.settled(env, left).await;
            let s = a.status();
            if s.state != State::Running {
                tracing::warn!(foreign = a.name(), state = s.state.as_str(), error = ?s.error, "foreign actor is not running after start");
            }
        }
        drop(state);
    }
}

/// The node's view: reconcile and the bridge.
pub struct Host(pub Arc<Foreign>);

impl ForeignHost for Host {
    fn reconcile(
        &self,
        declared: Declarations,
        secrets: Option<SecretSource>,
    ) -> BoxFuture<'static, ()> {
        Box::pin(self.0.clone().reconcile_now(declared, secrets))
    }

    fn http(
        &self,
        name: &str,
        req: HttpRequest,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        let me = self.0.clone();
        let name = name.to_owned();
        Box::pin(async move {
            let actor = lock(&me.actors).get(&name).cloned();
            let Some(a) = actor else {
                let why = me
                    .off()
                    .unwrap_or_else(|| "it is not running in this daemon".to_owned());
                return Err(unavailable(&name, &why));
            };
            let env = &me.ctx.env;
            let _calls = a.calls.read().await;
            a.running(env, CALL_WAIT)
                .await
                .map_err(|why| unavailable(&name, &why))?;
            crate::bridge::send(env, &a.pool, &a.dialer, &name, req).await
        })
    }

    fn checkpoint(
        &self,
        name: &str,
        lsn: u64,
        hold: Box<dyn std::any::Any + Send>,
        budget: Option<u64>,
    ) -> BoxFuture<'static, Result<kronik_effects::foreign::Checkpoint, String>> {
        let me = self.0.clone();
        let name = name.to_owned();
        // On its own task: a dropped caller (a client gone from `POST
        // /v1/snapshots`) must not stop it between `runsc pause` and the
        // resume, which would leave production paused (review M14-H1).
        let task = me.ctx.env.clone().spawn("foreign-checkpoint", async move {
            me.checkpoint(&name, lsn, hold, budget).await
        });
        Box::pin(async move {
            task.await
                .unwrap_or_else(|| Err("the checkpoint task was dropped".to_owned()))
        })
    }

    fn checkpoints(&self, name: &str) -> Vec<kronik_effects::foreign::Checkpoint> {
        self.0.checkpoints(name)
    }

    fn usage(&self) -> Vec<kronik_effects::foreign::Usage> {
        let actors: Vec<Arc<Actor>> = lock(&self.0.actors).values().cloned().collect();
        actors.iter().filter_map(|a| a.usage()).collect()
    }

    fn start_copy(
        &self,
        spec: kronik_effects::foreign::CopySpec,
    ) -> BoxFuture<'static, Result<Arc<dyn kronik_effects::foreign::ForeignCopy>, String>> {
        let me = self.0.clone();
        Box::pin(async move {
            let copy: Arc<dyn kronik_effects::foreign::ForeignCopy> = me.start_copy(spec).await?;
            Ok(copy)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::config;

    #[test]
    fn layout_dirs_are_checked_by_path_and_after_links() {
        let tmp = tempfile::tempdir().unwrap();
        let allowed = tmp.path().join("images");
        std::fs::create_dir_all(allowed.join("echo")).unwrap();
        std::fs::create_dir_all(tmp.path().join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), allowed.join("link")).unwrap();
        let ok = |p: PathBuf| allowed_layout_dir(&p, std::slice::from_ref(&allowed)).is_some();
        assert_eq!(
            allowed_layout_dir(&allowed.join("echo"), std::slice::from_ref(&allowed)),
            Some(allowed.join("echo").canonicalize().unwrap()),
            "the import reads the resolved path"
        );
        assert!(!ok(tmp.path().join("elsewhere")));
        assert!(
            !ok(allowed.join("link")),
            "a link out of the allowed directory"
        );
        assert!(!ok(allowed.join("../elsewhere")));
        assert!(!ok(allowed.join("missing")));
        assert!(allowed_layout_dir(&allowed.join("echo"), &[]).is_none());
    }

    /// What an in-place upgrade of an installation of v0.4.0 finds: the lock was
    /// created with the process's umask and survives a restart.
    #[test]
    fn a_lock_file_of_an_earlier_version_is_adopted_and_made_private() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let tmp = tempfile::tempdir().unwrap();
        let run = tmp.path().join("run");
        std::fs::create_dir(&run).unwrap();
        let name = run.join(RUN_LOCK);
        // 0660 is what the root unit's UMask=0007 leaves; the others are the usual umasks.
        for mode in [0o660, 0o664, 0o666, 0o644, 0o640, 0o600] {
            std::fs::write(&name, b"").unwrap();
            std::fs::set_permissions(&name, std::fs::Permissions::from_mode(mode)).unwrap();
            let inode = name.metadata().unwrap().ino();
            let lock = lock_run_dir(&run).unwrap_or_else(|e| panic!("{mode:o}: {e}"));
            assert_eq!(name.metadata().unwrap().mode() & 0o7777, 0o600, "{mode:o}");
            assert_eq!(
                name.metadata().unwrap().ino(),
                inode,
                "the same file is kept"
            );
            let second = lock_run_dir(&run).unwrap_err();
            assert!(
                second.contains("another kronik serve"),
                "{mode:o}: {second}"
            );
            drop(lock);
            std::fs::remove_file(&name).unwrap();
        }
        drop(lock_run_dir(&run).unwrap());
        assert_eq!(name.metadata().unwrap().mode() & 0o7777, 0o600);
    }

    /// Another user's file is not ours to lock, whatever its mode: it could be
    /// held by that user to keep the daemon's foreign actors off.
    #[test]
    fn a_lock_file_that_belongs_to_another_user_is_refused_and_left_alone() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if crate::sys::euid() != 0 {
            assert!(
                std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
                "KRONIK_FOREIGN_TESTS=require, but giving a file to another user needs root"
            );
            eprintln!("skipped: giving a file to another user needs root");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let run = tmp.path().join("run");
        std::fs::create_dir(&run).unwrap();
        let name = run.join(RUN_LOCK);
        for mode in [0o666, 0o664, 0o600] {
            std::fs::write(&name, b"").unwrap();
            std::fs::set_permissions(&name, std::fs::Permissions::from_mode(mode)).unwrap();
            std::os::unix::fs::chown(&name, Some(65534), Some(65534)).unwrap();
            let error = lock_run_dir(&run).unwrap_err();
            assert!(
                error.contains("belongs to the user of this daemon"),
                "{mode:o}: {error}"
            );
            let after = name.metadata().unwrap();
            assert_eq!(
                (after.uid(), after.mode() & 0o7777),
                (65534, mode),
                "left as it was"
            );
            std::fs::remove_file(&name).unwrap();
        }
    }

    #[test]
    fn runtime_lock_rejects_links_without_changing_the_linked_file() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::write(&outside, b"retained canary").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
        let inode = outside.metadata().unwrap().ino();
        let run = tmp.path().join("run");
        std::fs::create_dir(&run).unwrap();
        let name = run.join(RUN_LOCK);
        symlink(&outside, &name).unwrap();
        assert!(lock_run_dir(&run).is_err());
        std::fs::remove_file(&name).unwrap();
        std::fs::hard_link(&outside, &name).unwrap();
        assert!(lock_run_dir(&run).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"retained canary");
        assert_eq!(outside.metadata().unwrap().ino(), inode);
    }

    #[tokio::test]
    async fn logs_redact_short_literals_and_propagate_limit_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let f = Foreign::new(
            Env::real(tokio::runtime::Handle::current()),
            config(tmp.path()),
        );
        let log = f.ctx.paths.log("echo");
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(&log, "1 true\n").unwrap();
        lock(&f.ctx.injected).insert("echo".into(), vec![("one-byte".into(), b"1".to_vec())]);
        let result = f
            .logs(
                "echo",
                10,
                vec![(
                    "literal".into(),
                    Arc::new(zeroize::Zeroizing::new(b"true".to_vec())),
                )],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.lines, ["[secret:one-byte] [secret:literal]"]);
        assert!(!result.truncated);

        std::fs::write(&log, vec![b'1'; (crate::logs::ROTATE_BYTES / 4) as usize]).unwrap();
        let error = f.logs("echo", 1, Vec::new()).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretUnavailable);
        assert!(error.message.contains("REDACTION_OUTPUT_LIMIT"));
    }

    #[tokio::test]
    async fn actor_layout_marker_is_not_a_failed_microvm_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        let actors = cfg.data_dir.join("foreign/actors");
        std::fs::create_dir_all(&actors).unwrap();
        let marker = actors.join(".layout");
        std::fs::write(&marker, b"retained layout marker").unwrap();
        let manager = Foreign::create(Env::real(tokio::runtime::Handle::current()), cfg, true);
        assert_eq!(manager.cleanup_leftovers().await.failed, 0);
        assert_eq!(std::fs::read(marker).unwrap(), b"retained layout marker");
    }

    /// A listing of leftovers that fails is not "nothing to delete" (#1339):
    /// it is tried again, and a root that still cannot be listed is marked,
    /// so each actor of it deletes its own id before it starts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_listing_is_retried_and_its_root_marked() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let (calls, failures) = (tmp.path().join("calls"), tmp.path().join("failures"));
        let program = tmp.path().join("runsc");
        // `list` fails while `failures` counts down, then shows one leftover.
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nshift 2\necho \"$*\" >> {calls}\n[ \"$1\" = list ] || exit 0\n\
                 n=$(cat {failures})\nif [ \"$n\" -gt 0 ]; then echo $((n - 1)) > {failures}; exit 1; fi\n\
                 echo kronik-foreign-0123456789abcdef\n",
                calls = calls.display(),
                failures = failures.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = config(tmp.path());
        cfg.runsc_path = program;
        let root = cfg.run_dir.join("runsc");
        std::fs::create_dir_all(&root).unwrap();
        let manager = Foreign::create(Env::real(tokio::runtime::Handle::current()), cfg, true);
        let calls = || std::fs::read_to_string(&calls).unwrap_or_default();

        std::fs::write(&failures, (LIST_ATTEMPTS - 1).to_string()).unwrap();
        let cleaned = manager.cleanup_leftovers().await;
        assert_eq!((cleaned.sandboxes, cleaned.failed), (1, 0), "{cleaned:?}");
        let id = "kronik-foreign-0123456789abcdef";
        assert_eq!(
            calls(),
            format!(
                "{}kill {id} KILL\ndelete --force {id}\n",
                "list -quiet\n".repeat(LIST_ATTEMPTS)
            )
        );
        assert!(lock(&manager.ctx.unlisted).is_empty());

        std::fs::remove_file(tmp.path().join("calls")).unwrap();
        std::fs::write(&failures, LIST_ATTEMPTS.to_string()).unwrap();
        let cleaned = manager.cleanup_leftovers().await;
        assert_eq!((cleaned.sandboxes, cleaned.failed), (0, 1), "{cleaned:?}");
        assert_eq!(calls(), "list -quiet\n".repeat(LIST_ATTEMPTS));
        assert_eq!(*lock(&manager.ctx.unlisted), [root]);
    }

    /// A runtime's state file holds the spec with resolved secret values,
    /// and the unit's run directory is 0750 for the kronik group: the
    /// runtimes' roots are 0700 when the daemon starts, also when a runtime
    /// made them first (runsc made its root 0710 under the unit).
    #[tokio::test]
    async fn runtime_state_directories_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        let runsc = cfg.run_dir.join("runsc");
        std::fs::create_dir_all(&runsc).unwrap();
        std::fs::set_permissions(&runsc, std::fs::Permissions::from_mode(0o711)).unwrap();
        let run = cfg.run_dir.clone();
        let f = Foreign::new(Env::real(tokio::runtime::Handle::current()), cfg);
        assert!(f.off().is_none(), "{:?}", f.off());
        for name in ["runsc", "runc"] {
            let mode = std::fs::metadata(run.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o700, "{name}");
        }
    }

    /// An old layout that cannot be moved to `actors/` (here `foreign` is
    /// a file) turns foreign actors off instead of starting them on an
    /// empty `/data`; `kronik foreign cleanup` still works.
    #[tokio::test]
    async fn a_failed_layout_move_starts_no_actor() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        std::fs::write(cfg.data_dir.join("foreign"), b"not a directory").unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let f = Foreign::new(env, cfg);
        let why = f.off().expect("foreign actors are off");
        assert!(why.contains("preparing"), "{why}");
        let add = f
            .prepare_add(
                AddRequest {
                    name: "echo".into(),
                    image: "oci-layout:/x".into(),
                    port: 8080,
                    ..AddRequest::default()
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(add.code, ErrorCode::ForeignUnavailable, "{add}");
        assert!(f.cleanup().await.is_ok());
    }

    /// Review N14-1: `kronik foreign cleanup` also removes what fork copies
    /// and partial checkpoints of a stopped daemon left that holds secret
    /// values: copy bundles' config.json and .tmp checkpoint directories.
    #[tokio::test]
    async fn cleanup_covers_copy_bundles_and_partial_checkpoints() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        let copy = cfg
            .data_dir
            .join("branches/f-1/foreign/pg/0123456789abcdef/bundle");
        let partial = cfg
            .data_dir
            .join("foreign/actors/pg/checkpoints/.tmp-00000000000000000007");
        let kept = cfg
            .data_dir
            .join("foreign/actors/pg/checkpoints/00000000000000000005");
        for d in [&copy, &partial, &kept] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("config.json"), b"{\"env\": [\"KEY=secret\"]}").unwrap();
        }
        // The current layout, so the start moves nothing.
        std::fs::write(cfg.data_dir.join("foreign/actors/.layout"), b"").unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let f = Foreign::new(env, cfg);
        let cleaned = f.cleanup().await.unwrap();
        assert!(cleaned.configs >= 2, "{cleaned:?}");
        assert!(!copy.join("config.json").exists());
        assert!(!partial.exists());
        // A complete checkpoint keeps its spec: a copy restores from it.
        assert!(kept.join("config.json").exists());
    }

    /// Adds only check that "runsc" is executable.
    async fn add_manager(tmp: &std::path::Path, reserve: u64) -> Arc<Foreign> {
        let mut cfg = config(tmp);
        cfg.runsc_path = "/bin/true".into();
        cfg.disk_reserve = reserve;
        let f = Foreign::new(Env::real(tokio::runtime::Handle::current()), cfg);
        // The first reconcile (no actor declared) allows garbage collection.
        f.clone().reconcile_now(Box::new(BTreeMap::new), None).await;
        f
    }

    #[tokio::test]
    async fn a_microvm_without_an_instance_id_is_not_registered() {
        use kronik_core::env::{EntropyError, EntropySource};

        struct NoEntropy;
        impl EntropySource for NoEntropy {
            fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
                buf.fill(7);
                Err(EntropyError)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let mut env = Env::real(tokio::runtime::Handle::current());
        env.entropy = Arc::new(NoEntropy);
        let f = Foreign::new(env, config(tmp.path()));
        assert!(f.off().is_none());
        let decl = pb::ForeignActor {
            name: "echo".into(),
            isolation: Isolation::Microvm.to_pb(),
            ..Default::default()
        };
        let wanted = Box::new(move || BTreeMap::from([(decl.name.clone(), decl)]));
        f.clone().reconcile_now(wanted, None).await;
        assert!(f.status("echo").is_none());
        f.shutdown().await;
    }

    #[tokio::test]
    async fn a_queued_reconcile_does_not_restart_an_actor_removed_while_it_waited() {
        let tmp = tempfile::tempdir().unwrap();
        let f = add_manager(tmp.path(), 0).await;
        let plan = f
            .prepare_add(add(&packed_image(tmp.path(), 1024)), None)
            .await
            .unwrap();
        let actors = Arc::new(Mutex::new(BTreeMap::from([(
            plan.record.name.clone(),
            plan.record.clone(),
        )])));
        let current = actors.clone();
        let guard = f.reconcile.lock().await;
        let mut queued = Host(f.clone()).reconcile(Box::new(move || lock(&current).clone()), None);
        tokio::select! {
            biased;
            () = &mut queued => panic!("reconcile did not wait for the lock"),
            () = std::future::ready(()) => {}
        }
        lock(&actors).clear();
        drop(guard);
        queued.await;
        assert!(f.status(&plan.record.name).is_none());
    }

    #[tokio::test]
    async fn a_late_reconcile_cannot_start_a_sandbox_after_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        let f = add_manager(tmp.path(), 0).await;
        let plan = f
            .prepare_add(add(&packed_image(tmp.path(), 1024)), None)
            .await
            .unwrap();
        let name = plan.record.name.clone();
        let late = Host(f.clone()).reconcile(
            Box::new(move || BTreeMap::from([(plan.record.name.clone(), plan.record)])),
            None,
        );
        f.shutdown().await;
        late.await;
        assert!(f.status(&name).is_none());
    }

    /// A packed layout image of `bytes` in one layer.
    fn packed_image(tmp: &std::path::Path, bytes: usize) -> String {
        let src = tmp.join("src");
        std::fs::create_dir_all(&src).unwrap();
        // Pseudo-random (xorshift), so gzip keeps the layer about `bytes`.
        let mut x = 0x9e37_79b9_7f4a_7c15_u64;
        let content: Vec<u8> = (0..bytes)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        std::fs::write(src.join("big"), content).unwrap();
        let layout = tmp.join("layout");
        crate::oci::pack(
            &layout,
            &[crate::oci::LayerSource {
                dir: src,
                gzip: true,
            }],
            &crate::oci::ImageSpec {
                reference: "big".into(),
                cmd: vec!["/big".into()],
                ..crate::oci::ImageSpec::default()
            },
        )
        .unwrap();
        format!("oci-layout:{}", layout.display())
    }

    fn add(image: &str) -> AddRequest {
        AddRequest {
            name: "big".into(),
            image: image.into(),
            port: 8080,
            any_layout_dir: true,
            ..AddRequest::default()
        }
    }

    fn blobs(f: &Foreign) -> Vec<String> {
        crate::test_support::names(&f.ctx.blobs.dir())
    }

    /// R1: an image whose new layers do not fit in the free space above the
    /// reserve is refused before its layers are fetched, and what was
    /// fetched before the check goes; a dry run (or a refused write) keeps
    /// no blob either.
    #[tokio::test]
    async fn an_add_is_bounded_by_the_space_above_the_reserve_and_a_dry_run_keeps_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let image = packed_image(tmp.path(), 256 << 10);
        let f = add_manager(tmp.path(), u64::MAX).await;
        let e = f.prepare_add(add(&image), None).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Unavailable, "{e}");
        assert!(e.message.contains("disk_reserve"), "{e}");
        assert!(blobs(&f).is_empty(), "{:?}", blobs(&f));
        // Enough room: the image is fetched, held while the add runs, and
        // gone after a dry run.
        drop(f);
        let f = add_manager(tmp.path(), 1).await;
        let plan = f.prepare_add(add(&image), None).await.unwrap();
        assert_eq!(blobs(&f).len(), 3, "manifest, config, layer");
        f.finish_add(plan, false).await;
        assert!(blobs(&f).is_empty(), "{:?}", blobs(&f));
    }

    /// An add queued behind a start must not block garbage collection or
    /// begin checking the room for its layers (#1892).
    #[tokio::test]
    async fn an_add_waits_for_image_admission_before_fetching() {
        let tmp = tempfile::tempdir().unwrap();
        let f = add_manager(tmp.path(), 1).await;
        let image = packed_image(tmp.path(), 4096);
        let start = f.ctx.image_admission.lock().await;
        let mut queued = std::pin::pin!(f.prepare_add(add(&image), None));
        let first =
            std::future::poll_fn(|cx| std::task::Poll::Ready(queued.as_mut().poll(cx))).await;
        assert!(first.is_pending());
        assert!(
            f.ctx.fetching.try_write().is_ok(),
            "took fetching before admission"
        );
        // The mutex is FIFO. The waiting add, not a free-space read on
        // the blocking pool, must already be next in line.
        drop(start);
        assert!(f.ctx.image_admission.try_lock().is_err());
        let plan = queued.await.unwrap();
        assert!(f.ctx.image_admission.try_lock().is_ok());
        f.finish_add(plan, false).await;
    }

    /// The secrets of an add are checked through the node's resolver, as the
    /// start reads them: a name with a value passes on to the image, whether
    /// it is linked to a backend or in the built-in store; one without a
    /// value is SECRET_NOT_FOUND, one whose backend does not answer keeps the
    /// resolver's SECRET_UNAVAILABLE, both before the image is fetched.
    #[tokio::test]
    async fn an_add_checks_its_secrets_through_the_resolver() {
        let tmp = tempfile::tempdir().unwrap();
        let f = add_manager(tmp.path(), 0).await;
        let image = packed_image(tmp.path(), 4096);
        let binding = |entry: &str| AddRequest {
            secrets: vec![entry.to_owned()],
            ..add(&image)
        };
        let source: SecretSource = Arc::new(crate::test_support::resolver());
        for (entry, code) in [
            ("TOKEN=missing", ErrorCode::SecretNotFound),
            ("TOKEN=down", ErrorCode::SecretUnavailable),
        ] {
            let e = f
                .prepare_add(binding(entry), Some(source.clone()))
                .await
                .unwrap_err();
            assert_eq!(e.code, code, "{entry}: {e}");
            assert!(
                blobs(&f).is_empty(),
                "the image was fetched: {:?}",
                blobs(&f)
            );
        }
        let e = f
            .prepare_add(binding("TOKEN=stripe"), None)
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::SecretNotFound, "{e}");
        let plan = f
            .prepare_add(binding("TOKEN=stripe"), Some(source))
            .await
            .unwrap();
        assert_eq!(plan.record.secrets, ["TOKEN=stripe"]);
        f.finish_add(plan, false).await;
    }

    #[test]
    fn a_fetch_timeout_is_unavailable_not_an_invalid_image() {
        let e = image_error(ImageError::TimedOut(
            "pulling r/x@sha256:1 took longer than 600 s".into(),
        ));
        assert_eq!(e.code, ErrorCode::ForeignUnavailable);
        assert!(
            e.hint.as_deref().unwrap_or("").contains("pull_timeout"),
            "{e:?}"
        );
    }

    /// Without a reserve, a stalled fetch holds `fetching` shared until
    /// `pull_timeout` but delays no add, dry run or remove: their
    /// garbage collection skips the round, and a later one collects.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_fetch_delays_no_add_and_a_later_collection_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let f = add_manager(tmp.path(), 0).await;
        let image = packed_image(tmp.path(), 16 << 10);
        let _busy = f.ctx.image_admission.lock().await;
        let stalled = f.ctx.fetch_shared().await;
        let quick = std::time::Duration::from_secs(5);
        let plan = f
            .ctx
            .env
            .timeout(quick, f.prepare_add(add(&image), None))
            .await
            .expect("the add waited for the stalled fetch")
            .unwrap();
        f.ctx
            .env
            .timeout(quick, f.finish_add(plan, false))
            .await
            .expect("the dry run's collection waited for the stalled fetch");
        assert_eq!(blobs(&f).len(), 3, "deferred while the fetch runs");
        // The round runs once the fetch is over, with nothing else to cause it.
        drop(stalled);
        for _ in 0..500 {
            if blobs(&f).is_empty() {
                break;
            }
            f.ctx
                .env
                .clock
                .sleep(std::time::Duration::from_millis(10))
                .await;
        }
        assert!(blobs(&f).is_empty(), "{:?}", blobs(&f));
    }

    /// A start collects what the last run left, without a remove.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_first_reconcile_collects_unused_blobs() {
        let tmp = tempfile::tempdir().unwrap();
        let f = add_manager(tmp.path(), 0).await;
        let image = packed_image(tmp.path(), 16 << 10);
        let stalled = f.ctx.fetch_shared().await;
        let plan = f.prepare_add(add(&image), None).await.unwrap();
        f.finish_add(plan, false).await;
        assert_eq!(blobs(&f).len(), 3);
        // Stopped (or killed) before the fetch ended: the round never ran.
        std::mem::forget(stalled);
        let dir = f.ctx.blobs.dir();
        drop(f);
        let mut cfg = config(tmp.path());
        cfg.runsc_path = "/bin/true".into();
        let f = Foreign::new(Env::real(tokio::runtime::Handle::current()), cfg);
        assert_eq!(f.ctx.blobs.dir(), dir);
        f.clone().reconcile_now(Box::new(BTreeMap::new), None).await;
        assert!(blobs(&f).is_empty(), "{:?}", blobs(&f));
    }
}
