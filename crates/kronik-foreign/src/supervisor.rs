//! One foreign actor's sandbox: start, readiness, exit, restart with
//! backoff and stop (docs/design/m7-foreign.md §5).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kronik_core::env::{EntropyError, Env, Process};
use kronik_core::sync::lock;
use kronik_effects::foreign::{ForeignSecrets, SecretSource, Usage};
use kronik_proto::log::v1 as pb;
use tokio::sync::Notify;

use crate::blobs::BlobStore;
use crate::bridge::{self, Dialer, Pool};
use crate::checkpoint::write_private;
use crate::fetch::FetchOptions;
use crate::image::ImageRef;
use crate::manager::Isolation;
use crate::oci;
use crate::runtime::{Runtime, container_id, run_quick};

/// Bump when the layout or unpacking rules change.
const BUNDLE_FORMAT: u32 = 3;
/// The pids limit of every sandbox (not in the record in v0.1).
pub(crate) const PIDS_LIMIT: i64 = 1024;
/// Short runtime commands (kill, delete, list).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a starting actor's bridge is dialled.
const READY_POLL: Duration = Duration::from_millis(50);
/// The delay before the first restart after a failed start.
const BACKOFF_BASE: Duration = Duration::from_millis(500);
/// The longest delay between restarts.
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A run at least this long is healthy: its exit restarts at once.
const HEALTHY_AFTER: Duration = Duration::from_secs(60);
/// How long a stop waits for the sandbox before it is killed.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// The delay before start number `failures + 1`.
pub(crate) fn backoff(failures: u32) -> Duration {
    let exp = failures.saturating_sub(1).min(20);
    BACKOFF_BASE.saturating_mul(1u32 << exp).min(BACKOFF_MAX)
}

/// Where an actor's files are (docs/design/m7-foreign.md §3).
#[derive(Debug, Clone)]
pub(crate) struct Paths {
    /// `<data>/foreign`
    pub data: PathBuf,
    /// `[foreign] run_dir`
    pub run: PathBuf,
}

impl Paths {
    /// `<data>/foreign/actors`: one directory per actor, apart from the
    /// blob store, so no actor name can share a directory with it.
    pub fn actors(&self) -> PathBuf {
        self.data.join("actors")
    }
    pub fn actor(&self, name: &str) -> PathBuf {
        self.actors().join(name)
    }
    pub fn bundle(&self, name: &str) -> PathBuf {
        self.actor(name).join("bundle")
    }
    pub fn data_dir(&self, name: &str) -> PathBuf {
        self.actor(name).join("data")
    }
    pub fn log(&self, name: &str) -> PathBuf {
        self.actor(name).join("output.log")
    }
    pub fn netns_dir(&self) -> PathBuf {
        self.run.join("netns")
    }
    pub fn netns(&self, name: &str) -> PathBuf {
        self.netns_dir().join(name)
    }
    pub fn sock_root(&self) -> PathBuf {
        self.run.join("sock")
    }
    pub fn sock(&self, name: &str) -> PathBuf {
        self.sock_root().join(name)
    }
    pub fn blobs(&self) -> PathBuf {
        self.data.join("blobs")
    }
}

/// What every actor of one manager shares.
pub(crate) struct Ctx {
    pub env: Env,
    pub paths: Paths,
    pub blobs: BlobStore,
    pub fetch: FetchOptions,
    pub microvm_dir: PathBuf,
    pub disk_reserve: u64,
    /// Adds, starts and fork copies can spend space on the same disk.
    /// Take this before `fetching` and hold it through the last write.
    pub image_admission: Arc<tokio::sync::Mutex<()>>,
    /// `[foreign] pull_timeout`.
    pub pull_timeout: Duration,
    /// `[foreign] start_timeout`.
    pub start_timeout: Duration,
    /// `/kronik/<instance>`: the cgroup parent of this daemon's sandboxes.
    pub cgroup_parent: String,
    /// Secret values injected per actor name since the daemon started, for
    /// scrubbing logs (§9).
    pub injected: Mutex<Injected>,
    /// Fetches (pulls, layout imports) hold it shared, blob garbage
    /// collection exclusively: no blob is collected while it is being
    /// fetched or reused.
    pub fetching: tokio::sync::RwLock<()>,
    /// A garbage collection round was skipped during a fetch: the fetch
    /// that ends last wakes `gc_wake` ([`FetchGuard`]).
    pub gc_pending: AtomicBool,
    pub gc_wake: Arc<Notify>,
    /// Manifest digests of adds that fetched their image and have not
    /// finished yet (written or abandoned): garbage collection keeps them.
    pub adding: Mutex<std::collections::BTreeMap<String, usize>>,
    /// Runtime roots whose leftovers could not be listed at start: any id
    /// under them may still be registered, so each actor of theirs deletes
    /// its container before its first `run`.
    pub unlisted: Mutex<Vec<PathBuf>>,
    /// Actor name -> the microVMs of that name that may still exist: the
    /// jail, output and cgroup of each start, until a reclaim of them
    /// succeeds. A VMM whose cgroup `cleanup` could not empty can still have
    /// the name's `data.ext4` open, so the next start of the name reclaims
    /// it first, also a new `Actor`'s after a declaration change (#1498).
    /// The startup sweep adds those it could not reclaim (#1499).
    pub microvms: Mutex<std::collections::BTreeMap<String, Vec<MicroVm>>>,
}

/// A microVM's jail root, output directory and cgroup: `None` for a leftover
/// whose ownership state named no cgroup of this daemon's, which no start can
/// kill, so the name does not start while its jail's directory is there.
pub(crate) type MicroVm = (PathBuf, PathBuf, Option<String>);

/// Actor name -> (secret name, value) pairs it was given.
pub(crate) type Injected = std::collections::BTreeMap<String, Vec<(String, Vec<u8>)>>;

/// `fetching` held shared by a fetch; once released, a garbage collection
/// round skipped meanwhile is woken.
pub(crate) struct FetchGuard<'a> {
    guard: Option<tokio::sync::RwLockReadGuard<'a, ()>>,
    ctx: &'a Ctx,
}

impl Drop for FetchGuard<'_> {
    fn drop(&mut self) {
        drop(self.guard.take());
        if self.ctx.gc_pending.load(Ordering::SeqCst) {
            self.ctx.gc_wake.notify_one();
        }
    }
}

impl Ctx {
    pub async fn remove_config(&self, name: &str, mut bundle: PathBuf, operation: &str) {
        bundle.push("config.json");
        if let Err(error) = self.env.fs.remove_file(bundle).await
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                foreign = name,
                operation,
                error = ?error.kind(),
                "removing temporary config.json failed"
            );
        }
    }

    /// With a reserve, check and write one image or fork copy at a time.
    /// An owned guard can follow a blocking copy even if its caller goes away.
    pub async fn admit_image(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        if self.disk_reserve == 0 {
            return None;
        }
        Some(self.image_admission.clone().lock_owned().await)
    }

    /// Read the room on the destination's file system after admission.
    /// The node's periodic reading may be stale or for a different disk.
    pub async fn write_budget(&self, dir: PathBuf) -> Result<Option<u64>, String> {
        if self.disk_reserve == 0 {
            return Ok(None);
        }
        let free = async {
            self.env.fs.create_dir_all(dir.clone()).await?;
            self.env.fs.available(dir.clone()).await
        }
        .await
        .map_err(|e| {
            format!(
                "reading the free space of {} for [log] disk_reserve: {e}",
                dir.display()
            )
        })?;
        Ok(Some(free.saturating_sub(self.disk_reserve)))
    }

    /// Holds `fetching` shared for a pull or a layout import.
    pub async fn fetch_shared(&self) -> FetchGuard<'_> {
        FetchGuard {
            guard: Some(self.fetching.read().await),
            ctx: self,
        }
    }

    pub fn cgroup_path(&self, name: &str) -> String {
        format!("{}/{}", self.cgroup_parent, container_id(name))
    }

    /// [`crate::fetch::pull`], given up after `pull_timeout` (a registry
    /// that stops answering must not hang an add or a start). `budget`:
    /// [`crate::fetch::FetchOptions::max_new_bytes`]. The caller holds
    /// `fetching` shared (until the image is held or declared).
    pub async fn pull(
        &self,
        blobs: &BlobStore,
        registry: &str,
        repository: &str,
        digest: &str,
        budget: Option<u64>,
    ) -> Result<crate::fetch::Resolved, crate::image::ImageError> {
        let options = crate::fetch::FetchOptions {
            max_new_bytes: budget,
            ..self.fetch.clone()
        };
        let pull = crate::fetch::pull(blobs, registry, repository, digest, &options);
        match self.env.timeout(self.pull_timeout, pull).await {
            Ok(r) => r,
            Err(_) => Err(crate::image::ImageError::TimedOut(format!(
                "pulling {registry}/{repository}@{digest} took longer than {} s \
                 ([foreign] pull_timeout)",
                self.pull_timeout.as_secs()
            ))),
        }
    }

    /// [`crate::fetch::import_layout_limited`] on a blocking thread, given
    /// up after `pull_timeout` (a hung network file system must not hang an
    /// add, a start or the shutdown waiting for it). The abandoned thread
    /// stops at its next read or blob and removes its temporary file; one
    /// stuck in a read stays until the read returns. The caller holds
    /// `fetching` shared.
    pub async fn import_layout(
        &self,
        blobs: &BlobStore,
        dir: PathBuf,
        digest: Option<String>,
        reference: Option<String>,
        budget: Option<u64>,
    ) -> Result<crate::fetch::Resolved, crate::image::ImageError> {
        let blobs = blobs.clone();
        let shown = dir.display().to_string();
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = cancel.clone();
        let import = self.env.blocking("foreign-image", move || {
            let limits = crate::fetch::ImportLimits {
                max_new_bytes: budget,
                cancel: Some(&flag),
            };
            crate::fetch::import_layout_limited(
                &blobs,
                &dir,
                digest.as_deref(),
                reference.as_deref(),
                &limits,
            )
        });
        match self.env.timeout(self.pull_timeout, import).await {
            Ok(Some(r)) => r,
            Ok(None) => Err(crate::image::ImageError::Io(
                "the import task was dropped".into(),
            )),
            Err(_) => {
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                Err(crate::image::ImageError::TimedOut(format!(
                    "importing oci-layout:{shown} took longer than {} s ([foreign] pull_timeout)",
                    self.pull_timeout.as_secs()
                )))
            }
        }
    }
}

/// Where an actor is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Starting,
    Running,
    Backoff,
    Stopping,
    Stopped,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Starting => "starting",
            State::Running => "running",
            State::Backoff => "backoff",
            State::Stopping => "stopping",
            State::Stopped => "stopped",
        }
    }
}

/// How the last run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastExit {
    /// The container's exit status; `None` when the runtime was killed by
    /// a signal.
    pub code: Option<i32>,
    /// The sandbox exceeded its memory limit (`memory.events`).
    pub oom: bool,
    pub at_ms: u64,
}

/// An actor's supervision state, for `foreign list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub since_ms: u64,
    pub starts: u64,
    pub restarts: u64,
    pub last_exit: Option<LastExit>,
    pub next_start_ms: Option<u64>,
    pub error: Option<String>,
}

/// One declared foreign actor and its supervisor's shared state.
pub(crate) struct Actor {
    pub decl: pb::ForeignActor,
    pub runtime: Runtime,
    pub cgroup: String,
    pub dialer: Dialer,
    pub pool: Pool,
    status: Mutex<Status>,
    /// Woken on every state change.
    pub changed: Notify,
    stop: Notify,
    stopping: AtomicBool,
    finished: Notify,
    done: AtomicBool,
    /// Where a start gets its secrets: the node's resolver (the built-in
    /// store or a linked backend, through the cache). The node replaces it
    /// at every reconcile; it resolves with the configuration of the moment,
    /// so a link made after this actor was declared counts.
    pub secrets: Mutex<Option<SecretSource>>,
    /// Calls hold it shared; a checkpoint holds it exclusively, so main's
    /// calls wait in the daemon, not inside the paused sandbox (M14).
    pub calls: tokio::sync::RwLock<()>,
    /// The running sandbox's runtime spec, for its checkpoints (M14): the
    /// bundle's `config.json` is deleted once the sandbox runs (it holds
    /// the injected secret values).
    pub spec: Mutex<Vec<u8>>,
    pub vm: Mutex<Option<Arc<crate::microvm::Vm>>>,
    /// The container id may still be registered with the runtime: its last
    /// delete failed, or its root could not be listed at start. The next
    /// start deletes it again and does not `run` while that fails.
    registered: AtomicBool,
    /// `oom_kill` of the sandbox's cgroup once it was running: the count is
    /// for the cgroup's life, which a failed delete can make longer than a
    /// run.
    oom_kills: AtomicU64,
}

impl Actor {
    pub fn new(
        ctx: &Ctx,
        decl: pb::ForeignActor,
        mut runtime: Runtime,
        secrets: Option<SecretSource>,
    ) -> Result<Arc<Actor>, EntropyError> {
        let name = decl.name.clone();
        let port = u16::try_from(decl.port).unwrap_or(0);
        // An old checkpoint/stop must never address a removed-and-readded VM.
        let cgroup = if runtime.engine == crate::runtime::Engine::Firecracker {
            let id = format!(
                "kronik-foreign-{:032x}",
                u128::from_le_bytes(ctx.env.random_bytes()?)
            );
            runtime.root.push(&id);
            format!("{}/{}", ctx.cgroup_parent, id)
        } else {
            ctx.cgroup_path(&name)
        };
        let dialer = match runtime.engine {
            crate::runtime::Engine::Runsc { .. } => Dialer::PortForward {
                runtime: runtime.clone(),
                id: container_id(&name),
                port,
                sock_dir: ctx.paths.sock(&name),
                log: ctx.paths.log(&name),
            },
            crate::runtime::Engine::Runc => Dialer::Netns {
                netns: ctx.paths.netns(&name),
                port,
            },
            crate::runtime::Engine::Firecracker => Dialer::Vsock {
                socket: runtime.root.join("jail/vsock.sock"),
                cgroup: cgroup.clone(),
            },
        };
        Ok(Arc::new(Actor {
            decl,
            cgroup,
            dialer,
            pool: Pool::default(),
            status: Mutex::new(Status {
                state: State::Starting,
                since_ms: ctx.env.clock.wall_ms(),
                starts: 0,
                restarts: 0,
                last_exit: None,
                next_start_ms: None,
                error: None,
            }),
            changed: Notify::new(),
            stop: Notify::new(),
            stopping: AtomicBool::new(false),
            finished: Notify::new(),
            done: AtomicBool::new(false),
            spec: Mutex::new(Vec::new()),
            vm: Mutex::new(None),
            secrets: Mutex::new(secrets),
            calls: tokio::sync::RwLock::new(()),
            registered: AtomicBool::new(lock(&ctx.unlisted).contains(&runtime.root)),
            oom_kills: AtomicU64::new(0),
            runtime,
        }))
    }

    pub fn name(&self) -> &str {
        &self.decl.name
    }

    pub fn status(&self) -> Status {
        lock(&self.status).clone()
    }

    /// What the sandbox uses now (`None`: it has no cgroup, so it is not
    /// started).
    pub fn usage(&self) -> Option<Usage> {
        let (cpu_usec, memory_bytes, pids) = cgroup_usage(&crate::sys::cgroup_dir(&self.cgroup))?;
        Some(Usage {
            name: self.decl.name.clone(),
            isolation: Isolation::from_pb(self.decl.isolation)
                .unwrap_or(Isolation::Gvisor)
                .as_str(),
            cpu_usec,
            memory_bytes,
            pids,
        })
    }

    fn update(&self, env: &Env, f: impl FnOnce(&mut Status)) {
        {
            let mut s = lock(&self.status);
            let before = s.state;
            f(&mut s);
            if s.state != before {
                s.since_ms = env.clock.wall_ms();
            }
        }
        self.changed.notify_waiters();
    }

    pub(crate) fn stop_after_checkpoint(&self, env: &Env, error: &str) {
        self.update(env, |s| {
            if s.state == State::Running {
                s.state = State::Stopping;
                s.error = Some(error.to_owned());
            }
        });
    }

    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// Asks the supervisor to stop the sandbox and waits until it has.
    pub async fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        self.stop.notify_one();
        self.changed.notify_waiters();
        loop {
            let finished = self.finished.notified();
            tokio::pin!(finished);
            finished.as_mut().enable();
            if self.done.load(Ordering::Acquire) {
                return;
            }
            finished.await;
        }
    }

    /// Waits until the actor has left `starting` (or `timeout`).
    pub async fn settled(&self, env: &Env, timeout: Duration) {
        let _ = env
            .timeout(timeout, async {
                loop {
                    let changed = self.changed.notified();
                    tokio::pin!(changed);
                    changed.as_mut().enable();
                    if self.status().state != State::Starting || self.done.load(Ordering::Acquire) {
                        return;
                    }
                    changed.await;
                }
            })
            .await;
    }

    /// Waits until the actor is running, for at most `timeout`. The error
    /// says why it is not.
    pub async fn running(&self, env: &Env, timeout: Duration) -> Result<(), String> {
        let wait = async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let s = self.status();
                match s.state {
                    State::Running => return Ok(()),
                    State::Stopping | State::Stopped => return Err(why(&s, env)),
                    State::Starting | State::Backoff => {}
                }
                changed.await;
            }
        };
        match env.timeout(timeout, wait).await {
            Ok(r) => r,
            Err(_) => Err(why(&self.status(), env)),
        }
    }
}

/// CPU time (in microseconds), memory (in bytes) and pids of the cgroup at `dir`.
fn cgroup_usage(dir: &Path) -> Option<(u64, u64, u64)> {
    let read = |file: &str| std::fs::read_to_string(dir.join(file)).ok();
    let cpu = read("cpu.stat")?;
    let cpu = cpu.lines().find_map(|l| l.strip_prefix("usage_usec "))?;
    let memory = read("memory.current")?;
    let pids = read("pids.current")?;
    Some((
        cpu.trim().parse().ok()?,
        memory.trim().parse().ok()?,
        pids.trim().parse().ok()?,
    ))
}

/// A sentence on why an actor cannot answer, for `FOREIGN_UNAVAILABLE`.
fn why(s: &Status, env: &Env) -> String {
    let mut out = format!("it is {}", s.state.as_str());
    if let Some(e) = &s.last_exit {
        match (e.oom, e.code) {
            (true, _) => out.push_str(" after running out of memory"),
            (false, Some(c)) => out.push_str(&format!(" after exit status {c}")),
            (false, None) => out.push_str(" after being killed"),
        }
    }
    if let Some(next) = s.next_start_ms {
        let now = env.clock.wall_ms();
        let secs = next.saturating_sub(now).div_ceil(1000);
        out.push_str(&format!("; next start in {secs} s"));
    }
    if let Some(err) = &s.error {
        out.push_str(&format!(" ({err})"));
    }
    out
}

/// The supervisor task of one actor: runs until the actor is stopped.
pub(crate) async fn supervise(ctx: Arc<Ctx>, a: Arc<Actor>) {
    let env = ctx.env.clone();
    let mut failures: u32 = 0;
    loop {
        if a.stopping() {
            break;
        }
        a.update(&env, |s| {
            s.state = State::Starting;
            s.starts += 1;
            s.next_start_ms = None;
        });
        let started = env.clock.monotonic();
        match start(&ctx, &a).await {
            Err(e) => {
                tracing::warn!(foreign = a.name(), error = %e, "foreign actor failed to start");
                a.update(&env, |s| s.error = Some(e));
                failures += 1;
            }
            Ok(child) => {
                tracing::info!(foreign = a.name(), "foreign actor running");
                a.update(&env, |s| {
                    s.state = State::Running;
                    s.error = None;
                });
                match watch(&ctx, &a, &child).await {
                    Watch::Stop => {
                        a.update(&env, |s| s.state = State::Stopping);
                        stop_running(&ctx, &a, child).await;
                        break;
                    }
                    Watch::Exited(code) => {
                        let oom = cleanup(&ctx, &a, Some(child)).await;
                        tracing::warn!(
                            foreign = a.name(),
                            code = ?code,
                            oom,
                            "foreign actor exited"
                        );
                        a.update(&env, |s| {
                            s.last_exit = Some(LastExit {
                                code,
                                oom,
                                at_ms: env.clock.wall_ms(),
                            });
                            s.error = oom.then(|| "out of memory".to_owned());
                        });
                        let ran = env.clock.monotonic().saturating_sub(started);
                        failures = if ran >= HEALTHY_AFTER {
                            1
                        } else {
                            failures + 1
                        };
                    }
                }
            }
        }
        if a.stopping() {
            break;
        }
        let delay = backoff(failures);
        a.update(&env, |s| {
            s.state = State::Backoff;
            s.next_start_ms = Some(env.clock.wall_ms() + delay.as_millis() as u64);
        });
        tokio::select! {
            biased;
            () = a.stop.notified() => break,
            () = env.clock.sleep(delay) => {}
        }
        a.update(&env, |s| s.restarts += 1);
    }
    a.update(&env, |s| {
        s.state = State::Stopped;
        s.next_start_ms = None;
    });
    a.done.store(true, Ordering::Release);
    a.finished.notify_waiters();
}

enum Watch {
    Stop,
    Exited(Option<i32>),
}

/// A failed checkpoint resume puts this run in `stopping`. Keep watching
/// the same child while forcing the sandbox down, even across a runsc outage.
async fn watch(ctx: &Ctx, a: &Actor, child: &Arc<dyn Process>) -> Watch {
    let mut exit = child.wait();
    let mut attempts = 0;
    loop {
        let changed = a.changed.notified();
        let stopping = lock(&a.status).state == State::Stopping;
        tokio::select! {
            biased;
            () = a.stop.notified() => return Watch::Stop,
            r = &mut exit => return Watch::Exited(r.ok().flatten()),
            () = changed => continue,
            () = async { ctx.env.clock.sleep(backoff(attempts + 1)).await }, if stopping => {}
        }
        attempts += 1;
        let id = container_id(a.name());
        let delete = a.runtime.delete(&id, &ctx.paths.log(a.name()));
        let result = run_quick(&ctx.env, delete, COMMAND_TIMEOUT).await;
        if !matches!(result, Ok(Some(0))) {
            tracing::warn!(foreign = a.name(), error = %quick_failure(result), "removing the paused sandbox failed; retrying");
        }
    }
}

/// `TERM`, `KILL` after the grace period, then clean up. A microVM is asked to
/// stop over its control port instead (ADR 0096), and how its stop went is
/// logged: whether the guest acknowledged `STOP`, how long after that the VMM
/// exited, and whether it had to be killed.
async fn stop_running(ctx: &Ctx, a: &Actor, child: Arc<dyn Process>) {
    let id = container_id(a.name());
    let log = ctx.paths.log(a.name());
    let vm = lock(&a.vm).clone();
    let acknowledged = match &vm {
        Some(vm) => match vm.shutdown(&ctx.env).await {
            Ok(()) => Some(ctx.env.clock.monotonic()),
            Err(error) => {
                tracing::warn!(foreign = a.name(), %error, "the microVM did not acknowledge STOP");
                None
            }
        },
        None => {
            let _ = run_quick(&ctx.env, a.runtime.kill(&id, "TERM", &log), COMMAND_TIMEOUT).await;
            None
        }
    };
    let exited = ctx.env.timeout(STOP_GRACE, child.wait()).await.is_ok();
    if !exited {
        if vm.is_some() {
            let _ = child.kill().await;
        } else {
            let _ = run_quick(&ctx.env, a.runtime.kill(&id, "KILL", &log), COMMAND_TIMEOUT).await;
        }
    }
    if vm.is_some() {
        match acknowledged {
            Some(at) => tracing::info!(
                foreign = a.name(),
                acknowledged = true,
                exit_ms = ctx.env.clock.monotonic().saturating_sub(at).as_millis() as u64,
                forced = !exited,
                "microVM stopped"
            ),
            None => tracing::warn!(
                foreign = a.name(),
                acknowledged = false,
                forced = !exited,
                "microVM stopped"
            ),
        }
    }
    cleanup(ctx, a, Some(child)).await;
}

/// Deletes the container and the namespace, empties the pool. Returns
/// whether the sandbox was OOM-killed.
async fn cleanup(ctx: &Ctx, a: &Actor, child: Option<Arc<dyn Process>>) -> bool {
    let name = a.name().to_owned();
    let id = container_id(&name);
    let log = ctx.paths.log(&name);
    let oom = oom_kills(&crate::sys::cgroup_dir(&a.cgroup)) > a.oom_kills.load(Ordering::Acquire);
    let vm = lock(&a.vm).take();
    if vm.is_none() && a.runtime.engine != crate::runtime::Engine::Firecracker {
        let deleted = run_quick(&ctx.env, a.runtime.delete(&id, &log), COMMAND_TIMEOUT).await;
        if deleted.as_ref().ok() != Some(&Some(0)) {
            a.registered.store(true, Ordering::Release);
            tracing::warn!(foreign = %name, error = %quick_failure(deleted), "deleting the container failed; the next start retries");
        }
    }
    if let Some(child) = child
        && ctx
            .env
            .timeout(COMMAND_TIMEOUT, child.wait())
            .await
            .is_err()
    {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    if let Some(vm) = vm
        && let Err(e) = crate::microvm::reclaim(&ctx.env, &vm.root, &vm.output, &vm.cgroup).await
    {
        tracing::warn!(foreign = %name, error = %e, "deleting the microVM jail failed; the next start retries");
    }
    a.pool.clear();
    ctx.remove_config(&name, ctx.paths.bundle(&name), "teardown")
        .await;
    let netns = ctx.paths.netns(&name);
    let _ = ctx
        .env
        .blocking("foreign-cleanup", move || {
            if let Err(e) = crate::sys::delete_netns(&netns) {
                tracing::warn!(path = %netns.display(), error = %e, "deleting the network namespace failed");
            }
        })
        .await;
    oom
}

/// `oom_kill` in the `memory.events` of the cgroup at `dir`; 0 without one.
fn oom_kills(dir: &Path) -> u64 {
    std::fs::read_to_string(dir.join("memory.events"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("oom_kill ")?.trim().parse().ok())
        })
        .unwrap_or(0)
}

/// How a short runtime command that did not exit 0 ended, for a message.
pub(crate) fn quick_failure(r: std::io::Result<Option<i32>>) -> String {
    r.map_or_else(|e| e.to_string(), |code| describe_exit(Ok(code)))
}

/// Deletes the actor's container id again when it may still be registered:
/// `run` must not meet the old container. While the delete fails, the
/// start fails with it.
async fn delete_registered(ctx: &Ctx, a: &Actor) -> Result<(), String> {
    if !a.registered.load(Ordering::Acquire) {
        return Ok(());
    }
    let (paths, name) = (ctx.paths.clone(), a.name().to_owned());
    // The delete's output goes to the actor's log, as at the exit.
    ctx.env
        .blocking("foreign-dirs", move || create_dirs(&paths, &name))
        .await
        .ok_or("the directory task was dropped")??;
    let id = container_id(a.name());
    let log = ctx.paths.log(a.name());
    match run_quick(&ctx.env, a.runtime.delete(&id, &log), COMMAND_TIMEOUT).await {
        Ok(Some(0)) => {
            a.registered.store(false, Ordering::Release);
            Ok(())
        }
        other => Err(format!(
            "the previous container {id} is still registered: deleting it failed ({})",
            quick_failure(other)
        )),
    }
}

/// The environment variable and the secret of one `--secret` entry.
pub(crate) fn secret_binding(entry: &str) -> Result<(String, String), String> {
    let (var, secret) = match entry.split_once('=') {
        Some((v, s)) => (v.to_owned(), s.to_owned()),
        None => (
            entry.to_ascii_uppercase().replace(['-', '.'], "_"),
            entry.to_owned(),
        ),
    };
    let var_ok = var
        .bytes()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && var.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
    if !var_ok {
        return Err(format!(
            "{var:?} is not an environment variable name ([A-Za-z_][A-Za-z0-9_]*)"
        ));
    }
    if !kronik_privacy::valid_name(&secret) {
        return Err(format!("{secret:?} is not a secret name"));
    }
    Ok((var, secret))
}

/// The environment variables (name, text) and the injected values (secret,
/// bytes) of an actor's secrets.
type StartSecrets = (Vec<(String, String)>, Vec<(String, Vec<u8>)>);

/// The environment variables and the injected values of the `--secret`
/// entries of an actor, each at its current version (§9), from the node's
/// resolver: the built-in store's value of a name that is not linked, the
/// cache's (or the backend's) value of a linked one (m23 §6). An error is
/// the start's error and names the secret and its code, never a value: a
/// backend that is down fails only a start whose name has no cached value,
/// and the supervisor's backoff retries it.
pub(crate) async fn injected_secrets(
    entries: &[String],
    source: Option<&dyn ForeignSecrets>,
) -> Result<StartSecrets, String> {
    let mut env_vars = Vec::new();
    let mut injected = Vec::new();
    for entry in entries {
        let (var, secret) = secret_binding(entry)?;
        let value = source
            .ok_or("SECRET_NOT_FOUND: the secret store is not configured")?
            .current(&secret)
            .await
            .map_err(|e| format!("{}: secret {secret}: {}", e.code.as_str(), e.message))?
            .ok_or_else(|| format!("SECRET_NOT_FOUND: {secret}"))?;
        let text = String::from_utf8(value.to_vec())
            .map_err(|_| format!("secret {secret} is not UTF-8 text"))?;
        env_vars.push((var, text));
        injected.push((secret, value.to_vec()));
    }
    Ok((env_vars, injected))
}

/// Starts the sandbox and waits until a bridge connection succeeds.
async fn start(ctx: &Arc<Ctx>, a: &Arc<Actor>) -> Result<Arc<dyn Process>, String> {
    // A production restart waits for any checkpoint of this instance to finish.
    let _start_gate = a.calls.read().await;
    let env = &ctx.env;
    if !crate::runtime::is_executable(&a.runtime.program) {
        let code = match a.runtime.engine {
            crate::runtime::Engine::Runsc { .. } => "RUNSC_MISSING",
            crate::runtime::Engine::Runc => "RUNC_MISSING",
            crate::runtime::Engine::Firecracker => "FOREIGN_UNAVAILABLE",
        };
        return Err(format!(
            "{code}: {} is not an executable file",
            a.runtime.program.display()
        ));
    }
    let name = a.name().to_owned();
    // Before anything is written for this start.
    delete_registered(ctx, a).await?;
    // Secrets at their current version (§9), through the node's resolver.
    let source = lock(&a.secrets).clone();
    let (env_vars, injected) = injected_secrets(&a.decl.secrets, source.as_deref()).await?;
    {
        // Every value an actor of this name got since the daemon started,
        // not only the current ones: its log can still hold a rotated or
        // deleted secret's old value, also after a remove and a new add.
        let mut all = lock(&ctx.injected);
        let all = all.entry(name.clone()).or_default();
        for v in injected {
            if !all.contains(&v) {
                all.push(v);
            }
        }
    }
    let img = ensure_image(ctx, &a.decl).await?;
    {
        let ctx = ctx.clone();
        let decl = a.decl.clone();
        let cgroup = a.cgroup.clone();
        let spec = env
            .blocking("foreign-prepare", move || {
                prepare(&ctx, &decl, &img, env_vars, cgroup)
            })
            .await
            .ok_or("the prepare task was dropped")??;
        *lock(&a.spec) = spec;
    }
    let spawned = if a.runtime.engine == crate::runtime::Engine::Firecracker {
        start_microvm(ctx, a).await
    } else {
        env.procs
            .spawn(a.runtime.run(
                &ctx.paths.bundle(&name),
                &container_id(&name),
                &ctx.paths.log(&name),
            ))
            .await
            .map_err(|e| e.to_string())
    };
    let child = match spawned {
        Ok(child) => child,
        Err(e) => {
            // No runtime read config.json: its secret values go now.
            ctx.remove_config(&name, ctx.paths.bundle(&name), "failed_launch")
                .await;
            return Err(format!("starting {}: {e}", a.runtime.program.display()));
        }
    };
    match ready(ctx, a, &child).await {
        Ok(()) => {
            // The cgroup exists now; an exit counts only its own OOM kills.
            let kills = oom_kills(&crate::sys::cgroup_dir(&a.cgroup));
            a.oom_kills.store(kills, Ordering::Release);
            // The runtime read config.json when it created the container;
            // the copy with the secret values goes now, not at the stop
            // (runsc keeps its own in its state file under run_dir, §9).
            ctx.remove_config(&name, ctx.paths.bundle(&name), "readiness")
                .await;
            Ok(child)
        }
        Err(e) => {
            cleanup(ctx, a, Some(child)).await;
            Err(e)
        }
    }
}

async fn start_microvm(ctx: &Arc<Ctx>, a: &Arc<Actor>) -> Result<Arc<dyn Process>, String> {
    let env = &ctx.env;
    let root = a.runtime.root.join("jail");
    let instance = a
        .runtime
        .root
        .file_name()
        .ok_or("microVM runtime has no instance identity")?;
    let output = ctx.paths.actor(a.name()).join(".microvm").join(instance);
    // What an earlier microVM of this name left (its cgroup was still busy
    // at `cleanup`), this actor's or the one a declaration change replaced,
    // goes before anything is rebuilt: its VMM can still have `data.ext4`
    // open, and no second VMM starts beside it (#1498). While one keeps a
    // process, the start fails, and the next start tries it again.
    let earlier = lock(&ctx.microvms)
        .get(a.name())
        .cloned()
        .unwrap_or_default();
    for (jail, out, cgroup) in earlier {
        let directory = jail.parent().unwrap_or(&jail);
        match cgroup {
            Some(cgroup) => crate::microvm::reclaim(env, &jail, &out, &cgroup)
                .await
                .map_err(|e| format!("removing the actor's previous microVM: {e}"))?,
            None if directory.exists() => {
                return Err(format!(
                    "removing the actor's previous microVM: its ownership state names no cgroup \
                     of this daemon, so its VMM cannot be stopped; remove {} once it has exited",
                    directory.display()
                ));
            }
            None => {}
        }
        if let Some(vms) = lock(&ctx.microvms).get_mut(a.name()) {
            vms.retain(|vm| vm.0 != jail);
        }
    }
    lock(&ctx.microvms)
        .entry(a.name().to_owned())
        .or_default()
        .push((root.clone(), output.clone(), Some(a.cgroup.clone())));
    let directory = ctx.microvm_dir.clone();
    let assets = env
        .blocking("foreign-vm-assets", move || {
            let assets = crate::microvm_assets::Assets::load(&directory)?;
            assets.require_exec_mount()?;
            Ok::<_, String>(assets)
        })
        .await
        .ok_or("microVM asset task was dropped")??;
    let config = crate::microvm::guest_config(&lock(&a.spec), a.decl.port as u16, a.name())?;
    let bundle = ctx.paths.bundle(a.name());
    let rootfs = bundle.join("root.ext4");
    let manifest = a
        .decl
        .image
        .rsplit_once('@')
        .ok_or("microVM image is not pinned")?
        .1;
    crate::microvm_assets::rootfs(
        env,
        &assets,
        &bundle.join("rootfs"),
        &rootfs,
        manifest,
        ctx.disk_reserve,
    )
    .await?;
    let data = ctx.paths.actor(a.name()).join("data.ext4");
    crate::microvm_assets::data(
        env,
        &assets,
        &ctx.paths.data_dir(a.name()),
        &data,
        config.uid,
        config.gid,
        ctx.disk_reserve,
    )
    .await?;
    let vm = crate::microvm::Vm::spawn(
        env,
        crate::microvm::Start {
            assets: &assets,
            root: &root,
            output: &output,
            rootfs: &rootfs,
            data: &data,
            config: &config,
            cgroup: &a.cgroup,
            cpu_millis: a.decl.cpu_millis,
            memory_bytes: a.decl.memory_bytes,
            log: &ctx.paths.log(a.name()),
            restore: false,
        },
    )
    .await?;
    let child = vm.child.clone();
    *lock(&a.vm) = Some(vm.clone());
    if let Err(error) = vm.boot(env).await {
        let _ = child.kill().await;
        cleanup(ctx, a, Some(child)).await;
        return Err(format!("{error}; see `kronik foreign logs {}`", a.name()));
    }
    Ok(child)
}

async fn ready(ctx: &Ctx, a: &Actor, child: &Arc<dyn Process>) -> Result<(), String> {
    let env = &ctx.env;
    let deadline = env.clock.monotonic() + ctx.start_timeout;
    let mut last: String;
    loop {
        if a.stopping() {
            return Err("stopped while starting".into());
        }
        let attempt = tokio::select! {
            biased;
            r = child.wait() => Err(r),
            r = bridge::dial(env, &a.pool, &a.dialer) => Ok(r),
        };
        match attempt {
            Err(status) => {
                return Err(format!(
                    "the sandbox exited while starting ({}); see `kronik foreign logs {}`",
                    describe_exit(status),
                    a.name()
                ));
            }
            Ok(Ok(sender)) => {
                a.pool.put(sender);
                return Ok(());
            }
            Ok(Err(e)) => last = e,
        }
        if env.clock.monotonic() >= deadline {
            return Err(format!(
                "not ready within {} s: {last}",
                ctx.start_timeout.as_secs()
            ));
        }
        tokio::select! {
            biased;
            r = child.wait() => {
                return Err(format!(
                    "the sandbox exited while starting ({}); see `kronik foreign logs {}`",
                    describe_exit(r),
                    a.name()
                ));
            }
            () = env.clock.sleep(READY_POLL) => {}
        }
    }
}

/// How a process that was waited for ended, for a message. The bridge and
/// the microVM launcher share it.
pub(crate) fn describe_exit(status: std::io::Result<Option<i32>>) -> String {
    match status {
        Ok(Some(c)) => format!("exit status {c}"),
        Ok(None) => "killed by a signal".into(),
        Err(e) => format!("wait failed: {e}"),
    }
}

/// A complete image in the store. Before an unpack, also detect same-size
/// corruption (#1341). A start that keeps its bundle reads no layer.
fn cached_image(blobs: &BlobStore, digest: &str, unpack: bool) -> Option<oci::Image> {
    oci::Image::open(blobs, digest).ok().filter(|img| {
        img.layers.iter().all(|l| {
            if unpack {
                blobs.has_verified(l)
            } else {
                blobs.has(l)
            }
        })
    })
}

/// Refetch missing blobs and rebuild a stale bundle. With a reserve, a
/// start that writes image bytes waits for the previous one to finish
/// before checking what is missing and how much room is left (#1789).
async fn ensure_image(ctx: &Arc<Ctx>, decl: &pb::ForeignActor) -> Result<oci::Image, String> {
    let image = ImageRef::parse(&decl.image).map_err(|e| e.to_string())?;
    let digest = match &image {
        ImageRef::Registry { digest, .. } => digest.clone(),
        ImageRef::Layout { digest, .. } => digest
            .clone()
            .ok_or_else(|| format!("the record's image {} has no digest", decl.image))?,
    };
    let (unpack, cached) = {
        let c = ctx.clone();
        let digest = digest.clone();
        let name = decl.name.clone();
        ctx.env
            .blocking("foreign-image", move || {
                create_dirs(&c.paths, &name)?;
                if bundle_current(&c.paths, &name, &digest) {
                    Ok::<_, String>((false, cached_image(&c.blobs, &digest, false)))
                } else {
                    Ok((true, None))
                }
            })
            .await
            .ok_or("the image task was dropped")??
    };
    if let Some(img) = cached {
        return Ok(img);
    }
    let _admission = ctx.admit_image().await;
    // An add or start may have supplied a shared layer while this one waited.
    let cached = {
        let blobs = ctx.blobs.clone();
        let digest = digest.clone();
        ctx.env
            .blocking("foreign-image", move || {
                cached_image(&blobs, &digest, unpack)
            })
            .await
            .ok_or("the image task was dropped")?
    };
    let mut blobs = ctx.blobs.clone();
    let _fetching;
    if cached.is_none() {
        // Keep garbage collection off the temporary files all the way
        // through the unpack. A refused unpack drops just this refetch.
        _fetching = ctx.fetch_shared().await;
        if ctx.disk_reserve != 0 && unpack {
            blobs = blobs.staging();
        }
        tracing::info!(image = %decl.image, "fetching the image of a foreign actor");
        refetch(ctx, &blobs, image, &digest).await?;
    }
    let c = ctx.clone();
    let name = decl.name.clone();
    ctx.env
        .blocking("foreign-image", move || {
            let img = match cached {
                Some(img) => img,
                None => oci::Image::open(&blobs, &digest).map_err(|e| e.to_string())?,
            };
            if unpack {
                unpack_bundle(&c, &name, &digest, &blobs, &img)?;
            }
            Ok(img)
        })
        .await
        .ok_or("the image task was dropped")?
}

/// Fetches missing or damaged blobs from the recorded source.
async fn refetch(
    ctx: &Ctx,
    blobs: &BlobStore,
    image: ImageRef,
    digest: &str,
) -> Result<(), String> {
    let budget = ctx.write_budget(ctx.paths.blobs()).await?;
    let resolved = match image {
        ImageRef::Registry {
            registry,
            repository,
            digest,
        } => ctx
            .pull(blobs, &registry, &repository, &digest, budget)
            .await
            .map_err(|e| e.to_string())?,
        ImageRef::Layout { dir, digest, .. } => ctx
            .import_layout(blobs, dir, digest, None, budget)
            .await
            .map_err(|e| e.to_string())?,
    };
    if resolved.manifest_digest != digest {
        return Err(format!(
            "the image resolved to {}, the record says {digest}",
            resolved.manifest_digest
        ));
    }
    Ok(())
}

/// Overrides for one start. Only `trusted` gets the host-kernel seccomp
/// filter; gVisor and a microVM have their own kernels.
fn sandbox_overrides(
    decl: &pb::ForeignActor,
    env_vars: Vec<(String, String)>,
    cgroup: String,
    data_dir: PathBuf,
    netns: Option<PathBuf>,
) -> oci::Overrides {
    oci::Overrides {
        cpu_millis: decl.cpu_millis,
        memory_bytes: decl.memory_bytes,
        pids: PIDS_LIMIT,
        env: env_vars,
        data_dir: Some(data_dir),
        cgroups_path: Some(cgroup),
        netns,
        hostname: decl.name.clone(),
        syscall_filter: decl.isolation == pb::Isolation::Trusted as i32,
    }
}

/// What `bundle/.kronik-bundle` holds for a bundle of the image `digest`.
fn bundle_marker(digest: &str) -> String {
    format!("format {BUNDLE_FORMAT}\nimage {digest}\n")
}

/// Whether the actor's bundle is the image `digest` unpacked in the current
/// format, so a start keeps it and reads no layer.
fn bundle_current(p: &Paths, name: &str, digest: &str) -> bool {
    std::fs::read_to_string(p.bundle(name).join(".kronik-bundle")).ok()
        == Some(bundle_marker(digest))
}

/// Blocking: replace a stale bundle, publishing any new blobs only once
/// the rootfs fits. Without the marker the next start tries again.
fn unpack_bundle(
    ctx: &Ctx,
    name: &str,
    digest: &str,
    blobs: &BlobStore,
    img: &oci::Image,
) -> Result<(), String> {
    let io = |what: &str, path: &Path, e: std::io::Error| format!("{what} {}: {e}", path.display());
    let bundle = ctx.paths.bundle(name);
    if bundle.exists() {
        std::fs::remove_dir_all(&bundle).map_err(|e| io("removing", &bundle, e))?;
    }
    let limits = oci::UnpackLimits {
        preserve_owners: crate::sys::is_root(),
        room: unpack_room(ctx.disk_reserve, &ctx.paths.actor(name))?,
        ..oci::UnpackLimits::default()
    };
    std::fs::create_dir_all(&bundle).map_err(|e| io("creating", &bundle, e))?;
    let stats = oci::unpack(blobs, img, &bundle.join("rootfs"), &limits)
        .and_then(|stats| blobs.publish().map(|()| stats))
        .map_err(|e| {
            // A partial rootfs is not left to hold the disk (#1596).
            let _ = std::fs::remove_dir_all(&bundle);
            e.to_string()
        })?;
    tracing::info!(foreign = %name, ?stats, "unpacked the image");
    let marker = bundle.join(".kronik-bundle");
    std::fs::write(&marker, bundle_marker(digest)).map_err(|e| io("writing", &marker, e))
}

/// Blocking: data directory, network namespace and `config.json`.
fn prepare(
    ctx: &Ctx,
    decl: &pb::ForeignActor,
    img: &oci::Image,
    env_vars: Vec<(String, String)>,
    cgroup: String,
) -> Result<Vec<u8>, String> {
    let name = &decl.name;
    let p = &ctx.paths;
    let io = |what: &str, path: &Path, e: std::io::Error| format!("{what} {}: {e}", path.display());
    let sock = p.sock(name);
    let _ = std::fs::remove_dir_all(&sock);
    std::fs::create_dir_all(&sock).map_err(|e| io("creating", &sock, e))?;
    set_mode(&sock, 0o700)?;
    let log = p.log(name);
    crate::logs::rotate(&log, crate::logs::ROTATE_BYTES).map_err(|e| io("rotating", &log, e))?;

    let bundle = p.bundle(name);
    let rootfs = bundle.join("rootfs");
    set_mode(&bundle, 0o700)?;

    let microvm = decl.isolation == pb::Isolation::Microvm as i32;
    if !microvm && p.actor(name).join("data.ext4").exists() {
        return Err("persistent data belongs to a microVM; refusing to start a different backend with stale directory data".into());
    }
    let netns = p.netns(name);
    if !microvm {
        crate::sys::delete_netns(&netns).map_err(|e| io("removing", &netns, e))?;
        crate::sys::create_netns(&netns)
            .map_err(|e| io("creating the network namespace", &netns, e))?;
    }

    let overrides = sandbox_overrides(
        decl,
        env_vars,
        cgroup,
        p.data_dir(name),
        (!microvm).then_some(netns),
    );
    let spec = oci::runtime_spec(img, &rootfs, &overrides).map_err(|e| e.to_string())?;
    let data = p.data_dir(name);
    if crate::sys::is_root() {
        std::os::unix::fs::chown(&data, Some(spec.uid), Some(spec.gid))
            .map_err(|e| io("chowning", &data, e))?;
    }
    let config = bundle.join("config.json");
    let bytes = serde_json::to_vec_pretty(&spec.json).map_err(|e| e.to_string())?;
    write_private(&config, &bytes).map_err(|e| io("writing", &config, e))?;
    Ok(bytes)
}

/// The bytes a rootfs unpacked on `dir`'s file system may take: its free
/// space above `[log] disk_reserve`, read now, once a stale bundle is gone
/// (#1596). The add counted compressed layers; this counts what the unpack
/// writes. None without a reserve, as `Node::disk_budget`.
fn unpack_room(reserve: u64, dir: &Path) -> Result<Option<u64>, String> {
    if reserve == 0 {
        return Ok(None);
    }
    let s = rustix::fs::statvfs(dir).map_err(|e| {
        format!(
            "reading the free space of {} for [log] disk_reserve: {e}",
            dir.display()
        )
    })?;
    Ok(Some(
        s.f_bavail
            .saturating_mul(s.f_frsize)
            .saturating_sub(reserve),
    ))
}

/// Only root may enter an actor's directory: its bundle holds the image and
/// config.json, its data directory the program's own files
/// (docs/design/m7-foreign.md §3). The data directory itself stays 0755,
/// so a program that drops to another user inside the sandbox (Postgres's
/// entrypoint) can still reach what it created under `/data`.
fn create_dirs(p: &Paths, name: &str) -> Result<(), String> {
    for (dir, mode) in [
        (p.data.clone(), 0o700),
        (p.actors(), 0o700),
        (p.actor(name), 0o700),
        (p.data_dir(name), 0o755),
        (p.netns_dir(), 0o700),
        (p.sock_root(), 0o700),
    ] {
        std::fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        set_mode(&dir, mode)?;
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::resolver;
    use kronik_core::env::test_fs::{FsCall, Then, hooked};

    /// A guest whose data drive did not flush keeps the VM up past the stop
    /// grace (#1483), so its stop is logged as forced, not as a clean stop
    /// that a restart from a guest kernel panic would look like.
    #[test]
    fn a_guest_that_did_not_flush_outlives_the_stop_grace() {
        assert!(kronik_guest_init::FAILED_END_HOLD > STOP_GRACE);
    }

    #[test]
    fn the_actor_directory_is_private_and_its_data_directory_traversable() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let p = Paths {
            data: tmp.path().join("foreign"),
            run: tmp.path().join("run"),
        };
        create_dirs(&p, "pg").unwrap();
        let mode = |d: PathBuf| std::fs::metadata(d).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            (mode(p.actor("pg")), mode(p.data_dir("pg"))),
            (0o700, 0o755)
        );
    }

    #[test]
    fn a_cgroups_usage_is_read_whole_or_not_at_all() {
        let tmp = tempfile::tempdir().unwrap();
        let write = |file: &str, text: &str| std::fs::write(tmp.path().join(file), text).unwrap();
        assert_eq!(cgroup_usage(tmp.path()), None, "an empty directory");
        assert_eq!(cgroup_usage(&tmp.path().join("gone")), None);
        write(
            "cpu.stat",
            "usage_usec 1234567\nuser_usec 1000000\nsystem_usec 234567\nnr_periods 9\n",
        );
        write("memory.current", "52428800\n");
        assert_eq!(cgroup_usage(tmp.path()), None, "no pids.current");
        write("pids.current", "12\n");
        assert_eq!(cgroup_usage(tmp.path()), Some((1_234_567, 52_428_800, 12)));
        // Not the first line, and no other key that ends the same way.
        write(
            "cpu.stat",
            "core_sched.force_idle_usage_usec 5\nusage_usec 7\n",
        );
        assert_eq!(cgroup_usage(tmp.path()), Some((7, 52_428_800, 12)));
        write("cpu.stat", "user_usec 1\n");
        assert_eq!(cgroup_usage(tmp.path()), None, "no usage_usec");
        write("cpu.stat", "usage_usec 7\n");
        write("pids.current", "max\n");
        assert_eq!(cgroup_usage(tmp.path()), None, "not a number");
    }

    /// A delete that does not exit 0 leaves the id registered with the
    /// runtime, and the next `run` of the same id would meet it (#1339): the
    /// next start deletes it again first and fails, without `run`, while
    /// that fails. An actor under a root whose leftovers could not be listed
    /// deletes its id before its first start the same way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_registered_id_is_deleted_again_before_the_next_run() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let (calls, status) = (tmp.path().join("calls"), tmp.path().join("status"));
        let program = tmp.path().join("runsc");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nshift 2\necho \"$*\" >> {}\n[ \"$1\" = delete ] && exit \"$(cat {})\"\nexit 0\n",
                calls.display(),
                status.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&status, "1").unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let f = crate::manager::Foreign::new(env, crate::test_support::config(tmp.path()));
        let runtime = Runtime {
            engine: crate::runtime::Engine::Runsc {
                platform: "systrap".into(),
            },
            program,
            root: tmp.path().join("root"),
        };
        let decl = pb::ForeignActor {
            name: "echo".into(),
            ..pb::ForeignActor::default()
        };
        let delete = format!("delete --force {}", container_id("echo"));
        let calls = || std::fs::read_to_string(&calls).unwrap_or_default();
        let deletes = |n: usize| format!("{delete}\n").repeat(n);
        let a = Actor::new(&f.ctx, decl.clone(), runtime.clone(), None).unwrap();
        let error = async |a: &Arc<Actor>| start(&f.ctx, a).await.err().unwrap();

        // The exit of a run, whose start made the actor's directories.
        create_dirs(&f.ctx.paths, "echo").unwrap();
        assert!(!cleanup(&f.ctx, &a, None).await);
        assert_eq!(calls(), deletes(1));
        for _ in 0..2 {
            let e = error(&a).await;
            assert!(
                e.contains("is still registered") && e.contains("exit status 1"),
                "{e}"
            );
        }
        assert_eq!(calls(), deletes(3), "no run while the delete fails");
        // Once the delete succeeds, the start goes on (to the missing image
        // here), and the next start deletes nothing.
        std::fs::write(&status, "0").unwrap();
        let e = error(&a).await;
        assert!(!e.contains("still registered"), "{e}");
        error(&a).await;
        assert_eq!(calls(), deletes(4));

        lock(&f.ctx.unlisted).push(runtime.root.clone());
        let b = Actor::new(&f.ctx, decl, runtime, None).unwrap();
        std::fs::write(&status, "1").unwrap();
        assert!(error(&b).await.contains("is still registered"));
        assert_eq!(calls(), deletes(5));
    }

    /// A microVM whose cgroup `cleanup` could not empty can still have the
    /// name's `data.ext4` open. The next start of the name reclaims it before
    /// it builds anything, also a new `Actor`'s after a declaration change,
    /// and fails while it is busy (#1498). A threaded cgroup refuses
    /// `cgroup.kill`, so `reclaim` fails on it as on a VMM that does not exit,
    /// and keeps its files. That cgroup needs root and a writable cgroup2
    /// tree; elsewhere the test says so, or fails under
    /// `KRONIK_FOREIGN_TESTS=require`. This test has no microVM assets, so a
    /// start that is past the reclaim fails at them, before `data.ext4`.
    #[tokio::test]
    async fn a_new_actor_of_the_name_reclaims_a_busy_microvm_first() {
        let tmp = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let f = crate::manager::Foreign::new(env, crate::test_support::config(tmp.path()));
        let ctx = &f.ctx;
        let runtime = Runtime {
            engine: crate::runtime::Engine::Firecracker,
            program: tmp.path().join("firecracker"),
            root: ctx.paths.run.join("microvm"),
        };
        let decl = pb::ForeignActor {
            name: "echo".into(),
            memory_bytes: 256 << 20,
            ..pb::ForeignActor::default()
        };
        let a = Actor::new(ctx, decl.clone(), runtime.clone(), None).unwrap();
        let previous = "removing the actor's previous microVM";
        let error = async |a: &Arc<Actor>| start_microvm(ctx, a).await.err().unwrap();
        assert!(!error(&a).await.contains(previous));
        let changed = pb::ForeignActor {
            memory_bytes: 512 << 20,
            ..decl
        };
        let b = Actor::new(ctx, changed, runtime, None).unwrap();
        assert_ne!(a.cgroup, b.cgroup);
        // A's VMM after the change, then b's own after a restart.
        for (old, new) in [(&a, &b), (&b, &b)] {
            let jail = old.runtime.root.join("jail");
            let out = ctx.paths.actor("echo").join(".microvm");
            let out = out.join(old.runtime.root.file_name().unwrap());
            let group = crate::sys::cgroup_dir(&old.cgroup);
            let busy = std::fs::create_dir_all(&group)
                .and_then(|()| std::fs::write(group.join("cgroup.type"), "threaded"));
            if let Err(error) = busy {
                let _ = std::fs::remove_dir(&group);
                assert!(
                    std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
                    "KRONIK_FOREIGN_TESTS=require, but the test cannot make a cgroup: {error}"
                );
                eprintln!("skipped: a cgroup of the test's own needs root ({error})");
                return;
            }
            std::fs::create_dir_all(&jail).unwrap();
            std::fs::create_dir_all(&out).unwrap();
            for _ in 0..2 {
                let e = error(new).await;
                assert!(e.contains(previous), "{e}");
            }
            assert!(jail.exists() && out.exists(), "a busy VM's files stay");
            std::fs::remove_dir(&group).unwrap();
            let e = error(new).await;
            assert!(!e.contains(previous), "{e}");
            assert!(!jail.parent().unwrap().exists() && !out.exists());
            let kept = lock(&ctx.microvms)["echo"].clone();
            let kept: Vec<_> = kept.iter().map(|vm| vm.2.as_deref()).collect();
            assert_eq!(kept, [Some(b.cgroup.as_str())]);
        }
        let parent = crate::sys::cgroup_dir(&ctx.cgroup_parent);
        for dir in parent.ancestors().take(2) {
            let _ = std::fs::remove_dir(dir);
        }
    }

    /// The startup sweep keeps a leftover microVM it cannot reclaim, goes on
    /// to the others, and holds back only that actor's name (#1499): its next
    /// start reclaims the leftover first and fails while it is busy, a
    /// leftover whose state names no cgroup of this daemon's keeps the name
    /// from starting while its directory is there, and an actor whose
    /// leftover went starts. A threaded cgroup refuses `cgroup.procs` and
    /// `cgroup.kill`, as a VMM's that does not exit stays busy; it needs root
    /// and a writable cgroup2 tree. Elsewhere the test says so, or fails
    /// under `KRONIK_FOREIGN_TESTS=require`. With no microVM assets, a start
    /// that is past the reclaim fails at them.
    #[tokio::test]
    async fn a_leftover_the_startup_sweep_keeps_holds_back_its_actor_only() {
        let tmp = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let f = crate::manager::Foreign::new(env, crate::test_support::config(tmp.path()));
        let ctx = &f.ctx;
        let runtime = Runtime {
            engine: crate::runtime::Engine::Firecracker,
            program: tmp.path().join("firecracker"),
            root: ctx.paths.run.join("microvm"),
        };
        // `busy`'s VMM does not exit, `idle`'s is gone, and `odd`'s state
        // names the daemon's own cgroup.
        let leftovers = ["busy", "idle", "odd"].map(|name| {
            let id = format!(
                "kronik-foreign-{:032x}",
                name.len() + name.as_bytes()[0] as usize
            );
            let cgroup = format!("{}/{id}", ctx.cgroup_parent);
            let jail = runtime.root.join(&id).join("jail");
            std::fs::create_dir_all(&jail).unwrap();
            let state = if name == "odd" { "/daemon" } else { &cgroup };
            let state = serde_json::json!({ "cgroup": state }).to_string();
            let state_file = jail.parent().unwrap().join("state.json");
            crate::checkpoint::write_private(&state_file, state.as_bytes()).unwrap();
            let output = ctx.paths.actor(name).join(".microvm").join(&id);
            std::fs::create_dir_all(&output).unwrap();
            (name, jail, output, cgroup)
        });
        let group = crate::sys::cgroup_dir(&leftovers[0].3);
        let busy = std::fs::create_dir_all(&group)
            .and_then(|()| std::fs::write(group.join("cgroup.type"), "threaded"));
        if let Err(error) = busy {
            let _ = std::fs::remove_dir(&group);
            assert!(
                std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
                "KRONIK_FOREIGN_TESTS=require, but the test cannot make a cgroup: {error}"
            );
            eprintln!("skipped: a cgroup of the test's own needs root ({error})");
            return;
        }
        // An output of `busy`'s that is no VM's any more still goes.
        let older = ctx.paths.actor("busy").join(".microvm").join("older");
        std::fs::create_dir_all(&older).unwrap();

        let cleaned = f.cleanup_leftovers().await;
        assert_eq!((cleaned.sandboxes, cleaned.failed), (1, 2), "{cleaned:?}");
        let [busy, idle, odd] = &leftovers;
        for (name, jail, output, _) in [busy, odd] {
            assert!(jail.parent().unwrap().exists() && output.exists(), "{name}");
        }
        assert!(!idle.1.parent().unwrap().exists() && !older.exists());
        assert!(!ctx.paths.actor("idle").join(".microvm").exists());
        let kept = lock(&ctx.microvms).clone();
        let kept: Vec<_> = kept
            .iter()
            .map(|(n, vms)| (n.as_str(), vms.as_slice()))
            .collect();
        let busy_vm = (busy.1.clone(), busy.2.clone(), Some(busy.3.clone()));
        let odd_vm = (odd.1.clone(), odd.2.clone(), None);
        assert_eq!(kept, [("busy", &[busy_vm][..]), ("odd", &[odd_vm][..])]);

        let previous = "removing the actor's previous microVM";
        let start = async |name: &str| {
            let decl = pb::ForeignActor {
                name: name.into(),
                memory_bytes: 256 << 20,
                ..pb::ForeignActor::default()
            };
            let a = Actor::new(ctx, decl, runtime.clone(), None).unwrap();
            start_microvm(ctx, &a).await.err().unwrap()
        };
        for _ in 0..2 {
            let busy = start("busy").await;
            assert!(busy.contains(previous), "{busy}");
            let odd = start("odd").await;
            assert!(odd.contains(previous) && odd.contains("no cgroup"), "{odd}");
        }
        let idle = start("idle").await;
        assert!(!idle.contains(previous), "{idle}");
        // `busy`'s VMM is gone, and the operator removed `odd`'s directory:
        // their next starts go past the reclaim.
        std::fs::remove_dir(&group).unwrap();
        std::fs::remove_dir_all(odd.1.parent().unwrap()).unwrap();
        for name in ["busy", "odd"] {
            let e = start(name).await;
            assert!(!e.contains(previous), "{name}: {e}");
        }
        assert!(!busy.1.parent().unwrap().exists() && !busy.2.exists());
        let parent = crate::sys::cgroup_dir(&ctx.cgroup_parent);
        for dir in parent.ancestors().take(2) {
            let _ = std::fs::remove_dir(dir);
        }
    }

    fn packed_image(dir: &Path) -> (PathBuf, String, pb::ForeignActor) {
        let src = dir.join("src");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("file"), "content").unwrap();
        let layout = dir.join("layout");
        let digest = oci::pack(
            &layout,
            &[oci::LayerSource {
                dir: src,
                gzip: true,
            }],
            &oci::ImageSpec::default(),
        )
        .unwrap();
        let decl = pb::ForeignActor {
            name: "echo".into(),
            image: format!("oci-layout:{}@{digest}", layout.display()),
            ..pb::ForeignActor::default()
        };
        (layout, digest, decl)
    }

    #[tokio::test]
    async fn old_bundle_formats_are_unpacked_again_even_for_the_same_image() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, digest, decl) = packed_image(tmp.path());
        let env = Env::real(tokio::runtime::Handle::current());
        let f = crate::manager::Foreign::new(env, crate::test_support::config(tmp.path()));
        let bundle = f.ctx.paths.bundle("echo");
        let file = bundle.join("rootfs/file");
        let marker = bundle.join(".kronik-bundle");
        std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
        for version in [1, 2] {
            std::fs::write(&file, "stale").unwrap();
            std::fs::write(&marker, format!("format {version}\nimage {digest}\n")).unwrap();
            ensure_image(&f.ctx, &decl).await.unwrap();
            assert_eq!(std::fs::read(&file).unwrap(), b"content");
            assert!(bundle_current(&f.ctx.paths, "echo", &digest));
        }
    }

    /// A layer that changed on disk and kept its size: a start that is going
    /// to unpack the image removes it and fetches it again from the recorded
    /// source, or fails without keeping it when the source is gone. A start
    /// that keeps its bundle does not read the layers (#1341).
    #[tokio::test]
    async fn a_start_that_unpacks_fetches_a_corrupt_layer_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (layout, digest, decl) = packed_image(tmp.path());
        let env = Env::real(tokio::runtime::Handle::current());
        let f = crate::manager::Foreign::new(env, crate::test_support::config(tmp.path()));
        let ctx = &f.ctx;
        ensure_image(ctx, &decl).await.unwrap();
        let image = oci::Image::open(&ctx.blobs, &digest).unwrap();
        let layer = &image.layers[0];
        let path = ctx.blobs.path(&layer.digest).unwrap();
        let corrupt = || {
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[0] ^= 1;
            std::fs::write(&path, bytes).unwrap();
            assert!(ctx.blobs.has(layer) && ctx.blobs.verify(layer).is_err());
        };

        corrupt();
        let bundle = ctx.paths.bundle("echo");
        ensure_image(ctx, &decl).await.unwrap();
        assert!(
            ctx.blobs.verify(layer).is_err(),
            "a kept bundle reads no layer"
        );

        std::fs::remove_dir_all(&bundle).unwrap();
        for _ in 0..2 {
            ensure_image(ctx, &decl).await.unwrap();
            ctx.blobs.verify(layer).unwrap();
        }
        oci::unpack(
            &ctx.blobs,
            &image,
            &tmp.path().join("rootfs"),
            &oci::UnpackLimits {
                preserve_owners: false,
                ..oci::UnpackLimits::default()
            },
        )
        .unwrap();

        corrupt();
        std::fs::remove_dir_all(&bundle).unwrap();
        std::fs::remove_dir_all(&layout).unwrap();
        let e = ensure_image(ctx, &decl).await.unwrap_err();
        assert!(e.contains("not an OCI image layout"), "{e}");
        assert!(!path.exists());
    }

    /// A start that unpacks the rootfs is held to the free space above
    /// `[log] disk_reserve`, read before the unpack, and removes the partial
    /// bundle it refused; without a reserve, or with room, it unpacks
    /// (#1596).
    #[tokio::test]
    async fn an_unpack_is_bounded_by_the_space_above_the_reserve() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("file"), "content").unwrap();
        let layout = tmp.path().join("layout");
        let spec = oci::ImageSpec {
            cmd: vec!["/file".into()],
            ..oci::ImageSpec::default()
        };
        let source = oci::LayerSource {
            dir: src,
            gzip: true,
        };
        let digest = oci::pack(&layout, &[source], &spec).unwrap();
        let decl = pb::ForeignActor {
            name: "echo".into(),
            image: format!("oci-layout:{}@{digest}", layout.display()),
            isolation: pb::Isolation::Microvm as i32,
            ..pb::ForeignActor::default()
        };
        let manager = |reserve: u64| {
            let mut cfg = crate::test_support::config(tmp.path());
            cfg.disk_reserve = reserve;
            crate::manager::Foreign::new(Env::real(tokio::runtime::Handle::current()), cfg)
        };
        let f = manager(u64::MAX);
        let bundle = f.ctx.paths.bundle("echo");
        ensure_image(&manager(0).ctx, &decl).await.unwrap();
        // A kept bundle needs neither room nor the admission lock (#1789).
        {
            let _busy = f.ctx.image_admission.lock().await;
            f.ctx
                .env
                .timeout(Duration::from_secs(5), ensure_image(&f.ctx, &decl))
                .await
                .expect("a current bundle waited for admission")
                .unwrap();
        }
        std::fs::remove_dir_all(&bundle).unwrap();
        let e = ensure_image(&f.ctx, &decl).await.unwrap_err();
        assert!(e.contains("disk_reserve"), "{e}");
        assert!(!bundle.exists(), "a refused unpack keeps no partial bundle");
        assert!(f.ctx.image_admission.try_lock().is_ok());

        for reserve in [0, 1] {
            ensure_image(&manager(reserve).ctx, &decl).await.unwrap();
            assert!(bundle.join("rootfs/file").exists());
            std::fs::remove_dir_all(&bundle).unwrap();
        }
    }

    /// A start that fetches a lost layer again is held to the free space
    /// above `[log] disk_reserve`, as an add is, and keeps nothing it
    /// refused; without a reserve, or with room, it fetches (#1595).
    #[tokio::test]
    async fn a_refetch_is_bounded_by_the_space_above_the_reserve() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("file"), "content").unwrap();
        let layout = tmp.path().join("layout");
        let digest = oci::pack(
            &layout,
            &[oci::LayerSource {
                dir: src,
                gzip: true,
            }],
            &oci::ImageSpec::default(),
        )
        .unwrap();
        let decl = pb::ForeignActor {
            name: "echo".into(),
            image: format!("oci-layout:{}@{digest}", layout.display()),
            ..pb::ForeignActor::default()
        };
        let manager = |reserve: u64, env: Env| {
            let mut cfg = crate::test_support::config(tmp.path());
            cfg.disk_reserve = reserve;
            crate::manager::Foreign::new(env, cfg)
        };
        let real = || Env::real(tokio::runtime::Handle::current());
        let f = manager(0, real());
        ensure_image(&f.ctx, &decl).await.unwrap();
        let layer = oci::Image::open(&f.ctx.blobs, &digest).unwrap().layers[0].clone();
        let path = f.ctx.blobs.path(&layer.digest).unwrap();

        std::fs::remove_file(&path).unwrap();
        let e = ensure_image(&manager(u64::MAX, real()).ctx, &decl)
            .await
            .unwrap_err();
        assert!(e.contains("disk_reserve"), "{e}");
        assert!(!path.exists(), "a refused refetch keeps no layer");

        let mut unreadable = real();
        unreadable.fs = hooked(unreadable.fs.clone(), |call| match call {
            FsCall::Available(_) => Then::Fail(std::io::Error::from_raw_os_error(libc::EIO)),
            _ => Then::Forward,
        });
        let e = ensure_image(&manager(1, unreadable).ctx, &decl)
            .await
            .unwrap_err();
        assert!(e.contains("disk_reserve"), "{e}");
        assert!(!path.exists(), "no free-space reading, no refetch");

        ensure_image(&manager(1, real()).ctx, &decl).await.unwrap();
        f.ctx.blobs.verify(&layer).unwrap();
        std::fs::remove_file(&path).unwrap();
        ensure_image(&f.ctx, &decl).await.unwrap();
        f.ctx.blobs.verify(&layer).unwrap();
    }

    /// `memory.events` counts for the cgroup's life, which a failed delete
    /// makes longer than a run: an exit is an OOM only when `oom_kill` rose
    /// after the sandbox was running (#1339).
    #[test]
    fn an_oom_is_a_count_that_rose_during_the_run() {
        let tmp = tempfile::tempdir().unwrap();
        let events = |kills: u64| {
            std::fs::write(
                tmp.path().join("memory.events"),
                format!("low 0\nhigh 0\nmax 4\noom 1\noom_kill {kills}\noom_group_kill 0\n"),
            )
            .unwrap();
        };
        assert_eq!(oom_kills(tmp.path()), 0, "no memory.events is no OOM");
        events(1);
        let running = oom_kills(tmp.path());
        assert!(oom_kills(tmp.path()) <= running, "an earlier run's count");
        events(0);
        let running = oom_kills(tmp.path());
        events(1);
        assert!(oom_kills(tmp.path()) > running);
    }

    #[test]
    fn backoff_doubles_up_to_the_cap() {
        let ms = |n| backoff(n).as_millis();
        assert_eq!(
            [ms(0), ms(1), ms(2), ms(3), ms(4)],
            [500, 500, 1000, 2000, 4000]
        );
        assert_eq!(ms(8), 60_000);
        assert_eq!(ms(1000), 60_000);
    }

    #[test]
    fn secret_entries_name_their_variable() {
        assert_eq!(
            secret_binding("stripe-key").unwrap(),
            ("STRIPE_KEY".into(), "stripe-key".into())
        );
        assert_eq!(
            secret_binding("payments.api-key").unwrap(),
            ("PAYMENTS_API_KEY".into(), "payments.api-key".into())
        );
        assert_eq!(
            secret_binding("API_KEY=stripe-key").unwrap(),
            ("API_KEY".into(), "stripe-key".into())
        );
        assert!(secret_binding("1X=stripe-key").is_err());
        assert!(secret_binding("A-B=stripe-key").is_err());
        assert!(secret_binding("X=Bad Name").is_err());
    }

    fn entries(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    /// A start gets every name from the node's resolver, a linked one as well
    /// as one in the built-in store, in the order of the entries.
    #[tokio::test]
    async fn a_start_gets_linked_and_built_in_names_from_the_resolver() {
        let r = resolver();
        let (vars, values) = injected_secrets(&entries(&["TOKEN=plain", "stripe"]), Some(&r))
            .await
            .unwrap();
        assert_eq!(
            vars,
            [
                ("TOKEN".to_owned(), "plain-value".to_owned()),
                ("STRIPE".to_owned(), "backend-value".to_owned())
            ]
        );
        assert_eq!(
            values,
            [
                ("plain".to_owned(), b"plain-value".to_vec()),
                ("stripe".to_owned(), b"backend-value".to_vec())
            ]
        );
        assert_eq!(*lock(&r.asked), ["plain", "stripe"]);
    }

    /// A name without a value, a resolver that cannot get one and a node
    /// without a secret store fail the start with the secret's name and code,
    /// and never with a value of an entry before it.
    #[tokio::test]
    async fn a_start_fails_with_the_code_of_a_secret_it_cannot_get() {
        let r = resolver();
        let e = injected_secrets(&entries(&["missing"]), Some(&r))
            .await
            .unwrap_err();
        assert_eq!(e, "SECRET_NOT_FOUND: missing");
        let e = injected_secrets(&entries(&["plain", "down"]), Some(&r))
            .await
            .unwrap_err();
        assert!(e.starts_with("SECRET_UNAVAILABLE: secret down"), "{e}");
        assert!(!e.contains("plain-value"), "{e}");
        let e = injected_secrets(&entries(&["plain"]), None)
            .await
            .unwrap_err();
        assert_eq!(e, "SECRET_NOT_FOUND: the secret store is not configured");
    }

    /// A trusted declaration's bundle spec gets the host seccomp filter (its
    /// content is pinned by `oci::tests::runtime_spec_applies_the_overrides`);
    /// gVisor and a microVM have their own kernels and get none. Passing
    /// `syscall_filter: true` itself would not catch a supervisor that stopped
    /// setting the flag.
    #[test]
    fn a_trusted_declaration_spec_denies_escape_syscalls() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        std::fs::create_dir(&rootfs).unwrap();
        let image = oci::Image {
            manifest_digest: String::new(),
            config_digest: String::new(),
            config: serde_json::json!({
                "config": {
                    "Entrypoint": ["/bin/echo"],
                    "Env": ["PATH=/bin"],
                    "User": "",
                    "WorkingDir": "/",
                },
            }),
            layers: Vec::new(),
            diff_ids: Vec::new(),
            chain: Vec::new(),
        };
        let spec_for = |isolation: i32| {
            let decl = pb::ForeignActor {
                name: "echo".into(),
                isolation,
                cpu_millis: 500,
                memory_bytes: 64 << 20,
                ..pb::ForeignActor::default()
            };
            let overrides = sandbox_overrides(
                &decl,
                Vec::new(),
                "/kronik/0123abcd/echo".into(),
                tmp.path().join("data"),
                Some(tmp.path().join("netns")),
            );
            oci::runtime_spec(&image, &rootfs, &overrides).unwrap()
        };
        let trusted = spec_for(pb::Isolation::Trusted as i32);
        assert!(
            trusted.json["linux"]["seccomp"]["syscalls"].is_array(),
            "a trusted declaration must get the host filter: {}",
            trusted.json["linux"]
        );
        for isolation in [pb::Isolation::Gvisor as i32, pb::Isolation::Microvm as i32] {
            let spec = spec_for(isolation);
            assert!(
                spec.json["linux"]["seccomp"].is_null(),
                "isolation {isolation} must not get the host filter: {}",
                spec.json["linux"]
            );
        }
    }
}
