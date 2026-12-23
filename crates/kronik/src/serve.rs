//! `kronik serve`: opens the data directory, recovers from the log, and
//! serves the gateway on TCP and the API on the Unix socket. Settings come
//! from `kronik.toml` ([`crate::config`]); the flags override it.

use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use clap::Args;
use kronik_api::Api;
use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_gateway::{Gateway, GatewayConfig};
use kronik_privacy::owned_tree::{Dir, private_database};
use kronik_sched::pool::concurrency_for;
use kronik_sched::{NodeConfig, start_local};
use tokio::signal::unix::{SignalKind, signal};

use crate::config::{Config, Overrides};

/// How long a cluster member that lost shard 0 runs on, so that the
/// requests its gateway held get their NOT_LEADER answers (#1077).
const HELD_ANSWERS_GRACE: Duration = Duration::from_millis(500);

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// The configuration file [default: /etc/kronik/kronik.toml if it
    /// exists]. The flags below override it.
    #[arg(long, value_name = "PATH", env = "KRONIK_CONFIG")]
    config: Option<PathBuf>,
    /// Data directory (code, logs, materialized state) [file: server.data_dir].
    #[arg(long, env = "KRONIK_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Address of the HTTP gateway [file: server.http_listen].
    #[arg(long, env = "KRONIK_HTTP_LISTEN")]
    http_listen: Option<SocketAddr>,
    /// Admin listener [file: server.admin_listen]. With TLS: /ui/, same-origin
    /// /v1, /metrics and /healthz on the gateway certificate. Plain HTTP:
    /// /metrics and /healthz only. A bind failure is fatal when OIDC is
    /// configured; otherwise the daemon warns and continues.
    #[arg(long, env = "KRONIK_ADMIN_LISTEN")]
    admin_listen: Option<SocketAddr>,
    /// Unix socket of the JSON API, mode 0660 [file: server.api_socket].
    #[arg(long, env = "KRONIK_API_SOCKET")]
    api_socket: Option<PathBuf>,
    /// Address of the JSON API and MCP over TCP, where every request needs a
    /// bearer token; off when absent. Without TLS only a loopback address
    /// [file: server.api_listen].
    #[arg(long, env = "KRONIK_API_LISTEN")]
    api_listen: Option<SocketAddr>,
    /// Gateway timeout in milliseconds; a slower turn gives 504 and still
    /// completes [file: gateway.timeout].
    #[arg(long)]
    gateway_timeout_ms: Option<u64>,
    /// Turns running at once [default: 8 per CPU the daemon may use, at
    /// least 8 and at most 64].
    #[arg(long)]
    concurrency: Option<usize>,
    /// Master key of the secret store, created with mode 0600 if missing
    /// [file: keys.master_key_file]. `KRONIK_MASTER_KEY`, when set, holds
    /// the key itself (64 hex characters) and no file is read or created;
    /// setting both is an error.
    #[arg(long, env = "KRONIK_MASTER_KEY_FILE")]
    master_key_file: Option<PathBuf>,
    /// Run as the nonroot service (M21): bind every listener and take the
    /// data directory's lock, empty all capability sets, hand the API socket
    /// to a capability-free acceptor that reads the callers' true uids, and
    /// enter the pinned Kronik user namespace. The unit that
    /// `serve --init --rootless` writes sets it, and the daemon refuses to
    /// start where it cannot keep its promises (as root, or in a rootless
    /// container or a nested user namespace). Without it `serve` starts as it
    /// did before M21, as root or as an ordinary user. With `--init`: install
    /// the nonroot service, the default from 0.7.0; the flag names it.
    #[arg(long)]
    rootless: bool,
    /// Below this much free space on the log's file system, new inputs and
    /// changes are refused, e.g. `512MiB`; `0B` turns it off [file:
    /// log.disk_reserve].
    #[arg(long, value_name = "SIZE", env = "KRONIK_DISK_RESERVE")]
    disk_reserve: Option<crate::config::Size>,
    /// OTLP/HTTP collector for spans and metrics, e.g.
    /// `http://127.0.0.1:4318` [file: otel.endpoint].
    #[arg(long, value_name = "URL", env = "KRONIK_OTEL_ENDPOINT")]
    otel_endpoint: Option<String>,
    /// Test hook: callers stop after the callee answered and before the
    /// result is recorded, so a crash test can kill the daemon there.
    #[arg(long, hide = true)]
    test_hold_after_call: bool,
    /// Test hook: a turn's send-now stops after its frame was written to
    /// the connection and before its result is recorded (M24).
    #[arg(long, hide = true)]
    test_hold_after_send_now: bool,
    /// Test hook (M26): while `<data_dir>/test-hold-armed` exists, a turn
    /// that reaches the point writes `<data_dir>/test-hold-reached` and
    /// waits, so a crash test can kill the daemon there.
    #[arg(long, hide = true, value_enum, value_name = "POINT")]
    test_hold: Option<TestHoldPoint>,
    /// Test hook: each isolated root input of a proposal job's replay waits
    /// for a permit; the file holds how many have been given so far.
    #[arg(long, hide = true, value_name = "FILE")]
    test_replay_permits: Option<PathBuf>,
    /// Test hook: delete expired previews this often (milliseconds)
    /// instead of every minute.
    #[arg(long, hide = true, value_name = "MS")]
    test_preview_sweep_ms: Option<u64>,
    /// Test hook: a registry (`host:port`) that foreign images are pulled
    /// from over plain HTTP. Repeatable.
    #[arg(long, hide = true, value_name = "HOST:PORT")]
    test_insecure_registry: Vec<String>,
    /// Test hook: after a `kronik restore`, exit once the `restore` event is
    /// committed, before the export cursors are clamped and the marker is
    /// removed, as a crash there would.
    #[arg(long, hide = true)]
    test_stop_after_restore_event: bool,
    /// Log lines as text or as JSON objects (one per line).
    #[arg(long, value_enum, default_value_t = LogFormat::Text, env = "KRONIK_LOG_FORMAT")]
    log_format: LogFormat,
    #[command(flatten)]
    init: crate::init::InitArgs,
}

impl ServeArgs {
    /// `--init` and what it needs, for main: host setup is a flag mode of
    /// `serve` that binds nothing, so it runs before the daemon starts.
    pub(crate) fn init_args(
        &self,
        matches: &clap::ArgMatches,
    ) -> Option<(crate::init::InitArgs, Option<&Path>, Option<&Path>)> {
        self.init.init.then(|| {
            let mut init = self.init.clone();
            init.rootless = self.rootless;
            init.overrides = Box::new(self.init_overrides(matches));
            (
                init,
                self.config.as_deref(),
                // The key the host is set up with, not the one the file
                // records: a key given only by the environment still has to
                // reach init, which reads it once instead of re-reading it.
                self.master_key_file.as_deref(),
            )
        })
    }

    /// The flags that override the configuration file: the daemon's, and, for
    /// `--init`, the ones a generated file is written from.
    fn overrides(&self) -> Overrides {
        Overrides {
            data_dir: self.data_dir.clone(),
            api_socket: self.api_socket.clone(),
            http_listen: self.http_listen,
            admin_listen: self.admin_listen,
            api_listen: self.api_listen,
            gateway_timeout: self.gateway_timeout_ms.map(Duration::from_millis),
            master_key_file: self.master_key_file.clone(),
            disk_reserve: self.disk_reserve,
            otel_endpoint: self.otel_endpoint.clone(),
        }
    }

    /// [`Self::overrides`], but only the flags this command line spells: the
    /// installed unit does not inherit the installer's environment, so a
    /// value that came only from there is not the service's to keep.
    fn init_overrides(&self, matches: &clap::ArgMatches) -> Overrides {
        let given =
            |id: &str| matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine);
        let all = self.overrides();
        Overrides {
            data_dir: all.data_dir.filter(|_| given("data_dir")),
            api_socket: all.api_socket.filter(|_| given("api_socket")),
            http_listen: all.http_listen.filter(|_| given("http_listen")),
            admin_listen: all.admin_listen.filter(|_| given("admin_listen")),
            api_listen: all.api_listen.filter(|_| given("api_listen")),
            gateway_timeout: all.gateway_timeout.filter(|_| given("gateway_timeout_ms")),
            master_key_file: all.master_key_file.filter(|_| given("master_key_file")),
            disk_reserve: all.disk_reserve.filter(|_| given("disk_reserve")),
            otel_endpoint: all.otel_endpoint.filter(|_| given("otel_endpoint")),
        }
    }

    /// The configuration file, if any, with the flags in place.
    fn config(&self) -> anyhow::Result<Config> {
        let (config, _file) = Config::find(self.config.as_deref())?;
        let config = config.with(self.overrides());
        // The overrides are checked as the file's values are.
        config.otel.check().map_err(anyhow::Error::msg)?;
        config.check_audit_hold().map_err(anyhow::Error::msg)?;
        config.check_ship_hold().map_err(anyhow::Error::msg)?;
        Ok(config)
    }
}

/// Where `--test-hold` stops a turn or replay worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum TestHoldPoint {
    /// After a guest's writer finished its blob.
    BlobFinished,
    /// After the turn's record is in the log, before it is applied.
    RecordAppended,
    /// Before the turn's record is appended.
    BeforeCommit,
    ReplayReply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

/// The `--test-replay-permits` file's count, polled: the permits it adds
/// go to `gate`.
async fn replay_permits(env: Env, path: PathBuf, gate: Arc<tokio::sync::Semaphore>) {
    let mut given = 0usize;
    loop {
        let total = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if total > given {
            gate.add_permits(total - given);
            given = total;
        }
        env.clock.sleep(Duration::from_millis(20)).await;
    }
}

/// KRONIK_LOG's filter, `info` without one.
fn log_filter(spec: Option<&str>) -> tracing_subscriber::EnvFilter {
    spec.and_then(|s| tracing_subscriber::EnvFilter::try_new(s).ok())
        .unwrap_or_else(|| tracing_subscriber::EnvFilter::new("info"))
}

/// `rmcp` at info at most, whatever KRONIK_LOG says: it logs MCP arguments
/// and results at debug, unsealed values for a `pii:read` caller included.
/// A layer of its own, so that no KRONIK_LOG directive can override it.
fn rmcp_at_info(meta: &tracing::Metadata<'_>) -> bool {
    !(meta.target().starts_with("rmcp") && *meta.level() > tracing::Level::INFO)
}

/// Whether the log may carry ANSI colours: only when standard error is a
/// terminal, and not when `NO_COLOR` says so (<https://no-color.org>).
///
/// The daemon's log is routinely kept rather than watched - systemd's journal,
/// a redirected file, a test's pipe - and the escapes are then part of the
/// text: they break a search for a field and they end up in a bug report.
fn ansi_enabled() -> bool {
    std::io::stderr().is_terminal()
        && std::env::var("NO_COLOR").map_or(true, |value| value.is_empty())
}

/// The subscriber `kronik serve` logs through: KRONIK_LOG's filter (`spec`),
/// then [`rmcp_at_info`] over it.
fn log_subscriber(
    format: LogFormat,
    spec: Option<&str>,
) -> Box<dyn tracing::Subscriber + Send + Sync> {
    use tracing_subscriber::layer::SubscriberExt as _;
    let builder = tracing_subscriber::fmt()
        .with_env_filter(log_filter(spec))
        .with_ansi(ansi_enabled())
        .with_writer(std::io::stderr);
    let cap = tracing_subscriber::filter::filter_fn(rmcp_at_info);
    match format {
        LogFormat::Text => Box::new(builder.finish().with(cap)),
        LogFormat::Json => Box::new(builder.json().finish().with(cap)),
    }
}

fn init_tracing(format: LogFormat) {
    use tracing_subscriber::util::SubscriberInitExt as _;
    log_subscriber(format, std::env::var("KRONIK_LOG").ok().as_deref()).init();
}

impl ServeArgs {
    /// The hidden `--test-*` flags that are set; each weakens the daemon, so
    /// `run` warns about them. Every test hook belongs here.
    fn test_flags(&self) -> Vec<&'static str> {
        let set = [
            (self.test_hold_after_call, "--test-hold-after-call"),
            (self.test_hold_after_send_now, "--test-hold-after-send-now"),
            (self.test_hold.is_some(), "--test-hold"),
            (self.test_replay_permits.is_some(), "--test-replay-permits"),
            (
                !self.test_insecure_registry.is_empty(),
                "--test-insecure-registry",
            ),
            (
                self.test_preview_sweep_ms.is_some(),
                "--test-preview-sweep-ms",
            ),
        ];
        set.into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, f)| f)
            .collect()
    }
}

pub fn run(args: ServeArgs) -> anyhow::Result<()> {
    // `serve --rootless`, the nonroot service, binds its listeners, takes the
    // data directory's lock and gives up its host authority while it still
    // has one thread, before the logger and the runtime start. Plain `serve`,
    // as root or as an ordinary user, does what it did before M21.
    let started = args.rootless.then(|| {
        args.config()
            .and_then(|config| Early::start(&config).map(|early| (config, early)))
    });
    // When the early start fails there is no logger yet: install it to report why.
    init_tracing(args.log_format);
    let test_flags = args.test_flags();
    if !test_flags.is_empty() {
        tracing::warn!(flags = ?test_flags, "test-only flags are set; never use them in production");
    }
    let (config, early) = match started {
        Some(started) => started?,
        None => (args.config()?, Early::default()),
    };
    if let Some(kronik_foreign::Privilege::Unavailable(why)) = &early.privilege {
        tracing::warn!(why, "foreign actors are unavailable");
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("kronik")
        .build()
        .context("starting the tokio runtime")?;
    rt.block_on(serve(args, config, early))
}

/// What `kronik serve --rootless` sets up while the process has one thread
/// (ADR 0060): the TCP listeners, bound while the service still holds the
/// unit's `CAP_NET_BIND_SERVICE` for ports 80 and 443; the data directory's
/// lock; the API socket's acceptor, the cgroup leaf and the Kronik user
/// namespace, after the capabilities are gone. Plain `serve` has none of it:
/// every field is `None` and `serve` binds and locks where it always did.
#[derive(Default)]
struct Early {
    gateway: Option<std::net::TcpListener>,
    api_tcp: Option<std::net::TcpListener>,
    /// /metrics and /healthz are auxiliary: without the port Kronik serves
    /// anyway and says why.
    admin: Option<std::io::Result<std::net::TcpListener>>,
    /// The API socket's connections, read in the initial user namespace.
    acceptor: Option<kronik_foreign::sys::Acceptor>,
    privilege: Option<kronik_foreign::Privilege>,
    /// The data directory's lock, held from before the first bind until the
    /// node takes it over; it is never released and taken again.
    ownership: Option<kronik_privacy::key_source::DataOwnership>,
}

/// A TCP listener as tokio's own `bind` makes it (backlog 1024), ready for
/// `from_std`.
fn tcp_listen(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind(addr)?;
    rustix::net::listen(&listener, 1024)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// The checks of the configuration that stop `serve` before it does
/// anything; the API's TCP address, if any.
fn preflight(config: &Config) -> anyhow::Result<Option<SocketAddr>> {
    // A flag can set it too, so the file's check is not enough.
    let api_listen = config.api_listen().map_err(anyhow::Error::msg)?;
    config.check().map_err(anyhow::Error::msg)?;
    // The master key is the KRONIK_MASTER_KEY material, or a key file (the
    // flag, KRONIK_MASTER_KEY_FILE or [keys] master_key_file). Both set is
    // ambiguous, so refuse to start rather than silently pick one.
    if config.keys.master_key_file.is_some()
        && std::env::var_os(kronik_privacy::MASTER_KEY_ENV).is_some()
    {
        anyhow::bail!(
            "KRONIK_MASTER_KEY and a master key file (--master-key-file, \
             KRONIK_MASTER_KEY_FILE or [keys] master_key_file) are both \
             set; remove one of them"
        );
    }
    Ok(api_listen)
}

impl Early {
    fn start(config: &Config) -> anyhow::Result<Early> {
        // Before anything is created, locked or bound: a nonroot service that
        // cannot keep its promises does not start at all.
        kronik_foreign::sys::acceptor_view().map_err(refusal)?;
        let api_listen = preflight(config)?;
        restrict_data_dir(&config.server.data_dir, &config.server.api_socket)?;
        let ownership = kronik_privacy::key_source::lock_data(&config.server.data_dir)?;
        let http_listen = config.http_listen();
        let gateway = tcp_listen(http_listen)
            .with_context(|| format!("binding the gateway on {http_listen}"))?;
        let api_tcp = api_listen
            .map(|addr| tcp_listen(addr).with_context(|| format!("binding the API on {addr}")))
            .transpose()?;
        let admin = tcp_listen(config.server.admin_listen);
        let (acceptor, privilege) = nonroot_boundary(config)?;
        Ok(Early {
            gateway: Some(gateway),
            api_tcp,
            admin: Some(admin),
            acceptor: Some(acceptor),
            privilege: Some(privilege),
            ownership: Some(ownership),
        })
    }
}

/// The refusal of the nonroot service, as the stable `ROOTLESS_UNAVAILABLE`
/// error: its message says what to change, and `kronik doctor --rootless`
/// reports the same condition before the service is started.
fn refusal(why: kronik_foreign::sys::AcceptorRefusal) -> anyhow::Error {
    ApiError::new(ErrorCode::RootlessUnavailable, why.to_string())
        .with_hint("Run `kronik doctor --rootless` as the service user to see this check before starting the service.")
        .into()
}

/// The non-root daemon's start (ADR 0060): the API
/// socket and its acceptor, which keeps reading the callers' host uids in
/// the initial namespace; the cgroup leaf; then the Kronik user namespace
/// (and, where the unit sees the host's cgroup tree, a private view of its
/// delegated cgroup, with the leaf; ADR 0061).
/// Without the namespace or a delegated cgroup the daemon still serves,
/// and foreign actors answer FOREIGN_UNAVAILABLE with the reason.
fn nonroot_boundary(
    config: &Config,
) -> anyhow::Result<(kronik_foreign::sys::Acceptor, kronik_foreign::Privilege)> {
    use kronik_foreign::Privilege::{Unavailable, Userns};
    use kronik_foreign::subid::USERNS_PIN;
    use kronik_foreign::sys;
    let api_socket = &config.server.api_socket;
    let unix = kronik_api::server::bind_std(api_socket)
        .with_context(|| format!("binding the API on {}", api_socket.display()))?;
    sys::clear_capabilities().context("dropping all host capabilities after listener binding")?;
    // The cgroup the service manager gave the unit, and whether it is
    // delegated. Under systemd 257's ProtectControlGroups=private the unit's
    // view is already rooted there ("/"); under 255 it is the host's, and the
    // daemon makes the private view itself once it is in the namespace
    // (`sys::private_cgroup_view`), with the acceptor, which then has to
    // start in the delegated cgroup.
    let delegated = sys::own_cgroup().ok().filter(|c| sys::cgroup_delegated(c));
    let host_view = delegated.as_deref().is_some_and(|c| c != "/");
    // Otherwise before the acceptor forks, so that it starts in the leaf too:
    // the delegated cgroup may hold no process once it has controllers on.
    let leaf = (!host_view).then(sys::cgroup_leaf);
    let acceptor = sys::Acceptor::spawn(std::os::fd::OwnedFd::from(unix))
        .context("starting the API socket's acceptor")?;
    // The microVM tool bundle, from the host's view: inside the namespace its
    // root-owned files show as the overflow uid, whose owner cannot be told
    // there. A bundle that fails here is refused inside, with the reason.
    let microvm_dir = &config.foreign.microvm_dir;
    if microvm_dir.exists() {
        let _ = kronik_foreign::microvm_assets::check_from_host(microvm_dir);
    }
    let pin = Path::new(USERNS_PIN);
    let privilege = if !pin.exists() {
        Unavailable(format!(
            "the daemon is not root, and no Kronik user namespace is pinned at {USERNS_PIN}: \
             start kronik-userns.service (`kronik userns pin`)"
        ))
    } else {
        let uid = rustix::process::geteuid().as_raw();
        let entered = crate::cli::userns::kronik_user("", Some(uid))
            .and_then(|user| sys::enter_userns(pin, &user.maps()).map_err(|e| e.to_string()));
        match (entered, leaf, delegated) {
            (Err(why), _, _) => Unavailable(format!(
                "the daemon is not root, and it cannot enter the Kronik user namespace: {why}"
            )),
            (Ok(()), None, Some(cgroup)) => {
                match sys::private_cgroup_view(&cgroup, &[acceptor.pid()]) {
                    Ok(()) if sys::cgroup_delegated("/") => Userns { cgroup: "/".into() },
                    Ok(()) => Unavailable(format!(
                        "the delegated cgroup {cgroup} is not writable inside the Kronik user namespace"
                    )),
                    Err(e) => Unavailable(format!(
                        "no private view of the delegated cgroup {cgroup}: {e}"
                    )),
                }
            }
            (Ok(()), Some(Ok(Some(cgroup))), _) if sys::cgroup_delegated(&cgroup) => {
                Userns { cgroup }
            }
            (Ok(()), Some(Ok(Some(cgroup))), _) => Unavailable(format!(
                "the cgroup {cgroup} is not writable inside the Kronik user namespace"
            )),
            (Ok(()), Some(Err(e)), _) => Unavailable(format!("no cgroup leaf: {e}")),
            (Ok(()), _, _) => Unavailable(format!(
                "no delegated cgroup: the daemon's cgroup {:?} is not writable for it; run it \
                 in kronik.service (Delegate=yes)",
                sys::own_cgroup().unwrap_or_default()
            )),
        }
    };
    Ok((acceptor, privilege))
}

/// Hands the acceptor's connections to the runtime from a thread of its
/// own (its `recv` blocks).
fn accept_channel(
    acceptor: kronik_foreign::sys::Acceptor,
) -> anyhow::Result<tokio::sync::mpsc::Receiver<(std::os::unix::net::UnixStream, u32)>> {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    std::thread::Builder::new()
        .name("kronik-api-accept".into())
        .spawn(move || {
            loop {
                match acceptor.recv() {
                    Ok((fd, uid)) => {
                        if tx.blocking_send((fd.into(), uid)).is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "the API socket's acceptor stopped");
                        return;
                    }
                }
            }
        })
        .context("starting the API socket's accept thread")?;
    Ok(rx)
}

/// The API's Unix socket: bound by a root daemon, or fed by the acceptor.
enum UnixApi {
    Listener(tokio::net::UnixListener),
    Accepted(tokio::sync::mpsc::Receiver<(std::os::unix::net::UnixStream, u32)>),
}

/// The foreign actors' settings of `config` (serve and `foreign cleanup`).
pub(crate) fn foreign_config(
    config: &Config,
    data_dir: PathBuf,
    insecure_registries: Vec<String>,
) -> kronik_foreign::ForeignConfig {
    kronik_foreign::ForeignConfig {
        data_dir,
        run_dir: config.foreign.run_dir.clone(),
        runsc_path: config.foreign.runsc_path.clone(),
        platform: match config.foreign.platform {
            crate::config::Platform::Auto => kronik_foreign::Platform::Auto,
            crate::config::Platform::Systrap => kronik_foreign::Platform::Systrap,
            crate::config::Platform::Kvm => kronik_foreign::Platform::Kvm,
        },
        insecure_registries,
        layout_dirs: config.foreign.layout_dirs.clone(),
        pull_timeout: config.foreign.pull_timeout.0,
        start_timeout: config.foreign.start_timeout.0,
        checkpoints_kept: config.foreign.checkpoints_kept,
        privilege: kronik_foreign::Privilege::Root,
        microvm_dir: config.foreign.microvm_dir.clone(),
        disk_reserve: config.log.disk_reserve.0,
    }
}

/// The data directory is the daemon's alone (0700). With the API socket
/// inside it, the group may pass through to the socket (0710), whose own
/// mode (0660) then decides.
///
/// One that belongs to another user is refused, and so is a token store that
/// others may have written: the daemon would believe every token in it. That
/// is checked here, before the daemon recovers the log, starts an actor or
/// sends anything. Under the root unit systemd has made `/var/lib/kronik`
/// root's by then, so `serve --init --root` checks it first.
fn restrict_data_dir(data_dir: &Path, api_socket: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("creating {}", data_dir.display()))?;
    // The socket's directory may not exist yet: then its absolute path, so
    // that a relative --api-socket still compares with the data directory.
    let canonical = |p: &Path| {
        std::fs::canonicalize(p)
            .or_else(|_| std::path::absolute(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    let inside = api_socket
        .parent()
        .is_some_and(|dir| canonical(dir).starts_with(canonical(data_dir)));
    let mode = if inside { 0o710 } else { 0o700 };
    let dir = Dir::open(data_dir).with_context(|| format!("opening {}", data_dir.display()))?;
    dir.check_owner()?;
    dir.set_mode(mode)
        .with_context(|| format!("setting the mode of {}", data_dir.display()))?;
    private_database(&data_dir.join("keys").join("tokens.db"))?;
    Ok(())
}

/// Raises the soft limit on open files to the hard one, and returns the
/// limit in force.
fn raise_open_files() -> usize {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    if let Rlimit {
        current: Some(soft),
        maximum: Some(hard),
    } = getrlimit(Resource::Nofile)
        && soft < hard
    {
        let raised = Rlimit {
            current: Some(hard),
            maximum: Some(hard),
        };
        if let Err(e) = setrlimit(Resource::Nofile, raised) {
            tracing::warn!(error = %e, soft, hard, "could not raise the limit on open files");
        }
    }
    let limit = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
    usize::try_from(limit).unwrap_or(usize::MAX)
}

pub(crate) struct ConnectionCaps {
    gateway: usize,
    api: usize,
    cluster: Option<usize>,
    /// What remains for `[connections] max_open` (M24 §5.11).
    pub(crate) live: usize,
}

/// Keep half the descriptors, at most 1 024, for the log, databases, key
/// stores, snapshots and foreign actors. A member must fit its cluster
/// port *inside* the remaining budget, not add another cap on top (#1742).
pub(crate) fn connection_caps(open_files: usize, config: &Config) -> ConnectionCaps {
    let spare = open_files - (open_files / 2).min(1024);
    let quarter = spare / 4;
    if crate::cluster::is_member(config) {
        // One quarter each for the cluster port, admin and (when enabled)
        // TCP API. The gateway gets the rest, up to its usual ceiling.
        let cap = quarter.clamp(1, 256);
        let listeners = 2 + usize::from(config.server.api_listen.is_some());
        let left = spare.saturating_sub(listeners * cap);
        let gateway = left.clamp(1, 1024);
        ConnectionCaps {
            gateway,
            api: cap,
            cluster: Some(cap),
            live: left.saturating_sub(gateway),
        }
    } else {
        let gateway = (quarter * 3).clamp(16, 1024);
        let api = quarter.clamp(4, 256);
        ConnectionCaps {
            gateway,
            api,
            cluster: None,
            live: spare.saturating_sub(gateway + api),
        }
    }
}

/// The node's configuration from `[connections]`, `[keys]`, `[secrets]`,
/// `[retention]`, `[log]`, `[privacy]`, `[sql]`, `[blobs]` and the test flags.
fn node_config(
    config: &Config,
    args: &ServeArgs,
    data_dir: &Path,
    foreign: &Arc<kronik_foreign::Foreign>,
    concurrency: usize,
    connections_cap: usize,
) -> NodeConfig {
    NodeConfig {
        connections: config.connections.hub(connections_cap),
        foreign: kronik_effects::foreign::ForeignSlot(Some(Arc::new(kronik_foreign::Host(
            foreign.clone(),
        )))),
        concurrency,
        keys: config.keys.clone(),
        secret_settings: config.secrets.clone(),
        storage: Some(kronik_sched::snapshots::StorageConfig {
            data_dir: data_dir.to_path_buf(),
            snapshot_interval: config.retention.snapshot_interval.0,
            snapshots_kept: config.retention.snapshots_kept as usize,
            history: config.retention.history.0,
            snapshot_secret_changes: config.ship.enabled,
        }),
        ingress_ttl: config.gateway.idempotency_ttl.0,
        segment_max_bytes: Some(config.log.segment_max_mb * 1024 * 1024),
        segment_max_age: Some(Duration::from_secs(config.log.segment_max_age_s)),
        group_commit_window: Some(Duration::from_millis(config.log.group_commit_ms)),
        test_hold_after_call: args.test_hold_after_call,
        test_hold_after_send_now: args.test_hold_after_send_now,
        test_hold: args.test_hold.map(|point| kronik_sched::TestHold {
            point: match point {
                TestHoldPoint::BlobFinished => kronik_sched::HoldPoint::BlobFinished,
                TestHoldPoint::RecordAppended => kronik_sched::HoldPoint::RecordAppended,
                TestHoldPoint::BeforeCommit => kronik_sched::HoldPoint::BeforeCommit,
                TestHoldPoint::ReplayReply => kronik_sched::HoldPoint::ReplayReply,
            },
            armed: data_dir.join("test-hold-armed"),
            reached: data_dir.join("test-hold-reached"),
        }),
        keystore_backup_retention: config.privacy.keystore_backup_retention.0,
        sql_bytes_per_actor: config.sql.max_size_per_actor.0,
        disk_reserve: config.log.disk_reserve.0,
        // Blobs are always on (M26 B20).
        blobs: Some(kronik_sched::BlobsConfig {
            disk_reserve: config.blobs.disk_reserve_bytes(config.log.disk_reserve.0),
            lease_ttl: config.blobs.lease_ttl.0,
            gc_interval: config.blobs.gc_interval.0,
            ..kronik_sched::BlobsConfig::default()
        }),
        ..NodeConfig::default()
    }
}

/// Starts shipping to object storage when `[ship] enabled` (m6-storage §4).
fn start_shipping(
    config: &Config,
    env: &Env,
    data_dir: &Path,
    node: &Arc<kronik_sched::Node>,
) -> anyhow::Result<()> {
    if config.ship.enabled {
        let url = config
            .ship
            .url
            .as_deref()
            .context("[ship] enabled needs url = \"s3://bucket/prefix\"")?;
        let remote = kronik_ship::Remote::open(url, config.ship.endpoint.as_deref())?;
        tracing::info!(url, "shipping to object storage");
        node.ship_hold().configure(
            config.ship.hold_release_bytes(config.log.disk_reserve.0),
            Duration::ZERO,
        );
        kronik_ship::hold_log(node, data_dir, "main");
        drop(
            env.spawn(
                "ship",
                kronik_ship::ship_loop(
                    env.clone(),
                    remote,
                    data_dir.to_path_buf(),
                    "main".into(),
                    kronik_ship::SHIP_INTERVAL,
                    node.key_source()
                        .cloned()
                        .context("the node has no loaded key source")?,
                    node.sealer()
                        .keystore()
                        .cloned()
                        .context("the node has no keystore")?,
                    Arc::downgrade(node),
                ),
            ),
        );
    }
    Ok(())
}

/// Opens the proposals with their `[fork]`, `[simulators]`, `[promote]` and
/// `[rebase]` settings, and the test replay gate when one is asked for.
fn open_proposals(
    env: &Env,
    node: &Arc<kronik_sched::Node>,
    data_dir: &Path,
    config: &Config,
    cluster: Option<&crate::cluster::Cluster>,
    test_replay_permits: Option<PathBuf>,
) -> anyhow::Result<Arc<kronik_fork::proposal::Proposals>> {
    let mut proposals =
        kronik_fork::proposal::Proposals::open(node.clone(), data_dir.to_path_buf())
            .map_err(|e| anyhow::anyhow!("loading proposals: {}", e.message))?
            .with_cluster(cluster.and_then(|c| c.coordinator(config.retention.history.0)))
            .with_live_allowlist(config.fork.live_allowlist.clone())
            .with_model(
                config
                    .simulators
                    .model
                    .as_ref()
                    .map(crate::config::SimulatorModel::resolve)
                    .transpose()
                    .map_err(anyhow::Error::msg)?,
            )
            .with_promote(config.promote.max_gap.0, config.promote.catch_up_timeout.0)
            .with_preview_ttl(config.fork.preview_ttl.0)
            .with_preview_blob_bytes(config.fork.preview_blob_bytes.0)
            .with_rebase(config.rebase.max_pause.0);
    if let Some(path) = test_replay_permits {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        proposals = proposals.with_test_gate(gate.clone());
        drop(env.spawn(
            "test-replay-permits",
            replay_permits(env.clone(), path, gate),
        ));
    }
    Ok(Arc::new(proposals))
}

/// The gateway's configuration from `[gateway]`.
fn gateway_config(config: &Config) -> GatewayConfig {
    GatewayConfig {
        timeout: config.gateway.timeout.0,
        subject_from: config.subject_from(),
        idempotency_header: config.gateway.idempotency_header.clone(),
        preview_domain: config.gateway.preview_domain.clone(),
        websocket_origins: config.gateway.websocket_origins.clone(),
        upload_min_rate: config.gateway.upload_min_rate.0,
        upload_rate_window: config.gateway.upload_rate_window.0,
        upload_rate_grace: config.gateway.upload_rate_grace.0,
        // Checked when the configuration was read.
        trusted_proxies: config
            .gateway
            .trusted_proxies
            .iter()
            .filter_map(|p| kronik_gateway::IpNet::parse(p).ok())
            .collect(),
        ..GatewayConfig::default()
    }
}

async fn serve(args: ServeArgs, config: Config, mut early: Early) -> anyhow::Result<()> {
    // No core dumps or ptrace by other users: the process holds the master
    // key, secrets and plain subject data (PR_SET_DUMPABLE 0).
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        tracing::warn!(error = %e, "could not make the process non-dumpable");
    }
    let open_files = raise_open_files();
    let ConnectionCaps {
        gateway: gateway_connections,
        api: api_connections,
        cluster: cluster_connections,
        live: connections_cap,
    } = connection_caps(open_files, &config);
    if connections_cap < config.connections.max_open {
        tracing::warn!(
            max_open = config.connections.max_open,
            cap = connections_cap,
            open_files,
            "the open-file limit leaves fewer connections than [connections] max_open; \
             raise LimitNOFILE"
        );
    }
    let api_listen = preflight(&config)?;
    let env = Env::real(tokio::runtime::Handle::current());
    let data_dir = config.server.data_dir.clone();
    // `--rootless` did this before it took the lock.
    if early.ownership.is_none() {
        restrict_data_dir(&data_dir, &config.server.api_socket)?;
    }
    if data_dir.join(".cluster-installing").try_exists()? {
        anyhow::bail!("interrupted cluster restore: restore again into an empty directory");
    }
    if !crate::cluster::is_member(&config)
        && (data_dir.join("cluster-recovery.json").try_exists()?
            || data_dir.join("shards").try_exists()?)
    {
        anyhow::bail!("run `kronik cluster init` with the restored shard count before serving");
    }
    // Foreign actors (M7): the node starts them after recovering the log and
    // before re-running open turns; they stop when the daemon stops.
    let mut foreign_config = foreign_config(
        &config,
        data_dir.clone(),
        args.test_insecure_registry.clone(),
    );
    if let Some(privilege) = early.privilege {
        foreign_config.privilege = privilege;
    }
    let foreign = kronik_foreign::Foreign::new(env.clone(), foreign_config);
    let concurrency = args.concurrency.unwrap_or_else(default_concurrency).max(1);
    let mut node_config = node_config(
        &config,
        &args,
        &data_dir,
        &foreign,
        concurrency,
        connections_cap,
    );
    // The nonroot service's acceptor holds the API socket from the start.
    let mut accepted = early.acceptor.take().map(accept_channel).transpose()?;
    let mut term = signal(SignalKind::terminate()).context("installing the SIGTERM handler")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("installing the SIGINT handler")?;
    let shutdown = async {
        tokio::select! {
            biased;
            _ = term.recv() => tracing::info!("SIGTERM; stopping"),
            _ = interrupt.recv() => tracing::info!("interrupted; stopping"),
        }
    };
    tokio::pin!(shutdown);
    // A cluster member (M16, ADR 0169) runs the nodes of the shards above 0
    // it leads, and follows shard 0 until it leads it; then this node runs
    // on shard 0's replicated log. Under `--rootless` it takes the lock, and
    // while it follows it serves its gateway on the listener bound above and
    // refuses what the other early listeners accept (#1078).
    let cluster = crate::cluster::Cluster::open(
        &env,
        &config,
        &mut node_config,
        gateway_config(&config),
        cluster_connections,
        &mut early.ownership,
    )
    .await?;
    if let Some(cluster) = &cluster {
        node_config.cluster = Some(cluster.handle());
        let admin = early.admin.as_ref().and_then(|admin| admin.as_ref().ok());
        let refusing = crate::cluster::refuse_while_following(
            accepted.as_mut(),
            [early.api_tcp.as_ref(), admin],
        );
        let forwards = kronik_gateway::server::GracefulShutdown::new();
        let leading = cluster.lead(
            &config,
            early.gateway.as_ref(),
            gateway_connections,
            &forwards,
        );
        node_config.replication = tokio::select! {
            biased;
            replicated = leading => Some(replicated?),
            refused = refusing => match refused? {},
            () = &mut shutdown => None,
        };
        if node_config.replication.is_none() {
            drop((early.gateway, early.api_tcp, early.admin, accepted));
            if env
                .timeout(config.connections.shutdown_grace.0, forwards.shutdown())
                .await
                .is_err()
            {
                tracing::warn!(
                    "the follower's gateway still had requests at the shutdown deadline"
                );
            }
            cluster.shutdown_shards().await;
            foreign.shutdown().await;
            return Ok(());
        }
    }
    // A cluster member locked the data directory before it opened the log.
    let ownership = match &cluster {
        Some(cluster) => Some(cluster.take_ownership()?),
        None => early.ownership,
    };
    let node = match ownership {
        Some(ownership) => {
            kronik_sched::start_local_locked(env.clone(), &data_dir, node_config, ownership).await
        }
        None => start_local(env.clone(), &data_dir, node_config).await,
    }
    .with_context(|| format!("recovering {}", data_dir.display()))?;
    if let Some(cluster) = &cluster {
        cluster.set_node(node.clone());
    }
    struct NativeExecutionGuard(Option<Arc<kronik_sched::Node>>);
    impl Drop for NativeExecutionGuard {
        fn drop(&mut self) {
            if let Some(node) = &self.0
                && let Err(error) = node.stop_native_execution()
            {
                if node.lost_leadership() {
                    tracing::debug!(error = %error.message, "native execution ended with leadership");
                } else {
                    tracing::error!(error = %error.message, "stopping native execution failed");
                }
            }
        }
    }
    let mut native_execution = NativeExecutionGuard(Some(node.clone()));
    let configured_original = node.local_operator_authority()?;
    record_key_source(&node, &data_dir, configured_original.clone()).await?;
    let installation = crate::fleet::installation(
        &node,
        config
            .fleet
            .as_ref()
            .map(|fleet| fleet.installation.as_str()),
    )
    .await
    .map_err(|error| anyhow::anyhow!("installation identity: {}", error.message))?;
    // Export streams (M28): each follows the log from its cursor.
    let exports_on = config.audit.sink().is_some()
        || (config.otel.endpoint().is_some() && config.otel.traces)
        || !config.events.webhook.is_empty();
    let restore_pending = data_dir
        .join("branches/main")
        .join(kronik_ship::RESTORE_MARKER)
        .try_exists()?;
    let mut cursors = Arc::new(
        match kronik_otel::cursor::Cursors::load(env.clone(), &data_dir).await {
            Ok(cursors) => cursors,
            Err(_) if !exports_on && !restore_pending => {
                tracing::warn!(
                    code = "export_state",
                    "disabled exporters left unreadable export state untouched"
                );
                kronik_otel::cursor::Cursors::inactive(env.clone(), &data_dir)
            }
            Err(error) => return Err(error).context("reading the export cursors"),
        },
    );
    record_restore(
        &node,
        &data_dir.join("branches/main"),
        &cursors,
        args.test_stop_after_restore_event,
        configured_original.clone(),
    )
    .await?;
    if let Err(error) =
        crate::otel::migrate_trace_state(&node, &cursors, &data_dir, configured_original.clone())
            .await
    {
        if exports_on {
            return Err(error);
        }
        tracing::warn!(
            code = "state_read",
            "disabled exporters left unmigrated trace state untouched"
        );
        cursors = Arc::new(kronik_otel::cursor::Cursors::inactive(
            env.clone(),
            &data_dir,
        ));
    }
    let (audit_mapper, audit) = crate::otel::start_audit(
        &config,
        &node,
        &cursors,
        &data_dir,
        configured_original.clone(),
    )
    .await?;
    let mut exports = vec![
        crate::otel::start(
            &config,
            &node,
            &cursors,
            &data_dir,
            configured_original.clone(),
        )
        .await?,
        audit,
    ];
    if let Some(cluster) = cluster.as_ref().filter(|c| c.member.shards() > 1) {
        cluster.start_backup(&node)?;
    } else {
        start_shipping(&config, &env, &data_dir, &node)?;
    }
    let proposals = open_proposals(
        &env,
        &node,
        &data_dir,
        &config,
        cluster.as_ref(),
        args.test_replay_permits.clone(),
    )?;
    // Preview forks (M11): expired ones go, also those that expired while
    // the daemon was down.
    drop(
        env.spawn(
            "preview-expiry",
            kronik_fork::proposal::preview::expire_loop(
                proposals.clone(),
                args.test_preview_sweep_ms
                    .map_or(Duration::from_secs(60), Duration::from_millis),
            ),
        ),
    );
    let mut gateway =
        Gateway::new(node.clone(), gateway_config(&config)).with_preview(proposals.clone());
    if let Some(cluster) = &cluster {
        gateway = gateway
            .with_member_forward(crate::cluster::load_member_forward(&config)?)
            .with_shards(cluster.router());
    }
    let gateway = Arc::new(gateway);
    if let Some(cluster) = &cluster {
        cluster.set_gateway(gateway.clone());
    }
    let tls = config
        .certificates()
        .map(kronik_gateway::tls::start)
        .transpose()
        .map_err(|e| anyhow::anyhow!("gateway TLS: {e}"))?;
    let tls = match (&cluster, tls) {
        (Some(_), Some(cfg)) => Some(crate::cluster::with_hop_cert(&config, cfg)?),
        (_, tls) => tls,
    };
    let http_listen = config.http_listen();
    let tcp = match early.gateway {
        Some(listener) => tokio::net::TcpListener::from_std(listener),
        None => tokio::net::TcpListener::bind(http_listen).await,
    }
    .with_context(|| format!("binding the gateway on {http_listen}"))?;
    let bound = tcp.local_addr().unwrap_or(http_listen);
    let tokens_db = data_dir.join("keys").join("tokens.db");
    let mut tokens =
        kronik_api::tokens::TokenStore::open_file(&tokens_db).map_err(anyhow::Error::msg)?;
    let publication = node.publication_domain();
    tokens
        .bind_before_any_issuer(publication.clone())
        .map_err(|error| anyhow::anyhow!(error.message))?;
    tokens
        .bind_execution_before_any_issuer(&publication, configured_original.clone())
        .map_err(|error| anyhow::anyhow!(error.message))?;
    let tokens = Arc::new(tokens);
    if let Some(cluster) = &cluster {
        tokens.replicate_with(cluster.token_replication());
    }
    // The same captured ACTIVE startup operation owns recovery and initial grants.
    let fleet = crate::fleet::open(
        node.clone(),
        tokens.clone(),
        &config,
        configured_original.clone(),
    )
    .await
    .map_err(|error| anyhow::anyhow!("fleet startup: {}", error.message))?;
    // Where the API reaches a cluster's other shards, when it has several
    // (M16): their actors, dead letters and events.
    let api_shards = cluster
        .as_ref()
        .filter(|c| c.member.shards() > 1)
        .map(|c| c.api_shards());
    let (event_feed, event_streams) = crate::events::start_native(
        node.clone(),
        &installation,
        &config.events,
        cursors.clone(),
        configured_original.clone(),
        api_shards.clone(),
    )
    .await
    .map_err(|error| anyhow::anyhow!("event startup: {}", error.message))?;
    exports.extend(event_streams);
    let admission = kronik_api::oidc::BrowserAuth::existing_admission(&node)
        .map_err(|error| anyhow::anyhow!("OIDC admission: {}", error.message))?;
    let browser = kronik_api::oidc::BrowserAuth::open(
        env.clone(),
        tokens.clone(),
        config.oidc.clone(),
        admission,
        node.sealer().clone(),
        tls.is_some(),
    )
    .await
    .map_err(|error| anyhow::anyhow!("OIDC configuration: {}", error.message))?;
    // Unfinished watches resume here (M11).
    let watches =
        kronik_fork::watch::Watches::open(node.clone(), proposals.clone(), data_dir.clone())
            .map_err(|e| anyhow::anyhow!("loading watches: {}", e.message))?
            .start();
    let mut api = Api::new(node.clone())
        .with_http_listen(bound.to_string(), config.gateway_url(bound))
        .with_preview_urls(
            config.gateway.preview_domain.clone(),
            tls.is_some(),
            config.public_host(bound),
        )
        .with_proposals(proposals)
        .with_watches(watches)
        .with_tokens(tokens.clone())?
        .with_browser(browser.clone())
        .with_foreign(foreign.clone())
        .with_exports(exports)
        .with_audit_mapper(audit_mapper);
    if let Some(controller) = &fleet {
        api = api.with_fleet(controller.clone());
    }
    if let Some(cluster) = &cluster {
        api = api.with_cluster(cluster.status_fn());
    }
    if let Some(shards) = api_shards {
        api = api.with_shards(shards);
    }
    let api = Arc::new(api.with_event_feed(event_feed));
    let api_socket = &config.server.api_socket;
    let unix = match accepted {
        Some(conns) => UnixApi::Accepted(conns),
        None => UnixApi::Listener(
            kronik_api::server::bind(api_socket)
                .with_context(|| format!("binding the API on {}", api_socket.display()))?,
        ),
    };
    let api_tcp = match (early.api_tcp, api_listen) {
        (Some(listener), _) => Some(
            tokio::net::TcpListener::from_std(listener)
                .context("binding the API from its early listener")?,
        ),
        (None, Some(addr)) => Some(
            tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding the API on {addr}"))?,
        ),
        (None, None) => None,
    };
    let api_tcp_bound = api_tcp
        .as_ref()
        .and_then(|listener| listener.local_addr().ok());
    tracing::info!(
        http = %bound,
        api = %api_socket.display(),
        api_tcp = ?api_tcp_bound,
        data = %data_dir.display(),
        engine = kronik_runtime::ENGINE_VERSION,
        applied_lsn = node.applied_lsn(),
        concurrency,
        open_files,
        gateway_connections,
        api_connections,
        "kronik is serving"
    );
    let mcp = kronik_mcp::mount(api.clone());
    if let Some(controller) = fleet {
        crate::fleet::start(
            &node,
            controller,
            &api,
            Some(kronik_mcp::mount_for_tcp(api.clone())),
        );
    }
    let api_tcp = {
        let (api, mcp, tls) = (
            api.clone(),
            kronik_mcp::mount_for_tcp(api.clone()),
            tls.clone(),
        );
        async move {
            match api_tcp {
                Some(listener) => {
                    kronik_api::server::serve_tcp(listener, api, Some(mcp), tls, api_connections)
                        .await
                }
                None => std::future::pending().await,
            }
        }
    };
    // Without configured OIDC, an unavailable auxiliary admin port is nonfatal.
    let admin_listen = config.server.admin_listen;
    let admin = match early.admin {
        Some(early_admin) => early_admin.and_then(tokio::net::TcpListener::from_std),
        None => tokio::net::TcpListener::bind(admin_listen).await,
    };
    let admin = match admin {
        Ok(listener) => Some(listener),
        Err(error) if config.oidc.is_some() => {
            return Err(error).context("binding the configured OIDC admin listener");
        }
        Err(e) => {
            tracing::warn!(admin = %admin_listen, error = %e, "no admin UI, /metrics or /healthz: cannot bind the admin listener");
            None
        }
    };
    let admin = {
        let (node, api, browser, tls) = (node.clone(), api.clone(), browser.clone(), tls.clone());
        async move {
            match admin {
                Some(listener) => {
                    crate::admin::serve(listener, node, api, browser, tls, api_connections).await
                }
                None => std::future::pending().await,
            }
        }
    };
    let unix_api = async move {
        match unix {
            UnixApi::Listener(listener) => {
                kronik_api::server::serve_with(listener, api, Some(mcp)).await
            }
            UnixApi::Accepted(conns) => {
                kronik_api::server::serve_accepted(conns, api, Some(mcp)).await
            }
        }
    };
    let mut stopping = false;
    let served = tokio::select! {
        biased;
        msg = node.wait_fatal() => Err(match cluster.as_ref().and_then(|c| c.fatal()) {
            Some(why) => anyhow::Error::new(why).context("cluster"),
            None if node.lost_leadership() => {
                anyhow::Error::new(kronik_log::Stop::LostLeadership(msg)).context("cluster: shard 0")
            }
            None => anyhow::anyhow!("storage failure: {msg}"),
        }),
        why = async {
            match &cluster {
                Some(c) => c.wait_fatal().await,
                None => std::future::pending().await,
            }
        } => Err(anyhow::Error::new(why).context("cluster")),
        r = kronik_gateway::server::serve(tcp, gateway, tls, gateway_connections) => r.context("gateway listener failed"),
        r = unix_api => r.context("API listener failed"),
        r = api_tcp => r.context("TCP API listener failed"),
        r = admin => r.context("admin listener failed"),
        () = shutdown => {
            stopping = true;
            Ok(())
        }
    };
    if cluster.is_some() && served.is_err() {
        // The gateway's connections are tasks of their own: the requests
        // the member held answer NOT_LEADER (#1077) before it exits.
        // ponytail: a fixed grace, not a count of requests in flight.
        env.clock.sleep(HELD_ANSWERS_GRACE).await;
    }
    // M24 §5.9: a graceful stop closes every WebSocket with 1012 and
    // `kronik: restart` and ends every SSE stream, and gives the writers
    // the grace to finish; the close inputs come from the next start.
    if stopping {
        node.hub()
            .shutdown(config.connections.shutdown_grace.0)
            .await;
    }
    // A controlled shutdown leaves a snapshot when something happened since
    // the newest one, or when that one still holds rows an erasure deletes
    // (#1661; the listeners are closed: their futures were dropped with the
    // select).
    if stopping {
        shutdown_snapshot(&node).await;
        if let Some(cluster) = &cluster {
            cluster.shutdown_shards().await;
        }
    }
    let stopped = node
        .stop_native_execution()
        .map_err(|error| anyhow::anyhow!(error.message));
    native_execution.0 = None;
    // Sandboxes never outlive the daemon (docs/design/m7-foreign.md §5).
    foreign.shutdown().await;
    served?;
    stopped
}

pub(crate) async fn shutdown_snapshot(node: &kronik_sched::Node) {
    let shard = node.shard();
    match node.shutdown_snapshot().await {
        Ok(Some(m)) => tracing::info!(shard, lsn = m.lsn, "shutdown snapshot taken"),
        Ok(None) => tracing::info!(
            shard,
            "no shutdown snapshot: nothing new since the newest one"
        ),
        Err(e) => tracing::warn!(shard, error = %e.message, "shutdown snapshot failed"),
    }
}

/// After a `kronik restore`, records the system `AuditEvent` `restore`,
/// clamps every export cursor to the restored log and then deletes the
/// marker (M28 reviews H4, H-A). The clamp does not depend on an export
/// being on: a later start with `[audit]` on resumes at the restore point,
/// so it exports the `restore` line and everything after it. Each step is
/// durable before the next, so a crash leaves the marker and the next start
/// finishes the job: the event is recorded once (the log after the restore
/// point holds it then), and the clamp is idempotent.
async fn record_restore(
    node: &kronik_sched::Node,
    branch_dir: &Path,
    cursors: &Arc<kronik_otel::cursor::Cursors>,
    stop_after_event: bool,
    original: kronik_core::authority::AuthLease,
) -> anyhow::Result<()> {
    let marker = branch_dir.join(kronik_ship::RESTORE_MARKER);
    let body = match std::fs::read(&marker) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", marker.display())),
    };
    let v: serde_json::Value = serde_json::from_slice(&body)
        .with_context(|| format!("{} is not JSON", marker.display()))?;
    let through = v["through_lsn"]
        .as_u64()
        .filter(|through| *through <= node.applied_lsn())
        .context("the restore marker requires a valid through_lsn within the recovered log")?;
    let shown = through.to_string();
    let mut recorded = false;
    if node.applied_lsn() > through {
        node.reader()
            .read(through + 1, node.applied_lsn(), |c| {
                recorded |= matches!(&c.record, kronik_proto::Record::AuditEvent(e)
                    if e.action == "restore" && e.details.get("through_lsn") == Some(&shown));
                Ok(())
            })
            .await
            .context("reading the log after the restore point")?;
    }
    if !recorded {
        let audit = kronik_proto::log::v1::Audit {
            token_id: "system".into(),
            reason: "kronik restore".into(),
            wall_time_ms: node.env().clock.wall_ms(),
        };
        let details = [("through_lsn".to_owned(), shown)].into();
        node.record_system_audit_event(
            kronik_sched::SystemAudit::Restore,
            "",
            details,
            audit,
            original.clone(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("recording the restore: {}", e.message))?;
    }
    if stop_after_event {
        anyhow::bail!("stopped after the restore event (--test-stop-after-restore-event)");
    }
    for stream in [crate::otel::TRACES, kronik_otel::sink::STREAM] {
        let saved = cursors.get(stream);
        let missing = saved.is_none();
        let old = saved.unwrap_or_default();
        let generation = loop {
            let generation = node.env().random_bytes()?;
            if generation != [0; 16]
                && generation != old.generation()
                && old
                    .pending_rewind()
                    .is_none_or(|r| r.generation != generation)
            {
                break generation;
            }
        };
        let mut control = kronik_otel::cursor::Control::new(generation);
        control.rewind = old.pending_rewind().map(|r| kronik_otel::cursor::Rewind {
            to: r.to.min(through),
            through: r.through.min(through),
            ..r
        });
        let entry = kronik_otel::cursor::Entry {
            lsn: old.lsn.min(through),
            state: if old.lsn > through {
                serde_json::Value::Null
            } else {
                old.state
            },
            control: Some(control),
        };
        // A fresh destination starts before the restore event even with
        // from="now"; an existing exporter keeps its older undelivered backlog.
        let entry = if missing {
            kronik_otel::cursor::Entry {
                lsn: through,
                ..entry
            }
        } else {
            entry
        };
        let owned = cursors.clone();
        node.authorized_effect(original.clone(), move || async move {
            Ok(owned.save(stream, entry).await)
        })
        .await
        .context("admitting restored export cursor")?
        .context("saving the export cursors")?;
    }
    if cursors
        .get(crate::otel::AUDIT_CONFIG)
        .is_some_and(|e| e.lsn > through)
    {
        let owned = cursors.clone();
        let entry = kronik_otel::cursor::Entry {
            lsn: through,
            ..Default::default()
        };
        node.authorized_effect(original.clone(), move || async move {
            Ok(owned.save(crate::otel::AUDIT_CONFIG, entry).await)
        })
        .await
        .context("admitting restored audit configuration cursor")?
        .context("resetting the restored audit configuration cache")?;
    }
    let fs = node.env().fs.clone();
    let branch_dir = branch_dir.to_path_buf();
    node.authorized_effect(original, move || async move {
        let removed = async {
            fs.remove_file(marker).await?;
            fs.sync_dir(branch_dir).await
        }
        .await;
        Ok(removed)
    })
    .await
    .context("admitting completed restore marker removal")?
    .context("syncing the restored branch after removing its marker")?;
    tracing::info!(through_lsn = through, "recorded the restore in the log");
    Ok(())
}

/// An offline source migration is audited once on its next successful start.
async fn record_key_source(
    node: &kronik_sched::Node,
    data: &Path,
    original: kronik_core::authority::AuthLease,
) -> anyhow::Result<()> {
    let marker = data
        .join("keys")
        .join(kronik_privacy::key_source::SOURCE_MARKER);
    let bytes = match kronik_privacy::key_source::read_envelope(&marker) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    let id = value["id"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .context("invalid key-source audit marker")?;
    let mut recorded = false;
    let first = node.reader().starts().await?.first().copied().unwrap_or(1);
    node.reader()
        .read(first, node.applied_lsn(), |c| {
            recorded |= matches!(&c.record, kronik_proto::Record::AuditEvent(e)
            if e.action == "keys.source" && e.details.get("id").is_some_and(|v| v == id));
            Ok(())
        })
        .await?;
    if !recorded {
        // The marker's fields are fixed-schema data, not operator free
        // text: while the inventory cannot be read they withhold (never
        // plaintext), and the receipt still records at startup (#268).
        let secrets = match node.secret_values() {
            Ok(values) => Some(values),
            Err(error) => {
                tracing::warn!(
                    code = %error.code,
                    "scrub inventory unreadable; withholding the key-source receipt fields"
                );
                None
            }
        };
        let patterns = secrets
            .as_ref()
            .map(|values| kronik_sched::effects::secret_patterns(values));
        let scrub = |s| kronik_sched::scrub::for_log(s, patterns.as_deref());
        let details = [
            ("id".into(), id.into()),
            (
                "source".into(),
                scrub(value["source"].as_str().unwrap_or("")),
            ),
            ("key".into(), scrub(value["key"].as_str().unwrap_or(""))),
        ]
        .into();
        let audit = kronik_proto::log::v1::Audit {
            token_id: "system".into(),
            reason: scrub(value["reason"].as_str().unwrap_or("key source migration")),
            wall_time_ms: value["wall_ms"]
                .as_u64()
                .unwrap_or(node.env().clock.wall_ms()),
        };
        node.record_system_audit_event(
            kronik_sched::SystemAudit::KeySource,
            "",
            details,
            audit,
            original.clone(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("recording key source: {}", e.message))?;
    }
    let fs = node.env().fs.clone();
    let directory = data.join("keys");
    node.authorized_effect(original, move || async move {
        let removed = async {
            fs.remove_file(marker).await?;
            fs.sync_dir(directory).await
        }
        .await;
        Ok(removed)
    })
    .await
    .context("admitting completed key-source marker removal")??;
    Ok(())
}

/// The default number of turns that run at once (ADR 0140): 8 per CPU this
/// process may use, at least 8 and at most 64. Rust's `available_parallelism`
/// honours the CPU affinity and a cgroup v2 CPU quota, so a daemon confined
/// to 2 CPUs runs 16 turns at once, and the Wasm instance pool, which is
/// sized from the concurrency (and from what the node's replays need,
/// `kronik_sched::pool::node_instances`), keeps fewer slots warm on a small
/// machine.
fn default_concurrency() -> usize {
    concurrency_for(kronik_sched::pool::available_cpus())
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory as _, FromArgMatches as _, Parser as _};
    use tracing::Level;

    #[derive(clap::Parser)]
    struct Serve {
        #[command(flatten)]
        args: super::ServeArgs,
    }

    /// ADR 0140: 8 turns per CPU, from 8 to 64; an explicit flag as given.
    #[test]
    fn the_default_concurrency_follows_the_cpus() {
        assert_eq!(
            [0, 1, 2, 3, 4, 8, 9, 128].map(super::concurrency_for),
            [8, 8, 16, 24, 32, 64, 64, 64]
        );
        assert!((8..=64).contains(&super::default_concurrency()));
        assert_eq!(Serve::parse_from(["serve"]).args.concurrency, None);
        assert_eq!(
            Serve::parse_from(["serve", "--concurrency", "128"])
                .args
                .concurrency,
            Some(128)
        );
    }

    #[test]
    fn init_forwards_the_selected_file_key_without_reloading_it() {
        let matches = Serve::command().get_matches_from([
            "kronik",
            "--init",
            "--config",
            "/fixture/kronik.toml",
            "--master-key-file",
            "/fixture/selected-master.key",
        ]);
        let args = Serve::from_arg_matches(&matches).unwrap().args;
        let (_, config, selected_key) = args.init_args(&matches).unwrap();
        assert_eq!(config, Some(std::path::Path::new("/fixture/kronik.toml")));
        assert_eq!(
            selected_key,
            Some(std::path::Path::new("/fixture/selected-master.key"))
        );
    }

    /// `--init` keeps each of the nine overrides the command line gives; a
    /// misspelled id would panic in `value_source` or leave a field `None`.
    #[test]
    fn init_keeps_every_override_the_command_line_gives() {
        let matches = Serve::command().get_matches_from([
            "kronik",
            "--init",
            "--data-dir=/fixture/data",
            "--api-socket",
            "/fixture/api.sock",
            "--http-listen",
            "127.0.0.1:8080",
            "--admin-listen",
            "127.0.0.1:8081",
            "--api-listen",
            "127.0.0.1:8082",
            "--gateway-timeout-ms",
            "5000",
            "--master-key-file",
            "/fixture/master.key",
            "--disk-reserve",
            "1GiB",
            "--otel-endpoint",
            "http://127.0.0.1:4318",
        ]);
        let args = Serve::from_arg_matches(&matches).unwrap().args;
        let (init, _, _) = args.init_args(&matches).unwrap();
        let o = &init.overrides;
        assert!(o.data_dir.is_some());
        assert!(o.api_socket.is_some());
        assert!(o.http_listen.is_some());
        assert!(o.admin_listen.is_some());
        assert!(o.api_listen.is_some());
        assert!(o.gateway_timeout.is_some());
        assert!(o.master_key_file.is_some());
        assert!(o.disk_reserve.is_some());
        assert!(o.otel_endpoint.is_some());
    }

    #[test]
    fn test_flags_lists_the_set_test_hooks() {
        let flags = |argv: &[&str]| {
            Serve::parse_from([&["kronik"], argv].concat())
                .args
                .test_flags()
        };
        assert!(flags(&[]).is_empty());
        assert_eq!(
            flags(&[
                "--test-hold-after-call",
                "--test-replay-permits",
                "f",
                "--test-insecure-registry",
                "h:1",
                "--test-preview-sweep-ms",
                "50"
            ]),
            [
                "--test-hold-after-call",
                "--test-replay-permits",
                "--test-insecure-registry",
                "--test-preview-sweep-ms"
            ]
        );
        assert_eq!(
            flags(&["--test-replay-permits", "f"]),
            ["--test-replay-permits"]
        );
        assert_eq!(
            flags(&["--test-hold-after-send-now"]),
            ["--test-hold-after-send-now"]
        );
    }

    /// Runs `f` with each subscriber `kronik serve` can make for
    /// KRONIK_LOG=`spec`.
    fn with_filter(spec: &str, f: impl Fn()) {
        for format in [super::LogFormat::Text, super::LogFormat::Json] {
            tracing::subscriber::with_default(super::log_subscriber(format, Some(spec)), &f);
        }
    }

    #[test]
    fn rootless_is_a_flag_of_serve_and_conflicts_with_root_of_init() {
        let parse = |argv: &[&str]| Serve::try_parse_from([&["kronik"], argv].concat());
        assert!(!parse(&[]).unwrap().args.rootless);
        assert!(parse(&["--rootless"]).unwrap().args.rootless);
        let matches = Serve::command().get_matches_from(["kronik", "--init", "--rootless"]);
        let init = Serve::from_arg_matches(&matches).unwrap().args;
        let (init_args, _, _) = init.init_args(&matches).unwrap();
        assert!(init_args.rootless && !init_args.root);
        assert!(parse(&["--init", "--root", "--rootless"]).is_err());
        assert!(parse(&["--root"]).is_err());
    }

    #[test]
    fn rmcp_logs_at_info_at_most_whatever_kronik_log_says() {
        for spec in [
            "debug",
            "trace",
            "info",
            "debug,rmcp::service=debug",
            "rmcp=trace",
        ] {
            with_filter(spec, || {
                assert!(
                    !tracing::enabled!(target: "rmcp::service", Level::DEBUG),
                    "{spec}"
                );
                assert!(
                    tracing::enabled!(target: "rmcp::service", Level::INFO),
                    "{spec}"
                );
            });
        }
        with_filter("debug", || {
            assert!(tracing::enabled!(target: "kronik_api::server", Level::DEBUG));
        });
    }

    #[test]
    fn connections_leave_the_node_its_descriptors() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = super::Config::default();
        config.server.data_dir = dir.path().to_owned();
        let caps = |limit| {
            let c = super::connection_caps(limit, &config);
            assert_eq!(c.cluster, None);
            (c.gateway, c.api, c.live)
        };
        assert_eq!(caps(65_536), (1024, 256, 63_232));
        assert_eq!(caps(2048), (768, 256, 0));
        assert_eq!(caps(1024), (384, 128, 0));
        assert_eq!(caps(256), (96, 32, 0));
        assert_eq!(caps(32), (16, 4, 0));
    }

    #[test]
    fn cluster_connections_come_out_of_the_same_descriptor_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = super::Config::default();
        config.server.data_dir = dir.path().to_owned();
        std::fs::create_dir(dir.path().join("cluster")).unwrap();
        std::fs::write(dir.path().join("cluster/member.json"), "{}").unwrap();
        let c = super::connection_caps(1024, &config);
        assert_eq!(
            (c.gateway, c.api, c.cluster, c.live),
            (256, 128, Some(128), 0)
        );
        for tcp in [None, Some("127.0.0.1:0".parse().unwrap())] {
            config.server.api_listen = tcp;
            for limit in [32, 256, 1024, 2048, 4096, 65_536, usize::MAX] {
                let c = super::connection_caps(limit, &config);
                let cluster = c.cluster.unwrap();
                assert!((4..=256).contains(&cluster));
                let other = c.api * (1 + usize::from(tcp.is_some()));
                let used = c.gateway + other + cluster + c.live;
                assert_eq!(limit - used, (limit / 2).min(1024));
            }
        }
    }
}
