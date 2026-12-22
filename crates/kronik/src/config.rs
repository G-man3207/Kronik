//! The server's basic settings: `/etc/kronik/kronik.toml` (the build brief,
//! "Operator configuration and policy"). Only what the server needs to start
//! lives in the file; everything that affects behavior (grants, limits,
//! policy, privacy mode, foreign actors) is history set through the API (I5).
//!
//! Every section and key of the brief's file is accepted, with the brief's
//! value as the default, except the values that only make sense for one
//! installation: `tls.domains`, `tls.acme_email`, `ship.url`, `ship.endpoint`
//! and `privacy.subject_from` default to empty and `tls.mode` to `off`.
//! `server.http_listen` defaults to `0.0.0.0:443` with TLS and to
//! `127.0.0.1:8080` without, and `keys.master_key_file` to
//! `<data_dir>/keys/master.key`, so that a bare `kronik serve` touches no
//! system port or path; `kronik serve --init` writes the brief's values.
//! Six keys complete `[tls]`: `cert_file` and `key_file` for `mode =
//! "files"`, `acme_directory` (Let's Encrypt by default) and `acme_ca_file`,
//! a CA to trust for a private ACME server; `dns01_hook` and
//! `dns01_propagation` get a wildcard certificate for `[gateway]
//! preview_domain` by DNS-01 (M11). `[gateway] preview_domain` and
//! `[fork] preview_ttl` (M11) set where preview forks answer and how long
//! they live. Unknown keys are errors, reported with the file and line.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use hyper::header::HeaderName;
use serde::Deserialize;
use serde::de::{self, Deserializer};

use kronik_gateway::subject::SubjectFrom;
use kronik_privacy::key_source::Keys;
use kronik_privacy::secret_backend::config::Settings as SecretSettings;

/// Where `kronik serve` and the CLI look for the file.
pub const DEFAULT_PATH: &str = "/etc/kronik/kronik.toml";

/// Let's Encrypt's production ACME directory.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub server: Server,
    pub tls: Tls,
    pub gateway: Gateway,
    pub log: Log,
    pub retention: Retention,
    pub sql: Sql,
    pub ship: Ship,
    pub keys: Keys,
    #[serde(deserialize_with = "secret_settings")]
    pub secrets: SecretSettings,
    pub privacy: Privacy,
    pub replay: Replay,
    pub fork: Fork,
    pub promote: Promote,
    pub rebase: Rebase,
    pub foreign: Foreign,
    pub simulators: Simulators,
    pub audit: Audit,
    pub otel: Otel,
    pub oidc: Option<kronik_api::oidc::Config>,
    pub fleet: Option<Fleet>,
    pub events: Events,
    pub connections: Connections,
    pub blobs: Blobs,
}

/// `[connections]` (M24, docs/design/m24-connections.md §5.11): admission
/// and transport settings of WebSocket and SSE connections. Replay never
/// reads them; it reads the recorded inputs.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Connections {
    /// Live connections in total, besides [gateway]'s HTTP connections.
    pub max_open: usize,
    /// Live connections per owner.
    pub max_per_actor: usize,
    /// Live connections per client address, including forwarded addresses.
    pub max_per_client: usize,
    /// The largest incoming message (never above the kind's message limit).
    pub max_frame_bytes: usize,
    /// Incoming frames per connection admitted and not yet finished.
    pub inflight_frames: usize,
    /// Reads per connection are paced to this, as `"50/s"`.
    pub inbound_rate: Rate,
    /// Queued outgoing bytes per connection before a slow-consumer close.
    pub outbound_queue_bytes: usize,
    /// Queued outgoing bytes of all connections together.
    pub total_queue_bytes: usize,
    /// Incoming frame bytes in flight on all connections together.
    pub total_inflight_bytes: usize,
    pub ping_interval: Dur,
    pub ping_timeout: Dur,
    pub sse_heartbeat: Dur,
    pub close_timeout: Dur,
    pub shutdown_grace: Dur,
}

impl Default for Connections {
    fn default() -> Self {
        let d = kronik_sched::connections::ConnectionsConfig::default();
        Connections {
            max_open: d.max_open,
            max_per_actor: d.max_per_actor,
            max_per_client: d.max_per_client,
            max_frame_bytes: d.max_frame_bytes,
            inflight_frames: d.inflight_frames,
            inbound_rate: Rate(d.inbound_rate),
            outbound_queue_bytes: d.outbound_queue_bytes,
            total_queue_bytes: d.total_queue_bytes,
            total_inflight_bytes: d.total_inflight_bytes,
            ping_interval: Dur(d.ping_interval),
            ping_timeout: Dur(d.ping_timeout),
            sse_heartbeat: Dur(d.sse_heartbeat),
            close_timeout: Dur(d.close_timeout),
            shutdown_grace: Dur(d.shutdown_grace),
        }
    }
}

/// `[blobs]`: the blob store of M25 and M26, always on
/// (docs/design/m25-streaming-bodies.md §12; the `enabled` switch of the
/// milestones' development, §18.2, is gone, so a file that still sets it
/// fails to load as an unknown key).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Blobs {
    /// Below this much free disk no new blob is written: a multiple of
    /// `[log] disk_reserve` (`"2x"`) or a size.
    pub disk_reserve: DiskThreshold,
    /// How long a lease lives without renewal. Must be positive.
    pub lease_ttl: Dur,
    /// The collector's interval, besides the pass after every retention
    /// pass and on `kronik blobs gc`. `"0s"` disables only the timer.
    pub gc_interval: Dur,
}

impl Default for Blobs {
    fn default() -> Self {
        Blobs {
            disk_reserve: DiskThreshold::Times(2),
            lease_ttl: Dur::secs(300),
            gc_interval: Dur::secs(3600),
        }
    }
}

impl Connections {
    /// The hub's settings, with `max_open` at most `cap` (what the
    /// open-file limit leaves, [`crate::serve`]).
    pub fn hub(&self, cap: usize) -> kronik_sched::connections::ConnectionsConfig {
        kronik_sched::connections::ConnectionsConfig {
            max_open: self.max_open.min(cap),
            max_per_actor: self.max_per_actor,
            max_per_client: self.max_per_client,
            max_frame_bytes: self.max_frame_bytes,
            inflight_frames: self.inflight_frames,
            inbound_rate: self.inbound_rate.0,
            outbound_queue_bytes: self.outbound_queue_bytes,
            total_queue_bytes: self.total_queue_bytes,
            total_inflight_bytes: self.total_inflight_bytes,
            ping_interval: self.ping_interval.0,
            ping_timeout: self.ping_timeout.0,
            sse_heartbeat: self.sse_heartbeat.0,
            close_timeout: self.close_timeout.0,
            shutdown_grace: self.shutdown_grace.0,
            ..kronik_sched::connections::ConnectionsConfig::default()
        }
    }

    fn check(&self) -> Result<(), String> {
        for (name, value) in [
            ("max_open", self.max_open),
            ("max_per_actor", self.max_per_actor),
            ("max_per_client", self.max_per_client),
            ("max_frame_bytes", self.max_frame_bytes),
            ("inflight_frames", self.inflight_frames),
            ("outbound_queue_bytes", self.outbound_queue_bytes),
            ("total_queue_bytes", self.total_queue_bytes),
            ("total_inflight_bytes", self.total_inflight_bytes),
        ] {
            if value == 0 {
                return Err(format!("[connections] {name} must be at least 1"));
            }
        }
        for (name, value) in [
            ("ping_interval", self.ping_interval),
            ("ping_timeout", self.ping_timeout),
            ("sse_heartbeat", self.sse_heartbeat),
            ("close_timeout", self.close_timeout),
        ] {
            if value.0.is_zero() {
                return Err(format!("[connections] {name} must be more than zero"));
            }
        }
        Ok(())
    }
}

/// A rate per second: `"50/s"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate(pub u32);

impl std::str::FromStr for Rate {
    type Err = String;

    fn from_str(s: &str) -> Result<Rate, String> {
        s.trim()
            .strip_suffix("/s")
            .and_then(|n| n.trim().parse::<u32>().ok())
            .filter(|n| *n > 0)
            .map(Rate)
            .ok_or_else(|| format!("invalid rate {s:?}: write it as \"50/s\""))
    }
}

impl Blobs {
    /// `disk_reserve` in bytes.
    pub fn disk_reserve_bytes(&self, log_disk_reserve: u64) -> u64 {
        self.disk_reserve.bytes(log_disk_reserve)
    }
}

/// `[blobs] disk_reserve` and the `hold_release` of `[audit]` and `[ship]`: a
/// multiple of `[log] disk_reserve` (`"2x"`) or a size (`"2GiB"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskThreshold {
    Times(u64),
    Bytes(u64),
}

impl DiskThreshold {
    /// In bytes, given `[log] disk_reserve`.
    pub fn bytes(self, log_disk_reserve: u64) -> u64 {
        match self {
            DiskThreshold::Times(n) => log_disk_reserve.saturating_mul(n),
            DiskThreshold::Bytes(b) => b,
        }
    }
}

impl std::str::FromStr for DiskThreshold {
    type Err = String;

    fn from_str(s: &str) -> Result<DiskThreshold, String> {
        match s.trim().strip_suffix('x') {
            Some(n) => n.parse().map(DiskThreshold::Times).map_err(|_| {
                format!(
                    "invalid {s:?}: use a multiple of [log] disk_reserve such as \"2x\", or a size"
                )
            }),
            None => s.parse::<Size>().map(|b| DiskThreshold::Bytes(b.0)),
        }
    }
}

/// Outbound fleet enrollment: only local configuration chooses identity and scopes.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fleet {
    pub url: String,
    pub ca_file: PathBuf,
    pub installation: String,
    pub node: Option<String>,
    pub cluster: Option<String>,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Events {
    pub webhook: Vec<EventWebhook>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventWebhook {
    pub name: String,
    pub url: String,
    /// A complete immutable M23 secret identity is resolved from this name/version.
    pub secret: String,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Server {
    pub data_dir: PathBuf,
    pub api_socket: PathBuf,
    /// The gateway; see [`Config::http_listen`] for the default.
    pub http_listen: Option<SocketAddr>,
    /// Embedded UI and public JSON API over TLS, `/metrics` and `/healthz`.
    pub admin_listen: SocketAddr,
    /// The JSON API (and MCP) over TCP, where every request needs a bearer
    /// token (M5); off when absent. See [`Config::api_listen`].
    pub api_listen: Option<SocketAddr>,
}

impl Default for Server {
    fn default() -> Self {
        Server {
            data_dir: "/var/lib/kronik".into(),
            api_socket: "/run/kronik/api.sock".into(),
            http_listen: None,
            admin_listen: SocketAddr::from(([127, 0, 0, 1], 9464)),
            api_listen: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    #[default]
    Off,
    Files,
    Acme,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Tls {
    pub mode: TlsMode,
    pub domains: Vec<String>,
    pub acme_email: Option<String>,
    pub acme_directory: String,
    /// A CA certificate (PEM) to trust for the ACME server, besides the
    /// system's roots.
    pub acme_ca_file: Option<PathBuf>,
    /// The certificate chain (PEM) for `mode = "files"`.
    pub cert_file: Option<PathBuf>,
    /// The private key (PEM) for `mode = "files"`.
    pub key_file: Option<PathBuf>,
    /// The executable that publishes DNS-01 TXT records for the wildcard
    /// certificate of `[gateway] preview_domain` (`mode = "acme"`); called
    /// as `<hook> present|cleanup <fqdn> <value>`.
    pub dns01_hook: Option<PathBuf>,
    /// How long to wait after the hook publishes a record before the CA
    /// checks it.
    pub dns01_propagation: Dur,
}

impl Default for Tls {
    fn default() -> Self {
        Tls {
            mode: TlsMode::Off,
            domains: Vec::new(),
            acme_email: None,
            acme_directory: LETS_ENCRYPT.into(),
            acme_ca_file: None,
            cert_file: None,
            key_file: None,
            dns01_hook: None,
            dns01_propagation: Dur::secs(60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Gateway {
    pub timeout: Dur,
    pub idempotency_header: String,
    pub idempotency_ttl: Dur,
    /// Reverse proxies, as addresses or CIDR blocks. The HTTP connection
    /// cap per peer exempts them; `max_per_client` counts their clients.
    pub trusted_proxies: Vec<String>,
    pub websocket_origins: Vec<String>,
    /// The domain whose subdomains serve preview forks (`<id>.<domain>`);
    /// see M11.
    pub preview_domain: Option<String>,
    /// A body read as it arrives (one that may become a blob, M25 §6.2) must
    /// average this many bytes per second over the last
    /// `upload_rate_window`, once `upload_rate_grace` has passed; else it is
    /// 408 UPLOAD_TOO_SLOW. "0B" turns the check off.
    pub upload_min_rate: Size,
    pub upload_rate_window: Dur,
    pub upload_rate_grace: Dur,
}

impl Default for Gateway {
    fn default() -> Self {
        Gateway {
            timeout: Dur::secs(30),
            idempotency_header: "Idempotency-Key".into(),
            idempotency_ttl: Dur::secs(24 * 3600),
            trusted_proxies: Vec::new(),
            websocket_origins: Vec::new(),
            preview_domain: None,
            upload_min_rate: Size(8 << 10),
            upload_rate_window: Dur::secs(30),
            upload_rate_grace: Dur::secs(30),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Log {
    pub group_commit_ms: u64,
    pub segment_max_mb: u64,
    pub segment_max_age_s: u64,
    /// Below this much free space on the log's file system, new root inputs
    /// and changes are refused (UNAVAILABLE) so that the disk never fills
    /// up under a log write, which would stop the daemon. "0B" turns the
    /// check off.
    pub disk_reserve: Size,
}

impl Default for Log {
    fn default() -> Self {
        Log {
            group_commit_ms: 2,
            segment_max_mb: 64,
            segment_max_age_s: 60,
            disk_reserve: Size(512 << 20),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Retention {
    /// How far back the log reaches; forks and replay must start within it.
    pub history: Dur,
    pub snapshot_interval: Dur,
    pub snapshots_kept: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Retention {
            history: Dur::secs(7 * 86_400),
            snapshot_interval: Dur::secs(3600),
            snapshots_kept: 48,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Sql {
    pub max_size_per_actor: Size,
}

impl Default for Sql {
    fn default() -> Self {
        Sql {
            max_size_per_actor: Size(1 << 30),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ship {
    pub enabled: bool,
    pub url: Option<String>,
    pub endpoint: Option<String>,
    /// Retention ignores the ship hold below this much free disk: `"2x"` (of
    /// `[log] disk_reserve`) or a size.
    pub hold_release: DiskThreshold,
}

impl Default for Ship {
    fn default() -> Self {
        Ship {
            enabled: false,
            url: None,
            endpoint: None,
            hold_release: DiskThreshold::Times(2),
        }
    }
}

impl Ship {
    /// `hold_release` in bytes. A multiple counts the default reserve when
    /// the reserve is off ("0B"): the hold must give way there too, and a
    /// configuration from before the hold must still start.
    pub fn hold_release_bytes(&self, disk_reserve: u64) -> u64 {
        self.hold_release.bytes(match disk_reserve {
            0 => Log::default().disk_reserve.0,
            set => set,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Privacy {
    pub keystore_backup_retention: Dur,
    /// Where a request's subject comes from, such as `header:x-user-id`.
    pub subject_from: Option<String>,
}

impl Default for Privacy {
    fn default() -> Self {
        Privacy {
            keystore_backup_retention: Dur::secs(30 * 86_400),
            subject_from: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayMode {
    Isolated,
    Continuous,
    #[default]
    Both,
}

impl ReplayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayMode::Isolated => "isolated",
            ReplayMode::Continuous => "continuous",
            ReplayMode::Both => "both",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Replay {
    pub default_mode: ReplayMode,
    /// The share of root inputs isolated replay runs, stratified per route
    /// and actor type.
    pub sample: Percent,
}

impl Default for Replay {
    fn default() -> Self {
        Replay {
            default_mode: ReplayMode::Both,
            sample: Percent(100.0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Fork {
    pub live_allowlist: Vec<String>,
    /// How long a preview fork lives unless created with `--ttl` (M11).
    pub preview_ttl: Dur,
    /// What a preview's blob space holds, in bytes of blob files on disk
    /// (headers and frame overhead included): its uploads and what its
    /// turns write (M25 §6.4). Past it, an upload is 409 PREVIEW_FULL.
    /// "0B": no cap.
    pub preview_blob_bytes: Size,
}

impl Default for Fork {
    fn default() -> Self {
        Fork {
            live_allowlist: Vec::new(),
            preview_ttl: Dur::secs(24 * 3600),
            preview_blob_bytes: Size(256 << 20),
        }
    }
}

/// `[simulators]` (M12): server-wide simulator settings.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Simulators {
    /// `[simulators.model]`: off when absent (ADR 0015).
    pub model: Option<SimulatorModel>,
}

/// An OpenAI-compatible chat completions endpoint for the model simulator.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulatorModel {
    pub endpoint: String,
    pub model: String,
    /// The environment variable holding the API key; the key itself never
    /// appears in the file.
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "SimulatorModel::default_timeout")]
    pub timeout: Dur,
    #[serde(default = "SimulatorModel::default_max_examples")]
    pub max_examples: usize,
    /// Send recorded examples to the model even when privacy mode is or was
    /// on (state reads are not recorded, so personal data in an untagged
    /// request cannot be ruled out). Off by default.
    #[serde(default)]
    pub examples_under_privacy: bool,
}

impl SimulatorModel {
    fn default_timeout() -> Dur {
        Dur::secs(20)
    }

    fn default_max_examples() -> usize {
        5
    }

    /// The fork's model configuration; reads the key from `api_key_env`.
    pub fn resolve(&self) -> Result<kronik_fork::simulators::ModelConfig, String> {
        let api_key = match &self.api_key_env {
            None => None,
            Some(var) => Some(std::env::var(var).map_err(|_| {
                format!("[simulators.model] api_key_env = {var:?}: the variable is not set")
            })?),
        };
        Ok(kronik_fork::simulators::ModelConfig {
            endpoint: self.endpoint.clone(),
            model: self.model.clone(),
            api_key,
            timeout: self.timeout.0,
            max_examples: self.max_examples,
            examples_under_privacy: self.examples_under_privacy,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Promote {
    pub max_gap: Dur,
    pub catch_up_timeout: Dur,
}

impl Default for Promote {
    fn default() -> Self {
        Promote {
            max_gap: Dur::secs(2),
            catch_up_timeout: Dur::secs(300),
        }
    }
}

/// `[rebase]` (M13): the switch of a rollback via replay.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Rebase {
    /// The longest the switch holds new requests and turns.
    pub max_pause: Dur,
}

impl Default for Rebase {
    fn default() -> Self {
        Rebase {
            max_pause: Dur::secs(2),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    #[default]
    Auto,
    Systrap,
    Kvm,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Foreign {
    pub runsc_path: PathBuf,
    /// Pinned Firecracker, source-built kernel, static init and tool manifest.
    pub microvm_dir: PathBuf,
    pub platform: Platform,
    /// Runtime state of the sandboxes: runsc's root, network namespaces and
    /// bridge sockets (docs/design/m7-foreign.md §3). A tmpfs, so nothing
    /// survives a reboot.
    pub run_dir: PathBuf,
    /// Directories whose local OCI layouts (`oci-layout:<dir>`) a token
    /// with `operate` may add; any other directory needs `admin`, because
    /// the daemon reads it as root (docs/design/m7-foreign.md §4).
    pub layout_dirs: Vec<PathBuf>,
    /// The longest one image pull from a registry may take.
    pub pull_timeout: Dur,
    /// How long a sandbox or microVM may take to answer on its port after it
    /// starts (default 30 seconds). A database's first start, a microVM on a
    /// host without hardware virtualization of its own, can need more.
    pub start_timeout: Dur,
    /// Checkpoints kept per `fork_mode = "sandbox"` actor (M14).
    pub checkpoints_kept: usize,
}

impl Default for Foreign {
    fn default() -> Self {
        Foreign {
            runsc_path: "/usr/local/bin/runsc".into(),
            microvm_dir: "/usr/local/lib/kronik/microvm".into(),
            platform: Platform::Auto,
            run_dir: "/run/kronik".into(),
            layout_dirs: Vec::new(),
            pull_timeout: Dur::secs(600),
            start_timeout: Dur::secs(30),
            checkpoints_kept: 3,
        }
    }
}

/// `[audit]`: the audit export (docs/design/m28-otel.md §4, §6.1).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Audit {
    /// `file:///dir/`, `https://…` or `s3://bucket/prefix`; none: off.
    /// `KRONIK_AUDIT_SINK` overrides it ([`Audit::sink`]).
    pub sink: Option<String>,
    /// An S3-compatible server, as `[ship] endpoint` (s3:// only).
    pub endpoint: Option<String>,
    pub batch_records: usize,
    pub interval: Dur,
    /// A directory sink starts a new file at this size.
    pub file_max_bytes: Size,
    /// The environment variable holding a webhook's extra headers
    /// (`key=value,…`), so credentials stay out of this file.
    pub headers_env: Option<String>,
    /// Where a new export starts: the first retained record, or the
    /// applied LSN.
    pub from: AuditFrom,
    /// Retention ignores the hold once it is older ("0s": no cap).
    pub max_hold: Dur,
    /// Retention ignores the hold below this much free disk: `"2x"` (of
    /// `[log] disk_reserve`) or a size.
    pub hold_release: DiskThreshold,
}

impl Default for Audit {
    fn default() -> Self {
        Audit {
            sink: None,
            endpoint: None,
            batch_records: 500,
            interval: Dur::secs(1),
            file_max_bytes: Size(64 << 20),
            headers_env: None,
            from: AuditFrom::Start,
            max_hold: Dur::secs(0),
            hold_release: DiskThreshold::Times(2),
        }
    }
}

/// `[otel] actor_keys`: how actor keys leave the node in spans and audit
/// lines (m28-otel §3.5, ADR 0082).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKeys {
    /// `kh:` + 12 hex of a keyed hash: stable, not reversible.
    #[default]
    Hashed,
    Plain,
    /// Left out.
    #[serde(rename = "none")]
    Omit,
}

/// OpenTelemetry export (m28-otel §3, §6.1): spans of committed turns and
/// the metrics, over OTLP/HTTP protobuf. Off without an endpoint.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Otel {
    /// `http(s)://host:port` of a collector; `KRONIK_OTEL_ENDPOINT` and
    /// `--otel-endpoint` override it.
    pub endpoint: Option<String>,
    pub traces: bool,
    pub metrics: bool,
    pub service_name: String,
    pub actor_keys: ActorKeys,
    /// How long a batch smaller than `batch_spans` waits for more.
    pub interval: Dur,
    pub metrics_interval: Dur,
    /// At most this many log records per OTLP request.
    pub batch_spans: u64,
    /// The environment variable holding extra headers, `key=value,…`.
    pub headers_env: Option<String>,
}

impl Default for Otel {
    fn default() -> Self {
        Otel {
            endpoint: None,
            traces: true,
            metrics: true,
            service_name: "kronik".into(),
            actor_keys: ActorKeys::Hashed,
            interval: Dur::secs(5),
            metrics_interval: Dur::secs(60),
            batch_spans: 512,
            headers_env: None,
        }
    }
}

/// Environment override of `[audit] sink`.
pub const AUDIT_SINK_ENV: &str = "KRONIK_AUDIT_SINK";

impl Audit {
    /// The sink in force: `KRONIK_AUDIT_SINK`, else the file's; None
    /// (off) for an empty value or `"none"`.
    pub fn sink(&self) -> Option<String> {
        std::env::var(AUDIT_SINK_ENV)
            .ok()
            .or_else(|| self.sink.clone())
            .filter(|s| !s.is_empty() && s != "none")
    }

    /// The parsed sink in force, checked (§6.1).
    pub fn parsed_sink(&self) -> Result<Option<kronik_otel::sink::Sink>, String> {
        self.sink()
            .map(|s| kronik_otel::sink::Sink::parse(&s, self.endpoint.as_deref()))
            .transpose()
    }

    /// `hold_release` in bytes.
    pub fn hold_release_bytes(&self, disk_reserve: u64) -> u64 {
        self.hold_release.bytes(disk_reserve)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditFrom {
    Start,
    Now,
}

impl Otel {
    /// The endpoint without a trailing `/`, when one is set.
    pub fn endpoint(&self) -> Option<&str> {
        self.endpoint
            .as_deref()
            .map(|e| e.trim_end_matches('/'))
            .filter(|e| !e.is_empty())
    }

    /// An `http(s)://` endpoint with a host; plain HTTP leaves the host
    /// only to a loopback collector when headers (usually credentials) are
    /// sent (review L4).
    pub fn check(&self) -> Result<(), String> {
        if self.batch_spans == 0 {
            return Err("[otel] batch_spans must be at least 1".into());
        }
        if self.metrics_interval.0.is_zero() {
            return Err("[otel] metrics_interval must be more than zero".into());
        }
        let Some(endpoint) = self.endpoint() else {
            return Ok(());
        };
        // Errors show the scheme and host only: userinfo, path and query can
        // hold credentials, and the error reaches the log (review M9).
        let shown = kronik_otel::http::scheme_host(endpoint);
        let scheme = endpoint.split_once("://").map(|(s, _)| s);
        if !matches!(scheme, Some("http" | "https"))
            || kronik_otel::http::host(endpoint).is_none_or(str::is_empty)
        {
            return Err(format!(
                "[otel] endpoint {shown:?}: use http://host:port or https://host:port"
            ));
        }
        if scheme == Some("http")
            && self.headers_env.is_some()
            && !kronik_otel::http::is_loopback(endpoint)
        {
            return Err(format!(
                "[otel] endpoint {shown:?} is plain HTTP to a host that is not loopback, \
                 and headers_env sends headers (usually credentials) with every request; \
                 use https:// or a local collector"
            ));
        }
        Ok(())
    }
}

/// A duration written with a unit: `500ms`, `30s`, `60m`, `24h`, `7d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dur(pub Duration);

impl Dur {
    const fn secs(s: u64) -> Dur {
        Dur(Duration::from_secs(s))
    }
}

impl std::str::FromStr for Dur {
    type Err = String;

    fn from_str(s: &str) -> Result<Dur, String> {
        let (number, unit) = split_unit(s);
        let n: u64 = number.parse().map_err(|_| {
            format!("invalid duration {s:?}: use a whole number and a unit, as in \"30s\"")
        })?;
        let ms_per = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => {
                return Err(format!(
                    "invalid duration {s:?}: the unit must be ms, s, m, h or d"
                ));
            }
        };
        n.checked_mul(ms_per)
            .map(|ms| Dur(Duration::from_millis(ms)))
            .ok_or_else(|| format!("duration {s:?} is too long"))
    }
}

fn secret_settings<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SecretSettings, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, default)]
    struct Fields {
        backends:
            std::collections::BTreeMap<String, kronik_privacy::secret_backend::config::Definition>,
        refresh: Dur,
        max_stale: Dur,
        fetch_timeout: Dur,
    }
    impl Default for Fields {
        fn default() -> Self {
            let defaults = SecretSettings::default();
            Self {
                backends: defaults.backends,
                refresh: Dur(defaults.refresh),
                max_stale: Dur(defaults.max_stale),
                fetch_timeout: Dur(defaults.fetch_timeout),
            }
        }
    }
    let fields = Fields::deserialize(deserializer)?;
    Ok(SecretSettings {
        backends: fields.backends,
        refresh: fields.refresh.0,
        max_stale: fields.max_stale.0,
        fetch_timeout: fields.fetch_timeout.0,
    })
}

/// A size written with a binary unit: `512B`, `64KiB`, `64MiB`, `64Mi`,
/// `1GiB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size(pub u64);

impl Size {
    /// The bytes in one binary `unit`: `B`, or `Ki`, `Mi`, `Gi` or `Ti`
    /// with or without a trailing `B`. The CLI's sizes use it too.
    pub fn unit(unit: &str) -> Option<u64> {
        let shift = match unit {
            "B" => 0,
            "Ki" | "KiB" => 10,
            "Mi" | "MiB" => 20,
            "Gi" | "GiB" => 30,
            "Ti" | "TiB" => 40,
            _ => return None,
        };
        Some(1 << shift)
    }
}

impl std::str::FromStr for Size {
    type Err = String;

    fn from_str(s: &str) -> Result<Size, String> {
        let (number, unit) = split_unit(s);
        let n: u64 = number.parse().map_err(|_| {
            format!("invalid size {s:?}: use a whole number and a unit, as in \"64MiB\"")
        })?;
        let factor = Size::unit(unit).ok_or_else(|| {
            format!(
                "invalid size {s:?}: the unit must be B, KiB, MiB, GiB or TiB, or Ki, Mi, Gi or Ti"
            )
        })?;
        n.checked_mul(factor)
            .map(Size)
            .ok_or_else(|| format!("size {s:?} is too large"))
    }
}

/// A percentage above 0 and at most 100: `"10%"`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Percent(pub f64);

impl std::str::FromStr for Percent {
    type Err = String;

    fn from_str(s: &str) -> Result<Percent, String> {
        let p: f64 = s
            .strip_suffix('%')
            .and_then(|n| n.trim().parse().ok())
            .ok_or_else(|| format!("invalid percentage {s:?}: write it as \"10%\""))?;
        if p > 0.0 && p <= 100.0 {
            Ok(Percent(p))
        } else {
            Err(format!(
                "percentage {s:?} must be above 0% and at most 100%"
            ))
        }
    }
}

fn split_unit(s: &str) -> (&str, &str) {
    let s = s.trim();
    let at = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    (&s[..at], s[at..].trim_start())
}

/// Deserializes the `FromStr` types above from TOML strings.
macro_rules! from_string {
    ($($ty:ty),*) => {$(
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                s.parse().map_err(de::Error::custom)
            }
        }
    )*};
}

from_string!(Dur, Size, Percent, DiskThreshold, Rate);

/// A file that can't be used: where, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub path: PathBuf,
    /// 1-based, when the error has a place in the file.
    pub line: Option<usize>,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "{}:{line}: {}", self.path.display(), self.message),
            None => write!(f, "{}: {}", self.path.display(), self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Parses and checks a file's text; `path` only names it in errors.
    pub fn parse(text: &str, path: &Path) -> Result<Config, ConfigError> {
        let config: Config = toml::from_str(text).map_err(|e| ConfigError {
            path: path.to_owned(),
            line: e.span().map(|span| line_of(text, span.start)),
            message: e.message().to_owned(),
        })?;
        config.check().map_err(|message| ConfigError {
            path: path.to_owned(),
            line: None,
            message,
        })?;
        Ok(config)
    }

    /// Reads `path`, which must exist.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError {
            path: path.to_owned(),
            line: None,
            message: format!("cannot read the configuration: {e}"),
        })?;
        Config::parse(&text, path)
    }

    /// The configuration `kronik serve` starts with: `explicit` (which must
    /// exist), else [`DEFAULT_PATH`] if it exists, else the defaults. Also
    /// returns the file it read.
    pub fn find(explicit: Option<&Path>) -> Result<(Config, Option<PathBuf>), ConfigError> {
        let path = match explicit {
            Some(path) => path.to_owned(),
            None if Path::new(DEFAULT_PATH).exists() => PathBuf::from(DEFAULT_PATH),
            None => return Ok((Config::default(), None)),
        };
        Config::load(&path).map(|config| (config, Some(path)))
    }

    /// Requirements across keys that the types can't express.
    pub(crate) fn check(&self) -> Result<(), String> {
        self.keys.check()?;
        self.secrets.check()?;
        if let Some(fleet) = &self.fleet {
            let canonical = kronik_fleet::enrollment::canonical_controller_url(&fleet.url)
                .map_err(|error| error.to_string())?;
            if canonical != fleet.url {
                return Err(
                    "[fleet] url must be a canonical HTTPS origin without a trailing slash".into(),
                );
            }
            if !fleet.ca_file.is_absolute() {
                return Err("[fleet] ca_file must be an absolute protected file path".into());
            }
            let valid = |value: &str| {
                !value.is_empty()
                    && value.len() <= 256
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
            };
            if !valid(&fleet.installation)
                || fleet.node.as_deref().is_some_and(|value| !valid(value))
                || fleet.cluster.as_deref().is_some_and(|value| !valid(value))
            {
                return Err(
                    "[fleet] installation/node/cluster must be nonempty identifiers".into(),
                );
            }
            if fleet.scopes.is_empty() {
                return Err(
                    "[fleet] scopes must explicitly allow at least one ordinary API scope".into(),
                );
            }
            kronik_api::tokens::parse_scopes(&fleet.scopes).map_err(|error| error.message)?;
        }
        if self.events.webhook.len() > 64 {
            return Err("[events] permits at most 64 configured webhooks".into());
        }
        let mut webhook_names = std::collections::BTreeSet::new();
        for hook in &self.events.webhook {
            kronik_fleet::webhook::validate_url(&hook.url)
                .map_err(|_| "[events.webhook] url must be HTTPS or loopback HTTP without credentials or fragment".to_owned())?;
            if !kronik_api::tokens::valid_name(&hook.name)
                || !webhook_names.insert(hook.name.as_str())
                || hook.secret.trim().is_empty()
                || hook.version == 0
            {
                return Err("[events.webhook] needs a unique token-style name and explicit immutable secret/version".into());
            }
        }
        if let Some(oidc) = &self.oidc {
            oidc.check().map_err(|error| error.message)?;
            if self.tls.mode == TlsMode::Off {
                return Err(
                    "[oidc] requires [tls] mode = \"files\" or \"acme\" on the admin listener"
                        .into(),
                );
            }
        }
        if !self.server.admin_listen.ip().is_loopback() && self.tls.mode == TlsMode::Off {
            return Err("a non-loopback admin listener requires TLS".into());
        }
        match self.tls.mode {
            TlsMode::Acme if self.tls.domains.is_empty() => {
                return Err(
                    "[tls] mode = \"acme\" needs domains, the names to get a certificate for"
                        .into(),
                );
            }
            TlsMode::Acme if self.tls.acme_email.as_deref().unwrap_or("").is_empty() => {
                return Err(
                    "[tls] mode = \"acme\" needs acme_email, where the CA sends expiry notices"
                        .into(),
                );
            }
            TlsMode::Files if self.tls.cert_file.is_none() || self.tls.key_file.is_none() => {
                return Err("[tls] mode = \"files\" needs cert_file and key_file (PEM)".into());
            }
            _ => {}
        }
        if let Some(domain) = &self.gateway.preview_domain {
            let label = |l: &str| {
                (1..=63).contains(&l.len())
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            };
            // An all-digit TLD is an IP address. 237: `_acme-challenge.` (16)
            // plus the domain must fit in DNS's 253.
            let tld_digits = domain
                .rsplit('.')
                .next()
                .is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit()));
            if !domain.contains('.')
                || domain.len() > 237
                || tld_digits
                || !domain.split('.').all(label)
            {
                return Err(format!(
                    "[gateway] preview_domain = {domain:?}: use a lowercase domain such as \
                     \"preview.example.com\", without a scheme, port or leading dot \
                     (labels of 1-63 letters, digits or inner hyphens, at most 237 characters)"
                ));
            }
        }
        if self.tls.dns01_hook.is_some() {
            if self.tls.mode != TlsMode::Acme {
                return Err(
                    "[tls] dns01_hook needs mode = \"acme\": the wildcard certificate \
                     for preview_domain comes from the ACME CA"
                        .into(),
                );
            }
            let domain = self.gateway.preview_domain.as_deref().unwrap_or("");
            if domain.is_empty() {
                return Err(
                    "[tls] dns01_hook needs [gateway] preview_domain, the domain \
                     whose wildcard certificate (*.<domain>) it publishes challenges for"
                        .into(),
                );
            }
        }
        if let Some(domain) = &self.gateway.preview_domain {
            // Previews answer only at <id>.<domain> then (P-F1), and with
            // ACME only DNS-01 gets the *.<domain> certificate (P-F5).
            if self.tls.mode == TlsMode::Acme && self.tls.dns01_hook.is_none() {
                return Err(format!(
                    "[gateway] preview_domain = {domain:?} with [tls] mode = \"acme\" needs \
                     [tls] dns01_hook: previews answer only at <id>.{domain}, and without the \
                     hook there is no *.{domain} certificate; set dns01_hook, or remove \
                     preview_domain to serve previews under /__preview/<id>/"
                ));
            }
            // The gateway's own names must not fall under it (P-F6).
            let suffix = format!(".{domain}");
            if let Some(name) = self.tls.domains.iter().find(|d| {
                let d = d.to_ascii_lowercase();
                d == *domain || d.ends_with(&suffix)
            }) {
                return Err(format!(
                    "[gateway] preview_domain = {domain:?} covers the gateway's own name \
                     {name:?} ([tls] domains): its requests would go to previews; use a \
                     domain of its own, best a separate registrable domain such as \
                     \"example-preview.com\""
                ));
            }
        }
        if self.ship.enabled && self.ship.url.as_deref().unwrap_or("").is_empty() {
            return Err("[ship] enabled = true needs url, such as \"s3://bucket/kronik\"".into());
        }
        self.connections.check()?;
        if HeaderName::from_bytes(self.gateway.idempotency_header.as_bytes()).is_err() {
            return Err(
                "BAD_REQUEST: [gateway] idempotency_header must be a valid HTTP header name, \
                 such as \"Idempotency-Key\", without spaces or a colon"
                    .into(),
            );
        }
        if let Some(e) = self
            .gateway
            .trusted_proxies
            .iter()
            .find_map(|p| kronik_gateway::IpNet::parse(p).err())
        {
            return Err(format!("[gateway] trusted_proxies: {e}"));
        }
        if self
            .gateway
            .websocket_origins
            .iter()
            .any(|value| !kronik_gateway::valid_websocket_origin(value))
        {
            return Err(
                "[gateway] websocket_origins: use full HTTP or HTTPS origins without a path, \
                 such as \"https://app.example\", or \"*\" for any origin"
                    .into(),
            );
        }
        if let Some(from) = &self.privacy.subject_from {
            if SubjectFrom::parse(from).is_none() {
                return Err(format!(
                    "[privacy] subject_from = {from:?}: use \"header:<name>\" or \"jwt:sub\""
                ));
            }
            // An empty list used to mean every peer is a proxy. The
            // idempotency hash then treats that client-chosen subject as the
            // only requester identity, so a forged subject replays the saved
            // response. Require a proxy instead.
            if self.gateway.trusted_proxies.is_empty() {
                return Err(
                    "[privacy] subject_from needs a non-empty [gateway] trusted_proxies: an empty \
                     list would let any client choose the subject and replay that subject's saved \
                     response. List the authenticating proxy's address (as it connects), or unset \
                     subject_from."
                        .into(),
                );
            }
        }
        if let Some(d) = self.foreign.layout_dirs.iter().find(|d| !d.is_absolute()) {
            return Err(format!(
                "[foreign] layout_dirs: {} is not an absolute directory",
                d.display()
            ));
        }
        if !self.foreign.microvm_dir.is_absolute() {
            return Err("[foreign] microvm_dir must be an absolute directory".into());
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(3600))
            .contains(&self.foreign.start_timeout.0)
        {
            return Err(
                "[foreign] start_timeout must be between 1s and 1h, such as \"30s\"".into(),
            );
        }
        if self.gateway.upload_min_rate.0 > 0 && self.gateway.upload_rate_window.0.is_zero() {
            return Err(
                "[gateway] upload_rate_window must be more than zero while upload_min_rate is set, \
                 such as \"30s\""
                    .into(),
            );
        }
        if self.retention.snapshot_interval.0.is_zero() {
            return Err(
                "[retention] snapshot_interval must be more than zero, such as \"60m\"".into(),
            );
        }
        if self.blobs.lease_ttl.0.is_zero() {
            return Err("[blobs] lease_ttl must be more than zero, such as \"5m\"".into());
        }
        if self.fork.preview_ttl.0.is_zero() {
            return Err("[fork] preview_ttl must be more than zero, such as \"24h\"".into());
        }
        if let Some(m) = &self.simulators.model
            && kronik_effects::http::parse_url(&m.endpoint).is_err()
        {
            return Err(format!(
                "[simulators.model] endpoint = {:?} is not an http(s) URL",
                m.endpoint
            ));
        }
        if matches!(
            self.audit.parsed_sink()?,
            Some(kronik_otel::sink::Sink::File(_))
        ) && !(1..=kronik_otel::sink::MAX_FILE_BYTES).contains(&self.audit.file_max_bytes.0)
        {
            return Err(
                "[audit] file_max_bytes must be between 1B and 1GiB; use a threshold in that range"
                    .into(),
            );
        }
        if self.audit.endpoint.is_some() && self.audit.sink().is_none() {
            return Err("[audit] endpoint is for an s3:// sink only".into());
        }
        if self.audit.batch_records == 0 {
            return Err("[audit] batch_records must be at least 1".into());
        }
        // A segment rolls once either limit is met, so 0 would roll one per
        // commit batch (#1397); the size's bytes must fit in a u64.
        if !(1..=u64::MAX >> 20).contains(&self.log.segment_max_mb) {
            return Err(format!(
                "[log] segment_max_mb must be between 1 and {}, such as 64",
                u64::MAX >> 20
            ));
        }
        if self.log.segment_max_age_s == 0 {
            return Err("[log] segment_max_age_s must be at least 1, such as 60".into());
        }
        self.check_audit_hold()?;
        self.check_ship_hold()?;
        self.otel.check()?;
        self.api_listen()?;
        Ok(())
    }

    /// An audit sink's hold must be able to give way (perf review R3): with
    /// `hold_release` at or below `[log] disk_reserve` (`"0B"` with `"2x"`,
    /// `"1x"`) and no `max_hold`, a sink that stays down keeps the log
    /// until the reserve refuses work, or the disk fills. Checked again
    /// after the flags, which can change the reserve.
    pub fn check_audit_hold(&self) -> Result<(), String> {
        let reserve = self.log.disk_reserve.0;
        let release = self.audit.hold_release_bytes(reserve);
        if self.audit.sink().is_some() && self.audit.max_hold.0.is_zero() && release <= reserve {
            return Err(format!(
                "[audit] hold_release ({release} bytes) must be above [log] disk_reserve \
                 ({reserve} bytes), or max_hold set: otherwise a sink that stays down holds \
                 the log until the disk reserve refuses work"
            ));
        }
        Ok(())
    }

    /// The shipper's hold must be able to give way, as an audit sink's
    /// ([`Config::check_audit_hold`]).
    pub fn check_ship_hold(&self) -> Result<(), String> {
        let reserve = self.log.disk_reserve.0;
        let release = self.ship.hold_release_bytes(reserve);
        if self.ship.enabled && release <= reserve {
            return Err(format!(
                "[ship] hold_release ({release} bytes) must be above [log] disk_reserve \
                 ({reserve} bytes): otherwise a bucket that stays out of reach holds the log \
                 until the disk reserve refuses work"
            ));
        }
        Ok(())
    }

    /// `server.api_listen`. Without TLS it must be a loopback address, so
    /// that bearer tokens never cross a network in the clear; with TLS the
    /// API uses the gateway's certificate.
    pub fn api_listen(&self) -> Result<Option<SocketAddr>, String> {
        match self.server.api_listen {
            Some(addr) if !addr.ip().is_loopback() && self.tls.mode == TlsMode::Off => {
                Err(format!(
                    "server.api_listen = \"{addr}\" is not a loopback address and [tls] is off: \
                     bearer tokens would cross the network in the clear; turn TLS on or listen \
                     on 127.0.0.1"
                ))
            }
            other => Ok(other),
        }
    }

    /// The gateway's address: `server.http_listen`, else `0.0.0.0:443` with
    /// TLS and `127.0.0.1:8080` without.
    pub fn http_listen(&self) -> SocketAddr {
        self.server.http_listen.unwrap_or(match self.tls.mode {
            TlsMode::Off => SocketAddr::from(([127, 0, 0, 1], 8080)),
            TlsMode::Files | TlsMode::Acme => SocketAddr::from(([0, 0, 0, 0], 443)),
        })
    }

    fn client_addr(mut addr: SocketAddr) -> SocketAddr {
        if addr.ip().is_unspecified() {
            addr.set_ip(match addr {
                SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
                SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
            });
        }
        addr
    }

    pub fn gateway_url(&self, bound: SocketAddr) -> Option<String> {
        if self.tls.mode == TlsMode::Off {
            return Some(format!("http://{}", Self::client_addr(bound)));
        }
        rustls::pki_types::DnsName::try_from(self.tls.domains.first()?.as_str()).ok()?;
        Some(format!("https://{}", self.public_host(bound)))
    }

    /// The gateway's public host and port for preview URLs under the path
    /// prefix (P-F5): the first `[tls] domains` name, else the bound
    /// address with an unspecified IP (`0.0.0.0`, `::`) as loopback; the
    /// port is left out when it is the scheme's default.
    pub fn public_host(&self, bound: SocketAddr) -> String {
        let addr = Self::client_addr(bound);
        let host = match (self.tls.domains.first(), addr) {
            (Some(name), _) => name.clone(),
            (None, SocketAddr::V6(a)) => format!("[{}]", a.ip()),
            (None, SocketAddr::V4(a)) => a.ip().to_string(),
        };
        let default_port = if self.tls.mode == TlsMode::Off {
            80
        } else {
            443
        };
        if addr.port() == default_port {
            host
        } else {
            format!("{host}:{}", addr.port())
        }
    }

    /// Where HTTP root inputs get their subject; checked by [`Config::check`].
    pub fn subject_from(&self) -> Option<SubjectFrom> {
        self.privacy
            .subject_from
            .as_deref()
            .and_then(SubjectFrom::parse)
    }

    /// Where the gateway's certificate comes from; `None` without TLS. The
    /// ACME cache is `<data_dir>/tls/acme`. With `dns01_hook`, ACME also
    /// gets `*.<preview_domain>`; the hook gets two minutes per call.
    pub fn certificates(&self) -> Option<kronik_gateway::tls::Certificates> {
        use kronik_gateway::tls::{Acme, Certificates, ExecHook, Wildcard};
        match self.tls.mode {
            TlsMode::Off => None,
            TlsMode::Files => Some(Certificates::Files {
                cert: self.tls.cert_file.clone().unwrap_or_default(),
                key: self.tls.key_file.clone().unwrap_or_default(),
            }),
            TlsMode::Acme => Some(Certificates::Acme(Acme {
                domains: self.tls.domains.clone(),
                email: self.tls.acme_email.clone().unwrap_or_default(),
                directory: self.tls.acme_directory.clone(),
                cache_dir: self.server.data_dir.join("tls/acme"),
                ca_file: self.tls.acme_ca_file.clone(),
                wildcard: self.tls.dns01_hook.clone().and_then(|program| {
                    Some(Wildcard {
                        domain: self.gateway.preview_domain.clone()?,
                        dns01: ExecHook {
                            program,
                            timeout: Duration::from_secs(120),
                        },
                        propagation: self.tls.dns01_propagation.0,
                    })
                }),
            })),
        }
    }
}

/// `kronik serve` flags (and their environment variables), which override
/// the file.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    pub data_dir: Option<PathBuf>,
    pub api_socket: Option<PathBuf>,
    pub http_listen: Option<SocketAddr>,
    pub admin_listen: Option<SocketAddr>,
    pub api_listen: Option<SocketAddr>,
    pub gateway_timeout: Option<Duration>,
    pub master_key_file: Option<PathBuf>,
    pub disk_reserve: Option<Size>,
    pub otel_endpoint: Option<String>,
}

impl Config {
    /// The file's values with every given override in their place.
    pub fn with(mut self, o: Overrides) -> Config {
        if let Some(v) = o.data_dir {
            self.server.data_dir = v;
        }
        if let Some(v) = o.api_socket {
            self.server.api_socket = v;
        }
        if let Some(v) = o.http_listen {
            self.server.http_listen = Some(v);
        }
        if let Some(v) = o.admin_listen {
            self.server.admin_listen = v;
        }
        if let Some(v) = o.api_listen {
            self.server.api_listen = Some(v);
        }
        if let Some(v) = o.gateway_timeout {
            self.gateway.timeout = Dur(v);
        }
        if let Some(v) = o.master_key_file {
            self.keys.master_key_file = Some(v);
        }
        if let Some(v) = o.disk_reserve {
            self.log.disk_reserve = v;
        }
        if let Some(v) = o.otel_endpoint {
            self.otel.endpoint = Some(v);
        }
        self
    }
}

/// The API socket a client command uses: `given` (`--socket`), else
/// `$KRONIK_API_SOCKET`, else `server.api_socket` from [`CLIENT_CONFIG`].
pub fn client_api_socket(given: Option<PathBuf>) -> Result<PathBuf, &'static ConfigError> {
    if let Some(socket) = given.or_else(|| std::env::var_os("KRONIK_API_SOCKET").map(PathBuf::from))
    {
        return Ok(socket);
    }
    CLIENT_CONFIG
        .as_ref()
        .map(|config| config.server.api_socket.clone())
}

/// One snapshot for the command's socket and replay defaults, even if the
/// file is replaced while `propose` reads the components.
pub static CLIENT_CONFIG: LazyLock<Result<Config, ConfigError>> = LazyLock::new(|| {
    let path = std::env::var_os("KRONIK_CONFIG");
    Config::find(path.as_deref().map(Path::new)).map(|(config, _)| config)
});

fn line_of(text: &str, offset: usize) -> usize {
    text.get(..offset).unwrap_or(text).matches('\n').count() + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("kronik.toml"))
    }

    #[test]
    fn a_foreign_actor_has_thirty_seconds_to_answer_unless_the_file_says_otherwise() {
        assert_eq!(
            parse("").unwrap().foreign.start_timeout.0,
            Duration::from_secs(30)
        );
        let long = parse("[foreign]\nstart_timeout = \"5m\"\n").unwrap();
        assert_eq!(long.foreign.start_timeout.0, Duration::from_secs(300));
        for bad in ["0s", "500ms", "2h"] {
            let error = parse(&format!("[foreign]\nstart_timeout = \"{bad}\"\n"))
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(error.contains("start_timeout"), "{bad}: {error}");
        }
        let error = parse("[foreign]\nstart_timeout = \"-1s\"\n").err().unwrap();
        assert!(error.to_string().contains("invalid duration"), "{error}");
    }

    /// The operator configuration file documented in the build brief,
    /// "Operator configuration and policy".
    /// `[connections]` (M24 §5.11): the defaults, every key, and refused
    /// values.
    #[test]
    fn connections_section() {
        let c = parse("").unwrap();
        assert_eq!(c.connections, Connections::default());
        assert_eq!(c.connections.inbound_rate, Rate(50));
        let c = parse(
            "[connections]\nmax_open = 10\nmax_per_actor = 5\nmax_per_client = 2\n\
             max_frame_bytes = 1024\ninflight_frames = 4\ninbound_rate = \"10/s\"\n\
             outbound_queue_bytes = 4096\nping_interval = \"10s\"\nping_timeout = \"5s\"\n\
             sse_heartbeat = \"1s\"\nclose_timeout = \"2s\"\nshutdown_grace = \"1s\"\n",
        )
        .unwrap();
        let hub = c.connections.hub(7);
        assert_eq!(
            (hub.max_open, hub.max_per_actor, hub.max_per_client),
            (7, 5, 2)
        );
        assert_eq!((hub.inbound_rate, hub.inflight_frames), (10, 4));
        assert_eq!(hub.ping_timeout, Duration::from_secs(5));
        for bad in [
            "max_open = 0",
            "inflight_frames = 0",
            "inbound_rate = \"50\"",
            "inbound_rate = \"0/s\"",
            "ping_timeout = \"0s\"",
            "unknown = 1",
        ] {
            assert!(parse(&format!("[connections]\n{bad}\n")).is_err(), "{bad}");
        }
    }

    const DOCUMENTED_CONFIG: &str = r#"[server]
data_dir = "/var/lib/kronik"
api_socket = "/run/kronik/api.sock"
http_listen = "0.0.0.0:443"
admin_listen = "127.0.0.1:9464"      # /metrics and /healthz

[tls]
mode = "acme"                         # acme, files or off
domains = ["app.example.com"]
acme_email = "ops@example.com"

[gateway]
timeout = "30s"
idempotency_header = "Idempotency-Key"
idempotency_ttl = "24h"

[log]
group_commit_ms = 2
segment_max_mb = 64
segment_max_age_s = 60

[retention]
history = "7d"                        # also bounds kv_versions
snapshot_interval = "60m"
snapshots_kept = 48

[sql]
max_size_per_actor = "1GiB"

[ship]
enabled = false
url = "s3://bucket/kronik"
endpoint = "https://s3.example.com"

[keys]
master_key_file = "/etc/kronik/master.key"   # secret store and privacy keystore

[privacy]
keystore_backup_retention = "30d"
# subject_from = "header:x-user-id"  # needs a non-empty [gateway] trusted_proxies

[replay]
default_mode = "both"                 # isolated, continuous or both
sample = "100%"                       # isolated mode, stratified per route and actor type

[fork]
live_allowlist = []

[promote]
max_gap = "2s"
catch_up_timeout = "5m"

[foreign]
runsc_path = "/usr/local/bin/runsc"
platform = "auto"                     # auto, systrap or kvm
start_timeout = "30s"                 # how long a started sandbox may take to answer

[blobs]
disk_reserve = "2x"                   # a multiple of [log] disk_reserve, or a size
lease_ttl = "5m"
gc_interval = "1h"
"#;

    #[test]
    fn the_documented_config_parses_to_its_values() {
        let config = parse(DOCUMENTED_CONFIG).unwrap();
        assert_eq!(config.server.data_dir, PathBuf::from("/var/lib/kronik"));
        assert_eq!(config.http_listen(), "0.0.0.0:443".parse().unwrap());
        assert_eq!(
            config.server.admin_listen,
            "127.0.0.1:9464".parse().unwrap()
        );
        assert_eq!(config.tls.mode, TlsMode::Acme);
        assert_eq!(config.tls.domains, ["app.example.com"]);
        assert_eq!(config.gateway.timeout, Dur::secs(30));
        assert_eq!(config.gateway.idempotency_ttl, Dur::secs(86_400));
        assert_eq!(config.retention.history, Dur::secs(7 * 86_400));
        assert_eq!(config.sql.max_size_per_actor, Size(1 << 30));
        assert_eq!(
            config.keys.key_path(&config.server.data_dir),
            PathBuf::from("/etc/kronik/master.key")
        );
        assert_eq!(config.privacy.subject_from.as_deref(), None);
        assert_eq!(config.replay.sample, Percent(100.0));
        assert_eq!(config.promote.catch_up_timeout, Dur::secs(300));
        assert_eq!(config.foreign.platform, Platform::Auto);
        // The documented file carries the default, so the round trip holds.
        assert_eq!(config.foreign.start_timeout.0, Duration::from_secs(30));
    }

    /// `[blobs]` has no switch (M26 B20): the reserve follows the log's,
    /// and the development's `enabled` is an unknown key.
    #[test]
    fn blobs_have_no_switch_and_their_reserve_follows_the_log() {
        let empty = parse("").unwrap();
        assert_eq!(empty.blobs.disk_reserve_bytes(512 << 20), 1 << 30);
        assert_eq!(empty.blobs.lease_ttl, Dur::secs(300));
        assert_eq!(empty.blobs.gc_interval, Dur::secs(3600));
        let set = parse("[blobs]\ndisk_reserve = \"3x\"\nlease_ttl = \"1m\"\n").unwrap();
        assert_eq!(set.blobs.disk_reserve_bytes(100), 300);
        assert_eq!(set.blobs.lease_ttl, Dur::secs(60));
        let sized = parse("[blobs]\ndisk_reserve = \"2GiB\"\n").unwrap();
        assert_eq!(sized.blobs.disk_reserve_bytes(1), 2 << 30);
        let bad = parse("[blobs]\ndisk_reserve = \"zx\"\n").unwrap_err();
        assert!(
            bad.message.contains(
                "invalid \"zx\": use a multiple of [log] disk_reserve such as \"2x\", or a size"
            ),
            "{bad}"
        );
        assert!(parse("[blobs]\nunknown = 1\n").is_err());
        assert!(parse("[blobs]\nenabled = true\n").is_err());
    }

    #[test]
    fn snapshot_interval_must_be_positive() {
        for interval in ["0s", "0ms"] {
            let message = refusal(&format!(
                "[retention]\nsnapshot_interval = \"{interval}\"\n"
            ));
            assert!(
                message.contains("[retention] snapshot_interval"),
                "{message}"
            );
        }
        let config = parse("[retention]\nsnapshot_interval = \"1ms\"\n").unwrap();
        assert_eq!(
            config.retention.snapshot_interval.0,
            Duration::from_millis(1)
        );
    }

    #[test]
    fn blob_lease_ttl_must_be_positive_but_gc_interval_can_be_zero() {
        for ttl in ["0s", "0ms"] {
            let error = parse(&format!("[blobs]\nlease_ttl = \"{ttl}\"\n")).unwrap_err();
            assert!(error.message.contains("[blobs] lease_ttl"), "{error}");
        }
        let config = parse("[blobs]\nlease_ttl = \"1ms\"\ngc_interval = \"0s\"\n").unwrap();
        assert_eq!(config.blobs.lease_ttl.0, Duration::from_millis(1));
        assert_eq!(config.blobs.gc_interval.0, Duration::ZERO);
    }

    #[test]
    fn omitted_keys_take_the_documented_defaults() {
        let brief = parse(DOCUMENTED_CONFIG).unwrap();
        let empty = parse("").unwrap();
        assert_eq!(empty, Config::default());
        assert_eq!(empty.gateway, brief.gateway);
        assert_eq!(empty.log, brief.log);
        assert_eq!(empty.retention, brief.retention);
        assert_eq!(empty.sql, brief.sql);
        assert_eq!(empty.replay, brief.replay);
        assert_eq!(empty.fork, brief.fork);
        assert_eq!(empty.promote, brief.promote);
        assert_eq!(empty.foreign, brief.foreign);
        assert_eq!(empty.blobs, brief.blobs);
        assert_eq!(empty.server.admin_listen, brief.server.admin_listen);
        // Values for one installation are empty, and nothing points at a
        // system port or path without TLS.
        assert_eq!(empty.tls.mode, TlsMode::Off);
        assert_eq!(empty.http_listen(), "127.0.0.1:8080".parse().unwrap());
        assert_eq!(
            empty.keys.key_path(&empty.server.data_dir),
            PathBuf::from("/var/lib/kronik/keys/master.key")
        );
        assert!(!empty.ship.enabled);
    }

    #[test]
    fn idempotency_header_must_be_an_http_header_name() {
        for name in [
            "",
            " Idempotency-Key",
            "Idempotency-Key ",
            "Idempotency-Key:",
            "Idempotency Key",
            "Idempotency-Kéy",
        ] {
            let text = format!("[gateway]\nidempotency_header = \"{name}\"\n");
            let shown = parse(&text).unwrap_err().to_string();
            assert!(shown.contains("BAD_REQUEST"), "{name:?}: {shown}");
            assert!(
                shown.contains("[gateway] idempotency_header"),
                "{name:?}: {shown}"
            );
            assert!(shown.contains("kronik.toml"), "{name:?}: {shown}");
        }
        let config = parse("[gateway]\nidempotency_header = \"X-Idem\"\n").unwrap();
        assert_eq!(config.gateway.idempotency_header, "X-Idem");
    }

    #[test]
    fn the_upload_too_slow_hint_disables_the_rate_check() {
        let hint = kronik_core::error::ErrorCode::UploadTooSlow.hint();
        let setting = hint.split('`').find(|s| s.contains('=')).unwrap();
        let config = parse(&format!("[gateway]\n{setting}")).unwrap();
        assert_eq!(config.gateway.upload_min_rate, Size(0));
    }

    #[test]
    fn trusted_proxies_are_addresses_or_cidr_blocks() {
        let c = parse("[gateway]\ntrusted_proxies = [\"127.0.0.1\", \"10.0.0.0/8\", \"::1\"]\n")
            .unwrap();
        assert_eq!(c.gateway.trusted_proxies.len(), 3);
        let e = parse("[gateway]\ntrusted_proxies = [\"10.0.0.0/33\"]\n").unwrap_err();
        assert!(e.to_string().contains("trusted_proxies"), "{e}");
    }

    #[test]
    fn websocket_origins_are_full_origins_or_a_wildcard() {
        for value in ["https://app.example", "http://[::1]:8080", "*"] {
            let config = parse(&format!("[gateway]\nwebsocket_origins = [{value:?}]")).unwrap();
            assert_eq!(config.gateway.websocket_origins, [value]);
        }
        for value in [
            "null",
            "app.example",
            "https://*.example",
            "https://app.example/",
            "https://user@app.example",
            "https://app.example:65536",
            "https://app.example?query",
            "https://app.example#fragment",
        ] {
            let text =
                format!("[gateway]\nwebsocket_origins = [\"https://ok.example\", {value:?}]");
            let e = parse(&text).unwrap_err();
            assert!(e.message.contains("[gateway] websocket_origins"), "{e}");
        }
    }

    #[test]
    fn subject_from_needs_a_non_empty_trusted_proxy_list() {
        for text in [
            "[privacy]\nsubject_from = \"header:x-user-id\"\n",
            "[privacy]\nsubject_from = \"jwt:sub\"\n[gateway]\ntrusted_proxies = []\n",
        ] {
            let e = parse(text).unwrap_err();
            assert!(e.message.contains("trusted_proxies"), "{text}: {e}");
        }
        let c = parse(
            "[privacy]\nsubject_from = \"header:x-user-id\"\n[gateway]\ntrusted_proxies = [\"10.0.0.0/8\"]\n",
        )
        .unwrap();
        assert_eq!(c.privacy.subject_from.as_deref(), Some("header:x-user-id"));
        assert_eq!(c.gateway.trusted_proxies, ["10.0.0.0/8"]);
    }

    #[test]
    fn preview_keys_parse_and_bad_values_are_errors() {
        let c = parse(
            "[gateway]\npreview_domain = \"preview.example.com\"\n[fork]\npreview_ttl = \"2h\"\n",
        )
        .unwrap();
        assert_eq!(
            c.gateway.preview_domain.as_deref(),
            Some("preview.example.com")
        );
        assert_eq!(c.fork.preview_ttl, Dur::secs(7200));
        assert_eq!(Config::default().fork.preview_ttl, Dur::secs(86_400));
        let long_label = format!("{}.example.com", "a".repeat(64));
        let long_name = format!("{}example.com", "abcdefghi.".repeat(23));
        for bad in [
            "https://p.example.com",
            ".p.example.com",
            "localhost",
            "P.example.com",
            "-p.example.com",
            "p-.example.com",
            "10.0.0.1",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            let e = parse(&format!("[gateway]\npreview_domain = {bad:?}\n")).unwrap_err();
            assert!(e.to_string().contains("preview_domain"), "{bad}: {e}");
        }
        let max_label = format!("{}.example.com", "a".repeat(63));
        for good in [
            "p-1.example.com",
            "xn--bcher-kva.example",
            max_label.as_str(),
        ] {
            parse(&format!("[gateway]\npreview_domain = {good:?}\n")).unwrap();
        }
        let e = parse("[fork]\npreview_ttl = \"0s\"\n").unwrap_err();
        assert!(e.to_string().contains("preview_ttl"), "{e}");
    }

    #[test]
    fn unknown_keys_are_errors_with_their_line() {
        let e = parse("[server]\ndata_dir = \"/d\"\nhttp_lisen = \"0.0.0.0:80\"\n").unwrap_err();
        assert_eq!(e.line, Some(3), "{e}");
        assert!(e.message.contains("unknown field `http_lisen`"), "{e}");
        assert!(e.to_string().starts_with("kronik.toml:3: "), "{e}");
        let e = parse("\n[telemetry]\nenabled = true\n").unwrap_err();
        assert_eq!(e.line, Some(2), "{e}");
        assert!(e.message.contains("unknown field `telemetry`"), "{e}");
    }

    #[test]
    fn durations_sizes_and_percentages_need_units() {
        assert_eq!("30s".parse(), Ok(Dur::secs(30)));
        assert_eq!("500ms".parse(), Ok(Dur(Duration::from_millis(500))));
        assert_eq!("60m".parse(), Ok(Dur::secs(3600)));
        assert_eq!("7d".parse(), Ok(Dur::secs(604_800)));
        assert_eq!("64MiB".parse(), Ok(Size(64 << 20)));
        assert_eq!("1GiB".parse(), Ok(Size(1 << 30)));
        assert_eq!("512Mi".parse(), Ok(Size(512 << 20)));
        assert_eq!("0B".parse(), Ok(Size(0)));
        assert_eq!("10%".parse(), Ok(Percent(10.0)));
        for bad in ["30", "30 sec", "1.5h", "-1s", "s"] {
            assert!(bad.parse::<Dur>().is_err(), "{bad}");
        }
        for bad in ["64", "64MB", "1G", "GiB"] {
            assert!(bad.parse::<Size>().is_err(), "{bad}");
        }
        for bad in ["0%", "101%", "50", "x%"] {
            assert!(bad.parse::<Percent>().is_err(), "{bad}");
        }
        let e = parse("[gateway]\ntimeout = \"30\"\n").unwrap_err();
        assert_eq!(e.line, Some(2), "{e}");
        assert!(e.message.contains("the unit must be"), "{e}");
    }

    #[test]
    fn keys_that_need_each_other_are_checked() {
        let cases = [
            ("[tls]\nmode = \"acme\"\n", "needs domains"),
            (
                "[tls]\nmode = \"acme\"\ndomains = [\"a.example\"]\n",
                "needs acme_email",
            ),
            (
                "[tls]\nmode = \"files\"\ncert_file = \"/c.pem\"\n",
                "needs cert_file and key_file",
            ),
            ("[ship]\nenabled = true\n", "needs url"),
            (
                "[privacy]\nsubject_from = \"cookie:id\"\n",
                "\"header:<name>\" or \"jwt:sub\"",
            ),
            ("[tls]\nmode = \"ftp\"\n", "unknown variant `ftp`"),
            (
                "[gateway]\npreview_domain = \"p.example\"\n[tls]\ndns01_hook = \"/h\"\n",
                "dns01_hook needs mode = \"acme\"",
            ),
            (
                "[tls]\nmode = \"acme\"\ndomains = [\"a.example\"]\nacme_email = \"o@a.example\"\n\
                 dns01_hook = \"/h\"\n",
                "dns01_hook needs [gateway] preview_domain",
            ),
            (
                "[tls]\nmode = \"acme\"\ndomains = [\"a.example\"]\nacme_email = \"o@a.example\"\n\
                 dns01_hook = \"/h\"\n[gateway]\npreview_domain = \"../p\"\n",
                "use a lowercase domain",
            ),
            (
                "[server]\napi_listen = \"0.0.0.0:7443\"\n",
                "not a loopback address and [tls] is off",
            ),
        ];
        for (text, message) in cases {
            let e = parse(text).unwrap_err();
            assert!(e.message.contains(message), "{text}: {e}");
        }
        let local = parse("[server]\napi_listen = \"127.0.0.1:7443\"\n").unwrap();
        assert_eq!(
            local.api_listen(),
            Ok(Some("127.0.0.1:7443".parse().unwrap()))
        );
        let tls = parse(
            "[server]\napi_listen = \"0.0.0.0:7443\"\n[tls]\nmode = \"files\"\n\
             cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"\n",
        )
        .unwrap();
        assert_eq!(tls.api_listen(), Ok(Some("0.0.0.0:7443".parse().unwrap())));
        assert_eq!(parse("").unwrap().api_listen(), Ok(None));
    }

    #[test]
    fn browser_admin_requires_tls_and_valid_oidc_configuration() {
        let oidc = "[oidc]\nissuer = \"https://identity.example\"\nclient_id = \"admin\"\n\
                    redirect_uri = \"https://admin.example/v1/auth/callback\"\n";
        let tls = "[tls]\nmode = \"files\"\ncert_file = \"/c.pem\"\nkey_file = \"/k.pem\"\n";
        assert!(
            parse(oidc)
                .unwrap_err()
                .message
                .contains("[oidc] requires [tls]")
        );
        let configured = parse(&format!("{tls}{oidc}")).unwrap();
        assert_eq!(configured.oidc.as_ref().unwrap().client_id, "admin");
        assert!(
            parse(&format!(
                "{tls}{}",
                oidc.replace("https://identity", "http://identity")
            ))
            .is_err()
        );
        for address in ["0.0.0.0:9464", "[::]:9464"] {
            let server = format!("[server]\nadmin_listen = \"{address}\"\n");
            assert!(
                parse(&server)
                    .unwrap_err()
                    .message
                    .contains("admin listener requires TLS")
            );
            assert!(parse(&format!("{server}{tls}")).is_ok());
        }
        let mut overridden = Config::default().with(Overrides {
            admin_listen: Some("0.0.0.0:9464".parse().unwrap()),
            ..Overrides::default()
        });
        assert!(overridden.check().is_err());
        overridden.server.admin_listen = "[::1]:9464".parse().unwrap();
        assert!(overridden.check().is_ok());
    }

    #[test]
    fn a_dns01_hook_adds_the_preview_wildcard_to_acme() {
        let acme =
            "[tls]\nmode = \"acme\"\ndomains = [\"a.example\"]\nacme_email = \"o@a.example\"\n";
        let wildcard = |text: &str| match parse(text).unwrap().certificates() {
            Some(kronik_gateway::tls::Certificates::Acme(acme)) => acme.wildcard,
            other => panic!("{other:?}"),
        };
        assert!(wildcard(acme).is_none());
        let w = wildcard(&format!(
            "{acme}dns01_hook = \"/usr/local/bin/kronik-dns01\"\ndns01_propagation = \"0s\"\n\
             [gateway]\npreview_domain = \"preview.a.example\"\n"
        ))
        .unwrap();
        assert_eq!(w.domain, "preview.a.example");
        assert_eq!(w.propagation, Duration::ZERO);
        assert!(format!("{:?}", w.dns01).contains("/usr/local/bin/kronik-dns01"));
    }

    /// P-F5, P-F6: previews need a name of their own that can get a
    /// certificate; prefix URLs name the gateway's public host.
    #[test]
    fn previews_get_valid_urls_or_the_configuration_is_refused() {
        let acme = "[tls]\nmode = \"acme\"\ndomains = [\"www.app.example\"]\n\
                    acme_email = \"o@app.example\"\n";
        let e = parse(&format!(
            "{acme}[gateway]\npreview_domain = \"example-preview.net\"\n"
        ))
        .unwrap_err();
        assert!(e.message.contains("needs [tls] dns01_hook"), "{e}");
        for covering in ["app.example", "www.app.example"] {
            let e = parse(&format!(
                "{acme}dns01_hook = \"/h\"\n[gateway]\npreview_domain = {covering:?}\n"
            ))
            .unwrap_err();
            assert!(e.message.contains("covers the gateway's own name"), "{e}");
        }
        // Files mode: the operator's certificate covers *.<domain>; no TLS:
        // plain HTTP.
        let files = "[tls]\nmode = \"files\"\ncert_file = \"/c.pem\"\nkey_file = \"/k.pem\"\n";
        parse(&format!(
            "{files}[gateway]\npreview_domain = \"p.example\"\n"
        ))
        .unwrap();
        parse("[gateway]\npreview_domain = \"p.example\"\n").unwrap();

        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        let off = parse("").unwrap();
        assert_eq!(off.public_host(at("127.0.0.1:8080")), "127.0.0.1:8080");
        assert_eq!(off.public_host(at("0.0.0.0:80")), "127.0.0.1");
        assert_eq!(off.public_host(at("[::]:8080")), "[::1]:8080");
        assert_eq!(
            off.gateway_url(at("0.0.0.0:80")).as_deref(),
            Some("http://127.0.0.1:80")
        );
        assert_eq!(
            off.gateway_url(at("[::]:8080")).as_deref(),
            Some("http://[::1]:8080")
        );
        let files = parse(files).unwrap();
        assert_eq!(files.public_host(at("0.0.0.0:443")), "127.0.0.1");
        assert_eq!(files.public_host(at("0.0.0.0:8443")), "127.0.0.1:8443");
        assert_eq!(files.gateway_url(at("0.0.0.0:443")), None);
        let acme = parse(&format!(
            "{acme}dns01_hook = \"/h\"\n[gateway]\npreview_domain = \"p.example\"\n"
        ))
        .unwrap();
        assert_eq!(acme.public_host(at("0.0.0.0:443")), "www.app.example");
        assert_eq!(acme.public_host(at("0.0.0.0:8443")), "www.app.example:8443");
        assert_eq!(
            acme.gateway_url(at("0.0.0.0:443")).as_deref(),
            Some("https://www.app.example")
        );
    }

    /// `[audit]` (m28-otel §6.1): the sink's scheme, plain HTTP only to
    /// loopback, a bucket, and `endpoint` only with `s3://`.
    #[test]
    fn audit_sinks_are_checked() {
        let c = parse(
            "[audit]\nsink = \"s3://b/kronik\"\nendpoint = \"http://127.0.0.1:3900\"\n\
             hold_release = \"1GiB\"\nfrom = \"now\"\nmax_hold = \"7d\"\n",
        )
        .unwrap();
        assert_eq!(c.audit.hold_release_bytes(512), 1 << 30);
        assert_eq!(c.audit.from, AuditFrom::Now);
        let d = parse("").unwrap();
        assert_eq!(d.audit.hold_release_bytes(512 << 20), 1 << 30);
        assert_eq!(d.audit.sink(), None);
        parse("[audit]\nsink = \"file:///var/log/kronik/audit/\"\n").unwrap();
        parse("[audit]\nsink = \"http://127.0.0.1:9000/hook\"\n").unwrap();
        for (text, message) in [
            ("[audit]\nsink = \"ftp://x/\"\n", "use file:///dir/"),
            (
                "[audit]\nsink = \"http://hooks.example.com/x\"\n",
                "loopback",
            ),
            ("[audit]\nsink = \"s3:///x\"\n", "no bucket"),
            (
                "[audit]\nsink = \"https://h/\"\nendpoint = \"http://127.0.0.1:3900\"\n",
                "s3:// sink only",
            ),
            ("[audit]\nhold_release = \"2y\"\n", "invalid size"),
            (
                "[audit]\nhold_release = \"zx\"\n",
                "use a multiple of [log] disk_reserve",
            ),
            ("[audit]\nfrom = \"later\"\n", "unknown variant"),
        ] {
            let e = parse(text).unwrap_err();
            assert!(e.message.contains(message), "{text}: {e}");
        }
    }

    /// A zero segment limit would close a segment on every commit batch, and
    /// a size past `u64` bytes would wrap (#1397).
    #[test]
    fn a_zero_or_overflowing_segment_limit_is_refused() {
        // 2^44 MiB is 2^64 bytes, one more than a u64 holds.
        for (text, key) in [
            ("[log]\nsegment_max_mb = 0\n", "segment_max_mb"),
            ("[log]\nsegment_max_age_s = 0\n", "segment_max_age_s"),
            ("[log]\nsegment_max_mb = 17592186044416\n", "segment_max_mb"),
        ] {
            let e = parse(text).unwrap_err();
            assert!(e.message.contains(key), "{text}: {e}");
        }
        let largest = parse("[log]\nsegment_max_mb = 17592186044415\nsegment_max_age_s = 1\n");
        assert_eq!(largest.unwrap().log.segment_max_mb, u64::MAX >> 20);
        let defaults = parse("").unwrap().log;
        assert_eq!(
            (defaults.segment_max_mb, defaults.segment_max_age_s),
            (64, 60)
        );
    }

    #[test]
    fn file_rotation_threshold_rejects_out_of_range_configuration() {
        for (size, valid) in [
            ("0B", false),
            ("1B", true),
            ("1GiB", true),
            ("1073741825B", false),
        ] {
            let result = parse(&format!(
                "[audit]\nsink = \"file:///var/log/kronik/audit/\"\nfile_max_bytes = \"{size}\"\n"
            ));
            assert_eq!(result.is_ok(), valid, "{size}: {result:?}");
        }
    }

    /// Perf review R3: an audit sink's hold must be able to give way:
    /// `hold_release` above `[log] disk_reserve`, or `max_hold` set; also
    /// when a flag sets the reserve.
    #[test]
    fn an_audit_hold_that_can_never_give_way_is_refused() {
        let sink = "[audit]\nsink = \"file:///var/log/kronik/audit/\"\n";
        for (extra, ok) in [
            ("[log]\ndisk_reserve = \"0B\"\n", false),
            ("hold_release = \"1x\"\n", false),
            ("hold_release = \"512MiB\"\n", false),
            ("hold_release = \"1GiB\"\n", true),
            (
                "hold_release = \"1GiB\"\n[log]\ndisk_reserve = \"0B\"\n",
                true,
            ),
            ("hold_release = \"1x\"\nmax_hold = \"1d\"\n", true),
        ] {
            let r = parse(&format!("{sink}{extra}"));
            match ok {
                true => assert!(r.is_ok(), "{extra}: {r:?}"),
                false => {
                    let e = r.unwrap_err();
                    assert!(e.message.contains("hold_release"), "{extra}: {e}");
                }
            }
        }
        // Without a sink nothing is held.
        parse("[log]\ndisk_reserve = \"0B\"\n").unwrap();
        let c = parse(sink).unwrap().with(Overrides {
            disk_reserve: Some(Size(0)),
            ..Overrides::default()
        });
        assert!(c.check_audit_hold().unwrap_err().contains("hold_release"));
    }

    /// The shipper's hold on retention must be able to give way whatever the
    /// reserve is, and a configuration without `hold_release` is never
    /// refused for it.
    #[test]
    fn a_ship_hold_that_can_never_give_way_is_refused() {
        let ship = "[ship]\nenabled = true\nurl = \"s3://b/kronik\"\n";
        let release = |text: &str, reserve: u64| {
            let c = parse(text).unwrap();
            assert!(c.check_ship_hold().is_ok(), "{text}");
            c.ship.hold_release_bytes(reserve)
        };
        // The default is twice the reserve; with the reserve off, twice the
        // default reserve.
        assert_eq!(release(ship, 1 << 30), 2 << 30);
        assert_eq!(release(ship, 0), 1 << 30);
        assert_eq!(
            release(&format!("{ship}hold_release = \"3GiB\"\n"), 0),
            3 << 30
        );
        for (extra, ok) in [
            ("[log]\ndisk_reserve = \"0B\"\n", true),
            ("hold_release = \"3x\"\n", true),
            ("hold_release = \"1GiB\"\n", true),
            (
                "hold_release = \"1x\"\n[log]\ndisk_reserve = \"0B\"\n",
                true,
            ),
            ("hold_release = \"1x\"\n", false),
            ("hold_release = \"0x\"\n", false),
            ("hold_release = \"512MiB\"\n", false),
            (
                "hold_release = \"0B\"\n[log]\ndisk_reserve = \"0B\"\n",
                false,
            ),
        ] {
            let r = parse(&format!("{ship}{extra}"));
            match ok {
                true => assert!(r.is_ok(), "{extra}: {r:?}"),
                false => {
                    let e = r.unwrap_err();
                    assert!(e.message.contains("[ship] hold_release"), "{extra}: {e}");
                }
            }
        }
        // A node that does not ship holds nothing.
        parse("[ship]\nhold_release = \"1x\"\n").unwrap();
        // The flag can raise the reserve above the size.
        let c = parse(&format!("{ship}hold_release = \"1GiB\"\n"))
            .unwrap()
            .with(Overrides {
                disk_reserve: Some(Size(2 << 30)),
                ..Overrides::default()
            });
        assert!(
            c.check_ship_hold()
                .unwrap_err()
                .contains("[ship] hold_release")
        );
    }

    #[test]
    fn zero_metrics_timer_is_rejected_before_export_starts() {
        for endpoint in ["", "endpoint = \"http://127.0.0.1:4318\"\n"] {
            assert!(parse(&format!("[otel]\n{endpoint}metrics_interval = \"0s\"\n")).is_err());
            assert!(parse(&format!("[otel]\n{endpoint}metrics_interval = \"1ms\"\n")).is_ok());
        }
    }

    #[test]
    fn otel_endpoints_are_checked() {
        let empty = parse("").unwrap();
        assert_eq!(empty.otel.endpoint(), None);
        assert_eq!(empty.otel.actor_keys, ActorKeys::Hashed);
        assert_eq!(empty.otel.batch_spans, 512);
        let c = parse(
            "[otel]\nendpoint = \"http://127.0.0.1:4318/\"\nactor_keys = \"none\"\n\
             headers_env = \"KRONIK_OTEL_HEADERS\"\n",
        )
        .unwrap();
        assert_eq!(c.otel.endpoint(), Some("http://127.0.0.1:4318"));
        assert_eq!(c.otel.actor_keys, ActorKeys::Omit);
        parse("[otel]\nendpoint = \"https://otlp.example.com\"\nheaders_env = \"H\"\n").unwrap();
        parse("[otel]\nendpoint = \"http://collector:4318\"\n").unwrap();
        for (text, message) in [
            (
                "[otel]\nendpoint = \"grpc://c:4317\"\n",
                "use http://host:port",
            ),
            ("[otel]\nendpoint = \"http://\"\n", "use http://host:port"),
            (
                "[otel]\nendpoint = \"http://collector:4318\"\nheaders_env = \"H\"\n",
                "not loopback",
            ),
            ("[otel]\nbatch_spans = 0\n", "at least 1"),
            (
                "[otel]\nactor_keys = \"clear\"\n",
                "unknown variant `clear`",
            ),
        ] {
            let e = parse(text).unwrap_err();
            assert!(e.message.contains(message), "{text}: {e}");
        }
        // A rejected endpoint is shown as scheme and host only (review M9).
        for text in [
            "[otel]\nendpoint = \"grpc://u:NEEDLE@c:4317/NEEDLE?t=NEEDLE\"\n",
            "[otel]\nendpoint = \"http://u:NEEDLE@collector:4318/NEEDLE?t=NEEDLE\"\n\
             headers_env = \"H\"\n",
        ] {
            let e = parse(text).unwrap_err();
            assert!(!e.to_string().contains("NEEDLE"), "{text}: {e}");
            assert!(e.message.contains("://c"), "{e}");
        }
    }

    /// The `[fleet]` section and the `[[events.webhook]]` entry of the
    /// operations guide (ADR 0105, ADR 0106).
    const DOCUMENTED_FLEET: &str = r#"[fleet]
url = "https://controller.example.com:7443"
ca_file = "/etc/kronik/fleet-controller-ca.pem"
installation = "acme-prod"
node = "node-1"
cluster = "payments"
scopes = ["read", "fork", "propose"]
"#;
    const DOCUMENTED_WEBHOOK: &str = r#"[[events.webhook]]
name = "billing-events"
url = "https://hooks.example.com/kronik"
secret = "billing-webhook-signing-key"
version = 1
"#;

    /// `document` with the line of `key` replaced by `key = value`.
    fn with_line(document: &str, key: &str, value: &str) -> String {
        document
            .lines()
            .map(|line| match line.split_once(" = ") {
                Some((found, _)) if found == key => format!("{key} = {value}"),
                _ => line.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    }

    /// The guide's `[fleet]` section with the line of `key` replaced.
    fn fleet(key: &str, value: &str) -> String {
        with_line(DOCUMENTED_FLEET, key, value)
    }

    /// The guide's `[[events.webhook]]` entry with the line of `key`
    /// replaced.
    fn webhook(key: &str, value: &str) -> String {
        with_line(DOCUMENTED_WEBHOOK, key, value)
    }

    /// `value` as a TOML basic string.
    fn quoted(value: &str) -> String {
        format!("\"{value}\"")
    }

    /// The message `text`, which must be refused, is refused with.
    fn refusal(text: &str) -> String {
        parse(text).unwrap_err().message
    }

    /// `count` valid `[[events.webhook]]` tables, named `hook-0` and so on.
    fn webhooks(count: usize) -> String {
        (0..count)
            .map(|i| webhook("name", &quoted(&format!("hook-{i}"))))
            .collect()
    }

    /// The guide's `[fleet]` section parses to its values. `url` is the
    /// controller's canonical origin, exactly as it is written: the
    /// enrollment pins it, and `kronik fleet enroll` refuses another.
    #[test]
    fn fleet_url_must_be_a_canonical_https_origin() {
        assert_eq!(
            parse(DOCUMENTED_FLEET).unwrap().fleet,
            Some(Fleet {
                url: "https://controller.example.com:7443".into(),
                ca_file: "/etc/kronik/fleet-controller-ca.pem".into(),
                installation: "acme-prod".into(),
                node: Some("node-1".into()),
                cluster: Some("payments".into()),
                scopes: vec!["read".into(), "fork".into(), "propose".into()],
            })
        );
        // A URL that parses, but is not written the way the daemon names it.
        for url in [
            "https://controller.example.com:7443/",
            "https://controller.example.com:443",
            "https://Controller.example.com:7443",
        ] {
            assert_eq!(
                refusal(&fleet("url", &quoted(url))),
                "[fleet] url must be a canonical HTTPS origin without a trailing slash",
                "{url}"
            );
        }
        for url in [
            "http://controller.example.com:7443",
            "https://controller.example.com:7443/api",
            "https://admin@controller.example.com:7443",
            "https://controller.example.com:7443?enroll=1",
            "https://controller.example.com:7443#enroll",
        ] {
            assert_eq!(
                refusal(&fleet("url", &quoted(url))),
                "invalid fleet configuration: controller must be an HTTPS origin",
                "{url}"
            );
        }
        for url in ["https://", ""] {
            assert_eq!(
                refusal(&fleet("url", &quoted(url))),
                "invalid fleet configuration: controller URL",
                "{url}"
            );
        }
    }

    /// A relative `ca_file` is read from the daemon's working directory, so
    /// it could name another CA than the controller's.
    #[test]
    fn fleet_ca_file_must_be_an_absolute_path() {
        for path in [
            "fleet-controller-ca.pem",
            "./fleet-controller-ca.pem",
            "../etc/fleet-controller-ca.pem",
        ] {
            assert_eq!(
                refusal(&fleet("ca_file", &quoted(path))),
                "[fleet] ca_file must be an absolute protected file path",
                "{path}"
            );
        }
    }

    /// Each identity is at most 256 ASCII letters, digits, `-`, `_`, `.`
    /// and `:`, as the operations guide says.
    #[test]
    fn fleet_identities_are_nonempty_bounded_identifiers() {
        const MESSAGE: &str = "[fleet] installation/node/cluster must be nonempty identifiers";
        for key in ["installation", "node", "cluster"] {
            let refuses = |value: &str| {
                let document = fleet(key, &quoted(value));
                assert_eq!(refusal(&document), MESSAGE, "{key} = {value:?}");
            };
            refuses("");
            refuses(&"a".repeat(257));
            refuses("acme prod");
            refuses("acme/prod");
            refuses("acme café");
            // Every character the guide allows, and the bound, are accepted.
            parse(&fleet(key, &quoted("acme.prod_1:a-b"))).unwrap();
            let at_bound = fleet(key, &quoted(&"a".repeat(256)));
            let section = parse(&at_bound).unwrap().fleet.unwrap();
            let value = match key {
                "installation" => section.installation,
                "node" => section.node.unwrap(),
                _ => section.cluster.unwrap(),
            };
            assert_eq!(value.len(), 256, "{key}");
        }
    }

    /// The enrolled bearer gets no more than `scopes` and the controller
    /// cannot add one, so the list names at least one ordinary API scope.
    #[test]
    fn fleet_scopes_need_at_least_one_ordinary_api_scope() {
        assert_eq!(
            refusal(&fleet("scopes", "[]")),
            "[fleet] scopes must explicitly allow at least one ordinary API scope"
        );
        for (scopes, unknown) in [
            (r#"["root"]"#, "root"),
            (r#"["Read"]"#, "Read"),
            (r#"["read", "sign"]"#, "sign"),
        ] {
            let message = refusal(&fleet("scopes", scopes));
            assert!(
                message.starts_with(&format!("unknown scope {unknown:?}")),
                "{scopes}: {message}"
            );
        }
    }

    #[test]
    fn at_most_64_webhooks_are_configured() {
        assert_eq!(parse(&webhooks(64)).unwrap().events.webhook.len(), 64);
        assert_eq!(
            refusal(&webhooks(65)),
            "[events] permits at most 64 configured webhooks"
        );
    }

    /// The guide's `[[events.webhook]]` entry parses to its values. Each
    /// delivery carries events and their HMAC, so its URL is HTTPS, or HTTP
    /// on loopback only, without user info or a fragment.
    #[test]
    fn webhook_urls_are_https_or_loopback_http_without_credentials_or_fragment() {
        assert_eq!(
            parse(DOCUMENTED_WEBHOOK).unwrap().events.webhook,
            [EventWebhook {
                name: "billing-events".into(),
                url: "https://hooks.example.com/kronik".into(),
                secret: "billing-webhook-signing-key".into(),
                version: 1,
            }]
        );
        for url in ["http://127.0.0.1:8080/hook", "http://localhost:8080/hook"] {
            parse(&webhook("url", &quoted(url))).unwrap();
        }
        for url in [
            "http://events.example.net/kronik",
            "https://user@hooks.example.com/kronik",
            "http://user@127.0.0.1:8080/hook",
            "https://hooks.example.com/#x",
            "https://hooks.example.com/kronik#x",
            "ftp://hooks.example.com/kronik",
            "hooks.example.com/kronik",
        ] {
            assert_eq!(
                refusal(&webhook("url", &quoted(url))),
                "[events.webhook] url must be HTTPS or loopback HTTP without credentials or fragment",
                "{url}"
            );
        }
    }

    /// A webhook signs with a secret's version, which never changes, and
    /// its streams are named `<name>:<source>`, so the name is a token's.
    #[test]
    fn a_webhook_needs_a_unique_token_style_name_a_secret_and_a_positive_version() {
        const MESSAGE: &str = "[events.webhook] needs a unique token-style name and explicit immutable secret/version";
        let refuses = |key: &str, value: &str| {
            let document = webhook(key, value);
            assert_eq!(refusal(&document), MESSAGE, "{key} = {value}");
        };
        for name in ["", "Billing-events", "1billing", "billing_events"] {
            refuses("name", &quoted(name));
        }
        refuses("name", &quoted(&"a".repeat(64)));
        refuses("secret", &quoted(""));
        refuses("secret", &quoted("   "));
        refuses("version", "0");
        assert_eq!(
            refusal(&format!("{DOCUMENTED_WEBHOOK}{DOCUMENTED_WEBHOOK}")),
            MESSAGE
        );
        let at_bound = webhook("name", &quoted(&"a".repeat(63)));
        assert_eq!(parse(&at_bound).unwrap().events.webhook.len(), 1);
        parse(&webhooks(2)).unwrap();
    }
}
