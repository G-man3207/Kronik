//! `kronik cluster` and `serve` as a cluster member (M16 phase A,
//! docs/design/m16-cluster.md, ADR 0169).
//!
//! A member's files live in `<data>/cluster`: `member.json` (who it is and
//! where it listens), the cluster's CA (`ca.pem`, `ca.key`), its own
//! certificate (`node.pem`, `node.key`), the key that signs join tokens
//! (`cluster.key`), and the runtime's `shard-0.state` and `members`.
#![allow(clippy::disallowed_methods)] // the binary: the real clock, tasks and network

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use kronik_api::ResendStatus;
use kronik_api::tokens::TokenCopy;
use kronik_cluster::group::{BeforeWrite, GroupStatus};
use kronik_cluster::member::{AddError, Member, MemberConfig, Network, Placement};
use kronik_cluster::raft::{NodeId, Role};
use kronik_cluster::transport::{self, Handler, Identity, Links, REQUEST_TIMEOUT};
use kronik_cluster::wire::WireMessage;
use kronik_core::env::real::{RealClock, create_private_file, write_private_file as write_private};
use kronik_core::env::{BoxFuture, Env, HttpRequest, HttpResponse, NetError};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{Lsn, hex};
use kronik_effects::foreign::{ForeignHost, ForeignSlot};
use kronik_gateway::Gateway;
use kronik_gateway::server::GracefulShutdown;
use kronik_privacy::keystore::Keystore;
use kronik_privacy::sealer::KeystoreSlot;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::snapshots::replica_log;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::cli::Mutation;
use crate::config::Config;

mod backup;
mod blobs;
mod coordinator;
pub(crate) mod drain;
mod rebase;
mod recovery;
mod replay;
pub(crate) mod roll;
mod snapshots;

pub(crate) use recovery::write_recovery;

const DIR: &str = "cluster";
const DEFAULT_LISTEN: &str = "0.0.0.0:7480";
const TOKEN_PREFIX: &str = "KRONIK-JOIN-1.";
/// The largest request a follower forwards, and the largest response it
/// buffers (#1230).
const MAX_FORWARD_BYTES: usize = 64 << 20;
/// What a request forwarded to another shard's gateway may take beyond that
/// gateway's timeout: the trip and the answer's way back.
const FORWARD_SLACK: Duration = Duration::from_secs(5);
/// How long a member stays out of a shard's group after it refused to run
/// the shard on its engine (ADR 0203), before it follows the shard again.
const ENGINE_REFUSAL_PAUSE: Duration = Duration::from_secs(5);
/// How often a member repeats in its log that it refuses a shard's engine.
const ENGINE_REFUSAL_REPEAT: Duration = Duration::from_secs(60);
/// How long the gateway hop's connect, TLS handshake and HTTP/1 handshake
/// may take. The cluster port's connect uses the same bound.
const HOP_TLS_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a forwarded response may sit between body frames. A live body
/// keeps its place; a stall ends while the leader may still be heard (#1230).
const BODY_IDLE: Duration = Duration::from_secs(10);
/// How many times `leave` asks the member's daemon, one second apart: three
/// minutes. A daemon that has not answered once fails on the first attempt.
const LEAVE_ATTEMPTS: u32 = 180;
const JOIN_LEADER_WAIT: Duration = Duration::from_secs(180);

#[derive(Debug, clap::Subcommand)]
pub enum ClusterCommand {
    /// Makes this node the first member of a new cluster. The daemon must be
    /// stopped; its log becomes the cluster's. Needs --reason; --dry-run
    /// prints the plan.
    Init(InitArgs),
    /// Prints a token another node joins with.
    Token(TokenArgs),
    /// Joins a cluster with a token. The daemon must be stopped, and its
    /// data directory empty. Needs --reason; --dry-run checks the token and
    /// the member it names without using the token.
    Join(JoinArgs),
    /// This member's view of the cluster.
    Status(ConfigArg),
    /// Takes this member out of the cluster: it hands its leaderships to
    /// other members, which remove it from every shard. Its daemon must
    /// run; stop it afterwards. If the daemon has not answered once, the
    /// command fails at once and names the address. Needs --reason;
    /// --dry-run prints the shards it would leave. For a lost disk, use
    /// --lost on the leader of shard 0 instead.
    Leave(LeaveArgs),
}

#[derive(Debug, clap::Args)]
pub struct ConfigArg {
    #[arg(long, default_value = "/etc/kronik/kronik.toml")]
    config: PathBuf,
}

#[derive(Debug, clap::Args)]
pub struct InitArgs {
    #[command(flatten)]
    config: ConfigArg,
    /// Where the other members reach this one, as host:port.
    #[arg(long, value_parser = parse_advertise)]
    advertise: String,
    /// Where this member listens for the others.
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: String,
    /// Where the other members forward gateway requests to while this one
    /// leads, as host:port (default: the advertised host, the gateway's port).
    /// When `[tls]` is on, that dial is TLS and checks this member's certificate.
    #[arg(long)]
    gateway: Option<String>,
    #[arg(long, value_parser = parse_zone, help = "This member's failure zone for voting replica placement")]
    zone: Option<String>,
    /// The cluster's number of shards, fixed for its life. Actors are
    /// placed by a hash of `kind/key`; the node's actors so far stay on
    /// shard 0. 1 keeps the whole node on one replicated log.
    #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u32).range(1..=4096))]
    shards: u32,
    #[command(flatten)]
    mutation: Mutation,
}

/// The longest a join token is valid, in minutes: a year (#1955).
const MAX_TOKEN_TTL_MINUTES: u64 = 365 * 24 * 60;

#[derive(Debug, clap::Args)]
pub struct TokenArgs {
    #[command(flatten)]
    config: ConfigArg,
    /// How long the token is valid, in minutes (1-525600, a year).
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=MAX_TOKEN_TTL_MINUTES))]
    ttl_minutes: u64,
}

#[derive(Debug, clap::Args)]
pub struct JoinArgs {
    #[command(flatten)]
    config: ConfigArg,
    #[arg(long, value_parser = parse_advertise)]
    advertise: String,
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: String,
    /// Where the other members forward gateway requests, as host:port. When
    /// `[tls]` is on, that dial is TLS and checks this member's certificate.
    #[arg(long)]
    gateway: Option<String>,
    #[arg(long, value_parser = parse_zone, help = "This member's failure zone for voting replica placement")]
    zone: Option<String>,
    /// The token from `kronik cluster token`.
    #[arg(value_name = "TOKEN")]
    join_token: String,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, clap::Args)]
pub struct LeaveArgs {
    #[command(flatten)]
    config: ConfigArg,
    /// Retire a different member whose disk was lost or rolled back.
    /// Fence it first: it must never run with this id again. Run on the
    /// leader of shard 0 with a surviving majority on every shard.
    #[arg(long, value_name = "MEMBER_ID", value_parser = clap::value_parser!(u64).range(1..))]
    lost: Option<NodeId>,
    #[command(flatten)]
    mutation: Mutation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MemberFile {
    cluster_id: String,
    node: NodeId,
    listen: String,
    advertise: String,
    gateway: String,
    /// The cluster's shards; a member of a cluster made before shards had
    /// one.
    #[serde(default = "one")]
    shards: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<String>,
}

fn one() -> u32 {
    1
}

pub fn run(cmd: ClusterCommand, json: bool) -> std::process::ExitCode {
    // These four print a line of text. `--json` is refused, not ignored
    // (#1183); `status` prints the status object, and its failure is the
    // error JSON.
    if json && let Some(name) = json_refused(&cmd) {
        eprintln!(
            "error: kronik cluster {name} takes no --json; it prints a line of text, and a failure \
             is the error text on standard error (see docs/reference/json.md)"
        );
        return std::process::ExitCode::from(2);
    }
    // `init` and `join` make their own runtimes, on either side of giving up
    // root (M21).
    let result = match cmd {
        ClusterCommand::Init(a) => init(a),
        ClusterCommand::Token(a) => token(a),
        ClusterCommand::Join(a) => join(a),
        ClusterCommand::Status(a) => runtime().and_then(|rt| rt.block_on(status(a, json))),
        ClusterCommand::Leave(a) => runtime().and_then(|rt| rt.block_on(leave(a))),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => crate::cli::report_error(json, &cluster_error(e)),
    }
}

/// `init`, `token`, `join` and `leave` have no JSON result. `None` for
/// `status`, which prints the status object.
fn json_refused(cmd: &ClusterCommand) -> Option<&'static str> {
    match cmd {
        ClusterCommand::Init(_) => Some("init"),
        ClusterCommand::Token(_) => Some("token"),
        ClusterCommand::Join(_) => Some("join"),
        ClusterCommand::Leave(_) => Some("leave"),
        ClusterCommand::Status(_) => None,
    }
}

/// A runtime on this thread alone: dropping it leaves the process with one
/// thread, which giving up root needs.
fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the runtime")
}

fn load_config(path: &Path) -> anyhow::Result<Config> {
    Config::load(path).map_err(|e| {
        coded(
            ApiError::new(ErrorCode::BadRequest, e.to_string())
                .with_hint(format!("Fix {} and run the command again.", path.display())),
        )
    })
}

/// The owner of a data directory that the nonroot service owns, when this
/// runs as root: `init` and `join` write in it as that owner, so that they
/// leave nothing of root's there (M21, as `restore` does).
fn data_owner(config: &Config) -> anyhow::Result<Option<(u32, u32)>> {
    crate::cli::userns::data_dir_owner(&config.server.data_dir).map_err(anyhow::Error::from)
}

/// Gives up root for good, for the data directory's owner. The process must
/// have one thread: no runtime may be running.
fn become_owner(owner: Option<(u32, u32)>) -> anyhow::Result<()> {
    match owner {
        Some((uid, gid)) => crate::cli::userns::become_owner(uid, gid).map_err(anyhow::Error::from),
        None => Ok(()),
    }
}

/// An [`ApiError`] carried through `anyhow`, so [`cluster_error`] can report
/// it with its code and hint. Its display is the message alone: the
/// renderer adds the code.
#[derive(Debug)]
struct Coded(ApiError);

impl std::fmt::Display for Coded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.message)
    }
}

impl std::error::Error for Coded {}

fn coded(error: ApiError) -> anyhow::Error {
    anyhow::Error::from(Coded(error))
}

/// One line, causes included, for an error the renderer prints on one line.
fn chain_line(err: &anyhow::Error) -> String {
    err.chain()
        .map(|cause| cause.to_string())
        .collect::<Vec<_>>()
        .join(": ")
}

/// Every failure of a cluster command, as the CLI's error: a stable code
/// and a hint. A [`Coded`] or an [`ApiError`] already in the chain is kept.
fn cluster_error(err: anyhow::Error) -> ApiError {
    for cause in err.chain() {
        if let Some(Coded(api)) = cause.downcast_ref::<Coded>() {
            return api.clone();
        }
        if let Some(api) = cause.downcast_ref::<ApiError>() {
            return api.clone();
        }
    }
    ApiError::new(ErrorCode::BadRequest, chain_line(&err))
        .with_hint("Fix what the message names and run the command again.")
}

/// The daemon at `addr` never accepted the request.
fn daemon_unreachable(addr: &str, err: &impl std::fmt::Display) -> ApiError {
    ApiError::new(
        ErrorCode::Unavailable,
        format!("could not reach the member's daemon at {addr}: {err}"),
    )
    .with_hint(format!(
        "Start the daemon that listens at {addr}, or pass the --config of the member that should \
         answer, and run the command again."
    ))
}

fn already_member(data: &Path) -> anyhow::Error {
    coded(
        ApiError::new(
            ErrorCode::BadRequest,
            format!("{} is already a cluster member", data.display()),
        )
        .with_hint(
            "`kronik cluster status` with this --config shows the member. Another cluster needs \
             another data directory.",
        ),
    )
}

/// `member.json`, or a `BAD_REQUEST` that says this directory is not a member.
fn require_member(dir: &Path) -> anyhow::Result<MemberFile> {
    load_member(dir).map_err(|e| {
        coded(
            ApiError::new(
                ErrorCode::BadRequest,
                format!("this node is not a cluster member: {}", chain_line(&e)),
            )
            .with_hint(
                "Run `kronik cluster init` or `kronik cluster join` against this --config. \
                 Nothing was changed.",
            ),
        )
    })
}

/// `--shards` above 1 on a log whose first records are gone (ADR 0179).
fn compacted_log(first: u64) -> ApiError {
    ApiError::new(
        ErrorCode::BadRequest,
        format!(
            "this node's log starts at lsn {first}: retention deleted the records that a cluster \
             of several shards needs of its actors and configuration; use --shards 1"
        ),
    )
    .with_hint(
        "Use `--shards 1`, or restore a log that still starts at lsn 1. Nothing was written.",
    )
}

fn cluster_dir(config: &Config) -> PathBuf {
    config.server.data_dir.join(DIR)
}

/// Whether `serve` needs a cluster listener in its descriptor budget.
pub(crate) fn is_member(config: &Config) -> bool {
    cluster_dir(config).join("member.json").exists()
}

/// The shard count for an offline command, or `None` for a standalone node.
/// Use the same member file as `serve`: a shard need not have run here yet.
pub(crate) fn member_shards(data: &Path) -> std::io::Result<Option<u32>> {
    // As in the other offline commands, bound the read and never wait on
    // a FIFO. The member file holds only ids, addresses and a shard count.
    let file = kronik_privacy::owned_tree::Dir::open(&data.join(DIR))
        .and_then(|dir| dir.read_regular("member.json".as_ref(), 1 << 20));
    match file {
        Ok(bytes) => Ok(Some(serde_json::from_slice::<MemberFile>(&bytes)?.shards)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn read(dir: &Path, name: &str) -> anyhow::Result<String> {
    std::fs::read_to_string(dir.join(name)).with_context(|| format!("reading {name}"))
}

/// The same files on the first member and on each joiner. The shared
/// writer creates the cluster directory privately on the first write.
fn write_member_keys(
    dir: &Path,
    ca: &str,
    ca_key: &str,
    cert: &str,
    key: &str,
    cluster_key: &str,
) -> anyhow::Result<()> {
    for (name, value) in [
        ("ca.pem", ca),
        ("ca.key", ca_key),
        ("node.pem", cert),
        ("node.key", key),
        ("cluster.key", cluster_key),
    ] {
        let path = dir.join(name);
        write_private(&path, value.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

/// The address other members dial for this member's gateway: `gateway`, or
/// the advertised host and the gateway's port. When `[tls]` is on, that port
/// speaks TLS and the dial checks the member certificate; the address is not
/// a plaintext forward target (#1229). `advertise` is host:port
/// ([`parse_advertise`]).
fn gateway_of(config: &Config, advertise: &str, gateway: Option<String>) -> String {
    gateway.unwrap_or_else(|| {
        let host = advertise.rsplit_once(':').map_or(advertise, |(h, _)| h);
        format!("{host}:{}", config.http_listen().port())
    })
}

/// Whether the gateway speaks TLS, so the hop to it must too (#1229).
fn gateway_speaks_tls(config: &Config) -> bool {
    config.tls.mode != crate::config::TlsMode::Off
}

/// The client configuration of the gateway hop when the gateway speaks TLS.
fn gateway_hop_tls(config: &Config) -> anyhow::Result<Option<Arc<rustls::ClientConfig>>> {
    if !gateway_speaks_tls(config) {
        return Ok(None);
    }
    Ok(Some(hop_client(&identity(&cluster_dir(config))?.ca)?))
}

fn random32() -> anyhow::Result<[u8; 32]> {
    use std::io::Read as _;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .context("reading /dev/urandom")?;
    Ok(b)
}

fn unhex(s: &str) -> anyhow::Result<Vec<u8>> {
    if let Some(bytes) = kronik_core::ids::unhex(s) {
        return Ok(bytes);
    }
    if !s.len().is_multiple_of(2) {
        bail!("odd hex");
    }
    if s.contains('+')
        && s.match_indices('+').all(|(i, _)| i.is_multiple_of(2))
        && let Some(bytes) = kronik_core::ids::unhex(&s.replace('+', "0"))
    {
        return Ok(bytes);
    }
    bail!("hex: invalid digit found in string")
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The audit a membership record keeps: the reason, as the token id the
/// user who ran the command (`unix:uid=<n>`, as for a caller of the API
/// socket), and the time. A missing or blank reason is `REASON_REQUIRED`
/// before anything is written or sent (I12), and one that shard 0 would
/// refuse to record is `BAD_REQUEST` (#1559). Call it before giving up root.
fn audit_of(m: &Mutation) -> anyhow::Result<pb::Audit> {
    let reason = crate::cli::nonblank_reason(m.reason.as_deref()).map_err(coded)?;
    let audit = pb::Audit {
        token_id: format!("unix:uid={}", rustix::process::getuid().as_raw()),
        reason: reason.to_owned(),
        wall_time_ms: unix_ms(),
    };
    kronik_cluster::member::check_audit(&audit).map_err(|e| {
        coded(
            ApiError::new(ErrorCode::BadRequest, e)
                .with_hint("Shorten the reason and link to the details (a ticket or PR) instead."),
        )
    })?;
    Ok(audit)
}

/// Shards as ranges: `0-3, 7`.
fn ranges(shards: &[u64]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(&first) = shards.get(i) {
        let mut last = first;
        while shards.get(i + 1) == Some(&(last + 1)) {
            i += 1;
            last += 1;
        }
        out.push(if first == last {
            first.to_string()
        } else {
            format!("{first}-{last}")
        });
        i += 1;
    }
    if out.is_empty() {
        "none".to_owned()
    } else {
        out.join(", ")
    }
}

fn ca_params(cluster_id: &str) -> anyhow::Result<rcgen::CertificateParams> {
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new())?;
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!("Kronik cluster {cluster_id}"),
    );
    p.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    Ok(p)
}

fn new_ca(cluster_id: &str) -> anyhow::Result<(String, String)> {
    let key = rcgen::KeyPair::generate()?;
    let cert = ca_params(cluster_id)?.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// A certificate for member `node`: its serial number is the member's id.
fn issue(cluster_id: &str, ca_key: &str, node: NodeId) -> anyhow::Result<(String, String)> {
    let ca_key = rcgen::KeyPair::from_pem(ca_key)?;
    let issuer = rcgen::Issuer::new(ca_params(cluster_id)?, ca_key);
    let key = rcgen::KeyPair::generate()?;
    let mut p = rcgen::CertificateParams::new(vec![transport::SERVER_NAME.to_owned()])?;
    p.serial_number = Some(rcgen::SerialNumber::from_slice(&node.to_be_bytes()));
    p.distinguished_name
        .push(rcgen::DnType::CommonName, format!("kronik member {node}"));
    p.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let cert = p.signed_by(&key, &issuer)?;
    Ok((cert.pem(), key.serialize_pem()))
}

fn ca_pin(ca_pem: &str) -> anyhow::Result<[u8; 32]> {
    use rustls::pki_types::pem::PemObject as _;
    let der = rustls::pki_types::CertificateDer::from_pem_slice(ca_pem.as_bytes())
        .map_err(|e| anyhow!("ca.pem: {e}"))?;
    Ok(transport::sha256(&der))
}

#[derive(Serialize, Deserialize)]
struct TokenBody {
    cluster: String,
    address: String,
    ca_sha256: String,
    expires_ms: u64,
    nonce: String,
}

fn sign(key: &[u8; 32], body: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, body).as_bytes()
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        other => other,
    }
}

fn forward_mac(key: &[u8; 32], source: IpAddr, client: IpAddr) -> [u8; 32] {
    let mut msg = Vec::with_capacity(4 + 17 + 17);
    msg.extend_from_slice(b"fwd1");
    for ip in [canonical_ip(source), canonical_ip(client)] {
        match ip {
            IpAddr::V4(v4) => {
                msg.push(4);
                msg.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                msg.push(6);
                msg.extend_from_slice(&v6.octets());
            }
        }
    }
    sign(key, &msg)
}

fn forward_token(key: &[u8; 32], source: IpAddr, client: IpAddr) -> String {
    hex(&forward_mac(key, source, client))
}

/// Drops a client pin and appends `client` to `X-Forwarded-For`.
fn append_client(headers: &mut hyper::HeaderMap, client: IpAddr) -> bool {
    while headers
        .remove(kronik_gateway::MEMBER_FORWARD_HEADER)
        .is_some()
    {}
    let Ok(v) = hyper::header::HeaderValue::from_str(&client.to_string()) else {
        return false;
    };
    headers.append("x-forwarded-for", v);
    true
}

fn stamp_forward(headers: &mut hyper::HeaderMap, key: &[u8; 32], source: IpAddr, client: IpAddr) {
    let Ok(v) = hyper::header::HeaderValue::from_str(&forward_token(key, source, client)) else {
        return;
    };
    headers.insert(kronik_gateway::MEMBER_FORWARD_HEADER, v);
}

/// The leader's check of a follower's gateway hop (#1232).
pub(crate) fn member_forward(key: [u8; 32]) -> kronik_gateway::MemberForward {
    Arc::new(move |req| {
        let token = req
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(kronik_gateway::MEMBER_FORWARD_HEADER))
            .map(|(_, v)| v.as_str())?;
        let source = canonical_ip(req.peer?);
        let client = canonical_ip(kronik_gateway::forwarded_peer(req)?);
        let mac: [u8; 32] = unhex(token).ok()?.as_slice().try_into().ok()?;
        // shortcut: the MAC binds the leader's source to the follower's
        // local_addr(); a NAT between members fails closed. Upgrade when the
        // hop presents a member certificate.
        (forward_mac(&key, source, client) == mac).then_some(client)
    })
}

pub(crate) fn load_member_forward(
    config: &Config,
) -> anyhow::Result<kronik_gateway::MemberForward> {
    Ok(member_forward(cluster_key(&cluster_dir(config))?))
}

fn cluster_key(dir: &Path) -> anyhow::Result<[u8; 32]> {
    unhex(read(dir, "cluster.key")?.trim())?
        .try_into()
        .map_err(|_| anyhow!("cluster.key is not 32 bytes"))
}

/// A join token for `member`, valid for `ttl`. An expiry that does not fit
/// in a u64 of milliseconds is refused, not wrapped (#1955): so is the TTL
/// of a `--ttl-minutes` whose seconds `token` saturated.
fn make_token(dir: &Path, member: &MemberFile, ttl: Duration) -> anyhow::Result<String> {
    let expires_ms = u64::try_from(ttl.as_millis())
        .ok()
        .and_then(|ms| unix_ms().checked_add(ms))
        .ok_or_else(|| {
            anyhow!(
                "the join token's expiry overflows; --ttl-minutes takes 1 to \
                 {MAX_TOKEN_TTL_MINUTES}"
            )
        })?;
    let body = serde_json::to_vec(&TokenBody {
        cluster: member.cluster_id.clone(),
        address: member.advertise.clone(),
        ca_sha256: hex(&ca_pin(&read(dir, "ca.pem")?)?),
        expires_ms,
        nonce: hex(&random32()?[..8]),
    })?;
    let mac = sign(&cluster_key(dir)?, &body);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Ok(format!(
        "{TOKEN_PREFIX}{}.{}",
        b64.encode(&body),
        b64.encode(mac)
    ))
}

/// The token's body; the signature is checked when `key` is given.
fn read_token(token: &str, key: Option<&[u8; 32]>) -> anyhow::Result<TokenBody> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let rest = token
        .trim()
        .strip_prefix(TOKEN_PREFIX)
        .ok_or_else(|| anyhow!("not a Kronik join token"))?;
    let (body, mac) = rest
        .split_once('.')
        .ok_or_else(|| anyhow!("a malformed join token"))?;
    let body = b64.decode(body).context("join token")?;
    if let Some(key) = key {
        let mac = b64.decode(mac).context("join token")?;
        if !constant_eq(&sign(key, &body), &mac) {
            bail!("the join token's signature does not match this cluster");
        }
    }
    let t: TokenBody = serde_json::from_slice(&body).context("join token")?;
    if t.expires_ms < unix_ms() {
        bail!("the join token has expired");
    }
    Ok(t)
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn lock(config: &Config) -> anyhow::Result<kronik_privacy::key_source::DataOwnership> {
    std::fs::create_dir_all(&config.server.data_dir)?;
    kronik_privacy::key_source::lock_data(&config.server.data_dir).map_err(|e| {
        coded(
            ApiError::new(
                ErrorCode::BadRequest,
                format!("{e} (stop the daemon first)"),
            )
            .with_hint(
                "Stop the daemon that has this data directory open, then run the command again.",
            ),
        )
    })
}

fn parse_zone(zone: &str) -> Result<String, &'static str> {
    if !(1..=63).contains(&zone.len())
        || !zone
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        || zone.starts_with('-')
        || zone.ends_with('-')
    {
        return Err("a zone needs 1 to 63 lowercase ASCII letters, digits or internal hyphens");
    }
    Ok(zone.to_owned())
}

/// What an advertised address must be.
const ADVERTISE: &str = "an advertised address needs host:port, the host a DNS name, an IPv4 \
                         address or an IPv6 address in brackets";

/// The host of an advertised address, `host:port`: a DNS name, an IPv4
/// address or an IPv6 address in brackets, given without them. None for
/// anything else: `kronik upgrade roll` gives the host to `ssh`, which takes
/// one that begins with a hyphen for an option (#2136).
pub(crate) fn advertised_host(address: &str) -> Option<&str> {
    let (host, port) = address.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return ip.parse::<std::net::Ipv6Addr>().is_ok().then_some(ip);
    }
    let name = (1..=253).contains(&host.len())
        && !host.starts_with(['-', '.'])
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'));
    name.then_some(host)
}

/// `--advertise`, as [`advertised_host`] takes it.
fn parse_advertise(address: &str) -> Result<String, &'static str> {
    advertised_host(address)
        .map(|_| address.to_owned())
        .ok_or(ADVERTISE)
}

fn zone_labels(zone: Option<String>) -> BTreeMap<String, String> {
    zone.into_iter().map(|z| ("zone".to_owned(), z)).collect()
}

fn init(args: InitArgs) -> anyhow::Result<()> {
    let audit = audit_of(&args.mutation)?;
    let config = load_config(&args.config.config)?;
    let dry_run = args.mutation.dry_run;
    // Nothing here needs root: as root over the nonroot service's directory,
    // everything is read and written as its owner. A dry run gives up root
    // too, before it locks or reads that tree, and writes nothing (#1534).
    become_owner(data_owner(&config)?)?;
    // No daemon runs on a data directory that does not exist, and a dry run
    // does not make it.
    let _lock = if dry_run && !config.server.data_dir.exists() {
        None
    } else {
        Some(lock(&config)?)
    };
    let dir = cluster_dir(&config);
    if dir.join("member.json").exists() {
        return Err(already_member(&config.server.data_dir));
    }
    let gateway = gateway_of(&config, &args.advertise, args.gateway);
    let restored = recovery::plan(&config.server.data_dir, args.shards)?;
    let pinned = if restored.is_some() {
        Vec::new()
    } else {
        runtime()?.block_on(pinned_actors(&config, args.shards, dry_run))?
    };
    if dry_run {
        if let Some(plan) = restored {
            return plan.dry_run(
                &config.server.data_dir,
                [&args.advertise, &args.listen, &gateway],
                args.zone.as_deref(),
            );
        }
        print!(
            "{}",
            init_plan(
                &config.server.data_dir,
                args.shards,
                [&args.advertise, &args.listen, &gateway],
                pinned.len(),
                args.zone.as_deref(),
            )
        );
        return Ok(());
    }
    let cluster_id = hex(&random32()?[..8]);
    let node = if restored.is_some() {
        let id = u64::from_le_bytes(random32()?[..8].try_into()?);
        (id & ((1 << 51) - 1)) | (1 << 51)
    } else {
        1
    };
    let (ca, ca_key) = new_ca(&cluster_id)?;
    let (cert, key) = issue(&cluster_id, &ca_key, node)?;
    let member = MemberFile {
        cluster_id: cluster_id.clone(),
        node,
        listen: args.listen,
        gateway,
        advertise: args.advertise,
        shards: args.shards,
        recovery: restored
            .as_ref()
            .map(recovery::Plan::identity)
            .transpose()?,
    };
    let first = pb::ClusterMember {
        labels: zone_labels(args.zone),
        audit: Some(audit),
        ..record_of(&member)
    };
    // Refuse an insecure key path before recording the new membership.
    write_member_keys(&dir, &ca, &ca_key, &cert, &key, &hex(&random32()?))?;
    if let Some(plan) = &restored {
        plan.prepare(&dir, first)?;
    } else {
        runtime()?.block_on(append_records(&config, args.shards, &pinned, first.clone()))?;
        write_book(&dir, &[first], member.shards)?;
    }
    let state = kronik_cluster::raft::Persistent {
        configs: vec![(0, kronik_cluster::raft::Membership::voters([node]))],
        ..Default::default()
    };
    // Every shard's group, shard 0's with the node's log, starts with this
    // member as its one voter.
    let state = kronik_cluster::wire::encode_state(&state);
    for shard in 0..args.shards {
        write_private(&kronik_cluster::member::state_file(&dir, shard), &state)?;
    }
    write_private(
        &dir.join("member.json"),
        &serde_json::to_vec_pretty(&member)?,
    )?;
    if let Some(plan) = restored {
        runtime()?.block_on(plan.finish(&config, member.node))?;
    }
    println!(
        "cluster {cluster_id} initialised with {} shard{}; this node is member {node}{}",
        args.shards,
        if args.shards == 1 { "" } else { "s" },
        if pinned.is_empty() {
            String::new()
        } else {
            format!("; its {} actors stay on shard 0", pinned.len())
        }
    );
    Ok(())
}

/// What `init --dry-run` prints: the shards, member 1's addresses
/// (advertise, listen, gateway), the actors that stay on shard 0, and the
/// files and records `init` would write.
fn init_plan(
    data: &Path,
    shards: u32,
    [advertise, listen, gateway]: [&str; 3],
    pinned: usize,
    zone: Option<&str>,
) -> String {
    let dir = data.join(DIR);
    let states = if shards == 1 {
        "shard-0.state".to_owned()
    } else {
        format!("shard-0.state to shard-{}.state", shards - 1)
    };
    let mut records = Vec::new();
    if shards > 1 {
        records.push(format!("ClusterShards ({shards} shards)"));
        if pinned > 0 {
            records.push(format!(
                "ClusterPinned ({pinned} actors in {} record{})",
                pinned.div_ceil(PINNED_PER_RECORD),
                if pinned > PINNED_PER_RECORD { "s" } else { "" }
            ));
        }
    }
    records.push("ClusterMember (member 1, with this reason)".to_owned());
    format!(
        "Dry run: would make {data} the first member of a new cluster of {shards} shard{s}\n\
         member 1  advertise {advertise}, listen {listen}, gateway {gateway}{zone}\n\
         actors    {pinned} stay on shard 0\n\
         files     {dir}/: ca.pem, ca.key, node.pem, node.key, cluster.key, {states}, members, member.json\n\
         records   {records}, appended to {log}\n\
         Nothing was written.\n",
        data = data.display(),
        s = if shards == 1 { "" } else { "s" },
        dir = dir.display(),
        zone = zone.map_or_else(String::new, |z| format!(", zone {z}")),
        records = records.join(", "),
        log = data.join("branches/main/log").display(),
    )
}

/// How many actors one `ClusterPinned` record lists.
const PINNED_PER_RECORD: usize = 10_000;

/// The actors the node's log names, which stay on shard 0 in a cluster of
/// several shards; none for one shard, which holds every actor. Reads only.
///
/// A dry run reads the segments as `audit verify` does: a link, a FIFO, a
/// second hard link or an oversized file in a segment's place fails the read
/// at once, so a plan cannot hang while it holds the data lock (#1534).
async fn pinned_actors(
    config: &Config,
    shards: u32,
    dry_run: bool,
) -> anyhow::Result<Vec<pb::ActorRef>> {
    let dir = config.server.data_dir.join("branches/main/log");
    let mut actors = BTreeSet::new();
    if shards > 1 && dir.exists() {
        // The other shards copy the node's configuration from its log, too.
        let first = kronik_log::segment_starts(&dir)?.first().copied();
        if let Some(first) = first.filter(|first| *first > 1) {
            return Err(coded(compacted_log(first)));
        }
        let mut add = |a: Option<&pb::ActorRef>| {
            if let Some(a) = a {
                actors.insert((a.kind.clone(), a.key.clone()));
            }
        };
        let real = Env::real(tokio::runtime::Handle::current());
        let env = if dry_run {
            Env {
                fs: Arc::new(crate::cli::audit::RegularFiles(real.clone())),
                ..real
            }
        } else {
            real
        };
        kronik_log::LogReader::new(env, dir, "main")
            .read(1, u64::MAX, |c| {
                match &c.record {
                    Record::TurnBegin(b) => add(b.actor.as_ref()),
                    Record::TurnRecord(t) => {
                        add(t.actor.as_ref());
                        for m in t.messages.iter().chain(&t.compensations) {
                            add(m.to.as_ref());
                        }
                    }
                    _ => {}
                }
                Ok(())
            })
            .await
            .map_err(|e| anyhow!("reading the log: {e}"))?;
    }
    Ok(actors
        .into_iter()
        .map(|(kind, key)| pb::ActorRef { kind, key })
        .collect())
}

/// Appends the cluster's records to the node's log, which no daemon writes
/// now: with several shards, the shard count and the actors that stay on
/// shard 0 (`ClusterShards`, `ClusterPinned`); and member 1 with the
/// command's audit (`ClusterMember`).
async fn append_records(
    config: &Config,
    shards: u32,
    pinned: &[pb::ActorRef],
    first: pb::ClusterMember,
) -> anyhow::Result<()> {
    let env = Env::real(tokio::runtime::Handle::current());
    let mut log = replica_log(&config.server.data_dir);
    log.segment_max_bytes = config.log.segment_max_mb * 1024 * 1024;
    let (mut replica, _) = kronik_log::Replica::open(&env, log)
        .await
        .map_err(|e| anyhow!("opening the log: {e}"))?;
    let meta = |change| {
        Record::ClusterMeta(pb::ClusterMeta {
            change: Some(change),
        })
    };
    if shards > 1 {
        replica
            .append_record(&meta(pb::cluster_meta::Change::Shards(pb::ClusterShards {
                count: shards,
            })))
            .await
            .map_err(|e| anyhow!("writing the shard map: {e}"))?;
        for chunk in pinned.chunks(PINNED_PER_RECORD) {
            replica
                .append_record(&meta(pb::cluster_meta::Change::Pinned(pb::ClusterPinned {
                    actors: chunk.to_vec(),
                })))
                .await
                .map_err(|e| anyhow!("writing the pinned actors: {e}"))?;
        }
    }
    replica
        .append_record(&meta(pb::cluster_meta::Change::Member(first)))
        .await
        .map_err(|e| anyhow!("writing member 1: {e}"))?;
    Ok(())
}

/// The actors that stay on shard 0 whatever their hash, for an offline
/// command: those of the membership book that `serve` keeps. A member that
/// has not served yet has an empty book, and none.
pub(crate) fn member_pinned(data: &Path) -> std::io::Result<BTreeSet<kronik_core::ids::ActorRef>> {
    match replay_pinned(data) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        other => other,
    }
}

fn replay_pinned(data: &Path) -> std::io::Result<BTreeSet<kronik_core::ids::ActorRef>> {
    let book = std::fs::read(data.join(DIR).join("members"))?;
    let pinned = kronik_cluster::member::pinned_in(&book).map_err(std::io::Error::other)?;
    let actors = pinned.iter().map(kronik_core::ids::ActorRef::from_pb);
    Ok(actors.collect())
}

/// The data directory of shard `s` of the member whose own is `data`: shard
/// 0's is the member's.
pub(crate) fn shard_data(data: &Path, s: u32) -> PathBuf {
    match s {
        0 => data.to_path_buf(),
        s => shard_dir(data, s),
    }
}

fn record_of(m: &MemberFile) -> pb::ClusterMember {
    pb::ClusterMember {
        node: m.node,
        address: m.advertise.clone(),
        gateway: m.gateway.clone(),
        ..Default::default()
    }
}

/// The `members` file the member runtime starts from; it reads the shard
/// map from shard 0's log.
fn write_book(dir: &Path, members: &[pb::ClusterMember], shards: u32) -> anyhow::Result<()> {
    write_private(
        &dir.join("members"),
        &kronik_cluster::member::initial_book(members.to_vec(), shards, Vec::new()),
    )
    .context("writing the membership book")
}

fn load_member(dir: &Path) -> anyhow::Result<MemberFile> {
    serde_json::from_str(&read(dir, "member.json")?).context("member.json")
}

fn token(args: TokenArgs) -> anyhow::Result<()> {
    let config = load_config(&args.config.config)?;
    let dir = cluster_dir(&config);
    let member = require_member(&dir)?;
    let ttl = Duration::from_secs(args.ttl_minutes.saturating_mul(60));
    println!("{}", make_token(&dir, &member, ttl)?);
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct JoinRequest {
    token: String,
    advertise: String,
    gateway: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zone: Option<String>,
    /// The joining command's audit, which the member's record keeps; a node
    /// of an earlier version sends none.
    #[serde(default)]
    audit: Option<JoinAudit>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    accepts_recovery: bool,
}

/// [`pb::Audit`] in a [`JoinRequest`].
#[derive(Serialize, Deserialize)]
struct JoinAudit {
    token_id: String,
    reason: String,
    wall_time_ms: u64,
}

impl From<pb::Audit> for JoinAudit {
    fn from(a: pb::Audit) -> JoinAudit {
        JoinAudit {
            token_id: a.token_id,
            reason: a.reason,
            wall_time_ms: a.wall_time_ms,
        }
    }
}

impl From<JoinAudit> for pb::Audit {
    fn from(a: JoinAudit) -> pb::Audit {
        pb::Audit {
            token_id: a.token_id,
            reason: a.reason,
            wall_time_ms: a.wall_time_ms,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct JoinResponse {
    node: NodeId,
    cluster_id: String,
    ca: String,
    ca_key: String,
    cert: String,
    key: String,
    cluster_key: String,
    master_key: Option<String>,
    members: Vec<(NodeId, String, String)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    zones: BTreeMap<NodeId, String>,
    #[serde(default = "one")]
    shards: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<recovery::Plan>,
}

#[derive(Serialize, Deserialize)]
struct NotLeader {
    leader: Option<String>,
}

fn join(args: JoinArgs) -> anyhow::Result<()> {
    let audit = audit_of(&args.mutation)?;
    let config = load_config(&args.config.config)?;
    let owner = data_owner(&config)?;
    if owner.is_some() {
        // Root writes the cluster's master key where the nonroot service's
        // unit loads it from as a credential: only at a path that root alone
        // controls, as `serve --init --rootless` requires.
        crate::init::reject_key_in_data_directory(&config)?;
        crate::init::reject_key_in_writable_place(&config)?;
    }
    let dry_run = args.mutation.dry_run;
    let _lock = if dry_run && !config.server.data_dir.exists() {
        None
    } else {
        Some(lock(&config)?)
    };
    let dir = cluster_dir(&config);
    if dir.join("member.json").exists() {
        return Err(already_member(&config.server.data_dir));
    }
    recovery::require_empty(&config.server.data_dir)?;
    let log = config.server.data_dir.join("branches/main/log");
    if std::fs::read_dir(&log).is_ok_and(|mut d| d.next().is_some()) {
        return Err(coded(
            ApiError::new(
                ErrorCode::BadRequest,
                format!(
                    "{} holds a log: a joining node starts empty",
                    config.server.data_dir.display()
                ),
            )
            .with_hint(
                "Join from an empty data directory. Stop its daemon and remove the log first.",
            ),
        ));
    }
    let t = read_token(&args.join_token, None).map_err(|e| {
        coded(
            ApiError::new(ErrorCode::BadRequest, chain_line(&e)).with_hint(
                "Pass a token printed by `kronik cluster token` on a member, before it expires.",
            ),
        )
    })?;
    let pin: [u8; 32] = unhex(&t.ca_sha256)?
        .try_into()
        .map_err(|_| anyhow!("a malformed join token"))?;
    let tls = transport::pinned_config(pin)?;
    let gateway = gateway_of(&config, &args.advertise, args.gateway);
    if dry_run {
        let key = config
            .keys
            .master_key_file
            .as_deref()
            .ok_or_else(no_master_key_file)?;
        // The member in the token answers with a certificate of the token's
        // CA. The token is not presented, so it stays unused.
        runtime()?
            .block_on(transport::handshake(&t.address, tls))
            .map_err(|e| coded(daemon_unreachable(&t.address, &e)))?;
        print!(
            "{}",
            join_plan(
                &t,
                &config.server.data_dir,
                key,
                [&args.advertise, &args.listen, &gateway],
                args.zone.as_deref(),
            )
        );
        return Ok(());
    }
    let body = Bytes::from(serde_json::to_vec(&JoinRequest {
        token: args.join_token.trim().to_owned(),
        advertise: args.advertise.clone(),
        gateway: gateway.clone(),
        zone: args.zone.clone(),
        audit: Some(audit.into()),
        accepts_recovery: true,
    })?);
    // The runtime, and every thread it had, is gone before root is given up.
    let mut res = runtime()?.block_on(ask_to_join(t.address.clone(), tls, body))?;
    if res.zones.get(&res.node) != args.zone.as_ref() {
        eprintln!(
            "warning: the leader did not confirm the requested zone for member {}; \
             verify its label with `kronik cluster status` before relying on placement",
            res.node
        );
    }
    if let Some(material) = &res.master_key {
        let retry = || {
            format!(
                "Point [keys] master_key_file at the cluster's key or a path that does not exist. \
                 The member was added. Before retrying, retire the unused id on shard 0's leader \
                 with `kronik cluster leave --lost {} --reason <REASON>`.",
                res.node
            )
        };
        let path = config.keys.master_key_file.clone().ok_or_else(|| {
            coded(
                ApiError::new(
                    ErrorCode::BadRequest,
                    "the cluster uses a master key file: set [keys] master_key_file",
                )
                .with_hint(retry()),
            )
        })?;
        match std::fs::read_to_string(&path) {
            Ok(existing) if existing.trim() == material.trim() => {}
            Ok(_) => {
                return Err(coded(
                    ApiError::new(
                        ErrorCode::BadRequest,
                        format!("{} holds another master key", path.display()),
                    )
                    .with_hint(retry()),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                create_private_file(&path, material.as_bytes())
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
    become_owner(owner)?;
    write_member_keys(
        &dir,
        &res.ca,
        &res.ca_key,
        &res.cert,
        &res.key,
        &res.cluster_key,
    )?;
    let member = MemberFile {
        cluster_id: res.cluster_id.clone(),
        node: res.node,
        listen: args.listen,
        advertise: args.advertise,
        gateway,
        shards: res.shards,
        recovery: res
            .recovery
            .as_ref()
            .map(recovery::Plan::identity)
            .transpose()?,
    };
    let mut book: Vec<pb::ClusterMember> = res
        .members
        .iter()
        .map(|(node, address, gateway)| pb::ClusterMember {
            node: *node,
            address: address.clone(),
            gateway: gateway.clone(),
            labels: zone_labels(res.zones.remove(node)),
            ..Default::default()
        })
        .collect();
    book.push(pb::ClusterMember {
        labels: zone_labels(res.zones.remove(&member.node)),
        ..record_of(&member)
    });
    if let Some(plan) = res.recovery {
        plan.join(&config.server.data_dir, member.shards, book)?;
    } else {
        write_book(&dir, &book, member.shards)?;
    }
    write_private(
        &dir.join("member.json"),
        &serde_json::to_vec_pretty(&member)?,
    )?;
    println!(
        "joined cluster {} as member {}; start the daemon to catch up",
        res.cluster_id, res.node
    );
    Ok(())
}

/// A joiner without `[keys] master_key_file`, found by a dry run: `join`
/// would be refused after the leader added the member.
fn no_master_key_file() -> anyhow::Error {
    coded(
        ApiError::new(
            ErrorCode::BadRequest,
            "the cluster uses a master key file: set [keys] master_key_file",
        )
        .with_hint(
            "Set [keys] master_key_file to a path that does not exist yet and run the command \
             again. Nothing was written.",
        ),
    )
}

/// What `join --dry-run` prints once its checks passed: the token's
/// cluster, member and expiry, this member's addresses (advertise, listen,
/// gateway) and where the master key would go.
fn join_plan(
    t: &TokenBody,
    data: &Path,
    key: &Path,
    [advertise, listen, gateway]: [&str; 3],
    zone: Option<&str>,
) -> String {
    let left = t.expires_ms.saturating_sub(unix_ms()) / 60_000;
    let key_line = if key.exists() {
        format!(
            "{} exists: join accepts it only if it holds the cluster's key",
            key.display()
        )
    } else {
        format!(
            "the cluster's master key would be written to {}",
            key.display()
        )
    };
    format!(
        "Dry run: would join cluster {cluster} through {address}, which answered with the \
         token's CA\n\
         token     valid for {left} more minute{s}; not used\n\
         member    advertise {advertise}, listen {listen}, gateway {gateway}{zone}\n\
         data      {data} holds no log\n\
         key       {key_line}\n\
         Nothing was written.\n",
        cluster = t.cluster,
        zone = zone.map_or_else(String::new, |z| format!(", zone {z}")),
        address = t.address,
        s = if left == 1 { "" } else { "s" },
        data = data.display(),
    )
}

/// Asks the member in the token, and then the leader it names, to add this
/// one.
async fn ask_to_join(
    addr: String,
    tls: Arc<rustls::ClientConfig>,
    body: Bytes,
) -> anyhow::Result<JoinResponse> {
    join_via(addr, &RealClock::default(), async |addr| {
        transport::call(addr, tls.clone(), "/join", body.clone()).await
    })
    .await
}

async fn join_via(
    mut addr: String,
    clock: &dyn kronik_core::env::Clock,
    mut ask: impl AsyncFnMut(&str) -> Result<(u16, Bytes), transport::TransportError>,
) -> anyhow::Result<JoinResponse> {
    let mut deadline = None;
    let minutes = JOIN_LEADER_WAIT.as_secs() / 60;
    loop {
        let (status, reply) = ask(&addr)
            .await
            .map_err(|e| coded(daemon_unreachable(&addr, &e)))?;
        match status {
            200 => return serde_json::from_slice(&reply).context("join reply"),
            409 => {
                let nl: NotLeader = serde_json::from_slice(&reply).context("join reply")?;
                if let Some(leader) = nl.leader
                    && leader != addr
                {
                    addr = leader;
                    continue;
                }
                let until = *deadline.get_or_insert_with(|| {
                    eprintln!(
                        "waiting up to {minutes} minutes for a leader of shard 0 to accept the join"
                    );
                    clock.monotonic() + JOIN_LEADER_WAIT
                });
                let left = until.saturating_sub(clock.monotonic());
                clock.sleep(left.min(Duration::from_secs(1))).await;
                if clock.monotonic() >= until {
                    break;
                }
            }
            _ => {
                return Err(coded(
                    ApiError::new(
                        ErrorCode::BadRequest,
                        format!(
                            "joining {addr} was refused ({status}): {}",
                            String::from_utf8_lossy(&reply).trim()
                        ),
                    )
                    .with_hint(
                        "Read the refusal. A token from `kronik cluster token` joins one new node.",
                    ),
                ));
            }
        }
    }
    Err(coded(
        ApiError::new(
            ErrorCode::Unavailable,
            format!("shard 0 has no leader ready to accept the join after {minutes} minutes"),
        )
        .with_hint(
            "Check `kronik cluster status` on a running member. Once shard 0 has a leader, \
             retry `kronik cluster join` with a valid token.",
        ),
    ))
}

/// `0.0.0.0` and `[::]` are how a member listens on every interface. The
/// commands on this machine dial the loopback address of that port.
fn loopback(listen: &str) -> String {
    listen
        .replace("0.0.0.0", "127.0.0.1")
        .replace("[::]", "[::1]")
}

async fn status(args: ConfigArg, json: bool) -> anyhow::Result<()> {
    let config = load_config(&args.config)?;
    let dir = cluster_dir(&config);
    let member = require_member(&dir)?;
    let tls = transport::client_config(&identity(&dir)?)?;
    let mut v = member_status(&loopback(&member.listen), tls).await?;
    if config.ship.enabled && member.shards > 1 {
        let url = config
            .ship
            .url
            .as_deref()
            .context("[ship] enabled needs url")?;
        let remote = kronik_ship::Remote::open_existing(url, config.ship.endpoint.as_deref());
        backup::report(
            &mut v,
            remote.as_ref().ok(),
            &member.cluster_id,
            member.shards,
        )
        .await;
    }
    let text = if json {
        serde_json::to_string(&v)?
    } else {
        if let Some(warning) = zone_warning(&v) {
            eprintln!("warning: {warning}");
        }
        serde_json::to_string_pretty(&v)?
    };
    println!("{text}");
    Ok(())
}

fn zone_warning(status: &serde_json::Value) -> Option<String> {
    let zones: BTreeMap<_, _> = status["members"]
        .as_array()?
        .iter()
        .filter(|m| m["persisted_phase"] != "REMOVED")
        .filter_map(|m| Some((m["member_id"].as_u64()?, m["labels"]["zone"].as_str()?)))
        .collect();
    if zones.is_empty() {
        return None;
    }
    let count = zones.values().collect::<BTreeSet<_>>().len();
    if count < 3 {
        return Some(format!(
            "fewer than three distinct failure zones ({count} labeled); all members are \
             eligible to vote, without three-zone protection"
        ));
    }
    let pending = status["shards"]
        .as_array()?
        .iter()
        .filter_map(|shard| {
            let local = &shard["local"];
            let voters = local["voters"].as_array()?;
            let distinct = voters
                .iter()
                .filter_map(|id| zones.get(&id.as_u64()?))
                .collect::<BTreeSet<_>>();
            let committed =
                local["configuration_index"].as_u64()? <= local["commit_index"].as_u64()?;
            (!committed || voters.len() != 3 || distinct.len() != 3)
                .then_some(shard["shard_id"].as_u64()?)
        })
        .collect::<Vec<_>>();
    (!pending.is_empty()).then(|| {
        format!(
            "three voters in three zones not yet confirmed on this member for shards: {}",
            ranges(&pending)
        )
    })
}

/// The status of the member's daemon at `local`, asked over the cluster
/// port with the member's certificate.
async fn member_status(
    local: &str,
    tls: Arc<rustls::ClientConfig>,
) -> anyhow::Result<serde_json::Value> {
    let (code, body) = transport::call(local, tls, "/status", Bytes::new())
        .await
        .map_err(|e| coded(daemon_unreachable(local, &e)))?;
    if code != 200 {
        return Err(coded(
            ApiError::new(
                ErrorCode::BadRequest,
                format!(
                    "the member's daemon at {local} refused status ({code}): {}",
                    String::from_utf8_lossy(&body).trim()
                ),
            )
            .with_hint(
                "Run the command again once this member's daemon is serving the cluster port.",
            ),
        ));
    }
    Ok(serde_json::from_slice(&body)?)
}

/// What one answer of `/leave` means for the command.
#[derive(Debug)]
enum LeaveTurn {
    /// The member is out of every shard.
    Left,
    /// Ask again. `say` is a new line about what the wait is for.
    Again { say: Option<String> },
    /// Stop. The error is a [`Coded`] failure.
    Stop(anyhow::Error),
}

/// Whether `/leave` has been answered, and the last line printed about the wait.
#[derive(Default)]
struct LeaveWait {
    /// A 200 or 202 has been seen. A later transport error is the daemon
    /// restarting as it hands over shard 0, not a daemon that was never there.
    answered: bool,
    said: String,
}

fn say(wait: &mut LeaveWait, line: &str) -> Option<String> {
    if line == wait.said {
        None
    } else {
        wait.said = line.to_owned();
        Some(wait.said.clone())
    }
}

fn leave_gave_up(node: NodeId) -> ApiError {
    ApiError::new(
        ErrorCode::Unavailable,
        format!("could not confirm that member {node} left every shard after 3 minutes"),
    )
    .with_hint(
        "Keep the daemon running and retry the same `kronik cluster leave` command. \
         Check the shard leaders with `kronik cluster status` on the remaining members.",
    )
}

/// One answer from the member's daemon. A transport error fails the command
/// until the daemon has answered once (#1183): it restarts when it hands
/// over shard 0, and only that restart is waited out.
fn leave_turn(
    wait: &mut LeaveWait,
    addr: &str,
    answer: Result<(u16, Bytes), transport::TransportError>,
) -> LeaveTurn {
    match answer {
        Ok((200, _)) => {
            wait.answered = true;
            LeaveTurn::Left
        }
        Ok((202, body)) => {
            wait.answered = true;
            let text = String::from_utf8_lossy(&body);
            let text = text.trim();
            let text = if text.is_empty() {
                "waiting for this member to leave the cluster"
            } else {
                text
            };
            LeaveTurn::Again {
                say: say(wait, text),
            }
        }
        Ok((code, body)) => LeaveTurn::Stop(coded(
            ApiError::new(
                ErrorCode::BadRequest,
                format!(
                    "the daemon at {addr} refused the leave request ({code}): {}",
                    String::from_utf8_lossy(&body).trim()
                ),
            )
            .with_hint("Read the refusal. `kronik cluster status` asks this member the same way."),
        )),
        Err(e) if wait.answered => {
            let line = format!(
                "the member's daemon at {addr} stopped answering ({e}); waiting for it to come back"
            );
            LeaveTurn::Again {
                say: say(wait, &line),
            }
        }
        Err(e) => LeaveTurn::Stop(coded(daemon_unreachable(addr, &e))),
    }
}

/// Asks the local daemon until every shard has taken the member out.
async fn leave(args: LeaveArgs) -> anyhow::Result<()> {
    use prost::Message as _;
    let audit = audit_of(&args.mutation)?;
    let config = load_config(&args.config.config)?;
    let dir = cluster_dir(&config);
    let member = require_member(&dir)?;
    let tls = transport::client_config(&identity(&dir)?)?;
    let local = loopback(&member.listen);
    let target = args.lost.unwrap_or(member.node);
    let path = match args.lost {
        Some(id) if id == member.node => {
            return Err(coded(
                ApiError::new(ErrorCode::BadRequest, "--lost cannot name this member")
                    .with_hint("For a running member, use `kronik cluster leave` without --lost."),
            ));
        }
        Some(id) => format!("/leave-lost/{id}"),
        None => "/leave".to_owned(),
    };
    if args.mutation.dry_run {
        let status = member_status(&local, tls).await?;
        if let Some(id) = args.lost {
            let (has, _) = shards_of(&status, id);
            println!(
                "Dry run: would retire lost member {id} from cluster {}. Fence it first; \
                 never restart its old disk.\nIn this member's view, in {} shard(s): {}\n\
                 Nothing was written.",
                member.cluster_id,
                has.len(),
                ranges(&has)
            );
        } else {
            print!("{}", leave_plan(&status, &member));
        }
        return Ok(());
    }
    // The record that marks the member removed keeps this audit.
    let body = Bytes::from(audit.encode_to_vec());
    let mut wait = LeaveWait::default();
    for _ in 0..LEAVE_ATTEMPTS {
        let turn = leave_turn(
            &mut wait,
            &local,
            transport::call(&local, tls.clone(), &path, body.clone()).await,
        );
        match turn {
            LeaveTurn::Left => {
                if let Some(id) = args.lost {
                    println!(
                        "lost member {id} left cluster {}; keep it fenced. Join a replacement \
                         from an empty directory for a fresh id.",
                        member.cluster_id
                    );
                    return Ok(());
                }
                println!(
                    "member {} left cluster {}; stop its daemon. Its data directory keeps the \
                     cluster's data up to now and does not run as a node of its own.",
                    member.node, member.cluster_id
                );
                return Ok(());
            }
            LeaveTurn::Again { say } => {
                if let Some(line) = say {
                    println!("{line}");
                }
            }
            LeaveTurn::Stop(err) => return Err(err),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err(coded(leave_gave_up(target)))
}

/// The shards whose group has member `me`, and those of them it leads, as
/// a member's status (`/status`) shows them. A shard whose latest
/// configuration has not committed still has it: the leader uses that
/// configuration from when it appends it, but until a majority has it the
/// committed one counts `me`, and stopping `me` then can leave the group
/// without a quorum (#1540).
fn shards_of(status: &serde_json::Value, me: NodeId) -> (Vec<u64>, Vec<u64>) {
    let has_me = |list: &serde_json::Value| {
        list.as_array()
            .is_some_and(|l| l.iter().any(|v| v.as_u64() == Some(me)))
    };
    let shards = status["shards"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut has = Vec::new();
    let mut leads = Vec::new();
    for s in shards {
        let Some(id) = s["shard_id"].as_u64() else {
            continue;
        };
        let local = &s["local"];
        // A member of an earlier version names no configuration index.
        let uncommitted = local["configuration_index"].as_u64().unwrap_or(0)
            > local["commit_index"].as_u64().unwrap_or(0);
        if uncommitted || has_me(&local["voters"]) || has_me(&local["learners"]) {
            has.push(id);
        }
        if s["leader_member_id"].as_u64() == Some(me) {
            leads.push(id);
        }
    }
    (has, leads)
}

/// What `leave --dry-run` prints: the shards that have the member and the
/// ones it leads, which it would hand over first, as its daemon reports them.
fn leave_plan(status: &serde_json::Value, member: &MemberFile) -> String {
    let (has, leads) = shards_of(status, member.node);
    format!(
        "Dry run: member {node} would leave cluster {cluster}: the leader of shard 0 would mark \
         it removed, then it hands over the shards it leads and every shard takes it out\n\
         in        {in_count} shard{in_s}: {has}\n\
         leads     {lead_count} shard{lead_s}, handed over first: {leads}\n\
         Nothing was written.\n",
        node = member.node,
        cluster = member.cluster_id,
        in_count = has.len(),
        in_s = if has.len() == 1 { "" } else { "s" },
        has = ranges(&has),
        lead_count = leads.len(),
        lead_s = if leads.len() == 1 { "" } else { "s" },
        leads = ranges(&leads),
    )
}

fn identity(dir: &Path) -> anyhow::Result<Identity> {
    Ok(Identity {
        ca: read(dir, "ca.pem")?,
        cert: read(dir, "node.pem")?,
        key: read(dir, "node.key")?,
    })
}

type NodeSlot = Arc<OnceLock<Arc<kronik_sched::Node>>>;
type Ownership = Arc<std::sync::Mutex<Option<kronik_privacy::key_source::DataOwnership>>>;

/// A running member of the cluster, inside `kronik serve`.
pub struct Cluster {
    pub member: Arc<Member>,
    file: MemberFile,
    node: NodeSlot,
    /// The data directory's lock, from before the member opened the log
    /// until the node takes it over.
    ownership: Ownership,
    ctx: Arc<Ctx>,
    stop_shards: broadcast::Sender<()>,
    _listener: AbortOnDrop<()>,
    /// Shard 0's files, from when this member leads it.
    files: OnceLock<snapshots::Files>,
}

/// What the member's shard nodes share.
struct Ctx {
    backup: Option<backup::Backup>,
    env: Env,
    member: Arc<Member>,
    links: Arc<Links>,
    running: Arc<Running>,
    reports: Arc<Reports>,
    data: PathBuf,
    /// A shard node's configuration, but for its shard and log.
    template: kronik_sched::NodeConfig,
    gateway: kronik_gateway::GatewayConfig,
    handle: kronik_sched::Cluster,
    /// The way of the nodes of shards above 0 to the foreign actors.
    foreign: Arc<dyn ForeignHost>,
    prerequisites: Arc<Prerequisites>,
    /// Per shard: held by who may change the shard's files besides its log,
    /// the node while this member leads the shard, else the copying of its
    /// leader's snapshots.
    files: Vec<Arc<tokio::sync::Mutex<()>>>,
    /// Held while a snapshot is fetched: the shards share the disk.
    fetching: tokio::sync::Mutex<()>,
}

/// A shard's node and its gateway (none for shard 0's until it serves).
type Shard = (Arc<kronik_sched::Node>, Option<Arc<Gateway>>);

/// The nodes this member runs, by shard, with their gateways.
#[derive(Default)]
struct Running {
    nodes: std::sync::Mutex<std::collections::HashMap<u32, Shard>>,
}

impl Running {
    fn node(&self, shard: u32) -> Option<Arc<kronik_sched::Node>> {
        locked(&self.nodes).get(&shard).map(|(n, _)| n.clone())
    }

    fn gateway(&self, shard: u32) -> Option<Arc<Gateway>> {
        locked(&self.nodes).get(&shard).and_then(|(_, g)| g.clone())
    }

    fn set(&self, shard: u32, node: Arc<kronik_sched::Node>, gateway: Option<Arc<Gateway>>) {
        locked(&self.nodes).insert(shard, (node, gateway));
    }

    fn remove(&self, shard: u32) {
        locked(&self.nodes).remove(&shard);
    }
}

/// How late after its admission a cluster-paced send may go out: a member
/// whose answer from the leader of shard 0 took longer asks again.
const PACE_SLACK: Duration = Duration::from_millis(250);

/// The cluster's rate limiter, on the leader of shard 0: a new one, full,
/// for each term it leads, so a send paced by the previous leader counts.
struct Pacer {
    env: Env,
    current: std::sync::Mutex<Option<(u64, Arc<kronik_effects::rate::RateLimiter>)>>,
}

impl Pacer {
    fn limiter(&self, term: u64) -> Arc<kronik_effects::rate::RateLimiter> {
        let mut current = locked(&self.current);
        match &*current {
            Some((t, l)) if *t == term => l.clone(),
            _ => {
                let l = Arc::new(kronik_effects::rate::RateLimiter::with_slack(
                    self.env.clock.monotonic(),
                    PACE_SLACK,
                ));
                *current = Some((term, l.clone()));
                l
            }
        }
    }

    /// Admits one send under `rate` for `key`: how long it waited, or `None`
    /// when this member does not lead shard 0, or stopped leading it while
    /// the send waited. `led` is the term in which it leads it now.
    async fn admit(
        &self,
        led: impl Fn() -> Option<u64>,
        key: &str,
        rate: kronik_effects::Rate,
    ) -> Option<Duration> {
        let term = led()?;
        let limiter = self.limiter(term);
        let asked = self.env.clock.monotonic();
        // At most a few seconds, well inside the cluster port's request
        // timeout: a send not admitted by then asks again. A wait given up
        // admits nothing.
        let admitted = self
            .env
            .timeout(
                Duration::from_secs(5),
                limiter.acquire(self.env.clock.as_ref(), key, rate),
            )
            .await;
        if admitted.is_err() || led() != Some(term) {
            return None;
        }
        Some(self.env.clock.monotonic().saturating_sub(asked))
    }
}

/// The term in which `member` leads shard 0, while it does.
fn led_term(member: &Member) -> Option<u64> {
    let status = member.status();
    (status.role == Some(Role::Leader)).then_some(status.term)
}

/// The refusal of an operator's request from a member that does not lead
/// shard 0 any more: the API that authorized it was shard 0's leader's.
fn superseded() -> ApiError {
    ApiError::new(
        ErrorCode::NotLeader,
        "the member that took this request no longer leads shard 0",
    )
}

/// Refuses an operator's request that a member sent while it led shard 0 in
/// `term`, once this member knows a later term (#1995): a leader that was
/// stopped or cut off sends it before it hears of its successor.
fn still_leads(member: &Member, term: Option<u64>) -> Result<(), ApiError> {
    if term.is_some_and(|term| term < member.status().term) {
        return Err(superseded());
    }
    Ok(())
}

/// Whether `job` is an operator's message, which shard 0's API authorized.
fn from_operator(job: &kronik_sched::RemoteJob) -> bool {
    let kind = job.input.as_ref().and_then(|input| input.kind.as_ref());
    matches!(kind, Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Operator as i32)
}

/// Returns once a send is admitted: `ask` asks the leader of shard 0 once,
/// which answers how long the send waited there, or nothing.
async fn paced<F>(clock: &dyn kronik_core::env::Clock, ask: impl Fn() -> F)
where
    F: Future<Output = Option<Duration>>,
{
    loop {
        let asked = clock.monotonic();
        // The rest of the round trip is the network's. An answer that came
        // back later than the slack after its admission is not used: the
        // send could fall in a window the leader already filled.
        if let Some(waited) = ask().await {
            let trip = clock.monotonic().saturating_sub(asked);
            if trip.saturating_sub(waited) <= PACE_SLACK {
                return;
            }
        }
        clock.sleep(Duration::from_millis(50)).await;
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct PaceRequest {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(uint32, tag = "2")]
    count: u32,
    #[prost(uint64, tag = "3")]
    per_ms: u64,
}

impl PaceRequest {
    fn body(key: &str, rate: kronik_effects::Rate) -> Bytes {
        use prost::Message as _;
        let request = PaceRequest {
            key: key.to_owned(),
            count: rate.count,
            per_ms: rate.per.as_millis() as u64,
        };
        Bytes::from(request.encode_to_vec())
    }

    /// How long the send waited, from `/pace`'s answer to it.
    fn waited((status, body): (u16, Bytes)) -> Option<Duration> {
        let waited = <[u8; 8]>::try_from(body.as_ref()).ok()?;
        (status == 200).then(|| Duration::from_micros(u64::from_be_bytes(waited)))
    }
}

/// The epochs each shard's log holds, as its leader reported them to the
/// leader of shard 0, with their LSNs: shard → epoch → LSN.
#[derive(Default)]
struct Reports(
    std::sync::Mutex<std::collections::BTreeMap<u32, std::collections::BTreeMap<u64, u64>>>,
);

#[derive(Clone, PartialEq, prost::Message)]
struct Jobs {
    #[prost(message, repeated, tag = "1")]
    jobs: Vec<kronik_sched::RemoteJob>,
    /// A commit of shard 0 that has the keys the inputs are sealed with.
    #[prost(uint64, tag = "2")]
    keys: u64,
    /// For an operator's message, the term in which its sender leads shard 0
    /// ([`still_leads`]). An older sender leaves it out.
    #[prost(uint64, optional, tag = "3")]
    term: Option<u64>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Dones {
    #[prost(message, repeated, tag = "1")]
    dones: Vec<kronik_sched::RemoteDone>,
    /// As [`Jobs::keys`], for the answers.
    #[prost(uint64, tag = "2")]
    keys: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct WireHeader {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    value: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct WireRequest {
    #[prost(string, tag = "1")]
    method: String,
    #[prost(string, tag = "2")]
    path: String,
    #[prost(string, tag = "3")]
    query: String,
    #[prost(message, repeated, tag = "4")]
    headers: Vec<WireHeader>,
    #[prost(bytes = "vec", tag = "5")]
    body: Vec<u8>,
    #[prost(string, tag = "6")]
    peer: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct WireResponse {
    #[prost(uint32, tag = "1")]
    status: u32,
    #[prost(message, repeated, tag = "2")]
    headers: Vec<WireHeader>,
    #[prost(bytes = "vec", tag = "3")]
    body: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ApiRead {
    #[prost(string, tag = "1")]
    path: String,
    #[prost(string, tag = "2")]
    query: String,
    #[prost(bool, tag = "3")]
    pii: bool,
    /// Shard 0's secrets, to scrub the answer of; members hold them all.
    #[prost(message, repeated, tag = "4")]
    secrets: Vec<WireSecret>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct WireSecret {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}

/// `/resend/<shard>`: a resend of one of the shard's dead letters, which
/// shard 0's API authorized.
#[derive(Clone, PartialEq, prost::Message)]
struct ApiResend {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(message, optional, tag = "2")]
    audit: Option<pb::Audit>,
    #[prost(bool, tag = "3")]
    dry_run: bool,
    /// The caller's token, which the shard checks again
    /// ([`kronik_sched::RemoteJob::token`]); empty for the local operator.
    #[prost(string, tag = "4")]
    token: String,
    /// A commit of shard 0 whose token store has the token.
    #[prost(uint64, tag = "5")]
    commit: u64,
    /// As [`Jobs::term`].
    #[prost(uint64, optional, tag = "6")]
    term: Option<u64>,
}

/// `/records/<shard>`: the shard's records from LSN `next` on, for a page
/// of its events that shard 0's API makes.
#[derive(Clone, PartialEq, prost::Message)]
struct RecordsRequest {
    #[prost(uint64, optional, tag = "1")]
    next: Option<u64>,
}

/// The answer to [`RecordsRequest`] ([`kronik_api::events::ShardRecords`]).
#[derive(Clone, PartialEq, prost::Message)]
struct WireRecords {
    #[prost(string, tag = "1")]
    branch: String,
    #[prost(uint64, tag = "2")]
    applied: u64,
    #[prost(uint64, tag = "3")]
    retained_from: u64,
    /// The records after `after` were read.
    #[prost(bool, tag = "4")]
    scanned: bool,
    #[prost(uint64, tag = "5")]
    after: u64,
    #[prost(uint64, tag = "6")]
    scanned_through: u64,
    #[prost(message, repeated, tag = "7")]
    records: Vec<WireRecord>,
    /// The first and last LSN of the retention gap the read stepped over.
    #[prost(uint64, repeated, tag = "8")]
    gap: Vec<u64>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct WireRecord {
    #[prost(message, optional, tag = "1")]
    source: Option<pb::ActorSource>,
    #[prost(uint64, tag = "2")]
    segment: u64,
    #[prost(uint64, tag = "3")]
    offset: u64,
    #[prost(uint32, tag = "4")]
    kind: u32,
    #[prost(bytes = "vec", tag = "5")]
    record: Vec<u8>,
}

impl WireRecords {
    fn from_records(r: kronik_api::events::ShardRecords) -> WireRecords {
        let mut wire = WireRecords {
            branch: r.point.branch,
            applied: kronik_fleet::events::coordinate(r.point.source),
            retained_from: r.point.retained_from,
            ..WireRecords::default()
        };
        if let Some((after, page)) = r.scanned {
            wire.scanned = true;
            wire.after = after;
            wire.scanned_through = page.scanned_through;
            wire.gap = page
                .retention_gap
                .map(|(a, b)| vec![a, b])
                .unwrap_or_default();
            wire.records = page
                .records
                .into_iter()
                .map(|(source, c)| WireRecord {
                    source: Some(source),
                    segment: c.pos.segment,
                    offset: c.pos.offset,
                    kind: u32::from(c.record.kind()),
                    record: c.record.encode(),
                })
                .collect();
        }
        wire
    }

    /// The records `shard`'s leader read: their source is that shard's.
    fn into_records(
        self,
        shard: u32,
    ) -> Result<kronik_api::events::ShardRecords, kronik_core::error::ApiError> {
        use kronik_core::error::{ApiError, ErrorCode};
        let corrupt = |what: &str| {
            ApiError::new(
                ErrorCode::StorageCorrupt,
                format!("shard {shard}'s records: {what}"),
            )
        };
        let point = kronik_sched::ShardReadPoint {
            branch: self.branch,
            source: kronik_core::ids::SourcePos::Actor {
                shard: Some(shard),
                lsn: self.applied,
            },
            retained_from: self.retained_from,
        };
        if !self.scanned {
            return Ok(kronik_api::events::ShardRecords {
                point,
                scanned: None,
            });
        }
        let retention_gap = match self.gap.as_slice() {
            [] => None,
            [a, b] => Some((*a, *b)),
            _ => return Err(corrupt("a gap that is not one range")),
        };
        let records = self
            .records
            .into_iter()
            .map(|w| {
                let source = w
                    .source
                    .ok_or_else(|| corrupt("a record without a source"))?;
                let kind = u8::try_from(w.kind).map_err(|_| corrupt("a record kind"))?;
                let record =
                    Record::decode(kind, &w.record).map_err(|e| corrupt(&e.to_string()))?;
                let committed = kronik_log::Committed {
                    lsn: source.lsn,
                    pos: kronik_log::Position {
                        segment: w.segment,
                        offset: w.offset,
                    },
                    record,
                };
                Ok((source, committed))
            })
            .collect::<Result<_, ApiError>>()?;
        Ok(kronik_api::events::ShardRecords {
            point,
            scanned: Some((
                self.after,
                kronik_sched::ShardRecordPage {
                    records,
                    scanned_through: self.scanned_through,
                    retention_gap,
                },
            )),
        })
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct EpochReport {
    #[prost(uint32, tag = "1")]
    shard: u32,
    /// (epoch, LSN) pairs.
    #[prost(uint64, repeated, tag = "2")]
    epochs: Vec<u64>,
    #[prost(uint64, repeated, tag = "3")]
    lsns: Vec<u64>,
}

fn headers_to_wire(h: &[(String, String)]) -> Vec<WireHeader> {
    h.iter()
        .map(|(name, value)| WireHeader {
            name: name.clone(),
            value: value.clone(),
        })
        .collect()
}

fn headers_from_wire(h: Vec<WireHeader>) -> Vec<(String, String)> {
    h.into_iter().map(|w| (w.name, w.value)).collect()
}

fn not_leader_response(msg: &str) -> kronik_gateway::HttpResponse {
    gateway_error(&ApiError::new(ErrorCode::NotLeader, msg))
}

/// `e` as shard 0's gateway answers it.
fn gateway_error(e: &ApiError) -> kronik_gateway::HttpResponse {
    kronik_gateway::HttpResponse {
        status: e.code.http_status(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: e.to_json().to_string().into_bytes(),
    }
}

/// `PAYLOAD_TOO_LARGE` for an answer of the leader of `shard` that the
/// cluster port does not carry back (`why`): the leader did what it was
/// asked, and asking again gets the same answer, so it is not a leader to
/// wait for (#1647).
fn too_large_to_cross(shard: u32, why: &str) -> ApiError {
    ApiError::new(
        ErrorCode::PayloadTooLarge,
        format!("the answer of shard {shard}'s leader is too large for the cluster port: {why}"),
    )
    .with_hint(
        "The leader did what was asked, and asking again gets the same answer. An answer from \
         a shard that another member leads must be under 64 MiB.",
    )
}

/// Why a request to a shard's leader got no answer ([`call_leader`]).
#[derive(Debug)]
enum Unanswered {
    /// No stream opened: the request was not sent
    /// ([`transport::TransportError::Connect`]).
    NotSent(String),
    /// The leader may have had it: its answer was lost, or this member
    /// stopped hearing from it as the leader.
    Lost(String),
    /// The leader answered with more than the transport reads
    /// ([`transport::TransportError::TooLarge`]): asking again gets the
    /// same answer (#1516).
    TooLarge(String),
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = match self {
            Self::NotSent(why) | Self::Lost(why) | Self::TooLarge(why) => why,
        };
        f.write_str(why)
    }
}

/// `path` on member `leader` while this member hears from it as the leader
/// of `shard` ([`Member::while_leads`]): a leader that was cut off or
/// deposed is given up within an election timeout (#1077). `wait` bounds
/// the answer (`None`: what the request waits for has no bound of its own,
/// [`transport::call_within`]). A request that was not sent at all is told
/// from one the leader may have had ([`Unanswered`]).
async fn call_leader(
    member: &Member,
    tls: Arc<rustls::ClientConfig>,
    shard: u32,
    leader: &pb::ClusterMember,
    path: &str,
    body: Bytes,
    wait: Option<Duration>,
) -> Result<(u16, Bytes), Unanswered> {
    let call = transport::call_within(&leader.address, tls, path, body, wait);
    leader_answer(member, shard, leader, call).await
}

async fn forward_to_leader(
    member: &Member,
    links: &Links,
    shard: u32,
    leader: &pb::ClusterMember,
    path: &str,
    body: Bytes,
    wait: Duration,
) -> Result<(u16, Bytes), Unanswered> {
    let channel = links
        .forwards(leader.node, &leader.address)
        .ok_or_else(|| Unanswered::NotSent("the leader's address changed".into()))?;
    leader_answer(member, shard, leader, channel.call(path, body, wait)).await
}

async fn leader_answer(
    member: &Member,
    shard: u32,
    leader: &pb::ClusterMember,
    call: impl Future<Output = Result<(u16, Bytes), transport::TransportError>>,
) -> Result<(u16, Bytes), Unanswered> {
    match member.while_leads(shard, leader.node, call).await {
        Some(Err(transport::TransportError::Connect(why))) => Err(Unanswered::NotSent(why)),
        Some(Err(e @ transport::TransportError::TooLarge(_))) => {
            Err(Unanswered::TooLarge(e.to_string()))
        }
        Some(answer) => answer.map_err(|e| Unanswered::Lost(e.to_string())),
        None => Err(Unanswered::Lost(format!(
            "member {} no longer leads shard {shard}, or this member stopped hearing from it",
            leader.node
        ))),
    }
}

/// The answer of `shard`'s leader to `/records/<shard>` ([`ApiShards::records`]).
fn records_answer(
    shard: u32,
    answer: Result<(u16, Bytes), Unanswered>,
) -> Result<kronik_api::events::ShardRecords, ApiError> {
    use prost::Message as _;
    match answer {
        Ok((200, reply)) => WireRecords::decode(reply)
            .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?
            .into_records(shard),
        Ok((422, reply)) => Err(serde_json::from_slice(&reply).unwrap_or_else(|_| {
            ApiError::new(ErrorCode::Internal, "a shard's leader answered badly")
        })),
        // The leader answered, and would answer the same page again: not a
        // leader to wait for (#1516).
        Err(Unanswered::TooLarge(why)) => Err(ApiError::new(
            ErrorCode::PayloadTooLarge,
            format!("the leader of shard {shard} read a page of records too large to send: {why}"),
        )
        .with_hint(
            "That record cannot cross the cluster port; `kronik events webhooks status` shows \
             a webhook of this source waiting at it.",
        )),
        _ => Err(ApiError::new(
            ErrorCode::NotLeader,
            format!("the leader of shard {shard} did not answer; retry shortly"),
        )),
    }
}

/// [`Unanswered`] as [`kronik_sched::ClusterLink::run`] and [`call_shard`]
/// answer it (#1170, #1741). [`resend_answer`] handles lost answers itself.
/// A request that was not sent is the link's own `NOT_LEADER`, which says
/// no job was dispatched: the scheduler sends it again, as when no leader
/// was known. One the leader may have had is `UNAVAILABLE`: for an
/// operator's message, it says the message may have run. An answer too
/// large to read is `PAYLOAD_TOO_LARGE`, which the scheduler does not send
/// again (#1647).
fn as_shard_error(shard: u32, unanswered: Unanswered) -> ApiError {
    match unanswered {
        Unanswered::NotSent(why) => ApiError::new(ErrorCode::NotLeader, why),
        Unanswered::Lost(why) => ApiError::new(ErrorCode::Unavailable, why),
        Unanswered::TooLarge(why) => too_large_to_cross(shard, &why),
    }
}

/// The body of `/run/<shard>`. The cluster port reads at most
/// [`transport::MAX_BODY`] of it and refuses a larger one every time, so
/// such jobs are `PAYLOAD_TOO_LARGE`, neither encoded nor sent (#1646).
fn run_body(jobs: Jobs, shard: u32) -> Result<Bytes, kronik_core::error::ApiError> {
    use kronik_core::error::{ApiError, ErrorCode};
    use prost::Message as _;
    let len = jobs.encoded_len();
    if len > transport::MAX_BODY {
        return Err(ApiError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "inputs of {len} bytes for shard {shard} are more than the {} bytes the \
                 cluster port takes",
                transport::MAX_BODY
            ),
        ));
    }
    Ok(Bytes::from(jobs.encode_to_vec()))
}

/// [`call_leader`] of `shard`, for what its node answers. A size refusal
/// in either direction is final, even when the request never got there.
async fn call_shard(
    member: &Member,
    tls: Arc<rustls::ClientConfig>,
    shard: u32,
    path: &str,
    request: impl prost::Message,
    wait: Option<Duration>,
) -> Result<Bytes, ApiError> {
    if request.encoded_len() > transport::MAX_BODY {
        return Err(shard_request_too_large(path));
    }
    let leader = member
        .leader_of(shard)
        .filter(|m| m.node != member.id)
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::NotLeader,
                format!("shard {shard} has no leader now"),
            )
        })?;
    let body = Bytes::from(request.encode_to_vec());
    drop(request);
    let answer = call_leader(member, tls, shard, &leader, path, body, wait).await;
    shard_answer(shard, &leader.address, path, answer)
}

fn shard_request_too_large(path: &str) -> ApiError {
    ApiError::new(
        ErrorCode::PayloadTooLarge,
        format!("the request to {path} exceeds the cluster port's 64 MiB limit"),
    )
}

/// A size refusal from the leader has the same result as the local check.
fn shard_answer(
    shard: u32,
    leader: &str,
    path: &str,
    answer: Result<(u16, Bytes), Unanswered>,
) -> Result<Bytes, ApiError> {
    let (status, reply) = answer.map_err(|e| as_shard_error(shard, e))?;
    match status {
        200 => Ok(reply),
        400 if reply.as_ref() == transport::BODY_TOO_LARGE => Err(shard_request_too_large(path)),
        503 => Err(ApiError::new(
            ErrorCode::NotLeader,
            format!("member {leader} does not lead shard {shard}"),
        )),
        _ => Err(ApiError::new(
            ErrorCode::Internal,
            String::from_utf8_lossy(&reply).into_owned(),
        )),
    }
}

/// The member's side of its shard nodes (kronik_sched::ClusterLink), and
/// their way to the foreign actors, which run on the member that leads
/// shard 0 (ADR 0180).
struct Link {
    member: Arc<Member>,
    links: Arc<Links>,
    running: Arc<Running>,
    pacer: Arc<Pacer>,
    data: PathBuf,
    prerequisites: Arc<Prerequisites>,
}

impl kronik_sched::ClusterLink for Link {
    fn shards(&self) -> u32 {
        self.member.shards()
    }

    fn shard_of(&self, actor: &kronik_core::ids::ActorRef) -> u32 {
        self.member.shard_of(actor)
    }

    fn barrier_epoch(&self) -> u64 {
        self.member.barrier_epoch()
    }

    fn rebase(
        &self,
        cmd: kronik_sched::RebaseCommand,
    ) -> BoxFuture<'static, Result<bool, ApiError>> {
        rebase::send(self, cmd)
    }

    fn run(
        &self,
        shard: u32,
        jobs: Vec<kronik_sched::RemoteJob>,
    ) -> BoxFuture<'static, Result<Vec<kronik_sched::RemoteDone>, kronik_core::error::ApiError>>
    {
        use kronik_core::error::{ApiError, ErrorCode};
        use prost::Message as _;
        let callers = callers(&self.member, &jobs);
        let operator = jobs.iter().any(from_operator);
        let term = led_term(&self.member).filter(|_| operator);
        if operator && term.is_none() {
            return Box::pin(std::future::ready(Err(superseded())));
        }
        let (running, data) = (self.running.clone(), self.data.clone());
        // Blobs between this member's own nodes come from its stores.
        if let Some(node) = self.running.node(shard) {
            return Box::pin(async move {
                let dones = run_brought(&node, &data, jobs, None, shard).await;
                bring_answers(&running, &data, &callers, &dones, None).await?;
                Ok(dones)
            });
        }
        let leader = self
            .member
            .leader_of(shard)
            .filter(|m| m.node != self.member.id);
        let (member, tls) = (self.member.clone(), self.links.client_config());
        let slot = self.prerequisites.slot.clone();
        Box::pin(async move {
            let keys = member.meta().commit();
            let body = run_body(Jobs { jobs, keys, term }, shard)?;
            let leader = leader.ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotLeader,
                    format!("shard {shard} has no leader now"),
                )
            })?;
            let path = format!("/run/{shard}");
            // No answer timeout: the inputs wait for their turns to commit,
            // as on the caller's own shard. A call is bounded by its effect
            // timeout around this, the rest by nothing but the leader's
            // lease and the connection's pings (ADR 0173, #1081).
            let (status, reply) =
                call_leader(&member, tls.clone(), shard, &leader, &path, body, None)
                    .await
                    .map_err(|unanswered| as_shard_error(shard, unanswered))?;
            match status {
                200 => {
                    let Dones { mut dones, keys } = Dones::decode(reply)
                        .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
                    wait_keys(&member, &slot, keys_of_dones(&mut dones), keys).await;
                    let callee = blob_from(leader.address.clone(), tls);
                    bring_answers(&running, &data, &callers, &dones, Some(callee)).await?;
                    Ok(dones)
                }
                503 => Err(ApiError::new(
                    ErrorCode::NotLeader,
                    format!("member {} does not lead shard {shard}", leader.address),
                )),
                _ => Err(ApiError::new(
                    ErrorCode::Internal,
                    String::from_utf8_lossy(&reply).into_owned(),
                )),
            }
        })
    }

    fn secrets(
        &self,
    ) -> BoxFuture<'static, Result<Arc<kronik_privacy::SecretStore>, kronik_core::error::ApiError>>
    {
        use kronik_core::error::{ApiError, ErrorCode};
        let own = self.running.node(0).and_then(|n| n.secrets().cloned());
        let p = self.prerequisites.clone();
        Box::pin(async move {
            if let Some(store) = own {
                return Ok(store);
            }
            let unavailable = |e| ApiError::new(ErrorCode::Unavailable, e);
            p.master().await.map_err(unavailable)?;
            let env = p.env.clone();
            env.blocking("secret-copy", move || p.secret_copy())
                .await
                .unwrap_or_else(|| Err("the worker stopped".into()))
                .map(Arc::new)
                .map_err(unavailable)
        })
    }

    fn secret(
        &self,
        query: kronik_sched::secrets::SecretQuery,
    ) -> BoxFuture<'static, Result<kronik_sched::secrets::SecretAnswer, kronik_core::error::ApiError>>
    {
        use kronik_core::error::{ApiError, ErrorCode};
        use prost::Message as _;
        if let Some(node) = self.running.node(0) {
            return Box::pin(async move { Ok(node.answer_secret(query).await) });
        }
        let leader = self.member.leader().filter(|m| m.node != self.member.id);
        let (member, tls) = (self.member.clone(), self.links.client_config());
        Box::pin(async move {
            let leader = leader
                .ok_or_else(|| ApiError::new(ErrorCode::NotLeader, "shard 0 has no leader now"))?;
            let body = Bytes::from(query.encode_to_vec());
            let wait = Some(REQUEST_TIMEOUT);
            let (status, reply) = call_leader(&member, tls, 0, &leader, "/secret", body, wait)
                .await
                .map_err(|e| ApiError::new(ErrorCode::Unavailable, e.to_string()))?;
            match status {
                200 => kronik_sched::secrets::SecretAnswer::decode(reply)
                    .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string())),
                _ => Err(ApiError::new(
                    ErrorCode::NotLeader,
                    format!("member {} answered {status}", leader.address),
                )),
            }
        })
    }

    fn privacy(
        &self,
        shard: u32,
        query: kronik_sched::PrivacyQuery,
    ) -> BoxFuture<'static, Result<kronik_sched::PrivacyAnswer, kronik_core::error::ApiError>> {
        use prost::Message as _;
        let node = self.running.node(shard);
        let (member, tls) = (self.member.clone(), self.links.client_config());
        Box::pin(async move {
            let answer = match node {
                Some(node) => node.answer_privacy(query).await,
                None => {
                    let path = format!("/privacy/{shard}");
                    let wait = query.is_short().then_some(REQUEST_TIMEOUT);
                    let reply = call_shard(&member, tls, shard, &path, query, wait).await?;
                    kronik_sched::PrivacyAnswer::decode(reply).map_err(|e| {
                        kronik_core::error::ApiError::new(
                            kronik_core::error::ErrorCode::Internal,
                            e.to_string(),
                        )
                    })?
                }
            };
            member.wait_committed(answer.lsn).await;
            Ok(answer)
        })
    }

    fn gateway(
        &self,
        call: kronik_sched::GatewayCall,
    ) -> BoxFuture<'static, Result<kronik_sched::GatewayAnswer, kronik_core::error::ApiError>> {
        use prost::Message as _;
        if let Some(node) = self.running.node(0) {
            return Box::pin(async move { node.hub().answer(call).await });
        }
        let (member, tls) = (self.member.clone(), self.links.client_config());
        let wait = Some(REQUEST_TIMEOUT + call.wait());
        Box::pin(async move {
            let reply = call_shard(&member, tls, 0, "/connections", call, wait).await?;
            kronik_sched::GatewayAnswer::decode(reply).map_err(|e| {
                kronik_core::error::ApiError::new(
                    kronik_core::error::ErrorCode::Internal,
                    e.to_string(),
                )
            })
        })
    }

    /// `send` and `resend` need the scope `operate`, as in the API.
    fn operator(
        &self,
        token: &str,
        execution: kronik_core::authority::AuthLease,
    ) -> Result<kronik_core::authority::AuthLease, kronik_core::error::ApiError> {
        let operate = kronik_api::auth::Scope::Operate;
        self.prerequisites
            .tokens
            .authority(token, operate, execution)
    }

    fn pace(&self, key: String, rate: kronik_effects::Rate) -> BoxFuture<'static, ()> {
        let (member, pacer, tls) = (
            self.member.clone(),
            self.pacer.clone(),
            self.links.client_config(),
        );
        Box::pin(async move {
            let ask = || async {
                let leader = member.leader()?;
                if leader.node == member.id {
                    return pacer.admit(|| led_term(&member), &key, rate).await;
                }
                let body = PaceRequest::body(&key, rate);
                let wait = Some(REQUEST_TIMEOUT);
                let answer =
                    call_leader(&member, tls.clone(), 0, &leader, "/pace", body, wait).await;
                PaceRequest::waited(answer.ok()?)
            };
            paced(pacer.env.clock.as_ref(), ask).await;
        })
    }
}

/// `/foreign`: a call to a foreign actor, for the member that runs it.
#[derive(Clone, PartialEq, prost::Message)]
struct ForeignCall {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    method: String,
    #[prost(string, tag = "3")]
    url: String,
    #[prost(message, repeated, tag = "4")]
    headers: Vec<WireHeader>,
    #[prost(bytes = "bytes", tag = "5")]
    body: Bytes,
    #[prost(uint64, tag = "6")]
    max_response_bytes: u64,
    /// After which the caller has given up.
    #[prost(uint64, tag = "7")]
    timeout_ms: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ForeignAnswer {
    #[prost(uint32, tag = "1")]
    status: u32,
    #[prost(message, repeated, tag = "2")]
    headers: Vec<WireHeader>,
    #[prost(bytes = "bytes", tag = "3")]
    body: Bytes,
    /// The error in place of a response: not sent, outcome unknown, or too
    /// large a response.
    #[prost(string, optional, tag = "4")]
    connect: Option<String>,
    #[prost(string, optional, tag = "5")]
    io: Option<String>,
    #[prost(bool, tag = "6")]
    too_large: bool,
}

impl ForeignAnswer {
    fn new(answered: Result<HttpResponse, NetError>) -> ForeignAnswer {
        use prost::Message as _;
        let mut answer = ForeignAnswer::default();
        match answered {
            Ok(r) => {
                answer.status = u32::from(r.status);
                answer.headers = wire_headers(r.headers);
                answer.body = r.body;
            }
            Err(NetError::Connect(e)) => answer.connect = Some(e),
            Err(NetError::Io(e)) => answer.io = Some(e),
            Err(NetError::TooLarge) => answer.too_large = true,
        }
        // The sandbox has run. Count the status, headers and framing too,
        // before allocating a wire copy the caller cannot read (#1741).
        if answer.encoded_len() > transport::MAX_BODY {
            return ForeignAnswer {
                too_large: true,
                ..Default::default()
            };
        }
        answer
    }

    fn answered(self) -> Result<HttpResponse, NetError> {
        if let Some(e) = self.connect {
            return Err(NetError::Connect(e));
        }
        if let Some(e) = self.io {
            return Err(NetError::Io(e));
        }
        if self.too_large {
            return Err(NetError::TooLarge);
        }
        Ok(HttpResponse {
            status: u16::try_from(self.status)
                .map_err(|e| NetError::Io(format!("a response's status: {e}")))?,
            headers: plain_headers(self.headers),
            body: self.body,
        })
    }
}

fn wire_headers(headers: Vec<(String, String)>) -> Vec<WireHeader> {
    headers
        .into_iter()
        .map(|(name, value)| WireHeader { name, value })
        .collect()
}

fn plain_headers(headers: Vec<WireHeader>) -> Vec<(String, String)> {
    headers.into_iter().map(|h| (h.name, h.value)).collect()
}

/// The foreign actors of the node of shard 0, as it reaches them.
async fn foreign_http(
    node: &kronik_sched::Node,
    name: &str,
    req: HttpRequest,
) -> Result<HttpResponse, NetError> {
    match node.foreign_host() {
        Some(host) => host.http(name, req).await,
        None => Err(kronik_effects::foreign::unavailable(
            name,
            "foreign actors are not available on the member that leads shard 0",
        )),
    }
}

/// `/foreign`: a call from an actor of another shard ([`Link`]).
async fn serve_foreign(running: &Running, body: Bytes) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let Some(node) = running.node(0) else {
        return Ok((503, Bytes::from_static(b"not the leader of shard 0")));
    };
    let call = ForeignCall::decode(body).context("foreign call")?;
    let req = HttpRequest {
        method: call.method,
        url: call.url,
        headers: plain_headers(call.headers),
        body: call.body,
        max_response_bytes: call.max_response_bytes,
    };
    let timeout = Duration::from_millis(call.timeout_ms);
    let answered = foreign_http(&node, &call.name, req);
    let answered = match node.env().timeout(timeout, answered).await {
        Ok(answered) => answered,
        Err(_) => Err(NetError::Io("the caller has given up".into())),
    };
    let answer = ForeignAnswer::new(answered);
    Ok((200, Bytes::from(answer.encode_to_vec())))
}

impl ForeignHost for Link {
    /// Shard 0's node starts and stops them.
    fn reconcile(
        &self,
        _declared: kronik_effects::foreign::Declarations,
        _secrets: Option<kronik_effects::foreign::SecretSource>,
    ) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    fn http(
        &self,
        name: &str,
        req: HttpRequest,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        self.http_within(name, req, REQUEST_TIMEOUT)
    }

    fn http_within(
        &self,
        name: &str,
        req: HttpRequest,
        timeout: Duration,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        use prost::Message as _;
        let name = name.to_owned();
        if let Some(node) = self.running.node(0) {
            return Box::pin(async move { foreign_http(&node, &name, req).await });
        }
        let (member, tls) = (self.member.clone(), self.links.client_config());
        Box::pin(async move {
            let call = ForeignCall {
                name: name.clone(),
                method: req.method,
                url: req.url,
                headers: wire_headers(req.headers),
                body: req.body,
                max_response_bytes: req.max_response_bytes,
                timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            };
            // The call's effect timeout, around this, bounds the wait.
            let reply = call_shard(&member, tls, 0, "/foreign", call, None)
                .await
                .map_err(|e| match e.code {
                    ErrorCode::NotLeader => kronik_effects::foreign::unavailable(&name, &e.message),
                    // A member running an earlier version can still send
                    // the whole oversized answer.
                    ErrorCode::PayloadTooLarge => NetError::TooLarge,
                    _ => NetError::Io(e.message),
                })?;
            ForeignAnswer::decode(reply)
                .map_err(|e| NetError::Io(e.to_string()))?
                .answered()
        })
    }
}

/// `NOT_LEADER` with `msg`, as the API answers it.
fn api_not_leader(msg: String) -> kronik_api::ApiResponse {
    api_error(&ApiError::new(ErrorCode::NotLeader, msg))
}

/// `e` as the API answers it.
fn api_error(e: &ApiError) -> kronik_api::ApiResponse {
    kronik_api::ApiResponse {
        status: e.code.http_status(),
        content_type: "application/json",
        resend: None,
        body: e.to_json().to_string().into_bytes(),
    }
}

/// A read of a shard another member leads (`/api/<shard>`). The inventory
/// limit counts only values. The port also counts their names, the rest of
/// the read and the protobuf framing (#1740).
async fn forward_read(
    shard: u32,
    read: ApiRead,
    post: impl AsyncFnOnce(Bytes) -> Result<(u16, Bytes), Unanswered>,
) -> kronik_api::ApiResponse {
    use prost::Message as _;
    let too_large = || {
        api_error(
            &ApiError::new(
                ErrorCode::PayloadTooLarge,
                format!("the read of shard {shard} is too large for the cluster port"),
            )
            .with_hint(
                "The whole request must fit in 64 MiB, including shard 0's scrub inventory. \
                 Sending the same read again with this inventory will fail.",
            ),
        )
    };
    if read.encoded_len() > transport::MAX_BODY {
        return too_large();
    }
    let body = Bytes::from(read.encode_to_vec());
    drop(read);
    let answer = post(body).await;
    if matches!(&answer, Ok((400, body)) if body.as_ref() == transport::BODY_TOO_LARGE) {
        return too_large();
    }
    read_answer(shard, answer)
}

/// A read can be repeated after a lost answer. An answer too large for
/// the cluster port stays `PAYLOAD_TOO_LARGE` (#1647).
fn read_answer(shard: u32, answer: Result<(u16, Bytes), Unanswered>) -> kronik_api::ApiResponse {
    match answer {
        Ok((200, reply)) => api_answer(reply, || {
            api_not_leader("a shard's leader answered badly; retry shortly".into())
        }),
        Err(Unanswered::TooLarge(why)) => api_error(&too_large_to_cross(shard, &why)),
        _ => api_not_leader(format!(
            "the leader of shard {shard} did not answer; retry shortly"
        )),
    }
}

/// [`serve_resend`] wraps every result of `resend_shard` in a 200, even
/// an API error. Any other status on the cluster port is a refusal before
/// dispatch. Only a lost or unreadable answer leaves a resend in doubt.
fn resend_answer(
    shard: u32,
    dry_run: bool,
    answer: Result<(u16, Bytes), Unanswered>,
) -> kronik_api::ApiResponse {
    let lost = || {
        if dry_run {
            return api_not_leader(format!(
                "the leader of shard {shard} did not return a result for the dry run"
            ));
        }
        let mut response = api_error(
            &ApiError::new(
                ErrorCode::NotLeader,
                format!(
                    "the reply from shard {shard} was lost and the resend may have run. \
                     Check `kronik dead-letters list`"
                ),
            )
            .with_hint("Check the dead letter's RESENT AS column before trying again."),
        );
        response.resend = Some(ResendStatus::Unknown);
        response
    };
    match answer {
        Ok((200, reply)) => api_answer(reply, lost),
        Ok((503, _)) => api_not_leader(format!(
            "the member does not lead shard {shard} now. The request did not start"
        )),
        Ok((status, _)) => api_not_leader(format!(
            "the member refused the request for shard {shard} before it started (HTTP {status})"
        )),
        Err(Unanswered::Lost(_)) => lost(),
        Err(e) => api_error(&as_shard_error(shard, e)),
    }
}

/// The API's answer a shard's leader sent back ([`WireResponse`]).
fn api_answer(
    reply: Bytes,
    invalid: impl FnOnce() -> kronik_api::ApiResponse,
) -> kronik_api::ApiResponse {
    use prost::Message as _;
    match WireResponse::decode(reply) {
        // An empty protobuf decodes with status zero.
        Ok(r) if (100..=599).contains(&r.status) => kronik_api::ApiResponse {
            status: r.status as u16,
            content_type: if r.headers.iter().any(|h| h.value == "text/markdown") {
                "text/markdown"
            } else {
                "application/json"
            },
            resend: r
                .headers
                .into_iter()
                .find(|h| h.name == kronik_gateway::TURN_ID_HEADER)
                .map(|h| ResendStatus::Recorded(h.value)),
            body: r.body,
        },
        _ => invalid(),
    }
}

impl Router {
    /// A copy of the file that the shard's leader sends (`/blob/<name>`),
    /// opened with shard 0's node, whose keystore is the member's (#1622).
    fn fetch_blob(
        &self,
        shard: u32,
        meta: kronik_blob::BlobMeta,
    ) -> BoxFuture<'static, Result<kronik_blob::BlobReader, ApiError>> {
        let here = self.running.node(0);
        let leader = self
            .member
            .leader_of(shard)
            .filter(|m| m.node != self.member.id);
        let tls = self.links.client_config();
        Box::pin(async move {
            let not_leader = |msg: String| ApiError::new(ErrorCode::NotLeader, msg);
            let here = here.ok_or_else(|| {
                not_leader("this member does not lead shard 0 now; retry shortly".into())
            })?;
            let leader = leader.ok_or_else(|| {
                not_leader(format!("shard {shard} has no leader now; retry shortly"))
            })?;
            let store = here.blob_store().ok_or_else(|| {
                ApiError::new(
                    ErrorCode::BlobNotFound,
                    format!("this node has no blob store to read blob {} with", meta.id),
                )
            })?;
            let get = blob_from(leader.address, tls);
            let fetched = async {
                store
                    .prepare(&kronik_blob::Space::Main)
                    .await
                    .map_err(|e| e.to_string())?;
                let part = store.part_path().map_err(|e| e.to_string())?;
                blobs::fetch_open(&*here.env().fs, |at| get(&meta, at), &meta, part).await
            };
            let file = fetched.await.map_err(|e| {
                ApiError::new(
                    ErrorCode::Unavailable,
                    format!("fetching a blob from the leader of shard {shard}: {e}"),
                )
            })?;
            here.blob_copy(&meta, file).await
        })
    }
}

impl kronik_api::ApiShards for Router {
    fn count(&self) -> u32 {
        self.member.shards()
    }

    fn remote(&self, actor: &kronik_core::ids::ActorRef) -> Option<u32> {
        let shard = self.member.shard_of(actor);
        (shard != 0).then_some(shard)
    }

    fn committed(&self, shard: u32) -> Option<u64> {
        self.member.group(shard).map(|g| g.status().commit)
    }

    fn blob(
        &self,
        shard: u32,
        row: kronik_api::BlobRow,
    ) -> BoxFuture<'static, Result<(kronik_api::BlobRow, kronik_api::BlobReader), ApiError>> {
        if let Some(node) = self.running.node(shard) {
            return Box::pin(async move { node.blob_content(&row.hash).await });
        }
        let meta = match kronik_sched::Node::blob_meta(&row) {
            Ok(meta) => meta,
            Err(e) => return Box::pin(std::future::ready(Err(e))),
        };
        let reader = self.fetch_blob(shard, meta);
        Box::pin(async move { Ok((row, reader.await?)) })
    }

    fn resend(
        &self,
        shard: u32,
        id: String,
        audit: pb::Audit,
        dry_run: bool,
        token: String,
    ) -> BoxFuture<'static, kronik_api::ApiResponse> {
        use prost::Message as _;
        let Some(term) = led_term(&self.member) else {
            return Box::pin(std::future::ready(api_error(&superseded())));
        };
        if let Some(node) = self.running.node(shard) {
            return Box::pin(async move {
                kronik_api::Api::resend_shard(node, &id, audit, dry_run, &token).await
            });
        }
        let leader = self
            .member
            .leader_of(shard)
            .filter(|m| m.node != self.member.id);
        let (member, tls) = (self.member.clone(), self.links.client_config());
        Box::pin(async move {
            let Some(leader) = leader else {
                return api_not_leader(format!("shard {shard} has no leader now; retry shortly"));
            };
            let body = ApiResend {
                id,
                audit: Some(audit),
                dry_run,
                token,
                commit: member.meta().commit(),
                term: Some(term),
            };
            let path = format!("/resend/{shard}");
            // No answer timeout: the resend waits for its turn, as an input
            // for another shard does (ADR 0173).
            let body = Bytes::from(body.encode_to_vec());
            let answer = call_leader(&member, tls, shard, &leader, &path, body, None).await;
            resend_answer(shard, dry_run, answer)
        })
    }

    fn records(
        &self,
        shard: u32,
        next: Option<u64>,
    ) -> BoxFuture<'static, Result<kronik_api::events::ShardRecords, kronik_core::error::ApiError>>
    {
        use kronik_core::error::{ApiError, ErrorCode};
        use prost::Message as _;
        if let Some(node) = self.running.node(shard) {
            return Box::pin(async move { kronik_api::events::shard_records(&node, next).await });
        }
        let leader = self
            .member
            .leader_of(shard)
            .filter(|m| m.node != self.member.id);
        let (member, links) = (self.member.clone(), self.links.clone());
        Box::pin(async move {
            let not_leader = |msg: String| ApiError::new(ErrorCode::NotLeader, msg);
            let leader = leader.ok_or_else(|| {
                not_leader(format!("shard {shard} has no leader now; retry shortly"))
            })?;
            let body = Bytes::from(RecordsRequest { next }.encode_to_vec());
            let path = format!("/records/{shard}");
            let answer = forward_to_leader(
                &member,
                &links,
                shard,
                &leader,
                &path,
                body,
                REQUEST_TIMEOUT,
            )
            .await;
            records_answer(shard, answer)
        })
    }

    fn read(
        &self,
        shard: u32,
        path: String,
        query: String,
        pii: bool,
        secrets: kronik_api::SecretInventory,
    ) -> BoxFuture<'static, kronik_api::ApiResponse> {
        if let Some(node) = self.running.node(shard) {
            return Box::pin(async move {
                kronik_api::Api::read_shard(node, &path, &query, pii, secrets).await
            });
        }
        let leader = self
            .member
            .leader_of(shard)
            .filter(|m| m.node != self.member.id);
        let (member, links) = (self.member.clone(), self.links.clone());
        Box::pin(async move {
            let Some(leader) = leader else {
                return api_not_leader(format!("shard {shard} has no leader now; retry shortly"));
            };
            let read = ApiRead {
                path,
                query,
                pii,
                secrets: secrets
                    .iter()
                    .map(|(name, value)| WireSecret {
                        name: name.clone(),
                        value: value.to_vec(),
                    })
                    .collect(),
            };
            let path = format!("/api/{shard}");
            forward_read(shard, read, async |body| {
                forward_to_leader(
                    &member,
                    &links,
                    shard,
                    &leader,
                    &path,
                    body,
                    REQUEST_TIMEOUT,
                )
                .await
            })
            .await
        })
    }
}

/// The largest body a request for another member's shard carries over the
/// cluster port (#1327): the port's limit, less a mebibyte for the rest of
/// the request, whose head the gateway's HTTP/1 server keeps far smaller.
const FORWARD_BODY: u64 = (transport::MAX_BODY - (1 << 20)) as u64;

/// Where shard 0's gateway sends requests for the actors of other shards.
struct Router {
    member: Arc<Member>,
    links: Arc<Links>,
    running: Arc<Running>,
    /// How long a request forwarded to another shard's gateway may wait for
    /// its answer: that gateway's timeout, and the trip.
    wait: Duration,
}

impl kronik_gateway::ShardRouter for Router {
    fn remote(&self, actor: &kronik_core::ids::ActorRef) -> Option<u32> {
        let shard = self.member.shard_of(actor);
        (shard != 0).then_some(shard)
    }

    fn gateway(&self, shard: u32) -> Option<Arc<Gateway>> {
        self.running.gateway(shard)
    }

    fn forward_limit(&self) -> u64 {
        FORWARD_BODY
    }

    fn response_blob(
        &self,
        shard: u32,
        meta: kronik_blob::BlobMeta,
    ) -> BoxFuture<'static, Result<kronik_blob::BlobReader, ApiError>> {
        if let Some(node) = self.running.node(shard) {
            return Box::pin(async move {
                let (_, reader) = node.blob_content(&meta.id.to_string()).await?;
                Ok(reader)
            });
        }
        self.fetch_blob(shard, meta)
    }

    fn forward(
        &self,
        shard: u32,
        req: kronik_gateway::HttpRequest,
    ) -> BoxFuture<'static, kronik_gateway::HttpResponse> {
        use prost::Message as _;
        if let Some(gw) = self.running.gateway(shard) {
            return Box::pin(async move { gw.handle(req).await });
        }
        let leader = self
            .member
            .leader_of(shard)
            .filter(|m| m.node != self.member.id);
        let (member, links, wait) = (self.member.clone(), self.links.clone(), self.wait);
        Box::pin(async move {
            let Some(leader) = leader else {
                return not_leader_response(&format!(
                    "shard {shard} has no leader now; retry shortly"
                ));
            };
            let body = Bytes::from(
                WireRequest {
                    method: req.method,
                    path: req.path,
                    query: req.query,
                    headers: headers_to_wire(&req.headers),
                    body: req.body,
                    peer: req.peer.map(|p| p.to_string()).unwrap_or_default(),
                }
                .encode_to_vec(),
            );
            let path = format!("/gateway/{shard}");
            let answer =
                forward_to_leader(&member, &links, shard, &leader, &path, body, wait).await;
            forward_answer(shard, &leader.address, answer)
        })
    }
}

/// What shard 0's gateway answers for `answer` of member `leader`, as the
/// leader of `shard`, to a request it forwarded there (`/gateway/<shard>`).
/// An answer too large for the cluster port is `PAYLOAD_TOO_LARGE`: the
/// leader ran the request, so it is not a leader to retry (#1647).
fn forward_answer(
    shard: u32,
    leader: &str,
    answer: Result<(u16, Bytes), Unanswered>,
) -> kronik_gateway::HttpResponse {
    use prost::Message as _;
    match answer {
        Ok((200, reply)) => match WireResponse::decode(reply) {
            Ok(r) => kronik_gateway::HttpResponse {
                status: r.status as u16,
                headers: headers_from_wire(r.headers),
                body: r.body,
            },
            Err(_) => not_leader_response("a shard's leader answered badly; retry shortly"),
        },
        Ok(_) => not_leader_response(&format!(
            "member {leader} does not lead shard {shard} now; retry shortly"
        )),
        Err(Unanswered::TooLarge(why)) => gateway_error(&too_large_to_cross(shard, &why)),
        Err(_) => not_leader_response(&format!(
            "the leader of shard {shard} is unreachable or no longer leads it; retry shortly"
        )),
    }
}

struct Net {
    links: Arc<Links>,
    keystore: Arc<KeystoreSlot>,
    boot: u64,
}

/// What a member's keystore is now, for the members that copy it: the open
/// store, which no other of this or another start of the member is (`boot`),
/// and its revision.
fn keystore_now(boot: u64, keystore: &Keystore) -> Option<(u64, u64)> {
    let revision = keystore.revision().ok()?;
    Some((boot.wrapping_add(keystore.store()), revision))
}

impl Network for Net {
    fn send(&self, to: NodeId, mut msg: WireMessage) {
        // An append's entries can hold values sealed with keys created just
        // before them: the follower syncs its keystore up to this revision.
        // The other shards' keys are shard 0's, granted in its log.
        if msg.group == 0
            && !msg.entries.is_empty()
            && let Some(keystore) = self.keystore.get()
            && let Some((store, revision)) = keystore_now(self.boot, &keystore)
        {
            (msg.keystore, msg.keystore_revision) = (store, revision);
        }
        self.links.send(to, msg);
    }

    fn set_address(&self, id: NodeId, addr: String) {
        self.links.set_address(id, addr);
    }

    fn recall(&self, group: u32, first: Lsn, last: Lsn) -> BoxFuture<'static, ()> {
        self.links.recall(group, first, last)
    }

    fn withdraw_timeout_now(&self, group: u32) {
        self.links.withdraw_timeout_now(group);
    }
}

/// The keystore revisions followers must reach: per leader, the newest an
/// append announced, and the newest installed, each of a store
/// ([`keystore_now`]).
#[derive(Default)]
struct KeystoreSync {
    required: std::sync::Mutex<std::collections::HashMap<NodeId, (u64, u64)>>,
    synced: std::sync::Mutex<std::collections::HashMap<NodeId, (u64, u64)>>,
    installed: tokio::sync::Notify,
}

impl KeystoreSync {
    /// An append of `from` announced `revision` of `store`.
    fn announce(&self, from: NodeId, store: u64, revision: u64) {
        let mut required = locked(&self.required);
        let r = required.entry(from).or_insert((store, revision));
        *r = match r.0 == store {
            true => (store, revision.max(r.1)),
            false => (store, revision),
        };
    }

    /// Whether what `from` announced is not installed.
    fn behind(&self, from: NodeId) -> bool {
        let Some((store, revision)) = locked(&self.required).get(&from).copied() else {
            return false;
        };
        locked(&self.synced)
            .get(&from)
            .is_none_or(|(s, r)| *s != store || *r < revision)
    }

    fn installed(&self, from: NodeId, store: u64, revision: u64) {
        locked(&self.synced).insert(from, (store, revision));
        self.installed.notify_waiters();
    }

    async fn wait_for_copy(&self, from: NodeId) -> anyhow::Result<()> {
        let deadline = tokio::time::Instant::now() + transport::REQUEST_TIMEOUT;
        loop {
            let installed = self.installed.notified();
            if !self.behind(from) {
                return Ok(());
            }
            tokio::time::timeout_at(deadline, installed)
                .await
                .context("the follower's keystore did not catch up for replay")?;
        }
    }
}

/// The subjects and key versions that a value or a blob is sealed with.
type KeyNames = Vec<(String, u32)>;

fn sealed_keys(out: &mut KeyNames) -> impl FnMut(&mut pb::Sealable) {
    |s| {
        if let (Some(subject), Some(pb::sealable::Value::Sealed(v))) = (&s.subject, &s.value) {
            out.push((subject.clone(), v.key_version));
        }
    }
}

fn blob_keys(refs: Vec<&pb::BlobRef>, out: &mut KeyNames) {
    let named = |r: &pb::BlobRef| Some((r.subject.clone()?, r.key_version));
    out.extend(refs.into_iter().filter_map(named));
}

/// The keys that `jobs`' inputs need.
fn keys_of_jobs(jobs: &mut [kronik_sched::RemoteJob]) -> KeyNames {
    let mut keys = KeyNames::new();
    for job in jobs {
        kronik_proto::sealables::input_mut(job.input.as_mut(), &mut sealed_keys(&mut keys));
        let mut refs = Vec::new();
        kronik_proto::blobs::input(job.input.as_ref(), &mut refs);
        blob_keys(refs, &mut keys);
    }
    keys
}

/// The keys that `dones`' answers need.
fn keys_of_dones(dones: &mut [kronik_sched::RemoteDone]) -> KeyNames {
    let mut keys = KeyNames::new();
    for done in dones {
        kronik_proto::sealables::outcome_mut(done.outcome.as_mut(), &mut sealed_keys(&mut keys));
        let mut refs = Vec::new();
        kronik_proto::blobs::outcome(done.outcome.as_ref(), &mut refs);
        blob_keys(refs, &mut keys);
    }
    keys
}

/// Waits until this member's keystore has `keys`, which a member whose log
/// of shard 0 had committed through `lsn` sent values under.
async fn wait_keys(member: &Member, slot: &KeystoreSlot, keys: KeyNames, lsn: u64) {
    use kronik_privacy::keystore::KeyLookup;
    let missing = |keystore: Arc<Keystore>| {
        let mut keys = keys.iter();
        keys.any(|(s, v)| matches!(keystore.key(s, *v), Ok(KeyLookup::Missing)))
    };
    if !keys.is_empty() && slot.get().is_none_or(missing) {
        member.wait_committed(lsn).await;
    }
}

/// Waits until this member's copy of the token store has the tokens
/// `names`, which a member whose log of shard 0 had committed through `lsn`
/// accepted: a token made since this copy comes with those entries.
async fn wait_tokens<'a>(
    member: &Member,
    tokens: &TokenCopy,
    mut names: impl Iterator<Item = &'a str>,
    lsn: u64,
) {
    if names.any(|name| !name.is_empty() && !tokens.knows(name)) {
        member.wait_committed(lsn).await;
    }
}

fn locked<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct MemberHandler {
    links: Arc<Links>,
    pacer: Arc<Pacer>,
    running: Arc<Running>,
    tokens: Arc<TokenCopy>,
    reports: Arc<Reports>,
    data: PathBuf,
    windows: Arc<snapshots::Windows>,
    member: OnceLock<Arc<Member>>,
    replay: OnceLock<Arc<Ctx>>,
    node_slot: NodeSlot,
    keystore: Arc<KeystoreSync>,
    slot: Arc<KeystoreSlot>,
    boot: u64,
    dir: PathBuf,
    code: PathBuf,
    cluster_id: String,
    master_key_file: Option<PathBuf>,
    key_source: kronik_privacy::key_source::config::Source,
    started: std::time::Instant,
    node: NodeId,
}

impl Handler for MemberHandler {
    fn raft(&self, from: NodeId, messages: Vec<WireMessage>) {
        for m in &messages {
            if m.group == 0 && m.keystore_revision > 0 {
                self.keystore
                    .announce(from, m.keystore, m.keystore_revision);
            }
        }
        if let Some(m) = self.member.get() {
            m.receive(from, messages);
        }
    }

    fn call(
        &self,
        from: Option<NodeId>,
        path: String,
        body: Bytes,
    ) -> BoxFuture<'static, (u16, Bytes)> {
        if let (coordinator::HEADS, Some(from)) = (path.as_str(), from) {
            let member = self.member.get().cloned();
            return Box::pin(async move {
                match member {
                    Some(member) => coordinator::serve_heads(&member, from, &body),
                    None => (503, Bytes::from_static(b"starting")),
                }
            });
        }
        if let (replay::PATH, Some(from)) = (path.as_str(), from) {
            let Some(ctx) = self.replay.get().cloned() else {
                tracing::warn!(leader = from, "refused cluster replay: member is starting");
                return Box::pin(async { (503, Bytes::from_static(b"starting")) });
            };
            let cluster = self.cluster_id.clone();
            return Box::pin(async move { replay::serve(&ctx, &cluster, from, body).await });
        }
        let member = self.member.get().cloned();
        let dir = self.dir.clone();
        let code = self.code.clone();
        let cluster_id = self.cluster_id.clone();
        let master = self.master_key_file.clone();
        let file_source = matches!(
            self.key_source,
            kronik_privacy::key_source::config::Source::File
        );
        let age = self.started.elapsed();
        let me = self.node;
        let node = self.node_slot.get().cloned();
        let data = self.data.clone();
        let running = self.running.clone();
        let tokens = self.tokens.clone();
        let reports = self.reports.clone();
        let pacer = self.pacer.clone();
        let links = self.links.clone();
        let windows = self.windows.clone();
        let ctx = self.replay.get().cloned();
        let (slot, boot) = (self.slot.clone(), self.boot);
        Box::pin(async move {
            let Some(member) = member else {
                return (503, Bytes::from_static(b"starting"));
            };
            let result = match (path.as_str(), from) {
                ("/join", _) => {
                    handle_join(&member, &dir, &cluster_id, master, file_source, body).await
                }
                ("/status", Some(_)) => Ok((
                    200,
                    Bytes::from(status_json(&member, &cluster_id, me, &data, age).to_string()),
                )),
                (p, Some(_)) if p.starts_with("/code/") => serve_code(&code, &p[6..]),
                ("/keystore", Some(_)) => export_keystore(boot, &slot),
                ("/secrets", Some(_)) => export_secrets(node.as_deref(), &data),
                ("/secret", Some(_)) => answer_secret(&running, body).await,
                ("/connections", Some(_)) => answer_connections(&running, body).await,
                ("/foreign", Some(_)) => serve_foreign(&running, body).await,
                ("/tokens", Some(_)) => export_tokens(&data),
                (p, Some(_)) if p.starts_with("/blob/") => blobs::serve(&data, &p[6..], &body),
                (rebase::PATH, Some(from)) => {
                    let sender = links
                        .address(from)
                        .map(|a| blob_from(a, links.client_config()));
                    rebase::serve(&member, &running, &tokens, &data, from, sender, body).await
                }
                (p, Some(_)) if p.starts_with("/snapshots/") => {
                    let retention = ctx.as_ref().and_then(|c| c.template.storage.as_ref());
                    snapshots::serve_list(&member, &running, &windows, &data, retention, &p[11..])
                        .await
                }
                ("/snapshot", Some(_)) => snapshots::serve_file(&member, &data, &running, body),
                (p, Some(from)) if p.starts_with("/run/") => {
                    let sender = links
                        .address(from)
                        .map(|a| blob_from(a, links.client_config()));
                    run_jobs(
                        &member,
                        &slot,
                        &tokens,
                        &running,
                        &data,
                        sender,
                        &p[5..],
                        body,
                    )
                    .await
                }
                (p, Some(_)) if p.starts_with("/privacy/") => {
                    answer_privacy(&running, &p[9..], body).await
                }
                (p, Some(_)) if p.starts_with("/gateway/") => {
                    serve_forwarded(&running, &p[9..], body).await
                }
                (p, Some(_)) if p.starts_with("/api/") => serve_read(&running, &p[5..], body).await,
                (p, Some(_)) if p.starts_with("/resend/") => {
                    serve_resend(&member, &tokens, &running, &p[8..], body).await
                }
                (p, Some(_)) if p.starts_with("/records/") => {
                    serve_records(&running, &p[9..], body).await
                }
                ("/barrier", Some(_)) => take_report(&member, &reports, body),
                ("/pace", Some(_)) => pace(&pacer, || led_term(&member), body).await,
                ("/leave", Some(from)) if from == me => leaving(&member, me, &links, body).await,
                (p, Some(from)) if from == me && p.starts_with("/leave-lost/") => {
                    leave_lost(&member, &links, &p["/leave-lost/".len()..], body).await
                }
                ("/remove", Some(from)) => remove(&member, from, body).await,
                (p, Some(_)) if p.starts_with("/drain/") => {
                    drain::serve(&member, &p["/drain/".len()..], true, body).await
                }
                (p, Some(_)) if p.starts_with("/undrain/") => {
                    drain::serve(&member, &p["/undrain/".len()..], false, body).await
                }
                _ => Ok((404, Bytes::new())),
            };
            result.unwrap_or_else(|e| (500, Bytes::from(format!("{e:#}"))))
        })
    }
}

async fn handle_join(
    member: &Member,
    dir: &Path,
    cluster_id: &str,
    master: Option<PathBuf>,
    file_source: bool,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    let req: JoinRequest = serde_json::from_slice(&body).context("join request")?;
    let t = match read_token(&req.token, Some(&cluster_key(dir)?)) {
        Ok(t) => t,
        Err(e) => return Ok((403, Bytes::from(e.to_string()))),
    };
    if t.cluster != cluster_id {
        return Ok((403, Bytes::from_static(b"the token is another cluster's")));
    }
    let status = member.status();
    if status.role != Some(Role::Leader) || !status.ready {
        let leader = member.leader().map(|m| m.address);
        return Ok((409, Bytes::from(serde_json::to_vec(&NotLeader { leader })?)));
    }
    if !file_source {
        return Ok((
            409,
            Bytes::from_static(b"a cluster needs [keys] source = \"file\" in this version"),
        ));
    }
    let zone = match req.zone.as_deref().map(parse_zone).transpose() {
        Ok(zone) => zone,
        Err(why) => return Ok((400, Bytes::from_static(why.as_bytes()))),
    };
    if advertised_host(&req.advertise).is_none() {
        return Ok((400, Bytes::from_static(ADVERTISE.as_bytes())));
    }
    let recovery = recovery::for_member(dir, &load_member(dir)?)?;
    if recovery.is_some() && !req.accepts_recovery {
        return Ok((
            400,
            Bytes::from_static(b"this cluster needs a joiner that supports off-host recovery"),
        ));
    }
    // The id is chosen where it is recorded, one join at a time (#1172).
    let node = match member
        .add_labeled(
            req.advertise.clone(),
            req.gateway,
            zone_labels(zone),
            req.audit.map(pb::Audit::from),
        )
        .await
    {
        Ok(id) => id,
        Err(AddError::AddressInUse(id)) => {
            return Ok((
                400,
                Bytes::from(format!(
                    "{} belongs to member {id}; for a lost disk, fence that member and run \
                 `kronik cluster leave --lost {id} --reason <REASON>` on shard 0's leader first",
                    req.advertise
                )),
            ));
        }
        Err(e) => return Err(anyhow!("adding the member at {}: {e}", req.advertise)),
    };
    let (cert, key) = issue(cluster_id, &read(dir, "ca.key")?, node)?;
    let master_key = match master {
        Some(path) => Some(
            std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?,
        ),
        None => None,
    };
    tracing::info!(member = node, address = %req.advertise, "a member joined");
    let members = member.members();
    let mut zones: BTreeMap<_, _> = members
        .values()
        .filter(|m| !m.removed)
        .filter_map(|m| Some((m.node, m.labels.get("zone")?.clone())))
        .collect();
    if let Some(zone) = req.zone {
        zones.insert(node, zone);
    }
    let res = JoinResponse {
        node,
        cluster_id: cluster_id.to_owned(),
        ca: read(dir, "ca.pem")?,
        ca_key: read(dir, "ca.key")?,
        cert,
        key,
        cluster_key: read(dir, "cluster.key")?,
        master_key,
        zones,
        members: members
            .values()
            .filter(|m| !m.removed && m.node != node)
            .map(|m| (m.node, m.address.clone(), m.gateway.clone()))
            .collect(),
        shards: member.shards(),
        recovery,
    };
    Ok((200, Bytes::from(serde_json::to_vec(&res)?)))
}

/// `/run/<shard>`: inputs for actors of a shard this member's node runs.
/// `/run/<shard>`: inputs another shard's node sent, run here once the
/// blobs they reference are in this node's store, fetched with `sender`
/// from the member that sent them (#1073), and once `tokens`, this
/// member's copy of the token store, has the tokens operators sent them
/// with (#1717).
#[allow(clippy::too_many_arguments)]
async fn run_jobs(
    member: &Member,
    slot: &KeystoreSlot,
    tokens: &TokenCopy,
    running: &Running,
    data: &Path,
    sender: Option<BlobFrom>,
    shard: &str,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let shard: Option<u32> = shard.parse().ok();
    let Some((shard, node)) = shard.and_then(|s| running.node(s).map(|n| (s, n))) else {
        return Ok((503, Bytes::from_static(b"not the shard's leader")));
    };
    let Jobs {
        mut jobs,
        keys,
        term,
    } = Jobs::decode(body).context("jobs")?;
    wait_keys(member, slot, keys_of_jobs(&mut jobs), keys).await;
    wait_tokens(member, tokens, jobs.iter().map(|j| j.token.as_str()), keys).await;
    let dones = match still_leads(member, term) {
        Ok(()) => run_brought(&node, data, jobs, sender, shard).await,
        Err(e) => vec![kronik_sched::RemoteDone::refused(&e); jobs.len()],
    };
    let keys = member.meta().commit();
    Ok((200, Bytes::from(Dones { dones, keys }.encode_to_vec())))
}

/// Fetches chunks of a blob's file from a member (`/blob/<name>`).
type BlobFrom = Arc<
    dyn Fn(&kronik_blob::BlobMeta, u64) -> BoxFuture<'static, Result<(u16, Bytes), String>>
        + Send
        + Sync,
>;

/// [`BlobFrom`] for the member at `addr`.
fn blob_from(addr: String, tls: Arc<rustls::ClientConfig>) -> BlobFrom {
    let channel = transport::Channel::new(addr, tls);
    Arc::new(move |meta, offset| {
        let channel = channel.clone();
        let path = format!("/blob/{}", meta.id.file_name());
        Box::pin(async move {
            channel
                .call(
                    &path,
                    Bytes::copy_from_slice(&offset.to_le_bytes()),
                    REQUEST_TIMEOUT,
                )
                .await
                .map_err(|e| e.to_string())
        })
    })
}

/// Runs `jobs` on `node`, the leader of `shard`, once the blobs their inputs
/// reference are in its store. A failure to bring them is a refusal before
/// any turn was queued: each job is answered `UNAVAILABLE` with
/// `not_queued`, so a message or a connection's open goes again, and an
/// operator's message is not reported as one that may have run (ADR 0173,
/// #1415).
async fn run_brought(
    node: &kronik_sched::Node,
    data: &Path,
    jobs: Vec<kronik_sched::RemoteJob>,
    sender: Option<BlobFrom>,
    shard: u32,
) -> Vec<kronik_sched::RemoteDone> {
    match bring_inputs(node, data, &jobs, sender).await {
        Ok(_lease) => node.run_remote(jobs).await,
        Err(e) => {
            let e = kronik_core::error::ApiError::new(
                kronik_core::error::ErrorCode::Unavailable,
                format!("bringing an input's blobs to shard {shard}: {e}"),
            );
            vec![kronik_sched::RemoteDone::refused(&e); jobs.len()]
        }
    }
}

/// Brings the blobs `jobs`' inputs reference into `node`'s store, from this
/// member's stores or with `sender`; leased until the lease is dropped.
async fn bring_inputs(
    node: &kronik_sched::Node,
    data: &Path,
    jobs: &[kronik_sched::RemoteJob],
    sender: Option<BlobFrom>,
) -> Result<Option<kronik_blob::Lease>, String> {
    let mut refs = Vec::new();
    for job in jobs {
        kronik_proto::blobs::input(job.input.as_ref(), &mut refs);
    }
    let (Some(store), false) = (node.blob_store(), refs.is_empty()) else {
        return Ok(None);
    };
    let get = sender.map(|f| move |m: &kronik_blob::BlobMeta, at: u64| f(m, at));
    blobs::bring(store, data, blobs::metas(refs), get)
        .await
        .map(Some)
}

/// The shard of each job's caller, for a call: its answer goes back there.
fn callers(member: &Member, jobs: &[kronik_sched::RemoteJob]) -> Vec<Option<u32>> {
    jobs.iter()
        .map(
            |job| match job.input.as_ref().and_then(|i| i.kind.as_ref()) {
                Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Call as i32 => {
                    m.sender
                        .as_ref()
                        .map(|a| member.shard_of(&kronik_core::ids::ActorRef::from_pb(a)))
                }
                _ => None,
            },
        )
        .collect()
}

/// Brings the blobs of the calls' answers into their callers' stores, from
/// this member's stores or with `callee`, the member that ran them. Each
/// stays leased for the store's lease TTL, while the caller records the
/// answer (#1073).
async fn bring_answers(
    running: &Running,
    data: &Path,
    callers: &[Option<u32>],
    dones: &[kronik_sched::RemoteDone],
    callee: Option<BlobFrom>,
) -> Result<(), kronik_core::error::ApiError> {
    for (caller, done) in callers.iter().zip(dones) {
        let mut refs = Vec::new();
        kronik_proto::blobs::outcome(done.outcome.as_ref(), &mut refs);
        let (Some(node), false) = (caller.and_then(|s| running.node(s)), refs.is_empty()) else {
            continue;
        };
        let Some(store) = node.blob_store() else {
            continue;
        };
        let get = callee
            .clone()
            .map(|f| move |m: &kronik_blob::BlobMeta, at: u64| f(m, at));
        let lease = blobs::bring(store, data, blobs::metas(refs), get)
            .await
            .map_err(|e| {
                kronik_core::error::ApiError::new(
                    kronik_core::error::ErrorCode::Unavailable,
                    format!("bringing a call's answer's blobs: {e}"),
                )
            })?;
        let (clock, ttl) = (node.env().clock.clone(), store.lease_ttl());
        drop(node.env().spawn("cluster blob lease", async move {
            clock.sleep(ttl).await;
            drop(lease);
        }));
    }
    Ok(())
}

/// `/gateway/<shard>`: a request shard 0's gateway forwarded.
async fn serve_forwarded(
    running: &Running,
    shard: &str,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let Some((shard, gw)) = shard
        .parse()
        .ok()
        .and_then(|s| running.gateway(s).map(|gw| (s, gw)))
    else {
        return Ok((503, Bytes::from_static(b"not the shard's leader")));
    };
    let r = WireRequest::decode(body).context("request")?;
    let req = kronik_gateway::HttpRequest {
        method: r.method,
        path: r.path,
        query: r.query,
        headers: headers_from_wire(r.headers),
        body: Vec::new(),
        peer: r.peer.parse().ok(),
    };
    let answer = gw
        .respond(req, kronik_gateway::RequestBody::Inline(r.body))
        .await;
    let res = forwarded_response(shard, answer).await;
    Ok((200, Bytes::from(res.encode_to_vec())))
}

/// `answer` as the cluster port carries it back to shard 0's gateway. One
/// larger than the port reads of an answer to `/gateway/<shard>` would be
/// refused there: it is a small 413 `PAYLOAD_TOO_LARGE` with the turn's id
/// instead, and its body is neither encoded nor, for a blob, read. A
/// response that an `Idempotency-Key` replays is the same size (#1647).
async fn forwarded_response(shard: u32, answer: kronik_gateway::Answer) -> WireResponse {
    use kronik_gateway::ResponseBody;
    use prost::Message as _;
    let size = match &answer.body {
        ResponseBody::Inline(body) => body.len(),
        ResponseBody::Blob(blob) => usize::try_from(blob.size()).unwrap_or(usize::MAX),
        ResponseBody::Events(_) => 0,
    };
    let head = WireResponse {
        status: u32::from(answer.status),
        headers: headers_to_wire(&answer.headers),
        body: Vec::new(),
    };
    // prost writes a body that is not empty as the field's one-byte key, the
    // length and the bytes.
    let body = match size {
        0 => 0,
        n => (1 + prost::length_delimiter_len(n)).saturating_add(n),
    };
    let len = head.encoded_len().saturating_add(body);
    let limit = transport::answer_limit(&format!("/gateway/{shard}"));
    if len > limit {
        let why = format!("a response of {len} bytes, and it carries {limit}");
        let e = too_large_to_cross(shard, &why);
        let mut headers: Vec<WireHeader> = head
            .headers
            .into_iter()
            .filter(|h| h.name.eq_ignore_ascii_case(kronik_gateway::TURN_ID_HEADER))
            .collect();
        headers.push(WireHeader {
            name: "content-type".into(),
            value: "application/json".into(),
        });
        return WireResponse {
            status: u32::from(e.code.http_status()),
            headers,
            body: e.to_json().to_string().into_bytes(),
        };
    }
    let res = answer.into_response().await;
    WireResponse {
        status: u32::from(res.status),
        headers: headers_to_wire(&res.headers),
        body: res.body,
    }
}

/// `/pace`: one send of a rate-limited grant, admitted by the leader of
/// shard 0 for the whole cluster.
async fn pace(
    pacer: &Pacer,
    led: impl Fn() -> Option<u64>,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let r = PaceRequest::decode(body).context("pace")?;
    let rate = kronik_effects::Rate {
        count: r.count.max(1),
        per: Duration::from_millis(r.per_ms.max(1)),
    };
    Ok(match pacer.admit(led, &r.key, rate).await {
        Some(waited) => (
            200,
            Bytes::copy_from_slice(&(waited.as_micros() as u64).to_be_bytes()),
        ),
        None => (503, Bytes::from_static(b"not the leader of shard 0")),
    })
}

/// `/leave` from this member's own CLI: marks it removed through the leader
/// of shard 0, then answers 200 once each shard's leader confirms the
/// removal, 202 with the progress before that. The body
/// is the `kronik cluster leave`'s audit, which the removal records.
async fn leaving(
    member: &Member,
    me: NodeId,
    links: &Links,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    let leader = member.leader();
    if !member.is_removed() {
        match &leader {
            Some(l) if l.node == me => member
                .remove(me, leaving_audit(&body)?)
                .await
                .map_err(|e| anyhow!(e))?,
            Some(l) => {
                let (code, why) =
                    transport::call(&l.address, links.client_config(), "/remove", body).await?;
                if code != 200 {
                    return Ok((
                        202,
                        Bytes::from(format!(
                            "the leader of shard 0 did not remove this member yet ({code}: {})",
                            String::from_utf8_lossy(&why)
                        )),
                    ));
                }
            }
            None => return confirm_removal(member, me, links).await,
        }
        member.confirm_own_removal();
        return Ok((
            202,
            Bytes::from_static(b"removed; handing over this member's shards"),
        ));
    }
    if leader.is_some_and(|l| l.node == me) {
        return Ok((202, Bytes::from_static(b"handing over shard 0")));
    }
    confirm_removal(member, me, links).await
}

/// Only the local CLI on shard 0's leader can retire a lost id. Neither a
/// join token nor another member's `/remove` can evict a third party. An
/// inactive peer can be partitioned, so the operator must fence it first.
async fn leave_lost(
    member: &Member,
    links: &Links,
    id: &str,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    let Ok(node) = id.parse::<NodeId>() else {
        return Ok((400, Bytes::from_static(b"expected a member id")));
    };
    if node == member.id {
        return Ok((400, Bytes::from_static(b"--lost cannot name this member")));
    }
    let Some(audit) = leaving_audit(&body)? else {
        return Ok((400, Bytes::from_static(b"--lost needs an audit")));
    };
    let status = member.status();
    if status.role != Some(Role::Leader) || !status.ready {
        return Ok((
            400,
            Bytes::from_static(b"run --lost on the leader of shard 0"),
        ));
    }
    let Some(removed) = member.members().get(&node).map(|m| m.removed) else {
        return Ok((400, Bytes::from(format!("member {node} is unknown"))));
    };
    if !removed {
        if status.peers.iter().any(|p| p.id == node && p.active) {
            return Ok((
                400,
                Bytes::from(format!(
                    "member {node} was recently active; fence it and wait until it is no longer live"
                )),
            ));
        }
        member
            .remove(node, Some(audit))
            .await
            .map_err(|e| anyhow!(e))?;
        return Ok((202, Bytes::from(format!("removing lost member {node}"))));
    }
    confirm_removal(member, node, links).await
}

async fn confirm_removal(
    member: &Member,
    node: NodeId,
    links: &Links,
) -> anyhow::Result<(u16, Bytes)> {
    let waiting = unconfirmed_shards(member, node, links).await;
    if node == member.id && !member.is_removed() {
        return Ok((
            202,
            Bytes::from_static(b"shard 0 has no leader now; waiting"),
        ));
    }
    if waiting == 0 {
        Ok((200, Bytes::new()))
    } else {
        Ok((
            202,
            Bytes::from(format!("waiting for {waiting} shard(s) to confirm removal")),
        ))
    }
}

/// The audit in a `/leave` or `/remove` body. A member of an earlier version
/// sends an empty body, and its record has none.
fn leaving_audit(body: &Bytes) -> anyhow::Result<Option<pb::Audit>> {
    use prost::Message as _;
    if body.is_empty() {
        return Ok(None);
    }
    pb::Audit::decode(body.clone())
        .map(Some)
        .context("the leaving command's audit")
}

/// The fields of /status that can confirm a removal. A peer too old to
/// report the configuration index cannot confirm a commit (#1540).
#[derive(Deserialize)]
struct LeaveStatus {
    local_member_id: NodeId,
    shards: Vec<LeaveReplica>,
    #[serde(default)]
    members: Vec<LeaveMember>,
}

#[derive(Deserialize)]
struct LeaveMember {
    member_id: NodeId,
    persisted_phase: String,
}

#[derive(Debug, Deserialize)]
struct LeaveReplica {
    shard_id: u32,
    local: LeaveGroup,
    /// Set by the shard's leader: whether a voter lacks what it committed.
    #[serde(default)]
    under_replicated: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct LeaveGroup {
    term: u64,
    role: String,
    leader_member_id: Option<NodeId>,
    voters: Vec<NodeId>,
    learners: Vec<NodeId>,
    /// `None` from a version before #1540, which cannot confirm a removal;
    /// a drain or a roll reads such a member's status to refuse it.
    #[serde(default)]
    configuration_index: Option<u64>,
    commit_index: u64,
    persisted_index: u64,
}

/// A shard's evidence from one poll. A follower can rule out a leader
/// from an older term, but its own log may lack even a committed addition
/// of the departing member (#1738).
struct LeaveShard {
    term: u64,
    confirmed: bool,
}

impl LeaveShard {
    fn observe(&mut self, local: &LeaveGroup, peer: NodeId, me: NodeId) {
        if local.term > self.term {
            self.term = local.term;
            self.confirmed = false;
        }
        if local.term == self.term && local.role == "LEADER" && local.leader_member_id == Some(peer)
        {
            // The leader itself must be a voter. An empty set means this
            // replica has no configuration, even when both indexes are 0.
            self.confirmed = local.voters.contains(&peer)
                && !local.voters.contains(&me)
                && !local.learners.contains(&me)
                && local
                    .configuration_index
                    .is_some_and(|index| index <= local.commit_index);
        }
    }
}

/// Once removed, this member stops hearing the shard's leader (#1190).
/// Ask the remaining members in parallel, once per member even when it
/// leads many shards. Bound the poll inside the CLI's /leave timeout.
async fn unconfirmed_shards(member: &Member, me: NodeId, links: &Links) -> usize {
    let mut shards: Vec<_> = (0..member.shards())
        .map(|id| LeaveShard {
            term: member.group(id).map_or(0, |g| g.status().term),
            confirmed: false,
        })
        .collect();
    let mut calls = tokio::task::JoinSet::new();
    for m in member.members().into_values() {
        if m.node == me || m.removed {
            continue;
        }
        let tls = links.client_config();
        calls.spawn(async move {
            let call = transport::call(&m.address, tls, "/status", Bytes::new());
            let Ok(Ok((200, body))) = tokio::time::timeout(REQUEST_TIMEOUT / 2, call).await else {
                return None;
            };
            let status = serde_json::from_slice::<LeaveStatus>(&body).ok()?;
            let current = status
                .shards
                .iter()
                .all(|s| s.local.configuration_index.is_some());
            (current && status.local_member_id == m.node).then_some(status)
        });
    }
    while let Some(answer) = calls.join_next().await {
        let Ok(Some(status)) = answer else {
            continue;
        };
        if me == member.id
            && !member.is_removed()
            && status
                .members
                .iter()
                .any(|m| m.member_id == me && m.persisted_phase == "REMOVED")
            && status.shards.iter().any(|s| {
                s.shard_id == 0
                    && s.local.role == "LEADER"
                    && s.local.leader_member_id == Some(status.local_member_id)
            })
        {
            member.confirm_own_removal();
        }
        for replica in status.shards {
            if let Some(shard) = shards.get_mut(replica.shard_id as usize) {
                shard.observe(&replica.local, status.local_member_id, me);
            }
        }
    }
    shards.iter().filter(|s| !s.confirmed).count()
}

/// `/remove` on the leader of shard 0: the calling member leaves. The body
/// is its `kronik cluster leave`'s audit.
async fn remove(member: &Member, from: NodeId, body: Bytes) -> anyhow::Result<(u16, Bytes)> {
    if member.status().role != Some(Role::Leader) {
        return Ok((503, Bytes::from_static(b"not the leader of shard 0")));
    }
    member
        .remove(from, leaving_audit(&body)?)
        .await
        .map_err(|e| anyhow!(e))?;
    tracing::info!(member = from, "a member leaves the cluster");
    Ok((200, Bytes::new()))
}

/// `/api/<shard>`: a read shard 0's API sent for one of the shard's actors
/// or turns, authorized there.
async fn serve_read(running: &Running, shard: &str, body: Bytes) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let Some(node) = shard.parse().ok().and_then(|s| running.node(s)) else {
        return Ok((503, Bytes::from_static(b"not the shard's leader")));
    };
    let r = ApiRead::decode(body).context("read")?;
    let secrets = r
        .secrets
        .into_iter()
        .map(|w| (w.name, Arc::new(zeroize::Zeroizing::new(w.value))))
        .collect();
    let res = kronik_api::Api::read_shard(node, &r.path, &r.query, r.pii, secrets).await;
    Ok((200, Bytes::from(wire_response(res).encode_to_vec())))
}

fn wire_response(res: kronik_api::ApiResponse) -> WireResponse {
    let mut headers = vec![WireHeader {
        name: "content-type".into(),
        value: res.content_type.into(),
    }];
    if let Some(ResendStatus::Recorded(turn)) = res.resend {
        headers.push(WireHeader {
            name: kronik_gateway::TURN_ID_HEADER.into(),
            value: turn,
        });
    }
    WireResponse {
        status: u32::from(res.status),
        headers,
        body: res.body,
    }
}

/// `/resend/<shard>`: a resend of one of the shard's dead letters, which
/// shard 0's API authorized and audited, for the caller whose token
/// `tokens`, this member's copy of the token store, has (#1717).
async fn serve_resend(
    member: &Member,
    tokens: &TokenCopy,
    running: &Running,
    shard: &str,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let Some(node) = shard.parse().ok().and_then(|s| running.node(s)) else {
        return Ok((503, Bytes::from_static(b"not the shard's leader")));
    };
    let r = ApiResend::decode(body).context("resend")?;
    let audit = r.audit.context("a resend without its audit")?;
    wait_tokens(member, tokens, std::iter::once(r.token.as_str()), r.commit).await;
    let res = match still_leads(member, r.term) {
        Ok(()) => kronik_api::Api::resend_shard(node, &r.id, audit, r.dry_run, &r.token).await,
        Err(e) => api_error(&e),
    };
    Ok((200, Bytes::from(wire_response(res).encode_to_vec())))
}

/// `/records/<shard>`: the shard's records for a page of its events.
async fn serve_records(
    running: &Running,
    shard: &str,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let Some(node) = shard.parse().ok().and_then(|s| running.node(s)) else {
        return Ok((503, Bytes::from_static(b"not the shard's leader")));
    };
    let r = RecordsRequest::decode(body).context("records")?;
    match kronik_api::events::shard_records(&node, r.next).await {
        Ok(records) => Ok((
            200,
            Bytes::from(WireRecords::from_records(records).encode_to_vec()),
        )),
        Err(e) => Ok((422, Bytes::from(e.to_json().to_string()))),
    }
}

/// `/barrier`: a shard's leader reports the epochs its log holds.
fn take_report(member: &Member, reports: &Reports, body: Bytes) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    if member.status().role != Some(Role::Leader) {
        return Ok((503, Bytes::from_static(b"not the leader of shard 0")));
    }
    let r = EpochReport::decode(body).context("report")?;
    let mut all = locked(&reports.0);
    let shard = all.entry(r.shard).or_default();
    for (e, l) in r.epochs.iter().zip(&r.lsns) {
        shard.insert(*e, *l);
    }
    Ok((200, Bytes::new()))
}

/// `/keystore`: the store and its revision ([`keystore_now`]), then the
/// keystore's backup (`KRKSTOR1`, encrypted under the master key).
fn export_keystore(boot: u64, slot: &KeystoreSlot) -> anyhow::Result<(u16, Bytes)> {
    let Some(keys) = slot.get() else {
        return Ok((404, Bytes::from_static(b"no keystore")));
    };
    let (store, revision) = keystore_now(boot, &keys).context("the keystore's revision")?;
    let backup = keystore_backup(&keys)?;
    let mut out = Vec::with_capacity(16 + backup.len());
    out.extend_from_slice(&store.to_le_bytes());
    out.extend_from_slice(&revision.to_le_bytes());
    out.extend_from_slice(&backup);
    Ok((200, Bytes::from(out)))
}

fn keystore_backup(keys: &Keystore) -> anyhow::Result<Vec<u8>> {
    let nonce: [u8; 24] = random32()?[..24].try_into().map_err(|_| anyhow!("nonce"))?;
    Ok(keys.export_backup(nonce)?)
}

/// `/secrets`: a consistent copy of the secret store (its values are
/// encrypted under the master key), as a snapshot takes it.
fn export_secrets(node: Option<&kronik_sched::Node>, data: &Path) -> anyhow::Result<(u16, Bytes)> {
    let Some(secrets) = node.and_then(|n| n.secrets().cloned()) else {
        return Ok((404, Bytes::from_static(b"no secret store")));
    };
    let staged = secrets.stage_encrypted_snapshot(data)?;
    Ok((200, Bytes::from(std::fs::read(staged.database_path())?)))
}

/// `/secret`: a secret that the node of another shard needs and its member's
/// copy of the store does not give it (ADR 0178).
async fn answer_secret(running: &Running, body: Bytes) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let Some(node) = running.node(0) else {
        return Ok((503, Bytes::from_static(b"not the leader of shard 0")));
    };
    let query = kronik_sched::secrets::SecretQuery::decode(body).context("secret query")?;
    let answer = node.answer_secret(query).await;
    Ok((200, Bytes::from(answer.encode_to_vec())))
}

/// `/connections`: what the node of another shard asks the gateway about
/// its actors' connections (ADR 0180).
async fn answer_connections(running: &Running, body: Bytes) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let Some(node) = running.node(0) else {
        return Ok((503, Bytes::from_static(b"not the leader of shard 0")));
    };
    let call = kronik_sched::GatewayCall::decode(body).context("gateway call")?;
    let answer = node.hub().answer(call).await?;
    Ok((200, Bytes::from(answer.encode_to_vec())))
}

/// Deletes the state that a node of shard `s` left here, if it may hold what
/// an erasure deletes (ADR 0181): no node here finishes it (I7).
fn discard_marked_state(data: &Path, s: u32) -> Result<(), String> {
    let data = snapshots::data_of(data, s);
    if kronik_sched::snapshots::discard_marked_state(&data, snapshots::BRANCH)? {
        tracing::info!(shard = s, "deleted the state from before an erasure");
    }
    Ok(())
}

/// `/privacy/<shard>`: what the node of another shard asks about privacy
/// (ADR 0181).
async fn answer_privacy(
    running: &Running,
    shard: &str,
    body: Bytes,
) -> anyhow::Result<(u16, Bytes)> {
    use prost::Message as _;
    let Some(node) = shard.parse().ok().and_then(|s| running.node(s)) else {
        return Ok((503, Bytes::from_static(b"not the shard's leader")));
    };
    let query = kronik_sched::PrivacyQuery::decode(body).context("privacy query")?;
    let answer = node.answer_privacy(query).await;
    Ok((200, Bytes::from(answer.encode_to_vec())))
}

/// `/tokens`: a consistent copy of the API token store (`keys/tokens.db`:
/// names, scopes and hashes, never a token). Empty when there is none.
fn export_tokens(data: &Path) -> anyhow::Result<(u16, Bytes)> {
    let path = data.join("keys").join("tokens.db");
    if !path.exists() {
        return Ok((200, Bytes::new()));
    }
    let mut conn = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let image = conn.serialize(rusqlite::MAIN_DB)?;
    Ok((200, Bytes::copy_from_slice(&image)))
}

/// Reads this member's copy of the token store again. One that cannot be
/// read refuses every forwarded token until a later copy can be.
fn reload_tokens(tokens: &TokenCopy) {
    if let Err(e) = tokens.reload() {
        tracing::warn!(error = %e, "the token store's copy is not read: forwarded tokens are refused");
    }
}

/// Replaces this follower's `keys/<name>` (an SQLite database) with the
/// leader's copy. Shard 0's node does not run here, and the nodes of other
/// shards read the secret store under the lock that its caller holds.
fn install_db(data: &Path, name: &str, bytes: &[u8]) -> anyhow::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let keys = data.join("keys");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&keys)?;
    let tmp = keys.join(format!("{name}.cluster"));
    write_private(&tmp, bytes)?;
    kronik_ship::install_key_store(&keys, name, &tmp)?;
    Ok(())
}

/// Installs a leader's keystore backup as this follower's keystore, the way
/// `kronik restore` installs one.
fn install_keystore(
    owner: &kronik_privacy::key_source::DataOwnership,
    data: &Path,
    master: &kronik_privacy::MasterKey,
    backup: &[u8],
) -> anyhow::Result<()> {
    let stage = Path::new(".cluster-keystore");
    let restore = owner.begin_keystore_restore()?;
    let staged = Keystore::restore_staged(&restore, stage, master, backup)?;
    restore.close_stage(staged)?;
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let keys = data.join("keys");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&keys)?;
    let from = data.join(stage).join("keystore.db");
    std::fs::set_permissions(&from, std::fs::Permissions::from_mode(0o600))?;
    kronik_ship::install_key_store(&keys, "keystore.db", &from)?;
    drop(restore.finish(Some(master))?);
    Ok(())
}

fn serve_code(code: &Path, hex_hash: &str) -> anyhow::Result<(u16, Bytes)> {
    if hex_hash.len() != 64 || !hex_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok((400, Bytes::new()));
    }
    match std::fs::read(code.join(format!("{hex_hash}.wasm"))) {
        Ok(b) => Ok((200, Bytes::from(b))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((404, Bytes::new())),
        Err(e) => Err(e.into()),
    }
}

/// What a follower needs before it writes a leader's entries.
struct Prerequisites {
    code: PathBuf,
    data: PathBuf,
    links: Arc<Links>,
    keystore: Arc<KeystoreSync>,
    /// This member's copy of shard 0's keystore, as `keys/keystore.db` has
    /// it; shard 0's own while this member leads that (ADR 0181).
    slot: Arc<KeystoreSlot>,
    ownership: Ownership,
    master: tokio::sync::OnceCell<kronik_privacy::MasterKey>,
    env: Env,
    keys: kronik_privacy::key_source::config::Keys,
    /// One filter per log: the same erasure can be at a different index
    /// on each shard, and only one of those logs may lose its suffix.
    followers: Vec<Arc<blobs::Follower>>,
    /// Held while this follower's copy of the secret store is replaced or
    /// opened, and its copy of the token store replaced.
    secrets: std::sync::Mutex<()>,
    /// This member's copy of the token store, as `keys/tokens.db` has it:
    /// what its nodes check an operator's forwarded token against (#1717).
    tokens: Arc<TokenCopy>,
    /// Held while a store is copied from a leader: an older copy never
    /// replaces a newer one.
    copies: tokio::sync::Mutex<()>,
}

impl Prerequisites {
    async fn master(&self) -> Result<&kronik_privacy::MasterKey, String> {
        self.master
            .get_or_try_init(|| async {
                kronik_privacy::key_source::KeySource::load_master(
                    &self.env,
                    self.keys.clone(),
                    &self.data,
                )
                .await
                .map_err(|e| format!("the master key: {e}"))
            })
            .await
    }

    /// Opens this follower's copy of the secret store, once
    /// [`Prerequisites::master`] has the key.
    // ponytail: opened for each use; keep it open between installs if a
    // profile shows it.
    fn secret_copy(&self) -> Result<kronik_privacy::SecretStore, String> {
        let master = self.master.get().ok_or("no master key")?;
        let _held = locked(&self.secrets);
        let path = self.data.join("keys").join("secrets.db");
        rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(kronik_privacy::PrivacyError::from)
        .and_then(|conn| kronik_privacy::SecretStore::open_readonly(conn, master))
        .map_err(|e| format!("the copy of the secret store: {e}"))
    }

    /// Reads the keystore that an earlier run of this member left.
    async fn load_keystore(&self) -> Result<(), String> {
        if !self.data.join("keys").join("keystore.db").exists() {
            return Ok(());
        }
        let master = self.master().await?;
        let owner = locked(&self.ownership);
        let owner = owner.as_ref().ok_or("the node owns the data directory")?;
        let copy = Keystore::open_owned(owner, master)
            .map_err(anyhow::Error::from)
            .and_then(|k| keystore_backup(&k))
            .and_then(|b| Ok(Keystore::copy_of_backup(master, &b)?))
            .map_err(|e| format!("the keystore: {e:#}"))?;
        self.slot.set(Arc::new(copy));
        Ok(())
    }

    /// Brings the keystore up to the revision the sender's appends
    /// announced, from the sender.
    async fn keystore(&self, from: NodeId) -> Result<(), String> {
        match self.keystore.behind(from) {
            true => self.copy_keystore(from).await,
            false => Ok(()),
        }
    }

    /// `path` on the member `from`, a leader.
    async fn ask(&self, from: NodeId, path: &str) -> Result<(u16, Bytes), String> {
        let addr = self
            .links
            .address(from)
            .ok_or("the leader's address is unknown")?;
        transport::call(&addr, self.links.client_config(), path, Bytes::new())
            .await
            .map_err(|e| e.to_string())
    }

    /// Replaces this follower's keystore with `from`'s.
    async fn copy_keystore(&self, from: NodeId) -> Result<(), String> {
        let _copy = self.copies.lock().await;
        let (status, body) = self.ask(from, "/keystore").await?;
        if status != 200 || body.len() < 16 {
            return Err(format!("keystore: the leader answered {status}"));
        }
        let (head, backup) = body.split_at(16);
        let number = |at: usize| {
            let bytes = head[at..at + 8].try_into().map_err(|_| "keystore");
            bytes.map(u64::from_le_bytes)
        };
        let (store, revision) = (number(0)?, number(8)?);
        let master = self.master().await?;
        let copy = Keystore::copy_of_backup(master, backup)
            .map_err(|e| format!("reading the keystore: {e}"))?;
        {
            let owner = locked(&self.ownership);
            let owner = owner.as_ref().ok_or("the node owns the data directory")?;
            install_keystore(owner, &self.data, master, backup)
                .map_err(|e| format!("installing the keystore: {e:#}"))?;
            self.slot.set(Arc::new(copy));
        }
        self.keystore.installed(from, store, revision);
        tracing::info!(leader = from, revision, "keystore synced from the leader");
        Ok(())
    }

    /// Replaces this follower's copy of the secret store with `from`'s.
    async fn copy_secrets(&self, from: NodeId) -> Result<(), String> {
        let _copy = self.copies.lock().await;
        let (status, bytes) = self.ask(from, "/secrets").await?;
        match status {
            200 => {
                let _held = locked(&self.secrets);
                install_db(&self.data, "secrets.db", &bytes)
                    .map_err(|e| format!("installing the secret store: {e:#}"))?;
                tracing::info!(bytes = bytes.len(), "secret store synced from the leader");
                Ok(())
            }
            // A leader without a secret store has nothing to copy.
            404 => Ok(()),
            _ => Err(format!("secrets: the leader answered {status}")),
        }
    }

    /// Replaces this follower's copy of the token store with `from`'s.
    async fn copy_tokens(&self, from: NodeId) -> Result<(), String> {
        let _copy = self.copies.lock().await;
        let (status, bytes) = self.ask(from, "/tokens").await?;
        match status {
            // A leader without a token store has nothing to copy.
            200 if bytes.is_empty() => Ok(()),
            200 => {
                let _held = locked(&self.secrets);
                install_db(&self.data, "tokens.db", &bytes)
                    .map_err(|e| format!("installing the token store: {e:#}"))?;
                reload_tokens(&self.tokens);
                tracing::debug!(bytes = bytes.len(), "token store synced from the leader");
                Ok(())
            }
            _ => Err(format!("tokens: the leader answered {status}")),
        }
    }

    /// Fetches the code `names` (hex hashes) that this member lacks.
    async fn copy_code(&self, from: NodeId, names: BTreeSet<String>) -> Result<(), String> {
        let code = &self.code;
        for name in names {
            if code.join(format!("{name}.wasm")).exists() {
                continue;
            }
            let (status, bytes) = self.ask(from, &format!("/code/{name}")).await?;
            if status != 200 {
                return Err(format!("code {name}: the leader answered {status}"));
            }
            if hex(blake3::hash(&bytes).as_bytes()) != name {
                return Err(format!("code {name}: the bytes do not match"));
            }
            store_code(code, &name, &bytes)?;
            tracing::info!(code = %name, "fetched a deployment's code from the leader");
        }
        Ok(())
    }
}

/// Stores the code `name` that a follower fetched as the code store stores a
/// deployment's, in the `code` directory the daemon creates under the
/// service's umask: group-writable under the root unit's `UMask=0007`. The
/// code is not a secret (ADR 0211).
fn store_code(code: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = code.join(format!("{name}.wasm"));
    // Concurrent fetches of the same hash have distinct temporary files.
    std::fs::create_dir_all(code)
        .and_then(|()| kronik_runtime::engine::write_durable(&path, bytes))
        .map_err(|e| format!("storing code in {}: {e}", path.display()))
}

/// Before a follower writes a leader's entries, it brings its keystore up
/// to the revision the leader announced, fetches the code every
/// `Deployment` names and the blobs the entries reference, and copies the
/// secret store after a secret's change or restore and the token store before a
/// `ClusterMeta` entry: a committed entry's keys, code, blobs, secrets and
/// tokens are on a majority (ADR 0170, ADR 0175). Only the durable log can
/// trigger deletes (ADR 0190). Shards above 0 have no key, secret or token store:
/// only code and blobs.
fn before_write(p: Arc<Prerequisites>, shard: u32) -> BeforeWrite {
    Arc::new(move |from: NodeId, entries: Bytes| {
        let p = p.clone();
        Box::pin(async move {
            if shard == 0 {
                p.keystore(from).await?;
            }
            let mut code = BTreeSet::new();
            let mut referenced = Vec::new();
            let mut secrets_changed = false;
            let mut meta_changed = false;
            let mut at = 0usize;
            while at + kronik_log::ENVELOPE_LEN <= entries.len() {
                let len =
                    u32::from_le_bytes(entries[at..at + 4].try_into().map_err(|_| "envelope")?)
                        as usize;
                let kind = entries[at + 16];
                let end = at + kronik_log::ENVELOPE_LEN + len;
                let payload = entries
                    .get(at + kronik_log::ENVELOPE_LEN..end)
                    .ok_or("envelope")?;
                at = end;
                match kind {
                    kronik_proto::kind::SECRET_VERSION | kronik_proto::kind::SECRET_LINK => {
                        secrets_changed = true;
                    }
                    // `secret restore` put a value back in the leader's
                    // store and changes no record of the secret (ADR 0177).
                    kronik_proto::kind::AUDIT_EVENT
                        if matches!(Record::decode(kind, payload),
                            Ok(Record::AuditEvent(e))
                                if e.action == kronik_sched::secrets::SECRET_RESTORE_ACTION) =>
                    {
                        secrets_changed = true;
                    }
                    // A grant of keys changes no token.
                    kronik_proto::kind::CLUSTER_META => {
                        meta_changed |= !matches!(Record::decode(kind, payload),
                            Ok(Record::ClusterMeta(m))
                                if matches!(m.change, Some(pb::cluster_meta::Change::Keys(_))));
                    }
                    kronik_proto::kind::DEPLOYMENT => {
                        if let Ok(Record::Deployment(d)) = Record::decode(kind, payload) {
                            code.extend(d.kinds.iter().map(|k| hex(&k.code_hash)));
                        }
                    }
                    kronik_proto::kind::STATE_REBASE => {
                        use pb::state_rebase::Part;
                        let record = Record::decode(kind, payload).map_err(|e| e.to_string())?;
                        if let Record::StateRebase(pb::StateRebase {
                            part: Some(Part::Prepare(sw) | Part::Switch(sw)),
                            ..
                        }) = &record
                            && let Some(d) = &sw.deployment
                        {
                            code.extend(d.kinds.iter().map(|k| hex(&k.code_hash)));
                        }
                        referenced.extend(blobs::metas(kronik_proto::blobs::refs(&record)));
                    }
                    // A blob reference's text (`b3:` or `b3s:`) is in the
                    // record's bytes as it is: most turns have none and are
                    // not decoded.
                    _ if payload.windows(3).any(|w| w == b"b3:" || w == b"b3s") => {
                        if let Ok(record) = Record::decode(kind, payload) {
                            referenced.extend(blobs::metas(kronik_proto::blobs::refs(&record)));
                        }
                    }
                    _ => {}
                }
            }
            p.copy_code(from, code).await?;
            p.followers[shard as usize].copy(from, referenced).await?;
            if secrets_changed && shard == 0 {
                p.copy_secrets(from).await?;
            }
            // A token change, a member's record or the cluster's own at its
            // start: a member that joins copies the tokens with the latter.
            if meta_changed && shard == 0 {
                p.copy_tokens(from).await?;
            }
            Ok(())
        })
    })
}

/// Puts a closed segment that shard `shard`'s node resealed in place through
/// that shard's group, which first stops the old image on its way to the
/// followers (#1414). The group is looked up each time: a restart opens a
/// new one.
fn on_rewritten_segment(member: Arc<Member>, shard: u32) -> kronik_sched::ReplaceSegment {
    Arc::new(move |start, through, prepared| {
        let member = member.clone();
        Box::pin(async move {
            match member.group(shard) {
                Some(group) => {
                    group
                        .replace_segment(start, through, || prepared.install())
                        .await
                }
                None => prepared.install(),
            }
        })
    })
}

impl Cluster {
    /// Starts the member when the data directory belongs to a cluster, and
    /// the nodes of the shards above 0 it comes to lead: each on
    /// `template`, with `gateway` for its gateway, sharing one code store and
    /// `concurrency` turn permits with the others. A member takes `held`,
    /// the data directory's lock that `serve --rootless` took before it gave
    /// up its privileges; otherwise it locks the directory itself.
    pub async fn open(
        env: &Env,
        config: &Config,
        template: &mut kronik_sched::NodeConfig,
        gateway: kronik_gateway::GatewayConfig,
        cluster_connections: Option<usize>,
        held: &mut Option<kronik_privacy::key_source::DataOwnership>,
    ) -> anyhow::Result<Option<Cluster>> {
        let Some(cluster_connections) = cluster_connections else {
            return Ok(None);
        };
        let dir = cluster_dir(config);
        let file = load_member(&dir)?;
        let id = identity(&dir)?;
        let data = config.server.data_dir.clone();
        let lock = match held.take() {
            Some(lock) => lock,
            None => kronik_privacy::key_source::lock_data(&data).map_err(|e| anyhow!("{e}"))?,
        };
        let positions = recovery::configure(config, &file, template).await?;
        let recovered_through = positions.first().copied();
        let ownership: Ownership = Arc::new(std::sync::Mutex::new(Some(lock)));
        let links = Links::new(transport::client_config(&id)?);
        let code = data.join("code");
        let node: NodeSlot = Arc::new(OnceLock::new());
        let keystore = Arc::new(KeystoreSync::default());
        let slot = Arc::new(KeystoreSlot::default());
        let boot = random32()?[..8].try_into().context("boot")?;
        let boot = u64::from_le_bytes(boot);
        let running = Arc::new(Running::default());
        let reports = Arc::new(Reports::default());
        let tokens = Arc::new(TokenCopy::new(data.join("keys").join("tokens.db")));
        reload_tokens(&tokens);
        let pacer = Arc::new(Pacer {
            env: env.clone(),
            current: std::sync::Mutex::new(None),
        });
        let handler = Arc::new(MemberHandler {
            links: links.clone(),
            pacer: pacer.clone(),
            running: running.clone(),
            tokens: tokens.clone(),
            reports: reports.clone(),
            data: data.clone(),
            windows: Arc::default(),
            member: OnceLock::new(),
            replay: OnceLock::new(),
            node_slot: node.clone(),
            keystore: keystore.clone(),
            slot: slot.clone(),
            boot,
            dir: dir.clone(),
            code: code.clone(),
            cluster_id: file.cluster_id.clone(),
            master_key_file: config.keys.master_key_file.clone(),
            key_source: config.keys.source,
            started: std::time::Instant::now(),
            node: file.node,
        });
        let listen: SocketAddr = file.listen.parse().context("member.json listen")?;
        let listener = tokio::net::TcpListener::bind(listen)
            .await
            .with_context(|| format!("binding the cluster listener on {listen}"))?;
        let prerequisites = Arc::new(Prerequisites {
            code,
            data: data.clone(),
            links: links.clone(),
            keystore,
            slot: slot.clone(),
            ownership: ownership.clone(),
            master: tokio::sync::OnceCell::new(),
            env: env.clone(),
            keys: config.keys.clone(),
            followers: (0..file.shards)
                .map(|s| {
                    let links = links.clone();
                    blobs::Follower::new(env.clone(), snapshots::data_of(&data, s), move |from| {
                        let addr = links
                            .address(from)
                            .ok_or("the leader's address is unknown")?;
                        Ok(blob_from(addr, links.client_config()))
                    })
                })
                .collect(),
            secrets: std::sync::Mutex::default(),
            tokens,
            copies: tokio::sync::Mutex::default(),
        });
        let opened = prerequisites.clone();
        if let Err(e) = opened.load_keystore().await {
            // The leader's copy replaces it.
            tracing::warn!(error = %e, "this member's copy of the keystore is not read");
        }
        // Every shard begins as a follower's.
        for s in 0..file.shards {
            discard_marked_state(&data, s).map_err(anyhow::Error::msg)?;
        }
        let (segment_bytes, segment_age) = (
            config.log.segment_max_mb * 1024 * 1024,
            Duration::from_secs(config.log.segment_max_age_s),
        );
        let root = data.clone();
        let setup = Arc::new(move |s: u32| {
            let mut log = replica_log(&shard_data(&root, s));
            log.segment_max_bytes = segment_bytes;
            log.segment_max_age = segment_age;
            kronik_cluster::member::ShardSetup {
                log,
                committed: positions.get(s as usize).copied().unwrap_or(0),
                before_write: Some(before_write(prerequisites.clone(), s)),
                follower_log: Some(prerequisites.followers[s as usize].clone()),
            }
        });
        let member = Member::start(
            env,
            MemberConfig {
                id: file.node,
                dir: dir.clone(),
                shards: file.shards,
                recovered_through,
                tick: Duration::from_millis(100),
                shard: setup,
            },
            Arc::new(Net {
                links: links.clone(),
                keystore: slot.clone(),
                boot,
            }),
        )
        .await
        .map_err(|e| anyhow!("starting cluster member {}: {e}", file.node))?;
        let _ = handler.member.set(member.clone());
        let serving = handler.clone();
        let listener = AbortOnDrop(tokio::spawn(async move {
            if let Err(e) = transport::serve(listener, &id, serving, cluster_connections).await {
                tracing::error!(error = %e, "the cluster listener stopped");
            }
        }));
        tracing::info!(member = file.node, cluster = %file.cluster_id, listen = %listen, shards = file.shards, cluster_connections, "cluster member started");
        let code = kronik_sched::shared_code(&data, template.concurrency)
            .map_err(|e| anyhow!("the member's code store: {e}"))?;
        let link = Arc::new(Link {
            member: member.clone(),
            links: links.clone(),
            running: running.clone(),
            pacer,
            data: data.clone(),
            prerequisites: opened.clone(),
        });
        let ctx = Arc::new(Ctx {
            backup: backup::Backup::open(config, &file.cluster_id, file.shards)?,
            env: env.clone(),
            member: member.clone(),
            links,
            running,
            reports,
            data,
            template: template.clone(),
            gateway,
            foreign: link.clone(),
            handle: kronik_sched::Cluster {
                link,
                code,
                permits: Arc::new(tokio::sync::Semaphore::new(template.concurrency.max(1))),
                snapshots: Arc::new(tokio::sync::Semaphore::new(2)),
                keystore: slot,
            },
            prerequisites: opened,
            files: (0..member.shards()).map(|_| Arc::default()).collect(),
            fetching: tokio::sync::Mutex::default(),
        });
        let _ = handler.replay.set(ctx.clone());
        for s in 0..member.shards() {
            let ctx = ctx.clone();
            tokio::spawn(async move { ctx.follow_snapshots(s).await });
        }
        let (stop_shards, _) = broadcast::channel(1);
        for s in 1..member.shards() {
            tokio::spawn(ctx.clone().supervise(s, stop_shards.subscribe()));
        }
        let c = ctx.clone();
        tokio::spawn(async move { c.coordinate().await });
        Ok(Some(Cluster {
            member,
            file,
            node,
            ownership,
            ctx,
            stop_shards,
            _listener: listener,
            files: OnceLock::new(),
        }))
    }

    pub async fn shutdown_shards(&self) {
        let _ = self.stop_shards.send(());
        self.stop_shards.closed().await;
    }

    /// The handle the node of shard 0 runs with.
    pub fn handle(&self) -> kronik_sched::Cluster {
        self.ctx.handle.clone()
    }

    /// Where shard 0's gateway sends requests for other shards' actors.
    pub fn router(&self) -> Arc<dyn kronik_gateway::ShardRouter> {
        Arc::new(Router {
            member: self.member.clone(),
            links: self.ctx.links.clone(),
            running: self.ctx.running.clone(),
            wait: self.ctx.gateway.timeout + FORWARD_SLACK,
        })
    }

    /// Where shard 0's API sends reads of other shards' actors and turns.
    pub fn api_shards(&self) -> Arc<dyn kronik_api::ApiShards> {
        Arc::new(Router {
            member: self.member.clone(),
            links: self.ctx.links.clone(),
            running: self.ctx.running.clone(),
            wait: self.ctx.gateway.timeout + FORWARD_SLACK,
        })
    }

    /// Shard 0's gateway, for the requests other members forward to it.
    pub fn set_gateway(&self, gateway: Arc<Gateway>) {
        if let Some(node) = self.node.get() {
            self.ctx.running.set(0, node.clone(), Some(gateway));
        }
    }

    /// Follows until this member leads shard 0 with everything committed,
    /// forwarding gateway requests to the leader meanwhile; then hands the
    /// log to the node's writer. The follower serves on `early`, the
    /// gateway's listener that `serve --rootless` bound while it could
    /// (ports 80 and 443), which the node's gateway takes over afterwards;
    /// otherwise it binds the gateway's address until then, with the
    /// gateway's cap of `max_connections` (#1542).
    pub async fn lead(
        &self,
        config: &Config,
        early: Option<&std::net::TcpListener>,
        max_connections: usize,
        forwards: &GracefulShutdown,
    ) -> anyhow::Result<kronik_log::Replicated> {
        let early = early
            .map(std::net::TcpListener::try_clone)
            .transpose()
            .context("sharing the gateway's listener with the follower")?;
        let hop = gateway_hop_tls(config)?;
        let key = cluster_key(&cluster_dir(config))?;
        let front = follow(
            FollowerGateway {
                member: self.member.clone(),
                env: self.ctx.env.clone(),
                config: self.ctx.gateway.clone(),
                tls: hop,
                key,
            },
            config.http_listen(),
            early,
            max_connections,
            config.connections.ping_timeout.0,
            forwards,
        );
        tokio::pin!(front);
        loop {
            let meta = self.member.meta();
            let ready = meta.wait_for(|s| {
                s.fatal.is_some() || (s.ready && s.role == Some(Role::Leader) && s.commit == s.last)
            });
            let status = tokio::select! {
                biased;
                why = self.wait_fatal() => return Err(why).context("cluster member"),
                s = ready => s,
                r = &mut front => {
                    r?;
                    bail!("the follower's gateway stopped");
                }
            };
            if let Some(e) = status.fatal {
                return Err(e).context("cluster member");
            }
            let node = self.node.clone();
            let append: kronik_cluster::group::AppendFn = Arc::new(move |record| {
                let node = node.get().cloned();
                Box::pin(async move {
                    let node = node.ok_or_else(|| "the node is starting".to_owned())?;
                    node.append_cluster_record(record)
                        .await
                        .map_err(|e| e.message)
                })
            });
            match self.member.meta().attach_writer(append).await {
                Ok(r) => {
                    let _ = self.files.set(self.ctx.take_files(0, status.commit).await);
                    tracing::info!(
                        member = self.file.node,
                        term = status.term,
                        lsn = status.commit,
                        "leading shard 0: starting the node"
                    );
                    return Ok(r);
                }
                Err(e) => tracing::info!(error = %e, "not leading yet"),
            }
        }
    }

    /// The data directory's lock, for the node to start with.
    pub fn take_ownership(&self) -> anyhow::Result<kronik_privacy::key_source::DataOwnership> {
        locked(&self.ownership)
            .take()
            .ok_or_else(|| anyhow!("the data directory's lock was taken already"))
    }

    /// Why the member stopped, if it did: a lost leadership ends the node.
    pub fn fatal(&self) -> Option<kronik_log::Stop> {
        self.member.fatal()
    }

    /// Resolves when a group stopped so that the member must restart.
    pub async fn wait_fatal(&self) -> kronik_log::Stop {
        loop {
            if let Some(why) = self.member.fatal() {
                return why;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub fn start_backup(&self, node: &Arc<kronik_sched::Node>) -> anyhow::Result<()> {
        if let Some(backup) = &self.ctx.backup {
            let term = led_term(&self.member).context("lost shard 0 leadership before shipping")?;
            backup.start(&self.ctx, node, term);
        }
        Ok(())
    }

    pub fn set_node(&self, node: Arc<kronik_sched::Node>) {
        node.on_segment_rewritten(on_rewritten_segment(self.member.clone(), 0));
        let _ = self.node.set(node.clone());
        self.ctx.running.set(0, node.clone(), None);
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                ctx.report(0, &node).await;
            }
        });
    }

    /// Records each change of the API token store in shard 0's log before
    /// it is answered ([`kronik_api::tokens::TokenStore::replicate_with`]):
    /// a follower copies the store before it writes the entry, so a token
    /// or revocation the API confirmed is on a majority (#1073).
    pub fn token_replication(&self) -> kronik_api::tokens::Replicate {
        let member = self.member.clone();
        let tokens = self.ctx.prerequisites.tokens.clone();
        Arc::new(move |revision| {
            // This member's nodes of other shards check forwarded tokens
            // in its copy: the store itself here (#1717).
            reload_tokens(&tokens);
            let member = member.clone();
            Box::pin(async move {
                member
                    .record(pb::cluster_meta::Change::Tokens(pb::ClusterTokens {
                        revision,
                    }))
                    .await
                    .map(|_| ())
            })
        })
    }

    /// `GET /v1/cluster/status`.
    pub fn status_fn(&self) -> kronik_api::ClusterStatus {
        let member = self.member.clone();
        let cluster = self.file.cluster_id.clone();
        let me = self.file.node;
        let ctx = self.ctx.clone();
        let started = std::time::Instant::now();
        Arc::new(move || {
            let mut status = status_json(&member, &cluster, me, &ctx.data, started.elapsed());
            let ctx = ctx.clone();
            Box::pin(async move {
                ctx.report_backup(&mut status).await;
                status
            })
        })
    }
}

/// The data directory of shard `s` above 0.
fn shard_dir(data: &Path, s: u32) -> PathBuf {
    data.join("shards").join(s.to_string())
}

impl Ctx {
    async fn report_backup(&self, status: &mut serde_json::Value) {
        if let Some(backup) = &self.backup {
            backup.report(status).await;
        }
    }

    /// Runs shard `s`'s node while this member leads it: the group hands
    /// the log to the node's writer, the node copies shard 0's
    /// configuration and reports its epochs, and when the leadership goes
    /// the node stops as a crash would and the group opens again from disk.
    async fn supervise(self: Arc<Self>, s: u32, mut stop: broadcast::Receiver<()>) {
        let mut synced = None;
        let mut follower_only = false;
        let mut refused: Option<(String, std::time::Instant)> = None;
        let report = kronik_sched::upgrade::UpgradeReport::path(
            &shard_dir(&self.data, s),
            kronik_runtime::ENGINE_VERSION,
        );
        let mut declined: Option<std::time::SystemTime> = None;
        loop {
            let Some(group) = self.member.group(s) else {
                return;
            };
            let leads = group.wait_for(|st| {
                st.fatal.is_some()
                    || (st.ready && st.role == Some(Role::Leader) && st.commit == st.last)
            });
            tokio::pin!(leads);
            let status = loop {
                tokio::select! {
                    biased;
                    _ = stop.recv() => return,
                    status = &mut leads => break status,
                    () = tokio::time::sleep(Duration::from_secs(1)), if declined.is_some() => {
                        let written = std::fs::metadata(&report).and_then(|m| m.modified());
                        if written.is_ok_and(|at| declined.is_some_and(|since| at > since)) {
                            declined = None;
                            self.member.decline_transfers(s, false);
                        }
                    }
                }
            };
            if status.fatal.is_some() {
                if !status.restartable() {
                    // Member::fatal ends the process.
                    return;
                }
                if let Err(e) = self.member.restart(s, follower_only).await {
                    tracing::error!(shard = s, error = %e, "reopening a shard's group failed");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                continue;
            }
            // The log has no key that shard 0 grants later on: of the shard's
            // leaders, only this one's records commit now.
            let Some((_, sealer)) = synced.take_if(|(term, _)| *term == status.term) else {
                tokio::select! {
                    biased;
                    _ = stop.recv() => return,
                    _ = group.wait_for(|st| st.fatal.is_some() || st.term != status.term) => {}
                    sealer = self.sealer(s) => synced = Some((status.term, sealer)),
                }
                continue;
            };
            let slot: NodeSlot = Arc::new(OnceLock::new());
            let writer = slot.clone();
            let append: kronik_cluster::group::AppendFn = Arc::new(move |record| {
                let node = writer.get().cloned();
                Box::pin(async move {
                    let node = node.ok_or_else(|| "the shard's node is starting".to_owned())?;
                    node.append_cluster_record(record)
                        .await
                        .map_err(|e| e.message)
                })
            });
            let replication = match group.attach_writer(append).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!(shard = s, error = %e, "not leading the shard yet");
                    continue;
                }
            };
            let _files = self.take_files(s, status.commit).await;
            let (env, scope) = kronik_cluster::scope::scoped(&self.env);
            let mut cfg = self.template.clone();
            cfg.shard = s;
            cfg.replication = Some(replication);
            cfg.cluster = Some(self.handle.clone());
            let data = shard_dir(&self.data, s);
            // Snapshots and retention of its own; shard 0's have the secrets.
            if let Some(storage) = &mut cfg.storage {
                storage.data_dir = data.clone();
                storage.snapshot_secret_changes = false;
            }
            // Shard 0's node reaches the secret backends (ADR 0178).
            cfg.secret_settings.backends.clear();
            // As the foreign actors, which its node runs.
            cfg.foreign = ForeignSlot(Some(self.foreign.clone()));
            let started = kronik_sched::start_shard(env, &data, cfg, Some(sealer)).await;
            let node = match started {
                Ok(node) => node,
                Err(e) => {
                    let engine = matches!(e, kronik_sched::StartError::EngineMismatch(_));
                    group.stop();
                    scope.stop().await;
                    let stopped = group.wait_for(|st| st.fatal.is_some()).await;
                    if engine {
                        let text = e.to_string();
                        let said = refused.as_ref().is_some_and(|(last, at)| {
                            *last == text && at.elapsed() < ENGINE_REFUSAL_REPEAT
                        });
                        if said {
                            tracing::debug!(shard = s, error = %text, "starting a shard's node failed");
                        } else {
                            tracing::error!(shard = s, error = %text, "starting a shard's node failed");
                            refused = Some((text, std::time::Instant::now()));
                        }
                        declined = Some(std::time::SystemTime::now());
                        self.member.decline_transfers(s, true);
                    } else if stopped.stopped_while_leading(status.term) {
                        follower_only = true;
                        tracing::error!(
                            shard = s,
                            error = %e,
                            "starting a shard's node failed; refusing leadership of this shard until the member restarts"
                        );
                    } else {
                        tracing::debug!(shard = s, error = %e, "the group stopped during startup");
                    }
                    self.discard_marked_state(s);
                    if engine {
                        tokio::time::sleep(ENGINE_REFUSAL_PAUSE).await;
                    }
                    continue;
                }
            };
            refused = None;
            declined = None;
            self.member.decline_transfers(s, false);
            node.on_segment_rewritten(on_rewritten_segment(self.member.clone(), s));
            if let Some(backup) = &self.backup {
                backup.start(&self, &node, status.term);
            }
            let _ = slot.set(node.clone());
            let gateway = Arc::new(Gateway::new(node.clone(), self.gateway.clone()));
            self.running.set(s, node.clone(), Some(gateway));
            tracing::info!(
                shard = s,
                term = status.term,
                lsn = status.commit,
                "leading the shard: its node runs"
            );
            let stopping = loop {
                tokio::select! {
                    biased;
                    _ = group.wait_for(|st| st.fatal.is_some()) => break false,
                    msg = node.wait_fatal() => {
                        tracing::warn!(shard = s, error = %msg, "a shard's node stopped");
                        break false;
                    }
                    Ok(()) = stop.recv() => break true,
                    () = tokio::time::sleep(Duration::from_millis(100)) => {
                        self.copy(s, &node).await;
                        self.report(s, &node).await;
                    }
                }
            };
            self.running.remove(s);
            if stopping {
                node.hub()
                    .shutdown(self.template.connections.shutdown_grace)
                    .await;
                {
                    let _permit = self.handle.snapshots.acquire().await;
                    crate::serve::shutdown_snapshot(&node).await;
                }
                if let Err(e) = node.stop_native_execution() {
                    tracing::warn!(shard = s, error = %e.message, "stopping the shard's native execution failed");
                }
            } else {
                node.halt(format!("shard {s}'s leadership went"));
                group.stop();
            }
            scope.stop().await;
            // A pass that was in the middle of a file's deletion or copy.
            node.snapshots_idle().await;
            if stopping {
                return;
            }
            drop(node);
            group.wait_for(|st| st.fatal.is_some()).await;
            self.discard_marked_state(s);
            tracing::info!(shard = s, "the shard's node stopped; following it");
        }
    }

    /// [`discard_marked_state`], once the node of shard `s` has stopped.
    fn discard_marked_state(&self, s: u32) {
        if let Err(e) = discard_marked_state(&self.data, s) {
            // The next start of this member, or of the shard's node, does it.
            tracing::error!(shard = s, error = %e, "deleting the state from before an erasure failed");
        }
    }

    /// What the node of shard `s` seals with, once this member's copy of the
    /// keystore has every key shard 0 has granted.
    async fn sealer(&self, s: u32) -> Arc<kronik_privacy::sealer::Sealer> {
        use kronik_privacy::{keystore::Pseudonyms, sealer::Sealer};
        loop {
            let synced = async {
                let master = self.prerequisites.master().await?;
                let pseudonyms = Pseudonyms::new(master).map_err(|e| e.to_string())?;
                let query = kronik_sched::PrivacyQuery::keystore();
                let answer = self.handle.link.privacy(0, query).await;
                let answer = answer.and_then(kronik_sched::PrivacyAnswer::result);
                answer.map_err(|e| e.message)?;
                let sealer = Sealer::shared(self.handle.keystore.clone())
                    .with_pseudonyms(pseudonyms)
                    .with_clock(self.env.clock.clone());
                Ok::<_, String>(Arc::new(sealer))
            };
            match synced.await {
                Ok(sealer) => return sealer,
                Err(e) => {
                    tracing::debug!(shard = s, error = %e, "the shard waits for shard 0's keystore");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    }

    /// Copies the configuration shard 0 committed since `node`'s epoch.
    async fn copy(&self, s: u32, node: &kronik_sched::Node) {
        let records = match self.member.configs_after(node.epoch()) {
            Ok(records) => records,
            Err(e) => {
                tracing::warn!(shard = s, error = %e, "copying configuration failed");
                return;
            }
        };
        if !records.iter().any(|r| r.rebase_switch().is_some())
            && let Err(e) = node.resolve_prepared().await
        {
            tracing::warn!(shard = s, error = %e.message, "waiting for rebase decision");
            return;
        }
        for record in records {
            if let Err(e) = node.copy_config(record).await {
                tracing::warn!(shard = s, error = %e.message, "copying configuration failed");
                return;
            }
        }
    }

    /// Tells the leader of shard 0 the epochs above the last barrier that
    /// `node`'s log holds.
    async fn report(&self, s: u32, node: &kronik_sched::Node) {
        use prost::Message as _;
        let barrier = self.member.barrier_epoch();
        let top = node.epoch();
        if top <= barrier {
            return;
        }
        let mut report = EpochReport {
            shard: s,
            ..EpochReport::default()
        };
        for e in barrier + 1..=top {
            if let Ok(Some(lsn)) = node.epoch_lsn(e) {
                report.epochs.push(e);
                report.lsns.push(lsn);
            }
        }
        let body = Bytes::from(report.encode_to_vec());
        match self.member.leader() {
            Some(l) if l.node == self.member.id => {
                let _ = take_report(&self.member, &self.reports, body);
            }
            Some(l) => {
                let tls = self.links.client_config();
                let _ = call_leader(
                    &self.member,
                    tls,
                    0,
                    &l,
                    "/barrier",
                    body,
                    Some(REQUEST_TIMEOUT),
                )
                .await;
            }
            None => {}
        }
    }

    /// On the leader of shard 0: writes the barrier of the highest epoch
    /// every shard's log holds.
    async fn coordinate(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let status = self.member.status();
            if status.role != Some(Role::Leader) || !status.writer {
                continue;
            }
            let barrier = self.member.barrier_epoch();
            let shards = self.member.shards();
            let next = {
                let all = locked(&self.reports.0);
                let epoch = (0..shards)
                    .map(|s| {
                        all.get(&s)
                            .and_then(|r| r.keys().next_back().copied())
                            .unwrap_or(0)
                    })
                    .min()
                    .unwrap_or(0);
                if epoch <= barrier {
                    None
                } else {
                    (0..shards)
                        .map(|s| {
                            all.get(&s)
                                .and_then(|r| r.range(epoch..).next().map(|(_, l)| *l))
                        })
                        .collect::<Option<Vec<u64>>>()
                        .map(|lsns| (epoch, lsns))
                }
            };
            let Some((epoch, lsns)) = next else { continue };
            let record = pb::ClusterBarrier {
                source_lsn: lsns[0],
                lsns,
                epoch,
            };
            match self
                .member
                .record(pb::cluster_meta::Change::Barrier(record))
                .await
            {
                Ok(lsn) => {
                    tracing::info!(epoch, lsn, "configuration barrier");
                    // The book has it once its own copy of shard 0's log
                    // delivers it; until then the same barrier is not
                    // written twice.
                    let member = self.member.clone();
                    let _ = tokio::time::timeout(Duration::from_secs(5), async {
                        while member.barrier_epoch() < epoch {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .await;
                    let mut all = locked(&self.reports.0);
                    for r in all.values_mut() {
                        let keep = r.split_off(&epoch);
                        *r = keep;
                    }
                }
                Err(e) => {
                    tracing::warn!(epoch, error = %e, "writing a configuration barrier failed")
                }
            }
        }
    }
}

fn group_json(s: &GroupStatus) -> serde_json::Value {
    let role = match s.role {
        Some(Role::Leader) => "LEADER",
        Some(Role::Candidate | Role::PreCandidate) => "CANDIDATE",
        _ => "FOLLOWER",
    };
    serde_json::json!({
        "term": s.term,
        "role": role,
        "leader_term": s.live_leader.map(|_| s.term),
        "leader_member_id": s.live_leader,
        "commit_index": s.commit,
        "applied_index": s.commit,
        "persisted_index": s.persisted,
        "durable_index": s.persisted,
        "voters": s.membership.voters,
        "learners": s.membership.learners,
        // The voters and learners are the latest configuration this replica
        // appended; it has committed once `commit_index` reaches this.
        "configuration_index": s.membership_index,
        // A member behind what this leader's log holds copies a snapshot.
        "backfilling": s.peers.iter().any(|p| p.needs_snapshot),
    })
}

/// The member's report: only its own row holds what it observes of itself
/// (engine, clock, free disk of `data`, hosted groups); the other rows hold
/// the book and what shard 0's group tells of them (#2008).
fn status_json(
    member: &Member,
    cluster: &str,
    me: NodeId,
    data: &Path,
    age: Duration,
) -> serde_json::Value {
    let s = member.status();
    let local = group_json(&s);
    let book = member.members();
    let free_disk = rustix::fs::statvfs(data)
        .ok()
        .map(|v| v.f_bavail.saturating_mul(v.f_frsize));
    let voters = Placement::new(&book).voters(0);
    let members: Vec<serde_json::Value> = book
        .values()
        .map(|m| {
            let phase = if m.removed {
                "REMOVED"
            } else if s.membership.voters.contains(&m.node)
                || (s.membership.learners.contains(&m.node)
                    && s.membership_index <= s.commit
                    && voters.as_ref().is_some_and(|want| !want.contains(&m.node)))
            {
                "ACTIVE"
            } else {
                "JOINING"
            };
            let peer = s.peers.iter().find(|p| p.id == m.node);
            let live = m.node == me || peer.is_some_and(|p| p.active);
            serde_json::json!({
                "member_id": m.node,
                "name": format!("member-{}", m.node),
                "advertise": m.address,
                "labels": m.labels,
                "persisted_phase": phase,
                "drained": m.drained(),
                "committed_engine_version": kronik_runtime::ENGINE_VERSION,
                "engine_version": (m.node == me).then_some(kronik_runtime::ENGINE_VERSION),
                "registered_boot_id": null,
                "registered_incarnation": null,
                "registration_metadata_index": null,
                "observed_boot_id": null,
                "observed_incarnation": null,
                "metadata_recovery_admitted": !m.removed,
                "execution_admitted": !m.removed,
                "live": live,
                "fresh": live,
                "observation_age_ms": (m.node == me).then_some(0),
                "free_disk_bytes": if m.node == me { free_disk } else { None },
                "clock_unix_ms": (m.node == me).then(unix_ms),
                "metadata_lag": peer.map(|p| s.commit.saturating_sub(p.matched)),
                "groups": if m.node == me {
                    (0..member.shards())
                        .filter_map(|shard| {
                            let g = member.group(shard)?.status();
                            Some(serde_json::json!({
                                "shard_id": shard,
                                "status": group_json(&g),
                                "lag_reference_commit_index": g.commit,
                                "replication_lag": g.commit.saturating_sub(g.persisted.min(g.commit)),
                            }))
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                },
                "ready": live && !m.removed,
            })
        })
        .collect();
    let _ = age;
    // With several shards an epoch is in force once its barrier is; with
    // one, once shard 0 has it.
    let applied = if member.shards() > 1 {
        member.barrier_epoch()
    } else {
        member.config_epoch()
    };
    let newest = member.config_epoch();
    serde_json::json!({
        "member": true,
        "cluster_id": cluster,
        "local_member_id": me,
        "metadata_durable_index": s.persisted,
        "configuration_epoch": (applied > 0).then_some(applied),
        // Shard 0 has a newer epoch the other shards are copying.
        "active_barrier": (newest > applied).then(|| serde_json::json!({
            "epoch": newest,
            "phase": "PROPOSED",
        })),
        "observation_timeout_ms": 1000,
        "metadata": {
            "shard_id": null,
            "leader_member_id": s.live_leader,
            "local": local,
            "under_replicated": under_replicated(&s),
        },
        "shards": (0..member.shards())
            .filter_map(|shard| {
                let g = member.group(shard)?.status();
                Some(serde_json::json!({
                    "shard_id": shard,
                    "leader_member_id": g.live_leader,
                    "local": group_json(&g),
                    "under_replicated": under_replicated(&g),
                }))
            })
            .collect::<Vec<_>>(),
        "members": members,
    })
}

fn under_replicated(s: &GroupStatus) -> Option<bool> {
    (s.role == Some(Role::Leader)).then(|| {
        s.peers
            .iter()
            .filter(|p| s.membership.voters.contains(&p.id))
            .any(|p| !p.active || p.matched < s.commit)
    })
}

/// A follower reads the client under the gateway's limits before it
/// opens a hop to the leader (#1831).
struct FollowerGateway {
    member: Arc<Member>,
    env: Env,
    config: kronik_gateway::GatewayConfig,
    tls: Option<Arc<rustls::ClientConfig>>,
    key: [u8; 32],
}

/// A follower's gateway: plain requests go to the leader's gateway. A
/// WebSocket upgrade or an SSE route is refused (#1230). When the gateway
/// speaks TLS, the dial checks the leader's member certificate. As on the
/// leader's gateway, the connection cap, per-client share, head timeout
/// and write-stall limit apply before and during forwarding (#1542, #1873).
async fn follow(
    gateway: FollowerGateway,
    listen: SocketAddr,
    early: Option<std::net::TcpListener>,
    max_connections: usize,
    ping_timeout: Duration,
    shutdown: &GracefulShutdown,
) -> anyhow::Result<()> {
    let gateway = Arc::new(gateway);
    let listener = match early {
        Some(listener) => tokio::net::TcpListener::from_std(listener),
        None => tokio::net::TcpListener::bind(listen).await,
    }
    .with_context(|| format!("binding the follower's gateway on {listen}"))?;
    tracing::info!(
        %listen,
        tls = gateway.tls.is_some(),
        "following: gateway requests go to the leader"
    );
    let follower = gateway.clone();
    kronik_gateway::server::serve_forwarder(
        listener,
        max_connections,
        &gateway.config.trusted_proxies,
        ping_timeout,
        shutdown,
        move |req, peer| forward(follower.clone(), req, peer),
    )
    .await
    .context("serving the follower's gateway")
}

/// The API socket's connections, as `serve --rootless` gets them from its
/// acceptor, with the caller's uid.
pub type ApiConnections = tokio::sync::mpsc::Receiver<(std::os::unix::net::UnixStream, u32)>;

const FOLLOWER_API: &str = "this cluster member follows shard 0: the API answers on the member \
     that leads shard 0, which `kronik cluster status` names as metadata.leader_member_id";

/// Answers what `serve --rootless` accepts while this member follows shard
/// 0, until the caller drops it once the member leads (#1078). A root member
/// binds its API socket, its API's TCP listener and its admin listener only
/// when it leads, so a client of a follower is refused at once; the nonroot
/// service binds them at its start, and a client would otherwise wait until
/// this member led, maybe never. The API socket's clients get `NOT_LEADER`;
/// a connection to a TCP listener, which may speak TLS, is closed.
pub async fn refuse_while_following(
    mut api: Option<&mut ApiConnections>,
    tcp: [Option<&std::net::TcpListener>; 2],
) -> anyhow::Result<Infallible> {
    let [first, second] = tcp.map(|l| {
        l.map(|l| tokio::net::TcpListener::from_std(l.try_clone()?))
            .transpose()
    });
    let (first, second) = (first?, second?);
    async fn next(listener: Option<&tokio::net::TcpListener>) {
        match listener {
            Some(l) => drop(l.accept().await),
            None => std::future::pending().await,
        }
    }
    loop {
        tokio::select! {
            biased;
            Some((stream, _)) = async {
                match api.as_mut() {
                    Some(conns) => conns.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                tokio::spawn(not_leader_over(stream));
            }
            () = next(first.as_ref()) => {}
            () = next(second.as_ref()) => {}
        }
    }
}

/// Answers every request on an API socket's connection with `NOT_LEADER`.
async fn not_leader_over(stream: std::os::unix::net::UnixStream) {
    let Ok(stream) = stream
        .set_nonblocking(true)
        .and_then(|()| tokio::net::UnixStream::from_std(stream))
    else {
        return;
    };
    let service = service_fn(|_| async { Ok::<_, Infallible>(not_leader(FOLLOWER_API)) });
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

fn refused(code: kronik_core::error::ErrorCode, msg: &str) -> hyper::Response<Full<Bytes>> {
    error_response(kronik_core::error::ApiError::new(code, msg))
}

fn error_response(error: kronik_core::error::ApiError) -> hyper::Response<Full<Bytes>> {
    let status = error.code.http_status();
    let mut r = hyper::Response::new(Full::new(Bytes::from(error.to_json().to_string())));
    *r.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::SERVICE_UNAVAILABLE);
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    r
}

fn not_leader(msg: &str) -> hyper::Response<Full<Bytes>> {
    refused(kronik_core::error::ErrorCode::NotLeader, msg)
}

/// A TLS handshake failure is not a lost leadership (#1229).
fn hop_tls_failed() -> hyper::Response<Full<Bytes>> {
    error_response(
        kronik_core::error::ApiError::new(
            kronik_core::error::ErrorCode::Unavailable,
            "the leader's gateway TLS handshake failed",
        )
        .with_hint(
            "The leader is still leading. This hop checks the leader's member certificate \
             (name kronik-cluster, signed by the cluster CA).",
        ),
    )
}

/// A WebSocket upgrade or a GET that an SSE route answers. A follower does
/// not forward those (#1230, ADR 0180).
fn refuses_long_lived(
    routes: &[(String, String)],
    method: &str,
    path: &str,
    headers: &hyper::HeaderMap,
) -> bool {
    if method != "GET" {
        return false;
    }
    let head = kronik_gateway::HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        query: String::new(),
        headers: headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body: Vec::new(),
        peer: None,
    };
    kronik_gateway::is_websocket_upgrade(&head)
        || kronik_gateway::is_sse_route(routes.iter().map(|(m, p)| (m.as_str(), p.as_str())), path)
}

/// Sends a client's request on to the leader of shard 0 without the headers
/// of the client's connection, which [`kronik_core::http::hop_by_hop`]
/// names: the body is read whole, and hyper sets its `Content-Length` again
/// (#2141).
async fn forward(
    gateway: Arc<FollowerGateway>,
    req: hyper::Request<hyper::body::Incoming>,
    peer: SocketAddr,
) -> hyper::Response<Full<Bytes>> {
    let member = &gateway.member;
    if refuses_long_lived(
        &member.routes(),
        req.method().as_str(),
        req.uri().path(),
        req.headers(),
    ) {
        let named = member.leader().map(|m| m.gateway).filter(|g| !g.is_empty());
        let msg = match named {
            Some(gateway) => format!(
                "a follower forwards plain requests only; connect WebSocket and SSE clients to the leader's gateway at {gateway}"
            ),
            None => "a follower forwards plain requests only; connect WebSocket and SSE clients to the member that leads shard 0".to_owned(),
        };
        return not_leader(&msg);
    }
    let Some(leader) = member
        .leader()
        .filter(|m| m.node != member.id && !m.gateway.is_empty())
    else {
        return not_leader("no leader is known; retry shortly");
    };
    let (mut parts, body) = req.into_parts();
    let body = match request_body(body, &gateway.env, &gateway.config).await {
        Ok(b) => b,
        Err(e) => return error_response(e),
    };
    let hop: Vec<_> = parts
        .headers
        .keys()
        .filter(|name| kronik_core::http::hop_by_hop(name.as_str()))
        .cloned()
        .collect();
    for name in hop {
        parts.headers.remove(name);
    }
    let client = append_client(&mut parts.headers, peer.ip()).then_some(peer.ip());
    let req = hyper::Request::from_parts(parts, Full::new(body));
    // A leader cut off from this member, or deposed, while it holds the
    // request answers nothing this member would hear: the request ends
    // when this member stops hearing from it (#1077).
    let pin = client.map(|c| (&gateway.key, c));
    let wait = gateway.config.timeout + FORWARD_SLACK;
    match member
        .while_leads(
            0,
            leader.node,
            relay(&leader.gateway, req, gateway.tls.as_ref(), pin, wait),
        )
        .await
    {
        Some(res) => res,
        None => not_leader(
            "the leader stopped leading or answering while it held the request, which may \
             have been carried out",
        ),
    }
}

/// Hyper knows the exact length for a Content-Length body. For a chunked
/// request the gateway decides from the bytes as they arrive.
async fn request_body(
    body: hyper::body::Incoming,
    env: &Env,
    config: &kronik_gateway::GatewayConfig,
) -> Result<Bytes, ApiError> {
    use hyper::body::Body as _;
    let length = body.size_hint().exact();
    let mut source = kronik_gateway::server::IncomingSource(body);
    config
        .read_for_leader(env, &mut source, length, MAX_FORWARD_BYTES)
        .await
}

/// Aborts a task when dropped: the connection of a forward ends with it.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The leader's member certificate, presented for [`transport::SERVER_NAME`]
/// beside the public gateway certificate (#1229).
struct HopCert {
    inner: Arc<dyn rustls::server::ResolvesServerCert>,
    cert: Arc<rustls::sign::CertifiedKey>,
}

impl std::fmt::Debug for HopCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HopCert")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl rustls::server::ResolvesServerCert for HopCert {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let acme = hello.alpn().is_some_and(|mut protocols| {
            protocols.any(|p| p == kronik_gateway::tls::ACME_TLS_ALPN)
        });
        if !acme && hello.server_name() == Some(transport::SERVER_NAME) {
            return Some(Arc::clone(&self.cert));
        }
        self.inner.resolve(hello)
    }
}

fn install_hop_cert(tls: &mut rustls::ServerConfig, cert: Arc<rustls::sign::CertifiedKey>) {
    let inner = Arc::clone(&tls.cert_resolver);
    tls.cert_resolver = Arc::new(HopCert { inner, cert });
}

fn member_certified(id: &Identity) -> anyhow::Result<Arc<rustls::sign::CertifiedKey>> {
    let (key, _) = kronik_gateway::tls::parse_pem(id.cert.as_bytes(), id.key.as_bytes())
        .map_err(|e| anyhow!("member certificate: {e}"))?;
    Ok(Arc::new(key))
}

/// The leader's gateway also presents this member's certificate, so a
/// follower can check the hop. `tls` must not be shared yet.
pub(crate) fn with_hop_cert(
    config: &Config,
    tls: Arc<rustls::ServerConfig>,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let cert = member_certified(&identity(&cluster_dir(config))?)?;
    let Some(mut tls) = Arc::into_inner(tls) else {
        bail!("gateway TLS configuration is shared before the member certificate is added");
    };
    install_hop_cert(&mut tls, cert);
    Ok(Arc::new(tls))
}

/// Trusts the cluster CA and checks the name `kronik-cluster`. No client
/// certificate: the gateway does not ask for one.
fn hop_client(ca_pem: &str) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots
            .add(cert.map_err(|e| anyhow!("cluster CA: {e}"))?)
            .map_err(|e| anyhow!("cluster CA: {e}"))?;
    }
    if roots.is_empty() {
        bail!("cluster CA: no certificate");
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("gateway hop TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// `req` to the leader's gateway at `gateway`, on a connection of its own.
/// `tls` is set when the gateway speaks TLS (#1229). `wait` is how long
/// response headers may take: the gateway timeout plus the trip (#1230).
async fn relay(
    gateway: &str,
    mut req: hyper::Request<Full<Bytes>>,
    tls: Option<&Arc<rustls::ClientConfig>>,
    pin: Option<(&[u8; 32], IpAddr)>,
    wait: Duration,
) -> hyper::Response<Full<Bytes>> {
    let Ok(stream) = transport::connect_tcp(gateway, HOP_TLS_TIMEOUT).await else {
        return not_leader("the leader's gateway is unreachable; retry shortly");
    };
    if let Some((key, client)) = pin
        && let Ok(addr) = stream.local_addr()
    {
        stamp_forward(req.headers_mut(), key, addr.ip(), client);
    }
    let Some(cfg) = tls else {
        return http_on(stream, req, wait, BODY_IDLE, MAX_FORWARD_BYTES).await;
    };
    let Ok(name) = rustls::pki_types::ServerName::try_from(transport::SERVER_NAME) else {
        return hop_tls_failed();
    };
    let handshake = tokio_rustls::TlsConnector::from(Arc::clone(cfg)).connect(name, stream);
    match tokio::time::timeout(HOP_TLS_TIMEOUT, handshake).await {
        Ok(Ok(tls)) => http_on(tls, req, wait, BODY_IDLE, MAX_FORWARD_BYTES).await,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "gateway hop TLS handshake failed");
            hop_tls_failed()
        }
        Err(_) => {
            tracing::warn!("gateway hop TLS handshake timed out");
            hop_tls_failed()
        }
    }
}

async fn http_on<S>(
    stream: S,
    req: hyper::Request<Full<Bytes>>,
    wait: Duration,
    idle: Duration,
    limit: usize,
) -> hyper::Response<Full<Bytes>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let handshake = hyper::client::conn::http1::handshake(TokioIo::new(stream));
    let (mut send, conn) = match tokio::time::timeout(HOP_TLS_TIMEOUT, handshake).await {
        Ok(Ok(ready)) => ready,
        Ok(Err(_)) => return not_leader("the leader's gateway refused the connection"),
        Err(_) => return not_leader("the leader's gateway stopped answering"),
    };
    let _conn = AbortOnDrop(tokio::spawn(conn));
    let res = match tokio::time::timeout(wait, send.send_request(req)).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => return not_leader("the leader's gateway failed"),
        Err(_) => return not_leader("the leader's gateway stopped answering"),
    };
    let (mut parts, body) = res.into_parts();
    if content_length(&parts.headers).is_some_and(|n| n > limit) {
        return refused(
            ErrorCode::PayloadTooLarge,
            "the response is too large to forward",
        );
    }
    let body = match take_forward_body(body, limit, idle).await {
        Ok(bytes) => bytes,
        Err(ForwardBody::TooLarge) => {
            return refused(
                ErrorCode::PayloadTooLarge,
                "the response is too large to forward",
            );
        }
        Err(ForwardBody::Stalled) => return not_leader("the leader's gateway stopped answering"),
        Err(ForwardBody::Failed) => return not_leader("the leader's gateway failed mid-response"),
    };
    // The body is buffered, so a chunked encoding no longer describes it.
    parts.headers.remove(hyper::header::TRANSFER_ENCODING);
    hyper::Response::from_parts(parts, Full::new(body))
}

fn content_length(headers: &hyper::HeaderMap) -> Option<usize> {
    headers
        .get(hyper::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

enum ForwardBody {
    TooLarge,
    Stalled,
    Failed,
}

/// Reads `body` up to `limit`, giving up when a frame does not arrive within
/// `idle`. The idle bound starts again at each frame.
async fn take_forward_body(
    mut body: hyper::body::Incoming,
    limit: usize,
    idle: Duration,
) -> Result<Bytes, ForwardBody> {
    let mut buf = bytes::BytesMut::new();
    loop {
        let frame = match tokio::time::timeout(idle, body.frame()).await {
            Err(_) => return Err(ForwardBody::Stalled),
            Ok(None) => break,
            Ok(Some(Err(_))) => return Err(ForwardBody::Failed),
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if buf.len().saturating_add(data.len()) > limit {
            return Err(ForwardBody::TooLarge);
        }
        buf.extend_from_slice(&data);
    }
    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use kronik_core::env::Clock as _;

    use super::*;

    /// ADR 0180: what a foreign actor answered, and how a call failed, reach
    /// another member as they are: a request that was not sent stays one
    /// that can be sent again.
    #[test]
    fn a_foreign_answer_crosses_members_unchanged() {
        use prost::Message as _;
        let over = |answered| {
            let wire = ForeignAnswer::new(answered).encode_to_vec();
            ForeignAnswer::decode(wire.as_slice()).unwrap().answered()
        };
        let response = over(Ok(HttpResponse {
            status: 404,
            headers: vec![("a".into(), "1".into()), ("a".into(), "2".into())],
            body: Bytes::from_static(b"\0none"),
        }))
        .unwrap();
        assert_eq!(response.status, 404);
        let values: Vec<_> = response.headers.iter().map(|h| h.1.as_str()).collect();
        assert_eq!(values, ["1", "2"]);
        assert_eq!(response.body.as_ref(), b"\0none");
        for e in [
            NetError::Connect(String::new()),
            NetError::Io("reset".into()),
            NetError::TooLarge,
        ] {
            let want = format!("{e:?}");
            assert_eq!(format!("{:?}", over(Err(e)).unwrap_err()), want);
        }
    }

    /// Checks a cluster-port message against its v0.6.5 bytes in
    /// `kronik-cluster/tests/fixtures/v0.6.5/<name>.hex` (#2048): they
    /// decode to `expected`, and `expected` encodes to them.
    pub(super) fn released<M>(name: &str, expected: M)
    where
        M: prost::Message + Default + PartialEq + std::fmt::Debug,
    {
        let path = format!(
            "{}/../kronik-cluster/tests/fixtures/v0.6.5/{name}.hex",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = kronik_proto::unhex(std::fs::read_to_string(path).unwrap().trim()).unwrap();
        assert_eq!(M::decode(bytes.as_slice()).unwrap(), expected, "{name}");
        assert_eq!(expected.encode_to_vec(), bytes, "{name}");
    }

    /// #2048: the bodies of the shard paths, `/pace`, `/barrier` and
    /// `/foreign` as v0.6.5 encoded them. The fields added since then,
    /// `Jobs::term`, `RemoteJob::token`, `RemoteDone::not_queued` and
    /// `ApiResend`'s `token`, `commit` and `term`, decode as their defaults.
    #[test]
    fn reads_the_v0_6_5_cluster_port_messages() {
        let header = |name: &str, value: &str| WireHeader {
            name: name.into(),
            value: value.into(),
        };
        let source = pb::ActorSource {
            shard: Some(2),
            lsn: 77,
            branch: "main".into(),
        };
        released(
            "pace-request",
            PaceRequest {
                key: "mail".into(),
                count: 2,
                per_ms: 1000,
            },
        );
        released(
            "jobs",
            Jobs {
                jobs: vec![kronik_sched::RemoteJob {
                    to: Some(pb::ActorRef {
                        kind: "room".into(),
                        key: "lobby".into(),
                    }),
                    input: Some(pb::Input {
                        kind: Some(pb::input::Kind::Timer(pb::TimerInput {
                            timer_id: 3,
                            due_ms: 40,
                            scheduled_by: "main:9".into(),
                            ..Default::default()
                        })),
                    }),
                    causal_key: Some(pb::CausalKey {
                        root: "0123456789abcdef0123456789abcdef".into(),
                        ..Default::default()
                    }),
                    parent_time: 41,
                    subject: Some("user-7".into()),
                    gateway: "hub-1".into(),
                    erasures: 5,
                    ..Default::default()
                }],
                keys: 12,
                term: None,
            },
        );
        released(
            "dones",
            Dones {
                dones: vec![kronik_sched::RemoteDone {
                    error_code: "NOT_LEADER".into(),
                    error_message: "moved".into(),
                    delivered: true,
                    turn_id: "main:78".into(),
                    outcome: Some(pb::Outcome {
                        kind: pb::OutcomeKind::Committed.into(),
                        message: "ok".into(),
                        ..Default::default()
                    }),
                    source: Some(source.clone()),
                    ..Default::default()
                }],
                keys: 13,
            },
        );
        released(
            "wire-request",
            WireRequest {
                method: "POST".into(),
                path: "/counter/a/increment".into(),
                query: "n=1".into(),
                headers: vec![header("content-type", "text/plain"), header("x-a", "1")],
                body: b"hello".to_vec(),
                peer: "192.0.2.4:5000".into(),
            },
        );
        released(
            "wire-response",
            WireResponse {
                status: 201,
                headers: vec![header("location", "/a")],
                body: b"made".to_vec(),
            },
        );
        released(
            "api-read",
            ApiRead {
                path: "/v1/actors".into(),
                query: "limit=2".into(),
                pii: true,
                secrets: vec![WireSecret {
                    name: "stripe".into(),
                    value: b"s3cret-value".to_vec(),
                }],
            },
        );
        released(
            "api-resend",
            ApiResend {
                id: "main:79".into(),
                audit: Some(pb::Audit {
                    token_id: "ops".into(),
                    reason: "retry".into(),
                    wall_time_ms: 1_700_000_000_000,
                }),
                dry_run: true,
                token: String::new(),
                commit: 0,
                term: None,
            },
        );
        released("records-request", RecordsRequest { next: Some(80) });
        released(
            "wire-records",
            WireRecords {
                branch: "main".into(),
                applied: 90,
                retained_from: 3,
                scanned: true,
                after: 81,
                scanned_through: 89,
                records: vec![WireRecord {
                    source: Some(source),
                    segment: 4,
                    offset: 4096,
                    kind: 7,
                    record: vec![1, 2, 3],
                }],
                gap: vec![10, 20],
            },
        );
        released(
            "epoch-report",
            EpochReport {
                shard: 1,
                epochs: vec![2, 3],
                lsns: vec![14, 15],
            },
        );
        released(
            "foreign-call",
            ForeignCall {
                name: "pdf".into(),
                method: "POST".into(),
                url: "https://render.example/pdf".into(),
                headers: vec![header("accept", "application/pdf")],
                body: Bytes::from_static(b"{}"),
                max_response_bytes: 1 << 20,
                timeout_ms: 30_000,
            },
        );
        released(
            "foreign-answer",
            ForeignAnswer {
                status: 502,
                headers: vec![header("retry-after", "1")],
                body: Bytes::from_static(b"busy"),
                connect: Some("refused".into()),
                io: Some("reset".into()),
                too_large: true,
            },
        );
    }

    /// #1741: framing alone can put a request over the limit. Refuse it
    /// even before looking for a remote leader (there is none here).
    #[tokio::test(flavor = "multi_thread")]
    async fn an_oversized_foreign_call_is_refused_before_sending() {
        let root = tempfile::tempdir().unwrap();
        let (member, _) = first_member(root.path()).await;
        let tls = transport::pinned_config([0; 32]).unwrap();
        let call = ForeignCall {
            body: Bytes::from(vec![0; transport::MAX_BODY]),
            ..Default::default()
        };
        let e = call_shard(&member, tls, 0, "/foreign", call, None)
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::PayloadTooLarge);
    }

    /// #1741: a transport refusal in either direction is final. A different
    /// bad request or a change of leader keeps its own classification.
    #[test]
    fn a_shard_call_distinguishes_size_refusals_from_other_failures() {
        let code = |answer| {
            shard_answer(0, "one.test", "/foreign", answer)
                .unwrap_err()
                .code
        };
        assert_eq!(
            code(Ok((400, Bytes::from_static(transport::BODY_TOO_LARGE)))),
            ErrorCode::PayloadTooLarge
        );
        assert_eq!(
            code(Err(Unanswered::TooLarge("oversized answer".into()))),
            ErrorCode::PayloadTooLarge
        );
        assert_eq!(
            code(Ok((400, Bytes::from_static(b"bad request")))),
            ErrorCode::Internal
        );
        assert_eq!(code(Ok((503, Bytes::new()))), ErrorCode::NotLeader);
    }

    /// #1741: only the encoded limit matters. A response that fits exactly
    /// crosses unaltered. One byte more sends just the size error.
    #[test]
    fn a_foreign_answer_counts_its_headers_and_framing() {
        use prost::Message as _;
        let body = Bytes::from(vec![0; transport::MAX_BODY]);
        let answer = |n| {
            ForeignAnswer::new(Ok(HttpResponse {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: body.slice(..n),
            }))
        };
        // At this size the body's length takes four bytes, plus its tag.
        let fits = transport::MAX_BODY - answer(0).encoded_len() - 5;
        let exact = answer(fits);
        assert_eq!(exact.encoded_len(), transport::MAX_BODY);
        assert_eq!(exact.answered().unwrap().body.len(), fits);
        let refused = answer(fits + 1);
        assert_eq!(refused, ForeignAnswer::new(Err(NetError::TooLarge)));
    }

    /// #1070: a follower copies a keystore when the leader it follows has
    /// another one than it copied, also one that has reached no more than
    /// the same revision.
    #[tokio::test]
    async fn a_follower_copies_each_keystore_of_a_leader() {
        let sync = KeystoreSync::default();
        assert!(!sync.behind(1), "nothing announced");
        sync.announce(1, 10, 3);
        sync.announce(1, 10, 2);
        assert!(sync.behind(1));
        sync.installed(1, 10, 3);
        assert!(!sync.behind(1));
        assert!(!sync.behind(2), "another leader's");
        sync.announce(1, 10, 4);
        assert!(sync.behind(1));
        sync.installed(1, 10, 5);
        assert!(!sync.behind(1), "copied after more keys were made");
        sync.announce(1, 11, 5);
        assert!(sync.behind(1), "the leader's node has its own store now");
        let ready = sync.wait_for_copy(1);
        tokio::pin!(ready);
        tokio::select! {
            biased;
            result = &mut ready => panic!("accepted the previous store: {result:?}"),
            () = std::future::ready(()) => {}
        }
        sync.installed(1, 11, 5);
        ready.await.unwrap();
        assert!(!sync.behind(1));
    }

    /// #2087: under the root unit's `UMask=0007` the daemon creates
    /// `<data>/code` group-writable, and an earlier version left it so. A
    /// follower stores the code it fetched there, or in the directory it
    /// creates; a failure names the file.
    #[test]
    fn a_follower_stores_code_in_a_group_writable_code_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = tempfile::tempdir().unwrap();
        let code = data.path().join("code");
        std::fs::create_dir(&code).unwrap();
        std::fs::set_permissions(&code, std::fs::Permissions::from_mode(0o770)).unwrap();
        let name = hex(blake3::hash(b"component").as_bytes());
        store_code(&code, &name, b"component").unwrap();
        let stored = code.join(format!("{name}.wasm"));
        assert_eq!(std::fs::read(&stored).unwrap(), b"component");
        assert_eq!(
            serve_code(&code, &name).unwrap(),
            (200, Bytes::from_static(b"component"))
        );

        let fresh = data.path().join("fresh");
        store_code(&fresh, &name, b"component").unwrap();
        assert_eq!(
            std::fs::read(fresh.join(format!("{name}.wasm"))).unwrap(),
            b"component"
        );

        let file = data.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let error = store_code(&file, &name, b"component").unwrap_err();
        assert!(
            error.contains(&format!("{}", file.join(format!("{name}.wasm")).display())),
            "{error}"
        );
    }

    /// #1874: a failure removing the old WAL must stop the install before
    /// the leader's keystore takes the live name, not after it.
    #[test]
    fn a_follower_replaces_its_keystore_only_after_removing_the_old_wal() {
        use std::os::unix::fs::PermissionsExt as _;
        let follower = tempfile::tempdir().unwrap();
        let data = follower.path();
        let live = data.join("keys/keystore.db");
        let wal = data.join("keys/keystore.db-wal");
        // A directory makes unlink fail even when the test runs as root.
        std::fs::create_dir_all(&wal).unwrap();
        std::fs::write(&live, b"previous").unwrap();
        let master = kronik_privacy::MasterKey::from_bytes([1; 32]).unwrap();
        let leader = Keystore::open_memory(&master).unwrap();
        leader
            .key_for_sealing("user:1", [2; 32], [3; 24], 0)
            .unwrap();
        let backup = leader.export_backup([4; 24]).unwrap();
        {
            let owner = kronik_privacy::key_source::lock_data(data).unwrap();
            assert!(install_keystore(&owner, data, &master, &backup).is_err());
            assert!(std::fs::read(&live).unwrap() == b"previous");
        }

        std::fs::remove_dir(&wal).unwrap();
        std::fs::write(&wal, b"old").unwrap();
        let owner = kronik_privacy::key_source::lock_data(data).unwrap();
        install_keystore(&owner, data, &master, &backup).unwrap();
        assert!(!wal.exists());
        assert_eq!(
            std::fs::metadata(&live).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let copy = Keystore::open_owned(&owner, &master).unwrap();
        assert_eq!(copy.newest_version("user:1").unwrap(), Some(1));
    }

    /// #1070: the keys an input from another shard needs: of its values, of
    /// the sealed ones only, and of its blobs.
    #[test]
    fn the_keys_of_an_input_are_those_of_its_values_and_blobs() {
        let sealed = pb::Sealable {
            subject: Some("user:1".into()),
            value: Some(pb::sealable::Value::Sealed(pb::Sealed {
                key_version: 2,
                ..Default::default()
            })),
        };
        let blob = pb::BlobRef {
            hash: format!("b3s:{}", "0".repeat(64)),
            size: 1,
            subject: Some("user:2".into()),
            key_version: 3,
        };
        let message = |body| pb::Message {
            name: "m".into(),
            body: Some(body),
            blobs: vec![blob.clone()],
            ..Default::default()
        };
        let want = vec![("user:1".to_owned(), 2), ("user:2".to_owned(), 3)];
        let mut job = kronik_sched::RemoteJob {
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Message(pb::MessageInput {
                    msg: Some(message(sealed.clone())),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        };
        assert_eq!(keys_of_jobs(std::slice::from_mut(&mut job)), want);
        let mut done = kronik_sched::RemoteDone {
            outcome: Some(pb::Outcome {
                output: Some(pb::outcome::Output::Reply(message(sealed))),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(keys_of_dones(std::slice::from_mut(&mut done)), want);
        let plain = pb::Sealable::new_plain(Some("user:1".into()), b"x".to_vec());
        done.outcome.as_mut().unwrap().output = Some(pb::outcome::Output::Reply(pb::Message {
            body: Some(plain),
            ..Default::default()
        }));
        assert_eq!(keys_of_dones(&mut [done]), []);
    }

    /// #1073: the leader's token store, open and in use, copies whole to a
    /// follower, whose copy authenticates the token and knows the
    /// revocation; a leader without one sends nothing. The member's
    /// [`TokenCopy`] reads it too (#1717).
    #[test]
    fn a_followers_token_store_is_the_leaders_copy() {
        use kronik_api::tokens::{Change, TokenStore, parse_scopes};
        let leader = tempfile::tempdir().unwrap();
        let follower = tempfile::tempdir().unwrap();
        assert_eq!(export_tokens(leader.path()).unwrap(), (200, Bytes::new()));
        let store = TokenStore::open_file(&leader.path().join("keys/tokens.db")).unwrap();
        let change = Change {
            wall_ms: 1,
            by: "unix:uid=0",
            reason: "test",
        };
        let scopes = parse_scopes(&["read"]).unwrap();
        let (_, kept) = store
            .create("kept", scopes.clone(), [1; 32], &change, false)
            .unwrap();
        let (_, gone) = store
            .create("gone", scopes, [2; 32], &change, false)
            .unwrap();
        store.revoke("gone", &change, false).unwrap();
        install_db(follower.path(), "tokens.db", b"stale").unwrap();
        std::fs::write(follower.path().join("keys/tokens.db-wal"), b"old").unwrap();
        let (status, image) = export_tokens(leader.path()).unwrap();
        assert_eq!(status, 200);
        install_db(follower.path(), "tokens.db", &image).unwrap();
        assert!(!follower.path().join("keys/tokens.db-wal").exists());
        // The copy its nodes check forwarded tokens in reads it (#1717).
        let tokens = TokenCopy::new(follower.path().join("keys/tokens.db"));
        tokens.reload().unwrap();
        assert!(tokens.knows("kept") && tokens.knows("gone") && !tokens.knows("other"));
        let copy = TokenStore::open_file(&follower.path().join("keys/tokens.db")).unwrap();
        assert_eq!(copy.revision().unwrap(), 3);
        assert_eq!(
            copy.caller(&kept.unwrap()).map(|c| c.token_id),
            Some("token:kept".to_owned())
        );
        assert!(copy.caller(&gone.unwrap()).is_none());
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(follower.path().join("keys/tokens.db"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// A pacer on `clock`, as each member has one.
    fn pacer(clock: &Arc<kronik_testhost::ManualClock>) -> Arc<Pacer> {
        let mut env = Env::real(tokio::runtime::Handle::current());
        env.clock = clock.clone();
        Arc::new(Pacer {
            env,
            current: std::sync::Mutex::new(None),
        })
    }

    /// Moves `clock` by `ms` in steps of 1 ms; the tasks each one wakes run.
    async fn pass(clock: &kronik_testhost::ManualClock, ms: u64) {
        for _ in 0..ms {
            clock.advance(Duration::from_millis(1));
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
        }
    }

    fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// What `fut` gave, and after how many ms of `clock`.
    async fn timed<T: Send + 'static>(
        clock: &Arc<kronik_testhost::ManualClock>,
        fut: impl Future<Output = T> + Send + 'static,
    ) -> (T, u64) {
        let task = tokio::spawn(fut);
        tokio::task::yield_now().await;
        let mut after = 0;
        while !task.is_finished() {
            assert!(after < 60_000, "not done within 60 s");
            pass(clock, 1).await;
            after += 1;
        }
        (task.await.unwrap(), after)
    }

    /// ADR 0171 §7 (#1109): a key's rate holds for the sends of all members
    /// together, whatever their answers take on the network and while
    /// another member comes to lead shard 0.
    #[tokio::test]
    async fn a_rate_holds_for_all_members_together() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let clock = kronik_testhost::ManualClock::new(0);
        let rate = kronik_effects::Rate::parse("2/s").unwrap();
        let pacers: Vec<_> = (0..3).map(|_| pacer(&clock)).collect();
        let term = Arc::new(AtomicU64::new(3));
        let led = |term: &AtomicU64, member: usize| {
            let term = term.load(Ordering::SeqCst);
            (term % 3 == member as u64).then_some(term)
        };
        let sends = Arc::new(std::sync::Mutex::new(Vec::new()));
        // How long a message takes: mostly little, at times past the slack.
        let trips = Arc::new(AtomicU64::new(0));
        let trip = |trips: &AtomicU64| match trips.fetch_add(7, Ordering::SeqCst) % 11 {
            n @ 0..=6 => n * 4,
            n @ 7..=9 => n * 27,
            _ => 400,
        };
        for task in 0..12 {
            let member = task % 3;
            let (clock, term, sends) = (clock.clone(), term.clone(), sends.clone());
            let (pacers, trips) = (pacers.clone(), trips.clone());
            tokio::spawn(async move {
                loop {
                    let ask = || async {
                        let leader = (term.load(Ordering::SeqCst) % 3) as usize;
                        if leader == member {
                            let led = || led(&term, member);
                            return pacers[member].admit(led, "k", rate).await;
                        }
                        let body = PaceRequest::body("k", rate);
                        clock.sleep(ms(trip(&trips))).await;
                        let led = || led(&term, leader);
                        let answer = pace(&pacers[leader], led, body).await;
                        clock.sleep(ms(trip(&trips))).await;
                        PaceRequest::waited(answer.ok()?)
                    };
                    paced(clock.as_ref(), ask).await;
                    locked(&sends).push((clock.monotonic(), member));
                }
            });
        }
        for _ in 0..6 {
            pass(&clock, 10_000).await;
            term.fetch_add(1, Ordering::SeqCst);
        }
        let sends = locked(&sends).clone();
        for w in sends.windows(3) {
            assert!(
                w[2].0 - w[0].0 >= Duration::from_secs(1),
                "three sends within 1 s: {w:?}"
            );
        }
        // Two in each period and slack, but for the late answers' ones and
        // each leader's first period.
        assert!(sends.len() > 60, "{} sends in 60 s", sends.len());
        for member in 0..3 {
            assert!(sends.iter().any(|s| s.1 == member), "none of {member}");
        }
    }

    /// ADR 0171 §7 (#1109): a member that leads shard 0 in a new term paces
    /// from a full window, and a wait that began in the old one admits
    /// nothing; a member that does not lead admits nothing.
    #[tokio::test]
    async fn each_terms_limiter_starts_full() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let clock = kronik_testhost::ManualClock::new(0);
        let rate = kronik_effects::Rate::parse("2/s").unwrap();
        let pacer = pacer(&clock);
        let term = Arc::new(AtomicU64::new(0));
        let admit = || {
            let (pacer, term) = (pacer.clone(), term.clone());
            async move {
                let led = || Some(term.load(Ordering::SeqCst)).filter(|t| *t > 0);
                pacer.admit(led, "k", rate).await
            }
        };
        assert_eq!(timed(&clock, admit()).await, (None, 0), "does not lead");
        for leads in [1, 4] {
            term.store(leads, Ordering::SeqCst);
            assert_eq!(
                timed(&clock, admit()).await,
                (Some(ms(1000)), 1000),
                "the first send of term {leads} waits a period"
            );
            assert_eq!(timed(&clock, admit()).await, (Some(ms(500)), 500));
            // The margin on the sliding bound: 1250 ms after the first.
            assert_eq!(timed(&clock, admit()).await, (Some(ms(750)), 750));
        }
        let waiting = tokio::spawn(admit());
        pass(&clock, 100).await;
        term.store(5, Ordering::SeqCst);
        pass(&clock, 5000).await;
        assert_eq!(waiting.await.unwrap(), None, "it waited in term 4");
        // Term 5's window starts with its first send, not with the wait.
        assert_eq!(timed(&clock, admit()).await, (Some(ms(1000)), 1000));
    }

    /// ADR 0171 §7 (#1109): an admission older than 250 ms when its answer
    /// is back is not used, and the send asks again, as when none came.
    #[tokio::test]
    async fn a_send_admitted_too_long_ago_asks_again() {
        let clock = kronik_testhost::ManualClock::new(0);
        // The network's part of each round trip, after the leader's wait.
        let asked = |trips: &'static [Option<u64>]| {
            let clock = clock.clone();
            async move {
                let asks = std::sync::Mutex::new(trips.iter());
                paced(clock.as_ref(), || async {
                    let trip = *locked(&asks).next().expect("asked too often");
                    clock.sleep(ms(700)).await;
                    clock.sleep(ms(trip?)).await;
                    Some(ms(700))
                })
                .await;
                locked(&asks).len()
            }
        };
        let (left, after) = timed(&clock, asked(&[Some(250), None])).await;
        assert_eq!((left, after), (1, 950), "in time");
        let (left, after) = timed(&clock, asked(&[Some(251), None, Some(1), None])).await;
        // 951 and 700 ms without an admission, 50 ms after each, then 701.
        assert_eq!((left, after), (1, 951 + 50 + 700 + 50 + 701), "late");
    }

    /// ADR 0171 §7 (#1109): a wait is cut at 5 s and admits nothing then;
    /// asked again, it is admitted when it would have been.
    #[tokio::test]
    async fn a_paced_wait_is_cut_at_five_seconds() {
        let clock = kronik_testhost::ManualClock::new(0);
        let rate = kronik_effects::Rate {
            count: 1,
            per: ms(12_000),
        };
        let pacer = pacer(&clock);
        let ask = || {
            let (pacer, body) = (pacer.clone(), PaceRequest::body("k", rate));
            async move {
                let answer = pace(&pacer, || Some(1), body).await.unwrap();
                (answer.0, PaceRequest::waited(answer))
            }
        };
        // The window is full for 12 s from the first ask.
        for _ in 0..2 {
            assert_eq!(timed(&clock, ask()).await, ((503, None), 5000));
        }
        assert_eq!(
            timed(&clock, ask()).await,
            ((200, Some(ms(2000))), 2000),
            "the waits before it admitted nothing"
        );
    }

    /// #1072: a node whose retention deleted its first records has no full
    /// list of its actors and configuration for other shards to start from.
    #[tokio::test]
    async fn a_compacted_log_is_not_marked_for_several_shards() {
        let data = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.server.data_dir = data.path().to_owned();
        let dir = data.path().join("branches/main/log");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(kronik_log::segment_name(41)), b"").unwrap();
        let err = pinned_actors(&config, 4, false).await.unwrap_err();
        assert!(err.to_string().contains("starts at lsn 41"), "{err}");
        assert_eq!(cluster_error(err).code, ErrorCode::BadRequest);
    }

    /// #1183: the reference shows the coded form of that refusal.
    #[test]
    fn a_compacted_log_is_a_coded_error_and_the_reference_shows_it() {
        let rendered = crate::cli::render_error(&compacted_log(34));
        let reference = include_str!("../../../docs/reference/cli.md");
        assert!(
            reference.contains(rendered.trim_end()),
            "not in cli.md:\n{rendered}"
        );
        assert!(
            !reference.contains("which has no error code"),
            "cli.md still says the cluster init error has no code"
        );
    }

    /// #1183: an error of a cluster command has a stable code and a hint,
    /// including one that no call site classified, and an `ApiError` already
    /// in the chain keeps its code.
    #[test]
    fn every_cluster_command_error_has_a_code_and_a_hint() {
        let plain = cluster_error(anyhow!("reading ca.pem: not found"));
        assert_eq!(plain.code, ErrorCode::BadRequest);
        let text = crate::cli::render_error(&plain);
        assert!(
            text.starts_with("error: BAD_REQUEST: reading ca.pem: not found\n"),
            "{text}"
        );
        assert!(text.contains("\nhint:  "), "{text}");
        assert!(
            text.ends_with("docs:  kronik explain BAD_REQUEST\n"),
            "{text}"
        );
        let kept = cluster_error(anyhow::Error::from(
            ApiError::new(ErrorCode::Unavailable, "down").with_hint("start it"),
        ));
        assert_eq!(kept.code, ErrorCode::Unavailable);
        assert_eq!(kept.hint.as_deref(), Some("start it"));
        let missing = load_config(Path::new("/no/such/kronik.toml")).unwrap_err();
        let api = cluster_error(missing);
        assert_eq!(api.code, ErrorCode::BadRequest);
        assert!(
            api.message.contains("cannot read the configuration"),
            "{api:?}"
        );
        assert!(api.hint.unwrap().contains("/no/such/kronik.toml"));
    }

    /// #1183: `init`, `token`, `join` and `leave` refuse `--json`; `status`
    /// accepts it.
    #[test]
    fn cluster_line_commands_refuse_json_and_status_accepts_it() {
        let config = || ConfigArg {
            config: PathBuf::from("unused.toml"),
        };
        let leave = || LeaveArgs {
            lost: None,
            config: config(),
            mutation: reasoned(),
        };
        assert_eq!(json_refused(&ClusterCommand::Leave(leave())), Some("leave"));
        assert_eq!(
            json_refused(&ClusterCommand::Init(InitArgs {
                config: config(),
                advertise: "127.0.0.1:1".into(),
                listen: "127.0.0.1:1".into(),
                gateway: None,
                zone: None,
                shards: 1,
                mutation: reasoned(),
            })),
            Some("init")
        );
        assert_eq!(
            json_refused(&ClusterCommand::Token(TokenArgs {
                config: config(),
                ttl_minutes: 60,
            })),
            Some("token")
        );
        assert_eq!(
            json_refused(&ClusterCommand::Join(JoinArgs {
                config: config(),
                advertise: "127.0.0.1:1".into(),
                listen: "127.0.0.1:1".into(),
                gateway: None,
                zone: None,
                join_token: "token".into(),
                mutation: reasoned(),
            })),
            Some("join")
        );
        assert_eq!(json_refused(&ClusterCommand::Status(config())), None);
        // Refused before any file is read, with the usage exit code.
        let code = run(ClusterCommand::Leave(leave()), true);
        assert_eq!(code, std::process::ExitCode::from(2));
    }

    /// #1183: until the daemon has answered, a transport error fails the
    /// leave and names the address. After a 202, the same error is the
    /// restart while shard 0 is handed over, and the command says so and
    /// keeps waiting. A refusal is still a failure. An empty 202 is not silence.
    #[test]
    fn a_restart_after_the_first_answer_keeps_leave_waiting() {
        let addr = "127.0.0.1:7480";
        let refused = || {
            Err(transport::TransportError::Connect(
                "connection refused".into(),
            ))
        };
        let mut wait = LeaveWait::default();
        match leave_turn(&mut wait, addr, refused()) {
            LeaveTurn::Stop(err) => {
                let api = cluster_error(err);
                assert_eq!(api.code, ErrorCode::Unavailable);
                assert!(api.message.contains(addr), "{}", api.message);
                assert!(
                    api.message.contains("connection refused"),
                    "{}",
                    api.message
                );
                let hint = api.hint.as_deref().unwrap();
                assert!(hint.contains(addr), "{hint}");
                let text = crate::cli::render_error(&api);
                assert!(
                    text.contains("docs:  kronik explain UNAVAILABLE\n"),
                    "{text}"
                );
            }
            other => panic!("a daemon that never answered must fail, got {other:?}"),
        }

        let mut wait = LeaveWait::default();
        match leave_turn(
            &mut wait,
            addr,
            Ok((202, Bytes::from_static(b"still in 2 shard(s)"))),
        ) {
            LeaveTurn::Again { say: Some(line) } => assert_eq!(line, "still in 2 shard(s)"),
            other => panic!("{other:?}"),
        }
        match leave_turn(
            &mut wait,
            addr,
            Ok((202, Bytes::from_static(b"still in 2 shard(s)"))),
        ) {
            LeaveTurn::Again { say: None } => {}
            other => panic!("the same reason is not repeated, got {other:?}"),
        }
        match leave_turn(&mut wait, addr, refused()) {
            LeaveTurn::Again { say: Some(line) } => {
                assert!(line.contains(addr), "{line}");
                assert!(line.contains("waiting for it to come back"), "{line}");
                assert!(line.contains("connection refused"), "{line}");
            }
            other => panic!("a restart must not fail the leave, got {other:?}"),
        }
        match leave_turn(&mut wait, addr, refused()) {
            LeaveTurn::Again { say: None } => {}
            other => panic!("{other:?}"),
        }
        match leave_turn(&mut wait, addr, Ok((409, Bytes::from_static(b"no")))) {
            LeaveTurn::Stop(err) => {
                let api = cluster_error(err);
                assert_eq!(api.code, ErrorCode::BadRequest);
                assert!(api.message.contains("409"), "{}", api.message);
                assert!(api.message.contains(addr), "{}", api.message);
            }
            other => panic!("a refusal still fails, got {other:?}"),
        }

        let mut wait = LeaveWait::default();
        match leave_turn(&mut wait, addr, Ok((202, Bytes::new()))) {
            LeaveTurn::Again { say: Some(line) } => {
                assert!(line.contains("waiting"), "{line}");
            }
            other => panic!("an empty progress line must say what the wait is for, got {other:?}"),
        }
        match leave_turn(&mut wait, addr, Ok((200, Bytes::new()))) {
            LeaveTurn::Left => assert!(wait.answered),
            other => panic!("{other:?}"),
        }
        let gave_up = leave_gave_up(7);
        assert_eq!(gave_up.code, ErrorCode::Unavailable);
        assert!(gave_up.message.contains("member 7"), "{}", gave_up.message);
        assert!(
            gave_up.hint.unwrap().contains("kronik cluster leave"),
            "the hint names the next command"
        );
    }

    /// #1183: with the member's daemon stopped, `leave` fails in seconds and
    /// names the address it could not reach.
    #[tokio::test]
    async fn leave_fails_within_seconds_when_the_daemon_is_stopped() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let cluster = data.join(DIR);
        std::fs::create_dir_all(&cluster).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let addr = format!("127.0.0.1:{port}");
        let file = MemberFile {
            cluster_id: "c1a57e25".to_owned(),
            node: 4,
            listen: addr.clone(),
            advertise: addr.clone(),
            gateway: "127.0.0.1:80".to_owned(),
            shards: 1,
            recovery: None,
        };
        let (ca, ca_key) = new_ca(&file.cluster_id).unwrap();
        let (cert, key) = issue(&file.cluster_id, &ca_key, file.node).unwrap();
        write_private(&cluster.join("ca.pem"), ca.as_bytes()).unwrap();
        write_private(&cluster.join("node.pem"), cert.as_bytes()).unwrap();
        write_private(&cluster.join("node.key"), key.as_bytes()).unwrap();
        write_private(
            &cluster.join("member.json"),
            &serde_json::to_vec_pretty(&file).unwrap(),
        )
        .unwrap();
        let config_path = root.path().join("kronik.toml");
        std::fs::write(
            &config_path,
            format!("[server]\ndata_dir = \"{}\"\n", data.display()),
        )
        .unwrap();
        let started = std::time::Instant::now();
        let err = leave(LeaveArgs {
            lost: None,
            config: ConfigArg {
                config: config_path,
            },
            mutation: reasoned(),
        })
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "leave waited {elapsed:?}; a stopped daemon must fail within seconds"
        );
        let api = cluster_error(err);
        assert_eq!(api.code, ErrorCode::Unavailable);
        assert!(api.message.contains(&addr), "{}", api.message);
        let text = crate::cli::render_error(&api);
        assert!(text.starts_with("error: UNAVAILABLE: "), "{text}");
        assert!(text.contains("\nhint:  "), "{text}");
        assert!(
            text.ends_with("docs:  kronik explain UNAVAILABLE\n"),
            "{text}"
        );
        assert!(
            !api.message.contains("after 3 minutes"),
            "a daemon that never answered is not still in a shard: {}",
            api.message
        );
    }

    /// A network that reaches nobody: the member under test is alone.
    struct Deaf;
    impl Network for Deaf {
        fn send(&self, _to: NodeId, _msg: WireMessage) {}
        fn set_address(&self, _id: NodeId, _addr: String) {}
        fn recall(&self, _group: u32, _first: Lsn, _last: Lsn) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
        fn withdraw_timeout_now(&self, _group: u32) {}
    }

    /// The first member of a new cluster of one shard, as `cluster init`
    /// leaves `dir`, running alone: it leads shard 0.
    pub(super) async fn first_member(dir: &Path) -> (Arc<Member>, MemberFile) {
        let file = MemberFile {
            cluster_id: "c1a57e25".to_owned(),
            node: 1,
            listen: "127.0.0.1:7480".to_owned(),
            advertise: "one.test:7480".to_owned(),
            gateway: "one.test:80".to_owned(),
            shards: 1,
            recovery: None,
        };
        let (ca, ca_key) = new_ca(&file.cluster_id).unwrap();
        write_private(&dir.join("ca.pem"), ca.as_bytes()).unwrap();
        write_private(&dir.join("ca.key"), ca_key.as_bytes()).unwrap();
        write_private(&dir.join("cluster.key"), hex(&[7; 32]).as_bytes()).unwrap();
        write_private(
            &dir.join("member.json"),
            &serde_json::to_vec(&file).unwrap(),
        )
        .unwrap();
        let state = kronik_cluster::raft::Persistent {
            configs: vec![(0, kronik_cluster::raft::Membership::voters([1]))],
            ..Default::default()
        };
        write_private(
            &kronik_cluster::member::state_file(dir, 0),
            &kronik_cluster::wire::encode_state(&state),
        )
        .unwrap();
        write_book(dir, &[record_of(&file)], 1).unwrap();
        let log = dir.join("log");
        let config = MemberConfig {
            id: 1,
            dir: dir.to_owned(),
            shards: 1,
            recovered_through: None,
            tick: Duration::from_millis(10),
            shard: Arc::new(move |_| kronik_cluster::member::ShardSetup {
                log: kronik_log::LogConfig::new(log.clone(), "main".to_owned()),
                committed: 0,
                before_write: None,
                follower_log: None,
            }),
        };
        let env = Env::real(tokio::runtime::Handle::current());
        let member = Member::start(&env, config, Arc::new(Deaf)).await.unwrap();
        member.meta().wait_for(|s| s.ready).await;
        (member, file)
    }

    async fn ask_with_token(
        member: &Member,
        dir: &Path,
        file: &MemberFile,
        advertise: &str,
        token: String,
    ) -> (u16, Bytes) {
        let body = serde_json::to_vec(&JoinRequest {
            token,
            advertise: advertise.to_owned(),
            gateway: advertise.replace(":7480", ":80"),
            zone: None,
            accepts_recovery: true,
            audit: Some(JoinAudit {
                token_id: "unix:uid=0".into(),
                reason: format!("join {advertise}"),
                wall_time_ms: 1,
            }),
        })
        .unwrap();
        handle_join(member, dir, &file.cluster_id, None, true, body.into())
            .await
            .unwrap()
    }

    /// `/join` from a node that advertises `advertise`: the leader's answer.
    async fn ask(member: &Member, dir: &Path, file: &MemberFile, advertise: &str) -> JoinResponse {
        let token = make_token(dir, file, Duration::from_secs(60)).unwrap();
        let (status, answer) = ask_with_token(member, dir, file, advertise, token).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
        serde_json::from_slice(&answer).unwrap()
    }

    /// The member a joiner's certificate names.
    fn named(answer: &JoinResponse) -> Option<NodeId> {
        use rustls::pki_types::pem::PemObject as _;
        let der = rustls::pki_types::CertificateDer::from_pem_slice(answer.cert.as_bytes());
        transport::node_of(&der.unwrap())
    }

    async fn join_with_replies(
        mut reply: impl FnMut(&str, &kronik_testhost::ManualClock) -> (u16, Bytes),
    ) -> (anyhow::Result<JoinResponse>, u64) {
        let clock = kronik_testhost::ManualClock::new(0);
        let join = join_via("one.test:7480".into(), clock.as_ref(), async |addr| {
            Ok(reply(addr, &clock))
        });
        tokio::pin!(join);
        for _ in 0..=180 {
            tokio::select! {
                biased;
                result = &mut join => return (result, clock.monotonic().as_secs()),
                () = std::future::ready(()) => clock.advance(Duration::from_secs(1)),
            }
        }
        panic!("join still waiting after three minutes");
    }

    #[tokio::test]
    async fn join_gives_up_when_shard_zero_has_no_ready_leader() {
        for body in [r#"{"leader":null}"#, r#"{"leader":"one.test:7480"}"#] {
            let mut asks = 0;
            let (result, seconds) = join_with_replies(|addr, _| {
                assert_eq!(addr, "one.test:7480");
                asks += 1;
                assert!(asks <= 180, "join kept asking after three minutes");
                (409, Bytes::from_static(body.as_bytes()))
            })
            .await;
            assert_eq!((seconds, asks), (180, 180));
            let err = cluster_error(result.err().unwrap());
            assert_eq!(err.code, ErrorCode::Unavailable);
            assert!(err.message.contains("shard 0 has no leader"), "{err:?}");
            let hint = err.hint.unwrap();
            assert!(hint.contains("kronik cluster status"), "{hint}");
            assert!(hint.contains("kronik cluster join"), "{hint}");
        }
    }

    #[tokio::test]
    async fn join_follows_new_leaders_even_after_waiting_for_an_election() {
        let joined = serde_json::json!({
            "node": 4, "cluster_id": "c1a57e25", "members": [],
            "ca": "", "ca_key": "", "cert": "", "key": "", "cluster_key": "",
        });
        let mut asks = 0;
        let (result, seconds) = join_with_replies(|addr, clock| {
            asks += 1;
            match (addr, asks) {
                ("one.test:7480", 1..=179) => (409, Bytes::from_static(br#"{"leader":null}"#)),
                ("one.test:7480", 180) => {
                    clock.advance(Duration::from_secs(2));
                    (409, Bytes::from_static(br#"{"leader":"two.test:7480"}"#))
                }
                ("two.test:7480", 181) => {
                    (409, Bytes::from_static(br#"{"leader":"three.test:7480"}"#))
                }
                ("three.test:7480", 182) => (200, Bytes::from(joined.to_string())),
                _ => panic!("unexpected join request {asks} to {addr}"),
            }
        })
        .await;
        assert_eq!(result.unwrap().node, 4);
        assert_eq!(seconds, 181);
    }

    /// #1879: `/join` needs no member certificate. A refused token must
    /// yield only the refusal, without adding a member to shard 0.
    #[tokio::test(flavor = "multi_thread")]
    async fn join_refuses_invalid_tokens_before_adding_a_member() {
        let dir = tempfile::tempdir().unwrap();
        let (member, file) = first_member(dir.path()).await;
        let join = |token| ask_with_token(&member, dir.path(), &file, "two.test:7480", token);
        let ttl = Duration::from_secs(60);
        let valid = make_token(dir.path(), &file, ttl).unwrap();
        let no_prefix = valid.strip_prefix(TOKEN_PREFIX).unwrap();
        let (body, mac) = no_prefix.split_once('.').unwrap();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let token = |body: &str, mac: &str| format!("{TOKEN_PREFIX}{body}.{mac}");
        let key = cluster_key(dir.path()).unwrap();
        let mut bytes = b64.decode(body).unwrap();
        let mut other_key = key;
        other_key[0] ^= 1;
        let wrong_key = token(body, &b64.encode(sign(&other_key, &bytes)));

        // Sign both with the right key so they reach the checks after the MAC.
        let mut expired: TokenBody = serde_json::from_slice(&bytes).unwrap();
        expired.expires_ms = 0;
        let expired = serde_json::to_vec(&expired).unwrap();
        let expired = token(&b64.encode(&expired), &b64.encode(sign(&key, &expired)));
        let mut other = file.clone();
        other.cluster_id = "c1a57e26".into();
        let wrong_cluster = make_token(dir.path(), &other, ttl).unwrap();

        // Trailing whitespace changes the signed bytes but not the JSON value.
        bytes.push(b' ');
        let mut changed_mac = b64.decode(mac).unwrap();
        *changed_mac.last_mut().unwrap() ^= 1;
        let signature = "the join token's signature does not match this cluster";
        let no_separator = format!("{TOKEN_PREFIX}{body}{mac}");
        let last = member.status().last;
        for (case, token, reason) in [
            ("changed body", token(&b64.encode(bytes), mac), signature),
            (
                "changed MAC",
                token(body, &b64.encode(changed_mac)),
                signature,
            ),
            ("empty MAC", token(body, ""), signature),
            ("other key", wrong_key, signature),
            ("expired", expired, "the join token has expired"),
            (
                "other cluster",
                wrong_cluster,
                "the token is another cluster's",
            ),
            ("no prefix", no_prefix.to_owned(), "not a Kronik join token"),
            ("no separator", no_separator, "a malformed join token"),
            ("bad body base64", token("!", mac), "join token"),
            ("bad MAC base64", token(body, "!"), "join token"),
        ] {
            let (status, answer) = join(token).await;
            assert_eq!(status, 403, "{case}");
            assert_eq!(
                member.status().last,
                last,
                "{case}: a refused join was appended"
            );
            // Check the entire reply without printing any returned key material.
            assert!(
                answer.as_ref() == reason.as_bytes(),
                "{case}: expected only {reason:?}"
            );
        }
        assert_eq!(join(valid).await.0, 200);
    }

    #[test]
    fn zones_take_one_to_63_lowercase_ascii_letters_digits_or_internal_hyphens() {
        for zone in ["0", "west-2a", &"z".repeat(63)] {
            assert_eq!(parse_zone(zone).unwrap(), zone);
        }
        for zone in [
            "",
            "-a",
            "a-",
            "A",
            "a.b",
            "a_b",
            "a b",
            "é",
            &"a".repeat(64),
        ] {
            assert!(parse_zone(zone).is_err(), "{zone:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn join_checks_the_zone_before_adding_a_member() {
        let dir = tempfile::tempdir().unwrap();
        let (member, file) = first_member(dir.path()).await;
        let token = make_token(dir.path(), &file, Duration::from_secs(60)).unwrap();
        let join = |zone: &str| {
            let body = serde_json::json!({
                "token": token, "advertise": "two.test:7480", "gateway": "two.test:80", "zone": zone,
            });
            handle_join(
                &member,
                dir.path(),
                &file.cluster_id,
                None,
                true,
                body.to_string().into(),
            )
        };
        let last = member.status().last;
        let (status, reply) = join("West").await.unwrap();
        assert_eq!(status, 400);
        assert!(String::from_utf8_lossy(&reply).contains("zone"));
        assert_eq!(member.status().last, last);

        let (status, reply) = join("west").await.unwrap();
        assert_eq!(status, 200);
        let two: JoinResponse = serde_json::from_slice(&reply).unwrap();
        assert_eq!(two.zones, BTreeMap::from([(two.node, "west".to_owned())]));
        let stored = recorded(&member, two.node, |_| true).await;
        assert_eq!(stored.labels["zone"], "west");
        let three = ask(&member, dir.path(), &file, "three.test:7480").await;
        assert_eq!(three.zones, two.zones);
    }

    /// #2136: a join at an address that `ssh` could read as an option, or
    /// at anything else that is not host:port, adds no member.
    #[tokio::test(flavor = "multi_thread")]
    async fn join_checks_the_advertised_address_before_adding_a_member() {
        let dir = tempfile::tempdir().unwrap();
        let (member, file) = first_member(dir.path()).await;
        let token = make_token(dir.path(), &file, Duration::from_secs(60)).unwrap();
        let join = |advertise: &str| {
            let body = serde_json::json!({
                "token": token, "advertise": advertise, "gateway": "two.test:80",
            });
            handle_join(
                &member,
                dir.path(),
                &file.cluster_id,
                None,
                true,
                body.to_string().into(),
            )
        };
        let last = member.status().last;
        for advertise in [
            "-oProxyCommand=touch x:7480",
            "two.test",
            "2001:db8::2:7480",
        ] {
            let (status, reply) = join(advertise).await.unwrap();
            assert_eq!(status, 400, "{advertise}");
            assert_eq!(&reply[..], ADVERTISE.as_bytes());
        }
        assert_eq!(member.status().last, last);
        assert_eq!(join("[2001:db8::2]:7480").await.unwrap().0, 200);
    }

    /// #2136: an advertised address is host:port, the host a DNS name, an
    /// IPv4 address or an IPv6 address in brackets, and never begins with a
    /// hyphen.
    #[test]
    fn an_advertised_address_is_a_host_and_a_port() {
        for (address, host) in [
            ("192.0.2.2:7480", "192.0.2.2"),
            ("m2.example:7480", "m2.example"),
            ("kronik_2:7480", "kronik_2"),
            ("[2001:db8::2]:7480", "2001:db8::2"),
        ] {
            assert_eq!(advertised_host(address), Some(host));
            assert_eq!(parse_advertise(address).unwrap(), address);
        }
        for address in [
            "-oProxyCommand=touch x:7480",
            "-m2:7480",
            ".m2:7480",
            "m2 x:7480",
            "m2\n:7480",
            "m2",
            "m2:",
            "m2:ssh",
            "m2:65536",
            ":7480",
            "2001:db8::2:7480",
            "[m2]:7480",
            "[-oProxyCommand=x]:7480",
            "é:7480",
        ] {
            assert_eq!(advertised_host(address), None, "{address:?}");
            assert_eq!(parse_advertise(address), Err(ADVERTISE));
        }
    }

    #[test]
    fn joins_without_zones_keep_the_previous_wire_format() {
        let request = serde_json::json!({
            "token": "t", "advertise": "two.test:7480", "gateway": "two.test:80", "audit": null,
        });
        let join: JoinRequest = serde_json::from_value(request.clone()).unwrap();
        assert_eq!(join.zone, None);
        assert_eq!(serde_json::to_value(join).unwrap(), request);
        let response = serde_json::json!({
            "node": 2, "cluster_id": "c", "ca": "", "ca_key": "", "cert": "", "key": "",
            "cluster_key": "", "master_key": null, "shards": 1,
            "members": [[1, "one.test:7480", "one.test:80"]],
        });
        let joined: JoinResponse = serde_json::from_value(response.clone()).unwrap();
        assert!(joined.zones.is_empty());
        assert_eq!(serde_json::to_value(joined).unwrap(), response);
    }

    #[test]
    fn cluster_key_keeps_accepted_hex_pairs_and_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let load = |text: &str| {
            write_private(&dir.path().join("cluster.key"), text.as_bytes()).unwrap();
            cluster_key(dir.path())
        };
        for pairs in ["abcd0e0f", "ABCD0E0F", "abCD+e+F"] {
            let key = load(&pairs.repeat(8)).unwrap();
            assert_eq!(hex(&key), "abcd0e0f".repeat(8));
        }
        let invalid = "hex: invalid digit found in string";
        for (text, message) in [
            ("00", "cluster.key is not 32 bytes"),
            ("abc", "odd hex"),
            ("0g", invalid),
            ("a+", invalid),
            ("++", invalid),
            ("0é0", invalid),
        ] {
            let error = cluster_error(load(text).unwrap_err());
            assert_eq!(error.code, ErrorCode::BadRequest);
            assert_eq!(error.message, message, "{text}");
        }
    }

    /// #1955: `--ttl-minutes` takes 1 to 525600, a year. 0 printed a token
    /// that had already expired, and u64::MAX overflowed the expiry; both
    /// are usage errors that name the range.
    #[test]
    fn token_ttl_minutes_takes_one_minute_to_a_year() {
        use clap::Parser as _;
        let ttl = |argv: &[&str]| {
            let cli = crate::Cli::try_parse_from([&["kronik", "cluster", "token"], argv].concat())?;
            let crate::Command::Cluster(ClusterCommand::Token(args)) = cli.command else {
                panic!("expected cluster token");
            };
            Ok::<_, clap::Error>(args.ttl_minutes)
        };
        assert_eq!(ttl(&[]).unwrap(), 60);
        assert_eq!(ttl(&["--ttl-minutes", "1"]).unwrap(), 1);
        assert_eq!(ttl(&["--ttl-minutes", "525600"]).unwrap(), 525_600);
        let max = u64::MAX.to_string();
        for refused in ["0", "525601", &max] {
            let err = ttl(&["--ttl-minutes", refused]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
            assert!(err.to_string().contains("1..=525600"), "{err}");
        }
    }

    /// #1955: a token made for a minute, the shortest `--ttl-minutes`, is
    /// valid and expires a minute after it was made. An expiry past a u64
    /// of milliseconds is refused, naming the range, instead of wrapping:
    /// the u64::MAX seconds of a saturated `--ttl-minutes`, seconds whose
    /// milliseconds a cast to u64 would wrap to 384, and u64::MAX
    /// milliseconds, which the clock overflows.
    #[test]
    fn a_token_expires_after_its_ttl_and_an_overflowing_ttl_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = MemberFile {
            cluster_id: "c1a57e25".into(),
            node: 1,
            listen: "127.0.0.1:7480".into(),
            advertise: "one.test:7480".into(),
            gateway: "one.test:80".into(),
            shards: 1,
            recovery: None,
        };
        let (ca, _) = new_ca(&file.cluster_id).unwrap();
        write_private(&dir.path().join("ca.pem"), ca.as_bytes()).unwrap();
        write_private(&dir.path().join("cluster.key"), hex(&[7; 32]).as_bytes()).unwrap();

        let before = unix_ms();
        let token = make_token(dir.path(), &file, Duration::from_secs(60)).unwrap();
        let after = unix_ms();
        let expires = read_token(&token, Some(&[7; 32])).unwrap().expires_ms;
        assert!(
            (before + 60_000..=after + 60_000).contains(&expires),
            "expires at {expires}, made between {before} and {after}"
        );

        for ttl in [
            Duration::from_secs(u64::MAX),
            Duration::from_secs(18_446_744_073_709_552),
            Duration::from_millis(u64::MAX),
        ] {
            let err = make_token(dir.path(), &file, ttl).unwrap_err();
            assert!(err.to_string().contains("1 to 525600"), "{err}");
        }
    }

    /// #1172: two `/join` requests that overlap, from two addresses, get an
    /// id each, and a certificate for it. A duplicate cannot claim either
    /// identity, even while the member is only a learner (#1869).
    #[tokio::test(flavor = "multi_thread")]
    async fn joins_that_overlap_get_an_id_each() {
        let dir = tempfile::tempdir().unwrap();
        let (member, file) = first_member(dir.path()).await;
        let join = |advertise| ask(&member, dir.path(), &file, advertise);
        let (two, three) = tokio::join!(join("two.test:7480"), join("three.test:7480"));
        assert_ne!(two.node, three.node, "two addresses joined as one member");
        assert_eq!((two.node, three.node), (2, 3));
        assert_eq!((named(&two), named(&three)), (Some(2), Some(3)));

        let last = member.status().last;
        let token = make_token(dir.path(), &file, Duration::from_secs(60)).unwrap();
        let (status, reply) =
            ask_with_token(&member, dir.path(), &file, "two.test:7480", token).await;
        assert_eq!(status, 400);
        assert!(String::from_utf8_lossy(&reply).contains("belongs to member 2"));
        assert_eq!(member.status().last, last);
        // The last join chose from a book that had read those before it.
        let book = member.members();
        let addresses: Vec<&str> = book.values().map(|m| m.address.as_str()).collect();
        assert_eq!(
            addresses,
            ["one.test:7480", "two.test:7480", "three.test:7480"]
        );
    }

    /// Member `node` once the book has read a record of it that `done`
    /// accepts: the book reads committed records in a task of its own.
    async fn recorded(
        member: &Member,
        node: NodeId,
        done: impl Fn(&pb::ClusterMember) -> bool,
    ) -> pb::ClusterMember {
        for _ in 0..500 {
            if let Some(m) = member.members().get(&node).filter(|m| done(m)) {
                return m.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("member {node}: {:?}", member.members().get(&node));
    }

    /// #1196: the record that adds a member keeps its `join`'s audit, and
    /// the one that marks it removed keeps its `leave`'s. An empty `/remove`
    /// body, from a member of an earlier version, carries none.
    #[tokio::test(flavor = "multi_thread")]
    async fn membership_records_keep_their_commands_audit() {
        use prost::Message as _;
        let dir = tempfile::tempdir().unwrap();
        let (member, file) = first_member(dir.path()).await;
        let two = ask(&member, dir.path(), &file, "two.test:7480").await;
        let joined = recorded(&member, two.node, |m| m.audit.is_some()).await;
        assert_eq!(
            joined.audit,
            Some(pb::Audit {
                token_id: "unix:uid=0".into(),
                reason: "join two.test:7480".into(),
                wall_time_ms: 1,
            })
        );
        let audit = pb::Audit {
            token_id: "unix:uid=0".into(),
            reason: "decommission".into(),
            wall_time_ms: 7,
        };
        let body = Bytes::from(audit.encode_to_vec());
        let (status, _) = remove(&member, two.node, body).await.unwrap();
        assert_eq!(status, 200);
        let removed = recorded(&member, two.node, |m| m.removed).await;
        assert_eq!(removed.audit, Some(audit));
        assert_eq!(removed.address, "two.test:7480");
        assert_eq!(leaving_audit(&Bytes::new()).unwrap(), None);
    }

    /// #2008: a member's report has its own free disk, engine, clock and
    /// hosted groups; another member's row has none of them, because the
    /// answering member does not observe them.
    #[tokio::test(flavor = "multi_thread")]
    async fn status_reports_only_what_the_member_observes_itself() {
        let dir = tempfile::tempdir().unwrap();
        let (member, file) = first_member(dir.path()).await;
        let two = ask(&member, dir.path(), &file, "two.test:7480").await;
        recorded(&member, two.node, |_| true).await;
        let v = status_json(
            &member,
            &file.cluster_id,
            file.node,
            dir.path(),
            Duration::ZERO,
        );
        let row = |id: NodeId| {
            let rows = v["members"].as_array().unwrap();
            rows.iter().find(|m| m["member_id"] == id).unwrap().clone()
        };
        let (me, other) = (row(file.node), row(two.node));
        assert!(
            me["free_disk_bytes"].as_u64().is_some_and(|b| b > 0),
            "{me}"
        );
        assert!(me["clock_unix_ms"].as_u64().is_some(), "{me}");
        assert_eq!(me["engine_version"], kronik_runtime::ENGINE_VERSION);
        assert_eq!(me["groups"].as_array().map(Vec::len), Some(1), "{me}");
        for field in [
            "free_disk_bytes",
            "engine_version",
            "clock_unix_ms",
            "observation_age_ms",
        ] {
            assert!(other[field].is_null(), "{field}: {other}");
        }
        assert_eq!(other["groups"], serde_json::json!([]));
    }

    /// #1559: `/join` and `/remove` refuse an audit that `kronik cluster`
    /// would not have sent, and shard 0 appends nothing for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn join_and_remove_refuse_an_audit_the_cli_would_not_send() {
        use prost::Message as _;
        let dir = tempfile::tempdir().unwrap();
        let (member, file) = first_member(dir.path()).await;
        let last = member.status().last;
        for (token_id, reason) in [("unix:uid=0", ""), ("system", "join")] {
            let body = serde_json::to_vec(&JoinRequest {
                token: make_token(dir.path(), &file, Duration::from_secs(60)).unwrap(),
                advertise: "two.test:7480".into(),
                gateway: "two.test:80".into(),
                zone: None,
                accepts_recovery: true,
                audit: Some(JoinAudit {
                    token_id: token_id.into(),
                    reason: reason.into(),
                    wall_time_ms: 1,
                }),
            })
            .unwrap();
            let join = handle_join(
                &member,
                dir.path(),
                &file.cluster_id,
                None,
                true,
                body.into(),
            );
            let refused = join.await.unwrap_err().to_string();
            assert!(refused.contains("audit needs"), "{refused}");
        }
        assert_eq!(member.status().last, last, "a refused join was appended");

        let two = ask(&member, dir.path(), &file, "two.test:7480").await;
        let last = member.status().last;
        let blank = pb::Audit {
            token_id: "unix:uid=0".into(),
            ..Default::default()
        };
        let leave = remove(&member, two.node, Bytes::from(blank.encode_to_vec()));
        assert!(leave.await.is_err());
        assert_eq!(member.status().last, last, "a refused leave was appended");
    }

    /// `--reason`, as a membership command takes it.
    fn reasoned() -> Mutation {
        Mutation {
            reason: Some("test".into()),
            dry_run: false,
        }
    }

    /// A configuration with its data directory at `data`, and `extra` lines.
    fn config_at(root: &Path, data: &Path, extra: &str) -> PathBuf {
        let path = root.join("kronik.toml");
        let text = format!("[server]\ndata_dir = \"{}\"\n{extra}", data.display());
        std::fs::write(&path, text).unwrap();
        path
    }

    fn init_args(config: &Path, shards: u32, mutation: Mutation) -> InitArgs {
        InitArgs {
            config: ConfigArg {
                config: config.to_owned(),
            },
            advertise: "192.0.2.1:7480".into(),
            listen: "127.0.0.1:7480".into(),
            gateway: None,
            zone: None,
            shards,
            mutation,
        }
    }

    fn join_args(config: &Path, token: &str, mutation: Mutation) -> JoinArgs {
        JoinArgs {
            config: ConfigArg {
                config: config.to_owned(),
            },
            advertise: "192.0.2.2:7480".into(),
            listen: "127.0.0.1:7480".into(),
            gateway: None,
            zone: None,
            join_token: token.to_owned(),
            mutation,
        }
    }

    /// #1196: `init`, `join` and `leave` refuse a missing or blank reason
    /// with `REASON_REQUIRED` before they write or send anything, with
    /// `--dry-run` too.
    #[test]
    fn membership_commands_require_a_reason() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let config = config_at(root.path(), &data, "");
        for reason in [None, Some("  ".to_owned())] {
            for dry_run in [false, true] {
                let m = || Mutation {
                    reason: reason.clone(),
                    dry_run,
                };
                let leave = leave(LeaveArgs {
                    lost: None,
                    config: ConfigArg {
                        config: config.clone(),
                    },
                    mutation: m(),
                });
                for err in [
                    init(init_args(&config, 1, m())).unwrap_err(),
                    join(join_args(&config, "KRONIK-JOIN-1.x.y", m())).unwrap_err(),
                    runtime().unwrap().block_on(leave).unwrap_err(),
                ] {
                    let api = cluster_error(err);
                    assert_eq!(api.code, ErrorCode::ReasonRequired, "{api:?}");
                    assert!(api.hint.unwrap().contains("--reason"));
                }
            }
        }
        assert!(!data.exists(), "a command without a reason wrote");
    }

    /// #1559: a reason longer than shard 0 keeps in a membership record is
    /// refused before anything is written or sent, as the API refuses one.
    #[test]
    fn membership_commands_refuse_an_overlong_reason() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let config = config_at(root.path(), &data, "");
        let m = || Mutation {
            reason: Some("r".repeat(4097)),
            dry_run: false,
        };
        let leave = leave(LeaveArgs {
            lost: None,
            config: ConfigArg {
                config: config.clone(),
            },
            mutation: m(),
        });
        for err in [
            init(init_args(&config, 1, m())).unwrap_err(),
            join(join_args(&config, "KRONIK-JOIN-1.x.y", m())).unwrap_err(),
            runtime().unwrap().block_on(leave).unwrap_err(),
        ] {
            let api = cluster_error(err);
            assert_eq!(api.code, ErrorCode::BadRequest, "{api:?}");
            assert!(api.message.contains("4097 bytes"), "{api:?}");
        }
        assert!(!data.exists(), "a command with an overlong reason wrote");
    }

    /// The records of the node's log at `data`.
    fn log_records(data: &Path) -> Vec<Record> {
        runtime().unwrap().block_on(async {
            let env = Env::real(tokio::runtime::Handle::current());
            let mut out = Vec::new();
            kronik_log::LogReader::new(env, data.join("branches/main/log"), "main")
                .read(1, u64::MAX, |c| {
                    out.push(c.record.clone());
                    Ok(())
                })
                .await
                .unwrap();
            out
        })
    }

    #[test]
    fn a_replica_never_truncates_an_applied_record_on_start_or_reopen() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let path = config_at(root.path(), &data, "");
        let mut args = init_args(&path, 2, reasoned());
        args.listen = "127.0.0.1:0".into();
        init(args).unwrap();
        let config = load_config(&path).unwrap();
        let branch = shard_data(&data, 1).join("branches/main");
        std::fs::create_dir_all(branch.join("log")).unwrap();
        let segment = branch.join("log").join(kronik_log::segment_name(1));
        let db = rusqlite::Connection::open(branch.join("state.db")).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL) WITHOUT ROWID;
             INSERT INTO meta VALUES ('applied_lsn', 2);",
        )
        .unwrap();
        let mut image = kronik_log::segment_header("main", 1);
        let append = |image: &mut Vec<u8>, term| {
            let record = Record::ClusterTerm(pb::ClusterTerm {
                term,
                leader: 1,
                wall_time_ms: 0,
            });
            kronik_log::encode_entry(term, &record, image);
        };
        append(&mut image, 1);
        let mut damaged = image.clone();
        *damaged.last_mut().unwrap() ^= 1;
        append(&mut damaged, 2);
        std::fs::write(&segment, &damaged).unwrap();

        let open = || async {
            Cluster::open(
                &Env::real(tokio::runtime::Handle::current()),
                &config,
                &mut Default::default(),
                Default::default(),
                Some(16),
                &mut None,
            )
            .await
        };
        let err = runtime()
            .unwrap()
            .block_on(open())
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("shard 1: STORAGE_CORRUPT"), "{err}");
        assert!(err.contains("lsn 1"), "{err}");
        assert_eq!(std::fs::read(&segment).unwrap(), damaged);

        runtime().unwrap().block_on(async {
            db.execute("UPDATE meta SET v = 1 WHERE k = 'applied_lsn'", [])
                .unwrap();
            let mut torn = image.clone();
            append(&mut torn, 2);
            torn.pop();
            std::fs::write(&segment, &torn).unwrap();
            let cluster = open().await.unwrap().unwrap();
            assert_eq!(std::fs::read(&segment).unwrap(), image);
            cluster.shutdown_shards().await;
            let group = cluster.member.group(1).unwrap();
            group.stop();
            group.wait_for(|s| s.restartable()).await;

            db.execute("UPDATE meta SET v = 2 WHERE k = 'applied_lsn'", [])
                .unwrap();
            std::fs::write(&segment, &torn).unwrap();
            let err = cluster.member.restart(1, false).await.unwrap_err();
            assert!(err.contains("shard 1: STORAGE_CORRUPT"), "{err}");
            assert!(err.contains("lsn 2"), "{err}");
            assert_eq!(std::fs::read(&segment).unwrap(), torn);

            db.execute("UPDATE meta SET v = 'broken' WHERE k = 'applied_lsn'", [])
                .unwrap();
            let err = cluster.member.restart(1, true).await.unwrap_err();
            assert!(err.contains("shard 1: STORAGE_CORRUPT"), "{err}");
            assert!(err.contains("state.db"), "{err}");
            assert_eq!(std::fs::read(&segment).unwrap(), torn);

            std::fs::write(&segment, &image).unwrap();
            cluster.member.restart(1, true).await.unwrap();
        });
    }

    #[test]
    fn cluster_recovery_checks_the_cut_and_bootstraps_fresh_groups() {
        use prost::Message as _;
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let dir = data.join(DIR);
        let config = config_at(root.path(), &data, "");
        let source = "0123456789abcdef";
        let root_id = "ab".repeat(16);
        let cut = kronik_fork::cluster::RecoveryCut {
            positions: vec![1, 1],
            roots: BTreeSet::from([root_id]),
            barrier: None,
            deployments: Vec::new(),
        };
        let pinned = BTreeSet::from([kronik_core::ids::ActorRef::new("room", "lobby").unwrap()]);
        let mut image = kronik_log::segment_header("main", 1);
        kronik_log::encode_entry(
            1,
            &Record::ClusterTerm(pb::ClusterTerm {
                term: 38,
                leader: 1,
                wall_time_ms: 0,
            }),
            &mut image,
        );
        let segment = |s| {
            shard_data(&data, s)
                .join("branches/main/log")
                .join(kronik_log::segment_name(1))
        };
        for s in 0..2 {
            std::fs::create_dir_all(segment(s).parent().unwrap()).unwrap();
            std::fs::write(segment(s), &image).unwrap();
        }
        write_recovery(&data, source, &pinned, &cut).unwrap();
        let run = |shards, dry_run| {
            init(init_args(
                &config,
                shards,
                Mutation {
                    dry_run,
                    ..reasoned()
                },
            ))
        };
        assert!(run(1, false).is_err());
        std::fs::write(data.join(".cluster-installing"), []).unwrap();
        assert!(run(2, true).is_err());
        std::fs::remove_file(data.join(".cluster-installing")).unwrap();
        std::fs::remove_file(segment(1)).unwrap();
        assert!(run(2, false).is_err());
        std::fs::write(segment(1), &image[..image.len() - 1]).unwrap();
        assert!(run(2, true).is_err());
        std::fs::write(segment(1), &image).unwrap();
        run(2, true).unwrap();
        assert!(!dir.exists());
        assert_eq!(std::fs::read(segment(0)).unwrap(), image);
        run(2, false).unwrap();
        let member = load_member(&dir).unwrap();
        assert_ne!(member.cluster_id, source);
        assert_ne!(member.node, 1);
        assert_eq!(member_pinned(&data).unwrap(), pinned);
        for s in 0..2 {
            let path = kronik_cluster::member::state_file(&dir, s);
            let state = kronik_cluster::wire::decode_state(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(
                state.configs,
                vec![(0, kronik_cluster::raft::Membership::voters([member.node]))]
            );
            assert_eq!(state.vote, None);
        }
        let records = log_records(&data);
        let Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Member(first)),
        }) = &records[1]
        else {
            panic!("{records:?}")
        };
        assert_eq!(first.node, member.node);
        assert_eq!(first.audit.as_ref().unwrap().reason, "test");
        write_private(&dir.join("first-member"), &first.encode_to_vec()).unwrap();
        let config = load_config(&config).unwrap();
        let mut template = kronik_sched::NodeConfig::default();
        let rt = runtime().unwrap();
        rt.block_on(recovery::configure(&config, &member, &mut template))
            .unwrap();
        assert_eq!(log_records(&data), records);
        assert_eq!(*template.recovery_roots, cut.roots);
        let joined = root.path().join("joined");
        let plan = recovery::for_member(&dir, &member).unwrap().unwrap();
        plan.join(&joined, 2, vec![first.clone()]).unwrap();
        let mut next = config;
        next.server.data_dir = joined;
        let mut template = kronik_sched::NodeConfig::default();
        assert_eq!(
            rt.block_on(recovery::configure(&next, &member, &mut template))
                .unwrap(),
            cut.positions
        );
        assert_eq!(*template.recovery_roots, cut.roots);
        std::fs::remove_file(next.server.data_dir.join("cluster-recovery.json")).unwrap();
        assert!(
            rt.block_on(recovery::configure(&next, &member, &mut template))
                .is_err()
        );
    }

    /// #1196: `init` appends member 1's record, with the command's audit,
    /// to the node's log next to the shard map; with one shard as well,
    /// where it appended nothing before.
    #[test]
    fn init_records_member_1_with_its_audit() {
        for (shards, zone) in [(1, None), (3, Some("west-2a"))] {
            let root = tempfile::tempdir().unwrap();
            let data = root.path().join("data");
            let config = config_at(root.path(), &data, "");
            let mutation = Mutation {
                reason: Some("first member".into()),
                dry_run: false,
            };
            let mut args = init_args(&config, shards, mutation);
            args.zone = zone.map(str::to_owned);
            init(args).unwrap();
            let changes: Vec<pb::cluster_meta::Change> = log_records(&data)
                .into_iter()
                .map(|r| match r {
                    Record::ClusterMeta(pb::ClusterMeta { change: Some(c) }) => c,
                    other => panic!("{other:?}"),
                })
                .collect();
            assert_eq!(changes.len(), if shards == 1 { 1 } else { 2 });
            let Some(pb::cluster_meta::Change::Member(first)) = changes.last() else {
                panic!("{changes:?}");
            };
            assert_eq!(
                (first.node, first.address.as_str(), first.removed),
                (1, "192.0.2.1:7480", false)
            );
            assert_eq!(first.labels.get("zone").map(String::as_str), zone);
            assert_eq!(
                std::fs::read(data.join(DIR).join("members")).unwrap(),
                kronik_cluster::member::initial_book(vec![first.clone()], shards, Vec::new())
            );
            let audit = first.audit.clone().unwrap();
            assert_eq!(audit.reason, "first member");
            let uid = rustix::process::getuid().as_raw();
            assert_eq!(audit.token_id, format!("unix:uid={uid}"));
            assert!(audit.wall_time_ms > 0);
        }
    }

    #[test]
    fn init_refuses_an_insecure_cluster_key_without_publishing_membership() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        for link in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let data = root.path().join("data");
            let config = config_at(root.path(), &data, "");
            let dir = data.join(DIR);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let key = dir.join("ca.key");
            let existing = if link {
                root.path().join("original")
            } else {
                key.clone()
            };
            std::fs::write(&existing, b"unchanged").unwrap();
            std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
            if link {
                symlink(&existing, &key).unwrap();
            }
            let mutation = Mutation {
                reason: Some("first member".into()),
                dry_run: false,
            };
            let error = init(init_args(&config, 1, mutation)).unwrap_err();
            assert!(error.to_string().contains("ca.key"), "{error:#}");
            assert_eq!(std::fs::read(&key).unwrap(), b"unchanged");
            assert_eq!(key.is_symlink(), link);
            assert!(!dir.join("member.json").exists());
            assert!(!data.join("branches/main/log").exists());
        }
    }

    /// #1196: `init --dry-run` checks what `init` checks and writes
    /// nothing, not even the data directory.
    #[test]
    fn init_dry_run_writes_nothing() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let config = config_at(root.path(), &data, "");
        let dry = || Mutation {
            reason: Some("plan".into()),
            dry_run: true,
        };
        init(init_args(&config, 4, dry())).unwrap();
        assert!(!data.exists());
        std::fs::create_dir_all(&data).unwrap();
        init(init_args(&config, 4, dry())).unwrap();
        assert_eq!(std::fs::read_dir(&data).unwrap().count(), 0);
        init(init_args(&config, 1, reasoned())).unwrap();
        let err = init(init_args(&config, 1, dry())).unwrap_err();
        assert!(
            cluster_error(err)
                .message
                .contains("already a cluster member")
        );
    }

    /// #1534: a dry run reads the log as `audit verify` does. A link, a FIFO
    /// or a second hard link in a segment's place fails the plan at once,
    /// without reading what it names, and the data lock goes with it. The
    /// root tests in `crates/kronik/tests/restore_drop.rs` rehearse it over
    /// another user's directory.
    #[test]
    fn init_dry_run_reads_no_link_fifo_or_second_link_in_the_log() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let log = data.join("branches/main/log");
        std::fs::create_dir_all(&log).unwrap();
        let config = config_at(root.path(), &data, "");
        let plain = root.path().join("plain");
        std::fs::write(&plain, b"not a segment").unwrap();
        let segment = log.join(kronik_log::segment_name(1));
        for why in ["symbolic link", "FIFO", "2 hard links"] {
            match why {
                "symbolic link" => std::os::unix::fs::symlink(&plain, &segment).unwrap(),
                "FIFO" => rustix::fs::mkfifoat(
                    rustix::fs::CWD,
                    &segment,
                    rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                )
                .unwrap(),
                _ => std::fs::hard_link(&plain, &segment).unwrap(),
            }
            let args = init_args(
                &config,
                4,
                Mutation {
                    reason: Some("plan".into()),
                    dry_run: true,
                },
            );
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || tx.send(init(args).map_err(|e| chain_line(&e))));
            let err = rx
                .recv_timeout(Duration::from_secs(30))
                .unwrap_or_else(|_| panic!("the dry run waits on a {why}"))
                .expect_err(why);
            assert!(err.contains(why), "{why}: {err}");
            drop(kronik_privacy::key_source::lock_data(&data).expect("the lock is free"));
            std::fs::remove_file(&segment).unwrap();
        }
    }

    /// #1196: the plan names the shards, member 1's addresses, the actors
    /// that stay on shard 0, the files and the records.
    #[test]
    fn init_plan_names_what_init_would_write() {
        let addresses = ["192.0.2.1:7480", "0.0.0.0:7480", "192.0.2.1:80"];
        let plan = init_plan(Path::new("/var/lib/kronik"), 256, addresses, 10_001, None);
        for part in [
            "Dry run: would make /var/lib/kronik the first member of a new cluster of 256 shards\n",
            "member 1  advertise 192.0.2.1:7480, listen 0.0.0.0:7480, gateway 192.0.2.1:80\n",
            "actors    10001 stay on shard 0\n",
            "files     /var/lib/kronik/cluster/: ca.pem, ca.key, node.pem, node.key, cluster.key, \
             shard-0.state to shard-255.state, members, member.json\n",
            "records   ClusterShards (256 shards), ClusterPinned (10001 actors in 2 records), \
             ClusterMember (member 1, with this reason), appended to \
             /var/lib/kronik/branches/main/log\n",
            "Nothing was written.\n",
        ] {
            assert!(plan.contains(part), "{part:?} not in:\n{plan}");
        }
        let one = init_plan(Path::new("/d"), 1, ["a:1", "b:2", "a:3"], 0, None);
        assert!(one.contains("cluster of 1 shard\n"), "{one}");
        assert!(one.contains(", shard-0.state, "), "{one}");
        assert!(
            one.contains("records   ClusterMember (member 1, with this reason)"),
            "{one}"
        );
    }

    #[test]
    fn zone_warnings_distinguish_too_few_zones_from_unconfirmed_shards() {
        use serde_json::json;
        let unlabeled = json!({"members": [{"member_id": 1, "labels": {}}]});
        assert_eq!(zone_warning(&unlabeled), None);

        let shard = |id: u64, voters: &[u64], commit: u64| {
            json!({
                "shard_id": id,
                "local": {"voters": voters, "configuration_index": 5, "commit_index": commit},
            })
        };
        let mut status = json!({
            "members": [
                {"member_id": 1, "labels": {"zone": "a"}},
                {"member_id": 2, "labels": {"zone": "b"}},
                {"member_id": 3, "labels": {"zone": "c"}, "persisted_phase": "REMOVED"},
                {"member_id": 4, "labels": {"zone": "a"}},
            ],
            "shards": [shard(0, &[1, 2, 3], 5)],
        });
        let warning = zone_warning(&status).unwrap();
        assert!(warning.contains("2 labeled"), "{warning}");

        status["members"][2]["persisted_phase"] = json!("ACTIVE");
        assert_eq!(zone_warning(&status), None);
        status["shards"] = json!([
            shard(0, &[1, 2, 4], 5),
            shard(1, &[1, 2, 3], 4),
            shard(2, &[1, 2, 3], 5),
            shard(3, &[1, 2, 3, 4], 5),
        ]);
        let warning = zone_warning(&status).unwrap();
        assert!(warning.ends_with("shards: 0-1, 3"), "{warning}");
    }

    /// #1196: `leave --dry-run` names the shards that have the member and
    /// the ones it leads, from its daemon's status.
    #[test]
    fn leave_plan_names_the_shards_it_is_in_and_leads() {
        let shard = |id: u64, leader: u64, voters: &[u64], learners: &[u64]| {
            serde_json::json!({
                "shard_id": id,
                "leader_member_id": leader,
                "local": {"voters": voters, "learners": learners},
            })
        };
        let status = serde_json::json!({"shards": [
            shard(0, 2, &[1, 2], &[]),
            shard(1, 2, &[1, 2], &[]),
            shard(2, 1, &[1, 2], &[]),
            shard(3, 1, &[1], &[2]),
            shard(4, 1, &[1], &[]),
            shard(5, 2, &[2], &[]),
        ]});
        assert_eq!(shards_of(&status, 2), (vec![0, 1, 2, 3, 5], vec![0, 1, 5]));
        let file = MemberFile {
            cluster_id: "c1a57e25".into(),
            node: 2,
            listen: "127.0.0.1:7480".into(),
            advertise: "two.test:7480".into(),
            gateway: "two.test:80".into(),
            shards: 6,
            recovery: None,
        };
        let plan = leave_plan(&status, &file);
        assert!(
            plan.starts_with("Dry run: member 2 would leave cluster c1a57e25"),
            "{plan}"
        );
        assert!(plan.contains("\nin        5 shards: 0-3, 5\n"), "{plan}");
        assert!(
            plan.contains("\nleads     3 shards, handed over first: 0-1, 5\n"),
            "{plan}"
        );
        assert!(plan.ends_with("Nothing was written.\n"), "{plan}");
        assert_eq!(ranges(&[]), "none");
        assert_eq!(ranges(&[4]), "4");
    }

    /// #1540: a leader shows the configuration that takes member 3 out from
    /// when it appends it. Until that entry commits, the committed
    /// configuration still counts member 3, so `/leave` must not answer 200
    /// and tell the operator to stop it.
    #[test]
    fn a_member_is_still_in_a_shard_whose_removal_has_not_committed() {
        let removed = |commit| GroupStatus {
            role: Some(Role::Leader),
            leader: Some(1),
            commit,
            last: 12,
            membership: kronik_cluster::raft::Membership::voters([1, 2]),
            membership_index: 12,
            ..GroupStatus::default()
        };
        let status = |commit| {
            serde_json::json!({"shards": [{
                "shard_id": 0,
                "leader_member_id": 1,
                "local": group_json(&removed(commit)),
            }]})
        };
        assert_eq!(shards_of(&status(11), 3), (vec![0], vec![]));
        assert_eq!(shards_of(&status(11), 2), (vec![0], vec![]));
        assert_eq!(shards_of(&status(12), 3), (vec![], vec![]));
        assert_eq!(shards_of(&status(12), 2), (vec![0], vec![]));
        // A member of an earlier version names no configuration index: its
        // lists are taken as they are.
        let mut old = status(11);
        old["shards"][0]["local"]
            .as_object_mut()
            .unwrap()
            .remove("configuration_index");
        assert_eq!(shards_of(&old, 3), (vec![], vec![]));
    }

    /// Serve a peer's two groups over the cluster port. Keep the replicas
    /// at chosen points in catch-up across successive polls of /leave.
    struct LeavePeer {
        node: NodeId,
        retired: Option<NodeId>,
        groups: std::sync::Mutex<[GroupStatus; 2]>,
    }

    impl Handler for LeavePeer {
        fn raft(&self, _from: NodeId, _messages: Vec<WireMessage>) {}

        fn call(
            &self,
            _from: Option<NodeId>,
            path: String,
            _body: Bytes,
        ) -> BoxFuture<'static, (u16, Bytes)> {
            assert_eq!(path, "/status");
            let groups = locked(&self.groups);
            let shards: Vec<_> = groups
                .iter()
                .enumerate()
                .map(|(id, g)| {
                    serde_json::json!({
                        "shard_id": id, "leader_member_id": g.leader, "local": group_json(g)
                    })
                })
                .collect();
            let body = serde_json::json!({
                "local_member_id": self.node,
                "members": self.retired.map(|id| serde_json::json!({"member_id": id, "persisted_phase": "REMOVED"})).into_iter().collect::<Vec<_>>(),
                "metadata": shards[0],
                "shards": shards,
            });
            Box::pin(async move { (200, Bytes::from(body.to_string())) })
        }
    }

    // The departing member already has the removal in its book and no
    // longer hears shard 0. Its peers still answer /status (#1190).
    async fn departing(
        dir: &Path,
        me: NodeId,
        peers: &[Arc<LeavePeer>],
        removed: bool,
    ) -> (Arc<Member>, Arc<Links>) {
        let cluster = "c1a57e25";
        let (ca, ca_key) = new_ca(cluster).unwrap();
        let identity = |node| {
            let (cert, key) = issue(cluster, &ca_key, node).unwrap();
            Identity {
                ca: ca.clone(),
                cert,
                key,
            }
        };
        let links = Links::new(transport::client_config(&identity(me)).unwrap());
        let mut book = vec![pb::ClusterMember {
            node: me,
            removed,
            ..Default::default()
        }];
        for peer in peers {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            book.push(pb::ClusterMember {
                node: peer.node,
                address: listener.local_addr().unwrap().to_string(),
                ..Default::default()
            });
            let serving = identity(peer.node);
            let peer = peer.clone();
            tokio::spawn(async move { transport::serve(listener, &serving, peer, 16).await });
        }
        write_book(dir, &book, 2).unwrap();
        let log = dir.join("log");
        let config = MemberConfig {
            id: me,
            dir: dir.to_owned(),
            shards: 2,
            recovered_through: None,
            tick: Duration::from_millis(10),
            shard: Arc::new(move |s| kronik_cluster::member::ShardSetup {
                log: kronik_log::LogConfig::new(log.join(s.to_string()), "main".to_owned()),
                committed: 0,
                before_write: None,
                follower_log: None,
            }),
        };
        let env = Env::real(tokio::runtime::Handle::current());
        (
            Member::start(&env, config, Arc::new(Deaf)).await.unwrap(),
            links,
        )
    }

    fn leave_group(leader: NodeId, voters: &[NodeId], index: u64) -> GroupStatus {
        GroupStatus {
            role: Some(Role::Leader),
            term: 1,
            leader: Some(leader),
            live_leader: Some(leader),
            commit: index,
            membership: kronik_cluster::raft::Membership::voters(voters.iter().copied()),
            membership_index: index,
            ..GroupStatus::default()
        }
    }

    #[tokio::test]
    async fn a_learner_that_missed_its_removal_checks_with_shard_zero() {
        for retired in [None, Some(3)] {
            let root = tempfile::tempdir().unwrap();
            let peer = Arc::new(LeavePeer {
                node: 1,
                retired,
                groups: std::sync::Mutex::new([
                    leave_group(1, &[1, 2], 8),
                    leave_group(1, &[1, 2, 3], 9),
                ]),
            });
            let (member, links) =
                departing(root.path(), 3, std::slice::from_ref(&peer), false).await;
            let poll = || leaving(&member, 3, &links, Bytes::new());
            assert_eq!(poll().await.unwrap().0, 202);
            assert_eq!(member.is_removed(), retired.is_some());
            locked(&peer.groups)[1] = leave_group(1, &[1, 2], 10);
            assert_eq!(
                poll().await.unwrap().0,
                if retired.is_some() { 200 } else { 202 }
            );
        }
    }

    #[test]
    fn an_isolated_learner_does_not_report_an_expired_leader() {
        let mut group = leave_group(1, &[1, 2, 3], 10);
        group.role = Some(Role::Follower);
        group.membership.learners.insert(4);
        group.live_leader = None;
        let local = group_json(&group);
        assert!(local["leader_member_id"].is_null());
        assert!(local["leader_term"].is_null());
    }

    /// #1738: member 2 took over shard 0 before it received anything on
    /// shard 1. Stopping member 1 now would stop that shard's only voter.
    #[tokio::test]
    async fn leave_waits_when_the_other_shard_is_empty_on_the_new_leader() {
        let root = tempfile::tempdir().unwrap();
        let two = Arc::new(LeavePeer {
            node: 2,
            retired: None,
            groups: std::sync::Mutex::new([leave_group(2, &[2], 8), GroupStatus::default()]),
        });
        let state = kronik_cluster::raft::Persistent {
            configs: vec![(0, kronik_cluster::raft::Membership::voters([1]))],
            ..Default::default()
        };
        write_private(
            &kronik_cluster::member::state_file(root.path(), 1),
            &kronik_cluster::wire::encode_state(&state),
        )
        .unwrap();
        let (member, links) = departing(root.path(), 1, &[two], true).await;
        let group = member.group(1).unwrap();
        let sole = tokio::time::timeout(Duration::from_secs(5), group.wait_for(|s| s.ready))
            .await
            .unwrap();
        assert_eq!(sole.membership.voters, BTreeSet::from([1]));
        assert_eq!(
            leaving(&member, 1, &links, Bytes::new()).await.unwrap().0,
            202
        );
    }

    /// #1738: shard 0's leader missed the addition of voter 3 on shard 1.
    /// Only shard 1's leader can confirm the removal, and only at commit.
    #[tokio::test]
    async fn leave_waits_for_the_other_shards_leader_despite_an_older_committed_copy() {
        let root = tempfile::tempdir().unwrap();
        let follower = |mut group: GroupStatus| {
            group.role = Some(Role::Follower);
            group
        };
        let meta = leave_group(2, &[1, 2], 8);
        let two = Arc::new(LeavePeer {
            node: 2,
            retired: None,
            groups: std::sync::Mutex::new([meta.clone(), follower(leave_group(1, &[1, 2], 9))]),
        });
        let one = Arc::new(LeavePeer {
            node: 1,
            retired: None,
            groups: std::sync::Mutex::new([follower(meta), leave_group(1, &[1, 2, 3], 10)]),
        });
        let (member, links) = departing(root.path(), 3, &[two.clone(), one.clone()], true).await;
        let poll = || leaving(&member, 3, &links, Bytes::new());
        assert_eq!(poll().await.unwrap().0, 202, "still a voter");
        locked(&one.groups)[1] = GroupStatus {
            commit: 10,
            ..leave_group(1, &[1, 2], 11)
        };
        assert_eq!(poll().await.unwrap().0, 202, "removal has not committed");
        locked(&one.groups)[1].commit = 11;
        assert_eq!(poll().await.unwrap().0, 200);
        // The next poll cannot reuse that answer across an election.
        locked(&two.groups)[1].term = 2;
        assert_eq!(poll().await.unwrap().0, 202, "old leader");
        locked(&one.groups)[1].term = 2;
        assert_eq!(poll().await.unwrap().0, 200);
    }

    #[test]
    fn a_shard_cannot_confirm_removal_with_a_learner_or_without_voters() {
        let mut shard = LeaveShard {
            term: 0,
            confirmed: false,
        };
        let mut group = leave_group(2, &[2], 0);
        group.membership.learners.insert(1);
        let observe = |s: &mut LeaveShard, g: &GroupStatus| {
            s.observe(&serde_json::from_value(group_json(g)).unwrap(), 2, 1);
            s.confirmed
        };
        assert!(!observe(&mut shard, &group));
        group.membership.learners.clear();
        assert!(observe(&mut shard, &group));
        group.membership.voters.clear();
        assert!(!observe(&mut shard, &group));
        let mut old = group_json(&leave_group(2, &[2], 12));
        old.as_object_mut().unwrap().remove("configuration_index");
        let mut shard = LeaveShard {
            term: 0,
            confirmed: false,
        };
        shard.observe(&serde_json::from_value(old).unwrap(), 2, 1);
        assert!(!shard.confirmed);
    }

    /// Counts the requests it is asked; answers none.
    #[derive(Default)]
    struct Counting(std::sync::atomic::AtomicUsize);
    impl Handler for Counting {
        fn raft(&self, _from: NodeId, _messages: Vec<WireMessage>) {}
        fn call(
            &self,
            _from: Option<NodeId>,
            _path: String,
            _body: Bytes,
        ) -> BoxFuture<'static, (u16, Bytes)> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { (500, Bytes::new()) })
        }
    }

    /// #1196: `join --dry-run` checks the token, the data directory and the
    /// master key's path, and shakes hands with the token's member against
    /// the token's CA. It asks the member nothing, so the token stays
    /// unused, and writes nothing. A member it cannot reach is
    /// `UNAVAILABLE`.
    #[test]
    fn join_dry_run_shakes_hands_and_asks_nothing() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("member");
        std::fs::create_dir_all(&dir).unwrap();
        let server = tokio::runtime::Runtime::new().unwrap();
        let listener = server
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let file = MemberFile {
            cluster_id: "c1a57e25".into(),
            node: 1,
            listen: addr.clone(),
            advertise: addr.clone(),
            gateway: "127.0.0.1:80".into(),
            shards: 1,
            recovery: None,
        };
        let (ca, ca_key) = new_ca(&file.cluster_id).unwrap();
        let (cert, key) = issue(&file.cluster_id, &ca_key, 1).unwrap();
        write_private(&dir.join("ca.pem"), ca.as_bytes()).unwrap();
        write_private(&dir.join("cluster.key"), hex(&[7; 32]).as_bytes()).unwrap();
        let token = make_token(&dir, &file, Duration::from_secs(600)).unwrap();
        let handler = Arc::new(Counting::default());
        let serving: Arc<dyn Handler> = handler.clone();
        let identity = Identity { ca, cert, key };
        server.spawn(async move { transport::serve(listener, &identity, serving, 16).await });

        let data = root.path().join("data");
        let master = root.path().join("master.key");
        let key_line = format!("[keys]\nmaster_key_file = \"{}\"\n", master.display());
        let config = config_at(root.path(), &data, &key_line);
        let dry = || Mutation {
            reason: Some("plan".into()),
            dry_run: true,
        };
        join(join_args(&config, &token, dry())).unwrap();
        assert_eq!(handler.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!data.exists() && !master.exists(), "a dry run wrote");

        // Without a master key file, `join` would fail after the leader
        // added the member; the dry run fails first.
        let config = config_at(root.path(), &data, "");
        let err = cluster_error(join(join_args(&config, &token, dry())).unwrap_err());
        assert_eq!(err.code, ErrorCode::BadRequest);
        assert!(err.message.contains("master_key_file"), "{err:?}");

        drop(server);
        let config = config_at(root.path(), &data, &key_line);
        let err = cluster_error(join(join_args(&config, &token, dry())).unwrap_err());
        assert_eq!(err.code, ErrorCode::Unavailable, "{err:?}");
        assert!(err.message.contains(&addr), "{err:?}");
        assert_eq!(handler.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!data.exists() && !master.exists(), "a dry run wrote");
    }

    pub(super) async fn counted_peer(
        handler: Arc<dyn Handler>,
    ) -> (
        pb::ClusterMember,
        Arc<Links>,
        tokio::sync::mpsc::UnboundedReceiver<tokio::task::JoinHandle<()>>,
    ) {
        use tokio::net::{TcpListener, TcpStream};

        let cluster = "c1a57e25";
        let (ca, ca_key) = new_ca(cluster).unwrap();
        let identity = |node| {
            let (cert, key) = issue(cluster, &ca_key, node).unwrap();
            Identity {
                ca: ca.clone(),
                cert,
                key,
            }
        };
        let server = identity(1);
        let links = Links::new(transport::client_config(&identity(2)).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        tokio::spawn(async move { transport::serve(listener, &server, handler, 16).await });
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = relay.local_addr().unwrap().to_string();
        links.set_address(1, address.clone());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = relay.accept().await {
                let mut server = TcpStream::connect(target).await.unwrap();
                let task = tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                });
                if tx.send(task).is_err() {
                    break;
                }
            }
        });
        (
            pb::ClusterMember {
                node: 1,
                address,
                ..Default::default()
            },
            links,
            rx,
        )
    }

    #[tokio::test]
    async fn forwards_share_a_connection_not_raft_and_never_repeat_a_lost_request() {
        #[derive(Default)]
        struct Peer {
            raft: tokio::sync::Notify,
            held: tokio::sync::Notify,
        }
        impl Handler for Peer {
            fn raft(&self, from: NodeId, _: Vec<WireMessage>) {
                assert_eq!(from, 2);
                self.raft.notify_one();
            }

            fn call(
                &self,
                from: Option<NodeId>,
                path: String,
                body: Bytes,
            ) -> BoxFuture<'static, (u16, Bytes)> {
                assert_eq!(from, Some(2));
                if body == "hold" {
                    self.held.notify_one();
                    return Box::pin(std::future::pending());
                }
                Box::pin(async move { (200, Bytes::from(path)) })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let (member, _) = first_member(dir.path()).await;
        let peer = Arc::new(Peer::default());
        let (leader, links, mut accepted) = counted_peer(peer.clone()).await;
        let call = |path, body| {
            forward_to_leader(&member, &links, 0, &leader, path, body, REQUEST_TIMEOUT)
        };
        let hold = || call("/gateway/0", Bytes::from_static(b"hold"));
        let held = hold();
        tokio::pin!(held);
        tokio::select! {
            biased;
            _ = peer.held.notified() => {}
            answer = &mut held => panic!("not held: {answer:?}"),
        }
        let wire = accepted.try_recv().unwrap();
        for path in ["/api/0", "/gateway/0", "/records/0"]
            .into_iter()
            .cycle()
            .take(24)
        {
            let answer = call(path, Bytes::new()).await.unwrap();
            assert_eq!(answer, (200, Bytes::from_static(path.as_bytes())));
        }
        assert!(accepted.is_empty());
        links.send(
            1,
            WireMessage {
                to: 1,
                kind: 8,
                ..Default::default()
            },
        );
        tokio::time::timeout(REQUEST_TIMEOUT, peer.raft.notified())
            .await
            .unwrap();
        assert_eq!(accepted.len(), 1);
        wire.abort();
        assert!(matches!(held.await, Err(Unanswered::Lost(_))));
        assert_eq!(accepted.len(), 1);
        assert_eq!(call("/api/0", Bytes::new()).await.unwrap().0, 200);
        assert_eq!(accepted.len(), 2);
        let held = hold();
        tokio::pin!(held);
        tokio::select! {
            biased;
            _ = peer.held.notified() => member.meta().stop(),
            answer = &mut held => panic!("not held: {answer:?}"),
        }
        let answer = tokio::time::timeout(Duration::from_secs(2), held)
            .await
            .unwrap();
        assert!(matches!(answer, Err(Unanswered::Lost(_))));
        assert_eq!(accepted.len(), 2);
    }

    /// #1170: a request to a shard's leader that could not connect was not
    /// sent, and `/run` answers it as the link's own `NOT_LEADER`, which
    /// says no job was dispatched and lets the scheduler send it again, as
    /// when no leader was known. A lost answer is `UNAVAILABLE`, which for
    /// an operator's message says it may have run.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_run_that_could_not_connect_was_not_dispatched() {
        let root = tempfile::tempdir().unwrap();
        let (member, file) = first_member(root.path()).await;
        // The leader, at a port nobody listens at.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let leader = pb::ClusterMember {
            node: file.node,
            address: format!("127.0.0.1:{port}"),
            ..Default::default()
        };
        let (ca, ca_key) = new_ca(&file.cluster_id).unwrap();
        let (cert, key) = issue(&file.cluster_id, &ca_key, file.node).unwrap();
        let identity = transport::Identity { ca, cert, key };
        let tls = transport::client_config(&identity).unwrap();
        let call = call_leader(&member, tls, 0, &leader, "/run/0", Bytes::new(), None).await;
        let Err(unanswered) = call else {
            panic!("a port nobody listens at answered");
        };
        assert!(matches!(unanswered, Unanswered::NotSent(_)), "{unanswered}");
        assert_eq!(as_shard_error(0, unanswered).code, ErrorCode::NotLeader);
        let lost = as_shard_error(0, Unanswered::Lost("the answer was lost".into()));
        assert_eq!(lost.code, ErrorCode::Unavailable);
    }

    /// #1830: only a lost answer to a real resend leaves the operator
    /// needing to check the dead letter before trying again.
    #[test]
    fn a_resend_distinguishes_a_refusal_from_a_lost_answer() {
        for dry_run in [false, true] {
            let error = |answer, outcome: Option<&str>| {
                let res = resend_answer(3, dry_run, answer);
                let e: ApiError = serde_json::from_slice(&res.body).unwrap();
                let http = kronik_api::server::api_response(res);
                assert_eq!(http.status(), 503);
                assert!(!http.headers().contains_key("kronik-turn-id"));
                assert_eq!(
                    http.headers()
                        .get("kronik-resend-outcome")
                        .map(|value| value.to_str().unwrap()),
                    outcome
                );
                assert_eq!(e.code, ErrorCode::NotLeader, "{e:?}");
                e
            };
            let connect = error(Err(Unanswered::NotSent("connection refused".into())), None);
            assert_eq!(connect.message, "connection refused");
            for refusal in [
                (503, Bytes::from_static(b"not the shard's leader")),
                (500, Bytes::from_static(b"a resend without its audit")),
            ] {
                let refused = error(Ok(refusal), None);
                assert!(!refused.message.contains("may have run"), "{refused:?}");
                assert!(refused.message.contains("shard 3"), "{refused:?}");
            }
            for answer in [
                Err(Unanswered::Lost("connection closed".into())),
                Ok((200, Bytes::from_static(b"bad reply"))),
                Ok((200, Bytes::new())),
            ] {
                let lost = error(answer, (!dry_run).then_some("unknown"));
                if dry_run {
                    assert!(lost.message.contains("dry run"), "{lost:?}");
                    assert!(!lost.message.contains("may have run"), "{lost:?}");
                } else {
                    assert!(lost.message.contains("resend may have run"), "{lost:?}");
                    assert!(
                        lost.message.contains("kronik dead-letters list"),
                        "{lost:?}"
                    );
                    assert!(lost.hint.unwrap().contains("RESENT AS"));
                }
            }
        }
    }

    /// The status on the cluster port is separate from the API status
    /// that the shard returned after taking the request.
    #[test]
    fn a_resend_keeps_the_shards_api_answer_and_the_size_error() {
        use prost::Message as _;
        let response = api_error(&ApiError::new(ErrorCode::Unavailable, "node stopped"));
        let wire = Bytes::from(wire_response(response).encode_to_vec());
        let res = resend_answer(3, false, Ok((200, wire)));
        assert_eq!(res.status, 503);
        let e: ApiError = serde_json::from_slice(&res.body).unwrap();
        assert_eq!(e.code, ErrorCode::Unavailable);
        assert_eq!(e.message, "node stopped");

        let mut response = api_error(&ApiError::new(ErrorCode::Internal, "reply too large"));
        response.resend = Some(ResendStatus::Recorded("main:3:7".into()));
        let wire = Bytes::from(wire_response(response).encode_to_vec());
        let res = resend_answer(3, false, Ok((200, wire)));
        let http = kronik_api::server::api_response(res);
        assert_eq!(http.status(), 500);
        assert_eq!(http.headers()["kronik-turn-id"], "main:3:7");
        assert!(!http.headers().contains_key("kronik-resend-outcome"));

        let res = resend_answer(3, false, Err(Unanswered::TooLarge("oversized".into())));
        assert_eq!(res.status, 413);
        let e: ApiError = serde_json::from_slice(&res.body).unwrap();
        assert_eq!(e.code, ErrorCode::PayloadTooLarge);
    }

    /// #1516: a leader's answer over the transport's limit is `TooLarge`,
    /// which a page of another shard's records gives as `PAYLOAD_TOO_LARGE`,
    /// not as a leader that did not answer. A page of one record of
    /// MAX_RECORD is within the limit of `/records/<shard>`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_records_answer_too_large_to_read_is_not_not_leader() {
        use prost::Message as _;
        struct Huge;
        impl Handler for Huge {
            fn raft(&self, _from: NodeId, _messages: Vec<WireMessage>) {}
            fn call(
                &self,
                _from: Option<NodeId>,
                _path: String,
                _body: Bytes,
            ) -> BoxFuture<'static, (u16, Bytes)> {
                Box::pin(async { (200, Bytes::from(vec![0; transport::MAX_BODY + 1])) })
            }
        }
        let root = tempfile::tempdir().unwrap();
        let (member, file) = first_member(root.path()).await;
        let (ca, ca_key) = new_ca(&file.cluster_id).unwrap();
        let (cert, key) = issue(&file.cluster_id, &ca_key, file.node).unwrap();
        let identity = transport::Identity { ca, cert, key };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let leader = pb::ClusterMember {
            node: file.node,
            address: listener.local_addr().unwrap().to_string(),
            ..Default::default()
        };
        let serving = identity.clone();
        tokio::spawn(async move { transport::serve(listener, &serving, Arc::new(Huge), 16).await });
        let tls = transport::client_config(&identity).unwrap();
        let call = call_leader(&member, tls, 0, &leader, "/status", Bytes::new(), None).await;
        assert!(matches!(call, Err(Unanswered::TooLarge(_))), "{call:?}");
        let code = |answer| records_answer(1, answer).err().map(|e| e.code);
        assert_eq!(code(call), Some(ErrorCode::PayloadTooLarge));
        let lost = Err(Unanswered::Lost("lost".into()));
        assert_eq!(code(lost), Some(ErrorCode::NotLeader));

        let page = WireRecords {
            scanned: true,
            records: vec![WireRecord {
                source: Some(pb::ActorSource {
                    shard: Some(1),
                    lsn: 1,
                    branch: "main".into(),
                }),
                segment: 1,
                offset: 4096,
                kind: 1,
                record: vec![0; kronik_log::MAX_RECORD as usize],
            }],
            ..WireRecords::default()
        };
        let n = page.encoded_len();
        assert!(n > transport::MAX_BODY, "{n}");
        assert!(n <= transport::answer_limit("/records/1"), "{n}");
    }

    /// #1646: the cluster port reads at most `MAX_BODY` of a `/run` body,
    /// and refuses a larger one every time. Such a batch is
    /// `PAYLOAD_TOO_LARGE`, which the scheduler does not send again, rather
    /// than the port's `body too large`, which arrived as `INTERNAL`. A
    /// body at the limit is sent.
    #[test]
    fn a_run_body_over_the_port_limit_is_payload_too_large() {
        // One job whose `gateway` holds `n` bytes: the body is n + 10
        // bytes, a tag and a 4-byte length for the field and for the job.
        let jobs = |n: usize| Jobs {
            jobs: vec![kronik_sched::RemoteJob {
                gateway: "g".repeat(n),
                ..Default::default()
            }],
            ..Default::default()
        };
        let body = run_body(jobs(transport::MAX_BODY - 10), 1).unwrap();
        assert_eq!(body.len(), transport::MAX_BODY);
        let refused = run_body(jobs(transport::MAX_BODY - 9), 1).map(|b| b.len());
        let refused = refused.unwrap_err();
        assert_eq!(refused.code, ErrorCode::PayloadTooLarge, "{refused:?}");
    }

    /// #1740: the inventory cap counts values only. Names and framing can
    /// put a read over the port's limit even below that cap.
    #[tokio::test]
    async fn a_shard_read_must_fit_with_its_whole_scrub_inventory() {
        use kronik_sched::scrub::MAX_SECRET_PATTERN_BYTES;
        use prost::Message as _;
        let read = |size| ApiRead {
            path: "/v1/actors/counter/a/history".into(),
            query: "limit=1".into(),
            pii: true,
            secrets: vec![WireSecret {
                name: "token".into(),
                value: vec![7; size],
            }],
        };
        let ok = || {
            let reply = WireResponse {
                status: 200,
                body: b"{}".to_vec(),
                ..Default::default()
            };
            Ok((200, Bytes::from(reply.encode_to_vec())))
        };
        let res = forward_read(1, read(16), async |body| {
            assert_eq!(ApiRead::decode(body).unwrap(), read(16));
            ok()
        })
        .await;
        assert_eq!(res.status, 200);
        assert_eq!(res.body, b"{}");

        let full = read(MAX_SECRET_PATTERN_BYTES);
        let overhead = full.encoded_len() - MAX_SECRET_PATTERN_BYTES;
        let fits = transport::MAX_BODY - overhead;
        for oversized in [full, read(fits + 1)] {
            let res =
                forward_read(1, oversized, async |_| panic!("posted an oversized read")).await;
            assert_eq!(res.status, 413);
            let e: ApiError = serde_json::from_slice(&res.body).unwrap();
            assert_eq!(e.code, ErrorCode::PayloadTooLarge);
            assert!(!e.message.contains("retry"), "{e:?}");
        }
        let res = forward_read(1, read(fits), async |body| {
            assert_eq!(body.len(), transport::MAX_BODY);
            ok()
        })
        .await;
        assert_eq!(res.status, 200);
    }

    /// #1740: recognize the port's refusal even if the sender thought
    /// the request would fit. A lost leader still gets its own error.
    #[tokio::test]
    async fn a_shard_read_refused_for_size_is_payload_too_large() {
        let res = forward_read(1, ApiRead::default(), async |_| {
            Ok((400, Bytes::from_static(b"body too large")))
        })
        .await;
        assert_eq!(res.status, 413);
        let e: ApiError = serde_json::from_slice(&res.body).unwrap();
        assert_eq!(e.code, ErrorCode::PayloadTooLarge);

        let lost = forward_read(1, ApiRead::default(), async |_| {
            Ok((503, Bytes::from_static(b"not the shard's leader")))
        })
        .await;
        assert_eq!(lost.status, 503);
        let e: ApiError = serde_json::from_slice(&lost.body).unwrap();
        assert_eq!(e.code, ErrorCode::NotLeader);
    }

    /// #1647: a leader that answers a forwarded request with a response of
    /// `MAX_BODY` bytes sends more than the cluster port reads, so the
    /// answer is `TooLarge`. The leader ran the request: shard 0's gateway
    /// and API answer `PAYLOAD_TOO_LARGE` without "retry shortly", and
    /// `/run`'s error is no longer `UNAVAILABLE`, which the scheduler sends
    /// again. A lost answer stays `NOT_LEADER`.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_too_large_to_forward_is_not_not_leader() {
        use prost::Message as _;
        struct Blob;
        impl Handler for Blob {
            fn raft(&self, _from: NodeId, _messages: Vec<WireMessage>) {}
            fn call(
                &self,
                _from: Option<NodeId>,
                _path: String,
                _body: Bytes,
            ) -> BoxFuture<'static, (u16, Bytes)> {
                let res = WireResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: vec![7; transport::MAX_BODY],
                };
                Box::pin(async move { (200, Bytes::from(res.encode_to_vec())) })
            }
        }
        let root = tempfile::tempdir().unwrap();
        let (member, file) = first_member(root.path()).await;
        let (ca, ca_key) = new_ca(&file.cluster_id).unwrap();
        let (cert, key) = issue(&file.cluster_id, &ca_key, file.node).unwrap();
        let identity = transport::Identity { ca, cert, key };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let leader = pb::ClusterMember {
            node: file.node,
            address: listener.local_addr().unwrap().to_string(),
            ..Default::default()
        };
        let serving = identity.clone();
        tokio::spawn(async move { transport::serve(listener, &serving, Arc::new(Blob), 16).await });
        let links = Links::new(transport::client_config(&identity).unwrap());
        links.set_address(leader.node, leader.address.clone());
        let call = forward_to_leader(
            &member,
            &links,
            0,
            &leader,
            "/gateway/1",
            Bytes::new(),
            REQUEST_TIMEOUT,
        )
        .await;
        let Err(Unanswered::TooLarge(why)) = call else {
            panic!("an answer over the limit was read: {call:?}");
        };
        let too_large = || Err(Unanswered::TooLarge(why.clone()));
        let lost = || Err(Unanswered::Lost("lost".into()));
        let error = |status: u16, body: &[u8]| {
            let v: serde_json::Value = serde_json::from_slice(body).unwrap();
            let text = |field: &str| v["error"][field].as_str().unwrap().to_owned();
            (status, text("code"), text("message"))
        };

        let res = forward_answer(1, &leader.address, too_large());
        let (status, code, message) = error(res.status, &res.body);
        assert_eq!((status, code.as_str()), (413, "PAYLOAD_TOO_LARGE"));
        assert!(!message.contains("retry"), "{message}");
        let res = forward_answer(1, &leader.address, lost());
        assert_eq!(error(res.status, &res.body).1, "NOT_LEADER");

        let res = read_answer(1, too_large());
        let (status, code, _) = error(res.status, &res.body);
        assert_eq!((status, code.as_str()), (413, "PAYLOAD_TOO_LARGE"));
        let res = read_answer(1, lost());
        let (status, code, message) = error(res.status, &res.body);
        assert_eq!((status, code.as_str()), (503, "NOT_LEADER"));
        assert_eq!(
            message,
            "the leader of shard 1 did not answer; retry shortly"
        );

        let run = as_shard_error(1, Unanswered::TooLarge(why));
        assert_eq!(run.code, ErrorCode::PayloadTooLarge, "{run:?}");
    }

    /// #1647: the member that leads a shard answers a forwarded request
    /// whose response would be over the cluster port's limit, once encoded,
    /// with a small 413 `PAYLOAD_TOO_LARGE` that keeps the turn's id, and
    /// does not encode the body. One that fits exactly crosses as it is.
    #[tokio::test]
    async fn a_forwarded_response_over_the_port_limit_is_a_small_413() {
        use prost::Message as _;
        let headers = vec![
            (
                kronik_gateway::TURN_ID_HEADER.to_owned(),
                "main:1:7".to_owned(),
            ),
            (
                "content-type".to_owned(),
                "application/octet-stream".to_owned(),
            ),
        ];
        let answer = |n: usize| kronik_gateway::Answer {
            status: 200,
            headers: headers.clone(),
            body: kronik_gateway::ResponseBody::Inline(vec![7; n]),
        };
        // The status and headers, then the body's key and 4-byte length.
        let head = WireResponse {
            status: 200,
            headers: headers_to_wire(&headers),
            body: Vec::new(),
        }
        .encoded_len()
            + 5;
        let fits = forwarded_response(1, answer(transport::MAX_BODY - head)).await;
        assert_eq!(fits.status, 200);
        assert_eq!(fits.encoded_len(), transport::MAX_BODY);

        let res = forwarded_response(1, answer(transport::MAX_BODY - head + 1)).await;
        let v: serde_json::Value = serde_json::from_slice(&res.body).unwrap();
        let code = v["error"]["code"].as_str();
        assert_eq!((res.status, code), (413, Some("PAYLOAD_TOO_LARGE")), "{v}");
        assert!(res.encoded_len() < 1024, "{v}");
        let headers: Vec<_> = res
            .headers
            .iter()
            .map(|h| (h.name.as_str(), h.value.as_str()))
            .collect();
        assert_eq!(
            headers,
            [
                (kronik_gateway::TURN_ID_HEADER, "main:1:7"),
                ("content-type", "application/json")
            ]
        );
    }

    /// #1415: a blob of an input that cannot be brought before `run_remote`
    /// leaves every turn of the batch unqueued. Each is answered
    /// `UNAVAILABLE` with `not_queued`, so the sender does not take it for
    /// a turn that may have run, and a connection's open goes again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_blob_that_cannot_be_brought_leaves_the_turns_unqueued() {
        use prost::Message as _;
        let root = tempfile::tempdir().unwrap();
        let (member, _) = first_member(root.path()).await;
        let data = root.path().join("node");
        std::fs::create_dir_all(&data).unwrap();
        let node = kronik_sched::start_local(
            Env::real(tokio::runtime::Handle::current()),
            &data,
            kronik_sched::NodeConfig {
                blobs: Some(kronik_sched::BlobsConfig::default()),
                ..kronik_sched::NodeConfig::default()
            },
        )
        .await
        .unwrap();
        let running = Running {
            nodes: Default::default(),
        };
        running.set(0, node.clone(), None);
        let missing = kronik_blob::BlobMeta {
            id: kronik_blob::BlobId::plain([7; 32]),
            size: 5,
            subject: None,
            key_version: 0,
        };
        let job = |key: &str| kronik_sched::RemoteJob {
            to: Some(
                kronik_core::ids::ActorRef::new("counter", key)
                    .unwrap()
                    .to_pb(),
            ),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Message(pb::MessageInput {
                    source: pb::MessageSource::Operator as i32,
                    message_id: format!("m-{key}"),
                    msg: Some(pb::Message {
                        name: "increment".into(),
                        blobs: vec![missing.to_pb()],
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }),
            causal_key: Some(pb::CausalKey {
                root: "00".repeat(16),
                ..Default::default()
            }),
            ..Default::default()
        };
        let body = Jobs {
            jobs: vec![job("a"), job("b")],
            ..Default::default()
        }
        .encode_to_vec();
        let sender: BlobFrom =
            Arc::new(|_, _| Box::pin(async { Err("connection refused".to_owned()) }));
        let slot = KeystoreSlot::default();
        let tokens = TokenCopy::new(data.join("keys/tokens.db"));
        let (status, reply) = run_jobs(
            &member,
            &slot,
            &tokens,
            &running,
            &data,
            Some(sender),
            "0",
            Bytes::from(body),
        )
        .await
        .unwrap();
        assert_eq!(status, 200);
        let Dones { dones, .. } = Dones::decode(reply).unwrap();
        assert_eq!(dones.len(), 2);
        for done in &dones {
            assert!(done.not_queued, "{done:?}");
            assert_eq!(done.error_code, ErrorCode::Unavailable.as_str(), "{done:?}");
            assert!(
                done.error_message.contains("connection refused"),
                "{done:?}"
            );
        }
        for key in ["a", "b"] {
            assert!(
                node.store().db().actor("counter", key).unwrap().is_none(),
                "{key} was queued"
            );
        }
    }

    /// #1995: a leader of shard 0 that was stopped forwards an operator's
    /// request before it hears of its successor. A member that knows the
    /// successor's term refuses it before the turn is queued.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_operators_request_from_a_former_leader_of_shard_0_is_refused() {
        use prost::Message as _;
        let root = tempfile::tempdir().unwrap();
        let (member, _) = first_member(root.path()).await;
        let data = root.path().join("node");
        std::fs::create_dir_all(&data).unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let config = kronik_sched::NodeConfig::default();
        let node = kronik_sched::start_local(env, &data, config).await.unwrap();
        let running = Running {
            nodes: Default::default(),
        };
        running.set(0, node, None);
        let slot = KeystoreSlot::default();
        let tokens = TokenCopy::new(data.join("keys/tokens.db"));
        let to = kronik_core::ids::ActorRef::new("counter", "a").unwrap();
        let job = kronik_sched::RemoteJob {
            to: Some(to.to_pb()),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Message(pb::MessageInput {
                    source: pb::MessageSource::Operator as i32,
                    message_id: "m".into(),
                    msg: Some(pb::Message {
                        name: "increment".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }),
            causal_key: Some(pb::CausalKey {
                root: "00".repeat(16),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(from_operator(&job));
        let now = led_term(&member).unwrap();
        for (term, refused) in [(Some(now - 1), true), (Some(now), false), (None, false)] {
            let body = Jobs {
                jobs: vec![job.clone()],
                term,
                ..Default::default()
            };
            let body = Bytes::from(body.encode_to_vec());
            let ran = run_jobs(&member, &slot, &tokens, &running, &data, None, "0", body);
            let Dones { dones, .. } = Dones::decode(ran.await.unwrap().1).unwrap();
            let done = &dones[0];
            assert_eq!(
                done.error_code == "NOT_LEADER",
                refused,
                "{term:?}: {done:?}"
            );
            assert_eq!(done.not_queued, refused, "{term:?}: {done:?}");

            let body = ApiResend {
                id: "main:1".into(),
                audit: Some(pb::Audit::default()),
                term,
                ..Default::default()
            };
            let body = Bytes::from(body.encode_to_vec());
            let sent = serve_resend(&member, &tokens, &running, "0", body).await;
            let answer = WireResponse::decode(sent.unwrap().1).unwrap();
            let error: ApiError = serde_json::from_slice(&answer.body).unwrap();
            assert_eq!(
                error.code == ErrorCode::NotLeader,
                refused,
                "{term:?}: {error:?}"
            );
        }
    }

    /// #1229: `init` records the TLS listen port, and the dial is not plaintext.
    #[test]
    fn a_tls_listen_port_is_not_a_plaintext_forward_address() {
        let path = std::path::Path::new("kronik.toml");
        let files = crate::config::Config::parse(
            "[tls]\nmode = \"files\"\ncert_file = \"c.pem\"\nkey_file = \"k.pem\"\n",
            path,
        )
        .unwrap();
        let acme = crate::config::Config::parse(
            "[tls]\nmode = \"acme\"\ndomains = [\"api.example.com\"]\nacme_email = \"ops@example.com\"\n",
            path,
        )
        .unwrap();
        let off = crate::config::Config::parse("", path).unwrap();
        assert_eq!(gateway_of(&files, "192.0.2.1:7480", None), "192.0.2.1:443");
        assert_eq!(gateway_of(&acme, "192.0.2.1:7480", None), "192.0.2.1:443");
        assert!(gateway_speaks_tls(&files));
        assert!(gateway_speaks_tls(&acme));
        assert_eq!(gateway_of(&off, "192.0.2.1:7480", None), "192.0.2.1:8080");
        assert!(!gateway_speaks_tls(&off));
    }

    fn member_hop() -> (Arc<rustls::ClientConfig>, Arc<rustls::sign::CertifiedKey>) {
        let (ca, ca_key) = new_ca("cluster").unwrap();
        let (cert, key) = issue("cluster", &ca_key, 1).unwrap();
        let id = Identity {
            ca: ca.clone(),
            cert,
            key,
        };
        (hop_client(&ca).unwrap(), member_certified(&id).unwrap())
    }

    /// A gateway certificate that is not the member's, so a hop that skips
    /// the check, or presents the public certificate, fails.
    fn other_server() -> Arc<rustls::ServerConfig> {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["public.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(server)
    }

    fn post(body: &'static [u8]) -> hyper::Request<Full<Bytes>> {
        hyper::Request::builder()
            .method("POST")
            .uri("/echo")
            .body(Full::new(Bytes::from_static(body)))
            .unwrap()
    }

    async fn read_body(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
        use tokio::io::AsyncReadExt as _;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "closed before the request");
            buf.extend_from_slice(&tmp[..n]);
            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let len = buf[..end]
                .split(|&b| b == b'\n')
                .find_map(|line| {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    let colon = line.iter().position(|b| *b == b':')?;
                    let (name, value) = line.split_at(colon);
                    name.eq_ignore_ascii_case(b"content-length").then(|| {
                        std::str::from_utf8(value.get(1..)?)
                            .ok()?
                            .trim()
                            .parse()
                            .ok()
                    })?
                })
                .unwrap_or(0);
            let at = end + 4;
            if buf.len() >= at + len {
                return buf[at..at + len].to_vec();
            }
        }
    }

    fn body_of(res: hyper::Response<Full<Bytes>>) -> Bytes {
        res.into_body().into_inner().unwrap_or_default()
    }

    fn error_code(res: &hyper::Response<Full<Bytes>>) -> String {
        let bytes = res.body().clone().into_inner().unwrap_or_default();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["error"]["code"].as_str().unwrap().to_owned()
    }

    /// The leader's gateway serves the member's certificate on every hop,
    /// so `node.key` must be the key of `node.pem`: a directory that mixes
    /// two members' files is refused before the member starts.
    #[test]
    fn the_member_certificate_needs_its_own_key() {
        let (ca, ca_key) = new_ca("cluster").unwrap();
        let (cert, _) = issue("cluster", &ca_key, 1).unwrap();
        let (_, other) = issue("cluster", &ca_key, 2).unwrap();
        let e = member_certified(&Identity {
            ca,
            cert,
            key: other,
        })
        .err()
        .unwrap()
        .to_string();
        assert!(e.contains("does not match the public key"), "{e}");
    }

    /// #1229: a follower forwards the body to a gateway that speaks TLS, and
    /// the leader's answer comes back.
    #[tokio::test]
    async fn a_follower_forwards_to_a_gateway_that_speaks_tls() {
        let (client, member) = member_hop();
        let mut server = Arc::into_inner(other_server()).unwrap();
        install_hop_cert(&mut server, member);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let served = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(stream)
                .await
                .unwrap();
            let body = read_body(&mut tls).await;
            let _ = tx.send(body);
            use tokio::io::AsyncWriteExt as _;
            tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        let res = relay(
            &addr.to_string(),
            post(b"ping"),
            Some(&client),
            None,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(res.status(), 200);
        assert_eq!(body_of(res), "ok");
        assert_eq!(rx.await.unwrap(), b"ping");
        served.await.unwrap();
    }

    /// #1229: a handshake that fails, against plaintext or another certificate,
    /// is not `NOT_LEADER`.
    #[tokio::test]
    async fn a_tls_handshake_failure_is_not_not_leader() {
        let (client, _) = member_hop();
        let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = plain.accept().await.unwrap();
            use tokio::io::AsyncReadExt as _;
            let mut buf = [0u8; 8];
            let _ = stream.read(&mut buf).await;
        });
        let res = relay(
            &plain_addr.to_string(),
            post(b"ping"),
            Some(&client),
            None,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(error_code(&res), "UNAVAILABLE");

        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_addr = other.local_addr().unwrap();
        let tls = other_server();
        tokio::spawn(async move {
            let Ok((stream, _)) = other.accept().await else {
                return;
            };
            let _ = tokio_rustls::TlsAcceptor::from(tls).accept(stream).await;
        });
        let res = relay(
            &other_addr.to_string(),
            post(b"ping"),
            Some(&client),
            None,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(error_code(&res), "UNAVAILABLE");
        let bytes = body_of(res);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["code"], "UNAVAILABLE");
        assert!(
            v["error"]["message"].as_str().unwrap().contains("TLS"),
            "{bytes:?}"
        );
    }

    /// With TLS off, the hop stays plaintext and still carries the body.
    #[tokio::test]
    async fn a_plaintext_gateway_hop_still_forwards_the_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let body = read_body(&mut stream).await;
            let _ = tx.send(body);
            use tokio::io::AsyncWriteExt as _;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\npong")
                .await
                .unwrap();
        });
        let res = relay(
            &addr.to_string(),
            post(b"ping"),
            None,
            None,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(res.status(), 200);
        assert_eq!(body_of(res), "pong");
        assert_eq!(rx.await.unwrap(), b"ping");
    }

    #[test]
    fn a_client_pin_is_not_a_member_hop() {
        let key = [9u8; 32];
        let source: IpAddr = "192.0.2.2".parse().unwrap();
        let client: IpAddr = "10.1.2.3".parse().unwrap();
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            kronik_gateway::MEMBER_FORWARD_HEADER,
            hyper::header::HeaderValue::from_static("forged"),
        );
        assert!(append_client(&mut headers, client));
        assert!(headers.get(kronik_gateway::MEMBER_FORWARD_HEADER).is_none());
        stamp_forward(&mut headers, &key, source, client);
        let token = headers
            .get(kronik_gateway::MEMBER_FORWARD_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let pin = member_forward(key);
        let req = |peer: IpAddr, xff: &str, token: &str| kronik_gateway::HttpRequest {
            method: "GET".into(),
            path: "/".into(),
            query: String::new(),
            headers: vec![
                ("x-forwarded-for".into(), xff.into()),
                (kronik_gateway::MEMBER_FORWARD_HEADER.into(), token.into()),
            ],
            body: vec![],
            peer: Some(peer),
        };
        assert_eq!(
            pin(&req(source, "203.0.113.5, 10.1.2.3", &token)),
            Some(client)
        );
        assert_eq!(
            pin(&req(
                "192.0.2.9".parse().unwrap(),
                "203.0.113.5, 10.1.2.3",
                &token
            )),
            None
        );
        assert_eq!(pin(&req(source, "10.9.9.9", &token)), None);
        assert_eq!(pin(&req(source, "203.0.113.5, 10.1.2.3", "forged")), None);
        // The leader may see the follower's v4 address as v4-mapped.
        let mapped: IpAddr = "::ffff:192.0.2.2".parse().unwrap();
        assert_eq!(
            pin(&req(
                mapped,
                "10.1.2.3",
                &forward_token(&key, mapped, client)
            )),
            Some(client)
        );
    }

    /// The hop's pin is the MAC of the address the leader accepts from, not
    /// a header the client sent.
    #[tokio::test]
    async fn a_member_hop_binds_the_pin_to_the_source_the_leader_sees() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, peer) = listener.accept().await.unwrap();
            use tokio::io::AsyncReadExt as _;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "closed before the request");
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = tx.send((peer.ip(), buf));
            use tokio::io::AsyncWriteExt as _;
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let key = [3u8; 32];
        let client: IpAddr = "10.1.2.3".parse().unwrap();
        let mut req = post(b"ping");
        req.headers_mut().insert(
            kronik_gateway::MEMBER_FORWARD_HEADER,
            hyper::header::HeaderValue::from_static("client-supplied"),
        );
        append_client(req.headers_mut(), client);
        let res = relay(
            &addr.to_string(),
            req,
            None,
            Some((&key, client)),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(res.status(), 204);
        let (source, raw) = rx.await.unwrap();
        let head = String::from_utf8_lossy(&raw);
        assert!(!head.contains("client-supplied"), "{head}");
        let token = forward_token(&key, source, client);
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("x-kronik-forward: {token}")),
            "{head}"
        );
    }

    fn header_map(pairs: &[(&'static str, &'static str)]) -> hyper::HeaderMap {
        let mut headers = hyper::HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, hyper::header::HeaderValue::from_static(value));
        }
        headers
    }

    /// #1230: a follower refuses a WebSocket upgrade and an SSE route, and
    /// forwards a plain GET.
    #[test]
    fn a_follower_refuses_a_websocket_upgrade_and_an_sse_route() {
        let routes = vec![
            ("SSE".into(), "/room/{key}/events".into()),
            ("GET".into(), "/room/{key}/members".into()),
            ("WEBSOCKET".into(), "/room/{key}/ws".into()),
        ];
        let upgrade = header_map(&[("upgrade", "websocket"), ("connection", "Upgrade")]);
        let none = hyper::HeaderMap::new();
        assert!(refuses_long_lived(
            &routes,
            "GET",
            "/room/lobby/events",
            &none
        ));
        assert!(refuses_long_lived(
            &routes,
            "GET",
            "/room/lobby/ws",
            &upgrade
        ));
        assert!(!refuses_long_lived(
            &routes,
            "GET",
            "/room/lobby/members",
            &none
        ));
        assert!(!refuses_long_lived(
            &routes,
            "POST",
            "/room/lobby/events",
            &none
        ));
        assert!(!refuses_long_lived(&routes, "GET", "/room/lobby/ws", &none));
        assert!(!refuses_long_lived(
            &routes,
            "GET",
            "/room/lobby/members",
            &header_map(&[("upgrade", "websocket")])
        ));
    }

    /// #1230: a gateway that accepts and then sends nothing ends within the
    /// header bound, while the caller is still waiting.
    #[tokio::test]
    async fn a_stalled_gateway_hop_ends_within_the_header_bound() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            use tokio::io::AsyncReadExt as _;
            let mut buf = [0u8; 8];
            let _ = stream.read(&mut buf).await;
            std::future::pending::<()>().await;
        });
        let wait = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let res = relay(&addr.to_string(), post(b"ping"), None, None, wait).await;
        let elapsed = started.elapsed();
        assert_eq!(error_code(&res), "NOT_LEADER");
        assert!(
            elapsed >= wait && elapsed < Duration::from_secs(2),
            "{elapsed:?}"
        );
        let v: serde_json::Value = serde_json::from_slice(&body_of(res)).unwrap();
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("stopped answering"),
            "{v}"
        );
    }

    /// #1230: a response whose length is over the cap is refused before the
    /// body is read.
    #[tokio::test]
    async fn a_response_over_the_forward_cap_is_not_buffered() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut stream).await;
            use tokio::io::AsyncWriteExt as _;
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
                MAX_FORWARD_BYTES + 1
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            std::future::pending::<()>().await;
        });
        let started = std::time::Instant::now();
        let res = relay(
            &addr.to_string(),
            post(b"ping"),
            None,
            None,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(error_code(&res), "PAYLOAD_TOO_LARGE");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    /// #1230: a chunked body stops at the cap, and does not wait for the rest.
    #[tokio::test]
    async fn a_chunked_response_over_the_cap_stops_without_the_rest() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_body(&mut stream).await;
            use tokio::io::AsyncWriteExt as _;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            stream
                .write_all(b"5\r\nhello\r\n5\r\nhello\r\n")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let started = std::time::Instant::now();
        let res = http_on(
            stream,
            post(b"ping"),
            Duration::from_secs(2),
            Duration::from_secs(2),
            8,
        )
        .await;
        assert_eq!(error_code(&res), "PAYLOAD_TOO_LARGE");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
    }

    /// #1230: body frames reset the idle bound; a gap longer than it ends the hop.
    #[tokio::test]
    async fn a_body_stall_ends_and_a_live_body_is_kept() {
        async fn once(gap: Duration, idle: Duration) -> hyper::Response<Full<Bytes>> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_body(&mut stream).await;
                use tokio::io::AsyncWriteExt as _;
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\n")
                    .await
                    .unwrap();
                for byte in b"pong" {
                    tokio::time::sleep(gap).await;
                    stream.write_all(&[*byte]).await.unwrap();
                }
            });
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            http_on(stream, post(b"ping"), Duration::from_secs(2), idle, 64).await
        }
        let kept = once(Duration::from_millis(20), Duration::from_secs(1)).await;
        assert_eq!(kept.status(), 200);
        assert_eq!(body_of(kept), "pong");
        let started = std::time::Instant::now();
        let stalled = once(Duration::from_secs(5), Duration::from_millis(100)).await;
        assert_eq!(error_code(&stalled), "NOT_LEADER");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    async fn follower_gateway(
        dir: &Path,
        config: kronik_gateway::GatewayConfig,
        max_connections: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<anyhow::Result<()>>) {
        // It leads, so it answers each request at once: no leader to forward to.
        let (member, _) = first_member(dir).await;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let front = tokio::spawn(async move {
            follow(
                FollowerGateway {
                    member,
                    env: Env::real(tokio::runtime::Handle::current()),
                    config,
                    tls: None,
                    key: [7; 32],
                },
                addr,
                Some(listener),
                max_connections,
                Duration::from_secs(1),
                &GracefulShutdown::new(),
            )
            .await
        });
        (addr, front)
    }

    /// #1873: even before sending a head, one address holds at most five
    /// of twenty slots. Only a trusted proxy may open a sixth connection.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_followers_gateway_enforces_the_client_share_at_accept() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpStream;

        async fn request(mut stream: TcpStream) -> String {
            stream
                .write_all(b"GET / HTTP/1.1\r\nhost: t\r\nconnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut answer = String::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut answer))
                .await
                .expect("the follower answers before the head timeout")
                .unwrap();
            answer
        }

        for trusted in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = kronik_gateway::GatewayConfig::default();
            if trusted {
                config
                    .trusted_proxies
                    .push(kronik_gateway::IpNet::parse("127.0.0.1").unwrap());
            }
            let (addr, front) = follower_gateway(dir.path(), config, 20).await;
            let mut held = Vec::new();
            for _ in 0..5 {
                held.push(TcpStream::connect(addr).await.unwrap());
            }
            let answer = request(TcpStream::connect(addr).await.unwrap()).await;
            if trusted {
                assert!(answer.contains("NOT_LEADER"), "{answer}");
            } else {
                assert!(
                    answer.starts_with("HTTP/1.1 503 Service Unavailable"),
                    "{answer}"
                );
                assert!(answer.contains("retry-after: 1"), "{answer}");
                assert!(answer.contains("connection: close"), "{answer}");
                assert!(answer.contains("UNAVAILABLE"), "{answer}");
            }
            // The fifth was admitted, even though its head arrived last.
            let fifth = request(held.pop().unwrap()).await;
            assert!(fifth.contains("NOT_LEADER"), "{fifth}");
            front.abort();
        }
    }

    /// #1542: a follower's gateway holds at most its cap of connections, and
    /// the next is served once one of them ends, as on the leader's gateway.
    /// A request head that does not come within the header timeout closes
    /// its connection.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_followers_gateway_caps_its_connections_and_times_out_a_head() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let dir = tempfile::tempdir().unwrap();
        let (addr, front) = follower_gateway(dir.path(), Default::default(), 2).await;
        let started = std::time::Instant::now();
        let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET / HTTP/1.1\r\nhost: t\r\n")
            .await
            .unwrap();
        let held = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
        third
            .write_all(b"GET / HTTP/1.1\r\nhost: t\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        let early =
            tokio::time::timeout(Duration::from_millis(500), third.read_to_end(&mut answer));
        assert!(early.await.is_err(), "served past the cap: {answer:?}");
        drop(held);
        tokio::time::timeout(Duration::from_secs(5), third.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap();
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.contains("NOT_LEADER"), "{answer}");

        let mut rest = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(30), slow.read_to_end(&mut rest));
        assert!(
            closed.await.is_ok(),
            "a slow request head kept its connection"
        );
        let waited = started.elapsed();
        let timeout = kronik_gateway::server::HEADER_TIMEOUT;
        assert!(
            waited >= timeout - Duration::from_secs(1) && waited < timeout + Duration::from_secs(5),
            "{waited:?}"
        );
        front.abort();
    }

    /// Drive the follower's body read on the member's clock. Each pair is
    /// the seconds since the last chunk and the number of bytes to send.
    async fn follower_body(
        config: &kronik_gateway::GatewayConfig,
        length: Option<u64>,
        chunks: &'static [(u64, usize)],
    ) -> (Result<Bytes, ApiError>, Duration) {
        use kronik_core::env::BodySource;
        use kronik_testhost::ManualClock;

        struct Chunks {
            clock: Arc<ManualClock>,
            chunks: std::slice::Iter<'static, (u64, usize)>,
        }

        impl BodySource for Chunks {
            fn next(&mut self) -> BoxFuture<'_, std::io::Result<Option<Bytes>>> {
                Box::pin(async {
                    let Some(&(gap, size)) = self.chunks.next() else {
                        return Ok(None);
                    };
                    self.clock.sleep(Duration::from_secs(gap)).await;
                    Ok(Some(Bytes::from(vec![7; size])))
                })
            }
        }

        let clock = ManualClock::new(0);
        let mut env = Env::real(tokio::runtime::Handle::current());
        env.clock = clock.clone();
        let mut source = Chunks {
            clock: clock.clone(),
            chunks: chunks.iter(),
        };
        let read = config.read_for_leader(&env, &mut source, length, 128);
        tokio::pin!(read);
        // Poll every second, including when a timeout falls between chunks.
        for _ in 0..=90 {
            tokio::select! {
                biased;
                result = &mut read => return (result, clock.monotonic()),
                () = std::future::ready(()) => clock.advance(Duration::from_secs(1)),
            }
        }
        panic!("the follower held the body for over 90 seconds");
    }

    /// #1831: new chunks reset the idle timeout, never the deadline of
    /// the whole inline body, with or without a Content-Length.
    #[tokio::test]
    async fn a_follower_limits_the_whole_inline_read() {
        let config = kronik_gateway::GatewayConfig {
            max_body: 3,
            ..Default::default()
        };
        for length in [Some(3), None] {
            let (late, elapsed) =
                follower_body(&config, length, &[(10, 1), (10, 1), (11, 1)]).await;
            assert_eq!(elapsed, kronik_gateway::BODY_TIMEOUT);
            assert_eq!(late.unwrap_err().code, ErrorCode::BadRequest);
            let (on_time, _) = follower_body(&config, length, &[(10, 1), (10, 1), (9, 1)]).await;
            assert_eq!(on_time.unwrap(), &[7; 3][..]);
        }
    }

    /// #1831: the upload clock starts at the client, even when only a
    /// later chunk shows that this body is larger than max_body.
    #[tokio::test]
    async fn a_follower_paces_uploads_from_the_first_chunk() {
        let config = kronik_gateway::GatewayConfig {
            max_body: 8,
            upload_min_rate: 2,
            upload_rate_window: Duration::from_secs(10),
            upload_rate_grace: Duration::from_secs(5),
            ..Default::default()
        };
        let (slow, elapsed) = follower_body(&config, Some(40), &[(4, 1), (1, 1), (1, 38)]).await;
        assert_eq!(elapsed, config.upload_rate_grace);
        assert_eq!(slow.unwrap_err().code, ErrorCode::UploadTooSlow);
        let (chunked, _) = follower_body(&config, None, &[(5, 1), (1, 39)]).await;
        assert_eq!(chunked.unwrap_err().code, ErrorCode::UploadTooSlow);

        // A fast start cannot pay for a later slow window.
        let (late, _) = follower_body(&config, None, &[(1, 100), (11, 1)]).await;
        assert_eq!(late.unwrap_err().code, ErrorCode::UploadTooSlow);
        // A steady upload may take longer than the inline deadline.
        for length in [Some(128), None] {
            let (body, elapsed) = follower_body(&config, length, &[(8, 32); 4]).await;
            assert!(elapsed > kronik_gateway::BODY_TIMEOUT);
            assert_eq!(body.unwrap(), &[7; 128][..]);
        }
        // The size of a steady chunked upload can remain unknown at
        // the deadline. It must still finish above the inline limit.
        let large_inline = kronik_gateway::GatewayConfig {
            max_body: 100,
            ..config.clone()
        };
        let (body, _) = follower_body(&large_inline, None, &[(8, 32); 4]).await;
        assert_eq!(body.unwrap(), &[7; 128][..]);
        let (late, _) = follower_body(&large_inline, None, &[(8, 24); 4]).await;
        assert_eq!(late.unwrap_err().code, ErrorCode::BadRequest);
        let (over, _) = follower_body(&config, None, &[(1, 128), (1, 1)]).await;
        assert_eq!(over.unwrap_err().code, ErrorCode::PayloadTooLarge);
        let (over, elapsed) = follower_body(&config, Some(129), &[]).await;
        assert_eq!(over.unwrap_err().code, ErrorCode::PayloadTooLarge);
        assert!(elapsed.is_zero());
        let off = kronik_gateway::GatewayConfig {
            upload_min_rate: 0,
            ..config
        };
        let (body, _) = follower_body(&off, Some(9), &[(20, 1), (20, 8)]).await;
        assert_eq!(body.unwrap(), &[7; 9][..]);
    }

    /// #1542: a request body that stops arriving for longer than the idle
    /// bound is refused instead of held, and one whose frames keep coming
    /// is read whole.
    #[tokio::test]
    async fn a_forwarded_request_body_that_stalls_is_refused() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        async fn post_slowly(sent: &'static [u8], gap: Duration) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let service = service_fn(|req: hyper::Request<hyper::body::Incoming>| async {
                    let env = Env::real(tokio::runtime::Handle::current());
                    let config = kronik_gateway::GatewayConfig {
                        body_idle_timeout: Duration::from_millis(300),
                        ..Default::default()
                    };
                    let res = match request_body(req.into_body(), &env, &config).await {
                        Ok(body) => hyper::Response::new(Full::new(body)),
                        Err(e) => error_response(e),
                    };
                    Ok::<_, Infallible>(res)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    b"POST / HTTP/1.1\r\nhost: t\r\ncontent-length: 4\r\nconnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            for byte in sent {
                tokio::time::sleep(gap).await;
                stream.write_all(&[*byte]).await.unwrap();
            }
            let mut answer = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer))
                .await
                .unwrap()
                .unwrap();
            String::from_utf8_lossy(&answer).into_owned()
        }
        let kept = post_slowly(b"ping", Duration::from_millis(100)).await;
        assert!(
            kept.starts_with("HTTP/1.1 200") && kept.ends_with("ping"),
            "{kept}"
        );
        let started = std::time::Instant::now();
        let stalled = post_slowly(b"p", Duration::ZERO).await;
        assert!(stalled.starts_with("HTTP/1.1 400"), "{stalled}");
        assert!(
            stalled.contains("BAD_REQUEST") && stalled.contains("stopped arriving"),
            "{stalled}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }
}
