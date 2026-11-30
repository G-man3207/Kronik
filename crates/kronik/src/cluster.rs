//! `kronik cluster` and `serve` as a cluster member (M16 phase A,
//! docs/design/m16-cluster.md, ADR 0169).
//!
//! A member's files live in `<data>/cluster`: `member.json` (who it is and
//! where it listens), the cluster's CA (`ca.pem`, `ca.key`), its own
//! certificate (`node.pem`, `node.key`), the key that signs join tokens
//! (`cluster.key`), and the runtime's `shard-0.state` and `members`.
#![allow(clippy::disallowed_methods)] // the binary: the real clock, tasks and network

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use kronik_cluster::group::{BeforeWrite, GroupStatus};
use kronik_cluster::member::{Member, MemberConfig, Network};
use kronik_cluster::raft::{NodeId, Role};
use kronik_cluster::transport::{self, Handler, Identity, Links};
use kronik_cluster::wire::WireMessage;
use kronik_core::env::{BoxFuture, Env};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use serde::{Deserialize, Serialize};

use crate::config::Config;

const DIR: &str = "cluster";
const DEFAULT_LISTEN: &str = "0.0.0.0:7480";
const TOKEN_PREFIX: &str = "KRONIK-JOIN-1.";
/// The largest request a follower forwards to the leader's gateway.
const MAX_FORWARD_BYTES: usize = 64 << 20;

#[derive(Debug, clap::Subcommand)]
pub enum ClusterCommand {
    /// Makes this node the first member of a new cluster. The daemon must be
    /// stopped; its log becomes the cluster's.
    Init(InitArgs),
    /// Prints a token another node joins with.
    Token(TokenArgs),
    /// Joins a cluster with a token. The daemon must be stopped, and its
    /// data directory empty.
    Join(JoinArgs),
    /// This member's view of the cluster.
    Status(ConfigArg),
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
    #[arg(long)]
    advertise: String,
    /// Where this member listens for the others.
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: String,
    /// Where the other members forward gateway requests to while this one
    /// leads, as host:port (default: the advertised host, the gateway's port).
    #[arg(long)]
    gateway: Option<String>,
}

#[derive(Debug, clap::Args)]
pub struct TokenArgs {
    #[command(flatten)]
    config: ConfigArg,
    /// How long the token is valid, in minutes.
    #[arg(long, default_value_t = 60)]
    ttl_minutes: u64,
}

#[derive(Debug, clap::Args)]
pub struct JoinArgs {
    #[command(flatten)]
    config: ConfigArg,
    #[arg(long)]
    advertise: String,
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: String,
    #[arg(long)]
    gateway: Option<String>,
    /// The token from `kronik cluster token`.
    #[arg(value_name = "TOKEN")]
    join_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MemberFile {
    cluster_id: String,
    node: NodeId,
    listen: String,
    advertise: String,
    gateway: String,
}

pub fn run(cmd: ClusterCommand) -> std::process::ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let result = rt.block_on(async move {
        match cmd {
            ClusterCommand::Init(a) => init(a),
            ClusterCommand::Token(a) => token(a),
            ClusterCommand::Join(a) => join(a).await,
            ClusterCommand::Status(a) => status(a).await,
        }
    });
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn load_config(path: &Path) -> anyhow::Result<Config> {
    Config::load(path).map_err(|e| anyhow!("{e}"))
}

fn cluster_dir(config: &Config) -> PathBuf {
    config.server.data_dir.join(DIR)
}

fn read(dir: &Path, name: &str) -> anyhow::Result<String> {
    std::fs::read_to_string(dir.join(name)).with_context(|| format!("reading {name}"))
}

/// Writes `bytes` with mode 0600, durably.
fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn gateway_of(config: &Config, advertise: &str, gateway: Option<String>) -> anyhow::Result<String> {
    if let Some(g) = gateway {
        return Ok(g);
    }
    let host = advertise
        .rsplit_once(':')
        .map(|(h, _)| h)
        .ok_or_else(|| anyhow!("--advertise must be host:port"))?;
    Ok(format!("{host}:{}", config.http_listen().port()))
}

fn random32() -> anyhow::Result<[u8; 32]> {
    use std::io::Read as _;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .context("reading /dev/urandom")?;
    Ok(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> anyhow::Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("odd hex");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(s.get(i..i + 2).unwrap_or("zz"), 16).map_err(|e| anyhow!("hex: {e}"))
        })
        .collect()
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---- PKI --------------------------------------------------------------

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

// ---- tokens -----------------------------------------------------------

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

fn cluster_key(dir: &Path) -> anyhow::Result<[u8; 32]> {
    unhex(read(dir, "cluster.key")?.trim())?
        .try_into()
        .map_err(|_| anyhow!("cluster.key is not 32 bytes"))
}

fn make_token(dir: &Path, member: &MemberFile, ttl: Duration) -> anyhow::Result<String> {
    let body = serde_json::to_vec(&TokenBody {
        cluster: member.cluster_id.clone(),
        address: member.advertise.clone(),
        ca_sha256: hex(&ca_pin(&read(dir, "ca.pem")?)?),
        expires_ms: unix_ms() + ttl.as_millis() as u64,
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

// ---- commands -----------------------------------------------------------

fn lock(config: &Config) -> anyhow::Result<kronik_privacy::key_source::DataOwnership> {
    std::fs::create_dir_all(&config.server.data_dir)?;
    kronik_privacy::key_source::lock_data(&config.server.data_dir)
        .map_err(|e| anyhow!("{e} (stop the daemon first)"))
}

fn init(args: InitArgs) -> anyhow::Result<()> {
    let config = load_config(&args.config.config)?;
    let _lock = lock(&config)?;
    let dir = cluster_dir(&config);
    if dir.join("member.json").exists() {
        bail!(
            "{} is already a cluster member",
            config.server.data_dir.display()
        );
    }
    std::fs::create_dir_all(&dir)?;
    let cluster_id = hex(&random32()?[..8]);
    let (ca, ca_key) = new_ca(&cluster_id)?;
    let (cert, key) = issue(&cluster_id, &ca_key, 1)?;
    let member = MemberFile {
        cluster_id: cluster_id.clone(),
        node: 1,
        listen: args.listen,
        gateway: gateway_of(&config, &args.advertise, args.gateway)?,
        advertise: args.advertise,
    };
    write_private(&dir.join("ca.pem"), ca.as_bytes())?;
    write_private(&dir.join("ca.key"), ca_key.as_bytes())?;
    write_private(&dir.join("node.pem"), cert.as_bytes())?;
    write_private(&dir.join("node.key"), key.as_bytes())?;
    write_private(&dir.join("cluster.key"), hex(&random32()?).as_bytes())?;
    // The first member is shard 0's only voter; its log so far is the
    // committed history of term 0.
    let state = kronik_cluster::raft::Persistent {
        configs: vec![(0, kronik_cluster::raft::Membership::voters([1]))],
        ..Default::default()
    };
    write_private(
        &dir.join("shard-0.state"),
        &kronik_cluster::wire::encode_state(&state),
    )?;
    write_book(&dir, &[record_of(&member)])?;
    write_private(
        &dir.join("member.json"),
        &serde_json::to_vec_pretty(&member)?,
    )?;
    println!("cluster {cluster_id} initialised; this node is member 1");
    Ok(())
}

fn record_of(m: &MemberFile) -> pb::ClusterMember {
    pb::ClusterMember {
        node: m.node,
        address: m.advertise.clone(),
        gateway: m.gateway.clone(),
        ..Default::default()
    }
}

/// The `members` file the member runtime starts from.
fn write_book(dir: &Path, members: &[pb::ClusterMember]) -> anyhow::Result<()> {
    write_private(
        &dir.join("members"),
        &kronik_cluster::member::initial_book(members.to_vec()),
    )
}

fn load_member(dir: &Path) -> anyhow::Result<MemberFile> {
    serde_json::from_str(&read(dir, "member.json")?).context("member.json")
}

fn token(args: TokenArgs) -> anyhow::Result<()> {
    let config = load_config(&args.config.config)?;
    let dir = cluster_dir(&config);
    let member = load_member(&dir).context("this node is not a cluster member")?;
    println!(
        "{}",
        make_token(&dir, &member, Duration::from_secs(args.ttl_minutes * 60))?
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct JoinRequest {
    token: String,
    advertise: String,
    gateway: String,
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
}

#[derive(Serialize, Deserialize)]
struct NotLeader {
    leader: Option<String>,
}

async fn join(args: JoinArgs) -> anyhow::Result<()> {
    let config = load_config(&args.config.config)?;
    let _lock = lock(&config)?;
    let dir = cluster_dir(&config);
    if dir.join("member.json").exists() {
        bail!(
            "{} is already a cluster member",
            config.server.data_dir.display()
        );
    }
    let log = config.server.data_dir.join("branches/main/log");
    if std::fs::read_dir(&log).is_ok_and(|mut d| d.next().is_some()) {
        bail!(
            "{} holds a log: a joining node starts empty",
            config.server.data_dir.display()
        );
    }
    let t = read_token(&args.join_token, None)?;
    let pin: [u8; 32] = unhex(&t.ca_sha256)?
        .try_into()
        .map_err(|_| anyhow!("a malformed join token"))?;
    let tls = transport::pinned_config(pin)?;
    let gateway = gateway_of(&config, &args.advertise, args.gateway)?;
    let body = Bytes::from(serde_json::to_vec(&JoinRequest {
        token: args.join_token.trim().to_owned(),
        advertise: args.advertise.clone(),
        gateway: gateway.clone(),
    })?);
    let mut addr = t.address.clone();
    let res = loop {
        let (status, reply) = transport::call(&addr, tls.clone(), "/join", body.clone()).await?;
        match status {
            200 => break serde_json::from_slice::<JoinResponse>(&reply).context("join reply")?,
            409 => {
                let nl: NotLeader = serde_json::from_slice(&reply).context("join reply")?;
                match nl.leader {
                    Some(l) if l != addr => addr = l,
                    _ => {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
            _ => bail!(
                "joining refused ({status}): {}",
                String::from_utf8_lossy(&reply)
            ),
        }
    };
    if let Some(material) = &res.master_key {
        let path = config.keys.master_key_file.clone().ok_or_else(|| {
            anyhow!("the cluster uses a master key file: set [keys] master_key_file")
        })?;
        match std::fs::read_to_string(&path) {
            Ok(existing) if existing.trim() == material.trim() => {}
            Ok(_) => bail!("{} holds another master key", path.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                write_private(&path, material.as_bytes())?;
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
    std::fs::create_dir_all(&dir)?;
    write_private(&dir.join("ca.pem"), res.ca.as_bytes())?;
    write_private(&dir.join("ca.key"), res.ca_key.as_bytes())?;
    write_private(&dir.join("node.pem"), res.cert.as_bytes())?;
    write_private(&dir.join("node.key"), res.key.as_bytes())?;
    write_private(&dir.join("cluster.key"), res.cluster_key.as_bytes())?;
    let member = MemberFile {
        cluster_id: res.cluster_id.clone(),
        node: res.node,
        listen: args.listen,
        advertise: args.advertise,
        gateway,
    };
    let mut book: Vec<pb::ClusterMember> = res
        .members
        .iter()
        .map(|(node, address, gateway)| pb::ClusterMember {
            node: *node,
            address: address.clone(),
            gateway: gateway.clone(),
            ..Default::default()
        })
        .collect();
    book.push(record_of(&member));
    write_book(&dir, &book)?;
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

async fn status(args: ConfigArg) -> anyhow::Result<()> {
    let config = load_config(&args.config)?;
    let dir = cluster_dir(&config);
    let member = load_member(&dir).context("this node is not a cluster member")?;
    let tls = transport::client_config(&identity(&dir)?)?;
    let local = member
        .listen
        .replace("0.0.0.0", "127.0.0.1")
        .replace("[::]", "[::1]");
    let (code, body) = transport::call(&local, tls, "/status", Bytes::new()).await?;
    if code != 200 {
        bail!("status ({code}): {}", String::from_utf8_lossy(&body));
    }
    let v: serde_json::Value = serde_json::from_slice(&body)?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

fn identity(dir: &Path) -> anyhow::Result<Identity> {
    Ok(Identity {
        ca: read(dir, "ca.pem")?,
        cert: read(dir, "node.pem")?,
        key: read(dir, "node.key")?,
    })
}

// ---- serve ------------------------------------------------------------------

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
}

struct Net {
    links: Arc<Links>,
    node: NodeSlot,
}

/// The leader's keystore revision now.
fn keystore_revision(node: &NodeSlot) -> u64 {
    node.get()
        .and_then(|n| n.sealer().keystore().cloned())
        .and_then(|k| k.revision().ok())
        .unwrap_or(0)
}

impl Network for Net {
    fn send(&self, to: NodeId, mut msg: WireMessage) {
        // An append's entries can hold values sealed with keys created just
        // before them: the follower syncs its keystore up to this revision.
        if !msg.entries.is_empty() {
            msg.keystore_revision = keystore_revision(&self.node);
        }
        self.links.send(to, msg);
    }

    fn set_address(&self, id: NodeId, addr: String) {
        self.links.set_address(id, addr);
    }
}

/// The keystore revisions followers must reach: per leader, the newest an
/// append announced, and the newest installed.
#[derive(Default)]
struct KeystoreSync {
    required: std::sync::Mutex<std::collections::HashMap<NodeId, u64>>,
    synced: std::sync::Mutex<std::collections::HashMap<NodeId, u64>>,
}

fn locked<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct MemberHandler {
    data: PathBuf,
    member: OnceLock<Arc<Member>>,
    node_slot: NodeSlot,
    keystore: Arc<KeystoreSync>,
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
        let newest = messages
            .iter()
            .map(|m| m.keystore_revision)
            .max()
            .unwrap_or(0);
        if newest > 0 {
            let mut required = locked(&self.keystore.required);
            let r = required.entry(from).or_default();
            *r = (*r).max(newest);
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
                    Bytes::from(status_json(&member, &cluster_id, me, age).to_string()),
                )),
                (p, Some(_)) if p.starts_with("/code/") => serve_code(&code, &p[6..]),
                ("/keystore", Some(_)) => export_keystore(node.as_deref()),
                ("/secrets", Some(_)) => export_secrets(node.as_deref(), &data),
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
    let members = member.members();
    // A rejoin with the same address gets its id back.
    let node = members
        .values()
        .find(|m| m.address == req.advertise && !m.removed)
        .map(|m| m.node)
        .unwrap_or_else(|| member.next_id());
    let (cert, key) = issue(cluster_id, &read(dir, "ca.key")?, node)?;
    member
        .add(pb::ClusterMember {
            node,
            address: req.advertise.clone(),
            gateway: req.gateway.clone(),
            ..Default::default()
        })
        .await
        .map_err(|e| anyhow!("adding member {node}: {e}"))?;
    let master_key = match master {
        Some(path) => Some(
            std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?,
        ),
        None => None,
    };
    tracing::info!(member = node, address = %req.advertise, "a member joined");
    let res = JoinResponse {
        node,
        cluster_id: cluster_id.to_owned(),
        ca: read(dir, "ca.pem")?,
        ca_key: read(dir, "ca.key")?,
        cert,
        key,
        cluster_key: read(dir, "cluster.key")?,
        master_key,
        members: member
            .members()
            .values()
            .filter(|m| !m.removed && m.node != node)
            .map(|m| (m.node, m.address.clone(), m.gateway.clone()))
            .collect(),
    };
    Ok((200, Bytes::from(serde_json::to_vec(&res)?)))
}

/// `/keystore`: the revision, then the keystore's backup (`KRKSTOR1`,
/// encrypted under the master key).
fn export_keystore(node: Option<&kronik_sched::Node>) -> anyhow::Result<(u16, Bytes)> {
    let Some(keys) = node.and_then(|n| n.sealer().keystore().cloned()) else {
        return Ok((404, Bytes::from_static(b"no keystore")));
    };
    let revision = keys.revision()?;
    let nonce: [u8; 24] = random32()?[..24].try_into().map_err(|_| anyhow!("nonce"))?;
    let backup = keys.export_backup(nonce)?;
    let mut out = Vec::with_capacity(8 + backup.len());
    out.extend_from_slice(&revision.to_le_bytes());
    out.extend_from_slice(&backup);
    Ok((200, Bytes::from(out)))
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

/// Replaces this follower's secret store with the leader's copy. No node
/// runs here, so nothing holds the database open.
fn install_secrets(data: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let keys = data.join("keys");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&keys)?;
    let tmp = keys.join("secrets.db.cluster");
    write_private(&tmp, bytes)?;
    // A WAL left by an earlier run belongs to the old database.
    for suffix in ["-wal", "-shm"] {
        match std::fs::remove_file(keys.join(format!("secrets.db{suffix}"))) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    std::fs::rename(&tmp, keys.join("secrets.db"))?;
    std::fs::File::open(&keys)?.sync_all()?;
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
    use kronik_privacy::keystore::Keystore;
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
    for suffix in ["", "-wal", "-shm"] {
        let from = data.join(stage).join(format!("keystore.db{suffix}"));
        let to = keys.join(format!("keystore.db{suffix}"));
        if from.exists() {
            std::fs::set_permissions(&from, std::fs::Permissions::from_mode(0o600))?;
            std::fs::rename(&from, &to)?;
        } else if to.exists() {
            std::fs::remove_file(&to)?;
        }
    }
    std::fs::File::open(&keys)?.sync_all()?;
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
    ownership: Ownership,
    master: tokio::sync::OnceCell<kronik_privacy::MasterKey>,
    env: Env,
    keys: kronik_privacy::key_source::config::Keys,
}

impl Prerequisites {
    /// Brings the keystore up to the revision the sender's appends
    /// announced, from the sender.
    async fn keystore(&self, from: NodeId) -> Result<(), String> {
        let required = locked(&self.keystore.required)
            .get(&from)
            .copied()
            .unwrap_or(0);
        let synced = locked(&self.keystore.synced)
            .get(&from)
            .copied()
            .unwrap_or(0);
        if required <= synced {
            return Ok(());
        }
        let addr = self
            .links
            .address(from)
            .ok_or("the leader's address is unknown")?;
        let (status, body) =
            transport::call(&addr, self.links.client_config(), "/keystore", Bytes::new())
                .await
                .map_err(|e| e.to_string())?;
        if status != 200 || body.len() < 8 {
            return Err(format!("keystore: the leader answered {status}"));
        }
        let revision = u64::from_le_bytes(body[..8].try_into().map_err(|_| "keystore")?);
        let master = self
            .master
            .get_or_try_init(|| async {
                kronik_privacy::key_source::KeySource::load_master(
                    &self.env,
                    self.keys.clone(),
                    &self.data,
                )
                .await
                .map_err(|e| format!("the master key: {e}"))
            })
            .await?;
        {
            let owner = locked(&self.ownership);
            let owner = owner.as_ref().ok_or("the node owns the data directory")?;
            install_keystore(owner, &self.data, master, &body[8..])
                .map_err(|e| format!("installing the keystore: {e:#}"))?;
        }
        locked(&self.keystore.synced).insert(from, revision);
        tracing::info!(leader = from, revision, "keystore synced from the leader");
        Ok(())
    }
}

/// Before a follower writes a leader's entries, it brings its keystore up
/// to the revision the leader announced and fetches the code every
/// `Deployment` names: a committed entry's keys and code are on a majority.
fn before_write(p: Arc<Prerequisites>) -> BeforeWrite {
    Arc::new(move |from: NodeId, entries: Bytes| {
        let p = p.clone();
        Box::pin(async move {
            p.keystore(from).await?;
            let code = p.code.clone();
            let links = p.links.clone();
            let mut missing = BTreeSet::new();
            let mut secrets_changed = false;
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
                if kind == kronik_proto::kind::SECRET_VERSION
                    || kind == kronik_proto::kind::SECRET_LINK
                {
                    secrets_changed = true;
                }
                if kind == kronik_proto::kind::DEPLOYMENT
                    && let Ok(Record::Deployment(d)) = Record::decode(kind, payload)
                {
                    for k in d.kinds {
                        let name = hex(&k.code_hash);
                        if !code.join(format!("{name}.wasm")).exists() {
                            missing.insert(name);
                        }
                    }
                }
                at = end;
            }
            for name in missing {
                let addr = links
                    .address(from)
                    .ok_or("the leader's address is unknown")?;
                let (status, bytes) = transport::call(
                    &addr,
                    links.client_config(),
                    &format!("/code/{name}"),
                    Bytes::new(),
                )
                .await
                .map_err(|e| e.to_string())?;
                if status != 200 {
                    return Err(format!("code {name}: the leader answered {status}"));
                }
                if hex(blake3::hash(&bytes).as_bytes()) != name {
                    return Err(format!("code {name}: the bytes do not match"));
                }
                std::fs::create_dir_all(&code).map_err(|e| e.to_string())?;
                write_private(&code.join(format!("{name}.wasm")), &bytes)
                    .map_err(|e| e.to_string())?;
                tracing::info!(code = %name, "fetched a deployment's code from the leader");
            }
            if secrets_changed {
                let addr = links
                    .address(from)
                    .ok_or("the leader's address is unknown")?;
                let (status, bytes) =
                    transport::call(&addr, links.client_config(), "/secrets", Bytes::new())
                        .await
                        .map_err(|e| e.to_string())?;
                match status {
                    200 => {
                        install_secrets(&p.data, &bytes)
                            .map_err(|e| format!("installing the secret store: {e:#}"))?;
                        tracing::info!(bytes = bytes.len(), "secret store synced from the leader");
                    }
                    // A leader without a secret store has nothing to copy.
                    404 => {}
                    _ => return Err(format!("secrets: the leader answered {status}")),
                }
            }
            Ok(())
        })
    })
}

impl Cluster {
    /// Starts the member when the data directory belongs to a cluster.
    pub async fn open(env: &Env, config: &Config) -> anyhow::Result<Option<Cluster>> {
        let dir = cluster_dir(config);
        if !dir.join("member.json").exists() {
            return Ok(None);
        }
        let file = load_member(&dir)?;
        let id = identity(&dir)?;
        let data = config.server.data_dir.clone();
        let ownership: Ownership = Arc::new(std::sync::Mutex::new(Some(
            kronik_privacy::key_source::lock_data(&data).map_err(|e| anyhow!("{e}"))?,
        )));
        let links = Links::new(transport::client_config(&id)?);
        let code = data.join("code");
        let node: NodeSlot = Arc::new(OnceLock::new());
        let keystore = Arc::new(KeystoreSync::default());
        let handler = Arc::new(MemberHandler {
            data: data.clone(),
            member: OnceLock::new(),
            node_slot: node.clone(),
            keystore: keystore.clone(),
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
        let mut log = kronik_log::LogConfig::new(
            config.server.data_dir.join("branches/main/log"),
            "main".to_owned(),
        );
        log.segment_max_bytes = config.log.segment_max_mb * 1024 * 1024;
        log.segment_max_age = Duration::from_secs(config.log.segment_max_age_s);
        let member = Member::start(
            env,
            MemberConfig {
                id: file.node,
                dir: dir.clone(),
                log,
                committed: 0,
                tick: Duration::from_millis(100),
                before_write: Some(before_write(Arc::new(Prerequisites {
                    code,
                    data: data.clone(),
                    links: links.clone(),
                    keystore,
                    ownership: ownership.clone(),
                    master: tokio::sync::OnceCell::new(),
                    env: env.clone(),
                    keys: config.keys.clone(),
                }))),
            },
            Arc::new(Net {
                links: links.clone(),
                node: node.clone(),
            }),
        )
        .await
        .map_err(|e| anyhow!("starting cluster member {}: {e}", file.node))?;
        let _ = handler.member.set(member.clone());
        let serving = handler.clone();
        tokio::spawn(async move {
            if let Err(e) = transport::serve(listener, &id, serving).await {
                tracing::error!(error = %e, "the cluster listener stopped");
            }
        });
        tracing::info!(member = file.node, cluster = %file.cluster_id, listen = %listen, "cluster member started");
        Ok(Some(Cluster {
            member,
            file,
            node,
            ownership,
        }))
    }

    /// Follows until this member leads shard 0 with everything committed,
    /// forwarding gateway requests to the leader meanwhile; then hands the
    /// log to the node's writer.
    pub async fn lead(&self, config: &Config) -> anyhow::Result<kronik_log::Replicated> {
        let front = follow(self.member.clone(), config.http_listen());
        tokio::pin!(front);
        loop {
            let ready = self.member.shard.wait_for(|s| {
                s.fatal.is_some() || (s.ready && s.role == Some(Role::Leader) && s.commit == s.last)
            });
            let status = tokio::select! {
                biased;
                s = ready => s,
                r = &mut front => {
                    r?;
                    bail!("the follower's gateway stopped");
                }
            };
            if let Some(e) = status.fatal {
                bail!("cluster member: {e}");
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
            match self.member.shard.attach_writer(append).await {
                Ok(r) => {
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
    pub fn fatal(&self) -> Option<String> {
        self.member.status().fatal
    }

    pub fn set_node(&self, node: Arc<kronik_sched::Node>) {
        let _ = self.node.set(node);
    }

    /// `GET /v1/cluster/status`.
    pub fn status_fn(&self) -> kronik_api::ClusterStatus {
        let member = self.member.clone();
        let cluster = self.file.cluster_id.clone();
        let me = self.file.node;
        let started = std::time::Instant::now();
        Arc::new(move || status_json(&member, &cluster, me, started.elapsed()))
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
        "leader_term": s.leader.map(|_| s.term),
        "leader_member_id": s.leader,
        "commit_index": s.commit,
        "applied_index": s.commit,
        "persisted_index": s.persisted,
        "durable_index": s.persisted,
        "voters": s.membership.voters,
        "learners": s.membership.learners,
        "backfilling": false,
    })
}

fn status_json(member: &Member, cluster: &str, me: NodeId, age: Duration) -> serde_json::Value {
    let s = member.status();
    let local = group_json(&s);
    let members: Vec<serde_json::Value> = member
        .members()
        .values()
        .map(|m| {
            let phase = if m.removed {
                "REMOVED"
            } else if s.membership.voters.contains(&m.node) {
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
                "free_disk_bytes": null,
                "clock_unix_ms": (m.node == me).then(unix_ms),
                "metadata_lag": peer.map(|p| s.commit.saturating_sub(p.matched)),
                "groups": if m.node == me {
                    vec![serde_json::json!({
                        "shard_id": 0,
                        "status": local,
                        "lag_reference_commit_index": s.commit,
                        "replication_lag": 0,
                    })]
                } else {
                    Vec::new()
                },
                "ready": live && !m.removed,
            })
        })
        .collect();
    let _ = age;
    serde_json::json!({
        "member": true,
        "cluster_id": cluster,
        "local_member_id": me,
        "metadata_durable_index": s.persisted,
        "configuration_epoch": null,
        "active_barrier": null,
        "observation_timeout_ms": 1000,
        "metadata": {
            "shard_id": null,
            "leader_member_id": s.leader,
            "local": local,
            "under_replicated": under_replicated(&s),
        },
        "shards": [{
            "shard_id": 0,
            "leader_member_id": s.leader,
            "local": local,
            "under_replicated": under_replicated(&s),
        }],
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

/// A follower's gateway: every request goes to the leader's gateway.
async fn follow(member: Arc<Member>, listen: SocketAddr) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding the follower's gateway on {listen}"))?;
    tracing::info!(%listen, "following: gateway requests go to the leader");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "follower gateway accept");
                continue;
            }
        };
        let member = member.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let member = member.clone();
                async move { Ok::<_, Infallible>(forward(&member, req, peer).await) }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

fn plain(status: u16, msg: &str) -> hyper::Response<Full<Bytes>> {
    let error = kronik_core::error::ApiError::new(kronik_core::error::ErrorCode::NotLeader, msg);
    let mut r = hyper::Response::new(Full::new(Bytes::from(error.to_json().to_string())));
    *r.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::SERVICE_UNAVAILABLE);
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    r
}

async fn forward(
    member: &Member,
    req: hyper::Request<hyper::body::Incoming>,
    peer: SocketAddr,
) -> hyper::Response<Full<Bytes>> {
    let Some(leader) = member
        .leader()
        .filter(|m| m.node != member.id && !m.gateway.is_empty())
    else {
        return plain(503, "no leader is known; retry shortly");
    };
    let (mut parts, body) = req.into_parts();
    let body = match Limited::new(body, MAX_FORWARD_BYTES).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return plain(413, "the request is too large to forward"),
    };
    let stream = match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(&leader.gateway),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return plain(503, "the leader's gateway is unreachable; retry shortly"),
    };
    let Ok((mut send, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
    else {
        return plain(502, "the leader's gateway refused the connection");
    };
    tokio::spawn(conn);
    for h in [
        "connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
    ] {
        parts.headers.remove(h);
    }
    if let Ok(v) = hyper::header::HeaderValue::from_str(&peer.ip().to_string()) {
        parts.headers.append("x-forwarded-for", v);
    }
    let req = hyper::Request::from_parts(parts, Full::new(body));
    let res = match send.send_request(req).await {
        Ok(r) => r,
        Err(_) => return plain(502, "the leader's gateway failed"),
    };
    let (parts, body) = res.into_parts();
    match body.collect().await {
        Ok(b) => hyper::Response::from_parts(parts, Full::new(b.to_bytes())),
        Err(_) => plain(502, "the leader's gateway failed mid-response"),
    }
}
