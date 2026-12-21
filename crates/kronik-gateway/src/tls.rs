//! TLS for the gateway (ADR 0009): rustls with ring. The certificate comes
//! from PEM files, reloaded twice a day, or from an ACME CA by TLS-ALPN-01 on
//! the gateway's own port, renewed 30 days before it expires or, for a
//! shorter-lived one, when the last third of its life begins. ACME state
//! (the account and the certificates) is cached per CA directory. With a
//! preview domain and an [`ExecHook`], a second ACME certificate,
//! `*.<preview domain>`, comes by DNS-01 and is served for the names it
//! covers (ADR 0026).
//
// Shell code: like the hyper server, it runs on tokio and reads the wall
// clock directly (ADR 0004 §3).
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use kronik_core::env::{Fs as _, real::RealFs};
use rustls::client::verify_server_name;
use rustls::server::{ClientHello, ParsedCertificate, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

/// The ALPN protocol of TLS-ALPN-01 (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Renew a certificate at most this long before it expires. One that lives
/// three times this or less, as a private CA's and a public CA's short-lived
/// profile do, is renewed when the last third of its life begins: 30 days
/// before its expiry is already past when it is installed, and a fixed
/// margin had it re-ordered every minute (ADR 0009, amended 2026-12-15).
const RENEW_BEFORE: Duration = Duration::from_secs(30 * 86_400);
/// After a successful check a renewal task looks again no sooner than this,
/// and no later than [`CHECK_LATEST`].
const CHECK_SOONEST: Duration = Duration::from_secs(60);
const CHECK_LATEST: Duration = Duration::from_secs(12 * 3600);

/// Where the gateway's certificate comes from.
#[derive(Debug, Clone)]
pub enum Certificates {
    Files { cert: PathBuf, key: PathBuf },
    Acme(Acme),
}

#[derive(Debug, Clone)]
pub struct Acme {
    pub domains: Vec<String>,
    pub email: String,
    /// The CA's directory URL.
    pub directory: String,
    /// Under the data directory; one subdirectory per CA directory.
    pub cache_dir: PathBuf,
    /// A CA certificate (PEM) to trust for the ACME server, besides the
    /// system's roots: a private ACME CA, or Pebble in tests.
    pub ca_file: Option<PathBuf>,
    /// The wildcard certificate for preview forks, by DNS-01.
    pub wildcard: Option<Wildcard>,
}

/// A certificate for `*.<domain>`, ordered from the same CA and account as
/// the main one, with DNS-01 challenges published by `dns01`.
#[derive(Debug, Clone)]
pub struct Wildcard {
    pub domain: String,
    pub dns01: ExecHook,
    /// How long to wait after publishing a TXT record before the CA checks
    /// it.
    pub propagation: Duration,
}

/// Publishes and removes the TXT records of DNS-01 challenges (RFC 8555
/// §8.4) by running an executable, as `<program> present|cleanup <fqdn>
/// <value>`, which talks to the DNS provider's API. `fqdn` is
/// `_acme-challenge.<domain>.`, with the final dot, and `value` the record's
/// text. A non-zero exit, or no exit within `timeout`, is a failure; its
/// output goes to the log. The hook inherits the daemon's environment, where
/// its DNS credentials live, minus [`HOOK_ENV_REMOVED`].
#[derive(Debug, Clone)]
pub struct ExecHook {
    pub program: PathBuf,
    pub timeout: Duration,
}

/// Daemon secrets a third-party hook must not see: the master key, and the
/// CLI's API token if the daemon happens to have one.
pub const HOOK_ENV_REMOVED: &[&str] = &[kronik_privacy::MASTER_KEY_ENV, "KRONIK_TOKEN"];

impl ExecHook {
    /// Publishes the TXT record for `fqdn`.
    pub async fn present(&self, fqdn: &str, value: &str) -> Result<(), String> {
        self.run_with(&[], "present", fqdn, value).await
    }

    /// Removes the TXT record for `fqdn`.
    pub async fn cleanup(&self, fqdn: &str, value: &str) -> Result<(), String> {
        self.run_with(&[], "cleanup", fqdn, value).await
    }

    /// Runs `action` with `daemon_env` added to the inherited environment
    /// before the secrets are removed: the seam that lets a test stand in
    /// for the daemon's environment without changing the test process's.
    async fn run_with(
        &self,
        daemon_env: &[(&str, &str)],
        action: &str,
        fqdn: &str,
        value: &str,
    ) -> Result<(), String> {
        let program = self.program.display();
        let mut command = tokio::process::Command::new(&self.program);
        command
            .args([action, fqdn, value])
            .envs(daemon_env.iter().copied());
        for name in HOOK_ENV_REMOVED {
            command.env_remove(name);
        }
        // Its own process group, so that the timeout also kills what the
        // hook started (a hung curl would otherwise publish after cleanup).
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("{program}: {e}"))?;
        let group = child
            .id()
            .and_then(|id| rustix::process::Pid::from_raw(id as i32));
        let output = match tokio::time::timeout(self.timeout, child.wait_with_output()).await {
            Ok(output) => output.map_err(|e| format!("{program}: {e}"))?,
            Err(_) => {
                if let Some(group) = group {
                    let _ =
                        rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
                }
                return Err(format!(
                    "{program} {action} {fqdn}: no exit within {:?}",
                    self.timeout
                ));
            }
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::info!(hook = %program, action, fqdn, status = %output.status,
            stdout = %stdout.trim(), stderr = %stderr.trim(), "DNS-01 hook");
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{program} {action} {fqdn}: {}: {}",
                output.status,
                stderr.trim()
            ))
        }
    }
}

/// The certificates the gateway presents: the main one, the wildcard one
/// for the names it covers and, while an ACME order is open, the
/// TLS-ALPN-01 challenge certificates.
#[derive(Debug, Default)]
pub struct Resolver {
    current: RwLock<Option<Arc<CertifiedKey>>>,
    /// The preview domain and its `*.` certificate.
    wildcard: RwLock<Option<(String, Arc<CertifiedKey>)>>,
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let acme = hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|p| p == ACME_TLS_ALPN));
        if acme {
            let name = hello.server_name()?;
            return self.challenges.read().ok()?.get(name).cloned();
        }
        if let Some(name) = hello.server_name()
            && let Ok(wildcard) = self.wildcard.read()
            && let Some((domain, key)) = wildcard.as_ref()
            && covered(name, domain)
        {
            return Some(key.clone());
        }
        self.current.read().ok()?.clone()
    }
}

/// Whether `*.<domain>` covers `name`: exactly one more label.
fn covered(name: &str, domain: &str) -> bool {
    let Some(split) = name.len().checked_sub(domain.len() + 1) else {
        return false;
    };
    match (name.get(..split), name.get(split..)) {
        (Some(label), Some(rest)) => {
            !label.is_empty()
                && !label.contains('.')
                && rest.starts_with('.')
                && rest[1..].eq_ignore_ascii_case(domain)
        }
        _ => false,
    }
}

impl Resolver {
    fn install(&self, key: Arc<CertifiedKey>) {
        if let Ok(mut current) = self.current.write() {
            *current = Some(key);
        }
    }

    fn install_wildcard(&self, domain: &str, key: Arc<CertifiedKey>) {
        if let Ok(mut wildcard) = self.wildcard.write() {
            *wildcard = Some((domain.to_owned(), key));
        }
    }

    fn set_challenge(&self, domain: &str, key: Option<Arc<CertifiedKey>>) {
        if let Ok(mut challenges) = self.challenges.write() {
            match key {
                Some(key) => challenges.insert(domain.to_owned(), key),
                None => challenges.remove(domain),
            };
        }
    }
}

/// Which certificate an ACME task looks after.
#[derive(Debug, Clone)]
enum Cert {
    Main,
    Wildcard(Wildcard),
}

#[derive(PartialEq, Eq)]
enum Coverage {
    None,
    Partial,
    Full,
}

impl Cert {
    fn names(&self, acme: &Acme) -> Vec<String> {
        match self {
            Cert::Main => acme.domains.clone(),
            Cert::Wildcard(w) => vec![format!("*.{}", w.domain)],
        }
    }

    /// The cached chain and key, in the CA directory's cache; the wildcard's
    /// is named by its domain, so changing `preview_domain` orders anew.
    fn file(&self) -> String {
        match self {
            Cert::Main => "certificate.pem".into(),
            Cert::Wildcard(w) => format!("wildcard.{}.pem", w.domain),
        }
    }

    fn coverage(&self, acme: &Acme, key: &CertifiedKey) -> Coverage {
        if matches!(self, Cert::Wildcard(_)) {
            return Coverage::Full;
        }
        let Ok(leaf) = key.end_entity_cert().and_then(ParsedCertificate::try_from) else {
            return Coverage::None;
        };
        let covered = acme
            .domains
            .iter()
            .filter(|domain| {
                ServerName::try_from(domain.as_str())
                    .is_ok_and(|name| verify_server_name(&leaf, &name).is_ok())
            })
            .count();
        match covered {
            0 => Coverage::None,
            n if n == acme.domains.len() => Coverage::Full,
            _ => Coverage::Partial,
        }
    }

    fn install(&self, resolver: &Resolver, key: Arc<CertifiedKey>) {
        match self {
            Cert::Main => resolver.install(key),
            Cert::Wildcard(w) => resolver.install_wildcard(&w.domain, key),
        }
    }
}

/// The rustls configuration for `certificates`, and the background tasks
/// that keep the certificates current (spawned on the current tokio
/// runtime). Files are loaded before this returns, so an unreadable file
/// or a key that is not the certificate's stops the start.
pub fn start(certificates: Certificates) -> Result<Arc<rustls::ServerConfig>, String> {
    let resolver = Arc::new(Resolver::default());
    match certificates {
        Certificates::Files { cert, key } => {
            let (loaded, _) = load_files(&cert, &key)?;
            resolver.install(Arc::new(loaded));
            tokio::spawn(reload_files(resolver.clone(), cert, key));
        }
        Certificates::Acme(acme) => {
            if acme.domains.is_empty() {
                return Err("ACME needs at least one domain".into());
            }
            if let Some(wildcard) = acme.wildcard.clone() {
                tokio::spawn(keep_acme_certificate(
                    resolver.clone(),
                    acme.clone(),
                    Cert::Wildcard(wildcard),
                ));
            }
            tokio::spawn(keep_acme_certificate(resolver.clone(), acme, Cert::Main));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS configuration: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()];
    Ok(Arc::new(config))
}

/// A certificate chain and its private key, from PEM, with the chain's
/// expiry. The key must be the one the first certificate in the chain
/// certifies.
pub fn parse_pem(chain: &[u8], key: &[u8]) -> Result<(CertifiedKey, SystemTime), String> {
    parse_chain(chain, key).map(|(certified, validity)| (certified, validity.not_after))
}

/// [`parse_pem`], with the whole validity of the chain's leaf.
fn parse_chain(chain: &[u8], key: &[u8]) -> Result<(CertifiedKey, Validity), String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("reading the certificate chain: {e}"))?;
    let leaf = certs.first().ok_or("no certificate in the chain")?;
    let parsed = parse_leaf(leaf)?;
    let validity = validity_of(&parsed)?;
    let key =
        PrivateKeyDer::from_pem_slice(key).map_err(|e| format!("reading the private key: {e}"))?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| format!("the private key: {e}"))?;
    keys_match(&parsed, signing.as_ref())?;
    Ok((CertifiedKey::new(certs, signing), validity))
}

/// A certificate, parsed for its expiry and its public key.
fn parse_leaf<'a>(
    cert: &'a CertificateDer<'_>,
) -> Result<x509_parser::certificate::X509Certificate<'a>, String> {
    x509_parser::parse_x509_certificate(cert.as_ref())
        .map(|(_, parsed)| parsed)
        .map_err(|e| format!("parsing the certificate: {e}"))
}

/// When a certificate is valid, and when its renewal is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Validity {
    not_before: SystemTime,
    not_after: SystemTime,
}

impl Validity {
    /// How long before the certificate expires its renewal is ordered:
    /// [`RENEW_BEFORE`], or the last third of a shorter life. Validities are
    /// whole seconds, and so is this.
    fn renew_before(self) -> Duration {
        let lifetime = self
            .not_after
            .duration_since(self.not_before)
            .unwrap_or_default();
        RENEW_BEFORE.min(Duration::from_secs(lifetime.as_secs() / 3))
    }

    /// The point from which the certificate is renewed. One rule decides
    /// whether the cached certificate is kept and how long the task then
    /// sleeps, so the two cannot disagree.
    fn renew_at(self) -> SystemTime {
        self.not_after
            .checked_sub(self.renew_before())
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }

    /// Whether a new certificate is to be ordered at `now`.
    fn due_at(self, now: SystemTime) -> bool {
        now >= self.renew_at()
    }
}

/// The validity of a parsed certificate, in whole seconds.
fn validity_of(parsed: &x509_parser::certificate::X509Certificate<'_>) -> Result<Validity, String> {
    let validity = parsed.validity();
    let not_after = u64::try_from(validity.not_after.timestamp())
        .map_err(|_| "the certificate expires before 1970".to_owned())?;
    // One that began before the epoch lives longer than any renewal looks.
    let not_before = u64::try_from(validity.not_before.timestamp()).unwrap_or_default();
    Ok(Validity {
        not_before: SystemTime::UNIX_EPOCH + Duration::from_secs(not_before),
        not_after: SystemTime::UNIX_EPOCH + Duration::from_secs(not_after),
    })
}

/// `Err` unless the leaf certifies `key`'s public key. A certificate served
/// with another key passes every check but the client's: every handshake
/// fails. The two public keys are compared as DER, as rustls's own
/// `CertifiedKey::keys_match` does; that check also needs the leaf to pass
/// `rustls-webpki`, which is stricter than [`parse_leaf`] and has nothing to
/// do with the key.
fn keys_match(
    leaf: &x509_parser::certificate::X509Certificate<'_>,
    key: &dyn SigningKey,
) -> Result<(), String> {
    match key.public_key() {
        Some(public) if public.as_ref() == leaf.public_key().raw => Ok(()),
        // A key whose public key cannot be derived cannot be checked.
        None => Ok(()),
        Some(_) => Err(
            "the private key does not match the public key of the first certificate in the chain"
                .into(),
        ),
    }
}

fn load_files(cert: &Path, key: &Path) -> Result<(CertifiedKey, SystemTime), String> {
    let chain = std::fs::read(cert).map_err(|e| format!("{}: {e}", cert.display()))?;
    let key_pem = std::fs::read(key).map_err(|e| format!("{}: {e}", key.display()))?;
    parse_pem(&chain, &key_pem)
}

/// Reloads the files twice a day, so a certificate renewed by another tool
/// is picked up.
async fn reload_files(resolver: Arc<Resolver>, cert: PathBuf, key: PathBuf) {
    loop {
        tokio::time::sleep(Duration::from_secs(12 * 3600)).await;
        reload(&resolver, &cert, &key);
    }
}

/// Installs the pair in the files. Files that can't be read, or a key that
/// is not the certificate's, leave the current certificate in place.
fn reload(resolver: &Resolver, cert: &Path, key: &Path) {
    match load_files(cert, key) {
        Ok((loaded, _)) => resolver.install(Arc::new(loaded)),
        Err(e) => tracing::warn!(error = %e, "TLS: keeping the current certificate"),
    }
}

/// Gets a certificate and renews it, forever; failures are retried with a
/// backoff from a minute to an hour.
async fn keep_acme_certificate(resolver: Arc<Resolver>, acme: Acme, cert: Cert) {
    let mut backoff = CHECK_SOONEST;
    loop {
        let wait = match ensure_certificate(&resolver, &acme, &cert, SystemTime::now()).await {
            Ok(validity) => {
                backoff = CHECK_SOONEST;
                time_until_renewal(validity, SystemTime::now())
            }
            Err(e) => {
                tracing::warn!(error = %e, domains = ?cert.names(&acme), retry_in = ?backoff, "ACME: no certificate");
                let wait = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(3600));
                wait
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// How long a task that checked its certificate at `now` sleeps: until the
/// renewal is due, within the check bounds.
fn time_until_renewal(validity: Validity, now: SystemTime) -> Duration {
    validity
        .renew_at()
        .duration_since(now)
        .unwrap_or_default()
        .clamp(CHECK_SOONEST, CHECK_LATEST)
}

/// The account and certificate cache for the CA's directory URL under `root`.
pub fn acme_cache_dir(root: &Path, directory: &str) -> PathBuf {
    let hash = blake3::hash(directory.as_bytes()).to_hex();
    root.join(&hash.as_str()[..16])
}

/// Only a missing entry is a cache miss. In particular, never create a new
/// account on a permission or I/O error. Both files are generated here.
async fn read_cache(path: &Path) -> Result<Option<Vec<u8>>, String> {
    const MAX_CACHE_ENTRY: usize = 1024 * 1024;
    match RealFs(tokio::runtime::Handle::current())
        .read_secure(path.to_owned(), MAX_CACHE_ENTRY)
        .await
    {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

async fn write_cache(path: &Path, bytes: Vec<u8>) -> Result<(), String> {
    RealFs(tokio::runtime::Handle::current())
        .write_private_file(path.to_owned(), bytes)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Orders a replacement when the cached certificate is due for renewal
/// or leaves a configured name uncovered.
async fn ensure_certificate(
    resolver: &Resolver,
    acme: &Acme,
    cert: &Cert,
    now: SystemTime,
) -> Result<Validity, String> {
    let dir = acme_cache_dir(&acme.cache_dir, &acme.directory);
    let cert_path = dir.join(cert.file());
    if let Some(pem) = read_cache(&cert_path).await?
        && let Ok((key, validity)) = parse_chain(&pem, &pem)
    {
        let coverage = cert.coverage(acme, &key);
        if coverage != Coverage::None {
            cert.install(resolver, Arc::new(key));
        }
        if coverage == Coverage::Full && !validity.due_at(now) {
            return Ok(validity);
        }
    }
    let (key_pem, chain_pem) = order(resolver, acme, cert, &dir).await?;
    let bundle = format!("{chain_pem}{key_pem}");
    let (key, validity) = parse_chain(bundle.as_bytes(), key_pem.as_bytes())?;
    if cert.coverage(acme, &key) != Coverage::Full {
        return Err("the ACME certificate does not cover all configured domains".into());
    }
    write_cache(&cert_path, bundle.into_bytes()).await?;
    cert.install(resolver, Arc::new(key));
    tracing::info!(domains = ?cert.names(acme), "ACME: installed a new certificate");
    Ok(validity)
}

/// The main and the wildcard task may both find no account: one creates it.
static ACCOUNT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// An interrupted in-place write by an older release can leave a prefix
/// of the JSON. Do not discard complete credentials we cannot interpret.
async fn cached_account(path: &Path) -> Result<Option<AccountCredentials>, String> {
    let Some(bytes) = read_cache(path).await? else {
        return Ok(None);
    };
    match serde_json::from_slice(&bytes) {
        Ok(credentials) => Ok(Some(credentials)),
        Err(e) if e.is_eof() => {
            tracing::warn!(path = %path.display(), "ACME: truncated credentials, creating a new account");
            Ok(None)
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

async fn account(acme: &Acme, dir: &Path) -> Result<Account, String> {
    let _creating = ACCOUNT.lock().await;
    let builder = match &acme.ca_file {
        Some(ca) => Account::builder_with_root(ca),
        None => Account::builder(),
    }
    .map_err(|e| format!("ACME client: {e}"))?;
    let path = dir.join("account.json");
    if let Some(credentials) = cached_account(&path).await? {
        return builder
            .from_credentials(credentials)
            .await
            .map_err(|e| format!("ACME account: {e}"));
    }
    let contact = format!("mailto:{}", acme.email);
    let (account, credentials) = builder
        .create(
            &NewAccount {
                contact: &[&contact],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            acme.directory.clone(),
            None,
        )
        .await
        .map_err(|e| format!("creating the ACME account at {}: {e}", acme.directory))?;
    let json = serde_json::to_vec(&credentials).map_err(|e| format!("ACME account: {e}"))?;
    write_cache(&path, json).await?;
    Ok(account)
}

/// Orders a certificate, answering each TLS-ALPN-01 challenge on the
/// gateway's port, or each DNS-01 challenge through the [`ExecHook`];
/// returns the private key and the chain, as PEM.
async fn order(
    resolver: &Resolver,
    acme: &Acme,
    cert: &Cert,
    dir: &Path,
) -> Result<(String, String), String> {
    let account = account(acme, dir).await?;
    let identifiers: Vec<Identifier> = cert.names(acme).into_iter().map(Identifier::Dns).collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| format!("ACME order: {e}"))?;
    // Challenge certificates by domain, or TXT records (fqdn, value).
    let mut answered: Vec<(String, Option<String>)> = Vec::new();
    let status = async {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization =
                authorization.map_err(|e| format!("ACME authorization: {e}"))?;
            match authorization.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                other => return Err(format!("ACME authorization is {other:?}")),
            }
            let kind = match cert {
                Cert::Main => ChallengeType::TlsAlpn01,
                Cert::Wildcard(_) => ChallengeType::Dns01,
            };
            let mut challenge = authorization
                .challenge(kind.clone())
                .ok_or(format!("the CA offers no {kind:?} challenge"))?;
            let Identifier::Dns(domain) = challenge.identifier().identifier.clone() else {
                return Err("the CA asks to validate something other than a DNS name".into());
            };
            match cert {
                Cert::Main => {
                    let digest = challenge.key_authorization().digest();
                    let key = challenge_certificate(&domain, digest.as_ref())?;
                    resolver.set_challenge(&domain, Some(key));
                    answered.push((domain, None));
                }
                Cert::Wildcard(w) => {
                    let fqdn = format!("_acme-challenge.{domain}.");
                    let value = challenge.key_authorization().dns_value();
                    // Pushed first: a hook that fails half way may have
                    // published the record.
                    answered.push((fqdn.clone(), Some(value.clone())));
                    w.dns01.present(&fqdn, &value).await?;
                    tokio::time::sleep(w.propagation).await;
                }
            }
            challenge
                .set_ready()
                .await
                .map_err(|e| format!("ACME challenge: {e}"))?;
        }
        order
            .poll_ready(&RetryPolicy::default())
            .await
            .map_err(|e| format!("ACME order: {e}"))
    }
    .await;
    for (name, txt) in &answered {
        match (cert, txt) {
            (Cert::Wildcard(w), Some(value)) => {
                if let Err(e) = w.dns01.cleanup(name, value).await {
                    tracing::warn!(error = %e, fqdn = %name, "DNS-01: the TXT record stays");
                }
            }
            _ => resolver.set_challenge(name, None),
        }
    }
    let status = status?;
    if status != OrderStatus::Ready {
        return Err(format!("the ACME order is {status:?}, not ready"));
    }
    let key_pem = order
        .finalize()
        .await
        .map_err(|e| format!("ACME finalize: {e}"))?;
    let chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(|e| format!("ACME certificate: {e}"))?;
    Ok((key_pem, chain_pem))
}

/// The self-signed certificate that answers a TLS-ALPN-01 challenge.
fn challenge_certificate(domain: &str, digest: &[u8]) -> Result<Arc<CertifiedKey>, String> {
    let key = rcgen::KeyPair::generate().map_err(|e| format!("challenge key: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec![domain.to_owned()])
        .map_err(|e| format!("challenge certificate: {e}"))?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("challenge certificate: {e}"))?;
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let signing = rustls::crypto::ring::sign::any_supported_type(&der)
        .map_err(|e| format!("challenge key: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(
        vec![cert.der().clone()],
        signing,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Interrupt a real write after its first eight bytes. The file size limit
    /// is process-wide, so only the child sets it and receives SIGXFSZ.
    #[tokio::test]
    async fn interrupted_account_write_keeps_the_previous_credentials() {
        use rustix::process::{Resource, Rlimit, Signal, setrlimit};
        use std::os::unix::process::ExitStatusExt as _;

        const CHILD: &str = "KRONIK_TEST_ACME_ACCOUNT";
        if let Some(path) = std::env::var_os(CHILD) {
            setrlimit(
                Resource::Fsize,
                Rlimit {
                    current: Some(8),
                    maximum: Some(8),
                },
            )
            .unwrap();
            write_cache(Path::new(&path), br#"{"account":"replacement"}"#.to_vec())
                .await
                .unwrap();
            panic!("the write should have been interrupted");
        }
        let _serial = SERIAL.lock().await;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("tls/acme/test/account.json");
        let previous = br#"{"account":"original"}"#;
        write_cache(&path, previous.to_vec()).await.unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tls::tests::interrupted_account_write_keeps_the_previous_credentials",
            ])
            .env(CHILD, &path)
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(Signal::XFSZ.as_raw()));
        assert_eq!(std::fs::read(&path).unwrap(), previous);
    }

    #[tokio::test]
    async fn only_missing_or_truncated_credentials_allow_account_creation() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("tls/acme/test/account.json");
        assert!(cached_account(&path).await.unwrap().is_none());
        for prefix in [b"".as_slice(), br#"{"id":"unfinished"#] {
            write_cache(&path, prefix.to_vec()).await.unwrap();
            assert!(cached_account(&path).await.unwrap().is_none());
        }
        write_cache(&path, b"{}".to_vec()).await.unwrap();
        assert!(cached_account(&path).await.is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(cached_account(&path).await.is_err());
        assert!(write_cache(&path, b"lost".to_vec()).await.is_err());
        let link = path.with_file_name("certificate.pem");
        symlink(&path, &link).unwrap();
        assert!(write_cache(&link, b"lost".to_vec()).await.is_err());
        assert!(link.is_symlink());
        assert_eq!(std::fs::read(path).unwrap(), b"{}");
    }

    #[test]
    fn the_wildcard_covers_one_more_label() {
        assert!(covered("abc.preview.example.com", "preview.example.com"));
        assert!(covered("ABC.Preview.Example.com", "preview.example.com"));
        for name in [
            "preview.example.com",
            ".preview.example.com",
            "a.b.preview.example.com",
            "abcpreview.example.com",
            "app.example.com",
        ] {
            assert!(!covered(name, "preview.example.com"), "{name}");
        }
    }

    const SECOND: Duration = Duration::from_secs(1);
    const MINUTE: Duration = Duration::from_secs(60);
    const HOUR: Duration = Duration::from_secs(3600);
    const DAY: Duration = Duration::from_secs(86_400);
    /// 2026-01-01T00:00:00Z.
    fn issued() -> SystemTime {
        SystemTime::UNIX_EPOCH + 1_767_225_600 * SECOND
    }

    /// A certificate issued then for `lifetime`.
    fn issued_for(lifetime: Duration) -> Validity {
        Validity {
            not_before: issued(),
            not_after: issued() + lifetime,
        }
    }

    /// The renewal follows the certificate's lifetime: 30 days before it
    /// expires, or the last third of a shorter life, which a fixed margin
    /// would have re-ordered as soon as it was installed (#1906).
    #[test]
    fn a_certificate_is_renewed_at_the_last_third_of_a_short_life() {
        for days in [90, 180, 365, 5 * 365] {
            assert_eq!(
                issued_for(days * DAY).renew_at(),
                issued() + (days - 30) * DAY,
                "{days} days"
            );
        }
        assert_eq!(issued_for(DAY).renew_at(), issued() + 16 * HOUR);
        assert_eq!(issued_for(299 * SECOND).renew_at(), issued() + 200 * SECOND);
        let half_a_year = issued_for(180 * DAY);
        assert!(!half_a_year.due_at(issued() + 90 * DAY));
        assert!(!half_a_year.due_at(issued() + 150 * DAY - SECOND));
        assert!(half_a_year.due_at(issued() + 150 * DAY));
        // A life that never was, or has run out, is renewed at once.
        for validity in [
            issued_for(Duration::ZERO),
            Validity {
                not_before: issued() + DAY,
                not_after: issued(),
            },
        ] {
            assert_eq!(validity.renew_at(), issued());
        }
    }

    /// The task sleeps until the renewal is due: no further ahead than 12
    /// hours and never less than a minute.
    #[test]
    fn the_task_sleeps_until_the_renewal_point() {
        let five_minutes = issued_for(299 * SECOND);
        assert_eq!(time_until_renewal(five_minutes, issued()), 200 * SECOND);
        let day = issued_for(DAY);
        assert_eq!(time_until_renewal(day, issued()), 12 * HOUR);
        assert_eq!(time_until_renewal(day, issued() + 12 * HOUR), 4 * HOUR);
        for (validity, now) in [
            (five_minutes, issued() + 200 * SECOND),
            (five_minutes, issued() + 5 * MINUTE),
            (day, issued() + 2 * DAY),
        ] {
            assert_eq!(time_until_renewal(validity, now), MINUTE, "{now:?}");
        }
    }

    /// A self-signed certificate for `localhost`, valid from one midnight
    /// to another, as the cache holds it: the chain and the key in one PEM.
    fn cached_certificate(from: (i32, u8, u8), until: (i32, u8, u8)) -> Vec<u8> {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
        params.not_after = rcgen::date_time_ymd(until.0, until.1, until.2);
        let chain = params.self_signed(&key).unwrap().pem();
        format!("{chain}{}", key.serialize_pem()).into_bytes()
    }

    /// Midnight UTC of a date, as the clock reads it.
    fn midnight(year: i32, month: u8, day: u8) -> SystemTime {
        SystemTime::UNIX_EPOCH
            + Duration::from_secs(
                u64::try_from(rcgen::date_time_ymd(year, month, day).unix_timestamp()).unwrap(),
            )
    }

    fn offline_acme(root: &Path) -> Acme {
        Acme {
            domains: vec!["localhost".into()],
            email: "ops@kronik.test".into(),
            directory: "https://127.0.0.1:1/dir".into(),
            cache_dir: root.join("tls/acme"),
            ca_file: None,
            wildcard: None,
        }
    }

    #[tokio::test]
    async fn a_domain_change_orders_now_and_keeps_only_a_useful_certificate() {
        let root = tempfile::tempdir().unwrap();
        let mut acme = offline_acme(root.path());
        let path = acme_cache_dir(&acme.cache_dir, &acme.directory).join(Cert::Main.file());
        let pem = cached_certificate((2026, 1, 1), (2026, 4, 1));
        write_cache(&path, pem.clone()).await.unwrap();
        for (domains, installed) in [
            (vec!["localhost", "new.test"], true),
            (vec!["new.test"], false),
        ] {
            acme.domains = domains.into_iter().map(String::from).collect();
            let resolver = Resolver::default();
            let err = ensure_certificate(&resolver, &acme, &Cert::Main, issued())
                .await
                .unwrap_err();
            assert!(err.contains(&acme.directory), "{err}");
            assert_eq!(resolver.current.read().unwrap().is_some(), installed);
            assert_eq!(read_cache(&path).await.unwrap().as_ref(), Some(&pem));
        }
    }

    /// A cached certificate with 7 days left of a 14-day life is installed
    /// and no order is placed until the last third of its life begins; from
    /// there one is. Nothing listens at the CA, so an order fails.
    #[tokio::test]
    async fn a_cached_short_lived_certificate_is_kept_until_its_last_third() {
        let root = tempfile::tempdir().unwrap();
        let acme = offline_acme(root.path());
        let (begins, expires) = (midnight(2026, 1, 1), midnight(2026, 1, 15));
        let validity = Validity {
            not_before: begins,
            not_after: expires,
        };
        // The last third of 14 days begins 4 days 16 hours before it ends.
        assert_eq!(validity.renew_at(), begins + 9 * DAY + 8 * HOUR);
        let path = acme_cache_dir(&acme.cache_dir, &acme.directory).join(Cert::Main.file());
        let pem = cached_certificate((2026, 1, 1), (2026, 1, 15));
        write_cache(&path, pem.clone()).await.unwrap();
        let resolver = Resolver::default();
        let served = |resolver: &Resolver| {
            resolver
                .current
                .read()
                .unwrap()
                .as_ref()
                .map(|served| served.cert.clone())
        };
        let cached = Some(vec![leaf_of(std::str::from_utf8(&pem).unwrap())]);

        // 14, 7 and then 4 days 16 hours and a second left: kept, served
        // and not replaced.
        for now in [begins, begins + 7 * DAY, validity.renew_at() - SECOND] {
            let kept = ensure_certificate(&resolver, &acme, &Cert::Main, now)
                .await
                .unwrap();
            assert_eq!(kept, validity, "at {now:?}");
            assert_eq!(served(&resolver), cached, "at {now:?}");
            assert_eq!(read_cache(&path).await.unwrap(), Some(pem.clone()));
        }
        // 4 days 16 hours left, the last third: a new order, which cannot
        // reach the CA. The certificate it has stays served.
        for now in [validity.renew_at(), expires] {
            let order = ensure_certificate(&resolver, &acme, &Cert::Main, now);
            let e = tokio::time::timeout(Duration::from_secs(30), order)
                .await
                .expect("no order was placed")
                .unwrap_err();
            assert!(e.contains(&acme.directory), "{e}");
            assert_eq!(served(&resolver), cached, "at {now:?}");
        }
    }

    /// A self-signed certificate for `localhost`.
    fn self_signed(key: &rcgen::KeyPair) -> rcgen::Certificate {
        rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(key)
            .unwrap()
    }

    /// The first certificate of a PEM chain.
    fn leaf_of(chain: &str) -> CertificateDer<'static> {
        CertificateDer::pem_slice_iter(chain.as_bytes())
            .next()
            .unwrap()
            .unwrap()
    }

    /// Every key type the gateway can serve: P-256, P-384 and Ed25519.
    fn keys() -> [fn() -> rcgen::KeyPair; 3] {
        [
            || rcgen::KeyPair::generate().unwrap(),
            || rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap(),
            || rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap(),
        ]
    }

    #[test]
    fn the_key_must_be_the_one_the_first_certificate_certifies() {
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_pem = ca.clone().self_signed(&ca_key).unwrap().pem();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let refused = |chain: &str, key: &str| {
            let e = parse_pem(chain.as_bytes(), key.as_bytes()).unwrap_err();
            assert!(e.contains("does not match the public key"), "{e}");
        };
        for generate in keys() {
            let (key, other) = (generate(), generate());
            let (cert, other_cert) = (self_signed(&key).pem(), self_signed(&other).pem());
            let secret = key.serialize_pem();
            assert!(parse_pem(cert.as_bytes(), secret.as_bytes()).is_ok());
            refused(&cert, &other.serialize_pem());
            refused(&other_cert, &secret);
            // A chain from the CA: the leaf comes first.
            let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap()
                .pem();
            assert!(parse_pem(format!("{leaf}{ca_pem}").as_bytes(), secret.as_bytes()).is_ok());
            refused(&format!("{ca_pem}{leaf}"), &secret);
        }
    }

    /// A renewal that replaces the certificate without its key, or the
    /// reverse, is not picked up: the gateway keeps the pair it has until
    /// both files belong together again.
    #[test]
    fn a_mismatched_replacement_keeps_the_current_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        let (first, renewed) = (
            rcgen::KeyPair::generate().unwrap(),
            rcgen::KeyPair::generate().unwrap(),
        );
        let (first_pem, renewed_pem) = (self_signed(&first).pem(), self_signed(&renewed).pem());
        std::fs::write(&cert, &first_pem).unwrap();
        std::fs::write(&key, first.serialize_pem()).unwrap();
        let resolver = Resolver::default();
        let served = |resolver: &Resolver| {
            resolver
                .current
                .read()
                .unwrap()
                .as_ref()
                .map(|served| served.cert.clone())
        };
        reload(&resolver, &cert, &key);
        let installed = served(&resolver);
        assert_eq!(
            installed.as_deref().map(|chain| &chain[0]),
            Some(&leaf_of(&first_pem))
        );

        std::fs::write(&cert, &renewed_pem).unwrap();
        reload(&resolver, &cert, &key);
        assert_eq!(served(&resolver), installed);
        std::fs::write(&cert, &first_pem).unwrap();
        std::fs::write(&key, renewed.serialize_pem()).unwrap();
        reload(&resolver, &cert, &key);
        assert_eq!(served(&resolver), installed);

        std::fs::write(&cert, &renewed_pem).unwrap();
        reload(&resolver, &cert, &key);
        let now = served(&resolver);
        assert_ne!(now, installed);
        assert_eq!(
            now.as_deref().map(|chain| &chain[0]),
            Some(&leaf_of(&renewed_pem))
        );
    }

    /// Hook tests write a script and then exec it. A fork by another test
    /// thread while the script is open for writing makes the exec fail with
    /// ETXTBSY, so these tests run one at a time.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn hook(dir: &Path, body: &str, timeout: Duration) -> ExecHook {
        use std::os::unix::fs::PermissionsExt as _;
        let program = dir.join("hook");
        std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        ExecHook { program, timeout }
    }

    #[tokio::test]
    async fn the_exec_hook_gets_the_action_the_name_and_the_value() {
        let _serial = SERIAL.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let calls = dir.path().join("calls");
        let hook = hook(
            dir.path(),
            &format!("echo \"$@\" >> {}", calls.display()),
            Duration::from_secs(10),
        );
        hook.present("_acme-challenge.p.example.", "v1")
            .await
            .unwrap();
        hook.cleanup("_acme-challenge.p.example.", "v1")
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&calls).unwrap(),
            "present _acme-challenge.p.example. v1\ncleanup _acme-challenge.p.example. v1\n"
        );
    }

    #[tokio::test]
    async fn a_failing_or_slow_hook_is_an_error() {
        let _serial = SERIAL.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let failing = hook(
            dir.path(),
            "echo no zone >&2; exit 3",
            Duration::from_secs(10),
        );
        let e = failing
            .present("_acme-challenge.p.example.", "v")
            .await
            .unwrap_err();
        assert!(e.contains("exit status: 3") && e.contains("no zone"), "{e}");
        let slow = hook(dir.path(), "exec sleep 5", Duration::from_millis(200));
        let e = slow
            .present("_acme-challenge.p.example.", "v")
            .await
            .unwrap_err();
        assert!(e.contains("no exit within"), "{e}");
        let missing = ExecHook {
            program: dir.path().join("absent"),
            timeout: Duration::from_secs(1),
        };
        assert!(missing.cleanup("f.", "v").await.is_err());
    }

    #[tokio::test]
    async fn the_hook_gets_dns_credentials_but_not_the_master_key() {
        let _serial = SERIAL.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("env");
        let hook = hook(
            dir.path(),
            &format!("env > {}", seen.display()),
            Duration::from_secs(10),
        );
        hook.run_with(
            &[
                ("KRONIK_MASTER_KEY", "aa"),
                ("KRONIK_TOKEN", "kt"),
                ("DNS_API_TOKEN", "dns"),
            ],
            "present",
            "_acme-challenge.p.example.",
            "v",
        )
        .await
        .unwrap();
        let env = std::fs::read_to_string(&seen).unwrap();
        assert!(env.lines().any(|l| l == "DNS_API_TOKEN=dns"), "{env}");
        assert!(!env.contains("KRONIK_MASTER_KEY="), "{env}");
        assert!(!env.contains("KRONIK_TOKEN="), "{env}");
    }

    #[tokio::test]
    async fn the_timeout_kills_what_the_hook_started() {
        let _serial = SERIAL.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let pid = dir.path().join("pid");
        // The hook waits on a background sleep; only the timeout ends it.
        let hook = hook(
            dir.path(),
            &format!("sleep 30 & echo $! > {}; wait", pid.display()),
            Duration::from_millis(500),
        );
        let e = hook.present("f.", "v").await.unwrap_err();
        assert!(e.contains("no exit within"), "{e}");
        let pid = std::fs::read_to_string(&pid).unwrap();
        let stat = Path::new("/proc").join(pid.trim()).join("stat");
        // SIGKILL is asynchronous: give the kernel a moment. Gone or a
        // zombie both mean killed.
        for _ in 0..50 {
            match std::fs::read_to_string(&stat) {
                Ok(s) if !s.contains(") Z ") => std::thread::sleep(Duration::from_millis(20)),
                _ => return,
            }
        }
        panic!("the hook's child {} outlived the timeout", pid.trim());
    }
}
