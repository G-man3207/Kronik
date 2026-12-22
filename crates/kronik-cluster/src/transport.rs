//! The members' transport (docs/design/m16-cluster.md §7): HTTP/2 over TLS
//! 1.3 with certificates from the cluster's CA. A member names itself by the
//! serial number of its certificate, so the sender of a message is the
//! connection's client certificate, never a field in the frame.
//!
//! `POST /raft` carries a [`Frame`] of Raft messages and answers with an
//! empty 200; replies travel as frames the other way. Other paths go to the
//! [`Handler`]: `/join` is the only one a client without a certificate may
//! call.
#![allow(clippy::disallowed_methods)] // the real network, outside DST (ADR 0004 §3)

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use hyper::http::{Method, Request, Response, StatusCode};
use kronik_core::env::BoxFuture;
use prost::Message as _;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::raft::{Index, NodeId};
use crate::wire::{FRAME_VERSION, Frame, GroupId, RAFT_MAX_BODY, WireMessage};

/// The name every member's certificate carries and every client checks.
pub const SERVER_NAME: &str = "kronik-cluster";
/// The largest body except on `/join` and `POST /raft`, and the largest
/// answer except `/records/<shard>`'s ([`answer_limit`]).
pub const MAX_BODY: usize = 64 << 20;
const REPLAY: &str = "/fork/replay";
/// A token, two addresses and the audit, with room for even a 4096-byte
/// reason escaped as six JSON bytes per byte. No log records travel here.
const JOIN_MAX_BODY: usize = 32 << 10;
/// The port's 400 response when the request exceeds its body limit.
pub const BODY_TOO_LARGE: &[u8] = b"body too large";
/// Requests one connection may have open at once, in either direction.
/// Bound both the forwarder's in-flight requests and the bodies a peer
/// can hold open, even without a certificate (#1417).
const MAX_STREAMS: u32 = 16;
/// Messages in one frame, beside the byte cap.
const MAX_FRAME_MESSAGES: usize = 4096;
/// Messages queued for one peer before new ones are dropped.
const QUEUE: usize = 8192;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a TCP handshake to a member goes without an answer before another
/// one, from a new socket, races it ([`connect_tcp`]): the kernel's first SYN
/// retransmission timeout.
const CONNECT_AGAIN: Duration = Duration::from_secs(1);
/// How long [`call`] waits for an answer, and `/join` for its request body.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How often [`call_within`] pings a connection while an answer without a
/// timeout is outstanding, and how long each ping may take.
const PING_EVERY: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("cluster TLS: {0}")]
    Tls(String),
    #[error("cluster transport: {0}")]
    Io(String),
    /// No stream opened: the request was not sent.
    #[error("{0}")]
    Connect(String),
    /// The member answered with more than its path's limit
    /// ([`answer_limit`]), which was not read further (#1516).
    #[error("cluster transport: an answer of more than {0} bytes")]
    TooLarge(usize),
}

fn tls_err(e: impl std::fmt::Display) -> TransportError {
    TransportError::Tls(e.to_string())
}

fn io_err(e: impl std::fmt::Display) -> TransportError {
    TransportError::Io(e.to_string())
}

/// A member's TLS material, in PEM.
#[derive(Clone)]
pub struct Identity {
    pub ca: String,
    pub cert: String,
    pub key: String,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Identity { .. }")
    }
}

/// What a member does with what it receives.
pub trait Handler: Send + Sync + 'static {
    /// Raft messages from member `from`.
    fn raft(&self, from: NodeId, messages: Vec<WireMessage>);
    /// Any other request: `from` is `None` for a client without a
    /// certificate. Answers with a status and a body.
    fn call(
        &self,
        from: Option<NodeId>,
        path: String,
        body: Bytes,
    ) -> BoxFuture<'static, (u16, Bytes)>;
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(tls_err)
}

fn roots(ca: &str) -> Result<Arc<rustls::RootCertStore>, TransportError> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs(ca)? {
        roots.add(c).map_err(tls_err)?;
    }
    Ok(Arc::new(roots))
}

/// The client configuration of a member: its certificate, the CA as the
/// only root.
pub fn client_config(id: &Identity) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    let key = PrivateKeyDer::from_pem_slice(id.key.as_bytes()).map_err(tls_err)?;
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .with_root_certificates(roots(&id.ca)?)
        .with_client_auth_cert(certs(&id.cert)?, key)
        .map_err(tls_err)?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

/// The client configuration of a joiner: no certificate, and the server's
/// chain must contain the CA with SHA-256 `pin`.
pub fn pinned_config(pin: [u8; 32]) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { pin }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

/// Verifies a server against the CA in its own chain whose SHA-256 is the
/// pin: the CA is the pin's, and the chain is checked as with the CA as the
/// root.
#[derive(Debug)]
struct Pinned {
    pin: [u8; 32],
}

impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let ca = intermediates
            .iter()
            .find(|c| sha256(c) == self.pin)
            .ok_or_else(|| {
                rustls::Error::General("the cluster's CA does not match the join token".into())
            })?;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ca.clone().into_owned())
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?
            .verify_server_cert(end_entity, &[], server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// SHA-256 of a certificate's DER.
pub fn sha256(der: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(der).into()
}

/// The member a certificate of the cluster's CA names: its serial number.
pub fn node_of(der: &[u8]) -> Option<NodeId> {
    fn tlv(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        if *b.first()? != tag {
            return None;
        }
        let l0 = usize::from(*b.get(1)?);
        let (len, hdr) = if l0 < 0x80 {
            (l0, 2)
        } else {
            let n = l0 & 0x7f;
            if n == 0 || n > 4 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | usize::from(*b.get(2 + i)?);
            }
            (len, 2 + n)
        };
        Some((b.get(hdr..hdr + len)?, b.get(hdr + len..)?))
    }
    let (cert, _) = tlv(der, 0x30)?;
    let (mut tbs, _) = tlv(cert, 0x30)?;
    if tbs.first() == Some(&0xa0) {
        tbs = tlv(tbs, 0xa0)?.1;
    }
    let (serial, _) = tlv(tbs, 0x02)?;
    let digits: Vec<u8> = serial.iter().copied().skip_while(|b| *b == 0).collect();
    if digits.is_empty() || digits.len() > 8 {
        return None;
    }
    let id = digits
        .iter()
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    (id != 0).then_some(id)
}

/// Serves members on `listener` until the process ends. `max_connections`
/// is the cluster port's share of the daemon's open-file limit.
pub async fn serve(
    listener: TcpListener,
    id: &Identity,
    handler: Arc<dyn Handler>,
    max_connections: usize,
) -> Result<(), TransportError> {
    let key = PrivateKeyDer::from_pem_slice(id.key.as_bytes()).map_err(tls_err)?;
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(roots(&id.ca)?, provider())
            .allow_unauthenticated()
            .build()
            .map_err(tls_err)?;
    // The chain carries the CA, so a joiner can check it against its pin.
    let mut chain = certs(&id.cert)?;
    chain.extend(certs(&id.ca)?);
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(tls_err)?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let slots = Arc::new(Semaphore::new(max_connections));
    let replay = Arc::new(Semaphore::new(1));
    // Once TLS has identified the peer, joiners may hold at most half the
    // slots. Leave the others for members' links and calls (#1742).
    let joiners = Arc::new(Semaphore::new((max_connections / 2).max(1)));
    // Wait before accept: even an incomplete handshake costs a descriptor.
    while let Ok(slot) = slots.clone().acquire_owned().await {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "cluster accept");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let handler = handler.clone();
        let joiners = joiners.clone();
        let replay = replay.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let tls = match tokio::time::timeout(CONNECT_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => {
                    tracing::debug!(%peer, error = %e, "cluster TLS handshake");
                    return;
                }
                Err(_) => return,
            };
            let from = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .and_then(|c| node_of(c));
            let _joiner = if from.is_none() {
                let Ok(permit) = joiners.try_acquire() else {
                    return;
                };
                Some(permit)
            } else {
                None
            };
            if let Err(e) = connection(tls, from, handler, replay).await {
                tracing::debug!(%peer, error = %e, "cluster connection");
            }
        });
    }
    Ok(())
}

async fn connection(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    from: Option<NodeId>,
    handler: Arc<dyn Handler>,
    replay: Arc<Semaphore>,
) -> Result<(), h2::Error> {
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(MAX_STREAMS);
    // Only members need large frames and receive windows. A join fits in
    // the default HTTP/2 window even before the peer reads our settings.
    if from.is_some() {
        builder
            .max_frame_size(1 << 20)
            .initial_window_size(8 << 20)
            .initial_connection_window_size(32 << 20);
    }
    let Ok(conn) = tokio::time::timeout(CONNECT_TIMEOUT, builder.handshake(tls)).await else {
        return Ok(());
    };
    let mut conn = conn?;
    loop {
        let req = match tokio::time::timeout(CONNECT_TIMEOUT, conn.accept()).await {
            Ok(Some(req)) => req,
            // No new stream need arrive while a /run call waits for its
            // turn or a large record is still on its way (ADR 0173).
            Err(_) if conn.has_streams() => continue,
            Ok(None) | Err(_) => return Ok(()),
        };
        let (req, mut respond) = req?;
        let handler = handler.clone();
        let slot = if from.is_some() && req.uri().path() == REPLAY {
            let Ok(slot) = replay.clone().try_acquire_owned() else {
                reply(respond, 429, Bytes::from_static(b"replay busy"));
                continue;
            };
            Some(slot)
        } else {
            None
        };
        tokio::spawn(async move {
            let work = request(req, from, handler);
            let (status, body) = if slot.is_some() {
                tokio::select! {
                    biased;
                    _ = std::future::poll_fn(|cx| respond.poll_reset(cx)) => return,
                    result = work => result,
                }
            } else {
                work.await
            };
            if slot.is_some() && !body.is_empty() {
                let transfer = replay_answer(respond, status, body);
                let _ = tokio::time::timeout(REQUEST_TIMEOUT, transfer).await;
            } else {
                reply(respond, status, body);
            }
        });
    }
}

async fn request(
    req: Request<h2::RecvStream>,
    from: Option<NodeId>,
    handler: Arc<dyn Handler>,
) -> (u16, Bytes) {
    let path = req.uri().path().to_owned();
    let post = req.method() == Method::POST;
    // Refused from the headers: a client without a certificate does not get
    // a body read on any other path (#1417).
    if from.is_none() && path != "/join" {
        return (
            401,
            Bytes::from_static(b"a member's certificate is required"),
        );
    }
    let body = req.into_body();
    let read = if path == "/join" {
        // A stream left open is not an idle connection. Bound the whole
        // upload as well as its size, without timing out the join itself.
        match tokio::time::timeout(REQUEST_TIMEOUT, read_body(body, JOIN_MAX_BODY)).await {
            Ok(read) => read,
            Err(_) => return (408, Bytes::from_static(b"join body timed out")),
        }
    } else if path == "/raft" && post {
        read_body(body, RAFT_MAX_BODY).await
    } else if path == REPLAY {
        if !post {
            return (405, Bytes::new());
        }
        match tokio::time::timeout(REQUEST_TIMEOUT, read_body(body, MAX_BODY)).await {
            Ok(read) => read,
            Err(_) => return (408, Bytes::from_static(b"replay body timed out")),
        }
    } else {
        read_body(body, MAX_BODY).await
    };
    let body = match read {
        Ok(b) => b,
        Err(TransportError::TooLarge(_)) => return (400, Bytes::from_static(BODY_TOO_LARGE)),
        Err(e) => return (400, Bytes::from(e.to_string())),
    };
    match (path.as_str(), from) {
        ("/raft", Some(from)) if post => match Frame::decode(body) {
            Ok(f) if f.version == FRAME_VERSION => {
                handler.raft(from, f.messages);
                (200, Bytes::new())
            }
            Ok(f) => (400, Bytes::from(format!("frame version {}", f.version))),
            Err(e) => (400, Bytes::from(e.to_string())),
        },
        _ => handler.call(from, path, body).await,
    }
}

async fn replay_answer(mut respond: h2::server::SendResponse<Bytes>, status: u16, mut body: Bytes) {
    let Ok(res) = Response::builder().status(status).body(()) else {
        return;
    };
    let Ok(mut stream) = respond.send_response(res, false) else {
        return;
    };
    while !body.is_empty() {
        stream.reserve_capacity(body.len());
        let Some(Ok(capacity)) = std::future::poll_fn(|cx| stream.poll_capacity(cx)).await else {
            return;
        };
        let chunk = body.split_to(capacity.min(body.len()));
        if stream.send_data(chunk, body.is_empty()).is_err() {
            return;
        }
    }
}

fn reply(mut respond: h2::server::SendResponse<Bytes>, status: u16, body: Bytes) {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let Ok(res) = Response::builder().status(status).body(()) else {
        return;
    };
    let Ok(mut stream) = respond.send_response(res, body.is_empty()) else {
        return;
    };
    if !body.is_empty() {
        let _ = stream.send_data(body, true);
    }
}

/// The largest answer to `path`. `/records/<shard>` answers a page of a
/// shard's log, which may be one record of MAX_RECORD, so it gets `/raft`'s
/// ceiling (#1516); every other answer stays at [`MAX_BODY`].
pub fn answer_limit(path: &str) -> usize {
    if path.starts_with("/records/") {
        RAFT_MAX_BODY
    } else {
        MAX_BODY
    }
}

async fn read_body(mut body: h2::RecvStream, limit: usize) -> Result<Bytes, TransportError> {
    let mut buf = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(io_err)?;
        let _ = body.flow_control().release_capacity(chunk.len());
        if buf.len() + chunk.len() > limit {
            return Err(TransportError::TooLarge(limit));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.freeze())
}

type Sender = h2::client::SendRequest<Bytes>;

/// A TCP connection to `addr` within `limit`. While no handshake has been
/// answered, another one starts from a new socket every second; the first to
/// finish decides. A retransmitted SYN keeps its source port, so a path that
/// drops every packet of one connection fails all of them: a NAT that maps
/// the connection onto a port that something on the way answers itself, for
/// one (#2125). A new socket gets another port.
pub async fn connect_tcp(addr: &str, limit: Duration) -> std::io::Result<TcpStream> {
    let addr = addr.to_owned();
    first_to_finish(limit, CONNECT_AGAIN, || TcpStream::connect(addr.clone())).await
}

/// Starts `attempt` now and again every `again` until one finishes, which
/// decides, or `limit` has passed (`TimedOut`). The others are dropped.
async fn first_to_finish<T, F>(
    limit: Duration,
    again: Duration,
    mut attempt: impl FnMut() -> F,
) -> std::io::Result<T>
where
    T: Send + 'static,
    F: Future<Output = std::io::Result<T>> + Send + 'static,
{
    let mut next = tokio::time::Instant::now();
    let deadline = next + limit;
    let mut attempts = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(done) = attempts.join_next() => {
                return done.unwrap_or_else(|e| Err(std::io::Error::other(e)));
            }
            () = tokio::time::sleep_until(next.min(deadline)) => {
                if next >= deadline {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                attempts.spawn(attempt());
                next += again;
            }
        }
    }
}

async fn connect(
    addr: &str,
    cfg: Arc<rustls::ClientConfig>,
) -> Result<(Sender, h2::PingPong), TransportError> {
    let tcp = connect_tcp(addr, CONNECT_TIMEOUT)
        .await
        .map_err(|e| io_err(format!("connecting to {addr}: {e}")))?;
    let _ = tcp.set_nodelay(true);
    let name = ServerName::try_from(SERVER_NAME).map_err(tls_err)?;
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, TlsConnector::from(cfg).connect(name, tcp))
        .await
        .map_err(|_| io_err(format!("TLS with {addr} timed out")))?
        .map_err(|e| tls_err(format!("{addr}: {e}")))?;
    let (send, mut conn) = h2::client::Builder::new()
        .max_concurrent_streams(MAX_STREAMS)
        .max_frame_size(1 << 20)
        .initial_window_size(8 << 20)
        .initial_connection_window_size(32 << 20)
        .handshake(tls)
        .await
        .map_err(io_err)?;
    let pings = conn
        .ping_pong()
        .ok_or_else(|| io_err("a new connection without its pings"))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "cluster client connection");
        }
    });
    Ok((send, pings))
}

/// `wait`: how long the answer may take; `None` for as long as it takes.
async fn post(
    send: &mut Sender,
    path: &str,
    body: Bytes,
    wait: Option<Duration>,
) -> Result<(u16, Bytes), TransportError> {
    let mut ready = send.clone().ready().await.map_err(io_err)?;
    let answer = exchange(&mut ready, path, body);
    let res = match wait {
        Some(wait) => tokio::time::timeout(wait, answer)
            .await
            .map_err(|_| io_err("request timed out"))??,
        None => answer.await?,
    };
    *send = ready;
    Ok(res)
}

struct CancelOnDrop(Option<h2::SendStream<Bytes>>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(stream) = &mut self.0 {
            stream.send_reset(h2::Reason::CANCEL);
        }
    }
}

async fn exchange(
    ready: &mut Sender,
    path: &str,
    body: Bytes,
) -> Result<(u16, Bytes), TransportError> {
    if path == REPLAY && body.len() > MAX_BODY {
        return Err(TransportError::TooLarge(MAX_BODY));
    }
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{SERVER_NAME}{path}"))
        .body(())
        .map_err(io_err)?;
    let (res, mut stream) = ready
        .send_request(req, false)
        .map_err(|e| TransportError::Connect(e.to_string()))?;
    stream.send_data(body, true).map_err(io_err)?;
    let mut pending = CancelOnDrop(Some(stream));
    let res = res.await.map_err(io_err)?;
    let status = res.status().as_u16();
    let body = read_body(res.into_body(), answer_limit(path)).await?;
    pending.0 = None;
    Ok((status, body))
}

/// A connection to the member at `addr`, and no request: its TLS and HTTP/2
/// handshakes succeed (`kronik cluster join --dry-run`).
pub async fn handshake(addr: &str, cfg: Arc<rustls::ClientConfig>) -> Result<(), TransportError> {
    connect(addr, cfg)
        .await
        .map(drop)
        .map_err(|e| TransportError::Connect(e.to_string()))
}

/// One request to the member at `addr`, on a connection of its own.
pub async fn call(
    addr: &str,
    cfg: Arc<rustls::ClientConfig>,
    path: &str,
    body: Bytes,
) -> Result<(u16, Bytes), TransportError> {
    call_within(addr, cfg, path, body, Some(REQUEST_TIMEOUT)).await
}

/// [`call`], waiting up to `wait` for the answer, or with `None` for as
/// long as the member works on it. Then, in place of an answer timeout, the
/// connection is pinged every [`PING_EVERY`], and a ping without its answer
/// within that long fails the call: a connection dropped without a word (a
/// lost conntrack entry, say) is given up within 10 s, as the answer timeout
/// did, while a long answer on a live one is waited for (ADR 0173).
pub async fn call_within(
    addr: &str,
    cfg: Arc<rustls::ClientConfig>,
    path: &str,
    body: Bytes,
    wait: Option<Duration>,
) -> Result<(u16, Bytes), TransportError> {
    let (mut send, mut pings) = connect(addr, cfg)
        .await
        .map_err(|e| TransportError::Connect(e.to_string()))?;
    if wait.is_some() {
        return post(&mut send, path, body, wait).await;
    }
    let dead = async {
        loop {
            tokio::time::sleep(PING_EVERY).await;
            match tokio::time::timeout(PING_EVERY, pings.ping(h2::Ping::opaque())).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return io_err(format!("{addr}: {e}")),
                Err(_) => return io_err(format!("{addr} stopped answering pings")),
            }
        }
    };
    tokio::select! {
        biased;
        answer = post(&mut send, path, body, None) => answer,
        e = dead => Err(e),
    }
}

/// One authenticated connection for concurrent forwards to a member, or
/// a private one for all chunks of a transfer. Connects on first use.
pub struct Channel {
    addr: String,
    cfg: Arc<rustls::ClientConfig>,
    slots: Semaphore,
    current: tokio::sync::Mutex<Option<Arc<Session>>>,
}

struct Session {
    send: Sender,
    failed: AtomicBool,
}

impl Channel {
    pub fn new(addr: String, cfg: Arc<rustls::ClientConfig>) -> Arc<Self> {
        Arc::new(Self {
            addr,
            cfg,
            slots: Semaphore::new(MAX_STREAMS as usize),
            current: tokio::sync::Mutex::default(),
        })
    }

    async fn ready(&self) -> Result<(Arc<Session>, Sender), TransportError> {
        let mut current = self.current.lock().await;
        if let Some(session) = current.as_ref()
            && !session.failed.load(Ordering::Relaxed)
            && let Ok(ready) = session.send.clone().ready().await
        {
            return Ok((session.clone(), ready));
        }
        *current = None;
        let (send, _) = connect(&self.addr, self.cfg.clone()).await?;
        let ready = send.clone().ready().await.map_err(io_err)?;
        let session = Arc::new(Session {
            send,
            failed: AtomicBool::new(false),
        });
        *current = Some(session.clone());
        Ok((session, ready))
    }

    /// The deadline covers admission, connection setup and the answer.
    /// Only a closed connection detected before dispatch is replaced.
    pub async fn call(
        &self,
        path: &str,
        body: Bytes,
        wait: Duration,
    ) -> Result<(u16, Bytes), TransportError> {
        let deadline = tokio::time::Instant::now() + wait;
        let admit = async {
            let slot = self.slots.acquire().await.map_err(io_err)?;
            let (session, ready) = self.ready().await?;
            Ok::<_, TransportError>((slot, session, ready))
        };
        let (_slot, session, mut ready) = match tokio::time::timeout_at(deadline, admit).await {
            Ok(Ok(stream)) if tokio::time::Instant::now() < deadline => stream,
            Ok(Err(e)) => return Err(TransportError::Connect(e.to_string())),
            _ => {
                return Err(TransportError::Connect(
                    "request timed out before dispatch".into(),
                ));
            }
        };
        let answer = tokio::time::timeout_at(deadline, exchange(&mut ready, path, body))
            .await
            .unwrap_or_else(|_| Err(io_err("request timed out")));
        if matches!(
            answer,
            Err(TransportError::Io(_) | TransportError::Connect(_))
        ) {
            session.failed.store(true, Ordering::Relaxed);
        }
        answer
    }
}

/// Raft messages to other members: a queue and a connection per member.
pub struct Links {
    cfg: Arc<rustls::ClientConfig>,
    links: Mutex<HashMap<NodeId, Link>>,
}

struct Link {
    peer: Arc<Mutex<Arc<Channel>>>,
    queue: Arc<Queue>,
    /// Wakes the link's task for a queued message; the task ends when this
    /// goes.
    bell: mpsc::Sender<()>,
}

/// A member's messages that wait for its link, which takes them a frame at
/// a time.
#[derive(Default)]
struct Queue {
    waiting: Mutex<Waiting>,
    /// A frame was answered or dropped.
    done: Notify,
}

#[derive(Default)]
struct Waiting {
    messages: VecDeque<WireMessage>,
    /// The frames taken so far, numbered from 1.
    taken: u64,
    /// The number of the last frame that was answered or dropped.
    done: u64,
    /// The entries of the appends in the frame on its way ([`entries_of`]).
    sending: Vec<(GroupId, Index, Index)>,
}

/// Kind 9 is a `TimeoutNow`. It goes in a frame of its own, and waits on the
/// link, where its leader can withdraw it, while another frame is on its way:
/// a frame of other messages' bytes does not carry it past the transfer it
/// is for (#1416).
fn is_timeout_now(m: &WireMessage) -> bool {
    m.kind == 9
}

/// The group, first and last entry of an append with entries.
fn entries_of(m: &WireMessage) -> Option<(GroupId, Index, Index)> {
    // Kind 5 is an append, of the entries after `index`.
    (m.kind == 5 && !m.terms.is_empty())
        .then(|| (m.group, m.index + 1, m.index + m.terms.len() as u64))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Links {
    pub fn new(cfg: Arc<rustls::ClientConfig>) -> Arc<Links> {
        Arc::new(Links {
            cfg,
            links: Mutex::new(HashMap::new()),
        })
    }

    pub fn client_config(&self) -> Arc<rustls::ClientConfig> {
        self.cfg.clone()
    }

    /// Where member `id` listens; a new address applies to its next
    /// connection.
    pub fn set_address(&self, id: NodeId, addr: String) {
        let mut links = lock(&self.links);
        if let Some(l) = links.get(&id) {
            let mut peer = lock(&l.peer);
            if peer.addr != addr {
                *peer = Channel::new(addr, self.cfg.clone());
            }
            return;
        }
        let (bell, rung) = mpsc::channel(1);
        let peer = Arc::new(Mutex::new(Channel::new(addr, self.cfg.clone())));
        let queue = Arc::new(Queue::default());
        tokio::spawn(run_link(id, peer.clone(), queue.clone(), rung));
        links.insert(id, Link { peer, queue, bell });
    }

    pub fn address(&self, id: NodeId) -> Option<String> {
        let links = lock(&self.links);
        links.get(&id).map(|l| lock(&l.peer).addr.clone())
    }

    /// The forwarding channel for this exact member and advertised address.
    pub fn forwards(&self, id: NodeId, addr: &str) -> Option<Arc<Channel>> {
        let links = lock(&self.links);
        let peer = lock(&links.get(&id)?.peer);
        (peer.addr == addr).then(|| peer.clone())
    }

    /// Queues `msg` for member `to`; dropped if its address is unknown or
    /// its queue is full (Raft resends).
    pub fn send(&self, to: NodeId, msg: WireMessage) {
        let links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = links.get(&to) {
            let mut waiting = lock(&l.queue.waiting);
            if waiting.messages.len() < QUEUE {
                waiting.messages.push_back(msg);
                let _ = l.bell.try_send(());
            }
        }
    }

    /// [`Outbox::withdraw_timeout_now`](crate::group::Outbox::withdraw_timeout_now)
    /// over every member's link: drops the waiting `TimeoutNow` of `group`.
    pub fn withdraw_timeout_now(&self, group: GroupId) {
        let links = lock(&self.links);
        for l in links.values() {
            lock(&l.queue.waiting)
                .messages
                .retain(|m| m.group != group || !is_timeout_now(m));
        }
    }

    /// [`Outbox::recall`](crate::group::Outbox::recall) over every member's
    /// link: drops the waiting appends of `group` with an entry in
    /// `first ..= last`, and resolves once a frame on its way with such an
    /// append has been answered or dropped.
    pub fn recall(&self, group: GroupId, first: Index, last: Index) -> BoxFuture<'static, ()> {
        let hit = |e: Option<(GroupId, Index, Index)>| {
            e.is_some_and(|(g, from, to)| g == group && from <= last && to >= first)
        };
        let links = lock(&self.links);
        let mut taken = Vec::new();
        for l in links.values() {
            let mut waiting = lock(&l.queue.waiting);
            waiting.messages.retain(|m| !hit(entries_of(m)));
            if waiting.sending.iter().any(|e| hit(Some(*e))) {
                taken.push((l.queue.clone(), waiting.taken));
            }
        }
        Box::pin(async move {
            for (queue, frame) in taken {
                loop {
                    let done = queue.done.notified();
                    if lock(&queue.waiting).done >= frame {
                        break;
                    }
                    done.await;
                }
            }
        })
    }
}

/// Encoded length of a frame whose messages have these encoded lengths.
/// Field numbers 1 and 2 are one-byte tags; a test locks this to prost.
fn raft_frame_len(message_lens: impl IntoIterator<Item = usize>) -> usize {
    let mut n = 1 + varint_len(u64::from(FRAME_VERSION));
    for len in message_lens {
        n += 1 + varint_len(len as u64) + len;
    }
    n
}

fn varint_len(mut n: u64) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

/// Messages for one frame. `first` always goes, even when it alone is over
/// `limit`: a refusal of that one message must not drop what was queued
/// behind it. Further messages stop at [`MAX_FRAME_MESSAGES`] or at `limit`
/// encoded bytes. A `TimeoutNow` goes alone ([`is_timeout_now`]).
fn take_frame(
    first: WireMessage,
    mut next: impl FnMut() -> Option<WireMessage>,
    limit: usize,
) -> (Vec<WireMessage>, Option<WireMessage>) {
    if is_timeout_now(&first) {
        return (vec![first], None);
    }
    let mut messages = vec![first];
    let mut len = raft_frame_len(messages.iter().map(|m| m.encoded_len()));
    while messages.len() < MAX_FRAME_MESSAGES {
        let Some(msg) = next() else {
            break;
        };
        if is_timeout_now(&msg) {
            return (messages, Some(msg));
        }
        let add = 1 + varint_len(msg.encoded_len() as u64) + msg.encoded_len();
        if len + add > limit {
            return (messages, Some(msg));
        }
        len += add;
        messages.push(msg);
    }
    (messages, None)
}

/// Marks its frame answered or dropped when it goes.
struct Taken<'a>(&'a Queue, u64);

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        let mut waiting = lock(&self.0.waiting);
        waiting.done = self.1;
        waiting.sending.clear();
        drop(waiting);
        self.0.done.notify_waiters();
    }
}

async fn run_link(
    id: NodeId,
    peer: Arc<Mutex<Arc<Channel>>>,
    queue: Arc<Queue>,
    mut rung: mpsc::Receiver<()>,
) {
    let mut conn: Option<Sender> = None;
    let mut backoff = Duration::from_millis(50);
    loop {
        let next = {
            let mut waiting = lock(&queue.waiting);
            match waiting.messages.pop_front() {
                Some(first) => {
                    // A count-only batch can exceed what the receiver
                    // accepts, and the refusal drops every group's
                    // heartbeats in that frame (#1173).
                    let (messages, rest) =
                        take_frame(first, || waiting.messages.pop_front(), RAFT_MAX_BODY);
                    // It starts the next frame, and can be recalled until then.
                    if let Some(m) = rest {
                        waiting.messages.push_front(m);
                    }
                    waiting.taken += 1;
                    waiting.sending = messages.iter().filter_map(entries_of).collect();
                    Some((messages, waiting.taken))
                }
                None => None,
            }
        };
        let Some((messages, frame)) = next else {
            if rung.recv().await.is_none() {
                return;
            }
            continue;
        };
        let _taken = Taken(&queue, frame);
        // The listener may have closed this link while the queue was
        // empty. Reconnect before posting the first frame after an idle
        // period; never retry a frame that was already sent.
        if let Some(send) = conn.take() {
            conn = send.ready().await.ok();
        }
        if conn.is_none() {
            let target = lock(&peer).clone();
            match connect(&target.addr, target.cfg.clone()).await {
                Ok((c, _)) => {
                    conn = Some(c);
                    backoff = Duration::from_millis(50);
                }
                Err(e) => {
                    tracing::debug!(member = id, error = %e, "cluster link");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(1));
                    continue;
                }
            }
        }
        let Some(send) = conn.as_mut() else {
            continue;
        };
        let body = Frame {
            version: FRAME_VERSION,
            messages,
        }
        .encode_to_vec();
        match post(send, "/raft", Bytes::from(body), Some(REQUEST_TIMEOUT)).await {
            Ok((200, _)) => {}
            Ok((status, body)) => {
                tracing::warn!(member = id, status, body = %String::from_utf8_lossy(&body), "cluster link refused a frame");
            }
            Err(e) => {
                tracing::debug!(member = id, error = %e, "cluster link");
                conn = None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
