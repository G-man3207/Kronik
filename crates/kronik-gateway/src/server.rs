//! Binds the gateway to hyper on a TCP listener: HTTP/1.1, plain or over
//! TLS ([`crate::tls`]).
//
// The hyper server runs on tokio directly (ADR 0004 §3).
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
pub use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::server::graceful::Watcher;
use kronik_core::sync::lock;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::body::{RequestBody, ResponseBody};
use crate::tls::ACME_TLS_ALPN;
use crate::{Answer, Gateway, HttpRequest, HttpResponse, IpNet, RequestKind};
use kronik_core::env::{BodySource, BoxFuture};

/// How long a client may take to send a request head; a body held in
/// memory has [`crate::BODY_TIMEOUT`]. A cluster follower's gateway uses it
/// too (#1542).
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
use crate::BODY_TIMEOUT;

fn error(status: u16, code: kronik_core::error::ErrorCode, message: String) -> HttpResponse {
    let e = kronik_core::error::ApiError::new(code, message);
    HttpResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: e.to_json().to_string().into_bytes(),
    }
}

/// A request's head, its body still to read.
fn head_of(parts: &hyper::http::request::Parts, peer: std::net::IpAddr) -> HttpRequest {
    HttpRequest {
        method: parts.method.as_str().to_owned(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().unwrap_or("").to_owned(),
        headers: parts
            .headers
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body: Vec::new(),
        peer: Some(peer),
    }
}

/// hyper's request body as a [`BodySource`] (M25 §6.1): its data frames as
/// they arrive; trailers are ignored.
pub struct IncomingSource(pub Incoming);

impl BodySource for IncomingSource {
    fn next(&mut self) -> BoxFuture<'_, std::io::Result<Option<Bytes>>> {
        Box::pin(async move {
            loop {
                match self.0.frame().await {
                    None => return Ok(None),
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data()
                            && !data.is_empty()
                        {
                            return Ok(Some(data));
                        }
                    }
                    Some(Err(e)) => return Err(std::io::Error::other(e)),
                }
            }
        })
    }
}

/// A connection path's request with its body read into memory, up to
/// `max_body` (an upgrade or an SSE GET has none).
async fn collect_request(
    mut head: HttpRequest,
    body: Incoming,
    max_body: usize,
) -> Result<HttpRequest, HttpResponse> {
    head.body =
        match tokio::time::timeout(BODY_TIMEOUT, Limited::new(body, max_body).collect()).await {
            Ok(Ok(b)) => b.to_bytes().to_vec(),
            Ok(Err(_)) => {
                return Err(error(
                    413,
                    kronik_core::error::ErrorCode::PayloadTooLarge,
                    format!("the request body exceeds {max_body} bytes"),
                ));
            }
            Err(_) => {
                return Err(error(
                    400,
                    kronik_core::error::ErrorCode::BadRequest,
                    format!(
                        "the request body did not arrive within {} s",
                        BODY_TIMEOUT.as_secs()
                    ),
                ));
            }
        };
    Ok(head)
}

/// The one body type of every gateway response: inline bytes, a blob read
/// from the store a frame at a time (M25), or an SSE stream's chunks (M24).
/// The client's disconnect drops it, which ends an SSE stream's driver and
/// a blob's streaming lease. A blob frame that fails its check is an error,
/// which ends the response early.
impl hyper::body::Body for ResponseBody {
    type Data = Bytes;
    type Error = kronik_blob::BlobError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, kronik_blob::BlobError>>> {
        match self.get_mut() {
            ResponseBody::Blob(blob) => blob
                .poll_frame(cx)
                .map(|frame| frame.map(|f| f.map(hyper::body::Frame::data))),
            ResponseBody::Inline(bytes) => {
                if bytes.is_empty() {
                    return Poll::Ready(None);
                }
                let data = Bytes::from(std::mem::take(bytes));
                Poll::Ready(Some(Ok(hyper::body::Frame::data(data))))
            }
            ResponseBody::Events(chunks) => chunks
                .poll_recv(cx)
                .map(|chunk| chunk.map(|c| Ok(hyper::body::Frame::data(c)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            ResponseBody::Inline(bytes) => bytes.is_empty(),
            ResponseBody::Blob(blob) => blob.remaining() == 0,
            ResponseBody::Events(_) => false,
        }
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self {
            ResponseBody::Inline(bytes) => hyper::body::SizeHint::with_exact(bytes.len() as u64),
            ResponseBody::Blob(blob) => hyper::body::SizeHint::with_exact(blob.remaining()),
            ResponseBody::Events(_) => hyper::body::SizeHint::default(),
        }
    }
}

fn with_body(
    status: u16,
    headers: &[(String, String)],
    body: ResponseBody,
) -> hyper::Response<ResponseBody> {
    let mut b = hyper::Response::builder().status(status);
    for (n, v) in headers {
        b = b.header(n, v);
    }
    b.body(body).unwrap_or_else(|e| {
        let error = crate::error(&kronik_core::error::ApiError::new(
            kronik_core::error::ErrorCode::Internal,
            format!("invalid response from the actor: {e}"),
        ));
        let mut resp = hyper::Response::new(ResponseBody::Inline(error.body));
        *resp.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
        resp.headers_mut().insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/json"),
        );
        resp
    })
}

/// A request on the connection path (M24 §5.3, §5.4): the open is admitted
/// and answered. An accepted SSE stream's body is driven by a task that
/// streams its queued frames (`connections::sse`). An accepted WebSocket's
/// upgrade runs on a task that drives the connection, and one that does
/// not complete in [`crate::connections::UPGRADE_TIMEOUT`] is abandoned.
async fn open_connection(
    gw: &Arc<Gateway>,
    req: HttpRequest,
    kind: RequestKind,
    upgrade: Option<hyper::upgrade::OnUpgrade>,
    slot: &SlotHandle,
) -> Answer {
    let answer = gw.respond_open(req).await;
    let mut response = answer.response;
    let Some(conn) = answer.connection else {
        return response;
    };
    if kind == RequestKind::Sse {
        let hub = gw.node.hub().clone();
        // One chunk in flight: the driver learns when hyper took the last.
        let (chunks, body) = tokio::sync::mpsc::channel(1);
        tokio::spawn(crate::connections::sse::drive(hub, conn, chunks));
        // The stream counts in [connections] from now on, not against the
        // [gateway] HTTP connections (review M2); the TCP connection ends
        // with it, so no later request runs without a slot.
        slot.release();
        response.headers.push(("connection".into(), "close".into()));
        response.body = ResponseBody::Events(body);
        return response;
    }
    let Some(upgrade) = upgrade else {
        gw.node.hub().abandon(&conn);
        return response;
    };
    let hub = gw.node.hub().clone();
    let cfg = hub.config().clone();
    let owner_limit = gw.message_bytes_for_connection(&conn);
    let limits = crate::connections::Limits {
        max_message: cfg.max_frame_bytes.min(owner_limit).max(1),
        outbound_queue_bytes: cfg.outbound_queue_bytes,
        ping_interval: cfg.ping_interval,
        ping_timeout: cfg.ping_timeout,
        close_timeout: cfg.close_timeout,
    };
    tokio::spawn(async move {
        match tokio::time::timeout(crate::connections::UPGRADE_TIMEOUT, upgrade).await {
            Ok(Ok(upgraded)) => crate::connections::drive(hub, conn, upgraded, limits).await,
            _ => {
                tracing::debug!(connection = %conn, "the upgrade did not complete; abandoned");
                hub.abandon(&conn);
            }
        }
    });
    response
}

/// A client connection whose writes may stall at most `limit`: a client
/// that takes no bytes for that long is gone, and the write fails, which
/// ends whatever writes to it (a response, an SSE stream, a WebSocket) and
/// frees its socket (M24 review S1, S2). Any progress restarts the clock.
struct StallGuard<I> {
    inner: I,
    limit: Duration,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<I> StallGuard<I> {
    fn new(inner: I, limit: Duration) -> StallGuard<I> {
        StallGuard {
            inner,
            limit,
            stalled: None,
        }
    }

    /// A write is pending: an error once it has been pending for `limit`.
    fn stall(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Error> {
        let limit = self.limit;
        let sleep = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        sleep.as_mut().poll(cx).map(|()| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the client took no bytes for too long",
            )
        })
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for StallGuard<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for StallGuard<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(r) => {
                this.stalled = None;
                Poll::Ready(r)
            }
            Poll::Pending => this.stall(cx).map(Err),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(r) => {
                this.stalled = None;
                Poll::Ready(r)
            }
            Poll::Pending => this.stall(cx).map(Err),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(r) => {
                this.stalled = None;
                Poll::Ready(r)
            }
            Poll::Pending => this.stall(cx).map(Err),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Ready(r) => {
                this.stalled = None;
                Poll::Ready(r)
            }
            Poll::Pending => this.stall(cx).map(Err),
        }
    }
}

/// The `[gateway]` connection slot of one TCP connection, which an SSE
/// stream gives back when it starts (M24, review M2).
#[derive(Clone)]
struct SlotHandle(Arc<std::sync::Mutex<Option<Slot>>>);

impl SlotHandle {
    fn new(slot: Slot) -> SlotHandle {
        SlotHandle(Arc::new(std::sync::Mutex::new(Some(slot))))
    }

    fn release(&self) {
        drop(lock(&self.0).take());
    }

    /// A connection whose first request is a verified member hop is not
    /// its address's share (ADR 0183): that count is given back.
    fn classify(&self, member: bool) {
        let mut guard = lock(&self.0);
        let Some(slot) = guard.as_mut() else {
            return;
        };
        if std::mem::take(&mut slot.first) && member {
            slot.uncount();
        }
    }
}

/// Handles a request locally. A verified member hop gives back its
/// address's count; a live SSE stream gives back the whole gateway slot.
async fn respond(
    gw: Arc<Gateway>,
    peer: IpAddr,
    slot: SlotHandle,
    mut req: hyper::Request<Incoming>,
) -> Result<hyper::Response<ResponseBody>, Infallible> {
    let started = std::time::Instant::now();
    // Taken before the request is consumed; only an upgrade uses it.
    let upgrade = req
        .headers()
        .contains_key(hyper::header::UPGRADE)
        .then(|| hyper::upgrade::on(&mut req));
    let (parts, body) = req.into_parts();
    let head = head_of(&parts, peer);
    slot.classify(gw.member_client(&head).is_some());
    let answer = match gw.classify(&head) {
        // The body phase reads the body as it arrives (M25 §6.2).
        RequestKind::Http => {
            let body = RequestBody::Stream(Box::new(IncomingSource(body)));
            gw.respond(head, body).await
        }
        kind => match collect_request(head, body, gw.cfg.max_body).await {
            Ok(r) => open_connection(&gw, r, kind, upgrade, &slot).await,
            Err(resp) => resp.into(),
        },
    };
    let resp = with_body(answer.status, &answer.headers, answer.body);
    let code = resp.status();
    let status = code.as_str();
    kronik_metrics::inc("kronik_gateway_requests_total", &[("status", status)]);
    kronik_metrics::observe(
        "kronik_gateway_request_duration_seconds",
        &[("status", status)],
        started.elapsed(),
    );
    Ok(resp)
}

/// Both the local gateway and a forwarding follower use the same head
/// deadline and write-stall guard. Only the local service takes upgrades.
async fn serve_connection<I, S, B>(io: I, svc: S, ping_timeout: Duration, shutdown: Option<Watcher>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: hyper::service::HttpService<Incoming, ResBody = B>,
    B: hyper::body::Body + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let io = StallGuard::new(io, ping_timeout);
    let mut builder = http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    let connection = builder.serve_connection(TokioIo::new(io), svc);
    let result = match shutdown {
        Some(watcher) => watcher.watch(connection).await,
        None => connection.with_upgrades().await,
    };
    if let Err(e) = result {
        tracing::debug!(error = %e, "gateway connection ended");
    }
}

/// How many connections over their client's share are answered 503 at
/// once, and how long each answer may take; more are closed unanswered.
const REFUSALS: usize = 64;
const REFUSAL_TIME: Duration = Duration::from_secs(2);

/// The open connections: at most `total`, and a quarter of them (at least
/// four) from one client address, so that one client cannot hold them all.
/// Trusted proxies (`gateway.trusted_proxies`) have no share of their own.
struct Slots {
    total: Arc<Semaphore>,
    per_client: usize,
    clients: std::sync::Mutex<HashMap<IpAddr, usize>>,
    refusals: Arc<Semaphore>,
}

impl Slots {
    fn new(total: usize) -> Arc<Slots> {
        Arc::new(Slots {
            total: Arc::new(Semaphore::new(total)),
            per_client: (total / 4).max(4),
            clients: std::sync::Mutex::new(HashMap::new()),
            refusals: Arc::new(Semaphore::new(REFUSALS)),
        })
    }

    /// A slot for a connection from `client`, unless it is no trusted proxy
    /// and has its share open.
    fn take(
        self: &Arc<Self>,
        client: IpAddr,
        trusted: bool,
        total: OwnedSemaphorePermit,
    ) -> Option<Slot> {
        let counted = if trusted {
            None
        } else {
            let mut clients = lock(&self.clients);
            let open = clients.entry(client).or_insert(0);
            if *open >= self.per_client {
                return None;
            }
            *open += 1;
            Some(client)
        };
        Some(Slot {
            _total: total,
            slots: self.clone(),
            client: counted,
            first: true,
        })
    }
}

/// A connection's slot, given back when the connection ends.
struct Slot {
    _total: OwnedSemaphorePermit,
    slots: Arc<Slots>,
    /// The client whose share it counts against; none for a trusted proxy
    /// or a verified member hop.
    client: Option<IpAddr>,
    /// No request has been read yet: the first may be a member hop.
    first: bool,
}

impl Slot {
    /// Gives back the client's count, once.
    fn uncount(&mut self) {
        let Some(client) = self.client.take() else {
            return;
        };
        let mut clients = lock(&self.slots.clients);
        if let Some(open) = clients.get_mut(&client) {
            *open = open.saturating_sub(1);
            if *open == 0 {
                clients.remove(&client);
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.uncount();
    }
}

/// A new connection: with its slot, or over its client's share and to be
/// answered 503 (holding one of the [`REFUSALS`] permits).
enum Accepted {
    Served(TcpStream, SocketAddr, Slot),
    Refused(TcpStream, SocketAddr, OwnedSemaphorePermit),
}

/// Every peer that is no trusted proxy is counted against its share here,
/// before its TLS handshake or request head: a member hop is given its count
/// back on its first request (#1491).
async fn accept(listener: &TcpListener, slots: &Arc<Slots>, trusted: &[IpNet]) -> Accepted {
    let mut failures = 0;
    loop {
        // The semaphore is never closed, so this waits for a free slot.
        let Ok(total) = slots.total.clone().acquire_owned().await else {
            continue;
        };
        match listener.accept().await {
            Ok((stream, peer)) => {
                let proxy = trusted.iter().any(|net| net.contains(peer.ip()));
                if let Some(slot) = slots.take(peer.ip(), proxy, total) {
                    return Accepted::Served(stream, peer, slot);
                }
                match slots.refusals.clone().try_acquire_owned() {
                    Ok(permit) => return Accepted::Refused(stream, peer, permit),
                    Err(_) => {
                        tracing::debug!(%peer, "too many connections from this client; closed")
                    }
                }
            }
            Err(e) => {
                kronik_core::http::pause_after_accept_error(&mut failures, &e, "gateway").await
            }
        }
    }
}

/// Answers a connection over its client's share with 503 and `connection:
/// close`, so that a proxy in front can say so too. What the client sends
/// meanwhile is read, so that closing is no reset that loses the answer.
async fn refuse<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let body = share_exceeded();
    let response = format!(
        "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\nretry-after: 1\r\n\r\n{body}",
        body.len()
    );
    let answer = async {
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await?;
        let mut sink = [0u8; 1024];
        while stream.read(&mut sink).await? > 0 {}
        Ok::<_, std::io::Error>(())
    };
    if let Err(e) = tokio::time::timeout(REFUSAL_TIME, answer).await {
        tracing::debug!(error = %e, "a refused connection stayed open; closed");
    }
}

fn share_exceeded() -> String {
    kronik_core::error::ApiError::new(
        kronik_core::error::ErrorCode::Unavailable,
        "too many connections from this address; try again shortly",
    )
    .to_json()
    .to_string()
}

/// Serves until the task is dropped, with at most `max_connections` open,
/// over TLS with `tls` when given (from [`crate::tls::start`]). Each
/// connection is a task. A TLS-ALPN-01 validation by an ACME CA ends after
/// the handshake.
pub async fn serve(
    listener: TcpListener,
    gateway: Arc<Gateway>,
    tls: Option<Arc<rustls::ServerConfig>>,
    max_connections: usize,
) -> std::io::Result<()> {
    serve_with(
        listener,
        tls,
        max_connections,
        &gateway.cfg.trusted_proxies,
        gateway.node.hub().config().ping_timeout,
        None,
        |peer, slot| {
            let gw = gateway.clone();
            let peer = peer.ip();
            let slot = SlotHandle::new(slot);
            service_fn(move |req| respond(gw.clone(), peer, slot.clone(), req))
        },
    )
    .await
}

/// Serves a cluster follower's plain HTTP listener. The client holds its
/// slot for the whole connection; only the leader can verify a member hop
/// or hand a connection over to the live connection hub.
pub async fn serve_forwarder<F, Fut>(
    listener: TcpListener,
    max_connections: usize,
    trusted_proxies: &[IpNet],
    ping_timeout: Duration,
    shutdown: &GracefulShutdown,
    forward: F,
) -> std::io::Result<()>
where
    F: Fn(hyper::Request<Incoming>, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = hyper::Response<http_body_util::Full<Bytes>>> + Send,
{
    serve_with(
        listener,
        None,
        max_connections,
        trusted_proxies,
        ping_timeout,
        Some(shutdown),
        |peer, slot| {
            let forward = forward.clone();
            service_fn(move |req| {
                // Keep the slot in the service, even between requests.
                let _slot = &slot;
                let response = forward(req, peer);
                async move { Ok::<_, Infallible>(response.await) }
            })
        },
    )
    .await
}

/// One admission path, before any TLS handshake or request head. Each
/// service holds its connection's slot until it ends or releases it.
async fn serve_with<S, B>(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    max_connections: usize,
    trusted_proxies: &[IpNet],
    ping_timeout: Duration,
    shutdown: Option<&GracefulShutdown>,
    service: impl Fn(SocketAddr, Slot) -> S,
) -> std::io::Result<()>
where
    S: hyper::service::HttpService<Incoming, ResBody = B> + Send + 'static,
    S::Future: Send,
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    let slots = Slots::new(max_connections);
    loop {
        match accept(&listener, &slots, trusted_proxies).await {
            Accepted::Served(stream, peer, slot) => {
                let svc = service(peer, slot);
                let Some(acceptor) = acceptor.clone() else {
                    let watcher = shutdown.map(GracefulShutdown::watcher);
                    tokio::spawn(serve_connection(stream, svc, ping_timeout, watcher));
                    continue;
                };
                tokio::spawn(async move {
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls)) => {
                            if tls.get_ref().1.alpn_protocol() != Some(ACME_TLS_ALPN) {
                                serve_connection(tls, svc, ping_timeout, None).await;
                            }
                        }
                        Ok(Err(e)) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
                        Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
                    }
                });
            }
            Accepted::Refused(stream, peer, permit) => {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    match acceptor {
                        None => refuse(stream).await,
                        Some(acceptor) => {
                            match tokio::time::timeout(REFUSAL_TIME, acceptor.accept(stream)).await
                            {
                                Ok(Ok(tls)) => refuse(tls).await,
                                _ => tracing::debug!(
                                    %peer,
                                    "no TLS handshake from a refused connection"
                                ),
                            }
                        }
                    }
                    drop(permit);
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A peer that takes no bytes: once the buffer is full, a write fails
    /// after the stall limit instead of waiting for ever; a peer that
    /// reads keeps the connection alive.
    #[tokio::test]
    async fn a_write_that_stalls_past_the_limit_fails() {
        let (a, _peer) = tokio::io::duplex(64);
        let mut stalled = StallGuard::new(a, Duration::from_millis(200));
        let started = std::time::Instant::now();
        let err = stalled.write_all(&[7; 4096]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(200));
        // Progress restarts the clock: a slow reader is not a stall.
        let (a, mut b2) = tokio::io::duplex(64);
        let mut guarded = StallGuard::new(a, Duration::from_millis(200));
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            let mut buf = [0u8; 16];
            while got.len() < 4096 {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let n = b2.read(&mut buf).await.unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            got.len()
        });
        guarded.write_all(&[7; 4096]).await.unwrap();
        assert_eq!(reader.await.unwrap(), 4096);
    }

    #[test]
    fn a_response_hyper_refuses_is_answered_with_the_stable_internal_error() {
        let resp = with_body(
            200,
            &[("bad name".into(), "v".into())],
            ResponseBody::Inline(b"the actor's body".to_vec()),
        );
        assert_eq!(resp.status(), 500);
        assert_eq!(resp.headers()["content-type"], "application/json");
        let ResponseBody::Inline(body) = resp.into_body() else {
            panic!("the error body is not inline");
        };
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"error": {
                "code": "INTERNAL",
                "message": "the request failed inside Kronik; its log has the details",
                "hint": "This is a bug in Kronik; please report it with the daemon log.",
                "docs": "kronik explain INTERNAL",
            }})
        );
    }
}
