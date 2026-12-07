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
use kronik_core::sync::lock;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use std::future::Future as _;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::body::{RequestBody, ResponseBody};
use crate::tls::ACME_TLS_ALPN;
use crate::{Gateway, HttpRequest, HttpResponse, IpNet, RequestKind};
use kronik_core::env::{BodySource, BoxFuture};

/// How long a client may take to send a request head; a body held in
/// memory has [`crate::BODY_TIMEOUT`].
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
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
struct IncomingSource(Incoming);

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
                .map(|chunk| chunk.map(|c| Ok(hyper::body::Frame::data(Bytes::from(c))))),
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

fn to_hyper(r: HttpResponse) -> hyper::Response<ResponseBody> {
    with_body(r.status, &r.headers, ResponseBody::Inline(r.body))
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
        let mut resp = hyper::Response::new(ResponseBody::Inline(
            format!(
                "{{\"error\":{{\"code\":\"INTERNAL\",\"message\":\"invalid response from the actor: {e}\"}}}}"
            )
            .into_bytes(),
        ));
        *resp.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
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
) -> hyper::Response<ResponseBody> {
    let answer = gw.open_connection(req).await;
    if kind == RequestKind::Sse {
        let Some(conn) = answer.connection else {
            return to_hyper(answer.response);
        };
        let hub = gw.node.hub().clone();
        // One chunk in flight: the driver learns when hyper took the last.
        let (chunks, body) = tokio::sync::mpsc::channel(1);
        tokio::spawn(crate::connections::sse::drive(hub, conn, chunks));
        // The stream counts in [connections] from now on, not against the
        // [gateway] HTTP connections (review M2); the TCP connection ends
        // with it, so no later request runs without a slot.
        slot.release();
        let mut headers = answer.response.headers;
        headers.push(("connection".into(), "close".into()));
        return with_body(answer.response.status, &headers, ResponseBody::Events(body));
    }
    let (Some(conn), Some(upgrade)) = (answer.connection.clone(), upgrade) else {
        if let Some(conn) = &answer.connection {
            gw.node.hub().abandon(conn);
        }
        return to_hyper(answer.response);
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
    to_hyper(answer.response)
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

    /// Counts a deferred connection against `peer`, unless it is a member
    /// hop. `false` when that peer is already over its share.
    fn classify(&self, peer: IpAddr, member: bool) -> bool {
        let mut guard = lock(&self.0);
        let Some(slot) = guard.as_mut() else {
            return true;
        };
        if !slot.pending {
            return true;
        }
        slot.pending = false;
        if member {
            return true;
        }
        if slot.slots.begin_count(peer) {
            slot.client = Some(peer);
            true
        } else {
            false
        }
    }
}

/// Serves HTTP/1.1 on one connection, with upgrades for WebSockets (M24),
/// holding its `[gateway]` slot until it ends (or an SSE stream releases
/// it). Its writes may stall at most `[connections] ping_timeout`.
async fn serve_connection<I>(io: I, gw: Arc<Gateway>, peer: std::net::IpAddr, slot: Slot)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let slot = SlotHandle::new(slot);
    let io = StallGuard::new(io, gw.node.hub().config().ping_timeout);
    let svc = service_fn(move |mut req: hyper::Request<Incoming>| {
        let gw = gw.clone();
        let slot = slot.clone();
        async move {
            let started = std::time::Instant::now();
            // Taken before the request is consumed; only an upgrade uses it.
            let upgrade = req
                .headers()
                .contains_key(hyper::header::UPGRADE)
                .then(|| hyper::upgrade::on(&mut req));
            let (parts, body) = req.into_parts();
            let head = head_of(&parts, peer);
            // A member hop is exempt. Anyone else deferred at accept is
            // counted now, and refused here if they are over their share.
            if !slot.classify(peer, gw.member_client(&head).is_some()) {
                return Ok(over_share());
            }
            let resp = match gw.classify(&head) {
                // The body phase reads the body as it arrives (M25 §6.2).
                RequestKind::Http => {
                    let body = RequestBody::Stream(Box::new(IncomingSource(body)));
                    let answer = gw.respond(head, body).await;
                    with_body(answer.status, &answer.headers, answer.body)
                }
                kind => match collect_request(head, body, gw.cfg.max_body).await {
                    Ok(r) => open_connection(&gw, r, kind, upgrade, &slot).await,
                    Err(resp) => to_hyper(resp),
                },
            };
            let code = resp.status();
            let status = code.as_str();
            kronik_metrics::inc("kronik_gateway_requests_total", &[("status", status)]);
            kronik_metrics::observe(
                "kronik_gateway_request_duration_seconds",
                &[("status", status)],
                started.elapsed(),
            );
            Ok::<_, Infallible>(resp)
        }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    if let Err(e) = builder
        .serve_connection(TokioIo::new(io), svc)
        .with_upgrades()
        .await
    {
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
            pending: false,
        })
    }

    /// A slot whose first request decides the per-client count. A member
    /// hop stays uncounted, so a follower is not refused at accept.
    fn take_pending(self: &Arc<Self>, total: OwnedSemaphorePermit) -> Slot {
        Slot {
            _total: total,
            slots: self.clone(),
            client: None,
            pending: true,
        }
    }

    /// Counts `client` against its share. `false` when that share is full.
    fn begin_count(&self, client: IpAddr) -> bool {
        let mut clients = lock(&self.clients);
        let open = clients.entry(client).or_insert(0);
        if *open >= self.per_client {
            return false;
        }
        *open += 1;
        true
    }
}

/// A connection's slot, given back when the connection ends.
struct Slot {
    _total: OwnedSemaphorePermit,
    slots: Arc<Slots>,
    /// The client whose share it counts against; none for a trusted proxy
    /// or a verified member hop.
    client: Option<IpAddr>,
    /// The first request decides the count (member hop, or a client).
    pending: bool,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let Some(client) = self.client else {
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

/// A new connection: with its slot, or over its client's share and to be
/// answered 503 (holding one of the [`REFUSALS`] permits).
enum Accepted {
    Served(TcpStream, SocketAddr, Slot),
    Refused(TcpStream, SocketAddr, OwnedSemaphorePermit),
}

async fn accept(
    listener: &TcpListener,
    slots: &Arc<Slots>,
    trusted: &[IpNet],
    defer_client_cap: bool,
) -> Accepted {
    let mut failures = 0;
    loop {
        // The semaphore is never closed, so this waits for a free slot.
        let Ok(total) = slots.total.clone().acquire_owned().await else {
            continue;
        };
        match listener.accept().await {
            Ok((stream, peer)) => {
                let proxy = trusted.iter().any(|net| net.contains(peer.ip()));
                // shortcut: a member pin is checked after the head, so a
                // non-member holds a total slot until then. Upgrade when the
                // pin can be checked before the slot is taken.
                if defer_client_cap && !proxy {
                    return Accepted::Served(stream, peer, slots.take_pending(total));
                }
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

/// The same refusal as [`refuse`], once the head has been read.
fn over_share() -> hyper::Response<ResponseBody> {
    let body = share_exceeded();
    with_body(
        503,
        &[
            ("content-type".into(), "application/json".into()),
            ("connection".into(), "close".into()),
            ("retry-after".into(), "1".into()),
        ],
        ResponseBody::Inline(body.into_bytes()),
    )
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
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    let slots = Slots::new(max_connections);
    loop {
        match accept(
            &listener,
            &slots,
            &gateway.cfg.trusted_proxies,
            gateway.defers_client_cap(),
        )
        .await
        {
            Accepted::Served(stream, peer, slot) => {
                let Some(acceptor) = acceptor.clone() else {
                    tokio::spawn(serve_connection(stream, gateway.clone(), peer.ip(), slot));
                    continue;
                };
                let gw = gateway.clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls)) => {
                            if tls.get_ref().1.alpn_protocol() != Some(ACME_TLS_ALPN) {
                                serve_connection(tls, gw, peer.ip(), slot).await;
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
    // Test code: unwraps are fine.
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
}
