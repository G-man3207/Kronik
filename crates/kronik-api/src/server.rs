//! Binds the API to hyper: on a Unix socket (mode 0660), where the
//! connection's identity is the peer's uid from `SO_PEERCRED`
//! (`unix:uid=<n>`), and optionally on TCP (M5), where every request needs a
//! bearer token. A request with `Authorization: Bearer <token>` is that
//! token's caller on either listener ([`crate::tokens`]).
//
// The hyper server runs on tokio directly (ADR 0004 §3).
#![allow(clippy::disallowed_methods)]

use std::convert::Infallible;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body as _;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use kronik_core::error::{ApiError, ErrorCode};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio_rustls::rustls::ServerConfig;

use crate::{Api, ApiRequest, ResendStatus};

/// Largest API request body (a deploy carries the component as base64).
pub const MAX_REQUEST: usize = 64 << 20;
/// Request body bytes that one listener holds at once, across its
/// connections: four bodies of the largest size (#1942).
pub const MAX_IN_FLIGHT: usize = 4 * MAX_REQUEST;
/// One maximum typed resume cursor plus bounded request headroom.
pub const MAX_HEADER_BYTES: usize = 2 * kronik_fleet::events::MAX_CURSOR_BYTES + 8192;

/// Over TCP, how long a client may take to send a request head, then its
/// body. The Unix socket is local, and has no limit.
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(120);

/// A response body: buffered for the JSON API, possibly streamed by a
/// [`Mount`].
pub type Body = BoxBody<Bytes, Infallible>;

/// A mounted service receives the original pre-body authority, never a bearer.
pub type Mount = Arc<
    dyn Fn(
            crate::CapturedRequest,
            hyper::Request<Full<Bytes>>,
        ) -> Pin<Box<dyn Future<Output = hyper::Response<Body>> + Send>>
        + Send
        + Sync,
>;

/// Binds the socket, replacing a stale socket file, with mode 0660.
pub fn bind(path: &Path) -> std::io::Result<UnixListener> {
    let listener = bind_std(path)?;
    listener.set_nonblocking(true)?;
    UnixListener::from_std(listener)
}

/// [`bind`] without the runtime: the non-root daemon binds before it
/// starts one, and hands the listener to its acceptor process.
pub fn bind_std(path: &Path) -> std::io::Result<std::os::unix::net::UnixListener> {
    prepare_socket(path)?;
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

/// The socket's directory exists and no stale socket file is in the way.
fn prepare_socket(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// A response with `content_type` and a bearer challenge on a 401.
pub fn response(
    status: u16,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> hyper::Response<Body> {
    let mut resp = hyper::Response::new(Full::new(body.into()).boxed());
    *resp.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(content_type),
    );
    if status == 401 {
        resp.headers_mut().insert(
            hyper::header::WWW_AUTHENTICATE,
            hyper::header::HeaderValue::from_static("Bearer"),
        );
    }
    resp
}

/// Translate a service answer for the API and admin listeners.
pub fn api_response(answer: crate::ApiResponse) -> hyper::Response<Body> {
    let mut resp = response(answer.status, answer.content_type, answer.body);
    match answer.resend {
        Some(ResendStatus::Recorded(turn)) => {
            if let Ok(value) = hyper::header::HeaderValue::try_from(turn) {
                resp.headers_mut().insert("kronik-turn-id", value);
            }
        }
        Some(ResendStatus::Unknown) => {
            resp.headers_mut().insert(
                "kronik-resend-outcome",
                hyper::header::HeaderValue::from_static("unknown"),
            );
        }
        None => {}
    }
    resp
}

/// The error JSON with its catalog status.
pub fn error_response(e: &ApiError) -> hyper::Response<Body> {
    response(
        e.code.http_status(),
        "application/json",
        e.to_json().to_string().into_bytes(),
    )
}

pub(crate) fn event_cursor_header(headers: &hyper::HeaderMap) -> Result<Option<&str>, ApiError> {
    let mut values = headers.get_all("last-event-id").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "duplicate Last-Event-ID headers",
        ));
    }
    let value = value
        .to_str()
        .map_err(|_| ApiError::new(ErrorCode::BadRequest, "invalid Last-Event-ID"))?;
    if value.len() > kronik_fleet::events::MAX_CURSOR_BYTES
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "invalid Last-Event-ID",
        ));
    }
    Ok(Some(value))
}

/// The token of an `Authorization: Bearer <token>` header; an error when
/// the header is there but holds no bearer token.
pub fn bearer(headers: &hyper::HeaderMap) -> Result<Option<String>, ApiError> {
    let Some(value) = headers.get(hyper::header::AUTHORIZATION) else {
        return Ok(None);
    };
    let malformed = || {
        ApiError::new(
            ErrorCode::Unauthenticated,
            "the Authorization header must be `Bearer <token>`",
        )
    };
    let value = value.to_str().map_err(|_| malformed())?;
    match value.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => {
            let token = token.trim();
            if token.is_empty() {
                Err(malformed())
            } else {
                Ok(Some(token.to_owned()))
            }
        }
        _ => Err(malformed()),
    }
}

/// Serves until the task is dropped, each connection a task, all of them in
/// one [`BodyBudget`]; `mount`, if given, answers the requests to its path,
/// or below it, instead of the JSON API.
pub async fn serve_with(
    listener: UnixListener,
    api: Arc<Api>,
    mount: Option<(&'static str, Mount)>,
) -> std::io::Result<()> {
    let budget = BodyBudget::default();
    let mut failures = 0;
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                kronik_core::http::pause_after_accept_error(&mut failures, &e, "API socket").await;
                continue;
            }
        };
        failures = 0;
        let identity = match stream.peer_cred() {
            Ok(c) => format!("unix:uid={}", c.uid()),
            Err(_) => "unix:uid=unknown".into(),
        };
        tokio::spawn(serve_connection(
            stream,
            identity,
            api.clone(),
            mount.clone(),
            None,
            budget.clone(),
        ));
    }
}

/// Like [`serve_with`], for connections accepted elsewhere, each with its
/// peer's host uid (`u32::MAX`: unknown): the non-root daemon's acceptor
/// process reads it in the initial user namespace, where `SO_PEERCRED` is
/// not translated. Serves until `conns` ends, then fails.
pub async fn serve_accepted(
    mut conns: tokio::sync::mpsc::Receiver<(std::os::unix::net::UnixStream, u32)>,
    api: Arc<Api>,
    mount: Option<(&'static str, Mount)>,
) -> std::io::Result<()> {
    let budget = BodyBudget::default();
    while let Some((stream, uid)) = conns.recv().await {
        let stream = match stream
            .set_nonblocking(true)
            .and_then(|()| tokio::net::UnixStream::from_std(stream))
        {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "dropping an API connection");
                continue;
            }
        };
        let identity = if uid == u32::MAX {
            "unix:uid=unknown".to_owned()
        } else {
            format!("unix:uid={uid}")
        };
        tokio::spawn(serve_connection(
            stream,
            identity,
            api.clone(),
            mount.clone(),
            None,
            budget.clone(),
        ));
    }
    Err(std::io::Error::other("the API socket's acceptor stopped"))
}

/// The API and `mount` on TCP, where every request needs a bearer token;
/// over TLS with `tls` (the gateway's certificate configuration). Serves
/// until the task is dropped, with at most `max_connections` at once, all of
/// them in one [`BodyBudget`].
pub async fn serve_tcp(
    listener: TcpListener,
    api: Arc<Api>,
    mount: Option<(&'static str, Mount)>,
    tls: Option<Arc<ServerConfig>>,
    max_connections: usize,
) -> std::io::Result<()> {
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    let slots = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let budget = BodyBudget::default();
    let mut failures = 0;
    loop {
        // The semaphore is never closed.
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return Ok(());
        };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                kronik_core::http::pause_after_accept_error(&mut failures, &e, "API over TCP")
                    .await;
                continue;
            }
        };
        failures = 0;
        let identity = format!("tcp:{peer}");
        let (api, mount, budget) = (api.clone(), mount.clone(), budget.clone());
        match &acceptor {
            None => {
                tokio::spawn(async move {
                    serve_connection(stream, identity, api, mount, None, budget).await;
                    drop(slot);
                });
            }
            Some(acceptor) => {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls)) => {
                            serve_connection(tls, identity, api, mount, None, budget).await
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(%peer, error = %e, "API TLS handshake failed")
                        }
                        Err(_) => tracing::debug!(%peer, "API TLS handshake timed out"),
                    }
                    drop(slot);
                });
            }
        }
    }
}

/// The outbound controller receives only this already captured ordinary credential.
/// No remote header, cookie, request field or fresh post-handoff lookup selects identity.
/// The controller opens one connection at a time, which has a [`BodyBudget`] of its own.
pub async fn serve_fleet_connection(
    stream: tokio::io::DuplexStream,
    api: Arc<Api>,
    captured: crate::CapturedRequest,
    mount: Option<(&'static str, Mount)>,
) -> Result<(), ApiError> {
    captured.authority().check()?;
    let lifetime = captured.authority().clone();
    tokio::select! {
        biased;
        () = lifetime.cancelled() => {},
        () = serve_connection(stream, "tcp:fleet".into(), api, mount, Some(captured), BodyBudget::default()) => {},
    }
    Ok(())
}

/// `GET /v1/blobs/{hash}/content`: the one GET the buffered router refuses
/// because it answers with a stream. Every transport that fronts the router
/// (the Unix socket, TCP and the admin listener) dispatches it with
/// [`serve_blob_content`] before reading a request body.
pub fn is_blob_content(request: &ApiRequest) -> bool {
    request.method == "GET" && crate::blobs::content_path(&request.path).is_some()
}

/// The streamed answer for [`is_blob_content`].
pub use crate::blobs::serve_content as serve_blob_content;

/// A request body's read error from [`Limited`]: a body over the limit is
/// `PAYLOAD_TOO_LARGE` with `too_large`. One that ends before its length or
/// its last chunk, or fails to read, is `BAD_REQUEST` with the reason, so a
/// client does not retry it with less data (#1618).
pub fn body_error(error: &(dyn std::error::Error + 'static), too_large: &str) -> ApiError {
    if error.is::<http_body_util::LengthLimitError>() {
        return ApiError::new(ErrorCode::PayloadTooLarge, too_large);
    }
    // hyper names the reason, e.g. a body that ended early, as the source.
    let mut message = format!("request body could not be read: {error}");
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    ApiError::new(ErrorCode::BadRequest, message).with_hint(
        "Send the whole body that the request's Content-Length or chunked encoding announces.",
    )
}

/// The request body bytes that one listener holds at once, at most
/// [`MAX_IN_FLIGHT`] across its connections (#1942).
#[derive(Clone)]
pub struct BodyBudget(Arc<tokio::sync::Semaphore>);

impl Default for BodyBudget {
    fn default() -> Self {
        Self(Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT)))
    }
}

impl BodyBudget {
    /// `held` grown to `bytes`, or `UNAVAILABLE` when the listener's other
    /// request bodies leave less than that.
    fn hold(
        &self,
        held: Option<tokio::sync::OwnedSemaphorePermit>,
        bytes: usize,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, ApiError> {
        let more = bytes.saturating_sub(held.as_ref().map_or(0, |held| held.num_permits()));
        if more == 0 {
            return Ok(held);
        }
        let permit = u32::try_from(more)
            .ok()
            .and_then(|more| self.0.clone().try_acquire_many_owned(more).ok())
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::Unavailable,
                    format!(
                        "request bodies on this listener are limited to {} MiB at once",
                        MAX_IN_FLIGHT >> 20
                    ),
                )
                .with_hint("Retry shortly, once the listener's other requests with large bodies have finished.")
            })?;
        Ok(Some(match held {
            Some(mut held) => {
                held.merge(permit);
                held
            }
            None => permit,
        }))
    }
}

/// `body` read whole, at most `limit` bytes, and the share of `budget` it
/// holds until that permit is dropped: its declared length before any of it
/// is read, then whatever arrives beyond that. A body over `limit` is
/// `PAYLOAD_TOO_LARGE` with `too_large`, at once when its length says so.
/// One that does not fit in what the listener's other requests leave of
/// `budget` is `UNAVAILABLE` before it is buffered (#1942).
pub async fn read_body(
    body: hyper::body::Incoming,
    limit: usize,
    too_large: &str,
    budget: &BodyBudget,
) -> Result<(Vec<u8>, Option<tokio::sync::OwnedSemaphorePermit>), ApiError> {
    let declared = usize::try_from(body.size_hint().lower()).unwrap_or(usize::MAX);
    if declared > limit {
        return Err(ApiError::new(ErrorCode::PayloadTooLarge, too_large));
    }
    let mut held = budget.hold(None, declared)?;
    let mut body = Limited::new(body, limit);
    let (mut frames, mut length) = (Vec::<Bytes>::new(), 0);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| body_error(&*e, too_large))?;
        if let Ok(data) = frame.into_data() {
            length += data.len();
            held = budget.hold(held, length)?;
            frames.push(data);
        }
    }
    Ok((frames.concat(), held))
}

/// One connection: HTTP/1.1 requests to the JSON API or to `mount`, their
/// bodies held in its listener's `budget`.
async fn serve_connection<S>(
    stream: S,
    identity: String,
    api: Arc<Api>,
    mount: Option<(&'static str, Mount)>,
    trusted: Option<crate::CapturedRequest>,
    budget: BodyBudget,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tcp = identity.starts_with("tcp:");
    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
        let api = api.clone();
        let identity = identity.clone();
        let mount = mount.clone();
        let trusted = trusted.clone();
        let budget = budget.clone();
        async move {
            let (mut parts, body) = req.into_parts();
            let identity_is_fleet = trusted.is_some();
            let bearer = if trusted.is_some() {
                None
            } else {
                match bearer(&parts.headers) {
                    Ok(bearer) => bearer,
                    Err(e) => return Ok::<_, Infallible>(error_response(&e)),
                }
            };
            if tcp && trusted.is_none() && bearer.is_none() {
                let e = ApiError::new(
                    ErrorCode::Unauthenticated,
                    "the API over TCP needs a bearer token",
                )
                .with_hint(
                    "Send `Authorization: Bearer <token>`; `kronik token create` makes one.",
                );
                return Ok(error_response(&e));
            }
            let mut req = ApiRequest {
                method: parts.method.as_str().to_owned(),
                path: parts.uri.path().to_owned(),
                query: parts.uri.query().unwrap_or("").to_owned(),
                body: Vec::new(),
                token_id: identity,
                bearer,
            };
            let mounted = mount.as_ref().is_some_and(|(path, _)| {
                req.path
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            });
            let captured = match if let Some(captured) = trusted {
                let authorization = if mounted {
                    captured.authority().check()
                } else {
                    api.authorize_captured_request(&req, &captured)
                };
                authorization.map(|()| captured)
            } else if mounted {
                api.capture_binding(&req)
            } else {
                api.capture(&req)
            } {
                Ok(captured) => captured,
                Err(error) => return Ok(error_response(&error)),
            };
            let authority = captured.authority().clone();
            parts.headers.remove(hyper::header::AUTHORIZATION);
            if identity_is_fleet {
                parts.headers.remove(hyper::header::COOKIE);
            }
            req.bearer = None;
            if matches!(req.path.as_str(), "/v1/events/stream" | "/v1/events/ws") {
                let incoming = hyper::Request::from_parts(parts, body);
                return Ok(crate::event_stream::serve_captured(api, req, captured, incoming).await);
            }
            if is_blob_content(&req) {
                return Ok(serve_blob_content(api, req, captured).await);
            }
            if req.method == "GET" && req.path == "/v1/events" {
                let incoming = hyper::Request::from_parts(parts, body);
                return Ok(
                    crate::event_stream::serve_page_captured(api, req, captured, incoming).await,
                );
            }
            let (limit, too_large) = if matches!(req.method.as_str(), "GET" | "HEAD") {
                (0, "GET and HEAD requests take no body")
            } else {
                (MAX_REQUEST, "API request body exceeds its limit")
            };
            let read = async {
                let read = read_body(body, limit, too_large, &budget);
                if tcp {
                    tokio::time::timeout(BODY_TIMEOUT, read)
                        .await
                        .map_err(|_| {
                            ApiError::new(ErrorCode::BadRequest, "API request body timed out")
                        })?
                } else {
                    read.await
                }
            };
            let read = tokio::select! {
                biased;
                () = authority.cancelled() => return Ok(error_response(&ApiError::new(ErrorCode::Unauthenticated, "Request authority revoked while reading the body"))),
                read = read => read,
            };
            let (body, _held) = match read {
                Ok(read) => read,
                Err(error) => return Ok(error_response(&error)),
            };
            if let Err(error) = authority.check() {
                return Ok(error_response(&error));
            }
            if mounted && let Some((_, mount)) = &mount {
                return Ok(mount(
                    captured,
                    hyper::Request::from_parts(parts, Full::new(Bytes::from(body))),
                )
                .await);
            }
            let r = api
                .handle_admitted(ApiRequest { body, ..req }, captured)
                .await;
            Ok(api_response(r))
        }
    });
    let mut builder = http1::Builder::new();
    builder.max_buf_size(MAX_HEADER_BYTES);
    if tcp {
        builder
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT);
    }
    if let Err(e) = builder
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades()
        .await
    {
        tracing::debug!(error = %e, "API connection ended");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod event_cursor_tests {
    use super::*;
    #[test]
    fn full_cursor_header_is_bounded_and_duplicate_headers_are_rejected() {
        let mut headers = hyper::HeaderMap::new();
        let cursor = "x".repeat(kronik_fleet::events::MAX_CURSOR_BYTES);
        headers.insert(
            "last-event-id",
            hyper::header::HeaderValue::from_str(&cursor).unwrap(),
        );
        assert_eq!(
            event_cursor_header(&headers).unwrap(),
            Some(cursor.as_str())
        );
        headers.append(
            "last-event-id",
            hyper::header::HeaderValue::from_static("other"),
        );
        assert!(event_cursor_header(&headers).is_err());
        headers.clear();
        headers.insert(
            "last-event-id",
            hyper::header::HeaderValue::from_str(&(cursor + "x")).unwrap(),
        );
        assert!(event_cursor_header(&headers).is_err());
        headers.insert(
            "last-event-id",
            hyper::header::HeaderValue::from_static("bad\tcursor"),
        );
        assert!(event_cursor_header(&headers).is_err());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod bind_tests {
    use super::*;

    #[tokio::test]
    async fn bind_replaces_a_stale_file_with_a_0660_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        std::fs::write(&path, b"stale").unwrap();

        let listener = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);

        let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        let (stream, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
        drop(stream);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod acceptor_tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[tokio::test]
    async fn transferred_uid_is_not_recomputed_and_acceptor_eof_is_fatal() {
        let data = tempfile::tempdir().unwrap();
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let node = kronik_sched::start_local(env, data.path(), Default::default())
            .await
            .unwrap();
        let api = Arc::new(Api::new(node));
        let mount: Mount = Arc::new(|captured, _| {
            Box::pin(
                async move { response(200, "text/plain", captured.caller.token_id.into_bytes()) },
            )
        });
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(serve_accepted(rx, api, Some(("/identity", mount))));
        let (client, accepted) = std::os::unix::net::UnixStream::pair().unwrap();
        tx.send((accepted, 4242)).await.unwrap();
        client.set_nonblocking(true).unwrap();
        let mut client = tokio::net::UnixStream::from_std(client).unwrap();
        client
            .write_all(b"GET /identity HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert!(
            answer.ends_with(b"unix:uid=4242"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        drop(tx);
        let stopped = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            stopped.is_err(),
            "acceptor death cannot leave a serving daemon"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod body_tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    type Conns = tokio::sync::mpsc::Sender<(std::os::unix::net::UnixStream, u32)>;

    /// `request` on a new connection, its write half then shut down if
    /// `shut`, and the answer's status and JSON body. Only a body that ends
    /// early needs the shutdown: hyper, without half-close, drops the answer
    /// to a whole request when the shutdown arrives before it.
    async fn send(conns: &Conns, request: Vec<u8>, shut: bool) -> (u16, serde_json::Value) {
        let (client, accepted) = std::os::unix::net::UnixStream::pair().unwrap();
        conns.send((accepted, 0)).await.unwrap();
        client.set_nonblocking(true).unwrap();
        let (mut read, mut write) = tokio::net::UnixStream::from_std(client)
            .unwrap()
            .into_split();
        // Written while the answer is read, since a large body does not fit
        // the socket's buffer; the half is returned because dropping it shuts
        // it down.
        let writer = tokio::spawn(async move {
            let _ = write.write_all(&request).await;
            if shut {
                let _ = write.shutdown().await;
            }
            write
        });
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(30), read.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap();
        writer.await.unwrap();
        let text = String::from_utf8(answer).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let body = if body.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_str(body).unwrap()
        };
        (head[9..12].parse().unwrap(), body)
    }

    /// The API on the connections sent to the returned channel, with `/echo`
    /// answering each request with its body.
    async fn serve_echo(data: &Path) -> Conns {
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let node = kronik_sched::start_local(env, data, Default::default())
            .await
            .unwrap();
        let api = Arc::new(Api::new(node));
        let echo: Mount = Arc::new(|_, request| {
            Box::pin(async move {
                let body = request.into_body().collect().await.unwrap().to_bytes();
                response(200, "application/json", body.to_vec())
            })
        });
        let (conns, rx) = tokio::sync::mpsc::channel(1);
        tokio::spawn(serve_accepted(rx, api, Some(("/echo", echo))));
        conns
    }

    /// A connection whose request declares a body of `MAX_REQUEST` bytes and
    /// sends none of it, returned once the listener asks for the body with
    /// `100 Continue`.
    async fn hold(conns: &Conns) -> tokio::net::UnixStream {
        let (client, accepted) = std::os::unix::net::UnixStream::pair().unwrap();
        conns.send((accepted, 0)).await.unwrap();
        client.set_nonblocking(true).unwrap();
        let mut client = tokio::net::UnixStream::from_std(client).unwrap();
        let head = format!(
            "POST /echo HTTP/1.1\r\nHost: local\r\nExpect: 100-continue\r\n\
             Content-Length: {MAX_REQUEST}\r\n\r\n"
        );
        client.write_all(head.as_bytes()).await.unwrap();
        let mut answer = [0; 25];
        tokio::time::timeout(Duration::from_secs(30), client.read_exact(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&answer, b"HTTP/1.1 100 Continue\r\n\r\n");
        client
    }

    /// A body that ends before its length or its last chunk is a bad request
    /// with hyper's reason, not "send less data"; one whose declared length is
    /// over the limit is too large before any of it is read, and a whole one
    /// still arrives (#1618, #1942).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_body_that_ends_early_is_a_bad_request_not_too_large() {
        let data = tempfile::tempdir().unwrap();
        let conns = serve_echo(data.path()).await;

        let head = "POST /v1/actors/notes/n/messages HTTP/1.1\r\nHost: local\r\n\
                    Connection: close\r\n";
        for (request, reason) in [
            (
                format!("{head}Content-Length: 100\r\n\r\nbody"),
                "end of file before message length reached",
            ),
            (
                format!("{head}Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n"),
                "unexpected EOF during chunk size line",
            ),
        ] {
            let (status, answer) = send(&conns, request.into_bytes(), true).await;
            assert_eq!(status, 400, "{answer}");
            assert_eq!(answer["error"]["code"], "BAD_REQUEST", "{answer}");
            let message = answer["error"]["message"].as_str().unwrap();
            assert!(message.ends_with(reason), "{answer}");
            let hint = answer["error"]["hint"].as_str().unwrap();
            assert!(!hint.contains("Send less data"), "{answer}");
        }

        let oversized = format!("{head}Content-Length: {}\r\n\r\n", MAX_REQUEST + 1);
        let (status, answer) = send(&conns, oversized.into_bytes(), false).await;
        assert_eq!(status, 413, "{answer}");
        assert_eq!(answer["error"]["code"], "PAYLOAD_TOO_LARGE", "{answer}");

        let whole = r#"{"whole":true}"#;
        let request = format!(
            "POST /echo HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\
             Content-Length: {}\r\n\r\n{whole}",
            whole.len()
        );
        let (status, answer) = send(&conns, request.into_bytes(), false).await;
        assert_eq!((status, answer), (200, serde_json::json!({"whole": true})));
    }

    /// GET and HEAD take no body on the buffered routes: one is refused with
    /// `PAYLOAD_TOO_LARGE` instead of being buffered, at once when its length
    /// is declared and at its first chunk otherwise (#1942).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_get_or_head_with_a_body_is_refused_before_it_is_buffered() {
        let data = tempfile::tempdir().unwrap();
        let conns = serve_echo(data.path()).await;
        let health = "/v1/health HTTP/1.1\r\nHost: local\r\nConnection: close\r\n";
        for request in [
            format!("GET {health}Content-Length: 5\r\n\r\nhello"),
            format!("GET {health}Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
            format!("HEAD {health}Content-Length: 5\r\n\r\nhello"),
        ] {
            let (status, answer) = send(&conns, request.clone().into_bytes(), false).await;
            assert_eq!(status, 413, "{request}: {answer}");
            if request.starts_with("GET") {
                assert_eq!(answer["error"]["code"], "PAYLOAD_TOO_LARGE", "{answer}");
            }
        }
        let empty = format!("GET {health}Content-Length: 0\r\n\r\n");
        let (status, answer) = send(&conns, empty.into_bytes(), false).await;
        assert_eq!((status, &answer["status"]), (200, &serde_json::json!("ok")));
    }

    /// One listener holds at most `MAX_IN_FLIGHT` bytes of request bodies at
    /// once, across its connections (#1942). A declared length counts before
    /// any of the body arrives and a chunked body's chunks as they arrive, so
    /// with the budget taken either is refused with `UNAVAILABLE` instead of
    /// being buffered. A request without a body still runs, and a body is
    /// taken again once a request that held the budget has ended.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_listener_refuses_bodies_beyond_its_budget_until_one_ends() {
        let data = tempfile::tempdir().unwrap();
        let conns = serve_echo(data.path()).await;
        let mut held = Vec::new();
        for _ in 0..MAX_IN_FLIGHT / MAX_REQUEST {
            held.push(hold(&conns).await);
        }
        let echo = "POST /echo HTTP/1.1\r\nHost: local\r\nConnection: close\r\n";
        for request in [
            format!("{echo}Transfer-Encoding: chunked\r\n\r\n1\r\n1\r\n0\r\n\r\n"),
            format!("{echo}Expect: 100-continue\r\nContent-Length: 1\r\n\r\n"),
        ] {
            let (status, answer) = send(&conns, request.clone().into_bytes(), false).await;
            assert_eq!(status, 503, "{request}: {answer}");
            assert_eq!(answer["error"]["code"], "UNAVAILABLE", "{answer}");
        }
        let health = "GET /v1/health HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n";
        assert_eq!(send(&conns, health.into(), false).await.0, 200);

        drop(held.pop());
        let one = format!("{echo}Content-Length: 1\r\n\r\n1");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            match send(&conns, one.clone().into_bytes(), false).await {
                (200, answer) => {
                    assert_eq!(answer, serde_json::json!(1));
                    break;
                }
                (503, _) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                (status, answer) => panic!("{status}: {answer}"),
            }
        }
    }
}
