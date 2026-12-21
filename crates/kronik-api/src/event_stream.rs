//! Real SSE/WebSocket streams. One buffered frame retains its original source
//! and privacy publication through bounded disclosure and transport completion.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Sink as _, SinkExt as _, StreamExt as _};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use kronik_core::authority::AuthLease;
use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_fleet::events::{Page, ResumeCursor};
use tokio_tungstenite::tungstenite::{Message, protocol::Role};

use crate::server::{Body, error_response};
use crate::{Api, ApiRequest, CapturedRequest, Query};

const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_millis(100);

type QueuedFrame = (Bytes, AuthLease);

/// Bytes retain the same readset and catalogue publication after leaving the
/// bounded queue, until the HTTP/WebSocket consumer releases the actual frame.
struct RetainedFrameBytes {
    bytes: Vec<u8>,
    _disclosure: AuthLease,
}
impl AsRef<[u8]> for RetainedFrameBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn failure_bytes(error: &ApiError, sse: bool) -> Vec<u8> {
    // The stable code is sufficient; never repeat a failed payload or secrets.
    let data = ApiError::new(error.code, "event stream unavailable")
        .with_hint("Reconnect with the last acknowledged cursor after resolving the failure.")
        .to_json();
    if sse {
        format!("event: error\ndata: {data}\n\n").into_bytes()
    } else {
        data.to_string().into_bytes()
    }
}

fn failure_frame(error: &ApiError) -> Frame<Bytes> {
    Frame::data(Bytes::from(failure_bytes(error, true)))
}

fn admitted_frame((bytes, disclosure): QueuedFrame) -> Result<Frame<Bytes>, ApiError> {
    let mut prepared = Some(bytes);
    let mut published = None;
    disclosure.admit(&mut || {
        let bytes = prepared.take().ok_or_else(|| {
            ApiError::new(ErrorCode::Internal, "event body frame was already admitted")
        })?;
        published = Some(Frame::data(bytes));
        Ok(())
    })?;
    published.ok_or_else(|| ApiError::new(ErrorCode::Internal, "event body frame was not admitted"))
}

/// One SSE body over the pump's bounded queue. A frame that cannot be admitted
/// is never published; the body reports that stable failure instead of closing
/// as if the daemon had finished the catch-up. A silent pump exit likewise
/// becomes one error frame, so a client only after the last event never sees an
/// empty close.
fn body_stream(
    mut receive: tokio::sync::mpsc::Receiver<QueuedFrame>,
) -> impl futures_util::Stream<Item = Result<Frame<Bytes>, Infallible>> {
    let mut ended = false;
    let mut reported = false;
    futures_util::stream::poll_fn(move |cx| {
        if ended {
            return std::task::Poll::Ready(None);
        }
        match receive.poll_recv(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Some(frame)) => match admitted_frame(frame) {
                Ok(frame) => {
                    reported |= frame
                        .data_ref()
                        .is_some_and(|data| data.starts_with(b"event: error\n"));
                    std::task::Poll::Ready(Some(Ok(frame)))
                }
                Err(error) => {
                    ended = true;
                    std::task::Poll::Ready(Some(Ok(failure_frame(&error))))
                }
            },
            std::task::Poll::Ready(None) => {
                ended = true;
                if reported {
                    std::task::Poll::Ready(None)
                } else {
                    let error = ApiError::new(
                        ErrorCode::Unavailable,
                        "the event stream ended before the daemon stopped it",
                    );
                    std::task::Poll::Ready(Some(Ok(failure_frame(&error))))
                }
            }
        }
    })
}

type EventSocket =
    tokio_tungstenite::WebSocketStream<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>>;

async fn send_websocket(
    env: &Env,
    output: &mut futures_util::stream::SplitSink<EventSocket, Message>,
    disclosure: &AuthLease,
    message: Message,
) -> bool {
    // Readiness may flush an older frame; all waiting stays outside admission.
    let ready = tokio::select! {
        biased;
        () = disclosure.cancelled() => return false,
        ready = env.timeout(SEND_TIMEOUT, futures_util::future::poll_fn(|cx|
            std::pin::Pin::new(&mut *output).poll_ready(cx))) => ready,
    };
    if !matches!(ready, Ok(Ok(()))) {
        return false;
    }
    let mut message = Some(message);
    if disclosure
        .admit(&mut || {
            let message = message.take().ok_or_else(|| {
                ApiError::new(
                    ErrorCode::Internal,
                    "event WebSocket frame was already admitted",
                )
            })?;
            std::pin::Pin::new(&mut *output)
                .start_send(message)
                .map_err(|_| {
                    ApiError::new(
                        ErrorCode::Unavailable,
                        "event WebSocket output is unavailable",
                    )
                })
        })
        .is_err()
    {
        return false;
    }
    // The exact frame is in SplitSink's bounded slot. Retain its DATA lease
    // while flushing only completes this already-admitted handoff.
    tokio::select! {
        biased;
        () = disclosure.cancelled() => false,
        sent = env.timeout(SEND_TIMEOUT, output.flush()) => matches!(sent, Ok(Ok(()))),
    }
}

/// Serve an actual event HTTP request, capturing its ordinary authority once
/// before touching the body. A capture for another route is never accepted.
pub async fn serve(
    api: Arc<Api>,
    mut request: ApiRequest,
    mut req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<Body> {
    if request.method != req.method().as_str()
        || request.path != req.uri().path()
        || request.query != req.uri().query().unwrap_or("")
        || !(crate::events::STREAM_PATHS.contains(&request.path.as_str())
            || request.path == "/v1/events")
    {
        return error_response(&ApiError::new(
            ErrorCode::BadRequest,
            "invalid event stream request",
        ));
    }
    let captured = match api.capture(&request) {
        Ok(captured) => captured,
        Err(error) => return error_response(&error),
    };
    request.bearer = None;
    req.headers_mut().remove(hyper::header::AUTHORIZATION);
    req.headers_mut().remove(hyper::header::PROXY_AUTHORIZATION);
    req.headers_mut().remove(hyper::header::COOKIE);
    if request.path == "/v1/events" {
        return serve_page_captured(api, request, captured, req).await;
    }
    serve_captured(api, request, captured, req).await
}

/// One ordinary page reuses the stream's exact retained bytes and final frame
/// admission; no extra queue or request context outlives the original operation.
pub(crate) async fn serve_page_captured(
    api: Arc<Api>,
    request: ApiRequest,
    captured: CapturedRequest,
    req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<Body> {
    let prepared = async {
        captured.require_scope(crate::auth::Scope::Admin)?;
        if request.method != "GET"
            || request.path != "/v1/events"
            || req.method() != hyper::Method::GET
            || req.uri().path() != "/v1/events"
            || req
                .headers()
                .get(hyper::header::CONTENT_LENGTH)
                .is_some_and(|length| length != "0")
            || req.headers().contains_key(hyper::header::TRANSFER_ENCODING)
        {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "event pages require GET without a request body",
            ));
        }
        let query = Query::parse(&request.query)?;
        let cursor = crate::server::event_cursor_header(req.headers())?;
        api.event_page_response(&query, cursor, captured.authority().clone())
            .await
    }
    .await;
    let (value, original) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => return error_response(&error),
    };
    let retained = Bytes::from_owner(RetainedFrameBytes {
        bytes: value.body,
        _disclosure: original.clone(),
    });
    // Admitted before the status is chosen: a refused page answers its
    // refusal, not 200 with an empty body (#1365).
    let frame = match admitted_frame((retained, original)) {
        Ok(frame) => frame,
        Err(error) => return error_response(&error),
    };
    let frames = futures_util::stream::iter([Ok::<_, Infallible>(frame)]);
    let mut result = hyper::Response::new(BodyExt::boxed(StreamBody::new(frames)));
    *result.status_mut() = hyper::StatusCode::from_u16(value.status)
        .unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    result.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(value.content_type),
    );
    result
}

pub(crate) async fn serve_captured(
    api: Arc<Api>,
    request: ApiRequest,
    captured: CapturedRequest,
    mut req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<Body> {
    let setup = (|| {
        captured.require_scope(crate::auth::Scope::Admin)?;
        if request.method != "GET"
            || req
                .headers()
                .get(hyper::header::CONTENT_LENGTH)
                .is_some_and(|length| length != "0")
            || req.headers().contains_key(hyper::header::TRANSFER_ENCODING)
        {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "event streams require GET without a request body",
            ));
        }
        let feed = api.event_feed()?;
        let env = api.node.env().clone();
        let query = Query::parse(&request.query)?;
        let header_cursor = crate::server::event_cursor_header(req.headers())?;
        let cursor = feed.cursor(header_cursor.or(query.get("cursor")))?;
        let source = query.get("source").map(str::to_owned);
        Ok::<_, ApiError>((captured.authority().clone(), feed, cursor, source, env))
    })();
    let (authority, feed, cursor, source, env) = match setup {
        Ok(value) => value,
        Err(error) => return error_response(&error),
    };
    if req.uri().path() == "/v1/events/ws" {
        let upgrade = hyper::upgrade::on(&mut req);
        let (parts, _) = req.into_parts();
        let handshake = hyper::Request::from_parts(parts, ());
        let handshake =
            match tokio_tungstenite::tungstenite::handshake::server::create_response(&handshake) {
                Ok(response) => response,
                Err(_) => {
                    return error_response(&ApiError::new(
                        ErrorCode::BadRequest,
                        "invalid event WebSocket handshake",
                    ));
                }
            };
        let first = match first_page(&env, &feed, &cursor, &authority, source.as_deref()).await {
            Ok(page) => page,
            Err(error) => return error_response(&error),
        };
        let (parts, _) = handshake.into_parts();
        let response = hyper::Response::from_parts(parts, Full::new(Bytes::new()).boxed());
        drop(env.clone().spawn("events-websocket", async move {
            let upgraded = tokio::select! {
                biased;
                () = authority.cancelled() => return,
                upgraded = env.timeout(Duration::from_secs(10), upgrade) => match upgraded { Ok(Ok(upgraded)) => upgraded, _ => return },
            };
            let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
                .max_message_size(Some(1024)).max_frame_size(Some(1024))
                .write_buffer_size(4096).max_write_buffer_size(2 << 20);
            let socket = tokio_tungstenite::WebSocketStream::from_raw_socket(hyper_util::rt::TokioIo::new(upgraded), Role::Server, Some(config)).await;
            let (mut output, mut input) = socket.split();
            let (send, mut receive) = tokio::sync::mpsc::channel::<QueuedFrame>(1);
            let source_env = env.clone();
            let source_authority = authority.clone();
            drop(env.spawn("events-source", async move { pump(source_env, feed, cursor, source_authority, source, send, false, first).await; }));
            loop {
                tokio::select! {
                    biased;
                    () = authority.cancelled() => break,
                    incoming = input.next() => match incoming {
                        Some(Ok(Message::Ping(payload))) => {
                            if !send_websocket(&env, &mut output, &authority, Message::Pong(payload)).await { break; }
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        _ => break,
                    },
                    frame = receive.recv() => {
                        let Some((frame, disclosure)) = frame else { break; };
                        let Ok(text) = tokio_tungstenite::tungstenite::Utf8Bytes::try_from(frame) else { break; };
                        if !send_websocket(&env, &mut output, &disclosure, Message::Text(text)).await { break; }
                    }
                }
            }
            drop(receive);
            // Failure or cancellation must drop buffered frames, not flush them
            // in an unguarded close after their retained DATA lease is released.
            drop(output);
        }));
        return response;
    }
    let first = match first_page(&env, &feed, &cursor, &authority, source.as_deref()).await {
        Ok(page) => page,
        Err(error) => return error_response(&error),
    };
    let (send, receive) = tokio::sync::mpsc::channel::<QueuedFrame>(1);
    let stream = body_stream(receive);
    let mut result = hyper::Response::new(http_body_util::BodyExt::boxed(StreamBody::new(stream)));
    result.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/event-stream"),
    );
    result.headers_mut().insert(
        hyper::header::CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
    result.headers_mut().insert(
        "x-accel-buffering",
        hyper::header::HeaderValue::from_static("no"),
    );
    drop(env.clone().spawn(
        "events-sse",
        pump(env, feed, cursor, authority, source, send, true, first),
    ));
    result
}

/// The page a stream opens with. A refresh retires the publication for the
/// window a one-shot page waits out, so the stream waits the same bound
/// before it answers; otherwise `kronik events tail` started during a
/// refresh ends where `kronik events list` succeeds (#1519).
async fn first_page(
    env: &Env,
    feed: &Arc<crate::events::Events>,
    cursor: &ResumeCursor,
    authority: &AuthLease,
    selected_source: Option<&str>,
) -> Result<(Page, AuthLease), ApiError> {
    authority.check()?;
    let source = selected_source
        .or_else(|| feed.source_names().next())
        .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "event sources are unavailable"))?;
    let started = env.clock.monotonic();
    let bound = feed.secret_page_wait();
    let page = async {
        loop {
            match feed.page(cursor, source, 64, authority.clone()).await {
                Err(error)
                    if error.code == ErrorCode::SecretUnavailable
                        && env.clock.monotonic().saturating_sub(started) < bound =>
                {
                    env.clock.sleep(Duration::from_millis(10)).await;
                }
                page => return page,
            }
        }
    };
    tokio::select! {
        biased;
        () = authority.cancelled() => Err(authority.check().err().unwrap_or_else(||
            ApiError::new(ErrorCode::Unauthenticated, "event stream authority was cancelled"))),
        page = page => page,
    }
}

async fn send(
    env: &Env,
    disclosure: &AuthLease,
    output: &tokio::sync::mpsc::Sender<QueuedFrame>,
    frame: Vec<u8>,
) -> bool {
    let permit = tokio::select! {
        biased;
        () = disclosure.cancelled() => return false,
        result = env.timeout(SEND_TIMEOUT, output.reserve()) => match result {
            Ok(Ok(permit)) => permit,
            _ => return false,
        },
    };
    let frame = Bytes::from_owner(RetainedFrameBytes {
        bytes: frame,
        _disclosure: disclosure.clone(),
    });
    let mut queued = Some((permit, frame, disclosure.clone()));
    disclosure
        .admit(&mut || {
            let Some((permit, frame, disclosure)) = queued.take() else {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    "event frame was already admitted",
                ));
            };
            permit.send((frame, disclosure));
            Ok(())
        })
        .is_ok()
}

// A refresh refuses a page's publication at once. A reserve that takes this
// long is a stuck consumer, and the stream ends as it did before a refresh
// was retried.
const STALE_ADMIT: Duration = Duration::from_secs(1);

enum AfterSend {
    Queued,
    Retry,
    Stop,
}

/// Sleeps while a refresh replaces the inventory. False when the body closed,
/// the caller was revoked, or the wait a mutation gets has run out.
async fn pause_for_coverage(
    env: &Env,
    authority: &AuthLease,
    output: &tokio::sync::mpsc::Sender<QueuedFrame>,
    deadline: &mut Option<Duration>,
    wait: Duration,
) -> bool {
    if output.is_closed() || authority.check().is_err() {
        return false;
    }
    let deadline = *deadline.get_or_insert_with(|| env.clock.monotonic().saturating_add(wait));
    if env.clock.monotonic() >= deadline {
        return false;
    }
    tokio::select! {
        biased;
        () = authority.cancelled() => false,
        () = output.closed() => false,
        () = env.clock.sleep(Duration::from_millis(10)) => env.clock.monotonic() < deadline,
    }
}

#[allow(clippy::too_many_arguments)]
async fn publish_frame(
    env: &Env,
    authority: &AuthLease,
    disclosure: &AuthLease,
    output: &tokio::sync::mpsc::Sender<QueuedFrame>,
    frame: Vec<u8>,
    sse: bool,
    deadline: &mut Option<Duration>,
    wait: Duration,
) -> AfterSend {
    let started = env.clock.monotonic();
    if send(env, disclosure, output, frame).await {
        *deadline = None;
        return AfterSend::Queued;
    }
    if output.is_closed()
        || authority.check().is_err()
        || env.clock.monotonic().saturating_sub(started) >= STALE_ADMIT
    {
        return AfterSend::Stop;
    }
    if pause_for_coverage(env, authority, output, deadline, wait).await {
        return AfterSend::Retry;
    }
    if authority.check().is_ok() && !output.is_closed() {
        let error = ApiError::new(
            ErrorCode::SecretUnavailable,
            "The retained secret identity or value is unavailable",
        );
        let _ = send(env, authority, output, failure_bytes(&error, sse)).await;
    }
    AfterSend::Stop
}

// One event-stream pump's plumbing: env, feed, cursor and its first page.
// A refresh retires the publication a page already captured. The next one
// serves the same events; ending the stream made every client reconnect for
// a window a mutation waits out (#1228).
#[allow(clippy::too_many_arguments)]
async fn pump(
    env: Env,
    feed: Arc<crate::events::Events>,
    mut cursor: ResumeCursor,
    authority: AuthLease,
    selected_source: Option<String>,
    output: tokio::sync::mpsc::Sender<QueuedFrame>,
    sse: bool,
    first: (Page, AuthLease),
) {
    let mut first = Some(first);
    let wait = feed.secret_page_wait();
    let follows_native = selected_source
        .as_deref()
        .is_none_or(|source| source == crate::events::NATIVE);
    let mut coverage_deadline = None;
    'round: loop {
        let mut more = false;
        let mut at_rest = true;
        for source in feed.source_names().filter(|source| {
            selected_source
                .as_deref()
                .is_none_or(|selected| selected == *source)
        }) {
            if first.is_none() && feed.idle(source, &cursor) {
                continue;
            }
            let page = match first.take() {
                Some(page) => Ok(page),
                None => tokio::select! {
                    biased;
                    () = authority.cancelled() => return,
                    page = feed.page(&cursor, source, 64, authority.clone()) => page,
                },
            };
            let (page, disclosure) = match page {
                Ok(page) => page,
                Err(error) if error.code == ErrorCode::SecretUnavailable => {
                    if pause_for_coverage(&env, &authority, &output, &mut coverage_deadline, wait)
                        .await
                    {
                        continue 'round;
                    }
                    if authority.check().is_ok() && !output.is_closed() {
                        let _ = send(&env, &authority, &output, failure_bytes(&error, sse)).await;
                    }
                    return;
                }
                Err(error) => {
                    let _ = send(&env, &authority, &output, failure_bytes(&error, sse)).await;
                    return;
                }
            };
            for event in &page.events {
                let frame = if sse {
                    kronik_fleet::events::sse_event(event, &cursor).map(String::into_bytes)
                } else {
                    event.body()
                };
                let Ok(frame) = frame else {
                    return;
                };
                match publish_frame(
                    &env,
                    &authority,
                    &disclosure,
                    &output,
                    frame,
                    sse,
                    &mut coverage_deadline,
                    wait,
                )
                .await
                {
                    AfterSend::Queued => {}
                    AfterSend::Retry => continue 'round,
                    AfterSend::Stop => return,
                }
                let Ok(next) = kronik_fleet::events::resume_after(event, &cursor) else {
                    return;
                };
                cursor = next;
            }
            if page.cursor != cursor || page.gap.is_some() {
                let frame = if sse {
                    kronik_fleet::events::sse_cursor(&page).map(String::into_bytes)
                } else {
                    serde_json::to_vec(&serde_json::json!({"type":if page.gap.is_some(){"gap"}else{"cursor"},"page":page})).map_err(|_| "events_encode".to_owned())
                };
                let Ok(frame) = frame else {
                    return;
                };
                match publish_frame(
                    &env,
                    &authority,
                    &disclosure,
                    &output,
                    frame,
                    sse,
                    &mut coverage_deadline,
                    wait,
                )
                .await
                {
                    AfterSend::Queued => {}
                    AfterSend::Retry => continue 'round,
                    AfterSend::Stop => return,
                }
            }
            at_rest &= page.cursor == cursor && page.gap.is_none();
            cursor = page.cursor;
            more |= page.more;
        }
        if !more {
            // A stream at rest that follows the native source waits for its
            // next record to be applied instead of capturing a reader every
            // tick (#1908). After a round that read records it keeps the
            // tick, so traffic does not speed the stream up. The tick bounds
            // the wait too: a cluster's other sources are polled.
            let next = (at_rest && follows_native)
                .then(|| feed.native_at_head(&cursor))
                .flatten();
            tokio::select! {
                biased;
                () = authority.cancelled() => return,
                () = output.closed() => return,
                _ = env.timeout(IDLE, feed.wait_applied(next)) => {}
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use kronik_core::ids::SourcePos;
    use kronik_fleet::events::{Identity, Position, ResumeCursor};

    /// The daemon publishes its certified secret inventory from a background
    /// task; the stream fixtures wait until that publication is settled, so a
    /// page prepared here is not rotated away by the first background pass.
    async fn published_inventory(node: &std::sync::Arc<kronik_sched::Node>) {
        let operator = node.local_operator_authority().unwrap();
        let mut stable = 0;
        for _ in 0..400 {
            let complete = node
                .secret_backends()
                .iter()
                .any(|backend| backend.configured && backend.inventory_complete);
            let ok = complete
                && node
                    .refresh_secret_inventory(operator.clone())
                    .await
                    .is_ok()
                && node.secret_values().is_ok();
            stable = if ok { stable + 1 } else { 0 };
            if stable == 3 {
                return;
            }
            node.env()
                .clock
                .sleep(std::time::Duration::from_millis(10))
                .await;
        }
        panic!("the daemon's certified secret inventory never published");
    }

    /// A stream's first page. It waits out the daemon's first certified
    /// secret inventory as a stream does (#1519); every other outcome is
    /// returned untouched.
    async fn page_after_publication(
        node: &std::sync::Arc<kronik_sched::Node>,
        feed: &std::sync::Arc<crate::events::Events>,
        cursor: &kronik_fleet::events::ResumeCursor,
        authority: &kronik_core::authority::AuthLease,
        source: Option<&str>,
    ) -> Result<
        (
            kronik_fleet::events::Page,
            kronik_core::authority::AuthLease,
        ),
        kronik_core::error::ApiError,
    > {
        super::first_page(node.env(), feed, cursor, authority, source).await
    }

    /// An explicit refresh kept from the original test intent, settled against
    /// the background publisher.
    async fn refresh_settled(node: &std::sync::Arc<kronik_sched::Node>) {
        let operator = node.local_operator_authority().unwrap();
        for _ in 0..400 {
            if node
                .refresh_secret_inventory(operator.clone())
                .await
                .is_ok()
                && node.secret_values().is_ok()
            {
                return;
            }
            node.env()
                .clock
                .sleep(std::time::Duration::from_millis(5))
                .await;
        }
        panic!("the daemon's certified secret inventory never published");
    }

    #[tokio::test]
    async fn invalid_resume_is_rejected_before_successful_stream_headers() {
        let data = tempfile::tempdir().unwrap();
        let node = kronik_sched::start_local(
            kronik_core::env::Env::real(tokio::runtime::Handle::current()),
            data.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let identity = Identity {
            installation: "11".repeat(32),
            branch: node.branch().to_owned(),
        };
        let feed = std::sync::Arc::new(
            crate::events::Events::native(identity.clone(), node.clone()).unwrap(),
        );
        let api = crate::Api::new(node.clone());
        let request = crate::ApiRequest {
            method: "GET".into(),
            path: "/v1/events".into(),
            query: String::new(),
            body: Vec::new(),
            token_id: "unix:uid=0".into(),
            bearer: None,
        };
        let captured = api.capture(&request).unwrap();
        published_inventory(&node).await;
        let mut cursor = kronik_fleet::events::ResumeCursor::new(identity);
        cursor
            .rewind(Position {
                source: SourcePos::Actor {
                    shard: None,
                    lsn: node.applied_lsn() + 2,
                },
                subindex: 0,
            })
            .unwrap();
        let error = page_after_publication(&node, &feed, &cursor, captured.authority(), None)
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, kronik_core::error::ErrorCode::BadRequest);
        assert_eq!(
            crate::server::error_response(&error).status(),
            hyper::StatusCode::BAD_REQUEST
        );
        assert!(
            page_after_publication(
                &node,
                &feed,
                &kronik_fleet::events::ResumeCursor::new(feed.identity.clone()),
                captured.authority(),
                None
            )
            .await
            .is_ok()
        );
        let error = page_after_publication(
            &node,
            &feed,
            &kronik_fleet::events::ResumeCursor::new(feed.identity.clone()),
            captured.authority(),
            Some("actor-0"),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(error.code, kronik_core::error::ErrorCode::BadRequest);
    }

    #[tokio::test]
    async fn revoke_while_the_real_stream_buffer_is_full_never_enqueues_the_frame() {
        use crate::auth::{Authenticator as _, Scope};
        use crate::tokens::{Change, TokenAuthenticator, TokenStore};
        let data = tempfile::tempdir().unwrap();
        let node = kronik_sched::start_local(
            kronik_core::env::Env::real(tokio::runtime::Handle::current()),
            data.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let mut tokens = TokenStore::open_file(&data.path().join("tokens.db")).unwrap();
        tokens
            .bind_before_any_issuer(node.publication_domain())
            .unwrap();
        tokens
            .bind_execution_before_any_issuer(
                &node.publication_domain(),
                node.local_operator_authority().unwrap(),
            )
            .unwrap();
        let tokens = std::sync::Arc::new(tokens);
        let change = Change {
            wall_ms: 1,
            by: "fixture",
            reason: "test stream revocation",
        };
        let (_, secret) = tokens
            .create("reader", [Scope::Read].into(), [7; 32], &change, false)
            .unwrap();
        let mut request = crate::ApiRequest {
            method: "GET".into(),
            path: "/v1/events".into(),
            query: String::new(),
            body: Vec::new(),
            token_id: "tcp:fixture".into(),
            bearer: secret,
        };
        let authenticator = TokenAuthenticator::new(tokens.clone());
        let captured = authenticator.capture(&request, Scope::Read).unwrap();
        let env = node.env().clone();
        let (output, mut input) = tokio::sync::mpsc::channel(1);
        output
            .send((
                bytes::Bytes::from_static(b"existing"),
                captured.authority().clone(),
            ))
            .await
            .unwrap();
        let denied = super::send(&env, captured.authority(), &output, b"denied".to_vec());
        tokio::pin!(denied);
        assert!(matches!(
            std::future::Future::poll(
                denied.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            ),
            std::task::Poll::Pending
        ));
        tokens.revoke("reader", &change, false).unwrap();
        assert_eq!(input.recv().await.unwrap().0, b"existing".as_slice());
        assert!(!denied.await);
        assert!(input.try_recv().is_err());
        let (_, following) = tokens
            .create("following", [Scope::Read].into(), [8; 32], &change, false)
            .unwrap();
        request.bearer = following;
        let following = authenticator.capture(&request, Scope::Read).unwrap();
        assert!(super::send(&env, following.authority(), &output, b"following".to_vec()).await);
        assert_eq!(
            super::admitted_frame(input.recv().await.unwrap())
                .unwrap()
                .into_data()
                .unwrap(),
            b"following".as_slice()
        );
        assert!(input.try_recv().is_err());
    }

    #[tokio::test]
    async fn same_fingerprint_refresh_denies_waiting_and_queued_page_disclosures() {
        let data = tempfile::tempdir().unwrap();
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let node = kronik_sched::start_local(
            env.clone(),
            data.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let api = crate::Api::new(node.clone());
        let request = crate::ApiRequest {
            method: "GET".into(),
            path: "/v1/events/stream".into(),
            query: String::new(),
            body: Vec::new(),
            token_id: "unix:uid=0".into(),
            bearer: None,
        };
        let captured = api.capture(&request).unwrap();
        published_inventory(&node).await;
        let fingerprint = node.native_secret_snapshot().unwrap().fingerprint;
        let feed = std::sync::Arc::new(
            crate::events::Events::native(
                Identity {
                    installation: "11".repeat(32),
                    branch: node.branch().to_owned(),
                },
                node.clone(),
            )
            .unwrap(),
        );
        let cursor = kronik_fleet::events::ResumeCursor::new(feed.identity.clone());
        let (page, disclosure) =
            page_after_publication(&node, &feed, &cursor, captured.authority(), None)
                .await
                .unwrap();
        let (output, mut input) = tokio::sync::mpsc::channel(1);
        output
            .send((
                bytes::Bytes::from_static(b"occupied"),
                captured.authority().clone(),
            ))
            .await
            .unwrap();
        let denied = super::send(
            &env,
            &disclosure,
            &output,
            serde_json::to_vec(&page).unwrap(),
        );
        tokio::pin!(denied);
        assert!(matches!(
            std::future::Future::poll(
                denied.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            ),
            std::task::Poll::Pending
        ));
        refresh_settled(&node).await;
        assert_eq!(
            fingerprint,
            node.native_secret_snapshot().unwrap().fingerprint
        );
        assert!(
            captured.authority().check().is_ok(),
            "catalogue refresh does not revoke the ordinary caller"
        );
        assert_eq!(input.recv().await.unwrap().0, b"occupied".as_slice());
        assert!(
            !denied.await,
            "capacity becoming ready must not publish a page under its old catalogue"
        );
        assert!(input.try_recv().is_err());

        let (page, disclosure) =
            page_after_publication(&node, &feed, &cursor, captured.authority(), None)
                .await
                .unwrap();
        assert!(
            super::send(
                &env,
                &disclosure,
                &output,
                serde_json::to_vec(&page).unwrap()
            )
            .await
        );
        refresh_settled(&node).await;
        assert_eq!(
            fingerprint,
            node.native_secret_snapshot().unwrap().fingerprint
        );
        assert!(
            super::admitted_frame(input.recv().await.unwrap()).is_err(),
            "an already-buffered page still needs the same live DATA publication at the HTTP body boundary"
        );

        let (page, disclosure) =
            page_after_publication(&node, &feed, &cursor, captured.authority(), None)
                .await
                .unwrap();
        let expected = serde_json::to_vec(&page).unwrap();
        assert!(super::send(&env, &disclosure, &output, expected.clone()).await);
        let delivered = super::admitted_frame(input.recv().await.unwrap())
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(delivered, expected);
    }

    /// A refresh retires the publication a page already captured. The stream
    /// waits for the next one and delivers what was recorded after it, instead
    /// of ending with SECRET_UNAVAILABLE (#1228).
    #[tokio::test]
    async fn a_secrets_refresh_does_not_end_the_stream() {
        let data = tempfile::tempdir().unwrap();
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let node = kronik_sched::start_local(env.clone(), data.path(), Default::default())
            .await
            .unwrap();
        let api = crate::Api::new(node.clone());
        let request = crate::ApiRequest {
            method: "GET".into(),
            path: "/v1/events/stream".into(),
            query: String::new(),
            body: Vec::new(),
            token_id: "unix:uid=0".into(),
            bearer: None,
        };
        let captured = api.capture(&request).unwrap();
        published_inventory(&node).await;
        let original = node.local_operator_authority().unwrap();
        let audit = |reason: &str| kronik_proto::log::v1::Audit {
            token_id: "unix:uid=0".into(),
            reason: reason.into(),
            wall_time_ms: env.clock.wall_ms(),
        };
        node.record_audit_event_authorized(
            "test.before-refresh",
            "fixture",
            Default::default(),
            audit("before the refresh"),
            original.clone(),
        )
        .await
        .unwrap();
        let feed = std::sync::Arc::new(
            crate::events::Events::native(
                Identity {
                    installation: "11".repeat(32),
                    branch: node.branch().to_owned(),
                },
                node.clone(),
            )
            .unwrap(),
        );
        let api = std::sync::Arc::new(api.with_event_feed(feed.clone()));
        let cursor = kronik_fleet::events::ResumeCursor::new(feed.identity.clone());
        let (page, disclosure) =
            page_after_publication(&node, &feed, &cursor, captured.authority(), None)
                .await
                .unwrap();
        assert!(!page.events.is_empty());
        let window = node.hold_secret_rebuild_window().await.unwrap();
        let listed = {
            let api = api.clone();
            let authority = captured.authority().clone();
            tokio::spawn(async move {
                let query = crate::Query::parse("limit=8").unwrap();
                api.event_page_response(&query, None, authority).await
            })
        };
        let (send, mut receive) = tokio::sync::mpsc::channel(1);
        let running = env.spawn(
            "events-coverage",
            super::pump(
                env.clone(),
                feed,
                cursor,
                captured.authority().clone(),
                None,
                send,
                true,
                (page, disclosure),
            ),
        );
        env.clock.sleep(std::time::Duration::from_millis(500)).await;
        match receive.try_recv() {
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                panic!("the pump ended while the secret inventory was retired");
            }
            Ok(frame) => panic!(
                "the pump published during the inventory window: {}",
                String::from_utf8_lossy(frame.0.as_ref())
            ),
        }
        drop(window);
        refresh_settled(&node).await;
        let (listed, _) = listed
            .await
            .unwrap()
            .expect("events list waits out the refresh");
        assert_eq!(
            listed.status,
            200,
            "{}",
            String::from_utf8_lossy(&listed.body)
        );
        assert!(
            !listed
                .body
                .windows(19)
                .any(|window| window == b"SECRET_UNAVAILABLE"),
            "events list answered SECRET_UNAVAILABLE: {}",
            String::from_utf8_lossy(&listed.body)
        );
        node.record_audit_event_authorized(
            "test.coverage-survived",
            "fixture",
            Default::default(),
            audit("after the refresh"),
            original,
        )
        .await
        .unwrap();
        let mut saw = false;
        for _ in 0..20 {
            let frame = env
                .timeout(std::time::Duration::from_secs(1), receive.recv())
                .await
                .expect("the pump did not resume after the inventory returned")
                .expect("the pump ended after the inventory returned");
            let frame = super::admitted_frame(frame).unwrap_or_else(|error| {
                panic!("a resumed frame was refused: {error:?}");
            });
            let bytes = frame.into_data().unwrap();
            assert!(
                !bytes
                    .windows(19)
                    .any(|window| window == b"SECRET_UNAVAILABLE"),
                "the stream ended with SECRET_UNAVAILABLE: {}",
                String::from_utf8_lossy(&bytes)
            );
            if bytes
                .windows(22)
                .any(|window| window == b"test.coverage-survived")
            {
                saw = true;
                break;
            }
        }
        assert!(saw, "the event recorded after the refresh never arrived");
        drop(receive);
        env.timeout(std::time::Duration::from_secs(2), running)
            .await
            .expect("the pump ignored its closed body");
    }

    /// A node with one recorded audit event, its settled inventory, an event
    /// feed and a captured operator stream request.
    async fn refresh_fixture() -> (
        tempfile::TempDir,
        std::sync::Arc<kronik_sched::Node>,
        std::sync::Arc<crate::events::Events>,
        crate::CapturedRequest,
    ) {
        let data = tempfile::tempdir().unwrap();
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let node = kronik_sched::start_local(env.clone(), data.path(), Default::default())
            .await
            .unwrap();
        let api = crate::Api::new(node.clone());
        let captured = api
            .capture(&crate::ApiRequest {
                method: "GET".into(),
                path: "/v1/events/stream".into(),
                query: String::new(),
                body: Vec::new(),
                token_id: "unix:uid=0".into(),
                bearer: None,
            })
            .unwrap();
        published_inventory(&node).await;
        node.record_audit_event_authorized(
            "test.before-refresh",
            "fixture",
            Default::default(),
            kronik_proto::log::v1::Audit {
                token_id: "unix:uid=0".into(),
                reason: "before the refresh".into(),
                wall_time_ms: env.clock.wall_ms(),
            },
            node.local_operator_authority().unwrap(),
        )
        .await
        .unwrap();
        let feed = std::sync::Arc::new(
            crate::events::Events::native(
                Identity {
                    installation: "11".repeat(32),
                    branch: node.branch().to_owned(),
                },
                node.clone(),
            )
            .unwrap(),
        );
        (data, node, feed, captured)
    }

    /// A stream opened while a refresh has retired the inventory waits for
    /// it, as `GET /v1/events` does, and then streams; it does not answer
    /// SECRET_UNAVAILABLE before the pump starts (#1519).
    #[tokio::test]
    async fn a_stream_opened_during_a_secrets_refresh_waits_for_it() {
        let (_data, node, feed, captured) = refresh_fixture().await;
        let env = node.env().clone();
        let window = node.hold_secret_rebuild_window().await.unwrap();
        let cursor = kronik_fleet::events::ResumeCursor::new(feed.identity.clone());
        let opening = {
            let (env, feed, cursor) = (env.clone(), feed.clone(), cursor.clone());
            let authority = captured.authority().clone();
            tokio::spawn(
                async move { super::first_page(&env, &feed, &cursor, &authority, None).await },
            )
        };
        env.clock.sleep(std::time::Duration::from_millis(500)).await;
        assert!(
            !opening.is_finished(),
            "the stream answered during the inventory window: {:?}",
            opening.await.unwrap().err()
        );
        drop(window);
        refresh_settled(&node).await;
        let (page, disclosure) = env
            .timeout(std::time::Duration::from_secs(10), opening)
            .await
            .expect("the stream never opened after the inventory returned")
            .unwrap()
            .expect("the stream opens once the inventory returns");
        assert!(!page.events.is_empty());
        let (send, mut receive) = tokio::sync::mpsc::channel(1);
        let running = env.spawn(
            "events-opened-in-refresh",
            super::pump(
                env.clone(),
                feed,
                cursor,
                captured.authority().clone(),
                None,
                send,
                true,
                (page, disclosure),
            ),
        );
        let mut saw = false;
        for _ in 0..20 {
            let frame = env
                .timeout(std::time::Duration::from_secs(5), receive.recv())
                .await
                .expect("the opened stream sent nothing")
                .expect("the opened stream ended");
            let bytes = super::admitted_frame(frame).unwrap().into_data().unwrap();
            if bytes
                .windows(19)
                .any(|window| window == b"test.before-refresh")
            {
                saw = true;
                break;
            }
        }
        assert!(saw, "the opened stream never delivered the recorded event");
        drop(receive);
        env.timeout(std::time::Duration::from_secs(2), running)
            .await
            .expect("the pump ignored its closed body");
    }

    /// A refresh that outlasts the bound a page waits still refuses a new
    /// stream with SECRET_UNAVAILABLE, and only after that bound (#1519).
    #[tokio::test]
    async fn a_refresh_past_the_bound_refuses_a_new_stream() {
        let (_data, node, feed, captured) = refresh_fixture().await;
        let env = node.env().clone();
        let window = node.hold_secret_rebuild_window().await.unwrap();
        let cursor = kronik_fleet::events::ResumeCursor::new(feed.identity.clone());
        let started = env.clock.monotonic();
        let error = super::first_page(&env, &feed, &cursor, captured.authority(), None)
            .await
            .err()
            .expect("a stream opened while the inventory stayed retired");
        let waited = env.clock.monotonic().saturating_sub(started);
        drop(window);
        assert_eq!(error.code, kronik_core::error::ErrorCode::SecretUnavailable);
        assert_eq!(
            crate::server::error_response(&error).status(),
            hyper::StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            waited >= feed.secret_page_wait(),
            "the stream answered after {waited:?}, before {:?}",
            feed.secret_page_wait()
        );
    }

    struct Denied;
    impl kronik_core::authority::Authority for Denied {
        fn check(&self) -> Result<(), kronik_core::error::ApiError> {
            Err(kronik_core::error::ApiError::new(
                kronik_core::error::ErrorCode::Unauthenticated,
                "the fixture authority was revoked",
            ))
        }
        fn cancelled(&self) -> kronik_core::env::BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
        fn admit(
            &self,
            _: &mut dyn FnMut() -> Result<(), kronik_core::error::ApiError>,
        ) -> Result<(), kronik_core::error::ApiError> {
            self.check()
        }
    }

    #[tokio::test]
    async fn a_denied_sse_frame_reports_its_code_instead_of_closing_empty() {
        use futures_util::StreamExt as _;
        let (send, receive) = tokio::sync::mpsc::channel(1);
        send.send((
            bytes::Bytes::from_static(b"private-event-bytes"),
            std::sync::Arc::new(Denied) as kronik_core::authority::AuthLease,
        ))
        .await
        .unwrap();
        drop(send);
        let body = super::body_stream(receive);
        futures_util::pin_mut!(body);
        let frame = body.next().await.unwrap().unwrap().into_data().unwrap();
        let frame = std::str::from_utf8(&frame).unwrap();
        assert!(frame.starts_with("event: error\ndata: "), "{frame}");
        assert!(frame.contains("\"code\":\"UNAUTHENTICATED\""), "{frame}");
        assert!(!frame.contains("private-event-bytes"), "{frame}");
        assert!(body.next().await.is_none());
    }

    #[tokio::test]
    async fn a_silently_stopped_sse_pump_reports_a_stable_unavailable() {
        use futures_util::StreamExt as _;
        let (send, receive) = tokio::sync::mpsc::channel::<super::QueuedFrame>(1);
        drop(send);
        let body = super::body_stream(receive);
        futures_util::pin_mut!(body);
        let frame = body.next().await.unwrap().unwrap().into_data().unwrap();
        let frame = std::str::from_utf8(&frame).unwrap();
        assert!(frame.starts_with("event: error\ndata: "), "{frame}");
        assert!(frame.contains("\"code\":\"UNAVAILABLE\""), "{frame}");
        assert!(body.next().await.is_none());
    }

    #[test]
    fn sse_and_websocket_error_frames_are_the_stable_error_json() {
        let error = kronik_core::error::ApiError::new(
            kronik_core::error::ErrorCode::SecretUnavailable,
            "the secret sk-fixture-value is unavailable",
        );
        let sse = String::from_utf8(super::failure_bytes(&error, true)).unwrap();
        let sse = sse
            .strip_prefix("event: error\ndata: ")
            .and_then(|data| data.strip_suffix("\n\n"))
            .unwrap_or_else(|| panic!("not one SSE error event: {sse:?}"));
        let websocket = super::failure_bytes(&error, false);
        for frame in [sse.as_bytes(), &websocket] {
            let frame: serde_json::Value = serde_json::from_slice(frame).unwrap();
            assert_eq!(
                frame,
                serde_json::json!({"error": {
                    "code": "SECRET_UNAVAILABLE",
                    "message": "event stream unavailable",
                    "hint": "Reconnect with the last acknowledged cursor after resolving the failure.",
                    "docs": "kronik explain SECRET_UNAVAILABLE",
                }})
            );
        }
    }

    #[tokio::test]
    async fn an_admitted_terminal_error_is_not_followed_by_a_second_one() {
        use futures_util::StreamExt as _;
        struct Allowed;
        impl kronik_core::authority::Authority for Allowed {
            fn check(&self) -> Result<(), kronik_core::error::ApiError> {
                Ok(())
            }
            fn cancelled(&self) -> kronik_core::env::BoxFuture<'static, ()> {
                Box::pin(std::future::pending())
            }
            fn admit(
                &self,
                effect: &mut dyn FnMut() -> Result<(), kronik_core::error::ApiError>,
            ) -> Result<(), kronik_core::error::ApiError> {
                effect()
            }
        }
        let (send, receive) = tokio::sync::mpsc::channel(1);
        send.send((
            bytes::Bytes::from(super::failure_bytes(
                &kronik_core::error::ApiError::new(
                    kronik_core::error::ErrorCode::Unavailable,
                    "the fixture source stopped",
                ),
                true,
            )),
            std::sync::Arc::new(Allowed) as kronik_core::authority::AuthLease,
        ))
        .await
        .unwrap();
        drop(send);
        let body = super::body_stream(receive);
        futures_util::pin_mut!(body);
        let frame = body.next().await.unwrap().unwrap().into_data().unwrap();
        assert!(frame.starts_with(b"event: error\n"));
        assert!(body.next().await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fifty_catch_up_runs_deliver_every_admitted_frame() {
        let data = tempfile::tempdir().unwrap();
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let node = kronik_sched::start_local(
            env.clone(),
            data.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let api = crate::Api::new(node.clone());
        let request = crate::ApiRequest {
            method: "GET".into(),
            path: "/v1/events/stream".into(),
            query: String::new(),
            body: Vec::new(),
            token_id: "unix:uid=0".into(),
            bearer: None,
        };
        let captured = api.capture(&request).unwrap();
        published_inventory(&node).await;
        let original = node.local_operator_authority().unwrap();
        for index in 0..3 {
            node.record_audit_event_authorized(
                "test.catch-up",
                "fixture",
                Default::default(),
                kronik_proto::log::v1::Audit {
                    token_id: "unix:uid=0".into(),
                    reason: format!("catch-up frame {index}"),
                    wall_time_ms: env.clock.wall_ms(),
                },
                original.clone(),
            )
            .await
            .unwrap();
        }
        let identity = Identity {
            installation: "11".repeat(32),
            branch: node.branch().to_owned(),
        };
        let feed = std::sync::Arc::new(
            crate::events::Events::native(identity.clone(), node.clone()).unwrap(),
        );
        let cursor = kronik_fleet::events::ResumeCursor::new(identity);
        let (page, disclosure) =
            page_after_publication(&node, &feed, &cursor, captured.authority(), None)
                .await
                .unwrap();
        assert!(page.events.len() >= 3, "{:?}", page.events.len());
        for run in 0..50 {
            let (send, mut receive) = tokio::sync::mpsc::channel(1);
            let running = env.spawn(
                "events-catch-up",
                super::pump(
                    env.clone(),
                    feed.clone(),
                    cursor.clone(),
                    captured.authority().clone(),
                    None,
                    send,
                    true,
                    (page.clone(), disclosure.clone()),
                ),
            );
            for index in 0..page.events.len() {
                let frame = env
                    .timeout(std::time::Duration::from_secs(2), receive.recv())
                    .await
                    .unwrap_or_else(|_| panic!("run {run} frame {index}: the pump stalled"))
                    .unwrap_or_else(|| panic!("run {run} frame {index}: the pump ended early"));
                let frame = super::admitted_frame(frame).unwrap_or_else(|error| {
                    panic!("run {run} frame {index}: admission failed with {error:?}")
                });
                assert!(
                    frame
                        .data_ref()
                        .is_some_and(|data| data.starts_with(b"id: ")),
                    "run {run} frame {index}: unexpected SSE frame"
                );
            }
            drop(receive);
            env.timeout(std::time::Duration::from_secs(2), running)
                .await
                .expect("the pump ignored its closed body");
        }
    }

    #[tokio::test]
    async fn public_http_entry_captures_the_actual_stream_route_and_denies_read_only_tokens() {
        use crate::auth::Scope;
        use crate::tokens::{Change, TokenStore};
        use std::convert::Infallible;
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let data = tempfile::tempdir().unwrap();
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let node = kronik_sched::start_local(env.clone(), data.path(), Default::default())
            .await
            .unwrap();
        let mut store = TokenStore::open_file(&data.path().join("tokens.db")).unwrap();
        store
            .bind_before_any_issuer(node.publication_domain())
            .unwrap();
        let store = Arc::new(store);
        let api = Arc::new(crate::Api::new(node).with_tokens(store.clone()).unwrap());
        let change = Change {
            wall_ms: 1,
            by: "fixture",
            reason: "test ordinary event stream capture",
        };
        let (_, secret) = store
            .create("read-only", [Scope::Read].into(), [9; 32], &change, false)
            .unwrap();
        for (normalized, incoming, status, code) in [
            ("/v1/health", "/v1/health", 400, "BAD_REQUEST"),
            ("/v1/events/stream", "/v1/events/ws", 400, "BAD_REQUEST"),
            (
                "/v1/events/stream",
                "/v1/events/stream",
                403,
                "SCOPE_MISSING",
            ),
        ] {
            let request = crate::ApiRequest {
                method: "GET".into(),
                path: normalized.into(),
                query: String::new(),
                body: Vec::new(),
                token_id: "tcp:fixture".into(),
                bearer: secret.clone(),
            };
            let (mut client, server) = tokio::io::duplex(8192);
            let endpoint = api.clone();
            let service = hyper::service::service_fn(move |raw| {
                let endpoint = endpoint.clone();
                let request = request.clone();
                async move { Ok::<_, Infallible>(super::serve(endpoint, request, raw).await) }
            });
            let worker = env.spawn("events-http-capture-test", async move {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                    .await
            });
            let wire = tokio::time::timeout(Duration::from_secs(3), async {
                client.write_all(format!("GET {incoming} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .as_bytes()).await.unwrap();
                let mut wire = Vec::new();
                (&mut client).take(8192).read_to_end(&mut wire).await.unwrap();
                worker.await.unwrap().unwrap();
                wire
            }).await.unwrap();
            assert!(wire.starts_with(format!("HTTP/1.1 {status} ").as_bytes()));
            let body = wire
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
                .unwrap()
                + 4;
            let error: serde_json::Value = serde_json::from_slice(&wire[body..]).unwrap();
            assert_eq!(error["error"]["code"], code);
        }
    }

    /// The caller is revoked after its page is built and before the page's
    /// frame is admitted: the answer is that refusal, not 200 with an empty
    /// body (#1365).
    #[tokio::test]
    async fn a_page_refused_at_admission_answers_the_refusal_instead_of_an_empty_200() {
        use crate::auth::Scope;
        use crate::tokens::{Change, TokenStore};
        use kronik_core::authority::{AuthLease, Authority};
        use kronik_core::error::ApiError;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        struct RevokedAtAdmission {
            inner: AuthLease,
            store: Arc<TokenStore>,
        }
        impl Authority for RevokedAtAdmission {
            fn check(&self) -> Result<(), ApiError> {
                self.inner.check()
            }
            fn cancelled(&self) -> kronik_core::env::BoxFuture<'static, ()> {
                self.inner.cancelled()
            }
            fn admit(
                &self,
                effect: &mut dyn FnMut() -> Result<(), ApiError>,
            ) -> Result<(), ApiError> {
                let change = Change {
                    wall_ms: 2,
                    by: "fixture",
                    reason: "revoke the page's caller before admission",
                };
                self.store.revoke("admin", &change, false).unwrap();
                self.inner.admit(effect)
            }
        }

        let data = tempfile::tempdir().unwrap();
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let node = kronik_sched::start_local(env.clone(), data.path(), Default::default())
            .await
            .unwrap();
        let mut store = TokenStore::open_file(&data.path().join("tokens.db")).unwrap();
        store
            .bind_before_any_issuer(node.publication_domain())
            .unwrap();
        let store = Arc::new(store);
        let feed = Arc::new(
            crate::events::Events::native(
                Identity {
                    installation: "11".repeat(32),
                    branch: node.branch().to_owned(),
                },
                node.clone(),
            )
            .unwrap(),
        );
        let api = Arc::new(
            crate::Api::new(node.clone())
                .with_tokens(store.clone())
                .unwrap()
                .with_event_feed(feed),
        );
        let change = Change {
            wall_ms: 1,
            by: "fixture",
            reason: "test a refused event page",
        };
        let (_, secret) = store
            .create("admin", [Scope::Admin].into(), [9; 32], &change, false)
            .unwrap();
        let request = crate::ApiRequest {
            method: "GET".into(),
            path: "/v1/events".into(),
            query: String::new(),
            body: Vec::new(),
            token_id: "tcp:fixture".into(),
            bearer: secret,
        };
        let live = api.capture(&request).unwrap();
        published_inventory(&node).await;
        let exchange = |captured: crate::CapturedRequest| {
            let (api, request, env) = (api.clone(), request.clone(), env.clone());
            async move {
                let (mut client, server) = tokio::io::duplex(1 << 16);
                let service = hyper::service::service_fn(move |raw| {
                    let (api, request, captured) = (api.clone(), request.clone(), captured.clone());
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            super::serve_page_captured(api, request, captured, raw).await,
                        )
                    }
                });
                let worker = env.spawn("events-page-admission-test", async move {
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                        .await
                });
                client
                    .write_all(
                        b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut wire = Vec::new();
                client.read_to_end(&mut wire).await.unwrap();
                worker.await.unwrap().unwrap();
                String::from_utf8(wire).unwrap()
            }
        };

        let wire = tokio::time::timeout(std::time::Duration::from_secs(10), exchange(live.clone()))
            .await
            .unwrap();
        assert!(wire.starts_with("HTTP/1.1 200 "), "{wire}");
        assert!(wire.contains("\"events\":"), "{wire}");

        let mut revoked = live.clone();
        revoked.authority = Arc::new(RevokedAtAdmission {
            inner: live.authority.clone(),
            store: store.clone(),
        });
        let wire = tokio::time::timeout(std::time::Duration::from_secs(10), exchange(revoked))
            .await
            .unwrap();
        assert!(wire.starts_with("HTTP/1.1 401 "), "{wire}");
        let body = wire.split_once("\r\n\r\n").unwrap().1;
        let error: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(error["error"]["code"], "UNAUTHENTICATED", "{wire}");
        assert!(live.authority.check().is_err(), "the caller was revoked");
    }

    fn native(lsn: u64) -> SourcePos {
        SourcePos::Actor { shard: None, lsn }
    }

    fn audit(reason: &str) -> kronik_proto::log::v1::Audit {
        kronik_proto::log::v1::Audit {
            token_id: "unix:uid=0".into(),
            reason: reason.into(),
            wall_time_ms: 1,
        }
    }

    /// The start a `.seg` file is named after; `None` for any other file.
    fn segment_start(path: &std::path::Path) -> Option<u64> {
        if path.extension()? != "seg" {
            return None;
        }
        path.file_stem()?.to_str()?.parse().ok()
    }

    /// What a node's file system did with its log while armed: the segments
    /// it opened, by start LSN, and how often it listed the log directory.
    /// The counts are exact only for a node at rest: nothing else lists the
    /// log until a record is written, and a write opens a segment itself.
    #[derive(Default)]
    struct LogIo {
        armed: std::sync::atomic::AtomicBool,
        dir: std::sync::OnceLock<std::path::PathBuf>,
        opens: std::sync::Mutex<Vec<u64>>,
        listings: std::sync::Mutex<usize>,
    }

    impl LogIo {
        /// `real`, with every segment open and log-directory listing
        /// recorded while armed.
        fn env(self: &std::sync::Arc<Self>, real: kronik_core::env::Env) -> kronik_core::env::Env {
            use kronik_core::env::test_fs::{FsCall, Then, hooked};
            kronik_core::env::Env {
                fs: hooked(real.fs.clone(), {
                    let io = self.clone();
                    move |call| {
                        if io.armed.load(std::sync::atomic::Ordering::SeqCst) {
                            match call {
                                FsCall::Open(path, _) => {
                                    if let Some(start) = segment_start(path) {
                                        io.opens.lock().unwrap().push(start);
                                    }
                                }
                                FsCall::ReadDir(path) if io.dir.get() == Some(path) => {
                                    *io.listings.lock().unwrap() += 1;
                                }
                                _ => {}
                            }
                        }
                        Then::Forward
                    }
                }),
                ..real
            }
        }

        /// Counts from now until [`Self::disarm`].
        fn arm(&self) {
            self.opens.lock().unwrap().clear();
            *self.listings.lock().unwrap() = 0;
            self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        /// The segments opened and the listings since [`Self::arm`].
        fn disarm(&self) -> (Vec<u64>, usize) {
            self.armed.store(false, std::sync::atomic::Ordering::SeqCst);
            let opens = std::mem::take(&mut *self.opens.lock().unwrap());
            let listings = std::mem::take(&mut *self.listings.lock().unwrap());
            (opens, listings)
        }
    }

    /// A node whose log keeps one audit event per segment, an event feed over
    /// it and a captured request to page it.
    async fn segmented_feed(
        env: kronik_core::env::Env,
        events: u32,
    ) -> (
        tempfile::TempDir,
        std::sync::Arc<kronik_sched::Node>,
        std::sync::Arc<crate::events::Events>,
        kronik_core::authority::AuthLease,
    ) {
        let data = tempfile::tempdir().unwrap();
        let node = kronik_sched::start_local(
            env,
            data.path(),
            kronik_sched::NodeConfig {
                segment_max_bytes: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let api = crate::Api::new(node.clone());
        let captured = api
            .capture(&crate::ApiRequest {
                method: "GET".into(),
                path: "/v1/events".into(),
                query: String::new(),
                body: Vec::new(),
                token_id: "unix:uid=0".into(),
                bearer: None,
            })
            .unwrap();
        published_inventory(&node).await;
        let original = node.local_operator_authority().unwrap();
        for index in 0..events {
            node.record_audit_event_authorized(
                "test.segments",
                &index.to_string(),
                Default::default(),
                audit("one segment"),
                original.clone(),
            )
            .await
            .unwrap();
        }
        let feed = std::sync::Arc::new(
            crate::events::Events::native(
                Identity {
                    installation: "11".repeat(32),
                    branch: node.branch().to_owned(),
                },
                node.clone(),
            )
            .unwrap(),
        );
        (data, node, feed, captured.authority().clone())
    }

    #[tokio::test]
    async fn sequential_event_pages_skip_verified_bytes_and_recover_from_moved_offsets() {
        use kronik_core::env::test_fs::{FsCall, Then, hooked};
        use kronik_log::{encode_entry, segment_header, segment_name};
        use kronik_proto::{Record, log::v1 as pb};
        use std::sync::{Arc, Mutex};

        let data = tempfile::tempdir().unwrap();
        let log = data.path().join("branches/main/log");
        std::fs::create_dir_all(&log).unwrap();
        let segment = log.join(segment_name(1));
        let event = Record::AuditEvent(pb::AuditEvent {
            action: "test.events".into(),
            target: "original".into(),
            audit: Some(audit("page")),
            ..Default::default()
        });
        let mut image = segment_header("main", 1);
        let header = image.len() as u64;
        let mut offsets = vec![0];
        for lsn in 1..=1024 {
            offsets.push(image.len() as u64);
            encode_entry(lsn, &event, &mut image);
        }
        std::fs::write(&segment, image).unwrap();
        let mut head = segment_header("main", 1025);
        encode_entry(1025, &event, &mut head);
        std::fs::write(log.join(segment_name(1025)), head).unwrap();

        let reads = Arc::new(Mutex::new(Vec::new()));
        let mut env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        env.fs = hooked(env.fs.clone(), {
            let (reads, segment) = (reads.clone(), segment.clone());
            move |call| {
                if let FsCall::ReadAt { path, offset, len } = call
                    && path == &segment
                    && *offset >= header
                {
                    reads.lock().unwrap().push((*offset, *len));
                }
                Then::Forward
            }
        });
        let node = kronik_sched::start_local(env, data.path(), Default::default())
            .await
            .unwrap();
        published_inventory(&node).await;
        let identity = Identity {
            installation: "11".repeat(32),
            branch: node.branch().to_owned(),
        };
        let feed = Arc::new(crate::events::Events::native(identity.clone(), node.clone()).unwrap());
        let authority = node.local_operator_authority().unwrap();
        let page = async |cursor: &ResumeCursor, limit| {
            feed.page(cursor, "actor-native", limit, authority.clone())
                .await
                .unwrap()
                .0
        };
        let mut cursor = ResumeCursor::new(identity);
        let mut next = 1;
        for limit in [256, 64, 64, 64, 64, 64, 64, 64, 64] {
            reads.lock().unwrap().clear();
            let result = page(&cursor, limit).await;
            assert_eq!(result.events.len(), limit);
            let start = offsets[next as usize];
            let reads = std::mem::take(&mut *reads.lock().unwrap());
            let prefix: usize = reads
                .iter()
                .filter(|(offset, _)| *offset < start)
                .map(|(_, len)| len)
                .sum();
            assert_eq!(prefix, 0, "bytes reread before LSN {next}");
            assert!(reads.iter().any(|&(offset, _)| offset == start));
            for event in result.events {
                assert_eq!(event.source, native(next));
                next += 1;
            }
            cursor = result.cursor;
        }

        let rewritten = kronik_log::rewrite_segment(&segment, |lsn, record| {
            if lsn == 1
                && let Record::AuditEvent(event) = record
            {
                event.target = "short".into();
                return Ok(true);
            }
            Ok(false)
        })
        .unwrap();
        assert!(rewritten.changed);
        let moved = page(&cursor, 1).await;
        assert_eq!(moved.events[0].source, native(next));

        kronik_log::delete_segment(&log, 1).unwrap();
        let gap = page(&moved.cursor, 1).await;
        let lost = gap.gap.unwrap();
        assert_eq!(lost.from, native(next + 1));
        assert_eq!(lost.through, native(1024));
        let retained = page(&gap.cursor, 1).await;
        assert_eq!(retained.events[0].source, native(1025));
    }

    /// #1908: a page of the native source at the head opens only the head's
    /// segment and lists the log directory once, where every page opened
    /// every retained segment and listed the directory twice.
    #[tokio::test]
    async fn a_page_at_the_head_opens_one_segment_and_lists_the_log_once() {
        const SEGMENTS: u32 = 200;
        let real = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let io = std::sync::Arc::new(LogIo::default());
        let (_data, node, feed, authority) = segmented_feed(io.env(real), SEGMENTS).await;
        io.dir.set(node.reader().dir().to_path_buf()).unwrap();
        let starts = node.reader().starts().await.unwrap();
        assert!(
            starts.len() >= SEGMENTS as usize,
            "{} segments",
            starts.len()
        );
        let mut cursor = ResumeCursor::new(feed.identity.clone());
        loop {
            let (page, _) = feed
                .page(&cursor, "actor-native", 256, authority.clone())
                .await
                .unwrap();
            cursor = page.cursor;
            if !page.more {
                break;
            }
        }
        io.arm();
        let (page, _) = feed
            .page(&cursor, "actor-native", 16, authority.clone())
            .await
            .unwrap();
        let (opens, listings) = io.disarm();
        assert!(
            page.events.is_empty() && page.gap.is_none() && !page.more,
            "{page:?}"
        );
        assert_eq!(opens, vec![*starts.last().unwrap()]);
        assert_eq!(listings, 1);
    }

    /// #1908: a page reads on from the cursor's LSN with a reader that holds
    /// no segment before it.
    #[tokio::test]
    async fn a_page_holds_no_segment_before_its_cursor() {
        let real = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let io = std::sync::Arc::new(LogIo::default());
        let (_data, node, feed, authority) = segmented_feed(io.env(real), 200).await;
        io.dir.set(node.reader().dir().to_path_buf()).unwrap();
        let (half, _) = feed
            .page(
                &ResumeCursor::new(feed.identity.clone()),
                "actor-native",
                100,
                authority.clone(),
            )
            .await
            .unwrap();
        assert_eq!(half.events.len(), 100);
        let cursor = half.cursor;
        let from = kronik_fleet::events::coordinate(cursor.streams["actor-native"].source);
        io.arm();
        let (page, _) = feed
            .page(&cursor, "actor-native", 8, authority.clone())
            .await
            .unwrap();
        let (opens, listings) = io.disarm();
        let read: Vec<u64> = page
            .events
            .iter()
            .map(|event| kronik_fleet::events::coordinate(event.source))
            .collect();
        assert_eq!(read, (from..from + 8).collect::<Vec<_>>());
        assert!(
            opens.iter().all(|start| *start >= from),
            "{opens:?} from lsn {from}"
        );
        assert_eq!(listings, 1);
    }

    /// #1908: a cursor behind retention still gets its gap, from a reader
    /// that lists the log directory once, and the page after it reads on
    /// from the oldest record the log keeps.
    #[tokio::test]
    async fn a_page_behind_retention_reports_its_gap_and_lists_the_log_once() {
        use kronik_core::authority::AuthLease;
        use kronik_core::ids::ActorRef;
        use kronik_proto::log::v1 as pb;
        let real = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let io = std::sync::Arc::new(LogIo::default());
        let data = tempfile::tempdir().unwrap();
        let mut storage = kronik_sched::snapshots::StorageConfig::new(data.path().to_path_buf());
        storage.history = std::time::Duration::ZERO;
        let node = kronik_sched::start_local(
            io.env(real),
            data.path(),
            kronik_sched::NodeConfig {
                storage: Some(storage),
                segment_max_bytes: Some(4096),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        io.dir.set(node.reader().dir().to_path_buf()).unwrap();
        let api = crate::Api::new(node.clone());
        let captured = api
            .capture(&crate::ApiRequest {
                method: "GET".into(),
                path: "/v1/events".into(),
                query: String::new(),
                body: Vec::new(),
                token_id: "unix:uid=0".into(),
                bearer: None,
            })
            .unwrap();
        let original = node.local_operator_authority().unwrap();
        for index in 0..30 {
            node.record_audit_event_authorized(
                "test.before-retention",
                &index.to_string(),
                Default::default(),
                audit("before retention"),
                original.clone(),
            )
            .await
            .unwrap();
        }
        // Audit-only records do not move retention's bound: turns do.
        node.deploy(
            include_bytes!("../../../tests/guests/counter.wasm"),
            audit("deploy counter"),
            false,
            original.clone(),
        )
        .await
        .unwrap();
        let counter = ActorRef::parse("counter/retention").unwrap();
        async fn turn(node: &kronik_sched::Node, counter: &ActorRef, original: &AuthLease) {
            node.send(
                counter.clone(),
                pb::Message {
                    name: "increment".into(),
                    ..Default::default()
                },
                audit("turn"),
                false,
                original.clone(),
            )
            .await
            .unwrap()
            .unwrap();
        }
        for _ in 0..80 {
            turn(&node, &counter, &original).await;
        }
        node.snapshot("manual", original.clone()).await.unwrap();
        // With a history of zero a snapshot is the window's base only once a
        // later turn has put it behind the window.
        let hwm = node.store().db().time_hwm().unwrap();
        while node.store().db().time_hwm().unwrap() <= hwm {
            node.env()
                .clock
                .sleep(std::time::Duration::from_millis(2))
                .await;
            turn(&node, &counter, &original).await;
        }
        node.compact(node.storage_config().unwrap()).unwrap();
        let first = node.log_first(node.storage_config().unwrap()).unwrap();
        assert!(first > 1, "retention deleted nothing");
        node.record_audit_event_authorized(
            "test.after-retention",
            "fixture",
            Default::default(),
            audit("after retention"),
            original.clone(),
        )
        .await
        .unwrap();
        published_inventory(&node).await;
        let feed = std::sync::Arc::new(
            crate::events::Events::native(
                Identity {
                    installation: "11".repeat(32),
                    branch: node.branch().to_owned(),
                },
                node.clone(),
            )
            .unwrap(),
        );
        let mut cursor = ResumeCursor::new(feed.identity.clone());
        cursor
            .rewind(Position {
                source: native(1),
                subindex: 0,
            })
            .unwrap();
        io.arm();
        let (gap, _) = feed
            .page(&cursor, "actor-native", 4, captured.authority().clone())
            .await
            .unwrap();
        let (_opens, listings) = io.disarm();
        assert_eq!(listings, 1);
        assert!(gap.events.is_empty());
        assert_eq!(
            gap.gap,
            Some(kronik_fleet::events::Gap {
                from: native(1),
                through: native(first - 1),
            })
        );
        assert_eq!(
            gap.cursor.streams["actor-native"],
            Position {
                source: native(first),
                subindex: 0,
            }
        );
        let (retained, _) = feed
            .page(
                &gap.cursor,
                "actor-native",
                256,
                captured.authority().clone(),
            )
            .await
            .unwrap();
        assert!(retained.gap.is_none());
        assert!(retained.events.iter().any(|event| {
            matches!(event.source, SourcePos::Actor { shard: None, lsn } if lsn > first)
        }));
        assert!(
            retained.events.iter().all(|event| {
                matches!(event.source, SourcePos::Actor { shard: None, lsn } if lsn >= first)
            }),
            "{retained:?}"
        );
    }

    /// #1908: a stream at the head of the log captures no reader until a
    /// record is applied, and then captures one and delivers the record.
    #[tokio::test]
    async fn an_idle_stream_captures_no_reader_until_a_record_is_applied() {
        let real = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let io = std::sync::Arc::new(LogIo::default());
        let (_data, node, feed, authority) = segmented_feed(io.env(real), 3).await;
        io.dir.set(node.reader().dir().to_path_buf()).unwrap();
        let env = node.env().clone();
        let cursor = ResumeCursor::new(feed.identity.clone());
        let (first, disclosure) = page_after_publication(&node, &feed, &cursor, &authority, None)
            .await
            .unwrap();
        // Its events, then its cursor: one frame each.
        let frames = first.events.len() + 1;
        assert!(frames >= 4, "{frames} frames in the first page");
        let (send, mut receive) = tokio::sync::mpsc::channel(1);
        let running = env.spawn(
            "events-idle",
            super::pump(
                env.clone(),
                feed.clone(),
                cursor,
                authority.clone(),
                None,
                send,
                true,
                (first, disclosure),
            ),
        );
        for index in 0..frames {
            let frame = env
                .timeout(std::time::Duration::from_secs(2), receive.recv())
                .await
                .unwrap_or_else(|_| panic!("frame {index}: the pump stalled"))
                .unwrap_or_else(|| panic!("frame {index}: the pump ended early"));
            super::admitted_frame(frame)
                .unwrap_or_else(|error| panic!("frame {index}: admission failed with {error:?}"));
        }
        assert!(
            matches!(
                receive.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "the idle stream published a frame"
        );

        // Nothing to read: no reader is captured over several idle ticks.
        io.arm();
        env.clock.sleep(super::IDLE * 6).await;
        let (opens, listings) = io.disarm();
        assert!(
            opens.is_empty() && listings == 0,
            "an idle stream opened {opens:?} and listed the log {listings} times"
        );

        // A record is applied: the stream captures a reader and delivers it.
        node.record_audit_event_authorized(
            "test.after-idle",
            "fixture",
            Default::default(),
            audit("after the idle"),
            node.local_operator_authority().unwrap(),
        )
        .await
        .unwrap();
        let mut saw = false;
        for _ in 0..8 {
            let frame = env
                .timeout(std::time::Duration::from_secs(2), receive.recv())
                .await
                .expect("the stream did not wake for a record")
                .expect("the stream ended");
            let bytes = super::admitted_frame(frame).unwrap().into_data().unwrap();
            if bytes.windows(15).any(|window| window == b"test.after-idle") {
                saw = true;
                break;
            }
        }
        assert!(
            saw,
            "the event recorded while the stream idled never arrived"
        );
        drop(receive);
        env.timeout(std::time::Duration::from_secs(2), running)
            .await
            .expect("the pump ignored its closed body");
    }

    /// #1908: a stream that has read records keeps the idle tick between its
    /// pages. Only a stream at rest wakes for the next record at once, so
    /// traffic does not speed the stream up.
    #[tokio::test]
    async fn a_stream_that_reads_records_keeps_the_idle_tick() {
        let real = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let io = std::sync::Arc::new(LogIo::default());
        let (_data, node, feed, authority) = segmented_feed(io.env(real), 1).await;
        io.dir.set(node.reader().dir().to_path_buf()).unwrap();
        let env = node.env().clone();
        let cursor = ResumeCursor::new(feed.identity.clone());
        let (first, disclosure) = page_after_publication(&node, &feed, &cursor, &authority, None)
            .await
            .unwrap();
        let (send, mut receive) = tokio::sync::mpsc::channel(1024);
        let running = env.spawn(
            "events-tick",
            super::pump(
                env.clone(),
                feed.clone(),
                cursor,
                authority.clone(),
                None,
                send,
                true,
                (first, disclosure),
            ),
        );
        env.clock.sleep(super::IDLE * 4).await;
        while receive.try_recv().is_ok() {}

        // Thirty records, one every 40 ms: a page a tick reads them.
        let original = node.local_operator_authority().unwrap();
        io.arm();
        let started = env.clock.monotonic();
        for _ in 0..30 {
            node.record_audit_event_authorized(
                "test.traffic",
                "fixture",
                Default::default(),
                audit("traffic"),
                original.clone(),
            )
            .await
            .unwrap();
            env.clock.sleep(std::time::Duration::from_millis(40)).await;
        }
        env.clock.sleep(super::IDLE * 2).await;
        let ticks = (env.clock.monotonic().saturating_sub(started).as_millis() / 100) as usize;
        while receive.try_recv().is_ok() {}
        let (_opens, captures) = io.disarm();
        assert!(captures >= 2, "the stream read {captures} pages");
        assert!(
            captures <= ticks + 3,
            "the stream captured {captures} readers in {ticks} idle ticks: traffic sped it up"
        );
        drop(receive);
        env.timeout(std::time::Duration::from_secs(2), running)
            .await
            .expect("the pump ignored its closed body");
    }
}
