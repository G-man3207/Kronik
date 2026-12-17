//! The admin listener on `server.admin_listen` (127.0.0.1:9464 by default):
//! TLS additionally serves the embedded UI and public JSON API. Plain HTTP
//! serves only `/metrics` and `/healthz`, including storage failure status.
//
// Shell code: a hyper server on tokio (ADR 0004 §3).
#![allow(clippy::disallowed_methods)]

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;

use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use kronik_api::oidc::BrowserAuth;
use kronik_api::server::{BodyBudget, response};
use kronik_api::{Api, ApiRequest};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_effects::foreign::Usage;
use kronik_sched::Node;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::rustls::ServerConfig;

/// How long a client may take to send a request head.
const HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Browser assets and API routes are mounted only on this listener over TLS,
/// the request bodies of all its connections in one [`BodyBudget`].
pub async fn serve(
    listener: TcpListener,
    node: Arc<Node>,
    api: Arc<Api>,
    browser: Arc<BrowserAuth>,
    tls: Option<Arc<ServerConfig>>,
    max_connections: usize,
) -> std::io::Result<()> {
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    let slots = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let budget = BodyBudget::default();
    let mut failures = 0;
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return Ok(());
        };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                kronik_core::http::pause_after_accept_error(&mut failures, &error, "admin").await;
                continue;
            }
        };
        failures = 0;
        let (node, api, browser, acceptor, budget) = (
            node.clone(),
            api.clone(),
            browser.clone(),
            acceptor.clone(),
            budget.clone(),
        );
        tokio::spawn(async move {
            if let Some(acceptor) = acceptor {
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(HEADER_TIMEOUT, acceptor.accept(stream)).await
                {
                    connection(stream, peer.ip(), node, api, browser, budget, true).await;
                }
            } else {
                connection(stream, peer.ip(), node, api, browser, budget, false).await;
            }
            drop(slot);
        });
    }
}

async fn connection<S>(
    stream: S,
    peer: IpAddr,
    node: Arc<Node>,
    api: Arc<Api>,
    browser: Arc<BrowserAuth>,
    budget: BodyBudget,
    admin_tls: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |request| {
        let (node, api, browser, budget) =
            (node.clone(), api.clone(), browser.clone(), budget.clone());
        async move {
            let response = if admin_tls {
                match browser_request(request, peer, &node, &api, &browser, &budget).await {
                    Ok(response) => response,
                    Err(error) => response(
                        error.code.http_status(),
                        "application/json",
                        error.to_json().to_string(),
                    ),
                }
            } else {
                answer(request.method(), request.uri().path(), &node)
            };
            Ok::<_, Infallible>(secure(response))
        }
    });
    let mut builder = http1::Builder::new();
    builder.max_buf_size(kronik_api::server::MAX_HEADER_BYTES);
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    if builder
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await
        .is_err()
    {
        // Hyper errors can contain OAuth codes from malformed requests.
        tracing::debug!("admin connection ended");
    }
}

fn header<'a>(headers: &'a hyper::HeaderMap, name: &str) -> Result<Option<&'a str>, ApiError> {
    let mut values = headers.get_all(name).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "duplicate authentication header",
        ));
    }
    value
        .map(|value| {
            value
                .to_str()
                .map_err(|_| ApiError::new(ErrorCode::BadRequest, "invalid authentication header"))
        })
        .transpose()
}

async fn browser_request(
    request: hyper::Request<hyper::body::Incoming>,
    peer: IpAddr,
    node: &Node,
    api: &Arc<Api>,
    browser: &BrowserAuth,
    budget: &BodyBudget,
) -> Result<hyper::Response<kronik_api::server::Body>, ApiError> {
    let (parts, body) = request.into_parts();
    if let Some(origin) = browser.origin() {
        let host = origin.strip_prefix("https://").unwrap_or("");
        if header(&parts.headers, "host")? != Some(host) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "admin request authority differs from configured OIDC redirect_uri",
            ));
        }
    }
    let path = parts.uri.path();
    if matches!(path, "/metrics" | "/healthz") {
        return Ok(answer(&parts.method, path, node));
    }
    if let Some(asset) = kronik_ui::asset(path) {
        if parts.method != hyper::Method::GET && parts.method != hyper::Method::HEAD {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "static UI assets accept GET and HEAD only",
            ));
        }
        return Ok(response(
            200,
            asset.content_type,
            if parts.method == hyper::Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(asset.bytes)
            },
        ));
    }
    if !path.starts_with("/v1/") {
        return Err(ApiError::new(
            ErrorCode::RouteNotFound,
            "the TLS admin listener serves /ui/, /v1/, /metrics and /healthz",
        ));
    }
    header(&parts.headers, "authorization")?;
    let cookies = header(&parts.headers, "cookie")?;
    let public_flow = matches!(path, "/v1/auth/login" | "/v1/auth/callback");
    let bearer = kronik_api::server::bearer(&parts.headers)?;
    let cookie_discovery = bearer.is_none() && path == "/v1/auth/session";
    let credential = match browser.credential(
        bearer,
        if public_flow { None } else { cookies },
        parts.method.as_str(),
        path == "/v1/events/ws",
        header(&parts.headers, "origin")?,
        header(&parts.headers, "x-kronik-csrf")?,
    ) {
        Ok(credential) => credential,
        Err(_) if cookie_discovery => None,
        Err(error) => return Err(error),
    };
    let mut req = ApiRequest {
        method: parts.method.as_str().into(),
        path: path.into(),
        query: parts.uri.query().unwrap_or("").into(),
        body: Vec::new(),
        token_id: "admin:browser".into(),
        bearer: credential,
    };
    if matches!(path, "/v1/events" | "/v1/events/stream" | "/v1/events/ws") {
        let incoming = hyper::Request::from_parts(parts, body);
        return Ok(kronik_api::event_stream::serve(api.clone(), req, incoming).await);
    }
    let protocol = matches!(
        path,
        "/v1/auth/session" | "/v1/auth/login" | "/v1/auth/callback" | "/v1/auth/logout"
    );
    let captured = if protocol {
        browser.capture_protocol_request(&req, api)?
    } else {
        let captured = api.capture(&req)?;
        // The buffered router refuses this streamed GET; serve it as the
        // API socket and TCP listener do, before reading a body.
        if kronik_api::server::is_blob_content(&req) {
            return Ok(kronik_api::server::serve_blob_content(api.clone(), req, captured).await);
        }
        Some(captured)
    };
    // Of the authentication operations only logout reads its body, and it
    // gets here only with a live session. Sign-in, callback and session are
    // public, so they take no body rather than one of up to 64 MiB (#1522).
    let (limit, too_large) = if protocol && !(req.method == "POST" && req.path == "/v1/auth/logout")
    {
        (0, "authentication request takes no body")
    } else if matches!(req.method.as_str(), "GET" | "HEAD") {
        (0, "GET and HEAD requests take no body")
    } else {
        (
            kronik_api::server::MAX_REQUEST,
            "admin request body exceeds the API limit",
        )
    };
    let read = async {
        tokio::time::timeout(
            std::time::Duration::from_secs(120),
            kronik_api::server::read_body(body, limit, too_large, budget),
        )
        .await
        .map_err(|_| ApiError::new(ErrorCode::BadRequest, "admin request body timed out"))?
    };
    let (body, _held) = if let Some(captured) = &captured {
        tokio::select! {
            biased;
            () = captured.authority().cancelled() => {
                return Err(ApiError::new(ErrorCode::Unauthenticated, "Request authority revoked while reading the body"));
            }
            body = read => body?,
        }
    } else {
        read.await?
    };
    req.body = body;
    if let Some(captured) = &captured {
        captured.authority().check()?;
    }
    if protocol {
        let result = browser
            .route(&req, peer, cookies, api, captured)
            .await
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotImplemented,
                    "unknown authentication operation",
                )
            })??;
        let mut response = response(result.status, result.content_type, result.body);
        for (name, value) in result.headers.iter() {
            response.headers_mut().append(
                hyper::header::HeaderName::from_static(name),
                hyper::header::HeaderValue::from_str(value).map_err(|_| {
                    ApiError::new(
                        ErrorCode::Internal,
                        "invalid authentication response header",
                    )
                })?,
            );
        }
        return Ok(response);
    }
    let captured = captured.ok_or_else(|| {
        ApiError::new(
            ErrorCode::Unauthenticated,
            "request lacks its original authority",
        )
    })?;
    req.bearer = None;
    let result = api.handle_admitted(req, captured).await;
    Ok(response(result.status, result.content_type, result.body))
}

fn secure(
    mut response: hyper::Response<kronik_api::server::Body>,
) -> hyper::Response<kronik_api::server::Body> {
    for (name, value) in [
        ("cache-control", "no-store"),
        ("pragma", "no-cache"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    ] {
        response.headers_mut().insert(
            hyper::header::HeaderName::from_static(name),
            hyper::header::HeaderValue::from_static(value),
        );
    }
    response
}

/// The gauges read at scrape time, set before `/metrics` answers and
/// before each OTLP metrics push.
pub fn set_scrape_gauges(node: &Node) {
    kronik_metrics::set(
        "kronik_build_info",
        &[
            ("version", kronik_runtime::KRONIK_VERSION),
            ("engine", kronik_runtime::ENGINE_VERSION),
        ],
        1.0,
    );
    kronik_metrics::set("kronik_applied_lsn", &[], node.applied_lsn() as f64);
    kronik_metrics::set(
        "kronik_key_source_up",
        &[],
        f64::from(u8::from(node.key_source().is_some())),
    );
    if let Some(free) = node.disk_free() {
        kronik_metrics::set("kronik_disk_free_bytes", &[], free as f64);
        let low = node.disk_below_reserve().is_some();
        kronik_metrics::set("kronik_disk_below_reserve", &[], f64::from(u8::from(low)));
    }
    if let Some(behind) = node.ship_hold().age_ms(node.env().clock.wall_ms()) {
        kronik_metrics::set("kronik_ship_behind_seconds", &[], behind as f64 / 1e3);
    }
    let blobs_low = node.blobs_below_reserve().is_some();
    kronik_metrics::set(
        "kronik_blob_store_below_reserve",
        &[],
        f64::from(u8::from(blobs_low)),
    );
    let usage = node.foreign_host().map_or_else(Vec::new, |h| h.usage());
    let series = |value: fn(&Usage) -> f64| -> Vec<_> {
        let labels = usage
            .iter()
            .map(|u| [("isolation", u.isolation), ("name", &*u.name)]);
        labels.zip(usage.iter().map(value)).collect()
    };
    kronik_metrics::set_all(
        "kronik_foreign_cpu_seconds",
        &series(|u| u.cpu_usec as f64 / 1e6),
    );
    kronik_metrics::set_all(
        "kronik_foreign_memory_bytes",
        &series(|u| u.memory_bytes as f64),
    );
    kronik_metrics::set_all("kronik_foreign_pids", &series(|u| u.pids as f64));
}

fn answer(
    method: &hyper::Method,
    path: &str,
    node: &Node,
) -> hyper::Response<kronik_api::server::Body> {
    if method != hyper::Method::GET {
        let e = ApiError::new(ErrorCode::BadRequest, format!("{method} {path}: only GET"));
        return response(405, "application/json", e.to_json().to_string());
    }
    match path {
        "/metrics" => {
            set_scrape_gauges(node);
            // Label values leave the node scrubbed as span attributes and
            // audit lines are, and not without a certified inventory
            // (ADR 0082).
            let scrubber = match node.secret_scrubber() {
                Ok(scrubber) => scrubber,
                Err(e) => {
                    return response(
                        e.code.http_status(),
                        "application/json",
                        e.to_json().to_string(),
                    );
                }
            };
            response(
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                kronik_metrics::render_with(|value| scrubber.text(value)),
            )
        }
        "/healthz" => match node.fatal() {
            None => {
                let mut body =
                    serde_json::json!({"status": "ok", "applied_lsn": node.applied_lsn()});
                // A field of its own: probes that compare the status keep working.
                if node.disk_below_reserve().is_some() {
                    body["low_disk"] = serde_json::Value::Bool(true);
                }
                if node.blobs_below_reserve().is_some() {
                    body["blobs_low_disk"] = serde_json::Value::Bool(true);
                }
                response(200, "application/json", body.to_string())
            }
            Some(failure) => response(
                503,
                "application/json",
                ApiError::new(ErrorCode::Unavailable, failure)
                    .to_json()
                    .to_string(),
            ),
        },
        _ => {
            let e = ApiError::new(
                ErrorCode::RouteNotFound,
                format!("no {path} here: /metrics and /healthz"),
            );
            response(404, "application/json", e.to_json().to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;

    #[test]
    fn authentication_headers_must_be_unique_and_text() {
        let mut headers = hyper::HeaderMap::new();
        for name in ["authorization", "cookie", "origin", "x-kronik-csrf", "host"] {
            headers.insert(name, hyper::header::HeaderValue::from_static("one"));
            assert_eq!(header(&headers, name).unwrap(), Some("one"));
            headers.append(name, hyper::header::HeaderValue::from_static("two"));
            assert!(header(&headers, name).is_err());
            headers.insert(
                name,
                hyper::header::HeaderValue::from_bytes(b"\xff").unwrap(),
            );
            assert!(header(&headers, name).is_err());
            headers.remove(name);
        }
    }

    #[tokio::test]
    async fn metric_labels_are_scrubbed_and_not_served_without_the_inventory() {
        let data = tempfile::tempdir().unwrap();
        let node = kronik_sched::start_local(
            kronik_core::env::Env::real(tokio::runtime::Handle::current()),
            data.path(),
            kronik_sched::NodeConfig::default(),
        )
        .await
        .unwrap();
        let audit = kronik_proto::log::v1::Audit {
            token_id: "unix:uid=0".into(),
            reason: "metrics".into(),
            wall_time_ms: node.env().clock.wall_ms(),
        };
        // A secret whose value is part of its name, and a token spelling.
        let (name, value) = ("db-hunter22", "hunter22");
        let original = node.local_operator_authority().unwrap();
        node.secret_set(name, value.into(), &audit, false, original)
            .await
            .unwrap()
            .unwrap();
        let token = format!("kronik_{}", "A-_9".repeat(10) + "abc");
        kronik_metrics::set("kronik_secret_stale", &[("name", name)], 1.0);
        let turns = [("kind", token.as_str()), ("outcome", "committed")];
        kronik_metrics::inc("kronik_turns_total", &turns);
        let clock = &node.env().clock;
        let deadline = clock.monotonic() + std::time::Duration::from_secs(10);
        let inventory = loop {
            match node.secret_values() {
                Ok(values) if values.iter().any(|(n, _)| n == name) => break values,
                _ => {
                    assert!(clock.monotonic() < deadline, "no certified inventory");
                    clock.sleep(std::time::Duration::from_millis(10)).await;
                }
            }
        };
        let secrets = kronik_sched::effects::secret_patterns(&inventory);
        let scrubbed = |text: &str| kronik_sched::scrub::for_log(text, Some(&secrets));
        let scrape = || async {
            let response = answer(&hyper::Method::GET, "/metrics", &node);
            let status = response.status().as_u16();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8(body.to_vec()).unwrap())
        };

        use kronik_effects::http::output_compiles_on_thread;
        let before = output_compiles_on_thread();
        for _ in 1..50 {
            scrape().await;
        }
        let (status, text) = scrape().await;
        assert_eq!(output_compiles_on_thread() - before, 1);
        assert_eq!(status, 200, "{text}");
        assert_ne!(scrubbed(name), name);
        let stale = format!("kronik_secret_stale{{name=\"{}\"}} 1\n", scrubbed(name));
        assert!(text.contains(&stale), "{text}");
        assert!(!text.contains(&format!("name=\"{name}\"")), "{text}");
        let turn = format!("kronik_turns_total{{kind=\"{}\",", scrubbed(&token));
        assert!(text.contains(&turn), "{text}");
        assert!(!text.contains(&token), "{text}");

        let _window = node.hold_secret_rebuild_window().await.unwrap();
        let (status, text) = scrape().await;
        assert_eq!(status, 503, "{text}");
        assert!(text.contains("SECRET_UNAVAILABLE"), "{text}");
    }

    #[test]
    fn browser_responses_never_cache_or_leak_referrers() {
        let response = secure(response(200, "text/html", Bytes::new()));
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.headers()["referrer-policy"], "no-referrer");
        assert_eq!(
            response.headers()["cross-origin-resource-policy"],
            "same-origin"
        );
        assert!(
            response.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
    }
}
