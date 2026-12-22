//! The gateway's TCP listener (`server::serve`) with a TLS configuration:
//! a request is served over TLS, a TLS-ALPN-01 validation by an ACME CA
//! ends after the handshake (ADR 0009), and a connection over its client's
//! share of the slots is answered 503, plain or over TLS, with or without
//! member forwarding (#1491).
#![cfg(feature = "server")]
// Test helpers outside #[test] functions may unwrap too; the tests run on
// the tokio runtime directly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use common::room_node;
use kronik_gateway::tls::ACME_TLS_ALPN;
use kronik_sched::Node;
use kronik_sched::connections::ConnectionsConfig;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

const GET: &str = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const KEEP_ALIVE: &str = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
/// Longer than the gateway takes to answer or to refuse a connection.
const LIMIT: Duration = Duration::from_secs(10);

/// The gateway's TLS configuration for a self-signed certificate of
/// `localhost`, with the ALPN list of `tls::start`, and a client's that
/// trusts only that certificate. The gateway's resolver answers an
/// `acme-tls/1` ClientHello with a challenge certificate, which exists only
/// during an ACME order; this one answers every handshake with the same
/// certificate.
fn tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

/// A connection to the gateway; over TLS when `tls` is given, offering
/// `alpn` alone. A slot the gateway does not give back parks the handshake,
/// so that is bounded too.
async fn connect(
    addr: std::net::SocketAddr,
    tls: Option<&Arc<rustls::ClientConfig>>,
    alpn: &[u8],
) -> Box<dyn Stream> {
    connect_from(Ipv4Addr::LOCALHOST.into(), addr, tls, alpn).await
}

/// Another client address than [`connect`]'s: all of 127.0.0.0/8 is
/// loopback.
const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

/// [`connect`] from the client address `source`.
async fn connect_from(
    source: IpAddr,
    addr: std::net::SocketAddr,
    tls: Option<&Arc<rustls::ClientConfig>>,
    alpn: &[u8],
) -> Box<dyn Stream> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::new(source, 0)).unwrap();
    let tcp = socket.connect(addr).await.unwrap();
    let Some(tls) = tls else {
        return Box::new(tcp);
    };
    let mut config = (**tls).clone();
    config.alpn_protocols = vec![alpn.to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = tokio::time::timeout(LIMIT, connector.connect(name, tcp))
        .await
        .expect("the gateway takes the handshake")
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn));
    Box::new(tls)
}

/// `request` on a new connection; the whole answer.
async fn answer(
    addr: std::net::SocketAddr,
    tls: Option<&Arc<rustls::ClientConfig>>,
    request: &str,
) -> String {
    let mut s = connect(addr, tls, b"http/1.1").await;
    s.write_all(request.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    // The server may close without close_notify after the answer.
    let _ = tokio::time::timeout(LIMIT, s.read_to_end(&mut bytes))
        .await
        .expect("the gateway answers and closes");
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Reads through the end of the answer's head on an open connection.
async fn read_head(s: &mut dyn Stream) {
    tokio::time::timeout(LIMIT, async {
        let mut bytes = Vec::new();
        let mut buf = [0u8; 1024];
        while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).await.unwrap();
            assert!(
                n > 0,
                "closed before a whole head: {}",
                String::from_utf8_lossy(&bytes)
            );
            bytes.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("the gateway answers");
}

/// One keep-alive answer, leaving the connection open. Enough to tell a
/// route miss from the cap refusal.
async fn read_verdict(s: &mut dyn Stream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 1024];
    tokio::time::timeout(LIMIT, async {
        loop {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed: {}", String::from_utf8_lossy(&bytes));
            bytes.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&bytes);
            if text.contains("ROUTE_NOT_FOUND") || text.contains("503") {
                return text.into_owned();
            }
        }
    })
    .await
    .expect("the gateway answers")
}

/// The gateway has one slot: a validation that kept its connection would
/// hold it, and the request after it would not be answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acme_validation_ends_after_the_handshake() {
    let (_dir, node) = room_node(ConnectionsConfig::default()).await;
    let (server, client) = tls_configs();
    let (addr, _task) = common::serve(&node, Some(server), 1).await;

    let served = answer(addr, Some(&client), GET).await;
    assert!(served.contains("ROUTE_NOT_FOUND"), "{served}");

    let mut validation = connect(addr, Some(&client), ACME_TLS_ALPN).await;
    let mut sent = Vec::new();
    let closed =
        tokio::time::timeout(Duration::from_secs(5), validation.read_to_end(&mut sent)).await;
    assert!(closed.is_ok(), "the validation's connection stayed open");
    assert!(
        sent.is_empty(),
        "the validation's connection got {}",
        String::from_utf8_lossy(&sent)
    );

    let served = answer(addr, Some(&client), GET).await;
    assert!(served.contains("ROUTE_NOT_FOUND"), "{served}");
}

/// Four of the gateway's eight slots are one client address's share (a
/// quarter of them, and at least four); a connection over it is answered
/// 503 and `retry-after`, plain or over TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_over_its_clients_share_is_answered_503_plain_and_over_tls() {
    let (_dir, node) = room_node(ConnectionsConfig::default()).await;
    let (config, client) = tls_configs();
    for server in [None, Some(config)] {
        let tls = server.as_ref().map(|_| &client);
        let (addr, _task) = common::serve(&node, server, 8).await;

        // Answered requests on connections that then stay open hold it.
        let mut held = Vec::new();
        for _ in 0..4 {
            let mut s = connect(addr, tls, b"http/1.1").await;
            s.write_all(KEEP_ALIVE.as_bytes()).await.unwrap();
            read_head(&mut s).await;
            held.push(s);
        }
        let refused = answer(addr, tls, GET).await;
        assert!(
            refused.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{refused}"
        );
        assert!(
            refused.contains("too many connections from this address"),
            "{refused}"
        );
        assert!(refused.contains("retry-after: 1"), "{refused}");
    }
}

/// #1873: a follower buffers the leader's answer. A client that stops
/// reading it must give up the only slot after the write-stall limit,
/// without waiting for another request head or the client to disconnect.
#[tokio::test]
async fn a_stalled_forwarded_response_gives_back_its_slot() {
    use bytes::Bytes;
    use http_body_util::Full;
    use tokio::net::{TcpListener, TcpSocket};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let timeout = Duration::from_millis(300);
    let front = tokio::spawn(async move {
        kronik_gateway::server::serve_forwarder(
            listener,
            1,
            &[],
            timeout,
            &kronik_gateway::server::GracefulShutdown::new(),
            |req, _| async move {
                let body = if req.uri().path() == "/large" {
                    Bytes::from(vec![7; 16 << 20])
                } else {
                    Bytes::from_static(b"next")
                };
                hyper::Response::new(Full::new(body))
            },
        )
        .await
    });
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let mut slow = socket.connect(addr).await.unwrap();
    let started = std::time::Instant::now();
    slow.write_all(b"GET /large HTTP/1.1\r\nhost: t\r\n\r\n")
        .await
        .unwrap();
    let n = tokio::time::timeout(LIMIT, slow.peek(&mut [0]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 1);
    let next = tokio::time::timeout(Duration::from_secs(5), answer(addr, None, GET))
        .await
        .expect("the stalled connection gave back its slot");
    assert!(started.elapsed() >= timeout);
    assert!(next.ends_with("next"), "{next}");
    front.abort();
}

/// #1232: forwards from one member are not one client's share of the
/// gateway slots. Six stay open, past that share, so a deleted exemption
/// caps the next. A peer without the pin still is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_hop_is_not_capped_as_one_client() {
    let (_dir, node) = room_node(ConnectionsConfig::default()).await;
    // 16 slots: six hops plus four of one client's share, and the refused fifth.
    let (addr, _task) = serve_member_forward(&node, None, 16).await;
    let hold = concat!(
        "GET / HTTP/1.1\r\n",
        "Host: localhost\r\n",
        "x-kronik-forward: pin\r\n",
        "\r\n",
    );
    let mut hops = Vec::new();
    for _ in 0..6 {
        let mut s = connect(addr, None, b"http/1.1").await;
        s.write_all(hold.as_bytes()).await.unwrap();
        let answered = read_verdict(&mut s).await;
        assert!(
            answered.contains("ROUTE_NOT_FOUND"),
            "a member hop was capped: {answered}"
        );
        hops.push(s);
    }
    let seventh = answer(
        addr,
        None,
        concat!(
            "GET / HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Connection: close\r\n",
            "x-kronik-forward: pin\r\n",
            "\r\n",
        ),
    )
    .await;
    assert!(
        seventh.contains("ROUTE_NOT_FOUND"),
        "a member hop was capped: {seventh}"
    );
    // A pin that does not verify is counted as the TCP peer.
    let wrong = concat!(
        "GET / HTTP/1.1\r\n",
        "Host: localhost\r\n",
        "x-kronik-forward: wrong\r\n",
        "\r\n",
    );
    let mut held = Vec::new();
    for request in [wrong, KEEP_ALIVE, KEEP_ALIVE, KEEP_ALIVE] {
        let mut s = connect(addr, None, b"http/1.1").await;
        s.write_all(request.as_bytes()).await.unwrap();
        read_head(&mut s).await;
        held.push(s);
    }
    let refused = answer(addr, None, GET).await;
    assert!(refused.starts_with("HTTP/1.1 503"), "{refused}");
    assert!(
        refused.contains("too many connections from this address"),
        "{refused}"
    );
    drop(hops);
    drop(held);
}

/// #1491: with member forwarding on, a socket that has sent no request
/// head, or no ClientHello, counts against its address's share at accept.
/// Sixteen silent sockets from one address hold four of the sixteen slots;
/// the next connection from it is answered 503 at once, not after a head
/// timeout frees a slot, and another address is still served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_sockets_hold_only_their_share_with_member_forwarding() {
    let (_dir, node) = room_node(ConnectionsConfig::default()).await;
    let (config, client) = tls_configs();
    // Well inside the 10 s head and handshake timeouts, which free a slot.
    let quick = Duration::from_secs(5);
    for server in [None, Some(config)] {
        let tls = server.as_ref().map(|_| &client);
        let (addr, _task) = serve_member_forward(&node, server, 16).await;
        let mut silent = Vec::new();
        for _ in 0..16 {
            silent.push(TcpStream::connect(addr).await.unwrap());
        }
        let refused = tokio::time::timeout(quick, answer(addr, tls, GET))
            .await
            .expect("a connection over the share is refused at accept");
        assert!(
            refused.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{refused}"
        );
        assert!(refused.contains("retry-after: 1"), "{refused}");
        let mut other = tokio::time::timeout(quick, connect_from(OTHER, addr, tls, b"http/1.1"))
            .await
            .expect("another address is accepted");
        other.write_all(KEEP_ALIVE.as_bytes()).await.unwrap();
        let served = read_verdict(&mut other).await;
        assert!(served.contains("ROUTE_NOT_FOUND"), "{served}");
        drop(silent);
    }
}

/// A gateway that checks member hops, on `slots` connections: the pin is
/// `x-kronik-forward: pin`, for the appended client 203.0.113.5.
async fn serve_member_forward(
    node: &Arc<Node>,
    tls: Option<Arc<rustls::ServerConfig>>,
    slots: usize,
) -> (SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>) {
    let gw = Arc::new(
        kronik_gateway::Gateway::new(node.clone(), kronik_gateway::GatewayConfig::default())
            .with_member_forward(Arc::new(|req| {
                req.headers
                    .iter()
                    .any(|(n, v)| {
                        n.eq_ignore_ascii_case(kronik_gateway::MEMBER_FORWARD_HEADER) && v == "pin"
                    })
                    .then(|| "203.0.113.5".parse().unwrap())
            })),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(kronik_gateway::server::serve(listener, gw, tls, slots));
    (addr, task)
}
