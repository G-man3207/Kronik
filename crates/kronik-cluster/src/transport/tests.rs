// The transport over real TLS on loopback: who sent a frame comes from the
// certificate, a joiner pins the CA, and only members reach member paths.

use std::sync::Mutex as StdMutex;

use super::*;
use crate::group::{Group, GroupConfig};
use crate::raft::{self, Envelope, Membership, Persistent};
use crate::wire::{self, GroupId};

#[test]
fn node_of_reads_short_and_long_serials() {
    // SEQUENCE { SEQUENCE { [0] { INTEGER 2 }, INTEGER 0x00ff01 } }
    let cert = [
        0x30, 0x0c, 0x30, 0x0a, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x03, 0x00, 0xff, 0x01,
    ];
    assert_eq!(node_of(&cert), Some(0xff01));
    assert_eq!(
        node_of(&[0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x07]),
        Some(7)
    );
    assert_eq!(node_of(&[0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00]), None);
    assert_eq!(node_of(&[0x30, 0x05, 0x30]), None);
}

fn ca_params() -> rcgen::CertificateParams {
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "Kronik cluster test");
    p.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    p
}

fn ca() -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = ca_params().self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn member(ca: &(String, String), node: NodeId) -> Identity {
    let issuer = rcgen::Issuer::new(ca_params(), rcgen::KeyPair::from_pem(&ca.1).unwrap());
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec![SERVER_NAME.to_owned()]).unwrap();
    p.serial_number = Some(rcgen::SerialNumber::from_slice(&node.to_be_bytes()));
    p.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    Identity {
        ca: ca.0.clone(),
        cert: p.signed_by(&key, &issuer).unwrap().pem(),
        key: key.serialize_pem(),
    }
}

#[derive(Default)]
struct Recorder {
    frames: StdMutex<Vec<(NodeId, Vec<WireMessage>)>>,
}

impl Handler for Recorder {
    fn raft(&self, from: NodeId, messages: Vec<WireMessage>) {
        self.frames.lock().unwrap().push((from, messages));
    }

    fn call(
        &self,
        from: Option<NodeId>,
        path: String,
        _body: Bytes,
    ) -> BoxFuture<'static, (u16, Bytes)> {
        Box::pin(async move { (200, Bytes::from(format!("{path} from {from:?}"))) })
    }
}

fn ca_der(pem: &str) -> Vec<u8> {
    certs(pem).unwrap().remove(0).to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_are_named_by_their_certificate_and_joiners_pin_the_ca() {
    let cluster = ca();
    let one = member(&cluster, 1);
    let two = member(&cluster, 2);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let recorder = Arc::new(Recorder::default());
    let serving: Arc<dyn Handler> = recorder.clone();
    tokio::spawn(async move { serve(listener, &one, serving, 16).await });

    // Member 2's frames arrive as member 2's, whatever the frame says.
    let links = Links::new(client_config(&two).unwrap());
    links.set_address(1, addr.clone());
    links.send(
        1,
        WireMessage {
            to: 1,
            term: 3,
            kind: 8,
            ..Default::default()
        },
    );
    let mut arrived = Vec::new();
    for _ in 0..200 {
        arrived = recorder.frames.lock().unwrap().clone();
        if !arrived.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(arrived.len(), 1);
    assert_eq!((arrived[0].0, arrived[0].1[0].term), (2, 3));

    let frame = Frame {
        version: FRAME_VERSION + 1,
        messages: arrived[0].1.clone(),
    };
    let (status, body) = call(
        &addr,
        client_config(&two).unwrap(),
        "/raft",
        frame.encode_to_vec().into(),
    )
    .await
    .unwrap();
    assert_eq!(status, 400);
    assert_eq!(
        &body[..],
        format!("frame version {}", frame.version).as_bytes()
    );
    assert_eq!(*recorder.frames.lock().unwrap(), arrived);

    let (status, body) = call(&addr, client_config(&two).unwrap(), "/status", Bytes::new())
        .await
        .unwrap();
    assert_eq!((status, &body[..]), (200, &b"/status from Some(2)"[..]));

    // A joiner with the right pin reaches /join, without a certificate, and
    // nothing else.
    let pin = sha256(&ca_der(&cluster.0));
    let joiner = pinned_config(pin).unwrap();
    let (status, body) = call(&addr, joiner.clone(), "/join", Bytes::new())
        .await
        .unwrap();
    assert_eq!((status, &body[..]), (200, &b"/join from None"[..]));
    let (status, _) = call(&addr, joiner.clone(), "/status", Bytes::new())
        .await
        .unwrap();
    assert_eq!(status, 401);
    // `cluster join --dry-run` shakes hands and asks nothing (#1196).
    handshake(&addr, joiner.clone()).await.unwrap();
    let (status, _) = call(&addr, joiner, "/raft", Bytes::new()).await.unwrap();
    assert_eq!(status, 401);

    let other = sha256(&ca_der(&ca().0));
    assert!(
        call(&addr, pinned_config(other).unwrap(), "/join", Bytes::new())
            .await
            .is_err()
    );
    assert!(
        handshake(&addr, pinned_config(other).unwrap())
            .await
            .is_err()
    );
    let stranger = member(&ca(), 2);
    assert!(
        call(
            &addr,
            client_config(&stranger).unwrap(),
            "/status",
            Bytes::new()
        )
        .await
        .is_err()
    );

    let channel = links.forwards(1, &addr).unwrap();
    let read = || channel.call("/api/0", Bytes::new(), REQUEST_TIMEOUT);
    let expected = (200, Bytes::from_static(b"/api/0 from Some(2)"));
    assert_eq!(read().await.unwrap(), expected);

    // The listener has closed the idle link. Its first frame after the
    // quiet period must still arrive, not wait for a Raft retransmission.
    tokio::time::sleep(CONNECT_TIMEOUT + Duration::from_millis(500)).await;
    assert_eq!(read().await.unwrap(), expected);
    links.set_address(1, "127.0.0.1:0".to_owned());
    assert!(links.forwards(1, &addr).is_none());
    links.set_address(1, addr.clone());
    links.send(1, arrived[0].1[0].clone());
    tokio::time::timeout(CONNECT_TIMEOUT, async {
        while recorder.frames.lock().unwrap().len() == 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first frame after the idle deadline");
}

/// A member on loopback that records what it gets, and the TLS of a joiner
/// that pins its CA: a client without a certificate.
async fn member_and_joiner() -> (String, Arc<Recorder>, Arc<rustls::ClientConfig>) {
    let cluster = ca();
    let one = member(&cluster, 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let recorder = Arc::new(Recorder::default());
    let serving: Arc<dyn Handler> = recorder.clone();
    tokio::spawn(async move { serve(listener, &one, serving, 16).await });
    let joiner = pinned_config(sha256(&ca_der(&cluster.0))).unwrap();
    (addr, recorder, joiner)
}

// #1417: `POST /raft` without a certificate is refused from its headers.
// The answer comes while the body is still open, so none of it is read,
// let alone RAFT_MAX_BODY of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unauthenticated_raft_post_is_refused_before_its_body_is_read() {
    let (addr, recorder, joiner) = member_and_joiner().await;
    let (send, _pings) = connect(&addr, joiner).await.unwrap();
    let mut send = send.ready().await.unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{SERVER_NAME}/raft"))
        .body(())
        .unwrap();
    let (res, mut body) = send.send_request(req, false).unwrap();
    body.send_data(Bytes::from(vec![0u8; 1 << 20]), false)
        .unwrap();
    let res = tokio::time::timeout(Duration::from_secs(5), res)
        .await
        .expect("no answer while the body was open")
        .unwrap();
    assert_eq!(res.status(), 401);
    assert!(recorder.frames.lock().unwrap().is_empty());
}

// #1417: a connection, with a certificate or without, has at most
// MAX_STREAMS requests open at once, so it cannot hold a body on each of an
// unbounded number of streams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_has_a_bounded_number_of_streams() {
    let (addr, _, joiner) = member_and_joiner().await;
    let (mut send, _pings) = connect(&addr, joiner).await.unwrap();
    // The server's settings arrive before its first answer.
    let (status, body) = post(&mut send, "/join", Bytes::new(), Some(REQUEST_TIMEOUT))
        .await
        .unwrap();
    assert_eq!((status, &body[..]), (200, &b"/join from None"[..]));
    assert_eq!(send.current_max_send_streams(), MAX_STREAMS as usize);
}

// #1742: a joiner cannot take the last member slot. With both slots in
// use, even a new TLS handshake waits until a connection is dropped.
#[tokio::test]
async fn the_connection_cap_includes_handshakes_and_leaves_room_for_members() {
    let cluster = ca();
    let one = member(&cluster, 1);
    let two = client_config(&member(&cluster, 2)).unwrap();
    let joiner = pinned_config(sha256(&ca_der(&cluster.0))).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let serving = Arc::new(Recorder::default());
    tokio::spawn(async move { serve(listener, &one, serving, 2).await });

    let (mut first, pings) = connect(&addr, joiner.clone()).await.unwrap();
    let join = Bytes::from_static(br#"{"token":"short"}"#);
    let answer = post(&mut first, "/join", join.clone(), Some(REQUEST_TIMEOUT))
        .await
        .unwrap();
    assert_eq!(answer.0, 200);
    assert!(
        call(&addr, joiner.clone(), "/join", join.clone())
            .await
            .is_err()
    );
    let (mut peer, _pings) = connect(&addr, two).await.unwrap();
    let frame = Frame {
        version: FRAME_VERSION,
        messages: Vec::new(),
    };
    let answer = post(
        &mut peer,
        "/raft",
        frame.encode_to_vec().into(),
        Some(REQUEST_TIMEOUT),
    )
    .await
    .unwrap();
    assert_eq!(answer.0, 200);

    let next = connect(&addr, joiner);
    tokio::pin!(next);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut next)
            .await
            .is_err()
    );
    drop((first, pings));
    let (mut next, _pings) = next.await.unwrap();
    let answer = post(&mut next, "/join", join, Some(REQUEST_TIMEOUT))
        .await
        .unwrap();
    assert_eq!(answer.0, 200);
}

// #1742: a TLS client that never sends the HTTP/2 preface and one that
// completes both handshakes but never sends a request both lose their slot.
#[tokio::test]
async fn idle_cluster_connections_expire() {
    use tokio::io::AsyncReadExt as _;

    let (addr, _, joiner) = member_and_joiner().await;
    let dial = || async {
        TlsConnector::from(joiner.clone())
            .connect(
                ServerName::try_from(SERVER_NAME).unwrap(),
                TcpStream::connect(&addr).await.unwrap(),
            )
            .await
            .unwrap()
    };
    let mut tls = dial().await;
    let (_sender, connection) = h2::client::handshake(dial().await).await.unwrap();
    tokio::time::timeout(CONNECT_TIMEOUT * 2, async {
        // Drive both clients until the server closes (possibly without a
        // TLS close_notify). Keep the HTTP/2 sender alive, but unused.
        let mut bytes = Vec::new();
        let _ = tokio::join!(tls.read_to_end(&mut bytes), connection);
    })
    .await
    .expect("an idle client kept its connection");
}

// A join fits in a short document. Even without Content-Length, all 16
// streams get a refusal before their bodies finish, not a call to Handler.
#[tokio::test]
async fn join_bodies_are_bounded_before_dispatch() {
    let (addr, _, joiner) = member_and_joiner().await;
    let (mut send, _pings) = connect(&addr, joiner).await.unwrap();
    let at_limit = Bytes::from(vec![b' '; 32 << 10]);
    let (status, body) = post(&mut send, "/join", at_limit, Some(REQUEST_TIMEOUT))
        .await
        .unwrap();
    assert_eq!((status, &body[..]), (200, &b"/join from None"[..]));

    let mut streams = Vec::new();
    for _ in 0..MAX_STREAMS {
        let req = Request::post(format!("https://{SERVER_NAME}/join"))
            .body(())
            .unwrap();
        send = send.ready().await.unwrap();
        let (res, mut body) = send.send_request(req, false).unwrap();
        body.send_data(Bytes::from(vec![0; (32 << 10) + 1]), false)
            .unwrap();
        streams.push((res, body));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        for (res, _body) in streams {
            let res = res.await.unwrap();
            assert_eq!(res.status(), 400);
            let answer = read_body(res.into_body(), MAX_BODY).await.unwrap();
            assert_eq!(&answer[..], BODY_TOO_LARGE);
        }
    })
    .await
    .expect("the server kept reading oversized joins");
}

#[tokio::test]
async fn an_unfinished_join_cannot_hold_a_slot_indefinitely() {
    let (addr, _, joiner) = member_and_joiner().await;
    let (send, _pings) = connect(&addr, joiner).await.unwrap();
    let req = Request::post(format!("https://{SERVER_NAME}/join"))
        .body(())
        .unwrap();
    let (res, _body) = send
        .ready()
        .await
        .unwrap()
        .send_request(req, false)
        .unwrap();
    let res = tokio::time::timeout(REQUEST_TIMEOUT + CONNECT_TIMEOUT, res)
        .await
        .expect("the server kept waiting for a join body")
        .unwrap();
    assert_eq!(res.status(), 408);
}

#[tokio::test]
async fn cancelling_replay_releases_the_member_slot() {
    use tokio::sync::oneshot;

    struct Worker(mpsc::UnboundedSender<oneshot::Receiver<()>>);

    impl Handler for Worker {
        fn raft(&self, _: NodeId, _: Vec<WireMessage>) {}

        fn call(&self, _: Option<NodeId>, _: String, _: Bytes) -> BoxFuture<'static, (u16, Bytes)> {
            let (hold, released) = oneshot::channel();
            self.0.send(released).unwrap();
            Box::pin(async move {
                let _hold = hold;
                std::future::pending().await
            })
        }
    }

    let cluster = ca();
    let one = member(&cluster, 1);
    let tls = client_config(&member(&cluster, 2)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, mut started) = mpsc::unbounded_channel();
    tokio::spawn(async move { serve(listener, &one, Arc::new(Worker(tx)), 4).await });
    tokio::time::timeout(REQUEST_TIMEOUT, async {
        for _ in 0..2 {
            let mut work = Box::pin(call(&addr, tls.clone(), REPLAY, Bytes::new()));
            let released = tokio::select! {
                biased;
                result = &mut work => panic!("unexpected replay answer: {result:?}"),
                started = started.recv() => started.unwrap(),
            };
            let (status, _) = call(&addr, tls.clone(), REPLAY, Bytes::new())
                .await
                .unwrap();
            assert_eq!(status, 429);
            drop(work);
            released.await.unwrap_err();
        }
    })
    .await
    .expect("disconnected replay kept running");
}

/// Answers `/slow` after longer than the transport's answer timeout, and
/// never answers `/hang`; counts the requests it gets.
#[derive(Default)]
struct Slow {
    calls: std::sync::atomic::AtomicUsize,
}

impl Handler for Slow {
    fn raft(&self, _from: NodeId, _messages: Vec<WireMessage>) {}

    fn call(
        &self,
        _from: Option<NodeId>,
        path: String,
        _body: Bytes,
    ) -> BoxFuture<'static, (u16, Bytes)> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if path == "/hang" {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(REQUEST_TIMEOUT + Duration::from_secs(1)).await;
            (200, Bytes::from_static(b"done"))
        })
    }
}

async fn slow_member() -> (String, Arc<Slow>, Identity) {
    let cluster = ca();
    let one = member(&cluster, 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let slow = Arc::new(Slow::default());
    let serving: Arc<dyn Handler> = slow.clone();
    tokio::spawn(async move { serve(listener, &one, serving, 16).await });
    (addr, slow, member(&cluster, 2))
}

#[tokio::test]
async fn waiting_for_a_stream_expires_unsent_and_a_lost_answer_is_not_retried() {
    let (addr, slow, two) = slow_member().await;
    let channel = Channel::new(addr, client_config(&two).unwrap());
    let mut held = tokio::task::JoinSet::new();
    for _ in 0..MAX_STREAMS {
        let channel = channel.clone();
        held.spawn(async move { channel.call("/hang", Bytes::new(), REQUEST_TIMEOUT).await });
    }
    let calls = || slow.calls.load(Ordering::SeqCst);
    tokio::time::timeout(CONNECT_TIMEOUT, async {
        while calls() < MAX_STREAMS as usize {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let short = Duration::from_millis(100);
    let waiting = channel.call("/hang", Bytes::new(), short).await;
    assert!(matches!(waiting, Err(TransportError::Connect(_))));
    held.shutdown().await;
    let sent = channel.call("/hang", Bytes::new(), short).await;
    assert!(matches!(sent, Err(TransportError::Io(_))));
    assert_eq!(calls(), MAX_STREAMS as usize + 1);
}

// #1081: a request whose answer takes longer than the transport's answer
// timeout, on a connection that answers its pings, gets its answer, and
// the member gets it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unbounded_call_waits_for_a_long_answer() {
    let (addr, slow, two) = slow_member().await;
    let tls = client_config(&two).unwrap();
    let started = std::time::Instant::now();
    let (status, body) = call_within(&addr, tls, "/slow", Bytes::new(), None)
        .await
        .unwrap();
    assert_eq!((status, &body[..]), (200, &b"done"[..]));
    assert!(started.elapsed() > REQUEST_TIMEOUT);
    assert_eq!(slow.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

// A connection that stops carrying anything, as when a middlebox drops it
// without a word, fails an unbounded call once a ping goes unanswered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unbounded_call_gives_up_on_a_silent_connection() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (addr, slow, two) = slow_member().await;
    // A relay that, once cut, keeps both connections open and forwards
    // nothing more.
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap().to_string();
    let cut = Arc::new(AtomicBool::new(false));
    let cutting = cut.clone();
    tokio::spawn(async move {
        let (client, _) = relay.accept().await.unwrap();
        let server = TcpStream::connect(&addr).await.unwrap();
        let (cr, cw) = client.into_split();
        let (sr, sw) = server.into_split();
        for (mut from, mut to) in [(cr, sw), (sr, cw)] {
            let cut = cutting.clone();
            tokio::spawn(async move {
                let mut buf = vec![0; 1 << 16];
                loop {
                    let n = from.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    if cut.load(Ordering::SeqCst) {
                        std::future::pending::<()>().await;
                    }
                    if to.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let tls = client_config(&two).unwrap();
    let call =
        tokio::spawn(
            async move { call_within(&relay_addr, tls, "/hang", Bytes::new(), None).await },
        );
    while slow.calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cut.store(true, Ordering::SeqCst);
    let cut_at = std::time::Instant::now();
    let e = call.await.unwrap().unwrap_err().to_string();
    let waited = cut_at.elapsed();
    assert!(e.contains("stopped answering pings"), "{e}");
    // The next ping goes out within PING_EVERY of the cut, and is given up
    // PING_EVERY later.
    assert!(
        waited <= 2 * PING_EVERY + Duration::from_secs(1),
        "{waited:?}"
    );
}

/// Starts of `attempt` counted in `started`, each the `outcome` for its
/// number: `None` never finishes.
fn counted<T: Send + 'static>(
    started: &Arc<std::sync::atomic::AtomicUsize>,
    outcome: impl Fn(usize) -> Option<std::io::Result<T>>,
) -> impl FnMut() -> BoxFuture<'static, std::io::Result<T>> {
    let started = started.clone();
    move || {
        let k = started.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let done = outcome(k);
        Box::pin(async move {
            match done {
                Some(done) => done,
                None => std::future::pending().await,
            }
        })
    }
}

/// #2125: every SYN of a connection that a NAT maps onto a port that something
/// on the way answers itself is lost; a new socket, on another port, is not.
#[tokio::test]
async fn an_unanswered_tcp_handshake_is_raced_from_a_new_socket() {
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let again = Duration::from_millis(50);
    let at = tokio::time::Instant::now();
    let first = counted(&started, |k| (k > 0).then_some(Ok(k)));
    let won = first_to_finish(Duration::from_secs(30), again, first).await;
    assert_eq!(won.unwrap(), 1);
    assert!(at.elapsed() >= again);
}

#[tokio::test]
async fn raced_tcp_handshakes_keep_the_connect_limit() {
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let again = Duration::from_millis(50);
    let at = tokio::time::Instant::now();
    let none = counted::<()>(&started, |_| None);
    let e = first_to_finish(3 * again, again, none).await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    assert!(at.elapsed() >= 3 * again);
    assert_eq!(started.load(std::sync::atomic::Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_refused_tcp_handshake_is_not_raced() {
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let refused = counted::<()>(&started, |_| {
        Some(Err(std::io::ErrorKind::ConnectionRefused.into()))
    });
    let e = first_to_finish(Duration::from_secs(30), Duration::from_secs(10), refused)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(started.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn raft_frame_len_matches_prost() {
    let samples = [
        WireMessage {
            kind: 8,
            ..Default::default()
        },
        WireMessage {
            kind: 5,
            index: 9,
            term2: 3,
            commit: 8,
            terms: vec![5, 5],
            entries: Bytes::from(vec![7; 1000]),
            probe: 4,
            matched: 2,
            ..Default::default()
        },
        WireMessage {
            kind: 7,
            commit: u64::MAX,
            entries: Bytes::from(vec![1; 1 << 20]),
            ..Default::default()
        },
    ];
    for n in 1..=samples.len() {
        let messages = samples[..n].to_vec();
        let got = raft_frame_len(messages.iter().map(|m| m.encoded_len()));
        let frame = Frame {
            version: FRAME_VERSION,
            messages,
        };
        assert_eq!(got, frame.encoded_len());
        assert_eq!(got, frame.encode_to_vec().len());
    }
}

#[test]
fn take_frame_cuts_at_the_limit_and_sends_an_oversize_message_alone() {
    let beat = WireMessage {
        kind: 7,
        commit: 1,
        ..Default::default()
    };
    let over = WireMessage {
        entries: Bytes::from(vec![9; 80]),
        ..Default::default()
    };
    let limit = raft_frame_len([beat.encoded_len()]);
    assert!(raft_frame_len([over.encoded_len()]) > limit);
    let mut incoming = [beat.clone(), beat.clone()].into_iter();
    let (frame, held) = take_frame(over, &mut || incoming.next(), limit);
    assert_eq!(frame.len(), 1, "an over-limit message goes alone");
    assert_eq!(frame[0].entries.len(), 80);
    let held = held.expect("a heartbeat must not share the refused frame");
    assert_eq!(held.kind, 7);
    let (frame, _) = take_frame(held, &mut || incoming.next(), limit);
    assert!(frame.iter().all(|m| m.kind == 7));
    assert!(!frame.is_empty());
}

#[test]
fn take_frame_stops_at_the_message_cap() {
    let msg = WireMessage {
        kind: 8,
        ..Default::default()
    };
    let mut n = 0;
    let (frame, held) = take_frame(
        msg.clone(),
        &mut || {
            n += 1;
            (n < 5000).then(|| msg.clone())
        },
        usize::MAX,
    );
    assert_eq!(frame.len(), MAX_FRAME_MESSAGES);
    assert!(held.is_none(), "the cap stops before the next pull");
    assert_eq!(n, MAX_FRAME_MESSAGES - 1);
}

/// 4096 appends of 8 MiB is the count-only batch a catch-up used to send:
/// 32 GiB, which the receiver refused whole.
#[test]
fn a_multi_gib_backlog_of_append_sized_messages_stays_under_the_limit() {
    let msg = 8 << 20;
    let mut left = MAX_FRAME_MESSAGES;
    let mut frames = 0;
    while left > 0 {
        let mut count = 0;
        let mut lens = Vec::new();
        let mut len = 0;
        while left > 0 && count < MAX_FRAME_MESSAGES {
            lens.push(msg);
            let n = raft_frame_len(lens.iter().copied());
            if count > 0 && n > RAFT_MAX_BODY {
                break;
            }
            len = n;
            count += 1;
            left -= 1;
        }
        assert!(count > 1, "8 MiB appends share a frame");
        assert!(len <= RAFT_MAX_BODY, "{len}");
        frames += 1;
    }
    assert!(frames > 1);
    assert_eq!(left, 0);
}

#[test]
fn one_max_record_entry_fits_in_a_raft_frame() {
    let msg = WireMessage {
        kind: 5,
        index: 1,
        term2: 1,
        commit: 1,
        terms: vec![1],
        entries: Bytes::from(vec![
            0;
            kronik_log::ENVELOPE_LEN
                + kronik_log::MAX_RECORD as usize
        ]),
        keystore_revision: 1,
        probe: 1,
        matched: 1,
        ..Default::default()
    };
    let n = Frame {
        version: FRAME_VERSION,
        messages: vec![msg],
    }
    .encoded_len();
    assert!(n > MAX_BODY, "{n} still fits the old 64 MiB cap");
    assert!(
        n <= RAFT_MAX_BODY,
        "a max record encodes to {n}, over the {RAFT_MAX_BODY} raft body limit"
    );
}

fn append_of(index: u64, entries: Bytes) -> WireMessage {
    WireMessage {
        kind: 5,
        index,
        entries,
        ..Default::default()
    }
}

/// Queues more than the receiver accepts for one peer, without awaiting, so
/// the link batches what is already queued.
#[tokio::test(flavor = "current_thread")]
async fn a_queued_backlog_over_the_body_limit_is_not_refused() {
    let cluster = ca();
    let one = member(&cluster, 1);
    let two = member(&cluster, 2);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let recorder = Arc::new(Recorder::default());
    let serving: Arc<dyn Handler> = recorder.clone();
    tokio::spawn(async move { serve(listener, &one, serving, 16).await });

    let entries = Bytes::from(vec![0u8; 8 << 20]);
    let mut queued = Vec::new();
    loop {
        queued.push(append_of(queued.len() as u64 + 1, entries.clone()));
        let n = raft_frame_len(queued.iter().map(|m| m.encoded_len()));
        if n > RAFT_MAX_BODY {
            break;
        }
    }
    assert!(queued.len() > 1);
    queued.push(WireMessage {
        kind: 7,
        commit: 42,
        ..Default::default()
    });

    // The peer is accepting before the link exists. Sends after this do not
    // await, so the link batches what is already queued.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let links = Links::new(client_config(&two).unwrap());
    links.set_address(1, addr);
    for m in &queued {
        links.send(1, m.clone());
    }

    let mut arrived = Vec::new();
    for _ in 0..1000 {
        arrived = recorder.frames.lock().unwrap().clone();
        let n: usize = arrived.iter().map(|(_, ms)| ms.len()).sum();
        if n == queued.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let got: Vec<&WireMessage> = arrived.iter().flat_map(|(_, ms)| ms).collect();
    assert_eq!(got.len(), queued.len(), "a refused frame dropped messages");
    assert!(arrived.len() > 1, "the backlog went in one frame");
    for (_, messages) in &arrived {
        let n = Frame {
            version: FRAME_VERSION,
            messages: messages.clone(),
        }
        .encoded_len();
        assert!(
            n <= RAFT_MAX_BODY,
            "frame of {n} bytes exceeds the {RAFT_MAX_BODY} limit"
        );
    }
    assert!(
        got.iter().any(|m| m.kind == 7 && m.commit == 42),
        "a heartbeat queued with the backlog was lost"
    );
}

/// Records the raft frames it gets, and answers each once `go` has a
/// message for it or has gone.
struct Held {
    frames: StdMutex<Vec<Vec<WireMessage>>>,
    go: StdMutex<std::sync::mpsc::Receiver<()>>,
}

impl Handler for Held {
    fn raft(&self, _from: NodeId, messages: Vec<WireMessage>) {
        self.frames.lock().unwrap().push(messages);
        // Off the worker: a worker blocked in a task can stall the timers.
        let _ = tokio::task::block_in_place(|| self.go.lock().unwrap().recv());
    }

    fn call(&self, _: Option<NodeId>, _: String, _: Bytes) -> BoxFuture<'static, (u16, Bytes)> {
        Box::pin(async { (404, Bytes::new()) })
    }
}

/// A recall drops the appends of its group and range that wait on a link,
/// and resolves once a frame on its way with entries of that range has been
/// answered: the segment of those entries is about to be replaced (#1414).
/// A frame on its way without them, such as a member's heartbeats while it
/// is down, does not hold a recall.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recall_drops_waiting_appends_and_waits_for_the_frame_on_its_way() {
    let cluster = ca();
    let one = member(&cluster, 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (go, gate) = std::sync::mpsc::channel();
    let held = Arc::new(Held {
        frames: StdMutex::default(),
        go: StdMutex::new(gate),
    });
    let serving: Arc<dyn Handler> = held.clone();
    tokio::spawn(async move { serve(listener, &one, serving, 16).await });
    let links = Links::new(client_config(&member(&cluster, 2)).unwrap());
    links.set_address(1, addr);

    let append = |group, prev, n| WireMessage {
        group,
        kind: 5,
        index: prev,
        terms: vec![1; n],
        entries: Bytes::from_static(b"entries"),
        ..Default::default()
    };
    links.send(1, append(3, 11, 1));
    while held.frames.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Behind it: entries 10 ..= 12 of group 3, which the recall names, and
    // what it does not.
    let heartbeat = WireMessage {
        group: 3,
        kind: 7,
        commit: 1,
        ..Default::default()
    };
    let recalled = append(3, 9, 3);
    let mut kept = vec![append(3, 19, 2), append(4, 9, 3), heartbeat];
    links.send(1, recalled.clone());
    for m in &kept {
        links.send(1, m.clone());
    }
    tokio::time::timeout(Duration::from_secs(1), links.recall(3, 13, 15))
        .await
        .expect("no frame on its way has those entries");
    let mut recall = links.recall(3, 12, 15);
    // What is sent after the recall goes.
    kept.push(append(3, 11, 1));
    links.send(1, kept[3].clone());
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut recall)
            .await
            .is_err(),
        "the recall ended before the frame on its way was answered"
    );
    drop(go);
    tokio::time::timeout(Duration::from_secs(5), recall)
        .await
        .expect("the recall ends once that frame is answered");
    let mut got = Vec::new();
    for _ in 0..500 {
        got = held.frames.lock().unwrap().concat();
        if got.len() > kept.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        &got[1..],
        &kept[..],
        "what the recall named, and only that, is dropped"
    );
}

/// A `TimeoutNow` waits on the link while a frame is on its way, where its
/// leader can withdraw it once it gives the transfer up, and then goes in a
/// frame of its own: no frame of other messages' bytes carries it past its
/// transfer (#1416).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_timeout_now_waits_to_go_alone_and_can_be_withdrawn() {
    let cluster = ca();
    let one = member(&cluster, 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (go, gate) = std::sync::mpsc::channel();
    let held = Arc::new(Held {
        frames: StdMutex::default(),
        go: StdMutex::new(gate),
    });
    let serving: Arc<dyn Handler> = held.clone();
    tokio::spawn(async move { serve(listener, &one, serving, 16).await });
    let links = Links::new(client_config(&member(&cluster, 2)).unwrap());
    links.set_address(1, addr);

    let message = |group, kind| WireMessage {
        group,
        kind,
        index: 7,
        ..Default::default()
    };
    let beat = |group| message(group, 7);
    let now = |group| message(group, 9);
    links.send(1, beat(3));
    while held.frames.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for m in [beat(3), now(3), beat(3), now(4), beat(4)] {
        links.send(1, m);
    }
    links.withdraw_timeout_now(3);
    for _ in 0..4 {
        go.send(()).unwrap();
    }
    let mut got = Vec::new();
    for _ in 0..500 {
        got = held.frames.lock().unwrap().clone();
        if got.concat().len() >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        got,
        [
            vec![beat(3)],
            vec![beat(3), beat(3)],
            vec![now(4)],
            vec![beat(4)]
        ],
        "group 3's TimeoutNow is withdrawn and group 4's goes alone"
    );
}

#[test]
fn take_frame_sends_a_timeout_now_alone() {
    let beat = WireMessage {
        kind: 7,
        ..Default::default()
    };
    let now = WireMessage {
        kind: 9,
        index: 4,
        ..Default::default()
    };
    let mut incoming = [now.clone(), beat.clone()].into_iter();
    let (frame, held) = take_frame(beat.clone(), &mut || incoming.next(), usize::MAX);
    assert_eq!(frame, std::slice::from_ref(&beat));
    let held = held.expect("the TimeoutNow starts the next frame");
    let (frame, held) = take_frame(held, &mut || incoming.next(), usize::MAX);
    assert_eq!((frame, held), (vec![now], None));
    assert_eq!(incoming.next(), Some(beat), "nothing was taken behind it");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_raft_body_over_64_mib_is_still_refused() {
    let (addr, _, caller) = slow_member().await;
    let (status, body) = call(
        &addr,
        client_config(&caller).unwrap(),
        "/status",
        Bytes::from(vec![0u8; MAX_BODY + 1]),
    )
    .await
    .unwrap();
    assert_eq!(status, 400);
    assert_eq!(&body[..], b"body too large");
}

/// Answers with as many bytes as the request body names.
struct Sized;

impl Handler for Sized {
    fn raft(&self, _from: NodeId, _messages: Vec<WireMessage>) {}

    fn call(
        &self,
        _from: Option<NodeId>,
        _path: String,
        body: Bytes,
    ) -> BoxFuture<'static, (u16, Bytes)> {
        let n: usize = std::str::from_utf8(&body).unwrap().parse().unwrap();
        Box::pin(async move { (200, Bytes::from(vec![7; n])) })
    }
}

async fn ask(
    addr: &str,
    tls: &Arc<rustls::ClientConfig>,
    path: &str,
    n: usize,
) -> Result<(u16, Bytes), TransportError> {
    call(addr, tls.clone(), path, Bytes::from(n.to_string())).await
}

// #1516: a page of a shard's records may be one record of MAX_RECORD, so the
// answer to `/records/<shard>` is read up to `/raft`'s ceiling. Past a
// path's limit the answer is TooLarge, not a lost answer. Every other answer
// still stops at 64 MiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_records_answer_holds_one_max_record() {
    let cluster = ca();
    let one = member(&cluster, 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { serve(listener, &one, Arc::new(Sized), 16).await });
    let tls = client_config(&member(&cluster, 2)).unwrap();

    let (status, body) = ask(&addr, &tls, "/records/1", RAFT_MAX_BODY).await.unwrap();
    assert_eq!((status, body.len()), (200, RAFT_MAX_BODY));
    drop(body);
    let over = ask(&addr, &tls, "/records/1", RAFT_MAX_BODY + 1).await;
    assert!(
        matches!(over, Err(TransportError::TooLarge(n)) if n == RAFT_MAX_BODY),
        "{over:?}"
    );
    let status = ask(&addr, &tls, "/status", MAX_BODY + 1).await;
    assert!(
        matches!(status, Err(TransportError::TooLarge(n)) if n == MAX_BODY),
        "{status:?}"
    );
}

struct Peer {
    group: StdMutex<Option<Group>>,
    links: Arc<Links>,
}

impl crate::group::Outbox for Peer {
    fn send(&self, group: GroupId, env: Envelope, entries: Bytes) {
        self.links.send(env.to, wire::encode(group, &env, entries));
    }

    fn recall(&self, group: GroupId, first: u64, last: u64) -> BoxFuture<'static, ()> {
        self.links.recall(group, first, last)
    }

    fn withdraw_timeout_now(&self, group: GroupId) {
        self.links.withdraw_timeout_now(group);
    }
}

impl Handler for Peer {
    fn raft(&self, from: NodeId, messages: Vec<WireMessage>) {
        let Some(g) = self.group.lock().unwrap().clone() else {
            return;
        };
        for m in messages {
            if let Some((_, env, entries)) = wire::decode(from, m) {
                g.deliver(env, entries);
            }
        }
    }

    fn call(
        &self,
        _from: Option<NodeId>,
        _path: String,
        _body: Bytes,
    ) -> BoxFuture<'static, (u16, Bytes)> {
        Box::pin(async { (404, Bytes::new()) })
    }
}

/// About 100 MiB, between the old 64 MiB body cap and the 128 MiB record limit.
const ABOUT_100_MIB: usize = 100 << 20;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_of_about_100_mib_commits_on_three_members() {
    let cluster = ca();
    let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
    let mut peers = Vec::new();
    let mut addrs = Vec::new();
    let mut dirs = Vec::new();
    for id in 1..=3 {
        let ident = member(&cluster, id);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap().to_string());
        let peer = Arc::new(Peer {
            group: StdMutex::new(None),
            links: Links::new(client_config(&ident).unwrap()),
        });
        let serving: Arc<dyn Handler> = peer.clone();
        tokio::spawn(async move { serve(listener, &ident, serving, 16).await });
        peers.push(peer);
        dirs.push(tempfile::tempdir().unwrap());
    }
    for (i, peer) in peers.iter().enumerate() {
        for (j, addr) in addrs.iter().enumerate() {
            if i != j {
                peer.links.set_address((j as u64) + 1, addr.clone());
            }
        }
        let dir = dirs[i].path();
        let id = (i as u64) + 1;
        let state = Persistent {
            configs: vec![(0, Membership::voters(1..=3))],
            ..Persistent::default()
        };
        wire::save_state(&env, &dir.join("raft.state"), &state)
            .await
            .unwrap();
        let mut log = kronik_log::LogConfig::new(dir.join("log"), "main");
        log.group_commit_window = Duration::ZERO;
        let mut raft = raft::Config::new(id, 42);
        raft.election_ticks = 20;
        let g = Group::open(
            &env,
            GroupConfig {
                id: 0,
                log,
                state: dir.join("raft.state"),
                raft,
                committed: 0,
                deliver_from: Some(0),
                before_write: None,
                follower_log: None,
                cache_bytes: 200 << 20,
            },
            peer.clone(),
        )
        .await
        .unwrap();
        *peer.group.lock().unwrap() = Some(g);
    }
    let groups: Vec<Group> = peers
        .iter()
        .map(|p| p.group.lock().unwrap().clone().unwrap())
        .collect();
    let ticking = groups.clone();
    // A 100 MiB append blocks a group's driver. Ticks queued through that
    // would campaign, so they stop until the record has committed.
    let pause = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let paused = pause.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if paused.load(std::sync::atomic::Ordering::Relaxed) {
                continue;
            }
            for g in &ticking {
                g.tick();
            }
        }
    });

    let leader = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            for (i, g) in groups.iter().enumerate() {
                if g.status().ready {
                    return (i as u64) + 1;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no ready leader");

    let record = kronik_proto::Record::Policy(kronik_proto::log::v1::Policy {
        epoch: 1,
        rules_toml: "x".repeat(ABOUT_100_MIB),
        ..Default::default()
    });
    pause.store(true, std::sync::atomic::Ordering::Relaxed);
    let lsn = tokio::time::timeout(
        Duration::from_secs(60),
        groups[(leader - 1) as usize].propose(record),
    )
    .await
    .expect("propose timed out")
    .expect("propose");
    pause.store(false, std::sync::atomic::Ordering::Relaxed);

    for g in &groups {
        tokio::time::timeout(Duration::from_secs(30), g.wait_for(|s| s.commit >= lsn))
            .await
            .expect("commit");
    }
    for dir in &dirs {
        let mut seen = 0;
        kronik_log::LogReader::new(env.clone(), dir.path().join("log"), "main")
            .read(1, kronik_core::ids::Lsn::MAX, |c| {
                if let kronik_proto::Record::Policy(p) = &c.record {
                    assert_eq!(p.rules_toml.len(), ABOUT_100_MIB);
                    seen += 1;
                }
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(seen, 1);
    }
}
