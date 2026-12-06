// The transport over real TLS on loopback: who sent a frame comes from the
// certificate, a joiner pins the CA, and only members reach member paths.

use std::sync::Mutex as StdMutex;

use super::*;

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

#[tokio::test]
async fn a_peer_backlog_splits_at_encoded_frame_boundaries_in_order() {
    let (tx, mut rx) = mpsc::channel(QUEUE);
    let block = Bytes::from(vec![0; 8 << 20]);
    let mut batch = Vec::new();
    for i in 0..8 {
        batch.push(WireMessage {
            group: i,
            entries: block.clone(),
            ..Default::default()
        });
    }
    let mut exact = Frame {
        version: FRAME_VERSION,
        messages: batch,
    };
    let excess = exact.encoded_len() - MAX_BODY;
    exact.messages[7].entries = block.slice(..block.len() - excess);
    assert_eq!(exact.encoded_len(), MAX_BODY);

    for _ in 0..4 {
        for m in &exact.messages {
            tx.try_send(m.clone()).unwrap();
        }
    }
    let mut over = exact.clone();
    over.messages[7].entries = block.slice(..block.len() - excess + 1);
    assert_eq!(over.encoded_len(), MAX_BODY + 1);
    for m in &over.messages {
        tx.try_send(m.clone()).unwrap();
    }
    let large = WireMessage {
        group: 8,
        entries: Bytes::from(vec![0; MAX_BODY]),
        ..Default::default()
    };
    let heartbeat = WireMessage {
        group: 9,
        ..Default::default()
    };
    tx.try_send(heartbeat.clone()).unwrap();
    tx.try_send(large.clone()).unwrap();
    tx.try_send(heartbeat.clone()).unwrap();
    drop(tx);

    let mut pending = None;
    assert!(5 * exact.encoded_len() > MAX_RAFT_BODY);
    for _ in 0..4 {
        let frame = next_frame(1, &mut rx, &mut pending).await.unwrap();
        assert!(frame == exact);
    }
    let frame = next_frame(1, &mut rx, &mut pending).await.unwrap();
    assert!(frame.messages == over.messages[..7]);
    let frame = next_frame(1, &mut rx, &mut pending).await.unwrap();
    assert!(frame.messages == [over.messages[7].clone(), heartbeat.clone()]);
    for m in [large, heartbeat] {
        let frame = next_frame(1, &mut rx, &mut pending).await.unwrap();
        assert!(frame.encoded_len() <= MAX_RAFT_BODY);
        assert!(frame.messages == [m]);
    }
    assert!(next_frame(1, &mut rx, &mut pending).await.is_none());
}

#[test]
fn a_peer_frame_has_a_message_count_limit_even_when_its_messages_are_small() {
    let mut frame = Frame {
        version: FRAME_VERSION,
        messages: vec![WireMessage::default(); MAX_FRAME_MESSAGES],
    };
    assert!(decode_frame(frame.encode_to_vec().into()).unwrap() == frame);
    frame.messages.push(WireMessage::default());
    assert_eq!(
        decode_frame(frame.encode_to_vec().into()).unwrap_err(),
        "too many messages in Raft frame"
    );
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_members_raft_post_accepts_a_large_append() {
    let cluster = ca();
    let one = member(&cluster, 1);
    let peer = client_config(&member(&cluster, 2)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let recorder = Arc::new(Recorder::default());
    let serving: Arc<dyn Handler> = recorder.clone();
    tokio::spawn(async move { serve(listener, &one, serving).await });

    let body = Bytes::from(
        Frame {
            version: FRAME_VERSION,
            messages: vec![WireMessage {
                to: 1,
                entries: Bytes::from(vec![0; MAX_BODY]),
                ..Default::default()
            }],
        }
        .encode_to_vec(),
    );
    let (status, error) = call(&addr, peer.clone(), "/status", body.clone())
        .await
        .unwrap();
    assert_eq!((status, &error[..]), (400, &b"body too large"[..]));
    let (status, _) = call(&addr, peer, "/raft", body).await.unwrap();
    assert_eq!(status, 200);
    let frames = recorder.frames.lock().unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!((frames[0].0, frames[0].1[0].entries.len()), (2, MAX_BODY));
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
    tokio::spawn(async move { serve(listener, &one, serving).await });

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

    // A member reaches member paths.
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
    let (status, _) = call(&addr, joiner, "/raft", Bytes::new()).await.unwrap();
    assert_eq!(status, 401);

    // Another CA's pin does not get past the handshake.
    let other = sha256(&ca_der(&ca().0));
    assert!(
        call(&addr, pinned_config(other).unwrap(), "/join", Bytes::new())
            .await
            .is_err()
    );
    // Nor does a member of another cluster.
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
    tokio::spawn(async move { serve(listener, &one, serving).await });
    (addr, slow, member(&cluster, 2))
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
                        // Hold both halves open.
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
