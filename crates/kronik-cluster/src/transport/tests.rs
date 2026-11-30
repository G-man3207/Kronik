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
