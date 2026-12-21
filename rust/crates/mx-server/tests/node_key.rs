//! A node that demands a key, against clients that have one and clients that do not.
//!
//! # Why these run over a real carrier
//!
//! The engine's unit tests (`crates/engine/src/runtime_tests.rs`) prove the *loop* judges
//! a proof correctly and writes nothing when it refuses. What only a real handshake can
//! prove is that the proof is computable at all: it binds the carrier's TLS exporter, so a
//! client and a node that derive that key differently — different label, different
//! responder length, one side using the QUIC exporter and the other the TCP one — fail
//! every connection while every unit test stays green.
//!
//! The second thing only an end-to-end test sees is the *dial*: a node that refuses a
//! client must not have put a socket on the target first. That is counted on the target
//! itself, because the node's own logs are exactly what a reader of this test would trust
//! too easily.
//!
//! # What is deliberately not asserted
//!
//! Nothing here checks *why* the refused client was refused. The client's SOCKS5 reply is
//! a general failure in both the no-key and wrong-key cases, and that is the point: a
//! distinct code would tell a scanner whether the port is a keyed node.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mirage_transport::{quic, Link};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("khoá");
    (der, key)
}

/// A target that echoes, and counts every connection it accepted.
///
/// The counter is the whole test: `accepted == 0` after a refused `CONNECT` is what
/// "the node never dialled" means, stated about the world rather than about the node's own
/// bookkeeping.
async fn counting_echo() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let accepted = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo");
    let addr = listener.local_addr().expect("addr");
    let counted = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            counted.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    if sock.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, accepted)
}

/// Start a node with `policy`, and return the address its clients dial.
async fn node(policy: mx_server::NodePolicy) -> std::net::SocketAddr {
    let (cert, key) = self_signed();
    let ep = quic::server_endpoint("127.0.0.1:0".parse().expect("addr"), vec![cert], key)
        .expect("QUIC endpoint");
    let addr = ep.local_addr().expect("addr");
    let registry = Arc::new(mirage_engine::Registry::new());
    let policy = Arc::new(policy);
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let registry = Arc::clone(&registry);
            let policy = Arc::clone(&policy);
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let link: Box<dyn Link> = Box::new(quic::QuicLink::new(conn));
                    let _ = mx_server::serve(link, &registry, &policy).await;
                }
            });
        }
    });
    addr
}

/// Bring the tunnel up and run one SOCKS5 `CONNECT` to `target`.
///
/// Returns the SOCKS5 reply code. `Tunnel::start` itself is expected to succeed even for a
/// client the node will reject: the key is proved *inside* the session, after TLS, so the
/// two failure kinds are indistinguishable at connect time — which is the property the
/// node's silence is there to provide.
async fn socks_connect(
    server: std::net::SocketAddr,
    node_key: Option<mirage_transport::node::NodeKey>,
    target: std::net::SocketAddr,
) -> u8 {
    let mut cfg = mirage_client::TunnelConfig::new(server).trust_any_certificate();
    if let Some(key) = node_key {
        cfg = cfg.with_node_key(key);
    }
    let tunnel = mirage_client::Tunnel::start(cfg)
        .await
        .expect("carrier và SOCKS5 phải mở được");

    let socks = tunnel.socks_addr();
    let mut sock = tokio::net::TcpStream::connect(socks)
        .await
        .expect("kết nối SOCKS5 loopback");
    sock.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut greeting = [0u8; 2];
    sock.read_exact(&mut greeting)
        .await
        .expect("greeting reply");
    assert_eq!(greeting, [5, 0], "method không xác thực phải được nhận");

    let std::net::IpAddr::V4(v4) = target.ip() else {
        panic!("target của test là IPv4");
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&v4.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    sock.write_all(&request).await.expect("CONNECT");

    let mut reply = [0u8; 10];
    let read = tokio::time::timeout(Duration::from_secs(20), sock.read_exact(&mut reply)).await;
    let code = match read {
        Ok(Ok(_)) => reply[1],
        // The listener closed the socket instead of answering. Same story for the
        // assertions below, and it is a legal outcome: there is no rule that says a
        // refused client gets a reply.
        Ok(Err(_)) | Err(_) => 0xff,
    };
    drop(sock);
    drop(tunnel);
    code
}

/// Give a refused session long enough to have dialled, had it meant to.
async fn settled() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keyed_node_carries_the_bytes_of_a_client_that_proves_the_key() {
    let key = mirage_transport::node::NodeKey::random().expect("rng");
    let (echo, accepted) = counting_echo().await;
    let server = node(mx_server::NodePolicy::permissive().with_key(key.clone())).await;

    let code = socks_connect(server, Some(key), echo).await;
    assert_eq!(code, 0, "CONNECT phải thành công, nhận {code}");
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        1,
        "node phải dial đúng một lần"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keyed_node_never_dials_for_a_client_that_proves_nothing() {
    let key = mirage_transport::node::NodeKey::random().expect("rng");
    let (echo, accepted) = counting_echo().await;
    let server = node(mx_server::NodePolicy::permissive().with_key(key)).await;

    let code = socks_connect(server, None, echo).await;
    settled().await;
    assert_ne!(
        code, 0,
        "client không proof mà vẫn qua được thì key vô nghĩa"
    );
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "node đã đặt socket lên target trước khi biết ai hỏi"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keyed_node_never_dials_for_a_client_with_the_wrong_key() {
    // The interesting comparison is with the test above: the outcome is the same code and
    // the same silence, so nothing a client can observe separates "no key" from "a key for
    // someone else".
    let mine = mirage_transport::node::NodeKey::random().expect("rng");
    let theirs = mirage_transport::node::NodeKey::random().expect("rng");
    let (echo, accepted) = counting_echo().await;
    let server = node(mx_server::NodePolicy::permissive().with_key(mine)).await;

    let code = socks_connect(server, Some(theirs), echo).await;
    settled().await;
    assert_ne!(code, 0, "proof sai mà vẫn qua được thì node mở toang");
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "và cũng không được dial"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_demands_nothing_serves_a_client_that_has_a_key() {
    // The two directions of the version skew, both of which have to keep working: an old
    // node meets a new client that carries a proof nobody asked for, and the proof is
    // ignored rather than treated as a reason to hang up.
    let key = mirage_transport::node::NodeKey::random().expect("rng");
    let (echo, accepted) = counting_echo().await;
    let server = node(mx_server::NodePolicy::permissive()).await;

    let code = socks_connect(server, Some(key), echo).await;
    assert_eq!(code, 0, "node không đòi key thì proof thừa phải vô hại");
    assert_eq!(accepted.load(Ordering::Relaxed), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_public_node_refuses_to_dial_its_own_loopback() {
    // The defect this pass exists to close. A node on a VPS with no destination filter is
    // a proxy into that VPS's private network: `169.254.169.254` for the cloud
    // credentials, and anything on `127.0.0.1` for whatever the host runs for itself.
    // Nothing here needs a key to make that true, which is why the filter is the other
    // half of the answer.
    let (echo, accepted) = counting_echo().await;
    let server = node(mx_server::NodePolicy::open()).await;

    let code = socks_connect(server, None, echo).await;
    settled().await;
    assert_ne!(
        code, 0,
        "node public mà vẫn relay tới loopback thì đây chính là lỗ hổng"
    );
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "từ chối theo policy phải xảy ra trước khi connect"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_two_refusals_look_the_same_from_outside() {
    // Stated as a property rather than a behaviour: no-key and wrong-key must produce one
    // answer. If a future change starts explaining the difference — an `OpenErr` with a
    // reason, a distinct SOCKS5 code, an alert — this test is where it gets caught.
    let mine = mirage_transport::node::NodeKey::random().expect("rng");
    let theirs = mirage_transport::node::NodeKey::random().expect("rng");

    let (echo_a, _) = counting_echo().await;
    let silent = node(mx_server::NodePolicy::permissive().with_key(mine.clone())).await;
    let without = socks_connect(silent, None, echo_a).await;

    let (echo_b, _) = counting_echo().await;
    let wrong = node(mx_server::NodePolicy::permissive().with_key(mine)).await;
    let forged = socks_connect(wrong, Some(theirs), echo_b).await;

    assert_eq!(
        without, forged,
        "two đường từ chối phải không phân biệt được từ phía client"
    );
}
