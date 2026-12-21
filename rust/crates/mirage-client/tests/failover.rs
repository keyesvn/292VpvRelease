//! Failover: a tunnel that loses a record on UDP and moves onto TCP mid-transfer.
//!
//! # What this is the only proof of
//!
//! The unit tests each prove one half: the session replays its ring, the loop
//! adopts a carrier, the registry verifies an attach. Nothing short of two real
//! carriers and a real target proves the *claim* — that a download in progress
//! survives losing its path, with no application byte lost and none delivered
//! twice.
//!
//! # Why a record is deliberately destroyed
//!
//! A switch with a full ring exercises the replay path; a switch with an empty ring
//! exercises nothing and would pass even if replay were broken. [`Lossy`] black-holes
//! exactly one record on the way out, so the peer's contiguous delivery point stops
//! there and every record behind it is genuinely unacknowledged when the carrier
//! changes. Without the resume machinery the transfer would simply hang.
//!
//! # Why the negative case is here too
//!
//! Refusing is the security half of the design: a stranger who has observed a
//! session id on the wire must not be able to attach to it, and must not learn from
//! the server whether the id is real.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mirage_engine::runtime::{OpenRequest, TICK};
use mirage_engine::Registry;
use mirage_relay::{TunnelReader, TunnelWriter};
use mirage_transport::attach::AttachMac;
use mirage_transport::{quic, tcp, tls, Link, LinkError};
use mirage_wire::{Attach, AttachCarrier, Carrier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How long a carrier swap may take end to end.
///
/// Generous on purpose: the deadline is there to turn a hang into a failure, not to
/// describe the real cost, which is one round trip.
const SWAP_TIMEOUT: Duration = Duration::from_secs(20);

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("khoá");
    (der, key)
}

/// An echo target: replies with exactly what it received, until the peer closes.
async fn echo_server() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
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
    addr
}

/// A server listening on both carriers, with the one registry they must share.
struct Server {
    quic: std::net::SocketAddr,
    tcp: std::net::SocketAddr,
    #[allow(dead_code)]
    registry: Arc<Registry>,
}

async fn start_server() -> Server {
    let (cert, key) = self_signed();
    let registry = Arc::new(Registry::new());

    let ep = quic::server_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        vec![cert.clone()],
        key.clone_key(),
    )
    .expect("QUIC endpoint");
    let quic_addr = ep.local_addr().expect("quic addr");
    tokio::spawn({
        let registry = Arc::clone(&registry);
        async move {
            while let Some(incoming) = ep.accept().await {
                let registry = Arc::clone(&registry);
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        let link: Box<dyn Link> = Box::new(quic::QuicLink::new(conn));
                        let _ =
                            mx_server::serve(link, &registry, &mx_server::NodePolicy::permissive())
                                .await;
                    }
                });
            }
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let tcp_addr = listener.local_addr().expect("tcp addr");
    tokio::spawn({
        let registry = Arc::clone(&registry);
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(tls::server_config(vec![cert], key)));
        async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let registry = Arc::clone(&registry);
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(sock).await {
                        let link: Box<dyn Link> = Box::new(tcp::TcpLink::server(stream));
                        let _ =
                            mx_server::serve(link, &registry, &mx_server::NodePolicy::permissive())
                                .await;
                    }
                });
            }
        }
    });

    Server {
        quic: quic_addr,
        tcp: tcp_addr,
        registry,
    }
}

/// A carrier that makes one record disappear when told to.
///
/// The dropped write still reports success, which is the whole point: the tunnel
/// cannot know the datagram was swallowed, exactly as it cannot know on a real
/// network. A link that reported the loss would let the loop take a shortcut that
/// does not exist in production.
struct Lossy {
    inner: Box<dyn Link>,
    armed: Arc<AtomicBool>,
    lost: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Link for Lossy {
    fn carrier(&self) -> Carrier {
        self.inner.carrier()
    }

    async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
        if self.armed.load(Ordering::SeqCst) && self.lost.swap(1, Ordering::SeqCst) == 0 {
            return Ok(());
        }
        self.inner.send(record).await
    }

    async fn recv(&mut self) -> Result<Bytes, LinkError> {
        self.inner.recv().await
    }

    fn max_record(&self) -> usize {
        self.inner.max_record()
    }

    fn export_keying_material(&self, label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
        self.inner.export_keying_material(label, out)
    }
}

/// A running client tunnel: the loop's task plus the senders to talk to it.
struct Client {
    senders: mirage_engine::LoopSenders,
    #[allow(dead_code)]
    task: tokio::task::JoinHandle<mirage_engine::StopReason>,
    lost: Arc<AtomicUsize>,
    armed: Arc<AtomicBool>,
}

async fn start_client(quic_addr: std::net::SocketAddr) -> Client {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("mirage_client=debug,mirage_engine=debug,mx_server=debug")
        .with_test_writer()
        .try_init();
    let inner = mirage_client::connect_quic(quic_addr, None)
        .await
        .expect("QUIC carrier");
    let armed = Arc::new(AtomicBool::new(false));
    let lost = Arc::new(AtomicUsize::new(0));
    let link: Box<dyn Link> = Box::new(Lossy {
        inner,
        armed: Arc::clone(&armed),
        lost: Arc::clone(&lost),
    });
    let (senders, conn) = mirage_client::tunnel(link, mirage_client::session_id()).expect("tunnel");
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let task = tokio::spawn(async move { conn.run(tick).await });
    Client {
        senders,
        task,
        lost,
        armed,
    }
}

/// Ask the tunnel for a stream to `target`.
async fn open_stream(
    opens: &tokio::sync::mpsc::Sender<OpenRequest>,
    target: std::net::SocketAddr,
) -> mirage_engine::StreamHandle {
    let encoded = mirage_socks5::Target::Ip(target.ip()).encode(target.port());
    let (tx, rx) = tokio::sync::oneshot::channel();
    opens
        .send(OpenRequest::connect(encoded, tx))
        .await
        .expect("gửi Open");
    let pending = tokio::time::timeout(Duration::from_secs(10), rx)
        .await
        .expect("loop phải trả lời")
        .expect("kênh");
    tokio::time::timeout(Duration::from_secs(10), pending)
        .await
        .expect("phải có quyết định")
        .expect("kênh quyết định")
        .expect("target phải chấp nhận")
}

/// Read until `want` bytes have come back, or fail loudly.
async fn read_exactly<R: TunnelReader + Unpin>(reader: &mut R, want: usize) -> Vec<u8> {
    let mut got = Vec::with_capacity(want);
    while got.len() < want {
        match tokio::time::timeout(Duration::from_secs(30), reader.read()).await {
            Err(_) => panic!("hết thời gian chờ dữ liệu ({} byte đã về)", got.len()),
            Ok(Err(e)) => panic!("đọc hỏng: {e}"),
            Ok(Ok(None)) => panic!("đóng sớm ở {} / {want} byte", got.len()),
            Ok(Ok(Some(chunk))) => got.extend_from_slice(&chunk),
        }
    }
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_record_is_healed_by_moving_onto_the_tcp_carrier() {
    let srv = start_server().await;
    let echo = echo_server().await;
    let client = start_client(srv.quic).await;
    let handle = open_stream(&client.senders.open, echo).await;
    let (mut reader, mut writer) = handle.split();

    const TOTAL: usize = 96 * 1024;
    const CHUNK: usize = 1024;
    let expected: Vec<u8> = (0..TOTAL).map(|i| (i as u8) ^ ((i / 251) as u8)).collect();
    let want = expected.clone();
    let armed = Arc::clone(&client.armed);

    let writer_task = tokio::spawn(async move {
        let mut off = 0;
        let mut writes = 0usize;
        while off < want.len() {
            while writer.writable() == 0 {
                writer.wait_writable().await;
            }
            // `writable()` is the peer's grant *and* the carrier's chunk size: a
            // writer that ignored the figure would build a frame the record budget
            // cannot hold, which the core answers with a reset.
            let take = CHUNK.min(want.len() - off).min(writer.writable());
            writer.write(&want[off..off + take]).await.expect("write");
            off += take;
            writes += 1;
            if writes == 8 {
                // Well into the bulk transfer, where nearly every record is a
                // data record: the hole has to be in the payload, not in an ack.
                armed.store(true, Ordering::SeqCst);
            }
        }
    });

    // Let the black-holed record leave and the peer's delivery point stall on it,
    // then move. Doing it immediately would risk switching before anything was
    // outstanding, which is the vacuous version of this test.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        client.lost.load(Ordering::SeqCst),
        1,
        "chưa mất record nào thì test không chứng minh được gì"
    );

    let standby = mirage_client::connect_tcp(srv.tcp, None)
        .await
        .expect("TLS/TCP carrier");
    let carrier = tokio::time::timeout(SWAP_TIMEOUT, client.senders.swap_carrier(standby))
        .await
        .expect("swap phải trả lời")
        .expect("carrier mới phải được chấp nhận");
    assert_eq!(carrier, Carrier::Tcp);

    let got = read_exactly(&mut reader, TOTAL).await;
    assert_eq!(got, expected, "nội dung đổi khác qua một lần đổi carrier");
    writer_task.await.expect("writer");
    assert_eq!(client.lost.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_can_be_attached_more_than_once() {
    // The guard is a monotonicity rule, and monotonicity rules are exactly where a
    // second attempt gets rejected by mistake. One resume that works and a tunnel
    // that dies on the next one is the worst outcome to ship, because the operator
    // sees it once, on a bad network, months later.
    let srv = start_server().await;
    let echo = echo_server().await;
    let client = start_client(srv.quic).await;
    let handle = open_stream(&client.senders.open, echo).await;
    let (mut reader, mut writer) = handle.split();

    // Alternating carriers: QUIC -> TCP -> QUIC -> TCP. Each hop has to produce a
    // verified attach with a strictly larger sequence than the last.
    for round in 0..3usize {
        let size = 4096 * (round + 1);
        let payload: Vec<u8> = (0..size)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(round as u8))
            .collect();
        let send = payload.clone();
        let write_task = tokio::spawn(async move {
            let mut writer = writer;
            let mut off = 0;
            while off < send.len() {
                while writer.writable() == 0 {
                    writer.wait_writable().await;
                }
                let take = (send.len() - off).min(1024).min(writer.writable());
                writer.write(&send[off..off + take]).await.expect("write");
                off += take;
            }
            writer
        });

        let over_tcp = round % 2 == 0;
        let standby = if over_tcp {
            mirage_client::connect_tcp(srv.tcp, None)
                .await
                .expect("TLS/TCP carrier")
        } else {
            mirage_client::connect_quic(srv.quic, None)
                .await
                .expect("QUIC carrier")
        };
        let want = if over_tcp { Carrier::Tcp } else { Carrier::Udp };
        let carrier = tokio::time::timeout(SWAP_TIMEOUT, client.senders.swap_carrier(standby))
            .await
            .expect("swap phải trả lời")
            .unwrap_or_else(|e| panic!("lần attach thứ {round} bị từ chối: {e}"));
        assert_eq!(carrier, want, "lần swap {round} rơi vào carrier lạ");

        writer = write_task.await.expect("writer");
        let got = read_exactly(&mut reader, size).await;
        assert_eq!(got, payload, "vòng {round} nhận sai nội dung");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_for_an_unknown_session_is_answered_with_silence() {
    // The id in a header is not a credential: it is visible to anyone who can read
    // the wire. The server must refuse without distinguishing "no such session"
    // from "wrong tag", or it has published a way to enumerate sessions.
    let srv = start_server().await;
    let mut link = mirage_client::connect_tcp(srv.tcp, None)
        .await
        .expect("TLS/TCP carrier");
    let mac = AttachMac::new(&[0x42; 32]);
    let mut req = Attach::request(
        AttachCarrier::Tcp,
        1,
        0,
        0,
        mirage_wire::attach::MAX_RECV_WINDOW,
    );
    req.nonce = mirage_transport::attach::random_nonce();
    req.last_rx_seq = 4096;
    req.recv_window = 2048;
    let record = mirage_engine::seal_attach(&mac, &req, 0xC0FFEE, 0, 1);
    link.send(Bytes::from(record)).await.expect("gửi attach");

    match tokio::time::timeout(Duration::from_secs(3), link.recv()).await {
        // Either answer is correct: silence until the carrier is closed, and the
        // carrier being closed. What must not happen is a reply.
        Err(_) => {}
        Ok(Err(_)) => {}
        Ok(Ok(bytes)) => panic!(
            "server trả lời attach cho phiên lạ: {} byte, {:?}",
            bytes.len(),
            &bytes[..bytes.len().min(4)]
        ),
    }
}
