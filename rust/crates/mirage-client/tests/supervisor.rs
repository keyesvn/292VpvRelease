//! A carrier that dies mid-session and is replaced without losing the session.
//!
//! `failover.rs` proves the engine can *adopt* a carrier the caller hands it. This file proves the
//! part that was missing until now: that something notices the death and dials, without a caller,
//! and that the application's stream keeps working across the change.
//!
//! # Why the QUIC endpoint is closed and not just ignored
//!
//! A silent QUIC endpoint would look like packet loss, and the tunnel would spend its retransmit
//! budget waiting — six seconds of `HOLE_TIMEOUT` before anything could notice. Closing the
//! endpoint produces a `LinkError` on the loop, which is the ordinary, immediate failure a killed
//! interface or a NAT rebinding produces in the field. The test is about the recovery path, so the
//! failure should be the cheap one.
//!
//! # Why the assertion is on the stream and not on a counter
//!
//! A supervisor that dialled a standby and failed to adopt it would still move `failovers` if it
//! counted its own intent. The only honest proof is the application byte: a stream opened before
//! the death, still reading the right bytes after it.

use std::sync::Arc;
use std::time::Duration;

use mirage_engine::runtime::OpenRequest;
use mirage_engine::Registry;
use mirage_relay::{TunnelReader, TunnelWriter};
use mirage_transport::{quic, tcp, tls, Link};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncWriteExt;

/// One way to kill a live connection, boxed so both transports can live in the same list.
///
/// A boxed closure rather than an enum because what it closes differs by transport: QUIC has a
/// `Connection` handle with its own `close`, TLS/TCP has a task whose abort drops the socket. The
/// only thing they share is "make the client see this flow end".
type Closer = Box<dyn Fn() + Send + Sync>;

/// Abort handles for the valve's relay tasks, one per live TCP connection.
type Valve = std::sync::Mutex<Vec<tokio::task::AbortHandle>>;

/// One node listening on both carriers, sharing the registry a resume needs.
struct Node {
    /// Kept so the test can close it: a clone of the endpoint is a handle, not a copy of a socket.
    quic: mirage_transport::QuicEndpoint,
    quic_port: u16,
    tcp: std::net::SocketAddr,
    pin: Vec<u8>,
    /// The server's session table. Read after a teardown to prove the session was forgotten:
    /// a slot that outlives its loop is a leak, and a leak of one per failover is exactly what a
    /// soak is for.
    registry: Arc<Registry>,
    /// One abort handle per live connection through the TCP valve.
    ///
    /// A QUIC carrier can be killed from the outside because `quinn::Connection` is a handle: the
    /// endpoint can close it after the node has handed the socket to the session's own loop. A
    /// TCP carrier has no such handle — after an attach the socket lives inside the original
    /// session's task, so there is nothing left to abort from the accept side. The valve exists for
    /// exactly that: it owns the client-facing socket, so dropping the relay task closes the flow
    /// the way a middlebox or a server restart does, while the node behind it stays up for the next
    /// leg.
    valve: Arc<Valve>,
    /// One closer per live QUIC connection, built where the concrete connection type is in scope.
    ///
    /// `Endpoint::close` would also work, but it is permanent: the endpoint stops accepting, which
    /// is right for a carrier that never comes back and wrong for a test that has to lose the
    /// carrier twice. Closing only the connection leaves the endpoint listening, so the second
    /// failover can dial QUIC again — the property a two-leg test exists to check.
    quic_closers: Arc<std::sync::Mutex<Vec<Closer>>>,
    /// Abort handle for the valve's accept loop.
    ///
    /// Aborting it drops the `TcpListener`, which closes the port. That is the difference between
    /// "this connection died" (a relay abort) and "the node stopped listening" (this), and one test
    /// needs the second: a standby must fail to dial *fast* for the retry rate to be observable at
    /// all, and a refused connect is the only failure that is immediate on loopback.
    valve_port: tokio::task::AbortHandle,
    /// Connections the node accepted per transport, counted at accept.
    ///
    /// This is the only way to tell *where* a standby dialled from the outside. The client's own
    /// `carrier()` is bookkeeping and could be right while the dial was wrong; an accept that
    /// never happened on the transport the client claims to use would go unnoticed.
    accepted: Arc<Accepts>,
}

/// Connection counters, one per transport.
#[derive(Debug, Default)]
struct Accepts {
    udp: std::sync::atomic::AtomicU32,
    tcp: std::sync::atomic::AtomicU32,
}

impl Accepts {
    fn udp(&self) -> u32 {
        self.udp.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn tcp(&self) -> u32 {
        self.tcp.load(std::sync::atomic::Ordering::SeqCst)
    }
}

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("khoa");
    (der, key)
}

async fn start_node() -> Node {
    let (cert, key) = self_signed();
    let registry = Arc::new(Registry::new());
    let accepted = Arc::new(Accepts::default());

    let ep = quic::server_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        vec![cert.clone()],
        key.clone_key(),
    )
    .expect("QUIC endpoint");
    let quic_port = ep.local_addr().expect("quic addr").port();
    let quic_closers: Arc<std::sync::Mutex<Vec<Closer>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    tokio::spawn({
        let ep = ep.clone();
        let registry = Arc::clone(&registry);
        let quic_closers = Arc::clone(&quic_closers);
        let accepted = Arc::clone(&accepted);
        async move {
            while let Some(incoming) = ep.accept().await {
                let registry = Arc::clone(&registry);
                let quic_closers = Arc::clone(&quic_closers);
                let accepted = Arc::clone(&accepted);
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        accepted
                            .udp
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        // Installed before serving, so a test cannot close a connection the node
                        // has not registered yet: `kill_carrier` reads this list, and a missing
                        // entry would make it silently kill nothing.
                        {
                            let conn = conn.clone();
                            let mut closers =
                                quic_closers.lock().unwrap_or_else(|e| e.into_inner());
                            closers.push(Box::new(move || {
                                conn.close(0u32.into(), b"carrier mat");
                            }));
                        }
                        let link: Box<dyn Link> = Box::new(quic::QuicLink::new(conn));
                        let _ =
                            mx_server::serve(link, &registry, &mx_server::NodePolicy::permissive())
                                .await;
                    }
                });
            }
        }
    });

    // The node's TLS listener lives on an internal port; the client only ever sees the valve.
    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let tls_addr = tls_listener.local_addr().expect("tcp addr");
    tokio::spawn({
        let registry = Arc::clone(&registry);
        let accepted = Arc::clone(&accepted);
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(tls::server_config(vec![cert.clone()], key)));
        async move {
            loop {
                let Ok((sock, _)) = tls_listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let registry = Arc::clone(&registry);
                let accepted = Arc::clone(&accepted);
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(sock).await {
                        accepted
                            .tcp
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let link: Box<dyn Link> = Box::new(tcp::TcpLink::server(stream));
                        let _ =
                            mx_server::serve(link, &registry, &mx_server::NodePolicy::permissive())
                                .await;
                    }
                });
            }
        }
    });

    // The valve: a plain TCP proxy in front of the node, one relay task per connection.
    //
    // It exists because a TCP carrier cannot be killed from outside the way a QUIC one can. Once
    // the node has adopted a connection the socket belongs to the original session's task, so
    // aborting the accept task closes nothing. The valve owns the client-facing socket instead:
    // dropping its relay tasks sends a FIN, and the node — still listening, still holding the
    // session — is exactly what the next leg needs. That is also the honest field shape: a
    // middlebox or a NAT dropping the flow, with the node itself fine.
    let valve_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind valve");
    let tcp_addr = valve_listener.local_addr().expect("valve addr");
    let valve: Arc<Valve> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let valve_task = tokio::spawn({
        let valve = Arc::clone(&valve);
        async move {
            loop {
                let Ok((client, _)) = valve_listener.accept().await else {
                    return;
                };
                let handle = tokio::spawn(async move {
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(tls_addr).await else {
                        return;
                    };
                    let mut client = client;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
                let mut live = valve.lock().unwrap_or_else(|e| e.into_inner());
                live.retain(|h| !h.is_finished());
                live.push(handle.abort_handle());
            }
        }
    });
    let valve_port = valve_task.abort_handle();

    Node {
        quic: ep,
        quic_port,
        tcp: tcp_addr,
        pin: cert.as_ref().to_vec(),
        registry,
        valve,
        quic_closers,
        accepted,
        valve_port,
    }
}

/// A target that accepts a TCP connection and then says nothing.
///
/// The shape a filtered or captive path has: the SYN completes — so the failure is *not* a refused
/// connect — and the TLS handshake then waits out its own timer. This is the case the rescue budget
/// exists for, and the one a connect-error test cannot reach: an error returns instantly and would
/// pass a test that never proved anything was bounded.
async fn black_hole() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind black hole");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        // Held, not dropped: dropping the socket would send a FIN and turn the hang into an error,
        // which is the opposite of what the test is about.
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock);
        }
    });
    addr
}

/// An echo target: replies with exactly what it received.
async fn echo_server() -> std::net::SocketAddr {
    use tokio::io::AsyncReadExt;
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

async fn open_stream(
    opens: &tokio::sync::mpsc::Sender<OpenRequest>,
    target: std::net::SocketAddr,
) -> mirage_engine::StreamHandle {
    let encoded = mirage_socks5::Target::Ip(target.ip()).encode(target.port());
    let (tx, rx) = tokio::sync::oneshot::channel();
    opens
        .send(OpenRequest::connect(encoded, tx))
        .await
        .expect("gui Open");
    let pending = tokio::time::timeout(Duration::from_secs(10), rx)
        .await
        .expect("loop phai tra loi")
        .expect("kenh");
    tokio::time::timeout(Duration::from_secs(10), pending)
        .await
        .expect("phai co quyet dinh")
        .expect("kenh quyet dinh")
        .expect("target phai chap nhan")
}

/// Send `bytes` and read them back, requiring the echo to match.
async fn round_trip(
    reader: &mut mirage_engine::StreamReader,
    writer: &mut mirage_engine::StreamWriter,
    bytes: &[u8],
    what: &str,
) {
    writer.write(bytes).await.expect("write");
    let mut got = Vec::with_capacity(bytes.len());
    while got.len() < bytes.len() {
        let chunk = tokio::time::timeout(Duration::from_secs(15), reader.read())
            .await
            .unwrap_or_else(|_| panic!("{what}: doc qua han sau {} byte", got.len()))
            .unwrap_or_else(|e| panic!("{what}: doc loi {e}"))
            .unwrap_or_else(|| panic!("{what}: EOF sau {} byte", got.len()));
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, bytes, "{what}: byte echo khong khop");
}

/// A node on fresh ephemeral ports, plus the certificate to pin it.
///
/// Used by the soak, which builds one per round: a node that can be re-created cheaply is the
/// difference between "the failover path runs once in CI" and "it runs enough times to show a
/// leak".
async fn node_and_config() -> (Node, mirage_client::TunnelConfig) {
    let node = start_node().await;
    let cfg = mirage_client::TunnelConfig::node(
        "127.0.0.1",
        [
            mirage_client::Dial::new(mirage_client::Preference::QuicOnly, node.quic_port),
            mirage_client::Dial::new(mirage_client::Preference::TcpOnly, node.tcp.port()),
        ],
    )
    .pinned(node.pin.clone())
    .socks_bind("127.0.0.1:0".parse().expect("addr"));
    (node, cfg)
}

/// Kill whichever carrier the node currently has open, without touching the other one.
///
/// The two carriers need different instruments and that asymmetry is the point: an endpoint can be
/// closed permanently, a connection can only be closed once. A test that needs the *same* transport
/// to work again after a death — the two-leg failover does — must close the connection and leave
/// the listener up, so this reads the latest live connection of the asked-for transport.
///
/// Waits for the node to have registered one: the client reports the new carrier as soon as the
/// attach is proved, and the accept that proved it can still be a scheduler hop away from pushing
/// its handle. Killing too early would abort nothing and silently turn the next leg into a no-op.
async fn kill_carrier(node: &Node, carrier: mirage_wire::Carrier, what: &str) {
    let live_handles = || match carrier {
        mirage_wire::Carrier::Udp => node
            .quic_closers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(),
        mirage_wire::Carrier::Tcp => {
            let mut live = node.valve.lock().unwrap_or_else(|e| e.into_inner());
            live.retain(|h| !h.is_finished());
            live.len()
        }
    };
    let ready = tokio::time::timeout(Duration::from_secs(10), async {
        while live_handles() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        ready.is_ok(),
        "{what}: node khong co ket noi {carrier:?} nao de giet"
    );

    match carrier {
        mirage_wire::Carrier::Udp => {
            let closers = node.quic_closers.lock().unwrap_or_else(|e| e.into_inner());
            let close = closers.last().expect("vua kiem tra la co");
            close();
        }
        mirage_wire::Carrier::Tcp => {
            let mut live = node.valve.lock().unwrap_or_else(|e| e.into_inner());
            live.retain(|h| !h.is_finished());
            let handle = live.last().expect("vua kiem tra la co");
            handle.abort();
        }
    }
}

/// Stop the tunnel and wait for the node to forget the session.
///
/// The wait is the assertion. A registry entry is per session, so one left behind per round is
/// exactly the leak a soak exists to catch — and it cannot be seen from the client, only from the
/// server's own table.
async fn settle(node: &Node, tunnel: Arc<mirage_client::Tunnel>, what: &str) {
    let tunnel = Arc::try_unwrap(tunnel).unwrap_or_else(|_| panic!("{what}: con Arc manh"));
    tunnel.shutdown().await;
    let forgotten = tokio::time::timeout(Duration::from_secs(20), async {
        while !node.registry.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        forgotten.is_ok(),
        "{what}: node van giu {} phien sau khi tunnel dong",
        node.registry.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_whose_quic_carrier_dies_is_moved_onto_tcp_by_itself() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("mirage_client=debug,mirage_engine=debug,mx_server=debug")
        .with_test_writer()
        .try_init();

    let (node, cfg) = node_and_config().await;
    let echo = echo_server().await;

    let tunnel = Arc::new(mirage_client::Tunnel::start(cfg).await.expect("mo tunnel"));
    // Built by hand rather than through `start_supervised` so the test can read the status: the
    // daemon wrapper returns only the task, and the counters are the one place a *failed* rescue is
    // visible as a number rather than as an assertion about a stream.
    let supervisor = mirage_client::failover::Supervisor::new(&tunnel);
    let status = supervisor.status();
    let supervisor = supervisor.spawn();
    assert_eq!(
        tunnel.carrier(),
        mirage_wire::Carrier::Udp,
        "cau hinh uu tien QUIC thi phien phai bat dau tren QUIC"
    );

    // A stream that must survive the move. Held open across the death on purpose: a failover that
    // only reconnects is a failover that loses this.
    let handle = open_stream(&tunnel.senders().open, echo).await;
    let (mut reader, mut writer) = handle.split();
    round_trip(&mut reader, &mut writer, b"truoc khi mat carrier", "truoc").await;

    // Kill the QUIC endpoint the way a NAT rebinding does: the carrier stops answering and reports
    // closed rather than silently swallowing datagrams.
    node.quic.close(0u32.into(), b"carrier mat");

    // The loop parks, asks, and the supervisor dials TCP. Bounded by the loop's own grace plus a
    // dial, so a fix that never asks fails here rather than hanging the suite.
    wait_for_carrier(&tunnel, mirage_wire::Carrier::Tcp, "sau khi QUIC chet").await;

    // The same stream, same socket at the far end, a fresh chunk through the new carrier.
    round_trip(&mut reader, &mut writer, b"sau khi doi carrier", "sau").await;
    assert!(tunnel.is_up(), "doi carrier xong phien phai con song");
    assert_eq!(
        status.failovers(),
        1,
        "phai ghi nhan dung mot lan chuyen carrier, khong phai mot lan thu"
    );
    assert_eq!(status.exhausted(), 0);

    drop(reader);
    drop(writer);
    // No abort, on purpose: the supervisor holds only a `Weak`, so the tunnel is recoverable by
    // value while the supervisor is still parked. A strong reference would make this `try_unwrap`
    // panic and would keep the daemon's tunnel — and its SOCKS5 port — alive forever.
    settle(&node, tunnel, "sau failover").await;
    // With the tunnel gone its next turn cannot upgrade and it ends on its own. Asserting that is
    // the difference between "the task would stop eventually" and "the task is not leaked for the
    // life of the daemon".
    let _ = tokio::time::timeout(Duration::from_secs(10), supervisor)
        .await
        .expect("supervisor phai tu dung khi tunnel bi bo, khong can abort");
}

/// Kill the carrier *while a transfer is in flight*, which is the shape the field actually has.
///
/// The previous test kills it between round trips, so nothing is unacknowledged at the moment of
/// death and a swap could look clean while still losing data. Here the write task is mid-stream:
/// records are in the retransmit ring when the carrier closes, and the peer's contiguous delivery
/// point is behind them. Only a real resume plus replay gets the whole payload through, and a
/// failover that silently dropped the tail would fail on the byte count rather than on a timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transfer_in_flight_survives_the_carrier_dying() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("mirage_client=debug,mirage_engine=debug,mx_server=debug")
        .with_test_writer()
        .try_init();

    let (node, cfg) = node_and_config().await;
    let echo = echo_server().await;

    let tunnel = Arc::new(mirage_client::Tunnel::start(cfg).await.expect("mo tunnel"));
    let supervisor = mirage_client::failover::Supervisor::new(&tunnel);
    let status = supervisor.status();
    // Held for the whole test: dropping the handle would not stop the task, but keeping it is what
    // lets the end of the test assert the supervisor really did terminate.
    let supervisor_task = supervisor.spawn();

    let handle = open_stream(&tunnel.senders().open, echo).await;
    let (mut reader, mut writer) = handle.split();

    // Big enough to outlive one tick and to keep the ring full for several records, small enough
    // that the test is not a throughput measurement.
    let payload: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    let total = payload.len();
    let writer_payload = payload.clone();
    // A separate task, not a loop that writes then reads: `write` parks when the flow-control
    // window is empty, and the window only opens when the loop delivers a peer `Window`, so a
    // single task alternating write/read deadlocks the moment one chunk exceeds the window.
    let write_task = tokio::spawn(async move {
        let mut sent = 0usize;
        while sent < writer_payload.len() {
            let end = (sent + 16 * 1024).min(writer_payload.len());
            writer
                .write(&writer_payload[sent..end])
                .await
                .expect("write");
            sent = end;
        }
        writer
    });

    let mut got = Vec::with_capacity(total);
    let mut killed = false;
    while got.len() < total {
        // Kill mid-transfer: half the payload has been handed to the mux, so records are in the
        // retransmit ring and the peer's contiguous point is behind them.
        if !killed && got.len() >= total / 2 {
            node.quic.close(0u32.into(), b"carrier mat giua luc truyen");
            killed = true;
        }
        let chunk = tokio::time::timeout(Duration::from_secs(20), reader.read())
            .await
            .unwrap_or_else(|_| panic!("doc qua han o {} byte", got.len()))
            .unwrap_or_else(|e| panic!("doc loi o {} byte: {e}", got.len()))
            .unwrap_or_else(|| panic!("EOF o {} byte", got.len()));
        got.extend_from_slice(&chunk);
    }

    assert!(
        killed,
        "phai giet carrier giua luc dang truyen, khong phai sau khi xong"
    );
    let writer = write_task.await.expect("writer task");
    assert_eq!(
        got, payload,
        "toan bo byte phai di qua, ke ca phan dang bay khi carrier chet"
    );
    assert!(tunnel.is_up(), "truyen xong phai con song");
    assert_eq!(
        status.failovers(),
        1,
        "chi mot lan doi carrier, khong phai nhieu"
    );
    assert_eq!(status.exhausted(), 0);

    drop(reader);
    drop(writer);
    settle(&node, tunnel, "sau truyen").await;
    let _ = tokio::time::timeout(Duration::from_secs(10), supervisor_task)
        .await
        .expect("supervisor khong tu dung sau khi tunnel dong");
}

/// A rescue that gives up must give up *once*.
///
/// The failure this pins down is not a wrong answer but a hot loop, and it was invisible to every
/// other test here because they all end in a successful swap. `rescue` sends `exhausted` and returns;
/// the main loop then goes back to `wait_for_carrier`, which resolves *immediately* while the need is
/// still set — and after a failed rescue the need stays set for the rest of the grace. So the
/// supervisor re-dialled the whole plan, over and over, until the loop's 8 s grace expired: a burst of
/// handshakes into a node that was already refusing them.
///
/// The judge is the loop's own ending, not a timer. The right behaviour after the last attempt is
/// "say so once and leave it to the daemon", which means the grace runs out and the tunnel stops with
/// the reason recorded at death — and, crucially, that the supervisor dialled **nothing** more while
/// that happened. Counting dials at the moment the tunnel dies is what makes the two outcomes
/// distinguishable without depending on how fast a refused connect is on the test machine (on this
/// one a loopback refusal takes 2 s, because the installed 2.0 service's filters sit in front of it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rescue_that_runs_out_of_attempts_does_not_keep_dialling() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("mirage_client=debug,mirage_engine=debug,mx_server=debug")
        .with_test_writer()
        .try_init();

    let node = start_node().await;
    // TCP only. A QUIC dial to a closed endpoint has no refusal to report, so it burns the whole
    // handshake timeout and would make the window this test reasons about depend on that timer
    // rather than on the supervisor.
    let cfg = mirage_client::TunnelConfig::node(
        "127.0.0.1",
        [mirage_client::Dial::new(
            mirage_client::Preference::TcpOnly,
            node.tcp.port(),
        )],
    )
    .pinned(node.pin.clone())
    .socks_bind("127.0.0.1:0".parse().expect("addr"));

    let tunnel = Arc::new(mirage_client::Tunnel::start(cfg).await.expect("mo tunnel"));
    let supervisor = mirage_client::failover::Supervisor::new(&tunnel);
    let status = supervisor.status();
    let supervisor_task = supervisor.spawn();

    let echo = echo_server().await;
    let handle = open_stream(&tunnel.senders().open, echo).await;
    let (mut reader, mut writer) = handle.split();
    round_trip(&mut reader, &mut writer, b"truoc khi mat", "truoc").await;

    // Close the listener before killing the carrier. The order is the opposite of the obvious one and
    // it matters: closing the listening socket does *not* close the connection already flowing
    // through it (the relay task owns a separate socket), so the port can be shut first. Doing it the
    // other way round leaves a window in which a rescue could dial successfully, and the test would
    // then be measuring a recovery instead of a failure.
    node.valve_port.abort();
    kill_carrier(&node, mirage_wire::Carrier::Tcp, "truoc khi dong cong").await;

    // The loop's verdict is the only bounded event here: it either gets a carrier (it cannot) or its
    // grace expires. Waiting for it is what keeps the assertion independent of the dial's own speed.
    let died = tokio::time::timeout(Duration::from_secs(25), async {
        while tunnel.is_up() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        died.is_ok(),
        "hết lượt cứu rồi thì tunnel phải chết khi hết grace, không sống mãi: {} lượt dial",
        status.attempts()
    );
    assert!(
        matches!(
            tunnel.stop_reason(),
            Some(mirage_engine::StopReason::CarrierClosed)
        ),
        "lý do dừng phải là cái chết đã ghi lúc carrier mất, không phải hạn chót: {:?}",
        tunnel.stop_reason()
    );

    // The assertion the bug fails. One rescue is `MAX_ATTEMPTS` dials; the hot loop re-entered the
    // whole rescue many times over, and its total is unbounded in exactly the window measured here.
    assert_eq!(
        status.attempts(),
        2,
        "cạn lượt ({} lần) rồi không được quay lại quay số: {} lượt dial cho một lần chết",
        status.exhausted(),
        status.attempts()
    );
    assert_eq!(
        status.exhausted(),
        1,
        "mỗi cái chết chỉ được báo cạn lượt một lần"
    );
    assert_eq!(
        status.failovers(),
        0,
        "không có carrier nào được nhận, nên không có lần chuyển nào"
    );

    drop(reader);
    drop(writer);
    let tunnel = Arc::try_unwrap(tunnel).unwrap_or_else(|_| panic!("sau khi chet: con Arc manh"));
    tunnel.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(20), supervisor_task)
        .await
        .expect("supervisor khong tu dung sau khi tunnel dong");
}

/// A dial that connects but never answers must still be *cut*, and the rescue must still report
/// itself exhausted rather than vanishing into a handshake timer.
///
/// The failure this covers is not the refused connect, which returns instantly and would pass any
/// test here: it is a middlebox or captive portal that completes the SYN and then says nothing. Left
/// unbounded, the rescue spends 10 s inside `connect_tcp_der`'s TLS timeout — longer than the loop's
/// 8 s grace — so it never reaches its second attempt, never reports `exhausted`, and holds a strong
/// `Arc<Tunnel>` past the very death it was watching. The two counters are what make the difference
/// observable from outside: with the budget the rescue spends both attempts and says so, without it
/// it comes back with one attempt and no verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_dial_that_never_answers_is_cut_so_the_rescue_still_ends() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("mirage_client=debug,mirage_engine=debug,mx_server=debug")
        .with_test_writer()
        .try_init();

    let node = start_node().await;
    // The standby transport is a black hole on purpose. QUIC is the carrier in use, so the first
    // death sends the rescue to TLS/TCP — which accepts and then hangs.
    let hole = black_hole().await;
    let cfg = mirage_client::TunnelConfig::node(
        "127.0.0.1",
        [
            mirage_client::Dial::new(mirage_client::Preference::QuicOnly, node.quic_port),
            mirage_client::Dial::new(mirage_client::Preference::TcpOnly, hole.port()),
        ],
    )
    .pinned(node.pin.clone())
    .socks_bind("127.0.0.1:0".parse().expect("addr"));

    let tunnel = Arc::new(mirage_client::Tunnel::start(cfg).await.expect("mo tunnel"));
    let supervisor = mirage_client::failover::Supervisor::new(&tunnel);
    let status = supervisor.status();
    let supervisor_task = supervisor.spawn();

    let echo = echo_server().await;
    let handle = open_stream(&tunnel.senders().open, echo).await;
    let (mut reader, mut writer) = handle.split();
    round_trip(&mut reader, &mut writer, b"truoc khi mat", "truoc").await;

    node.quic.close(0u32.into(), b"carrier mat");

    // Nothing can save this session, so the only question is whether the *rescue* came back with an
    // answer. Both attempts must have been spent: a single one means the first dial ate the whole
    // window, which is the bug this caps.
    let ended = tokio::time::timeout(Duration::from_secs(30), async {
        while status.exhausted() == 0 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        ended.is_ok(),
        "lượt cứu phải tự báo cạn chứ không chết trong bắt tay: {} lượt dial",
        status.attempts()
    );
    assert_eq!(
        status.attempts(),
        2,
        "cả hai lượt phải được thử; một lượt nghĩa là lượt đầu nuốt hết cửa sổ: lỗi cuối {:?}",
        status.last_error()
    );
    assert_eq!(status.exhausted(), 1, "mỗi cái chết chỉ báo cạn một lần");
    assert_eq!(status.failovers(), 0, "không có carrier nào để chuyển sang");

    // And the tunnel itself still ends by its own grace, with the reason recorded at death.
    let died = tokio::time::timeout(Duration::from_secs(25), async {
        while tunnel.is_up() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(died.is_ok(), "tunnel phải chết khi hết grace");
    assert!(
        matches!(
            tunnel.stop_reason(),
            Some(mirage_engine::StopReason::CarrierClosed)
        ),
        "lý do dừng phải là cái chết đã ghi: {:?}",
        tunnel.stop_reason()
    );

    drop(reader);
    drop(writer);
    let tunnel = Arc::try_unwrap(tunnel).unwrap_or_else(|_| panic!("sau khi chet: con Arc manh"));
    tunnel.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(20), supervisor_task)
        .await
        .expect("supervisor khong tu dung sau khi tunnel dong");
}

/// Two deaths in one session: QUIC → TCP → QUIC, each leg dialling the transport that is still up.
///
/// The single-leg test above cannot see this. After the first failover the tunnel's idea of "the
/// dead transport" has to change, or the second rescue dials the transport that just failed —
/// `Tunnel::swap` records the new carrier for exactly that reason, and until now that was covered
/// only by a unit test on the encode/decode helpers, which is bookkeeping rather than behaviour.
///
/// Two assertions, from two sides, and the pairing is the point:
///
/// * the client reports the carrier it is actually on, because that is the contract `swap` breaks
///   silently — `carrier()` is what the standby ordering reads, so a stale value makes the next
///   rescue reason about a transport the session left behind;
/// * the node's accept counters show a *new* connection each time and, crucially, that leg two did
///   not dial TCP again: `accepted.tcp()` must stay at one. A client that re-dialled the transport
///   that just died would still pass a `round_trip`, and only the counter would say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_death_dials_away_from_the_standby_not_back_to_the_first_carrier() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("mirage_client=debug,mirage_engine=debug,mx_server=debug")
        .with_test_writer()
        .try_init();

    let (node, cfg) = node_and_config().await;
    let echo = echo_server().await;

    let tunnel = Arc::new(mirage_client::Tunnel::start(cfg).await.expect("mo tunnel"));
    let supervisor = mirage_client::failover::Supervisor::new(&tunnel);
    let status = supervisor.status();
    let supervisor_task = supervisor.spawn();

    let handle = open_stream(&tunnel.senders().open, echo).await;
    let (mut reader, mut writer) = handle.split();
    round_trip(&mut reader, &mut writer, b"truoc", "truoc").await;
    assert_eq!(tunnel.carrier(), mirage_wire::Carrier::Udp);
    assert_eq!(
        node.accepted.udp(),
        1,
        "phien bat dau tren mot ket noi QUIC"
    );

    // Leg one: lose QUIC. TCP is the only transport left, so this leg is the baseline the second
    // one is read against rather than a test of ordering.
    kill_carrier(&node, mirage_wire::Carrier::Udp, "chan mot").await;
    wait_for_accepts(&node, 1, 1, "chan mot").await;
    round_trip(&mut reader, &mut writer, b"sau chan mot", "chan mot").await;
    assert_eq!(
        tunnel.carrier(),
        mirage_wire::Carrier::Tcp,
        "node da nhan ket noi TCP moi, nen client phai bao dung transport do"
    );

    // Leg two: lose TCP, so the dead transport is now TCP and the standby must be QUIC. The QUIC
    // endpoint is still listening because leg one closed a connection rather than the endpoint.
    kill_carrier(&node, mirage_wire::Carrier::Tcp, "chan hai").await;
    wait_for_accepts(&node, 2, 1, "chan hai").await;
    round_trip(&mut reader, &mut writer, b"sau chan hai", "chan hai").await;
    assert_eq!(
        tunnel.carrier(),
        mirage_wire::Carrier::Udp,
        "node da nhan mot ket noi QUIC moi, nen client phai bao Udp"
    );

    assert!(
        tunnel.is_up(),
        "hai lan doi carrier xong phien phai con song"
    );
    assert_eq!(
        node.accepted.tcp(),
        1,
        "chan hai khong duoc quay lai transport vua chet: do la ca muc dich cua viec ghi lai carrier"
    );
    assert_eq!(
        status.failovers(),
        2,
        "phai ghi nhan dung hai lan chuyen carrier"
    );
    assert_eq!(status.exhausted(), 0);

    drop(reader);
    drop(writer);
    settle(&node, tunnel, "sau hai chan").await;
    let _ = tokio::time::timeout(Duration::from_secs(10), supervisor_task)
        .await
        .expect("supervisor khong tu dung sau khi tunnel dong");
}

/// Wait until the tunnel reports `want`, failing the test if it dies first.
async fn wait_for_carrier(tunnel: &mirage_client::Tunnel, want: mirage_wire::Carrier, what: &str) {
    let moved = tokio::time::timeout(Duration::from_secs(20), async {
        while tunnel.carrier() != want {
            if tunnel.is_finished() {
                panic!(
                    "{what}: tunnel chet thay vi doi carrier: {:?}",
                    tunnel.stop_reason()
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        moved.is_ok(),
        "{what}: sau 20 s van chua sang {want:?}: {:?}",
        tunnel.stop_reason()
    );
}

/// Wait until the node has accepted `udp` QUIC and `tcp` TLS/TCP connections.
///
/// The outside view, and deliberately not `Tunnel::carrier()`: a test that only waits on the client's
/// own bookkeeping cannot tell "the client moved" from "the client thinks it moved". Here the node is
/// the judge of *whether the switch happened*, and the carrier assertion that follows is then a
/// check of the client's record against a fact about a socket rather than a poll of it.
async fn wait_for_accepts(node: &Node, udp: u32, tcp: u32, what: &str) {
    let reached = tokio::time::timeout(Duration::from_secs(20), async {
        while node.accepted.udp() < udp || node.accepted.tcp() < tcp {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        reached.is_ok(),
        "{what}: node moi nhan udp={} tcp={} (can udp={udp} tcp={tcp})",
        node.accepted.udp(),
        node.accepted.tcp()
    );
}

/// Repeated failovers, one fresh node per round, checking for a leak per session.
///
/// `MX_FAILOVER_ROUNDS` sets the count and defaults to 3, which keeps a plain `cargo test` quick;
/// `MX_FAILOVER_ROUNDS=50` is what `cargo xtask soak --failover` runs. Each round is a whole
/// session with its own registry entry, so [`settle`] is what proves the entries do not accumulate
/// — the leak a failover actually risks, since every move opens a second carrier for the same
/// session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_failovers_leave_nothing_behind() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("mirage_client=info,mirage_engine=info,mx_server=info")
        .with_test_writer()
        .try_init();

    let rounds: u32 = std::env::var("MX_FAILOVER_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(3);

    for round in 1..=rounds {
        let (node, cfg) = node_and_config().await;
        let echo = echo_server().await;

        let tunnel = Arc::new(mirage_client::Tunnel::start(cfg).await.expect("mo tunnel"));
        let supervisor = mirage_client::failover::Supervisor::new(&tunnel);
        let status = supervisor.status();
        let supervisor = supervisor.spawn();

        let handle = open_stream(&tunnel.senders().open, echo).await;
        let (mut reader, mut writer) = handle.split();
        round_trip(&mut reader, &mut writer, b"truoc", "truoc").await;

        // Connection, not endpoint: the closer is the same instrument the two-leg test uses, so
        // the two tests cannot drift into killing the carrier in different ways.
        kill_carrier(&node, mirage_wire::Carrier::Udp, "moi vong").await;
        wait_for_carrier(&tunnel, mirage_wire::Carrier::Tcp, &format!("vong {round}")).await;

        round_trip(&mut reader, &mut writer, b"sau", "sau").await;
        assert_eq!(
            status.failovers(),
            1,
            "vong {round}: phai doi carrier mot lan"
        );

        drop(reader);
        drop(writer);
        settle(&node, tunnel, &format!("vong {round}")).await;
        let _ = tokio::time::timeout(Duration::from_secs(10), supervisor)
            .await
            .unwrap_or_else(|_| panic!("vong {round}: supervisor khong tu dung"));
    }
}
