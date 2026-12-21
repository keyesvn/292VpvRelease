//! End-to-end: a real TCP socket, through a real QUIC carrier, into a real
//! tunnel, out to a real target.
//!
//! # Why this test exists in this shape
//!
//! Every layer below has unit tests. This one is the only place that proves they
//! fit together: the SOCKS5 target encoding reaches the server's connector, the
//! mux credit is enough to move a payload larger than one frame, and the `Fin`
//! that closes the write side does not close the read side.
//!
//! It uses a real QUIC handshake rather than a fake link because the two bugs
//! most likely to survive unit testing are both in the handshake: a DATAGRAM
//! budget that is one frame too large, and an ALPN that does not match.

use std::time::Duration;

use mirage_engine::runtime::{OpenRequest, TICK};
use mirage_relay::{TunnelReader, TunnelWriter};
use mirage_transport::{quic, tls, Link};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("khoá");
    (der, key)
}

/// An echo server that replies with the bytes it was sent, then closes.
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

/// Build the server endpoint and spawn its accept loop.
async fn server_endpoint() -> std::net::SocketAddr {
    let (cert, key) = self_signed();
    let ep = quic::server_endpoint("127.0.0.1:0".parse().expect("addr"), vec![cert], key)
        .expect("server endpoint");
    let addr = ep.local_addr().expect("addr");
    // A registry per endpoint: nothing in this file resumes, and a resume needs
    // one registry shared by both carriers, which is what `failover.rs` builds.
    let registry = std::sync::Arc::new(mirage_engine::Registry::new());
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let registry = std::sync::Arc::clone(&registry);
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let link: Box<dyn Link> = Box::new(quic::QuicLink::new(conn));
                    let _ = mx_server::serve(link, &registry, &mx_server::NodePolicy::permissive())
                        .await;
                }
            });
        }
    });
    addr
}

/// Open the client tunnel against `server`, returning the loop's senders.
async fn client_tunnel(server: std::net::SocketAddr) -> mirage_engine::LoopSenders {
    let link = mirage_client::connect_quic(server, None)
        .await
        .expect("quic carrier");
    let (senders, conn) = mirage_client::tunnel(link, mirage_client::session_id()).expect("tunnel");
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::spawn(async move { conn.run(tick).await });
    senders
}

/// Ask the tunnel for a stream to `target`.
async fn open_stream(
    opens: &tokio::sync::mpsc::Sender<OpenRequest>,
    target: std::net::SocketAddr,
) -> mirage_engine::handle::StreamHandle {
    let encoded = mirage_socks5::Target::Ip(target.ip()).encode(target.port());
    let (tx, rx) = tokio::sync::oneshot::channel();
    opens
        .send(OpenRequest::connect(encoded, tx))
        .await
        .expect("gửi Open");
    let pending = tokio::time::timeout(Duration::from_secs(10), rx)
        .await
        .expect("loop phải trả lời")
        .expect("loop còn sống");
    tokio::time::timeout(Duration::from_secs(10), pending)
        .await
        .expect("phải có quyết định")
        .expect("kênh quyết định")
        .expect("target phải chấp nhận")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_megabyte_of_real_bytes_survives_the_whole_stack() {
    let echo = echo_server().await;
    let server = server_endpoint().await;
    // The whole set has to be held: dropping the handles is how a loop learns that
    // nobody owns it any more, so a test that kept only `.open` would be shutting
    // the tunnel down halfway through.
    let senders = client_tunnel(server).await;
    let handle = open_stream(&senders.open, echo).await;
    let (mut reader, mut writer) = handle.split();

    // Larger than one frame, larger than the initial credit of some windows,
    // and large enough that a truncation bug shows up as a length mismatch
    // rather than as a plausible-looking small transfer.
    const TOTAL: usize = 1024 * 1024;
    const CHUNK: usize = 1200;

    let expected: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
    let want = expected.clone();

    // Counting what the writer managed to push is what separates the two ways this
    // can wedge: if `written` reaches TOTAL while `got` does not, bytes were lost
    // inside the tunnel or the echo; if `written` stops at roughly `got + window`,
    // the writer is starved of credit and the grants are what went missing.
    //
    // The first real failure was the former and neither guess was right: `written`
    // hit 1048576, `got` stopped at 768320 and stayed there for the remaining 29 s.
    // That ruled out both the echo and the credit window and pointed at the
    // retransmit path, which was replaying the front of the ring forever.
    let written = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&written);
    // Scratch counters for the stall report only: `writable()` is the minimum of
    // credit, the carrier's chunk cap and the record budget, so a writer that is
    // blocked with `credit > 0` is blocked on the *cap*, which is a different bug
    // from a credit grant that never arrived.
    let stalled_credit = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(u32::MAX));
    let credit_seen = std::sync::Arc::clone(&stalled_credit);
    let write_task = tokio::spawn(async move {
        let mut off = 0;
        while off < want.len() {
            let n = (want.len() - off).min(CHUNK);
            // The pump asks `writable` first in the real relay; here the loop
            // does the same so the test exercises the same credit path.
            while writer.writable() == 0 {
                credit_seen.store(writer.credit(), std::sync::atomic::Ordering::Relaxed);
                writer.wait_writable().await;
            }
            let take = n.min(writer.writable());
            writer.write(&want[off..off + take]).await.expect("write");
            off += take;
            counted.store(off, std::sync::atomic::Ordering::Relaxed);
        }
        writer.fin().await.expect("fin");
    });

    let mut got = Vec::with_capacity(TOTAL);
    while got.len() < TOTAL {
        match tokio::time::timeout(Duration::from_secs(30), reader.read()).await {
            Ok(Ok(Some(chunk))) => got.extend_from_slice(&chunk),
            Ok(Ok(None)) => break,
            Ok(Err(e)) => panic!("đọc hỏng: {e}"),
            Err(_) => panic!(
                "quá hạn sau {} byte, đã ghi {} byte, credit lúc chắn {}",
                got.len(),
                written.load(std::sync::atomic::Ordering::Relaxed),
                stalled_credit.load(std::sync::atomic::Ordering::Relaxed),
            ),
        }
    }
    write_task.await.expect("write task");

    assert_eq!(got.len(), TOTAL, "phải nhận đủ byte");
    assert_eq!(got, expected, "byte phải đúng thứ tự và đúng nội dung");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_target_is_reported_as_a_refusal_not_a_hang() {
    // Bind and immediately drop, so the port is almost certainly closed. The
    // server's connector must report the refusal back as a resolved `None`.
    let dead = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let a = l.local_addr().expect("addr");
        drop(l);
        a
    };
    let server = server_endpoint().await;
    let senders = client_tunnel(server).await;

    let encoded = mirage_socks5::Target::Ip(dead.ip()).encode(dead.port());
    let (tx, rx) = tokio::sync::oneshot::channel();
    senders
        .open
        .send(OpenRequest::connect(encoded, tx))
        .await
        .expect("gửi");
    let pending = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("phải trả lời")
        .expect("kênh");
    let verdict = tokio::time::timeout(Duration::from_secs(20), pending)
        .await
        .expect("connector phải kết luận");
    assert!(
        matches!(verdict, Ok(None)),
        "target đóng phải là None, không phải handle"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_tunnel_works_over_the_tcp_carrier() {
    // The TCP carrier is the fallback a filtered network forces; a test that
    // only covers QUIC would let a framing bug ship and then fail on exactly the
    // networks this product exists for.
    let (cert, key) = self_signed();
    let cfg = std::sync::Arc::new(tls::server_config(vec![cert.clone()], key));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let registry = std::sync::Arc::new(mirage_engine::Registry::new());
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let registry = std::sync::Arc::clone(&registry);
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(sock).await {
                    let link: Box<dyn Link> =
                        Box::new(mirage_transport::tcp::TcpLink::server(stream));
                    let _ = mx_server::serve(link, &registry, &mx_server::NodePolicy::permissive())
                        .await;
                }
            });
        }
    });

    let echo = echo_server().await;

    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(
        tls::client_config_pinned(cert).expect("chứng chỉ tự ký của test phải pin được"),
    ));
    let raw = tokio::net::TcpStream::connect(addr).await.expect("tcp");
    let stream = connector
        .connect(tls::server_name(), raw)
        .await
        .expect("tls");
    let link: Box<dyn Link> = Box::new(mirage_transport::tcp::TcpLink::client(stream));

    let (senders, conn) = mirage_client::tunnel(link, mirage_client::session_id()).expect("tunnel");
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::spawn(async move { conn.run(tick).await });

    let handle = open_stream(&senders.open, echo).await;
    let (mut reader, mut writer) = handle.split();

    let payload = b"tcp carrier still moves bytes".to_vec();
    let p = payload.clone();
    tokio::spawn(async move {
        writer.write(&p).await.expect("write");
        writer.fin().await.expect("fin");
    });

    let mut got = Vec::new();
    while let Ok(Ok(Some(chunk))) =
        tokio::time::timeout(Duration::from_secs(20), reader.read()).await
    {
        got.extend_from_slice(&chunk);
        if got.len() >= payload.len() {
            break;
        }
    }
    assert_eq!(got, payload, "TCP carrier phải chuyển đủ byte");
}

/// A tunnel that ends must be able to say *why*.
///
/// The daemon turns that reason into the message the user sees, and the distinction
/// it needs is real: `Stalled` has no carrier error behind it, so without this the
/// daemon could only ever report "mất kết nối" for a failure that was never a
/// dropped connection.
///
/// A `JoinHandle` can only be awaited once, so the loop's return value is recorded
/// in a shared cell as it exits. This test is what proves the cell is actually
/// written — a tunnel that ends silently would leave the daemon guessing forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finished_loop_records_its_stop_reason() {
    // A node that completes the handshake and then hangs up. That is the shortest
    // honest path to the loop ending: the carrier reports `Closed`, and there is no
    // resume ticket to wait for.
    let (cert, key) = self_signed();
    let evil = mirage_transport::quic::server_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        vec![cert],
        key,
    )
    .expect("server endpoint");
    let addr = evil.local_addr().expect("addr");
    tokio::spawn(async move {
        if let Some(incoming) = evil.accept().await {
            if let Ok(conn) = incoming.await {
                // Let the client's dial return first, so the failure shows up in the
                // loop rather than as a failed `Tunnel::start`.
                tokio::time::sleep(Duration::from_millis(300)).await;
                conn.close(0u32.into(), b"bye");
            }
        }
        // Keep the endpoint alive until the close is delivered.
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let tunnel = mirage_client::Tunnel::start(
        // No pin: these tests run against a certificate generated a moment ago, so this is
        // the development path the flag exists for. The daemon never sets it.
        mirage_client::TunnelConfig::new(addr)
            .trust_any_certificate()
            .socks_bind("127.0.0.1:0".parse().expect("addr")),
    )
    .await
    .expect("mở tunnel");
    assert!(
        tunnel.stop_reason().is_none(),
        "vừa mở thì chưa có lý do dừng"
    );

    let reason = tokio::time::timeout(Duration::from_secs(15), async {
        while tunnel.stop_reason().is_none() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tunnel.stop_reason().expect("vừa kiểm xong")
    })
    .await
    .expect("loop phải dừng sau khi peer đóng");
    assert!(
        matches!(reason, mirage_client::StopReason::CarrierClosed),
        "peer đóng carrier phải là CarrierClosed, nhận {reason:?}"
    );
    assert!(!tunnel.is_up(), "loop đã dừng thì is_up phải là false");
    tunnel.shutdown().await;
}

/// A `Tunnel` that is dropped rather than shut down must still give its port back.
///
/// The daemon stores a `Tunnel` inside a connect flow, and a later command cancels that
/// flow by dropping it. If dropping only detached the accept task, the SOCKS5 port would
/// stay bound for the life of the service, and the reconnect that follows would fail with
/// "address in use" against a tunnel that no longer exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_tunnel_releases_its_socks_port() {
    let server = server_endpoint().await;
    let tunnel = mirage_client::Tunnel::start(
        mirage_client::TunnelConfig::new(server)
            .trust_any_certificate()
            .socks_bind("127.0.0.1:0".parse().expect("addr")),
    )
    .await
    .expect("mở tunnel");
    let port = tunnel.socks_port();
    drop(tunnel);
    // The accept task is aborted by `Drop`, but the listener is released by the runtime
    // when that task is cancelled, which is not on this thread. Give the scheduler the
    // same two yields a caller could not avoid before rebinding the fixed port.
    let mut reborn = None;
    for _ in 0..40 {
        tokio::task::yield_now().await;
        if let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            reborn = Some(l);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        reborn.is_some(),
        "cổng {port} phải được giải phóng sau khi drop tunnel"
    );
}

/// A failed SOCKS5 bind must not leave the carrier dialled and a loop running.
///
/// This is the same defect as `the_loop_stops_when_its_owner_lets_go`, seen from the
/// daemon's side: the error path out of `Tunnel::start` drops every handle it made. If
/// dropping a `LoopSenders` did not stop the loop, that path would return a clean error
/// while the QUIC connection lived on, writing to a server that still has a session for
/// a client nobody holds. Taking the port first makes the bind fail for a real reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_socks_bind_does_not_leave_the_carrier_dialled() {
    let (cert, key) = self_signed();
    let server = mirage_transport::quic::server_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        vec![cert],
        key,
    )
    .expect("server endpoint");
    let addr = server.local_addr().expect("addr");
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if let Some(incoming) = server.accept().await {
            if let Ok(conn) = incoming.await {
                // `closed()` resolves when the peer's connection is gone, which is
                // exactly what "the link was dropped" means on the wire.
                let _ = conn.closed().await;
                let _ = closed_tx.send(());
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    // Hold the port the tunnel will try to bind, so `bind` fails for a real reason.
    let busy = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("giữ cổng");
    let busy_addr = busy.local_addr().expect("addr");

    let started = mirage_client::Tunnel::start(
        mirage_client::TunnelConfig::new(addr)
            .trust_any_certificate()
            .socks_bind(busy_addr),
    )
    .await;
    let Err(e) = started else {
        panic!("cổng đã bị giữ thì bind phải hỏng");
    };
    assert!(
        format!("{e:#}").contains("bind SOCKS5"),
        "lỗi phải nói về bind, nhận: {e:#}"
    );

    tokio::time::timeout(Duration::from_secs(5), closed_rx)
        .await
        .expect("carrier phải đóng khi start thất bại, không được để loop sống tiếp")
        .expect("server phải thấy kết nối đóng");
}

/// Everything the daemon will call, in the order it calls it: start on an ephemeral
/// port, read that port back, proxy a real SOCKS5 connection through it, stop, and
/// give the port back.
///
/// The SOCKS5 handshake is done by hand here rather than through a client library
/// because the shape of the reply is the contract: `Succeeded` must not appear before
/// the far side has accepted, and the port must be free again after shutdown so a
/// reconnect in the same process can bind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_daemon_facing_api_proxies_and_releases_its_port() {
    let echo = echo_server().await;
    let server = server_endpoint().await;

    let tunnel = mirage_client::Tunnel::start(
        mirage_client::TunnelConfig::new(server)
            .trust_any_certificate()
            .socks_bind("127.0.0.1:0".parse().expect("addr")),
    )
    .await
    .expect("mở tunnel");

    let socks = tunnel.socks_addr();
    assert_ne!(socks.port(), 0, "phải báo cổng thực tế đã bind");
    assert_eq!(socks.port(), tunnel.socks_port());
    assert!(tunnel.is_up(), "vừa mở thì loop phải đang chạy");
    assert_ne!(
        tunnel.session_id(),
        0,
        "session id phải được chọn ngẫu nhiên"
    );

    let mut sock = tokio::net::TcpStream::connect(socks)
        .await
        .expect("kết nối SOCKS5");
    sock.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut greeting = [0u8; 2];
    sock.read_exact(&mut greeting)
        .await
        .expect("reply greeting");
    assert_eq!(greeting, [5, 0], "phải chấp nhận method không xác thực");

    let std::net::IpAddr::V4(v4) = echo.ip() else {
        panic!("echo phải là IPv4 loopback");
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&v4.octets());
    request.extend_from_slice(&echo.port().to_be_bytes());
    sock.write_all(&request).await.expect("CONNECT");

    let mut reply = [0u8; 10];
    sock.read_exact(&mut reply).await.expect("reply CONNECT");
    assert_eq!(reply[0], 5, "phiên bản reply");
    assert_eq!(reply[1], 0, "CONNECT phải thành công, nhận {reply:?}");

    sock.write_all(b"ping").await.expect("gửi");
    let mut echoed = [0u8; 4];
    sock.read_exact(&mut echoed).await.expect("echo về");
    assert_eq!(&echoed, b"ping", "byte phải đi qua tunnel và quay lại");

    let port = socks.port();
    drop(sock);
    assert!(
        tunnel.stop_reason().is_none(),
        "tunnel còn sống thì chưa có lý do dừng"
    );
    tunnel.shutdown().await;

    let reborn = tokio::net::TcpListener::bind(("127.0.0.1", port)).await;
    assert!(
        reborn.is_ok(),
        "shutdown phải giải phóng cổng {port}: {:?}",
        reborn.err()
    );
}

/// The daemon dials by *name*, because that is what a `mirage://` link is: `carriers()`
/// gives a port per transport and the resolver runs at dial time. So the tunnel has to
/// report the addresses behind the name — the routing layer excludes them, and if it only
/// learned the one that answered, a name with a second A record would route its own
/// carrier through the tunnel that is trying to reach it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_dialled_by_name_reports_the_addresses_behind_it() {
    let echo = echo_server().await;
    let server = server_endpoint().await;

    // QUIC first, then TLS/TCP on the same port. Nothing listens TCP in this file, so
    // the second dial must never be reached — and a plan that reported it is still the
    // right plan, because the host is what gets excluded from the route.
    let cfg = mirage_client::TunnelConfig::node(
        server.ip().to_string(),
        [
            mirage_client::Dial::new(mirage_client::Preference::QuicOnly, server.port()),
            mirage_client::Dial::new(mirage_client::Preference::TcpOnly, server.port()),
        ],
    )
    .trust_any_certificate()
    .socks_bind("127.0.0.1:0".parse().expect("addr"));

    let tunnel = mirage_client::Tunnel::start(cfg)
        .await
        .expect("mở đường hầm theo tên node");
    assert_eq!(
        tunnel.addresses(),
        &[server],
        "một host hai carrier thì phải báo đúng một địa chỉ"
    );
    assert!(tunnel.is_up(), "đường hầm phải còn sống sau khi quay số");

    let senders = tunnel.senders();
    let handle = open_stream(&senders.open, echo).await;
    let (mut reader, mut writer) = handle.split();
    writer.write(b"xin chao").await.expect("ghi");
    writer.fin().await.expect("fin");

    let mut got = Vec::new();
    while got.len() < 8 {
        match tokio::time::timeout(Duration::from_secs(10), reader.read()).await {
            Ok(Ok(Some(chunk))) => got.extend_from_slice(&chunk),
            Ok(Ok(None)) => break,
            Ok(Err(e)) => panic!("đọc hỏng: {e}"),
            Err(_) => panic!("quá hạn, mới nhận {} byte", got.len()),
        }
    }
    assert_eq!(got, b"xin chao", "echo phải trả lại đúng byte");

    tunnel.shutdown().await;
}
