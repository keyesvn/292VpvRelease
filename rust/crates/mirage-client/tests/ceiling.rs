//! Where the bytes actually stop.
//!
//! The tunnel measures ~19 MB/s on four streams and ~40 MB/s on one in a test build, which
//! is far below what the machine's own loopback does. That gap has to be attributed before it
//! is argued about, so this file measures every layer on its own, in the same process, with
//! the same payload:
//!
//! ```text
//! cargo test -p mirage-client --test ceiling -- --ignored --nocapture
//! cargo test --release -p mirage-client --test ceiling -- --ignored --nocapture
//! ```
//!
//! Not a gate: nothing here asserts a design property, these are numbers to compare. The
//! point of comparing them is to tell a carrier limit from an engine limit from a test
//! harness that is itself busy - a distinction that has been guessed wrong twice here, and a
//! third time by trusting a `dev` number as a ceiling.
//!
//! Measured on this box, 2026-12, in MB/s:
//!
//! | layer                                | `dev` | `release` |
//! |--------------------------------------|-------|-----------|
//! | raw TCP loopback, 256 KiB writes     |    64 |       132 |
//! | QUIC stream (uni), 1 MiB writes      |    80 |       178 |
//! | TLS/TCP carrier, 1200 B records      |    61 |        71 |
//! | QUIC DATAGRAM carrier, 1098 B records|    51 |       126 |
//! | whole tunnel, 1 stream               |    40 |        65 |
//! | whole tunnel, 4 streams              |    19 |        79 |
//!
//! The last two rows are from `throughput.rs`, not this file: these four tests are the only
//! ones here, and each is the transport alone, no mux and no session.
//!
//! Read the `release` column: the datagram carrier moves 126 MB/s and the tunnel on four
//! streams moves 79, so the loop is not the constraint and the earlier claim in this file and
//! in `throughput.rs` - that four streams being slower than one proved a shared-loop ceiling -
//! was a `dev`-profile artifact. Per record the engine does a handshake-free AEAD seal, a copy
//! into a datagram buffer, and two channel handoffs; unoptimised, that dominates the socket
//! and grows with contention. The TLS/TCP carrier is the one genuine ceiling in the list
//! (71 MB/s with and without MIRAGE-X framing), which is why the TCP tunnel sits at 53-56
//! whatever the stream count.

use std::sync::Arc;
use std::time::{Duration, Instant};

use mirage_transport::{quic, tcp, tls, Link};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MIB: usize = 1024 * 1024;

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("khoá");
    (der, key)
}

fn report(label: &str, bytes: usize, started: Instant) {
    let secs = started.elapsed().as_secs_f64().max(1e-9);
    println!(
        "{label:<52} {:>6.1} MB/s",
        bytes as f64 / secs / (1024.0 * 1024.0)
    );
}

/// Baseline: the machine's own TCP loopback, no proxy at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn baseline_raw_tcp_loopback() {
    let total = 64 * MIB;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let payload = vec![7u8; 256 * 1024];
        let mut sent = 0;
        while sent < total {
            let n = (total - sent).min(payload.len());
            sock.write_all(&payload[..n]).await.expect("write");
            sent += n;
        }
        let _ = sock.shutdown().await;
    });

    let mut sock = TcpStream::connect(addr).await.expect("connect");
    sock.set_nodelay(true).expect("nodelay");
    let started = Instant::now();
    let mut got = 0usize;
    let mut buf = vec![0u8; 256 * 1024];
    while got < total {
        let n = sock.read(&mut buf).await.expect("read");
        if n == 0 {
            break;
        }
        got += n;
    }
    report(&format!("raw TCP loopback ({got} bytes)"), got, started);
}

/// QUIC with a *stream*: ordered, acknowledged, the shape `sing-box` would use.
///
/// Included because it is the comparison that a QUIC-based VPN is normally judged against.
/// It is also the reason the tunnel does not use streams: a stream's retransmission
/// head-of-line blocking is what the DATAGRAM carrier exists to avoid.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn quic_stream_carrier() {
    let (cert, key) = self_signed();
    let server = quic::server_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        vec![cert.clone()],
        key,
    )
    .expect("server endpoint");
    let addr = server.local_addr().expect("addr");
    let total = 64 * MIB;

    tokio::spawn(async move {
        let Ok(conn) = server.accept().await.expect("incoming").await else {
            return;
        };
        let mut stream = conn.accept_uni().await.expect("accept_uni");
        let mut got = 0usize;
        let started = Instant::now();
        let mut sink = vec![0u8; 1 << 20];
        while let Ok(Some(n)) = stream.read(&mut sink).await {
            got += n;
        }
        report(&format!("QUIC stream (uni, {got} bytes)"), got, started);
    });

    let client = quic::client_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        tls::client_config_insecure_for_tests(),
    )
    .expect("client endpoint");
    let conn = client
        .connect(addr, "mirage-x.invalid")
        .expect("connect")
        .await
        .expect("handshake");
    let mut send = conn.open_uni().await.expect("open_uni");
    let payload = vec![9u8; 1 << 20];
    let mut sent = 0;
    while sent < total {
        let n = (total - sent).min(payload.len());
        send.write_all(&payload[..n]).await.expect("chunk");
        sent += n;
    }
    send.finish().expect("finish");
    // The reader reports when the stream ends; give it time to print.
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// QUIC with DATAGRAM frames, which is what MIRAGE-X actually puts on the wire, driven
/// directly rather than through the session and the mux. This is the number the tunnel
/// cannot beat.
///
/// The record size comes from the link rather than from a constant: a connection that has
/// not finished DPLPMTUD carries 1098 bytes, and asking it for 1200 is a `TooLarge` error
/// that measures nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn quic_datagram_link_only() {
    let total = 32 * MIB;

    let (cert, key) = self_signed();
    let server = quic::server_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        vec![cert.clone()],
        key,
    )
    .expect("server endpoint");
    let addr = server.local_addr().expect("addr");

    let (tx, rx) = tokio::sync::oneshot::channel::<(usize, Duration)>();
    tokio::spawn(async move {
        let Ok(conn) = server.accept().await.expect("incoming").await else {
            return;
        };
        let mut link: Box<dyn Link> = Box::new(quic::QuicLink::new(conn));
        let started = Instant::now();
        let mut got = 0usize;
        while got < total {
            match tokio::time::timeout(Duration::from_secs(5), link.recv()).await {
                Ok(Ok(b)) => got += b.len(),
                other => {
                    println!("recv dừng: {other:?}");
                    break;
                }
            }
        }
        let _ = tx.send((got, started.elapsed()));
    });

    let client = Arc::new(
        quic::client_endpoint(
            "127.0.0.1:0".parse().expect("addr"),
            tls::client_config_insecure_for_tests(),
        )
        .expect("client endpoint"),
    );
    let conn = client
        .connect(addr, "mirage-x.invalid")
        .expect("connect")
        .await
        .expect("handshake");
    let mut link: Box<dyn Link> = Box::new(quic::QuicLink::attached(conn, Arc::clone(&client)));
    let record = link.max_record();
    assert!(
        record >= 1000,
        "carrier vừa handshake xong đã teo: {record}"
    );

    let payload = bytes::Bytes::from(vec![3u8; record]);
    let started = Instant::now();
    let mut sent = 0usize;
    while sent < total {
        link.send(payload.clone()).await.expect("send");
        sent += record;
    }
    let (got, drained) = rx.await.expect("reader");
    report(
        &format!("QUIC DATAGRAM, record {record} B ({got} bytes)"),
        got,
        Instant::now() - drained,
    );
    println!(
        "    gửi {sent} byte trong {:>6.1} ms, chiều nhận cần {:>6.1} ms nữa để cạn hàng đợi",
        started.elapsed().as_secs_f64() * 1000.0,
        drained.as_secs_f64() * 1000.0,
    );
}

/// TLS/TCP as a carrier, same record size, no session on top: the comparison for the
/// "UDP is blocked" path.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn tls_tcp_link_only() {
    let (cert, key) = self_signed();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls::server_config(vec![cert], key)));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let total = 32 * MIB;
    let record = 1200usize;
    let count = total / record;

    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (raw, _) = listener.accept().await.expect("accept");
        let stream = acceptor.accept(raw).await.expect("tls");
        let mut link: Box<dyn Link> = Box::new(tcp::TcpLink::server(stream));
        let started = Instant::now();
        let mut got = 0usize;
        for _ in 0..count {
            match link.recv().await {
                Ok(b) => got += b.len(),
                Err(e) => {
                    println!("recv dừng: {e:?}");
                    break;
                }
            }
        }
        report(
            &format!("TLS/TCP link, record {record} B ({got} bytes)"),
            got,
            started,
        );
        let _ = tx.send(());
    });

    let connector =
        tokio_rustls::TlsConnector::from(Arc::new(tls::client_config_insecure_for_tests()));
    let raw = TcpStream::connect(addr).await.expect("connect");
    let stream = connector
        .connect(tls::server_name(), raw)
        .await
        .expect("tls");
    let mut link: Box<dyn Link> = Box::new(tcp::TcpLink::client(stream));
    let started = Instant::now();
    let payload = bytes::Bytes::from(vec![3u8; record]);
    for _ in 0..count {
        link.send(payload.clone()).await.expect("send");
    }
    let _ = rx.await;
    report(&format!("TLS/TCP gửi, record {record} B"), total, started);
}
