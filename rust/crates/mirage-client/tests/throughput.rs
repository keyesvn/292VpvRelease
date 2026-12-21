//! Throughput through the real stack, measured rather than assumed.
//!
//! # Why this file exists
//!
//! A tunnel can be correct at every layer and still crawl, because the thing that
//! limits it is usually not a bug but a cadence: how often the loop flushes, how much
//! credit one stream holds, how many records one syscall carries. Those numbers are
//! invisible to the correctness tests — a 50 ms flush timer and a 1 ms one both pass
//! every assertion in `loopback.rs`.
//!
//! This test moves tens of megabytes through a real QUIC carrier, and again through a
//! real TLS/TCP carrier, to one `mx-server` on loopback, and reports the number. The
//! floor is set well above what a tick-bound engine would produce.
//!
//! Run it directly to see the measurement:
//! `cargo test -p mirage-client --test throughput -- --ignored --nocapture`
//!
//! `MX_TOTAL` (bytes per stream) and `MX_STREAMS` are the knobs of a scaling probe:
//! if the aggregate grows with the stream count the ceiling is per-stream, if it does
//! not the ceiling is the loop itself.
//!
//! # Numbers on this machine (loopback, 2026-12)
//!
//! | streams | QUIC `dev` | QUIC `release` | TLS/TCP `dev` | TLS/TCP `release` |
//! |---|---|---|---|---|
//! | 1 x 32 MiB | 39.8 | 65.0 | 42.2 | 55.4 |
//! | 2 x 16 MiB | 43.1 | 108.5 | 37.3 | 54.9 |
//! | 4 x 8 MiB | 19.0-19.7 | 79.3 | 35.6-38.1 | 53.1 |
//! | 8 x 8 MiB | 19.2 | 96.3 | — | 56.3 |
//!
//! Two things are visible here and both were bugs when they were found. Acks used to be
//! emitted only on the 50 ms tick, which capped the tunnel at 7.7 MB/s however fast the
//! path was; and the TCP carrier had Nagle on with a two-write frame, which held it at
//! 0.8 MB/s.
//!
//! The third thing that looked like a limit was not one. The `dev` column *falls* with
//! stream count, which reads like a shared loop paying for handoffs, and this file said so.
//! The `release` column does not: 65 → 108 → 79 → 96 MB/s, noisy but flat-to-rising, against
//! a `ceiling.rs` datagram carrier of 126 MB/s. What the four streams were actually waiting
//! for was the unoptimised AEAD and record copies in the loop, which is the same work per
//! byte either way and gets worse when more streams compete for one core. A measurement from
//! a test profile is a lower bound on the shipped binary, never a ceiling — and floors here
//! are tuned to `dev` on purpose so a CI run without `--release` still fails on a real stall.

use std::sync::Arc;
use std::time::Instant;

use mirage_engine::Registry;
use mirage_transport::{quic, tcp, tls, Link};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Bytes each stream pulls, in MiB unless `MX_TOTAL` says otherwise.
fn per_stream() -> usize {
    std::env::var("MX_TOTAL")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(8)
        * 1024
        * 1024
}

/// Streams in flight at once: what a browser download plus an update does together.
fn streams() -> usize {
    std::env::var("MX_STREAMS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(4)
}

/// Floor for the default probe (four streams, 8 MiB each, loopback), in MB/s.
///
/// Measured on this machine, 2026-12, in the `dev` profile: QUIC 19.0-19.7, TCP 35.6-38.1,
/// one stream QUIC 39.8, two streams 43. The number sits below the measurements with room for
/// a noisy CI box, and far above the 7.7 MB/s the engine produced while acks waited for the
/// 50 ms tick and the TCP carrier waited for Nagle - both real regressions this floor now
/// catches. It is a `dev` floor on purpose: `cargo test` without `--release` is what runs on
/// every change, and the shipped binary is several times faster than this, so a floor tuned to
/// release would stop catching anything.
const FLOOR_MBPS: f64 = 15.0;

/// How far apart the two carriers may be, in either direction.
///
/// They are different transports, so equality is not the goal; an order-of-magnitude gap
/// means one of them has a timing dependency rather than a socket. Which one is faster
/// depends on the profile: `dev` puts TCP ahead (35.6 against 19.0, because QUIC pays for
/// per-record work that the unoptimised build magnifies), `release` puts QUIC ahead
/// (79.3 against 53.1). A one-sided check would fail on whichever ordering it guessed.
const CARRIER_RATIO: f64 = 3.0;

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("khoá");
    (der, key)
}

/// A server that answers every connection with `total` bytes and never reads.
///
/// Asymmetric on purpose: the case that hurts a tunnel is a download, where the far
/// side pushes continuously and the only back-pressure is the mux's credit. A bulk
/// echo would also measure the upload path, which this engine does not have to be fast
/// at for the user to notice.
async fn bulk_server(total: usize) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind bulk");
    let addr = listener.local_addr().expect("addr");
    let payload = Arc::new((0..total).map(|i| (i % 251) as u8).collect::<Vec<u8>>());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let payload = Arc::clone(&payload);
            tokio::spawn(async move {
                let _ = sock.set_nodelay(true);
                for chunk in payload.chunks(256 * 1024) {
                    if sock.write_all(chunk).await.is_err() {
                        return;
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

/// One `mx-server`, on both carriers, sharing one registry the way the real binary
/// does — a session must be able to move between them without the registry noticing.
async fn start_server(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> (std::net::SocketAddr, std::net::SocketAddr, Arc<Registry>) {
    let registry = Arc::new(Registry::new());

    let quic_ep = quic::server_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        vec![cert.clone()],
        key.clone_key(),
    )
    .expect("quic endpoint");
    let udp = quic_ep.local_addr().expect("addr");
    tokio::spawn({
        let registry = Arc::clone(&registry);
        async move {
            while let Some(incoming) = quic_ep.accept().await {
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

    let tcp_ep = TcpListener::bind("127.0.0.1:0").await.expect("tcp bind");
    let tcp_addr = tcp_ep.local_addr().expect("addr");
    tokio::spawn({
        let registry = Arc::clone(&registry);
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(tls::server_config(vec![cert], key)));
        async move {
            loop {
                let Ok(raw) = tcp_ep.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let registry = Arc::clone(&registry);
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(raw.0).await {
                        let link: Box<dyn Link> = Box::new(tcp::TcpLink::server(stream));
                        let _ =
                            mx_server::serve(link, &registry, &mx_server::NodePolicy::permissive())
                                .await;
                    }
                });
            }
        }
    });

    (udp, tcp_addr, registry)
}

/// Minimal SOCKS5 client: greeting, CONNECT, read until EOF, return the byte count.
async fn socks_download(proxy: std::net::SocketAddr, target: std::net::SocketAddr) -> usize {
    let mut sock = TcpStream::connect(proxy).await.expect("connect socks");
    sock.set_nodelay(true).expect("nodelay");
    sock.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut hello = [0u8; 2];
    sock.read_exact(&mut hello).await.expect("hello reply");
    assert_eq!(hello, [5, 0], "SOCKS5 bị từ chối");

    let std::net::IpAddr::V4(v4) = target.ip() else {
        panic!("cần IPv4");
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&v4.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    sock.write_all(&request).await.expect("CONNECT");
    let mut reply = [0u8; 10];
    sock.read_exact(&mut reply).await.expect("CONNECT reply");
    assert_eq!(reply[1], 0, "CONNECT thất bại, code {}", reply[1]);

    let mut got = 0usize;
    let mut buf = vec![0u8; 128 * 1024];
    // The stream is `i % 251` at byte i. Doubled, the pattern covers any rotation of it,
    // so verifying a chunk is a handful of slice comparisons instead of one modulo and one
    // assertion per byte - which matters because this loop runs on the same runtime as the
    // tunnel it is measuring, and a verifier that costs more than the tunnel measures the
    // verifier. Positional comparison still catches reordering, duplication and truncation:
    // a byte at the wrong offset does not match the pattern at that offset.
    let pattern: Vec<u8> = (0..251u32).chain(0..251).map(|i| i as u8).collect();
    loop {
        let n = sock.read(&mut buf).await.expect("read");
        if n == 0 {
            break;
        }
        let mut i = 0usize;
        while i < n {
            let phase = (got + i) % 251;
            let take = (251 - phase).min(n - i);
            assert_eq!(
                &buf[i..i + take],
                &pattern[phase..phase + take],
                "sai từ byte thứ {}",
                got + i
            );
            i += take;
        }
        got += n;
    }
    got
}

async fn measure(label: &str, server: std::net::SocketAddr, pin: &CertificateDer<'static>) -> f64 {
    let total = per_stream();
    let count = streams();
    let target = bulk_server(total).await;

    let mut config = mirage_client::TunnelConfig::new(server).pinned(pin.to_vec());
    if label == "tcp" {
        config = config.tcp_only();
    }
    let tunnel =
        mirage_client::Tunnel::start(config.socks_bind("127.0.0.1:0".parse().expect("addr")))
            .await
            .unwrap_or_else(|e| panic!("mở tunnel {label}: {e:#}"));
    let proxy = tunnel.socks_addr();

    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..count {
        tasks.push(tokio::spawn(async move {
            let got = socks_download(proxy, target).await;
            assert_eq!(got, total, "phải nhận đủ byte");
            got
        }));
    }
    let mut moved = 0usize;
    for task in tasks {
        moved += task.await.expect("stream");
    }
    let elapsed = started.elapsed();
    tunnel.shutdown().await;

    let mbps = moved as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);
    println!(
        "carrier {label}: {} MiB qua {count} stream trong {:.2}s = {mbps:.1} MB/s ({:.0} Mbit/s), {:.0} kB/s mỗi stream",
        moved / (1024 * 1024),
        elapsed.as_secs_f64(),
        mbps * 8.0,
        mbps * 1024.0 / count as f64,
    );
    mbps
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "đo throughput, không phải test đúng/sai; chạy với --ignored --nocapture"]
async fn megabytes_per_second_through_the_tunnel() {
    let (cert, key) = self_signed();
    let (udp, tcp_addr, _registry) = start_server(cert.clone(), key).await;

    let quic_mbps = measure("quic", udp, &cert).await;
    let tcp_mbps = measure("tcp", tcp_addr, &cert).await;

    assert!(
        quic_mbps > FLOOR_MBPS,
        "carrier QUIC: {quic_mbps:.1} MB/s dưới ngưỡng {FLOOR_MBPS} — engine bị chặn bởi \
         nhịp flush hoặc credit chứ không phải bởi mạng",
    );
    assert!(
        tcp_mbps > FLOOR_MBPS,
        "carrier TCP: {tcp_mbps:.1} MB/s dưới ngưỡng {FLOOR_MBPS}",
    );
    // The two carriers are different transports and need not match, but a large gap in
    // either direction means one of them is bound by a timer rather than by the socket.
    let ratio = if quic_mbps > tcp_mbps {
        quic_mbps / tcp_mbps
    } else {
        tcp_mbps / quic_mbps
    };
    assert!(
        ratio < CARRIER_RATIO,
        "hai carrier lệch nhau {ratio:.1}x (QUIC {quic_mbps:.1}, TCP {tcp_mbps:.1} MB/s): \
         một trong hai đường đang bị chặn bởi timing thay vì bởi socket"
    );
}
