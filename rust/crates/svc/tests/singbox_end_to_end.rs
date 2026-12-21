//! The chain the daemon actually ships, end to end, on one machine.
//!
//! Every other test here proves two adjacent layers. This one proves the seam the design
//! depends on: `vpn_core::singbox::build` produces a config a real `sing-box` accepts, that
//! sing-box hands a connection to the loopback SOCKS5 port the tunnel is *really* listening
//! on, the tunnel carries it through the session to `mx-server`, and the origin's bytes
//! arrive complete and in order.
//!
//! ```text
//! cargo test -p vpn-svc --test singbox_end_to_end -- --ignored --nocapture
//! ```
//!
//! Each carrier is run separately, because that is what the daemon does: `?tcp=` names a
//! different port, so one connect is one carrier. A chain that works over QUIC and hangs
//! over TLS/TCP is a real failure mode — the TCP carrier frames with a length prefix and
//! shares a session with the QUIC one — and it can only be seen by driving both.
//!
//! Each carrier is then measured twice, at one stream and at four, because the two numbers
//! describe different limits: sing-box's `mixed` inbound relays in userspace and costs about
//! a factor of four per connection, while the tunnel behind it is only reached by one number
//! at a time.
//!
//! ```text
//! dev:     quic 1 stream 10.1-11.6, 4 streams 42.0-45.1 MB/s
//!          tcp  1 stream 10.1-11.2, 4 streams 42.0-45.1 MB/s   (loopback, 4 MiB per stream)
//! release: quic 1 stream 12.8, 4 streams 46.5 MB/s
//!          tcp  1 stream 10.7, 4 streams 48.5 MB/s
//! ```
//!
//! The release column is the number the product has, and it barely moved. `throughput.rs` on
//! the same box reaches 65 MB/s on one stream and 79-96 on four, so the chain's limit is
//! sing-box's inbound, not the loop: a single flow loses about five sixths of the tunnel's
//! capacity before it ever reaches a carrier. That is worth stating here because the opposite
//! conclusion - "the shared loop is the ceiling" - was drawn from the `dev` figures and was
//! wrong.
//!
//! Two things are deliberately absent:
//!
//! * **TUN.** A tunnel device needs Administrator, and the property under test is the wiring
//!   between three processes, which proxy mode exercises identically. The TUN shape is
//!   pinned by `crates/core/tests/mirage_config.rs` and by `cargo xtask check-singbox`.
//! * **The daemon itself.** `292vpn-svc` talks over a named pipe as LocalSystem; this test
//!   calls the same three functions it calls, in the same order, without needing the SCM.
//!
//! `sing-box.exe` comes from `dist/` or `target/third-party/`. When it is not there the test
//! skips with a message rather than failing: a missing binary is a machine problem.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
// tokio's `Command` takes the *std* `Stdio`; its own re-export is private.
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mirage_client::{Tunnel, TunnelConfig};
use mirage_engine::Registry;
use mirage_transport::{quic, tcp, tls, Link};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use vpn_core::singbox::{self, BuildInput, MirageEndpoint};
use vpn_proto::{Profile, RouteMode};

const MIB: usize = 1024 * 1024;
/// Bytes pulled through the whole chain per carrier.
const TRANSFER: usize = 4 * MIB;
/// Wall-clock allowance for one pull. Generous on purpose: the measured rate finishes in a
/// fraction of a second, so hitting this means the chain is wedged, not slow.
const PULL_BUDGET: Duration = Duration::from_secs(45);
/// Concurrent SOCKS5 streams pulled through sing-box, roughly what one page load opens.
const STREAMS: usize = 4;

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("key");
    (der, key)
}

/// Both carriers of one `mx-server`, sharing one registry the way the real binary does — a
/// session must be findable from either accept path.
///
/// Returns the QUIC address first and the TLS/TCP address second, on purpose: the two ports
/// differ, and a test that assumed they were equal would be asserting the wrong design.
async fn start_server(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> (SocketAddr, SocketAddr, Arc<Registry>) {
    let registry = Arc::new(Registry::new());

    let quic_ep = quic::server_endpoint(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        certs.clone(),
        key.clone_key(),
    )
    .expect("QUIC endpoint");
    let udp = quic_ep.local_addr().expect("địa chỉ UDP");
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

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind TCP");
    let tcp_addr = listener.local_addr().expect("địa chỉ TCP");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls::server_config(certs, key)));
    tokio::spawn({
        let registry = Arc::clone(&registry);
        async move {
            while let Ok((raw, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let registry = Arc::clone(&registry);
                tokio::spawn(async move {
                    // A handshake that never finishes must not hold a task forever, and a
                    // failed one is not fatal to the listener.
                    let handed =
                        tokio::time::timeout(Duration::from_secs(15), acceptor.accept(raw)).await;
                    if let Ok(Ok(stream)) = handed {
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

/// An origin that answers every connection with `total` bytes and never reads back.
async fn origin(total: usize) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind origin");
    let addr = listener.local_addr().expect("địa chỉ origin");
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

/// Ask the OS for a free loopback port, then release it.
///
/// Racy by nature. The window is a test's, not a product's — and a collision surfaces as the
/// readiness loop failing, never as a silent pass.
async fn free_port() -> u16 {
    let l = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("probe port");
    let port = l.local_addr().expect("địa chỉ").port();
    drop(l);
    port
}

fn singbox_exe() -> Option<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    [
        root.join("dist").join("sing-box.exe"),
        root.join("target").join("third-party").join("sing-box.exe"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

/// SOCKS5 greeting + CONNECT through `proxy`, then read to EOF and verify every byte.
///
/// Errors instead of panicking: the caller can attach sing-box's own log to the message, and
/// a bare "failed to fill whole buffer" tells nobody anything.
///
/// The pattern is checked in runs rather than per byte: this loop shares a runtime with
/// everything it is measuring, and a per-byte loop would be the slowest thing in the chain.
async fn fetch_through(proxy: SocketAddr, target: SocketAddr) -> Result<usize, String> {
    let mut sock = TcpStream::connect(proxy)
        .await
        .map_err(|e| format!("không nối được vào {proxy}: {e}"))?;
    sock.set_nodelay(true).map_err(|e| e.to_string())?;

    // A SOCKS5 client speaks first. Reading the reply before sending the method list is the
    // kind of mistake that shows up as a hang, not an error, because a server that has heard
    // nothing has nothing to answer.
    sock.write_all(&[5, 1, 0])
        .await
        .map_err(|e| format!("greeting: {e}"))?;
    let mut hello = [0u8; 2];
    sock.read_exact(&mut hello)
        .await
        .map_err(|e| format!("reply greeting: {e}"))?;
    if hello != [5, 0] {
        return Err(format!("sing-box từ chối method không xác thực: {hello:?}"));
    }

    let mut request = vec![5, 1, 0, 1];
    let v4 = match target.ip() {
        std::net::IpAddr::V4(v4) => v4,
        other => return Err(format!("origin phải là IPv4, nhận {other}")),
    };
    request.extend_from_slice(&v4.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    sock.write_all(&request)
        .await
        .map_err(|e| format!("CONNECT: {e}"))?;
    let mut reply = [0u8; 10];
    sock.read_exact(&mut reply)
        .await
        .map_err(|e| format!("reply CONNECT: {e}"))?;
    if reply[1] != 0 {
        return Err(format!("CONNECT thất bại, code {}", reply[1]));
    }

    let mut got = 0usize;
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = sock
            .read(&mut buf)
            .await
            .map_err(|e| format!("read sau {got} byte: {e}"))?;
        if n == 0 {
            break;
        }
        let mut i = 0usize;
        while i < n {
            let phase = (got + i) % 251;
            let take = (251 - phase).min(n - i);
            let want: Vec<u8> = (0..take).map(|k| ((phase + k) % 251) as u8).collect();
            if buf[i..i + take] != want[..] {
                return Err(format!(
                    "sai từ byte thứ {got}: nhận {:?}, mong {:?}",
                    &buf[i..i + take],
                    &want[..take.min(8)]
                ));
            }
            i += take;
        }
        got += n;
    }
    Ok(got)
}

/// `n` simultaneous pulls through the same SOCKS port.
///
/// Concurrency is the point: the tunnel multiplexes every stream onto one loop task, so the
/// per-stream rate falls as the count rises while the total climbs. A single stream measures
/// the handshake, not the product.
async fn fetch_many(proxy: SocketAddr, target: SocketAddr, n: usize) -> Vec<Result<usize, String>> {
    let mut tasks = Vec::with_capacity(n);
    for _ in 0..n {
        tasks.push(tokio::spawn(fetch_through(proxy, target)));
    }
    let mut out = Vec::with_capacity(n);
    for t in tasks {
        out.push(t.await.unwrap_or_else(|e| Err(format!("task join: {e}"))));
    }
    out
}

/// The last lines of a file, for a failure message that has to stand on its own.
fn tail(path: &std::path::Path, max: usize) -> String {
    match std::fs::read_to_string(path) {
        Ok(s) if s.is_empty() => "(log trống)".into(),
        Ok(s) => s
            .lines()
            .rev()
            .take(max)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n"),
        Err(e) => format!("(không đọc được log: {e})"),
    }
}

/// Kill sing-box and reap it. `kill_on_drop` is the backstop if this never runs.
async fn reap(child: &mut Child) {
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
}

/// Drive `server` over one named carrier: tunnel, then config, then the real binary, then
/// bytes. Returns `(một stream, bốn stream)` in MB/s — the pair is the interesting result,
/// because it separates what sing-box costs a connection from what the tunnel costs a run.
async fn run_chain(
    label: &str,
    exe: &PathBuf,
    server: SocketAddr,
    config: TunnelConfig,
    der: &[u8],
    target: SocketAddr,
    runtime: &std::path::Path,
) -> (f64, f64) {
    // 1. The tunnel, the way `Manager::start_tunnel` brings it up: pinned to the leaf the
    //    server presents, one carrier per dial, SOCKS5 on a port the OS chose.
    let tunnel = Tunnel::start(config.pinned(der.to_vec()))
        .await
        .expect("mở đường hầm MIRAGE-X");
    let endpoint = MirageEndpoint {
        socks_port: tunnel.socks_port(),
        server: server.ip().to_string(),
        // Empty, not the node's CIDR: with no TUN there is no auto-route to close a loop
        // through. The daemon fills this from the node's resolved addresses.
        exclude_addresses: Vec::new(),
        process_paths: Vec::new(),
    };

    // 2. The config, from the builder the daemon calls.
    let local_port = free_port().await;
    let profile = Profile::Url {
        id: "test".into(),
        name: "loopback".into(),
        url: format!("mirage://{server}?cert={}", base64_der(der)),
    };
    let cache = runtime.join("cache.db");
    let input = BuildInput {
        profile: &profile,
        mode: RouteMode::All,
        apps: &[],
        running: &[],
        tun: None,
        local_port,
        clash_secret: "secret",
        cache_path: &cache.to_string_lossy(),
        physical_ipv4: None,
        mirage: Some(endpoint.clone()),
    };
    let json = singbox::build(&input).expect("dựng cấu hình sing-box cho MIRAGE-X");

    // The one property the whole adapter rests on: the outbound's port *is* the port the
    // tunnel listens on. A config that points elsewhere black-holes every stream, and
    // sing-box will report the run as perfectly healthy.
    assert!(
        json.to_string().contains(&endpoint.socks_port.to_string()),
        "{label}: cấu hình không trỏ vào cổng SOCKS5 {} của đường hầm",
        endpoint.socks_port
    );

    let config_path = runtime.join(format!("config-{label}.json"));
    std::fs::write(
        &config_path,
        serde_json::to_vec_pretty(&json).expect("serialise"),
    )
    .expect("ghi cấu hình");

    let log_path = runtime.join(format!("sing-box-{label}.log"));
    let log = std::fs::File::create(&log_path).expect("tạo log");
    let err = log.try_clone().expect("clone log");
    let mut child = Command::new(exe)
        .arg("run")
        .arg("-c")
        .arg(&config_path)
        .arg("--disable-color")
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err))
        .kill_on_drop(true)
        .spawn()
        .expect("chạy sing-box");

    // 3. Wait for the SOCKS listener. A child that exits early is reported with what it
    //    actually said, since that is where the reason lives — and in a bounded time, so a
    //    config sing-box refuses is a failure in seconds, not a hung test.
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, local_port));
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(proxy).await.is_err() {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "{label}: sing-box thoát trước khi nghe, {status:?}\n{}",
                tail(&log_path, 12)
            );
        }
        assert!(
            Instant::now() < deadline,
            "{label}: sing-box không nghe trên {proxy} trong 20 s\n{}",
            tail(&log_path, 12)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Two phases, because they answer different questions. One stream is what a single
    // download costs the user; `STREAMS` at once is what a page load costs, and the tunnel's
    // single shared loop task only shows up in the second number.
    let single = pull(label, proxy, target, 1, &log_path, &mut child).await;
    let burst = pull(label, proxy, target, STREAMS, &log_path, &mut child).await;
    assert!(tunnel.is_up(), "{label}: đường hầm chết sau khi truyền");

    eprintln!(
        "{label}: sing-box:{} → socks {} → mx-server — 1 stream {single:.1} MB/s, {STREAMS} \
         stream {burst:.1} MB/s",
        local_port, endpoint.socks_port,
    );

    reap(&mut child).await;
    tunnel.shutdown().await;
    (single, burst)
}

/// Pull `streams` copies of the origin's payload through the proxy and verify every byte.
///
/// Bounded, and it appends sing-box's own log to every failure. The first version of this
/// test waited forever on a SOCKS reply it had never asked for; that must not be a 15-minute
/// mystery twice.
async fn pull(
    label: &str,
    proxy: SocketAddr,
    target: SocketAddr,
    streams: usize,
    log_path: &std::path::Path,
    child: &mut Child,
) -> f64 {
    let started = Instant::now();
    let parts = match tokio::time::timeout(PULL_BUDGET, fetch_many(proxy, target, streams)).await {
        Err(_) => {
            reap(child).await;
            panic!(
                "{label}: {streams} stream treo sau {}s, không xong {} MiB\n{}",
                PULL_BUDGET.as_secs(),
                streams * TRANSFER / MIB,
                tail(log_path, 12)
            );
        }
        Ok(parts) => parts,
    };
    let elapsed = started.elapsed();

    let mut counts = Vec::with_capacity(parts.len());
    for (i, part) in parts.into_iter().enumerate() {
        match part {
            Ok(n) => counts.push(n),
            Err(e) => {
                reap(child).await;
                panic!("{label}: stream {i}: {e}\n{}", tail(log_path, 12));
            }
        }
    }
    assert!(
        counts.iter().all(|n| *n == TRANSFER),
        "{label}: mỗi stream phải nhận đủ {TRANSFER} byte, đo được {counts:?}"
    );

    let got: usize = counts.iter().sum();
    (got as f64 / elapsed.as_secs_f64()) / (1024.0 * 1024.0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "cần sing-box.exe; đây là phép đo tích hợp, không phải test đơn vị"]
async fn singbox_and_the_tunnel_move_bytes_together() {
    let Some(exe) = singbox_exe() else {
        eprintln!("BỎ QUA: không có sing-box.exe — chạy `cargo xtask third-party --download`");
        return;
    };

    let runtime = std::env::temp_dir().join(format!("292vpn-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&runtime).expect("tạo thư mục runtime");

    let (cert, key) = self_signed();
    let der = cert.to_vec();
    let (quic_addr, tcp_addr, _registry) = start_server(vec![cert], key).await;
    let target = origin(TRANSFER).await;

    let (quic_single, quic_burst) = run_chain(
        "quic",
        &exe,
        quic_addr,
        TunnelConfig::new(quic_addr).quic_only(),
        &der,
        target,
        &runtime,
    )
    .await;
    let (tcp_single, tcp_burst) = run_chain(
        "tcp",
        &exe,
        tcp_addr,
        TunnelConfig::new(tcp_addr).tcp_only(),
        &der,
        target,
        &runtime,
    )
    .await;

    // Both carriers must work, and the numbers must not be tick-bound.
    //
    // Measured on this machine, repeatedly (loopback, 4 MiB per stream): one stream 10.1–11.6
    // MB/s, four streams 42.0–45.1 MB/s, same on both carriers. The single-stream figure is
    // the interesting one: `throughput.rs` pulls 39.8 MB/s on one stream straight through the
    // tunnel, so sing-box's `mixed` inbound costs about a factor of four per connection. It is
    // a userspace relay with its own buffers, and the aggregate recovers because each inbound
    // connection becomes its own mux stream.
    //
    // The floors are half the measured worst case. That is what a chain with one broken flush
    // cadence or one narrow credit window lands on — the failure class this suite has already
    // caught twice, at 7.7 MB/s and 0.8 MB/s.
    const PER_STREAM_FLOOR: f64 = 5.0;
    const BURST_FLOOR: f64 = 20.0;
    for (label, single, burst) in [
        ("quic", quic_single, quic_burst),
        ("tcp", tcp_single, tcp_burst),
    ] {
        assert!(
            single > PER_STREAM_FLOOR,
            "{label}: một stream qua sing-box chỉ {single:.1} MB/s, ngưỡng {PER_STREAM_FLOOR}"
        );
        assert!(
            burst > BURST_FLOOR,
            "{label}: {STREAMS} stream qua sing-box chỉ {burst:.1} MB/s, ngưỡng {BURST_FLOOR}"
        );
    }

    let _ = std::fs::remove_dir_all(&runtime);
}

/// The link's `cert=` parameter is base64 of the leaf DER, as `vpn_core::mirage` parses it.
fn base64_der(der: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(der)
}
