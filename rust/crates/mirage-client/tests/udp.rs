//! End-to-end: a real application UDP socket, through the SOCKS5 relay, through a real QUIC
//! carrier and tunnel, out to a real origin, and back.
//!
//! # Why this test exists
//!
//! UDP over the tunnel crosses four boundaries that no unit test sees together: the SOCKS5
//! datagram header (whose version byte is `00`, not `05` — the classic way a relay gets this
//! wrong), the length prefix that gives a byte stream message boundaries, the mux stream that
//! carries it, and the connected socket on the far side that answers only the origin it was
//! aimed at.
//!
//! Each of those has its own test below the unit level. This file is the only place that proves
//! an application knowing nothing about the tunnel can reach an origin knowing nothing about it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mirage_engine::runtime::{OpenRequest, TICK};
use mirage_engine::udp::{write_dgram, DgramStream};
use mirage_socks5::{datagram_bytes, parse_datagram, Reply, Target, ATYP_IPV4, VERSION};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

/// Long enough for a QUIC handshake, a stream open, and two round trips of a datagram.
const ACROSS: Duration = Duration::from_secs(10);

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("khoá");
    (der, key)
}

/// An origin that answers datagrams from whatever port they came from.
///
/// Replying to the packet's source address is what makes "the far side must use a *connected*
/// socket" a checkable claim: the test `an_unsolicited_packet_…` below forges a reply from a
/// different port and asserts the client never sees it.
async fn echo() -> SocketAddr {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind echo"));
    let addr = sock.local_addr().expect("addr");
    let me = Arc::clone(&sock);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_507];
        loop {
            let Ok((n, peer)) = me.recv_from(&mut buf).await else {
                return;
            };
            if n > 0 {
                let _ = me.send_to(&buf[..n], peer).await;
            }
        }
    });
    addr
}

/// A host that accepts packets and never answers: the shape of a dropped STUN transaction.
///
/// The socket has to stay bound, or the OS would answer with ICMP port unreachable and the test
/// would measure a different failure than the one it names.
async fn silent() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind silent");
    let addr = sock.local_addr().expect("addr");
    tokio::spawn(async move {
        // Held forever, never read.
        let mut buf = vec![0u8; 2048];
        loop {
            let _ = sock.recv(&mut buf).await;
        }
    });
    addr
}

async fn server_endpoint() -> SocketAddr {
    let (cert, key) = self_signed();
    let ep = mirage_transport::quic::server_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        vec![cert],
        key,
    )
    .expect("server endpoint");
    let addr = ep.local_addr().expect("addr");
    let registry = Arc::new(mirage_engine::Registry::new());
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let registry = Arc::clone(&registry);
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let link: Box<dyn mirage_transport::Link> =
                        Box::new(mirage_transport::quic::QuicLink::new(conn));
                    let _ = mx_server::serve(link, &registry, &mx_server::NodePolicy::permissive())
                        .await;
                }
            });
        }
    });
    addr
}

async fn tunnel(server: SocketAddr) -> mirage_engine::LoopSenders {
    let link = mirage_client::connect_quic(server, None)
        .await
        .expect("quic carrier");
    let (senders, conn) = mirage_client::tunnel(link, mirage_client::session_id()).expect("tunnel");
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::spawn(async move { conn.run(tick).await });
    senders
}

/// A loopback SOCKS5 listener wired to the tunnel, the way the real client wires one.
async fn socks_listener(senders: &mirage_engine::LoopSenders) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind socks");
    let addr = listener.local_addr().expect("addr");
    let open = senders.open.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let open = open.clone();
            tokio::spawn(async move {
                let _ = mirage_client::serve_socks(sock, open).await;
            });
        }
    });
    addr
}

/// Drive a greeting and `UDP ASSOCIATE` by hand, and return the relay address the proxy named.
///
/// Hand-written, and the reply parsed positionally, because the bound address *is* the thing under
/// test: a relay that answers `0.0.0.0:0` passes a test that only checks the reply code, and every
/// application that follows it then sends datagrams into nowhere.
async fn associate(sock: &mut tokio::net::TcpStream) -> SocketAddr {
    sock.write_all(&[VERSION, 1, 0]).await.expect("greeting");
    let mut method = [0u8; 2];
    sock.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [VERSION, 0], "phải nhận method 0 (không auth)");

    // CMD=3, and the address a client actually sends with it: 0.0.0.0:0, because the destination
    // is not known yet. It arrives in the header of every datagram instead.
    sock.write_all(&[VERSION, 3, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await
        .expect("request");
    let mut reply = [0u8; 10];
    sock.read_exact(&mut reply)
        .await
        .expect("reply UDP ASSOCIATE");
    assert_eq!(reply[0], VERSION, "reply request phải mở đầu bằng 5");
    assert_eq!(reply[1], Reply::Succeeded.as_u8(), "reply: {reply:?}");
    assert_eq!(reply[2], 0, "RSV phải bằng 0");
    assert_eq!(reply[3], ATYP_IPV4, "relay phải trả địa chỉ IPv4");
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    assert_ne!(port, 0, "relay phải mở một cổng thật");
    SocketAddr::new(
        Ipv4Addr::from(<[u8; 4]>::try_from(&reply[4..8]).expect("v4")).into(),
        port,
    )
}

fn target(ip: IpAddr) -> Target {
    Target::Ip(ip)
}

/// One assembled client: tunnel up, SOCKS5 listener accepting, association made.
///
/// The `LoopSenders` comes back and the caller must hold it: dropping it *is* the shutdown signal
/// the engine loop watches, and a test that lets it go measures a torn-down tunnel instead.
async fn associated() -> (
    UdpSocket,
    SocketAddr,
    tokio::net::TcpStream,
    mirage_engine::LoopSenders,
) {
    let server = server_endpoint().await;
    let senders = tunnel(server).await;
    let socks = socks_listener(&senders).await;
    let mut control = tokio::net::TcpStream::connect(socks)
        .await
        .expect("connect");
    let relay = associate(&mut control).await;
    let app = UdpSocket::bind("127.0.0.1:0").await.expect("bind app");
    (app, relay, control, senders)
}

/// Ask `relay` to deliver `payload` to `origin` and wait for the reply.
async fn round_trip(
    app: &UdpSocket,
    relay: SocketAddr,
    origin: SocketAddr,
    payload: &[u8],
) -> (Target, u16, Vec<u8>) {
    app.send_to(
        &datagram_bytes(&target(origin.ip()), origin.port(), payload),
        relay,
    )
    .await
    .expect("send");
    let mut buf = vec![0u8; 65_507];
    let (n, from) = tokio::time::timeout(ACROSS, app.recv_from(&mut buf))
        .await
        .expect("origin phải trả lời qua tunnel")
        .expect("recv");
    assert_eq!(from, relay, "reply phải tới từ relay đã báo");
    let (dst, port, header) = parse_datagram(&buf[..n]).expect("reply phải có header hợp lệ");
    (dst, port, buf[header..n].to_vec())
}

/// Assert that no datagram came back on `app` within `within`.
///
/// An OS-level error counts as silence: on Windows, sending to a UDP port nobody holds any more
/// surfaces as a reset on the sender's *next read*, which is the same outcome — no reply — arriving
/// through a different channel. Only a real datagram means the relay is still forwarding.
async fn expect_silence(app: &UdpSocket, within: Duration, what: &str) {
    let mut buf = [0u8; 256];
    match tokio::time::timeout(within, app.recv_from(&mut buf)).await {
        Err(_) => {}
        Ok(Err(_)) => {}
        Ok(Ok((n, from))) => panic!("{what}: vẫn có {n} byte về từ {from}"),
    }
}

#[tokio::test]
async fn a_datagram_crosses_the_tunnel_and_comes_back_whole() {
    let origin = echo().await;
    let (app, relay, _control, _senders) = associated().await;

    let payload = b"stun-binding-request-body";
    let (dst, port, back) = round_trip(&app, relay, origin, payload).await;
    assert_eq!(dst, target(origin.ip()), "reply phải ghi lại đúng đích");
    assert_eq!(port, origin.port());
    assert_eq!(back, payload, "payload phải nguyên vẹn");
}

/// Message boundaries are the whole reason this path has a framing of its own: three packets in
/// must be three packets out, in order, nothing merged and nothing split.
#[tokio::test]
async fn separate_datagrams_do_not_merge_on_the_stream() {
    let origin = echo().await;
    let (app, relay, _control, _senders) = associated().await;

    // Three writes with nothing in between. 1400 is deliberately near a record's worth, so the
    // batch cannot accidentally arrive as three separate reads.
    let bodies: Vec<Vec<u8>> = vec![vec![b'a'; 1], vec![b'b'; 1400], vec![b'c'; 40]];
    for body in &bodies {
        app.send_to(
            &datagram_bytes(&target(origin.ip()), origin.port(), body),
            relay,
        )
        .await
        .expect("send");
    }

    let mut buf = vec![0u8; 65_507];
    let mut got = Vec::new();
    for _ in 0..bodies.len() {
        let (n, _) = tokio::time::timeout(ACROSS, app.recv_from(&mut buf))
            .await
            .expect("đủ ba phản hồi phải về")
            .expect("recv");
        let (_, _, header) = parse_datagram(&buf[..n]).expect("header");
        got.push(buf[header..n].to_vec());
    }
    let lens: Vec<usize> = got.iter().map(|d| d.len()).collect();
    assert_eq!(lens, vec![1, 1400, 40], "ba gói phải ra thành đúng ba gói");
    for (i, dgram) in got.iter().enumerate() {
        let want = bodies[i][0];
        assert!(
            dgram.iter().all(|b| *b == want),
            "gói {i} chứa dữ liệu của gói khác"
        );
    }
}

/// One association, two destinations: the relay socket is shared, the flows are not.
///
/// This is the property a table keyed by the application's source address alone would destroy — a
/// client doing DNS and QUIC from one socket would get STUN answers in its resolver.
#[tokio::test]
async fn one_association_carries_two_destinations() {
    let first = echo().await;
    let second = echo().await;
    assert_ne!(first, second, "hai origin phải khác cổng");
    let (app, relay, _control, _senders) = associated().await;

    // Interleaved on purpose: whichever order the flows are created in, both must keep working.
    app.send_to(
        &datagram_bytes(&target(first.ip()), first.port(), b"echo-first"),
        relay,
    )
    .await
    .expect("send first");
    app.send_to(
        &datagram_bytes(&target(second.ip()), second.port(), b"echo-second"),
        relay,
    )
    .await
    .expect("send second");

    let mut seen = Vec::new();
    let mut buf = vec![0u8; 4096];
    for _ in 0..2 {
        let (n, from) = tokio::time::timeout(ACROSS, app.recv_from(&mut buf))
            .await
            .expect("cả hai phản hồi phải về")
            .expect("recv");
        assert_eq!(from, relay);
        let (dst, port, payload) = {
            let (dst, port, header) = parse_datagram(&buf[..n]).expect("header");
            (dst, port, buf[header..n].to_vec())
        };
        seen.push((dst, port, payload));
    }
    let first_hit = (target(first.ip()), first.port(), b"echo-first".to_vec());
    let second_hit = (target(second.ip()), second.port(), b"echo-second".to_vec());
    assert!(
        seen.contains(&first_hit),
        "flow thứ nhất trả lời sai: {seen:?}"
    );
    assert!(
        seen.contains(&second_hit),
        "flow thứ hai trả lời sai: {seen:?}"
    );
}

/// A destination that never answers must not wedge the association.
///
/// UDP has no refusal, so a silent origin looks identical to a dead tunnel for as long as nobody
/// is watching. What must not happen is the next target the client tries going dark too.
#[tokio::test]
async fn a_silent_origin_does_not_block_the_association() {
    let dead = silent().await;
    let alive = echo().await;
    let (app, relay, _control, _senders) = associated().await;

    app.send_to(
        &datagram_bytes(&target(dead.ip()), dead.port(), b"hello?"),
        relay,
    )
    .await
    .expect("send dead");
    expect_silence(&app, Duration::from_millis(500), "origin câm").await;

    let (dst, port, back) = round_trip(&app, relay, alive, b"still here").await;
    assert_eq!(dst, target(alive.ip()));
    assert_eq!(port, alive.port());
    assert_eq!(back, b"still here", "flow sau phải còn nguyên");
}

/// Closing the control connection is the only way an application says it is done with UDP, so it
/// has to actually stop the relay.
#[tokio::test]
async fn closing_the_control_connection_stops_the_relay() {
    let origin = echo().await;
    let (app, relay, control, _senders) = associated().await;
    let (_, _, back) = round_trip(&app, relay, origin, b"once").await;
    assert_eq!(back, b"once");

    drop(control);
    // Give the dispatcher time to see the EOF. Then the relay's address belongs to nothing: a
    // still-live relay would answer, and the application could keep spraying through a tunnel it
    // already let go of.
    tokio::time::sleep(Duration::from_millis(500)).await;
    app.send_to(
        &datagram_bytes(&target(origin.ip()), origin.port(), b"twice"),
        relay,
    )
    .await
    .ok();
    expect_silence(&app, Duration::from_millis(700), "association đã đóng").await;
}
/// A datagram whose header is broken must be dropped, not dialled anyway.
///
/// The destination comes from the application and reaches the origin socket unchanged, so the one
/// thing a relay must never do is guess: a parser that ignores a truncated address or an unknown
/// ATYP ends up connecting to a *different* host than the one the client named, which is worse
/// than refusing — the application's DNS packet would go out looking like something else.
#[tokio::test]
async fn a_malformed_datagram_header_is_dropped_not_dialled() {
    let origin = echo().await;
    let (app, relay, _control, _senders) = associated().await;

    // Truncated: claims IPv4 and stops mid address.
    app.send_to(&[0, 0, 0, ATYP_IPV4, 1, 2], relay)
        .await
        .expect("send short");
    // A fragment, which the tunnel has no reassembly state for.
    let mut frag = datagram_bytes(&target(origin.ip()), origin.port(), b"x");
    frag[2] = 1;
    app.send_to(&frag, relay).await.expect("send frag");
    // An address type that does not exist.
    app.send_to(&[0, 0, 0, 99, 0, 0, 0, 0, 0, 53], relay)
        .await
        .expect("send atyp");

    expect_silence(&app, Duration::from_millis(500), "datagram header hỏng").await;

    // And the association itself has to survive them.
    let (_, _, back) = round_trip(&app, relay, origin, b"after garbage").await;
    assert_eq!(back, b"after garbage");
}

/// `parse_datagram` and `datagram_bytes` are on opposite ends of a real network here, so the
/// encoder's own round trip is worth pinning without a tunnel in between.
#[test]
fn the_header_this_test_writes_is_what_a_relay_must_read() {
    let bytes = datagram_bytes(
        &Target::Ip(Ipv4Addr::new(203, 0, 113, 7).into()),
        44321,
        b"payload",
    );
    assert_eq!(bytes[0], 0, "UDP header dùng version 0, không phải 5");
    assert_eq!(bytes[2], 0, "FRAG 0 = không phân mảnh");
    let (dst, port, used) = parse_datagram(&bytes).expect("parse");
    assert_eq!(dst, Target::Ip(Ipv4Addr::new(203, 0, 113, 7).into()));
    assert_eq!(port, 44321);
    assert_eq!(&bytes[used..], b"payload");
}

/// The tunnel half on its own: no SOCKS5 relay, no dispatcher, one stream.
///
/// Kept because it is the bisection point. When a datagram does not come back, this test says
/// whether the framing and the far side's UDP dial are fine and the relay is at fault, or the
/// tunnel itself never carried the frame.
#[tokio::test]
async fn an_udp_open_moves_datagrams_end_to_end() {
    let origin = echo().await;
    let server = server_endpoint().await;
    let senders = tunnel(server).await;

    let encoded = target(origin.ip()).encode(origin.port());
    let (tx, rx) = tokio::sync::oneshot::channel();
    senders
        .open
        .send(OpenRequest::associate(encoded, tx))
        .await
        .expect("gửi Open");
    let pending = tokio::time::timeout(ACROSS, rx)
        .await
        .expect("loop phải trả lời")
        .expect("loop còn sống");
    let handle = tokio::time::timeout(ACROSS, pending)
        .await
        .expect("peer phải quyết định")
        .expect("OpenOk")
        .expect("đích phải nhận datagram");

    let (reader, mut writer) = handle.split();
    let mut from_tunnel = DgramStream::new(reader);
    write_dgram(&mut writer, b"direct through the tunnel")
        .await
        .expect("write");
    let got = tokio::time::timeout(ACROSS, from_tunnel.next())
        .await
        .expect("origin phải trả lời")
        .expect("framing");
    assert_eq!(
        got.as_deref(),
        Some(&b"direct through the tunnel"[..]),
        "datagram phải về nguyên vẹn, không có header SOCKS5 ở tầng này"
    );
}

/// An origin that answers with the address the tunnel server spoke from.
///
/// The relay's far-side socket address is not visible to a client through the normal echo path,
/// and it is exactly what the next test needs: to forge a reply you have to know where the tunnel
/// server is listening for it.
async fn peer_reporter() -> SocketAddr {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind peer"));
    let addr = sock.local_addr().expect("addr");
    let me = Arc::clone(&sock);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((_, peer)) = me.recv_from(&mut buf).await {
            let _ = me.send_to(peer.to_string().as_bytes(), peer).await;
        }
    });
    addr
}

/// The far side's socket must answer only the host it dialled.
///
/// A connected UDP socket is what makes this true, and it is easy to write the relay with a plain
/// bound socket instead: everything still works, and the tunnel has become a reflector that
/// delivers anyone's packet into a user's application, keyed by a flow the attacker guesses.
/// Nothing in the reply path checks the source, so the check has to be the socket itself.
#[tokio::test]
async fn an_unsolicited_packet_from_another_host_is_not_relayed() {
    let origin = peer_reporter().await;
    let (app, relay, _control, _senders) = associated().await;

    // First: learn which address the server speaks from, by asking the origin.
    let (_, _, back) = round_trip(&app, relay, origin, b"who-am-i").await;
    let server_side: SocketAddr = String::from_utf8(back)
        .expect("địa chỉ server")
        .parse()
        .expect("parse");

    let stranger = UdpSocket::bind("127.0.0.1:0").await.expect("bind stranger");
    assert_ne!(stranger.local_addr().expect("other"), server_side);
    stranger
        .send_to(b"forged-from-another-host", server_side)
        .await
        .expect("send forged");

    expect_silence(&app, Duration::from_millis(700), "gói từ host khác").await;

    // And the flow survives the attempt rather than being poisoned by it.
    let (_, _, again) = round_trip(&app, relay, origin, b"who-am-i").await;
    let same: SocketAddr = String::from_utf8(again)
        .expect("addr")
        .parse()
        .expect("parse");
    assert_eq!(same, server_side, "flow phải giữ nguyên socket của nó");
}

// ---------------------------------------------------------------------------------------------
// Measurements. Ignored because they are numbers, not assertions: they take seconds, they depend
// on machine load, and a red result would mean "this build is slower today".
//
//   cargo test --release -p mirage-client --test udp -- --ignored --nocapture
//
// # Why these exist at all
//
// §8 M2 sets a voice target in milliseconds, and the UDP path rides a lane whose recovery is a
// 200 ms retransmission timeout. Those two facts cannot both be true of the same packet, so the
// claim has to be measured rather than argued: the numbers below are what says whether a lost
// record costs a call.
// ---------------------------------------------------------------------------------------------

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use bytes::Bytes;
use mirage_transport::{Link, LinkError};
use mirage_wire::Carrier;

/// One record in `nth` disappears, in both directions, once armed.
///
/// Deterministic rather than random: a measurement whose loss rate drifts between runs cannot be
/// compared with the next run, which is the only thing a recorded number is good for. The counter
/// keeps running while disarmed so a probe's early records are not automatically the lost ones.
///
/// The dropped write still reports success, as it must: the tunnel cannot know a datagram was
/// swallowed, exactly as it cannot on a real network.
struct RateLoss {
    inner: Box<dyn Link>,
    armed: Arc<AtomicBool>,
    lost: Arc<AtomicUsize>,
    nth: usize,
    sent: usize,
    recvd: usize,
}

#[async_trait::async_trait]
impl Link for RateLoss {
    fn carrier(&self) -> Carrier {
        self.inner.carrier()
    }

    async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
        self.sent += 1;
        if self.armed.load(Ordering::Relaxed) && self.sent % self.nth == 0 {
            self.lost.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        self.inner.send(record).await
    }

    async fn recv(&mut self) -> Result<Bytes, LinkError> {
        loop {
            let record = self.inner.recv().await?;
            self.recvd += 1;
            // Half a stride out of phase, so an outbound loss and an inbound loss never land on
            // the same exchange and make the measured rate look better than it is.
            let hit = (self.recvd + self.nth / 2) % self.nth == 0;
            if self.armed.load(Ordering::Relaxed) && hit {
                self.lost.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            return Ok(record);
        }
    }

    fn max_record(&self) -> usize {
        self.inner.max_record()
    }

    fn export_keying_material(&self, label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
        self.inner.export_keying_material(label, out)
    }
}

/// Everything a probe needs, with the carrier wrapped so loss can be switched on mid-run.
struct Rig {
    app: Arc<UdpSocket>,
    relay: SocketAddr,
    origin: SocketAddr,
    armed: Arc<AtomicBool>,
    lost: Arc<AtomicUsize>,
    // Both held so the association and the tunnel outlive the probes.
    _control: tokio::net::TcpStream,
    _senders: mirage_engine::LoopSenders,
}

async fn rig(one_in: usize) -> Rig {
    let origin = echo().await;
    let server = server_endpoint().await;
    let link = mirage_client::connect_quic(server, None)
        .await
        .expect("quic carrier");
    let armed = Arc::new(AtomicBool::new(false));
    let lost = Arc::new(AtomicUsize::new(0));
    let wrapped: Box<dyn Link> = Box::new(RateLoss {
        inner: link,
        armed: Arc::clone(&armed),
        lost: Arc::clone(&lost),
        nth: one_in,
        sent: 0,
        recvd: 0,
    });
    let (senders, conn) =
        mirage_client::tunnel(wrapped, mirage_client::session_id()).expect("tunnel");
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::spawn(async move { conn.run(tick).await });

    let socks = socks_listener(&senders).await;
    let mut control = tokio::net::TcpStream::connect(socks)
        .await
        .expect("connect");
    let relay = associate(&mut control).await;
    let app = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind app"));
    Rig {
        app,
        relay,
        origin,
        armed,
        lost,
        _control: control,
        _senders: senders,
    }
}

fn pct(samples: &[Duration], q: f64) -> Duration {
    if samples.is_empty() {
        return Duration::ZERO;
    }
    let at = ((samples.len() - 1) as f64 * q).round() as usize;
    samples[at.min(samples.len() - 1)]
}

/// Send `n` datagrams, time each reply, and print the distribution.
///
/// `via_relay` false sends from the same application socket straight to the origin: the tunnel is
/// supposed to be measured against what it replaces, not against zero.
async fn probe(rig: &Rig, label: &str, n: usize, gap: Duration, via_relay: bool) {
    let app = Arc::clone(&rig.app);
    let dest = if via_relay { rig.relay } else { rig.origin };
    let origin = rig.origin;

    // Anything still in the socket from a previous probe would be timed against the wrong send.
    let mut leftover = [0u8; 2048];
    while let Ok(Ok(_)) =
        tokio::time::timeout(Duration::from_millis(50), app.recv_from(&mut leftover)).await
    {}

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(u16, Instant)>();
    let reader = {
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok(len) = app.recv(&mut buf).await else {
                    return;
                };
                let body = if via_relay {
                    match parse_datagram(&buf[..len]) {
                        Ok((_, _, header)) if header < len => &buf[header..len],
                        _ => continue,
                    }
                } else {
                    &buf[..len]
                };
                if body.len() >= 2 {
                    let _ = tx.send((u16::from_be_bytes([body[0], body[1]]), Instant::now()));
                }
            }
        })
    };

    let mut sent_at = vec![None; n];
    let started = Instant::now();
    for (i, slot) in sent_at.iter_mut().enumerate() {
        let mut body = vec![0u8; 64];
        body[..2].copy_from_slice(&(i as u16).to_be_bytes());
        let packet = if via_relay {
            datagram_bytes(&target(origin.ip()), origin.port(), &body)
        } else {
            body
        };
        let _ = app.send_to(&packet, dest).await;
        *slot = Some(Instant::now());
        if !gap.is_zero() {
            tokio::time::sleep(gap).await;
        }
    }

    let mut rtts = Vec::with_capacity(n);
    let stop = Instant::now() + Duration::from_secs(10);
    while rtts.len() < n && Instant::now() < stop {
        match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
            Ok(Some((id, when))) => {
                if let Some(at) = sent_at.get(usize::from(id)).copied().flatten() {
                    rtts.push(when - at);
                }
            }
            Ok(None) => break,
            Err(_) => {}
        }
    }
    let total = started.elapsed();
    reader.abort();
    rtts.sort_unstable();

    let slow = rtts
        .iter()
        .filter(|r| **r > Duration::from_millis(150))
        .count();
    let secs = total.as_secs_f64();
    println!(
        "{label}: {}/{n} về sau {secs:.2} s ({:.0} gói/s)  p50 {:.2} ms  p90 {:.2} ms  \
         p99 {:.2} ms  max {:.2} ms  >150 ms: {slow}  records mất: {}",
        rtts.len(),
        n as f64 / total.as_secs_f64(),
        pct(&rtts, 0.50).as_secs_f64() * 1000.0,
        pct(&rtts, 0.90).as_secs_f64() * 1000.0,
        pct(&rtts, 0.99).as_secs_f64() * 1000.0,
        rtts.last().copied().unwrap_or(Duration::ZERO).as_secs_f64() * 1000.0,
        rig.lost.load(Ordering::Relaxed),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn measure_udp_round_trip_latency() {
    let rig = rig(20).await;
    let gap = Duration::from_millis(2);

    probe(&rig, "không tunnel   ", 400, gap, false).await;
    probe(&rig, "tunnel, sạch   ", 400, gap, true).await;
    rig.armed.store(true, Ordering::Relaxed);
    probe(&rig, "tunnel, mất 5% ", 400, gap, true).await;
    rig.armed.store(false, Ordering::Relaxed);
    probe(&rig, "tunnel, hết mất", 400, gap, true).await;
}

/// Rate ceiling of the relay path, which is a different limit from latency: a browser doing
/// HTTP/3 opens hundreds of short flows, and each one is a mux stream with a 256-stream budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn measure_udp_datagram_rate() {
    let rig = rig(20).await;
    probe(&rig, "burst, một dòng", 2000, Duration::ZERO, true).await;

    // Same total load, spread over several destinations: this is where per-flow framing and the
    // scheduler show up.
    let origins = [rig.origin, echo().await, echo().await];
    let mut handles = Vec::new();
    for (i, origin) in origins.into_iter().enumerate() {
        let app = Arc::clone(&rig.app);
        let relay = rig.relay;
        handles.push(tokio::spawn(async move {
            let started = Instant::now();
            for k in 0..600u16 {
                let mut body = vec![0u8; 64];
                body[..2].copy_from_slice(&k.to_be_bytes());
                let packet = datagram_bytes(&target(origin.ip()), origin.port(), &body);
                let _ = app.send_to(&packet, relay).await;
            }
            println!(
                "dòng {i}: gửi 600 gói sau {:.2} s",
                started.elapsed().as_secs_f64()
            );
        }));
    }
    for h in handles {
        h.await.expect("task");
    }
}
