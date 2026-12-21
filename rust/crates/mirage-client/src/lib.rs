//! `mirage-client` as a library: the SOCKS5 front end and carrier setup.
//!
//! Split from `main.rs` so an integration test can drive a real SOCKS5 client
//! against a real tunnel without spawning a process and parsing its stderr.
//!
//! # What the client is
//!
//! A loopback SOCKS5 proxy whose traffic goes through one MIRAGE-X session. The
//! daemon that ships this will point `sing-box` at it, so the process never
//! touches routing, DNS or firewall state — those belong to the layer that
//! already does them correctly per platform.
//!
//! # The one rule this front end exists to get right
//!
//! A SOCKS5 `CONNECT` must not be answered with `Succeeded` until the peer's
//! target has actually accepted. Doing it earlier is the classic proxy bug: the
//! application starts speaking a protocol on a connection that was never
//! established, and the failure surfaces as a mysterious mid-stream error
//! instead of a connection refused.
//!
//! # UDP
//!
//! `UDP ASSOCIATE` is served too, and it is a different shape of problem: one association
//! carries several destinations, so the front end keeps a table of flows rather than one stream
//! per control connection. See the `udp_relay` module.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use mirage_engine::runtime::{channels, Connection, LoopSenders, OpenRequest, TICK};
use mirage_engine::udp::{push_dgram, DgramStream, UDP_IDLE};
pub use mirage_engine::StopReason;
use mirage_mux::{MuxConfig, Side};
use mirage_relay::TunnelWriter as _;
use mirage_session::{Session, SessionConfig};
use mirage_socks5::{Reply, Request, Target};

pub mod failover;

/// The credential a keyed node expects.
///
/// Re-exported rather than named through `mirage_transport`, because this crate is the
/// daemon's only window onto the tunnel and a caller should be able to configure a node key
/// without depending on the transport layer that computes the proof.
pub use mirage_transport::node::NodeKey;
use mirage_transport::{attach::AttachMac, quic, tcp, tls, Link};
use mirage_wire::Carrier;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info, warn};

/// How long the peer has to decide about a stream before the client gives up.
///
/// Not the carrier's timeout: this one is about a target that is down on the far
/// side, which the tunnel itself will never notice.
pub const OPEN_DECISION_TIMEOUT: Duration = Duration::from_secs(30);

/// Read one SOCKS5 greeting and reply with the method the proxy supports.
///
/// Returns `false` when no acceptable method was offered, after sending `05 FF`.
/// The caller must then close: a client that gets silence concludes the proxy is
/// hung, which looks to the user like the network is down.
pub async fn greeting<S>(sock: &mut S) -> Result<bool>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    // VER, NMETHODS, then NMETHODS bytes of method ids.
    let mut head = [0u8; 2];
    sock.read_exact(&mut head).await.context("đọc greeting")?;
    if head[0] != mirage_socks5::VERSION {
        anyhow::bail!("SOCKS5 sai phiên bản: {}", head[0]);
    }
    let mut methods = vec![0u8; head[1] as usize];
    sock.read_exact(&mut methods).await.context("đọc methods")?;

    // Rebuilding the greeting and handing it to the parser keeps one authority
    // on what is acceptable, instead of a second "does it contain 0x00" test
    // here that could disagree with the parser's.
    let mut full = vec![head[0], head[1]];
    full.extend_from_slice(&methods);
    match mirage_socks5::parse_greeting(&full) {
        Ok((_, method)) => {
            sock.write_all(&mirage_socks5::greeting_reply(method))
                .await
                .context("gửi greeting")?;
            Ok(true)
        }
        Err(mirage_socks5::SocksError::NoAcceptableMethod) => {
            sock.write_all(&mirage_socks5::greeting_reply(
                mirage_socks5::AUTH_NO_ACCEPTABLE,
            ))
            .await
            .ok();
            Ok(false)
        }
        Err(e) => anyhow::bail!("greeting hỏng: {e}"),
    }
}

/// Read one SOCKS5 request.
///
/// Reads exactly the bytes the address type implies, so a client that sends a
/// truncated domain is a read error rather than a request for a different host.
pub async fn request<S>(sock: &mut S) -> Result<Request>
where
    S: AsyncReadExt + Unpin,
{
    // VER CMD RSV ATYP.
    let mut head = [0u8; 4];
    sock.read_exact(&mut head).await.context("đọc request")?;
    let mut full = Vec::with_capacity(64);
    full.extend_from_slice(&head);
    let extra = match head[3] {
        mirage_socks5::ATYP_IPV4 => 4,
        mirage_socks5::ATYP_IPV6 => 16,
        mirage_socks5::ATYP_DOMAIN => {
            let mut n = [0u8; 1];
            sock.read_exact(&mut n).await.context("đọc độ dài domain")?;
            full.push(n[0]);
            n[0] as usize
        }
        other => anyhow::bail!("ATYP lạ: {other}"),
    };
    let mut body = vec![0u8; extra + 2];
    sock.read_exact(&mut body).await.context("đọc địa chỉ")?;
    full.extend_from_slice(&body);
    let (req, used) = Request::parse(&full).map_err(|e| anyhow::anyhow!("request hỏng: {e}"))?;
    debug_assert_eq!(used, full.len(), "phải đọc đúng một request");
    Ok(req)
}

/// Serve one SOCKS5 connection through the tunnel.
///
/// Returns after the pump finishes, which is when both directions have closed. For a UDP
/// association it returns when the client drops the control connection.
pub async fn serve_socks(
    mut socket: tokio::net::TcpStream,
    opens: tokio::sync::mpsc::Sender<OpenRequest>,
) -> Result<()> {
    let _ = socket.set_nodelay(true);
    if !greeting(&mut socket).await? {
        return Ok(());
    }
    let req = request(&mut socket).await?;

    if req.is_udp_associate() {
        return udp_associate(&mut socket, opens).await;
    }

    if !req.is_connect() {
        // BIND is refused by name so the client knows the limitation rather than concluding
        // the network is down.
        socket
            .write_all(&mirage_socks5::reply_bytes(req.refusal()))
            .await
            .ok();
        return Ok(());
    }

    let target = req.target.encode(req.port);
    let handle = match open_stream(&opens, target, false).await {
        Ok(handle) => handle,
        Err(failure) => {
            socket
                .write_all(&mirage_socks5::reply_bytes(failure.reply()))
                .await
                .ok();
            return Ok(());
        }
    };

    socket
        .write_all(&mirage_socks5::reply_bytes(Reply::Succeeded))
        .await
        .context("gửi reply thành công")?;

    // The pump splits both the socket and the stream itself; doing half of that
    // here and half there is how the two directions end up sharing one buffer.
    let (reader, writer) = handle.split();
    mirage_engine::runtime::pump_owned(socket, reader, writer)
        .await
        .map_err(|e| anyhow::anyhow!("pump: {e}"))?;
    Ok(())
}

/// Why an open did not turn into a stream, and what to tell the client in SOCKS5 terms.
///
/// These are three different stories: the tunnel had no slot, the far side's target refused, and
/// the far side never answered. Merging the last two into "refused" is how an unreachable server
/// gets reported as a dead one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenFailure {
    Closed,
    Refused,
    Timeout,
}

impl OpenFailure {
    fn reply(self) -> Reply {
        match self {
            OpenFailure::Closed => Reply::GeneralFailure,
            OpenFailure::Refused => Reply::ConnectionRefused,
            OpenFailure::Timeout => Reply::HostUnreachable,
        }
    }
}

/// Ask the loop for a stream to `target` and wait for the far side's verdict.
///
/// `udp` chooses a datagram relay instead of a byte stream; it changes what the far side dials and
/// how this side frames the stream, which is exactly the kind of thing a positional `true` at a
/// call site should not have to remember.
///
/// The wait is for the *peer's* answer, not for the frame to be queued: the target lives on the
/// far side, and only the far side knows whether it accepted.
async fn open_stream(
    opens: &tokio::sync::mpsc::Sender<OpenRequest>,
    target: Vec<u8>,
    udp: bool,
) -> std::result::Result<mirage_engine::StreamHandle, OpenFailure> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let request = if udp {
        OpenRequest::associate(target, tx)
    } else {
        OpenRequest::connect(target, tx)
    };
    if opens.send(request).await.is_err() {
        return Err(OpenFailure::Closed);
    }
    match tokio::time::timeout(OPEN_DECISION_TIMEOUT, rx).await {
        Ok(Ok(pending)) => match pending.await {
            Ok(Some(handle)) => Ok(handle),
            // Refused, or the stream died between `Open` and `OpenOk`.
            _ => Err(OpenFailure::Refused),
        },
        // The loop dropped the reply channel: no stream exists and none will.
        Ok(Err(_)) => Err(OpenFailure::Closed),
        Err(_) => Err(OpenFailure::Timeout),
    }
}

/// Accept a `UDP ASSOCIATE`: bind the relay socket, name it to the client, start the dispatcher.
///
/// The request's own address is ignored, as RFC 1928 permits: clients send `0.0.0.0:0` there
/// because the destination is not known yet — it arrives in the header of each datagram.
async fn udp_associate(
    socket: &mut tokio::net::TcpStream,
    opens: tokio::sync::mpsc::Sender<OpenRequest>,
) -> Result<()> {
    // The relay has to be reachable on the family the client is talking to us on: a v6-only
    // client handed a `127.0.0.1` address has nowhere to send anything.
    let bind: SocketAddr = match socket.peer_addr() {
        Ok(peer) if peer.ip().is_ipv6() => "[::1]:0".parse().expect("addr"),
        _ => "127.0.0.1:0".parse().expect("addr"),
    };
    let relay = Arc::new(
        tokio::net::UdpSocket::bind(bind)
            .await
            .context("mở socket relay UDP")?,
    );
    let bound = relay.local_addr().context("đọc địa chỉ relay")?;

    socket
        .write_all(&mirage_socks5::reply_to(Reply::Succeeded, bound))
        .await
        .context("gửi reply UDP ASSOCIATE")?;
    debug!(relay = %bound, "association UDP mở");
    udp_relay(socket, relay, opens).await
}

/// One datagram flow: the application's source address and the encoded destination.
///
/// The destination is the `Open` payload itself, so "same key" and "same bytes on the wire" are
/// the same statement. A source address alone is not enough: one app socket quite legally talks
/// to a DNS server and a STUN server at once, and merging those into one stream would deliver
/// STUN responses to a resolver.
type Flow = (SocketAddr, Vec<u8>);

/// Move datagrams between the relay socket and the tunnel until the client gives up.
///
/// The control connection is read for one reason: it is the only close signal a UDP association
/// has. A client that is done drops it, and without watching, associations would pile up for the
/// life of the tunnel.
async fn udp_relay(
    control: &mut tokio::net::TcpStream,
    relay: Arc<tokio::net::UdpSocket>,
    opens: tokio::sync::mpsc::Sender<OpenRequest>,
) -> Result<()> {
    let (exited_tx, mut exited_rx) = tokio::sync::mpsc::unbounded_channel::<Flow>();
    let mut flows: HashMap<Flow, tokio::sync::mpsc::UnboundedSender<Vec<u8>>> = HashMap::new();
    let mut buf = vec![0u8; mirage_socks5::MAX_DGRAM];
    let mut probe = [0u8; 1];

    loop {
        tokio::select! {
            r = control.read(&mut probe) => match r {
                Ok(0) | Err(_) => break,
                // SOCKS5 has no further request on a UDP control connection. Anything else is a
                // client that does not mean what it asked for; the byte is not forwarded.
                Ok(n) => debug!(bytes = n, "dư dữ liệu trên control connection UDP"),
            },
            r = relay.recv_from(&mut buf) => {
                let (n, peer) = match r {
                    Ok(v) => v,
                    Err(e) => {
                        debug!(error = %e, "socket relay hỏng");
                        break;
                    }
                };
                let datagram = &buf[..n];
                let (origin, port, header) = match mirage_socks5::parse_datagram(datagram) {
                    Ok(v) => v,
                    Err(e) => {
                        debug!(peer = %peer, error = %e, "thả datagram SOCKS5 hỏng");
                        continue;
                    }
                };
                let flow: Flow = (peer, origin.encode(port));
                let payload = datagram[header..].to_vec();
                if let Some(queue) = flows.get(&flow) {
                    let _ = queue.send(payload);
                    continue;
                }
                // Opening costs a round trip to the far side, so it cannot happen inline: one
                // target that takes its full [`OPEN_DECISION_TIMEOUT`] would freeze every other
                // flow behind this loop. The queue absorbs the datagram that triggered the open,
                // and everything that arrives while it is in flight, in order.
                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                let _ = tx.send(payload);
                flows.insert(flow.clone(), tx);
                tokio::spawn(association(
                    relay.clone(),
                    opens.clone(),
                    exited_tx.clone(),
                    flow,
                    rx,
                ));
            }
            Some(flow) = exited_rx.recv() => {
                flows.remove(&flow);
            }
        }
    }
    // Dropping the queues *is* the shutdown: each task's `recv()` returns `None`, it sends `Fin`,
    // and the far side releases its socket now instead of after its own idle clock.
    debug!(flows = flows.len(), "association UDP đóng");
    flows.clear();
    Ok(())
}

/// Carry one flow's datagrams until it goes quiet, the far side closes, or the client gives up.
///
/// The queue rather than the socket, because several flows share one relay socket and only this
/// task knows the destination header its replies need.
async fn association(
    relay: Arc<tokio::net::UdpSocket>,
    opens: tokio::sync::mpsc::Sender<OpenRequest>,
    exited: tokio::sync::mpsc::UnboundedSender<Flow>,
    flow: Flow,
    mut from_client: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
) {
    let (peer, encoded) = (flow.0, flow.1.clone());
    let done = |flow: Flow| {
        // Telling the dispatcher before the `Fin` lands keeps a flow the client opens again from
        // being thought dead while its own stream is still in the table.
        let _ = exited.send(flow);
    };
    let Ok((origin, port)) = Target::decode(&encoded) else {
        done(flow);
        return;
    };
    let handle = match open_stream(&opens, encoded, true).await {
        Ok(handle) => handle,
        Err(failure) => {
            debug!(peer = %peer, ?failure, "không mở được luồng UDP");
            done(flow);
            return;
        }
    };
    let (reader, mut writer) = handle.split();
    let mut from_tunnel = DgramStream::new(reader);
    loop {
        // One deadline for both directions: silence is what "the app is done" looks like in UDP,
        // and it does not matter which way the missing traffic was going.
        let out = tokio::time::timeout(UDP_IDLE, from_client.recv());
        let back = tokio::time::timeout(UDP_IDLE, from_tunnel.next());
        tokio::select! {
            r = out => match r {
                // `Ok(None)` is the dispatcher dropping the queue: the client is gone.
                Err(_) | Ok(None) => break,
                Ok(Some(payload)) => {
                    // Cùng cái đồng hồ cho chiều ghi, đúng như comment ở vòng lặp hứa:
                    // `write_dgram` đợi credit và đợi vô hạn khi node ngừng cấp window, mà nó
                    // nằm giữa hai lượt select — treo ở đây là association không bao giờ nhả
                    // luồng và cái `fin` dưới đây không tới được node.
                    if let Err(end) = push_dgram(&mut writer, &payload).await {
                        debug!(peer = %peer, ?end, "buông association UDP");
                        break;
                    }
                }
            },
            r = back => match r {
                Err(_) => break,
                Ok(Err(e)) => {
                    debug!(peer = %peer, error = %e, "luồng datagram hỏng");
                    break;
                }
                // The far side has nothing more to send: its origin closed or it gave up.
                Ok(Ok(None)) => break,
                Ok(Ok(Some(payload))) => {
                    let framed = mirage_socks5::datagram_bytes(&origin, port, &payload);
                    if let Err(e) = relay.send_to(&framed, &peer).await {
                        debug!(peer = %peer, error = %e, "trả datagram cho app hỏng");
                        break;
                    }
                }
            },
        }
    }
    let _ = writer.fin().await;
    done(flow);
}

/// rustls client configuration for a tunnel, from the pinned DER if there is one.
///
/// One function because the two carriers must agree on what they trust: a tunnel that
/// pins on QUIC and accepts anything on TCP is a tunnel where the pin can be removed
/// by dropping UDP.
///
/// The `None` arm is the accept-any configuration and is reachable from the tunnel
/// facade only when [`TunnelConfig::trust_any_certificate`] was called: see
/// [`TunnelConfig::pin`]. The raw carrier builders take an `Option` directly, so a
/// caller that writes `None` there is saying so at the call site.
fn client_config(pin: Option<&[u8]>) -> Result<rustls::ClientConfig> {
    match pin {
        // A pin is unvalidated input by the time it gets here — a file the operator
        // pointed at, or the `cert=` of a link someone pasted. The parser only checks
        // the leading 0x30, so rustls is the first thing that can tell a certificate
        // from a picture of one, and it must say so as an error.
        Some(der) => {
            tls::client_config_pinned(rustls::pki_types::CertificateDer::from(der.to_vec()))
                .map_err(|e| anyhow::anyhow!("chứng chỉ pin: {e}"))
        }
        // Without a pin the client cannot know the server. This is the development
        // path, and it says so every time.
        None => {
            warn!("không có pin: chấp nhận mọi chứng chỉ (chỉ dùng để phát triển)");
            Ok(tls::client_config_insecure_for_tests())
        }
    }
}

/// Read a `--pin` file, or `None` when no path was given.
pub fn read_pin(path: Option<&std::path::Path>) -> Result<Option<Vec<u8>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let der = std::fs::read(path).with_context(|| format!("đọc {}", path.display()))?;
    Ok(Some(der))
}

/// Build the QUIC carrier.
pub async fn connect_quic(
    server: SocketAddr,
    pin: Option<&std::path::Path>,
) -> Result<Box<dyn Link>> {
    connect_quic_der(server, read_pin(pin)?.as_deref()).await
}

/// Build the QUIC carrier from a pinned DER already in memory.
///
/// The daemon holds the certificate as bytes it fetched with the node list, so the
/// path-taking form above is only for the command line.
pub async fn connect_quic_der(server: SocketAddr, pin: Option<&[u8]>) -> Result<Box<dyn Link>> {
    let client_cfg = client_config(pin)?;
    let ep = std::sync::Arc::new(
        quic::client_endpoint("0.0.0.0:0".parse().expect("addr"), client_cfg)
            .map_err(|e| anyhow::anyhow!("QUIC endpoint: {e}"))?,
    );
    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        ep.connect(server, "mirage-x.invalid")
            .map_err(|e| anyhow::anyhow!("connect: {e}"))?,
    )
    .await
    .context("QUIC handshake quá hạn")?
    .context("QUIC handshake hỏng")?;
    let link = quic::QuicLink::attached(conn, ep);
    Ok(Box::new(link))
}

/// Build the TLS/TCP carrier.
pub async fn connect_tcp(
    server: SocketAddr,
    pin: Option<&std::path::Path>,
) -> Result<Box<dyn Link>> {
    connect_tcp_der(server, read_pin(pin)?.as_deref()).await
}

/// Build the TLS/TCP carrier from a pinned DER already in memory.
pub async fn connect_tcp_der(server: SocketAddr, pin: Option<&[u8]>) -> Result<Box<dyn Link>> {
    let client_cfg = client_config(pin)?;
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(server)
        .await
        .with_context(|| format!("TCP tới {server}"))?;
    let _ = tcp.set_nodelay(true);
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(tls::server_name(), tcp),
    )
    .await
    .context("TLS handshake quá hạn")?
    .context("TLS handshake hỏng")?;
    Ok(Box::new(tcp::TcpLink::client(stream)))
}

/// Build the tunnel loop for one carrier, ready to spawn.
///
/// Returns the loop's sending halves alongside the configured loop, because the
/// caller must own both: the loop's task and the SOCKS5 listener outlive each
/// other in either order, and a carrier swap is requested through the senders
/// while `run` holds the loop.
///
/// Resume is enabled whenever the carrier can produce an attach key. A carrier
/// that cannot (no TLS at the end of it) still runs perfectly as a tunnel — it
/// just cannot survive its own death, and that is said in the log rather than
/// discovered at the moment it matters.
pub fn tunnel(link: Box<dyn Link>, session_id: u64) -> Result<(LoopSenders, Connection)> {
    let (_ctx, chans, senders, core) =
        channels(Side::Client, MuxConfig::default()).map_err(|e| anyhow::anyhow!("kênh: {e}"))?;
    let stream = MuxConfig::default().stream;
    let mac = match AttachMac::from_link(&*link) {
        Ok(m) => Some(Arc::new(m)),
        Err(e) => {
            warn!(error = %e, "carrier không có attach key, phiên không resume được");
            None
        }
    };
    let mut conn = Connection::new(
        link,
        Session::new(SessionConfig {
            session_id,
            ..SessionConfig::default()
        })
        .context("cấu hình phiên")?,
        core,
        chans,
        &senders,
        stream.initial_credit,
        stream.max_credit,
    );
    if let Some(mac) = mac {
        conn.enable_resume(mac);
    }
    Ok((senders, conn))
}

/// A session id for a new tunnel.
///
/// Random rather than the `0` placeholder, because a resume names the session it
/// is joining: with every client on `0` the server could not tell two tunnels
/// apart, and the first attach would win whichever loop it reached. Zero is
/// excluded so "no session chosen yet" stays distinguishable.
pub fn session_id() -> u64 {
    loop {
        let n = mirage_transport::attach::random_nonce();
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&n[..8]);
        let id = u64::from_le_bytes(bytes);
        if id != 0 {
            return id;
        }
    }
}

/// Move a running tunnel onto a different carrier.
///
/// The caller opens the standby (`connect_quic` or `connect_tcp`); this proves it
/// belongs to the session and hands it to the loop. Every stream, every window
/// and every unacknowledged record stays where it is — the loop replays the
/// backlog itself.
pub async fn swap_carrier(
    senders: &LoopSenders,
    link: Box<dyn Link>,
) -> Result<Carrier, mirage_engine::SwapError> {
    senders.swap_carrier(link).await
}

/// A development helper: connect over QUIC, falling back to TLS/TCP.
///
/// The fallback is here rather than in `main.rs` because a network that filters
/// UDP must still run the tunnel, and a support flow that says "pass `--tcp`" is
/// a support flow that will be needed on every call.
pub async fn connect_preferred(
    server: SocketAddr,
    pin: Option<&std::path::Path>,
    tcp_only: bool,
) -> Result<Box<dyn Link>> {
    if tcp_only {
        return connect_tcp(server, pin).await;
    }
    match connect_quic(server, pin).await {
        Ok(l) => Ok(l),
        Err(e) => {
            warn!(error = %e, "QUIC hỏng, chuyển sang TLS/TCP");
            connect_tcp(server, pin).await
        }
    }
}

/// Log where the tunnel ended up.
pub fn log_carrier(link: &dyn Link) {
    info!(carrier = ?link.carrier(), "đã nối carrier");
}

/// Which transport to dial, and in what order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Preference {
    /// QUIC first, TLS/TCP if that fails. What a node that says nothing means.
    #[default]
    Auto,
    /// QUIC only, so a blocked-UDP network reports "unreachable" instead of
    /// silently running on a transport the operator ruled out.
    QuicOnly,
    /// TLS/TCP only, for networks known to drop UDP.
    TcpOnly,
}

impl Preference {
    /// Carriers to try, in order.
    pub fn order(self) -> &'static [Preference] {
        match self {
            Preference::Auto => &[Preference::QuicOnly, Preference::TcpOnly],
            Preference::QuicOnly => &[Preference::QuicOnly],
            Preference::TcpOnly => &[Preference::TcpOnly],
        }
    }
}

/// One carrier a node offers: the transport to speak and the port to reach it on.
///
/// A `mirage://` node may put QUIC on 443 and TLS/TCP on 8443, so a transport
/// choice without its own port is not something the client can honour — which is why
/// a dial carries both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dial {
    pub preference: Preference,
    pub port: u16,
}

impl Dial {
    pub fn new(preference: Preference, port: u16) -> Self {
        Self { preference, port }
    }
}

/// What a tunnel dials.
#[derive(Debug, Clone)]
pub enum Destination {
    /// One address, with every allowed transport tried on it in [`Preference::order`]
    /// order. Right for a node that listens for QUIC and TLS/TCP on the same port.
    Addr {
        addr: SocketAddr,
        preference: Preference,
    },
    /// A name plus one port per carrier, resolved per carrier. Right for
    /// `mirage://node:443?tcp=8443`: reusing the QUIC address for the TCP fallback
    /// fails on exactly the networks the fallback exists for.
    Node { host: String, dials: Vec<Dial> },
}

/// A carrier attempt with a concrete address behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub preference: Preference,
    pub server: SocketAddr,
}

/// How long to wait for the node's DNS answer before treating that carrier as broken.
///
/// The tunnel has its own handshake deadline; this one covers only the resolver, which as
/// LocalSystem on a machine with a broken DNS server can otherwise stall the whole connect
/// for the system's default timeout. A connect flow that waits forever is also
/// indistinguishable from a hung client.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Addresses to dial per carrier before giving up on it.
///
/// A name with a long A record list is either a load balancer — where any entry works — or
/// a sign the record set is stale. Trying four covers v4 and v6 twice each; trying all of
/// them turns one connect into a port scan of the node's own subnet, with a handshake
/// timeout in front of each.
pub const MAX_ADDRESSES: usize = 4;

/// Resolve `host:port`, bounded by [`RESOLVE_TIMEOUT`].
///
/// An IPv6 literal arrives without brackets from a link parser, because the pinned
/// certificate and the SNI both want the bare form; `lookup_host` wants them back.
async fn resolve(host: &str, port: u16, limit: usize) -> Result<Vec<SocketAddr>, String> {
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let answer = tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host(&target)).await;
    match answer {
        Ok(Ok(addrs)) => {
            let addrs: Vec<SocketAddr> = addrs.take(limit.max(1)).collect();
            if addrs.is_empty() {
                Err(format!("{host} không có bản ghi A/AAAA nào"))
            } else {
                Ok(addrs)
            }
        }
        Ok(Err(e)) => Err(format!("không phân giải được {host}: {e}")),
        Err(_) => Err(format!("hết thời gian phân giải {host}")),
    }
}

/// Everything a tunnel needs, decided before the first packet.
#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub dest: Destination,
    /// DER of the certificate to pin. `None` means nothing was pinned, and then
    /// [`open`](Self::open) refuses to dial unless [`trust_any_certificate`](Self::trust_any_certificate)
    /// was called.
    pub pin: Option<Vec<u8>>,
    /// Accept any certificate at all. Off by default; see [`trust_any_certificate`].
    ///
    /// [`trust_any_certificate`]: Self::trust_any_certificate
    pub trust_any: bool,
    /// Where the SOCKS5 listener binds. Port 0 asks the OS, and [`Tunnel::socks_addr`]
    /// reports what was actually chosen — a daemon cannot assume 1080 is free.
    pub socks_bind: SocketAddr,
    /// How many addresses to try per carrier; see [`MAX_ADDRESSES`].
    pub max_addresses: usize,
    /// The secret to prove knowledge of, for a node that demands one.
    ///
    /// `None` means this client sends no proof, which is what a link without `key=`
    /// means. It is *not* a claim that the node accepts that: an unkeyed client against a
    /// keyed node gets its carrier closed with no answer, and that reason comes back as
    /// [`StopReason::Unauthorized`] only on the
    /// node's side.
    ///
    /// The proof is bound to the carrier's TLS exporter, so a config whose carrier cannot
    /// produce one cannot use this field — see [`Tunnel::start`], which says so in the log
    /// rather than failing the connect.
    pub node_key: Option<mirage_transport::node::NodeKey>,
}

impl TunnelConfig {
    /// Build the plan a `mirage://` link describes.
    ///
    /// One implementation, two callers: the daemon (which gets a link from the account server)
    /// and `mirage-client --link` (which gets one from an operator). The alternative — the
    /// daemon translating a link and the bench tool building a `--server` by hand — is what made
    /// it possible to bench a plan the product never ships: a node with TLS/TCP on its own port
    /// is dialled correctly by one path and wrongly by the other.
    ///
    /// A link's `key=` is already validated hex (`vpn_core::mirage` refuses anything else), so a
    /// parse failure here means the two ends of one string disagree. Worth a log and a keyless
    /// dial rather than a connect that cannot start — the same rule the daemon applies.
    pub fn from_link(link: &vpn_core::mirage::MirageLink) -> Self {
        use vpn_core::mirage::CarrierMode;

        let dials = link
            .carriers()
            .into_iter()
            .map(|(mode, port)| {
                let preference = match mode {
                    CarrierMode::Tcp => Preference::TcpOnly,
                    CarrierMode::Quic => Preference::QuicOnly,
                    CarrierMode::Auto => Preference::Auto,
                };
                Dial::new(preference, port)
            })
            .collect::<Vec<_>>();
        let cfg = Self::node(link.host.clone(), dials);
        let cfg = match &link.pinned_cert {
            Some(der) => cfg.pinned(der.clone()),
            None => cfg,
        };
        match link.node_key.as_deref() {
            Some(hex) => match hex.parse::<mirage_transport::node::NodeKey>() {
                Ok(key) => cfg.with_node_key(key),
                Err(e) => {
                    tracing::warn!(error = %e, "link có key= không đọc được, nối node không chứng minh");
                    cfg
                }
            },
            None => cfg,
        }
    }

    pub fn new(server: SocketAddr) -> Self {
        Self {
            dest: Destination::Addr {
                addr: server,
                preference: Preference::default(),
            },
            pin: None,
            trust_any: false,
            socks_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_addresses: MAX_ADDRESSES,
            node_key: None,
        }
    }

    /// Dial a node by name, with the port each carrier listens on.
    ///
    /// The order of `dials` is the order they are tried, so this is the place to say
    /// "QUIC first, and TLS/TCP on its own port if that is blocked".
    pub fn node(host: impl Into<String>, dials: impl IntoIterator<Item = Dial>) -> Self {
        Self {
            dest: Destination::Node {
                host: host.into(),
                dials: dials.into_iter().collect(),
            },
            pin: None,
            trust_any: false,
            socks_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_addresses: MAX_ADDRESSES,
            node_key: None,
        }
    }

    pub fn pinned(mut self, der: Vec<u8>) -> Self {
        self.pin = Some(der);
        self
    }

    /// Prove this key to the node before asking it for anything.
    ///
    /// Pairs with a node started with `--node-key`. The value is what a `mirage://` link's
    /// `key=` carries, already parsed: this takes the bytes rather than the text so the
    /// parser and the error messages live in one place (`vpn_core::mirage`), and a caller
    /// that built the key itself (a test, a provisioning script) does not have to
    /// round-trip it through hex.
    pub fn with_node_key(mut self, key: mirage_transport::node::NodeKey) -> Self {
        self.node_key = Some(key);
        self
    }

    /// Dial even with no certificate to pin.
    ///
    /// A tunnel with no pin has *no* authentication: rustls has nothing to check the
    /// server against, so the first machine that answers the handshake is trusted, and
    /// that machine then holds a TLS session it terminated itself — it reads everything
    /// and writes whatever it likes. That is not "a weaker pin", it is a different
    /// product.
    ///
    /// It is still the right thing on a development bench, where the certificate is
    /// regenerated on every run and nobody is being proxied. Hence a method whose name
    /// has to be typed: the `None` arm of `client_config` is reachable only through
    /// this flag, and `mirage://` links parse without a `cert=` on purpose (see
    /// `vpn_core::mirage`), so the refusal belongs here rather than in the parser.
    pub fn trust_any_certificate(mut self) -> Self {
        self.trust_any = true;
        self
    }

    /// Restrict a single-address destination to TLS/TCP.
    ///
    /// A [`Destination::Node`] already states its transports per port, and rewriting
    /// them here would dial a port the node never said it listens TCP on.
    pub fn tcp_only(mut self) -> Self {
        self.set_preference(Preference::TcpOnly);
        self
    }

    /// Restrict a single-address destination to QUIC. See [`TunnelConfig::tcp_only`].
    pub fn quic_only(mut self) -> Self {
        self.set_preference(Preference::QuicOnly);
        self
    }

    fn set_preference(&mut self, preference: Preference) {
        if let Destination::Addr { addr, .. } = &self.dest {
            let addr = *addr;
            self.dest = Destination::Addr { addr, preference };
        }
    }

    pub fn socks_bind(mut self, addr: SocketAddr) -> Self {
        self.socks_bind = addr;
        self
    }

    pub fn max_addresses(mut self, n: usize) -> Self {
        self.max_addresses = n.max(1);
        self
    }

    /// What this config is trying to reach, for a log line or an error.
    pub fn describe(&self) -> String {
        match &self.dest {
            Destination::Addr { addr, .. } => addr.to_string(),
            Destination::Node { host, dials } => {
                let ports = dials
                    .iter()
                    .map(|d| d.port.to_string())
                    .collect::<Vec<_>>()
                    .join("+");
                if host.contains(':') {
                    format!("[{host}]:{ports}")
                } else {
                    format!("{host}:{ports}")
                }
            }
        }
    }

    /// Resolve and order every attempt worth dialling, plus why anything was skipped.
    ///
    /// Does not fail: an empty list means the caller is out of options, and `skipped`
    /// says what to tell the user about it.
    pub async fn plan(&self) -> (Vec<Attempt>, Vec<String>) {
        let mut attempts = Vec::new();
        let mut skipped = Vec::new();
        match &self.dest {
            Destination::Addr { addr, preference } => {
                for step in preference.order() {
                    attempts.push(Attempt {
                        preference: *step,
                        server: *addr,
                    });
                }
            }
            Destination::Node { host, dials } => {
                for dial in dials {
                    match resolve(host, dial.port, self.max_addresses).await {
                        Ok(addrs) => attempts.extend(addrs.into_iter().flat_map(|server| {
                            dial.preference
                                .order()
                                .iter()
                                .map(move |&preference| Attempt { preference, server })
                        })),
                        Err(reason) => skipped.push(reason),
                    }
                }
            }
        }
        (attempts, skipped)
    }

    /// Dial until one carrier answers.
    ///
    /// Returns the link *and every address the plan resolved*, not only the one that
    /// worked: whoever owns the routing table must exclude all of them, or the carrier
    /// is carried by its own tunnel the moment the name re-resolves mid-session.
    ///
    /// The failure of the *last* attempt is what comes back. On a UDP-blocked network a
    /// QUIC failure is expected and would only mislead, whereas the TCP failure is the
    /// reason there is no tunnel at all.
    pub async fn open(&self) -> Result<(Box<dyn Link>, Vec<SocketAddr>)> {
        self.dial(None, &[]).await
    }

    /// Dial a carrier to replace one that died, for a session that is already running.
    ///
    /// Three differences from [`open`](Self::open), all of them because the tunnel is up:
    ///
    /// * **The other transport goes first.** A dead QUIC carrier means the network started
    ///   dropping UDP, so the standby is TLS/TCP even though QUIC is what the config prefers —
    ///   dialling the transport that just failed, on the same path, is a slower way to fail.
    /// * **Addresses the session is already reaching go last.** A name that re-resolves to the very
    ///   node whose carrier just died gives a standby no new path — but it is still worth dialling,
    ///   because the common failure is a NAT rebinding, which kills the path and not the node. So
    ///   those addresses are ordered after any fresh one instead of being dropped.
    /// * **No SOCKS listener, no session, no loop.** This returns a carrier and nothing else;
    ///   the caller hands it to the *running* loop, which keeps every stream in flight.
    pub async fn open_standby(
        &self,
        dead: Option<Carrier>,
        avoid: &[SocketAddr],
    ) -> Result<Box<dyn Link>> {
        Ok(self.dial(dead, avoid).await?.0)
    }

    /// Order a standby's attempts: away from the address that just failed, off the transport
    /// that just failed.
    ///
    /// Ordering, not filtering, and the difference is what makes this survive the common failure.
    /// An address in `avoid` is still tried, just last: a NAT rebinding or a Wi-Fi bounce kills the
    /// *path*, not the node, so the very address that just failed is the right one to reach over the
    /// other transport. Dropping it would turn a recoverable path change into "the node is down"
    /// the moment a name has two A records and the first one is the one we were using.
    ///
    /// Pure so both rules can be asserted without a network: they are the whole point of a standby,
    /// and a test that needs a live node to check them is a test that does not run in CI.
    pub(crate) fn standby_order(
        attempts: Vec<Attempt>,
        dead: Option<Carrier>,
        avoid: &[SocketAddr],
    ) -> Vec<Attempt> {
        // Stable sort, so the plan's own order still decides between two addresses of the same
        // transport: a dead UDP carrier means the path is dropping datagrams, so TLS/TCP is tried
        // first; a dead TLS/TCP carrier means the path is filtering connections, which is exactly
        // what QUIC was built for. The transport that just failed is the last resort either way.
        let first = if matches!(dead, Some(Carrier::Udp)) {
            Preference::TcpOnly
        } else {
            Preference::QuicOnly
        };
        let mut ordered = attempts;
        ordered.sort_by_key(|a| {
            let reused = avoid.iter().any(|used| used.ip() == a.server.ip());
            (u8::from(reused), u8::from(a.preference != first))
        });
        ordered
    }

    async fn dial(
        &self,
        dead: Option<Carrier>,
        avoid: &[SocketAddr],
    ) -> Result<(Box<dyn Link>, Vec<SocketAddr>)> {
        // Before resolving, before the first socket: an unpinned dial is not a slower
        // dial, it is a different security property, and a caller that reaches it by
        // forgetting `cert=` must find out here rather than after a handshake it
        // thought was authenticated.
        if self.pin.is_none() && !self.trust_any {
            return Err(anyhow::anyhow!(
                "node {} không có chứng chỉ pin — từ chối bắt tay, vì không pin là chấp nhận \
                 mọi chứng chỉ. Thêm cert=<base64 DER> vào liên kết MIRAGE-X.",
                self.describe()
            ));
        }
        let (attempts, skipped) = self.plan().await;
        // Deduplicated by address, not by socket address: a name with both carriers on
        // one host resolves to the same host twice, and the caller uses these for a
        // route exclusion, which is per host. Port-stable order is kept for the log.
        let mut resolved: Vec<SocketAddr> = Vec::new();
        for attempt in &attempts {
            if !resolved.iter().any(|a| a.ip() == attempt.server.ip()) {
                resolved.push(attempt.server);
            }
        }
        let attempts = if dead.is_none() && avoid.is_empty() {
            attempts
        } else {
            Self::standby_order(attempts, dead, avoid)
        };
        let mut last: Option<String> = None;
        for attempt in &attempts {
            let pin = self.pin.as_deref();
            let dialed = match attempt.preference {
                Preference::TcpOnly => connect_tcp_der(attempt.server, pin).await,
                // `plan` expands `Auto` into the concrete transports, so this arm is
                // the only other thing an attempt can be.
                Preference::QuicOnly | Preference::Auto => {
                    connect_quic_der(attempt.server, pin).await
                }
            };
            match dialed {
                Ok(link) => return Ok((link, resolved)),
                Err(e) => {
                    debug!(
                        carrier = ?attempt.preference,
                        server = %attempt.server,
                        error = %e,
                        "carrier này hỏng, thử cái tiếp"
                    );
                    last = Some(format!("{e:#}"));
                }
            }
        }
        let reason = match (last, skipped.into_iter().next()) {
            (Some(e), _) => e,
            (None, Some(reason)) => reason,
            (None, None) => "không có carrier nào để thử".to_string(),
        };
        Err(anyhow::anyhow!(
            "không mở được carrier MIRAGE-X tới {}: {reason}",
            self.describe()
        ))
    }
}

/// Store a `Carrier` in an `AtomicU8`, and read it back.
///
/// Two variants only, so the encoding is a cast and the round-trip is provably total — unlike a
/// `Mutex<Carrier>`, which would make the field's access pattern (read on a death, write on a
/// swap) look like contention when it is two operations per session.
fn carrier_to_u8(carrier: Carrier) -> u8 {
    match carrier {
        Carrier::Udp => 0,
        Carrier::Tcp => 1,
    }
}

fn carrier_from_u8(byte: u8) -> Carrier {
    if byte == 0 {
        Carrier::Udp
    } else {
        Carrier::Tcp
    }
}

/// A tunnel that is up: the loop task, the SOCKS5 listener, and the handles to stop
/// or re-carrier both.
///
/// Dropping this tears both tasks down (see the `Drop` impl), but a graceful stop wants
/// [`Tunnel::shutdown`]: that one *asks* the loop to stop and gives it 500 ms to flush a
/// last `Ack`, while `Drop` can only abort.
pub struct Tunnel {
    /// The plan the tunnel was started with, kept for the standby dial.
    ///
    /// The daemon cannot rebuild it: a link may arrive from the account server, a `--pin` file, or
    /// a test, and the certificate bytes are not recoverable from a live carrier. Throwing it away
    /// at the end of `start` is what made "open a replacement" impossible without a second
    /// connect flow — and a second connect flow is a new session, which is the one thing failover
    /// exists to avoid.
    cfg: Arc<TunnelConfig>,
    socks: SocketAddr,
    /// Every address the dial plan resolved, the live one included.
    addresses: Vec<SocketAddr>,
    session_id: u64,
    senders: LoopSenders,
    /// The loop's "I have no carrier" signal. See [`Tunnel::wait_for_standby`].
    health: Arc<mirage_engine::CarrierHealth>,
    /// The transport the session started on, which is also the one a standby should avoid first.
    ///
    /// Updated on every successful [`Tunnel::swap`]: after one failover the "dead" transport of the
    /// next death is the standby's, and ordering away from a stale value would dial the transport
    /// that just failed — which is the one thing a standby must not do.
    carrier: Arc<std::sync::atomic::AtomicU8>,
    loop_task: tokio::task::JoinHandle<()>,
    /// Why the loop stopped, once it has. See [`Tunnel::stop_reason`].
    stop_reason: Arc<std::sync::Mutex<Option<mirage_engine::StopReason>>>,
    /// The loop's counters, republished every tick. See [`Tunnel::stats`].
    stats: mirage_engine::StatsCell,
    accept_task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("socks", &self.socks)
            .field("session", &format_args!("{:x}", self.session_id))
            .finish_non_exhaustive()
    }
}

impl Tunnel {
    /// Bring up a tunnel: dial a carrier, start the loop, bind SOCKS5.
    ///
    /// Order matters. The carrier is dialled first because it is the part that can
    /// fail for a reason the user can act on (node down, wrong pin, UDP blocked), and
    /// a SOCKS5 port that opens just to be closed again is a port other software could
    /// have taken in between.
    ///
    /// The bind comes before either task is spawned, so a busy port fails the start
    /// before a carrier is even dialled — the daemon retries connects, and paying a QUIC
    /// handshake only to discover the SOCKS5 port is taken is a slow way to fail. The
    /// leak-free part of a failed start comes from the stop channel, not from this
    /// ordering: `senders` is dropped on the error path, and that is what ends the loop.
    pub async fn start(cfg: TunnelConfig) -> Result<Self> {
        let (link, addresses) = cfg.open().await?;
        log_carrier(link.as_ref());
        let carrier = link.carrier();
        let session_id = session_id();
        let (senders, mut conn) = tunnel(link, session_id)?;
        // Saved before `run` consumes the connection: the cell is what the standby supervisor
        // watches to learn the carrier died. Taken here rather than inside `run` because a cell
        // created after the loop started would have missed the one event worth reporting.
        let health = conn.health();
        // The proof goes out before the loop starts, so it is the first record the node
        // reads — an `Open` that arrived first would be refused without an answer, and a
        // client that retried it would never find out why. It is also the only place a
        // client's key can be stated: the loop has no other way to learn it.
        if let Some(key) = &cfg.node_key {
            if !conn.announce_node_key(key) {
                // Reachable only on a carrier with no TLS exporter, which today means a
                // test link. Not a hard error: an unkeyed node still serves this client
                // fine, and refusing the connect would turn a working configuration into
                // a broken one on the strength of a node's flag we cannot see.
                warn!(
                    session = %format!("{session_id:x}"),
                    "carrier không có attach key nên không chứng minh node key được; \
                     node đòi key sẽ đóng kết nối"
                );
            }
        }

        let listener = tokio::net::TcpListener::bind(cfg.socks_bind)
            .await
            .with_context(|| format!("bind SOCKS5 {}", cfg.socks_bind))?;
        let socks = listener
            .local_addr()
            .context("đọc địa chỉ SOCKS5 đã bind")?;

        let opens = senders.open.clone();
        // The loop's `StopReason` is otherwise unreachable: a `JoinHandle` can only
        // be awaited once, and the daemon needs to poll "is it up" instead. Recording
        // the reason in a shared cell costs one atomic and lets `stop_reason()` report
        // *why* it ended — a `Stalled` is a different story from a dropped carrier.
        let stop_reason: Arc<std::sync::Mutex<Option<mirage_engine::StopReason>>> =
            Arc::new(std::sync::Mutex::new(None));
        // Installed before `run` rather than after, so the first tick is captured: on a slow
        // path the interesting sample is the one the estimator is still settling from.
        let stats = mirage_engine::StatsCell::default();
        conn.publish_stats(stats.clone());
        let loop_task = {
            let stop_reason = Arc::clone(&stop_reason);
            let mut tick = tokio::time::interval(TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tokio::spawn(async move {
                let reason = conn.run(tick).await;
                *stop_reason.lock().expect("stop_reason") = Some(reason);
            })
        };

        let accept_task = {
            let opens = opens;
            tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((socket, peer)) => {
                            let opens = opens.clone();
                            tokio::spawn(async move {
                                if let Err(e) = serve_socks(socket, opens).await {
                                    debug!(%peer, error = %e, "kết nối SOCKS5 kết thúc");
                                }
                            });
                        }
                        Err(e) => {
                            warn!(error = %e, "accept SOCKS5 hỏng");
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
            })
        };

        info!(%socks, session = %format!("{session_id:x}"), "tunnel MIRAGE-X đã lên");
        Ok(Self {
            cfg: Arc::new(cfg),
            socks,
            addresses,
            session_id,
            senders,
            health,
            carrier: Arc::new(std::sync::atomic::AtomicU8::new(carrier_to_u8(carrier))),
            loop_task,
            stop_reason,
            stats,
            accept_task,
        })
    }

    /// Bring up a tunnel and start the standby supervisor alongside it.
    ///
    /// The shape the daemon wants, and it exists as one call because the two have to be wired in
    /// the right order: the `Arc<Tunnel>` has to exist before the supervisor can watch it, and the
    /// supervisor must only hold a [`Weak`](std::sync::Weak) of it — see
    /// [`Supervisor`](crate::failover::Supervisor) for why that is what keeps the daemon's teardown
    /// able to own the tunnel again.
    ///
    /// Returns `None` for the supervisor when the config cannot fail over, which cannot happen for
    /// a tunnel that started ([`Tunnel::start`] refuses an unpinned config, so the only false
    /// case is `trust_any` with no pin — technically dialable, deliberately not rescued). Kept as an
    /// `Option` rather than a panic so a caller testing a config does not have to reach for
    /// `unwrap`.
    pub async fn start_supervised(
        cfg: TunnelConfig,
    ) -> Result<(Arc<Self>, Option<tokio::task::JoinHandle<()>>)> {
        let supervised = crate::failover::can_fail_over(&cfg);
        let tunnel = Arc::new(Self::start(cfg).await?);
        let supervisor = supervised.then(|| crate::failover::Supervisor::new(&tunnel).spawn());
        Ok((tunnel, supervisor))
    }

    /// Every address this tunnel's plan resolved, in the order it was tried.
    ///
    /// The routing layer needs all of them, not just the one that answered: a name
    /// with two A records that re-resolves mid-session must not have its second
    /// address sent through the tunnel that is trying to reach it.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Loopback address sing-box should point its SOCKS5 outbound at.
    pub fn socks_addr(&self) -> SocketAddr {
        self.socks
    }

    /// SOCKS5 port, for the config builder.
    pub fn socks_port(&self) -> u16 {
        self.socks.port()
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Sending halves, for a caller that wants to drive the loop itself.
    pub fn senders(&self) -> &LoopSenders {
        &self.senders
    }

    /// Whether the loop is still running. A finished loop means the session is over:
    /// the carrier died with nothing left to resume it, and the owner must decide
    /// between redialling and telling the user the node is gone.
    pub fn is_up(&self) -> bool {
        !self.loop_task.is_finished()
    }

    /// Move the live session onto another carrier.
    ///
    /// Records the new transport as part of the move, so the *next* standby is ordered away from
    /// it. A swap that returned `Ok` without this would leave the tunnel believing it still runs on
    /// the transport it evacuated, and the second failover would dial that transport first.
    pub async fn swap(&self, link: Box<dyn Link>) -> Result<Carrier, mirage_engine::SwapError> {
        let next = link.carrier();
        let carrier = swap_carrier(&self.senders, link).await?;
        self.carrier
            .store(carrier_to_u8(next), std::sync::atomic::Ordering::Release);
        Ok(carrier)
    }

    /// The plan this tunnel was started with.
    ///
    /// Exposed for the supervisor and for a caller that wants to log where the node is without a
    /// second copy of the config. `Arc` because a config holds the pinned certificate and the node
    /// key, so cloning it per standby attempt would copy a secret per dial.
    pub fn config(&self) -> Arc<TunnelConfig> {
        Arc::clone(&self.cfg)
    }

    /// The transport the session is running on right now.
    pub fn carrier(&self) -> Carrier {
        carrier_from_u8(self.carrier.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Wait until the loop has no carrier and wants another one.
    ///
    /// Returns without doing anything if the tunnel ended in the meantime, so a caller can use it
    /// as the body of a `select!` and let [`Tunnel::is_finished`] decide what a `None` means. A
    /// tunnel that cannot resume — no attach key — never reports a need, because nothing could be
    /// adopted; the loop has already ended by then.
    pub async fn wait_for_standby(&self) {
        self.health.wait_for_carrier().await
    }

    /// Whether the loop is currently waiting for a carrier.
    pub fn needs_carrier(&self) -> bool {
        self.health.needs_carrier()
    }

    /// The loop's "no carrier" cell, for a supervisor that must watch it without holding the
    /// tunnel itself.
    ///
    /// Returns an `Arc` of the cell rather than a borrow because the interesting case is a watcher
    /// that outlives the call and must not keep the tunnel alive: see
    /// [`Supervisor`](crate::failover::Supervisor).
    pub fn health(&self) -> Arc<mirage_engine::CarrierHealth> {
        Arc::clone(&self.health)
    }

    /// Open a carrier to replace the current one, ordered away from what just failed.
    ///
    /// The dialing half of a failover, split out from the waiting half so a caller can decide
    /// *when* to spend it. See [`TunnelConfig::open_standby`] for the ordering rules.
    pub async fn open_standby(&self) -> Result<Box<dyn Link>> {
        self.cfg
            .open_standby(Some(self.carrier()), &self.addresses)
            .await
    }

    /// `true` once the loop has finished, for a watcher that must not poll a task.
    pub fn is_finished(&self) -> bool {
        self.loop_task.is_finished()
    }

    /// Why the loop stopped, once it has; `None` while the tunnel is up.
    ///
    /// The distinction matters to the caller. `Stalled` means the peer's record flow
    /// became unusable while every carrier still looked healthy, which is a different
    /// story to tell the user — and a different one to retry on — than a carrier that
    /// dropped.
    pub fn stop_reason(&self) -> Option<mirage_engine::StopReason> {
        self.stop_reason.lock().expect("stop_reason").clone()
    }

    /// The loop's counters, as of its last turn.
    ///
    /// `rtt_ms` is the smoothed round trip the retransmit schedule is built on, `rto_ms` the
    /// interval currently in force, and `rtt_rejected` non-zero means samples were discarded as
    /// impossible — which names the sample window rather than the algorithm. None of it crosses
    /// IPC: these are the numbers an operator reads on a real path to decide whether the
    /// estimate matches it.
    pub fn stats(&self) -> mirage_engine::LoopStats {
        self.stats.get()
    }

    /// Stop the tunnel: kill the accept loop, then the session loop.
    ///
    /// The loop is *asked* to stop and then aborted if it does not, which is the only
    /// ordering that both lets it flush a last `Ack` and guarantees the carrier socket
    /// is actually released. Asking is necessary because the loop holds sender clones
    /// of its own: dropping this `Tunnel`'s handles closes no channel the loop is
    /// watching, so a `shutdown` built on that would return while the QUIC connection
    /// stayed open. Aborting is necessary because a loop parked on a carrier that will
    /// never answer never reaches the top of a turn to notice the request — and
    /// dropping a `JoinHandle` only detaches the task, it does not stop it.
    ///
    /// No withdrawal message is sent, because none is needed: the carrier closing is
    /// what the server's own loop reads as "the peer is gone", and it removes the
    /// registry entry as it returns (`mx_server::new_session`). What the entry keeps
    /// alive until then is an id map plus an attach key, not a stream table - bounded,
    /// and keyed by a session id nobody else can name. The old build did the same
    /// thing by killing `sing-box.exe`.
    pub async fn shutdown(mut self) {
        self.accept_task.abort();
        let _ = (&mut self.accept_task).await;
        self.senders.stop();
        if tokio::time::timeout(Duration::from_millis(500), &mut self.loop_task)
            .await
            .is_err()
        {
            // The loop did not take the request: it is parked somewhere that never
            // looks at its channels, most likely a carrier write with no answer.
            // Aborting is what closes that socket.
            debug!("loop không dừng trong 500 ms, huỷ thẳng");
            self.loop_task.abort();
            let _ = (&mut self.loop_task).await;
        }
    }
}

impl Drop for Tunnel {
    /// Last-resort cleanup for an owner that never called [`Tunnel::shutdown`].
    ///
    /// The daemon keeps a `Tunnel` inside a connect flow that can be cancelled by a
    /// later command, and a cancelled flow drops it without a teardown step. Without
    /// this, the detached `accept_task` would keep the SOCKS5 port bound for the life of
    /// the process — one leaked IPv4 port per cancelled connect, and a reconnect that
    /// fails because the old tunnel still owns the number. The loop is already told to
    /// stop by `senders` going away; aborting both tasks is the part `Drop` can do
    /// synchronously.
    fn drop(&mut self) {
        self.accept_task.abort();
        self.senders.stop();
        self.loop_task.abort();
    }
}

#[cfg(test)]
mod dial {
    //! The dial plan: which transport goes with which port, and what a failure says.
    //!
    //! These are the invariants the daemon used to own, which is how two connection
    //! policies came to exist in the first place. `127.0.0.1` is used as the "name"
    //! because it resolves through the hosts file with no network and no server: the
    //! plan is about ordering, and a test that needs a live node is the wrong test.
    use super::*;

    fn quic(port: u16) -> Dial {
        Dial::new(Preference::QuicOnly, port)
    }

    fn tcp(port: u16) -> Dial {
        Dial::new(Preference::TcpOnly, port)
    }

    fn ordered(attempts: &[Attempt]) -> Vec<(Preference, u16)> {
        attempts
            .iter()
            .map(|a| (a.preference, a.server.port()))
            .collect()
    }

    #[tokio::test]
    async fn a_dead_udp_carrier_puts_tcp_first_and_the_used_address_last() {
        let a: SocketAddr = "203.0.113.5:443".parse().expect("addr");
        let b: SocketAddr = "203.0.113.9:443".parse().expect("addr");
        let attempts = vec![
            Attempt {
                preference: Preference::QuicOnly,
                server: a,
            },
            Attempt {
                preference: Preference::TcpOnly,
                server: a,
            },
            Attempt {
                preference: Preference::QuicOnly,
                server: b,
            },
            Attempt {
                preference: Preference::TcpOnly,
                server: b,
            },
        ];
        let ordered = TunnelConfig::standby_order(attempts, Some(Carrier::Udp), &[a]);
        assert_eq!(
            ordered
                .iter()
                .map(|x| (x.server, x.preference))
                .collect::<Vec<_>>(),
            vec![
                (b, Preference::TcpOnly),
                (b, Preference::QuicOnly),
                (a, Preference::TcpOnly),
                (a, Preference::QuicOnly),
            ],
            "TCP trước vì UDP vừa chết, địa chỉ chưa dùng trước địa chỉ đang dùng"
        );
    }

    #[tokio::test]
    async fn the_address_that_just_failed_is_still_tried_not_dropped() {
        // A NAT rebinding kills the path, not the node — so the address in `avoid` must survive
        // ordering. Dropping it would turn every single-node reconnect into "node down".
        let a: SocketAddr = "203.0.113.5:443".parse().expect("addr");
        let attempts = vec![Attempt {
            preference: Preference::TcpOnly,
            server: a,
        }];
        let ordered = TunnelConfig::standby_order(attempts, Some(Carrier::Udp), &[a]);
        assert_eq!(ordered.len(), 1, "phải còn đúng lượt thử cho nó");
        assert_eq!(ordered[0].server, a);
    }

    #[tokio::test]
    async fn a_dead_tcp_carrier_puts_quic_first() {
        let a: SocketAddr = "203.0.113.5:443".parse().expect("addr");
        let attempts = vec![
            Attempt {
                preference: Preference::TcpOnly,
                server: a,
            },
            Attempt {
                preference: Preference::QuicOnly,
                server: a,
            },
        ];
        let ordered = TunnelConfig::standby_order(attempts, Some(Carrier::Tcp), &[a]);
        assert_eq!(
            ordered[0].preference,
            Preference::QuicOnly,
            "TCP vừa chết thì QUIC là đường còn lại, không phải TCP lần nữa"
        );
    }

    #[tokio::test]
    async fn a_node_tries_each_carrier_on_the_port_it_named() {
        let cfg = TunnelConfig::node("127.0.0.1", [quic(443), tcp(8443)]);
        let (attempts, skipped) = cfg.plan().await;
        assert!(skipped.is_empty(), "không được bỏ carrier nào: {skipped:?}");
        assert_eq!(
            ordered(&attempts),
            vec![(Preference::QuicOnly, 443), (Preference::TcpOnly, 8443)],
            "QUIC trước, rồi TCP trên cổng riêng của nó"
        );
    }

    #[tokio::test]
    async fn one_address_is_still_offered_both_transports() {
        let addr: SocketAddr = "127.0.0.1:443".parse().expect("addr");
        let (attempts, _) = TunnelConfig::new(addr).plan().await;
        assert_eq!(
            ordered(&attempts),
            vec![(Preference::QuicOnly, 443), (Preference::TcpOnly, 443)],
            "một địa chỉ thì cả hai carrier cùng nằm trên nó"
        );
        assert!(
            attempts.iter().all(|a| a.server == addr),
            "không được bịa địa chỉ khác"
        );
    }

    #[tokio::test]
    async fn forcing_a_transport_does_not_move_a_carrier_to_another_port() {
        // `quic_only`/`tcp_only` exist for a caller that has an address and no node
        // description. Applied to a node that already named its ports, rewriting them
        // would dial TLS/TCP on 443 — a port the node never said it listens on.
        let cfg = TunnelConfig::node("127.0.0.1", [quic(443), tcp(8443)]).quic_only();
        let (attempts, _) = cfg.plan().await;
        assert_eq!(
            ordered(&attempts),
            vec![(Preference::QuicOnly, 443), (Preference::TcpOnly, 8443)],
            "node đã nêu cổng thì chính sách cổng thuộc về node"
        );
    }

    #[tokio::test]
    async fn a_carrier_that_allows_both_transports_gets_both_on_its_port() {
        let cfg = TunnelConfig::node("127.0.0.1", [Dial::new(Preference::Auto, 443)]);
        let (attempts, _) = cfg.plan().await;
        assert_eq!(
            ordered(&attempts),
            vec![(Preference::QuicOnly, 443), (Preference::TcpOnly, 443)]
        );
    }

    #[tokio::test]
    async fn a_name_that_does_not_resolve_is_a_reason_not_a_failure_of_the_caller() {
        // `.invalid` is reserved by RFC 2606 and can never be delegated, so this cannot
        // pass by accident when a network grows a DNS server.
        let cfg = TunnelConfig::node("mirage-khong-ton-tai.invalid", [quic(443)]);
        let (attempts, skipped) = cfg.plan().await;
        assert!(
            attempts.is_empty(),
            "không phân giải được thì phải không có gì để gọi"
        );
        assert_eq!(skipped.len(), 1, "một carrier bị bỏ, một lý do");
        assert!(
            skipped[0].contains("mirage-khong-ton-tai.invalid"),
            "lý do phải nêu tên node: {}",
            skipped[0]
        );
    }

    #[tokio::test]
    async fn a_failed_dial_says_which_node_was_reached_for() {
        // TCP on port 1: nothing listens, the refusal is immediate, and no handshake
        // deadline is involved — this asserts the message, not the timeout.
        let cfg = TunnelConfig::node("127.0.0.1", [tcp(1)]).trust_any_certificate();
        let err = match cfg.open().await {
            Ok(_) => panic!("port 1 loopback không nghe, phải fail"),
            Err(e) => e,
        };
        let msg = format!("{err:#}");
        assert!(msg.contains("127.0.0.1:1"), "phải nêu node: {msg}");
        assert!(
            !msg.contains("không có carrier nào để thử"),
            "có carrier mà gọi không được, khác với không có gì để gọi: {msg}"
        );
    }

    /// A `mirage://` link is allowed to parse without `cert=` (the parser's job is to say
    /// what a link means, not to policy-check it), so the dial is the last place that can
    /// refuse. Without this gate an unpinned tunnel is not "a tunnel with a weaker pin":
    /// rustls has nothing to compare against, so the first machine that finishes the
    /// handshake owns a session it terminated and reads every byte the tunnel carries.
    #[tokio::test]
    async fn a_config_without_a_pin_refuses_to_dial() {
        let cfg = TunnelConfig::node("127.0.0.1", [tcp(1)]);
        let err = match cfg.open().await {
            Ok(_) => panic!("không pin thì phải từ chối, không được nối"),
            Err(e) => e,
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("chứng chỉ pin"),
            "phải nói lý do là thiếu pin: {msg}"
        );
        assert!(
            msg.contains("127.0.0.1:1"),
            "và phải nêu node bị từ chối: {msg}"
        );
    }

    /// A pin is only checked for a leading `0x30` by the parser (`vpn_core::mirage::decode_cert`),
    /// so anything else — a fingerprint pasted into `cert=`, a file copied from the wrong
    /// column, a truncated DER — arrives here as bytes that rustls must reject. It used to
    /// `expect()` them into a panic, which in a daemon means a bad link kills the tunnel task.
    #[tokio::test]
    async fn a_pin_that_is_not_a_certificate_reports_instead_of_panicking() {
        let cfg = TunnelConfig::node("127.0.0.1", [tcp(1)]).pinned(vec![0x30, 0x82, 0x01, 0x00]);
        let err = match cfg.open().await {
            Ok(_) => panic!("chứng chỉ rác thì không được mở carrier"),
            Err(e) => e,
        };
        assert!(
            format!("{err:#}").contains("chứng chỉ pin không hợp lệ"),
            "phải nói là cert hỏng: {err:#}"
        );

        // Same for QUIC: both carriers read the pin through one function, so a pin that is
        // broken on one is broken on the other rather than half-authenticated.
        let cfg = TunnelConfig::node("127.0.0.1", [quic(1)]).pinned(vec![0x30, 0x82, 0x01, 0x00]);
        let err = match cfg.open().await {
            Ok(_) => panic!("chứng chỉ rác thì không được mở carrier"),
            Err(e) => e,
        };
        assert!(format!("{err:#}").contains("chứng chỉ pin không hợp lệ"));
    }

    #[tokio::test]
    async fn refusing_an_unpinned_dial_happens_before_any_network_work() {
        // The node name does not resolve, and a name that does not resolve takes
        // `RESOLVE_TIMEOUT` to say so. Returning in well under that is the proof that the
        // refusal comes before DNS: a daemon that retries a pinless node must not spend
        // five seconds and a resolver query per attempt.
        let cfg = TunnelConfig::node("mirage-khong-ton-tai.invalid", [quic(443)]);
        let started = std::time::Instant::now();
        let err = match cfg.open().await {
            Ok(_) => panic!("không pin thì phải từ chối, không được gọi DNS"),
            Err(e) => e,
        };
        let took = started.elapsed();
        assert!(
            took < Duration::from_secs(1),
            "mất {took:?} — nghĩa là đã phân giải/quyết định gọi đi rồi mới từ chối: {err:#}"
        );
        assert!(format!("{err:#}").contains("chứng chỉ pin"));

        // And the same config, with the flag typed in, gets all the way to the resolver —
        // the gate refuses unpinned dials, not this destination.
        let opened = cfg.trust_any_certificate().open().await;
        let Err(opened) = opened else {
            panic!("node không phân giải được thì không thể mở carrier");
        };
        let opened = format!("{opened:#}");
        assert!(
            opened.contains("mirage-khong-ton-tai.invalid"),
            "lỗi phải thuộc về phân giải: {opened}"
        );
    }

    #[tokio::test]
    async fn socks5_domain_request_preserves_length_byte() {
        let mut wire = vec![
            mirage_socks5::VERSION,
            mirage_socks5::CMD_CONNECT,
            0x00,
            mirage_socks5::ATYP_DOMAIN,
            13,
        ];
        wire.extend_from_slice(b"api.ipify.org");
        wire.extend_from_slice(&443u16.to_be_bytes());
        let mut cursor = std::io::Cursor::new(wire);
        let req = request(&mut cursor).await.expect("đọc request domain");
        assert!(req.is_connect());
        assert_eq!(req.target, mirage_socks5::Target::Domain("api.ipify.org".into()));
        assert_eq!(req.port, 443);
    }
}
