//! QUIC carrier via `quinn`.
//!
//! # Why DATAGRAM, not streams
//!
//! The tunnel already sequences its own records, so putting them on QUIC streams
//! would add a second ordering layer whose head-of-line blocking fights the
//! first: one lost record on stream 0 blocks every record behind it even though
//! the tunnel could deliver the later ones to a voice call. QUIC's unreliable
//! DATAGRAM frame keeps the two layers separate - QUIC handles congestion and
//! loss *recovery for the path*, the tunnel handles ordering and duplicates
//! *for the application*.
//!
//! # What this carrier gets for free
//!
//! Congestion control (`Cubic` by default), loss detection, PTO, and DPLPMTUD.
//! On the build used here, `max_datagram_size()` starts at 1162 bytes and grows
//! to 1414 once PMTU discovery succeeds - measured, see
//! [`mirage_wire::overhead`]. A tunnel that assumed 1400 from the start would
//! have `send_datagram` fail on the first full-size packet.
//!
//! # Why the handshake is not ours
//!
//! QUIC's handshake *is* TLS 1.3 (RFC 9001). Reimplementing it would mean
//! reimplementing the Initial key derivation, header protection, and the
//! retry/crypto-frame machinery - all audited in `quinn`, none of it a
//! differentiator. What is not in `quinn`, and is the reason this crate exists,
//! is binding a second carrier to the same tunnel session (see
//! [`mirage_wire::attach`]).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::{tls, Link, LinkError};

/// Size of the DATAGRAM buffers.
///
/// Two megabytes, and the number is not arbitrary: it has to exceed everything the
/// session can have outstanding at once, because [`QuicLink::send`] uses the synchronous
/// enqueue and a full send queue is QUIC's licence to discard the *oldest queued*
/// datagram. `the_send_queue_holds_every_record_the_ring_can_issue` pins that relation to
/// the session's own `ring_capacity`, which makes the discard path unreachable rather than
/// merely unlikely.
///
/// On the receive side the same figure only absorbs bursts: a datagram that finds the
/// receive buffer full is discarded on arrival, and that is what the mux's credit window
/// and the session's retransmit timer are for.
pub const DATAGRAM_BUFFER: usize = 2 << 20;

/// Floor for the inner MTU before PMTU discovery succeeds.
///
/// The measured minimum `quinn` reports. Clamping here means the first packets
/// after a handshake always fit, instead of failing until discovery raises the
/// path MTU.
pub const INITIAL_MTU: u16 = 1200;

fn transport(initial_mtu: u16, datagram_send_buffer: usize) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER));
    t.datagram_send_buffer_size(datagram_send_buffer);
    t.initial_mtu(initial_mtu);
    t.min_mtu(INITIAL_MTU);
    // Keep the connection alive across a NAT rebinding longer than a typical
    // UDP timeout; a tunnel that dies every 30 s of silence is worse than one
    // that sends a keepalive.
    t.keep_alive_interval(Some(Duration::from_secs(15)));
    t.max_idle_timeout(Some(
        Duration::from_secs(60).try_into().expect("timeout hợp lệ"),
    ));
    t
}

/// Build a server endpoint on `bind`.
pub fn server_endpoint(
    bind: std::net::SocketAddr,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Endpoint, LinkError> {
    let tls = tls::server_config(cert_chain, key);
    let quic = QuicServerConfig::try_from(tls).map_err(|e| LinkError::Closed {
        reason: format!("cấu hình QUIC server: {e}"),
    })?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
    cfg.transport_config(Arc::new(transport(INITIAL_MTU, DATAGRAM_BUFFER)));
    Endpoint::server(cfg, bind).map_err(|e| LinkError::Closed {
        reason: format!("bind {bind}: {e}"),
    })
}

/// Build a client endpoint.
pub fn client_endpoint(
    bind: std::net::SocketAddr,
    client_cfg: rustls::ClientConfig,
) -> Result<Endpoint, LinkError> {
    client_endpoint_with_send_queue(bind, client_cfg, DATAGRAM_BUFFER)
}

/// Build a client endpoint with a bounded DATAGRAM send queue.
///
/// The send queue is the buffer worth naming: when it fills, [`Link::send`] parks the
/// producer, so its size bounds how far ahead of the path a bulk stream may run, i.e.
/// the extra latency the tunnel accepts while saturating. The tunnel uses the default.
/// A test uses a small one, because on loopback with a megabyte of queue the pressure
/// never builds up enough to tell waiting apart from dropping.
pub fn client_endpoint_with_send_queue(
    bind: std::net::SocketAddr,
    client_cfg: rustls::ClientConfig,
    datagram_send_buffer: usize,
) -> Result<Endpoint, LinkError> {
    let quic = QuicClientConfig::try_from(client_cfg).map_err(|e| LinkError::Closed {
        reason: format!("cấu hình QUIC client: {e}"),
    })?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic));
    cfg.transport_config(Arc::new(transport(INITIAL_MTU, datagram_send_buffer)));

    let mut ep = Endpoint::client(bind).map_err(|e| LinkError::Closed {
        reason: format!("bind {bind}: {e}"),
    })?;
    ep.set_default_client_config(cfg);
    Ok(ep)
}

/// A live QUIC carrier.
pub struct QuicLink {
    conn: Connection,
    /// WORKAROUND for the DATAGRAM frame header not being subtracted by
    /// `max_datagram_size()` on the version used here: the returned figure is
    /// for the whole datagram, so a record at exactly that size fails. 64 bytes
    /// of headroom covers the frame header plus one packet-number byte and is
    /// pinned by a test.
    headroom: usize,
    /// The endpoint running this connection's driver task, when this carrier is
    /// the only thing that keeps it alive.
    ///
    /// quinn's `Endpoint` holds an `EndpointDriver`, and dropping it sets
    /// `driver_lost` and tears down **every** connection the endpoint made. A
    /// helper that connects and returns only a link therefore kills its own
    /// tunnel a few packets later with `LocallyClosed` - which presents as data
    /// stopping mid-stream and looks exactly like lost records, but is not.
    /// Holding the endpoint here makes that impossible to write by accident.
    _endpoint: Option<Arc<Endpoint>>,
}

const DATAGRAM_HEADROOM: usize = 64;

impl QuicLink {
    /// Carrier for a connection whose endpoint is kept alive by the caller, e.g.
    /// a server whose accept loop owns it for as long as it serves.
    pub fn new(conn: Connection) -> Self {
        Self {
            conn,
            headroom: DATAGRAM_HEADROOM,
            _endpoint: None,
        }
    }

    /// Carrier that owns the endpoint, for callers that would otherwise drop it
    /// as soon as the handshake returned.
    pub fn attached(conn: Connection, endpoint: Arc<Endpoint>) -> Self {
        Self {
            conn,
            headroom: DATAGRAM_HEADROOM,
            _endpoint: Some(endpoint),
        }
    }

    /// Largest record that will actually be accepted.
    ///
    /// Measured behaviour: `max_datagram_size()` reports the datagram budget,
    /// not the payload budget, so a record of exactly that size is rejected.
    /// The difference is the DATAGRAM frame header plus header protection.
    pub fn record_budget(&self) -> usize {
        match self.conn.max_datagram_size() {
            Some(max) => max.saturating_sub(self.headroom),
            // No DATAGRAM support negotiated. The tunnel cannot run on this
            // carrier; reporting 0 makes the session refuse rather than
            // sending into the void.
            None => 0,
        }
    }
}

#[async_trait::async_trait]
impl Link for QuicLink {
    fn carrier(&self) -> mirage_wire::Carrier {
        mirage_wire::Carrier::Udp
    }

    async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
        let max = self.record_budget();
        if max == 0 {
            return Err(LinkError::Closed {
                reason: "peer không thương lượng DATAGRAM".into(),
            });
        }
        let len = record.len();
        if len > max {
            return Err(LinkError::TooLarge { len, max });
        }
        // The cheap synchronous enqueue, deliberately, paired with the size of
        // `DATAGRAM_BUFFER` below.
        //
        // `send_datagram_wait` would park this task until the send queue had room. That is
        // the textbook-safe answer and it measured 45 us per record: the queue is drained by
        // the connection's own worker, so every send becomes a task handoff, and the loop
        // turned 18 MB/s while the same carrier pushed 63 MB/s in a straight-line test.
        // `send_datagram` instead makes room by discarding the *oldest queued* datagram,
        // which is only acceptable because this tunnel cannot queue more than the session's
        // send ring can hold - see `the_send_queue_holds_every_record_the_ring_can_issue`.
        // A queued record is by definition an unacknowledged one, and the ring bounds those
        // at `ring_capacity` records, so the queue cannot fill and the drop path is
        // unreachable by construction rather than by hope.
        self.conn.send_datagram(record).map_err(|e| match e {
            quinn::SendDatagramError::TooLarge => LinkError::TooLarge { len, max },
            other => LinkError::Closed {
                reason: format!("send_datagram: {other}"),
            },
        })
    }

    async fn recv(&mut self) -> Result<Bytes, LinkError> {
        match self.conn.read_datagram().await {
            Ok(b) => Ok(b),
            Err(e) => Err(LinkError::Closed {
                reason: format!("read_datagram: {e}"),
            }),
        }
    }

    fn max_record(&self) -> usize {
        self.record_budget()
    }

    fn export_keying_material(&self, label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
        self.conn
            .export_keying_material(out, label, b"")
            .map_err(|_| LinkError::Closed {
                reason: "exporter: quinn từ chối (handshake chưa xong?)".into(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_initial_mtu_is_the_rfc9000_minimum() {
        // 1200 is what every QUIC stack must accept. Starting lower wastes the
        // first round trips; starting higher makes the ClientHello fail on a
        // path that cannot carry it.
        const { assert!(INITIAL_MTU == 1200) };
    }

    #[test]
    fn the_datagram_buffer_holds_many_records() {
        // A one-record buffer would drop bursts and the tunnel would read it as
        // network loss it cannot distinguish from the real thing.
        const { assert!(DATAGRAM_BUFFER / 1414 > 100) };
    }

    #[test]
    fn headroom_is_large_enough_for_the_frame_header_and_is_not_generous() {
        // 64 bytes covers the DATAGRAM frame type + length varint, one or two
        // packet-number bytes, and header protection. More than that would waste
        // payload on every packet; less would reintroduce the "record fits but
        // send fails" bug this constant exists to fix.
        const { assert!(DATAGRAM_HEADROOM >= 16 && DATAGRAM_HEADROOM <= 96) };
    }

    #[test]
    fn the_transport_config_is_the_one_the_handshake_needs() {
        // Fields are not readable on `TransportConfig`, so this can only assert that the
        // shipped durations are in range: a panic here is a `max_idle_timeout` that QUIC
        // would reject at handshake time.
        let _ = Arc::new(transport(INITIAL_MTU, DATAGRAM_BUFFER));
    }
}
