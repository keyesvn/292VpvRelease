//! Carrier adapters: the two transports a MIRAGE-X session can run on.
//!
//! # The split this crate enforces
//!
//! [`mirage_session`] knows nothing about sockets. It takes bytes and produces
//! bytes. This crate is the only place that touches the network, and it does so
//! through one trait:
//!
//! ```text
//! trait Link {
//!     fn send(&mut self, record: Bytes) -> Result<(), LinkError>;
//!     fn recv(&mut self) -> Result<Bytes, LinkError>;
//!     fn exposes_exporter(&self) -> bool;
//! }
//! ```
//!
//! Both carriers implement it, which is what allows the session tests to swap a
//! fake link for a real one without changing a line of session logic.
//!
//! # What each carrier is for
//!
//! * [`quic`] — QUIC v1 over UDP via `quinn`. Unreliable DATAGRAM frames carry
//!   the tunnel records: the tunnel does its own sequencing on top, so paying
//!   for QUIC streams would add head-of-line blocking for nothing on the voice
//!   path. QUIC also supplies congestion control, loss recovery and DPLPMTUD —
//!   the three things red team (RT-08) correctly said are too expensive to
//!   write.
//! * [`tcp`] — TLS 1.3 over TCP via `tokio-rustls`. Length-prefixed records in a
//!   byte stream. Its only job is to exist on networks where UDP is filtered.
//!
//! # Post-quantum, for free
//!
//! Both carriers use `rustls` with the `aws-lc-rs` provider, whose default key
//! exchange order starts with `X25519MLKEM768`. That was verified by running it,
//! not by reading a changelog: `crates/transport/tests/negotiation.rs` asserts
//! the group list and performs a real handshake.
//!
//! # The attach key
//!
//! A second carrier joining an established session proves it belongs by
//! presenting an HMAC from [`mirage_wire::Attach`], keyed with
//! [`attach_key_from_exporter`]. That key comes from the *first* carrier's TLS
//! exporter, so it inherits the full handshake transcript and needs no second
//! key exchange.
//!
//! # The node key
//!
//! TLS proves who the server is and nothing about who the client is, so on its
//! own a node relays for anyone who can reach the port. [`node::NodeKey`] is the
//! missing permission: a per-node secret, and an HMAC over this connection's
//! attach key as proof of knowing it. It is *not* a third handshake — no cipher,
//! no key exchange, one message, verified with the same HMAC handle the attach
//! path already uses.

pub mod attach;
pub mod node;
pub mod quic;
pub mod tcp;
pub mod tls;

/// The QUIC endpoint type handed out by [`quic::server_endpoint`].
///
/// Re-exported so a caller that must *keep* the endpoint — a supervisor closing it to simulate a
/// carrier death, an operator shutting a node down — can name it without taking a direct `quinn`
/// dependency and risking a second version of the same crate.
pub use quinn::Endpoint as QuicEndpoint;

use bytes::Bytes;

/// Why a carrier operation failed.
///
/// Kept small and free of library types on purpose: the session layer reacts to
/// these, and it must not be able to pattern-match on `quinn::ConnectionError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// The carrier's connection is closed or unusable. A new one is needed.
    Closed { reason: String },
    /// The peer closed with this application error code.
    PeerClosed { code: u32, reason: String },
    /// The carrier will not carry a record this large. The tunnel must shrink
    /// its MTU; retrying the same size will fail identically.
    TooLarge { len: usize, max: usize },
    /// Nothing arrived within the deadline. Not fatal by itself.
    Timeout,
    /// A record arrived that could not be framed. On a stream carrier this is
    /// fatal (the stream is desynchronised); on a datagram carrier it means one
    /// record was dropped.
    Malformed { reason: String },
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinkError::Closed { reason } => write!(f, "carrier đã đóng: {reason}"),
            LinkError::PeerClosed { code, reason } => {
                write!(f, "peer đóng mã {code}: {reason}")
            }
            LinkError::TooLarge { len, max } => {
                write!(f, "record {len} byte vượt carrier {max}")
            }
            LinkError::Timeout => write!(f, "hết thời gian chờ carrier"),
            LinkError::Malformed { reason } => write!(f, "record hỏng: {reason}"),
        }
    }
}

impl std::error::Error for LinkError {}

/// One carrier, viewed as a record pipe.
///
/// Implementations are the two concrete carriers below. The trait exists so the
/// session state machine and its tests never name `quinn` or `tokio_rustls`.
#[async_trait::async_trait]
pub trait Link: Send {
    /// Which carrier this is.
    fn carrier(&self) -> mirage_wire::Carrier;

    /// Send one complete tunnel record.
    ///
    /// Must not block indefinitely: the caller may be holding a voice packet.
    /// On the QUIC carrier this maps to a DATAGRAM frame, so a record either
    /// fits or [`LinkError::TooLarge`] comes back immediately.
    async fn send(&mut self, record: Bytes) -> Result<(), LinkError>;

    /// Receive one complete tunnel record.
    ///
    /// The error set here is narrower than [`LinkError`]'s whole list, and the engine branches on
    /// that difference, so an implementation must respect it:
    ///
    /// * `Closed` / `PeerClosed` — the carrier is gone; nothing more will arrive on it.
    /// * `Malformed` — the carrier's own framing check failed. Legal on a **stream** carrier
    ///   only, where it means "I no longer know where the next record begins", and the engine
    ///   treats it as fatal for exactly that reason. A **datagram** carrier supplies boundaries
    ///   itself, so it has nothing to lose and reports this only for a record it refuses to hand
    ///   up; the engine drops that one and keeps going.
    /// * `Timeout` — nothing yet, ask again. Not an error in the sense of a broken path.
    ///
    /// `TooLarge` is deliberately absent: it is a send-side refusal, and a record that arrived
    /// has already been accepted by the carrier.
    async fn recv(&mut self) -> Result<Bytes, LinkError>;

    /// Largest record this carrier will carry right now.
    ///
    /// Changes over the life of a QUIC carrier: DPLPMTUD raises the path MTU
    /// after a few round trips. A caller that caches this and never re-reads it
    /// will keep sending undersized packets forever.
    fn max_record(&self) -> usize;

    /// TLS exporter output for this carrier, if it has one.
    ///
    /// Both carriers do. It is `Option` because a test fake legitimately does
    /// not, and because a future carrier (a plain UDP relay, say) might not
    /// terminate TLS at all.
    fn export_keying_material(&self, label: &[u8], out: &mut [u8]) -> Result<(), LinkError>;

    /// The attach key for this carrier: HKDF over the connection's exporter.
    ///
    /// Both peers compute this independently on the first carrier and then keep
    /// it, because it identifies the *session* rather than the connection: the
    /// second carrier is a different TLS session with a different exporter, and
    /// the only thing that proves it belongs to the same tunnel is a MAC made
    /// with the key the first one produced.
    ///
    /// [`AttachMac::from_link`](attach::AttachMac::from_link) is the usual way
    /// to get one.
    fn attach_key(&self) -> Result<[u8; 32], LinkError> {
        let mut exporter = [0u8; 32];
        self.export_keying_material(ATTACH_EXPORTER_LABEL, &mut exporter)?;
        Ok(attach_key_from_exporter(&exporter))
    }
}

/// HKDF-Expand-SHA256, used to derive the attach key from an exporter.
///
/// Written out here rather than re-exported from a `hkdf` crate so the
/// derivation is visible in one place and its inputs cannot drift. The salt is
/// the exporter output (already uniform), so `extract` is a no-op in effect; the
/// expansion binds the key to the label.
pub fn attach_key_from_exporter(exporter: &[u8; 32]) -> [u8; 32] {
    use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};

    const INFO: &[u8] = b"mirage-attach-key-v1";
    let salt = Salt::new(HKDF_SHA256, exporter);
    let prk = salt.extract(b"");
    let okm = prk
        .expand(&[INFO], AttachKeyLen)
        .expect("32 byte HKDF expand không bao giờ vượt giới hạn");
    let mut out = [0u8; 32];
    okm.fill(&mut out).expect("độ dài khớp");
    out
}

/// Length type for the HKDF expansion above.
struct AttachKeyLen;

impl aws_lc_rs::hkdf::KeyType for AttachKeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// The exporter label both peers must use.
pub const ATTACH_EXPORTER_LABEL: &[u8] = b"EXPORTER-MIRAGE-ATTACH";

/// Largest tunnel record a session may build when it can change carriers.
///
/// # Why a ceiling at all
///
/// The retransmit ring holds *complete records*: bytes built for the carrier that
/// was current when the mux frame was issued. A record that no longer fits the
/// carrier is not slow, it is unsendable, and nothing in the session layer can
/// shrink it — re-chunking would mean re-encoding mux payloads the session does
/// not own. So the size has to be chosen once, for the worst carrier a session
/// might ever move onto, rather than per carrier.
///
/// # Why 1024
///
/// QUIC's Datagram Packetization Layer PMTU (RFC 8899) never drops below the
/// base PLPMTU of 1200 bytes, and `max_datagram_size()` has already removed the
/// packet's own header and protection from that figure. What is left after the
/// transport overheads is around 1130 bytes on the worst path measured. 1024 sits
/// under that with room for the arithmetic to be wrong about header sizes, and it
/// is a round chunk boundary for the mux.
///
/// A session pinned to one carrier, that will never resume, may ignore this and
/// use whatever the link reports.
pub const MIN_PATH_RECORD: usize = 1024;

/// ALPN protocol identifier. Both carriers agree on this so a passive observer
/// sees one application, not two.
pub const ALPN: &[u8] = b"mirage-x/1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_attach_key_is_deterministic_and_binds_the_exporter() {
        let a = attach_key_from_exporter(&[0x11u8; 32]);
        let b = attach_key_from_exporter(&[0x11u8; 32]);
        let c = attach_key_from_exporter(&[0x12u8; 32]);
        assert_eq!(a, b, "cùng exporter phải cho cùng khoá");
        assert_ne!(a, c, "khác exporter phải cho khoá khác");
        assert_ne!(a, [0u8; 32], "khoá không được là 0");
    }

    #[test]
    fn the_attach_key_never_equals_the_exporter_itself() {
        // Using the exporter directly as an HMAC key would work, but it would
        // also be the key `rustls` exposes to any other exporter caller with the
        // same label. Deriving through HKDF with a distinct info string keeps
        // this key domain-separated.
        let exporter = [0xABu8; 32];
        assert_ne!(attach_key_from_exporter(&exporter), exporter);
    }

    #[test]
    fn the_alpn_is_short_enough_for_one_byte_of_length() {
        // ALPN entries are length-prefixed with one byte.
        const { assert!(ALPN.len() < 256) };
        const { assert!(!ALPN.is_empty()) };
    }
}
