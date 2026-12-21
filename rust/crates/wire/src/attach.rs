//! Carrier attach: how a second carrier proves it belongs to an existing
//! session.
//!
//! # Why this exists at all
//!
//! A switch from QUIC/UDP to TLS/TCP is a *new TLS connection*. TLS proves who
//! the server is and that nobody tampered with the connection, but it says
//! nothing about which tunnel session this connection wants to join. Without an
//! attach message, the server would have to treat it as a fresh session, which
//! is exactly the "we lost everything" outcome the whole design exists to avoid.
//!
//! # Why there is no second handshake
//!
//! It is tempting to run a full Noise IK handshake per carrier. That would mean
//! a second key schedule, a second nonce space and a second set of failure
//! modes — all of it written by hand, all of it unaudited. Instead the two
//! carriers share a 32-byte **attach key** that is derived once from the first
//! carrier's TLS exporter (RFC 8446 §7.5), through
//!
//! ```text
//! attach_key = HKDF-Expand-SHA256(
//!     tls_exporter("EXPORTER-MIRAGE-ATTACH", 32),
//!     "mirage-attach-key-v1", 32)
//! ```
//!
//! The exporter is already bound to the full TLS transcript of the first
//! connection, so the key is as strong as that connection and needs no new KEX.
//! The second carrier then proves possession with an HMAC over an
//! attach message, which is verified inside its own TLS session — so the tag is
//! protected in transit as well as being unforgeable.
//!
//! The exporter is *also* mixed into the first carrier's epoch-0 keys, which is
//! what stops a session from being lifted onto a connection the peer did not
//! authenticate (cross-protocol triage).
//!
//! # Message layout
//!
//! ```text
//! offset  size  field
//!      0     1  version
//!      1     1  kind         1 = request, 2 = response
//!      2     1  carrier      0 = udp, 1 = tcp
//!      3     1  reserved     must be 0, rejected otherwise
//!      4     4  attach_seq   LE, strictly increasing per session
//!      8     2  epoch        LE, the epoch the sender is currently using
//!     10     8  last_rx_seq  LE, highest sequence the sender has received
//!     18     4  recv_window  LE, how many records below last_rx_seq are still accepted
//!     22    16  nonce
//!     38    32  tag          HMAC-SHA256(attach_key, bytes[0..38])
//! ```
//!
//! 70 bytes, which fits in one datagram and does not need fragmentation.

use std::fmt;

pub const ATTACH_LEN: usize = 70;
pub const TAG_LEN: usize = 32;
pub const NONCE_LEN: usize = 16;
const SIGNED_LEN: usize = ATTACH_LEN - TAG_LEN;

pub const VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachKind {
    Request = 1,
    Response = 2,
}

impl AttachKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(AttachKind::Request),
            2 => Some(AttachKind::Response),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachCarrier {
    Udp = 0,
    Tcp = 1,
}

impl AttachCarrier {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(AttachCarrier::Udp),
            1 => Some(AttachCarrier::Tcp),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachError {
    TooShort(usize),
    BadVersion(u8),
    BadKind(u8),
    BadCarrier(u8),
    NonZeroReserved(u8),
    ZeroWindow,
    WindowTooLarge(u32),
    BadTag,
    NonceMismatch,
    StaleAttachSequence { highest: u32, got: u32 },
    SequenceRegressed { highest: u64, got: u64 },
}

impl fmt::Display for AttachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttachError::TooShort(n) => write!(f, "attach quá ngắn: {n} byte"),
            AttachError::BadVersion(v) => write!(f, "attach version không hỗ trợ: {v}"),
            AttachError::BadKind(k) => write!(f, "attach kind không hợp lệ: {k}"),
            AttachError::BadCarrier(c) => write!(f, "attach carrier không hợp lệ: {c}"),
            AttachError::NonZeroReserved(r) => write!(f, "byte reserved phải là 0, nhận {r}"),
            AttachError::ZeroWindow => write!(f, "recv_window phải > 0"),
            AttachError::WindowTooLarge(n) => write!(f, "recv_window quá lớn: {n}"),
            AttachError::BadTag => write!(f, "attach tag không hợp lệ"),
            AttachError::NonceMismatch => write!(f, "nonce trả về không khớp"),
            AttachError::StaleAttachSequence { highest, got } => {
                write!(f, "attach_seq không tăng: cao nhất {highest}, nhận {got}")
            }
            AttachError::SequenceRegressed { highest, got } => {
                write!(f, "last_rx_seq lùi: cao nhất {highest}, nhận {got}")
            }
        }
    }
}

impl std::error::Error for AttachError {}

/// Upper bound on `recv_window`. The receiver's replay window is sized by
/// config; advertising more than this would tell the sender it may replay into
/// a region the receiver cannot deduplicate, which would deliver duplicates.
pub const MAX_RECV_WINDOW: u32 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attach {
    pub kind: AttachKind,
    pub carrier: AttachCarrier,
    pub attach_seq: u32,
    pub epoch: u16,
    pub last_rx_seq: u64,
    pub recv_window: u32,
    pub nonce: [u8; NONCE_LEN],
}

impl Attach {
    /// A request to join a session that already exists, on a second carrier.
    ///
    /// `last_rx_seq` and `recv_window` are arguments rather than defaults because
    /// both are claims about this side's state, and a wrong claim costs data: say
    /// the window is bigger than the replay filter really is and the peer replays
    /// into a region where duplicates are no longer recognisable, so duplicates are
    /// delivered to the application. `Session::replay_window` is where the honest
    /// number lives, and `Connection::attach_position` is the pair this wants.
    pub fn request(
        carrier: AttachCarrier,
        attach_seq: u32,
        epoch: u16,
        last_rx_seq: u64,
        recv_window: u32,
    ) -> Self {
        Self {
            kind: AttachKind::Request,
            carrier,
            attach_seq,
            epoch,
            last_rx_seq,
            recv_window: recv_window.clamp(1, MAX_RECV_WINDOW),
            nonce: [0u8; NONCE_LEN],
        }
    }

    /// Bytes that the tag covers.
    pub fn signed_bytes(&self) -> [u8; SIGNED_LEN] {
        let mut out = [0u8; SIGNED_LEN];
        out[0] = VERSION;
        out[1] = self.kind as u8;
        out[2] = self.carrier.as_u8();
        out[3] = 0;
        out[4..8].copy_from_slice(&self.attach_seq.to_le_bytes());
        out[8..10].copy_from_slice(&self.epoch.to_le_bytes());
        out[10..18].copy_from_slice(&self.last_rx_seq.to_le_bytes());
        out[18..22].copy_from_slice(&self.recv_window.to_le_bytes());
        out[22..38].copy_from_slice(&self.nonce);
        out
    }

    /// Encode with an already-computed tag.
    pub fn encode_with_tag(&self, tag: &[u8; TAG_LEN]) -> [u8; ATTACH_LEN] {
        let mut out = [0u8; ATTACH_LEN];
        out[..SIGNED_LEN].copy_from_slice(&self.signed_bytes());
        out[SIGNED_LEN..].copy_from_slice(tag);
        out
    }

    /// Decode without verifying. The caller *must* call [`Attach::verify`] before acting
    /// on the result; splitting the two makes it obvious that verification is a
    /// separate step and cannot be forgotten inside a constructor.
    pub fn decode(buf: &[u8]) -> Result<(Self, [u8; TAG_LEN]), AttachError> {
        if buf.len() != ATTACH_LEN {
            return Err(AttachError::TooShort(buf.len()));
        }
        if buf[0] != VERSION {
            return Err(AttachError::BadVersion(buf[0]));
        }
        let kind = AttachKind::from_u8(buf[1]).ok_or(AttachError::BadKind(buf[1]))?;
        let carrier = AttachCarrier::from_u8(buf[2]).ok_or(AttachError::BadCarrier(buf[2]))?;
        if buf[3] != 0 {
            return Err(AttachError::NonZeroReserved(buf[3]));
        }
        let attach_seq = u32::from_le_bytes(buf[4..8].try_into().expect("4 byte slice"));
        let epoch = u16::from_le_bytes([buf[8], buf[9]]);
        let last_rx_seq = u64::from_le_bytes(buf[10..18].try_into().expect("8 byte slice"));
        let recv_window = u32::from_le_bytes(buf[18..22].try_into().expect("4 byte slice"));
        if recv_window == 0 {
            return Err(AttachError::ZeroWindow);
        }
        if recv_window > MAX_RECV_WINDOW {
            return Err(AttachError::WindowTooLarge(recv_window));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&buf[22..38]);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&buf[SIGNED_LEN..]);

        Ok((
            Self {
                kind,
                carrier,
                attach_seq,
                epoch,
                last_rx_seq,
                recv_window,
                nonce,
            },
            tag,
        ))
    }

    /// Verify the tag through the supplied MAC.
    ///
    /// `mac` is a trait rather than a dependency so that this crate stays free
    /// of crypto code and so tests can inject a fake. The trait's contract
    /// requires constant-time comparison — see [`Mac`].
    pub fn verify<M: Mac>(&self, tag: &[u8; TAG_LEN], mac: &M) -> Result<(), AttachError> {
        let signed = self.signed_bytes();
        if mac.verify(&signed, tag) {
            Ok(())
        } else {
            Err(AttachError::BadTag)
        }
    }

    /// Construct a response that echoes the request's nonce.
    ///
    /// The nonce echo is what stops an attacker from injecting a forged
    /// response: the client only accepts a response whose nonce it chose.
    pub fn response_to(request: &Attach, last_rx_seq: u64, recv_window: u32) -> Self {
        Self {
            kind: AttachKind::Response,
            carrier: request.carrier,
            attach_seq: request.attach_seq,
            epoch: request.epoch,
            last_rx_seq,
            recv_window,
            nonce: request.nonce,
        }
    }
}

/// Message authentication code.
///
/// # Contract
///
/// Implementations **must** compare the tag in constant time. A `==` on byte
/// slices short-circuits on the first mismatch, which leaks how many leading
/// bytes were correct; over many attempts that is enough to forge a tag. Use
/// `subtle::ConstantTimeEq` or the constant-time comparator of the crypto
/// library.
pub trait Mac {
    fn verify(&self, message: &[u8], tag: &[u8; TAG_LEN]) -> bool;
}

/// Session-level attach bookkeeping: the monotonicity rules the peer cannot
/// talk its way out of.
#[derive(Debug, Clone)]
pub struct AttachGuard {
    highest_attach_seq: Option<u32>,
    highest_rx_seq: Option<u64>,
    /// The nonce of the request currently in flight, if any.
    pending_nonce: Option<[u8; NONCE_LEN]>,
}

impl AttachGuard {
    pub fn new() -> Self {
        Self {
            highest_attach_seq: None,
            highest_rx_seq: None,
            pending_nonce: None,
        }
    }

    /// Record a verified request and return the values needed to answer it.
    ///
    /// A replayed request is rejected, not re-answered: answering a replay would
    /// let an observer who captured one attach packet keep a session alive (or
    /// tear it down) for as long as they can replay it.
    pub fn accept_request(&mut self, req: &Attach) -> Result<(), AttachError> {
        if req.kind != AttachKind::Request {
            return Err(AttachError::BadKind(req.kind as u8));
        }
        if let Some(highest) = self.highest_attach_seq {
            if req.attach_seq <= highest {
                return Err(AttachError::StaleAttachSequence {
                    highest,
                    got: req.attach_seq,
                });
            }
        }
        self.highest_attach_seq = Some(req.attach_seq);
        self.pending_nonce = Some(req.nonce);
        Ok(())
    }

    /// Note the highest sequence the peer reported before the switch, so the
    /// resume point cannot move backwards.
    pub fn note_peer_seq(&mut self, last_rx_seq: u64) -> Result<(), AttachError> {
        if let Some(highest) = self.highest_rx_seq {
            if last_rx_seq < highest {
                return Err(AttachError::SequenceRegressed {
                    highest,
                    got: last_rx_seq,
                });
            }
        }
        self.highest_rx_seq = Some(last_rx_seq);
        Ok(())
    }

    /// Validate a response against the nonce this side generated.
    pub fn accept_response(&mut self, resp: &Attach) -> Result<(), AttachError> {
        if resp.kind != AttachKind::Response {
            return Err(AttachError::BadKind(resp.kind as u8));
        }
        match self.pending_nonce.take() {
            Some(nonce) if nonce == resp.nonce => Ok(()),
            _ => Err(AttachError::NonceMismatch),
        }
    }

    pub fn highest_attach_seq(&self) -> Option<u32> {
        self.highest_attach_seq
    }

    pub fn pending(&self) -> bool {
        self.pending_nonce.is_some()
    }
}

impl Default for AttachGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test MAC: tag is the signed bytes XOR 0x5A. Not a real MAC; the point of
    /// the trait is that the wire format is exercised without pulling crypto in.
    struct FakeMac;

    impl Mac for FakeMac {
        fn verify(&self, message: &[u8], tag: &[u8; TAG_LEN]) -> bool {
            let expected = fake_tag(message);
            // Constant time on purpose, mirroring the real contract.
            let mut diff = 0u8;
            for (a, b) in expected.iter().zip(tag.iter()) {
                diff |= a ^ b;
            }
            diff == 0
        }
    }

    fn fake_tag(message: &[u8]) -> [u8; TAG_LEN] {
        // Deliberately depends on *every* byte (an FNV-1a over the message), so
        // a field that the real MAC would not cover shows up as a test failure
        // instead of being masked by a weak test double.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in message {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let mut out = [0u8; TAG_LEN];
        for (i, slot) in out.iter_mut().enumerate() {
            h ^= (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            h = h.wrapping_mul(0x0100_0000_01b3);
            *slot = (h >> 32) as u8;
        }
        out
    }

    fn signed(req: &Attach) -> [u8; ATTACH_LEN] {
        req.encode_with_tag(&fake_tag(&req.signed_bytes()))
    }

    #[test]
    fn the_message_is_70_bytes_and_roundtrips() {
        assert_eq!(ATTACH_LEN, 70);
        let mut req = Attach::request(AttachCarrier::Tcp, 7, 3, 0, MAX_RECV_WINDOW);
        req.last_rx_seq = 12_345;
        req.nonce = [9u8; NONCE_LEN];
        let wire = signed(&req);

        let (back, tag) = Attach::decode(&wire).expect("decode");
        assert_eq!(back, req);
        back.verify(&tag, &FakeMac).expect("tag phải đúng");
    }

    #[test]
    fn a_tampered_byte_fails_verification() {
        // Every byte in the signed region, not just the obvious ones: a field
        // that is not covered by the tag is a field an attacker can rewrite.
        let req = Attach::request(AttachCarrier::Udp, 1, 0, 0, MAX_RECV_WINDOW);
        let wire = signed(&req);
        for i in 0..SIGNED_LEN {
            let mut bad = wire;
            bad[i] ^= 0x01;
            let (parsed, tag) = match Attach::decode(&bad) {
                // Some single-bit flips make the message structurally invalid
                // (e.g. carrier byte). That is also a rejection, so it counts.
                Err(_) => continue,
                Ok(v) => v,
            };
            assert!(
                parsed.verify(&tag, &FakeMac).is_err(),
                "byte {i} không nằm trong phần được ký"
            );
        }
    }

    #[test]
    fn a_response_echoing_the_wrong_nonce_is_rejected() {
        // Without this, anyone who can write to the second carrier can answer
        // an attach request and hijack the session.
        let mut guard = AttachGuard::new();
        let mut req = Attach::request(AttachCarrier::Tcp, 1, 0, 0, MAX_RECV_WINDOW);
        req.nonce = [1u8; NONCE_LEN];
        guard.accept_request(&req).expect("accept");

        let mut forged = Attach::response_to(&req, 0, MAX_RECV_WINDOW);
        forged.nonce = [2u8; NONCE_LEN];
        assert_eq!(
            guard.accept_response(&forged),
            Err(AttachError::NonceMismatch)
        );
        // The pending nonce is consumed by the failed attempt, so a second
        // guess needs a new request.
        assert!(!guard.pending());
    }

    #[test]
    fn a_correct_response_is_accepted_once() {
        let mut guard = AttachGuard::new();
        let mut req = Attach::request(AttachCarrier::Tcp, 1, 0, 0, MAX_RECV_WINDOW);
        req.nonce = [3u8; NONCE_LEN];
        guard.accept_request(&req).expect("accept");
        let resp = Attach::response_to(&req, 100, 256);
        guard.accept_response(&resp).expect("response");
        assert!(!guard.pending());
        // Replaying the same response must not work.
        assert!(guard.accept_response(&resp).is_err());
    }

    #[test]
    fn a_replayed_attach_request_is_rejected() {
        // The attach sequence exists so that a captured attach packet cannot be
        // replayed to move the session back onto a path the attacker controls.
        let mut guard = AttachGuard::new();
        let req = Attach::request(AttachCarrier::Udp, 5, 1, 0, MAX_RECV_WINDOW);
        guard.accept_request(&req).expect("first");
        assert_eq!(
            guard.accept_request(&req),
            Err(AttachError::StaleAttachSequence { highest: 5, got: 5 })
        );
        let mut newer = req;
        newer.attach_seq = 6;
        guard
            .accept_request(&newer)
            .expect("newer phải được chấp nhận");
        assert_eq!(guard.highest_attach_seq(), Some(6));
    }

    #[test]
    fn a_sequence_regression_is_rejected() {
        // A peer that claims to have received less than it already told us is
        // either confused or trying to make us re-deliver records we already
        // retired, which would put duplicates on the wire.
        let mut guard = AttachGuard::new();
        guard.note_peer_seq(500).expect("first");
        assert_eq!(
            guard.note_peer_seq(499),
            Err(AttachError::SequenceRegressed {
                highest: 500,
                got: 499
            })
        );
        guard.note_peer_seq(500).expect("equal is fine");
        guard.note_peer_seq(900).expect("forward is fine");
    }

    #[test]
    fn a_response_is_not_accepted_as_a_request() {
        let mut guard = AttachGuard::new();
        let resp = Attach {
            kind: AttachKind::Response,
            ..Attach::request(AttachCarrier::Udp, 1, 0, 0, MAX_RECV_WINDOW)
        };
        assert_eq!(
            guard.accept_request(&resp),
            Err(AttachError::BadKind(AttachKind::Response as u8))
        );
    }

    #[test]
    fn a_window_of_zero_or_absurd_size_is_rejected_at_parse_time() {
        let req = Attach::request(AttachCarrier::Udp, 1, 0, 0, MAX_RECV_WINDOW);
        let wire = signed(&req);

        let mut zero = wire;
        zero[18..22].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(Attach::decode(&zero), Err(AttachError::ZeroWindow));

        let mut huge = wire;
        huge[18..22].copy_from_slice(&(MAX_RECV_WINDOW + 1).to_le_bytes());
        assert_eq!(
            Attach::decode(&huge),
            Err(AttachError::WindowTooLarge(MAX_RECV_WINDOW + 1))
        );
    }

    #[test]
    fn the_reserved_byte_must_be_zero() {
        // Reserved means "must be zero on send, reject on receive". A field that
        // is ignored on receive is a field that can be used to signal something
        // later without a version bump, and two implementations will disagree.
        let req = Attach::request(AttachCarrier::Udp, 1, 0, 0, MAX_RECV_WINDOW);
        let mut wire = signed(&req);
        wire[3] = 0x80;
        assert_eq!(
            Attach::decode(&wire),
            Err(AttachError::NonZeroReserved(0x80))
        );
    }

    #[test]
    fn wrong_length_and_bad_enums_are_refused() {
        let req = Attach::request(AttachCarrier::Udp, 1, 0, 0, MAX_RECV_WINDOW);
        let wire = signed(&req);
        assert_eq!(
            Attach::decode(&wire[..ATTACH_LEN - 1]),
            Err(AttachError::TooShort(ATTACH_LEN - 1))
        );
        let mut bad = wire;
        bad[0] = 2;
        assert_eq!(Attach::decode(&bad), Err(AttachError::BadVersion(2)));
        let mut bad = wire;
        bad[1] = 7;
        assert_eq!(Attach::decode(&bad), Err(AttachError::BadKind(7)));
        let mut bad = wire;
        bad[2] = 9;
        assert_eq!(Attach::decode(&bad), Err(AttachError::BadCarrier(9)));
    }

    #[test]
    fn a_request_and_response_differ_only_where_expected() {
        // Pins the encoding so a field cannot be silently reused as something
        // else between the two directions.
        let req = Attach::request(AttachCarrier::Tcp, 4, 2, 0, MAX_RECV_WINDOW);
        let resp = Attach::response_to(&req, 4, 2);
        assert_eq!(req.signed_bytes()[2], resp.signed_bytes()[2]);
        assert_ne!(req.signed_bytes()[1], resp.signed_bytes()[1]);
        assert_eq!(req.attach_seq, resp.attach_seq);
        assert_eq!(req.nonce, resp.nonce);
    }
}
