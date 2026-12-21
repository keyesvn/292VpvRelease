//! Mux frame format: how one tunnel record carries one of many streams.
//!
//! ```text
//! offset size field
//!      0    4 stream_id    LE, bit 0 = initiator (0 client, 1 server)
//!      4    1 kind
//!      5    1 flags        reserved, must be 0
//!      6    2 payload_len  LE
//!      8    … payload
//! ```
//!
//! # Why a mux at all
//!
//! A tunnel record carries a payload and nothing else. SOCKS5 hands the daemon
//! *connections*, not packets, and a user browsing one site opens six of them.
//! Without a mux each connection would need its own tunnel session — its own
//! handshake, its own replay window, its own carrier. With one, a connection is
//! a 4-byte number.
//!
//! # Why the initiator bit is inside the id
//!
//! Both ends allocate stream ids, and a naive `u32` counter on each side would
//! collide on 0, 1, 2 at exactly the moment both ends open a connection — which
//! is what happens on every page load. Fixing the low bit to the initiator
//! makes the two allocators disjoint by construction: the client only ever
//! issues even ids, the server only odd ones. No negotiation, no reserved range,
//! no error path for "your id is mine".
//!
//! This costs nothing: 31 bits is two billion streams, and a stream id is
//! retired on close, not reused.
//!
//! # Why `flags` exists but must be zero
//!
//! The same reasoning as the tunnel header's `flags`: an unknown bit must be
//! *rejected explicitly*, so the failure reads "this peer is newer than you"
//! instead of a desynchronised stream. A zero byte that is validated is a
//! version negotiation for free.
//!
//! # What is not here
//!
//! No checksum, no encryption, no sequencing. The tunnel record carries this
//! frame inside a TLS 1.3 connection, which already authenticates every byte,
//! and the session layer above already orders and de-duplicates records. Adding
//! any of those here would be the second implementation of a solved problem —
//! the same mistake this project exists to avoid.

use mirage_wire::MAX_PAYLOAD_LEN;

pub const HEADER_LEN: usize = 8;

/// Largest frame this layer produces, bounded by the tunnel record that carries it.
pub const MAX_FRAME_PAYLOAD: usize = MAX_PAYLOAD_LEN - HEADER_LEN;

/// Largest `Open` payload: a SOCKS5 request.
///
/// ATYP (1) + domain length byte (1) + 255-byte domain + port (2) is 259, and
/// the IPv6 form is 19. 512 leaves room for the encoding to change without
/// this constant changing with it, and still cannot be mistaken for a data
/// frame of any useful size.
pub const MAX_OPEN_PAYLOAD: usize = 512;

/// Largest `OpenErr`/`Rst` payload: a code byte plus a message for the log.
pub const MAX_REASON_PAYLOAD: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Open a stream. Payload is the target address in SOCKS5 request form.
    Open = 0,
    /// The target accepted the connection. Empty.
    OpenOk = 1,
    /// The target refused or was unreachable. Payload: code byte + message.
    OpenErr = 2,
    /// Stream bytes. Never empty — an empty body is `Fin`.
    Data = 3,
    /// Half close: this side will send no more. Empty.
    Fin = 4,
    /// Abort both directions. Payload: code byte + message, may be empty.
    Rst = 5,
    /// Extend the peer's send credit on this stream. Payload: 4-byte LE credit.
    Window = 6,
    /// Open a stream for **datagrams** to the target. Same payload as `Open`; the
    /// difference is what each side does with the stream, and it is not cosmetic:
    /// a UDP relay must not half-close on EOF the way a byte stream does, and the
    /// far side must not turn this into a TCP connect.
    ///
    /// A separate kind rather than a flag inside the payload or a new address family:
    /// an old server reads an unknown `ATYP` as a malformed target and refuses *that*
    /// stream, whereas an unknown kind here makes it refuse this one. Same outcome,
    /// and nothing about `Target` — which names an address, not a transport — gets
    /// polluted with a protocol bit.
    OpenUdp = 7,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Kind::Open),
            1 => Some(Kind::OpenOk),
            2 => Some(Kind::OpenErr),
            3 => Some(Kind::Data),
            4 => Some(Kind::Fin),
            5 => Some(Kind::Rst),
            6 => Some(Kind::Window),
            7 => Some(Kind::OpenUdp),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Frames without which the stream cannot function, and which therefore
    /// must survive a lossy carrier.
    ///
    /// `Data` is deliberately excluded: on a QUIC DATAGRAM carrier a lost data
    /// frame is a lost TCP segment, and TCP retransmits it a round trip later.
    /// Retransmitting it here as well would duplicate work and, worse, deliver
    /// out-of-order duplicates into a stream that has no idempotence.
    pub fn is_control(self) -> bool {
        !matches!(self, Kind::Data)
    }

    /// Legal payload length range, inclusive.
    fn payload_range(self) -> (usize, usize) {
        match self {
            Kind::Open => (1, MAX_OPEN_PAYLOAD),
            Kind::OpenUdp => (1, MAX_OPEN_PAYLOAD),
            Kind::OpenOk => (0, 0),
            Kind::OpenErr => (1, MAX_REASON_PAYLOAD),
            Kind::Data => (1, MAX_FRAME_PAYLOAD),
            Kind::Fin => (0, 0),
            Kind::Rst => (0, MAX_REASON_PAYLOAD),
            Kind::Window => (4, 4),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    TooShort(usize),
    BadKind(u8),
    UnknownFlags(u8),
    /// A stream id of zero is legal (it is the client's first stream); an id
    /// whose initiator bit is set but which names no stream is not. This catches
    /// the arithmetic mistake, not a hostile one.
    ReservedStreamId(u32),
    PayloadTooLarge(usize),
    BadPayloadLen {
        kind: Kind,
        len: usize,
    },
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::TooShort(n) => write!(f, "frame mux quá ngắn: {n} byte"),
            FrameError::BadKind(k) => write!(f, "kind mux không hợp lệ: {k}"),
            FrameError::UnknownFlags(b) => write!(f, "cờ lạ trong frame mux: 0x{b:02x}"),
            FrameError::ReservedStreamId(id) => write!(f, "stream id dành riêng: {id}"),
            FrameError::PayloadTooLarge(n) => {
                write!(f, "payload mux vượt {MAX_FRAME_PAYLOAD}: {n}")
            }
            FrameError::BadPayloadLen { kind, len } => {
                write!(f, "payload {len} byte không hợp lệ cho {kind:?}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// `stream_id` with the initiator bit split out.
///
/// Kept as a plain `u32` on the wire and as two fields in code, because every
/// bug in a mux starts with treating "which side owns this id" as an `if` that
/// one call site forgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u32);

impl StreamId {
    /// The client's `n`-th stream. Even.
    pub fn from_client(n: u32) -> Option<Self> {
        let raw = n.checked_mul(2)?;
        Self::from_raw(raw)
    }

    /// The server's `n`-th stream. Odd.
    pub fn from_server(n: u32) -> Option<Self> {
        let raw = n.checked_mul(2)?.checked_add(1)?;
        Self::from_raw(raw)
    }

    pub fn from_raw(raw: u32) -> Option<Self> {
        // Every `u32` is a legal id: bit 0 is the initiator, the other 31 bits
        // are the index. No value needs rejecting, and pretending otherwise
        // would quietly halve the id space.
        Some(StreamId(raw))
    }

    pub fn raw(self) -> u32 {
        self.0
    }

    /// Which side opened this stream.
    pub fn initiated_by_server(self) -> bool {
        self.0 & 1 == 1
    }

    /// The `n` in "the client's n-th stream", for diagnostics.
    pub fn index(self) -> u32 {
        self.0 >> 1
    }
}

/// One mux frame, borrowed from the record that carried it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub stream: StreamId,
    pub kind: Kind,
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn new(stream: StreamId, kind: Kind, payload: &'a [u8]) -> Self {
        Self {
            stream,
            kind,
            payload,
        }
    }

    /// Encoded length, header included.
    pub fn encoded_len(&self) -> usize {
        HEADER_LEN + self.payload.len()
    }

    /// Write the frame into `out`, appending to whatever is already there.
    ///
    /// Appends rather than allocating so a batcher can put several frames in one
    /// record; that is worth doing for small control frames and is the reason
    /// this is not a `to_vec`.
    ///
    /// # Panics
    ///
    /// If the payload is out of range for the kind. Construction should have
    /// used [`validate`](Self::validate) first; a panic here in a release build
    /// would be a remote crash, so the caller that can fail uses
    /// [`try_encode_into`](Self::try_encode_into).
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        self.try_encode_into(out)
            .expect("frame mux không hợp lệ được encode; phải validate trước");
    }

    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        self.validate()?;
        let start = out.len();
        out.resize(start + HEADER_LEN, 0);
        let hdr = &mut out[start..];
        hdr[0..4].copy_from_slice(&self.stream.raw().to_le_bytes());
        hdr[4] = self.kind.as_u8();
        hdr[5] = 0;
        hdr[6..8].copy_from_slice(&(self.payload.len() as u16).to_le_bytes());
        out.extend_from_slice(self.payload);
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn validate(&self) -> Result<(), FrameError> {
        let len = self.payload.len();
        if len > MAX_FRAME_PAYLOAD {
            return Err(FrameError::PayloadTooLarge(len));
        }
        let (lo, hi) = self.kind.payload_range();
        if len < lo || len > hi {
            return Err(FrameError::BadPayloadLen {
                kind: self.kind,
                len,
            });
        }
        Ok(())
    }
}

/// Parse the frame at the front of `buf`.
///
/// Takes slices rather than requiring a fresh `Vec` because the caller is
/// usually holding a tunnel record it wants to hand onward without copying.
pub fn decode(buf: &[u8]) -> Result<Frame<'_>, FrameError> {
    if buf.len() < HEADER_LEN {
        return Err(FrameError::TooShort(buf.len()));
    }
    let raw = u32::from_le_bytes(buf[0..4].try_into().expect("4 byte slice"));
    let stream = StreamId::from_raw(raw).ok_or(FrameError::ReservedStreamId(raw))?;
    let kind = Kind::from_u8(buf[4]).ok_or(FrameError::BadKind(buf[4]))?;
    if buf[5] != 0 {
        return Err(FrameError::UnknownFlags(buf[5]));
    }
    let len = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    if len > MAX_FRAME_PAYLOAD {
        return Err(FrameError::PayloadTooLarge(len));
    }
    if buf.len() < HEADER_LEN + len {
        return Err(FrameError::TooShort(buf.len()));
    }
    let payload = &buf[HEADER_LEN..HEADER_LEN + len];
    let frame = Frame {
        stream,
        kind,
        payload,
    };
    frame.validate()?;
    Ok(frame)
}

/// Decode a record that may hold several concatenated frames.
///
/// Control frames are small and it is wasteful to spend a whole datagram on a
/// 8-byte `Fin`, so the format allows packing. This is the loop a reader needs;
/// returning the remainder rather than a cursor keeps it impossible to resume
/// from the wrong offset.
pub fn decode_all(mut buf: &[u8]) -> Result<Vec<Frame<'_>>, FrameError> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let frame = decode(buf)?;
        let used = frame.encoded_len();
        out.push(frame);
        buf = &buf[used..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(n: u32) -> StreamId {
        StreamId::from_client(n).expect("id")
    }

    #[test]
    fn a_frame_roundtrips_and_consumes_exactly_its_length() {
        let f = Frame::new(sid(3), Kind::Data, b"hello");
        let bytes = f.encode();
        assert_eq!(bytes.len(), HEADER_LEN + 5);
        let back = decode(&bytes).expect("decode");
        assert_eq!(back.stream, f.stream);
        assert_eq!(back.kind, Kind::Data);
        assert_eq!(back.payload, b"hello");
        assert_eq!(back.encoded_len(), bytes.len());
    }

    #[test]
    fn client_and_server_ids_never_collide() {
        // The property the whole id scheme exists for. If this ever fails, two
        // ends opening a connection at the same time collide on every page load.
        let client: Vec<u32> = (0..8)
            .filter_map(|n| StreamId::from_client(n).map(|s| s.raw()))
            .collect();
        let server: Vec<u32> = (0..8)
            .filter_map(|n| StreamId::from_server(n).map(|s| s.raw()))
            .collect();
        for c in &client {
            assert_eq!(c % 2, 0, "id client phải chẵn: {c}");
            assert!(!server.contains(c), "trùng id: {c}");
        }
        for s in &server {
            assert_eq!(s % 2, 1, "id server phải lẻ: {s}");
        }
    }

    #[test]
    fn the_initiator_bit_survives_the_roundtrip() {
        let s = StreamId::from_server(7).expect("id");
        let bytes = Frame::new(s, Kind::OpenOk, b"").encode();
        let back = decode(&bytes).expect("decode");
        assert!(back.stream.initiated_by_server());
        assert_eq!(back.stream.index(), 7);
    }

    #[test]
    fn the_id_space_stops_before_overflow() {
        // `from_client` multiplies by two; the ceiling check must catch the
        // value that would wrap before it wraps.
        assert!(StreamId::from_client(u32::MAX / 2).is_some());
        assert!(StreamId::from_client(u32::MAX / 2 + 1).is_none());
        // The server form adds one, so its ceiling is one index lower.
        assert!(StreamId::from_server(u32::MAX / 2).is_some());
        assert!(StreamId::from_server(u32::MAX / 2 + 1).is_none());
        // Any raw value decodes: bit 0 is the initiator, the rest is the index.
        assert!(StreamId::from_raw(u32::MAX).is_some());
        assert!(StreamId::from_raw(u32::MAX).unwrap().initiated_by_server());
    }

    #[test]
    fn payload_length_is_enforced_per_kind() {
        // Each kind's legal range is a protocol rule, and a peer that breaks it
        // is desynchronised rather than merely odd. An empty `Data` in
        // particular must not be accepted: it means "close", and guessing that
        // from a data frame is how half-close bugs start.
        assert!(Frame::new(sid(0), Kind::Data, b"").validate().is_err());
        assert!(Frame::new(sid(0), Kind::Fin, b"x").validate().is_err());
        assert!(Frame::new(sid(0), Kind::Fin, b"").validate().is_ok());
        assert!(Frame::new(sid(0), Kind::OpenOk, b"x").validate().is_err());
        assert!(Frame::new(sid(0), Kind::Open, b"").validate().is_err());
        assert!(Frame::new(sid(0), Kind::Window, b"\0\0")
            .validate()
            .is_err());
        assert!(Frame::new(sid(0), Kind::Window, b"\0\0\0\0")
            .validate()
            .is_ok());
        assert!(Frame::new(sid(0), Kind::Rst, b"").validate().is_ok());
    }

    #[test]
    fn the_open_payload_cap_covers_a_full_socks5_request() {
        // 1 ATYP + 1 length + 255 host + 2 port = 259.
        const { assert!(MAX_OPEN_PAYLOAD >= 259) };
        // And a peer cannot use `Open` as a smuggling channel for bulk data.
        const { assert!(MAX_OPEN_PAYLOAD < MAX_FRAME_PAYLOAD / 8) };
    }

    /// `OpenUdp` carries the same target encoding as `Open`, so it must carry the same
    /// limits and the same survival rule. Getting `is_control` wrong here would put a
    /// datagram association's `Open` on the lossy path, and the relay would sit waiting
    /// for an `OpenOk` that was never requested.
    #[test]
    fn an_udp_open_is_an_open_that_must_survive() {
        assert_eq!(
            Kind::OpenUdp.payload_range(),
            Kind::Open.payload_range(),
            "cùng một định dạng đích thì cùng giới hạn"
        );
        assert!(
            Kind::OpenUdp.is_control(),
            "Open UDP không được rơi vào đường mất gói"
        );
        assert!(Frame::new(sid(0), Kind::OpenUdp, b"").validate().is_err());
        assert!(
            Frame::new(sid(0), Kind::OpenUdp, b"\x01\x7f\x00\x00\x01\x00\x35")
                .validate()
                .is_ok()
        );

        let bytes = Frame::new(sid(2), Kind::OpenUdp, b"\x01\x7f\x00\x00\x01\x00\x35").encode();
        let back = decode(&bytes).expect("round trip");
        assert_eq!(back.kind, Kind::OpenUdp);
        assert_eq!(
            back.payload, b"\x01\x7f\x00\x00\x01\x00\x35",
            "payload phải nguyên vẹn qua encode/decode"
        );
        assert_eq!(Kind::from_u8(7), Some(Kind::OpenUdp));
        assert_eq!(Kind::OpenUdp.as_u8(), 7);
    }

    #[test]
    fn an_unknown_flag_is_rejected_by_name() {
        let mut bytes = Frame::new(sid(1), Kind::Data, b"x").encode();
        bytes[5] = 0x01;
        assert_eq!(decode(&bytes), Err(FrameError::UnknownFlags(0x01)));
    }

    #[test]
    fn an_unknown_kind_is_rejected_by_number() {
        let mut bytes = Frame::new(sid(1), Kind::Data, b"x").encode();
        bytes[4] = 42;
        assert_eq!(decode(&bytes), Err(FrameError::BadKind(42)));
    }

    #[test]
    fn a_truncated_frame_says_how_many_bytes_are_needed() {
        // A reader on a stream carrier will hit this on every short read; it
        // must be distinguishable from corruption.
        let bytes = Frame::new(sid(2), Kind::Data, &[0u8; 100]).encode();
        assert_eq!(
            decode(&bytes[..HEADER_LEN + 50]),
            Err(FrameError::TooShort(HEADER_LEN + 50))
        );
        assert_eq!(decode(&bytes[..4]), Err(FrameError::TooShort(4)));
    }

    #[test]
    fn a_declared_length_past_the_cap_is_refused_before_slicing() {
        let mut bytes = Frame::new(sid(1), Kind::Data, b"xy").encode();
        bytes[6..8].copy_from_slice(&(u16::MAX).to_le_bytes());
        assert_eq!(
            decode(&bytes),
            Err(FrameError::PayloadTooLarge(u16::MAX as usize))
        );
    }

    #[test]
    fn several_frames_in_one_record_decode_in_order() {
        // Small control frames are packed; the reader must not assume one frame
        // per record.
        let mut buf = Vec::new();
        Frame::new(sid(0), Kind::Open, b"\x01\x02").encode_into(&mut buf);
        Frame::new(sid(0), Kind::Fin, b"").encode_into(&mut buf);
        Frame::new(sid(2), Kind::Fin, b"").encode_into(&mut buf);

        let frames = decode_all(&buf).expect("decode_all");
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].kind, Kind::Open);
        assert_eq!(frames[1].kind, Kind::Fin);
        assert_eq!(frames[2].stream, sid(2));
    }

    #[test]
    fn decode_all_rejects_a_trailing_partial_frame_instead_of_dropping_it() {
        // Silently ignoring leftovers is how a desynchronised stream becomes a
        // stream that is quietly missing its last control frame.
        let mut buf = Frame::new(sid(0), Kind::Fin, b"").encode();
        buf.extend_from_slice(&[0u8; 3]);
        assert!(matches!(decode_all(&buf), Err(FrameError::TooShort(3))));
    }

    #[test]
    fn control_and_data_are_classified_by_consequence() {
        // Only `Data` may be dropped without breaking the stream. Everything
        // else carries state the peer cannot reconstruct.
        assert!(!Kind::Data.is_control());
        for k in [
            Kind::Open,
            Kind::OpenOk,
            Kind::OpenErr,
            Kind::Fin,
            Kind::Rst,
            Kind::Window,
        ] {
            assert!(k.is_control(), "{k:?} phải là control");
        }
    }

    #[test]
    fn a_frame_that_fits_the_record_fits_the_wire() {
        // The mux header must be subtracted from the record budget, not ignored:
        // a frame sized to `MAX_PAYLOAD_LEN` would overrun the record that
        // carries it by exactly 8 bytes.
        const { assert!(MAX_FRAME_PAYLOAD + HEADER_LEN == MAX_PAYLOAD_LEN) };
        const { assert!(MAX_FRAME_PAYLOAD < u16::MAX as usize) };
    }

    #[test]
    fn encode_appends_without_clobbering() {
        let mut out = vec![0xAAu8; 3];
        Frame::new(sid(0), Kind::Fin, b"").encode_into(&mut out);
        assert_eq!(&out[..3], &[0xAA, 0xAA, 0xAA]);
        assert_eq!(out.len(), 3 + HEADER_LEN);
    }
}
