//! Tunnel record format.
//!
//! ```text
//! offset  size  field
//!      0     1  version (currently 1)
//!      1     1  kind
//!      2     2  flags            LE
//!      4     2  epoch            LE
//!      6     2  payload_len      LE
//!      8     8  session_id       LE
//!     16     8  sequence         LE
//!     24     ..  payload
//! ```
//!
//! Why these fields and not more:
//!
//! * No length covers the whole record *plus* a length prefix, because the
//!   carrier supplies record boundaries: QUIC DATAGRAM frames and TLS records
//!   both preserve them. A stream carrier uses this header's `payload_len` and
//!   the reader loops, which is why `decode_one` returns how many bytes it
//!   consumed instead of demanding an exactly-sized buffer.
//! * No `epoch` in the nonce sense: see [`crate::seq`].
//! * `sequence` never repeats for a given `(session_id, epoch, direction)`.
//!
//! Integrity and confidentiality are the carrier's job. What this header buys
//! is ordering, duplicate suppression and resume, none of which the carrier
//! provides across connections.

use crate::{MAX_PAYLOAD_LEN, WIRE_VERSION};

pub const HEADER_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// One IP packet.
    Data = 0,
    /// Session control: resume, resume-ack, rekey notice, carrier hint.
    Control = 1,
    /// Payload that carries no information and is discarded on receipt. Exists
    /// so a keepalive can be made the same size as a data record without
    /// inventing a fake payload.
    Padding = 2,
    /// Reachability probe. Answered with a `Control` record; rate limited.
    Probe = 3,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Kind::Data),
            1 => Some(Kind::Control),
            2 => Some(Kind::Padding),
            3 => Some(Kind::Probe),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Whether a zero-length payload is legal for this kind.
    pub fn allows_empty(self) -> bool {
        matches!(self, Kind::Control | Kind::Probe)
    }
}

/// Header flag bits.
///
/// Kept as a `u16` with named constants rather than an enum so that an unknown
/// bit is preserved and can be rejected explicitly. An enum would silently drop
/// bits a future peer sets, and the failure would look like a random protocol
/// desync rather than "this peer is newer than you".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags(pub u16);

impl Flags {
    /// Payload length was chosen by the padding policy, not by the data.
    pub const PADDED: u16 = 1 << 0;
    /// Sender still holds this record in its retransmit ring, so a duplicate of
    /// it may arrive and must be dropped rather than delivered twice.
    pub const REQUEUEABLE: u16 = 1 << 1;
    /// Reserved for a record that carries part of a larger unit.
    ///
    /// Nothing in this tunnel sets them and nothing reassembles them: the mux refuses to split
    /// a frame rather than fragment it, and the SOCKS5 relay refuses a fragmented UDP datagram
    /// for the same reason — handing the upper layer half a packet is worse than refusing. So a
    /// record claiming these bits comes from a build that expects a reassembler this one does
    /// not have, which is why they are deliberately *not* in [`Flags::KNOWN`]. A build that
    /// fragments has to add these bits back in the same commit as its reassembler.
    pub const FRAG_MORE: u16 = 1 << 2;
    pub const FRAG_LAST: u16 = 1 << 3;

    /// Every bit version 1 accepts.
    ///
    /// Only the two bits this build actually acts on. A bit that changes how a payload must be
    /// read cannot be tolerated silently, and `FRAG_*` are exactly that: accepting them means
    /// delivering a fragment as though it were whole.
    pub const KNOWN: u16 = Self::PADDED | Self::REQUEUEABLE;

    pub fn contains(self, bit: u16) -> bool {
        self.0 & bit != 0
    }

    pub fn with(self, bit: u16) -> Self {
        Flags(self.0 | bit)
    }

    pub fn without(self, bit: u16) -> Self {
        Flags(self.0 & !bit)
    }

    pub fn has_unknown_bits(self) -> bool {
        self.0 & !Self::KNOWN != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub flags: Flags,
    pub epoch: u16,
    pub payload_len: u16,
    pub session_id: u64,
    pub sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    TooShort(usize),
    BadVersion(u8),
    BadKind(u8),
    UnknownFlags(u16),
    PayloadTooLarge(usize),
    Truncated { declared: usize, available: usize },
    EmptyPayload(Kind),
    SessionMismatch { expected: u64, got: u64 },
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::TooShort(n) => write!(f, "record quá ngắn: {n} byte"),
            FrameError::BadVersion(v) => write!(f, "version không hỗ trợ: {v}"),
            FrameError::BadKind(k) => write!(f, "kind không hợp lệ: {k}"),
            FrameError::UnknownFlags(bits) => write!(f, "cờ lạ trong header: 0x{bits:04x}"),
            FrameError::PayloadTooLarge(n) => {
                write!(f, "payload vượt giới hạn: {n} > {MAX_PAYLOAD_LEN}")
            }
            FrameError::Truncated {
                declared,
                available,
            } => write!(f, "record bị cắt: khai báo {declared}, chỉ có {available}"),
            FrameError::EmptyPayload(k) => write!(f, "kind {k:?} không được phép rỗng"),
            FrameError::SessionMismatch { expected, got } => {
                write!(f, "session lệch: cần {expected}, nhận {got}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

impl Header {
    /// Build a header for a payload of `payload_len` bytes.
    ///
    /// The length has to fit the field, i.e. be at most [`MAX_PAYLOAD_LEN`]. Every path in this
    /// workspace reaches it through a layer that already enforces that (`Session::issue` refuses
    /// a larger payload, [`decode_one`] refuses one on the wire, and the padding policy is
    /// validated against the same bound), so this asserts rather than clamps: a clamped length
    /// writes a header that disagrees with the bytes following it, and on a stream carrier that
    /// disagreement is not a dropped record, it is lost framing for everything after it.
    pub fn new(kind: Kind, epoch: u16, session_id: u64, sequence: u64, payload_len: usize) -> Self {
        debug_assert!(
            payload_len <= MAX_PAYLOAD_LEN,
            "payload_len {payload_len} vượt MAX_PAYLOAD_LEN {MAX_PAYLOAD_LEN}"
        );
        Header {
            kind,
            flags: Flags::default(),
            epoch,
            payload_len: payload_len as u16,
            session_id,
            sequence,
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.resize(start + HEADER_LEN, 0);
        let buf = &mut out[start..];
        buf[0] = WIRE_VERSION;
        buf[1] = self.kind.as_u8();
        buf[2..4].copy_from_slice(&self.flags.0.to_le_bytes());
        buf[4..6].copy_from_slice(&self.epoch.to_le_bytes());
        buf[6..8].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[8..16].copy_from_slice(&self.session_id.to_le_bytes());
        buf[16..24].copy_from_slice(&self.sequence.to_le_bytes());
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = Vec::with_capacity(HEADER_LEN);
        self.encode_into(&mut out);
        let mut arr = [0u8; HEADER_LEN];
        arr.copy_from_slice(&out);
        arr
    }
}

/// Parse the record at the front of `buf`.
///
/// Returns the header, the payload, and the number of bytes consumed. Consuming
/// a variable number is deliberate: a TCP carrier hands us a byte stream, and
/// forcing the caller to pre-slice would mean every reader reimplements length
/// parsing (the classic place where two implementations drift apart).
pub fn decode_one(
    buf: &[u8],
    expect_session: Option<u64>,
) -> Result<(Header, &[u8], usize), FrameError> {
    if buf.len() < HEADER_LEN {
        return Err(FrameError::TooShort(buf.len()));
    }
    let version = buf[0];
    if version != WIRE_VERSION {
        return Err(FrameError::BadVersion(version));
    }
    let kind = Kind::from_u8(buf[1]).ok_or(FrameError::BadKind(buf[1]))?;
    let flags = Flags(u16::from_le_bytes([buf[2], buf[3]]));
    if flags.has_unknown_bits() {
        return Err(FrameError::UnknownFlags(flags.0));
    }
    let epoch = u16::from_le_bytes([buf[4], buf[5]]);
    let payload_len = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    let session_id = u64::from_le_bytes(buf[8..16].try_into().expect("8 byte slice"));
    let sequence = u64::from_le_bytes(buf[16..24].try_into().expect("8 byte slice"));

    if payload_len > MAX_PAYLOAD_LEN {
        return Err(FrameError::PayloadTooLarge(payload_len));
    }
    if payload_len == 0 && !kind.allows_empty() {
        return Err(FrameError::EmptyPayload(kind));
    }
    let available = buf.len() - HEADER_LEN;
    if available < payload_len {
        return Err(FrameError::Truncated {
            declared: payload_len,
            available,
        });
    }
    if let Some(expected) = expect_session {
        if expected != session_id {
            return Err(FrameError::SessionMismatch {
                expected,
                got: session_id,
            });
        }
    }

    let header = Header {
        kind,
        flags,
        epoch,
        payload_len: payload_len as u16,
        session_id,
        sequence,
    };
    let end = HEADER_LEN + payload_len;
    Ok((header, &buf[HEADER_LEN..end], end))
}

/// Encode a complete record into a fresh buffer.
pub fn encode_record(header: &Header, payload: &[u8]) -> Vec<u8> {
    debug_assert_eq!(payload.len(), header.payload_len as usize);
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    header.encode_into(&mut out);
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header::new(Kind::Data, 7, 0x0123_4567_89ab_cdef, 42, 100)
    }

    #[test]
    fn header_is_24_bytes_and_roundtrips() {
        let h = sample();
        let record = encode_record(&h, &[0xAAu8; 100]);
        assert_eq!(record.len(), HEADER_LEN + 100);
        assert_eq!(&record[..HEADER_LEN], &h.encode());

        let (back, payload, used) = decode_one(&record, None).expect("decode");
        assert_eq!(back, h);
        assert_eq!(payload.len(), 100);
        assert!(payload.iter().all(|b| *b == 0xAA));
        assert_eq!(used, record.len());
    }

    #[test]
    fn a_stream_with_several_records_decodes_in_order() {
        // The TCP carrier is a byte stream; this is the shape of the loop that
        // every reader must implement, so it is pinned here once.
        let mut stream = Vec::new();
        let mut expected = Vec::new();
        for seq in 0..5u64 {
            let h = Header::new(Kind::Data, 1, 9, seq, 8);
            stream.extend_from_slice(&encode_record(&h, &[seq as u8; 8]));
            expected.push(seq);
        }

        let mut cursor = 0usize;
        let mut seen = Vec::new();
        while cursor < stream.len() {
            let (h, payload, used) = decode_one(&stream[cursor..], Some(9)).expect("decode");
            assert_eq!(payload, &[h.sequence as u8; 8]);
            seen.push(h.sequence);
            cursor += used;
        }
        assert_eq!(seen, expected);
        assert_eq!(cursor, stream.len());
    }

    #[test]
    fn a_partial_record_reports_how_much_is_missing() {
        // A reader must be able to wait for more bytes, not treat short data as
        // corruption: on a stream carrier this happens on every segment.
        let h = Header::new(Kind::Data, 1, 9, 0, 1200);
        let mut record = encode_record(&h, &[0u8; 1200]);
        record.truncate(HEADER_LEN + 700);
        match decode_one(&record, None) {
            Err(FrameError::Truncated {
                declared,
                available,
            }) => {
                assert_eq!(declared, 1200);
                assert_eq!(available, 700);
            }
            other => panic!("phải là Truncated, nhận {other:?}"),
        }
    }

    #[test]
    fn flags_survive_and_unknown_bits_are_rejected() {
        let mut h = sample();
        h.flags = Flags::default()
            .with(Flags::PADDED)
            .with(Flags::REQUEUEABLE);
        let record = encode_record(&h, &[0u8; 100]);
        let (back, _, _) = decode_one(&record, None).expect("decode");
        assert!(back.flags.contains(Flags::PADDED));
        assert!(back.flags.contains(Flags::REQUEUEABLE));

        let mut bad = record;
        bad[2] |= 0x80;
        // 0x0080 is outside `Flags::KNOWN`; the low bits are PADDED|REQUEUEABLE.
        assert_eq!(
            decode_one(&bad, None),
            Err(FrameError::UnknownFlags(0x0083))
        );
    }

    #[test]
    fn a_record_claiming_fragmentation_is_refused() {
        // The flags check exists to protect the layer above, and this is the case where
        // tolerating a bit would cost more than refusing it: nothing in this build reassembles
        // fragments, so a record that says "this is the first half" has to be rejected rather
        // than handed up as a whole packet.
        for bit in [Flags::FRAG_MORE, Flags::FRAG_LAST] {
            let mut h = sample();
            h.flags = Flags::default().with(bit);
            let record = encode_record(&h, &[0u8; 100]);
            assert_eq!(
                decode_one(&record, None),
                Err(FrameError::UnknownFlags(bit)),
                "bit {bit:#06x} phải bị từ chối"
            );
        }
    }

    #[test]
    fn every_header_field_changes_the_encoding() {
        // Catches a field that exists in the struct but was never written, which
        // would silently drop it on the wire.
        let h = sample();
        let base = h.encode();
        let variants: [Header; 6] = [
            Header {
                kind: Kind::Control,
                ..h
            },
            Header {
                flags: Flags::default().with(Flags::PADDED),
                ..h
            },
            Header { epoch: 8, ..h },
            Header {
                payload_len: 99,
                ..h
            },
            Header { session_id: 1, ..h },
            Header { sequence: 43, ..h },
        ];
        for v in variants {
            assert_ne!(v.encode(), base, "field không được ghi ra wire: {v:?}");
        }
    }

    #[test]
    fn an_empty_data_record_is_rejected_but_a_probe_is_not() {
        let h = Header::new(Kind::Data, 1, 9, 0, 0);
        let record = h.encode().to_vec();
        assert_eq!(
            decode_one(&record, None),
            Err(FrameError::EmptyPayload(Kind::Data))
        );

        let h = Header::new(Kind::Probe, 1, 9, 0, 0);
        let record = h.encode().to_vec();
        assert!(decode_one(&record, None).is_ok());
    }

    #[test]
    fn rejects_unknown_version_and_kind() {
        let mut record = encode_record(&sample(), &[0u8; 100]);
        record[0] = 2;
        assert_eq!(decode_one(&record, None), Err(FrameError::BadVersion(2)));
        let mut record = encode_record(&sample(), &[0u8; 100]);
        record[1] = 9;
        assert_eq!(decode_one(&record, None), Err(FrameError::BadKind(9)));
    }

    #[test]
    fn refuses_an_oversized_payload_before_touching_the_buffer() {
        let mut h = sample();
        h.payload_len = (MAX_PAYLOAD_LEN + 1) as u16;
        let record = h.encode();
        assert_eq!(
            decode_one(&record, None),
            Err(FrameError::PayloadTooLarge(MAX_PAYLOAD_LEN + 1))
        );
    }

    #[test]
    fn session_mismatch_is_its_own_error() {
        let record = encode_record(&sample(), &[0u8; 100]);
        assert_eq!(
            decode_one(&record, Some(7)),
            Err(FrameError::SessionMismatch {
                expected: 7,
                got: 0x0123_4567_89ab_cdef
            })
        );
    }

    #[test]
    fn encode_into_appends_without_clobbering() {
        let mut out = vec![0xFFu8; 3];
        sample().encode_into(&mut out);
        assert_eq!(&out[..3], &[0xFF, 0xFF, 0xFF]);
        assert_eq!(out.len(), 3 + HEADER_LEN);
    }
}
