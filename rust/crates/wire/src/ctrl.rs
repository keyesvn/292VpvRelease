//! Session control messages carried in `Kind::Control` records.
//!
//! ```text
//! offset size field
//!      0    1 type
//!      1    … body
//! ```
//!
//! # Why these are records and not QUIC control frames
//!
//! Because they have to survive a carrier change. QUIC's ACK frames describe
//! QUIC packets, and after the switch the QUIC connection is gone: its packet
//! numbers mean nothing on the TCP carrier. The tunnel needs its own
//! acknowledgement, one that names tunnel sequences and therefore keeps meaning
//! the same across carriers. That is what `Ack` is for.
//!
//! # Why not JSON
//!
//! These are two fields on a hot path, and the IPC layer above already pays for
//! JSON where a human reads it. Here nothing does: an `Ack` is a number.
//!
//! # Why the type byte is not a length
//!
//! The record already carries a length. A second one would be two sources of
//! truth about where the message ends, and the failure mode when they disagree
//! is a stream that parses fine and delivers garbage.

/// Acknowledges everything up to and including `seq`.
pub const ACK: u8 = 1;
/// Offers to resume a session at a given sequence. Sent by a carrier that just
/// attached, before any data flows on it.
pub const RESUME: u8 = 2;
/// Accepts a `Resume`.
pub const RESUME_OK: u8 = 3;
/// Refuses a `Resume`: the peer must start a new session instead.
pub const RESUME_REJECT: u8 = 4;
/// A carrier-attach message, verbatim from [`crate::attach`].
///
/// This is what a second carrier sends first, and what the peer answers. The
/// `Resume`/`ResumeOk`/`ResumeReject` trio above describe the *sequence* half of
/// a resume, which is what a rekey needs; the attach message carries the same
/// numbers plus a MAC, so the resume path uses only this type. Keeping two
/// messages on the wire for one decision is how the two end up disagreeing.
pub const ATTACH: u8 = 5;
/// Selective acknowledgement: `through` names what has arrived in order, `mask`
/// names the records after `base` that have **not**.
///
/// A cumulative ack alone makes the sender guess: it knows the peer stopped at `through`
/// but not which records the peer is holding behind the gap, so its only move is to wait
/// for the retransmission timeout. That timeout is the whole cost of a loss on this tunnel
/// — measured at 139 ms median for a relayed UDP datagram, because a single lost record
/// stalls every byte behind it. A receiver that says *"I have 12 and 14, 13 is missing"*
/// lets the sender put 13 on the wire this turn, turning recovery into one round trip.
///
/// 64 positions fit in the mask, which is more than a burst on one path usually loses.
/// Holes further ahead are left to the timeout, as before.
pub const SACK: u8 = 6;
/// The node-key proof: the first record of a session on a node that requires one.
///
/// Sits at the same level as [`ATTACH`] — a session message, not a data message —
/// and is checked by the accept path before the session is built rather than by
/// the loop after it. See [`crate::hello`] for what the proof is and why one per
/// session is enough.
pub const HELLO: u8 = 7;

/// Shortest legal control payload: a type and an 8-byte sequence.
pub const MIN_LEN: usize = 9;
/// Longest: a type and one attach message.
pub const MAX_LEN: usize = 1 + crate::attach::ATTACH_LEN;
/// A selective ack: type, `through`, `base`, and a mask of [`HOLE_SLOTS`] positions.
pub const SACK_LEN: usize = 1 + 8 + 8 + 8;
/// A node-key proof: type, the session it is offered for, and one HMAC tag.
pub const HELLO_LEN: usize = 1 + 8 + crate::hello::PROOF_LEN;
/// How many record positions one selective ack can name.
pub const HOLE_SLOTS: u32 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Cumulative acknowledgement of tunnel sequences.
    ///
    /// Cumulative, not selective, because the receiver's job is to keep the
    /// sender's ring from growing, and any gap that matters will be re-sent
    /// from the ring anyway.
    Ack {
        through: u64,
    },
    /// Everything up to and including `through` arrived in order, and bit `k` of
    /// `mask` means `base + k` has **not** arrived.
    ///
    /// `base` is carried rather than implied by `through + 1` so a receiver can describe a
    /// window that skips a long clean run instead of spending all 64 slots on positions it
    /// already has. The engine anchors at `through + 1` today, which is the window that
    /// covers the records actually blocking delivery.
    ///
    /// A receiver must not report a hole it has not actually waited for, and never one at or
    /// below `through`: the sender releases the record from its ring at that floor, so
    /// obeying such a name would ask for bytes nobody holds any more. [`Sack::holes`] drops
    /// them, which is the defence that costs no state.
    ///
    /// This type does **not** replace [`Control::Ack`]. Both travel, and a peer that cannot
    /// decode this one still shrinks its ring from the ordinary ack.
    Sack {
        through: u64,
        base: u64,
        mask: u64,
    },
    /// This carrier wants to join the session identified by `session_id`, at
    /// this sequence position.
    Resume {
        session_id: u64,
        last_rx: u64,
    },
    ResumeOk {
        session_id: u64,
        last_rx: u64,
    },
    ResumeReject {
        session_id: u64,
        last_rx: u64,
    },
    /// One whole attach message, request or response, exactly as
    /// [`Attach::encode_with_tag`](crate::attach::Attach::encode_with_tag) produces it.
    ///
    /// Bytes rather than a parsed [`Attach`](crate::attach::Attach) plus a tag because the tag covers
    /// these exact bytes. Re-encoding a parsed struct to check a tag would put a
    /// second serialisation on the verification path, and a field the parser
    /// normalised — a reserved byte, an out-of-range window — would then be
    /// checked over different bytes than the ones that arrived.
    Attach {
        msg: [u8; crate::attach::ATTACH_LEN],
    },
    /// "I hold this node's key, and this connection proves it."
    ///
    /// `proof` is `HMAC-SHA256(node_key, session_id || carrier || attach_key)` —
    /// [`crate::hello`] owns the exact region. The carrier is not in the payload
    /// because the verifier has a better source than a claim: the socket it
    /// accepted. A mismatch means the proof was made for a different path and the
    /// carrier is dropped.
    ///
    /// Sent once, as the first record on the first carrier, and only by a client
    /// that was given a key. A node that does not require one ignores it, which is
    /// what keeps a key-less link working against an older node instead of turning
    /// a configuration mistake into a protocol error.
    Hello {
        session_id: u64,
        proof: [u8; crate::hello::PROOF_LEN],
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlError {
    TooShort(usize),
    UnknownType(u8),
    TrailingBytes(usize),
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControlError::TooShort(n) => write!(f, "control quá ngắn: {n} byte"),
            ControlError::UnknownType(t) => write!(f, "control type lạ: {t}"),
            ControlError::TrailingBytes(n) => write!(f, "control còn {n} byte thừa"),
        }
    }
}

impl std::error::Error for ControlError {}

impl Control {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Control::Ack { through } => {
                out.push(ACK);
                out.extend_from_slice(&through.to_le_bytes());
            }
            Control::Sack {
                through,
                base,
                mask,
            } => {
                out.push(SACK);
                out.extend_from_slice(&through.to_le_bytes());
                out.extend_from_slice(&base.to_le_bytes());
                out.extend_from_slice(&mask.to_le_bytes());
            }
            Control::Resume {
                session_id,
                last_rx,
            } => {
                out.push(RESUME);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.extend_from_slice(&last_rx.to_le_bytes());
            }
            Control::ResumeOk {
                session_id,
                last_rx,
            } => {
                out.push(RESUME_OK);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.extend_from_slice(&last_rx.to_le_bytes());
            }
            Control::ResumeReject {
                session_id,
                last_rx,
            } => {
                out.push(RESUME_REJECT);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.extend_from_slice(&last_rx.to_le_bytes());
            }
            Control::Attach { msg } => {
                out.push(ATTACH);
                out.extend_from_slice(msg);
            }
            Control::Hello { session_id, proof } => {
                out.push(HELLO);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.extend_from_slice(proof);
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MIN_LEN);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ControlError> {
        let (&ty, body) = buf.split_first().ok_or(ControlError::TooShort(0))?;
        match ty {
            ACK => {
                if body.len() < 8 {
                    return Err(ControlError::TooShort(buf.len()));
                }
                let through = u64::from_le_bytes(body[..8].try_into().expect("8 byte slice"));
                if body.len() > 8 {
                    return Err(ControlError::TrailingBytes(body.len() - 8));
                }
                Ok(Control::Ack { through })
            }
            SACK => {
                if body.len() < 24 {
                    return Err(ControlError::TooShort(buf.len()));
                }
                let through = u64::from_le_bytes(body[..8].try_into().expect("8 byte slice"));
                let base = u64::from_le_bytes(body[8..16].try_into().expect("8 byte slice"));
                let mask = u64::from_le_bytes(body[16..24].try_into().expect("8 byte slice"));
                if body.len() > 24 {
                    return Err(ControlError::TrailingBytes(body.len() - 24));
                }
                Ok(Control::Sack {
                    through,
                    base,
                    mask,
                })
            }
            RESUME | RESUME_OK | RESUME_REJECT => {
                if body.len() < 16 {
                    return Err(ControlError::TooShort(buf.len()));
                }
                let session_id = u64::from_le_bytes(body[..8].try_into().expect("8 byte slice"));
                let last_rx = u64::from_le_bytes(body[8..16].try_into().expect("8 byte slice"));
                if body.len() > 16 {
                    return Err(ControlError::TrailingBytes(body.len() - 16));
                }
                Ok(match ty {
                    RESUME => Control::Resume {
                        session_id,
                        last_rx,
                    },
                    RESUME_OK => Control::ResumeOk {
                        session_id,
                        last_rx,
                    },
                    _ => Control::ResumeReject {
                        session_id,
                        last_rx,
                    },
                })
            }
            ATTACH => {
                // Exact length, not "at least": `Attach::decode` requires
                // `ATTACH_LEN` bytes and a longer body would hide trailing bytes
                // the sender did not sign — the tag covers the message, so a
                // suffix is either a bug or an attempt to look like one.
                if body.len() < crate::attach::ATTACH_LEN {
                    return Err(ControlError::TooShort(buf.len()));
                }
                if body.len() > crate::attach::ATTACH_LEN {
                    return Err(ControlError::TrailingBytes(
                        body.len() - crate::attach::ATTACH_LEN,
                    ));
                }
                let mut msg = [0u8; crate::attach::ATTACH_LEN];
                msg.copy_from_slice(body);
                Ok(Control::Attach { msg })
            }
            HELLO => {
                if body.len() < 8 + crate::hello::PROOF_LEN {
                    return Err(ControlError::TooShort(buf.len()));
                }
                let session_id = u64::from_le_bytes(body[..8].try_into().expect("8 byte slice"));
                let mut proof = [0u8; crate::hello::PROOF_LEN];
                proof.copy_from_slice(&body[8..8 + crate::hello::PROOF_LEN]);
                if body.len() > 8 + crate::hello::PROOF_LEN {
                    return Err(ControlError::TrailingBytes(
                        body.len() - (8 + crate::hello::PROOF_LEN),
                    ));
                }
                Ok(Control::Hello { session_id, proof })
            }
            other => Err(ControlError::UnknownType(other)),
        }
    }
}

/// The hole report half of [`Control::Sack`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sack {
    /// Everything at or below this sequence has been applied in order.
    pub through: u64,
    /// First position the mask describes.
    pub base: u64,
    /// Bit `k` set means `base + k` is missing.
    pub mask: u64,
}

impl Sack {
    /// Records the receiver is missing, ascending.
    ///
    /// Holes at or below `through` are dropped rather than reported: they name a record
    /// the sender has already released from its retransmit ring, so obeying them would
    /// mean asking for bytes that no longer exist — and a peer that invents such holes
    /// gets nothing, which is the only defence that costs no state.
    pub fn holes(&self) -> HoleSeqs {
        HoleSeqs {
            through: self.through,
            base: self.base,
            mask: self.mask,
        }
    }

    /// Set the bit for `seq`, if it falls in the window this message can describe.
    ///
    /// Returns `false` when the sequence is outside the 64 slots, which is the caller's
    /// cue to leave that hole to the retransmission timeout rather than clip it silently.
    pub fn add_hole(&mut self, seq: u64) -> bool {
        let Some(offset) = seq.checked_sub(self.base) else {
            return false;
        };
        if offset >= u64::from(HOLE_SLOTS) {
            return false;
        }
        self.mask |= 1u64 << offset as u32;
        true
    }
}

/// Iterator over [`Sack::holes`].
#[derive(Debug, Clone, Copy)]
pub struct HoleSeqs {
    through: u64,
    base: u64,
    mask: u64,
}

impl Iterator for HoleSeqs {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        while self.mask != 0 {
            let offset = u64::from(self.mask.trailing_zeros());
            self.mask &= !(1u64 << offset as u32);
            let seq = self.base.saturating_add(offset);
            if seq > self.through {
                return Some(seq);
            }
        }
        None
    }
}

impl Control {
    /// The hole report in this message, if this is one.
    ///
    /// Exists so a caller cannot confuse "no holes" with "not a selective ack": a `Sack`
    /// with `mask == 0` is an ordinary cumulative acknowledgement wearing a longer
    /// encoding, and the two are worth telling apart when deciding what to do next.
    pub fn sack(&self) -> Option<Sack> {
        match self {
            Control::Sack {
                through,
                base,
                mask,
            } => Some(Sack {
                through: *through,
                base: *base,
                mask: *mask,
            }),
            _ => None,
        }
    }

    /// How many bytes one control message occupies, read from its tag alone.
    ///
    /// Every variant is a tag plus a body whose size the tag fixes, so the end of the
    /// message is knowable without parsing it. That is what lets a *padded* control
    /// record be read at all: the sender appends filler to hide the record's size, and
    /// the receiver cuts here instead of guessing — or, worse, handing `decode` a
    /// message with trailing zero bytes and losing the ack.
    ///
    /// `None` means this version has no message at the front of `buf`: an unknown tag,
    /// or a message that has not arrived in full.
    pub fn message_len(buf: &[u8]) -> Option<usize> {
        let &ty = buf.first()?;
        let len = match ty {
            ACK => 1 + 8,
            SACK => SACK_LEN,
            RESUME | RESUME_OK | RESUME_REJECT => 1 + 16,
            HELLO => HELLO_LEN,
            ATTACH => 1 + crate::attach::ATTACH_LEN,
            _ => return None,
        };
        (buf.len() >= len).then_some(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attach::{Attach, AttachCarrier, ATTACH_LEN};

    #[test]
    fn a_message_len_is_the_length_the_encoder_makes() {
        // `Session::receive` cuts padded control records with this, so a length that
        // disagrees with `encode` would truncate a real message or leave filler in.
        let all = [
            Control::Ack { through: 0 },
            Control::Sack {
                through: 41,
                base: 42,
                mask: 0x0000_0000_0000_0005,
            },
            Control::Resume {
                session_id: 1,
                last_rx: 2,
            },
            Control::ResumeOk {
                session_id: 1,
                last_rx: 2,
            },
            Control::ResumeReject {
                session_id: 1,
                last_rx: 2,
            },
            Control::Attach {
                msg: [7u8; ATTACH_LEN],
            },
            Control::Hello {
                session_id: 7,
                proof: [0x3C; crate::hello::PROOF_LEN],
            },
        ];
        for c in all {
            let bytes = c.encode();
            assert_eq!(
                Control::message_len(&bytes),
                Some(bytes.len()),
                "{c:?} dài {} byte",
                bytes.len()
            );
            // Extra filler still reports the message's length, and that is the whole
            // point: it is how a padded record gets stripped.
            let mut padded = bytes.clone();
            padded.resize(bytes.len() + 55, 0);
            assert_eq!(Control::message_len(&padded), Some(bytes.len()));
            assert_eq!(
                Control::decode(&padded[..bytes.len()]),
                Ok(c),
                "cắt theo message_len phải vừa đúng một message"
            );
        }
    }

    #[test]
    fn a_truncated_or_unknown_message_has_no_length() {
        let ack = Control::Ack { through: 9 }.encode();
        assert_eq!(Control::message_len(&ack[..4]), None, "chưa đủ một message");
        assert_eq!(Control::message_len(&[]), None);
        assert_eq!(Control::message_len(&[200, 1, 2, 3]), None);
    }

    #[test]
    fn every_message_roundtrips() {
        let all = [
            Control::Ack { through: 0 },
            Control::Ack {
                through: 0xDEAD_BEEF_1234,
            },
            Control::Sack {
                through: 12,
                base: 13,
                mask: 0,
            },
            Control::Sack {
                through: 12,
                base: 13,
                mask: 1 << 63,
            },
            Control::Sack {
                through: 0xFFFF_FFFF_FFFF_FFF0,
                base: 0,
                mask: u64::MAX,
            },
            Control::Resume {
                session_id: 7,
                last_rx: 1000,
            },
            Control::ResumeOk {
                session_id: 7,
                last_rx: 1001,
            },
            Control::ResumeReject {
                session_id: 7,
                last_rx: 0,
            },
            Control::Attach {
                msg: [0x5A; crate::attach::ATTACH_LEN],
            },
            Control::Hello {
                session_id: 0xFFFF_FFFF_FFFF_FFFF,
                proof: [0xA5; crate::hello::PROOF_LEN],
            },
        ];
        for c in all {
            let bytes = c.encode();
            assert_eq!(Control::decode(&bytes), Ok(c), "{c:?}");
        }
    }

    #[test]
    fn a_hello_must_be_exactly_one_proof() {
        // A longer body means either a second message stapled on or filler that was not
        // marked as padding, and a shorter one means a proof that cannot be checked.
        // Truncation is the interesting case: 41 bytes minus one is *still* long enough
        // to look like a proof, and a tag checked over the wrong length is a bug that
        // only shows up as an authentication failure rate.
        let full = Control::Hello {
            session_id: 5,
            proof: [9u8; crate::hello::PROOF_LEN],
        }
        .encode();
        assert_eq!(full.len(), HELLO_LEN);
        assert_eq!(
            Control::decode(&full[..HELLO_LEN - 1]),
            Err(ControlError::TooShort(HELLO_LEN - 1))
        );
        let mut long = full.clone();
        long.push(0);
        assert_eq!(
            Control::decode(&long),
            Err(ControlError::TrailingBytes(1)),
            "proof dài thêm 1 byte không được đọc như proof"
        );
    }

    #[test]
    fn a_hello_and_an_attach_are_different_messages() {
        // The accept path branches on the type byte before it has any key, so two
        // session-establishment messages must not be readable as each other.
        let hello = Control::Hello {
            session_id: 1,
            proof: [0u8; crate::hello::PROOF_LEN],
        }
        .encode();
        let attach = Control::Attach {
            msg: [0u8; ATTACH_LEN],
        }
        .encode();
        assert_eq!(
            Control::decode(&hello),
            Ok(Control::Hello {
                session_id: 1,
                proof: [0u8; crate::hello::PROOF_LEN]
            })
        );
        assert!(matches!(
            Control::decode(&attach),
            Ok(Control::Attach { .. })
        ));
        assert_ne!(hello[0], attach[0]);
    }

    #[test]
    fn an_attach_survives_as_the_same_bytes_it_was_signed_over() {
        // The tag covers exactly the bytes at `signed_bytes()`. If the control
        // layer reordered, trimmed or re-encoded them, verification would be
        // checking a message nobody sent.
        let mut req = Attach::request(AttachCarrier::Tcp, 3, 1, 0, crate::attach::MAX_RECV_WINDOW);
        req.nonce = [0x11; crate::attach::NONCE_LEN];
        req.last_rx_seq = 4242;
        req.recv_window = 4096;
        let wire = req.encode_with_tag(&[0x01; crate::attach::TAG_LEN]);

        let msg = match Control::decode(&Control::Attach { msg: wire }.encode())
            .expect("attach roundtrip")
        {
            Control::Attach { msg } => msg,
            other => panic!("sai kiểu: {other:?}"),
        };
        assert_eq!(&msg[..], &wire[..], "byte phải giữ nguyên");
        let (back, tag) = Attach::decode(&msg).expect("decode lại");
        assert_eq!(back, req);
        assert_eq!(tag, [0x01; crate::attach::TAG_LEN]);
    }

    #[test]
    fn an_attach_is_refused_when_its_length_is_not_exact() {
        let mut bytes = Control::Attach {
            msg: [0u8; crate::attach::ATTACH_LEN],
        }
        .encode();
        assert_eq!(bytes.len(), 1 + crate::attach::ATTACH_LEN);
        bytes.truncate(bytes.len() - 1);
        assert!(matches!(
            Control::decode(&bytes),
            Err(ControlError::TooShort(_))
        ));
        bytes.push(0);
        bytes.push(0);
        assert_eq!(
            Control::decode(&bytes),
            Err(ControlError::TrailingBytes(1)),
            "dư một byte phải bị từ chối, không được cắt bớt"
        );
    }

    #[test]
    fn an_ack_is_nine_bytes_so_it_fits_a_control_record_without_padding() {
        // The ack drives the sender's ring; if it needed a 600-byte bucket the
        // padding policy would make acknowledgements more expensive than the
        // records they acknowledge.
        let len = Control::Ack { through: 5 }.encode().len();
        const { assert!(MIN_LEN == 9) };
        assert_eq!(len, MIN_LEN);
        assert!(len <= crate::pad::BUCKETS[0]);
    }

    #[test]
    fn a_hole_report_is_short_enough_to_travel_like_an_ack() {
        // The report is on the recovery path: if it needed a padding bucket of its own,
        // asking for a missing record would cost more than the record being asked for.
        let len = Control::Sack {
            through: 9,
            base: 10,
            mask: 0b101,
        }
        .encode()
        .len();
        const { assert!(SACK_LEN == 25) };
        assert_eq!(len, SACK_LEN);
        assert!(len <= crate::pad::BUCKETS[0]);
    }

    #[test]
    fn a_hole_report_only_lists_holes_ahead_of_its_floor() {
        // Bits at or below `through` describe records the sender has already released, so
        // obeying them means resending bytes nobody asked for. A peer that fills the low
        // half of the mask therefore gets nothing from it, which is the whole defence.
        let sack = Control::Sack {
            through: 12,
            base: 10,
            mask: 0b1_1111,
        }
        .sack()
        .expect("là hole report");
        assert_eq!(
            sack.holes().collect::<Vec<_>>(),
            vec![13, 14],
            "lỗ phải liệt kê tăng dần và sau floor"
        );

        let empty = Sack {
            through: 20,
            base: 1,
            mask: (1 << 20) - 1,
        };
        assert_eq!(
            empty.holes().next(),
            None,
            "mask nằm trọn dưới floor không được xin gì"
        );
    }

    #[test]
    fn add_hole_only_names_sequences_inside_the_window() {
        let mut sack = Sack {
            through: 99,
            base: 100,
            mask: 0,
        };
        assert!(sack.add_hole(100), "vị trí đầu thuộc window");
        assert!(sack.add_hole(100 + u64::from(HOLE_SLOTS) - 1));
        assert!(
            !sack.add_hole(100 + u64::from(HOLE_SLOTS)),
            "ngoài 64 slot phải báo lại để caller rơi về timeout"
        );
        assert!(!sack.add_hole(99), "dưới base không có vị trí");
        assert_eq!(
            sack.holes().collect::<Vec<_>>(),
            vec![100, 163],
            "thêm lỗ phải đọc lại đúng thứ tự tăng dần"
        );
    }

    #[test]
    fn a_hole_report_is_not_mistaken_for_an_ack() {
        // `mask == 0` is legal on the wire and means "no holes"; telling the two types apart
        // is what lets a caller see that a peer does not send reports at all.
        assert_eq!(
            Sack {
                through: 4,
                base: 5,
                mask: 0
            },
            Control::Sack {
                through: 4,
                base: 5,
                mask: 0
            }
            .sack()
            .expect("sack")
        );
        assert_eq!(Control::Ack { through: 4 }.sack(), None);
    }

    #[test]
    fn a_truncated_hole_report_is_not_guessed_at() {
        let full = Control::Sack {
            through: 1,
            base: 2,
            mask: 3,
        }
        .encode();
        assert!(matches!(
            Control::decode(&full[..full.len() - 1]),
            Err(ControlError::TooShort(_))
        ));
        let mut long = full.clone();
        long.push(0);
        assert_eq!(Control::decode(&long), Err(ControlError::TrailingBytes(1)));
    }

    #[test]
    fn a_truncated_message_is_not_guessed_at() {
        // Ring the bell rather than defaulting a missing field to zero: a zero
        // acknowledgement would make the sender keep every record forever.
        assert_eq!(Control::decode(&[]), Err(ControlError::TooShort(0)));
        assert!(matches!(
            Control::decode(&[ACK, 1, 2, 3]),
            Err(ControlError::TooShort(4))
        ));
    }

    #[test]
    fn trailing_bytes_are_refused() {
        // They mean the sender and receiver disagree about the layout, which is
        // the one thing a control channel must never tolerate silently.
        let mut bytes = Control::Ack { through: 1 }.encode();
        bytes.push(0);
        assert_eq!(Control::decode(&bytes), Err(ControlError::TrailingBytes(1)));
    }

    #[test]
    fn an_unknown_type_names_the_byte() {
        assert_eq!(Control::decode(&[99]), Err(ControlError::UnknownType(99)));
    }

    #[test]
    fn a_resume_is_distinguishable_from_a_resume_ok() {
        // Collapsing these would let a peer treat its own request as an answer.
        let r = Control::Resume {
            session_id: 1,
            last_rx: 2,
        };
        let ok = Control::ResumeOk {
            session_id: 1,
            last_rx: 2,
        };
        assert_ne!(r.encode()[0], ok.encode()[0]);
    }
}
