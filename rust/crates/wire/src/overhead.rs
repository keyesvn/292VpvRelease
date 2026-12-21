//! Byte budget, with the numbers measured rather than assumed.
//!
//! The MIRAGE-X specification claims 5–10% overhead. That number is only true
//! for a full-size bulk record; for the traffic this product actually carries
//! (voice), a naive padding policy costs several hundred percent. Putting the
//! arithmetic in code means a future change that makes the tunnel expensive
//! fails a test instead of a customer's data plan.
//!
//! # Measured, not estimated
//!
//! `quinn` 0.11 + `rustls` 0.23 + `aws-lc-rs` on this toolchain, over loopback,
//! reports `max_datagram_size()` = **1434** with `initial_mtu(1500)`, and
//! **1414** after DPLPMTUD when starting from 1200. The specification assumed
//! 1428 and therefore 1402 bytes of payload; the real figure on this code path
//! is 1434 − 24 = **1410**.
//!
//! `max_datagram_size()` is already net of the outer IP/UDP headers, the QUIC
//! short header, the QUIC AEAD tag and the DATAGRAM frame header, so the only
//! subtraction left is our own record header. That is the whole reason those
//! constants live below: re-deriving them by hand is how the incorrect 1428 got
//! into the document in the first place.

/// IPv4 header, for the accounting tests.
pub const IPV4_HDR: usize = 20;
/// IPv6 header, for the accounting tests.
pub const IPV6_HDR: usize = 40;
/// UDP header.
pub const UDP_HDR: usize = 8;
/// Our tunnel record header.
pub const TUNNEL_HDR: usize = crate::frame::HEADER_LEN;

/// `quinn::Connection::max_datagram_size()` measured with `initial_mtu(1500)`.
pub const MEASURED_MAX_DATAGRAM_1500: usize = 1434;

/// What QUIC adds to a 1500-byte datagram: 1500 − 1434 − IPv4 − UDP.
///
/// The short header (1 byte, or up to 5 when the key phase and header-protection
/// bits are set), a 1–2–4-byte packet number, the 16-byte AEAD tag and the
/// DATAGRAM frame header. quinn reports the figure net of all of it, so this
/// constant exists to prove the accounting closes rather than to be subtracted
/// from anything.
pub const QUIC_WIRE_OVERHEAD: usize = 1500 - MEASURED_MAX_DATAGRAM_1500 - IPV4_HDR - UDP_HDR;

/// Measured after DPLPMTUD starting from the RFC 9000 minimum of 1200.
pub const MEASURED_MAX_DATAGRAM_DPPLMTUD: usize = 1414;

/// Path MTU is discovered **per direction** and the two ends do not agree.
///
/// Measured between a client and a server in the same process over loopback:
/// the client's socket reported a 1350-byte record budget after PMTU discovery
/// while the server's was still at 1098 — 252 bytes apart, and the smaller one
/// belonging to the side that had sent less.
///
/// This is not a defect. Each endpoint probes its own direction, so the two
/// figures converge at different rates and need never be equal. It has one
/// design consequence that a naive reading of "the MTU is 1500" gets wrong: a
/// receiver must accept records sized for the *peer's* budget, which it cannot
/// observe. So the record ceiling ([`crate::MAX_PAYLOAD_LEN`]) must be far above
/// any single path's MTU, and only the *sender* clamps to its own budget. A
/// receiver that clamped to its own PMTU would drop the peer's valid records.
pub const MEASURED_PMTU_ASYMMETRY: usize = 252;

/// Largest tunnel payload on a 1500-byte path: measured, minus our header.
pub const QUIC_PAYLOAD_1500: usize = MEASURED_MAX_DATAGRAM_1500 - TUNNEL_HDR;

/// Largest tunnel payload after DPLPMTUD from 1200.
pub const QUIC_PAYLOAD_DPLPMTUD: usize = MEASURED_MAX_DATAGRAM_DPPLMTUD - TUNNEL_HDR;

/// Conservative payload floor: the smallest record budget a QUIC carrier has ever reported on
/// this stack, before DPLPMTUD raises it.
///
/// Nothing clamps to this at run time. The sender's limit comes from the carrier itself
/// (`Link::max_record()`, i.e. quinn's `max_datagram_size()`), which is live per path and moves
/// as discovery proceeds; a constant here would only be a second answer to a question the socket
/// already answers, which is the bug class this workspace keeps removing. Its job is the one a
/// constant is uniquely good at: pinning the floor in a test, so a `quinn` upgrade that starts
/// reporting a smaller budget than this fails here instead of quietly shrinking what the tunnel
/// can carry.
pub const QUIC_PAYLOAD_FLOOR: usize = 1162 - TUNNEL_HDR;

/// What the tunnel costs, as a fraction, for a given class of traffic.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Overhead {
    /// Bytes on the wire, including outer headers.
    pub wire_bytes: usize,
    /// Bytes of user payload (an inner IP packet).
    pub user_bytes: usize,
}

impl Overhead {
    pub fn ratio(&self) -> f64 {
        if self.user_bytes == 0 {
            return 0.0;
        }
        self.wire_bytes as f64 / self.user_bytes as f64
    }

    pub fn percent(&self) -> f64 {
        (self.ratio() - 1.0) * 100.0
    }
}

/// Overhead for a record that fills a 1500-byte path, which is the best case and
/// the only case where the specification's 5–10% claim holds.
pub fn bulk_record() -> Overhead {
    Overhead {
        wire_bytes: 1500,
        user_bytes: QUIC_PAYLOAD_1500,
    }
}

/// Overhead for a voice datagram, unpadded.
///
/// `voice_payload` is the inner IP packet size: a 20 ms G.711 frame is 160 bytes
/// of RTP plus 12 bytes of RTP header plus IP/UDP headers, so ~212 bytes.
pub fn voice_record(voice_payload: usize) -> Overhead {
    Overhead {
        wire_bytes: framing_cost() + voice_payload,
        user_bytes: voice_payload,
    }
}

/// Overhead if voice datagrams were padded to a fixed size. Used only by tests
/// and by the diagnostics report, to show a user why padding is off.
pub fn padded_voice_record(voice_payload: usize, padded_to: usize) -> Overhead {
    Overhead {
        wire_bytes: framing_cost() + padded_to,
        user_bytes: voice_payload,
    }
}

/// Total per-record framing on a 1500-byte path: everything the 1500 bytes
/// carry that is not user payload.
pub const fn framing_cost() -> usize {
    1500 - QUIC_PAYLOAD_1500
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_record_fits_one_datagram_and_stays_under_seven_percent() {
        let o = bulk_record();
        assert_eq!(o.wire_bytes, 1500);
        assert_eq!(o.user_bytes, 1410);
        assert!(
            o.percent() < 7.0,
            "overhead bulk {:.2}% vượt 7%",
            o.percent()
        );
        // The remaining 90 bytes are accounted for by name, not by magic number.
        // 1500 − 1434 = 66 bytes of outer IP+UDP and QUIC packet overhead, plus
        // our 24-byte record header. `QUIC_WIRE_OVERHEAD` is 38: the short
        // header, packet number, AEAD tag and the DATAGRAM frame itself.
        assert_eq!(
            framing_cost(),
            IPV4_HDR + UDP_HDR + QUIC_WIRE_OVERHEAD + TUNNEL_HDR
        );
        assert_eq!(
            1500 - MEASURED_MAX_DATAGRAM_1500,
            IPV4_HDR + UDP_HDR + QUIC_WIRE_OVERHEAD
        );
    }

    #[test]
    fn the_measured_payload_is_not_the_documented_one() {
        // The specification assumed 1428 bytes of QUIC payload on a 1500-byte
        // path and a 26-byte record header, i.e. 1402 usable bytes. quinn on
        // this toolchain reports 1434 and our header is 24, so the real figure
        // is 1410 — eight bytes more, not less. Both numbers are pinned so a
        // quinn upgrade that changes either the MTU or the DATAGRAM framing
        // fails here instead of silently shrinking the MTU clamp.
        assert_eq!(MEASURED_MAX_DATAGRAM_1500, 1434);
        assert_eq!(QUIC_PAYLOAD_1500, 1410);
        assert_eq!(QUIC_PAYLOAD_1500, 1434 - TUNNEL_HDR);
        const { assert!(QUIC_PAYLOAD_1500 != 1402) };
        const { assert!(TUNNEL_HDR == 24) };
    }

    #[test]
    fn dplpmtud_recovers_most_of_the_path_mtu_from_the_1200_floor() {
        // Starting at 1200 and discovering upwards is the default and it works:
        // 1162 → 1414 measured. Only 20 bytes short of the 1500-path figure.
        assert_eq!(MEASURED_MAX_DATAGRAM_DPPLMTUD, 1414);
        assert_eq!(QUIC_PAYLOAD_DPLPMTUD, 1390);
        const { assert!(QUIC_PAYLOAD_DPLPMTUD > QUIC_PAYLOAD_FLOOR) };
        const { assert!(QUIC_PAYLOAD_DPLPMTUD < QUIC_PAYLOAD_1500) };
    }
    #[test]
    fn voice_overhead_is_large_because_the_packet_is_small() {
        // 90 bytes of framing on a 212-byte voice datagram. This is the honest
        // number, and the reason the specification's "5–10%" is not a property
        // of the protocol but of the traffic mix.
        let o = voice_record(212);
        assert!(
            o.percent() > 38.0 && o.percent() < 48.0,
            "overhead voice {:.1}%",
            o.percent()
        );
    }

    #[test]
    fn padding_voice_to_a_bucket_is_catastrophic() {
        // The quantitative case against padding everything (RT-05).
        let plain = voice_record(212);
        let padded = padded_voice_record(212, 640);
        assert!(
            padded.percent() > 240.0,
            "đệm voice chỉ {:.0}%",
            padded.percent()
        );
        // 302 bytes on the wire become 730: 2.4×, i.e. the user pays 2.4× for
        // the same 212 bytes of speech.
        assert!(
            padded.wire_bytes as f64 > 2.4 * plain.wire_bytes as f64,
            "đệm chỉ tăng {:.2}×",
            padded.wire_bytes as f64 / plain.wire_bytes as f64
        );
    }

    #[test]
    fn the_floor_still_carries_several_voice_packets() {
        // The floor the sender falls back to before DPLPMTUD has raised the carrier's own
        // figure. It must comfortably hold several voice packets, else the smallest path this
        // stack claims to support could not carry the traffic the tunnel exists for.
        const { assert!(QUIC_PAYLOAD_FLOOR > 4 * 212) };
        assert_eq!(QUIC_PAYLOAD_FLOOR, 1138);
    }

    #[test]
    fn ipv6_costs_exactly_twenty_more_bytes_than_ipv4() {
        // Sanity on the outer accounting; IPv6 needs no extra tunnel header.
        assert_eq!(IPV6_HDR - IPV4_HDR, 20);
    }

    #[test]
    fn the_record_ceiling_is_far_above_any_single_path_mtu() {
        // Because PMTU is per-direction and unobservable by the receiver, the
        // ceiling cannot be derived from the local path. This is the assertion
        // that keeps a future "optimisation" from clamping the ceiling to
        // `QUIC_PAYLOAD_1500` and silently dropping the peer's full-size records.
        const { assert!(crate::MAX_PAYLOAD_LEN > 8 * QUIC_PAYLOAD_1500) };
        const { assert!(MEASURED_PMTU_ASYMMETRY > 0) };
        const { assert!(MEASURED_PMTU_ASYMMETRY < QUIC_PAYLOAD_1500) };
    }

    #[test]
    fn a_zero_payload_does_not_divide_by_zero() {
        let o = Overhead {
            wire_bytes: 90,
            user_bytes: 0,
        };
        assert_eq!(o.ratio(), 0.0);
        assert_eq!(o.percent(), -100.0);
    }
}
