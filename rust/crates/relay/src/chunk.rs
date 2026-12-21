//! How many bytes a relay reads from a socket in one go.
//!
//! # Why the size is computed, not fixed
//!
//! Two constraints pull in opposite directions:
//!
//! * **Credit.** A record carrying `n` bytes spends `n` of the peer's grant. A
//!   reader that ignores credit reads bytes it cannot send, and the only place
//!   to put them is a buffer — which is the unbounded-memory bug under another
//!   name. So the read size is capped by the credit *and nothing reads when the
//!   credit is zero*.
//! * **Frame size.** A `Data` frame must fit one record, and `mirage-mux`
//!   refuses to split one. A reader that hands over 64 KiB fails at the encoder,
//!   and `mirage-relay` has no way to recover: the bytes are already off the
//!   socket.
//!
//! `min(credit, target, MAX_FRAME_PAYLOAD)` satisfies both, and returns `0` when
//! the peer has granted nothing. `0` is not an error — it is the instruction
//! "wait", and the caller's `select!` treats it as such.
//!
//! # Why `target` is a parameter
//!
//! On QUIC the useful size is one datagram minus headers (~1200 bytes); a larger
//! read just gets fragmented a layer down. On the TCP carrier a bigger read is
//! cheaper per byte. Making it a parameter keeps the choice where the carrier is
//! known instead of hard-coding one number for both.

use mirage_mux::frame::MAX_FRAME_PAYLOAD;

/// Default read size on the datagram carrier.
///
/// 1200 bytes of payload plus the 8-byte mux header and the 24-byte tunnel
/// header is 1232, under the 1434 `max_datagram_size` measured on this stack
/// (see `docs/mirage-x.md`), and under the 1200-byte initial QUIC MTU with
/// headroom for the DATAGRAM frame header.
pub const DEFAULT_CHUNK: usize = 1200;

/// Largest read the relay will ever request, regardless of `target`.
///
/// Equal to the biggest legal `Data` payload, so a caller cannot configure the
/// relay into producing a frame the mux must reject.
pub const MAX_CHUNK: usize = MAX_FRAME_PAYLOAD;

/// Bytes to read from the socket now. `0` means wait.
#[inline]
pub fn read_chunk(credit: u32, target: usize) -> usize {
    if credit == 0 {
        return 0;
    }
    let target = target.clamp(1, MAX_CHUNK);
    (credit as usize).min(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_credit_means_read_nothing_rather_than_buffering() {
        // The core rule. A reader that ignored this would put the bytes in a
        // buffer nobody bounded, which is how the daemon grows without limit.
        assert_eq!(read_chunk(0, DEFAULT_CHUNK), 0);
    }

    #[test]
    fn a_large_window_still_reads_one_frame_at_a_time() {
        // Reading the whole 256 KiB window would produce frames the mux must
        // reject, and the bytes would already be off the socket.
        assert_eq!(read_chunk(256 * 1024, DEFAULT_CHUNK), DEFAULT_CHUNK);
    }

    #[test]
    fn a_small_window_bounds_the_read_and_not_the_other_way_round() {
        // The tail of a nearly spent window: read exactly what is left, then
        // stop until a grant arrives.
        assert_eq!(read_chunk(37, DEFAULT_CHUNK), 37);
    }

    #[test]
    fn a_target_above_the_frame_cap_is_clamped_not_honoured() {
        // A caller that asks for 1 MiB reads must not be able to make this
        // layer emit a frame the encoder will refuse.
        assert_eq!(read_chunk(u32::MAX, 1 << 20), MAX_CHUNK);
        assert_eq!(MAX_CHUNK, MAX_FRAME_PAYLOAD);
    }

    #[test]
    fn a_zero_target_still_makes_progress_instead_of_spinning() {
        // A misconfigured target must not turn the relay into a busy loop that
        // never reads; one byte is slow but alive, and the stats make it visible.
        assert_eq!(read_chunk(100, 0), 1);
    }

    #[test]
    fn the_default_chunk_fits_one_datagram_after_the_headers() {
        // The arithmetic that keeps a read from being fragmented one layer down.
        const {
            assert!(DEFAULT_CHUNK + mirage_mux::frame::HEADER_LEN + mirage_wire::HEADER_LEN <= 1434)
        };
    }
}
