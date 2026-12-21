//! The attach MAC: proving a second carrier belongs to an existing session.
//!
//! [`mirage_wire::attach`] defines the 70-byte message and leaves the MAC as a
//! trait, so the wire layer stays free of crypto dependencies and a test can
//! inject a fake. This module is the real implementation, and it lives here
//! because this crate is the one that owns the TLS exporter the key comes from.
//!
//! # Why the exporter and not a new handshake
//!
//! The first carrier is a TLS 1.3 connection that has already authenticated the
//! peer and already produced a fresh 32-byte secret tied to that whole
//! transcript: the exporter. Deriving an attach key from it costs nothing and
//! adds no new failure modes. A second handshake per carrier would need its own
//! key schedule and nonce space, all of it unaudited.
//!
//! # Why one key for both directions
//!
//! The request and the response use the same key. They are distinguishable by
//! the `kind` field, which is inside the signed region, so a captured response
//! cannot be replayed as a request — and `AttachGuard` additionally refuses a
//! response whose nonce it did not ask for.

use crate::{Link, LinkError};
use aws_lc_rs::hmac;
use mirage_wire::attach::{Attach, AttachError, Mac, ATTACH_LEN, NONCE_LEN, TAG_LEN};

/// HMAC-SHA256 over the attach message's signed region.
///
/// The key is not stored: `hmac::Key` holds it in the library's own layout, and
/// a second copy in a `#[derive(Debug)]` struct is one more place it could be
/// printed. Wrap this in an `Arc` to share it between a registry and a loop.
pub struct AttachMac {
    key: hmac::Key,
}

impl std::fmt::Debug for AttachMac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachMac").finish_non_exhaustive()
    }
}

impl AttachMac {
    /// From a 32-byte attach key, normally from [`Link::attach_key`].
    pub fn new(attach_key: &[u8; 32]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, attach_key),
        }
    }

    /// Derive the attach key from this carrier's TLS exporter.
    ///
    /// Fails when the carrier does not terminate TLS at all — a plain UDP relay
    /// would land here, and refusing is correct: an unauthenticated session
    /// cannot be resumed, because "resume" is the one place the session has to
    /// prove who it is.
    pub fn from_link(link: &dyn Link) -> Result<Self, LinkError> {
        Ok(Self::new(&link.attach_key()?))
    }

    /// Tag a signed region.
    pub fn tag(&self, signed: &[u8]) -> [u8; TAG_LEN] {
        let mut out = [0u8; TAG_LEN];
        // `sign_to_buffer` only fails when the output is shorter than the
        // algorithm's tag, and 32 bytes is SHA-256's exact size.
        hmac::sign_to_buffer(&self.key, signed, &mut out).expect("32 byte vừa đủ cho HMAC-SHA256");
        out
    }

    /// Encode a message with its tag: the 70 bytes that go on the wire.
    pub fn seal(&self, msg: &Attach) -> [u8; ATTACH_LEN] {
        let signed = msg.signed_bytes();
        msg.encode_with_tag(&self.tag(&signed))
    }

    /// Decode 70 bytes and verify their tag. Both steps, because doing only one
    /// of them is the bug this type exists to prevent.
    pub fn open(&self, buf: &[u8; ATTACH_LEN]) -> Result<Attach, AttachError> {
        let (msg, tag) = Attach::decode(buf)?;
        msg.verify(&tag, self)?;
        Ok(msg)
    }
}

impl Mac for AttachMac {
    fn verify(&self, message: &[u8], tag: &[u8; TAG_LEN]) -> bool {
        // `hmac::verify` compares in constant time, which is the contract
        // `Mac` demands: a byte-at-a-time `==` here leaks how much of a forged
        // tag was right.
        hmac::verify(&self.key, message, tag).is_ok()
    }
}

/// A nonce for an attach request.
///
/// Fifteen bytes would do; sixteen is the message's field size, so there is no
/// branch that fills the rest with something predictable.
pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut out = [0u8; NONCE_LEN];
    // Filling fails only if the operating system's RNG fails, which on every
    // platform this runs on means the process is already in trouble. Fall back
    // to a counter rather than panic in a daemon: a predictable nonce still
    // cannot forge a tag, it only makes requests distinguishable.
    if aws_lc_rs::rand::fill(&mut out).is_err() {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        out[..16].copy_from_slice(&n.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_wire::attach::{AttachCarrier, AttachKind};

    fn mac(seed: u8) -> AttachMac {
        AttachMac::new(&[seed; 32])
    }

    fn request(seq: u32) -> Attach {
        let mut req = Attach::request(
            AttachCarrier::Tcp,
            seq,
            1,
            0,
            mirage_wire::attach::MAX_RECV_WINDOW,
        );
        req.nonce = [seq as u8; NONCE_LEN];
        req.last_rx_seq = 7000 + u64::from(seq);
        req.recv_window = 4096;
        req
    }

    #[test]
    fn a_sealed_message_decodes_and_verifies() {
        let m = mac(0x11);
        let req = request(4);
        let wire = m.seal(&req);
        assert_eq!(wire.len(), ATTACH_LEN);
        assert_eq!(m.open(&wire).expect("mở lại"), req);
    }

    #[test]
    fn a_tag_from_another_key_is_rejected() {
        // The whole point of deriving the key per session: a tunnel the attacker
        // legitimately owns must not be able to attach to someone else's.
        let attacker = mac(0x22);
        let wire = mac(0x11).seal(&request(1));
        assert_eq!(
            attacker.open(&wire),
            Err(AttachError::BadTag),
            "khoá khác phải bị từ chối"
        );
    }

    #[test]
    fn one_changed_byte_breaks_the_tag() {
        let m = mac(0x33);
        let req = request(9);
        let mut wire = m.seal(&req);
        for i in 0..(ATTACH_LEN - TAG_LEN) {
            wire[i] ^= 0x01;
            assert!(m.open(&wire).is_err(), "byte {i} không được tag che");
            wire[i] ^= 0x01;
        }
        // The tag itself is not signed, so changing it must also fail.
        wire[ATTACH_LEN - 1] ^= 0x80;
        assert!(m.open(&wire).is_err());
    }

    #[test]
    fn a_response_still_verifies_under_the_same_key() {
        let m = mac(0x44);
        let req = request(2);
        let resp = Attach::response_to(&req, 8123, 2048);
        let wire = m.seal(&resp);
        let back = m.open(&wire).expect("response phải verify được");
        assert_eq!(back.kind, AttachKind::Response);
        assert_eq!(back.nonce, req.nonce, "nonce phải được vọng lại");
        assert_eq!(back.last_rx_seq, 8123);
        assert_eq!(back.attach_seq, req.attach_seq);
    }

    #[test]
    fn a_random_nonce_is_not_constant() {
        let a = random_nonce();
        let b = random_nonce();
        assert_ne!(a, b, "nonce trùng là RNG hỏng");
        assert_ne!(a, [0u8; NONCE_LEN]);
    }
}
