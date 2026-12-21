//! Proving the tunnel belongs to the node, before the node relays anything.
//!
//! # What the carrier does and does not prove
//!
//! Both carriers terminate TLS 1.3 and both use `with_no_client_auth`: the
//! client authenticates the *server*, and nothing authenticates the client. That
//! is enough for confidentiality and enough to stop a man in the middle, and it
//! is not enough to answer the only question a node operator cares about — *may
//! this connection use my bandwidth, and may it dial what it is about to ask
//! for?* Without an answer, every MIRAGE-X node is an open proxy: anyone who can
//! reach the port gets a session, and the first thing a stranger scans with is
//! the node itself.
//!
//! The fix has to sit above the carrier rather than inside it. rustls and quinn
//! expose no external-PSK hook for this (TLS 1.3's `psk_exchange_modes` is not
//! wired up), and a second handshake would mean a second key schedule written by
//! hand. Instead the proof rides in the *first control record* of a session and
//! reuses the one secret both sides already hold:
//!
//! ```text
//! proof = HMAC-SHA256(node_key, "MX1-HELLO-V1" || session_id || carrier || attach_key)
//! ```
//!
//! Three properties, each from one of the inputs:
//!
//! * `node_key` is the secret the client must know, and it never goes on the
//!   wire. HMAC-SHA256 is a one-way function of it, so seeing a proof does not
//!   yield the key.
//! * `attach_key` is derived from *this* session's first TLS transcript
//!   ([`crate::attach`]). It is fresh per connection, which makes every proof
//!   single-use: a captured Hello cannot be replayed onto a new carrier, because
//!   the replaying side would need the new carrier's attach key.
//! * `session_id` is what the header already claims, so a proof made for one
//!   session cannot be spent on another.
//!
//! # Why proving it once is enough
//!
//! Only the first carrier carries a Hello. A second carrier proves itself with an
//! attach MAC under the attach key, and that key belongs to a session the node
//! admitted — which it only ever did after a valid Hello. The chain is
//! "node key → session admitted → attach key → resume", so a resume cannot get
//! around the node key, and a node that starts requiring a key does not have to
//! change anything about the resume path.
//!
//! # Refusing quietly
//!
//! A bad or missing proof ends the carrier with no message. "Wrong key" and "this
//! node wants a key at all" are the same observable event from outside — a closed
//! connection — because a reply would be an oracle that maps ports to nodes that
//! guard themselves. `mirage_engine::Registry::resume` already refuses attach
//! requests the same way, for the same reason.

use crate::attach::{AttachCarrier, Mac, TAG_LEN};

/// Domain separation, so a node key can never be valid as two things at once.
pub const LABEL: &[u8; 12] = b"MX1-HELLO-V1";
/// The attach key's size, which is also [`crate::attach`]'s.
pub const ATTACH_KEY_LEN: usize = 32;
/// Bytes the HMAC covers: label + session id + carrier + attach key.
pub const SIGNED_LEN: usize = LABEL.len() + 8 + 1 + ATTACH_KEY_LEN;
/// A proof's size, i.e. one HMAC-SHA256 tag.
pub const PROOF_LEN: usize = TAG_LEN;

/// The bytes a node-key proof is computed over.
///
/// Free function rather than a struct: there is exactly one message here, and a
/// type to construct would be one more place a field could be dropped from the
/// MAC. `carrier` is the sender's *claim* about which carrier it is on; the
/// verifier compares it against the socket it actually accepted, which is what
/// makes the claim checked instead of cosmetic.
pub fn signed_region(
    session_id: u64,
    carrier: AttachCarrier,
    attach_key: &[u8; ATTACH_KEY_LEN],
) -> [u8; SIGNED_LEN] {
    let mut out = [0u8; SIGNED_LEN];
    let mut at = 0;
    out[at..at + LABEL.len()].copy_from_slice(LABEL);
    at += LABEL.len();
    out[at..at + 8].copy_from_slice(&session_id.to_le_bytes());
    at += 8;
    out[at] = carrier.as_u8();
    at += 1;
    out[at..].copy_from_slice(attach_key);
    out
}

/// Why a Hello was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloError {
    /// The tag does not follow from the node key and this connection's secrets.
    /// Either the client does not hold the key, or it is not talking to the node
    /// it thinks it is.
    BadProof,
}

impl std::fmt::Display for HelloError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HelloError::BadProof => write!(f, "chứng minh node key không hợp lệ"),
        }
    }
}

impl std::error::Error for HelloError {}

/// Check a proof against a MAC keyed by the node key.
///
/// Verification only: signing needs the node key, and this crate holds no crypto.
/// The [`Mac`] contract supplies the constant-time comparison, so a wrong proof
/// costs the same work as a right one and leaks nothing about how close it was.
pub fn verify<M: Mac>(
    mac: &M,
    session_id: u64,
    carrier: AttachCarrier,
    attach_key: &[u8; ATTACH_KEY_LEN],
    proof: &[u8; PROOF_LEN],
) -> Result<(), HelloError> {
    let signed = signed_region(session_id, carrier, attach_key);
    if mac.verify(&signed, proof) {
        Ok(())
    } else {
        Err(HelloError::BadProof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test MAC: an FNV-1a stretched to 32 bytes over every message byte, so a
    /// field left out of the signed region shows up as a failure instead of being
    /// masked by a weak double. Same shape as [`crate::attach`]'s.
    struct FakeMac {
        key: [u8; 32],
    }

    impl FakeMac {
        fn tag(&self, message: &[u8]) -> [u8; TAG_LEN] {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for &b in self.key.iter().chain(message.iter()) {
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
    }

    impl Mac for FakeMac {
        fn verify(&self, message: &[u8], tag: &[u8; TAG_LEN]) -> bool {
            self.tag(message) == *tag
        }
    }

    fn key(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn the_signed_region_covers_every_input() {
        assert_eq!(SIGNED_LEN, 12 + 8 + 1 + 32);
        let a = signed_region(7, AttachCarrier::Udp, &key(1));
        assert_eq!(&a[..12], LABEL);
        assert_eq!(u64::from_le_bytes(a[12..20].try_into().expect("8")), 7);
        assert_eq!(a[20], AttachCarrier::Udp.as_u8());
        assert_eq!(&a[21..], &key(1));

        // Each input moves the region, so none of them can be forged around.
        for (session, carrier, attach) in [
            (8u64, AttachCarrier::Udp, key(1)),
            (7, AttachCarrier::Tcp, key(1)),
            (7, AttachCarrier::Udp, key(2)),
        ] {
            assert_ne!(
                a,
                signed_region(session, carrier, &attach),
                "thay {session}/{carrier:?} phải đổi vùng ký"
            );
        }
    }

    #[test]
    fn a_proof_from_the_same_key_and_connection_verifies() {
        let node = FakeMac { key: key(0xA1) };
        let attach = key(0x55);
        let proof = node.tag(&signed_region(42, AttachCarrier::Tcp, &attach));
        verify(&node, 42, AttachCarrier::Tcp, &attach, &proof).expect("đúng key thì phải đạt");
    }

    #[test]
    fn a_proof_from_another_node_key_does_not() {
        // The whole point of the message: this is the only thing an attacker who
        // can reach the port but not the key can offer, and it must not be enough.
        let holder = FakeMac { key: key(0xA1) };
        let stranger = FakeMac { key: key(0xA2) };
        let attach = key(0x55);
        let proof = holder.tag(&signed_region(42, AttachCarrier::Tcp, &attach));
        assert_eq!(
            verify(&stranger, 42, AttachCarrier::Tcp, &attach, &proof),
            Err(HelloError::BadProof)
        );
    }

    #[test]
    fn a_proof_does_not_move_between_sessions_or_carriers() {
        let node = FakeMac { key: key(0xA1) };
        let attach = key(0x55);
        let proof = node.tag(&signed_region(42, AttachCarrier::Udp, &attach));

        assert_eq!(
            verify(&node, 43, AttachCarrier::Udp, &attach, &proof),
            Err(HelloError::BadProof),
            "session id trong header không được là thứ duy nhất bị kiểm"
        );
        assert_eq!(
            verify(&node, 42, AttachCarrier::Tcp, &attach, &proof),
            Err(HelloError::BadProof),
            "carrier thật phải khớp với carrier đã ký"
        );
    }

    #[test]
    fn a_proof_is_different_for_every_new_connection() {
        // Replay defence: the attach key changes with the TLS transcript, so a
        // captured Hello is worthless on the next connection even though the node
        // key never changes.
        let node = FakeMac { key: key(0xA1) };
        let first = node.tag(&signed_region(9, AttachCarrier::Udp, &key(1)));
        let second = node.tag(&signed_region(9, AttachCarrier::Udp, &key(2)));
        assert_ne!(first, second);
        assert_eq!(
            verify(&node, 9, AttachCarrier::Udp, &key(2), &first),
            Err(HelloError::BadProof)
        );
    }
}
