//! The node key: the secret that says a tunnel may use this node.
//!
//! [`mirage_wire::hello`] owns the message layout and leaves the MAC as a trait,
//! exactly like [`mirage_wire::attach`] does. This module is the implementation
//! side: the key type, the text form an operator pastes, and the two operations a
//! node and a client need — sign a proof, verify one.
//!
//! # Shape of the secret
//!
//! A per-node symmetric key: 32 random bytes, shared between the node's
//! configuration and every link handed out for it. It is not a password — nothing
//! about it is user-chosen or low-entropy — and it travels in the `key=` of a
//! `mirage://` link the way `cert=` carries a pinned certificate. The cost of that
//! placement is stated where the link is parsed: a link with a `key=` is no longer
//! safe to paste into a chat.
//!
//! # Why one key per node and not one per user
//!
//! The tunnel's unit of trust is a node, not an account. What this proof has to
//! answer is "may this connection relay through my box", and per-user entitlement
//! is a different question with a different home (the license API in `vpn-api`).
//! A node that wants per-user keys runs a distinct `key=` per user: the protocol
//! never sees the key, only its HMAC, so the difference is entirely in how the
//! operator hands out links. Rotating a key invalidates every proof made with it,
//! which is also the whole revocation story — no revocation list, no round trip.

use crate::attach::AttachMac;
use mirage_wire::attach::AttachCarrier;
use mirage_wire::hello::{self, HelloError, PROOF_LEN};

/// A node's shared secret.
///
/// `Debug` prints nothing but the type name, because this value ends up inside a
/// `TunnelConfig` that tests print, and one `{:?}` in a log line is how a secret
/// reaches a support ticket.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeKey {
    bytes: [u8; 32],
}

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeKey").finish_non_exhaustive()
    }
}

/// Why a node key could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKeyError {
    /// Not 32 bytes once separators were removed.
    WrongLength(usize),
    /// A character that is not a hex digit.
    NotHex(char),
    /// The all-zero key, which is what an unset value looks like.
    Unset,
}

impl std::fmt::Display for NodeKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeKeyError::WrongLength(n) => write!(f, "node key phải dài 32 byte, nhận {n}"),
            NodeKeyError::NotHex(c) => write!(f, "node key chỉ chứa chữ số hex, gặp '{c}'"),
            NodeKeyError::Unset => write!(f, "node key toàn 0: coi như chưa cấu hình"),
        }
    }
}

impl std::error::Error for NodeKeyError {}

impl NodeKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// A fresh key, for an operator who does not have one.
    pub fn random() -> Result<Self, aws_lc_rs::error::Unspecified> {
        let mut bytes = [0u8; 32];
        aws_lc_rs::rand::fill(&mut bytes)?;
        Ok(Self { bytes })
    }

    /// Read the text form: 64 hex digits, optionally grouped with `-`, `_`, `:` or
    /// whitespace, because that is how a key is copied out of a terminal or a
    /// thumbprint field.
    ///
    /// Hex rather than base64 on purpose: the same string has to survive being
    /// pasted into a shell argument, a unit file and a link's query, and 64
    /// characters with no padding and no `+` or `/` survive all three. `cert=` stays
    /// base64 — a DER blob as hex would be the only thing longer than the key.
    pub fn parse(text: &str) -> Result<Self, NodeKeyError> {
        let mut nibbles = Vec::with_capacity(64);
        for c in text.chars() {
            if matches!(c, '-' | '_' | ':' | ' ' | '\t' | '\r' | '\n') {
                continue;
            }
            // ASCII hex only: `char::to_digit(16)` happily reads a Unicode digit that
            // looks like one on screen, and a key copied out of a rich-text document
            // would then parse to different bytes than the ones a human sees.
            let upper = c.to_ascii_uppercase();
            let nibble = match upper {
                '0'..='9' => upper as u8 - b'0',
                'A'..='F' => upper as u8 - b'A' + 10,
                _ => return Err(NodeKeyError::NotHex(c)),
            };
            nibbles.push(nibble);
        }
        if nibbles.len() != 64 {
            return Err(NodeKeyError::WrongLength(nibbles.len() / 2));
        }
        let mut bytes = [0u8; 32];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
        }
        if bytes == [0u8; 32] {
            return Err(NodeKeyError::Unset);
        }
        Ok(Self { bytes })
    }

    /// Lowercase hex: the form a link's `key=` and an operator's shell use.
    pub fn to_hex(&self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for b in self.bytes {
            out.push(DIGITS[(b >> 4) as usize] as char);
            out.push(DIGITS[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// The HMAC handle for this key, for signing and for verifying.
    pub fn mac(&self) -> AttachMac {
        AttachMac::new(&self.bytes)
    }

    /// Sign a session's proof: what a client puts in its first record.
    ///
    /// `attach_key` comes from [`crate::Link::attach_key`] on the *same* carrier
    /// the Hello will be sent on. A proof signed with another connection's key
    /// verifies nowhere, which is what makes every proof single-use.
    pub fn hello_proof(
        &self,
        session_id: u64,
        carrier: AttachCarrier,
        attach_key: &[u8; 32],
    ) -> [u8; PROOF_LEN] {
        self.mac()
            .tag(&hello::signed_region(session_id, carrier, attach_key))
    }

    /// Check a proof a client offered.
    ///
    /// `carrier` must be the carrier the record actually arrived on, not the one the
    /// record claims: the socket the node accepted is better evidence than a
    /// sentence in a payload.
    pub fn verify_hello(
        &self,
        session_id: u64,
        carrier: AttachCarrier,
        attach_key: &[u8; 32],
        proof: &[u8; PROOF_LEN],
    ) -> Result<(), HelloError> {
        hello::verify(&self.mac(), session_id, carrier, attach_key, proof)
    }
}

/// So a CLI can say `value.parse::<NodeKey>()?` and a link parser can say the same.
///
/// This is [`NodeKey::parse`] and nothing more: the accepted text is the same in every
/// context, so an operator who can type a key into `--node-key` can put the same string
/// in a `mirage://` link.
impl std::str::FromStr for NodeKey {
    type Err = NodeKeyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_wire::attach::TAG_LEN;

    fn key_bytes() -> [u8; 32] {
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
            0xDD, 0xEE, 0xFF, 0x00,
        ]
    }

    #[test]
    fn the_text_form_round_trips_and_forgives_separators() {
        let key = NodeKey::from_bytes(key_bytes());
        let hex = key.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(NodeKey::parse(&hex).expect("hex"), key);
        assert_eq!(
            NodeKey::parse(&hex.to_uppercase()).expect("hex in hoa"),
            key,
            "copy từ UI thường ra chữ hoa"
        );
        let grouped = format!(
            "{}-{}:{}\n{}",
            &hex[..8],
            &hex[8..24],
            &hex[24..48],
            &hex[48..]
        );
        assert_eq!(NodeKey::parse(&grouped).expect("có gạch"), key);
    }

    #[test]
    fn a_key_that_is_not_32_bytes_is_refused() {
        // The lengths a human produces typing a key: empty, one byte short, one
        // byte long. All three are refused rather than silently truncated.
        let short = "ab".repeat(31);
        let long = "ab".repeat(33);
        assert_eq!(NodeKey::parse(""), Err(NodeKeyError::WrongLength(0)));
        assert_eq!(
            NodeKey::parse(&short),
            Err(NodeKeyError::WrongLength(31)),
            "62 ký tự"
        );
        assert_eq!(
            NodeKey::parse(&long),
            Err(NodeKeyError::WrongLength(33)),
            "66 ký tự"
        );
    }

    #[test]
    fn a_key_with_a_non_hex_character_names_it() {
        // Base64 pasted into a hex field is the mistake this will really see, and the
        // message has to say which character rather than "invalid input".
        let mut text = "ab".repeat(32);
        text.push('g');
        assert_eq!(NodeKey::parse(&text), Err(NodeKeyError::NotHex('g')));
        assert_eq!(
            NodeKey::parse(&"qu".repeat(32)),
            Err(NodeKeyError::NotHex('q')),
            "base64url phải bị chê, không được đọc như hex"
        );
    }

    #[test]
    fn all_zero_is_read_as_unset_rather_than_as_a_key() {
        // Somebody will write `--node-key 0000...` to mean "bật sau". A node that
        // accepts that key is a node whose key is published in the source.
        assert_eq!(
            NodeKey::parse(&"00".repeat(32)),
            Err(NodeKeyError::Unset),
            "toàn 0"
        );
    }

    #[test]
    fn a_proof_only_verifies_under_the_key_that_made_it() {
        let right = NodeKey::random().expect("rng");
        let wrong = NodeKey::random().expect("rng");
        let attach = [0x77u8; 32];
        let proof = right.hello_proof(42, AttachCarrier::Udp, &attach);

        assert_eq!(
            right.verify_hello(42, AttachCarrier::Udp, &attach, &proof),
            Ok(())
        );
        assert_eq!(
            wrong.verify_hello(42, AttachCarrier::Udp, &attach, &proof),
            Err(HelloError::BadProof),
            "key khác phải hỏng"
        );
        assert_eq!(
            right.verify_hello(42, AttachCarrier::Tcp, &attach, &proof),
            Err(HelloError::BadProof),
            "carrier thật phải khớp"
        );
        assert_eq!(proof.len(), TAG_LEN);
    }

    #[test]
    fn the_key_never_appears_in_debug() {
        let key = NodeKey::from_bytes([0x11; 32]);
        let shown = format!("{key:?}");
        assert!(!shown.contains("1111"), "debug in ra key: {shown}");
    }
}
