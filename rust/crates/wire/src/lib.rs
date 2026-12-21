//! MIRAGE-X tunnel framing: the part that is *ours*.
//!
//! # What this crate is not
//!
//! It is not a cryptography implementation, and it deliberately does not
//! contain a handshake, a key schedule, or a second AEAD layer.
//!
//! That is a design decision, not a shortcut. Both carriers terminate in
//! TLS 1.3:
//!
//! * the fast carrier is QUIC, whose packets are AEAD-protected by TLS 1.3
//!   keys derived per connection, and whose default key exchange in `rustls`
//!   is already `X25519MLKEM768` (post-quantum hybrid);
//! * the fallback carrier is TLS 1.3 over TCP, which is AEAD-protected for the
//!   same reason.
//!
//! Adding our own ChaCha20-Poly1305 on top would double the per-packet cost,
//! add a nonce space we would have to keep correct forever, and buy exactly
//! nothing: the outer layer already authenticates every byte. Hysteria2 makes
//! the same choice. WireGuard implements its own AEAD only because it has no
//! TLS underneath.
//!
//! The one exception is [`hello`], and it is not a contradiction: it adds no
//! cipher and no key exchange, only the layout of an HMAC a node can check with
//! a secret it was configured with. TLS proves who the server is; it says nothing
//! about whether the client is allowed to be there, and that is a policy question
//! the transport layer cannot answer.
//!
//! # What this crate is
//!
//! The layer a VPN needs on top of a transport that QUIC does not provide:
//!
//! * [`frame`] — the record format carrying IP packets, so a record can be
//!   re-sent byte-for-byte after a carrier switch.
//! * [`seq`] — strict monotonic counters and an epoch ledger that make a
//!   sequence number structurally un-reusable.
//! * [`replay`] — a sliding duplicate filter sized for the overlap window where
//!   two carriers are alive at once. This is the only reason re-sent records
//!   are safe: the receiver must never deliver the same IP packet twice.
//! * [`sendring`] — a bounded ring of unacknowledged records. This is the
//!   honest core of the "no drop on switch" claim: a switch loses nothing as
//!   long as the backlog fits, and the size of that ring is a configured
//!   number, not a slogan.
//! * [`carrier`] — arbitration between QUIC/UDP and TLS/TCP. A pure function of
//!   observations and a monotonic clock, so every anti-flap rule is testable
//!   without a network.
//! * [`hello`] — the byte layout of a node-key proof, so a node can refuse a
//!   tunnel that never showed it the key. Verification only: the key itself lives
//!   in [`crate::Mac`], implemented by the transport layer.
//! * [`pad`] — length-bucket padding, applied only where it changes what an
//!   observer sees.
//! * [`overhead`] — the byte budget. If a design change makes the tunnel
//!   expensive, a test fails instead of a user's data plan.
//!
//! Every module is I/O free and dependency free, so it compiles and is unit
//! tested on any host, including CI without a Windows SDK.

pub mod attach;
pub mod carrier;
pub mod ctrl;
pub mod frame;
pub mod hello;
pub mod overhead;
pub mod pad;
pub mod replay;
pub mod sendring;
pub mod seq;

pub use attach::{Attach, AttachCarrier, AttachError, AttachGuard, AttachKind, Mac};
pub use carrier::{Carrier, CarrierController, CarrierPolicy, Observation, Signal};
pub use ctrl::{Control, ControlError};
pub use frame::{Flags, FrameError, Header, Kind, HEADER_LEN};
pub use hello::{HelloError, PROOF_LEN};
pub use pad::{PadPolicy, Padder, TrafficClass};
pub use replay::{ReplayVerdict, ReplayWindow};
pub use sendring::{Contiguous, Overrun, SendRing};
pub use seq::{Adopted, Direction, EpochError, EpochLedger, SeqCounter};

/// Wire version of the tunnel record format.
///
/// A change here is a breaking protocol change and must be negotiated during
/// the handshake, never silently accepted: a peer that guesses wrong would
/// misparse lengths and desynchronise the stream.
pub const WIRE_VERSION: u8 = 1;

/// Largest payload this layer will accept in a single record.
///
/// 16 KiB rather than the 65535 the length field could express: a TUN read
/// larger than the interface MTU is a caller bug, and accepting it would let a
/// peer make us allocate 64 KiB per record before any validation.
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024;
