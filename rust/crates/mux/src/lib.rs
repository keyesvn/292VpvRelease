//! MIRAGE-X stream multiplexing: many application connections over one tunnel.
//!
//! # The problem this crate solves
//!
//! The tunnel below carries *records*, not connections. A record has a payload
//! and a sequence number and no notion of "which of the six connections this
//! browser tab opened". Something has to supply that notion, and it has to
//! supply it without a second round trip per connection — a proxy that costs
//! one RTT to open a stream plus one RTT to open a connection is slower than
//! the direct path it replaced.
//!
//! # The three decisions
//!
//! 1. **Ids are parity-separated.** The client allocates even ids, the server
//!    odd. No negotiation, no reserved range, and no collision when both ends
//!    open a stream in the same millisecond — which is what happens on every
//!    page load.
//! 2. **Credit is granted on consume, not on arrival.** This is the difference
//!    between "bounded memory" and "whatever the peer sends". A stalled consumer
//!    slows its sender, one hop of back-pressure that TCP would have applied
//!    anyway.
//! 3. **`Data` frames do not share a record with anything.** On a lossy
//!    carrier, packing two streams into one datagram means one loss costs both
//!    streams a retransmission, and the amplification is what makes a mux feel
//!    worse than the separate connections it replaced.
//!
//! # What is deliberately absent
//!
//! No retransmission timers, no congestion control, no checksums, no
//! encryption. Every one of those is supplied by the layer below: TLS 1.3
//! authenticates, QUIC recovers loss and manages the path, and the session
//! layer orders records and remembers what was acknowledged. This crate only
//! decides *which stream* a byte belongs to and *how much* a stream may send.
//!
//! Like [`mirage_wire`], it performs no I/O, so every rule above is a unit test
//! with no socket and no clock.

pub mod frame;
pub mod mux;
pub mod stream;

pub use frame::{decode, decode_all, Frame, FrameError, Kind, StreamId, HEADER_LEN};
pub use mux::{Mux, MuxConfig, MuxError, OnFrame, Outgoing, Packed, Side};
pub use stream::{State, Stream, StreamConfig, StreamError};
