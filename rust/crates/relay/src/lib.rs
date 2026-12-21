//! MIRAGE-X relay: the two-way pipe between a real socket and a mux stream.
//!
//! # The shape
//!
//! ```text
//!   client app ──TCP──▶ SOCKS5 listener ──mux Open──▶ tunnel ──▶ server ──TCP──▶ target
//!        ▲                                                    │
//!        └────────────────── mux Data frames ─────────────────┘
//! ```
//!
//! On one side sits a socket that speaks bytes with no framing, timing, or
//! reliability guarantee beyond TCP's. On the other sits a mux stream that
//! speaks frames with strict ordering and credit. This crate is the adapter:
//! it is the only place in the design where a socket read becomes a frame and a
//! frame becomes a socket write, and therefore the only place where the two
//! models' mismatches can be repaired.
//!
//! # What it does not own
//!
//! * **The mux.** Credit is `mirage_mux::Stream`'s accounting; this crate asks
//!   it how much may be sent and never keeps a second counter. Two counters for
//!   one quantity is the bug class that outlives the person who wrote it.
//! * **The tunnel.** Records, replay, carrier choice are the engine's. The relay
//!   produces frames and consumes frames.
//! * **Reconnection.** If the tunnel dies, the relay's frames stop arriving;
//!   its job is to end the socket cleanly, not to resume.
//!
//! # The pieces, each testable without a real peer
//!
//! * [`chunk`] — how many bytes to read, derived from credit.
//! * [`halfclose`] — which directions are still open, so an HTTP/1.0 client's
//!   `shutdown` does not drop its response.
//! * [`pump`](mod@pump) — the two copy loops and the `try_join!` that runs them together,
//!   driven through [`TunnelReader`] / [`TunnelWriter`] so every case here is a
//!   unit test with an in-memory peer.
//!
//! Callers supply the socket and the stream: `mirage-client` relays a SOCKS5
//! client to the tunnel, `mx-server` relays the tunnel to an origin, and
//! `mirage-engine`'s UDP pump reuses the same two traits for datagrams.

pub mod chunk;
pub mod halfclose;
pub mod pump;

pub use chunk::{read_chunk, DEFAULT_CHUNK, MAX_CHUNK};
pub use halfclose::HalfClose;
pub use pump::{inbound, outbound, pump, Copied, RelayError, TunnelReader, TunnelWriter};
