//! The MIRAGE-X engine: everything that has to run in one place for a session to
//! carry streams.
//!
//! # Layering
//!
//! ```text
//!  relay (pump a socket)      mirage-relay
//!        │ TunnelReader / TunnelWriter
//!  StreamHandle                handle          one per stream, split reader/writer
//!        │ ToTunnel / consumed
//!  TunnelCore                  tunnel          mux frames → records, stream table
//!        │ records
//!  Session                     mirage-session  sequence, ack, retransmit ring
//!        │ Link
//!  Carrier                     mirage-transport QUIC or TLS/TCP
//! ```
//!
//! [`runtime::Connection`] owns the last three rows and is the single task allowed
//! to touch them. The reason is not style: the mux holds the stream table and the
//! session holds the sequence counter, so two tasks driving them would race on
//! state each assumes it owns. Anything outside the loop communicates through the
//! channels in [`runtime::LoopSenders`].
//!
//! # The pieces
//!
//! * [`tunnel`] - `TunnelCore`: the record budget, the outbox, opening and accepting.
//! * [`handle`] - `StreamHandle`/`StreamReader`/`StreamWriter`, per-stream credit.
//! * [`udp`] - datagram framing over a stream, and the relay that needs it.
//! * [`resume`] - proving a new carrier belongs to this session (`Attach`).
//! * [`runtime`] - the loop, carrier switching, and the reconnect it owns.
//!
//! # There is no second send path
//!
//! An earlier draft carried a `SessionDriver` plus a priority `OutQueue` beside the
//! loop: two tasks, a mutex around the session, and a queue that drained control
//! records before data. It is gone, and the reason is a correctness bug rather than
//! tidiness — it acknowledged `highest_rx`, the largest sequence received, instead of
//! the contiguous point. On an unordered carrier that tells the peer a hole arrived,
//! the peer discards the record that would fill it, and the stream truncates silently
//! with both sides believing the transfer completed. A send path that races the loop
//! also races the two pieces of state each thinks it owns: the mux's stream table and
//! the session's sequence counter.
//!
//! # What is deliberately absent
//!
//! No TUN device, no routing, no firewall. This engine ends at a SOCKS5 boundary on
//! loopback; whatever sits behind it (the daemon and sing-box) decides what traffic
//! exists. That keeps the failure surface of a VPN client out of a library that is
//! otherwise about one TCP-like byte stream.
//!
//! # What is present that looks like policy
//!
//! [`RelayPolicy`] — which destinations an accepted peer may ask this side to dial.
//! It belongs here rather than in the node binary because the connector lives here:
//! the code that calls `TcpStream::connect` is the last place that still has to say
//! no, and a node that re-implemented the check in its accept loop would be one
//! refactor away from a relay with no policy. Both peers run this same code; only
//! the side that accepts peer-opened streams (the server `Side`) can be asked, and
//! only the operator installs a policy at all, so a client's default is never
//! consulted.

pub mod handle;
pub mod policy;
pub mod resume;
pub mod rtt;
pub mod runtime;
pub mod tunnel;
pub mod udp;

pub use handle::{StreamHandle, StreamReader, StreamWriter};
pub use policy::{Denied, RelayPolicy};
pub use resume::{
    seal_attach, Adopted, Classification, Handshake, Initiate, Refusal, Registry, SwapError,
    SwapRequest, RESUME_TIMEOUT,
};
pub use rtt::{Rtt, RTO_INITIAL, RTO_MAX, RTO_MIN, SPARSE_MIN};
pub use runtime::CarrierHealth;
pub use runtime::{
    channels, pump_owned, pump_socket, ConnectResult, Connection, LoopChannels, LoopSenders,
    LoopStats, OpenRequest, StatsCell, StopReason, ACK_RECORDS, HOLE_TIMEOUT, SWAP_GRACE, TICK,
};
pub use tunnel::{TunnelCore, MAX_DATA_CHUNK, RECORD_BUDGET};
pub use udp::{pump_udp, push_dgram, spawn_udp, write_dgram, DgramStream, UdpEnd, UDP_IDLE};
