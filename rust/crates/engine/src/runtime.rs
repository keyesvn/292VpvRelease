//! The connection loop: one `Link`, one `Session`, one `TunnelCore`.
//!
//! # Why one task, and why it does not await on sockets
//!
//! The loop never awaits a relay task. Everything it waits on is either the
//! carrier (a record arrived) or one of its own channels (a relay produced a
//! chunk, a connector accepted a stream, the ack timer fired). That is what
//! bounds its latency: a 50 ms ack tick is 50 ms regardless of how many streams
//! are busy, because no stream's socket is in this task's await set.
//!
//! # The ordering that matters
//!
//! Four steps, every turn:
//!
//! 1. **Receive.** A record arrives, the session classifies it, the mux frames
//!    inside it are dispatched. This may queue an `OpenOk` or a `Window`.
//! 2. **Drain.** A relay hands over what it consumed or what it wants to send.
//!    Consumption becomes a `Window` frame; a send becomes a `Data` frame.
//! 3. **Ack.** If the tick fired or enough arrived, one control record is
//!    issued from the session directly — it is already a complete record.
//! 4. **Send.** Mux frames are packed into records, both kinds are written.
//!
//! Doing 2 before 4 matters: a chunk consumed in this turn returns credit in the
//! same turn, so a bulk transfer on a high-latency path does not pay an extra
//! tick per window.
//!
//! # Why acks are a timer and not a reaction
//!
//! The session only shrinks its retransmit ring when it sees an ack, and a
//! one-way download produces no natural ack point. Without the timer the ring
//! fills on every large download and the session dies of `Overrun` while the
//! network is healthy.

use std::pin::Pin;
use std::time::Duration;

use mirage_session::{Ignored, Inbound, ReceiveError, Session};
use mirage_socks5::Target;
use mirage_transport::{attach::AttachMac, Link, LinkError};
use mirage_wire::ctrl::{Sack, HOLE_SLOTS};
use mirage_wire::{Attach, Carrier, Control, Kind, TrafficClass};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, trace, warn};

use crate::handle::{StreamCtx, StreamHandle, ToTunnel};
use crate::resume::{
    seal_attach, Adopted, Handshake, SwapError, SwapRequest, FIRST_ATTACH_SEQ, RESUME_TIMEOUT,
};
use crate::tunnel::{TunnelCore, RECORD_BUDGET};

/// How often the loop considers time-based work when nothing else happened.
///
/// One timer does not wait for it: the retransmit deadline is armed as its own `select!` arm
/// (`wait_for_retry`), because the sparse regime runs at 20 ms and a sweep that also waits for a
/// tick pays the difference in latency on exactly the paths that measured a sub-millisecond round
/// trip. The rest is coarser than this figure anyway - keepalive at 20 s, silence at 100 s - and
/// hole reports are driven by the record that revealed the hole, with the tick only as the bound
/// for a report held back by pacing.
pub const TICK: Duration = Duration::from_millis(50);

/// Records to receive before sending an ack, rather than waiting for the tick.
///
/// The peer's send ring holds `ring_capacity` records (512 today) and it cannot issue
/// another until one of ours is acknowledged, so the *ack cadence is the throughput
/// ceiling*: `ring_capacity * record_size / ack_interval`. Driven only by a 50 ms tick
/// that is about 13 MB/s, measured 7.7 - a bulk download stalling on a timer while the
/// path is idle. Acking every 32 records makes the ring drain at the rate the path
/// delivers, for one ~40-byte control record per 43 kB of data.
///
/// The tick stays as the latency bound for trickle traffic: a stream that received four
/// records must not wait for a threshold that never comes.
pub const ACK_RECORDS: u64 = 32;

/// A record send that takes longer than this has failed.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a tunnel may go without hearing anything before it pokes the path.
///
/// Every deployment of this product sits behind at least one stateful
/// middlebox — a home NAT, a carrier's CGNAT, sometimes a corporate firewall —
/// and each of them deletes the mapping for a connection it sees no traffic on.
/// Consumer NATs give up in 30–120 s on TCP, CGNAT far sooner. When the mapping
/// goes, nothing on either end is told: the two sides keep writing into sockets
/// the middlebox has stopped forwarding, so the tunnel does not fail, it goes
/// *black* — the first packet after a quiet minute is the one that hangs.
///
/// The QUIC carrier survives this on its own (`keep_alive_interval` is set on the
/// transport, so quinn emits padding frames every 15 s and the mapping is fed).
/// The TLS/TCP carrier has nothing, and TCP is the fallback that exists precisely
/// for networks that break UDP. So the tunnel must keep itself alive at the
/// record layer, where both carriers get it.
///
/// Only *inbound* silence pushes this deadline: a one-way upload still needs
/// proof that the far end is answering, and a live download already feeds the
/// middlebox with its own traffic.
pub const KEEPALIVE_AFTER: Duration = Duration::from_secs(20);

/// Random extra wait added to each keepalive period.
///
/// A keepalive with a fixed period and a fixed size is a beacon: three
/// 90-byte records at exactly 20 s is a signature a passive observer can match
/// against every other tunnel on the same path, and it identifies the client
/// software rather than the user. The period is spread here; the record's length
/// is spread by [`mirage_wire::Padder`], which pads idle traffic into a bucket
/// plus jitter.
pub const KEEPALIVE_JITTER: Duration = Duration::from_secs(5);

/// How long a peer may stay silent, with keepalives going out, before the path is
/// declared dead.
///
/// Three full periods of non-answer. One lost poke means nothing on a datagram
/// carrier, and the ring retransmits it every RTO anyway; three means the
/// retransmits were lost too. Below this the tunnel would tear itself down over
/// ordinary congestion.
///
/// This is not a substitute for the hole deadline: [`HOLE_TIMEOUT`] (6 s) catches
/// a peer that answers *nothing* while records pile up behind a gap, and it fires
/// first. Silence is the case the hole timer cannot see — a carrier that still
/// accepts writes, delivers nothing, and never reports an error.
pub const KEEPALIVE_SILENCE: Duration = Duration::from_secs(100);

/// How long one target address may take to accept before the next is tried.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Slots in the session's send ring kept free for the tunnel's own `Ack`.
///
/// Acks are the only record that frees ring space, so a loop that filled the
/// ring completely could not send the very ack that would unblock it. One slot
/// is a hard requirement; a few more cover an ack that carries several streams'
/// worth of control frames in the same turn.
pub const ACK_RESERVE: usize = 4;

/// How long an unacknowledged record may wait before it is re-sent.
///
/// Not derived from RTT in M1: the carrier policy that measures RTT is M2, and a
/// made-up figure would be worse than an honest conservative one. 200 ms is
/// above any RTT this tunnel targets and below the point where a voice call
/// has already died; the cross-carrier switch is what actually keeps that
/// latency down, and this timer is the backstop for a single lost record, not
/// the mechanism.
///
/// The mechanism is the hole report: a peer that names the record it is missing gets it
/// back inside one round trip ([`SACK_MIN`], `Connection::report_holes`,
/// [`Session::replay`](mirage_session::Session::replay)), and this timer only has to cover
/// the reports that were themselves lost. So a recovery figure read off this constant is
/// wrong in both directions — 200 ms is the ceiling of the slow path, not the cost of a
/// hole, and it is no longer the number the UDP measurements were taken against.
///
/// It is also no longer a fixed figure at runtime: [`Rtt`](crate::rtt::Rtt) reads the timeout off
/// the round trips this tunnel already measures, and this constant is what it uses until the first
/// sample arrives. It stays the figure for a *congested* backlog; a nearly empty one uses the
/// tighter [`SPARSE_MIN`](crate::rtt::SPARSE_MIN) regime — see `Connection::sweep_interval`.
pub const RETRANSMIT_TIMEOUT: Duration = crate::rtt::RTO_INITIAL;

/// Records re-sent per timeout.
///
/// Bounded so one expiry does not dump a whole ring onto a path that is
/// probably already struggling. The next expiry continues where this one
/// stopped, so a large hole is refilled over a few RTOs rather than in one
/// burst that congests the path further.
pub const RETRANSMIT_BATCH: usize = 64;

/// Shortest interval between two hole reports from the same side.
///
/// The report is what makes recovery cost a round trip instead of a timeout, so the bound
/// has to be small; it exists only because a flood can reveal a new hole on nearly every
/// arriving record, and a control record per record would double the traffic during the
/// interval the path is worst. Five milliseconds is ten round trips on a bad mobile path
/// and twenty-five on a wire one — lost time nobody notices next to the 200 ms this replaces.
///
/// Deferring, not dropping: the next arriving record, or the next tick, tries again.
pub const SACK_MIN: Duration = Duration::from_millis(5);

/// How long a still-open hole may go without being named again.
///
/// One report is a coin flip. It travels the path that just lost a record, so on a 5% path one
/// report in twenty is lost too — and a lost report leaves nothing behind but the sweep, 200 ms
/// or several sweeps, which is precisely the latency this message was added to remove. Measured:
/// with a single report, 5% loss on a loopback tunnel produced four datagrams out of 400 taking
/// 140–204 ms while the median stayed at 0.4 ms.
///
/// The fix is to stop treating the report as an event. The mask is recomputed from what this side
/// actually holds, so repeating it asks for the same records, and a peer that already sent them
/// spends one duplicate that the replay window discards. A hundred milliseconds is two loop turns:
/// long enough that a hole which heals in one round trip is never repeated, short enough to beat
/// the sweep to the hole.
pub const HOLE_REASK: Duration = Duration::from_millis(100);

/// How many times one hole is re-named before the timeout walk is left to finish it.
///
/// The bound is for a hole the peer cannot fill at all — a record it dropped before it was ever
/// acknowledged. Without a cap that ask repeats forever at twice the traffic; with it, the worst
/// case is four asks over 400 ms, and after that the sweep is no slower anyway.
pub const HOLE_REASK_MAX: u32 = 4;

/// How long the apply point may stay parked on one sequence before the tunnel is
/// declared dead.
///
/// A hole is normally transient: the peer's retransmit refills it, and the loop
/// moves on. But a record whose *payload* does not parse is not transient — the
/// carrier protects it with AEAD, so a retransmit is byte-identical and the hole
/// can never clear. Without a deadline the loop would sit there forever while the
/// carrier looks perfectly healthy; the daemon's health probe would eventually
/// notice (~18 s, three 6 s probes) and restart the engine, but the engine's own
/// error is the one worth reporting.
///
/// Six seconds is deliberately well past the time a real gap needs: the peer
/// re-sends 64 records per RTO (200 ms) and its ring holds 512, so one full pass
/// costs eight RTOs, 1.6 s. Three passes is the margin between "lossy path" and
/// "broken peer", which is the distinction this deadline exists to draw.
pub const HOLE_TIMEOUT: Duration = Duration::from_secs(6);

/// How long a loop with a dead carrier waits for its owner to bring another one.
///
/// Without this the choice was between two bad ones: end the tunnel the moment a write fails, which
/// is what the client does today and costs every stream in flight for a NAT rebinding that a
/// standby would have covered; or wait forever, which is worse than dying because the daemon still
/// reports a live tunnel over a path that carries nothing.
///
/// Eight seconds sits between the two clocks that already matter. One dial-and-attach has to fit in
/// it: DNS is bounded by `RESOLVE_TIMEOUT` (5 s) in the client, and a QUIC or TLS handshake on a
/// healthy node costs a few hundred milliseconds, so this is enough for the normal case and refuses
/// the pathological one. It is also shorter than the daemon's health probe (~18 s for three
/// failures), so a failover that works is never overtaken by the reconnect that would have thrown
/// the streams away.
pub const SWAP_GRACE: Duration = Duration::from_secs(8);

/// Records held out of order while waiting for an earlier one.
///
/// The datagram carrier delivers records in any order: it is a QUIC DATAGRAM
/// per record, and DATAGRAM frames are explicitly unordered. Applying frames in
/// arrival order lets a `Fin` or a `Window` overtake the data records behind it
/// — which shows up as a stream that closes after a few hundred kilobytes with
/// neither side at fault.
///
/// The bound is generous against what credit actually allows: 256 KiB of window
/// divided by a ~1.2 KiB chunk is about 220 records, so a peer that respects its
/// credit can never approach this. Exceeding it is a desynchronised peer, not a
/// busy one.
pub const REORDER_LIMIT: usize = 1024;

/// A connector telling the loop how its attempt went.
#[derive(Debug)]
pub enum ConnectResult {
    /// The target accepted.
    Ok {
        id: mirage_mux::StreamId,
        socket: tokio::net::TcpStream,
    },
    /// The target took datagrams. The socket is **connected** to it, which is what keeps this
    /// relay from becoming an amplifier: a connected UDP socket receives only from the peer it
    /// was pointed at, so an origin cannot reply to a spoofed request through us.
    UdpOk {
        id: mirage_mux::StreamId,
        socket: tokio::net::UdpSocket,
    },
    /// The target refused. The loop answers `OpenErr`.
    Err {
        id: mirage_mux::StreamId,
        /// SOCKS5 reply code, so the refusal reaches the client with the right
        /// meaning rather than a generic failure.
        reply: u8,
        reason: String,
    },
}

/// A request from outside the loop to open a stream.
#[derive(Debug)]
pub struct OpenRequest {
    /// Target in SOCKS5 request form: ATYP + address + port.
    pub target: Vec<u8>,
    /// Relay datagrams rather than a byte stream (`Kind::OpenUdp`). The far side dials a UDP
    /// socket for these, and the stream carries length-prefixed packets instead of a byte pipe.
    pub udp: bool,
    /// Where the verdict goes: `Some(handle)` once the peer's target accepted,
    /// `None` for a refusal, or a closed channel if the loop died.
    pub reply: oneshot::Sender<crate::tunnel::OpenPending>,
}

impl OpenRequest {
    /// Ask for a byte stream to `target`.
    pub fn connect(target: Vec<u8>, reply: oneshot::Sender<crate::tunnel::OpenPending>) -> Self {
        Self {
            target,
            udp: false,
            reply,
        }
    }

    /// Ask for a datagram relay to `target`.
    pub fn associate(target: Vec<u8>, reply: oneshot::Sender<crate::tunnel::OpenPending>) -> Self {
        Self {
            target,
            udp: true,
            reply,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct LoopStats {
    pub records_in: u64,
    pub records_out: u64,
    pub frames_in: u64,
    pub frames_out: u64,
    pub acks_sent: u64,
    pub opens: u64,
    /// Peer-requested destinations this loop refused on policy, before dialling.
    ///
    /// The counter exists because a refused open otherwise looks identical to a
    /// target that is down: the client gets an `OpenErr` either way. A node whose
    /// operator wonders "why can't this user reach my internal service" reads this
    /// number, and a non-zero value with no `--allow-*` flags is the whole answer.
    pub policy_refusals: u64,
    pub send_errors: u64,
    pub bad_records: u64,
    /// Sequences the apply point is stuck on because the record behind them is
    /// unusable, and the copies that arrived since are being held.
    ///
    /// Non-zero means the tunnel is *not* skipping data: it is waiting for the
    /// peer's retransmit, and [`HOLE_TIMEOUT`] is how long it will wait before the
    /// loop reports [`StopReason::Stalled`]. A hole here that later clears is wire
    /// damage; one that never clears is a peer or a build that disagrees about
    /// the record format.
    pub integrity_holds: u64,
    /// Out-of-order records discarded because the hold was full.
    ///
    /// A peer that respects its credit window cannot produce one; a non-zero
    /// value here means the peer is desynchronised or ignoring credit.
    pub reordered_dropped: u64,
    /// Records re-sent because the peer did not acknowledge them in time. A
    /// count that climbs on a healthy path means the RTO is too low; one that
    /// stays at zero on a lossy path means the retransmit is not working.
    pub retransmits: u64,
    /// Hole reports sent, and records re-sent because a report named them.
    ///
    /// These two together are the fast path: a report costs one control record and gets a
    /// record back inside a round trip, while the timeout path costs one sweep per pass —
    /// ≥ 200 ms on a full backlog, [`Rtt::sparse_rto`](crate::rtt::Rtt::sparse_rto) on a nearly empty one. A lossy path
    /// where `fast_retransmits` stays at zero means the reports are not being produced or not
    /// being obeyed, and recovery is walking at the sweep timer instead.
    pub sacks_sent: u64,
    pub fast_retransmits: u64,
    /// Hole reports sent again with an unchanged mask.
    ///
    /// A report travels the path that just lost a record, so some of them are lost too, and a
    /// lost report means the hole waits for the sweep instead of being named. These are the
    /// repeats that fixed that, bounded by [`HOLE_REASK_MAX`] per hole set: a number at the cap
    /// means a hole the peer never filled, not a lost message.
    pub sack_repeats: u64,
    /// Carrier swaps completed, and records replayed onto the new carrier at the
    /// moment of the switch. A switch that replays nothing is either a healthy
    /// path or a ring that had nothing outstanding — the two look the same from
    /// here, which is why the counter is kept separate from `retransmits`.
    pub carrier_switches: u64,
    pub switch_replays: u64,
    /// Idle keepalives this loop sent.
    ///
    /// A count that stays at zero means the tunnel was never quiet long enough to
    /// need one. A count that climbs while nothing comes back is the evidence a
    /// supervisor wants: the path accepts writes and answers nothing, which is what
    /// a middlebox that dropped its mapping looks like from the inside.
    pub keepalives: u64,
    /// The path's smoothed round trip, and the retransmit interval currently in force, in
    /// milliseconds.
    ///
    /// Both zero means no sample yet: the tunnel is running on the conservative
    /// [`RETRANSMIT_TIMEOUT`], which on a fast path is 200 ms of waiting for a record the
    /// hole report would have healed in one round trip, and on a slow one is a timer that
    /// fires before the original can be acknowledged. `rtt_samples` and `rtt_rejected` say
    /// which of those it is: no samples because the tunnel is too quiet to have poked, or
    /// samples arriving but every one thrown out as impossible.
    ///
    /// `rto_ms` is the interval `Connection::sweep_interval` picked *now*, which for a nearly
    /// empty backlog is the sparse figure: on a measured fast path that is 20 ms against an
    /// `rtt_ms` of under one, and the two being far apart is not a bug.
    pub rtt_ms: u32,
    pub rto_ms: u32,
    pub rtt_samples: u64,
    pub rtt_rejected: u64,
}

/// A snapshot of [`LoopStats`] a caller can read without driving the loop.
///
/// The counters live inside the loop and `Connection::stats` borrows it, so before this cell
/// existed there was no way to ask a *running* tunnel how its path was behaving: every figure
/// was only visible in a log line at the moment something went wrong. That is exactly backwards
/// for the two numbers this exists for — `rtt_ms` and `rto_ms` say whether the estimate matches
/// the path, and the only way to learn that is to read them on a path that is *working*.
///
/// One `RwLock<LoopStats>` rather than atomics per field: the reader is a diagnostics tick and
/// the writer is the loop's own turn, so the lock is uncontended by construction, and a torn
/// read that showed `rtt_ms` from one sample and `rtt_samples` from the next would be worse than
/// the lock.
#[derive(Debug, Default, Clone)]
pub struct StatsCell {
    inner: std::sync::Arc<std::sync::RwLock<LoopStats>>,
}

impl StatsCell {
    pub fn get(&self) -> LoopStats {
        *self.inner.read().expect("stats cell")
    }

    /// Publish a snapshot. Called by the loop; public only so a test can install one.
    pub fn set(&self, stats: LoopStats) {
        *self.inner.write().expect("stats cell") = stats;
    }
}

/// What the loop decided to do with the record it was handed.
///
/// The distinction matters because the loop's acknowledgement floor and the
/// session's own contiguous point answer different questions. The session can
/// only answer "did an authentic record with this sequence arrive"; the loop is
/// what knows whether its *payload* was consumed. A record the session accepted
/// but the mux layer cannot decode is a hole in the byte stream, and reporting it
/// as delivered would tell the peer to discard the only copy it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applied {
    /// Delivered, or a control/probe/padding/duplicate that legitimately owns its
    /// sequence. The point may move past it.
    Consumed,
    /// Authentic, but unusable. The sequence is unresolved: the point stays here
    /// so the acknowledgement never claims data that was not delivered.
    Hole,
}

/// The loop's inputs, grouped so a caller cannot forget one.
///
/// Every arm in the select has to answer "what happens when this channel closes",
/// because a closed `mpsc` receiver reports `None` immediately forever and a `None`
/// arm that stays live turns the loop into a spin loop that burns a core. Three
/// answers are acceptable, and the struct is split along them:
///
/// * `to_tunnel`, `consumed`, `connects`, `handshakes` — the loop keeps a sender of
///   its own (in `TunnelCore`/`StreamCtx` and in `Connection`), so these never close
///   while the loop runs.
/// * `opens`, `swaps` — owned by the caller's [`LoopSenders`]. When they close, the
///   loop drops the arm (`no_opens`, `no_swaps`) and keeps running for whoever is
///   left. A new receiver field needs one of these three; adding a select arm with
///   none of them is how a test that drops its senders stops the whole suite.
/// * `stop` — held *only* by the caller, so `None` there means every owner is gone and
///   the loop ends. It cannot be folded into the second group, because "that handle
///   went away" is a normal thing for a supervisor to do while the tunnel is wanted.
pub struct LoopChannels {
    pub to_tunnel: mpsc::Receiver<ToTunnel>,
    pub consumed: mpsc::UnboundedReceiver<(mirage_mux::StreamId, usize)>,
    pub connects: mpsc::Receiver<ConnectResult>,
    pub opens: mpsc::Receiver<OpenRequest>,
    /// A carrier the caller wants the loop to move onto.
    pub swaps: mpsc::Receiver<SwapRequest>,
    /// Outcomes of initiator handshakes the loop spawned.
    pub handshakes: mpsc::Receiver<Handshake>,
    /// Nobody left to serve; the loop must stop.
    ///
    /// The other receivers cannot stand in for this one. A closed `opens` channel
    /// only means *that* handle went away — a supervisor may keep the opener and
    /// drop the rest — while `to_tunnel` is held by every stream and by the core
    /// itself, so it does not close even when the owner is gone. This channel is
    /// held by [`LoopSenders`] and by nothing else, and the loop deliberately never
    /// keeps a sender for it, so `None` here means something real: every owner has
    /// dropped.
    pub stop: mpsc::Receiver<()>,
}

/// The sending halves a caller keeps.
#[derive(Debug, Clone)]
pub struct LoopSenders {
    pub connect: mpsc::Sender<ConnectResult>,
    pub open: mpsc::Sender<OpenRequest>,
    pub swap: mpsc::Sender<SwapRequest>,
    pub handshakes: mpsc::Sender<Handshake>,
    /// Dropping this asks the loop to exit. See [`LoopChannels::stop`].
    ///
    /// Never cloned into the loop: that is the whole mechanism. The loop watches the
    /// receiver, the caller keeps the only sender, and `None` means the owner is
    /// gone rather than that some sub-handle was.
    pub stop: mpsc::Sender<()>,
}

impl LoopSenders {
    /// Ask the loop to stop.
    ///
    /// Explicit rather than only via `Drop` because `LoopSenders` is cloneable and a
    /// leaked clone would otherwise keep the tunnel alive forever: this is the
    /// signal a shutdown path means, while `Drop` is the fallback for a caller that
    /// simply walked away.
    pub fn stop(&self) {
        // Capacity 1, and the loop only reads it once, so a full queue means
        // "already asked" rather than an error.
        let _ = self.stop.try_send(());
    }

    /// Hand the running loop a new carrier and wait for its verdict.
    ///
    /// This is the whole failover API: the caller opens the standby (a QUIC
    /// connection, a TLS/TCP one, whatever the policy chose) and the loop proves
    /// it belongs to the session, answers the peer, and takes it over. The wait
    /// is the peer's round trip plus the carrier's connect time, not the tunnel's
    /// lifetime — the loop keeps running on the old carrier throughout.
    ///
    /// An `Err(SwapError::Closing)` means the loop is gone, which is also the
    /// answer for "the tunnel ended while we were asking".
    pub async fn swap_carrier(&self, link: Box<dyn Link>) -> Result<Carrier, SwapError> {
        self.swap_inner(link, None).await
    }

    /// Hand the loop a carrier whose attach request the caller has already
    /// verified against this session's attach key.
    ///
    /// This is the responder's half: on the server, the accept path holds the
    /// registry (and therefore the key) while the loop is busy elsewhere, so the
    /// verification happens out there and the loop only has to answer and adopt.
    /// Handing an unverified request here is a bug — the loop will not check the
    /// tag again.
    pub async fn adopt_carrier(
        &self,
        link: Box<dyn Link>,
        request: Attach,
    ) -> Result<Carrier, SwapError> {
        self.swap_inner(link, Some(request)).await
    }

    async fn swap_inner(
        &self,
        link: Box<dyn Link>,
        verified: Option<Attach>,
    ) -> Result<Carrier, SwapError> {
        let (tx, rx) = oneshot::channel();
        self.swap
            .send(SwapRequest {
                link,
                verified,
                reply: tx,
            })
            .await
            .map_err(|_| SwapError::Closing)?;
        rx.await.map_err(|_| SwapError::Closing)?
    }
}

/// Build the channels plus the core that must drain them.
///
/// Returned together because a core whose channels are not the ones the loop
/// drains is a stream table nobody can reach.
pub fn channels(
    side: mirage_mux::Side,
    config: mirage_mux::MuxConfig,
) -> Result<(StreamCtx, LoopChannels, LoopSenders, TunnelCore), String> {
    let (ctx, to_tunnel, consumed) = StreamCtx::new(256);
    let (connect_tx, connects) = mpsc::channel(64);
    let (open_tx, opens) = mpsc::channel(64);
    // Depth 4: a policy may queue a couple of candidates, and a swap that cannot
    // be queued has to be refused rather than held in an unbounded buffer,
    // because each queued one carries a live socket.
    let (swap_tx, swaps) = mpsc::channel(4);
    let (handshake_tx, handshakes) = mpsc::channel(4);
    // Capacity 1 and no clone into the loop: see `LoopChannels::stop`.
    let (stop_tx, stop) = mpsc::channel(1);
    let core = TunnelCore::new(side, config, ctx.clone())?;
    Ok((
        ctx,
        LoopChannels {
            to_tunnel,
            consumed,
            connects,
            opens,
            swaps,
            handshakes,
            stop,
        },
        LoopSenders {
            connect: connect_tx,
            open: open_tx,
            swap: swap_tx,
            handshakes: handshake_tx,
            stop: stop_tx,
        },
        core,
    ))
}

/// Owns the loop's three pieces and its counters.
pub struct Connection {
    link: Box<dyn Link>,
    session: Session,
    core: TunnelCore,
    channels: LoopChannels,
    stats: LoopStats,
    /// Where `stats` is republished for a reader that cannot borrow this struct.
    ///
    /// Set by the owner before `run` in the client and the daemon; `None` in unit tests that
    /// build a `Connection` directly, where the cell would be one more thing to thread through
    /// and `Connection::stats` already answers the same question synchronously.
    published: Option<StatsCell>,
    /// Next sequence the receive path will apply, in order.
    ///
    /// The carrier delivers records unordered, so the loop holds them and applies
    /// them in this order. It starts at 0 because the sender's sequence counter
    /// does, and a carrier switch continues the counter rather than restarting
    /// it. See [`Connection::admit`].
    apply_next: u64,
    /// The sequence the apply point is stuck on, if any.
    ///
    /// Only exists so the stall is logged once instead of once per retransmit that
    /// fails on the same byte. Cleared the moment the point moves past it.
    holed_at: Option<u64>,
    /// When `holed_at` was first set.
    ///
    /// A hole the peer's retransmit clears costs at most a few RTOs. One it never
    /// clears — a payload that does not parse, re-sent as the same AEAD-protected
    /// bytes forever — has to become a dead tunnel rather than an invisible stall.
    /// See [`HOLE_TIMEOUT`]. Only set while `holed_at` is, so a clock without a
    /// sequence is unrepresentable.
    hole_since: Option<tokio::time::Instant>,
    /// Records that arrived ahead of `apply_next`, keyed by sequence.
    held: std::collections::BTreeMap<u64, bytes::Bytes>,
    /// Records that arrived since the last ack; an ack is owed while non-zero.
    ack_pending: u64,
    /// Sequences the peer has proven it reached but does not have.
    ///
    /// Absolute rather than a mask anchored at the apply point: the point moves as holes
    /// fill, and a hole that was filled must stop being reported while a hole two hundred
    /// sequences ahead must keep being remembered. Pruning below `apply_next` is what keeps
    /// this from growing without bound.
    holes_reported: std::collections::BTreeSet<u64>,
    /// Earliest a *repeat* of an unchanged hole report may go out, and how many repeats of
    /// the current hole set have been sent. See [`HOLE_REASK`].
    ///
    /// Both reset whenever a new hole appears, because that report is not a repeat.
    sack_repeat: tokio::time::Instant,
    sack_repeats: u32,
    /// Earliest the next hole report may go out.
    ///
    /// A flood with heavy loss can reveal a new hole on every arriving record, and one
    /// report per record would double the control traffic during the exact interval the
    /// path is worst. The report is deferred, not dropped: the next record, or the next
    /// tick, tries again.
    sack_due: tokio::time::Instant,
    /// Records the session already built and that only need writing. `Ack` goes
    /// here because it is a complete record, not a mux frame: putting it through
    /// `take_records` would wrap it in a second tunnel header.
    prebuilt: Vec<Vec<u8>>,
    /// Records taken off the carrier by someone other than the loop, which the
    /// loop must still process. See [`push_inbound`](Self::push_inbound).
    prefetch: std::collections::VecDeque<bytes::Bytes>,
    /// The connector channel, kept so peer-opened streams can be dialled without
    /// borrowing the loop's receiver.
    connect: mpsc::Sender<ConnectResult>,
    /// Held so the loop can spawn handshake tasks and so the `handshakes`
    /// receiver never reports "all senders gone" while the loop still runs.
    handshakes: mpsc::Sender<Handshake>,
    grant_initial: u32,
    grant_max: u32,
    /// Which destinations a peer-opened stream may be dialled to.
    ///
    /// The conservative default (`public`) means a loop that was never given a policy
    /// cannot be used as a relay into anywhere, which is the right failure: a node
    /// binary that forgets to install its policy refuses everything rather than
    /// relaying to its own metadata service. Only the side that accepts peer opens
    /// ever consults this — a client's `Side::Client` mux rejects peer-initiated
    /// ids before an open could be queued.
    relay: crate::policy::RelayPolicy,
    /// The proof this session owes before it may ask for anything, and whether it
    /// has paid it.
    ///
    /// `None` means the loop's owner never installed a key, so nothing is owed and
    /// `authorized` is meaningless. `Some` with `authorized == false` is the state a
    /// stranger's connection sits in: the carrier is open, the tunnel is not.
    ///
    /// Two fields rather than an `Option<bool>` because the question they answer is
    /// asked twice per turn in different shapes ("is a key owed here?" and "has this
    /// one proved it?"), and a single option would make every read a nested match.
    node_key: Option<mirage_transport::node::NodeKey>,
    authorized: bool,
    /// The carrier the session started on and the attach key it produced.
    ///
    /// Captured at construction, because both are *session* facts that a later
    /// carrier must not be allowed to change. A proof binds the attach key of the
    /// carrier the session began on — the same key the resume path MACs attaches with
    /// — so verifying it against `link.attach_key()` would break the one case where
    /// the proof is re-sent: an unacknowledged Hello replayed onto a new carrier after
    /// a switch arrives with the *old* key, and the loop would refuse a client it had
    /// already accepted. Reading the current link here is exactly the bug this field
    /// exists to prevent.
    ///
    /// `None` when the first carrier has no TLS exporter, which means nothing can be
    /// proved on this session at all.
    session_attach: Option<(Carrier, [u8; 32])>,
    /// A proof failed, or a peer asked for a stream before proving anything.
    ///
    /// Set only on the verifying side, and only read by [`run`](Self::run) on the
    /// same turn it was set, so the loop can leave without writing a byte. That
    /// silence is the whole point: an `OpenErr` saying "no node key" would confirm
    /// to a scanner that this port is a keyed relay, which is a fact worth more to
    /// an attacker than the relay itself.
    rejected: bool,
    closed: bool,
    /// The owner asked for the stop, rather than the carrier dying.
    ///
    /// Only affects which [`StopReason`] the loop reports: the shutdown path itself is
    /// the same, and the daemon must not offer a retry for a stop the user requested.
    stopped_by_owner: bool,
    /// The carrier the loop is holding is known-dead, while a replacement is being
    /// proven on another socket.
    ///
    /// Without this the loop would exit at the first error from the old carrier,
    /// which is precisely what a failover looks like from the inside: the peer has
    /// already adopted the new carrier and closed the old one, so the dying carrier
    /// usually reports the closure *before* the handshake's answer is processed. The
    /// flag keeps the loop alive, stops it polling or writing a socket that cannot
    /// answer, and the switch either lands or turns into a real stop.
    carrier_dead: bool,
    /// The owner's view of `carrier_dead`, in a cell it can read without the loop.
    ///
    /// Written wherever `carrier_dead` is set or cleared, and never read by the loop itself — the
    /// loop always uses the local flag, so the two cannot disagree about what is true. See
    /// [`CarrierHealth`].
    health: std::sync::Arc<CarrierHealth>,
    /// The `StopReason` a parked-on-dead-carrier loop will report if no swap lands.
    ///
    /// `None` while a replacement handshake is in flight, because then the wait is the peer's, not
    /// ours to time out.
    death: Option<StopReason>,
    /// When the grace for [`death`](Self::death) runs out. `None` means nothing is owed.
    swap_due: Option<tokio::time::Instant>,
    /// Sleep driving the wake-up for `swap_due`, kept separate from
    /// [`retry_sleep`](Self::retry_sleep) for the reason spelled out there: two deadlines
    /// cannot share one arming.
    swap_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The caller's channels are closed, so their arms are out of the select.
    ///
    /// A closed `mpsc` receiver reports `None` immediately, forever. Leaving such an
    /// arm live turns the loop into a spin loop that burns a core and floods the log
    /// with the one line it prints on the way — visible here as the same debug message
    /// appearing thousands of times after a test dropped its senders.
    ///
    /// Tracked per channel, not as one flag: `LoopSenders` can be taken apart by its
    /// caller, so a supervisor that keeps only the opener leaves the swap channel
    /// closed while new streams must still be accepted. One flag for both would stop
    /// the arm that was still wanted.
    no_opens: bool,
    no_swaps: bool,
    /// When the oldest unacknowledged record is considered lost.
    ///
    /// `None` means nothing is outstanding and no timer is needed. Armed when a
    /// record is issued on a ring that was previously empty, cleared when an ack
    /// empties it again — the same shape as a TCP retransmit timer, and for the
    /// same reason: a record the peer never got is invisible without one.
    retransmit_at: Option<tokio::time::Instant>,
    /// The timer that wakes the loop for `retransmit_at`, kept alive between turns.
    ///
    /// This exists because a deadline read on the tick cannot be tighter than the tick:
    /// `TICK` is 50 ms while [`SPARSE_MIN`](crate::rtt::SPARSE_MIN) is 20 ms, so the fast
    /// path's whole point - resending ~20 ms after a record looks lost, on a link that
    /// round-trips in under a millisecond - was unreachable, and every sweep also fired up
    /// to one tick late. The arm below turns the deadline into a wake-up.
    ///
    /// The `Sleep` is stored rather than rebuilt per turn so the time driver sees one
    /// registration per deadline, not one per loop turn: a bulk transfer turns the loop
    /// thousands of times a second.
    retry_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Offset into the unacknowledged backlog for the next retransmit pass.
    ///
    /// The backlog's front is exactly the part the peer usually already has: its
    /// acknowledgements are stuck behind the hole in the *other* direction, so the
    /// floor cannot move and the same records would be replayed on every timeout
    /// while the real hole sits deeper and is never refilled. Rotating this offset
    /// across the ring guarantees every unacknowledged record is resent within
    /// `ceil(unacked / RETRANSMIT_BATCH)` timeouts. Zeroed whenever an ack arrives.
    retransmit_cursor: usize,
    /// Current retransmit timeout, derived from the path rather than fixed.
    rtt: crate::rtt::Rtt,
    /// A keepalive whose acknowledgement would be an RTT sample: the sequence it owns
    /// and the moment it went out. [`Rtt`](crate::rtt::Rtt) docs explain why an ack for
    /// a *retransmitted* poke is thrown out instead of sampled — this is cleared on any
    /// retransmit pass for exactly that reason.
    probe_sample: Option<(u64, tokio::time::Instant)>,
    /// A hole we reported whose repair, when it arrives, would be an RTT sample: the
    /// lowest sequence in that report and the moment the report went out.
    hole_sample: Option<(u64, tokio::time::Instant)>,
    /// When the next idle keepalive is due. See [`KEEPALIVE_AFTER`].
    ///
    /// Pushed forward by every record that arrives and by every poke sent, never by
    /// a record sent: the point is to notice *inbound* silence, and an upload that
    /// keeps writing is exactly the flow whose return path needs proving.
    next_keepalive: tokio::time::Instant,
    /// The last moment anything at all arrived from the peer.
    ///
    /// Compared against [`KEEPALIVE_SILENCE`]. A carrier that accepts writes, never
    /// errors, and delivers nothing is invisible to every other check in this loop:
    /// `flush` succeeds, the ring grows, the retransmit timer walks it, and no hole
    /// exists because no record was ever *missing* — they just never came.
    last_in: tokio::time::Instant,
    /// Set once inbound silence has outlived [`KEEPALIVE_SILENCE`] with pokes going
    /// out. Read by [`run`](Self::run), which turns it into
    /// [`StopReason::Silent`].
    silent_for: Option<Duration>,
    /// The key this tunnel can prove itself with on a second carrier, and the
    /// counter for its attach messages. `None` means the tunnel cannot resume:
    /// the carrier is a one-shot, and losing it means losing the session.
    ///
    /// Kept as an `Arc` because the handshake task needs it while the loop keeps
    /// running.
    resume: Option<Resume>,
}

/// What a live resume needs: the proof, the counter, and what is in flight.
struct Resume {
    mac: std::sync::Arc<AttachMac>,
    attach_seq: u32,
    /// A handshake task owns the new carrier and will report back. Only one at a
    /// time, because the attach sequence has to be strictly increasing per
    /// session and two in-flight requests cannot promise that.
    handshaking: bool,
    /// An attach answer the loop still has to write on a carrier it is about to
    /// adopt. Kept here rather than on the loop so dropping `Resume` — which is
    /// what "this tunnel cannot resume" means — drops it too.
    answer: Option<Answer>,
}

/// The responder's half of a swap: a carrier accepted by the registry, waiting
/// for its answer.
struct Answer {
    link: Box<dyn Link>,
    record: Vec<u8>,
    reply: oneshot::Sender<Result<Carrier, SwapError>>,
}

/// Records replayed onto a new carrier in the turn the switch happens.
///
/// Bounded so a switch after a long stall does not dump a whole ring (~700 KiB)
/// into one flush and starve the tick. The rest follows on the next ticks through
/// the ordinary retransmit path, which is already capped at
/// [`RETRANSMIT_BATCH`].
const SWITCH_REPLAY_BATCH: usize = RETRANSMIT_BATCH * 2;

impl Connection {
    /// `senders` is taken by value because the loop needs two of its halves:
    /// `connect` to hand peer-opened streams to the connector, and `handshakes`
    /// to receive the outcome of a resume it spawned. Callers keep their own
    /// clone for `open` and `swap`.
    pub fn new(
        link: Box<dyn Link>,
        session: Session,
        core: TunnelCore,
        channels: LoopChannels,
        senders: &LoopSenders,
        grant_initial: u32,
        grant_max: u32,
    ) -> Self {
        // The session's identity facts, taken before the carrier moves into the loop:
        // after a switch there is no way back to the key that started it, and a proof
        // has to be checked against the carrier the session began on.
        let session_attach = link.attach_key().ok().map(|key| (link.carrier(), key));
        let mut conn = Self {
            link,
            session,
            core,
            channels,
            stats: LoopStats::default(),
            published: None,
            apply_next: 0,
            holed_at: None,
            hole_since: None,
            held: std::collections::BTreeMap::new(),
            ack_pending: 0,
            holes_reported: std::collections::BTreeSet::new(),
            sack_repeat: tokio::time::Instant::now(),
            sack_repeats: 0,
            // Starts now, so the first hole a tunnel ever sees is reportable on sight:
            // the interval only exists to pace a burst, not to delay its start.
            sack_due: tokio::time::Instant::now(),
            prebuilt: Vec::new(),
            prefetch: std::collections::VecDeque::new(),
            connect: senders.connect.clone(),
            handshakes: senders.handshakes.clone(),
            grant_initial,
            grant_max,
            relay: crate::policy::RelayPolicy::default(),
            node_key: None,
            authorized: true,
            session_attach,
            rejected: false,
            closed: false,
            stopped_by_owner: false,
            carrier_dead: false,
            health: std::sync::Arc::new(CarrierHealth::new()),
            death: None,
            swap_due: None,
            swap_sleep: None,
            no_opens: false,
            no_swaps: false,

            retransmit_at: None,
            retry_sleep: None,
            retransmit_cursor: 0,
            rtt: crate::rtt::Rtt::new(),
            probe_sample: None,
            hole_sample: None,
            // Both clocks start now, so a tunnel that has just been built gets its
            // full first period before either the poke or the verdict is due.
            next_keepalive: tokio::time::Instant::now() + KEEPALIVE_AFTER,
            last_in: tokio::time::Instant::now(),
            silent_for: None,
            resume: None,
        };
        // Before a single record is issued. The first `Open`/`OpenOk` frame is
        // already too large for a path that only carries 1098 bytes if it is
        // packed against the 1200-byte default, and a record that is rejected
        // on the datagram carrier is lost without a trace.
        conn.refresh_chunk_budget();
        conn
    }

    /// Whether an unacknowledged record has waited longer than one RTO.
    ///
    /// Two conditions, both required: the timer has to have been armed (records
    /// went out) *and* expired. A loop that armed on send and never checked
    /// expiry would retransmit everything forever; one that only checked expiry
    /// would retransmit a session that has nothing outstanding.
    ///
    /// An expired deadline over an empty ring is cleared rather than left armed, because the
    /// loop now sleeps on that deadline: a fired sleep with a stale deadline in the field wakes
    /// the loop again on every turn, which is a hot spin rather than an idle wait. Today every
    /// route that empties the ring goes through `note_acked` (which clears it), so the branch is
    /// insurance for the one that does not - `adopt_epoch`, whose `ring.clear` will arrive with
    /// the M3 rekey.
    fn due_for_retransmit(&mut self) -> bool {
        let Some(at) = self.retransmit_at else {
            return false;
        };
        if tokio::time::Instant::now() < at {
            return false;
        }
        if self.session.ring_is_empty() {
            self.retransmit_at = None;
            return false;
        }
        true
    }

    /// Wait for the retransmit deadline, as a future the loop can select on.
    ///
    /// Three states, none of which may report ready on its own:
    ///
    /// * `None` — nothing outstanding. The stored sleep is dropped (a timer left armed
    ///   for a deadline that no longer means anything would wake the loop for nothing)
    ///   and the future parks forever.
    /// * the same deadline as last turn — keep polling the existing sleep. Rebuilding it
    ///   every turn would register a timer per loop turn, and this loop turns once per
    ///   record; that is the cost the field exists to avoid.
    /// * a moved deadline — `reset`, which wakes immediately when the new deadline is
    ///   already past, so a deadline pulled forward is not waited out.
    ///
    /// On completion the slot is emptied before returning, so the arm cannot report
    /// ready again until `on_tick` has re-armed or cleared the deadline.
    async fn wait_for_retry(
        sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
        at: Option<tokio::time::Instant>,
    ) {
        let Some(at) = at else {
            *sleep = None;
            std::future::pending::<()>().await;
            return;
        };
        if let Some(existing) = sleep.as_mut() {
            if existing.deadline() != at {
                existing.as_mut().reset(at);
            }
        } else {
            *sleep = Some(Box::pin(tokio::time::sleep_until(at)));
        }
        let armed = sleep.as_mut().expect("sleep vừa được tạo ở trên");
        armed.as_mut().await;
        *sleep = None;
    }

    /// Recompute what one `Data` frame may carry on the current path.
    ///
    /// The record is `mux header + payload + tunnel header`, so the payload cap
    /// is the link's record budget minus both headers. Doing this from
    /// `max_record()` on every tick is deliberate: DPLPMTUD raises the figure
    /// after a few round trips and a path change lowers it, and both must reach
    /// the relay without a reconnect.
    ///
    /// The link's figure is capped by [`MIN_PATH_RECORD`], because a record built
    /// for a fat carrier sits in the retransmit ring until it is acknowledged, and
    /// if the session moves to a thinner carrier in that window the ring is left
    /// holding bytes that cannot be sent at all. Growing to match the current
    /// carrier is therefore not an option for a resumable session; the ceiling is
    /// the price of being able to switch.
    fn refresh_chunk_budget(&mut self) {
        let link = self
            .link
            .max_record()
            .min(mirage_transport::MIN_PATH_RECORD);
        if link == 0 {
            // The carrier cannot carry anything (no DATAGRAM negotiated). Leaving
            // the budget alone is better than setting zero, which would make
            // every stream report "no room" and stall silently; the send path
            // reports the real error.
            return;
        }
        // `max_record` is the whole tunnel record, header included; the core's
        // budget is the mux bytes inside it. Subtracting here is what keeps the
        // two layers from each assuming the other's header is free.
        let record = link
            .saturating_sub(mirage_wire::HEADER_LEN)
            .min(RECORD_BUDGET);
        self.core.set_record_budget(record);
        // Derive the chunk size from the budget the core *adopted*, not from what
        // the link just offered: the budget only ratchets down, so a path that
        // briefly reported a smaller size has to hold the chunks down with it.
        // Asking the link again would let chunks grow past the budget and make
        // `pack` fail, which resets the stream.
        let payload = self
            .core
            .record_budget()
            .saturating_sub(mirage_mux::frame::HEADER_LEN);
        if payload > 0 {
            self.core.ctx().set_max_chunk(payload);
        }
    }

    pub fn carrier(&self) -> Carrier {
        self.session.active_carrier()
    }

    pub fn stats(&self) -> LoopStats {
        let mut stats = self.stats;
        stats.rtt_ms = self
            .rtt
            .smooth()
            .map_or(0, |d| d.as_millis().min(u128::from(u32::MAX)) as u32);
        stats.rto_ms = self.sweep_interval().as_millis().min(u128::from(u32::MAX)) as u32;
        stats.rtt_samples = self.rtt.samples();
        stats.rtt_rejected = self.rtt.rejected();
        stats
    }

    /// Hand the owner a cell the loop republishes [`stats`](Self::stats) into.
    ///
    /// Must be called before [`run`](Self::run): the loop republishes on every tick, so a cell
    /// installed afterwards would simply start reporting later — but the first interval is
    /// exactly when a slow path is interesting, and there is no reason to lose it.
    pub fn publish_stats(&mut self, cell: StatsCell) {
        self.published = Some(cell);
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn core(&self) -> &TunnelCore {
        &self.core
    }

    pub fn core_mut(&mut self) -> &mut TunnelCore {
        &mut self.core
    }

    /// Let this tunnel move itself onto another carrier mid-session.
    ///
    /// Call it before [`run`](Self::run), with the key derived from the carrier
    /// the session started on. Without it a lost carrier is a lost session, and
    /// the caller finds out when the loop returns rather than when it asks.
    pub fn enable_resume(&mut self, mac: std::sync::Arc<AttachMac>) {
        self.resume = Some(Resume {
            mac,
            attach_seq: FIRST_ATTACH_SEQ,
            handshaking: false,
            answer: None,
        });
    }

    /// Which destinations this loop may dial for a peer that asks.
    ///
    /// Not a constructor argument because the client side has no policy to state:
    /// its mux rejects peer-initiated streams before an open is ever queued, so the
    /// value would be a parameter every caller had to lie about. A node sets it
    /// once, before [`run`](Self::run).
    pub fn set_relay_policy(&mut self, policy: crate::policy::RelayPolicy) {
        self.relay = policy;
    }

    /// Demand a node-key proof before this session may use anything.
    ///
    /// Only the verifying side calls this. Until a valid [`Control::Hello`]
    /// arrives, every stream the peer asks for is refused by closing the carrier
    /// without an answer: an explanation is an oracle for whether the node wants a
    /// key at all, and for whether the one just offered was close.
    ///
    /// Call it before [`run`](Self::run), alongside
    /// [`set_relay_policy`](Self::set_relay_policy). Calling it after the loop has
    /// started would let a peer's first `Open` be dialled before the key was owed,
    /// which is the exact ordering this is here to enforce.
    pub fn require_node_key(&mut self, key: mirage_transport::node::NodeKey) {
        self.node_key = Some(key);
        self.authorized = false;
    }

    /// Judge a proof a peer offered.
    ///
    /// It is checked against the session's own facts — the id, the carrier the session
    /// started on, and the attach key that carrier produced — never against whichever
    /// socket the record happens to have arrived on. The reason is not politeness
    /// toward roaming clients: an unacknowledged Hello is replayed onto a new carrier
    /// by the switch path, so a check against the arriving link would reject a client
    /// this very node had already accepted, and the tunnel would die on a packet loss.
    ///
    /// What the arriving link *does* decide is whether this is the same session at all:
    /// the record had to authenticate under this session's keys to get here, and that is
    /// a stronger statement than anything the payload carries.
    fn on_hello(&mut self, claimed: u64, proof: &[u8; mirage_wire::PROOF_LEN]) {
        let Some(key) = self.node_key.clone() else {
            // This node asks for nothing. A client that sends a proof anyway has a
            // key for some other node, or a stale profile; ignoring it is free and
            // replying would be a way to ask which links this box knows about.
            debug!(session_id = claimed, "node không đòi proof, bỏ qua Hello");
            return;
        };
        let session_id = self.session.session_id();
        if claimed != session_id {
            // The header authenticated this record under the session's keys, so a
            // disagreeing body is not forgery — it is a client that copied the id
            // from somewhere else. Either way it is not authorised.
            warn!(
                claimed,
                session_id, "Hello mang session id khác header, từ chối"
            );
            self.rejected = true;
            return;
        }
        let Some((carrier, attach_key)) = self.session_attach else {
            warn!(%session_id, "carrier đầu không có attach key nên không xét được proof");
            self.rejected = true;
            return;
        };
        let carrier = crate::resume::attach_carrier(carrier);
        match key.verify_hello(session_id, carrier, &attach_key, proof) {
            Ok(()) => {
                self.authorized = true;
                debug!(session_id, "proof node key hợp lệ");
            }
            Err(e) => {
                warn!(%session_id, error = %e, "proof node key hỏng, đóng carrier");
                // The detail stays in this process. Nothing is written to the peer,
                // so the difference between a wrong key and a wrong carrier — the two
                // things an attacker can actually test — is never observable from
                // outside; he only sees a connection that stops answering.
                self.rejected = true;
            }
        }
    }

    /// Send the node-key proof as this session's first record.
    ///
    /// Two things the ordering is load-bearing for. The proof has to precede every
    /// `Open`, or a node would relay a request it had not yet accepted — hence the
    /// proof goes into the queue `flush` drains before any mux frame.
    /// And it has to travel *through* the session rather than beside it: a record
    /// issued here owns a sequence, so it is retransmitted until acknowledged and
    /// replayed onto a new carrier after a switch. A proof sent outside the session
    /// the way an attach message is would make one dropped datagram a tunnel that
    /// never starts, with no retry.
    ///
    /// A carrier with no TLS exporter has no attach key, so there is nothing to bind
    /// the proof to and the call says so rather than sending a proof that verifies
    /// against no particular connection.
    pub fn announce_node_key(&mut self, key: &mirage_transport::node::NodeKey) -> bool {
        let Some((carrier, attach_key)) = self.session_attach else {
            tracing::warn!("carrier không có attach key, không chứng minh được node key");
            return false;
        };
        let carrier = crate::resume::attach_carrier(carrier);
        let session_id = self.session.session_id();
        let proof = key.hello_proof(session_id, carrier, &attach_key);
        let record = self.session.issue(
            Kind::Control,
            &Control::Hello { session_id, proof }.encode(),
        );
        match record {
            Ok(out) => {
                self.prebuilt.push(out.bytes);
                true
            }
            Err(e) => {
                // Almost always `Overrun`: a ring already full when this is called,
                // which means the tunnel was started wrong rather than that the node
                // key is bad. Say which, because the two look the same to the user.
                tracing::warn!(error = %e, "không gửi được record chứng minh node key");
                false
            }
        }
    }

    /// A record already read off the carrier that this loop still has to handle.
    ///
    /// The server's accept path peeks the first record to decide whether the
    /// connection is a new session or a resume — and a peeked `Open` the loop
    /// never sees is a stream request thrown away, leaving the client waiting for
    /// a reply to a message that arrived. So the decision is made outside and the
    /// record is handed back here.
    pub fn push_inbound(&mut self, record: bytes::Bytes) {
        self.prefetch.push_back(record);
    }

    /// Whether this tunnel can resume at all.
    pub fn can_resume(&self) -> bool {
        self.resume.is_some()
    }

    /// Whether a carrier change is in flight right now: a handshake task proving a
    /// new carrier, or an answer the loop still owes on one.
    ///
    /// This is the question the loop asks before treating a carrier error as fatal.
    fn resume_pending(&self) -> bool {
        self.resume
            .as_ref()
            .is_some_and(|r| r.handshaking || r.answer.is_some())
    }

    /// The next attach sequence this side will use. For diagnostics and for the
    /// resume test, which needs to know a switch really was proved.
    pub fn attach_seq(&self) -> u32 {
        self.resume.as_ref().map_or(0, |r| r.attach_seq)
    }

    /// Values this side advertises in an attach message.
    ///
    /// `last_rx` is the *delivered* point, not the highest sequence seen: telling
    /// the peer "I have received up to N" while N-3 is still missing would let the
    /// peer discard the record holding that hole, and the hole is exactly what a
    /// resume is supposed to heal. It is the engine's floor rather than
    /// `Session::delivered_through` because the session only knows a record
    /// arrived, not that its payload reached a stream.
    fn attach_position(&self) -> (u64, u32) {
        let last_rx = self.ack_floor().unwrap_or(0);
        let window = self
            .session
            .replay_window()
            .min(mirage_wire::attach::MAX_RECV_WINDOW as u64)
            .max(1) as u32;
        (last_rx, window)
    }

    /// Accept a carrier the caller opened, and take the tunnel onto it.
    ///
    /// Two shapes, and the difference is who proves themselves first:
    ///
    /// * `verified == None` — this side initiates. The carrier goes to a task
    ///   that sends our attach request and waits for the answer, while the loop
    ///   keeps running on the carrier it has.
    /// * `verified == Some(req)` — the caller (the server's accept path) already
    ///   checked the peer's request against the attach key this session keeps.
    ///   The loop answers on the new carrier and adopts it. Verification happens
    ///   outside the loop because the registry is what knows the key of a session
    ///   whose loop is elsewhere.
    fn on_swap(&mut self, request: Option<SwapRequest>) {
        let Some(request) = request else {
            // Every sender gone means the supervisor is gone with it. The tunnel
            // keeps running on what it has: there is nobody left to ask.
            debug!("kênh swap đóng, không còn ai đổi carrier");
            self.no_swaps = true;
            if self.carrier_dead && !self.resume_pending() {
                // ...unless there is no "what it has" left either. Waiting here
                // would wait forever, because the only thing that could revive the
                // loop was a swap and nobody is left to ask for one.
                self.closed = true;
            }
            return;
        };
        let SwapRequest {
            link,
            verified,
            reply,
        } = request;
        if !self.can_resume() {
            warn!("carrier swap bị từ chối: phiên không có attach key");
            let _ = reply.send(Err(SwapError::NotConfigured));
            return;
        }
        if self.closed {
            let _ = reply.send(Err(SwapError::Closing));
            return;
        }
        let busy = self.resume_pending();
        if busy {
            // Two handshakes at once make the attach sequence non-monotonic, and
            // the peer is entitled to read that as an attack.
            let _ = reply.send(Err(SwapError::InProgress));
            return;
        }
        // Everything this side advertises is read before `resume` is touched, so
        // no borrow can observe a half-updated state.
        let carrier = link.carrier();
        let (last_rx, window) = self.attach_position();
        let epoch = self.session.epoch();
        let session_id = self.session.session_id();
        let (seq, mac) = self
            .resume
            .as_ref()
            .map(|r| (r.attach_seq, std::sync::Arc::clone(&r.mac)))
            .expect("can_resume đã kiểm tra ở trên");
        let handshakes = self.handshakes.clone();
        match verified {
            None => {
                let mut msg = mirage_wire::Attach::request(
                    crate::resume::attach_carrier(carrier),
                    seq,
                    epoch,
                    last_rx,
                    window,
                );
                msg.nonce = mirage_transport::attach::random_nonce();
                let nonce = msg.nonce;
                let record = seal_attach(&mac, &msg, session_id, epoch, u64::from(seq));
                if let Some(resume) = self.resume.as_mut() {
                    resume.attach_seq = seq.saturating_add(1);
                    resume.handshaking = true;
                }
                tokio::spawn(crate::resume::handshake(crate::resume::Initiate {
                    link,
                    reply,
                    record,
                    nonce,
                    session_id,
                    epoch,
                    mac,
                    tx: handshakes,
                }));
                debug!(
                    ?carrier,
                    attach_seq = seq,
                    last_rx,
                    "đã gửi attach request trên carrier mới"
                );
            }
            Some(req) => {
                if req.epoch != epoch {
                    // The epoch is a key-derivation input. Answering a request
                    // from another epoch would tell the peer its old keys still
                    // work, and after a rekey (M3) that is a way to keep a
                    // superseded session alive.
                    warn!(
                        ours = epoch,
                        theirs = req.epoch,
                        "attach request mang epoch khác, từ chối"
                    );
                    let _ = reply.send(Err(SwapError::Refused(format!(
                        "epoch lệch: ta {epoch}, peer {}",
                        req.epoch
                    ))));
                    return;
                }
                // The answer goes out before anything else on that carrier: the
                // peer holds its data until it sees it, and an answer that
                // arrives late is indistinguishable from one that never did.
                let resp = mirage_wire::Attach::response_to(&req, last_rx, window);
                let record = seal_attach(&mac, &resp, session_id, epoch, u64::from(req.attach_seq));
                debug!(
                    ?carrier,
                    attach_seq = req.attach_seq,
                    last_rx,
                    "attach đã verify, chuẩn bị trả lời trên carrier mới"
                );
                if let Some(resume) = self.resume.as_mut() {
                    resume.answer = Some(Answer {
                        link,
                        record,
                        reply,
                    });
                }
            }
        }
    }

    /// Write a queued attach answer and, if it lands, adopt that carrier.
    ///
    /// A failure here is *not* a tunnel failure: the new carrier is the one that
    /// broke, and the old one is still attached. Returning `Ok` keeps the loop
    /// running on the carrier it had.
    async fn flush_answer(&mut self) {
        let Some(answer) = self.resume.as_mut().and_then(|r| r.answer.take()) else {
            return;
        };
        let Answer {
            mut link,
            record,
            reply,
        } = answer;
        let carrier = link.carrier();
        match tokio::time::timeout(RESUME_TIMEOUT, link.send(record.into())).await {
            Err(_) => {
                let _ = reply.send(Err(SwapError::Timeout));
                if self.carrier_dead {
                    // The carrier this answer was meant to rescue is the only one
                    // left, and it will not take the record.
                    self.closed = true;
                }
                return;
            }
            Ok(Err(e)) => {
                let _ = reply.send(Err(SwapError::Link(e.to_string())));
                if self.carrier_dead {
                    self.closed = true;
                }
                return;
            }
            Ok(Ok(())) => {}
        }
        self.adopt(link, carrier, reply, 0);
    }

    /// Make `link` the tunnel's carrier and replay what the old one did not
    /// deliver.
    fn adopt(
        &mut self,
        link: Box<dyn Link>,
        carrier: Carrier,
        reply: oneshot::Sender<Result<Carrier, SwapError>>,
        peer_last_rx: u64,
    ) {
        // Whatever was queued for the old carrier is stale now: it was built under
        // the old carrier's identity and may never have left the socket. Every one
        // of those records is still unacknowledged in the ring, and the backlog
        // below carries the same bytes re-framed for the new carrier, so dropping
        // the queue here loses nothing and avoids sending each sequence twice.
        self.prebuilt.clear();
        let backlog = self.session.switch_to(carrier);
        let backlog_len = backlog.len();
        let replaying = backlog_len.min(SWITCH_REPLAY_BATCH);
        for (_seq, bytes) in backlog.into_iter().take(SWITCH_REPLAY_BATCH) {
            self.prebuilt.push(bytes);
        }
        self.stats.carrier_switches = self.stats.carrier_switches.saturating_add(1);
        self.stats.switch_replays = self.stats.switch_replays.saturating_add(replaying as u64);
        // Anything not replayed now is still in the ring, so the ordinary
        // retransmit path finishes the job on the ticks that follow - and it starts
        // where this replay stopped, so a 512-record backlog drains in a few ticks
        // instead of replaying its first 128 forever. A replay that covered the whole
        // backlog leaves the cursor at zero rather than at its end: pointing past the
        // last record would make the first pass wrap and send the entire backlog a
        // second time for nothing.
        self.retransmit_cursor = if replaying >= backlog_len {
            0
        } else {
            replaying
        };
        self.retransmit_at = Some(tokio::time::Instant::now());
        if let Some(resume) = self.resume.as_mut() {
            resume.handshaking = false;
        }
        self.link = link;
        // The carrier the loop had was dead; this one is not, so the loop goes back
        // to polling and writing normally from the next turn.
        self.carrier_dead = false;
        // The debt is paid: there is a carrier again, so the reason recorded at the moment of death
        // no longer describes anything, and leaving it would make the *next* death report the old
        // one. Same for the deadline: a swap in flight must not inherit an expired grace.
        self.death = None;
        self.swap_due = None;
        self.health.settle();
        // The hole survived the swap — the apply point never moved — but the time
        // spent proving the new carrier must not count against it: no retransmit
        // could arrive while there was no path. Restart the clock here, which is the
        // only point that knows the replacement really landed.
        if self.holed_at.is_some() {
            self.hole_since = Some(tokio::time::Instant::now());
            // The report that should have healed the hole travelled on the carrier that
            // just died, so the peer may never have seen it, and a hole already named is
            // deliberately not named again. Forgetting the list here makes this side
            // re-ask on the new path: a duplicate report costs one record, staying quiet
            // costs a full timeout on a path that has just proven itself flaky.
            self.holes_reported.clear();
        }
        // Same reasoning for the keepalive clocks: the new carrier has not had a
        // chance to prove itself, so the silence accumulated on the old one cannot
        // be held against it. Without this a tunnel that failed over after a quiet
        // minute would be declared dead on its first tick.
        let now = tokio::time::Instant::now();
        self.last_in = now;
        self.next_keepalive = now + KEEPALIVE_AFTER;
        self.silent_for = None;
        // Neither in-flight measurement survives the change of path: the interval would span
        // the death of one carrier and the handshake of the next, which is a number about the
        // switch, not about the round trip. The estimate itself is kept — a path that was
        // 40 ms is unlikely to be 400 ms now — and the next sample arrives within one
        // keepalive period.
        self.probe_sample = None;
        self.hole_sample = None;
        self.refresh_chunk_budget();
        let _ = reply.send(Ok(carrier));
        info!(
            ?carrier,
            replaying,
            peer_last_rx,
            budget = self.core.record_budget(),
            "đã đổi carrier"
        );
    }

    /// Tell anyone waiting on a swap that the loop is going away.
    ///
    /// Without this a caller that asked for a carrier change waits on a oneshot
    /// whose sender is dropped — which is an error it cannot tell apart from "the
    /// peer refused us". `Closing` says what actually happened.
    fn abandon_resume(&mut self) {
        let Some(resume) = self.resume.as_mut() else {
            return;
        };
        if let Some(answer) = resume.answer.take() {
            let _ = answer.reply.send(Err(SwapError::Closing));
        }
        resume.handshaking = false;
    }

    /// The owner's view of whether this tunnel still has a carrier to send on.
    ///
    /// Meant to be taken *before* [`run`](Self::run) consumes the connection: the loop writes the
    /// cell, the caller reads it and dials, then hands the result back through
    /// [`LoopSenders::swap_carrier`]. A caller that never takes it loses nothing — the loop still
    /// ends after [`SWAP_GRACE`], which is the behaviour from before this existed.
    pub fn health(&self) -> std::sync::Arc<CarrierHealth> {
        std::sync::Arc::clone(&self.health)
    }

    /// The carrier is gone, and this session can be moved onto another one.
    ///
    /// Three things happen together and the reason is the same each time: the loop stops touching
    /// the dead socket (`carrier_dead`), the owner is told there is work to do (`health`), and the
    /// wait gets a deadline armed from *this* moment (`swap_due`). Recording `reason` is what keeps
    /// the promise that waiting costs nothing: if nobody brings a carrier, the tunnel reports exactly
    /// the `StopReason` it would have reported had it died on the spot, so a supervisor that is
    /// absent, stuck, or worse than useless cannot change what the daemon is told.
    ///
    /// The first death wins. A second one while parked - the loop keeps its outbox queued, so
    /// `flush` is not what reports it - would otherwise overwrite a `SendFailed` with the vaguer
    /// `CarrierClosed` that the expiry path falls back to.
    fn park(&mut self, reason: StopReason) {
        self.carrier_dead = true;
        self.health.park();
        if self.death.is_none() {
            self.death = Some(reason);
            self.swap_due = Some(tokio::time::Instant::now() + SWAP_GRACE);
        }
    }

    /// Report a handshake's outcome to the loop.
    fn on_handshake(&mut self, outcome: Option<Handshake>) {
        match outcome {
            Some(Handshake::Ready(adopted)) => {
                let Adopted {
                    link,
                    carrier,
                    peer_last_rx,
                    reply,
                } = adopted;
                self.adopt(link, carrier, reply, peer_last_rx);
            }
            Some(Handshake::Failed(e)) => {
                // The task has already answered the caller; the loop only clears
                // its own gate so the next attempt can be made.
                if let Some(resume) = self.resume.as_mut() {
                    resume.handshaking = false;
                }
                debug!(error = %e, "handshake hỏng, giữ carrier hiện tại");
                if self.carrier_dead {
                    // "keep the current carrier" is not an option any more: the
                    // current carrier is the one that died. This is the point where
                    // waiting for a rescue stops being reasonable — the rescue
                    // failed, and any further loop turn only hides that.
                    warn!("carrier chết và carrier dự phòng cũng hỏng, dừng phiên");
                    self.closed = true;
                }
            }
            // Only reachable if the loop's own sender were dropped, which cannot
            // happen while the loop holds one.
            None => {}
        }
    }

    /// Run until the carrier closes or nothing is left to tunnel for.
    pub async fn run(mut self, mut tick: tokio::time::Interval) -> StopReason {
        // First snapshot before the first await: a reader that starts one interval after the
        // tunnel comes up should see a real figure rather than zeroes left over from a cell
        // nobody ever published into.
        if let Some(cell) = &self.published {
            cell.set(self.stats());
        }
        loop {
            if self.closed {
                self.abandon_resume();
                debug!(stats = ?self.stats, apply_next = self.apply_next, "loop dừng");
                // The final figures, so a reader that ticks after the end reports what the run
                // actually did instead of whatever the last tick happened to catch.
                if let Some(cell) = &self.published {
                    cell.set(self.stats());
                }
                return if self.stopped_by_owner {
                    StopReason::Shutdown
                } else {
                    // A loop that parked and was then closed from the outside — the standby's
                    // handshake failed, or every sender went away with the carrier already dead —
                    // still knows what killed the carrier. Reporting that beats "the carrier
                    // closed", which is the one sentence a user cannot act on.
                    self.death.take().unwrap_or(StopReason::CarrierClosed)
                };
            }
            // The path's budget can change between turns (DPLPMTUD raise, a
            // carrier switch, a routing change). Refreshing it before flushing
            // means the records built this turn already respect the new figure.
            self.refresh_chunk_budget();
            if let Some(record) = self.prefetch.pop_front() {
                // Delivered exactly as the carrier would have delivered it, so
                // nothing about the peek changes how the record is treated.
                self.on_record(Ok(record));
            }
            let dead = self.carrier_dead;
            let no_opens = self.no_opens;
            let no_swaps = self.no_swaps;
            // The grace a parked carrier is owed, as a deadline the select can arm. Inert while a
            // handshake is in flight, and that is not a nicety: `RESUME_TIMEOUT` owns that wait, and
            // cutting a replacement off mid-attach because a clock the loop picked for *itself*
            // expired would be the tunnel's most expensive way to lose a race it was winning.
            let grace = if dead && !self.resume_pending() {
                self.swap_due
            } else {
                None
            };
            tokio::select! {
                // A dead carrier is not polled: it reports the same error on every
                // turn, and a loop that spins on it never reaches the handshake
                // result that would have revived it.
                record = self.link.recv(), if !dead => self.on_record(record),
                req = self.channels.to_tunnel.recv() => self.on_request(req),
                consumption = self.channels.consumed.recv() => self.on_consumed(consumption),
                conn = self.channels.connects.recv() => self.on_connect(conn),
                open = self.channels.opens.recv(), if !no_opens => self.on_open(open),
                swap = self.channels.swaps.recv(), if !no_swaps => self.on_swap(swap),
                handshake = self.channels.handshakes.recv() => self.on_handshake(handshake),
                // Wakes the loop when the grace a parked carrier is owed runs out. Empty body on
                // purpose: the verdict is made after the select, where the condition is read again,
                // so a deadline that fired while something else was being handled cannot end a
                // tunnel that a swap revived in the same turn.
                _ = Self::wait_for_retry(&mut self.swap_sleep, grace), if grace.is_some() => {},
                // The owner released every handle. This is the only arm that can
                // say so: the rest are kept open by clones the loop itself holds,
                // or by a stream that is still relaying.
                // A sender that sends nothing and is dropped (or dropped outright)
                // both come back `None` here, which is exactly the intent: either
                // way there is nobody left.
                _ = self.channels.stop.recv() => {
                    debug!("chủ đã bỏ tunnel, dừng loop");
                    self.closed = true;
                    self.stopped_by_owner = true;
                },
                // The retransmit deadline is its own wake-up, not a tick callback:
                // see `wait_for_retry` for why the two figures cannot share a clock.
                // Handling it through `on_tick` keeps one code path - everything in
                // there is already guarded by its own deadline, so running it a few
                // times early costs nothing but the function call.
                _ = Self::wait_for_retry(&mut self.retry_sleep, self.retransmit_at),
                    if !dead => self.on_tick(),
                _ = tick.tick(), if !dead => self.on_tick(),
            }

            if self.rejected {
                // Before every other verdict, and before `flush`: a session that
                // failed its proof must not get an acknowledgement, an error frame
                // or any other sign that it was understood. That is the difference
                // between a keyed node and an oracle that reports which keys exist.
                debug!(stats = ?self.stats, "phiên bị từ chối trước khi trả lời gì");
                self.abandon_resume();
                return StopReason::Unauthorized;
            }

            if self.carrier_dead && !self.resume_pending() {
                if let Some(at) = self
                    .swap_due
                    .filter(|at| tokio::time::Instant::now() >= *at)
                {
                    // Nobody brought a carrier. Waiting further would be the failure the waiting was
                    // meant to prevent: the tunnel looks alive, `is_up` says true, and nothing flows.
                    // The reason is the one recorded at the moment of death, so a supervisor that
                    // never ran, or ran and lost, leaves exactly the report that exists today.
                    let reason = self.death.take().unwrap_or(StopReason::CarrierClosed);
                    warn!(
                        ?reason,
                        waited_ms = at.elapsed().as_millis(),
                        sacks = self.stats.sacks_sent,
                        "hết thời gian chờ carrier dự phòng, dừng đường hầm"
                    );
                    self.swap_due = None;
                    self.health.settle();
                    self.abandon_resume();
                    return reason;
                }
            }
            if !self.carrier_dead {
                if let Some(at) = self.holed_at.filter(|_| self.hole_expired()) {
                    // The peer's retransmit of this sequence is byte-identical, so a
                    // hole that outlived three full passes of its ring will never
                    // clear. Report it instead of parking a healthy-looking carrier
                    // on a stream that can never continue.
                    //
                    // The three counters say *which* half failed, which is the question a
                    // field report cannot answer otherwise: `sacks = 0` means this side never
                    // asked (the hole is at sequence 0, where there is no floor to report from,
                    // or the two builds disagree about the message), while `sacks` and
                    // `fast_retransmits` both moving and the hole surviving anyway means the
                    // peer answered with the same unusable bytes — a build mismatch, not a loss.
                    warn!(
                        seq = at,
                        apply_next = self.apply_next,
                        sacks = self.stats.sacks_sent,
                        fast_retransmits = self.stats.fast_retransmits,
                        retransmits = self.stats.retransmits,
                        "lỗ không lấp được, dừng đường hầm"
                    );
                    self.abandon_resume();
                    return StopReason::Stalled { at };
                }
            }
            // A path that has stopped answering pokes. Checked after the hole
            // because a hole is the more specific diagnosis and it expires far
            // sooner, and skipped while a swap is in flight: a dead carrier is
            // deliberately deaf, and `adopt` restarts this clock.
            if !self.carrier_dead {
                if let Some(quiet) = self.silent_for {
                    warn!(
                        seconds = quiet.as_secs(),
                        keepalives = self.stats.keepalives,
                        "không nhận gì từ peer dù vẫn gửi được, dừng đường hầm"
                    );
                    self.abandon_resume();
                    return StopReason::Silent {
                        for_secs: quiet.as_secs(),
                    };
                }
            }
            // While the carrier is dead a swap deliberately stops the record flow
            // and the peer has no path to resend on, so the hole is not judged here;
            // `adopt` restarts the clock when a replacement lands.

            // An attach answer waits for the turn after the one that queued it,
            // which is the cheapest honest ordering: the request arrived on a
            // carrier the loop does not own yet, so writing the answer has to be
            // a separate await rather than a line inside `on_swap`.
            self.flush_answer().await;

            if dead {
                // Nothing is written to a carrier that is gone. The frames wait
                // where they already are — the core's queue or the session's
                // retransmit ring — and the switch collects them.
                continue;
            }
            // Every turn ends the same way: whatever is ready goes out. Doing
            // this in one place is what keeps a frame sitting in the outbox
            // while the loop blocks on a socket that will never speak.
            if let Err(e) = self.flush().await {
                if !matches!(e, SendError::TooLarge { .. }) && self.can_resume() {
                    warn!(error = %e, "carrier chết khi gửi, chờ carrier dự phòng");
                    self.park(StopReason::SendFailed(e.clone()));
                } else {
                    warn!(error = %e, "carrier chết khi gửi");
                    self.abandon_resume();
                    return StopReason::SendFailed(e);
                }
            }
        }
    }

    fn on_record(&mut self, record: Result<bytes::Bytes, LinkError>) {
        let record = match record {
            Ok(r) => r,
            Err(LinkError::TooLarge { .. }) => {
                // Per the `Link` contract no carrier reports this from `recv` — a record that
                // arrived was a record it agreed to carry. Kept ahead of the fatal arm because
                // the day one does, it names a record, not a path, and tearing the tunnel down
                // over it would be the wrong answer.
                self.stats.bad_records = self.stats.bad_records.saturating_add(1);
                return;
            }
            Err(e @ LinkError::Malformed { .. }) => {
                // What this costs depends entirely on the carrier, and getting it wrong is
                // the difference between dropping one packet and reading garbage forever: a
                // datagram carrier lost one record, a stream carrier lost its place in the
                // sequence. The skip branch on TCP would keep the loop turning while
                // `bad_records` climbed and nothing ever reconnected.
                if self.link.carrier().is_stream() {
                    if self.can_resume() {
                        warn!(error = %e, "stream mất định vị, chờ carrier dự phòng");
                        self.park(StopReason::CarrierClosed);
                    } else {
                        warn!(error = %e, "stream mat dinh vi, dung duong ham");
                        self.closed = true;
                    }
                    return;
                }
                self.stats.bad_records = self.stats.bad_records.saturating_add(1);
                trace!(error = %e, "record hong tren carrier datagram");
                return;
            }
            Err(LinkError::Timeout) => return,
            Err(e) => {
                if self.can_resume() {
                    // Two shapes, one handling. A replacement may already be being proven — the peer
                    // adopted the new socket and closed this one, so this error usually arrives
                    // before the handshake's answer and ending here would make recovery a race
                    // against the scheduler. Or nothing is in flight yet, which is the ordinary
                    // field failure (UDP blocked, NAT rebinding, interface bounce) a standby exists
                    // to cover. Both park; the difference in urgency is already handled by
                    // `park` keeping the first reason and the deadline armed from it.
                    warn!(error = %e, "carrier đóng khi nhận, chờ carrier dự phòng");
                    self.park(StopReason::CarrierClosed);
                } else {
                    warn!(error = %e, "carrier đóng khi nhận");
                    self.closed = true;
                }
                return;
            }
        };
        self.stats.records_in = self.stats.records_in.saturating_add(1);
        // Any record at all — even one `admit` is about to drop — proves the path
        // carries traffic in this direction, which is the only question the
        // keepalive clocks ask. Whether the *content* is usable is a different
        // failure, and `HOLE_TIMEOUT` already owns it.
        let now = tokio::time::Instant::now();
        self.last_in = now;
        self.next_keepalive = now + KEEPALIVE_AFTER;
        self.admit(record);
    }

    /// Build an unsequenced, unretained control record (currently `Ack` and `Sack`).
    ///
    /// Acknowledgements are not session traffic: putting them in the send ring consumes a sequence
    /// that the peer must in turn acknowledge, which turns every idle tunnel into an endless
    /// ack-of-ack loop (and under sparse RTO < `TICK`, a retransmit storm on top of it). Sending
    /// them outside the ring with `REQUEUEABLE` cleared matches `seal_attach`: the receiver
    /// handles the payload directly without touching `apply_next` or its replay window, and any
    /// lost ack is superseded by the peer's next retransmit or keepalive.
    fn encode_unretained_control(&self, msg: &Control) -> Vec<u8> {
        let payload = msg.encode();
        let header = mirage_wire::Header::new(
            Kind::Control,
            self.session.epoch(),
            self.session.session_id(),
            0,
            payload.len(),
        );
        mirage_wire::frame::encode_record(&header, &payload)
    }

    /// Handle a control record sent outside the session's sequence stream (`REQUEUEABLE` clear).
    ///
    /// Returns `true` if `record` was consumed out of band and must not enter `apply_next` or the
    /// reorder hold. Older peers send `Ack` and `Sack` inside the sequence stream (`REQUEUEABLE`
    /// set); those fall through to `apply_one` unchanged so mixed builds keep talking.
    fn try_admit_unretained_control(
        &mut self,
        header: &mirage_wire::Header,
        payload: &[u8],
    ) -> bool {
        if header.kind != Kind::Control || header.flags.contains(mirage_wire::Flags::REQUEUEABLE) {
            return false;
        }
        if header.epoch != self.session.epoch() {
            self.stats.bad_records = self.stats.bad_records.saturating_add(1);
            debug!(
                current = self.session.epoch(),
                got = header.epoch,
                "control ngoài luồng lệch epoch, bỏ"
            );
            return true;
        }
        let payload = if header.flags.contains(mirage_wire::Flags::PADDED) {
            Control::message_len(payload).map_or(payload, |len| &payload[..len])
        } else {
            payload
        };
        match Control::decode(payload) {
            Ok(Control::Ack { through }) => self.note_acked(through),
            Ok(sack @ Control::Sack { .. }) => {
                let Some(s) = sack.sack() else {
                    unreachable!("sack() is Some for Control::Sack");
                };
                self.note_acked(s.through);
                self.replay_holes(s);
            }
            Ok(other) => trace!(?other, "control ngoài luồng chưa xử lý"),
            Err(e) => {
                self.stats.bad_records = self.stats.bad_records.saturating_add(1);
                debug!(error = %e, "control ngoài luồng hỏng");
            }
        }
        true
    }

    /// Place a freshly arrived record in sequence order and apply everything
    /// that has become applicable.
    ///
    /// # Why the loop cannot apply records on arrival
    ///
    /// Every record travels as one QUIC DATAGRAM, and DATAGRAM frames are
    /// deliberately **unordered**. A `Fin`, a `Window`, or the tail of a
    /// transfer can therefore arrive before the data records that precede it.
    /// Applying on arrival corrupts a stream in two different ways:
    ///
    /// * a `Fin` that overtakes its data closes the stream while bytes are
    ///   still on the way, and the relay reports a short read as a clean EOF;
    /// * `Data` frames that reach the socket out of order produce a stream whose
    ///   content is scrambled but whose length is right — the worst kind of bug,
    ///   because it passes every length check.
    ///
    /// Holding out-of-order records and applying them in sequence turns the
    /// unordered carrier back into the ordered byte stream the relay expects.
    /// The bound on the hold is [`REORDER_LIMIT`], which the peer's credit
    /// window cannot reach, so a well-behaved peer never triggers it.
    fn admit(&mut self, record: bytes::Bytes) {
        let (header, payload) = match mirage_wire::frame::decode_one(&record, None) {
            Ok((header, payload, _)) => (header, payload),
            Err(e) => {
                self.stats.bad_records = self.stats.bad_records.saturating_add(1);
                debug!(error = %e, "record không đọc được header");
                return;
            }
        };

        if header.session_id != self.session.session_id() {
            // Not this session: a connection left over from before a reconnect, or
            // traffic that was never meant for us. It must not spend the apply point,
            // and it must not take a slot in the reorder hold either — otherwise a
            // stranger sending high sequence numbers pushes our own out-of-order
            // records out of the window, and *that* would lose real data.
            self.stats.bad_records = self.stats.bad_records.saturating_add(1);
            debug!(
                got = header.session_id,
                seq = header.sequence,
                "record của session khác, bỏ"
            );
            return;
        }

        // Unretained `Ack`/`Sack` travel outside the sequence stream: they carry no data to
        // order, must never move `apply_next`, and must never provoke an ack in return. Checked
        // before `hole_sample` so an out-of-band control whose header carries sequence 0 cannot
        // impersonate a retransmitted data record at sequence 0.
        if self.try_admit_unretained_control(&header, payload) {
            return;
        }

        let seq = header.sequence;

        // The record a hole report asked for has come back. Nothing else times this: the
        // interval between asking and being answered is the round trip of the path that is
        // currently losing records, which is the path the retransmit timer has to be right
        // about. Deliberately before the ordering branches — whether this copy is applied
        // now or held behind another hole, the bytes made it here.
        if let Some((want, at)) = self.hole_sample {
            if seq == want {
                self.sample_rtt(at);
                self.hole_sample = None;
            }
        }

        // A session's first record is always sequence 0: the sender's ledger
        // starts there and a carrier switch continues it rather than restarting
        // it. Anchoring here rather than inferring the start from whichever
        // record arrives first is what stops a `Fin` that overtakes its data
        // from being mistaken for the beginning of the stream.
        if seq > self.apply_next {
            if self.held.len() >= REORDER_LIMIT {
                // A peer that respects its credit cannot get here. Dropping the
                // record is safe because it was never acknowledged, so the
                // sender's RTO brings it back.
                self.stats.reordered_dropped = self.stats.reordered_dropped.saturating_add(1);
                debug!(
                    seq,
                    held = self.held.len(),
                    "bỏ record xa ngoài cửa sổ xếp lại"
                );
                return;
            }
            // A record already held is a duplicate; the later copy is as good as
            // the earlier one, and `receive` will drop it on apply if the
            // sequence was delivered in the meantime.
            self.held.insert(seq, record);
            // The hole list changed the moment something landed behind the apply point, and
            // the sender cannot start healing before it is told. Waiting for the tick would
            // add up to `TICK` to a recovery whose entire purpose is to beat `self.rto`.
            self.report_holes();
            return;
        }

        // At or below the apply point: either it is the next one, or it is a
        // duplicate. Feeding it to `receive` is what keeps the duplicate/too-old
        // accounting honest, and `receive` decides which case it is.
        match self.apply_one(&record, seq) {
            Applied::Consumed => {
                self.advance_to(seq);
                self.drain_held();
            }
            Applied::Hole => self.note_hole(seq),
        }
        // After the point has moved, never inside `apply_one`: an ack built while
        // the record being applied is still unaccounted for names the sequence
        // before it, and then resets the counter that record was counted in.
        if self.ack_pending >= ACK_RECORDS {
            // Sending from the turn that received the record rather than waiting for
            // the tick keeps the timer from becoming the tunnel's bandwidth ceiling.
            self.send_ack_if_pending();
        }
        // Same reasoning on the hole side: the peer cannot begin a recovery it has not
        // been asked for, and the gap between losing a record and being told about it is
        // exactly the latency this message exists to remove.
        self.report_holes();
    }

    /// Record that the apply point is parked on `seq`, and say so once.
    ///
    /// The loop does not give up here immediately, and it does not advance either.
    /// The peer's retransmit replays the *same bytes*, so a payload that does not
    /// parse cannot be healed by waiting: either the peer is broken or the two ends
    /// disagree about the record format. [`HOLE_TIMEOUT`] is how long that is given
    /// to prove itself transient before the loop ends with [`StopReason::Stalled`],
    /// which is the deliberate trade — a tunnel that fails loudly beats a stream
    /// that is one record short and reports a clean read.
    ///
    /// Only `apply_next` can be a hole. A record at an *older* sequence also comes
    /// back as `Applied::Hole` (a stale epoch, a payload that will not parse), but
    /// the apply point already moved past it: there is nothing to wait for, and
    /// arming the deadline on it would kill a healthy tunnel whose stream had just
    /// gone quiet.
    fn note_hole(&mut self, seq: u64) {
        if seq != self.apply_next {
            trace!(seq, apply_next = self.apply_next, "lỗ đã qua, bỏ qua");
            return;
        }
        self.stats.integrity_holds = self.stats.integrity_holds.saturating_add(1);
        if self.holed_at == Some(seq) {
            return;
        }
        self.holed_at = Some(seq);
        self.hole_since = Some(tokio::time::Instant::now());
        warn!(
            seq,
            apply_next = self.apply_next,
            "điểm ack đứng chờ bản truyền lại của sequence này"
        );
    }

    /// Whether the apply point has been parked on one sequence too long.
    ///
    /// The peer re-sends an unacknowledged record on its RTO, but a retransmit is
    /// the *same* AEAD-protected bytes. A hole the peer's copy cannot fill is a
    /// broken peer or two builds that disagree about the record format, and either
    /// way waiting longer changes nothing: the tunnel should be reported dead, not
    /// left holding a stream that will never continue.
    fn hole_expired(&self) -> bool {
        match self.hole_since {
            Some(at) => tokio::time::Instant::now() >= at + HOLE_TIMEOUT,
            None => false,
        }
    }

    /// Apply every contiguous record that has been waiting.
    fn drain_held(&mut self) {
        while let Some(record) = self.held.remove(&self.apply_next) {
            let next = self.apply_next;
            match self.apply_one(&record, next) {
                Applied::Consumed => self.advance_to(next),
                Applied::Hole => {
                    self.note_hole(next);
                    return;
                }
            }
        }
    }

    /// Move the apply point past `seq`, never backwards.
    ///
    /// A duplicate that arrives below the apply point resolves to the sequence
    /// it duplicates; assigning rather than maxing would drag the point back to
    /// it and re-deliver everything in between.
    fn advance_to(&mut self, seq: u64) {
        self.apply_next = self.apply_next.max(seq.saturating_add(1));
        if let Some(holed) = self.holed_at {
            if self.apply_next > holed {
                self.holed_at = None;
                self.hole_since = None;
            }
        }
        // A hole below the point has been filled by definition, so it must not stay on the
        // reported list: the list is what stops a report being repeated, and a stale entry
        // there would silence a *new* hole that happens to reuse nothing.
        self.holes_reported.retain(|&s| s >= self.apply_next);
        // Same for the pending round-trip measurement: if the point moved past the record we
        // asked for without the check in `admit` firing, it arrived by the timeout path, and
        // an interval ending at a retransmit is not a sample of anything.
        if let Some((want, _)) = self.hole_sample {
            if self.apply_next > want {
                self.hole_sample = None;
            }
        }
    }

    /// The highest sequence whose payload actually reached its stream.
    ///
    /// This is *not* `Session::delivered_through`: the session's contiguous point
    /// moves when an authentic record with that sequence arrives, but the loop is
    /// what validates the mux frames inside it. An ack has to name the point the
    /// application really received up to, or the peer discards the only copy of a
    /// record that was never delivered.
    fn ack_floor(&self) -> Option<u64> {
        self.apply_next.checked_sub(1)
    }
    /// Apply one record.
    ///
    /// `seq` is the sequence `admit` read off the header — the position the apply
    /// point would move past. It is used for reporting only; what the session
    /// resolved is what gets acknowledged.
    fn apply_one(&mut self, record: &[u8], seq: u64) -> Applied {
        let (kind, payload, _seq) = match self.session.receive(record) {
            Ok(Inbound::Data { seq, payload }) => (Kind::Data, payload, seq),
            Ok(Inbound::Control { seq, payload }) => (Kind::Control, payload, seq),
            Ok(Inbound::Probe { seq }) => {
                // The probe exists so the sender can measure this path.
                self.note_rx(seq);
                return Applied::Consumed;
            }
            Ok(Inbound::Ignored { seq, reason }) => {
                if reason == Ignored::Padding {
                    // Keepalive padding owns a sequence and delivers nothing. The
                    // session has moved its point past it, so an acknowledgement is
                    // owed for it exactly as for data; `Duplicate` and `TooOld` are
                    // sequences the point already passed, so owing nothing.
                    self.note_rx(seq);
                    return Applied::Consumed;
                }
                if reason == Ignored::Duplicate && seq >= self.apply_next {
                    // A *duplicate* of a sequence the loop has not applied yet means
                    // the session remembers the sequence but the payload was never
                    // used — the earlier copy is what `note_hole` is parked on. The
                    // session's replay window cannot tell "seen" from "delivered", so
                    // the loop has to, or a retransmit of damaged bytes would look
                    // like the cure for the damage and the stream would silently lose
                    // the record.
                    self.stats.bad_records = self.stats.bad_records.saturating_add(1);
                    trace!(seq, ?reason, "bản sao của sequence chưa áp được");
                    return Applied::Hole;
                }
                trace!(seq, ?reason, "bỏ record");
                return Applied::Consumed;
            }
            Err(ReceiveError::WrongSession { expected, got }) => {
                // `admit` already dropped foreign records, so this is a header that
                // drifted between the two reads. It must not spend our sequence:
                // the record this session actually owes at that position would be
                // discarded in its place.
                self.stats.bad_records = self.stats.bad_records.saturating_add(1);
                debug!(expected, got, seq, "record của session khác, không tính");
                return Applied::Hole;
            }
            Err(ReceiveError::Desynchronised { high, got }) => {
                // Không phải mất gói, và cũng không phải thứ đổi carrier chữa được: cửa sổ
                // replay rộng bằng đúng số record sender còn giữ, nên một sequence xa hơn thế
                // nghĩa là hai bên không còn dùng chung không gian số. Ledger của peer sống
                // qua việc đổi carrier, nên resume chỉ đưa về cùng chỗ hỏng; để lỗ thì lỗ đó
                // không bao giờ lấp. Dừng là kết luận đúng, và reconnect mở ra hai không gian
                // số mới — tức thật ra là chữa được.
                //
                // Trên đường của loop thì `admit` đã giữ record xa mốc áp dụng lại trước khi
                // `receive` kịp thấy nó, nên nhánh này là phòng tuyến thứ hai: nó tồn tại vì
                // `Session::receive` là API dùng chung chứ không riêng gì vòng lặp ở đây.
                self.stats.bad_records = self.stats.bad_records.saturating_add(1);
                warn!(high, got, "peer lệch không gian sequence, dừng đường hầm");
                self.closed = true;
                return Applied::Consumed;
            }
            Err(e) => {
                self.stats.bad_records = self.stats.bad_records.saturating_add(1);
                debug!(error = %e, seq, "record không dùng được");
                return Applied::Hole;
            }
        };
        if kind == Kind::Control {
            // Acknowledged either way: a control record owns its sequence whether or
            // not its body parses, and a body we cannot read would come back from the
            // peer's retransmit as exactly the same bytes.
            self.note_rx(_seq);
            match Control::decode(payload) {
                Ok(Control::Ack { through }) => self.note_acked(through),
                Ok(sack @ Control::Sack { .. }) => {
                    // A selective ack is a cumulative ack plus a list, so the floor moves
                    // first: that releases whatever the peer already has and makes the
                    // remaining names the only ones worth looking up.
                    let Some(s) = sack.sack() else {
                        unreachable!("sack() is Some for Control::Sack");
                    };
                    self.note_acked(s.through);
                    self.replay_holes(s);
                }
                Ok(Control::Hello { session_id, proof }) => {
                    // The only control record the loop judges rather than obeys: it
                    // carries no state to apply, its whole job is to flip this
                    // session from "allowed to ask" to "asked".
                    self.on_hello(session_id, &proof)
                }
                Ok(other) => trace!(?other, "control khác chưa xử lý"),
                Err(e) => debug!(error = %e, "control hỏng"),
            }
            return Applied::Consumed;
        }
        // `payload` borrows `record`, which the caller owns for the whole call;
        // `on_frame` copies what it needs into a per-stream queue.
        let frames = match mirage_mux::decode_all(payload) {
            Ok(f) => f,
            Err(e) => {
                // Decrypted, but the frames do not parse. A retransmit is the same
                // bytes, so this sequence will never resolve — yet acknowledging it
                // here would tell the peer the missing bytes arrived and leave the
                // relay reading a stream that is one record short with no error
                // anywhere. [`HOLE_TIMEOUT`] turns the stall into `Stalled`.
                self.stats.bad_records = self.stats.bad_records.saturating_add(1);
                debug!(error = %e, seq, "record mux hỏng");
                return Applied::Hole;
            }
        };
        // Usable: the frames are queued, so this sequence is settled and the point
        // may move past it.
        self.note_rx(_seq);
        self.stats.frames_in = self.stats.frames_in.saturating_add(frames.len() as u64);
        for frame in frames {
            if let Err(e) = self.core.on_frame(frame) {
                // A mux error is a peer bug or a desync. Resetting the one
                // stream is the answer; killing the tunnel would punish the
                // connections that are fine.
                warn!(error = %e, "frame mux bị từ chối");
            }
        }

        // Peer-opened streams need a connector, and the connector is a socket
        // connect that can take a second. Spawning it here keeps the loop free:
        // a stalled DNS lookup must not stop the other fifty streams.
        for (id, target, udp) in self.core.take_pending_opens() {
            if !self.authorized {
                // A key is owed and has not been paid, so this peer is not who it
                // says it is — or it is a client too old to know about `key=`. Either
                // way the answer is the same one a stranger gets: stop, and say
                // nothing. Dialling first and refusing after would put the node's
                // socket on the target before the node knew who asked.
                warn!(
                    stream = id.raw(),
                    "peer mở stream khi chưa chứng minh node key, đóng carrier"
                );
                self.rejected = true;
                break;
            }
            let tx = self.connect.clone();
            let policy = self.relay;
            tokio::spawn(async move {
                let result = if udp {
                    connect_udp_target(&target, policy)
                        .await
                        .map(|socket| ConnectResult::UdpOk { id, socket })
                } else {
                    connect_target(&target, policy)
                        .await
                        .map(|socket| ConnectResult::Ok { id, socket })
                };
                let msg = match result {
                    Ok(ok) => ok,
                    Err((reply, reason)) => ConnectResult::Err { id, reply, reason },
                };
                // If the loop is gone the connector's result is worthless; the
                // socket is dropped by dropping the message.
                let _ = tx.send(msg).await;
            });
        }
        Applied::Consumed
    }

    fn note_rx(&mut self, _seq: u64) {
        // Records are applied strictly in sequence order now, so the loop's apply
        // point advances by exactly one per applied record and *is* the honest
        // acknowledgement. The count is what decides when to spend a control record
        // on it: see [`ACK_RECORDS`]. The ack itself is sent from `admit`, after the
        // point has moved past the record it is counting.
        self.ack_pending = self.ack_pending.saturating_add(1);
    }

    fn on_request(&mut self, req: Option<ToTunnel>) {
        if let Some(req) = req {
            self.core.apply(Some(req));
        }
    }

    fn on_consumed(&mut self, consumption: Option<(mirage_mux::StreamId, usize)>) {
        if let Some((id, len)) = consumption {
            self.core.apply_consumed(Some((id, len)));
        }
    }

    fn on_connect(&mut self, conn: Option<ConnectResult>) {
        let Some(conn) = conn else {
            return;
        };
        match conn {
            ConnectResult::Ok { id, socket } => {
                if let Some(handle) = self.core.accept(id, self.grant_initial, self.grant_max) {
                    self.stats.opens = self.stats.opens.saturating_add(1);
                    crate::pump_socket(socket, handle, id);
                }
            }
            ConnectResult::UdpOk { id, socket } => {
                if let Some(handle) = self.core.accept(id, self.grant_initial, self.grant_max) {
                    self.stats.opens = self.stats.opens.saturating_add(1);
                    crate::udp::spawn_udp(socket, handle, id);
                }
            }
            ConnectResult::Err { id, reply, reason } => {
                if reply == mirage_socks5::Reply::NotAllowed.as_u8() {
                    self.stats.policy_refusals = self.stats.policy_refusals.saturating_add(1);
                    warn!(stream = id.raw(), reason = %reason, "node từ chối đích theo policy");
                }
                // The payload is what the client's SOCKS5 layer shows: a code
                // byte plus a message for the log.
                let mut msg = Vec::with_capacity(1 + reason.len());
                msg.push(reply);
                msg.extend_from_slice(reason.as_bytes());
                self.core.reject(id, &msg);
            }
        }
    }

    fn on_open(&mut self, open: Option<OpenRequest>) {
        let Some(open) = open else {
            // Same reason as the swap arm: a closed channel answers `None` forever,
            // and an open arm that stays in the select spins the loop.
            self.no_opens = true;
            return;
        };
        let opened = if open.udp {
            self.core
                .open_udp(&open.target, self.grant_initial, self.grant_max)
        } else {
            self.core
                .open(&open.target, self.grant_initial, self.grant_max)
        };
        match opened {
            Ok((_, pending)) => {
                self.stats.opens = self.stats.opens.saturating_add(1);
                // The SOCKS5 client waits for the peer's verdict, not for the
                // frame to be queued. Resolving through `pending` here would be
                // wrong; forwarding it keeps that responsibility in one place.
                let _ = open.reply.send(pending);
            }
            Err(e) => {
                debug!(error = %e, "không mở được luồng");
                // A dropped sender makes the caller's `recv` fail, which it
                // treats exactly like a refusal. That is the correct meaning:
                // no stream exists.
                let (tx, rx) = oneshot::channel();
                drop(tx);
                let _ = open.reply.send(rx);
            }
        }
    }

    /// Poke a path that has gone quiet, and record it as dead when poking stops
    /// working.
    ///
    /// The record is `Kind::Padding` with an empty payload, sized into a bucket by
    /// the padder: the kind exists for exactly this, and the peer's session counts it
    /// as a sequence it owes an acknowledgement for. That makes the poke a genuine
    /// round trip rather than a one-way write — the ack coming back is what
    /// distinguishes "the middlebox still has us" from "our writes go somewhere".
    ///
    /// Two things on the outbound side do *not* prove the path, which is why this
    /// function exists at all:
    ///
    /// * `write_one` succeeding only means the bytes reached the local socket buffer.
    ///   A NAT that dropped the mapping does not send a RST; it drops silently.
    /// * the retransmit timer never fires a verdict either, because it has no bound on
    ///   how long the peer may stay deaf. It will re-send the same records forever.
    ///
    /// So the verdict is taken here, from the one signal that cannot be faked: nothing
    /// arrived for [`KEEPALIVE_SILENCE`] while several pokes were in flight.
    fn keepalive_if_idle(&mut self) {
        let now = tokio::time::Instant::now();
        if now < self.next_keepalive {
            return;
        }
        let quiet = now.duration_since(self.last_in);
        if quiet >= KEEPALIVE_SILENCE {
            self.silent_for = Some(quiet);
            return;
        }
        // One draw, two uses: a byte for the period and a byte for the length bucket.
        let noise = mirage_transport::attach::random_nonce();
        let spread = Duration::from_millis(
            u64::from(noise[0]) * KEEPALIVE_JITTER.as_millis() as u64 / u64::from(u8::MAX),
        );
        match self
            .session
            .issue_padded(Kind::Padding, b"", TrafficClass::Idle, noise[1])
        {
            Ok(out) => {
                trace!(len = out.bytes.len(), "gửi keepalive");
                let seq = out.seq;
                self.prebuilt.push(out.bytes);
                // Armed like any other record: a poke lost on the datagram carrier is
                // resent on the next RTO, which is what keeps a merely lossy path out
                // of the dead-band below.
                self.note_issued();
                self.stats.keepalives = self.stats.keepalives.saturating_add(1);
                // Keep the clock of the oldest poke still unanswered and the sequence of the
                // newest: acknowledgements are cumulative, so an ack that covers this poke
                // answers the older one too, and measuring from the first send is the only
                // reading that cannot underestimate. Taking the newest instant instead would
                // report a shorter round trip than the one in flight, and a too-low estimate
                // is the direction that retransmits live bytes.
                let at = self.probe_sample.map_or(now, |(_, at)| at);
                self.probe_sample = Some((seq, at));
            }
            // Not a bug path, but worth a line: a poke the ring refused means the
            // backlog is full, which is the peer being deaf — the same conclusion
            // the silence verdict below reaches, only slower.
            Err(e) => debug!(error = %e, "không tạo được record keepalive"),
        }
        self.next_keepalive = now + KEEPALIVE_AFTER + spread;
    }

    fn on_tick(&mut self) {
        // Anything below the grant threshold goes out on the idle tick, so a
        // stream that received only a little does not hold the peer's credit
        // indefinitely.
        self.core.flush_grants();
        self.keepalive_if_idle();
        // One publish per tick, at the top, so a reader's interval sees the state the loop is
        // about to act on. Every exit from the function publishes again below only on the paths
        // that change a counter; the tick is what keeps `rtt_ms` from going stale on a quiet
        // tunnel, which is the case this cell exists for.
        if let Some(cell) = &self.published {
            cell.set(self.stats());
        }
        // A report held back by the pacing interval must not depend on another record
        // arriving to get out: on a path that lost its last record and then went quiet,
        // nothing else will call this, and the hole would sit there until the timeout.
        self.report_holes();
        if !self.due_for_retransmit() {
            self.send_ack_if_pending();
            return;
        }
        // The peer has not acknowledged anything for a full RTO. Re-send the
        // oldest unacknowledged records: the tunnel's records are not
        // retransmitted by the carrier (QUIC's reliability covers streams, not
        // DATAGRAM frames), so without this a single lost datagram is a stream
        // truncated at that byte forever.
        let mut batch = self
            .session
            .retransmit_batch(RETRANSMIT_BATCH, self.retransmit_cursor);
        if batch.is_empty() && self.retransmit_cursor > 0 {
            // The cursor sat at or past the end of the backlog: a full pass moved it by
            // `RETRANSMIT_BATCH` and landed on the index one-past-the-last, and the ring
            // can also have shrunk under it (an epoch advance clears it without touching
            // the cursor). Reading there returns nothing, but the records may still be
            // unacknowledged - treating that as "nothing outstanding" disarms the timer
            // with a full ring, and only a new record re-arms it, which a sender blocked
            // on credit never issues. Wrap to the front and take that pass instead.
            self.retransmit_cursor = 0;
            batch = self.session.retransmit_batch(RETRANSMIT_BATCH, 0);
        }
        if !batch.is_empty() {
            // `base`/`ring` are here because the interesting field report is "retransmits climb
            // on an idle tunnel", and `n=1 skip=0` alone cannot tell a ring that is shrinking
            // from one that is stuck: without the base, a 15/s pass over the *same* record and a
            // pass over a window that keeps slipping look identical.
            debug!(
                n = batch.len(),
                skip = self.retransmit_cursor,
                apply_next = self.apply_next,
                base = self.session.ring_base(),
                ring = self.session.ring_len(),
                "truyền lại theo hạn"
            );
        }
        if batch.is_empty() {
            // Nothing outstanding: the timer was stale, not the path.
            self.retransmit_cursor = 0;
            self.retransmit_at = None;
            self.send_ack_if_pending();
            return;
        }
        // Walk the backlog. The next timeout starts where this one stopped, and a
        // pass that ran out of records wraps to the front. Reset on any ack
        // progress, because then the front really is the part worth trying again.
        self.retransmit_cursor = if batch.len() < RETRANSMIT_BATCH {
            0
        } else {
            self.retransmit_cursor.saturating_add(batch.len())
        };
        // Queued in front of new work: a hole blocks every byte behind it, so
        // refilling it is worth more than sending anything new.
        for bytes in batch {
            self.prebuilt.push(bytes);
            self.stats.retransmits = self.stats.retransmits.saturating_add(1);
        }
        // Every sample that was in flight is void from here. A keepalive's ack could now be
        // for either copy, which is Karn's rule verbatim; a hole report's answer could have
        // been produced by this pass rather than by the report, which is the same ambiguity
        // in a different costume. Keeping either would bias the estimate toward the timeout
        // on exactly the paths where the timeout is what fired.
        self.probe_sample = None;
        self.hole_sample = None;
        self.retransmit_at = Some(tokio::time::Instant::now() + self.sweep_interval());
        self.send_ack_if_pending();
    }

    /// How long to wait before the next retransmit pass.
    ///
    /// Two figures, chosen by how much is in flight. A full backlog is a *queued* backlog: records
    /// sitting behind a congested link are legitimately unacknowledged for much longer than a round
    /// trip, and the conservative [`Rtt::rto`] keeps the tunnel from resending bytes that are fine.
    /// A nearly empty backlog has no such queue, and there the same 200 ms is pure latency paid by
    /// a flow that is barely using the tunnel at all. See [`Rtt::sparse_rto`].
    ///
    /// The threshold is one batch: at or below what a single pass would send anyway, being early
    /// costs at most a batch of duplicate records and buys a hole that gets named, not waited out.
    fn sweep_interval(&self) -> Duration {
        if self.session.ring_len() <= RETRANSMIT_BATCH {
            self.rtt.sparse_rto()
        } else {
            self.rtt.rto()
        }
    }

    /// Note that a record was just issued, arming the timer if needed.
    ///
    /// Armed only when the ring was empty: every later record is behind the
    /// first, so extending the timer on each one would let a continuous stream
    /// postpone retransmission forever — the exact case where a lost record
    /// hurts most.
    fn note_issued(&mut self) {
        if self.retransmit_at.is_none() {
            let at = tokio::time::Instant::now() + self.sweep_interval();
            self.retransmit_at = Some(at);
        }
    }

    /// Note that the peer acknowledged through `seq`.
    fn note_acked(&mut self, through: u64) {
        let old_base = self.session.ring_base();
        self.session.ack(through);
        let moved = self.session.ring_base() > old_base;
        // The floor moved, so the front of the backlog is worth revisiting first
        // on the next timeout; the rotation only exists for when it cannot move.
        self.retransmit_cursor = 0;
        if self.session.ring_is_empty() {
            self.retransmit_at = None;
        } else if moved {
            // The oldest unacknowledged record just changed, so the old deadline
            // belonged to a record the peer already confirmed. Re-arm from now
            // (RFC 6298 §5.3): without this, a record issued 1 ms before the
            // previous batch's ACK expires immediately and causes a spurious
            // timeout retransmit during one-way bulk traffic.
            self.retransmit_at = Some(tokio::time::Instant::now() + self.sweep_interval());
        }
        // An idle keepalive is the only thing that owns a sequence with nothing else on
        // the wire, so the ack that covers it closes a genuine round trip.
        if let Some((seq, at)) = self.probe_sample {
            if through >= seq {
                self.sample_rtt(at);
                self.probe_sample = None;
            }
        }
    }

    /// Feed one round-trip measurement into the estimate.
    fn sample_rtt(&mut self, sent: tokio::time::Instant) {
        let sample = sent.elapsed();
        if self.rtt.on_sample(sample) {
            trace!(
                sample_ms = sample.as_millis() as u64,
                rto_ms = self.rtt.rto().as_millis() as u64,
                "mẫu RTT"
            );
        } else {
            trace!(
                sample_ms = sample.as_millis() as u64,
                "mẫu RTT ngoài khoảng hợp lệ"
            );
        }
    }

    /// Send the cumulative ack, if there is one to send.
    ///
    /// The ack names the **contiguous** delivered point, not the highest
    /// sequence seen. Acknowledging past a hole tells the sender it may drop
    /// records the application never received, and the sender does drop them —
    /// that is the truncation bug this function exists to avoid.
    fn send_ack_if_pending(&mut self) {
        if self.ack_pending == 0 {
            return;
        }
        let Some(through) = self.ack_floor() else {
            // Nothing applied yet: sequence 0 has not arrived, so there is
            // nothing honest to acknowledge.
            return;
        };
        trace!(
            through,
            held = self.held.len(),
            pending = self.ack_pending,
            "gửi ack"
        );
        // This is the peer's ack, not ours: it travels outside `self.session`'s
        // send ring (no sequence consumed, no `REQUEUEABLE` bit, no retransmit timer
        // armed) and must **not** touch `self.session`'s send ring. Acknowledging the
        // local ring here would drop the records *we* sent at the point *they*
        // received — silently discarding outbound data the peer never saw — while
        // putting our own ack *into* the send ring would make the peer owe an ack for
        // our ack and keep an idle tunnel pinging forever.
        let bytes = self.encode_unretained_control(&Control::Ack { through });
        self.prebuilt.push(bytes);
        self.ack_pending = 0;
        self.stats.acks_sent = self.stats.acks_sent.saturating_add(1);
    }

    /// Tell the peer which records this side is waiting for, when that says something new.
    ///
    /// The reported range stops at the highest record this side actually holds, and that
    /// bound is the whole safety of the message: naming a sequence beyond it would ask the
    /// peer for records it may never have sent, and a peer free to invent holes could make
    /// this tunnel resend until its ring was empty. The answer is drawn only from records
    /// the ring still holds, so a hole behind the peer's own floor costs nothing.
    ///
    /// A report never replaces the cumulative ack — it travels beside it. An older peer
    /// cannot decode this type at all, and a `Sack` that carried the only copy of the floor
    /// would leave such a peer unable to shrink its ring. Ignored instead, it falls back to
    /// the retransmission timeout, which is the behaviour before this existed.
    ///
    /// Called whenever the receive path moves, and from the tick, so a report held back by
    /// [`SACK_MIN`] is retried rather than lost.
    fn report_holes(&mut self) {
        // The overwhelmingly common case is no loss at all, and the mask scan below costs a
        // window's worth of lookups. This early-out is what keeps that scan off the hot
        // path of a clean tunnel doing 60k records a second.
        if self.held.is_empty() && self.holed_at.is_none() {
            if !self.holes_reported.is_empty() {
                self.holes_reported.clear();
                // Budget reset with the hole set: a hole that appears in an hour gets its own
                // repeats rather than inheriting a counter from the last one.
                self.sack_repeats = 0;
            }
            return;
        }
        let base = self.apply_next;
        // `through` is what this side has applied in order, and a report is only worth
        // sending when there is such a thing: sequence 0 missing means the contiguous point
        // does not exist yet, and naming `through = 0` would hand the peer a floor it never
        // earned. The timeout path covers that case alone.
        let Some(through) = self.ack_floor() else {
            return;
        };
        // The parked sequence counts as a hole even when nothing is held behind it: the
        // record that should have filled it either never arrived or arrived unusable, and
        // in both cases a resend is the only thing that can help.
        let mut last = self.held.keys().next_back().copied();
        if let Some(parked) = self.holed_at {
            last = Some(last.map_or(parked, |l| l.max(parked)));
        }
        let Some(last) = last else {
            self.holes_reported.clear();
            return;
        };
        if base > last {
            return;
        }
        let span = (last - base + 1).min(u64::from(HOLE_SLOTS));
        let mut mask = 0u64;
        let mut fresh = false;
        for k in 0..span {
            let seq = base + k;
            if self.held.contains_key(&seq) {
                continue;
            }
            mask |= 1u64 << k;
            if !self.holes_reported.contains(&seq) {
                fresh = true;
            }
        }
        // A report is state, not an event. Repeating an unchanged one is what keeps a *lost*
        // report from putting the hole back on the timeout path — see [`HOLE_REASK`] — and the
        // count is the bound that stops a hole the peer cannot fill from being asked about
        // forever.
        let now = tokio::time::Instant::now();
        let repeat = !fresh
            && self.sack_repeats < HOLE_REASK_MAX
            && now >= self.sack_repeat
            && !self.holes_reported.is_empty();
        if mask == 0 || (!fresh && !repeat) {
            return;
        }
        if now < self.sack_due {
            trace!(base, ?mask, "đợi nhịp báo lỗ");
            return;
        }
        let msg = Control::Sack {
            through,
            base,
            mask,
        };
        trace!(through, base, ?mask, fresh, "báo lỗ");
        // Sent outside the send ring like `Ack`: hole reports have their own repeat timer
        // (`HOLE_REASK` / `HOLE_REASK_MAX`), so retaining them in the ring would only consume
        // sequences that must be acknowledged in turn and keep re-sending stale masks after
        // the hole is already healed.
        let bytes = self.encode_unretained_control(&msg);
        self.prebuilt.push(bytes);
        self.sack_due = now + SACK_MIN;
        self.sack_repeat = now + HOLE_REASK;
        self.sack_repeats = if fresh {
            0
        } else {
            self.sack_repeats.saturating_add(1)
        };
        self.stats.sacks_sent = self.stats.sacks_sent.saturating_add(1);
        if !fresh {
            self.stats.sack_repeats = self.stats.sack_repeats.saturating_add(1);
        }
        // The answer to the lowest named hole is one round trip from this message,
        // and it is the sample that matters most: taken on a path that just lost
        // something. As with the keepalive, an unanswered report keeps its own clock:
        // the interval has to start at the first ask, not the last re-ask.
        let at = self
            .hole_sample
            .map_or_else(tokio::time::Instant::now, |(_, at)| at);
        let lowest = base + u64::from(mask.trailing_zeros());
        let want = self.hole_sample.map_or(lowest, |(seq, _)| seq.min(lowest));
        self.hole_sample = Some((want, at));
        for k in 0..span {
            if mask & (1u64 << k) != 0 {
                self.holes_reported.insert(base + k);
            }
        }
    }

    /// Resend, this turn, the records the peer named as missing.
    ///
    /// This is the half that turns a loss from `RETRANSMIT_TIMEOUT` into one round trip. The
    /// timeout path walks the backlog from its front in `RETRANSMIT_BATCH` slices, so a hole
    /// behind a hundred unacknowledged records waits on however many passes come before it;
    /// a named hole is answered by direct lookup, in order, and goes out ahead of new work.
    ///
    /// Records the ring no longer holds are dropped from the request rather than treated as
    /// an error: a peer whose view of the floor is one record behind will name something
    /// already acknowledged, and tearing down the tunnel over that is worse than letting its
    /// timeout finish the job.
    fn replay_holes(&mut self, sack: Sack) {
        let seqs: Vec<u64> = sack.holes().collect();
        if seqs.is_empty() {
            return;
        }
        let batch = self.session.replay(&seqs);
        if batch.is_empty() {
            trace!(n = seqs.len(), "báo lỗ chỉ xin record đã được ack");
            return;
        }
        debug!(
            n = batch.len(),
            asked = seqs.len(),
            first = seqs[0],
            "truyền lại ngay theo báo lỗ"
        );
        for bytes in batch {
            self.prebuilt.push(bytes);
            self.stats.fast_retransmits = self.stats.fast_retransmits.saturating_add(1);
        }
    }

    /// Write everything that is ready: prebuilt records first, then mux frames.
    async fn flush(&mut self) -> Result<(), SendError> {
        // The session's retransmit ring is the real bound on in-flight data, and
        // `issue` past it is a hard error. Pacing here is what turns "the tunnel
        // failed with Overrun" into "the loop waits for the next ack": the frames
        // stay queued in the core and are retried on the turn after.
        //
        // `prebuilt` is written first and unconditionally: those records were
        // already issued into the ring by `send_ack_if_pending`, so they are
        // *already* accounted for in `send_capacity()`. Counting them a second
        // time would hold back the very ack that frees the ring.
        for bytes in std::mem::take(&mut self.prebuilt) {
            self.write_one(bytes).await?;
        }
        // One slot always stays free for the tunnel's own `Ack`. Without this
        // reserve, two peers that both filled their rings would each be waiting
        // for the other's ack while being unable to send one — a deadlock that
        // only shows up under load, which is exactly when it is worst.
        let take = self.session.send_capacity().saturating_sub(ACK_RESERVE);
        for (frame_bytes, is_control) in self.core.take_records_limited(take) {
            // Mux frames always travel as `Kind::Data`: `Kind::Control` is the
            // session layer's own message space (`Ack`, `Resume`), and a mux
            // frame sent there would be parsed as a control message and dropped.
            let _ = is_control;
            let out = self
                .session
                .issue(Kind::Data, &frame_bytes)
                .map_err(|e| SendError::Session(e.to_string()))?;
            self.note_issued();
            self.stats.records_out = self.stats.records_out.saturating_add(1);
            self.stats.frames_out = self.stats.frames_out.saturating_add(1);
            self.write_one(out.bytes).await?;
        }
        Ok(())
    }

    async fn write_one(&mut self, bytes: Vec<u8>) -> Result<(), SendError> {
        let len = bytes.len();
        match tokio::time::timeout(SEND_TIMEOUT, self.link.send(bytes::Bytes::from(bytes))).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(LinkError::TooLarge { len, max })) => {
                // The path MTU shrank under us. The frame that was too large is
                // already lost on the datagram carrier, so the honest response is
                // to report it: `flush` turns this into a send error, and the
                // stream that produced it is reset rather than left truncated.
                self.stats.send_errors = self.stats.send_errors.saturating_add(1);
                debug!(len, max, "record vượt MTU hiện tại");
                Err(SendError::TooLarge { len, max })
            }
            Ok(Err(e)) => Err(SendError::Link(e.to_string())),
            Err(_) => Err(SendError::Link(format!("hết thời gian gửi {len} byte"))),
        }
    }
}

/// Run the pump for one SOCKS5 connection and translate its error.
///
/// A free function in the engine rather than here, so the client and the server
/// relay with the same code: two relay implementations is two places for a
/// half-close bug to live.
pub async fn pump_owned(
    socket: tokio::net::TcpStream,
    reader: crate::handle::StreamReader,
    writer: crate::handle::StreamWriter,
) -> Result<mirage_relay::Copied, mirage_relay::RelayError> {
    mirage_relay::pump(socket, reader, writer).await
}

/// Split a mux `Open` payload into the target and port it names, rejecting what cannot be dialled.
fn decode_target(payload: &[u8]) -> Result<(mirage_socks5::Target, u16), (u8, String)> {
    use mirage_socks5::Reply;
    let (target, port) = Target::decode(payload)
        .map_err(|e| (Reply::GeneralFailure.as_u8(), format!("đích hỏng: {e}")))?;
    if port == 0 {
        return Err((Reply::GeneralFailure.as_u8(), "cổng đích bằng 0".into()));
    }
    Ok((target, port))
}

/// Where a target resolves to, in the order a dialer should try them.
///
/// A literal IP needs no resolver; skipping DNS also keeps a hostile peer from making the daemon
/// do a lookup for every stream it opens.
async fn resolve_target(
    target: &mirage_socks5::Target,
    port: u16,
) -> Result<Vec<std::net::SocketAddr>, (u8, String)> {
    use mirage_socks5::Reply;
    match target {
        Target::Ip(ip) => Ok(vec![std::net::SocketAddr::new(*ip, port)]),
        Target::Domain(name) => tokio::net::lookup_host((name.as_str(), port))
            .await
            .map(|i| i.collect())
            .map_err(|e| (Reply::HostUnreachable.as_u8(), format!("DNS {name}: {e}"))),
    }
}

/// The addresses an open may be dialled to, after policy and resolution.
///
/// Three ordering decisions, each of which closes something:
///
/// * An IP literal is checked **before** resolution, so a refused literal costs the
///   node no work at all. (A domain cannot be pre-judged — see the module docs: the
///   name is the least honest part of the request.)
/// * **Every** resolved address is checked, and one refused record refuses the whole
///   open. Checking only the first would make the policy a function of the resolver's
///   answer order, which is a thing a domain's owner controls.
/// * The returned addresses are the ones the dialer connects to, with no second
///   lookup in between. A name that answered differently two milliseconds later would
///   otherwise be connected *after* the check, which is the rebinding attack in its
///   ordinary form.
async fn allowed_targets(
    target: &mirage_socks5::Target,
    port: u16,
    policy: crate::policy::RelayPolicy,
) -> Result<Vec<std::net::SocketAddr>, (u8, String)> {
    use mirage_socks5::Reply;
    if let Err(denied) = policy.check_target(target, port) {
        return Err((
            Reply::NotAllowed.as_u8(),
            format!("node không relay tới {denied}"),
        ));
    }
    let addrs = resolve_target(target, port).await?;
    for addr in &addrs {
        if let Err(denied) = policy.check_addr(*addr) {
            return Err((
                Reply::NotAllowed.as_u8(),
                format!("node không relay tới {addr} ({denied})"),
            ));
        }
    }
    Ok(addrs)
}

/// Dial the target encoded in a mux `Open` payload.
///
/// The encoding is the SOCKS5 request form (ATYP + address + port), so this is a
/// decode and a `TcpStream::connect` — no private translation that could drift
/// from the client's encoder.
async fn connect_target(
    payload: &[u8],
    policy: crate::policy::RelayPolicy,
) -> Result<tokio::net::TcpStream, (u8, String)> {
    use mirage_socks5::Reply;

    let (target, port) = decode_target(payload)?;
    let addrs = allowed_targets(&target, port, policy).await?;
    let mut last: Option<String> = None;
    for addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                // Nagle would hold a small request for a round trip; a proxy
                // forwards latency, it does not batch.
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Ok(Err(e)) => last = Some(format!("{addr}: {e}")),
            // The deadline is per address, not for the whole list: one black
            // hole must not consume the budget for the rest.
            Err(_) => last = Some(format!("{addr}: hết thời gian")),
        }
    }
    Err((
        Reply::HostUnreachable.as_u8(),
        last.unwrap_or_else(|| "không có địa chỉ nào".into()),
    ))
}

/// Bind a UDP socket and point it at the target of an `OpenUdp` payload.
///
/// `connect` rather than a bare bind, for two reasons that are not stylistic. A relay that accepts
/// replies from anyone is an amplification tool — spoof the request, and somebody else's large
/// answer comes back through us — and it lets one origin's reply be delivered into an association
/// that never asked for it. A connected socket receives only from the peer it was aimed at.
///
/// There is nothing to wait for here: UDP has no handshake, so "the target took it" cannot be
/// learned before the first datagram. Returning the socket *is* the verdict, and an origin that
/// turns out to be silent shows up as the association going [`crate::udp::UDP_IDLE`] later, which
/// is the honest shape of a datagram relay.
async fn connect_udp_target(
    payload: &[u8],
    policy: crate::policy::RelayPolicy,
) -> Result<tokio::net::UdpSocket, (u8, String)> {
    use mirage_socks5::Reply;

    let (target, port) = decode_target(payload)?;
    let addrs = allowed_targets(&target, port, policy).await?;
    let mut last: Option<String> = None;
    for addr in addrs {
        // The family of the address decides the socket: aiming a v4 socket at a v6-only origin
        // cannot work, and a dual-stack host will have a v4 address first half the time.
        let bind = if addr.is_ipv6() {
            std::net::SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0)
        } else {
            std::net::SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0)
        };
        let socket = match tokio::net::UdpSocket::bind(bind).await {
            Ok(s) => s,
            Err(e) => {
                last = Some(format!("bind {bind}: {e}"));
                continue;
            }
        };
        match socket.connect(addr).await {
            Ok(()) => return Ok(socket),
            Err(e) => last = Some(format!("{addr}: {e}")),
        }
    }
    Err((
        Reply::HostUnreachable.as_u8(),
        last.unwrap_or_else(|| "không có địa chỉ nào".into()),
    ))
}

/// Spawn the relay for one accepted stream.
///
/// Free function because it must run on the runtime, not inside the loop: the
/// pump's lifetime is the connection's, and awaiting it here would make one slow
/// socket stop every other stream.
pub fn pump_socket(socket: tokio::net::TcpStream, handle: StreamHandle, id: mirage_mux::StreamId) {
    tokio::spawn(async move {
        // The split is real: the reader owns the inbound channel, the writer
        // owns the credit. Handing one `&mut` to both directions would serialise
        // them into the deadlock shape this whole design avoids.
        let (reader, writer) = handle.split();
        match mirage_relay::pump(socket, reader, writer).await {
            Ok(copied) => debug!(
                stream = id.raw(),
                to_tunnel = copied.to_tunnel,
                to_socket = copied.to_socket,
                "luồng xong"
            ),
            Err(e) => debug!(stream = id.raw(), error = %e, "luồng hỏng"),
        }
    });
}

/// What the owner of a tunnel needs to know about its carrier, without asking the loop.
///
/// The loop is a single task that owns the carrier, so "this path is gone and I am waiting for a
/// replacement" was previously visible only as a `StopReason` — which is to say, after the tunnel
/// had already ended. That ordering is what makes an in-place failover impossible: handing a new
/// carrier to a loop that has exited does nothing, while the same call made *while* the loop waits
/// keeps every stream alive.
///
/// The cell exists to invert that ordering. The loop marks it at the same moment it decides to park
/// on a dead carrier, and a supervisor reading it has a whole retransmit window to open a standby.
/// It is deliberately one bit rather than a status enum: the only decision a caller can act on is
/// "dial something else", and a richer state would be a second, drift-prone copy of
/// `Connection::carrier_dead`.
#[derive(Debug, Default)]
pub struct CarrierHealth {
    needs: std::sync::atomic::AtomicBool,
    /// How many times the loop has parked. Incremented on each `false → true` transition.
    ///
    /// The bit alone cannot distinguish "still waiting on the death I just failed to rescue" from
    /// "a new carrier died a moment later". A supervisor that only watched the bit would treat the
    /// second as the first and sit out a grace it should have spent dialling, so it reads this to
    /// see whether the death it handled is still the current one.
    deaths: std::sync::atomic::AtomicU64,
    /// Wakes a supervisor parked in [`wait_for_carrier`](Self::wait_for_carrier).
    ///
    /// `notify_waiters` does not store a permit, so a caller that races a mark registers its waiter
    /// first — see the `enable()` call there.
    changed: tokio::sync::Notify,
}

impl CarrierHealth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the loop currently has a carrier it cannot send on.
    pub fn needs_carrier(&self) -> bool {
        self.needs.load(std::sync::atomic::Ordering::Acquire)
    }

    /// How many deaths the loop has parked on. See the field's own note.
    pub fn deaths(&self) -> u64 {
        self.deaths.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Resolve an in-flight carrier replacement attempt without a swap.
    ///
    /// The loop's giving-up paths run here: after a failed handshake, or after waiting long enough
    /// that whoever was going to dial clearly is not. Leaving the bit set would have a supervisor
    /// dial a second standby for a tunnel that has already decided to die.
    pub(crate) fn settle(&self) {
        self.set(false);
    }

    pub(crate) fn park(&self) {
        self.set(true);
    }

    fn set(&self, value: bool) {
        let previous = self.needs.swap(value, std::sync::atomic::Ordering::AcqRel);
        if previous == value {
            return;
        }
        if value {
            // Only on the way up: this counts deaths, not every call to `park`. A loop that
            // re-parks while already parked has not died twice.
            self.deaths
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.changed.notify_waiters();
    }

    /// Resolve once the loop is waiting for a carrier.
    ///
    /// Returns immediately if it already is. This never resolves for a tunnel that does not park —
    /// a loop without an attach key, or one that has already exited — so a caller must watch the
    /// loop's own lifetime alongside it.
    pub async fn wait_for_carrier(&self) {
        loop {
            // Registered before the flag is read, and `enable()` does that without polling: an
            // ordinary `notified().await` after the check would let a mark land in between and be
            // lost, and the lost mark is the whole black hole this exists to avoid.
            let mut waiter = std::pin::pin!(self.changed.notified());
            waiter.as_mut().enable();
            if self.needs_carrier() {
                return;
            }
            waiter.await;
        }
    }
}

/// Why the loop stopped.
#[derive(Debug, Clone)]
pub enum StopReason {
    /// The carrier ended with nothing left to resume it.
    CarrierClosed,
    /// The owner released the tunnel. Deliberate, so not a failure to report.
    ///
    /// Separate from `CarrierClosed` because "the network went away" and "the caller
    /// asked us to stop" are the same shutdown path but not the same story, and the
    /// daemon decides what to tell the user from this value.
    Shutdown,
    SendFailed(SendError),
    /// The apply point stayed parked on one sequence longer than [`HOLE_TIMEOUT`].
    ///
    /// Distinct from `SendFailed` on purpose: nothing this side sent failed, and no
    /// carrier error was seen. What failed is the stream of records from the peer —
    /// a payload that will never parse, or two builds that disagree about it — and
    /// naming it separately is what lets the daemon report the honest cause instead
    /// of a generic disconnect.
    Stalled {
        /// The sequence the apply point was parked on.
        at: u64,
    },
    /// Nothing arrived from the peer for [`KEEPALIVE_SILENCE`] while keepalives were
    /// going out and every write succeeded.
    ///
    /// The failure no other check can see: a stateful middlebox that dropped its
    /// mapping does not close either socket and does not refuse writes. From inside
    /// the loop the carrier is perfectly healthy — `send` returns `Ok`, no record
    /// errors, no hole exists because nothing arrived to be out of order — and the
    /// tunnel is simply black. Without this the daemon's health probe is the only
    /// thing that notices, and it reports a generic disconnect.
    Silent {
        /// Seconds the peer went without answering anything, at the moment the loop
        /// gave up on it.
        for_secs: u64,
    },
    /// A node key was owed and the session did not pay it, either by proof or by
    /// asking for a stream.
    ///
    /// Only the verifying side can report it, and only its owner ever reads it: the
    /// peer sees a carrier that stops, not this name. That asymmetry is the design —
    /// the loop writes nothing on this path, so a probe cannot tell a keyed node from
    /// a node that wants no key and simply has no route.
    Unauthorized,
}

#[derive(Debug, Clone)]
pub enum SendError {
    Link(String),
    Session(String),
    /// The path cannot carry a record this large. Distinct from `Link` because
    /// the recovery is different: the loop shrinks its chunk budget and retries
    /// on the next turn, where a dead link ends the connection.
    TooLarge {
        len: usize,
        max: usize,
    },
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Link(s) => write!(f, "carrier: {s}"),
            SendError::Session(s) => write!(f, "session: {s}"),
            SendError::TooLarge { len, max } => {
                write!(f, "record {len} byte vượt MTU {max}")
            }
        }
    }
}

impl std::error::Error for SendError {}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
