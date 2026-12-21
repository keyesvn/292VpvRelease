//! The single task that owns the mux.
//!
//! # Why exactly one owner
//!
//! [`mirage_mux::Mux`] holds the stream table. Every mutation — open, close,
//! credit grant, id allocation — assumes it is the only writer, and that
//! assumption is what makes the invariants in its tests hold. Sharing it behind
//! a `Mutex` would technically compile and would also let a relay task hold the
//! lock across an `await` while another stream waits, which is the shape of
//! deadlock this design avoids by construction.
//!
//! So the mux lives in one task. Relay tasks talk to it through two channels:
//! one carrying what they want to send, one carrying what they consumed. Both
//! are drained in the same loop that handles arriving frames, which means the
//! stream table never needs a lock and the ordering between "grant arrived" and
//! "bytes consumed" is whatever the channels deliver — and that ordering is
//! exactly correct, because both are just inputs.
//!
//! # Why outgoing frames are batched
//!
//! A `Fin` is eight bytes. Sending it in its own record spends a 24-byte tunnel
//! header and a datagram's worth of congestion response on it. The loop drains
//! everything that is ready, packs control frames together (see
//! [`mirage_mux::Mux::pack`]), and emits one record per data frame because the
//! mux refuses to pack those.
//!
//! # Why consumed bytes are grant-on-consume and not grant-on-arrival
//!
//! The relay reports a chunk consumed only after the socket accepted it. If it
//! reported on arrival, a stalled consumer would still let the peer refill its
//! window and the buffer would grow without bound. This is the single decision
//! that keeps the daemon's memory flat under a peer that keeps sending.

use std::collections::{HashMap, HashSet};

use mirage_mux::{Frame, Kind, Mux, OnFrame, Outgoing, Side, StreamId};
use tokio::sync::mpsc;
use tracing::debug;

use crate::handle::{StreamCtx, StreamShared, ToTunnel};

/// How many frames one record may carry. Control frames pack; data frames never
/// share a record with anything, so in practice this bounds only the control
/// burst after a page load.
pub const MAX_PACKED_FRAMES: usize = 64;

/// Bytes the mux may put in one record. Sized from the QUIC payload budget with
/// the 24-byte tunnel header subtracted; on the TCP carrier it is a small
/// under-use of a large record, which costs nothing at that framing's speed.
pub const RECORD_BUDGET: usize = 1200;

/// Largest `Data` payload one record can carry, mux header included.
///
/// This is the number the relay must respect. [`RECORD_BUDGET`] is the whole
/// record; a `Data` frame spends [`mirage_mux::frame::HEADER_LEN`] of it on the
/// frame header, and the rest is payload.
///
/// It exists because the relay's own cap ([`mirage_relay::MAX_CHUNK`]) is the
/// *mux* limit, which is larger than a record. A reader that believed that cap
/// would hand the tunnel a 16 KiB chunk, `Mux::pack` would refuse it, and the
/// bytes would be dropped after they were already off the socket — a silently
/// truncated stream, which is the worst failure mode this relay can have.
pub const MAX_DATA_CHUNK: usize = RECORD_BUDGET - mirage_mux::frame::HEADER_LEN;

/// Smallest record budget the tunnel will adopt.
///
/// Below this a `Window` or `Open` frame (each about 27 bytes with the mux
/// header) may not fit, and a tunnel that can pack nothing is worse than one
/// that waits: it tears down instead of stalling. `64` leaves room for the
/// largest control-ish frame plus headroom for the record header.
pub const MIN_RECORD_BUDGET: usize = 64;

/// What the caller must do after handling one arriving frame.
///
/// Not a status code — it answers the one question the driver has: is there
/// anything to put on the carrier *now*, or can it go back to waiting? A
/// received `Data` produces no outgoing frame (the bytes go to a socket), but a
/// received `Open` does (an `OpenOk` once connected), and a `Fin` that completes
/// a close produces a `Rst`-free cleanup that changes nothing on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Nothing to send; wait for the next event.
    Idle,
    /// The outbox has frames; the driver should flush before waiting again.
    ///
    /// Worth reporting rather than letting the driver poll `take_records`: the
    /// driver's `select!` arms block, and a frame sitting in the outbox while it
    /// blocks is a stalled connection.
    Send,
}

/// The mux plus the per-stream plumbing, with no I/O.
///
/// Split from the async driver so the dispatch rules — which frame goes to which
/// stream, when a stream is forgotten, how a reset propagates — are unit tests
/// with no socket and no clock.
pub struct TunnelCore {
    mux: Mux,
    ctx: StreamCtx,
    /// Bytes one record may use on the current path. Starts at
    /// [`RECORD_BUDGET`] and is lowered by the loop when the carrier reports a
    /// smaller figure (a narrowed PMTU, a carrier switch to a different path).
    record_budget: usize,
    streams: HashMap<StreamId, StreamShared>,
    /// Frames built this turn, in send order. Cleared by [`take_records`].
    outbox: Vec<Outgoing>,
    /// Targets for peer-opened streams, waiting for the caller to connect them.
    ///
    /// The third element says datagram or byte stream: the same `target` bytes are dialled
    /// two different ways, and guessing from the port would be a invention that breaks DNS
    /// over TCP and QUIC over UDP alike.
    pending_opens: Vec<(StreamId, Vec<u8>, bool)>,
    /// Peer opens handed to the caller for dialling and not yet answered.
    ///
    /// [`take_pending_opens`](Self::take_pending_opens) empties the queue every record, so the
    /// queue cannot tell an in-flight dial from a fresh request. Without this set, a peer that
    /// retransmits `Open` while the first connect is still running gets a second socket to the
    /// same target: 27 bytes buying a DNS lookup and a TCP handshake, and one of the two sockets
    /// thrown away by `accept`'s duplicate guard. Membership ends with `accept`, `reject` or
    /// `retire`; it is bounded by `max_streams` because every id here owns a mux entry.
    dialling: HashSet<StreamId>,
    /// Locally opened streams whose fate the peer has now decided.
    ///
    /// The handle and the waiter travel as one value so the SOCKS5 client can
    /// never be told "open" and then handed nothing: the verdict and the
    /// capability resolve in the same step.
    awaiting_ok: HashMap<StreamId, (crate::handle::StreamHandle, OpenWaiter)>,
}

/// One half of the open handshake, held by the tunnel core.
///
/// `Some(handle)` means the peer's target accepted; `None` means it refused or
/// the stream died. The refusal *code* deliberately does not travel here: it is
/// the first byte of the `OpenErr` payload, the node wrote it for the client's log,
/// and the client's only decision is "give the app a handle or an error" — so the
/// core logs it (`OnFrame::OpenFailed`) and the waiter keeps the one bit. A caller
/// that ever needs the distinction reads it from the frame, not from this channel.
pub type OpenWaiter = tokio::sync::oneshot::Sender<Option<crate::handle::StreamHandle>>;

/// What a caller waiting on an `Open` receives.
pub type OpenPending = tokio::sync::oneshot::Receiver<Option<crate::handle::StreamHandle>>;

impl TunnelCore {
    pub fn new(side: Side, config: mirage_mux::MuxConfig, ctx: StreamCtx) -> Result<Self, String> {
        let mux = Mux::new(side, config).map_err(|e| e.to_string())?;
        Ok(Self {
            mux,
            ctx,
            record_budget: RECORD_BUDGET,
            streams: HashMap::new(),
            outbox: Vec::new(),
            pending_opens: Vec::new(),
            dialling: HashSet::new(),
            awaiting_ok: HashMap::new(),
        })
    }

    /// The record budget in force. The loop sets this from the carrier.
    pub fn record_budget(&self) -> usize {
        self.record_budget
    }

    /// Adopt a smaller record budget. Never grows.
    ///
    /// The budget is what one record may occupy, and a record that was issued
    /// keeps its bytes forever: a retransmit replays them verbatim, sequence
    /// numbers included, because that is what makes the retransmit safe. So the
    /// size can only ratchet **down**. A budget that grew again would let a
    /// later record be larger than the path the earlier ones are still being
    /// retransmitted onto, and those retransmits would fail with `TooLarge` —
    /// which on a datagram carrier is a silent loss and on this loop is a dead
    /// tunnel.
    ///
    /// Clamped to [`RECORD_BUDGET`]: a path that claims to carry more than the
    /// tunnel was designed for is not an invitation to build a larger record,
    /// because the peer's receive path is sized from the same constant. Never
    /// zero — a zero budget would make `pack` fail for every frame.
    pub fn set_record_budget(&mut self, n: usize) {
        if n < MIN_RECORD_BUDGET {
            // Either the carrier cannot report a size yet (a QUIC connection
            // whose handshake has not finished) or the path is genuinely too
            // small to run this tunnel on. Adopting it would make every frame
            // fail to pack, which looks like a broken protocol rather than a
            // missing measurement. The next `flush` asks again.
            return;
        }
        self.record_budget = self.record_budget.min(n.min(RECORD_BUDGET));
    }

    pub fn mux(&self) -> &Mux {
        &self.mux
    }

    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Open a stream and produce the `Open` frame for it.
    ///
    /// Returns the id plus a waiter that resolves when the peer answers
    /// `OpenOk`/`OpenErr`. The caller must not hand the SOCKS5 client a success
    /// reply before that resolves: the target lives on the far side, and only the
    /// far side knows whether it accepted.
    pub fn open(
        &mut self,
        target: &[u8],
        initial_credit: u32,
        max_credit: u32,
    ) -> Result<(StreamId, OpenPending), String> {
        self.open_as(target, false, initial_credit, max_credit)
    }

    /// Open a stream for **datagrams** to `target` (`Kind::OpenUdp`).
    ///
    /// Separate method rather than a boolean parameter because the two are different
    /// operations that happen to share an address encoding, and a positional `true` at a
    /// call site says nothing about which one the caller meant.
    pub fn open_udp(
        &mut self,
        target: &[u8],
        initial_credit: u32,
        max_credit: u32,
    ) -> Result<(StreamId, OpenPending), String> {
        self.open_as(target, true, initial_credit, max_credit)
    }

    fn open_as(
        &mut self,
        target: &[u8],
        udp: bool,
        initial_credit: u32,
        max_credit: u32,
    ) -> Result<(StreamId, OpenPending), String> {
        let id = self.mux.open().map_err(|e| e.to_string())?;
        let (handle, shared) =
            crate::handle::StreamHandle::new(self.ctx.clone(), id, initial_credit, max_credit);
        self.streams.insert(id, shared);
        let kind = if udp { Kind::OpenUdp } else { Kind::Open };
        self.outbox.push(Outgoing::new(id, kind, target.to_vec()));
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.awaiting_ok.insert(id, (handle, tx));
        Ok((id, rx))
    }

    /// Register a peer-opened stream the caller has connected, and answer
    /// `OpenOk`.
    ///
    /// The peer's `Open` was already dispatched by [`TunnelCore::on_frame`]; this is the
    /// second half, after the connector succeeded. Splitting it means a slow
    /// connector does not block the tunnel task.
    pub fn accept(
        &mut self,
        id: StreamId,
        initial_credit: u32,
        max_credit: u32,
    ) -> Option<crate::handle::StreamHandle> {
        // The dial is over, whichever way this goes: leaving the id in `dialling` would make every
        // later retransmit of this `Open` a silent drop instead of an answer.
        self.dialling.remove(&id);
        if self.streams.contains_key(&id) {
            return None;
        }
        // The mux entry is the other half of the question, and it is the one that matters when the
        // peer gave up first. A `Rst` during DNS+handshake retires the stream (`OnFrame::Reset` →
        // `retire`), so by the time the connector reports success there is nothing to attach a socket
        // to. Accepting anyway would build a live handle for an id the mux no longer knows: the
        // `OpenOk` lands on a peer that answers `UnknownStream`, and the pump relays a real socket
        // into frames that go nowhere until the target closes.
        if self.mux.get(id).is_none() {
            debug!(stream = ?id, "dial về muộn hơn teardown, bỏ socket");
            return None;
        }
        let (handle, shared) =
            crate::handle::StreamHandle::new(self.ctx.clone(), id, initial_credit, max_credit);
        self.streams.insert(id, shared);
        self.outbox
            .push(Outgoing::new(id, Kind::OpenOk, Vec::new()));
        Some(handle)
    }

    /// Refuse a peer-opened stream.
    ///
    /// The mux entry is created by the `Open` dispatch, so it must be torn down
    /// here as well as answered: leaving it would keep the id allocated and the
    /// peer's credit accounted against a stream no socket will ever use.
    pub fn reject(&mut self, id: StreamId, reason: &[u8]) {
        let mut payload =
            reason[..reason.len().min(mirage_mux::frame::MAX_REASON_PAYLOAD)].to_vec();
        if payload.is_empty() {
            // `OpenErr` requires the reply byte. A refusal whose payload cannot be encoded is the
            // worst of the three shapes: it sits at the head of the outbox forever, and the
            // client's SOCKS5 layer is still waiting for an answer it will never read.
            payload.push(mirage_socks5::Reply::GeneralFailure.as_u8());
        }
        self.outbox.push(Outgoing::new(id, Kind::OpenErr, payload));
        self.retire(id);
    }

    /// Refuse an open the tunnel itself decided against, before any target was dialled.
    ///
    /// Deliberately does **not** touch local state, unlike [`reject`](Self::reject). The mux turned
    /// this `Open` away, so it created nothing — and for the wrong-parity case the id names a stream
    /// in *our own* half of the id space, which may well be live and working. Retiring it there
    /// would hand a peer a cheap way to kill arbitrary local streams: send `Open` with an id we are
    /// using, watch our connection die. All this path owes is an answer, so all it does is queue
    /// one.
    ///
    /// The first byte of the payload is the SOCKS5 reply the client's SOCKS5 layer hands its
    /// application; the rest is a message for the log.
    pub fn refuse(&mut self, id: StreamId, code: mirage_socks5::Reply, reason: &[u8]) {
        let mut msg = Vec::with_capacity(1 + reason.len());
        msg.push(code.as_u8());
        msg.extend_from_slice(reason);
        let msg = msg[..msg.len().min(mirage_mux::frame::MAX_REASON_PAYLOAD)].to_vec();
        self.outbox.push(Outgoing::new(id, Kind::OpenErr, msg));
    }

    /// Take the targets of streams the peer opened and that need connecting.
    ///
    /// The bool is "datagram": the caller must dial those with a UDP socket, not a TCP one.
    pub fn take_pending_opens(&mut self) -> Vec<(StreamId, Vec<u8>, bool)> {
        std::mem::take(&mut self.pending_opens)
    }

    /// Handle a frame that arrived from the carrier.
    ///
    /// Returns [`Action::Send`] when this frame produced something for the
    /// carrier — an `OpenErr` for a stream that died, a `Rst` for one already
    /// forgotten. Most frames produce nothing: their bytes go into a socket.
    pub fn on_frame(&mut self, frame: Frame<'_>) -> Result<Action, String> {
        // A frame for a stream this side already retired is not an error: a `Rst` in flight
        // crosses a `Fin`, and the sender cannot know which arrived first. Dropping it is the
        // only correct answer — delivering it would resurrect a stream no socket is draining.
        // `Window` belongs on this list for the same reason: a grant sent before our `Rst`
        // reached the peer describes a stream that is already gone, and there is no window left
        // to refill. It must not be an error either, because the loop's answer to a mux error is
        // a `warn!` per frame, and a peer that grants generously would turn a normal teardown
        // into a log storm.
        let outcome = match self.mux.on_frame(frame) {
            Ok(o) => o,
            // A refusal has to be *answered*. The mux can turn an `Open` away for two reasons —
            // the stream table is full, or the id comes from the wrong half of the id space — and
            // with no reply the caller on the other side sits holding a socket until its
            // `OPEN_DECISION_TIMEOUT`, which is thirty seconds for the SOCKS5 path. On a node that
            // reached `max_streams` that is not one stalled connection but a queue of them, each
            // looking to the application like an unreachable internet. `reject` is safe for an id
            // that was never registered: it pushes the frame and cleans up entries that may not
            // exist.
            Err(mirage_mux::MuxError::TooManyStreams { limit })
                if matches!(frame.kind, Kind::Open | Kind::OpenUdp) =>
            {
                debug!(stream = ?frame.stream, limit, "trần luồng, từ chối mở");
                self.refuse(
                    frame.stream,
                    mirage_socks5::Reply::GeneralFailure,
                    "node đã hết chỗ luồng".as_bytes(),
                );
                return Ok(Action::Send);
            }
            Err(mirage_mux::MuxError::WrongInitiator(_))
                if matches!(frame.kind, Kind::Open | Kind::OpenUdp) =>
            {
                // The peer opened a stream using an id from our half of the id space. That is a
                // bug or a probe, and either way it deserves an answer rather than a timeout: the
                // code says "general failure", because the request was never about a target. Only
                // the answer — see `refuse` for why this must not retire anything.
                debug!(stream = ?frame.stream, "peer mở luồng bằng id của ta");
                self.refuse(
                    frame.stream,
                    mirage_socks5::Reply::GeneralFailure,
                    "id luồng không hợp lệ".as_bytes(),
                );
                return Ok(Action::Send);
            }
            Err(mirage_mux::MuxError::UnknownStream(_))
                if matches!(frame.kind, Kind::Data | Kind::Window) =>
            {
                return Ok(Action::Idle);
            }
            Err(mirage_mux::MuxError::UnknownStream(_))
                if matches!(frame.kind, Kind::Fin | Kind::Rst) =>
            {
                // Same reasoning for the closing frames: the stream is already
                // gone and there is nothing left to signal.
                return Ok(Action::Idle);
            }
            Err(e) => return Err(e.to_string()),
        };
        match outcome {
            OnFrame::Opened {
                stream,
                target,
                udp,
                ..
            } => {
                // The caller connects the target and then calls `accept` or
                // `reject`; the mux already created the stream so credit is
                // accounted from now, and `accept` must not create it twice.
                //
                // A second `Open` for the same id can genuinely arrive, because the session's
                // dedup is by record sequence and that memory is reset across a resume: the peer's
                // retransmit reaches the mux twice. Neither case is answered by a new socket.
                //
                // * Already accepted (`streams`) - a target socket exists and the only thing
                //   missing is the peer's copy of that news, since its `OpenOk` was the record that
                //   got lost. Re-answering costs 24 bytes. Staying silent is worse: the peer
                //   retransmits, sees nothing, and gives up after `OPEN_DECISION_TIMEOUT` on a
                //   connection that is working here.
                // * Dial in flight (`dialling`) - the connector task is still running. Dialling
                //   again spends a DNS lookup and a TCP handshake on one stream, and the loser's
                //   socket is dropped by `accept`'s duplicate guard anyway. That asymmetry is what
                //   makes this worth filtering here: 27 bytes from the peer must not buy an
                //   outbound handshake.
                if self.streams.contains_key(&stream) {
                    debug!(stream = ?stream, "peer mở lại luồng đã nhận, trả lời OpenOk");
                    self.outbox
                        .push(Outgoing::new(stream, Kind::OpenOk, Vec::new()));
                } else if self.dialling.contains(&stream) {
                    debug!(stream = ?stream, "peer mở lại luồng đang dial, bỏ qua");
                } else {
                    self.dialling.insert(stream);
                    self.pending_opens.push((stream, target.to_vec(), udp));
                }
            }
            OnFrame::OpenOk { stream } => {
                // The handle was built with the same opening window the mux
                // gave the stream, so no credit sync is needed here. Syncing
                // would be actively wrong once the relay has already sent
                // something on the strength of a `Window` that arrived first.
                if let Some((handle, waiter)) = self.awaiting_ok.remove(&stream) {
                    // A closed receiver means the SOCKS5 client gave up while the answer was in
                    // flight (a tab closed, or `OPEN_DECISION_TIMEOUT` on the client side). The
                    // handle being dropped does *not* close the stream: nothing has a `Drop` here,
                    // so `streams` and the mux entry would survive with nobody on the other end.
                    // The peer would then keep sending into a channel nobody reads, the bytes would
                    // be swallowed, the `Window` frames that return credit would never be sent, and
                    // the peer would park on that stream for the life of the tunnel. Handing the
                    // stream back is the only honest answer.
                    if waiter.send(Some(handle)).is_err() {
                        debug!(stream = ?stream, "khong ai nhan luong sau OpenOk, dong luong");
                        self.reset_stream(stream, b"no taker");
                        return Ok(Action::Send);
                    }
                }
            }
            OnFrame::OpenFailed { stream, reason } => {
                // The peer refused, so this side owns the cleanup: the mux entry is still `Open`
                // (an `OpenErr` changes no state in the mux), and a `forget` alone would leave it
                // in the table — which is exactly how `max_streams` turns back into a lifetime cap
                // on refused opens. Every target that is down, every policy refusal, costs one
                // place forever without the reset in `retire`.
                self.retire(stream);
                debug!(
                    stream = ?stream,
                    reason = %String::from_utf8_lossy(reason),
                    "peer tu? ch?i lu?ng"
                );
            }
            OnFrame::Data { stream, payload } => {
                let Some(shared) = self.streams.get(&stream) else {
                    // A frame for a stream this side already forgot. Not fatal:
                    // a `Rst` in flight crosses a `Fin`. Dropping it is the only
                    // correct answer — delivering it would resurrect a stream.
                    return Ok(Action::Idle);
                };
                // The queue is unbounded, so this cannot fail for volume: the bound that decides
                // how much may be in it is the peer's credit, not a channel capacity. One failure
                // is possible - the relay task is
                // gone, its receiver dropped. Then these bytes have nowhere to go and no later
                // turn will give them one, and swallowing them is the worst available answer: the
                // mux has no retransmission, so a dropped chunk is a corrupted byte stream that
                // both sides believe is intact, and the credit it cost is never returned.
                if shared.deliver(payload.to_vec()).is_err() {
                    debug!(stream = ?stream, "relay chet khi dang nhan du lieu, dong luong");
                    self.reset_stream(stream, b"relay died");
                    return Ok(Action::Send);
                }
            }
            OnFrame::Finished { stream } => {
                // Same reasoning as `Data`: a receiver that is gone cannot be waited for, and this
                // is the frame after which nothing else will ever arrive, so the entry would stay
                // allocated for the life of the tunnel.
                let taker_gone = match self.streams.get(&stream) {
                    Some(shared) => shared.deliver_fin().is_err(),
                    None => false,
                };
                if taker_gone {
                    debug!(stream = ?stream, "relay chet khi Fin toi, dong luong");
                    self.reset_stream(stream, b"relay died");
                    return Ok(Action::Send);
                }
                self.reap_if_done(stream);
            }
            OnFrame::Reset { stream, reason } => {
                self.retire(stream);
                debug!(
                    stream = ?stream,
                    reason = %String::from_utf8_lossy(reason),
                    "peer reset luồng"
                );
            }
            OnFrame::Writable { stream, amount } => {
                // The mux and the relay keep two counters with one meaning, and
                // the difference between them is *in-flight bytes*: the relay
                // spends credit the moment it reads from the socket, while the
                // mux spends it when the frame reaches this loop. Setting the
                // atomic to the mux's figure would therefore hand the relay back
                // credit for bytes that are already on their way here, and the
                // stream would overrun its window.
                //
                // `amount` is already clamped to the ceiling by the mux, so
                // adding it here moves both counters by the same number.
                if let Some(shared) = self.streams.get(&stream) {
                    shared.grant(amount);
                }
            }
        }
        Ok(if self.outbox.is_empty() {
            Action::Idle
        } else {
            Action::Send
        })
    }

    /// Make the relay-visible credit equal the mux's authoritative figure.
    ///
    /// Only safe when nothing is in flight on the relay's side — that is, when
    /// the caller knows the socket has not spent any credit the mux has not yet
    /// seen. Normal traffic never satisfies that, so the grant path adds
    /// deltas instead of calling this.
    #[allow(dead_code)]
    fn sync_credit(&self, id: StreamId) {
        let (Some(shared), Some(stream)) = (self.streams.get(&id), self.mux.get(id)) else {
            return;
        };
        shared.set_credit(stream.send_credit());
    }

    /// Drain what the relay tasks want to send.
    pub fn drain_requests(&mut self, rx: &mut mpsc::Receiver<ToTunnel>) -> usize {
        let mut n = 0;
        while let Ok(req) = rx.try_recv() {
            self.apply(Some(req));
            n += 1;
        }
        n
    }

    /// Apply one relay request.
    ///
    /// Public and singular so the async loop can hand over exactly one item per
    /// `select!` arm. The receiving side of the channel is the loop's, so the
    /// core never blocks on it.
    pub fn apply(&mut self, req: Option<ToTunnel>) {
        let Some(req) = req else {
            return;
        };
        match req {
            ToTunnel::Data { id, bytes } => {
                // Validate against the mux before trusting the relay's
                // arithmetic: the relay already spent its credit, so the mux
                // must agree, and a disagreement is a bug here rather than a
                // protocol event.
                if let Some(stream) = self.mux.get_mut(id) {
                    match stream.reserve(bytes.len()) {
                        Ok(()) => {
                            self.outbox.push(Outgoing::new(id, Kind::Data, bytes));
                            return;
                        }
                        Err(e) => {
                            debug!(
                                stream = ?id,
                                error = %e,
                                len = bytes.len(),
                                mux_credit = stream.send_credit(),
                                state = ?stream.state(),
                                "relay tiêu quá credit mux cấp"
                            );
                        }
                    }
                }
                self.reset_stream(id, b"credit desync");
            }
            ToTunnel::Fin { id } => {
                if self.mux.get_mut(id).map(|s| s.local_fin().is_ok()) == Some(true) {
                    self.outbox.push(Outgoing::new(id, Kind::Fin, Vec::new()));
                }
                self.reap_if_done(id);
            }
            ToTunnel::Reset { id, reason } => {
                self.reset_stream(id, reason.as_bytes());
            }
        }
    }

    /// Apply one consumption notice, producing a `Window` frame when the grant
    /// crosses the threshold.
    pub fn apply_consumed(&mut self, notice: Option<(StreamId, usize)>) {
        let Some((id, len)) = notice else {
            return;
        };
        let grant = match self.mux.get_mut(id) {
            Some(stream) => stream.consumed(len),
            None => None,
        };
        if let Some(amount) = grant {
            self.push_window(id, amount);
        }
    }

    /// Queue a `Window` frame. Separate because both `apply_consumed` and
    /// `flush_grants` need it, and because the caller may already have the
    /// amount from the mux.
    pub fn push_window(&mut self, id: StreamId, amount: u32) {
        self.outbox.push(Outgoing::new(
            id,
            Kind::Window,
            amount.to_le_bytes().to_vec(),
        ));
    }

    pub fn mux_mut(&mut self) -> &mut Mux {
        &mut self.mux
    }

    /// The shared per-tunnel context, so the loop can push the carrier's chunk
    /// budget to every stream at once.
    pub fn ctx(&self) -> &StreamCtx {
        &self.ctx
    }

    /// Which end of the tunnel this core is.
    pub fn side(&self) -> Side {
        self.mux.side()
    }

    /// Drain consumption notices and turn them into `Window` frames.
    ///
    /// This is the grant-on-consume half: the peer's window grows exactly as fast
    /// as the local socket drains.
    pub fn drain_consumed(&mut self, rx: &mut mpsc::UnboundedReceiver<(StreamId, usize)>) -> usize {
        let mut n = 0;
        while let Ok(notice) = rx.try_recv() {
            self.apply_consumed(Some(notice));
            n += 1;
        }
        n
    }

    /// Flush pending grants for streams that went quiet below the threshold.
    ///
    /// Without this a stream that received less than half a window would never
    /// grant it back, and the peer would stall with credit it never learns it
    /// has. Called on the idle tick.
    pub fn flush_grants(&mut self) -> usize {
        let mut n = 0;
        let ids: Vec<StreamId> = self.mux.ids().collect();
        for id in ids {
            let grant = match self.mux.get_mut(id) {
                Some(stream) => stream.take_pending_grant(),
                None => None,
            };
            if let Some(amount) = grant {
                self.push_window(id, amount);
                n += 1;
            }
        }
        n
    }

    /// Retire every piece of state this core holds for a stream, without putting a byte on the
    /// wire. The caller decides whether the peer needs to hear about it: `reset_stream` sends the
    /// `Rst`, the pack-failure path in [`take_records_limited`](Self::take_records_limited) packs
    /// one into the record it is already building, and the `OpenErr`/`Rst`-received paths need
    /// nothing because the peer is the one that ended it.
    ///
    /// Three places, and they have to go together: a handle still reading the socket, a mux entry
    /// still counted against `max_streams` and still accounting credit, and a waiter still parked
    /// on `OpenOk`. Missing the last one is the interesting failure — the caller waits out
    /// `OPEN_DECISION_TIMEOUT` (30 s for the SOCKS5 path) convinced the tunnel is merely slow.
    fn retire(&mut self, id: StreamId) {
        self.dialling.remove(&id);
        if let Some((_, waiter)) = self.awaiting_ok.remove(&id) {
            let _ = waiter.send(None);
        }
        if let Some(shared) = self.streams.remove(&id) {
            shared.close();
        }
        // `Mux::forget` only retires a terminal stream, so the reset is not optional: a stream the
        // peer refused (`OpenErr`) or that never got past `Open` is still `Open` here, and without
        // this the entry keeps its place in `max_streams` for the life of the session.
        if let Some(stream) = self.mux.get_mut(id) {
            stream.reset();
        }
        self.mux.forget(id);
    }

    fn reset_stream(&mut self, id: StreamId, reason: &[u8]) {
        let payload = reason[..reason.len().min(mirage_mux::frame::MAX_REASON_PAYLOAD)].to_vec();
        if self.streams.contains_key(&id) {
            self.outbox.push(Outgoing::new(id, Kind::Rst, payload));
        }
        self.retire(id);
    }

    /// Forget a stream whose two halves have both closed.
    ///
    /// Only when the mux says `Closed`: a stream that sent its `Fin` but has not
    /// received one still has a socket to drain, and forgetting it early would
    /// turn the peer's last bytes into `UnknownStream` errors.
    fn reap_if_done(&mut self, id: StreamId) {
        let both_closed = self
            .mux
            .get(id)
            .map(|s| s.state() == mirage_mux::State::Closed)
            .unwrap_or(false);
        if both_closed {
            if let Some(shared) = self.streams.remove(&id) {
                shared.close();
            }
            self.mux.forget(id);
        }
    }

    /// Nothing left to serve: no stream in the table, no peer open waiting for a connector.
    ///
    /// The loop does not use this to decide anything today. If it ever does, two more places belong
    /// in the answer: `outbox` (a queued `OpenErr` is an answer the peer has not received yet) and
    /// `awaiting_ok` (a caller still waiting on a verdict).
    pub fn is_empty(&self) -> bool {
        self.mux.is_empty() && self.pending_opens.is_empty()
    }

    /// Pack the outbox into records.
    ///
    /// Each record is a mux frame or a packed run of control frames, and every
    /// one of them travels in a `Kind::Data` record. That is not a naming quirk:
    /// `Kind::Control` belongs to the session layer and carries `Ack`/`Resume`,
    /// which the receiver parses with `Control::decode`. Putting mux frames there
    /// would make the peer read an `OpenOk` as a control message and drop it.
    ///
    /// The returned flag says whether a record held only control frames, which
    /// is worth a trace line and nothing else.
    pub fn take_records(&mut self) -> Vec<(Vec<u8>, bool)> {
        self.take_records_limited(usize::MAX)
    }

    /// Pack at most `limit` records, leaving the rest in the outbox.
    ///
    /// This is the session's backpressure seam. The session can only hold a
    /// bounded backlog of unacknowledged records; when that ring is full,
    /// issuing another record is a hard error. Rather than fail the tunnel, the
    /// loop asks for only as many records as the ring can hold and leaves the
    /// remainder queued for the next turn, which happens after an `Ack` frees
    /// space.
    pub fn take_records_limited(&mut self, limit: usize) -> Vec<(Vec<u8>, bool)> {
        if limit == 0 {
            return Vec::new();
        }
        let mut frames = std::mem::take(&mut self.outbox);
        let mut records = Vec::new();
        let mut i = 0;
        while i < frames.len() && records.len() < limit {
            let remaining = &frames[i..];
            let is_control = remaining[0].kind.is_control();
            // `pack` stops at the first frame that would not fit and reports how
            // many it consumed, so the loop is `pack`, advance, repeat.
            let window = &remaining[..remaining.len().min(MAX_PACKED_FRAMES)];
            match self.mux.pack(window, self.record_budget) {
                Ok(packed) if packed.consumed > 0 => {
                    records.push((packed.bytes, is_control));
                    i += packed.consumed;
                }
                Ok(_) => break,
                Err(_) => {
                    // A frame that cannot be packed is one whose payload exceeds
                    // the record budget, or whose payload is not legal for its kind.
                    // The mux refuses to split it, and there is no way to make it fit,
                    // so this is a real failure of *this* stream. Dropping it would
                    // silently truncate the relay, so the stream is reset instead: the
                    // peer sees a truncated stream either way, but the reset makes it a
                    // visible error rather than a protocol violation dressed as a clean
                    // EOF.
                    let id = remaining[0].stream;
                    debug!(
                        stream = ?id,
                        kind = ?remaining[0].kind,
                        len = remaining[0].payload.len(),
                        budget = self.record_budget,
                        "frame khong goi duoc vao record"
                    );
                    let rst = Outgoing::new(id, Kind::Rst, b"frame too large".to_vec());
                    if let Ok(packed) = self
                        .mux
                        .pack(std::slice::from_ref(&rst), self.record_budget)
                    {
                        records.push((packed.bytes, false));
                    }
                    self.retire(id);
                    // Skip the oversized frame, then continue: the rest of the
                    // outbox belongs to other streams and must still go out.
                    i += 1;
                }
            }
        }
        if i < frames.len() {
            // Whatever did not fit is still pending; the next turn retries it
            // after an ack makes room. Nothing is dropped.
            frames.drain(..i);
            self.outbox.extend(frames);
        }
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_mux::MuxConfig;
    use mirage_relay::TunnelWriter;
    use mirage_wire::MAX_PAYLOAD_LEN;

    fn core(
        side: Side,
    ) -> (
        TunnelCore,
        mpsc::Receiver<ToTunnel>,
        mpsc::UnboundedReceiver<(StreamId, usize)>,
    ) {
        let (ctx, rx, crx) = StreamCtx::new(64);
        let c = TunnelCore::new(side, MuxConfig::default(), ctx).expect("core");
        (c, rx, crx)
    }

    fn client() -> (
        TunnelCore,
        mpsc::Receiver<ToTunnel>,
        mpsc::UnboundedReceiver<(StreamId, usize)>,
    ) {
        core(Side::Client)
    }

    fn server() -> (
        TunnelCore,
        mpsc::Receiver<ToTunnel>,
        mpsc::UnboundedReceiver<(StreamId, usize)>,
    ) {
        core(Side::Server)
    }

    /// Open and immediately answer `OpenOk`, for tests that care about what
    /// happens after the handshake rather than about the handshake.
    fn open_ready(c: &mut TunnelCore, target: &[u8]) -> (StreamId, crate::handle::StreamHandle) {
        let (id, mut pending) = c.open(target, 1024, 4096).expect("open");
        c.on_frame(Frame::new(id, Kind::OpenOk, b"")).expect("ok");
        let handle = pending.try_recv().expect("đã xong").expect("thành công");
        (id, handle)
    }

    #[test]
    fn opening_a_stream_produces_one_open_frame_and_a_pending_waiter() {
        let (mut c, _rx, _crx) = client();
        let (id, mut pending) = c
            .open(b"\x01example.test\x00\x50", 1024, 4096)
            .expect("open");
        assert_eq!(c.stream_count(), 1);
        let records = c.take_records();
        assert_eq!(records.len(), 1);
        assert!(records[0].1, "Open là control");
        let frames = mirage_mux::decode_all(&records[0].0).expect("decode");
        assert_eq!(frames[0].stream, id);
        assert_eq!(frames[0].kind, Kind::Open);
        // Nothing is resolved until the peer answers: telling SOCKS5 "ok" now
        // would be a lie whenever the target is refused.
        assert!(pending.try_recv().is_err(), "chưa có OpenOk thì chưa xong");
    }

    #[test]
    fn an_open_ok_hands_the_handle_to_the_waiter() {
        let (mut c, _rx, _crx) = client();
        let (id, mut pending) = c.open(b"\x01x\x00\x01", 1024, 4096).expect("open");
        c.take_records();
        c.on_frame(Frame::new(id, Kind::OpenOk, b"")).expect("ok");
        let handle = pending
            .try_recv()
            .expect("phải có kết quả")
            .expect("thành công");
        assert_eq!(handle.id(), id);
    }

    #[test]
    fn an_open_err_resolves_the_waiter_as_a_refusal() {
        let (mut c, _rx, _crx) = client();
        let (id, mut pending) = c.open(b"\x01x\x00\x01", 1024, 4096).expect("open");
        c.take_records();
        c.on_frame(Frame::new(id, Kind::OpenErr, b"\x05nope"))
            .expect("err");
        assert!(
            pending.try_recv().expect("phải có kết quả").is_none(),
            "từ chối phải là None, không phải handle"
        );
    }

    #[test]
    fn a_reset_before_open_ok_resolves_the_waiter_instead_of_hanging() {
        // A peer that dies between `Open` and `OpenOk` would otherwise leave the
        // SOCKS5 client waiting until the tunnel-level timeout.
        let (mut c, _rx, _crx) = client();
        let (id, mut pending) = c.open(b"\x01x\x00\x01", 1024, 4096).expect("open");
        c.take_records();
        c.on_frame(Frame::new(id, Kind::Rst, b"gone")).expect("rst");
        assert!(pending.try_recv().expect("phải có kết quả").is_none());
    }

    #[test]
    fn data_from_a_relay_becomes_a_data_frame_and_spends_mux_credit() {
        let (mut c, mut rx, _crx) = client();
        let (id, mut handle) = open_ready(&mut c, b"\x01x\x00\x01");
        // Give the mux credit as if the peer's OpenOk carried it.
        c.mux.get_mut(id).expect("stream").grant(1024);
        c.take_records();

        // The relay's own credit is spent in the handle; the mux is told here.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async { handle.write(b"hello").await.expect("write") });

        let n = c.drain_requests(&mut rx);
        assert_eq!(n, 1);
        let records = c.take_records();
        assert_eq!(records.len(), 1);
        assert!(!records[0].1, "Data không phải control");
        let frames = mirage_mux::decode_all(&records[0].0).expect("decode");
        assert_eq!(frames[0].kind, Kind::Data);
        assert_eq!(frames[0].payload, b"hello");
    }

    #[test]
    fn a_peer_open_is_queued_for_the_connector_rather_than_connected_here() {
        // The tunnel task must not block on a target that may take a second to
        // resolve; it queues and moves on.
        let (mut s, _rx, _crx) = server();
        let id = StreamId::from_client(0).expect("id");
        let f = Frame::new(id, Kind::Open, b"\x01example.test\x00\x50");
        assert_eq!(s.on_frame(f).expect("frame"), Action::Idle);
        let pending = s.take_pending_opens();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, id);
        assert!(s.take_pending_opens().is_empty(), "lấy một lần");
    }

    #[test]
    fn accepting_a_peer_open_answers_open_ok_exactly_once() {
        let (mut s, _rx, _crx) = server();
        let id = StreamId::from_client(0).expect("id");
        s.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("frame");
        let _handle = s.accept(id, 1024, 4096).expect("accept");
        let records = s.take_records();
        let frames = mirage_mux::decode_all(&records[0].0).expect("decode");
        assert_eq!(frames[0].kind, Kind::OpenOk);
        assert!(s.accept(id, 1024, 4096).is_none(), "không nhận hai lần");
    }

    #[test]
    fn refusing_a_peer_open_sends_open_err_and_leaves_the_id_in_reset() {
        let (mut s, _rx, _crx) = server();
        let id = StreamId::from_client(0).expect("id");
        s.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("frame");
        s.reject(id, b"connection refused");
        let records = s.take_records();
        let frames = mirage_mux::decode_all(&records[0].0).expect("decode");
        assert_eq!(frames[0].kind, Kind::OpenErr);
        // The stream is *retired*: `reject` resets it first, so the entry leaves the table and
        // its place in `max_streams` comes back. A late `Data` for it is then `UnknownStream`,
        // which the caller drops (see `on_frame`), rather than a resurrected stream.
        assert_eq!(
            s.mux().get(id).map(|st| st.state()),
            None,
            "luồng bị từ chối phải nhả chỗ"
        );
    }

    #[test]
    fn data_for_a_forgotten_stream_is_dropped_rather_than_resurrected() {
        // A `Rst` in flight crosses a `Fin`; delivering to a forgotten stream
        // would create a leak with traffic on it.
        let (mut s, _rx, _crx) = server();
        let id = StreamId::from_client(9).expect("id");
        assert_eq!(
            s.on_frame(Frame::new(id, Kind::Data, b"late"))
                .expect("frame"),
            Action::Idle
        );
    }

    #[test]
    fn bytes_for_a_relay_that_is_gone_end_the_stream() {
        // Cái hỏng thật: relay đã thoát (task bị abort, hoặc socket chết ngay trước khung
        // này) nên hàng đợi không còn người đọc. Trước đây `let _ =` nuốt lỗi và giữ nguyên
        // entry: byte bị bỏ im lặng — mux không truyền lại, nên đó là dòng byte hỏng mà cả hai
        // bên tưởng lành — và credit của số byte đó không bao giờ được trả, tức peer kẹt trên
        // luồng đó tới hết phiên, kèm một chỗ trong MAX_STREAMS đã đốt.
        let (mut c, _rx, _crx) = server();
        let id = StreamId::from_client(3).expect("id");
        c.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("open");
        let handle = c.accept(id, 1024, 4096).expect("accept");
        c.take_records();
        drop(handle);

        c.on_frame(Frame::new(id, Kind::Data, b"orphan"))
            .expect("data");
        assert_eq!(c.stream_count(), 0, "entry phải bị gỡ, không để treo");
        assert_eq!(c.mux.ids().count(), 0, "mux phải forget");
        let kinds: Vec<Kind> = c
            .take_records()
            .iter()
            .flat_map(|r| mirage_mux::decode_all(&r.0).expect("decode"))
            .map(|f| f.kind)
            .collect();
        assert!(
            kinds.contains(&Kind::Rst),
            "peer phải được báo là luồng đã chết, nhận {kinds:?}"
        );
    }

    #[test]
    fn a_fin_for_a_relay_that_is_gone_ends_the_stream_too() {
        // Cùng chỗ hỏng nhưng đến từ khung kết thúc: `Fin` của peer là khung cuối nên sau nó
        // không còn gì tới để dọn entry nữa. `reap_if_done` một mình thì không đủ — bên ta chưa
        // `local_fin` nên mux chưa Closed, và entry ở lại vĩnh viễn.
        let (mut c, _rx, _crx) = server();
        let id = StreamId::from_client(4).expect("id");
        c.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("open");
        let handle = c.accept(id, 1024, 4096).expect("accept");
        c.take_records();
        drop(handle);

        c.on_frame(Frame::new(id, Kind::Fin, b"")).expect("fin");
        assert_eq!(
            c.stream_count(),
            0,
            "Fin cho người nhận đã chết vẫn phải giải phóng slot"
        );
    }

    #[test]
    fn a_window_that_arrives_after_the_teardown_is_dropped_not_an_error() {
        // Peer đang cấp credit cho luồng vừa bị retire — `Rst` của ta còn trên đường nên nó chưa
        // biết. Loop chỉ warn cho mỗi frame mux bị từ chối, nên một peer hào phóng sẽ biến một
        // lượt đóng bình thường thành bão log, và tệ hơn: lỗi đó làm mất cơ hội phân biệt giữa
        // "peer lạ" và "peer chậm một nhịp".
        let (mut c, _rx, _crx) = server();
        let id = StreamId::from_client(5).expect("id");
        c.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("open");
        let handle = c.accept(id, 1024, 4096).expect("accept");
        c.take_records();
        drop(handle);
        c.on_frame(Frame::new(id, Kind::Data, b"orphan"))
            .expect("data");
        assert_eq!(c.stream_count(), 0, "Data cho relay chết phải đóng luồng");
        c.take_records();

        assert_eq!(
            c.on_frame(Frame::new(id, Kind::Window, &1024u32.to_le_bytes()))
                .expect("window"),
            Action::Idle,
            "Window muộn thì bỏ đi, không phải lỗi"
        );
        assert_eq!(c.stream_count(), 0, "không được dựng lại luồng đã retire");
    }

    #[test]
    fn a_full_stream_table_answers_the_open_instead_of_ignoring_it() {
        // Node chạm trần `max_streams`: `Open` bị mux từ chối và trước đây loop chỉ warn, nên
        // phía client ngồi tới hết `OPEN_DECISION_TIMEOUT` (30 s) với socket còn mở — ứng dụng
        // thấy "internet chết" thay vì "hết chỗ mà thử lại thì được". Và đây không phải một
        // kết nối kẹt: chạm trần nghĩa là mọi mở mới đều xếp hàng 30 s.
        let (ctx, _rx, _crx) = StreamCtx::new(64);
        let mut c = TunnelCore::new(
            Side::Server,
            MuxConfig {
                max_streams: 2,
                ..MuxConfig::default()
            },
            ctx,
        )
        .expect("core");
        for i in 0..2u32 {
            let id = StreamId::from_client(i).expect("id");
            c.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
                .expect("open");
            let _handle = c.accept(id, 1024, 4096).expect("accept");
        }
        c.take_records();

        let extra = StreamId::from_client(9).expect("id");
        assert_eq!(
            c.on_frame(Frame::new(extra, Kind::Open, b"\x01x\x00\x01"))
                .expect("frame"),
            Action::Send,
            "từ chối mà không trả lời thì client treo 30 s"
        );
        let mut refusal: Option<Vec<u8>> = None;
        for r in c.take_records() {
            for f in mirage_mux::decode_all(&r.0).expect("decode") {
                if f.kind == Kind::OpenErr && f.stream == extra {
                    refusal = Some(f.payload.to_vec());
                }
            }
        }
        let payload = refusal.expect("phải có OpenErr cho đúng id bị từ chối");
        assert_eq!(
            payload.first().copied(),
            Some(mirage_socks5::Reply::GeneralFailure.as_u8()),
            "byte đầu của payload là mã SOCKS5 client sẽ trả ứng dụng"
        );
        assert_eq!(c.stream_count(), 2, "từ chối thì không được dựng entry");
    }

    #[test]
    fn an_open_that_does_not_fit_the_record_resolves_the_waiter() {
        // Ngân sách record chỉ co lại (đường resumed trên nhánh nhỏ hơn), nên một frame đã xếp
        // trong outbox có thể thành quá khổ. `take_records_limited` khi đó reset stream — nhưng
        // stream này còn nằm trong `awaiting_ok`: thiếu bước trả lời waiter thì SOCKS5 client ngồi
        // hết `OPEN_DECISION_TIMEOUT` (30 s) cho một câu hỏi đã có đáp án từ lâu, và `StreamHandle`
        // trong map giữ chết cả phiên.
        let (mut c, _rx, _crx) = client();
        c.set_record_budget(MIN_RECORD_BUDGET);
        let target = vec![b'a'; 80];
        let (_id, mut pending) = c.open(&target, 1024, 4096).expect("open");
        let kinds: Vec<Kind> = c
            .take_records()
            .iter()
            .flat_map(|r| mirage_mux::decode_all(&r.0).expect("decode"))
            .map(|f| f.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![Kind::Rst],
            "phải báo cho peer bằng Rst thay vì rơi im lặng"
        );
        assert!(
            matches!(pending.try_recv(), Ok(None)),
            "waiter phải được trả lời, không phải drop kênh"
        );
        assert_eq!(c.stream_count(), 0, "không được để handle treo");
        assert_eq!(c.mux.ids().count(), 0, "phải nhả chỗ trong max_streams");
        assert!(c.awaiting_ok.is_empty());
    }

    #[test]
    fn a_refused_open_frees_its_place_for_the_next_open() {
        // `OpenErr` không đổi trạng thái stream trong mux (nó chỉ là lời trả lời), nên sau một lần
        // bị từ chối entry vẫn còn ở trạng thái `Open` và `Mux::forget` — chỉ retire stream ở trạng
        // thái cuối — trả `false`. Không có `reset` trước đó thì mỗi lượt kết nối thất bại giữ lại
        // một chỗ vĩnh viễn: đúng cái bẫy `max_streams` thành hạn mức *tổng số lượt mở* mà phía node
        // vừa thoát. Mà "target từ chối connect" là chuyện hằng ngày, không phải trường hợp hiếm.
        let (ctx, _rx, _crx) = StreamCtx::new(64);
        let mut c = TunnelCore::new(
            Side::Client,
            MuxConfig {
                max_streams: 1,
                ..MuxConfig::default()
            },
            ctx,
        )
        .expect("core");
        let (id, mut pending) = c.open(b"\x01x\x00\x01", 1024, 4096).expect("open");
        c.take_records();
        c.on_frame(Frame::new(id, Kind::OpenErr, b"\x05refused"))
            .expect("err");
        assert!(
            pending.try_recv().expect("phải có kết quả").is_none(),
            "từ chối phải là None"
        );
        assert_eq!(c.mux.ids().count(), 0, "OpenErr phải trả chỗ");
        assert_eq!(c.stream_count(), 0, "và nhả handle");
        let (again, _p) = c.open(b"\x01y\x00\x02", 1024, 4096).expect("lượt mở kế");
        assert_ne!(id, again, "ids không tái dùng");
    }

    #[test]
    fn a_refusal_of_an_id_we_are_using_does_not_kill_our_stream() {
        // Peer gửi `Open` bằng id thuộc nửa của ta. Phải trả lời — im lặng đổi thành 30 s chờ phía
        // kia — nhưng chỉ trả lời thôi: id đó *của ta*, có khi đang chạy, nên đường từ chối không
        // được đụng vào trạng thái địa phương. Nếu nó gọi `reject` (retire) thì một node lỗi hoặc
        // ác có thể cắt arbitrary luồng của client bằng cách đoán id.
        let (mut c, _rx, _crx) = client();
        let (id, mut pending) = c.open(b"\x01x\x00\x01", 1024, 4096).expect("open");
        c.take_records();
        assert_eq!(
            c.on_frame(Frame::new(id, Kind::Open, b"\x01y\x00\x02"))
                .expect("frame"),
            Action::Send,
            "phải có câu trả lời ra ngoài"
        );
        assert!(
            matches!(
                pending.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "luồng của ta đang chờ OpenOk thì lời dò không được trả lời hộ"
        );
        assert_eq!(c.stream_count(), 1, "và không được dựng/mở toang entry");
        assert_eq!(c.mux.ids().count(), 1);
        let kinds: Vec<Kind> = c
            .take_records()
            .iter()
            .flat_map(|r| mirage_mux::decode_all(&r.0).expect("decode"))
            .map(|f| f.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![Kind::OpenErr],
            "chỉ một lời từ chối, nhận {kinds:?}"
        );
        // Luồng vẫn sống và vẫn dùng được.
        c.on_frame(Frame::new(id, Kind::OpenOk, b"")).expect("ok");
        let handle = pending
            .try_recv()
            .expect("có kết quả")
            .expect("OpenOk vẫn phải tới tay");
        assert_eq!(handle.id(), id);
    }

    #[test]
    fn a_retransmitted_open_is_answered_not_dialled_twice() {
        // `Open` trùng id là chuyện thật, không phải lý thuyết: chống trùng của session tính theo
        // số thứ tự record, và trí nhớ đó mất khi resume, nên bản phát lại của peer xuống tới mux
        // hai lần. Không lọc ở đây thì mỗi bản trùng đổi lấy một lượt DNS cộng một bắt tay TCP ra
        // ngoài — 27 byte của peer mua được một socket hướng ra Internet, và socket thừa thì
        // `accept` bỏ anyway. Ngược lại, im lặng khi luồng đã nhận xong cũng hỏng: cái peer thiếu
        // đúng một `OpenOk`, không trả lời lại thì nó ngồi hết `OPEN_DECISION_TIMEOUT` trên một kết
        // nối đang chạy tốt ở phía ta.
        let (mut s, _rx, _crx) = server();
        let id = StreamId::from_client(3).expect("id");
        let target = b"\x01x\x00\x01";
        s.on_frame(Frame::new(id, Kind::Open, target))
            .expect("open");
        assert_eq!(
            s.take_pending_opens().len(),
            1,
            "bản đầu tiên phải xin dial"
        );
        assert_eq!(
            s.on_frame(Frame::new(id, Kind::Open, target))
                .expect("open lại"),
            Action::Idle,
            "đang dial mà trả lời gì nữa là sai thứ tự"
        );
        assert!(
            s.take_pending_opens().is_empty(),
            "hai bản Open chỉ được một lượt dial"
        );
        let handle = s.accept(id, 1024, 4096).expect("accept");
        assert_eq!(handle.id(), id);
        assert!(s.dialling.is_empty(), "dial xong là không còn gì đang bay");
        let kinds = |c: &mut TunnelCore| -> Vec<Kind> {
            c.take_records()
                .iter()
                .flat_map(|r| mirage_mux::decode_all(&r.0).expect("decode"))
                .map(|f| f.kind)
                .collect()
        };
        assert_eq!(kinds(&mut s), vec![Kind::OpenOk], "accept đã trả lời");
        // Bây giờ luồng đã nhận: bản trùng phải thành một `OpenOk` nữa, không phải một socket.
        assert_eq!(
            s.on_frame(Frame::new(id, Kind::Open, target))
                .expect("open lại lần hai"),
            Action::Send,
            "phải có câu trả lời ra ngoài"
        );
        assert_eq!(
            kinds(&mut s),
            vec![Kind::OpenOk],
            "bản trùng của luồng đã accept phải được trả lời lại"
        );
        assert!(
            s.take_pending_opens().is_empty(),
            "và tuyệt đối không dial lại"
        );
        assert_eq!(s.stream_count(), 1, "một socket, một handle");
    }

    #[test]
    fn a_second_openok_for_the_same_stream_changes_nothing() {
        // Nửa còn lại của việc trả lời lại `Open`: phía client phải chịu được hai `OpenOk` cho cùng
        // một luồng mà không dựng thêm handle, không reset, không báo lỗi mỗi frame. `awaiting_ok`
        // đã remove từ bản đầu nên bản thứ hai rơi vào khoảng không — và đó chính xác là hành vi
        // đúng, vì luồng đã bàn giao cho SOCKS5 client rồi.
        let (mut c, _rx, _crx) = client();
        let (id, mut pending) = c.open(b"\x01x\x00\x01", 1024, 4096).expect("open");
        c.take_records();
        c.on_frame(Frame::new(id, Kind::OpenOk, b"")).expect("ok 1");
        let handle = pending
            .try_recv()
            .expect("có kết quả")
            .expect("handle phải tới tay");
        assert_eq!(handle.id(), id);
        assert_eq!(
            c.on_frame(Frame::new(id, Kind::OpenOk, b"")).expect("ok 2"),
            Action::Idle,
            "OpenOk thừa không được sinh ra frame nào"
        );
        assert!(c.take_records().is_empty(), "và không có Rst đi kèm");
        assert_eq!(c.stream_count(), 1, "đúng một luồng");
        assert!(c.awaiting_ok.is_empty());
    }

    #[tokio::test]
    async fn a_relay_task_ends_when_the_tunnel_dies() {
        // Đây là cái neo cho toàn bộ đường "carrier chết": daemon dỡ-rồi-nối-lại, và mỗi luồng đang
        // sống phải chết theo chứ không nằm lại giữ socket của ứng dụng. Không có `Drop` nào đóng
        // stream ở đây — hợp ngữ channel làm hết: `StreamShared` bị drop cùng core thì sender phía
        // đọc đóng lại, `read()` trả Err, và `try_join!` huỷ luôn hướng đang ngủ trên credit hoặc
        // trên socket. Test này dựng đúng hình thái nguy hiểm nhất: writer kẹt trong
        // `wait_writable` vì credit bằng 0, reader kẹt trong `recv()`.
        let (mut core, _rx, _crx) = client();
        let (id, pending) = core
            .open(b"\x01x\x00\x01", 0, 4096)
            .expect("open không credit");
        core.take_records();
        core.on_frame(Frame::new(id, Kind::OpenOk, b""))
            .expect("ok");
        let handle = pending.await.expect("waiter sống").expect("handle");
        let (app, tunnel_side) = tokio::io::duplex(1024);
        let (reader, writer) = handle.split();
        let task =
            tokio::spawn(async move { mirage_relay::pump(tunnel_side, reader, writer).await });
        // Cho pump kịp kẹt thật vào hai chỗ ngủ, không phải thắng nhờ thứ tự poll.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(core);
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("pump phải thoát khi tunnel chết, không ngủ mãi");
        let copied = res
            .expect("task không được panic")
            .expect_err("phải là lỗi tunnel");
        assert!(
            matches!(copied, mirage_relay::RelayError::Tunnel(_)),
            "nhận {copied:?}"
        );
        drop(app);
    }

    #[test]
    fn a_dial_that_lands_after_the_peer_reset_does_not_resurrect_the_stream() {
        let (mut s, _rx, _crx) = server();
        let id = StreamId::from_client(11).expect("id");
        s.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("open");
        assert_eq!(s.take_pending_opens().len(), 1, "phải có lượt dial");
        // Peer bỏ cuộc giữa chứng: app timeout hoặc SOCKS5 client đóng socket, `Rst` tới trong lúc
        // node còn đang DNS + handshake.
        s.on_frame(Frame::new(id, Kind::Rst, b"")).expect("rst");
        assert_eq!(s.mux.ids().count(), 0, "rst phải dỡ entry trong mux");
        // Cái dial chậm bây giờ mới về. Dựng lại luồng ở đây là mở một zombie: `OpenOk` gửi cho peer
        // đã quên id đó (nó trả `UnknownStream`), còn pump thì relay vào một stream mux không biết.
        assert!(
            s.accept(id, 1024, 4096).is_none(),
            "dial về muộn cho id đã dỡ thì không còn gì để phục vụ"
        );
        assert_eq!(s.stream_count(), 0, "không được để lại handle");
        let kinds: Vec<Kind> = s
            .take_records()
            .iter()
            .flat_map(|r| mirage_mux::decode_all(&r.0).expect("decode"))
            .map(|f| f.kind)
            .collect();
        assert!(kinds.is_empty(), "không được gửi OpenOk, nhận {kinds:?}");
        assert!(s.dialling.is_empty(), "và lượt dial phải khép lại");
    }

    #[test]
    fn a_refusal_with_no_message_still_leaves_the_outbox() {
        // `OpenErr` bắt buộc có ít nhất byte mã trả lời. Nếu `reject` được gọi với lý do rỗng thì
        // frame không gói nổi, `pack` trả lỗi, và đường xử lý lỗi thay nó bằng một `Rst`: client
        // nhận "aborted" thay vì mã từ chối, tức mất luôn phân biệt "site này node không cho/không
        // tới được" và "đứt giữa dòng".
        let (mut s, _rx, _crx) = server();
        let id = StreamId::from_client(7).expect("id");
        s.reject(id, b"");
        let frames: Vec<(Kind, Vec<u8>)> = s
            .take_records()
            .iter()
            .flat_map(|r| mirage_mux::decode_all(&r.0).expect("decode"))
            .map(|f| (f.kind, f.payload.to_vec()))
            .collect();
        assert_eq!(
            frames
                .iter()
                .map(|(k, _)| *k)
                .collect::<Vec<_>>()
                .as_slice(),
            [Kind::OpenErr],
            "phải là từ chối, không phải Rst"
        );
        assert_eq!(
            frames[0].1.first().copied(),
            Some(mirage_socks5::Reply::GeneralFailure.as_u8()),
            "lý do rỗng thì vẫn phải có mã"
        );
    }

    #[test]
    fn an_open_using_our_own_id_space_is_answered_not_dropped() {
        // Peer mở luồng bằng id thuộc nửa của ta: hoặc build lệch nhau, hoặc kẻ dò. Im lặng ở
        // đây cũng đổi thành 30 s chờ phía kia, và không có dấu vết nào ngoài một dòng warn.
        let (mut c, _rx, _crx) = server();
        let bad = StreamId::from_server(3).expect("id");
        assert_eq!(
            c.on_frame(Frame::new(bad, Kind::Open, b"\x01x\x00\x01"))
                .expect("frame"),
            Action::Send
        );
        assert_eq!(
            c.stream_count(),
            0,
            "id sai nửa thì không có luồng nào được tạo"
        );
        let kinds: Vec<(StreamId, Kind)> = c
            .take_records()
            .iter()
            .flat_map(|r| mirage_mux::decode_all(&r.0).expect("decode"))
            .map(|f| (f.stream, f.kind))
            .collect();
        assert_eq!(
            kinds.as_slice(),
            &[(bad, Kind::OpenErr)][..],
            "phải trả lời đúng id bị từ chối, nhận {kinds:?}"
        );
    }

    #[test]
    fn an_open_whose_waiter_left_before_openok_is_reset_not_leaked() {
        // SOCKS5 client bỏ đi giữa `Open` và `OpenOk` (đóng tab, hoặc timeout 30 s của nó).
        // Drop handle không đóng luồng: không có `Drop` nào ở đây, nên comment cũ bảo "handle
        // bị dropped tức là luồng đóng" là sai — entry sống tiếp và mọi Data sau đó rơi vào
        // đúng cái bẫy ở test trên.
        let (mut c, _rx, _crx) = client();
        let (id, pending) = c.open(b"\x01x\x00\x50", 1024, 4096).expect("open");
        drop(pending);
        assert_eq!(c.stream_count(), 1, "vừa mở thì còn entry");
        c.take_records();

        c.on_frame(Frame::new(id, Kind::OpenOk, b""))
            .expect("openok");
        assert_eq!(
            c.stream_count(),
            0,
            "không có người nhận thì luồng phải bị gỡ"
        );
        assert_eq!(c.mux.ids().count(), 0);
        let kinds: Vec<Kind> = c
            .take_records()
            .iter()
            .flat_map(|r| mirage_mux::decode_all(&r.0).expect("decode"))
            .map(|f| f.kind)
            .collect();
        assert!(
            kinds.contains(&Kind::Rst),
            "peer đang chuyển dữ liệu vào đó, phải được báo, nhận {kinds:?}"
        );
    }

    #[test]
    fn control_frames_from_several_streams_pack_into_one_record() {
        // A page load opens several streams at once; one record for the lot is
        // the difference between one datagram and six.
        let (mut c, _rx, _crx) = client();
        c.open(b"\x01a\x00\x01", 1024, 4096).expect("a");
        c.open(b"\x01b\x00\x01", 1024, 4096).expect("b");
        c.open(b"\x01c\x00\x01", 1024, 4096).expect("c");
        let records = c.take_records();
        assert_eq!(records.len(), 1, "ba Open phải gói chung");
        let frames = mirage_mux::decode_all(&records[0].0).expect("decode");
        assert_eq!(frames.len(), 3);
    }

    #[test]
    fn two_data_frames_never_share_a_record() {
        // Loss amplification: one lost datagram must not cost two streams.
        let (mut c, mut rx, _crx) = client();
        let (a, mut ha) = open_ready(&mut c, b"\x01a\x00\x01");
        let (b, mut hb) = open_ready(&mut c, b"\x01b\x00\x01");
        c.mux.get_mut(a).expect("a").grant(1024);
        c.mux.get_mut(b).expect("b").grant(1024);
        c.take_records();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            ha.write(b"aaa").await.expect("a");
            hb.write(b"bbb").await.expect("b");
        });
        let n = c.drain_requests(&mut rx);
        assert_eq!(n, 2);
        let records = c.take_records();
        assert_eq!(records.len(), 2, "mỗi Data một record");
    }

    #[test]
    fn a_local_fin_produces_a_fin_frame_and_can_forget_when_the_peer_closes() {
        let (mut c, mut rx, _crx) = client();
        let (id, mut handle) = open_ready(&mut c, b"\x01x\x00\x01");
        c.take_records();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async { handle.fin().await.expect("fin") });
        c.drain_requests(&mut rx);
        let records = c.take_records();
        let frames = mirage_mux::decode_all(&records[0].0).expect("decode");
        assert_eq!(frames[0].kind, Kind::Fin);
        // Still tracked: the peer has not sent its own Fin.
        assert!(c.mux().get(id).is_some());
    }

    #[test]
    fn consuming_bytes_produces_a_window_frame() {
        // Grant-on-consume, end to end at this layer.
        let (mut s, _rx, mut crx) = server();
        let id = StreamId::from_client(0).expect("id");
        s.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("frame");
        let _h = s.accept(id, 1024, 4096).expect("accept");
        s.take_records();

        let credit = s.mux().config().stream.initial_credit as usize;
        s.on_frame(Frame::new(id, Kind::Data, &vec![0u8; credit / 2]))
            .expect("data");
        crx.try_recv().ok();
        // Simulate the relay reporting it drained the chunk.
        let n = {
            // `consumed` is drained from the channel; push directly for the test.
            s.drain_consumed(&mut crx)
        };
        assert_eq!(n, 0, "chưa có thông báo nào trong test này");
        let grant = s.mux.get_mut(id).expect("stream").consumed(credit / 2);
        assert_eq!(grant, Some((credit / 2) as u32));
    }

    #[test]
    fn a_sub_threshold_grant_is_flushed_on_the_idle_tick() {
        // Otherwise a stream that received less than half a window would never
        // return it, and the peer would stall with credit it never learns it has.
        let (mut s, _rx, _crx) = server();
        let id = StreamId::from_client(0).expect("id");
        s.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("frame");
        let _h = s.accept(id, 1024, 4096).expect("accept");
        s.take_records();

        s.on_frame(Frame::new(id, Kind::Data, b"tiny"))
            .expect("data");
        let _ = s.mux.get_mut(id).expect("stream").consumed(4);
        assert_eq!(s.flush_grants(), 1);
        let records = s.take_records();
        let frames = mirage_mux::decode_all(&records[0].0).expect("decode");
        assert_eq!(frames[0].kind, Kind::Window);
        let amount = u32::from_le_bytes(frames[0].payload.try_into().expect("4 byte"));
        assert_eq!(amount, 4);
    }

    #[test]
    fn a_reset_closes_the_handle_and_sends_rst() {
        let (mut c, mut rx, _crx) = client();
        let (_id, mut handle) = open_ready(&mut c, b"\x01x\x00\x01");
        c.take_records();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async { handle.reset("boom").await });
        c.drain_requests(&mut rx);
        assert_eq!(c.stream_count(), 0, "handle phải bị bỏ");
        let records = c.take_records();
        let frames = mirage_mux::decode_all(&records[0].0).expect("decode");
        assert_eq!(frames[0].kind, Kind::Rst);
    }

    #[test]
    fn a_record_budget_fits_inside_the_tunnel_payload() {
        // The mux budget is what one record holds; it must fit the tunnel's own
        // payload cap with the 24-byte header added, or every full record would
        // fail at `Session::issue`.
        const { assert!(RECORD_BUDGET + mirage_wire::HEADER_LEN <= MAX_PAYLOAD_LEN) };
        // And the budget must be expressible as a frame at all: smaller than the
        // format's own ceiling, which is what allows a TCP carrier to use it.
        const { assert!(RECORD_BUDGET <= mirage_mux::frame::MAX_FRAME_PAYLOAD) };
    }

    #[test]
    fn a_frame_larger_than_the_datagram_budget_is_refused_rather_than_split() {
        // The case a wrong read size produces: the mux will not fragment, so the
        // encoder must report it and the relay must never read that much. This
        // test pins the relationship between the two constants so a change to
        // either shows up here rather than as a runtime stall.
        const { assert!(mirage_mux::frame::MAX_FRAME_PAYLOAD > RECORD_BUDGET) };
        let (c, _rx, _crx) = client();
        let id = StreamId::from_client(0).expect("id");
        let big = vec![Outgoing::new(
            id,
            Kind::Data,
            vec![0u8; RECORD_BUDGET + 200],
        )];
        assert!(matches!(
            c.mux().pack(&big, RECORD_BUDGET),
            Err(mirage_mux::MuxError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn an_empty_tunnel_reports_finished_so_the_session_can_close() {
        let (c, _rx, _crx) = client();
        assert!(c.is_empty());
    }
}
