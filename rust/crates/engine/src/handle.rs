//! The per-stream handle that connects a relay task to the tunnel task.
//!
//! # Why a handle and not a shared `Mux`
//!
//! The mux must live in exactly one task: it holds the stream table, and two
//! tasks moving a stream between open and closed would race on state the mux
//! assumes is single-threaded. But a relay task needs credit, needs to send
//! data, and needs to receive it — so it talks to that one task through
//! channels and reads the one number it must act on without a round trip.
//!
//! # Why credit is an `AtomicU32` and not a channel
//!
//! [`mirage_relay::TunnelWriter::writable`] is synchronous: the pump asks "how
//! many bytes may I read from the socket" and must get an answer *now*, because
//! the answer decides whether it reads at all. A channel would force that to be
//! `async`, and a `.await` inside the read-size calculation is a scheduling
//! point between the decision and the read — the exact window where the credit
//! could change. The atomic makes the read decision and the read computation one
//! uninterrupted step.
//!
//! # The single-counter rule
//!
//! There is exactly one counter for *send* credit on this side: this atomic.
//! The relay decrements it as it reads; the tunnel task increases it when the
//! peer consumes and a `Window` frame comes back. [`mirage_mux::Stream`]'s own
//! `send_credit` is the *receive* direction's accounting and the sender-side
//! validator: the tunnel task calls `reserve` before putting bytes on the wire,
//! and a failure there is a bug in this file rather than a protocol event. Two
//! independent counters for one quantity is the bug class this design exists to
//! avoid, so one is authoritative and the other is checked against it.
//!
//! # Why the handle is two halves
//!
//! [`TunnelReader`] and [`TunnelWriter`] are separate traits so the pump can
//! drive both directions at once. A single object implementing both would still
//! force the pump to hold one `&mut` for a whole `select!`, which is exactly the
//! borrow that makes the two directions serialise. So the handle splits into a
//! reader that owns the inbound channel and a writer that owns the credit, and
//! neither can reach the other's state. That is a real split, not two views of
//! one object: no `Mutex`, and therefore no lock held across an `await` in the
//! hot path of every chunk.
//!
//! # Why `Notify` is per stream
//!
//! `notify_one` leaves a permit when no waiter is registered, so a grant that
//! arrives between "credit is zero" and ".await" is not lost. `notify_waiters`
//! would lose it — it only wakes futures already registered — and a shared
//! `Notify` would let one stream's grant wake another stream's waiter, which
//! then finds no credit and sleeps forever while its own permit is consumed.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use mirage_mux::StreamId;
use mirage_relay::{RelayError, TunnelReader, TunnelWriter};
use tokio::sync::{mpsc, Notify};

/// A request from a relay task to the tunnel task.
#[derive(Debug)]
pub enum ToTunnel {
    /// Stream bytes. Credit was already spent by the relay; the tunnel task
    /// validates it against the mux and must not spend it again.
    Data { id: StreamId, bytes: Vec<u8> },
    /// The local socket reached EOF. Send a `Fin` and keep the stream readable.
    Fin { id: StreamId },
    /// Tear the stream down. The reason goes in the `Rst` payload for the log.
    Reset { id: StreamId, reason: String },
}

/// A delivery from the tunnel task to one relay task.
#[derive(Debug)]
pub enum FromStream {
    Data(Vec<u8>),
    /// The peer will send no more.
    Fin,
    /// The peer aborted, or the tunnel did.
    Reset(String),
}

/// Reasons a stream was closed. Distinguishing them matters because "the peer
/// reset us" and "the tunnel died" produce different user-visible outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    LocalFin,
    PeerFin,
    Reset,
    TunnelGone,
}

/// Shared plumbing every stream on one tunnel uses.
///
/// Cloned into each handle rather than passed three ways, so a stream cannot
/// accidentally get a *different* tunnel queue and become unreachable — a bug
/// that presents as "one connection out of fifty silently stops sending".
#[derive(Clone, Debug)]
pub struct StreamCtx {
    /// Frames the relay tasks want to send.
    pub to_tunnel: mpsc::Sender<ToTunnel>,
    /// Consumption notices, so the tunnel can return credit.
    ///
    /// Unbounded on purpose: this is the hot path, one message per delivered
    /// chunk, and it must never make the relay's `read` await. The volume is
    /// bounded by the peer's credit, so the queue cannot grow past one window.
    pub consumed: mpsc::UnboundedSender<(StreamId, usize)>,
    /// Largest `Data` payload the current carrier will actually carry.
    ///
    /// The carrier decides this, not the mux: PMTU differs per direction and
    /// per path, and the measured values are not symmetric (see
    /// `docs/mirage-x.md`). A record one byte over the limit is rejected by
    /// `send`, and on the datagram carrier that is a *silent* loss, so the relay
    /// must never build one.
    ///
    /// Shared by every stream because it describes the link, and updated by the
    /// loop whenever the link reports a new figure.
    pub max_chunk: Arc<std::sync::atomic::AtomicUsize>,
}

impl StreamCtx {
    pub fn new(
        queue_depth: usize,
    ) -> (
        Self,
        mpsc::Receiver<ToTunnel>,
        mpsc::UnboundedReceiver<(StreamId, usize)>,
    ) {
        let (tx, rx) = mpsc::channel(queue_depth.max(1));
        let (ctx, crx) = mpsc::unbounded_channel();
        (
            Self {
                to_tunnel: tx,
                consumed: ctx,
                max_chunk: Arc::new(std::sync::atomic::AtomicUsize::new(
                    crate::tunnel::MAX_DATA_CHUNK,
                )),
            },
            rx,
            crx,
        )
    }

    /// Largest payload a `Data` frame may carry right now.
    pub fn max_chunk(&self) -> usize {
        self.max_chunk.load(Ordering::Acquire)
    }

    /// Tell every stream on this tunnel what the carrier will carry.
    ///
    /// Called by the loop after the link reports its budget. Streams read it on
    /// every `writable`, so a shrink takes effect immediately rather than after a
    /// record has already been rejected.
    ///
    /// Shrinks only, exactly like the core's record budget: a retransmit replays
    /// the bytes it issued, so the tunnel can never carry a record larger than
    /// the smallest figure the path has admitted so far. Allowing this to grow
    /// while the budget does not is how a stream ends up with a `Data` frame that
    /// cannot be packed, which the core reports as a reset.
    pub fn set_max_chunk(&self, n: usize) {
        let n = n.clamp(1, crate::tunnel::MAX_DATA_CHUNK);
        self.max_chunk.fetch_min(n, Ordering::AcqRel);
    }
}

/// One stream, as seen by the task relaying a socket on it.
///
/// Two halves held together only until [`split`](Self::split) is called. The
/// trait impls below delegate to whichever half owns the state, so a caller that
/// does not need the split can drive the handle directly.
pub struct StreamHandle {
    reader: StreamReader,
    writer: StreamWriter,
}

impl std::fmt::Debug for StreamHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamHandle")
            .field("id", &self.writer.id)
            .field("credit", &self.writer.credit.load(Ordering::Relaxed))
            .field("closed", &self.writer.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl StreamHandle {
    /// Build a handle plus the shared state the tunnel task must hold.
    ///
    /// Returned as a pair because the two halves must agree on the same
    /// atomics: constructing them separately would allow a handle whose credit
    /// no one ever grants.
    pub fn new(
        ctx: StreamCtx,
        id: StreamId,
        initial_credit: u32,
        max_credit: u32,
    ) -> (Self, StreamShared) {
        let (tx, rx) = mpsc::unbounded_channel();
        let credit = Arc::new(AtomicU32::new(initial_credit));
        let wake = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));
        let handle = Self {
            reader: StreamReader {
                id,
                ctx: ctx.clone(),
                from_stream: rx,
            },
            writer: StreamWriter {
                id,
                ctx,
                credit: credit.clone(),
                wake: wake.clone(),
                closed: closed.clone(),
            },
        };
        let shared = StreamShared {
            id,
            inbound: tx,
            credit,
            max_credit,
            wake,
            closed,
        };
        (handle, shared)
    }

    /// Split into the two halves the pump drives concurrently.
    pub fn split(self) -> (StreamReader, StreamWriter) {
        (self.reader, self.writer)
    }

    pub fn id(&self) -> StreamId {
        self.writer.id
    }

    /// Credit left, unbounded by the chunk size. The pump clamps to one frame.
    pub fn credit(&self) -> u32 {
        self.writer.credit()
    }

    pub fn is_closed(&self) -> bool {
        self.writer.is_closed()
    }
}

#[async_trait]
impl TunnelReader for StreamHandle {
    async fn read(&mut self) -> Result<Option<Vec<u8>>, RelayError> {
        self.reader.read().await
    }
}

#[async_trait]
impl TunnelWriter for StreamHandle {
    fn writable(&self) -> usize {
        self.writer.writable()
    }

    async fn wait_writable(&mut self) {
        self.writer.wait_writable().await;
    }

    fn is_terminal(&self) -> bool {
        self.writer.is_terminal()
    }

    async fn write(&mut self, buf: &[u8]) -> Result<(), RelayError> {
        self.writer.write(buf).await
    }

    async fn fin(&mut self) -> Result<(), RelayError> {
        self.writer.fin().await
    }

    async fn reset(&mut self, reason: &str) {
        self.writer.reset(reason).await;
    }
}

/// The read half of a stream: bytes coming from the peer.
pub struct StreamReader {
    id: StreamId,
    ctx: StreamCtx,
    from_stream: mpsc::UnboundedReceiver<FromStream>,
}

impl std::fmt::Debug for StreamReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamReader")
            .field("id", &self.id)
            .finish()
    }
}

impl StreamReader {
    pub fn id(&self) -> StreamId {
        self.id
    }
}

#[async_trait]
impl TunnelReader for StreamReader {
    async fn read(&mut self) -> Result<Option<Vec<u8>>, RelayError> {
        match self.from_stream.recv().await {
            Some(FromStream::Data(bytes)) => {
                // Consumption is reported *now*, not on arrival, so the peer's
                // window tracks what the socket actually accepted. Reporting on
                // arrival would let a stalled consumer grow the buffer without
                // bound.
                let _ = self.ctx.consumed.send((self.id, bytes.len()));
                Ok(Some(bytes))
            }
            Some(FromStream::Fin) => Ok(None),
            Some(FromStream::Reset(reason)) => Err(RelayError::Tunnel(reason)),
            // The tunnel task dropped the sender: the session is gone, and a
            // relay that kept waiting would hold the socket open forever.
            None => Err(RelayError::Tunnel("tunnel đã đóng".into())),
        }
    }
}

/// The write half of a stream: bytes going to the peer, and the credit for them.
pub struct StreamWriter {
    id: StreamId,
    ctx: StreamCtx,
    credit: Arc<AtomicU32>,
    wake: Arc<Notify>,
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for StreamWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamWriter")
            .field("id", &self.id)
            .field("credit", &self.credit.load(Ordering::Relaxed))
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl StreamWriter {
    pub fn id(&self) -> StreamId {
        self.id
    }

    pub fn credit(&self) -> u32 {
        self.credit.load(Ordering::Acquire)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

#[async_trait]
impl TunnelWriter for StreamWriter {
    fn writable(&self) -> usize {
        if self.is_closed() {
            return 0;
        }
        // Capped by what the *carrier* will carry, not by the mux's frame limit:
        // PMTU differs per direction and per path, and on the datagram carrier a
        // record one byte over is dropped silently. The record budget is the
        // second cap because the mux header is already spent by the time these
        // bytes become a frame.
        let credit = self.credit.load(Ordering::Acquire) as usize;
        credit
            .min(self.ctx.max_chunk())
            .min(crate::tunnel::MAX_DATA_CHUNK)
    }

    async fn wait_writable(&mut self) {
        loop {
            if self.is_closed() || self.credit() > 0 {
                return;
            }
            // `notify_one` stores a permit when there is no waiter, so a grant
            // that lands between the check above and this await is not lost.
            self.wake.notified().await;
        }
    }

    /// A closed stream is finished, not merely stalled: the mux will never grant
    /// credit for it again and `writable` is pinned at zero.
    fn is_terminal(&self) -> bool {
        self.is_closed()
    }

    /// Deliver every byte of `buf`, or fail.
    ///
    /// Two bounds decide how much goes in one frame: the peer's credit and what one
    /// record can carry. Clamping to only the first of those is the classic
    /// half-truncation: a caller that passes more than one frame's worth would get
    /// `Ok` for the part that fitted and lose the rest, so a 4 KiB write on a 1 KiB
    /// path would corrupt the stream in a way no log line explains. And a frame
    /// bigger than the record budget cannot be packed at all — the core's only
    /// honest answer for it is a reset. So the loop waits, spends, and comes back for
    /// the remainder.
    async fn write(&mut self, buf: &[u8]) -> Result<(), RelayError> {
        let mut off = 0usize;
        while off < buf.len() {
            if self.is_closed() {
                return Err(RelayError::Tunnel("luồng đã đóng".into()));
            }
            // `writable` already includes both caps, and reading it here rather than
            // at the start of the call is what lets a window shrink mid-write: the
            // frames that follow are sized against the new figure.
            let cap = self.writable();
            if cap == 0 {
                // Flow control, not an error. `wait_writable` returns on credit or on
                // close, and the check at the top of the next turn tells them apart.
                self.wait_writable().await;
                continue;
            }
            let take = (buf.len() - off).min(cap);
            let want =
                u32::try_from(take).map_err(|_| RelayError::Tunnel("chunk vượt u32".into()))?;
            // Spend the credit with a compare-exchange loop so two concurrent
            // writers can never both spend the last bytes. There is only one writer
            // per stream today, but the atomic makes the invariant local instead of
            // depending on that assumption.
            let mut granted = 0u32;
            loop {
                let current = self.credit.load(Ordering::Acquire);
                if current == 0 {
                    // Credit ran out between `writable` and here. Nothing has been
                    // sent, so the turn simply restarts and waits for a grant.
                    break;
                }
                // The grant may be smaller than the frame planned: the bytes beyond
                // it were never paid for, so they stay in the buffer for the next
                // turn instead of riding along unpaid.
                let offer = want.min(current);
                if self
                    .credit
                    .compare_exchange(
                        current,
                        current - offer,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    granted = offer;
                    break;
                }
            }
            if granted == 0 {
                self.wait_writable().await;
                continue;
            }
            let n = granted as usize;
            if self
                .ctx
                .to_tunnel
                .send(ToTunnel::Data {
                    id: self.id,
                    bytes: buf[off..off + n].to_vec(),
                })
                .await
                .is_err()
            {
                // The bytes never reached the tunnel, so the credit must go back or
                // the stream would appear to have room it spent on nothing.
                self.credit.fetch_add(granted, Ordering::AcqRel);
                return Err(RelayError::Tunnel("tunnel task đã chết".into()));
            }
            off += n;
        }
        Ok(())
    }

    async fn fin(&mut self) -> Result<(), RelayError> {
        self.ctx
            .to_tunnel
            .send(ToTunnel::Fin { id: self.id })
            .await
            .map_err(|_| RelayError::Tunnel("tunnel task đã chết".into()))
    }

    async fn reset(&mut self, reason: &str) {
        // Best effort: the tunnel may already be gone, and a reset has nothing
        // to report if it cannot be delivered.
        let _ = self
            .ctx
            .to_tunnel
            .send(ToTunnel::Reset {
                id: self.id,
                reason: reason.to_string(),
            })
            .await;
    }
}

/// The tunnel task's half of one stream.
#[derive(Debug)]
pub struct StreamShared {
    id: StreamId,
    inbound: mpsc::UnboundedSender<FromStream>,
    credit: Arc<AtomicU32>,
    max_credit: u32,
    wake: Arc<Notify>,
    closed: Arc<AtomicBool>,
}

impl StreamShared {
    pub fn id(&self) -> StreamId {
        self.id
    }

    /// Deliver bytes from the peer to the relay task.
    ///
    /// Never waits: the channel is unbounded, because the bound that matters is
    /// the peer's credit and not a channel capacity. A bounded channel here would
    /// force the tunnel loop to either block on one slow consumer (stalling
    /// every other stream) or drop a chunk — and the mux has no retransmission,
    /// so a dropped chunk is a silently corrupted stream rather than a lost
    /// packet.
    ///
    /// The `Err` arm therefore means one thing only: nobody is left to read. It is
    /// not a reason to retry and not a reason to ignore — the caller must end the
    /// stream, or the peer keeps paying credit for bytes that go nowhere.
    ///
    /// Unbounded is not uncontrolled. The peer can only send what its credit allows
    /// and credit is returned only when the socket consumes, so the worst case is one
    /// window (`max_credit`, 1 MiB by default) of buffered bytes per stalled stream.
    pub fn deliver(&self, bytes: Vec<u8>) -> Result<(), RelayError> {
        self.inbound
            .send(FromStream::Data(bytes))
            .map_err(|_| RelayError::Tunnel("relay task đã chết".into()))
    }

    /// `Fin` for a receiver that is gone still means the stream is over. Kept
    /// separate from [`deliver`](Self::deliver) so the caller can tell a lost
    /// payload from a clean end.
    pub fn deliver_fin(&self) -> Result<(), RelayError> {
        self.inbound
            .send(FromStream::Fin)
            .map_err(|_| RelayError::Tunnel("relay task đã chết".into()))
    }

    pub fn deliver_reset(&self, reason: String) {
        let _ = self.inbound.send(FromStream::Reset(reason));
        self.close();
    }

    /// A `Window` frame arrived.
    ///
    /// Clamped at `max_credit`: a forged or buggy grant that adds 4 GiB must not
    /// let the socket read unboundedly.
    pub fn grant(&self, amount: u32) {
        let _ = self
            .credit
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_add(amount).min(self.max_credit))
            });
        // Waking unconditionally is correct and cheap: `notify_one` is a no-op
        // without a waiter and stores at most one permit, so an idle stream does
        // not accumulate wake-ups.
        self.wake.notify_one();
    }

    /// Overwrite the credit with the mux's authoritative figure.
    ///
    /// Used after a `Window` or an `OpenOk`. Setting rather than adding is what
    /// keeps this counter a cache of the mux's number instead of a second,
    /// slowly-diverging accounting of the same thing.
    pub fn set_credit(&self, amount: u32) {
        self.credit
            .store(amount.min(self.max_credit), Ordering::Release);
        self.wake.notify_one();
    }

    pub fn max_credit(&self) -> u32 {
        self.max_credit
    }

    pub fn credit(&self) -> u32 {
        self.credit.load(Ordering::Acquire)
    }

    /// Mark the stream dead. Idempotent, because both the relay and the tunnel
    /// task can discover it at the same time.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        // Wake a waiter that is about to sleep on a stream that is gone.
        self.wake.notify_one();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    fn sid(n: u32) -> StreamId {
        StreamId::from_client(n).expect("id")
    }

    struct Rig {
        handle: StreamHandle,
        shared: StreamShared,
        to_tunnel: mpsc::Receiver<ToTunnel>,
        consumed: mpsc::UnboundedReceiver<(StreamId, usize)>,
    }

    fn rig(credit: u32, max_credit: u32) -> Rig {
        let (ctx, to_tunnel, consumed) = StreamCtx::new(16);
        let (handle, shared) = StreamHandle::new(ctx, sid(0), credit, max_credit);
        Rig {
            handle,
            shared,
            to_tunnel,
            consumed,
        }
    }

    #[tokio::test]
    async fn a_write_spends_exactly_its_length_and_reaches_the_tunnel() {
        let mut r = rig(1000, 4096);
        r.handle.write(b"hello").await.expect("write");
        assert_eq!(r.handle.credit(), 995);
        match r.to_tunnel.recv().await.expect("msg") {
            ToTunnel::Data { id, bytes } => {
                assert_eq!(id, sid(0));
                assert_eq!(bytes, b"hello");
            }
            other => panic!("phải là Data, nhận {other:?}"),
        }
        assert_eq!(r.shared.credit(), 995, "hai nửa phải thấy cùng một con số");
    }

    #[tokio::test]
    async fn a_write_bigger_than_the_grant_finishes_when_the_grant_arrives() {
        // The contract is "all of it, or an error". Answering a longer buffer by
        // sending the part that fitted would report success for bytes that never
        // left the process, which is a truncated stream with a clean exit code —
        // and a frame larger than the record budget cannot be packed at all, so the
        // alternative to waiting is a reset.
        let mut r = rig(4, 4096);
        let handle = std::mem::replace(&mut r.handle, rig(4, 4096).handle);
        let task = tokio::spawn(async move {
            let mut handle = handle;
            handle.write(b"0123456789").await
        });
        match timeout(Duration::from_secs(1), r.to_tunnel.recv())
            .await
            .expect("phải có frame đầu tiên")
            .expect("kênh")
        {
            ToTunnel::Data { bytes, .. } => assert_eq!(bytes, b"0123"),
            other => panic!("phải là Data, nhận {other:?}"),
        }
        assert_eq!(r.shared.credit(), 0, "chưa cấp thêm thì chưa gửi tiếp");
        r.shared.grant(6);
        match timeout(Duration::from_secs(1), r.to_tunnel.recv())
            .await
            .expect("phải có frame thứ hai")
            .expect("kênh")
        {
            ToTunnel::Data { bytes, .. } => assert_eq!(bytes, b"456789"),
            other => panic!("phải là Data, nhận {other:?}"),
        }
        timeout(Duration::from_secs(1), task)
            .await
            .expect("write phải xong sau khi đủ credit")
            .expect("join")
            .expect("không hỏng");
        assert!(r.consumed.try_recv().is_err(), "ghi không phải tiêu thụ");
    }

    #[tokio::test]
    async fn a_write_with_no_credit_waits_instead_of_sending_for_free() {
        // Unpaid bytes must never reach the wire: the peer's window is the
        // agreement. Erroring here would turn an ordinary flow-control pause into a
        // stream failure, so the writer waits for a grant instead.
        let mut r = rig(0, 4096);
        let handle = std::mem::replace(&mut r.handle, rig(0, 4096).handle);
        let task = tokio::spawn(async move {
            let mut handle = handle;
            handle.write(b"x").await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            r.to_tunnel.try_recv().is_err(),
            "hết credit thì chưa được gửi gì"
        );
        assert_eq!(r.shared.credit(), 0);
        r.shared.grant(1);
        assert!(matches!(
            timeout(Duration::from_secs(1), r.to_tunnel.recv()).await,
            Ok(Some(ToTunnel::Data { .. }))
        ));
        timeout(Duration::from_secs(1), task)
            .await
            .expect("write phải xong khi được cấp")
            .expect("join")
            .expect("không hỏng");
    }

    #[tokio::test]
    async fn waiting_for_credit_is_woken_by_a_grant_and_not_lost_to_a_race() {
        // The permit-on-notify property: a grant landing between the check and
        // the await must still wake the waiter.
        let mut r = rig(0, 4096);
        let handle = std::mem::replace(&mut r.handle, rig(0, 4096).handle);
        let waiter = tokio::spawn(async move {
            let mut handle = handle;
            handle.wait_writable().await;
            handle.writable()
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        r.shared.grant(500);
        let seen = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("phải được đánh thức")
            .expect("join");
        assert_eq!(seen, 500);
    }

    #[tokio::test]
    async fn a_grant_already_applied_before_the_wait_returns_immediately() {
        let mut r = rig(0, 4096);
        r.shared.grant(10);
        tokio::time::timeout(Duration::from_millis(100), r.handle.wait_writable())
            .await
            .expect("không được treo khi đã có credit");
    }

    #[tokio::test]
    async fn closing_wakes_a_waiter_so_it_does_not_hold_the_socket_forever() {
        let mut r = rig(0, 4096);
        let handle = std::mem::replace(&mut r.handle, rig(0, 4096).handle);
        let waiter = tokio::spawn(async move {
            let mut handle = handle;
            handle.wait_writable().await;
            handle.writable()
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        r.shared.close();
        let seen = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("đóng phải đánh thức")
            .expect("join");
        assert_eq!(seen, 0);
    }

    #[tokio::test]
    async fn a_grant_is_clamped_at_the_ceiling() {
        // A forged Window that promises 4 GiB must not let the socket read
        // unboundedly; the ceiling is what the relay can promise to buffer.
        let r = rig(0, 1024);
        r.shared.grant(u32::MAX);
        assert_eq!(r.shared.credit(), 1024);
    }

    #[tokio::test]
    async fn two_grants_accumulate_up_to_the_ceiling() {
        let r = rig(0, 1000);
        r.shared.grant(400);
        r.shared.grant(400);
        assert_eq!(r.shared.credit(), 800);
        r.shared.grant(400);
        assert_eq!(r.shared.credit(), 1000, "không vượt trần");
    }

    #[tokio::test]
    async fn delivered_bytes_arrive_in_order_and_a_fin_ends_the_read() {
        let mut r = rig(0, 4096);
        r.shared.deliver(b"abc".to_vec()).expect("deliver");
        r.shared.deliver(b"def".to_vec()).expect("deliver");
        r.shared.deliver_fin().expect("fin");
        assert_eq!(
            r.handle.read().await.expect("read").as_deref(),
            Some(&b"abc"[..])
        );
        assert_eq!(
            r.handle.read().await.expect("read").as_deref(),
            Some(&b"def"[..])
        );
        assert_eq!(
            r.handle.read().await.expect("read"),
            None,
            "Fin phải thành EOF"
        );
    }

    #[tokio::test]
    async fn consuming_a_chunk_is_reported_so_the_peer_gets_credit_back() {
        // Grant-on-consume is the whole flow-control design. Reporting on arrival
        // instead would turn a stalled consumer into an unbounded buffer.
        let mut r = rig(0, 4096);
        r.shared.deliver(b"12345".to_vec()).expect("deliver");
        assert!(r.consumed.try_recv().is_err(), "chưa tiêu thụ thì chưa báo");
        r.handle.read().await.expect("read");
        let (id, n) = r.consumed.try_recv().expect("phải báo tiêu thụ");
        assert_eq!(id, sid(0));
        assert_eq!(n, 5);
    }

    #[tokio::test]
    async fn a_peer_reset_becomes_a_tunnel_error_not_a_clean_eof() {
        // The distinction reaches the user: a reset must not look like a normal
        // end of response.
        let mut r = rig(0, 4096);
        r.shared.deliver_reset("peer Rst".into());
        assert!(matches!(
            r.handle.read().await,
            Err(RelayError::Tunnel(msg)) if msg.contains("Rst")
        ));
        assert!(r.handle.is_closed());
    }

    #[tokio::test]
    async fn a_dead_tunnel_task_ends_the_read_instead_of_hanging() {
        let mut r = rig(0, 4096);
        drop(r.shared);
        assert!(matches!(r.handle.read().await, Err(RelayError::Tunnel(_))));
    }

    #[tokio::test]
    async fn a_closed_stream_is_terminal_not_merely_stalled() {
        // Cái bắt buộc để pump thoát vòng credit: writer đã đóng thì `wait_writable` trả
        // lời tức thì (đóng luồng phải đánh thức người chờ), nên "hết credit" và "luồng
        // chết" trông y như nhau nếu thiếu cờ này — và pump quay vòng vĩnh viễn.
        let mut r = rig(0, 4096);
        assert!(!r.handle.is_terminal(), "chờ grant thì luồng vẫn còn sống");
        r.shared.close();
        assert!(r.handle.is_terminal());
        assert_eq!(r.handle.writable(), 0);
        timeout(Duration::from_millis(50), r.handle.wait_writable())
            .await
            .expect("luồng đóng thì không được chờ nữa");
    }

    #[tokio::test]
    async fn a_closed_stream_reports_zero_writable_so_the_pump_stops_reading() {
        let mut r = rig(1000, 4096);
        assert_eq!(r.handle.writable(), 1000);
        r.shared.close();
        assert_eq!(r.handle.writable(), 0);
        assert!(r.handle.write(b"x").await.is_err());
    }

    #[tokio::test]
    async fn fin_and_reset_reach_the_tunnel_with_the_right_kind() {
        let mut r = rig(100, 4096);
        r.handle.fin().await.expect("fin");
        assert!(matches!(
            r.to_tunnel.recv().await,
            Some(ToTunnel::Fin { .. })
        ));
        r.handle.reset("boom").await;
        match r.to_tunnel.recv().await.expect("reset") {
            ToTunnel::Reset { reason, .. } => assert_eq!(reason, "boom"),
            other => panic!("phải là Reset, nhận {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_empty_write_is_not_an_error_and_spends_nothing() {
        // `Data` frames must never be empty (an empty body is a `Fin`), and a
        // zero-byte socket read must not become a protocol frame.
        let mut r = rig(100, 4096);
        r.handle.write(b"").await.expect("empty");
        assert_eq!(r.handle.credit(), 100);
        assert!(r.to_tunnel.try_recv().is_err(), "không được gửi frame rỗng");
    }

    #[tokio::test]
    async fn closing_is_idempotent_because_both_sides_can_discover_it() {
        let r = rig(0, 4096);
        r.shared.close();
        r.shared.close();
        assert!(r.shared.is_closed());
    }

    #[tokio::test]
    async fn a_failed_send_returns_the_credit_it_spent() {
        // Otherwise a stream whose tunnel task died mid-write would appear to
        // have less room than it does, and the pump would stall on a phantom.
        let mut r = rig(100, 4096);
        drop(r.to_tunnel);
        // Drain the dropped receiver's sender so the send fails rather than
        // blocking on a full channel.
        let _ = r.handle.write(b"xxxxx").await;
        assert_eq!(r.handle.credit(), 100, "credit phải được hoàn khi gửi hỏng");
    }

    #[tokio::test]
    async fn splitting_gives_two_halves_that_share_the_same_credit() {
        // The split must be a real one: the reader keeps the channel and the
        // writer keeps the credit, and a grant to the shared view is visible to
        // the split writer.
        let r = rig(10, 4096);
        let (reader, writer) = r.handle.split();
        assert_eq!(writer.credit(), 10);
        r.shared.grant(5);
        assert_eq!(writer.credit(), 15);
        assert_eq!(reader.id(), sid(0));
    }
}
