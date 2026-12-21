//! Per-stream state and flow-control accounting.
//!
//! # Why credit, not a window
//!
//! A mux over a lossy carrier cannot use a TCP-style sliding window without
//! also implementing retransmission timers for the window updates, and then it
//! has rebuilt TCP. Absolute credit is simpler and self-correcting: the receiver
//! says "you may have sent this many more bytes than I have consumed", the
//! sender subtracts as it sends and adds as grants arrive. A lost `Window` frame
//! is recovered by the next one, because grants are *cumulative in effect* — the
//! receiver re-sends the current credit level, not the delta.
//!
//! # Why the grant is returned on consume, not on arrival
//!
//! This is the whole point. Granting on arrival means the mux absorbs whatever
//! the peer sends, so a stream whose consumer is asleep (a paused download, a
//! stuck HTTP request) grows a buffer until the daemon is killed. Granting on
//! consume makes the daemon's memory a constant: `initial_credit` per stream,
//! times the number of streams, and nothing more.
//!
//! The cost is that a slow consumer slows the sender, which is exactly what TCP
//! would have done one hop earlier. That is not a regression; it is the
//! back-pressure doing its job in the only place that can see it.

use crate::frame::StreamId;

/// Flow-control defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamConfig {
    /// Bytes the peer may send before any grant. Bounds per-stream buffering.
    pub initial_credit: u32,
    /// Ceiling on outstanding credit in one direction.
    ///
    /// A peer that sends `Window(u32::MAX)` must not be able to make the sender
    /// believe it has 4 GiB of room; that would turn one forged frame into an
    /// unbounded burst. `max_credit` is what the sender clamps against.
    pub max_credit: u32,
    /// Fraction of the window that must accumulate before a grant is sent.
    ///
    /// Sending a grant per byte would double the frame count of a bulk
    /// transfer; sending one only at zero would stall it every window.
    pub grant_threshold_divisor: u32,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            // 256 KiB. Enough for a full window of a normal ADSL path, small
            // enough that a hundred stalled streams cost 25 MB, not 2.5 GB.
            initial_credit: 256 * 1024,
            max_credit: 1024 * 1024,
            grant_threshold_divisor: 2,
        }
    }
}

impl StreamConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.initial_credit == 0 {
            return Err("initial_credit phải > 0");
        }
        if self.max_credit < self.initial_credit {
            return Err("max_credit phải >= initial_credit");
        }
        if self.grant_threshold_divisor == 0 {
            return Err("grant_threshold_divisor phải > 0");
        }
        Ok(())
    }

    fn grant_threshold(&self) -> u32 {
        (self.initial_credit / self.grant_threshold_divisor).max(1)
    }
}

/// Where a stream is in its lifecycle.
///
/// Four states rather than two because half-close is not an edge case: an
/// HTTP/1.0 client sends its request and closes its write side while still
/// reading the response, and collapsing that to "closed" would drop the
/// response that has not arrived yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Both directions open.
    Open,
    /// This side sent `Fin`. May still receive.
    LocalFin,
    /// Peer sent `Fin`. May still send.
    RemoteFin,
    /// Both directions finished. Safe to forget the id.
    Closed,
    /// Torn down by a reset. No further frames are legal.
    Reset,
}

impl State {
    pub fn is_terminal(self) -> bool {
        matches!(self, State::Closed | State::Reset)
    }

    fn after_local_fin(self) -> State {
        match self {
            State::RemoteFin => State::Closed,
            State::Open => State::LocalFin,
            // A `Fin` after `Fin` is a duplicate from a lost ack path; a `Fin`
            // after `Rst` is a peer that did not see the reset yet. Neither
            // changes anything.
            other => other,
        }
    }

    fn after_remote_fin(self) -> State {
        match self {
            State::LocalFin => State::Closed,
            State::Open => State::RemoteFin,
            other => other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// The peer sent more bytes than its credit allowed.
    CreditExceeded { credit: u32, wanted: u32 },
    /// Local caller tried to send with no credit left.
    NoCredit { credit: u32 },
    /// A frame arrived for a stream that cannot accept it in its state.
    WrongState {
        state: State,
        kind: crate::frame::Kind,
    },
    /// A frame arrived for a stream id this side never opened and is not
    /// allowed to accept (wrong initiator bit).
    UnknownStream(StreamId),
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamError::CreditExceeded { credit, wanted } => {
                write!(f, "vượt credit: còn {credit}, muốn gửi {wanted}")
            }
            StreamError::NoCredit { credit } => write!(f, "hết credit: còn {credit} byte"),
            StreamError::WrongState { state, kind } => {
                write!(f, "frame {kind:?} không hợp lệ ở trạng thái {state:?}")
            }
            StreamError::UnknownStream(id) => write!(f, "luồng không tồn tại: {id:?}"),
        }
    }
}

impl std::error::Error for StreamError {}

#[derive(Debug, Clone)]
pub struct Stream {
    id: StreamId,
    state: State,
    /// Bytes this side may still send.
    send_credit: u32,
    /// Bytes received but not yet consumed by the application.
    buffered: u32,
    /// Bytes consumed since the last grant was emitted, for the threshold.
    ungranted: u32,
    /// bytes/s counters, monotonic, for the stats screen.
    sent: u64,
    received: u64,
    config: StreamConfig,
}

impl Stream {
    pub fn new(id: StreamId, state: State, config: StreamConfig) -> Self {
        Self {
            id,
            state,
            send_credit: config.initial_credit,
            buffered: 0,
            ungranted: 0,
            sent: 0,
            received: 0,
            config,
        }
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn send_credit(&self) -> u32 {
        self.send_credit
    }

    pub fn buffered(&self) -> u32 {
        self.buffered
    }

    pub fn sent(&self) -> u64 {
        self.sent
    }

    pub fn received(&self) -> u64 {
        self.received
    }

    /// How many bytes the caller may send right now.
    pub fn writable(&self) -> u32 {
        if self.state.is_terminal() || matches!(self.state, State::LocalFin) {
            0
        } else {
            self.send_credit
        }
    }

    /// Reserve credit for `len` bytes.
    pub fn reserve(&mut self, len: usize) -> Result<(), StreamError> {
        if matches!(self.state, State::LocalFin) {
            return Err(StreamError::WrongState {
                state: self.state,
                kind: crate::frame::Kind::Data,
            });
        }
        let wanted = u32::try_from(len).map_err(|_| StreamError::CreditExceeded {
            credit: self.send_credit,
            wanted: u32::MAX,
        })?;
        if wanted > self.send_credit {
            return Err(StreamError::NoCredit {
                credit: self.send_credit,
            });
        }
        self.send_credit -= wanted;
        self.sent = self.sent.saturating_add(u64::from(wanted));
        Ok(())
    }

    /// Apply a grant from the peer.
    ///
    /// Clamped to `max_credit`: a forged or buggy grant must not be able to
    /// promise more room than the sender could ever use.
    pub fn grant(&mut self, amount: u32) -> u32 {
        let room = self
            .config
            .max_credit
            .saturating_sub(self.send_credit)
            .min(amount);
        self.send_credit = self.send_credit.saturating_add(room);
        room
    }

    /// Note bytes that arrived. Returns the error if they exceeded credit.
    pub fn note_received(&mut self, len: usize) -> Result<(), StreamError> {
        // A reset stream must not buffer: the bytes have no consumer, so
        // accepting them would be pure memory growth driven by the peer.
        if self.state.is_terminal() {
            return Err(StreamError::WrongState {
                state: self.state,
                kind: crate::frame::Kind::Data,
            });
        }
        let n = u32::try_from(len).map_err(|_| StreamError::CreditExceeded {
            credit: self.config.initial_credit,
            wanted: u32::MAX,
        })?;
        // The invariant the credit system exists to maintain: the peer cannot
        // have more in flight than it was granted. Deriving it from both sides
        // gives `buffered + ungranted <= initial_credit`, where `ungranted` is
        // what the application consumed but this side has not yet turned into a
        // `Window`. Bytes already granted are *not* in the sum: the grant moved
        // them from `ungranted` to the peer's balance, which is exactly the
        // allowance they may be sent back under, so counting them again would
        // double the limit.
        let allowance = self.config.initial_credit.saturating_sub(self.ungranted);
        let outstanding = self.buffered.saturating_add(n);
        if outstanding > allowance {
            return Err(StreamError::CreditExceeded {
                credit: allowance.saturating_sub(self.buffered),
                wanted: n,
            });
        }
        self.buffered = outstanding;
        self.received = self.received.saturating_add(u64::from(n));
        Ok(())
    }

    /// The application consumed `n` bytes, so the credit can be returned.
    ///
    /// Returns the amount to put in a `Window` frame, or `None` if the
    /// accumulated grant is below the threshold. Returning the amount rather
    /// than emitting the frame keeps this crate free of the frame encoding.
    pub fn consumed(&mut self, n: usize) -> Option<u32> {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        let n = n.min(self.buffered);
        self.buffered -= n;
        self.ungranted = self.ungranted.saturating_add(n);
        if self.ungranted >= self.config.grant_threshold() {
            let grant = self.ungranted;
            self.ungranted = 0;
            Some(grant)
        } else {
            None
        }
    }

    /// Flush any accumulated grant, for when the stream is about to go idle and
    /// the threshold will never be reached.
    pub fn take_pending_grant(&mut self) -> Option<u32> {
        if self.ungranted == 0 {
            None
        } else {
            let grant = self.ungranted;
            self.ungranted = 0;
            Some(grant)
        }
    }

    pub fn local_fin(&mut self) -> Result<(), StreamError> {
        if matches!(self.state, State::LocalFin | State::Closed) {
            return Err(StreamError::WrongState {
                state: self.state,
                kind: crate::frame::Kind::Fin,
            });
        }
        self.state = self.state.after_local_fin();
        Ok(())
    }

    pub fn remote_fin(&mut self) -> Result<(), StreamError> {
        if self.state.is_terminal() {
            return Err(StreamError::WrongState {
                state: self.state,
                kind: crate::frame::Kind::Fin,
            });
        }
        self.state = self.state.after_remote_fin();
        Ok(())
    }

    pub fn reset(&mut self) {
        self.state = State::Reset;
        self.send_credit = 0;
        self.buffered = 0;
        self.ungranted = 0;
    }

    /// Whether the id may be forgotten: any terminal state.
    ///
    /// Terminal means *retire the id*: `Closed` (both fins) and `Reset` (aborted) are both
    /// finished, and an id is never reused, so nothing downstream can mistake it for a live
    /// stream. Excluding `Reset` here used to be the rule, and it leaked: no timer ever evicted
    /// those tombstones, `Mux::open` counts every entry against `max_streams`, so a tunnel that
    /// saw `max_streams` aborted connections — a browser closing tabs, a target refusing, a
    /// client vanishing before `OpenOk` — could never open another stream again.
    pub fn should_forget(&self) -> bool {
        self.state.is_terminal()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Kind, StreamId};

    fn cfg() -> StreamConfig {
        StreamConfig {
            initial_credit: 1024,
            max_credit: 4096,
            grant_threshold_divisor: 2,
        }
    }

    fn stream() -> Stream {
        Stream::new(StreamId::from_client(0).unwrap(), State::Open, cfg())
    }

    #[test]
    fn a_fresh_stream_may_send_exactly_its_initial_credit() {
        let mut s = stream();
        assert_eq!(s.writable(), 1024);
        s.reserve(1024).expect("đúng hạn mức");
        assert_eq!(s.writable(), 0);
        // And not one byte more: that is the entire contract.
        assert_eq!(s.reserve(1), Err(StreamError::NoCredit { credit: 0 }));
        assert_eq!(s.sent(), 1024);
    }

    #[test]
    fn a_partial_reserve_leaves_the_rest_available() {
        let mut s = stream();
        s.reserve(100).expect("reserve");
        assert_eq!(s.writable(), 924);
    }

    #[test]
    fn a_grant_refills_but_never_past_the_ceiling() {
        let mut s = stream();
        s.reserve(1024).expect("dùng hết");
        assert_eq!(s.grant(500), 500);
        assert_eq!(s.writable(), 500);
        // A grant larger than the ceiling is clamped, not honoured: otherwise
        // one forged Window frame buys an unbounded burst.
        s.reserve(500).expect("dùng hết lần nữa");
        assert_eq!(s.grant(u32::MAX), 4096);
        assert_eq!(s.writable(), 4096);
    }

    #[test]
    fn the_peer_cannot_exceed_the_credit_it_was_given() {
        let mut s = stream();
        s.note_received(1024).expect("đúng hạn mức");
        assert_eq!(
            s.note_received(1),
            Err(StreamError::CreditExceeded {
                credit: 0,
                wanted: 1
            })
        );
    }

    #[test]
    fn consuming_returns_credit_and_the_peer_may_then_send_more() {
        let mut s = stream();
        s.note_received(1024).expect("nhận");
        // Nothing is granted until the threshold (half the window).
        assert_eq!(s.consumed(100), None);
        assert_eq!(s.consumed(412), Some(512));
        // And the peer's budget really did grow.
        s.note_received(512).expect("sau khi cấp lại credit");
    }

    #[test]
    fn a_second_full_window_is_accepted_after_the_first_was_granted() {
        // The bug this pins: `ungranted` resets to zero when the grant is sent,
        // so an allowance computed as `initial + ungranted` collapses back to one
        // window *minus* what was already granted. The peer, which added the
        // grant to its balance, then sends a full window and is refused — a
        // stream that dies after exactly one window of traffic.
        let mut s = stream();
        s.note_received(1024).expect("cửa sổ đầu");
        assert_eq!(s.consumed(1024), Some(1024), "grant cả cửa sổ");
        // The peer now has its full window back and uses it.
        s.note_received(1024)
            .expect("cửa sổ thứ hai phải được nhận");
        assert_eq!(s.buffered(), 1024);
        // And again, indefinitely: a bulk transfer must never stall at a window
        // boundary.
        for round in 0..20 {
            assert_eq!(s.consumed(1024), Some(1024), "lần {round}");
            s.note_received(1024).expect("lần sau");
        }
    }

    #[test]
    fn a_slow_consumer_bounds_memory_instead_of_buffering_without_limit() {
        // The property the design is for: whatever the peer does, the stream
        // holds at most one window.
        let mut s = stream();
        for _ in 0..1000 {
            if s.note_received(1024).is_err() {
                break;
            }
        }
        assert_eq!(s.buffered(), 1024, "không được vượt một cửa sổ");
    }

    #[test]
    fn the_final_grant_can_be_flushed_below_the_threshold() {
        let mut s = stream();
        s.note_received(1024).expect("nhận");
        assert_eq!(s.consumed(100), None);
        assert_eq!(s.take_pending_grant(), Some(100));
        assert_eq!(s.take_pending_grant(), None, "không cấp lại hai lần");
    }

    #[test]
    fn a_half_close_keeps_the_other_direction_usable() {
        // The HTTP/1.0 shape: request sent, write side closed, response still
        // expected. Treating the stream as dead here would drop the response.
        let mut s = stream();
        s.local_fin().expect("fin");
        assert_eq!(s.state(), State::LocalFin);
        assert_eq!(s.writable(), 0, "không gửi thêm sau Fin");
        assert!(s.note_received(10).is_ok(), "vẫn phải nhận được");
        s.remote_fin().expect("fin đối ứng");
        assert_eq!(s.state(), State::Closed);
        assert!(s.should_forget());
    }

    #[test]
    fn a_peer_fin_first_is_handled_the_same_way() {
        let mut s = stream();
        s.remote_fin().expect("fin");
        assert_eq!(s.state(), State::RemoteFin);
        assert!(s.writable() > 0, "vẫn gửi được");
        s.local_fin().expect("fin");
        assert_eq!(s.state(), State::Closed);
    }

    #[test]
    fn a_double_fin_is_an_error_not_a_state_change() {
        // Duplicates arrive on a lossy carrier; the caller decides to ignore
        // them, but the stream must not pretend the second one advanced.
        let mut s = stream();
        s.local_fin().expect("fin");
        assert!(s.local_fin().is_err());
        assert_eq!(s.state(), State::LocalFin);
    }

    #[test]
    fn a_reset_voids_both_directions_at_once() {
        let mut s = stream();
        s.note_received(500).expect("nhận");
        s.reset();
        assert_eq!(s.state(), State::Reset);
        assert_eq!(s.writable(), 0);
        assert_eq!(s.buffered(), 0, "không giữ byte của luồng đã reset");
        assert!(
            s.should_forget(),
            "Reset là trạng thái cuối: giữ lại là rò chỗ trong max_streams"
        );
    }

    #[test]
    fn a_reset_stream_refuses_further_data() {
        let mut s = stream();
        s.reset();
        assert!(matches!(
            s.note_received(1),
            Err(StreamError::WrongState {
                state: State::Reset,
                ..
            })
        ));
    }

    #[test]
    fn the_config_refuses_a_ceiling_below_the_initial_window() {
        assert!(StreamConfig {
            initial_credit: 100,
            max_credit: 50,
            grant_threshold_divisor: 2
        }
        .validate()
        .is_err());
        assert!(cfg().validate().is_ok());
    }

    #[test]
    fn a_reserve_larger_than_u32_is_refused_not_truncated() {
        // Truncating would under-charge credit and let the sender overrun the
        // peer's window by the difference.
        let mut s = stream();
        let huge = usize::MAX;
        assert!(s.reserve(huge).is_err());
        assert_eq!(s.writable(), 1024, "không được tiêu credit nào");
    }

    #[test]
    fn the_frame_kinds_used_here_are_the_ones_the_format_defines() {
        // A rename in `frame` must not silently leave this module referring to
        // a kind that encodes to a different byte.
        assert_eq!(Kind::Fin as u8, 4);
        assert_eq!(Kind::Window as u8, 6);
    }
}
