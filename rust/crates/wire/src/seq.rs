//! Sequence numbers and epochs.
//!
//! Two rules, both structural rather than conventional:
//!
//! 1. A counter never wraps. It hands out numbers until it is exhausted and
//!    then refuses. A wrap would reuse a nonce; there is no "but it takes a
//!    hundred years" argument that survives a 20 Gbps link, and the failure
//!    mode (silent key reuse) is total.
//! 2. An epoch never goes backwards. Keys are derived per epoch, so an old
//!    epoch number must be rejected rather than accepted as "the same epoch as
//!    before" — the peer may have already destroyed those keys, and treating it
//!    as a valid resume would let an attacker replay a whole epoch.
//!
//! A *resume* legitimately keeps the same epoch and continues the same counter.
//! That is why [`EpochLedger::adopt`] accepts `current + 0` as well as
//! `current + 1`: continuing is normal, skipping is a rekey, regressing is an
//! error.

/// Counter cap.
///
/// QUIC's own packet number is a 62-bit value, and our sequence is used both as
/// a tunnel sequence and (per record) as an input to nonce construction on the
/// carriers that need one. Staying at 2^62 - 1 keeps us inside every carrier's
/// numbering space instead of silently exceeding it.
pub const MAX_SEQUENCE: u64 = (1u64 << 62) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exhausted {
    /// The counter reached [`MAX_SEQUENCE`]. The session must be rekeyed; it
    /// cannot simply wrap.
    AtLimit { last: u64 },
}

impl std::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Exhausted::AtLimit { last } => {
                write!(f, "sequence đã chạm giới hạn ({last}); cần rekey")
            }
        }
    }
}

impl std::error::Error for Exhausted {}

/// Monotonic sequence source for one direction of one epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqCounter {
    next: u64,
    limit: u64,
}

impl SeqCounter {
    pub fn new() -> Self {
        Self::with_limit(MAX_SEQUENCE)
    }

    /// A counter with a lower limit, for tests and for short-lived control
    /// channels. `limit` is the last value that will be issued.
    pub fn with_limit(limit: u64) -> Self {
        Self { next: 0, limit }
    }

    /// Resume an existing session at `next`.
    ///
    /// Used after a carrier switch: the peer has already accepted everything
    /// below `next`, so restarting at 0 would look like a replay attack from the
    /// receiver's side (and, worse, would be a real one).
    pub fn resume_at(next: u64, limit: u64) -> Result<Self, Exhausted> {
        if next > limit {
            return Err(Exhausted::AtLimit { last: next });
        }
        Ok(Self { next, limit })
    }

    /// Issue the next value.
    pub fn take(&mut self) -> Result<u64, Exhausted> {
        if self.next > self.limit {
            return Err(Exhausted::AtLimit { last: self.limit });
        }
        let value = self.next;
        self.next = self.next.saturating_add(1);
        Ok(value)
    }

    /// The value that `take` would return. Does not consume it.
    pub fn peek(&self) -> u64 {
        self.next
    }

    /// How many values have been issued.
    pub fn issued(&self) -> u64 {
        self.next
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }
}

impl Default for SeqCounter {
    fn default() -> Self {
        Self::new()
    }
}

/// Direction of a sequence space. The two directions are independent: the
/// client's sequence 5 and the server's sequence 5 must never share a nonce,
/// which is why the enum exists at all rather than two bare counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Upstream,
    Downstream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochError {
    /// A number below the current epoch. The keys for it are gone.
    Regression { current: u16, proposed: u16 },
    /// A jump of more than one epoch. Rekeying goes forward by exactly one so
    /// both sides agree on the key derivation input; a jump means desync.
    Skipped { current: u16, proposed: u16 },
}

impl std::fmt::Display for EpochError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EpochError::Regression { current, proposed } => {
                write!(f, "epoch đi lùi: hiện tại {current}, đề xuất {proposed}")
            }
            EpochError::Skipped { current, proposed } => {
                write!(f, "epoch nhảy cóc: hiện tại {current}, đề xuất {proposed}")
            }
        }
    }
}

impl std::error::Error for EpochError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adopted {
    /// Same epoch: this is a resume, counters continue.
    Continued,
    /// Next epoch: rekey, fresh counters.
    Advanced,
}

/// Tracks the current epoch and the next sequence number per direction.
#[derive(Debug, Clone)]
pub struct EpochLedger {
    current: u16,
    upstream: SeqCounter,
    downstream: SeqCounter,
}

impl EpochLedger {
    pub fn first(epoch: u16) -> Self {
        Self {
            current: epoch,
            upstream: SeqCounter::new(),
            downstream: SeqCounter::new(),
        }
    }

    pub fn current(&self) -> u16 {
        self.current
    }

    pub fn counter(&mut self, direction: Direction) -> &mut SeqCounter {
        match direction {
            Direction::Upstream => &mut self.upstream,
            Direction::Downstream => &mut self.downstream,
        }
    }

    pub fn take(&mut self, direction: Direction) -> Result<u64, Exhausted> {
        self.counter(direction).take()
    }

    /// Adopt an epoch proposed by the peer.
    pub fn adopt(&mut self, epoch: u16) -> Result<Adopted, EpochError> {
        if epoch == self.current {
            return Ok(Adopted::Continued);
        }
        if epoch < self.current {
            return Err(EpochError::Regression {
                current: self.current,
                proposed: epoch,
            });
        }
        if epoch > self.current.saturating_add(1) {
            return Err(EpochError::Skipped {
                current: self.current,
                proposed: epoch,
            });
        }
        self.current = epoch;
        self.upstream = SeqCounter::new();
        self.downstream = SeqCounter::new();
        Ok(Adopted::Advanced)
    }

    /// Continue an epoch at explicit counter positions.
    ///
    /// Used only when restoring state this process persisted itself (a daemon
    /// restart resuming an established session). It therefore sets the epoch
    /// directly instead of going through [`adopt`], which is the peer-facing
    /// path and refuses jumps. Never call this with an epoch that arrived from
    /// the network: a peer that could move the epoch up by four would be
    /// choosing key derivation inputs.
    ///
    /// [`adopt`]: EpochLedger::adopt
    pub fn restore(
        &mut self,
        epoch: u16,
        upstream_next: u64,
        downstream_next: u64,
    ) -> Result<(), Exhausted> {
        self.current = epoch;
        self.upstream = SeqCounter::resume_at(upstream_next, MAX_SEQUENCE)?;
        self.downstream = SeqCounter::resume_at(downstream_next, MAX_SEQUENCE)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_counter_never_wraps() {
        let mut c = SeqCounter::with_limit(3);
        assert_eq!(c.take(), Ok(0));
        assert_eq!(c.take(), Ok(1));
        assert_eq!(c.take(), Ok(2));
        assert_eq!(c.take(), Ok(3));
        // This is the whole point: at the limit it stops instead of reusing 0.
        assert_eq!(c.take(), Err(Exhausted::AtLimit { last: 3 }));
        assert_eq!(c.take(), Err(Exhausted::AtLimit { last: 3 }));
        assert_eq!(c.peek(), 4);
    }

    #[test]
    fn resume_at_continues_instead_of_restarting() {
        // After a carrier switch the peer has already seen 0..=9. Restarting at
        // 0 would be indistinguishable from a replay attack.
        let mut c = SeqCounter::resume_at(10, 100).expect("resume");
        assert_eq!(c.take(), Ok(10));
        assert_eq!(c.take(), Ok(11));
    }

    #[test]
    fn resume_past_the_limit_is_refused() {
        assert!(SeqCounter::resume_at(101, 100).is_err());
        assert!(SeqCounter::resume_at(100, 100).is_ok());
    }

    #[test]
    fn the_default_limit_is_inside_quic_numbering_space() {
        // QUIC packet numbers are 62-bit. A tunnel sequence that could exceed
        // that cannot be expressed by every carrier.
        const { assert!(MAX_SEQUENCE < (1u64 << 62)) };
        assert_eq!(MAX_SEQUENCE, (1u64 << 62) - 1);
    }

    #[test]
    fn epochs_only_move_forward_by_one() {
        let mut l = EpochLedger::first(0);
        assert_eq!(l.adopt(0), Ok(Adopted::Continued));
        assert_eq!(l.adopt(1), Ok(Adopted::Advanced));
        assert_eq!(
            l.adopt(0),
            Err(EpochError::Regression {
                current: 1,
                proposed: 0
            })
        );
        assert_eq!(
            l.adopt(3),
            Err(EpochError::Skipped {
                current: 1,
                proposed: 3
            })
        );
        assert_eq!(l.current(), 1);
    }

    #[test]
    fn a_continued_epoch_keeps_its_counters_but_a_new_epoch_resets_them() {
        let mut l = EpochLedger::first(0);
        assert_eq!(l.take(Direction::Upstream), Ok(0));
        assert_eq!(l.take(Direction::Upstream), Ok(1));

        l.adopt(0).expect("resume keeps counters");
        assert_eq!(l.take(Direction::Upstream), Ok(2));

        l.adopt(1).expect("rekey resets counters");
        assert_eq!(l.take(Direction::Upstream), Ok(0));
    }

    #[test]
    fn directions_have_independent_sequence_spaces() {
        // Sharing one counter between directions would make the two streams
        // produce the same (epoch, seq) pairs, which is a nonce collision on any
        // carrier that derives a nonce from the sequence.
        let mut l = EpochLedger::first(0);
        assert_eq!(l.take(Direction::Upstream), Ok(0));
        assert_eq!(l.take(Direction::Downstream), Ok(0));
        assert_eq!(l.take(Direction::Upstream), Ok(1));
    }

    #[test]
    fn restore_resumes_a_persisted_session() {
        let mut l = EpochLedger::first(0);
        l.restore(4, 1000, 2000).expect("resume persisted state");
        assert_eq!(l.current(), 4);
        assert_eq!(l.take(Direction::Upstream), Ok(1000));
        assert_eq!(l.take(Direction::Downstream), Ok(2000));
    }

    #[test]
    fn restore_is_local_only_while_adopt_guards_the_wire() {
        // Two different trust levels, deliberately two different entry points:
        // `restore` is for state this process wrote itself, `adopt` is for a
        // number that arrived from a peer. Collapsing them would let a peer
        // choose the epoch, and therefore the key derivation input.
        let mut l = EpochLedger::first(0);
        assert!(l.adopt(5).is_err(), "adopt không được nhảy epoch");
        assert!(l.restore(5, 0, 0).is_ok(), "restore là nội bộ");
        assert_eq!(l.take(Direction::Upstream), Ok(0));
    }

    #[test]
    fn restore_cannot_restart_an_exhausted_counter() {
        let mut l = EpochLedger::first(0);
        assert!(l.restore(0, MAX_SEQUENCE + 1, 0).is_err());
    }
}
