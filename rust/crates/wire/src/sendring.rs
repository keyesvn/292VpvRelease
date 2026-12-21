//! Bounded retransmit ring for unacknowledged records.
//!
//! This module is the honest core of the "no drop when the carrier switches"
//! claim, and the reason that claim is scoped rather than absolute.
//!
//! When the active carrier dies, the records that the peer has not yet
//! confirmed are still here, so they can be re-sent on the new carrier with
//! their original sequence numbers. The receiver's [`ReplayWindow`] drops the
//! copies that did arrive on the old carrier, so no IP packet is delivered
//! twice and none is lost — **as long as the backlog fits**.
//!
//! When it does not fit, the ring reports [`Overrun`]. That is deliberately a
//! hard error rather than an eviction: silently dropping the oldest record
//! would turn "we lose nothing" into "we lose the beginning of a TCP segment or
//! the middle of an RTP frame, and nobody finds out". The caller decides what
//! to do — surface it in diagnostics, fall back to a full reconnect, or in the
//! voice path keep the old carrier alive instead of switching.
//!
//! Sizing follows from that, and it is measured in **records, not bytes**: the ring holds
//! `capacity` slots, each one record wide. Bytes therefore cost `capacity * (HEADER_LEN + the
//! largest payload the caller issues)`, so the caller's own ceiling is what bounds memory. In
//! this product that ceiling is the engine's record budget (1200 payload + 24 header), and the
//! shipped `ring_capacity` is 512 — about 0.6 MB per session, which at 50 Mbps covers roughly
//! **0.1 s** of unacknowledged backlog. That is the number [`crate::carrier`] reasons with, and
//! it is why the policy never *waits* to switch: by the time the ring is full the call is over.
//!
//! The same arithmetic is the trap in this design. `capacity` does not know what a record
//! contains, so raising the payload ceiling multiplies memory without touching any constant
//! here — `MAX_PAYLOAD_LEN` with the same 512 slots is 8.4 MB per session, and a caller on a
//! lossy high-bandwidth path can *fill* that. Nothing in this crate can see the caller's budget,
//! so the pairing lives upstream: `crates/engine/src/runtime_tests.rs` asserts that the datagram
//! queue bound equals `ring_capacity * (RECORD_BUDGET + HEADER_LEN)`, which is what makes an
//! increase here fail a test there instead of only showing up in RSS.
//!
//! [`ReplayWindow`]: crate::replay::ReplayWindow

use std::collections::VecDeque;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overrun {
    /// The record being appended.
    pub seq: u64,
    /// Oldest sequence the ring can still hold.
    pub base: u64,
    /// How many records the ring can hold.
    pub capacity: u64,
}

impl std::fmt::Display for Overrun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "backlog vượt ring: seq {}, base {}, sức chứa {}",
            self.seq, self.base, self.capacity
        )
    }
}

impl std::error::Error for Overrun {}

#[derive(Debug, Clone)]
struct Slot {
    seq: u64,
    bytes: Vec<u8>,
}

/// Ring of sent-but-unacknowledged records, in send order.
#[derive(Debug, Clone)]
pub struct SendRing {
    capacity: u64,
    /// Sequence number of `slots[0]`.
    base: u64,
    slots: VecDeque<Slot>,
    /// High-water mark: one past the highest sequence ever appended.
    next: u64,
}

impl SendRing {
    pub fn new(capacity: u64) -> Self {
        assert!(capacity > 0, "ring cần sức chứa > 0");
        Self {
            capacity,
            base: 0,
            slots: VecDeque::with_capacity(capacity as usize),
            next: 0,
        }
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Oldest sequence still held, i.e. the next one to re-send.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// One past the highest sequence ever appended.
    pub fn next(&self) -> u64 {
        self.next
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Bytes currently held. This is the memory the feature costs per session.
    pub fn bytes(&self) -> usize {
        self.slots.iter().map(|s| s.bytes.len()).sum()
    }

    /// Append a record that was just sent.
    pub fn push(&mut self, seq: u64, bytes: &[u8]) -> Result<(), Overrun> {
        // Sequences are issued strictly in order, so anything else is a caller
        // bug worth catching in tests rather than tolerating at runtime.
        debug_assert_eq!(seq, self.next, "sequence phải liên tục");
        if seq < self.base {
            // Already acknowledged (or long gone); nothing to retain.
            //
            // Unreachable from `Session`: it issues from a ledger that only moves forward, and
            // the one way to rewind it (a rekey) calls [`reset`](Self::reset) first, which moves
            // `base` with it. It stays for direct users of this type, and note the asymmetry —
            // the `debug_assert` above already fires for any `seq != next`, so a test build panics
            // here while a release build silently does not retain the record. If that ever
            // happens in the field, the symptom is one record missing from a retransmit.
            self.next = self.next.max(seq + 1);
            return Ok(());
        }
        if self.slots.len() as u64 >= self.capacity {
            return Err(Overrun {
                seq,
                base: self.base,
                capacity: self.capacity,
            });
        }
        self.slots.push_back(Slot {
            seq,
            bytes: bytes.to_vec(),
        });
        self.next = seq + 1;
        Ok(())
    }

    /// Confirm everything up to and including `seq`.
    ///
    /// Cumulative on purpose: carriers acknowledge cumulatively (QUIC's largest
    /// acknowledged, TLS/TCP by its very nature), and a client that acknowledged
    /// out of order would need a set of holes whose memory cost is unbounded.
    pub fn ack_through(&mut self, seq: u64) {
        while let Some(front) = self.slots.front() {
            if front.seq > seq {
                break;
            }
            self.base = front.seq + 1;
            self.slots.pop_front();
        }
    }

    /// Records still unacknowledged, oldest first.
    pub fn unacked(&self) -> impl Iterator<Item = (u64, &[u8])> + '_ {
        self.slots.iter().map(|s| (s.seq, s.bytes.as_slice()))
    }

    /// Copy of the unacknowledged backlog, ready to replay on another carrier.
    ///
    /// Returns owned bytes rather than borrows so the caller can drain the ring
    /// while writing to a socket that may itself advance `ack_through`.
    pub fn drain_backlog(&self) -> Vec<(u64, Vec<u8>)> {
        self.slots
            .iter()
            .map(|s| (s.seq, s.bytes.clone()))
            .collect()
    }

    /// Forget everything (session torn down).
    pub fn clear(&mut self) {
        self.base = self.next;
        self.slots.clear();
    }

    /// Forget everything *and* restart numbering at zero.
    ///
    /// [`clear`](Self::clear) is for a teardown, where the sequence space is
    /// finished: it keeps `next` so a late ack cannot be confused with a fresh
    /// record. A rekey is the opposite - the peer resets its counters and the
    /// next record is sequence 0 again - so keeping `next` would make that
    /// record look already acknowledged: `push` takes the `seq < base` branch,
    /// reports success, and never retains the bytes, leaving the new epoch's
    /// first record unretransmittable.
    pub fn reset(&mut self) {
        self.base = 0;
        self.next = 0;
        self.slots.clear();
    }
}

/// Contiguous-delivery tracker for the receiving side.
///
/// Answers "how far has the application actually consumed", which is what
/// diagnostics need: a receiver that accepted sequences 1..=100 but is missing
/// 37 has delivered 36 packets, not 100, and telling the user "100 packets
/// received" would hide a hole that a voice call feels.
#[derive(Debug, Clone)]
pub struct Contiguous {
    /// Highest sequence such that everything at or below it arrived.
    delivered: Option<u64>,
    /// Count of records accepted out of order (above a hole).
    out_of_order: u64,
    /// Count of holes that were eventually filled.
    holes_filled: u64,
    /// Sequences accepted ahead of the hole, retained until the hole fills.
    ahead: std::collections::BTreeSet<u64>,
    /// Bound on `ahead` so a peer cannot make us grow it without limit.
    max_ahead: usize,
}

impl Contiguous {
    pub fn new(max_ahead: usize) -> Self {
        Self {
            delivered: None,
            out_of_order: 0,
            holes_filled: 0,
            ahead: std::collections::BTreeSet::new(),
            max_ahead: max_ahead.max(1),
        }
    }

    /// Record an accepted sequence. Returns `true` if the contiguous point
    /// advanced.
    pub fn accept(&mut self, seq: u64) -> bool {
        let start = match self.delivered {
            None => {
                self.delivered = Some(seq);
                self.adopt_ahead();
                return true;
            }
            Some(d) => d,
        };
        if seq <= start {
            return false;
        }
        if seq == start + 1 {
            self.delivered = Some(seq);
            let before = self.delivered;
            self.adopt_ahead();
            if self.delivered != before {
                self.holes_filled += 1;
            }
            return true;
        }
        // Ahead of a hole.
        if self.ahead.len() < self.max_ahead {
            self.ahead.insert(seq);
            self.out_of_order += 1;
        }
        false
    }

    fn adopt_ahead(&mut self) {
        while let Some(d) = self.delivered {
            let next = d.saturating_add(1);
            if self.ahead.remove(&next) {
                self.delivered = Some(next);
            } else {
                break;
            }
        }
    }

    /// Highest contiguously delivered sequence.
    pub fn delivered(&self) -> Option<u64> {
        self.delivered
    }

    pub fn out_of_order(&self) -> u64 {
        self.out_of_order
    }

    pub fn holes_filled(&self) -> u64 {
        self.holes_filled
    }

    /// Sequences accepted but not yet contiguous with delivery.
    pub fn pending(&self) -> usize {
        self.ahead.len()
    }

    /// Start over at zero.
    ///
    /// A rekey restarts the peer's counter, so the first record is sequence 0
    /// again. Keeping `delivered` from the old epoch would make every new record
    /// compare below it, and the contiguous point - the number the peer's ring
    /// is released by - would never move again.
    pub fn reset(&mut self) {
        self.delivered = None;
        self.ahead.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring(cap: u64) -> SendRing {
        SendRing::new(cap)
    }

    #[test]
    fn a_record_stays_until_acknowledged_then_is_forgotten() {
        let mut r = ring(8);
        r.push(0, b"a").unwrap();
        r.push(1, b"b").unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r.base(), 0);

        r.ack_through(0);
        assert_eq!(r.base(), 1);
        assert_eq!(r.len(), 1);
        assert_eq!(r.drain_backlog(), vec![(1u64, b"b".to_vec())]);
    }

    #[test]
    fn the_backlog_replays_in_order_after_a_switch() {
        // The whole point: whatever was not acknowledged is still available and
        // still in sequence order, so the receiver sees a clean stream.
        let mut r = ring(16);
        for seq in 0..10u64 {
            r.push(seq, &[seq as u8; 4]).unwrap();
        }
        r.ack_through(5);
        let backlog = r.drain_backlog();
        assert_eq!(backlog.len(), 4);
        assert_eq!(
            backlog.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            vec![6, 7, 8, 9]
        );
    }

    #[test]
    fn a_full_ring_reports_overrun_instead_of_dropping_the_oldest() {
        // Evicting silently would make the tunnel lose the *start* of a stream
        // while claiming to be lossless. The caller must be told.
        let mut r = ring(2);
        r.push(0, b"a").unwrap();
        r.push(1, b"b").unwrap();
        assert_eq!(
            r.push(2, b"c"),
            Err(Overrun {
                seq: 2,
                base: 0,
                capacity: 2
            })
        );
        // Nothing was evicted.
        assert_eq!(r.len(), 2);
        assert_eq!(r.base(), 0);
    }

    #[test]
    fn acknowledging_frees_room_again() {
        let mut r = ring(2);
        r.push(0, b"a").unwrap();
        r.push(1, b"b").unwrap();
        assert!(r.push(2, b"c").is_err());
        r.ack_through(0);
        assert!(r.push(2, b"c").is_ok());
    }

    #[test]
    fn an_ack_for_a_never_sent_record_is_a_no_op() {
        // Late acks arrive after the session already dropped the record.
        let mut r = ring(4);
        r.push(0, b"a").unwrap();
        r.ack_through(999);
        assert!(r.is_empty());
        assert_eq!(r.base(), 1);
    }

    #[test]
    fn bytes_reports_the_real_per_session_cost() {
        let mut r = ring(4);
        r.push(0, &[0u8; 1000]).unwrap();
        r.push(1, &[0u8; 1000]).unwrap();
        assert_eq!(r.bytes(), 2000);
        r.ack_through(0);
        assert_eq!(r.bytes(), 1000);
    }

    #[test]
    fn contiguous_tracks_delivery_not_acceptance() {
        let mut c = Contiguous::new(64);
        assert!(c.accept(0));
        assert!(c.accept(1));
        assert!(!c.accept(3)); // hole at 2
        assert_eq!(c.delivered(), Some(1));
        assert_eq!(c.out_of_order(), 1);
        // Filling the hole advances delivery through everything already held.
        assert!(c.accept(2));
        assert_eq!(c.delivered(), Some(3));
        assert_eq!(c.holes_filled(), 1);
        assert_eq!(c.pending(), 0);
    }

    #[test]
    fn contiguous_bounds_its_memory_against_a_hostile_peer() {
        let mut c = Contiguous::new(4);
        c.accept(0);
        for seq in 100..200u64 {
            c.accept(seq);
        }
        assert!(c.pending() <= 4, "pending = {}", c.pending());
    }

    #[test]
    fn clear_drops_the_backlog_without_reusing_sequences() {
        let mut r = ring(4);
        r.push(0, b"a").unwrap();
        r.push(1, b"b").unwrap();
        r.clear();
        assert!(r.is_empty());
        assert_eq!(r.base(), 2);
        assert_eq!(r.next(), 2);
    }

    #[test]
    fn reset_restarts_numbering_for_a_new_epoch() {
        // `clear` keeps numbering because the sequence space is finished; a
        // rekey reuses 0. Without `reset`, the new epoch's first record takes the
        // "already acknowledged" branch in `push` and is never retained.
        let mut r = ring(4);
        r.push(0, b"a").unwrap();
        r.push(1, b"b").unwrap();
        r.reset();
        assert!(r.is_empty());
        assert_eq!(r.base(), 0);
        assert_eq!(r.next(), 0);
        r.push(0, b"fresh").unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r.drain_backlog(), vec![(0u64, b"fresh".to_vec())]);
    }

    #[test]
    fn contiguous_reset_restarts_the_delivery_point() {
        let mut c = Contiguous::new(16);
        c.accept(0);
        c.accept(1);
        c.accept(4); // held ahead of a hole
        c.reset();
        assert_eq!(c.delivered(), None);
        assert_eq!(c.pending(), 0);
        assert!(c.accept(0), "sequence 0 của epoch mới phải được nhận");
        assert_eq!(c.delivered(), Some(0));
    }
}
