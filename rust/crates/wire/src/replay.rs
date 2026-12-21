//! Sliding duplicate filter.
//!
//! A record can be delivered twice for two legitimate reasons:
//!
//! * the sender replayed its unacknowledged ring onto the other carrier during
//!   a switch, and the original copy also arrived;
//! * the carrier itself duplicated it (TCP retransmission after a spurious
//!   timeout, or a replayed TLS record).
//!
//! Delivering the same IP packet twice is not cosmetic: duplicate TCP segments
//! are mostly harmless, but duplicate UDP datagrams are how a QUIC connection
//! gets torn down, and a duplicated DHCP or DNS datagram is a real bug. So
//! duplicates are dropped here, before anything reaches the TUN device.
//!
//! The window is a bitfield plus a high-water mark, the same shape as RFC 6479.
//! Its size must be at least the sender's retransmit ring, because the sender
//! may replay anything from its oldest unacknowledged record upwards; a smaller
//! window would classify a legitimate replay as [`ReplayVerdict::TooOld`].
//!
//! Nothing here can check that: the ring belongs to
//! `mirage_session::SendRing`, and `Session::new` is where the pair is validated
//! (`replay_window < ring_capacity` is refused as `BadConfig`). The number is also
//! what the session advertises as `recv_window` in an attach message, so a peer
//! learns how far back a replay may reach instead of guessing.
//!
//! The same pairing bounds a *forward* jump: the sender issues sequences strictly in
//! order, so a record more than `size` ahead of the high-water mark is not loss. `check`
//! says so with `Desynchronised` instead of moving the mark, because moving it clears the
//! bitfield and every record genuinely still in flight then reads as too old and is
//! dropped — a wedge whose only symptom was a counter.
//!
//! [`TooOld`]: ReplayVerdict::TooOld

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// Not seen before; accept it.
    First,
    /// Already delivered; drop it silently.
    Duplicate,
    /// Below the window entirely. This is not "old but useful": the sender's
    /// ring is smaller than this window by construction, so a record this old
    /// either came from a desynchronised peer or is an attack.
    TooOld,
    /// Accepted, but it arrived ahead of a gap.
    ///
    /// `missing` counts the unseen records strictly between the previous
    /// high-water mark and this one. A caller that only ever sees gaps and never
    /// the fillers is looking at loss, not reordering, and should say so.
    Gap { missing: u64 },
    /// Ahead of the high-water mark by more than the whole window, so the two sides
    /// no longer share a sequence space.
    ///
    /// Loss cannot produce this. Legal reordering is bounded by the sender's retransmit
    /// ring — the oldest record it can still replay — and `Session::new` refuses a window
    /// smaller than that ring, so a jump can never honestly exceed
    /// [`ReplayWindow::size`]. The alternative was to accept the record and move the mark,
    /// which clears the bitfield and turns every record genuinely still in flight into
    /// [`TooOld`](ReplayVerdict::TooOld): the tunnel drops live data, parks on a hole of
    /// millions of records, and reports only a counter that says "too old". Refusing the
    /// jump keeps the window where the truth is and hands the caller two numbers to name.
    Desynchronised { high: u64, got: u64 },
}

#[derive(Debug, Clone)]
pub struct ReplayWindow {
    /// Number of records the window can remember, in bits (multiple of 64).
    size: u64,
    /// Highest sequence accepted so far.
    high: Option<u64>,
    /// One bit per sequence at or below `high`; bit 0 is `high` itself.
    bits: Vec<u64>,
}

impl ReplayWindow {
    /// `size` is rounded up to a multiple of 64 and must be at least 64.
    pub fn new(size: u64) -> Self {
        let size = size.max(64).div_ceil(64) * 64;
        let words = (size / 64) as usize;
        Self {
            size,
            high: None,
            bits: vec![0u64; words],
        }
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn high(&self) -> Option<u64> {
        self.high
    }

    /// Check and record `seq` in one step.
    pub fn check(&mut self, seq: u64) -> ReplayVerdict {
        let high = match self.high {
            None => {
                self.high = Some(seq);
                self.set_bit(0);
                return ReplayVerdict::First;
            }
            Some(h) => h,
        };

        if seq > high {
            let shift = seq - high;
            if shift > self.size {
                return ReplayVerdict::Desynchronised { high, got: seq };
            }
            // `shift == size` still lands here and is the whole point of the bound: a
            // sender whose ring is exactly as large as this window may legitimately replay
            // from its oldest record, and refusing that would break the pairing that
            // `Session::new` enforces.
            self.shift_up(shift);
            self.high = Some(seq);
            self.set_bit(0);
            return if shift > 1 {
                ReplayVerdict::Gap { missing: shift - 1 }
            } else {
                ReplayVerdict::First
            };
        }

        let offset = high - seq;
        if offset >= self.size {
            return ReplayVerdict::TooOld;
        }
        if self.bit(offset) {
            ReplayVerdict::Duplicate
        } else {
            self.set_bit(offset);
            ReplayVerdict::First
        }
    }

    /// Note that `seq` was delivered, without judging it.
    ///
    /// Needed when the caller drops a record for a reason other than ordering
    /// (wrong epoch, AEAD failure): the sequence is still consumed and must not
    /// be reported as a fresh gap later.
    ///
    /// Same bound as [`check`](Self::check): a sequence beyond the window is refused, so
    /// `mark` cannot be used to relocate the window either. The other verdicts it swallows
    /// (`First`, `Duplicate`, `Gap`) all describe work the window genuinely did.
    pub fn mark(&mut self, seq: u64) {
        let _ = self.check(seq);
    }

    /// Forget every remembered sequence and restart at zero.
    ///
    /// A rekey restarts the peer's counter, so its first record is sequence 0
    /// again. Keeping the high-water mark from the old epoch would classify that
    /// record as a [`Duplicate`](ReplayVerdict::Duplicate) and drop the whole new
    /// epoch as it arrived.
    pub fn reset(&mut self) {
        self.high = None;
        self.bits.iter_mut().for_each(|w| *w = 0);
    }

    fn bit(&self, offset: u64) -> bool {
        let word = (offset / 64) as usize;
        let bit = (offset % 64) as u32;
        self.bits
            .get(word)
            .map(|w| w & (1u64 << bit) != 0)
            .unwrap_or(false)
    }

    fn set_bit(&mut self, offset: u64) {
        let word = (offset / 64) as usize;
        let bit = (offset % 64) as u32;
        if let Some(w) = self.bits.get_mut(word) {
            *w |= 1u64 << bit;
        }
    }

    /// Shift the whole bitfield up by `shift` positions (older sequence numbers
    /// move to higher offsets).
    ///
    /// Bit offset `k` lives in word `k / 64`, bit `k % 64`. Shifting left by
    /// `bits` therefore means word `i` receives the top `bits` bits of word
    /// `i - 1`, so the loop must run from the highest word down: computing word
    /// `i` reads word `i - 1`, which has not been written yet.
    fn shift_up(&mut self, shift: u64) {
        if shift >= self.size {
            self.bits.iter_mut().for_each(|w| *w = 0);
            return;
        }
        let words = (shift / 64) as usize;
        let bits = (shift % 64) as u32;
        if words > 0 {
            self.bits.rotate_right(words);
            for w in self.bits.iter_mut().take(words) {
                *w = 0;
            }
        }
        if bits > 0 {
            for i in (0..self.bits.len()).rev() {
                let incoming = if i == 0 {
                    0
                } else {
                    self.bits[i - 1] >> (64 - bits)
                };
                self.bits[i] = (self.bits[i] << bits) | incoming;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_record_is_accepted_and_the_second_copy_is_not() {
        let mut w = ReplayWindow::new(64);
        assert_eq!(w.check(0), ReplayVerdict::First);
        assert_eq!(w.check(0), ReplayVerdict::Duplicate);
    }

    #[test]
    fn an_in_order_stream_has_no_gaps() {
        let mut w = ReplayWindow::new(256);
        for seq in 0..1000 {
            assert_eq!(w.check(seq), ReplayVerdict::First, "seq {seq}");
        }
        assert_eq!(w.high(), Some(999));
    }

    #[test]
    fn a_replay_after_a_switch_is_dropped() {
        // The realistic shape: records 100..=104 are unacknowledged, the carrier
        // switches, and the sender re-sends them while the originals also
        // arrive. Every duplicate must be dropped and every original kept.
        let mut w = ReplayWindow::new(1024);
        for seq in 0..100 {
            assert_eq!(w.check(seq), ReplayVerdict::First);
        }
        for seq in 100..=104 {
            assert_eq!(w.check(seq), ReplayVerdict::First);
        }
        for seq in 100..=104 {
            assert_eq!(w.check(seq), ReplayVerdict::Duplicate, "replay {seq}");
        }
        for seq in 105..110 {
            assert_eq!(w.check(seq), ReplayVerdict::First);
        }
    }

    #[test]
    fn a_gap_reports_how_many_records_are_missing() {
        let mut w = ReplayWindow::new(256);
        assert_eq!(w.check(0), ReplayVerdict::First);
        assert_eq!(w.check(5), ReplayVerdict::Gap { missing: 4 });
        // Filling the gap is still an acceptance, not a duplicate.
        assert_eq!(w.check(1), ReplayVerdict::First);
        assert_eq!(w.check(2), ReplayVerdict::First);
        assert_eq!(w.check(1), ReplayVerdict::Duplicate);
    }

    #[test]
    fn a_jump_past_the_window_is_refused_and_costs_nothing() {
        let mut w = ReplayWindow::new(128);
        assert_eq!(w.check(0), ReplayVerdict::First);
        // Một bước nhảy lớn hơn cả cửa sổ không phải là mất gói: sender phát số theo thứ tự
        // tuyệt đối và ring của nó không lớn hơn cửa sổ, nên không có cách nào hợp lệ để
        // tới đây. Nhánh cũ chấp nhận, dọn sạch bitfield, rồi báo TooOld cho mọi record
        // *đang thực sự bay* — tức rơi dữ liệu sống và triệu chứng duy nhất là một bộ đếm.
        assert_eq!(
            w.check(10_000),
            ReplayVerdict::Desynchronised {
                high: 0,
                got: 10_000
            }
        );
        // Không gì được nhớ: cửa sổ vẫn ở chỗ cũ, nên phần đang bay còn dùng được.
        assert_eq!(w.high(), Some(0), "bị nhảy phải giữ nguyên mốc cao nhất");
        assert_eq!(w.check(1), ReplayVerdict::First);
        assert_eq!(w.check(2), ReplayVerdict::First);
        assert_eq!(w.check(1), ReplayVerdict::Duplicate);
    }

    #[test]
    fn a_jump_of_exactly_the_window_is_still_loss_not_desync() {
        // Ranh giới này là lý do `Session::new` bắt `replay_window >= ring_capacity`: sender
        // mất trọn một ring thì record kế tiếp nhảy đúng bằng cửa sổ, và đó là mất gói hợp lệ,
        // không phải hai không gian số lệch nhau. Chặn ở `>=` thay vì `>` sẽ làm hỏng đường đó.
        let mut w = ReplayWindow::new(128);
        assert_eq!(w.check(0), ReplayVerdict::First);
        assert_eq!(w.check(128), ReplayVerdict::Gap { missing: 127 });
        assert_eq!(w.high(), Some(128));
        assert_eq!(w.check(129), ReplayVerdict::First);
        assert_eq!(
            w.check(258),
            ReplayVerdict::Desynchronised {
                high: 129,
                got: 258
            }
        );
    }

    #[test]
    fn mark_does_not_move_the_window_into_another_sequence_space() {
        // `mark` được dùng cho record bị loại vì lý do khác thứ tự, và nó nuốt luôn phán
        // quyết. Nếu nó vẫn nhận một bước nhảy ngoài cửa sổ thì một record hỏng duy nhất đủ
        // dọn sạch lịch sử của cả phiên — cùng kiểu hỏng như trên, chỉ khác người gọi.
        let mut w = ReplayWindow::new(128);
        w.check(0);
        w.mark(10_000);
        assert_eq!(w.high(), Some(0), "mark không được dời mốc cao nhất");
        assert_eq!(w.check(1), ReplayVerdict::First);
    }

    #[test]
    fn a_huge_jump_still_leaves_the_window_usable_afterwards() {
        // Sau khi từ chối, cửa sổ phải tiếp tục làm việc bình thường — không có trạng thái
        // dính lại từ lần thử hỏng.
        let mut w = ReplayWindow::new(128);
        assert_eq!(w.check(0), ReplayVerdict::First);
        assert!(matches!(
            w.check(u64::MAX),
            ReplayVerdict::Desynchronised {
                high: 0,
                got: u64::MAX
            }
        ));
        for seq in 1..40 {
            assert_eq!(w.check(seq), ReplayVerdict::First, "seq {seq}");
        }
        assert_eq!(w.check(39), ReplayVerdict::Duplicate);
    }

    #[test]
    fn records_below_the_window_are_too_old_not_duplicates() {
        // The distinction matters operationally: "duplicate" is normal after a
        // switch, "too old" means the peer is desynchronised.
        let mut w = ReplayWindow::new(64);
        for seq in 0..200 {
            w.check(seq);
        }
        assert_eq!(w.check(100), ReplayVerdict::TooOld);
        assert_eq!(w.check(199), ReplayVerdict::Duplicate);
    }

    #[test]
    fn the_window_survives_shifts_across_word_boundaries() {
        // Off-by-one bugs in the shift loop are invisible for the first 64
        // records and catastrophic afterwards, so walk every alignment.
        let mut w = ReplayWindow::new(256);
        for seq in (0..512).step_by(3) {
            assert_ne!(w.check(seq), ReplayVerdict::TooOld, "seq {seq}");
        }
        // Everything still inside the window must be remembered.
        let high = w.high().expect("high");
        for back in 0..252u64 {
            let seq = high - back;
            if seq % 3 == 0 {
                assert_eq!(
                    w.check(seq),
                    ReplayVerdict::Duplicate,
                    "quên seq {seq} sau khi shift"
                );
            }
        }
    }

    #[test]
    fn a_sizes_are_rounded_up_to_whole_words() {
        assert_eq!(ReplayWindow::new(1).size(), 64);
        assert_eq!(ReplayWindow::new(64).size(), 64);
        assert_eq!(ReplayWindow::new(65).size(), 128);
        assert_eq!(ReplayWindow::new(1000).size(), 1024);
    }

    #[test]
    fn mark_consumes_a_sequence_without_judging_it() {
        let mut w = ReplayWindow::new(64);
        w.mark(2);
        assert_eq!(w.high(), Some(2));
        assert_eq!(w.check(2), ReplayVerdict::Duplicate);
        assert_eq!(w.check(0), ReplayVerdict::First);
    }

    #[test]
    fn a_shift_that_spans_whole_words_still_remembers_what_it_should() {
        // The walk in `the_window_survives_shifts_across_word_boundaries` moves the
        // field three records at a time, so `shift_up` never takes its word branch:
        // a wrong `rotate_right` count would stay green through every test above.
        // These shifts cover whole words, words plus a bit remainder, and a jump
        // big enough to push the oldest records out of the window.
        const SIZE: u64 = 256;
        for shift in [63u64, 64, 65, 70, 127, 128, 129, 191, 192, 200, 250] {
            let mut w = ReplayWindow::new(SIZE);
            // A full word of records, no gap: this is the shape where a carry that
            // reads one bit off is visible for the whole word instead of for none
            // of it, because every bit in the word has to land in the next one.
            for seq in 78..=141 {
                assert_eq!(
                    w.check(seq),
                    ReplayVerdict::First,
                    "shift {shift}, seq {seq}"
                );
            }
            // `high` is 141, so offsets 0..=63 are set.
            let high = 141 + shift;
            assert_eq!(
                w.check(high),
                ReplayVerdict::Gap { missing: shift - 1 },
                "shift {shift}"
            );
            for seq in 78..=141u64 {
                let offset = high - seq;
                let want = if offset >= SIZE {
                    ReplayVerdict::TooOld
                } else {
                    ReplayVerdict::Duplicate
                };
                assert_eq!(
                    w.check(seq),
                    want,
                    "shift {shift}, seq {seq}, offset {offset}"
                );
            }
            // And nothing outside the band may be remembered. The two positions
            // beside it (offset `shift - 1` and offset `shift + 64`) are exactly
            // where a carry off by one leaves a bit, and a phantom there is a live
            // record read as a duplicate — dropped, not merely miscounted.
            for seq in [76u64, 77, 142, high - shift / 2, high - 1] {
                let want = if high - seq >= SIZE {
                    ReplayVerdict::TooOld
                } else {
                    ReplayVerdict::First
                };
                assert_eq!(w.check(seq), want, "shift {shift}, seq {seq}");
            }
        }
    }

    #[test]
    fn a_word_rotation_clears_the_words_it_wrapped() {
        // `shift_up` moves whole words with `rotate_right`, which is a *rotation*:
        // the highest word lands at index 0 and has to be cleared, or the bits of a
        // record 192 sequences back start describing records that have not arrived
        // yet. That is the worst shape of bug this file can hold — a fresh record
        // read as a duplicate is dropped, and the tunnel loses live data instead of
        // stale data.
        //
        // The shift must be a whole number of words so only the rotation runs: with
        // a bit remainder the second stage shifts in from the neighbour and the
        // garbage is harder to point at.
        let mut w = ReplayWindow::new(192);
        assert_eq!(w.check(0), ReplayVerdict::First);
        assert_eq!(w.check(150), ReplayVerdict::Gap { missing: 149 });
        assert_eq!(w.check(160), ReplayVerdict::Gap { missing: 9 });
        // seq 0 now sits at offset 160, i.e. in the third word — the one that wraps.
        assert_eq!(w.check(224), ReplayVerdict::Gap { missing: 63 });
        for seq in 161..224 {
            assert_eq!(
                w.check(seq),
                ReplayVerdict::First,
                "seq {seq} chưa từng đến mà bị nhận là trùng"
            );
        }
        // The two records that were inside the window stay inside it.
        assert_eq!(w.check(150), ReplayVerdict::Duplicate);
        assert_eq!(w.check(160), ReplayVerdict::Duplicate);
        // And the one that rotated out is `TooOld`, not `Duplicate`.
        assert_eq!(w.check(0), ReplayVerdict::TooOld);
    }

    #[test]
    fn reset_forgets_the_high_water_mark_for_a_new_epoch() {
        // The first record of a rekeyed epoch is sequence 0 again. Without the
        // reset it is `TooOld`/`Duplicate` and nothing in the new epoch lands.
        let mut w = ReplayWindow::new(64);
        for seq in 0..50 {
            w.check(seq);
        }
        w.reset();
        assert_eq!(w.high(), None);
        assert_eq!(w.check(0), ReplayVerdict::First);
        assert_eq!(w.check(1), ReplayVerdict::First);
    }
}
