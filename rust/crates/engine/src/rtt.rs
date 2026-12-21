//! A round-trip estimate built from samples the tunnel already produces.
//!
//! # Why this exists
//!
//! Every recovery timer in [`crate::runtime`] was a constant: `RETRANSMIT_TIMEOUT` 200 ms, chosen
//! once for "above any RTT this tunnel targets, below the point where a call has died". That is
//! wrong at both ends, and the measurement says how wrong: on the loopback path the tunnel round
//! trips in 0.4 ms, so a lost record whose hole report was also lost waited two hundred milliseconds
//! to be noticed by the sweep — the recorded tail of the 5%-loss run was p99 142 ms, max 204 ms,
//! while the median sat at 0.4 ms. On a path it was *not* measured on (satellite, SEA↔EU at 250 ms)
//! the same constant fires *before* the original record can be acknowledged, so a healthy path gets
//! spurious resends of bytes still in flight.
//!
//! The tunnel already knows which end it is on; it had simply never looked. Reading the timer off
//! the path took the same run's tail from p99 142 ms / max 204 ms down to p99 16 ms / max 17 ms,
//! with the median unchanged, and it is the reason [`Rtt::sparse_rto`] exists rather than one
//! global figure.
//!
//! # Where the samples come from
//!
//! Not from new traffic. Two round trips already happen on every connection:
//!
//! * **An idle keepalive.** The loop pokes with a `Kind::Padding` record; the peer's session owes an
//!   acknowledgement for that sequence. When an ack covers the poke's sequence, the interval since
//!   the poke went out is a round trip [`crate::runtime::KEEPALIVE_AFTER`] at a time when nothing
//!   else is competing with the measurement.
//! * **A hole report.** This side names a missing record, the peer pulls it out of its ring and
//!   sends it. The gap between the report going out and that record arriving is one round trip, and
//!   it is the sample that matters most, because it is taken on a path that is currently losing
//!   things — including its own reports.
//!
//! Both carry one bias, and it runs the safe way: the peer's loop may only notice the record on its
//! tick, so a sample includes up to [`crate::runtime::TICK`] of peer-side delay. The estimate is an
//! *upper* bound on the real round trip. For a timer that has to decide whether bytes are lost,
//! being late is survivable and being early is not: too long delays a recovery the hole report
//! already handles faster, too short retransmits bytes still in flight and pays for the privilege
//! with bandwidth a congested path does not have.
//!
//! # Karn's rule
//!
//! The classic rule forbids using an acknowledgement of a *retransmitted* segment as a sample,
//! because the sender cannot tell which copy it was for. Both sources here are exposed to it, and
//! both are handled the same way: any retransmit pass throws away the samples that were in flight
//! when it ran ([`crate::runtime::Connection`]'s sweep clears them before re-arming). A hole
//! report's sample is ambiguous in a subtler way — the record coming back *is* a retransmission —
//! which is why the clock starts at the report rather than at the original send: the report is a
//! message this side sent once per named hole, so the answer can only be for it.
//!
//! # The algorithm
//!
//! Jacobson/Karels as implemented in every TCP stack: `srtt` is an exponential average weighted 1/4
//! on the new sample, `rttvar` the same for the absolute error, and the timeout `srtt + 4 × rttvar`.
//! Integer nanoseconds only, because a tunnel that disagrees with itself about a float rounding is
//! not diagnosable.
//!
//! The result is clamped twice, and the two floors are the interesting part: [`RTO_MIN`] for a
//! backlog with enough in it that an unacknowledged record proves nothing, [`SPARSE_MIN`] for one
//! that is nearly empty, where the same silence does prove something. See
//! `Connection::sweep_interval` in [`crate::runtime`].

use std::time::Duration;

/// The estimate before any sample: the figure this tunnel shipped with.
///
/// Not a guess dressed up as a measurement — it is the conservative value for a path whose RTT is
/// unknown, and it is what a path with no samples yet still uses.
pub const RTO_INITIAL: Duration = Duration::from_millis(200);

/// Floor for the timeout on a backlog big enough to be a queue. See [`Rtt::rto`].
///
/// Deliberately the same figure as [`RTO_INITIAL`]: a measured fast path is *not* allowed to pull
/// this timer down while hundreds of records are unacknowledged, because in that state the timer is
/// a periodic sweep of a backlog and not a statement about any one record. Shortening it buys one
/// rare thing and costs a common one — every expiry re-sends up to
/// [`RETRANSMIT_BATCH`](crate::runtime::RETRANSMIT_BATCH) records the peer may already hold, on the
/// path that is busiest.
///
/// What measurement buys on that path is the other direction, and it is a real defect: on a 250 ms
/// route a 200 ms sweep fires while the original record is still in flight, so the tunnel resends
/// bytes that were never lost.
pub const RTO_MIN: Duration = Duration::from_millis(200);

/// Ceiling for the computed timeout.
///
/// The variance term is what can run away: one 1.5 s spike on a 40 ms path makes `rttvar` large and
/// the timeout enormous, and an enormous timeout means a genuinely lost record waits that long to be
/// repaired by the slow path. `HOLE_TIMEOUT` is the backstop, but the retransmit timer should not
/// stop being useful to enforce a bound.
pub const RTO_MAX: Duration = Duration::from_secs(2);

/// Samples slower than this are not a round trip; they are the peer's process having been suspended
/// (a laptop lid, a container descheduled) or the loop starved of a worker thread. Feeding one into
/// the average would raise the timeout for minutes on evidence that says nothing about the path.
pub const SAMPLE_MAX: Duration = Duration::from_secs(2);

/// Samples faster than this are not a round trip.
///
/// Not milliseconds: a loopback tunnel genuinely round-trips in a few hundred microseconds, and a
/// floor high enough to exclude that would exclude the fast paths this estimate exists to describe.
/// What has to go is an interval of exactly zero, which means both instants were read inside one
/// scheduler tick rather than that the path is instantaneous.
pub const SAMPLE_MIN: Duration = Duration::from_micros(1);

/// Floor for the sparse-ring timeout, used instead of [`RTO_MIN`] when almost nothing is in flight.
///
/// See [`Rtt::sparse_rto`] for why an empty ring licenses a much tighter timer than a full one.
///
/// This is below [`TICK`](crate::runtime::TICK) on purpose. The loop used to evaluate the
/// retransmit deadline only inside `on_tick`, which made any figure under 50 ms a decoration; the
/// deadline is now its own `select!` arm (`Connection::wait_for_retry`), so 20 ms means 20 ms and
/// the sweep no longer waits for the tick to notice it is due.
pub const SPARSE_MIN: Duration = Duration::from_millis(20);

/// A smoothed round-trip estimate and the timeout derived from it.
#[derive(Debug, Clone, Copy)]
pub struct Rtt {
    srtt: Option<Duration>,
    rttvar: Duration,
    samples: u64,
    rejected: u64,
}

impl Default for Rtt {
    fn default() -> Self {
        Self::new()
    }
}

impl Rtt {
    /// An estimate with no samples, which therefore uses [`RTO_INITIAL`].
    pub fn new() -> Self {
        Self {
            srtt: None,
            rttvar: Duration::ZERO,
            samples: 0,
            rejected: 0,
        }
    }

    /// Record one round-trip sample. Returns whether it was used.
    ///
    /// Rejected samples are counted rather than ignored: `rejected` climbing is the signal that the
    /// peer is being suspended or the loop is starving, which is a different diagnosis from "the
    /// path is slow" and should not be merged into it.
    pub fn on_sample(&mut self, sample: Duration) -> bool {
        if sample < SAMPLE_MIN || sample > SAMPLE_MAX {
            self.rejected = self.rejected.saturating_add(1);
            return false;
        }
        self.samples = self.samples.saturating_add(1);
        let Some(srtt) = self.srtt else {
            // First sample: it is the estimate, and the variance is assumed to be half of it.
            // Starting the variance at zero would make the first timeout exactly the measured RTT,
            // which loses half of every sample's worth of jitter to the clock.
            self.srtt = Some(sample);
            self.rttvar = sample / 2;
            return true;
        };
        // Signed nanoseconds, because the error term's sign is the whole point and `Duration`
        // saturates at zero instead. The averages are the classic 3/4-old + 1/4-new, with the
        // division applied to the difference so the step is one quarter of the error.
        let old = srtt.as_nanos() as i64;
        let err = sample.as_nanos() as i64 - old;
        self.rttvar = Duration::from_nanos(
            ((self.rttvar.as_nanos() as i64) * 3 + err.abs()).max(0) as u64 / 4,
        );
        self.srtt = Some(Duration::from_nanos((old + err / 4).max(1) as u64));
        true
    }

    /// The smoothed round trip, once there is a sample.
    pub fn smooth(&self) -> Option<Duration> {
        self.srtt
    }

    /// The current retransmit timeout: [`RTO_MIN`]..=[`RTO_MAX`] around `srtt + 4 × rttvar`.
    pub fn rto(&self) -> Duration {
        let Some(srtt) = self.srtt else {
            return RTO_INITIAL;
        };
        let raw = srtt.as_nanos() as u64 + 4 * self.rttvar.as_nanos() as u64;
        Duration::from_nanos(raw).clamp(RTO_MIN, RTO_MAX)
    }

    /// The retransmit timeout for a path with almost nothing in flight.
    ///
    /// The conservative floor in [`rto`](Self::rto) exists because a full backlog is a *queued*
    /// backlog: records sitting behind a congested link are legitimately unacknowledged for far
    /// longer than a round trip, and resending them buys nothing. That argument needs the queue to
    /// exist. With a handful of records outstanding the tunnel is idle or carrying a sparse flow
    /// — DNS, STUN, a voice call — and an unacknowledged record there has been unacknowledged for
    /// a whole round trip, which the samples can now say precisely. On the measured path that is
    /// the difference between a lost record costing 200 ms and costing one loop turn.
    ///
    /// A path with no samples keeps [`RTO_INITIAL`]: being sparse is not evidence that the path is
    /// fast.
    pub fn sparse_rto(&self) -> Duration {
        let Some(srtt) = self.srtt else {
            return RTO_INITIAL;
        };
        let raw = srtt.as_nanos() as u64 + 4 * self.rttvar.as_nanos() as u64;
        Duration::from_nanos(raw).clamp(SPARSE_MIN, RTO_MAX)
    }

    /// Samples taken into the estimate, for diagnostics and tests.
    pub fn samples(&self) -> u64 {
        self.samples
    }

    /// Samples thrown out as impossible.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn an_unmeasured_path_keeps_the_conservative_timeout() {
        let r = Rtt::new();
        assert_eq!(r.smooth(), None);
        assert_eq!(r.rto(), RTO_INITIAL);
        assert_eq!(r.samples(), 0);
    }

    #[test]
    fn the_first_sample_becomes_the_estimate_at_half_its_variance() {
        let mut r = Rtt::new();
        assert!(r.on_sample(ms(40)));
        assert_eq!(r.smooth(), Some(ms(40)));
        // One sample says nothing about jitter, so the variance starts at half the sample and the
        // raw figure would be 40 + 4×20 = 120 ms. The floor holds it at the shipped value: a
        // single sample is not evidence for shortening the sweep.
        assert_eq!(r.rto(), RTO_MIN);
        assert!(r.on_sample(ms(1_900)));
        // Now the spread is real, and the timeout follows it up without bound from the floor.
        assert!(r.rto() > ms(800), "rto = {:?}", r.rto());
    }

    #[test]
    fn a_steady_path_converges_but_keeps_the_shipped_floor() {
        let mut r = Rtt::new();
        for _ in 0..40 {
            r.on_sample(ms(30));
        }
        // Exponential averaging with a constant input converges on the input. The timeout does not
        // follow it down: the floor is the shipped figure, because this timer is a sweep and a
        // faster sweep only resends bytes the peer already has.
        assert_eq!(r.smooth(), Some(ms(30)));
        assert_eq!(r.rto(), RTO_MIN, "rto = {:?}", r.rto());
        assert_eq!(RTO_MIN, RTO_INITIAL, "sàn chính là con số đã phát hành");
    }

    #[test]
    fn the_estimate_follows_a_path_that_slowed_down() {
        let mut r = Rtt::new();
        for _ in 0..20 {
            r.on_sample(ms(20));
        }
        let before = r.rto();
        for _ in 0..20 {
            r.on_sample(ms(400));
        }
        // Two things this has to get right, in order: the estimate must arrive at the new path
        // (a timer that still thinks it is on the old one retransmits every record in flight),
        // and the timeout must be comfortably above it.
        assert!(
            r.smooth().expect("có mẫu") > ms(380),
            "srtt = {:?}",
            r.smooth()
        );
        assert!(
            r.rto() > before,
            "đường chậm 20× mà rto vẫn {before:?} thì truyền lại thừa"
        );
        assert!(r.rto() <= RTO_MAX);
    }

    #[test]
    fn one_spike_widens_the_timeout_without_moving_the_estimate_far() {
        // This is what the variance term is for: a single slow sample must not become the new RTT,
        // but it must make the timer safer, because the path just proved it can be that slow.
        let mut r = Rtt::new();
        for _ in 0..30 {
            r.on_sample(ms(40));
        }
        let steady = r.rto();
        r.on_sample(ms(900));
        assert!(
            r.smooth().expect("có mẫu") > ms(40) && r.smooth().expect("có mẫu") < ms(300),
            "một mẫu phải kéo estimate đi một phần tư đường, không phải whole way: {:?}",
            r.smooth()
        );
        assert!(
            r.rto() > steady * 2,
            "spike 900 ms mà rto vẫn {steady:?} thì timer không biết gì"
        );
    }

    #[test]
    fn the_timeout_is_bounded_at_both_ends() {
        let mut r = Rtt::new();
        r.on_sample(ms(1));
        assert!(r.rto() >= RTO_MIN, "sàn: {:?}", r.rto());
        let mut wide = Rtt::new();
        for _ in 0..10 {
            wide.on_sample(ms(1500));
        }
        wide.on_sample(ms(5));
        assert!(wide.rto() <= RTO_MAX, "chừng: {:?}", wide.rto());
    }

    #[test]
    fn a_sparse_backlog_is_measured_in_round_trips_not_in_the_floor() {
        // The whole point of measuring: an idle tunnel with two records outstanding must not wait
        // 200 ms to notice one of them is missing, because there is no queue that could explain
        // the silence.
        let mut r = Rtt::new();
        for _ in 0..20 {
            r.on_sample(ms(2));
        }
        assert_eq!(r.rto(), RTO_MIN, "đường đầy vẫn dùng sàn phát hành");
        assert_eq!(
            r.sparse_rto(),
            SPARSE_MIN,
            "đường thưa phải xuống tới sàn sparse"
        );

        // Nhưng đường thưa *chậm* thì sàn sparse không còn là lựa chọn: 400 ms một vòng, tức
        // bản thân record chưa ack nói lên ít hơn là nó đang bay.
        let mut far = Rtt::new();
        for _ in 0..20 {
            far.on_sample(ms(400));
        }
        assert!(
            far.sparse_rto() >= ms(400) && far.sparse_rto() < ms(600),
            "sparse_rto = {:?}",
            far.sparse_rto()
        );
    }

    #[test]
    fn a_path_with_no_samples_is_not_treated_as_fast() {
        // Being sparse is not evidence of speed: an unmeasured tunnel must keep the shipped
        // figure on both paths, or the first seconds of every session retransmit on a timer
        // nobody has justified.
        let r = Rtt::new();
        assert_eq!(r.rto(), RTO_INITIAL);
        assert_eq!(r.sparse_rto(), RTO_INITIAL);
    }

    #[test]
    fn an_impossible_sample_is_counted_not_averaged() {
        // A peer that was suspended for 30 s answers with a 30 s "round trip". Averaging that in
        // would leave the tunnel retransmitting twice a minute for the rest of the session.
        let mut r = Rtt::new();
        for _ in 0..20 {
            r.on_sample(ms(50));
        }
        let before = r.smooth();
        assert!(!r.on_sample(Duration::from_secs(30)), "phải từ chối");
        assert_eq!(r.rejected(), 1);
        assert_eq!(r.smooth(), before, "mẫu rác không được đổi estimate");
        assert!(
            !r.on_sample(Duration::ZERO),
            "0 ms là lỗi đo, không phải RTT"
        );
        assert_eq!(r.rejected(), 2);
        assert_eq!(r.samples(), 20, "mẫu bị loại không được đếm như mẫu");
    }
}
