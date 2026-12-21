//! Length-bucket padding, scoped to where it changes something.
//!
//! The red-team report (RT-05) is right that padding every packet does not hide
//! a VPN: burst shape, direction ratio, flow duration and the plain fact that
//! one IP receives all of a client's traffic are untouched by length padding,
//! and on a mobile radio the extra bytes cost measurable tail energy.
//!
//! What *does* work, and is cheap, is removing the fixed-length signature of
//! tunnel control traffic:
//!
//! * keepalives, which otherwise appear as a perfectly periodic constant-size
//!   beacon even while the user is idle;
//! * the first few records of a session, where the client's initial burst is
//!   most distinctive.
//!
//! Handshake and resume records are the other obvious target - a constant size is a
//! single-line DPI rule - and padding them is safe, because a control message's
//! length follows from its tag so the receiver can strip the filler. What is missing
//! is the sender: see [`TrafficClass::Control`].
//!
//! After that, padding is off. Bulk transfer consists of full-size records
//! where padding cannot do anything (there is no room), and voice traffic is
//! 40–200 bytes every 20 ms where padding to 1200 bytes would multiply the
//! user's bill by six.
//!
//! The bucket list is deliberately coarse (powers of two plus a few fillers):
//! a fine-grained distribution would itself be a fingerprint, and an
//! implementation-specific one at that.

use crate::MAX_PAYLOAD_LEN;

/// What the record is for. Padding policy is per class, not global.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficClass {
    /// Handshake, resume, control.
    ///
    /// These are the constant sizes a censor would match on, and they are the
    /// cheapest padding available. Unlike a data record, a padded control record is
    /// still decodable: every control message is a tag plus a body whose length the
    /// tag fixes, so `Control::message_len` says where the message ends and the
    /// filler is dropped on receipt (`Session::receive`). Padding therefore costs no
    /// correctness, which is the whole reason the knob defaults to on.
    ///
    /// The engine does not use it yet: its acks go out through `Session::issue`, and
    /// resume records are built in `resume::seal_attach` without the session at all.
    /// Closing those two is M3, not a missing accident.
    Control,
    /// Keepalive while idle.
    Idle,
    /// Interactive: RTP, calls, games. Never padded: latency and per-packet
    /// cost dominate.
    Interactive,
    /// Bulk transfer. Padding stops after the first few records.
    Bulk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PadPolicy {
    /// Pad control records to a bucket.
    ///
    /// See [`TrafficClass::Control`]: the padding is removable on the way in, so
    /// turning this on costs bytes and not correctness.
    pub pad_control: bool,
    /// Pad idle keepalives to a bucket.
    pub pad_idle: bool,
    /// Pad the first N records of a session regardless of class.
    pub warmup_records: u32,
    /// Bytes added to the bucket ceiling, so the padded shape is not a sharp
    /// spike at exactly the bucket boundary.
    pub jitter_max: u8,
    /// Never pad beyond this. Keeps a single record inside one MTU after the
    /// carrier adds its own overhead.
    pub max_padded_len: usize,
}

impl Default for PadPolicy {
    fn default() -> Self {
        Self {
            pad_control: true,
            pad_idle: true,
            // Deliberately small: the session's opening burst is distinctive
            // precisely because it has a shape; only the first handful of
            // records are worth flattening.
            warmup_records: 4,
            jitter_max: 3,
            // 1280 (IPv6 minimum MTU) minus 24 (header) minus ~60 (QUIC short
            // header + tag + IPv6/UDP) leaves ~1150 for the payload.
            max_padded_len: 1150,
        }
    }
}

/// Per-session padding bookkeeping.
#[derive(Debug, Clone)]
pub struct Padder {
    policy: PadPolicy,
    emitted: u32,
}

impl Padder {
    pub fn new(policy: PadPolicy) -> Self {
        Self { policy, emitted: 0 }
    }

    pub fn policy(&self) -> &PadPolicy {
        &self.policy
    }

    pub fn emitted(&self) -> u32 {
        self.emitted
    }

    /// Decide the on-the-wire payload length for a record.
    ///
    /// `real_len` is the number of payload bytes that actually exist.
    /// `jitter` is a value in `0..=255`, supplied by the caller so this stays a
    /// pure function (tests must be deterministic, and a repeated call with the
    /// same inputs must produce the same answer).
    ///
    /// Returns a length `>= real_len`, or `real_len` when padding does not help.
    pub fn padded_len(&mut self, class: TrafficClass, real_len: usize, jitter: u8) -> usize {
        self.emitted = self.emitted.saturating_add(1);
        let warmup = self.emitted <= self.policy.warmup_records;

        let want = match class {
            TrafficClass::Control => self.policy.pad_control,
            TrafficClass::Idle => self.policy.pad_idle,
            TrafficClass::Interactive => false,
            TrafficClass::Bulk => warmup,
        };
        if !want {
            return real_len;
        }
        if real_len >= self.policy.max_padded_len {
            // Already at or past the ceiling: any padding would either be
            // invisible (still above the bucket) or push past the MTU.
            return real_len;
        }

        let bucket = self.bucket_at_least(real_len);
        // `jitter_max` is a `u8`, and `jitter_max + 1` in `u8` arithmetic is an
        // overflow panic in debug and a zero divisor in release at the value 255.
        // Widening first makes both impossible, so a policy that skipped
        // `validate()` still cannot crash a tunnel.
        let span = usize::from(self.policy.jitter_max) + 1;
        let extra = usize::from(jitter) % span;
        let target = (bucket + extra).min(self.policy.max_padded_len);
        target.max(real_len)
    }

    /// Smallest bucket boundary `>= len`.
    fn bucket_at_least(&self, len: usize) -> usize {
        for bucket in BUCKETS {
            if bucket >= len {
                return bucket;
            }
        }
        self.policy.max_padded_len
    }
}

/// Length buckets. Coarse on purpose: 1, 2, 3, 4, 6, 8, 12 × 64, then 1024.
///
/// A dense set would be a fingerprint of this implementation; this set spans the
/// sizes the control traffic actually has while staying inside one datagram.
pub const BUCKETS: [usize; 10] = [64, 128, 192, 256, 384, 512, 640, 768, 896, 1024];

impl PadPolicy {
    /// Sanity check used by the config loader. A policy that pads interactive
    /// traffic, or that pads past the MTU, is a misconfiguration with a user
    /// visible cost, so it is refused rather than clamped silently.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.max_padded_len > MAX_PAYLOAD_LEN {
            return Err("max_padded_len vượt MAX_PAYLOAD_LEN");
        }
        if self.max_padded_len == 0 {
            return Err("max_padded_len = 0");
        }
        if self.jitter_max > 64 {
            return Err("jitter_max quá lớn");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn padder() -> Padder {
        Padder::new(PadPolicy::default())
    }

    #[test]
    fn a_control_record_does_not_have_a_fixed_on_wire_size() {
        // The one place padding is unambiguously worth its bytes: a control
        // record whose size is always the same is a one-line DPI rule.
        let mut p = padder();
        // Same payload, different jitter → different on-wire length.
        let variants: std::collections::BTreeSet<usize> = (0..8u8)
            .map(|j| p.padded_len(TrafficClass::Control, 30, j))
            .collect();
        assert!(
            variants.len() > 1,
            "một control record cố định vẫn ra một kích thước: {variants:?}"
        );

        // Different payloads land on different buckets, so the set of sizes a
        // passive observer sees is spread over the whole bucket list rather than
        // clustering on one value.
        let mut p = Padder::new(PadPolicy {
            warmup_records: 0,
            jitter_max: 0,
            ..PadPolicy::default()
        });
        let mut sizes = std::collections::BTreeSet::new();
        // Only up to the largest bucket: above it the ceiling takes over and the
        // length is the real one, which is a different (correct) branch.
        for real in 1..=*BUCKETS.last().expect("buckets") {
            sizes.insert(p.padded_len(TrafficClass::Control, real, 0));
        }
        assert_eq!(
            sizes.len(),
            BUCKETS.len(),
            "kích thước control phải trải đều các bucket: {sizes:?}"
        );
    }

    #[test]
    fn interactive_traffic_is_never_padded() {
        // RTP at 60 bytes every 20 ms padded to 640 would multiply the user's
        // mobile bill and add MTU pressure for no gain.
        let mut p = padder();
        for real in [40, 60, 120, 200, 400] {
            assert_eq!(
                p.padded_len(TrafficClass::Interactive, real, 2),
                real,
                "VoIP bị đệm"
            );
        }
    }

    #[test]
    fn bulk_stops_padding_after_the_warmup() {
        let mut p = padder();
        let n = PadPolicy::default().warmup_records;
        for _ in 0..n {
            assert!(p.padded_len(TrafficClass::Bulk, 100, 0) > 100);
        }
        for _ in 0..10 {
            assert_eq!(p.padded_len(TrafficClass::Bulk, 100, 0), 100);
        }
    }

    #[test]
    fn padding_never_shrinks_a_record() {
        let mut p = padder();
        for real in 0..1200usize {
            let out = p.padded_len(TrafficClass::Control, real, 1);
            assert!(out >= real, "real={real} out={out}");
        }
    }

    #[test]
    fn padding_never_exceeds_the_ceiling() {
        let mut p = padder();
        let ceiling = p.policy().max_padded_len;
        for real in 0..2000usize {
            let out = p.padded_len(TrafficClass::Control, real, 255);
            assert!(out <= ceiling.max(real), "real={real} out={out}");
        }
    }

    #[test]
    fn a_full_size_record_is_left_alone() {
        // A 1400-byte TUN read cannot be padded inside a 1280-byte MTU; trying
        // would only force fragmentation.
        let mut p = padder();
        assert_eq!(p.padded_len(TrafficClass::Control, 1400, 3), 1400);
    }

    #[test]
    fn padded_sizes_are_deterministic_for_the_same_inputs() {
        // The function is pure so that a record whose length decision was made
        // once can be reconstructed; nondeterminism here would make a replay
        // after a carrier switch produce a different size, which is itself an
        // observable.
        let mut a = padder();
        let mut b = padder();
        for real in 0..40usize {
            assert_eq!(
                a.padded_len(TrafficClass::Control, real, 3),
                b.padded_len(TrafficClass::Control, real, 3)
            );
        }
    }

    #[test]
    fn jitter_moves_the_length_off_the_bucket_boundary() {
        let mut p = Padder::new(PadPolicy {
            warmup_records: 0,
            ..PadPolicy::default()
        });
        // real=65 lands on bucket 128; jitter must produce a different value
        // some of the time, otherwise the padded length is exactly 128 always.
        let values: std::collections::BTreeSet<_> = (0..8u8)
            .map(|j| p.padded_len(TrafficClass::Control, 65, j))
            .collect();
        assert!(values.len() > 1, "jitter không có tác dụng: {values:?}");
    }

    #[test]
    fn a_misconfigured_policy_is_rejected() {
        let p = PadPolicy {
            max_padded_len: MAX_PAYLOAD_LEN + 1,
            ..PadPolicy::default()
        };
        assert!(p.validate().is_err());
        let p = PadPolicy {
            max_padded_len: 0,
            ..PadPolicy::default()
        };
        assert!(p.validate().is_err());
        assert!(PadPolicy::default().validate().is_ok());
    }

    #[test]
    fn buckets_are_ascending_and_inside_the_ceiling() {
        let mut prev = 0;
        for b in BUCKETS {
            assert!(b > prev, "bucket không tăng: {b}");
            prev = b;
        }
        assert!(*BUCKETS.last().expect("buckets") <= PadPolicy::default().max_padded_len);
    }
}
