//! Reconnect backoff.
//!
//! v1 retried every 3 seconds forever, so a server-side block kept the client
//! hammering the API and the log filled with identical failures. The schedule
//! here is 1, 2, 5, 10, 20, 30, then 30 forever, with jitter to stop a fleet of
//! clients from reconnecting in lockstep after a server restart.

use std::time::Duration;

/// Delays in seconds, indexed by attempt (0-based).
pub const SCHEDULE_SECS: [u64; 6] = [1, 2, 5, 10, 20, 30];

/// Never retry forever on a hard failure such as `InvalidKey`; the actor stops
/// after this many attempts and surfaces `Failed`.
pub const MAX_ATTEMPTS: u32 = 8;

/// Delay before attempt `attempt` (0-based).
pub fn delay(attempt: u32) -> Duration {
    let idx = (attempt as usize).min(SCHEDULE_SECS.len() - 1);
    Duration::from_secs(SCHEDULE_SECS[idx])
}

/// Same as [`delay`] plus ±20 % jitter derived from `seed`.
///
/// The seed is passed in instead of read from a clock so the function stays
/// testable and deterministic.
pub fn delay_jittered(attempt: u32, seed: u64) -> Duration {
    let base = delay(attempt);
    let millis = base.as_millis() as u64;
    let span = millis / 5; // 20 %
    if span == 0 {
        return base;
    }
    // Cheap xorshift so we do not need a rand dependency.
    let mut x = seed | 1;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    let offset = x % (span * 2 + 1);
    Duration::from_millis(millis - span + offset)
}

/// `true` when the actor should give up rather than schedule another retry.
pub fn exhausted(attempt: u32) -> bool {
    attempt >= MAX_ATTEMPTS
}

/// Failure classes that must not be retried: retrying an invalid key or a
/// blocked account only wastes API quota and delays the message the user needs
/// to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    Retryable,
    Terminal,
}

pub fn classify(error: &vpn_proto::ErrorCode) -> FailureClass {
    use vpn_proto::ErrorCode as E;
    match error {
        E::InvalidKey
        | E::DevicePending
        | E::DeviceBound
        | E::AccountLocked
        | E::Expired
        | E::SessionExpired
        | E::NotActivated
        | E::GraceExpired
        | E::Unsupported(_)
        | E::AccessDenied => FailureClass::Terminal,
        // 4xx: the request will keep being wrong, so retrying only burns
        // server quota. 5xx and transport errors are worth another attempt.
        E::Server {
            status: 400..=499, ..
        } => FailureClass::Terminal,
        _ => FailureClass::Retryable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpn_proto::ErrorCode;

    #[test]
    fn schedule_grows_then_plateaus() {
        assert_eq!(delay(0), Duration::from_secs(1));
        assert_eq!(delay(1), Duration::from_secs(2));
        assert_eq!(delay(2), Duration::from_secs(5));
        assert_eq!(delay(5), Duration::from_secs(30));
        assert_eq!(delay(50), Duration::from_secs(30));
    }

    #[test]
    fn jitter_stays_within_twenty_percent() {
        let base = delay(5).as_millis() as u64;
        for seed in 0..200u64 {
            let ms = delay_jittered(5, seed).as_millis() as u64;
            assert!(ms >= base - base / 5, "seed {seed} too small: {ms}");
            assert!(ms <= base + base / 5, "seed {seed} too big: {ms}");
        }
    }

    #[test]
    fn jitter_is_not_constant() {
        let a = delay_jittered(5, 1);
        let b = delay_jittered(5, 2);
        assert_ne!(a, b);
    }

    #[test]
    fn attempt_limit_is_respected() {
        assert!(!exhausted(0));
        assert!(!exhausted(MAX_ATTEMPTS - 1));
        assert!(exhausted(MAX_ATTEMPTS));
    }

    #[test]
    fn invalid_key_is_terminal() {
        assert_eq!(classify(&ErrorCode::InvalidKey), FailureClass::Terminal);
    }

    #[test]
    fn server_400_is_terminal_but_503_is_retryable() {
        let bad = ErrorCode::Server {
            status: 409,
            message: "sequence cũ".into(),
        };
        let down = ErrorCode::Server {
            status: 503,
            message: "bảo trì".into(),
        };
        assert_eq!(classify(&bad), FailureClass::Terminal);
        assert_eq!(classify(&down), FailureClass::Retryable);
    }

    #[test]
    fn timeout_is_retryable() {
        assert_eq!(classify(&ErrorCode::Timeout), FailureClass::Retryable);
        assert_eq!(
            classify(&ErrorCode::Network("reset".into())),
            FailureClass::Retryable
        );
    }
}
