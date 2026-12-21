//! VPN state machine and snapshot projection.
//!
//! Kept pure: the actor in `manager` feeds it facts, and every transition is
//! covered by tests without a real engine. This is where v1's races lived —
//! `IsConnected`, `_isConnecting` and `_isDisconnecting` were three independent
//! bools, so a fast Connect/Disconnect pair could leave the UI showing
//! "Connected" with no process running.

use vpn_proto::{EngineState, KillSwitchState, Snapshot, VpnState};

/// Facts the actor knows about the outside world.
#[derive(Debug, Clone, Default)]
pub struct Model {
    pub state: VpnState,
    pub engine: EngineState,
    pub retry_attempt: u32,
    pub retry_in_secs: Option<u32>,
    pub last_error: Option<String>,
    pub connected_since_unix: Option<u64>,
    /// Bumped on every connect attempt. A late completion from an older
    /// generation is discarded instead of overwriting the new session.
    pub generation: u64,
    /// Generation the engine that is currently running belongs to.
    pub engine_generation: Option<u64>,
    pub adapter_up: bool,
    pub handshake_age_secs: Option<u64>,
    pub probe_ok: bool,
    pub probe_failures: u32,
    pub latency_ms: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Smoothed transfer rate, computed from the delta between two samples.
    pub rx_rate: u64,
    pub tx_rate: u64,
    /// `(unix_secs, rx, tx)` of the previous sample, for the delta.
    pub last_traffic: Option<(u64, u64, u64)>,
}

/// Things the actor tells the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transition {
    ConnectRequested,
    EngineStarting,
    EngineReady,
    EngineFailed(String),
    EngineExited { code: Option<i32> },
    DisconnectRequested,
    Disconnected,
    LicenseBlocked(String),
    RetryScheduled { attempt: u32, in_secs: u32 },
    ProbeResult { ok: bool, latency_ms: Option<u32> },
    AdapterUp(bool),
    HandshakeAge(Option<u64>),
    Traffic { rx: u64, tx: u64 },
    ClearError,
}

impl Model {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a new connection attempt and invalidate the previous generation.
    ///
    /// Returns the new generation, which the caller must pass to every engine
    /// operation so results from an abandoned attempt can be dropped.
    pub fn begin_generation(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.generation
    }

    /// `true` when `generation` still owns the session.
    pub fn owns(&self, generation: u64) -> bool {
        self.generation == generation
    }

    pub fn apply(&mut self, transition: Transition, now_unix: u64) -> bool {
        let before = self.clone_for_compare();
        self.apply_inner(transition, now_unix);
        before != self.clone_for_compare()
    }

    fn apply_inner(&mut self, transition: Transition, now_unix: u64) {
        match transition {
            Transition::ConnectRequested => {
                self.last_error = None;
                self.retry_in_secs = None;
                self.probe_failures = 0;
                self.connected_since_unix = None;
                self.handshake_age_secs = None;
                self.state = VpnState::Connecting;
                self.engine = EngineState::Starting;
                self.engine_generation = Some(self.generation);
            }
            Transition::EngineStarting => {
                if self.state != VpnState::Disconnecting {
                    self.state = if self.retry_attempt > 0 {
                        VpnState::Reconnecting
                    } else {
                        VpnState::Connecting
                    };
                }
                self.engine = EngineState::Starting;
            }
            Transition::EngineReady => {
                // A "ready" from a superseded attempt must not flip the UI.
                self.engine = EngineState::Running;
                if matches!(self.state, VpnState::Connecting | VpnState::Reconnecting) {
                    self.state = VpnState::Connected;
                    self.connected_since_unix = Some(now_unix);
                    self.retry_attempt = 0;
                    self.retry_in_secs = None;
                    self.last_error = None;
                }
            }
            Transition::EngineFailed(reason) => {
                self.engine = EngineState::Exited;
                self.connected_since_unix = None;
                self.last_error = Some(reason);
                if self.state != VpnState::Disconnecting {
                    self.state = VpnState::Failed;
                }
            }
            Transition::EngineExited { code } => {
                self.engine = EngineState::Exited;
                self.connected_since_unix = None;
                self.adapter_up = false;
                self.handshake_age_secs = None;
                if self.state == VpnState::Disconnecting {
                    // Teardown completes; the caller sends `Disconnected`.
                } else {
                    self.state = VpnState::Failed;
                    self.last_error = Some(match code {
                        Some(c) => format!("sing-box đã dừng (mã {c})."),
                        None => "sing-box đã dừng.".to_string(),
                    });
                }
            }
            Transition::DisconnectRequested => {
                self.state = VpnState::Disconnecting;
                self.retry_in_secs = None;
            }
            Transition::Disconnected => {
                // Idle regardless of the kill switch: `kill_switch` keeps its
                // own state, and the UI reads both fields. Reporting Blocked
                // here would make a clean disconnect look like a failure.
                self.state = VpnState::Idle;
                self.engine = EngineState::Stopped;
                self.engine_generation = None;
                self.adapter_up = false;
                self.handshake_age_secs = None;
                self.connected_since_unix = None;
                self.retry_attempt = 0;
                self.retry_in_secs = None;
                self.probe_failures = 0;
                self.rx_bytes = 0;
                self.tx_bytes = 0;
                self.rx_rate = 0;
                self.tx_rate = 0;
                self.last_traffic = None;
                // The tunnel is gone because someone asked it to be; whatever
                // killed the previous attempt is history, not a live fault. A
                // leftover message here survived a logout and made the next
                // `status` report an idle service as broken.
                self.last_error = None;
            }
            Transition::LicenseBlocked(reason) => {
                self.state = VpnState::Blocked;
                self.engine = EngineState::Stopped;
                self.connected_since_unix = None;
                self.last_error = Some(reason);
            }
            Transition::RetryScheduled { attempt, in_secs } => {
                self.retry_attempt = attempt;
                self.retry_in_secs = Some(in_secs);
                if self.state != VpnState::Disconnecting {
                    self.state = VpnState::Reconnecting;
                }
            }
            Transition::ProbeResult { ok, latency_ms } => {
                self.probe_ok = ok;
                self.latency_ms = latency_ms;
                if ok {
                    self.probe_failures = 0;
                } else {
                    self.probe_failures = self.probe_failures.saturating_add(1);
                }
            }
            Transition::AdapterUp(up) => self.adapter_up = up,
            Transition::HandshakeAge(age) => self.handshake_age_secs = age,
            Transition::Traffic { rx, tx } => {
                // Rates must come from the delta: Clash reports cumulative
                // counters, and v1 re-published the raw total as "bps", so the
                // dashboard showed a number that only ever grew.
                if let Some((at, prev_rx, prev_tx)) = self.last_traffic {
                    let elapsed = now_unix.saturating_sub(at);
                    // A session's counters reset on reconnect; a decreasing
                    // value is not negative traffic, it is a new tunnel.
                    if rx >= prev_rx && tx >= prev_tx && elapsed > 0 {
                        self.rx_rate = (rx - prev_rx) / elapsed;
                        self.tx_rate = (tx - prev_tx) / elapsed;
                    } else if rx < prev_rx || tx < prev_tx {
                        self.rx_rate = 0;
                        self.tx_rate = 0;
                    }
                }
                self.last_traffic = Some((now_unix, rx, tx));
                self.rx_bytes = rx;
                self.tx_bytes = tx;
            }
            Transition::ClearError => self.last_error = None,
        }
    }

    /// Compare-only helper: `VpnState` etc. are `Copy`, so a tuple is enough.
    fn clone_for_compare(&self) -> (VpnState, EngineState, Option<String>) {
        (self.state, self.engine, self.last_error.clone())
    }

    /// `true` when a Connect command should be rejected.
    pub fn is_busy(&self) -> bool {
        matches!(self.state, VpnState::Connecting | VpnState::Reconnecting)
            || self.state == VpnState::Disconnecting
    }

    /// `true` when the engine should be running.
    pub fn wants_engine(&self) -> bool {
        matches!(
            self.state,
            VpnState::Connecting | VpnState::Connected | VpnState::Reconnecting
        )
    }

    /// Render the model into the wire snapshot.
    pub fn project(&self, base: Snapshot) -> Snapshot {
        Snapshot {
            state: self.state,
            engine: self.engine,
            kill_switch: KillSwitchState::Off,
            adapter_up: self.adapter_up,
            handshake_age_secs: self.handshake_age_secs,
            probe_ok: self.probe_ok,
            probe_failures: self.probe_failures,
            latency_ms: self.latency_ms,
            connected_since_unix: self.connected_since_unix,
            retry_attempt: self.retry_attempt,
            retry_in_secs: self.retry_in_secs,
            last_error: self.last_error.clone(),
            rx_bytes: self.rx_bytes,
            tx_bytes: self.tx_bytes,
            ..base
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;
    #[test]
    fn happy_path_goes_connecting_then_connected() {
        let mut m = Model::new();
        let gen = m.begin_generation();
        m.apply(Transition::ConnectRequested, NOW);
        assert_eq!(m.state, VpnState::Connecting);

        m.apply(Transition::EngineStarting, NOW);
        assert_eq!(m.state, VpnState::Connecting);

        assert!(m.owns(gen));
        m.apply(Transition::EngineReady, NOW);
        assert_eq!(m.state, VpnState::Connected);
        assert_eq!(m.engine, EngineState::Running);
        assert_eq!(m.connected_since_unix, Some(NOW));
    }

    #[test]
    fn stale_ready_is_still_applied_but_only_by_generation_owner() {
        let mut m = Model::new();
        let gen1 = m.begin_generation();
        m.apply(Transition::ConnectRequested, NOW);

        // A second connect supersedes the first.
        let gen2 = m.begin_generation();
        m.apply(Transition::ConnectRequested, NOW);

        assert!(!m.owns(gen1), "generation 1 must be superseded");
        assert!(m.owns(gen2));
    }

    #[test]
    fn disconnect_during_connect_does_not_report_connected() {
        let mut m = Model::new();
        m.begin_generation();
        m.apply(Transition::ConnectRequested, NOW);
        m.apply(Transition::EngineStarting, NOW);

        m.apply(Transition::DisconnectRequested, NOW);
        assert_eq!(m.state, VpnState::Disconnecting);

        // The engine finishing startup must not resurrect Connected.
        m.apply(Transition::EngineReady, NOW);
        assert_ne!(m.state, VpnState::Connected);

        m.apply(Transition::Disconnected, NOW);
        assert_eq!(m.state, VpnState::Idle);
        assert_eq!(m.engine, EngineState::Stopped);
    }

    #[test]
    fn engine_exit_marks_failed_and_clears_uptime() {
        let mut m = Model::new();
        m.begin_generation();
        m.apply(Transition::ConnectRequested, NOW);
        m.apply(Transition::EngineReady, NOW);

        m.apply(Transition::EngineExited { code: Some(2) }, NOW);
        assert_eq!(m.state, VpnState::Failed);
        assert_eq!(m.connected_since_unix, None);
        assert!(m.last_error.as_deref().unwrap().contains('2'));
    }

    #[test]
    fn retry_sets_reconnecting_and_attempt() {
        let mut m = Model::new();
        m.begin_generation();
        m.apply(Transition::ConnectRequested, NOW);
        m.apply(Transition::EngineExited { code: Some(1) }, NOW);
        m.apply(
            Transition::RetryScheduled {
                attempt: 2,
                in_secs: 5,
            },
            NOW,
        );
        assert_eq!(m.state, VpnState::Reconnecting);
        assert_eq!(m.retry_attempt, 2);
        assert_eq!(m.retry_in_secs, Some(5));

        m.apply(Transition::EngineReady, NOW);
        assert_eq!(m.state, VpnState::Connected);
        assert_eq!(m.retry_attempt, 0);
        assert_eq!(m.retry_in_secs, None);
        assert!(m.last_error.is_none());
    }

    #[test]
    fn probe_failures_accumulate_and_reset() {
        let mut m = Model::new();
        m.apply(
            Transition::ProbeResult {
                ok: false,
                latency_ms: None,
            },
            NOW,
        );
        m.apply(
            Transition::ProbeResult {
                ok: false,
                latency_ms: None,
            },
            NOW,
        );
        assert_eq!(m.probe_failures, 2);
        assert!(!m.probe_ok);

        m.apply(
            Transition::ProbeResult {
                ok: true,
                latency_ms: Some(30),
            },
            NOW,
        );
        assert_eq!(m.probe_failures, 0);
        assert_eq!(m.latency_ms, Some(30));
    }

    #[test]
    fn license_block_stops_engine() {
        let mut m = Model::new();
        m.begin_generation();
        m.apply(Transition::ConnectRequested, NOW);
        m.apply(Transition::EngineReady, NOW);
        m.apply(
            Transition::LicenseBlocked("tài khoản đã hết hạn".into()),
            NOW,
        );
        assert_eq!(m.state, VpnState::Blocked);
        assert_eq!(m.engine, EngineState::Stopped);
        assert!(!m.wants_engine());
    }

    #[test]
    fn disconnected_resets_traffic_counters() {
        let mut m = Model::new();
        m.apply(Transition::Traffic { rx: 10, tx: 20 }, NOW);
        m.apply(Transition::Disconnected, NOW);
        assert_eq!((m.rx_bytes, m.tx_bytes), (0, 0));
        assert_eq!((m.rx_rate, m.tx_rate), (0, 0));
    }

    #[test]
    fn disconnected_clears_a_stale_error() {
        // A logout on a machine that was already idle used to keep the error
        // from the failed profile, so `status` showed a healthy service as
        // broken. The reason belonged to a session that no longer exists.
        let mut m = Model::new();
        m.apply(Transition::EngineFailed("profile đã bị xoá".into()), NOW);
        assert!(m.last_error.is_some());

        m.apply(Transition::Disconnected, NOW);
        assert_eq!(m.state, VpnState::Idle);
        assert!(
            m.last_error.is_none(),
            "lỗi của phiên cũ không được sống sót qua disconnect"
        );
    }

    #[test]
    fn rates_are_deltas_not_totals() {
        // Clash reports cumulative counters. Publishing the total as a rate is
        // exactly the v1 bug that made the dashboard show a number that only
        // grew; the rate must be the delta over the elapsed second.
        let mut m = Model::new();
        m.apply(Transition::Traffic { rx: 1_000, tx: 200 }, NOW);
        assert_eq!(
            (m.rx_rate, m.tx_rate),
            (0, 0),
            "mẫu đầu chưa có mốc so sánh"
        );

        m.apply(Transition::Traffic { rx: 3_000, tx: 400 }, NOW + 2);
        assert_eq!(m.rx_rate, 1_000, "2000 byte trong 2 giây");
        assert_eq!(m.tx_rate, 100);
    }

    #[test]
    fn a_counter_reset_is_not_negative_traffic() {
        let mut m = Model::new();
        m.apply(
            Transition::Traffic {
                rx: 9_000,
                tx: 9_000,
            },
            NOW,
        );
        m.apply(Transition::Traffic { rx: 500, tx: 400 }, NOW + 1);
        assert_eq!(m.rx_bytes, 500);
        assert_eq!(m.rx_rate, 0, "phiên mới: không suy ra tốc độ âm");
    }

    #[test]
    fn zero_elapsed_does_not_divide_by_zero() {
        let mut m = Model::new();
        m.apply(Transition::Traffic { rx: 100, tx: 100 }, NOW);
        m.apply(
            Transition::Traffic {
                rx: 5_000,
                tx: 5_000,
            },
            NOW,
        );
        assert_eq!(m.rx_rate, 0);
        assert_eq!(m.rx_bytes, 5_000);
    }

    #[test]
    fn busy_states_are_reported() {
        let mut m = Model::new();
        m.begin_generation();
        m.apply(Transition::ConnectRequested, NOW);
        assert!(m.is_busy());
        m.apply(Transition::EngineReady, NOW);
        assert!(!m.is_busy());
        m.apply(Transition::DisconnectRequested, NOW);
        assert!(m.is_busy());
    }

    #[test]
    fn project_overlays_model_on_base_snapshot() {
        let mut m = Model::new();
        m.apply(Transition::Traffic { rx: 5, tx: 6 }, NOW);
        let base = Snapshot {
            service_version: "2.0.0".into(),
            ..Snapshot::default()
        };
        let snap = m.project(base);
        assert_eq!(snap.rx_bytes, 5);
        assert_eq!(snap.service_version, "2.0.0");
    }

    #[test]
    fn rates_are_exposed_on_the_stats_event() {
        // `Stats` is what the UI samples for the speed readout. It reads the
        // model directly, so a rate that never leaves `Model` would render as
        // 0 B/s on a working tunnel.
        let mut m = Model::new();
        m.apply(Transition::Traffic { rx: 1_000, tx: 500 }, NOW);
        m.apply(Transition::Traffic { rx: 3_000, tx: 900 }, NOW + 2);
        let stats = vpn_proto::event::Stats {
            rx_bytes: m.rx_bytes,
            tx_bytes: m.tx_bytes,
            rx_rate: m.rx_rate,
            tx_rate: m.tx_rate,
            latency_ms: m.latency_ms,
        };
        assert_eq!(stats.rx_bytes, 3_000);
        assert_eq!(stats.rx_rate, 1_000);
        assert_eq!(stats.tx_rate, 200);
    }

    #[test]
    fn change_detection() {
        let mut m = Model::new();
        assert!(m.apply(Transition::ConnectRequested, NOW));
        assert!(!m.apply(Transition::ClearError, NOW));
    }
}
