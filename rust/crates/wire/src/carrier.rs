//! Carrier arbitration: QUIC/UDP (fast) versus TLS/TCP (survives UDP blocking).
//!
//! The state machine is a pure function of observations and an explicit
//! millisecond clock, so every rule below — including the anti-flap rules, which
//! are the ones that actually break in the field — is tested without a socket.
//!
//! # The policy, and why it is not "wait and see"
//!
//! [Red team finding RT-01] is correct that a carrier switch cannot be
//! invisible: the new carrier needs a handshake, and a voice call does not
//! survive a two-second hole. So the policy never *waits* for the active carrier
//! to fail before the replacement exists. It opens the standby **in parallel**
//! as soon as the active one shows the first sign of trouble, and switches only
//! once the standby is confirmed usable.
//!
//! That turns the outage from "detect (1.5–3 s) + handshake (2 RTT)" into
//! "handshake, overlapping with detection", and it costs one idle TCP
//! connection per user on the server. It is also why the ring only has to
//! cover a fraction of a second rather than megabytes.
//!
//! # Anti-flap
//!
//! Every switch costs the peer a handshake and a replay, so the state machine
//! refuses to switch away from a carrier it has not been on for [`DWELL_MS`].
//! Going back to UDP is deliberately slower than leaving it: a network that
//! broke UDP once will usually break it again, and flapping between carriers is
//! worse than staying on the working one.
//!
//! [RT-01]: ../../docs/red-team.md

/// Milliseconds a carrier must be in use before the controller will switch away.
/// A switch inside this window is refused, not queued: the observation that
/// triggered it is stale by the time we could act.
pub const DWELL_MS: u64 = 3_000;

/// How long the standby may sit open with no traffic before it is closed. Keeps
/// the server's idle-connection count bounded.
pub const STANDBY_IDLE_CLOSE_MS: u64 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// QUIC over UDP. Fine-grained loss recovery, no head-of-line blocking.
    Udp,
    /// TLS 1.3 over TCP. Survives UDP filtering and gives up loss recovery.
    Tcp,
}

impl Carrier {
    pub fn as_str(self) -> &'static str {
        match self {
            Carrier::Udp => "udp",
            Carrier::Tcp => "tcp",
        }
    }

    /// Whether this carrier cuts records out of a byte sequence rather than handing each one
    /// over as a unit.
    ///
    /// The distinction decides what a framing failure costs. On a datagram carrier every record
    /// is its own packet, so one that cannot be parsed destroys that record and nothing else —
    /// the right answer is to drop it and keep going. On a stream carrier the record boundaries
    /// exist only because a length prefix said where they are, so a prefix that lies means the
    /// reader no longer knows where the next record begins: the damage is not one record but
    /// every byte after it, and continuing means reading garbage forever.
    ///
    /// `Udp` here is the QUIC **DATAGRAM frame** carrier, not QUIC streams. The tunnel never
    /// opens a stream, which is what keeps record boundaries intact on it.
    pub fn is_stream(self) -> bool {
        matches!(self, Carrier::Tcp)
    }
}

/// An observation from the carrier layer. These are the only inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    /// A send on the active carrier failed at the socket level. The strongest
    /// signal available: on Windows this is `WSAECONNRESET`/`WSAENETUNREACH`
    /// from an ICMP port-unreachable, which is exactly what a UDP-blocking
    /// middlebox produces.
    SendFailed,
    /// The active carrier has carried no acknowledged bytes for this many
    /// milliseconds.
    Stall { for_ms: u64 },
    /// A new network path appeared (interface change, VPN reconnect, roaming).
    /// The active carrier's 4-tuple is now stale.
    PathChanged,
    /// The standby finished its handshake and answered a probe.
    StandbyReady,
    /// The standby handshake failed or died.
    StandbyFailed,
    /// A periodic reachability probe on UDP succeeded with this RTT.
    UdpProbeOk { rtt_ms: u32 },
    /// A UDP probe was attempted and did not answer, or answered too slowly to use.
    ///
    /// This is not the same as saying nothing. The streak exists because one good probe on a
    /// path that breaks every ten seconds would cause a switch into a dead carrier and a
    /// switch back, and the cost of that pair is paid by whoever has bytes in flight. Silence
    /// on failure leaves the streak where it was, so `good, good, five minutes of failure,
    /// good` reads as a recovery — which is precisely the flap the streak was written to
    /// prevent.
    UdpProbeFailed,
    /// The active carrier is proven healthy (acknowledged bytes flowing).
    ActiveOk,
    /// Tick, so time-based rules can fire without an external caller.
    Tick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// Nothing to do.
    None,
    /// Start a standby connection on `carrier` without switching traffic yet.
    OpenStandby(Carrier),
    /// Move new records to `carrier`. The ring replays the backlog.
    SwitchTo(Carrier),
    /// Close the standby; the active carrier recovered.
    CloseStandby,
}

impl Signal {
    pub fn is_actionable(self) -> bool {
        !matches!(self, Signal::None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarrierPolicy {
    /// Open the standby after the active carrier has stalled this long.
    pub open_standby_after_ms: u64,
    /// Switch once the standby is ready *and* the active carrier has been dead
    /// this long. A hard failure (`SendFailed`) bypasses this.
    pub switch_after_ms: u64,
    /// Consecutive good UDP probes required before considering UDP again.
    pub udp_recover_probes: u8,
    /// Minimum delay between UDP probes while on TCP.
    pub udp_probe_interval_ms: u64,
    /// A UDP probe slower than this does not count as healthy: a carrier that
    /// has 800 ms RTT is worse than TCP.
    pub udp_probe_max_rtt_ms: u32,
    pub dwell_ms: u64,
    pub standby_idle_close_ms: u64,
}

impl Default for CarrierPolicy {
    fn default() -> Self {
        Self {
            // One PTO at a 250 ms RTT. Past this, a probe is cheap insurance.
            open_standby_after_ms: 750,
            // By 3 s a voice call has died anyway; switching later only makes
            // the next attempt slower.
            switch_after_ms: 2_500,
            udp_recover_probes: 3,
            udp_probe_interval_ms: 15_000,
            udp_probe_max_rtt_ms: 600,
            dwell_ms: DWELL_MS,
            standby_idle_close_ms: STANDBY_IDLE_CLOSE_MS,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CarrierController {
    policy: CarrierPolicy,
    active: Carrier,
    /// When the active carrier last proved it carries data.
    last_active_ok_ms: u64,
    /// When the current carrier was adopted.
    adopted_at_ms: u64,
    /// Whether a standby connection is open (or being opened).
    standby: Option<Carrier>,
    standby_opened_ms: u64,
    /// Last time the standby carried anything.
    standby_last_used_ms: u64,
    /// Consecutive good UDP probes while on TCP.
    udp_good_probes: u8,
    last_udp_probe_ms: Option<u64>,
    /// Set while the active carrier is known to be dead, so a `Stall` and a
    /// `SendFailed` for the same incident produce one switch, not two.
    dead_since_ms: Option<u64>,
    /// Whether the incident that set `dead_since_ms` was a hard failure.
    ///
    /// A socket-level failure is proof the path is gone, so it bypasses
    /// [`CarrierPolicy::switch_after_ms`]; a stall is only inferential and waits for
    /// that threshold before committing.
    dead_is_hard: bool,
    /// The standby finished its handshake and is waiting for the switch to be
    /// allowed.
    ///
    /// `StandbyReady` is an *edge*: it arrives once, when the handshake completes.
    /// The dwell rule, however, is time-based, and a handshake that finishes 100 ms
    /// after the failure almost always does so inside the dwell window. If the
    /// refusal at that instant were final, the controller would forget the standby
    /// was usable and never switch — the exact failover it exists to perform. So the
    /// readiness is remembered and re-examined on every tick until it is acted on.
    standby_ready: bool,
    /// Number of switches, for diagnostics and for tests that assert no flap.
    switches: u64,
}

impl CarrierController {
    pub fn new(now_ms: u64) -> Self {
        Self::with_policy(now_ms, CarrierPolicy::default())
    }

    pub fn with_policy(now_ms: u64, policy: CarrierPolicy) -> Self {
        Self {
            policy,
            active: Carrier::Udp,
            last_active_ok_ms: now_ms,
            adopted_at_ms: now_ms,
            standby: None,
            standby_opened_ms: 0,
            standby_last_used_ms: 0,
            udp_good_probes: 0,
            last_udp_probe_ms: None,
            dead_since_ms: None,
            dead_is_hard: false,
            standby_ready: false,
            switches: 0,
        }
    }

    pub fn active(&self) -> Carrier {
        self.active
    }

    pub fn standby(&self) -> Option<Carrier> {
        self.standby
    }

    pub fn switches(&self) -> u64 {
        self.switches
    }

    pub fn policy(&self) -> &CarrierPolicy {
        &self.policy
    }

    /// Feed an observation, get the one action to take.
    pub fn observe(&mut self, now_ms: u64, obs: Observation) -> Signal {
        match obs {
            Observation::ActiveOk => {
                self.last_active_ok_ms = now_ms;
                self.dead_since_ms = None;
                self.dead_is_hard = false;
                if self.active == Carrier::Udp {
                    self.udp_good_probes = self.udp_good_probes.saturating_add(1);
                    // A working UDP carrier makes a standby pointless.
                    if self.standby.is_some() {
                        self.standby = None;
                        self.standby_ready = false;
                        return Signal::CloseStandby;
                    }
                }
                Signal::None
            }

            Observation::SendFailed => {
                // A hard failure on the active carrier: the standby is the only
                // way out, and if it is not up yet, open it now. A socket error is
                // proof, not inference, so it is allowed to switch as soon as a
                // standby is ready rather than waiting out `switch_after_ms`.
                if self.dead_since_ms.is_none() {
                    self.dead_since_ms = Some(now_ms);
                    self.dead_is_hard = true;
                }
                self.ensure_standby(now_ms)
            }

            Observation::Stall { for_ms } => {
                if for_ms >= self.policy.open_standby_after_ms && self.dead_since_ms.is_none() {
                    self.dead_since_ms = Some(now_ms.saturating_sub(for_ms));
                    self.dead_is_hard = false;
                }
                // Both thresholds lead to the same immediate action: get the
                // replacement path up. The difference is only in how long we
                // have been dead, which `dead_since_ms` now records.
                if for_ms >= self.policy.open_standby_after_ms {
                    self.ensure_standby(now_ms)
                } else {
                    Signal::None
                }
            }

            Observation::PathChanged => {
                // The 4-tuple the active carrier was using no longer exists.
                // Same reasoning as a hard send failure.
                if self.dead_since_ms.is_none() {
                    self.dead_since_ms = Some(now_ms);
                    self.dead_is_hard = true;
                }
                self.ensure_standby(now_ms)
            }

            Observation::StandbyReady => {
                if self.standby.is_none() {
                    return Signal::None;
                }
                // Remember it and try once. `ready_since` is not needed: the dwell
                // rule is on how long the *active* carrier has been in use, which
                // `adopted_at_ms` already holds, and `dead_since_ms` holds how long
                // it has been known dead.
                self.standby_ready = true;
                self.ready_to_switch(now_ms)
            }

            Observation::StandbyFailed => {
                self.standby = None;
                self.standby_ready = false;
                Signal::None
            }

            Observation::UdpProbeOk { rtt_ms } => {
                if self.active != Carrier::Tcp {
                    return Signal::None;
                }
                if rtt_ms > self.policy.udp_probe_max_rtt_ms {
                    // Reachable but not worth using; reset the streak so a slow
                    // probe cannot accumulate into a switch.
                    self.udp_good_probes = 0;
                    return Signal::None;
                }
                self.udp_good_probes = self.udp_good_probes.saturating_add(1);
                if self.udp_good_probes >= self.policy.udp_recover_probes && self.can_switch(now_ms)
                {
                    // Going back to UDP is optimistic: open a standby first and
                    // let the normal ready path confirm it.
                    self.ensure_standby(now_ms)
                } else {
                    Signal::None
                }
            }

            Observation::UdpProbeFailed => {
                self.udp_good_probes = 0;
                Signal::None
            }

            Observation::Tick => self.tick(now_ms),
        }
    }

    fn tick(&mut self, now_ms: u64) -> Signal {
        // A standby that finished its handshake while the active carrier was still
        // inside its dwell window (or still inside `switch_after_ms`) was not switched
        // to at that moment. The observation is an edge and will not come again, so
        // the decision is re-taken here on every tick until it can be acted on.
        if self.standby_ready {
            let signal = self.ready_to_switch(now_ms);
            if signal.is_actionable() {
                return signal;
            }
        }
        // Close a standby that has been open with nothing to do.
        //
        // There is no "standby is the only working path" case to protect: a
        // standby that got promoted is cleared by `switch_to`, so anything still
        // sitting in `standby` is by definition unused. Leaving it open forever
        // is what turns one blip into a permanently open TCP connection on the
        // server.
        if let Some(_carrier) = self.standby {
            let idle_since = self.standby_last_used_ms.max(self.standby_opened_ms);
            if now_ms.saturating_sub(idle_since) >= self.policy.standby_idle_close_ms {
                self.standby = None;
                self.standby_ready = false;
                return Signal::CloseStandby;
            }
        }
        Signal::None
    }

    /// Commit the pending switch if both time rules now allow it.
    ///
    /// Two independent gates have to be open. `dwell` stops flapping by making a
    /// switch cost at least one full dwell window. `switch_after_ms` is the other
    /// half and applies to a *stall* only: an inference that the carrier is dead has
    /// to hold for that long before traffic is moved, whereas a socket-level failure
    /// is direct evidence and skips it.
    fn ready_to_switch(&mut self, now_ms: u64) -> Signal {
        if !self.standby_ready {
            return Signal::None;
        }
        let Some(ready) = self.standby else {
            // The standby disappeared underneath the flag (a close path that did not
            // clear it, or a future edit). Clearing here keeps the two in step.
            self.standby_ready = false;
            return Signal::None;
        };
        if !self.can_switch(now_ms) {
            return Signal::None;
        }
        // `switch_after_ms` delays a switch, it never forbids one. A stall is an
        // inference, so it has to hold for that long before traffic moves; a hard
        // failure skips it, and a standby opened optimistically (recovering to UDP
        // while TCP is fine) has no death clock at all, which is also correct —
        // there is nothing to wait out.
        if let Some(dead_at) = self.dead_since_ms {
            if !self.dead_is_hard && now_ms.saturating_sub(dead_at) < self.policy.switch_after_ms {
                return Signal::None;
            }
        }
        self.switch_to(now_ms, ready);
        Signal::SwitchTo(ready)
    }

    fn ensure_standby(&mut self, now_ms: u64) -> Signal {
        if self.standby.is_some() {
            return Signal::None;
        }
        let other = match self.active {
            Carrier::Udp => Carrier::Tcp,
            Carrier::Tcp => Carrier::Udp,
        };
        self.standby = Some(other);
        // A brand-new standby has not handshaken yet; any previous readiness was
        // about a connection that no longer exists.
        self.standby_ready = false;
        self.standby_opened_ms = now_ms;
        self.standby_last_used_ms = now_ms;
        Signal::OpenStandby(other)
    }

    fn can_switch(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.adopted_at_ms) >= self.policy.dwell_ms
    }

    fn switch_to(&mut self, now_ms: u64, carrier: Carrier) {
        self.active = carrier;
        self.adopted_at_ms = now_ms;
        self.last_active_ok_ms = now_ms;
        self.dead_since_ms = None;
        self.dead_is_hard = false;
        self.standby = None;
        self.standby_ready = false;
        self.udp_good_probes = 0;
        self.switches += 1;
    }

    /// Whether a UDP probe is due, and mark it sent.
    pub fn poll_udp_probe(&mut self, now_ms: u64) -> bool {
        if self.active != Carrier::Tcp {
            return false;
        }
        match self.last_udp_probe_ms {
            Some(last) if now_ms.saturating_sub(last) < self.policy.udp_probe_interval_ms => false,
            _ => {
                self.last_udp_probe_ms = Some(now_ms);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctl() -> CarrierController {
        CarrierController::new(0)
    }

    #[test]
    fn a_healthy_udp_carrier_does_nothing() {
        let mut c = ctl();
        for t in 0..20 {
            assert_eq!(
                c.observe(t * 100, Observation::ActiveOk),
                Signal::None,
                "t={t}"
            );
        }
        assert_eq!(c.active(), Carrier::Udp);
        assert_eq!(c.standby(), None);
    }

    #[test]
    fn a_socket_failure_opens_the_standby_immediately() {
        // The single strongest signal: Windows surfaces a blocked UDP port as
        // an ICMP unreachable, which is a hard send failure. Waiting for PTO
        // here would add seconds for no information.
        let mut c = ctl();
        assert_eq!(
            c.observe(1_000, Observation::SendFailed),
            Signal::OpenStandby(Carrier::Tcp)
        );
        assert_eq!(c.standby(), Some(Carrier::Tcp));
    }

    #[test]
    fn the_standby_is_opened_once_not_again_per_packet() {
        // A dead carrier fails every send. One standby, not one per packet.
        let mut c = ctl();
        assert_eq!(
            c.observe(1_000, Observation::SendFailed),
            Signal::OpenStandby(Carrier::Tcp)
        );
        for t in 1..50 {
            assert_eq!(c.observe(1_000 + t, Observation::SendFailed), Signal::None);
        }
        assert_eq!(c.switches(), 0);
    }

    #[test]
    fn the_switch_waits_for_the_dwell_window() {
        // Switching within DWELL_MS would be acting on a stale observation and
        // is the direct cause of flapping.
        let mut c = ctl();
        c.observe(0, Observation::SendFailed);
        assert_eq!(c.observe(1_000, Observation::StandbyReady), Signal::None);
        assert_eq!(c.active(), Carrier::Udp, "chưa được đổi sau 1s");
        assert_eq!(
            c.observe(DWELL_MS, Observation::StandbyReady),
            Signal::SwitchTo(Carrier::Tcp)
        );
        assert_eq!(c.active(), Carrier::Tcp);
        assert_eq!(c.switches(), 1);
    }

    #[test]
    fn a_standby_that_becomes_ready_inside_the_dwell_window_switches_when_it_ends() {
        // The realistic failover: UDP dies 300 ms into the connection, the standby
        // handshake finishes 900 ms later, and both of those land *before* the dwell
        // window closes. `StandbyReady` arrives once, and if the refusal at that
        // instant is final then the tunnel never switches at all - it sits on the
        // dead carrier forever while a perfectly good TCP path waits unused. This
        // is the one case the controller exists for, so the decision has to be
        // re-examined when the window ends, not only on the observation that
        // happened to arrive first.
        let mut c = ctl();
        c.observe(0, Observation::SendFailed);
        assert_eq!(
            c.observe(900, Observation::StandbyReady),
            Signal::None,
            "trong dwell thì chưa được đổi"
        );
        assert_eq!(c.standby(), Some(Carrier::Tcp), "standby vẫn phải còn đó");
        // The window ends and a tick arrives - the same tick the loop already sends
        // for every other time-based rule.
        assert_eq!(
            c.observe(DWELL_MS, Observation::Tick),
            Signal::SwitchTo(Carrier::Tcp),
            "hết dwell mà standby đã sẵn sàng thì phải chuyển, không bỏ mất lần báo"
        );
        assert_eq!(c.active(), Carrier::Tcp);
        assert_eq!(c.switches(), 1);
    }

    #[test]
    fn a_stall_has_to_hold_for_switch_after_ms_before_traffic_moves() {
        // A stall is an inference: no bytes were acknowledged, but the socket
        // never reported an error. Moving traffic on an inference alone is how a
        // busy server that simply fell behind gets its users shoved onto TCP for
        // no reason. So the standby is opened at `open_standby_after_ms` but the
        // switch waits for `switch_after_ms` of continuous death.
        let policy = CarrierPolicy {
            dwell_ms: 1_000, // already past, so the dwell gate is not what holds it
            ..CarrierPolicy::default()
        };
        let mut c = CarrierController::with_policy(0, policy);
        assert_eq!(
            c.observe(0, Observation::Stall { for_ms: 750 }),
            Signal::OpenStandby(Carrier::Tcp)
        );
        assert_eq!(
            c.observe(1_000, Observation::StandbyReady),
            Signal::None,
            "dwell đã hết nhưng chết chưa đủ lâu: chưa được đổi"
        );
        assert_eq!(
            c.observe(2_400, Observation::Tick),
            Signal::None,
            "còn 100 ms nữa mới đủ switch_after_ms"
        );
        assert_eq!(
            c.observe(2_500, Observation::Tick),
            Signal::SwitchTo(Carrier::Tcp),
            "đủ switch_after_ms thì phải chuyển"
        );
        assert_eq!(c.active(), Carrier::Tcp);
    }

    #[test]
    fn a_hard_send_failure_skips_the_switch_delay() {
        // `WSAECONNRESET` from an ICMP unreachable is proof, not inference: the
        // path is gone and waiting out `switch_after_ms` only adds dead air.
        let policy = CarrierPolicy {
            dwell_ms: 1_000,
            ..CarrierPolicy::default()
        };
        let mut c = CarrierController::with_policy(0, policy);
        c.observe(0, Observation::SendFailed);
        assert_eq!(
            c.observe(1_000, Observation::StandbyReady),
            Signal::SwitchTo(Carrier::Tcp),
            "lỗi socket là bằng chứng, không phải suy đoán"
        );
        assert_eq!(c.active(), Carrier::Tcp);
    }

    #[test]
    fn a_ready_standby_that_the_peer_never_confirms_does_not_switch() {
        let mut c = ctl();
        c.observe(0, Observation::SendFailed);
        c.observe(500, Observation::StandbyFailed);
        assert_eq!(c.standby(), None);
        assert_eq!(c.observe(5_000, Observation::StandbyReady), Signal::None);
        assert_eq!(c.active(), Carrier::Udp);
    }

    #[test]
    fn recovery_closes_the_standby_instead_of_switching() {
        // The failure was transient. Closing the idle TCP connection keeps the
        // server's connection count honest.
        let mut c = ctl();
        c.observe(0, Observation::SendFailed);
        assert_eq!(c.observe(200, Observation::ActiveOk), Signal::CloseStandby);
        assert_eq!(c.standby(), None);
        assert_eq!(c.observe(10_000, Observation::StandbyReady), Signal::None);
        assert_eq!(c.active(), Carrier::Udp);
    }

    #[test]
    fn a_stall_opens_the_standby_before_it_switches() {
        let mut c = ctl();
        let policy = *c.policy();
        assert_eq!(
            c.observe(1_000, Observation::Stall { for_ms: 100 }),
            Signal::None
        );
        assert_eq!(
            c.observe(
                2_000,
                Observation::Stall {
                    for_ms: policy.open_standby_after_ms
                }
            ),
            Signal::OpenStandby(Carrier::Tcp)
        );
        assert_eq!(c.active(), Carrier::Udp);
    }

    #[test]
    fn getting_back_to_udp_needs_several_good_probes() {
        // A network that broke UDP once will usually break it again; one good
        // probe is not evidence.
        let mut c = ctl();
        c.observe(0, Observation::SendFailed);
        c.observe(DWELL_MS, Observation::StandbyReady);
        assert_eq!(c.active(), Carrier::Tcp);

        let needed = c.policy.udp_recover_probes;
        for i in 0..needed - 1 {
            assert_eq!(
                c.observe(10_000 + i as u64, Observation::UdpProbeOk { rtt_ms: 40 }),
                Signal::None,
                "probe {i}"
            );
            assert_eq!(c.standby(), None);
        }
        assert_eq!(
            c.observe(20_000, Observation::UdpProbeOk { rtt_ms: 40 }),
            Signal::OpenStandby(Carrier::Udp)
        );
        assert_eq!(c.standby(), Some(Carrier::Udp));
        assert_eq!(c.active(), Carrier::Tcp, "chỉ mở standby, chưa đổi");
    }

    #[test]
    fn a_slow_udp_probe_does_not_reopen_udp() {
        // 800 ms RTT over UDP is worse than TCP; reopening would be a
        // regression dressed up as a recovery.
        let mut c = ctl();
        c.observe(0, Observation::SendFailed);
        c.observe(DWELL_MS, Observation::StandbyReady);
        assert_eq!(c.active(), Carrier::Tcp);
        for t in 0..10 {
            assert_eq!(
                c.observe(10_000 + t * 1_000, Observation::UdpProbeOk { rtt_ms: 800 }),
                Signal::None
            );
        }
        assert_eq!(c.standby(), None);
    }

    #[test]
    fn a_failed_probe_resets_the_recovery_streak() {
        // Chuỗi mẫu tốt đếm theo *streak*, không theo tổng: một đường mà probe lên xuống
        // liên tục là đường đang chết dần, và nếu chỉ cộng dồn thì ba mẫu "ok" rải ra
        // hai phút cũng đủ kéo traffic về lại carrier vừa được chứng minh là hỏng.
        let mut c = ctl();
        c.observe(0, Observation::SendFailed);
        c.observe(DWELL_MS, Observation::StandbyReady);
        assert_eq!(c.active(), Carrier::Tcp);

        let needed = c.policy.udp_recover_probes;
        for i in 0..needed - 1 {
            assert_eq!(
                c.observe(
                    10_000 + i as u64 * 1_000,
                    Observation::UdpProbeOk { rtt_ms: 40 }
                ),
                Signal::None,
                "probe {i}"
            );
        }
        assert_eq!(
            c.observe(
                10_000 + (needed - 1) as u64 * 1_000,
                Observation::UdpProbeFailed
            ),
            Signal::None,
            "một probe thất bại không tự nó đổi carrier"
        );
        // Mẫu tiếp theo là mẫu đầu tiên của chuỗi mới, không phải mẫu thứ `needed`.
        assert_eq!(
            c.observe(
                10_000 + needed as u64 * 1_000,
                Observation::UdpProbeOk { rtt_ms: 40 }
            ),
            Signal::None,
            "streak phải về 0 sau probe thất bại"
        );
        assert_eq!(c.standby(), None);
    }

    #[test]
    fn probe_polling_is_rate_limited() {
        let mut c = ctl();
        assert!(!c.poll_udp_probe(0), "không probe khi đang ở UDP");
        c.observe(0, Observation::SendFailed);
        c.observe(DWELL_MS, Observation::StandbyReady);
        assert!(c.poll_udp_probe(10_000));
        assert!(!c.poll_udp_probe(10_001));
        assert!(c.poll_udp_probe(10_000 + c.policy.udp_probe_interval_ms));
    }

    #[test]
    fn an_idle_standby_is_closed_after_the_window() {
        let mut c = ctl();
        c.observe(0, Observation::SendFailed);
        assert_eq!(c.standby(), Some(Carrier::Tcp));
        let close_at = c.policy.standby_idle_close_ms;
        assert_eq!(c.observe(close_at - 1, Observation::Tick), Signal::None);
        assert_eq!(c.observe(close_at, Observation::Tick), Signal::CloseStandby);
        assert_eq!(c.standby(), None);
    }

    #[test]
    fn a_path_change_forces_a_standby_because_the_tuple_is_gone() {
        let mut c = ctl();
        assert_eq!(
            c.observe(5_000, Observation::PathChanged),
            Signal::OpenStandby(Carrier::Tcp)
        );
    }

    #[test]
    fn repeated_flicker_never_produces_more_than_one_switch_per_dwell() {
        // The realistic bad sequence: a lossy line that alternates between
        // "stalled" and "fine" every 200 ms. Without the dwell rule this
        // switches on every edge and the peer never finishes a handshake.
        let mut c = ctl();
        let mut switches = 0;
        for t in 0..200u64 {
            let now = t * 200;
            let obs = if t % 2 == 0 {
                Observation::SendFailed
            } else {
                Observation::ActiveOk
            };
            if let Signal::SwitchTo(_) = c.observe(now, obs) {
                switches += 1;
            }
            if let Signal::SwitchTo(_) = c.observe(now, Observation::StandbyReady) {
                switches += 1;
            }
        }
        // 200 ticks = 40 s; at most one switch per 3 s dwell, and in practice
        // far fewer because the standby is closed before it can be used.
        assert!(
            switches <= 40_000 / DWELL_MS,
            "flapping: {switches} lần đổi trong 40s"
        );
    }
}
