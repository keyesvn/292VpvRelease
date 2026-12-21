//! Keeping a session alive across the death of its carrier.
//!
//! The three pieces that make a failover possible already existed and were each tested apart: the
//! loop can adopt a second carrier (`Connection::swap_carrier`, `adopt_carrier`), the engine parks
//! instead of dying and says so out of band (`CarrierHealth`), and `TunnelConfig::open_standby`
//! knows how to dial away from what just failed. What was missing was the thing that reads the
//! signal and spends the dial — and without it the client tore the tunnel down and let the daemon
//! reconnect, losing every stream for a carrier bounce that a standby would have covered.
//!
//! This module is that reader. It is deliberately small and deliberately dumb: it owns no
//! policy about *why* the carrier died, because the loop already made that decision, and it never
//! retries past the loop's own grace, because a supervisor that outlives the tunnel it is rescuing
//! is a task that dials into the void.
//!
//! What it is not: a reconnector. A tunnel whose loop has ended is unrecoverable from here — the
//! session, its sequence numbers and its streams went with it — and the answer to that is the
//! daemon's existing disconnect/reconnect path. The line between the two is
//! [`Tunnel::is_finished`], checked on every turn.

use std::sync::{Arc, Weak};
use std::time::Duration;

use mirage_engine::SwapError;
use tracing::{debug, info, warn};

use crate::Tunnel; // `TunnelConfig` only in the tests' `can_fail_over` case

/// Dials one rescue may spend before giving up on the standby.
///
/// One attempt already walks the whole plan — both transports, every resolved address — so a
/// retry is not for "the second address", it is for a transient failure that a moment later would
/// not repeat. Two is enough to cover that and small enough that the whole rescue fits inside the
/// loop's [`SWAP_GRACE`](mirage_engine::SWAP_GRACE) even when each dial is slow: after the second
/// failure the honest answer is the daemon's reconnect, which rebuilds the session rather than
/// pretending this one is still alive.
pub const MAX_ATTEMPTS: u32 = 2;

/// Pause between the two attempts, doubled per failure.
///
/// Short on purpose. It is not a reconnect cadence — the tunnel is parked and every stream is
/// waiting, so the point is to let a transient resolver or ARP hiccup clear, not to be polite.
pub const BACKOFF: Duration = Duration::from_millis(250);

/// How often the supervisor looks at a tunnel that has nothing to say.
///
/// The wake-up that matters is the loop's `Notify`; this only catches the other ending — a loop
/// that died outright (stalled, unkeyed, or told to stop) without ever having a carrier to lose. It
/// has to be a poll because there is no cell to watch for "the task is gone", and one wake-up per
/// second on a task that is otherwise parked is cheaper than a second channel into the loop.
const IDLE_POLL: Duration = Duration::from_secs(1);

/// The whole time one rescue may spend, from its first attempt to the end of the adopt handshake.
///
/// This is the loop's [`SWAP_GRACE`](mirage_engine::SWAP_GRACE) minus a margin: 8 s − 0.6 s. Inside
/// it the rescue has to fit every dial, every backoff, *and* one
/// [`RESUME_TIMEOUT`](mirage_engine::RESUME_TIMEOUT) for the handshake that proves whichever dial won
/// — because the grace stops being inert the instant a handshake completes, so a rescue that overran
/// it would race a deadline it always loses.
///
/// The margin covers the gap between the death and the supervisor noticing it (the loop notifies, but
/// that is a scheduler hop, not an instant), so the budget is spent from *after* the death it belongs
/// to rather than in competition with it.
///
/// It is a *total*, not a per-dial cap, because the number of attempts is a caller's choice
/// ([`Supervisor::with_max_attempts`]). A fixed per-dial constant only fits the grace for one
/// particular attempt count — two 4 s dials plus one backoff plus the handshake is 10.75 s against an
/// 8 s grace — and the symptom on a real machine is a second dial that starts after the loop already
/// decided to die, which reads as "failover sometimes just misses" rather than as a bug.
pub const RESCUE_BUDGET: Duration = Duration::from_millis(7_400);

/// What one attempt may spend dialling, leaving room to hand the carrier over.
///
/// A dial has no natural end: a SYN to a filtered address is retried by the OS for ~21 s, and a TLS
/// handshake to something that accepts but never speaks waits out its own 10 s timer. Either one is
/// longer than the whole grace, so without a cap the supervisor spends the entire window inside a
/// single attempt, never reaches its second try, never reports `exhausted`, and holds a strong
/// `Arc<Tunnel>` the whole time — exactly the reference [`Supervisor`]'s `Weak` exists to avoid.
///
/// The `RESUME_TIMEOUT` subtraction is about *handing over*, not about the adopt itself. Once the
/// swap request reaches the loop, `on_swap` sets `handshaking` and the grace arm goes inert, so a
/// handshake in flight is never cut off. What is not inert is the moment before that: the request
/// travels through a channel and the loop's `select!` picks among ready arms, so a dial that returned
/// in the last instant of the window competes with the deadline arm for the same turn, and losing that
/// race turns a carrier that was already dialled into `CarrierClosed`. Reserving a handshake's worth
/// of time makes "the dial finished" imply "there is still room to hand it over".
///
/// Dividing by the attempts still to come is what keeps a slow first dial from consuming the second
/// one's ticket; capping per dial without that split is what made the first version of this fix wrong
/// by exactly one attempt.
fn dial_cap(remaining: Duration, shares_left: u32) -> Duration {
    remaining.saturating_sub(mirage_engine::RESUME_TIMEOUT) / shares_left.max(1)
}

/// The shortest ticket worth spending a socket on.
///
/// Below this the dial is not "risky", it is known to fail: the loopback handshake on this machine is
/// milliseconds and a bad-path TLS handshake is a few hundred, so a ticket under a second only buys a
/// socket that will be dropped. Stopping here rather than dialling is also what gives "out of budget"
/// an observable cause: without it, a rescue that ran the window down would spend its last share on a
/// token attempt and then report a *dial failure*, which reads as "the node refused us" when the truth
/// is "we had no time left".
pub const MIN_DIAL: Duration = Duration::from_secs(1);

/// What the supervisor has done, for a status line and for tests.
///
/// One `Mutex` rather than atomics because the interesting value is a string, and the supervisor
/// takes it at most twice per carrier death — never on a hot path.
#[derive(Debug, Default)]
pub struct SupervisorStatus {
    inner: std::sync::Mutex<StatusInner>,
}

#[derive(Debug, Default, Clone)]
struct StatusInner {
    attempts: u32,
    failovers: u32,
    exhausted: u32,
    last_error: Option<String>,
}

impl SupervisorStatus {
    /// Carriers dialled, successful or not. The number that says the supervisor was awake.
    pub fn attempts(&self) -> u32 {
        self.lock().attempts
    }

    /// Sessions moved onto a standby carrier. Each one is a set of streams that survived a
    /// network change instead of being torn down.
    pub fn failovers(&self) -> u32 {
        self.lock().failovers
    }

    /// Rescues that spent every dial they had. Non-zero means the daemon will reconnect: the user's
    /// stream is gone, and this counter is the only place the difference is visible before the log
    /// line. A rescue cut short because the loop ended under it does *not* count — that verdict is
    /// already the loop's, and the dials were not spent.
    pub fn exhausted(&self) -> u32 {
        self.lock().exhausted
    }

    /// The last failure, for a log line or a diagnostics dump.
    pub fn last_error(&self) -> Option<String> {
        self.lock().last_error.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StatusInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn note_attempt(&self, error: Option<String>) {
        let mut inner = self.lock();
        inner.attempts = inner.attempts.saturating_add(1);
        if error.is_some() {
            inner.last_error = error;
        }
    }

    /// Record a reason without claiming a dial was made.
    ///
    /// Separate from [`note_attempt`](Self::note_attempt) because the two give-up paths in
    /// [`Supervisor::rescue`] happen *before* any socket is opened — the tunnel ended, or the budget
    /// ran out between attempts. Counting those as attempts would make `attempts()` a number about
    /// the supervisor's turns rather than about the node it reached, and the tests that assert an
    /// exact dial count for one death read that number.
    fn note_error(&self, reason: impl Into<String>) {
        self.lock().last_error = Some(reason.into());
    }

    fn note_failover(&self) {
        let mut inner = self.lock();
        inner.failovers = inner.failovers.saturating_add(1);
        inner.last_error = None;
    }

    fn note_exhausted(&self, error: Option<String>) {
        let mut inner = self.lock();
        inner.exhausted = inner.exhausted.saturating_add(1);
        if error.is_some() {
            inner.last_error = error;
        }
    }
}

/// Watches one tunnel and moves its session onto another carrier when the current one dies.
///
/// Holds a [`Weak`] reference, not an `Arc`, and that is a load-bearing choice rather than tidiness.
/// The daemon's `Tunnel` is a value it must be able to own and drop, and a supervisor holding a
/// strong reference would make `Arc::try_unwrap` fail forever — the task would keep the tunnel (and
/// its SOCKS5 port) alive after the daemon believed it was gone. A weak reference makes the
/// opposite true: when the owner drops the tunnel, the next upgrade fails and this task ends on its
/// own, with no abort and no ordering rule for the owner to remember.
///
/// The wait itself must not hold the strong reference either, which is why the loop watches a
/// separate `Arc<CarrierHealth>`: a supervisor parked in a `select!` on an upgraded `Arc<Tunnel>`
/// is still a supervisor keeping the tunnel alive, and the whole point would be lost between one
/// carrier death and the next.
pub struct Supervisor {
    /// The loop's "I have no carrier" cell. An `Arc` of its own, so the wait needs no tunnel.
    health: Arc<mirage_engine::CarrierHealth>,
    /// Upgraded only for the duration of a turn, never across a wait.
    tunnel: Weak<Tunnel>,
    status: Arc<SupervisorStatus>,
    max_attempts: u32,
}

impl Supervisor {
    pub fn new(tunnel: &Arc<Tunnel>) -> Self {
        Self {
            health: tunnel.health(),
            tunnel: Arc::downgrade(tunnel),
            status: Arc::new(SupervisorStatus::default()),
            max_attempts: MAX_ATTEMPTS,
        }
    }

    /// Change how many dials one rescue may spend.
    ///
    /// Exposed because the right number depends on the deployment: a node behind a slow resolver
    /// may want one careful attempt, a flaky mobile path more of them, and neither should need a
    /// rebuild to find out.
    pub fn with_max_attempts(mut self, n: u32) -> Self {
        self.max_attempts = clamp_attempts(n);
        self
    }

    /// A handle to what this supervisor has done so far.
    pub fn status(&self) -> Arc<SupervisorStatus> {
        Arc::clone(&self.status)
    }

    /// Run it in its own task.
    ///
    /// The task ends when the tunnel does — by finishing its loop, or by being dropped by its
    /// owner, both of which are detected because it holds only a [`Weak`]. Dropping the returned
    /// handle detaches the task rather than stopping it, so it is an abort-on-teardown net, not the
    /// stop signal: the owner's own drop of the `Arc<Tunnel>` is.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run())
    }

    /// Wait for a need, then rescue. Repeats until the tunnel ends.
    pub async fn run(self) {
        loop {
            // One look per turn, dropped before the wait: a supervisor that held the `Arc` across
            // `select!` would keep the tunnel alive *because* it is watching it, and the owner's
            // teardown would never get it back. The `match` scrutinee is a temporary, so the strong
            // count returns to the owner's before the `.await` below.
            match self.tunnel.upgrade() {
                None => {
                    debug!(status = ?self.status.lock(), "tunnel đã bị bỏ, supervisor thôi");
                    return;
                }
                Some(tunnel) => {
                    if tunnel.is_finished() {
                        debug!(status = ?self.status.lock(), "tunnel đã dừng, supervisor thôi");
                        return;
                    }
                }
            }
            tokio::select! {
                // The event that matters: the loop found itself without a carrier and parked. The
                // cell is its own `Arc`, so this wait needs nothing from the tunnel.
                _ = self.health.wait_for_carrier() => {}
                // The event that does not announce itself: the loop died, or the owner dropped the
                // tunnel. Nothing to rescue, and staying awake would be a task polling every second
                // for a session that no longer exists.
                _ = tokio::time::sleep(IDLE_POLL) => continue,
            }
            let Some(tunnel) = self.tunnel.upgrade() else {
                return;
            };
            if tunnel.is_finished() {
                // A tunnel can finish between the notification and this line — the grace expired,
                // or the owner stopped it. Either way the session is gone and dialling now would
                // only cost a handshake.
                return;
            }
            // Snapshot the death count *before* dialling, so `wait_until_settled` can tell "the same
            // death, still unresolved" from "a different one arrived while I was dialling". See that
            // function for when the second is possible.
            let deaths_before = self.health.deaths();
            self.rescue(&tunnel).await;
            drop(tunnel);
            // Do not go straight back to waiting. `wait_for_carrier` resolves at once while the
            // need is still set, and it stays set for the rest of the grace when the rescue gave
            // up — so re-entering here is a loop of full handshakes at whatever rate a failed dial
            // completes. Against a node whose ports are refused that rate is thousands per second,
            // and the one moment a node is refusing connections is the one moment it least needs to
            // be hammered by the clients it is already failing.
            //
            // Waiting for the death to resolve is also the honest reading of "leave it to the
            // daemon": the grace will expire and the loop will end, or a swap will land and clear
            // the bit. Either way this task's answer for *this* death is already the final one.
            self.wait_until_settled(deaths_before).await;
        }
    }

    /// Wait until this death stops being a death, or the tunnel ends.
    ///
    /// Returns as soon as the loop has a carrier again — the normal case after a successful rescue,
    /// where the bit is already clear and this costs one atomic read. The interesting case is the
    /// one where it does not: after [`rescue`](Self::rescue) exhausts its attempts the tunnel is
    /// still parked, and the loop is the *only* thing that will resolve it, by either expiring the
    /// grace or ending. Polling at [`IDLE_POLL`] makes that a handful of wake-ups for a bounded
    /// window ([`SWAP_GRACE`](mirage_engine::SWAP_GRACE)) instead of a dial per scheduler turn.
    ///
    /// The tunnel is upgraded per look and dropped before the sleep, for the same reason the main
    /// loop does it: a supervisor that held the `Arc` across a wait would be keeping alive the
    /// tunnel it is supposed to be able to let go.
    ///
    /// Why the death count as well as the bit: with exactly one dialler the bit cannot clear while
    /// this waits, so a 1 s poll on `needs_carrier()` alone would be enough. The count is what keeps
    /// that reasoning from being load-bearing. `Tunnel::swap` is public and a caller can hand a
    /// carrier to the loop without going through this supervisor — a second one on the same tunnel,
    /// a test, a future router — and then the bit can clear and a new death can arrive inside one
    /// poll interval. Watching only the bit would treat that as the death already handled and sit out
    /// a grace it should have spent dialling; comparing against the snapshot taken before the rescue
    /// returns here and lets the next turn deal with the new one.
    async fn wait_until_settled(&self, deaths_before: u64) {
        loop {
            match self.tunnel.upgrade() {
                None => return,
                Some(tunnel) => {
                    if tunnel.is_finished() {
                        return;
                    }
                }
            }
            if !self.health.needs_carrier() || self.health.deaths() != deaths_before {
                return;
            }
            tokio::time::sleep(IDLE_POLL).await;
        }
    }

    /// Spend the dials for one carrier death.
    ///
    /// Each attempt is capped by [`dial_cap`], which is what is left of [`RESCUE_BUDGET`] after
    /// reserving the handover and dividing by the attempts still to come. Both halves matter: the
    /// reservation is what stops a dial that finishes at the last instant from losing the race with
    /// the loop's deadline, and the division is what stops a slow first dial from eating the second
    /// one's ticket.
    async fn rescue(&self, tunnel: &Tunnel) {
        let mut last: Option<String> = None;
        // Armed once, here, because the budget belongs to the *rescue* and not to an attempt: a
        // supervisor that reset it per attempt would hand `with_max_attempts(5)` five full budgets
        // and dial into a tunnel that ended several seconds ago.
        let deadline = tokio::time::Instant::now() + RESCUE_BUDGET;
        for attempt in 1..=self.max_attempts {
            if attempt > 1 {
                // Not allowed to eat the dial's own budget: after a backoff the attempt still needs
                // enough left to reach the node, and a backoff that consumed the remainder would
                // turn "try again" into "give up while sleeping".
                let backoff = (BACKOFF * (attempt - 1)).min(left(deadline) / 2);
                tokio::time::sleep(backoff).await;
            }
            // The grace can run out while this rescue is still spending dials — the budget is what
            // makes that leave a second attempt rather than one long one. Dialling into a loop that
            // has already ended cannot produce a carrier anybody would adopt, so the honest answer is
            // to stop counting rather than to report a dial that was never going to land.
            if tunnel.is_finished() {
                debug!(attempt, "tunnel đã dừng, thôi quay số dự phòng");
                // No attempt, and no `exhausted` either: this rescue did not run out of dials, the
                // loop ended under it. That verdict is already the loop's, and reporting it twice
                // would make `exhausted()` a count of give-ups rather than of spent attempts.
                self.status
                    .note_error("tunnel đã dừng trước khi có carrier dự phòng");
                return;
            }
            let remaining = left(deadline);
            // Equal tickets from what is left after reserving the handover. A bare
            // `remaining / shares` would keep the total bounded but let a second dial finish with no
            // room to hand the carrier over.
            let shares = self.max_attempts.saturating_sub(attempt - 1).max(1);
            let cap = dial_cap(remaining, shares);
            if cap < MIN_DIAL {
                // Not "the dial failed" — there was no ticket left to buy one. The distinction is the
                // first thing to read in a support dump: "the node refused us" and "we ran out of
                // window" have opposite next steps.
                debug!(attempt, ?cap, "hết ngân sách cứu carrier, thôi quay số");
                self.status.note_error(format!(
                    "hết ngân sách cứu carrier: còn {:.1} s, không đủ một lượt tối thiểu {:?}",
                    remaining.as_secs_f64(),
                    MIN_DIAL
                ));
                break;
            }
            let started = tokio::time::Instant::now();
            let link = match tokio::time::timeout(cap, tunnel.open_standby()).await {
                Ok(Ok(link)) => link,
                Ok(Err(e)) => {
                    let reason = format!("{e:#}");
                    warn!(attempt, error = %reason, "không mở được carrier dự phòng");
                    self.status.note_attempt(Some(reason.clone()));
                    last = Some(reason);
                    continue;
                }
                // A dial that never returns is the case the loop has no answer for, and continuing
                // to the next attempt would mean stacking a second never-returning dial on top of
                // the first: `open_standby` walks every address in the plan, so one filtered
                // address can consume the OS retry budget for all of them. Reported as a failure
                // like any other, because that is what it is from here.
                Err(_) => {
                    let reason = format!(
                        "quay số carrier dự phòng vượt hạn {cap:?} (đã chờ {:.1} s)",
                        started.elapsed().as_secs_f64()
                    );
                    warn!(attempt, %reason, "không mở được carrier dự phòng");
                    self.status.note_attempt(Some(reason.clone()));
                    last = Some(reason);
                    continue;
                }
            };
            match tunnel.swap(link).await {
                Ok(carrier) => {
                    self.status.note_failover();
                    info!(
                        ?carrier,
                        attempt, "đã chuyển phiên sang carrier dự phòng, stream giữ nguyên"
                    );
                    return;
                }
                // Neither of these is worth a second dial. `Closing` means the loop ended while
                // the attach was being proved, and `NotConfigured` means it never had an attach
                // key — the second is unreachable for a tunnel that parked, but answering it
                // here keeps the reason out of a retry loop if that ever changes.
                Err(e @ (SwapError::Closing | SwapError::NotConfigured)) => {
                    debug!(error = %e, "tunnel không còn nhận carrier, thôi cứu");
                    self.status.note_attempt(Some(e.to_string()));
                    return;
                }
                // `InProgress` included: someone else is already proving a carrier, and a second
                // attach request would make the sequence non-monotonic, which the peer is entitled
                // to read as an attack.
                Err(e) => {
                    warn!(
                        attempt,
                        error = %e,
                        "carrier dự phòng không được nhận, thử lại"
                    );
                    self.status.note_attempt(Some(e.to_string()));
                    last = Some(e.to_string());
                }
            }
        }
        self.status.note_exhausted(last.clone());
        warn!(
            attempts = self.max_attempts,
            error = last.as_deref().unwrap_or("không rõ"),
            "hết lượt cứu carrier, để daemon dừng-rồi-nối-lại"
        );
    }
}

/// Clamp a caller's attempt count into "one rescue at minimum".
///
/// Zero would make [`Supervisor::rescue`] dial nothing and then report success, which is the one
/// way this helper could turn a dead carrier into a silent one.
fn clamp_attempts(n: u32) -> u32 {
    n.max(1)
}

/// What is left of a deadline, saturating rather than panicking.
///
/// `Instant` subtraction panics on some platforms when the deadline has already passed, and a rescue
/// that runs out of window is an ordinary outcome here, not a programming error.
fn left(deadline: tokio::time::Instant) -> Duration {
    let now = tokio::time::Instant::now();
    if deadline > now {
        deadline - now
    } else {
        Duration::ZERO
    }
}

/// The config a supervisor needs to be useful, checked before it is spawned.
///
/// A tunnel without an attach key or without a pin cannot fail over — the first cannot prove
/// itself to the peer, the second cannot be dialled at all — and the loop already says so in its
/// own log. Making the caller ask this keeps a supervisor from being started for a tunnel that
/// will never park, where it would sit for the whole session doing nothing.
pub fn can_fail_over(cfg: &crate::TunnelConfig) -> bool {
    cfg.pin.is_some() || cfg.trust_any
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_counts_are_separate_so_a_rescue_is_not_a_failure() {
        let s = SupervisorStatus::default();
        s.note_attempt(Some("một lỗi".into()));
        s.note_attempt(None);
        s.note_failover();
        assert_eq!(s.attempts(), 2, "mỗi lượt dial phải được đếm");
        assert_eq!(s.failovers(), 1);
        assert_eq!(s.exhausted(), 0, "cứu được thì không phải là cạn lượt");
        assert_eq!(s.last_error(), None, "swap xong thì lỗi cũ không còn nghĩa");
    }

    #[test]
    fn exhausting_the_attempts_is_reported_apart_from_a_successful_rescue() {
        let s = SupervisorStatus::default();
        s.note_attempt(Some("QUIC bị chặn".into()));
        s.note_exhausted(Some("QUIC bị chặn".into()));
        assert_eq!(s.attempts(), 1);
        assert_eq!(s.failovers(), 0);
        assert_eq!(s.exhausted(), 1);
        assert_eq!(s.last_error().as_deref(), Some("QUIC bị chặn"));
    }

    #[test]
    fn a_reason_without_a_dial_does_not_count_as_an_attempt() {
        // The two give-up paths in `rescue` run before any socket is opened. `attempts()` is
        // documented as "carriers dialled" and the failover tests assert an exact count for one
        // death, so a path that never dialled must not move it — otherwise "2 lượt dial" could mean
        // "one dial and one window that closed".
        let s = SupervisorStatus::default();
        s.note_error("hết ngân sách cứu carrier");
        assert_eq!(s.attempts(), 0, "chưa mở socket nào thì chưa có lượt dial");
        assert_eq!(s.exhausted(), 0, "hết ngân sách không phải cạn lượt");
        assert_eq!(s.last_error().as_deref(), Some("hết ngân sách cứu carrier"));

        // And a real dial still moves the counter, so the split did not just silence both.
        s.note_attempt(Some("QUIC bị chặn".into()));
        assert_eq!(s.attempts(), 1);
    }

    #[test]
    fn a_tunnel_that_cannot_pin_cannot_fail_over() {
        let cfg = crate::TunnelConfig::new("127.0.0.1:443".parse().expect("addr"));
        assert!(
            !can_fail_over(&cfg),
            "không pin thì không dial được, dựng supervisor chỉ tốn một task thức"
        );
        assert!(can_fail_over(&cfg.pinned(vec![1, 2, 3])));
    }

    #[test]
    fn max_attempts_is_at_least_one() {
        // Zero would make a rescue dial nothing and then report it as done, which is the one way
        // this could turn a dead carrier into a silent one.
        assert_eq!(clamp_attempts(0), 1);
        assert_eq!(clamp_attempts(3), 3);
    }

    /// The whole rescue must fit inside the loop's grace, adopt handshake included.
    ///
    /// This is why the budget is a total rather than a per-dial constant. The first version of this
    /// code capped each dial at 4 s and was wrong by exactly one attempt: two dials plus a backoff
    /// plus `RESUME_TIMEOUT` is 10.75 s against an 8 s grace, so the second dial would begin after the
    /// loop had already given up. Asserting the count-independent form is what makes
    /// `with_max_attempts(5)` safe by construction instead of by luck.
    #[test]
    fn a_rescue_fits_inside_the_grace_whatever_its_attempt_count() {
        // The adopt handshake is *inside* the budget (`dial_cap` subtracts it before splitting), so
        // adding it again here would double-count it — the mistake that made the first version of
        // this fix wrong.
        assert!(
            RESCUE_BUDGET <= mirage_engine::SWAP_GRACE,
            "lượt cứu tệ nhất {RESCUE_BUDGET:?} vượt grace {:?}: lượt quay số cuối sẽ bắt đầu sau \
             khi loop đã quyết định chết",
            mirage_engine::SWAP_GRACE
        );
    }

    /// A dial must not be handed time the handover will need.
    ///
    /// The handshake itself is protected: `on_swap` sets `handshaking` and the grace arm goes inert.
    /// What is not protected is the turn before it — a dial that returns in the last instant competes
    /// with the deadline arm for the loop's next `select!`, and losing that race turns a carrier that
    /// was already dialled into `CarrierClosed`. This asserts the reservation that makes "the dial
    /// finished" imply "there is still room to hand it over".
    #[test]
    fn a_dial_cap_always_leaves_room_to_hand_the_carrier_over() {
        for shares in 1..=4u32 {
            let cap = dial_cap(RESCUE_BUDGET, shares);
            let spent = cap * shares + mirage_engine::RESUME_TIMEOUT;
            assert!(
                spent <= RESCUE_BUDGET,
                "{shares} lượt: quay số hết {cap:?} mỗi lượt rồi còn bắt tay {:?} là {spent:?}, \
                 vượt ngân sách {:?}",
                mirage_engine::RESUME_TIMEOUT,
                RESCUE_BUDGET
            );
        }
    }

    /// And every one of those tickets has to be worth a socket.
    ///
    /// Not "longer than a handshake": a ticket is dial time only, and the handshake is reserved
    /// separately, so the bar is that a second attempt on the default two is still a real dial rather
    /// than a token one. This is the assertion that would have caught the pre-budget version, where
    /// the *first* attempt could consume everything and leave nothing.
    #[test]
    fn each_of_two_attempts_gets_a_usable_ticket() {
        // What is actually left when attempt two starts: attempt one ran to its cap and one backoff
        // was paid, both inside the budget (the deadline is armed before the loop).
        let first = dial_cap(RESCUE_BUDGET, 2);
        let second = dial_cap(RESCUE_BUDGET - first - BACKOFF, 1);
        for (which, cap) in [("đầu", first), ("sau", second)] {
            assert!(
                cap >= MIN_DIAL,
                "lượt {which} chỉ được {cap:?}, dưới mức tối thiểu {MIN_DIAL:?}: lượt đó là một \
                 lần mở socket để rồi bỏ"
            );
        }
    }

    /// More attempts than the budget can pay for must not silently mean "the last ones dial anyway".
    ///
    /// `dial_cap` saturates at zero rather than going negative, and the rescue stops when the window
    /// closes instead of dialling with nothing left. This asserts the arithmetic that stop rests on:
    /// past a certain count there is no ticket for a handshake at all, which is what makes trying `n`
    /// times a bounded operation for any `n`.
    #[test]
    fn a_large_attempt_count_shrinks_the_ticket_instead_of_overrunning() {
        let cap = dial_cap(RESCUE_BUDGET, 10);
        assert!(
            cap < MIN_DIAL,
            "mười lượt phải không còn vé dùng được, và rescue phải dừng trước khi mở socket"
        );
        assert_eq!(
            dial_cap(mirage_engine::RESUME_TIMEOUT / 2, 1),
            Duration::ZERO,
            "không đủ chỗ cho bắt tay thì phải là không có vé nào, không phải vé âm"
        );
    }
}
