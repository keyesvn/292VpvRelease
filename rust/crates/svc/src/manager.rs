//! The connection manager: the only owner of engines and the API client.
//!
//! Everything runs on one task. Commands arrive on a channel, engine events on
//! another, and a tick drives probes, heartbeats and retries. That removes the
//! v1 bug class where Connect, Disconnect and a reconnect timer raced inside
//! three independent booleans.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mirage_client::{StopReason, Tunnel, TunnelConfig};
use tokio::sync::{mpsc, Notify};
use vpn_api::ApiClient;
use vpn_core::mirage::{self, MirageLink};
use vpn_core::process::RunningProcess;
use vpn_core::singbox::{self, BuildInput, MirageEndpoint, TunOptions};
use vpn_proto::{
    Command, ErrorCode, Event, LicenseInfo, Node, NoticeLevel, Profile, Reply, Request, Response,
    RouteMode, Settings, Snapshot, VpnState,
};
use vpn_singbox::health::{ClashClient, HealthState, Outbound, PROBE_URLS};
use vpn_singbox::singbox::SingBoxConfig;
use vpn_singbox::EngineEvent;

use crate::backoff::{self, FailureClass};
use crate::device;
use crate::state::{Model, Transition};
use crate::store::{PersistedState, Store};

/// Health probe cadence while connected.
const PROBE_INTERVAL: Duration = Duration::from_secs(6);
/// Traffic refresh cadence.
const TRAFFIC_INTERVAL: Duration = Duration::from_secs(1);
/// Consecutive probe failures before the engine is restarted.
const PROBE_THRESHOLD: u32 = 3;
/// How long to wait for the Clash API after spawning sing-box without a TUN.
///
/// Without TUN the only work between spawn and the API listener is parsing the
/// config and starting a loopback socket, so a miss means a wedged binary and
/// there is no reason to make the user wait longer.
const READY_TIMEOUT: Duration = Duration::from_secs(12);

/// Same, with the TUN inbound enabled.
///
/// sing-box 1.14 opens the Clash API listener in `StartStateStarted`, which is
/// entered only after every inbound has started, so this deadline also covers
/// `WintunCreateAdapter` and the route installation that follows it. That open
/// is occasionally slow enough for sing-box's own watchdog to log
/// "open interface take too much time to finish!" at 10 s and then keep going;
/// the field reports behind this had the adapter come up seconds later. The old
/// 12 s cap killed exactly those healthy engines mid-open - and because the kill
/// lands between adapter creation and completion, the next attempt started from
/// a worse state than the one before, turning one slow start into a loop that
/// could never succeed.
const READY_TIMEOUT_TUN: Duration = Duration::from_secs(45);
/// Scheduler tick.
const TICK: Duration = Duration::from_millis(500);
/// Heartbeat cadence. v1 used ~15 s without persistence; same here but the
/// sequence number survives restarts, so the server can still reject replays.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
/// Periodic server-node sync cadence. Ensures node additions, renames, or
/// removals on the VPS propagate to running clients automatically even when
/// `nodesVersion` is omitted by an older account-server build.
const NODES_REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// How often the legacy WireGuard adapter's handshake age is read.
///
/// The fresh-handshake check is what catches a native tunnel whose service is
/// wedged, but it costs a `wg.exe` spawn, and `on_tick` runs twice a second.
/// `HANDSHAKE_STALE_SECS` (180 s) is far longer than this sample period, so a
/// 10 s cadence detects a stale tunnel within the same window at 1/20 the
/// process churn. Reading it every tick spawned `wg.exe` forever on any machine
/// with the adapter present.
const WG_HANDSHAKE_INTERVAL: Duration = Duration::from_secs(10);
/// Retry cadence for the interactive user's proxy.
///
/// Only runs while the proxy must change and the attempt failed — typically
/// because the service started before anyone logged on. Once it is in step,
/// the sync returns without touching the registry.
const PROXY_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Diagnostics bundles kept under `%ProgramData%\292VPN\diagnostics`.
///
/// A user who presses the button three times because nothing seemed to happen
/// must not leave three 5 MB copies forever; support only ever wants the newest.
const DIAGNOSTICS_KEEP: usize = 5;

/// Engine stderr lines copied into a diagnostics bundle.
///
/// `RunningSingBox` keeps 200 in memory; half is enough to show the failure
/// that matters without pasting the whole probe loop into the file.
const ENGINE_STDERR_LINES: usize = 100;

/// Only "all traffic through the tunnel" with TUN off needs the machine-wide
/// WinINet proxy.
///
/// TUN already carries every process; a split tunnel deliberately defeats a
/// machine-wide proxy, because it would drag the apps the user excluded into
/// the tunnel too.
fn needs_system_proxy(settings: &Settings) -> bool {
    !settings.tun && settings.mode == RouteMode::All
}

/// One-line explanation for an engine that exited after it was already up.
///
/// sing-box logs everything to stderr, so the physical last line is usually a
/// routine health-probe result — showing that as "last_error" tells the user
/// nothing. Prefer the last `ERROR`/`FATAL` line, with the timestamp prefix
/// dropped, and fall back to the generic description.
fn exit_reason(code: Option<i32>, tail: &str) -> String {
    for line in tail.lines().rev() {
        let line = line.trim();
        if let Some(pos) = line.find("FATAL").or_else(|| line.find("ERROR")) {
            return line[pos..].to_string();
        }
    }
    vpn_singbox::describe_exit(code)
}

/// Where an export bundle is written so the logged-on user can open it.
///
/// `%LOCALAPPDATA%\292VPN\diagnostics` of the *interactive* user, resolved from
/// their own token because the service's `LOCALAPPDATA` is the system profile.
/// Falls back to the service-owned `%ProgramData%` tree when no user is logged
/// on, which is the only case where there is nobody to open it anyway.
fn diagnostics_export_dir() -> std::path::PathBuf {
    match vpn_winsys::session::interactive_local_appdata() {
        Some(local) => local.join("292VPN").join("diagnostics"),
        None => vpn_winsys::paths::diagnostics_dir(),
    }
}

/// Drop old diagnostics bundles, keeping the `keep` newest.
///
/// Best-effort by design: a locked or half-deleted folder must never turn a
/// successful export into an error, so every failure is ignored. Only folders
/// named `292vpn-<digits>` are touched, so pointing the diagnostics directory
/// at something else by accident cannot delete unrelated files.
fn prune_diagnostics(dir: &std::path::Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut bundles: Vec<(u64, std::path::PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if !path.is_dir() {
                return None;
            }
            let stamp = path
                .file_name()?
                .to_str()?
                .strip_prefix("292vpn-")?
                .parse::<u64>()
                .ok()?;
            Some((stamp, path))
        })
        .collect();
    if bundles.len() <= keep {
        return;
    }
    // Newest first, then remove everything past `keep`.
    bundles.sort_unstable_by_key(|(stamp, _)| std::cmp::Reverse(*stamp));
    for (_, path) in bundles.drain(keep..) {
        let _ = std::fs::remove_dir_all(path);
    }
}

/// The sentence to hand the retry policy when what was running stopped.
///
/// Five different stories share this spot, and picking the wrong one sends the user to
/// check something that was never broken:
///
/// * [`StopReason::Shutdown`] - the owner stopped the tunnel. Nothing failed, so there is
///   nothing to report as a reason (the caller sees `None`).
/// * [`StopReason::Stalled`] - the tunnel's own loop found a record that will never
///   parse. Not a network drop: every carrier was still answering when the engine gave
///   up.
/// * [`StopReason::Silent`] - writes kept succeeding and nothing came back. The path was
///   deleted underneath the tunnel by something stateful, which is the one failure no
///   socket error reports.
/// * a closed carrier with no engine exit code - the carrier is gone with nothing left
///   to resume.
/// * otherwise sing-box itself exited, and its log explains why.
///
/// The `StopReason` is a parameter rather than being matched by the caller because the
/// ordering *is* the logic: a stalled tunnel whose engine also exited is a stall, and an
/// owner-requested stop is never an error even though every other signal looks the same.
///
/// Separated from the async caller only so this ordering is testable without a live
/// process or a manager to drive.
fn stopped_reason(
    tunnel_died: bool,
    tunnel_stop: Option<&StopReason>,
    code: Option<i32>,
    tail: &str,
) -> Option<String> {
    if matches!(tunnel_stop, Some(StopReason::Shutdown)) {
        return None;
    }
    if let Some(StopReason::Stalled { at }) = tunnel_stop {
        return Some(format!(
            "đường hầm MIRAGE-X kẹt ở record {at}: bản truyền lại không chữa được"
        ));
    }
    if let Some(StopReason::Silent { for_secs }) = tunnel_stop {
        // Worth its own sentence because the user's diagnosis is different: nothing
        // on this machine failed and no cable was pulled. A middlebox stopped
        // forwarding while both sockets stayed open, so the only useful next step is
        // a fresh dial, which is what the retry policy does with this string.
        return Some(format!(
            "đường hầm MIRAGE-X không nhận được gì trong {for_secs} giây dù vẫn gửi được"
        ));
    }
    if tunnel_died && code.is_none() {
        return Some("đường hầm MIRAGE-X đã mất kết nối".to_string());
    }
    Some(exit_reason(code, tail))
}

/// One request from a pipe client.
pub struct Incoming {
    pub client_id: u64,
    pub request: Request,
}

/// Anything the daemon pushes to a client, in one channel.
///
/// Responses and events share a single queue so their relative order is the
/// order the manager produced them; two channels would let a `Snapshot` jump
/// ahead of the `Response` that caused it, and would need two blocking readers
/// in the writer thread (one of which would always starve).
#[derive(Debug, Clone)]
pub enum ClientFrame {
    Response(Response),
    Event(Event),
}

/// Everything the manager receives.
///
/// `Request` is much larger than the two `Unregister`-style variants because
/// `Command` carries whole settings documents. Boxing it would trade the size
/// difference for a second heap allocation on every single request, and these
/// messages are already allocated by the mpsc node, so the enum is left flat.
#[allow(clippy::large_enum_variant)]
pub enum Message {
    Request(Incoming),
    Register {
        client_id: u64,
        frames: mpsc::UnboundedSender<ClientFrame>,
    },
    Unregister {
        client_id: u64,
    },
    /// Result of a background update check. The download runs off-actor so a
    /// 300 MB installer cannot stall heartbeats or the kill-switch tick.
    UpdateFinished(Box<vpn_proto::UpdateStatus>),
    /// Suspend/resume from the power manager, delivered on a system thread.
    Power(vpn_winsys::power::PowerEvent),
}

#[derive(Default)]
struct Hub {
    clients: HashMap<u64, Client>,
}

struct Client {
    frames: mpsc::UnboundedSender<ClientFrame>,
    stats_enabled: bool,
}

impl Hub {
    fn add(&mut self, id: u64, frames: mpsc::UnboundedSender<ClientFrame>) {
        self.clients.insert(
            id,
            Client {
                frames,
                stats_enabled: false,
            },
        );
    }

    fn remove(&mut self, id: u64) {
        self.clients.remove(&id);
    }

    fn set_stats(&mut self, id: u64, enabled: bool) {
        if let Some(c) = self.clients.get_mut(&id) {
            c.stats_enabled = enabled;
        }
    }

    fn stats_wanted(&self) -> bool {
        self.clients.values().any(|c| c.stats_enabled)
    }

    /// `true` when any UI is connected. Used to decide whether an update should
    /// reopen the window: a headless update (no UI attached) has nobody to
    /// relaunch for.
    fn any_connected(&self) -> bool {
        !self.clients.is_empty()
    }

    fn broadcast(&mut self, event: Event) {
        let frame = ClientFrame::Event(event);
        self.clients
            .retain(|_, c| c.frames.send(frame.clone()).is_ok());
    }

    /// Reply to one client. Returns `false` if it has gone away.
    fn reply(&mut self, id: u64, response: Response) -> bool {
        match self.clients.get(&id) {
            Some(c) => c.frames.send(ClientFrame::Response(response)).is_ok(),
            None => false,
        }
    }

    /// Push one event to a single client.
    ///
    /// Used when a client registers: it needs the current state, but the other
    /// clients already have it, and waking all of them for a new window would
    /// make a reconnecting UI cost a full broadcast to everyone.
    fn send_one(&mut self, id: u64, event: Event) -> bool {
        match self.clients.get(&id) {
            Some(c) => c.frames.send(ClientFrame::Event(event)).is_ok(),
            None => false,
        }
    }
}

/// What one heartbeat response means for the session.
///
/// Pure, and separate from [`Manager`], because the ordering here was the bug:
/// the production server signals a queued command with `blocked: true` and the
/// same flag for a dead account, so "blocked" must be read *after* the command,
/// not before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeartbeatDecision<'a> {
    /// Act on this command, after acknowledging it.
    Command {
        id: i64,
        kind: CommandKind<'a>,
        action: CommandAction,
    },
    /// A command from a generation we have replaced; ignore it.
    StaleCommand {
        kind: CommandKind<'a>,
        generation: i64,
    },
    /// The account itself is blocked and no command explains it.
    AccountBlocked,
    None,
}

/// Command names are short ASCII tokens, so they can be carried by value
/// without an allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CommandKind<'a>(&'a str);

impl std::fmt::Display for CommandKind<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl<'a> HeartbeatDecision<'a> {
    fn of(resp: &'a vpn_api::HeartbeatResponse, generation: i64) -> Self {
        if let Some(cmd) = &resp.command {
            let kind = CommandKind(cmd.kind.as_str());
            // A command queued before an unlock carries the superseded
            // generation; acting on it would re-apply a lock the server has
            // already lifted.
            if cmd.generation == generation || cmd.generation == 0 {
                return Self::Command {
                    id: cmd.id,
                    kind,
                    action: CommandAction::of(&cmd.kind),
                };
            }
            return Self::StaleCommand {
                kind,
                generation: cmd.generation,
            };
        }
        if resp.blocked {
            return Self::AccountBlocked;
        }
        Self::None
    }
}

/// A server-queued command, reduced to what the daemon can act on.
///
/// Kept apart from the JSON so the vocabulary mapping is testable without a
/// server: the server only ever queues `lock` and `force_logout` today, and
/// neither was understood, so an unknown command used to be a silent no-op that
/// nevertheless compared equal to nothing and stayed pending forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandAction {
    Disconnect,
    Logout,
    /// Revoke the local session and return to the activation screen.
    Lock,
    ForceLogout,
    RefreshNodes,
    Reconnect,
    Unknown,
}

impl CommandAction {
    fn of(kind: &str) -> Self {
        match kind {
            "disconnect" => Self::Disconnect,
            "logout" => Self::Logout,
            "lock" => Self::Lock,
            "force_logout" => Self::ForceLogout,
            "refresh_nodes" => Self::RefreshNodes,
            "reconnect" => Self::Reconnect,
            _ => Self::Unknown,
        }
    }
}

/// Engine currently running, if any.
///
/// The MIRAGE-X tunnel lives here rather than in a field of its own because the two are
/// one lifecycle: sing-box is useless without the SOCKS5 port the tunnel listens on, and a
/// tunnel with no sing-box behind it is a port nothing connects to. Keeping them in one
/// `Option` makes every stop path take both, which is the only reason the ordering rule in
/// [`Manager::stop_engine`] is hard to break.
struct Running {
    engine: vpn_singbox::singbox::RunningSingBox,
    /// Set for a `mirage://` profile, unset for every profile sing-box dials itself.
    tunnel: Option<MirageTunnel>,
    generation: u64,
}

/// A live MIRAGE-X tunnel plus the standby supervisor watching it.
///
/// The two are one value because they are one lifecycle, and because the teardown order matters:
/// the supervisor holds a [`Weak`](std::sync::Weak) of the tunnel, but a rescue in flight upgrades
/// it, so the only way to get the tunnel back by value — which [`Tunnel::shutdown`] needs — is to
/// abort the supervisor first and then unwrap. A caller that unwrapped without that would get a
/// flaky failure exactly when it matters: a stop during a failover.
///
/// Derefs to [`Tunnel`], so every read-only use (`is_up`, `stop_reason`, `socks_port`) stays a
/// plain call and this type only exists for the ownership question.
struct MirageTunnel {
    tunnel: Arc<Tunnel>,
    supervisor: Option<tokio::task::JoinHandle<()>>,
}

impl std::ops::Deref for MirageTunnel {
    type Target = Tunnel;

    fn deref(&self) -> &Tunnel {
        &self.tunnel
    }
}

impl MirageTunnel {
    /// Build the pair: fail over only when the config can, and never forget the task handle.
    fn new(tunnel: Arc<Tunnel>, supervisor: Option<tokio::task::JoinHandle<()>>) -> Self {
        Self { tunnel, supervisor }
    }

    /// Stop the tunnel, supervisor first.
    async fn shutdown(self) {
        if let Some(supervisor) = self.supervisor {
            // Awaiting the abort is the whole point: it drops the task's future, and with it any
            // `Arc<Tunnel>` an in-flight rescue had upgraded. Unwrapping without this wait is a
            // race that only loses during a failover, which is the worst time to lose one.
            supervisor.abort();
            let _ = supervisor.await;
        }
        match Arc::try_unwrap(self.tunnel) {
            Ok(tunnel) => tunnel.shutdown().await,
            // Unreachable after the abort above. Treated as a leak of the graceful step rather
            // than a panic: the loop is still asked to stop, and `Drop` aborts it, so the socket
            // and the SOCKS5 port are released either way.
            Err(tunnel) => {
                tracing::warn!("supervisor vẫn giữ tunnel, dừng không êm");
                tunnel.senders().stop();
            }
        }
    }
}

pub struct Manager {
    store: Store,
    persisted: PersistedState,
    model: Model,
    api: ApiClient,
    hub: Hub,
    nodes: Vec<Node>,
    profile: Option<Profile>,
    running: Option<Running>,
    clash: Option<ClashClient>,
    clash_secret: String,
    clash_port: u16,
    health: HealthState,
    /// Earliest instant of the next retry of the WinINet proxy sync.
    next_proxy_check: Instant,
    /// Set between a suspend notification and the matching resume. Timers may
    /// still fire on a modern-standby machine; everything they would judge is
    /// wrong while the network is frozen.
    suspended: bool,
    retry_at: Option<Instant>,
    next_probe: Option<Instant>,
    next_traffic: Option<Instant>,
    next_heartbeat: Option<Instant>,
    /// Earliest instant of the next periodic `/api/vpn/nodes` sync.
    next_nodes_refresh: Option<Instant>,
    /// Earliest instant of the next `wg.exe` handshake read. See
    /// [`WG_HANDSHAKE_INTERVAL`]; `None` disables the probe.
    next_wg_handshake: Option<Instant>,
    /// Last `nodesVersion` digest observed from `/api/vpn/heartbeat`.
    nodes_version: Option<String>,
    base: Snapshot,
    engine_tx: mpsc::UnboundedSender<EngineEvent>,
    engine_rx: Option<mpsc::UnboundedReceiver<EngineEvent>>,
    stop: bool,
    update: crate::update::UpdateTracker,
    /// Self-addressed channel, so a slow operation can run detached and post
    /// its result back to the actor. Unset only between `new` and `run`.
    tx: mpsc::UnboundedSender<Message>,
    /// `true` while a background download is in flight, so repeated clicks do
    /// not start duplicate downloads.
    update_in_flight: bool,
    /// JSON of the last snapshot pushed, so an unchanged state costs no frame.
    last_broadcast: Option<Vec<u8>>,
    /// Earliest instant the next stats frame may leave. The scheduler ticks
    /// twice a second; the protocol promises one.
    stats_due: Option<Instant>,
}

/// Build the manager, wire the pipe server and run until asked to stop.
///
/// `started` is signalled once the pipe name is bound and the persisted state
/// has been restored, so the caller may report `SERVICE_RUNNING`.
pub async fn run(
    stop: Arc<Notify>,
    started: tokio::sync::oneshot::Sender<()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let store = Store::new(Store::default_path());
    if let Err(e) = store.harden() {
        tracing::warn!(error = %e, "không siết được ACL của thư mục state");
    }

    let mut manager = Manager::new(store);
    let (tx, rx) = mpsc::unbounded_channel::<Message>();
    manager.tx = tx.clone();

    // Suspend/resume must reach the actor; the power manager calls back on a
    // system thread, so the only work done there is a channel send. A failure
    // is not fatal: the daemon then behaves like before, re-probing on the
    // next tick after wake.
    let _power = match vpn_winsys::power::subscribe_suspend_resume({
        let tx = tx.clone();
        move |event| {
            let _ = tx.send(Message::Power(event));
        }
    }) {
        Ok(subscription) => Some(subscription),
        Err(e) => {
            tracing::warn!(error = %e, "không đăng ký được thông báo ngủ/thức");
            None
        }
    };

    // Wait for the pipe name to be bound before anything tries to connect:
    // the UI relaunch below is a real client and would otherwise lose the race.
    #[cfg(windows)]
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    #[cfg(windows)]
    {
        let pipe_tx = tx.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::pipeserver::serve(pipe_tx, ready_tx).await {
                tracing::error!(error = %e, "pipe server dừng");
            }
        });
        // A failure here means the accept loop is backing off after an error;
        // it will retry, so a bounded wait is enough rather than a hard error.
        if tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .is_err()
        {
            tracing::warn!("pipe server chưa sẵn sàng sau 5 giây");
        }
    }

    // Start in the state the persisted settings imply, without touching the
    // network: a reboot must not silently reconnect unless the user asked.
    //
    // Done before `started` is signalled so a UI that connects immediately
    // sees the real kill-switch/connection state instead of the defaults.
    manager.restore_startup_state().await;

    // The pipe server is bound and the state is settled: the daemon is usable.
    let _ = started.send(());

    // If the previous life ended to install an update, honour the handoff.
    //
    // Deferred to here rather than done by the installer: the installer runs in
    // session 0 and would create an invisible window. And a reconnect is not
    // `connect_on_start` — that flag means "after a reboot", so it must not be
    // written just because an update restarted us.
    if let Some(handoff) = manager.take_update_handoff() {
        if handoff.reconnect && manager.persisted.is_activated() {
            if let Err(e) = manager.connect().await {
                tracing::warn!(error = %e, "không kết nối lại được sau cập nhật");
            }
        }
        manager.broadcast_snapshot();
    }

    // Heartbeats carry the only channel the server has to this machine: queued
    // commands, lock/unlock, the account projection after an admin extends the
    // expiry. Only `activate` and `migrate_v1` used to arm the schedule, so
    // every restart silently stopped all of it — a daemon that had been running
    // since the last activation kept working while an install restarted once
    // never heard from the server again. Armed here, at startup, after the
    // state is settled.
    manager.arm_heartbeat();

    manager.event_loop(rx, stop).await;
    Ok(())
}

impl Manager {
    fn new(store: Store) -> Self {
        let mut persisted = store.load();

        // Identity must be stable. Regenerating it makes the server see a new
        // device and park it as `pending`, so it is only created when absent.
        let mut device = std::mem::take(&mut persisted.device);
        let seed = std::process::id() as u64 ^ now_unix().rotate_left(17);
        let changed = device.ensure(seed, device::hostname());
        persisted.device = device;
        if changed {
            if let Err(e) = store.save(&persisted) {
                tracing::error!(error = %e, "không lưu được device identity");
            }
        }

        let mut api = ApiClient::new(
            persisted.settings.api_base_url.clone(),
            format!("292VPN-Rust/{}", crate::SERVICE_VERSION),
        );
        api.set_token(persisted.token.clone());

        let (engine_tx, engine_rx) = mpsc::unbounded_channel();

        let base = Snapshot {
            service_version: crate::SERVICE_VERSION.to_string(),
            settings: persisted.settings.clone(),
            license: persisted.license.clone(),
            ..Snapshot::default()
        };

        let clash_port = 9090u16;
        Self {
            store,
            persisted,
            model: Model::new(),
            api,
            hub: Hub::default(),
            nodes: Vec::new(),
            profile: None,
            running: None,
            clash: None,
            clash_secret: generate_clash_secret(),
            clash_port,
            health: HealthState::default(),
            next_proxy_check: Instant::now(),
            suspended: false,
            retry_at: None,
            next_probe: None,
            next_traffic: None,
            next_heartbeat: None,
            next_nodes_refresh: None,
            next_wg_handshake: None,
            nodes_version: None,
            base,
            engine_tx,
            engine_rx: Some(engine_rx),
            stop: false,
            update: crate::update::UpdateTracker::default(),
            // Replaced in `run` before the event loop starts; a channel to
            // nowhere cannot leak because nothing sends on it before then.
            tx: mpsc::unbounded_channel().0,
            update_in_flight: false,
            last_broadcast: None,
            stats_due: None,
        }
    }

    async fn restore_startup_state(&mut self) {
        // A previous life may have been killed before it could stop its engine.
        // That orphan holds the Clash API and local proxy ports, so the next
        // connect would fail with "address in use" until a reboot.
        let killed = vpn_winsys::netinfo::kill_instances_of(&vpn_winsys::paths::singbox_exe());
        if killed > 0 {
            tracing::warn!(killed, "đã dừng engine còn sót lại từ lần chạy trước");
        }

        // A previous life may have died with the user's proxy still pointed at
        // a local port. Put it back before anything else: until this succeeds
        // every browser on the machine is offline. The call is a no-op when the
        // undo record is absent, and keeps the record when no user is logged on
        // so the tick can retry.
        self.sync_system_proxy_now();

        // Populate the server list before anything renders it. Without this a
        // restart shows "Chưa chọn máy chủ" on the dashboard even though a node
        // is selected and the tunnel may reconnect below — the node list is
        // only ever filled by an explicit `ListNodes` command.
        if self.persisted.is_activated() {
            if let Err(e) = self.fetch_nodes().await {
                // Offline at boot is normal (a laptop on a plane); the UI shows
                // the stale selection and the user can press "Tải lại".
                tracing::info!(error = %e, "chưa lấy được danh sách node lúc khởi động");
                self.next_nodes_refresh = Some(Instant::now() + Duration::from_secs(30));
            }
        }

        // Autostart is state the machine owns (the user can delete the Run
        // value in Task Manager), so the registry wins: a checkbox that reads
        // "on" while Windows will not start us is a lie.
        //
        // A boot-start service runs before anyone logs on, so there is no user
        // hive to read yet and `read_value` fails. An error must never be
        // treated as "absent": that would wipe the user's setting at every
        // reboot. The check simply waits for a client to register.
        #[cfg(windows)]
        self.reconcile_autostart();

        // Purge any leftover WFP kill-switch filters from older versions so an
        // upgraded machine is never left blocked. This build installs none: the
        // MIRAGE-X carrier cannot strand a filter when it dies, which is the whole
        // reason enforcement was dropped.
        #[cfg(windows)]
        {
            match vpn_winsys::purge::purge_all() {
                Ok(0) => {}
                Ok(n) => tracing::info!(filters = n, "đã dọn filter kill-switch cũ"),
                Err(e) => tracing::debug!(error = %e, "dọn filter cũ khi khởi động"),
            }
        }
        // Written rather than inherited: a state file from 1.5.x can still say the
        // kill switch is on, and there is nothing left that would honour it. Leaving
        // the flag set would make the UI show a guard that does not exist.
        self.persisted.settings.killswitch_always = false;
        self.persisted.settings.killswitch_persistent = false;

        // A build that predates the grace-window fields, or a state file
        // restored from v1, has no baseline; give it one that starts now rather
        // than expiring the user on the first tick after this upgrade.
        if self.persisted.is_activated() && self.persisted.last_heartbeat_ok_unix == 0 {
            self.persisted
                .observe_heartbeat_ok(now_unix(), Some(self.persisted.grace_seconds));
        }

        if self.persisted.connect_on_start && self.persisted.is_activated() {
            if let Err(e) = self.connect().await {
                tracing::warn!(error = %e, "không tự kết nối lại sau khi khởi động");
            }
        }

        self.broadcast_snapshot();
    }

    /// Make the stored `auto_start` match the registry, when it can be read.
    ///
    /// Returns `true` when the setting had to change. A read error is *not* a
    /// false: session 0 has no user hive before logon, and treating that as
    /// "autostart is off" would silently delete the user's choice on every
    /// reboot.
    #[cfg(windows)]
    fn reconcile_autostart(&mut self) {
        let exe = vpn_winsys::paths::ui_exe();
        let enabled = match vpn_winsys::autostart::read_value() {
            Ok(value) => value.is_some(),
            Err(e) => {
                tracing::debug!(error = %e, "chưa đọc được khoá Run, giữ nguyên cài đặt autostart");
                return;
            }
        };

        // Installed somewhere else than the entry points at — an upgrade or a
        // portable run would otherwise silently start the old binary.
        if enabled && vpn_winsys::autostart::is_current(&exe) == Ok(false) {
            tracing::info!(path = %exe.display(), "khoá Run trỏ sai thư mục, ghi lại");
            if let Err(e) = vpn_winsys::autostart::set_enabled(true, &exe) {
                tracing::warn!(error = %e, "không sửa lại được khoá Run");
            }
        }

        if enabled == self.persisted.settings.auto_start {
            return;
        }
        self.persisted.settings.auto_start = enabled;
        self.base.settings = self.persisted.settings.clone();
        if let Err(e) = self.save() {
            tracing::warn!(error = %e, "không lưu được trạng thái autostart");
        }
    }

    /// Consume the handoff the previous process left when it exited to install
    /// an update, then honour it.
    ///
    /// `connect()` is `async`, so the reconnect half runs from `run` before the
    /// event loop starts; the UI relaunch is a blocking Win32 call and is done
    /// here so the ordering with the pipe server is obvious.
    fn take_update_handoff(&mut self) -> Option<crate::update::Handoff> {
        let handoff = crate::update::take_handoff()?;
        if handoff.relaunch_ui && crate::update::relaunch_ui() {
            self.hub.broadcast(Event::Notice {
                level: NoticeLevel::Info,
                message: format!("Đã cập nhật lên phiên bản {}.", crate::SERVICE_VERSION),
            });
        }
        Some(handoff)
    }

    async fn event_loop(&mut self, mut rx: mpsc::UnboundedReceiver<Message>, stop: Arc<Notify>) {
        let mut engine_rx = self
            .engine_rx
            .take()
            .expect("engine receiver is only taken once");
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = stop.notified() => {
                    tracing::info!("nhận yêu cầu dừng");
                    break;
                }
                Some(msg) = rx.recv() => {
                    self.handle(msg).await;
                }
                Some(event) = engine_rx.recv() => {
                    self.on_engine_event(event).await;
                }
                _ = ticker.tick() => {
                    self.on_tick().await;
                }
                else => break,
            }

            if self.stop {
                break;
            }
        }

        self.teardown().await;
    }

    async fn handle(&mut self, msg: Message) {
        match msg {
            Message::Request(incoming) => {
                // A request can only come from a running session, so it is
                // proof the machine is awake. This is the recovery path if a
                // resume notification is ever lost: without it the daemon
                // would ignore every timer forever.
                self.suspended = false;
                let Incoming { client_id, request } = incoming;
                let result = self.dispatch(client_id, request.command).await;
                // Reply through the hub so it lands on the same ordered queue
                // as the events, rather than on a side channel.
                let delivered = self.hub.reply(
                    client_id,
                    Response {
                        id: request.id,
                        result,
                    },
                );
                if !delivered {
                    tracing::debug!(client_id, "client đã biến mất trước khi trả lời");
                }
                self.broadcast_snapshot();
            }
            Message::Register { client_id, frames } => {
                self.hub.add(client_id, frames);
                // A client can only exist in a logged-on session, so this is
                // the first moment the user's `Run` key is readable after a
                // boot-start. Rechecking here is what makes the checkbox honest
                // without risking the setting at every reboot.
                #[cfg(windows)]
                self.reconcile_autostart();
                // Give the newcomer the current state immediately, and only the
                // newcomer: the existing clients already hold this snapshot.
                let snapshot = self.make_snapshot();
                // Everyone now has this exact state, so the next tick has
                // nothing to send.
                self.last_broadcast = serde_json::to_vec(&snapshot).ok();
                self.hub
                    .send_one(client_id, Event::Snapshot(Box::new(snapshot)));
                // When a UI connects, schedule an immediate node sync on the
                // next tick so changes published on the VPS appear right away.
                if self.persisted.is_activated() {
                    let due_now = Instant::now();
                    self.next_nodes_refresh = Some(match self.next_nodes_refresh {
                        Some(at) if at <= due_now => at,
                        _ => due_now,
                    });
                }
            }
            Message::Unregister { client_id } => self.hub.remove(client_id),
            Message::UpdateFinished(status) => self.finish_update_check(*status),
            Message::Power(event) => self.on_power(event).await,
        }
    }

    async fn dispatch(&mut self, client_id: u64, command: Command) -> Result<Reply, ErrorCode> {
        match command {
            Command::Hello {
                version,
                client_version,
            } => {
                if version != vpn_proto::PROTOCOL_VERSION {
                    return Err(ErrorCode::BadRequest(format!(
                        "giao thức {} không khớp (cần {})",
                        version,
                        vpn_proto::PROTOCOL_VERSION
                    )));
                }
                tracing::info!(client_version, client_id, "UI kết nối");
                Ok(Reply::Pong {
                    version: vpn_proto::PROTOCOL_VERSION,
                    service_version: crate::SERVICE_VERSION.to_string(),
                })
            }

            Command::MigrateV1 { legacy } => {
                self.migrate_v1(legacy).await?;
                Ok(Reply::Unit)
            }

            Command::Activate { key } => {
                self.activate(&key).await?;
                Ok(Reply::License(self.persisted.license.clone()))
            }

            Command::Logout => {
                self.logout().await?;
                Ok(Reply::Unit)
            }

            Command::License => Ok(Reply::License(self.persisted.license.clone())),

            Command::ListNodes => {
                self.fetch_nodes().await?;
                Ok(Reply::Nodes {
                    nodes: self.nodes.clone(),
                })
            }

            Command::SelectNode { node_id } => {
                self.select_node(&node_id).await?;
                Ok(Reply::Unit)
            }

            Command::RefreshProfile => {
                self.profile = None;
                self.ensure_profile().await?;
                Ok(Reply::Unit)
            }

            Command::Connect => {
                self.connect().await?;
                Ok(Reply::Unit)
            }

            Command::Disconnect => {
                self.disconnect().await;
                Ok(Reply::Unit)
            }

            Command::Probe => {
                self.probe_once().await;
                Ok(Reply::Unit)
            }

            Command::SetMode { mode } => self.update_settings(|s| s.mode = mode).await,

            Command::SetApps { apps } => self.update_settings(|s| s.apps = apps).await,

            Command::SetSettings { settings } => {
                let mut settings = settings;
                settings.sanitize();
                self.apply_settings(settings).await?;
                Ok(Reply::Unit)
            }

            Command::ImportProfile { url } => {
                self.import_profile(&url)?;
                Ok(Reply::Unit)
            }

            Command::RemoveProfile { id } => {
                self.remove_profile(&id)?;
                Ok(Reply::Unit)
            }

            Command::TestProfile { id } => {
                let result = self.test_profile(&id).await;
                Ok(Reply::ProfileTest {
                    ok: result.0,
                    latency_ms: result.1,
                    error: result.2,
                })
            }

            Command::CheckUpdate => {
                // Never download inside the actor: a 300 MB installer would
                // stall heartbeats and the kill-switch tick for minutes. The
                // command returns the last known status at once and the result
                // arrives as an `Update` event.
                self.start_update_check();
                Ok(Reply::Update(self.base.update.clone()))
            }

            Command::ApplyUpdate => {
                // A check is still running: the installer may not exist yet, and
                // answering "nothing ready" would be a lie.
                if self.update_in_flight {
                    return Err(ErrorCode::Busy);
                }
                let Some(downloaded) = self.update.ready_path() else {
                    return Err(ErrorCode::BadRequest(
                        "chưa có bản cập nhật nào được tải và xác minh".into(),
                    ));
                };

                // Stop the tunnel first. The installer cannot replace
                // `sing-box.exe` or the service binary while they are mapped,
                // and leaving the tunnel up during the swap would let traffic
                // out through an engine that is about to be killed.
                //
                // The intent to reconnect travels in the handoff, not in
                // `connect_on_start` (which means "after a reboot").
                let ui_open = self.hub.any_connected();
                let was_connected = matches!(
                    self.model.state,
                    VpnState::Connected | VpnState::Connecting | VpnState::Reconnecting
                );
                let handoff = crate::update::Handoff {
                    relaunch_ui: ui_open,
                    reconnect: was_connected,
                };

                self.disconnect().await;
                let cache = vpn_winsys::paths::cache_dir();
                let pid = crate::update::spawn_installer(&downloaded.path, &cache, &handoff)?;
                tracing::info!(
                    installer = %downloaded.path.display(),
                    version = %downloaded.version,
                    pid,
                    "đã khởi chạy installer, service sẽ dừng để nó thay binary"
                );

                // Reply first, then let the event loop exit: `handle` sends the
                // reply after `dispatch` returns, and the SCM stop path reports
                // Stopped cleanly, so the failure actions in the installer's
                // `sc failure` configuration do not fire and restart us under
                // the installer's feet.
                self.stop = true;
                Ok(Reply::Update(self.base.update.clone()))
            }

            Command::KillSwitchReset => {
                // The command stays because the tray's rescue button and the old
                // uninstaller both call it. What changed is what it can do: this
                // build installs no filters, so it only removes what 1.5.x/2.0
                // left behind. Reporting the count matters — "done" with 37 filters
                // still in the stack is a different answer than "done" with 0.
                #[cfg(windows)]
                let removed = vpn_winsys::purge::purge_all()?;
                #[cfg(not(windows))]
                let removed = 0usize;
                self.hub.broadcast(Event::Notice {
                    level: NoticeLevel::Info,
                    message: format!("Đã gỡ {removed} bộ lọc mạng cũ của 292VPN."),
                });
                Ok(Reply::Unit)
            }

            Command::ExportDiagnostics => {
                let path = self.export_diagnostics()?;
                Ok(Reply::Diagnostics {
                    path: path.display().to_string(),
                })
            }

            Command::DiagnoseApp { app } => {
                let (report, summary) = crate::diagnose::diagnose_from_engine_log(&app);
                // A non-zero `unparsed` is a bug in our parser, not a user
                // problem, and the user may never look at the CLI footer. Log it
                // here too so it reaches the support bundle instead of staying
                // invisible until someone notices the numbers do not add up.
                if report.unparsed > 0 {
                    tracing::warn!(
                        unparsed = report.unparsed,
                        "chẩn đoán: có dòng lỗi kết nối engine ghi mà parser không đọc được"
                    );
                }
                if report.unattributed > 0 {
                    tracing::debug!(
                        unattributed = report.unattributed,
                        "chẩn đoán: có lỗi kết nối không gán được cho tiến trình"
                    );
                }
                Ok(Reply::AppDiagnosis {
                    app,
                    summary,
                    report,
                })
            }

            Command::SetStatsSubscription { enabled } => {
                self.hub.set_stats(client_id, enabled);
                Ok(Reply::Unit)
            }

            Command::Shutdown { force } => {
                if force {
                    self.stop = true;
                } else {
                    self.disconnect().await;
                    self.stop = true;
                }
                Ok(Reply::Unit)
            }
        }
    }

    // ---- activation & license ---------------------------------------------

    async fn activate(&mut self, key: &str) -> Result<(), ErrorCode> {
        let key = key.trim();
        if key.is_empty() {
            return Err(ErrorCode::InvalidKey);
        }
        if !self.persisted.device.is_complete() {
            return Err(ErrorCode::Internal("device identity chưa sẵn sàng".into()));
        }

        self.model.apply(Transition::ConnectRequested, now_unix());
        // Activation is not a connection: restore the previous label after.
        let previous_state = self.model.state;
        self.model.state = VpnState::Activating;

        let device_name = self.persisted.device.device_name.clone();
        let resp = self
            .api
            .activate(
                key,
                &self.persisted.device.device_uid,
                Some(device_name.as_str()),
            )
            .await
            .inspect_err(|_| self.model.state = previous_state)?;

        self.persisted.token = Some(resp.token);
        self.persisted.account_generation = resp.generation;
        // Start the grace clock at the moment the server accepted the key.
        self.persisted
            .observe_heartbeat_ok(now_unix(), resp.grace_seconds);
        self.persisted.observe_server_sequence(None);
        if let Some(account) = &resp.account {
            self.persisted.license = account.to_license();
        }
        if let Some(device) = &resp.device {
            if let Some(status) = &device.status {
                if status.eq_ignore_ascii_case("pending") {
                    self.model.state = VpnState::Failed;
                    return Err(ErrorCode::DevicePending);
                }
            }
        }
        self.persisted.last_error = None;
        self.save()?;

        self.base.license = self.persisted.license.clone();
        self.model.state = VpnState::Idle;
        self.model.apply(Transition::ClearError, now_unix());
        self.arm_heartbeat();

        // Node list is part of activation: the user should not have to press
        // another button to see servers.
        if let Err(e) = self.fetch_nodes().await {
            tracing::warn!(error = %e, "không lấy được danh sách node sau khi kích hoạt");
        }
        Ok(())
    }

    async fn logout(&mut self) -> Result<(), ErrorCode> {
        self.disconnect().await;
        let _ = self.api.logout().await;
        self.forget_session(true);
        self.save()?;
        self.model.apply(Transition::Disconnected, now_unix());
        Ok(())
    }

    /// Local half of a logout: drop everything that identifies the account.
    ///
    /// Kept separate so [`Self::expire_session`] can reuse it. The device
    /// identity is deliberately *not* cleared — the server already knows this
    /// machine, and minting a new one on every expiry would burn device slots.
    ///
    /// `clear_selection` is false on a server-side expiry: the account is
    /// usually the same one coming back with the same key, so the node the user
    /// picked should survive. `fetch_nodes` still prunes it if the server no
    /// longer offers it.
    fn forget_session(&mut self, clear_selection: bool) {
        self.persisted.clear_credentials();
        if clear_selection {
            self.persisted.selected_node = None;
        }
        self.persisted.settings.active_profile_id = None;
        self.persisted.connect_on_start = false;
        self.profile = None;
        self.nodes.clear();
        self.next_nodes_refresh = None;
        self.nodes_version = None;
        self.base.license = LicenseInfo::default();
    }

    /// The server rejected our token: the session is gone, not merely offline.
    ///
    /// Unlike a failed heartbeat this is not worth retrying and there is no
    /// recovery without a new key, so the daemon drops the dead token and lets
    /// the UI fall back to the activation screen. Silently keeping
    /// `activated: true` here was a real regression against 1.5.9: the user saw
    /// an empty dashboard, no servers, and no way to activate.
    async fn expire_session(&mut self) {
        self.expire_session_with("Phiên đăng nhập đã hết hạn. Nhập lại license key để kích hoạt.")
            .await;
    }

    /// Same as [`Self::expire_session`], with the wording the caller knows.
    ///
    /// A server `lock` is not an expiry — telling a locked-out user their
    /// session "expired" hides the reason and sends them to the wrong fix.
    async fn expire_session_with(&mut self, message: &str) {
        tracing::warn!(reason = message, "máy chủ thu hồi phiên hiện tại");
        self.disconnect().await;
        self.forget_session(false);
        let _ = self.save();
        self.model.apply(Transition::Disconnected, now_unix());
        self.hub.broadcast(Event::Notice {
            level: NoticeLevel::Warn,
            message: message.to_string(),
        });
        self.broadcast_snapshot();
    }

    /// Turn a server-rejected token into a clean logout.
    ///
    /// Every authenticated call can hit this, not just the heartbeat: a node
    /// list or a config issue with a dead token should also drop the session
    /// rather than leaving the daemon claiming to be activated.
    async fn expire_if_session_gone(&mut self, error: &ErrorCode) {
        if matches!(error, ErrorCode::SessionExpired) {
            self.expire_session().await;
        }
    }

    /// Start the heartbeat schedule if this install has a session.
    ///
    /// Idempotent and cheap: the tick tests `next_heartbeat` against `now`, so
    /// arming it here does not wait for a full interval before the first one.
    fn arm_heartbeat(&mut self) {
        if self.persisted.is_activated() {
            self.next_heartbeat = Some(Instant::now());
        }
    }

    async fn heartbeat(&mut self) -> Result<(), ErrorCode> {
        if !self.persisted.is_activated() {
            return Ok(());
        }
        let sequence = self.persisted.next_sequence();
        // Persist before sending so a crash cannot replay the same number.
        self.save()?;

        let resp = match self.api.heartbeat(sequence).await {
            Ok(r) => r,
            Err(e) => {
                // A revoked/expired token is not a licence block: the key may
                // still be perfectly valid, it is the session that died. Drop
                // it and let the user activate again.
                if matches!(e, ErrorCode::SessionExpired) {
                    self.expire_session().await;
                    return Ok(());
                }
                if backoff::classify(&e) == FailureClass::Terminal {
                    if let Some(mapped) = vpn_api::classify_server_error(&e) {
                        self.block(mapped).await;
                    }
                }
                return Err(e);
            }
        };

        self.persisted.observe_server_sequence(resp.last_sequence);
        // A successful heartbeat is the proof of life the grace window measures
        // from; recording it only on success is what makes an offline client
        // expire instead of running forever.
        self.persisted
            .observe_heartbeat_ok(now_unix(), resp.grace_seconds);
        if let Some(account) = &resp.account {
            self.persisted.license = account.to_license();
            self.base.license = self.persisted.license.clone();
        }
        if let Some(device) = &resp.device {
            if let Some(status) = &device.status {
                if status.eq_ignore_ascii_case("pending") {
                    self.block(ErrorCode::DevicePending).await;
                    return Err(ErrorCode::DevicePending);
                }
            }
        }

        // A server command arrives as `blocked: true`, but it is *not* a
        // licence block: the account is fine and the command is the whole
        // point. Treating `blocked` first stopped the engine and returned
        // before the command was read, so nothing was ever acknowledged — the
        // server re-delivered the same command on every heartbeat and the user
        // stayed locked out of a valid account with the wrong message.
        match HeartbeatDecision::of(&resp, self.persisted.account_generation) {
            HeartbeatDecision::Command { id, kind, action } => {
                // Acknowledge *before* acting: `logout`/`force_logout` drop
                // the token, and the ack is authenticated, so acking afterwards
                // would 401 and leave the command pending forever.
                match self
                    .api
                    .ack_command(id, self.persisted.account_generation)
                    .await
                {
                    Ok(()) => self.run_command(action).await,
                    // Not acknowledged means not claimed: leave the command
                    // for the next heartbeat rather than acting on one the
                    // server has not marked delivered, which would replay a
                    // logout on every reconnect.
                    Err(e) => tracing::warn!(
                        error = %e,
                        kind = %kind,
                        "không xác nhận được lệnh server, để lần heartbeat sau"
                    ),
                }
            }
            HeartbeatDecision::StaleCommand { kind, generation } => tracing::debug!(
                kind = %kind,
                stale = generation,
                current = self.persisted.account_generation,
                "bỏ qua lệnh của thế hệ cũ"
            ),
            HeartbeatDecision::AccountBlocked => {
                self.block(ErrorCode::AccountLocked).await;
                return Ok(());
            }
            HeartbeatDecision::None => {}
        }

        // If the server rotated/edited its node catalog, pull the updated list
        // immediately so every client stays in sync within one heartbeat (~15 s)
        // without requiring an app update or manual refresh.
        if let Some(version) = resp.nodes_version.as_deref().filter(|v| !v.is_empty()) {
            let changed = self.nodes_version.as_deref() != Some(version) || self.nodes.is_empty();
            if changed {
                match self.fetch_nodes().await {
                    Ok(()) => {
                        self.nodes_version = Some(version.to_string());
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "không đồng bộ được danh sách node theo heartbeat");
                    }
                }
            }
        }

        self.save()?;
        Ok(())
    }

    /// Apply a server-queued command after it has been acknowledged.
    async fn run_command(&mut self, action: CommandAction) {
        match action {
            CommandAction::Disconnect => self.disconnect().await,
            CommandAction::Logout => {
                self.logout().await.ok();
            }
            // The server revoked this session, not the key: the user has to
            // activate again, exactly like a 401 would have forced.
            CommandAction::Lock => {
                self.expire_session_with(
                    "Tài khoản đã bị khoá trên máy chủ. Liên hệ người bán để mở lại.",
                )
                .await;
            }
            CommandAction::ForceLogout => {
                self.expire_session_with(
                    "Máy chủ đã đăng xuất thiết bị này. Nhập lại license key để kích hoạt.",
                )
                .await;
            }
            CommandAction::RefreshNodes => {
                if let Err(e) = self.fetch_nodes().await {
                    tracing::warn!(error = %e, "không refresh được node");
                }
            }
            CommandAction::Reconnect => {
                if self.model.wants_engine() {
                    self.disconnect().await;
                    if let Err(e) = self.connect().await {
                        tracing::warn!(error = %e, "reconnect theo lệnh server lỗi");
                    }
                }
            }
            CommandAction::Unknown => {}
        }
    }

    /// Terminal licence problem: stop the engine and mark the session blocked.
    async fn block(&mut self, error: ErrorCode) {
        let message = error.to_string();
        self.stop_engine().await;
        self.model
            .apply(Transition::LicenseBlocked(message.clone()), now_unix());
        self.hub.broadcast(Event::Notice {
            level: NoticeLevel::Error,
            message,
        });
        self.broadcast_snapshot();
    }

    // ---- nodes & profiles -------------------------------------------------

    async fn fetch_nodes(&mut self) -> Result<(), ErrorCode> {
        if !self.persisted.is_activated() {
            return Err(ErrorCode::NotActivated);
        }
        let nodes = match self.api.nodes().await {
            Ok(nodes) => nodes,
            Err(e) => {
                self.expire_if_session_gone(&e).await;
                return Err(e);
            }
        };
        self.next_nodes_refresh = Some(Instant::now() + NODES_REFRESH_INTERVAL);
        if nodes.is_empty() {
            self.nodes = nodes;
            return Ok(());
        }
        self.nodes = nodes;

        // Keep the selection valid across a server-side node change. If the
        // previously selected node was removed on the server, fall back cleanly
        // to the server's recommended (or first) node instead of leaving the
        // user stuck on "Chưa chọn máy chủ".
        let mut selection_removed = false;
        if let Some(selected) = &self.persisted.selected_node {
            if !self.nodes.iter().any(|n| &n.id == selected) {
                tracing::warn!(selected, "node đã chọn không còn trên server");
                self.persisted.selected_node = None;
                self.profile = None;
                selection_removed = true;
            }
        }
        if self.persisted.selected_node.is_none()
            && self.persisted.settings.active_profile_id.is_none()
        {
            let fallback = self
                .nodes
                .iter()
                .find(|n| n.recommended)
                .or_else(|| self.nodes.first())
                .map(|n| n.id.clone());
            if let Some(id) = fallback {
                tracing::info!(node = %id, selection_removed, "tự chọn node khả dụng mới từ server");
                self.persisted.selected_node = Some(id);
                self.profile = None;
            }
        }
        self.save()?;
        Ok(())
    }

    async fn select_node(&mut self, node_id: &str) -> Result<(), ErrorCode> {
        if !self.nodes.iter().any(|n| n.id == node_id) {
            // The server may have added a new node moments before the client
            // clicked it; sync once before rejecting.
            let _ = self.fetch_nodes().await;
            if !self.nodes.iter().any(|n| n.id == node_id) {
                return Err(ErrorCode::BadRequest(format!(
                    "node không tồn tại: {node_id}"
                )));
            }
        }
        let was_connected = self.model.wants_engine();
        self.persisted.selected_node = Some(node_id.to_string());
        self.persisted.settings.active_profile_id = None;
        self.profile = None;
        self.save()?;

        if was_connected {
            self.disconnect().await;
            self.connect().await?;
        }
        Ok(())
    }

    /// Resolve the profile that should be dialled, fetching it if needed.
    async fn ensure_profile(&mut self) -> Result<Profile, ErrorCode> {
        if let Some(p) = &self.profile {
            return Ok(p.clone());
        }

        let profile = if let Some(node_id) = self.persisted.selected_node.clone() {
            if !self.persisted.is_activated() {
                return Err(ErrorCode::NotActivated);
            }
            match self.api.issue_config(&node_id).await {
                Ok(profile) => profile,
                Err(e) => {
                    self.expire_if_session_gone(&e).await;
                    return Err(e);
                }
            }
        } else if let Some(active) = self.persisted.settings.active_profile_id.clone() {
            self.persisted
                .settings
                .custom_profiles
                .iter()
                .find(|p| p.id() == active)
                .cloned()
                .ok_or(ErrorCode::NoNodeSelected)?
        } else {
            return Err(ErrorCode::NoNodeSelected);
        };

        if profile.protocol() == vpn_proto::Protocol::WireGuard {
            if let Profile::WireGuard { config, .. } = &profile {
                vpn_singbox::wireguard::validate_config(config)?;
            }
        }
        self.profile = Some(profile.clone());
        Ok(profile)
    }

    fn import_profile(&mut self, url: &str) -> Result<(), ErrorCode> {
        let url = url.trim();
        let count = self.persisted.settings.custom_profiles.len();
        let profile = profile_for_import(url, count).map_err(ErrorCode::BadRequest)?;
        let id = profile.id().to_string();
        let mut profiles = std::mem::take(&mut self.persisted.settings.custom_profiles);
        profiles.retain(|p| p.id() != id);
        profiles.push(profile);
        self.persisted.settings.custom_profiles = profiles;
        self.persisted.settings.active_profile_id = Some(id);
        self.persisted.selected_node = None;
        self.profile = None;
        self.base.settings = self.persisted.settings.clone();
        self.save()?;
        Ok(())
    }

    fn remove_profile(&mut self, id: &str) -> Result<(), ErrorCode> {
        self.persisted
            .settings
            .custom_profiles
            .retain(|p| p.id() != id);
        if self.persisted.settings.active_profile_id.as_deref() == Some(id) {
            self.persisted.settings.active_profile_id = None;
            self.profile = None;
            if self.model.wants_engine() {
                // The caller sees Unit; the tick tears the engine down.
                self.model.apply(
                    Transition::EngineFailed("profile đã bị xoá".into()),
                    now_unix(),
                );
            }
        }
        self.base.settings = self.persisted.settings.clone();
        self.save()?;
        Ok(())
    }

    /// TCP reachability check for a profile. Returns `(ok, latency, error)`.
    async fn test_profile(&mut self, id: &str) -> (bool, Option<u32>, Option<String>) {
        let profile = if let Some(p) = self.profile.as_ref().filter(|p| p.id() == id) {
            Some(p.clone())
        } else {
            self.persisted
                .settings
                .custom_profiles
                .iter()
                .find(|p| p.id() == id)
                .cloned()
        };
        let Some(profile) = profile else {
            return (false, None, Some("không tìm thấy profile".into()));
        };

        match &profile {
            Profile::WireGuard { config, .. } => {
                match vpn_singbox::wireguard::validate_config(config) {
                    Ok(()) => (true, None, None),
                    Err(e) => (false, None, Some(e.to_string())),
                }
            }
            Profile::Url { url, .. } if mirage::is_mirage(url) => {
                // A `mirage://` node cannot be tested with a TCP connect: its primary
                // carrier is UDP, so a healthy QUIC-only node would read as unreachable
                // and a QUIC port probed over TCP would read as one. This really dials a
                // session and drops it. No record is sent, so `mx-server::serve` never
                // gets past its `HELLO_TIMEOUT` wait and creates no session entry; the
                // probe costs one short-lived accept task on the server, and nothing that
                // can be resumed. The gain is that a wrong pin or a network that eats
                // QUIC fails here, where the user is looking, rather than at connect time.
                //
                // It dials through the same plan `connect` uses, so a node that tests
                // green is a node that will actually connect — a health check with its own
                // retry policy is a second source of truth about reachability.
                let link = match mirage::parse_mirage_link(url) {
                    Ok(link) => link,
                    Err(e) => return (false, None, Some(format!("link MIRAGE-X lỗi: {e}"))),
                };
                let started = Instant::now();
                match mirage_dial(&link).open().await {
                    Ok(_opened) => (true, Some(started.elapsed().as_millis() as u32), None),
                    Err(e) => (false, None, Some(format!("{e:#}"))),
                }
            }
            Profile::Url { url, .. } => {
                let Ok((outbound, _)) = vpn_core::share_link::parse_share_link(url) else {
                    return (false, None, Some("link không hợp lệ".into()));
                };
                let Some(port) = outbound.port() else {
                    return (false, None, Some("link thiếu cổng".into()));
                };
                let host = outbound.server().to_string();
                let started = Instant::now();
                let target = format!("{host}:{port}");
                match tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::net::TcpStream::connect(&target),
                )
                .await
                {
                    Ok(Ok(_)) => (true, Some(started.elapsed().as_millis() as u32), None),
                    Ok(Err(e)) => (
                        false,
                        None,
                        Some(format!("không kết nối được {target}: {e}")),
                    ),
                    Err(_) => (false, None, Some(format!("hết thời gian chờ {target}"))),
                }
            }
        }
    }

    // ---- connect / disconnect ---------------------------------------------

    async fn connect(&mut self) -> Result<(), ErrorCode> {
        if self.model.wants_engine() && self.model.state == VpnState::Connected {
            return Ok(());
        }
        if self.model.is_busy() {
            return Err(ErrorCode::Busy);
        }
        if !self.persisted.is_activated() && self.persisted.selected_node.is_some() {
            return Err(ErrorCode::NotActivated);
        }

        let generation = self.model.begin_generation();
        self.model.apply(Transition::ConnectRequested, now_unix());
        self.broadcast_snapshot();

        let profile = match self.ensure_profile().await {
            Ok(p) => p,
            // `ensure_profile` already turned a dead session into a clean logout;
            // marking the engine as failed here would overwrite that idle state
            // with a scary error and re-create the "activated but broken" look.
            Err(ErrorCode::SessionExpired) => return Err(ErrorCode::SessionExpired),
            Err(e) => {
                self.model
                    .apply(Transition::EngineFailed(e.to_string()), now_unix());
                return Err(e);
            }
        };

        if let Err(e) = self.start_engine(generation, &profile).await {
            self.model
                .apply(Transition::EngineFailed(e.to_string()), now_unix());
            return Err(e);
        }

        self.persisted.connect_on_start = true;
        self.save()?;
        self.broadcast_snapshot();
        Ok(())
    }

    /// Bring sing-box up for `profile`, and the MIRAGE-X tunnel when the profile needs one.
    ///
    /// Order is tunnel first, then sing-box. The tunnel owns the session, the certificate
    /// and the OS-chosen SOCKS port, and that port is an input to the sing-box config, so
    /// there is no way to write the config before the tunnel is listening. It also fails
    /// with a message the user can act on — node down, wrong pin, UDP blocked — instead of
    /// a bare "sing-box không phản hồi" timeout a dead node would otherwise produce.
    async fn start_engine(&mut self, generation: u64, profile: &Profile) -> Result<(), ErrorCode> {
        self.stop_engine().await;

        let tuning = TunOptions::default();
        let tun_interface_name = tuning.interface_name.clone();
        let running = running_processes();
        let physical_ipv4 = vpn_winsys::netinfo::physical_ipv4().map(|ip| ip.to_string());

        let runtime_dir = vpn_winsys::paths::runtime_dir();
        let cache_dir = vpn_winsys::paths::cache_dir();
        let _ = std::fs::create_dir_all(&cache_dir);
        let cache_path = cache_dir.join("cache.db");

        let mut tunnel = None;
        let mut mirage = None;
        if let Some(link) = mirage_link(profile)? {
            let (started, endpoint) = start_tunnel(&link).await?;
            tunnel = Some(started);
            mirage = Some(endpoint);
        }

        let settings = &self.persisted.settings;
        let tun_enabled = settings.tun;
        let input = BuildInput {
            profile,
            mode: settings.mode,
            apps: &settings.apps,
            running: &running,
            tun: tun_enabled.then_some(tuning),
            local_port: settings.local_port,
            clash_secret: &self.clash_secret,
            cache_path: &cache_path.to_string_lossy(),
            physical_ipv4,
            mirage,
        };

        let json = match singbox::build(&input) {
            Ok(json) => json,
            Err(e) => {
                discard_tunnel(tunnel).await;
                return Err(ErrorCode::EngineStartFailed(format!(
                    "cấu hình sing-box lỗi: {e}"
                )));
            }
        };

        let exe = vpn_winsys::paths::singbox_exe();
        if !exe.exists() {
            discard_tunnel(tunnel).await;
            return Err(ErrorCode::EngineStartFailed(format!(
                "không tìm thấy sing-box tại {}",
                exe.display()
            )));
        }

        // Clear any disconnected/phantom `SWD\Wintun\{GUID}` devnode left behind
        // by a previous hard-killed or crashed sing-box before spawning the new
        // one. Without this, reusing the fixed `292vpn-tun` GUID makes Windows
        // `WintunCreateAdapter` stall for 15+ s waiting on PnP device query.
        if tun_enabled {
            let iface = tun_interface_name.clone();
            let _ = tokio::task::spawn_blocking(move || {
                vpn_winsys::wintun::cleanup_stale_adapter(&iface)
            })
            .await;
        }

        let cfg = SingBoxConfig {
            exe,
            runtime_dir,
            json,
            extra_args: Vec::new(),
            // The daemon always tees the engine log: it is the only place a
            // refused dial is explained, and the ACL keeps the file away from the
            // unelevated client that has to ask about it.
            log_path: Some(vpn_winsys::paths::log_dir().join("sing-box.log")),
        };

        let mut running = match cfg.spawn(generation, self.engine_tx.clone()).await {
            Ok(running) => running,
            Err(e) => {
                discard_tunnel(tunnel).await;
                return Err(e);
            }
        };
        self.clash = Some(ClashClient::new(self.clash_port, self.clash_secret.clone()));
        self.health = HealthState::default();
        self.model.apply(Transition::EngineStarting, now_unix());

        // Wait for the Clash API to answer before declaring the session up;
        // otherwise the UI shows Connected while sing-box is still failing.
        //
        // The child is polled on every pass: a TUN-less or unprivileged run
        // makes sing-box exit in well under a second, and waiting out the full
        // timeout would report a bare "no response" while the real reason —
        // "elevation required", "config rejected" — sits in stderr unread.
        if let Some(clash) = &self.clash {
            // A TUN start is allowed far longer than a proxy-only one: opening the
            // WinTun adapter is the slow part, and it is the one that still
            // succeeds when it is slow.
            let ready_after = if settings.tun {
                READY_TIMEOUT_TUN
            } else {
                READY_TIMEOUT
            };
            let deadline = Instant::now() + ready_after;
            loop {
                if let Some(code) = running.has_exited() {
                    let detail = running.stderr_tail(8);
                    let reason = if detail.trim().is_empty() {
                        vpn_singbox::describe_exit(code)
                    } else {
                        // sing-box's last line is the actionable one.
                        let last = detail.lines().last().unwrap_or("").trim().to_string();
                        format!("{last} ({})", vpn_singbox::describe_exit(code))
                    };
                    self.clash = None;
                    running.terminate().await;
                    if tun_enabled {
                        let iface = tun_interface_name.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            vpn_winsys::wintun::cleanup_stale_adapter(&iface)
                        })
                        .await;
                    }
                    discard_tunnel(tunnel.take()).await;
                    self.model
                        .apply(Transition::EngineFailed(reason.clone()), now_unix());
                    return Err(ErrorCode::EngineStartFailed(reason));
                }
                if Instant::now() > deadline {
                    let detail = running.stderr_tail(8);
                    let secs = ready_after.as_secs();
                    let reason = if detail.trim().is_empty() {
                        format!("sing-box không phản hồi sau {secs} giây")
                    } else if tun_enabled && detail.contains("take too much time") {
                        // The literal engine line is in `detail`; lead with the
                        // translation so the user knows this is the TUN open and
                        // not a dead node, and has something to act on.
                        format!(
                            "Windows mở giao diện TUN quá lâu (quá {secs} giây). \
                             Khởi động lại máy rồi thử lại. Log engine: {detail}"
                        )
                    } else {
                        format!("sing-box không phản hồi sau {secs} giây: {detail}")
                    };
                    self.clash = None;
                    running.terminate().await;
                    if tun_enabled {
                        let iface = tun_interface_name.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            vpn_winsys::wintun::cleanup_stale_adapter(&iface)
                        })
                        .await;
                    }
                    discard_tunnel(tunnel.take()).await;
                    self.model
                        .apply(Transition::EngineFailed(reason.clone()), now_unix());
                    return Err(ErrorCode::EngineStartFailed(reason));
                }
                if clash.connections().await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }

        self.running = Some(Running {
            engine: running,
            tunnel,
            generation,
        });

        self.model.apply(Transition::EngineReady, now_unix());
        // Proxy mode has nothing to carry traffic until the WinINet setting is
        // in place; the first attempt must not wait for a tick.
        self.sync_system_proxy_now();
        self.next_probe = Some(Instant::now() + PROBE_INTERVAL);
        self.next_traffic = Some(Instant::now() + TRAFFIC_INTERVAL);
        self.retry_at = None;
        Ok(())
    }

    async fn stop_engine(&mut self) {
        self.clash = None;
        self.next_probe = None;
        self.next_traffic = None;
        if let Some(running) = self.running.take() {
            // `RunningSingBox` owns a live child and implements `Drop`, so its
            // fields cannot be moved out individually; `terminate` is the
            // ordered shutdown (kill, wait, remove config).
            let Running {
                engine,
                tunnel,
                generation: _,
            } = running;
            engine.terminate().await;
            // `terminate` hard-kills sing-box, so `NativeTun::Close` never ran
            // and Windows leaves `SWD\Wintun\{GUID}` as a phantom devnode. Clean
            // it up now so a subsequent connect (or OS inspection) sees a clean
            // PnP state instead of stalling on `WintunCreateAdapter`.
            let iface = TunOptions::default().interface_name;
            let _ = tokio::task::spawn_blocking(move || {
                vpn_winsys::wintun::cleanup_stale_adapter(&iface)
            })
            .await;
            // After sing-box, not before. A stream that reaches a SOCKS port with no
            // engine behind it is a failed connection the user sees in their browser,
            // while sing-box pointing at a closed SOCKS port only loses the one request
            // it happened to be making — and it is about to be killed anyway.
            discard_tunnel(tunnel).await;
        }
        // The engine is gone, so a proxy pointing at its local port would break
        // the user's browser rather than tunnel it. Done here instead of in
        // `disconnect` so every path — health restart, licence block, teardown
        // — puts the user's own settings back.
        self.sync_system_proxy_now();
    }

    async fn disconnect(&mut self) {
        if self.model.state == VpnState::Idle && self.running.is_none() {
            return;
        }
        self.model
            .apply(Transition::DisconnectRequested, now_unix());
        self.retry_at = None;
        self.broadcast_snapshot();

        self.stop_engine().await;

        self.persisted.connect_on_start = false;
        self.save().ok();
        self.model.apply(Transition::Disconnected, now_unix());
        self.broadcast_snapshot();
    }

    async fn teardown(&mut self) {
        self.stop_engine().await;
    }

    // ---- system proxy -----------------------------------------------------

    /// Whether this connection needs the machine-wide WinINet proxy.
    ///
    /// TUN already carries every process, and a split tunnel deliberately
    /// defeats a machine-wide proxy (it would drag the unselected apps into the
    /// tunnel too), so the only mode that needs one is "everything through the
    /// tunnel" with TUN off.
    fn wants_system_proxy(&self) -> bool {
        needs_system_proxy(&self.persisted.settings)
    }

    /// Keep the interactive user's proxy in step with the tunnel.
    ///
    /// The proxy is `HKCU` state, and the daemon may run before anyone logs on;
    /// a boot-time connect would otherwise leave proxy mode with no proxy at
    /// all. So the rule is idempotent and retried: the persisted undo record is
    /// present exactly when a proxy is installed, and this makes it match what
    /// the current state wants.
    ///
    /// A mismatch is the only time the registry is touched, which is what makes
    /// this safe to call every tick.
    fn sync_system_proxy(&mut self, now: Instant) {
        self.sync_system_proxy_inner(now, false);
    }

    /// Same, but ignores the retry gate.
    ///
    /// Used by the paths that just changed the tunnel state: an engine that
    /// stopped must not leave the machine pointing at a dead local port for the
    /// remaining seconds of a backoff armoured by a previous failure.
    fn sync_system_proxy_now(&mut self) {
        self.sync_system_proxy_inner(Instant::now(), true);
    }

    fn sync_system_proxy_inner(&mut self, now: Instant, force: bool) {
        let wanted = self.wants_system_proxy() && self.model.state == VpnState::Connected;
        if self.persisted.proxy_restore.is_some() == wanted {
            return;
        }
        if !force && now < self.next_proxy_check {
            return;
        }
        self.next_proxy_check = now + PROXY_CHECK_INTERVAL;

        if wanted {
            match vpn_winsys::proxy::enable_for_active_user(self.persisted.settings.local_port) {
                Ok(restore) => {
                    self.persisted.proxy_restore = Some(restore);
                    if let Err(e) = self.save() {
                        tracing::warn!(error = %e, "không lưu được trạng thái proxy");
                    }
                }
                Err(e) => {
                    // No logged-on user is routine when the service starts at
                    // boot; the next attempt is a few seconds away.
                    tracing::debug!(error = %e, "chưa đặt được proxy hệ thống");
                }
            }
            return;
        }

        let Some(marker) = self.persisted.proxy_restore.clone() else {
            return;
        };
        // Only touch the hive when it still points at us. A user who set their
        // own proxy while the tunnel was up keeps it; their change wins over
        // our snapshot.
        match vpn_winsys::proxy::read_for_active_user() {
            Ok(current) if !current.ours_to_restore(marker.port) => {
                tracing::info!("proxy hệ thống đã bị người dùng đổi, không khôi phục");
                self.persisted.proxy_restore = None;
                let _ = self.save();
            }
            Ok(_) => match vpn_winsys::proxy::restore_for_active_user(&marker) {
                Ok(()) => {
                    self.persisted.proxy_restore = None;
                    let _ = self.save();
                }
                Err(e) => tracing::debug!(error = %e, "chưa khôi phục được proxy hệ thống"),
            },
            Err(e) => tracing::debug!(error = %e, "chưa đọc được proxy hệ thống"),
        }
    }

    // ---- health -----------------------------------------------------------

    /// Probe both outbounds once, returning `true` when the proxy one answered.
    async fn probe_once(&mut self) -> bool {
        let Some(clash) = self.clash.clone() else {
            return false;
        };

        let mut proxy = None;
        let mut voip = None;
        for url in PROBE_URLS {
            if let Some(ms) = clash.delay(Outbound::Proxy, url).await {
                proxy = Some(ms);
                break;
            }
        }
        for url in PROBE_URLS {
            if let Some(ms) = clash.delay(Outbound::Voip, url).await {
                voip = Some(ms);
                break;
            }
        }

        // Only preserve a dead `proxy-out` when `voip-out` actually has live
        // traffic on it. Treating `voip.is_some()` as "in use" prevented the
        // manager from ever restarting a wedged `proxy-out` while idle.
        let voip_in_use = if proxy.is_none() && voip.is_some() {
            clash
                .connections()
                .await
                .map(|c| c.has_active_voip())
                .unwrap_or(false)
        } else {
            false
        };
        let restart = self
            .health
            .ingest(proxy, voip, voip_in_use, PROBE_THRESHOLD);

        self.model.apply(
            Transition::ProbeResult {
                ok: proxy.is_some(),
                latency_ms: proxy,
            },
            now_unix(),
        );

        if restart {
            tracing::warn!("đường ra proxy hỏng và không có cuộc gọi VoIP, khởi động lại engine");
            self.schedule_retry("mất kết nối tới máy chủ").await;
        } else if proxy.is_none() && voip_in_use && self.health.proxy_failures >= PROBE_THRESHOLD {
            tracing::warn!(
                failures = self.health.proxy_failures,
                "proxy-out hỏng nhưng đang có cuộc gọi trên voip-out, giữ nguyên engine"
            );
        }
        proxy.is_some()
    }

    async fn refresh_traffic(&mut self) {
        // The Clash API is authoritative for every profile, WireGuard included:
        // sing-box handles a `.conf` as an in-process `wireguard` endpoint, so
        // no `292vpn-client-*` tunnel service exists and `wg show` reports
        // nothing. Reading the counters from `wg` first made the dashboard sit
        // at 0 B/s on a perfectly working tunnel.
        if let Some(clash) = self.clash.clone() {
            if let Ok(conn) = clash.connections().await {
                self.model.apply(
                    Transition::Traffic {
                        rx: conn.download_total,
                        tx: conn.upload_total,
                    },
                    now_unix(),
                );
                return;
            }
        }

        // Fallback for the native WireGuard path (MSI tunnel service), where
        // `wg.exe` is the only source of counters.
        if let Some(Profile::WireGuard { node_id, .. }) = self.profile.clone() {
            let alias = vpn_singbox::wireguard::tunnel_name(&node_id);
            let (rx, tx) = vpn_singbox::wireguard::transfer(&alias).await;
            self.model.apply(Transition::Traffic { rx, tx }, now_unix());
        }
    }

    async fn schedule_retry(&mut self, reason: &str) {
        self.stop_engine().await;
        let attempt = self.model.retry_attempt.saturating_add(1);

        if !self.persisted.settings.auto_reconnect || backoff::exhausted(attempt) {
            self.model
                .apply(Transition::EngineFailed(reason.to_string()), now_unix());
            self.broadcast_snapshot();
            return;
        }

        let delay = backoff::delay_jittered(attempt, now_unix() ^ attempt as u64);
        self.retry_at = Some(Instant::now() + delay);
        self.model.apply(
            Transition::RetryScheduled {
                attempt,
                in_secs: delay.as_secs() as u32,
            },
            now_unix(),
        );
        self.model.last_error = Some(reason.to_string());
        self.broadcast_snapshot();
    }

    /// Reap the engine if it died without being asked to.
    ///
    /// The event channel never carried an exit notification — `Supervisor` was
    /// written for that but is not started by [`SingBoxConfig::spawn`] — so a
    /// killed sing-box went unnoticed until three health probes failed (~18 s),
    /// leaving `status` claiming "connected" and, in proxy mode, pointing the
    /// machine at a port nothing listened on. One `try_wait` per tick is cheap
    /// and closes that window to half a second.
    ///
    /// Returns the reason to hand to the retry policy.
    async fn check_engine_exit(&mut self) -> Option<String> {
        let running = self.running.as_mut()?;
        let exited = running.engine.has_exited();
        // The tunnel is the part that can die quietly. Its loop ends when the carrier has
        // nothing left to resume, while sing-box — which only knows that a SOCKS port
        // stopped answering — goes on running. Without this the status says "connected"
        // until three health probes fail, ~18 s of a dead internet.
        let tunnel_died = running.tunnel.as_ref().is_some_and(|t| !t.is_up());
        // Why it died matters for what the user is told. A stalled tunnel - the
        // peer's record flow became unusable while every carrier still looked
        // healthy - is not the same as "the network dropped", and saying the wrong
        // one sends the user to check a connection that was never the problem.
        let tunnel_stop = running.tunnel.as_ref().and_then(|t| t.stop_reason());
        let code = exited.or(tunnel_died.then_some(None))?;
        let detail = running.engine.stderr_tail(4);
        let Running {
            engine,
            tunnel,
            generation,
        } = self.running.take().expect("vừa mượn ở trên");
        // Killing sing-box is `Drop`; waiting is what `terminate` does and there is no
        // child handle left to wait on once the tunnel teardown starts.
        drop(engine);
        discard_tunnel(tunnel).await;
        if !self.model.owns(generation) {
            // A stop from a replaced attempt; nothing to report.
            return None;
        }

        self.model
            .apply(Transition::EngineExited { code }, now_unix());
        stopped_reason(tunnel_died, tunnel_stop.as_ref(), code, &detail)
    }

    async fn on_engine_event(&mut self, event: EngineEvent) {
        match event {
            EngineEvent::Ready => {
                self.model.apply(Transition::EngineReady, now_unix());
            }
            EngineEvent::Exited { code, stderr_tail } => {
                // A deliberate stop already cleared `running`, and an event
                // from a superseded generation must not disturb the new one.
                let current = self
                    .running
                    .as_ref()
                    .map(|r| self.model.owns(r.generation))
                    .unwrap_or(false);
                if current {
                    let Running {
                        engine: _,
                        tunnel,
                        generation: _,
                    } = self.running.take().expect("vừa kiểm tra còn");
                    discard_tunnel(tunnel).await;
                    self.model
                        .apply(Transition::EngineExited { code }, now_unix());
                    tracing::warn!(?code, tail = %stderr_tail, "engine tự dừng");
                    if self.model.state != VpnState::Disconnecting
                        && self.persisted.settings.auto_reconnect
                    {
                        self.schedule_retry(&stderr_tail).await;
                    }
                } else {
                    tracing::debug!(?code, "bỏ qua sự kiện của engine cũ");
                }
            }
            EngineEvent::Failed { reason } => {
                self.model
                    .apply(Transition::EngineFailed(reason), now_unix());
            }
        }
        self.broadcast_snapshot();
    }

    /// React to the machine suspending or waking.
    ///
    /// v1 tore the tunnel down on both events and reconnected on resume, which
    /// turned every lid close into a full reconnect. Windows keeps the engine's
    /// sockets through `S3`; what actually breaks is the peer's NAT mapping and
    /// the WireGuard session, so the right probe is a single health check.
    async fn on_power(&mut self, event: vpn_winsys::power::PowerEvent) {
        match event {
            vpn_winsys::power::PowerEvent::Suspend => {
                // The network is about to freeze; tearing down now would drop
                // the kill switch too, on a machine that is losing its link
                // anyway. Keep the engine and mute the timers.
                self.suspended = true;
                tracing::info!("máy tính sắp ngủ, giữ nguyên engine");
            }
            vpn_winsys::power::PowerEvent::Resume => {
                self.suspended = false;
                tracing::info!(state = ?self.model.state, "máy tính thức dậy");
                if self.model.state != VpnState::Connected {
                    // A retry that was waiting out a backoff is due now: the
                    // delay it was counting can be hours in the past.
                    if self.retry_at.is_some() {
                        self.retry_at = Some(Instant::now());
                    }
                    return;
                }
                // Probe at once instead of waiting up to six seconds, and
                // reconnect on a single failure instead of three: after a wake
                // a dead tunnel is the normal case, not a transient blip.
                self.next_probe = Some(Instant::now() + PROBE_INTERVAL);
                if !self.probe_once().await && self.model.state == VpnState::Connected {
                    tracing::warn!("không có kết nối sau khi máy tính thức dậy");
                    self.schedule_retry("không có kết nối sau khi máy tính thức dậy")
                        .await;
                }
                // The proxy may have been restored by another power path while
                // the machine was away; make sure it matches the state again.
                self.sync_system_proxy_now();
            }
        }
    }

    async fn on_tick(&mut self) {
        let now = Instant::now();

        // Timers keep firing on a modern-standby machine while the network is
        // frozen. Every check below would read that as an outage.
        if self.suspended {
            return;
        }

        // Check whether the engine died on its own. `schedule_retry` owns every
        // consequence (system proxy, backoff, user message), so this path
        // behaves exactly like a health-triggered restart.
        if let Some(reason) = self.check_engine_exit().await {
            tracing::warn!(%reason, "engine tự dừng");
            self.schedule_retry(&reason).await;
            return;
        }

        self.sync_system_proxy(now);

        if let Some(at) = self.retry_at {
            if now >= at {
                self.retry_at = None;
                if let Err(e) = self.connect().await {
                    tracing::warn!(error = %e, "thử kết nối lại thất bại");
                    self.schedule_retry(&e.to_string()).await;
                }
                return;
            }
        }

        if let Some(at) = self.next_probe {
            if now >= at && self.model.state == VpnState::Connected {
                self.next_probe = Some(now + PROBE_INTERVAL);
                self.probe_once().await;
            }
        }

        if let Some(at) = self.next_traffic {
            if now >= at && self.model.state == VpnState::Connected {
                self.next_traffic = Some(now + TRAFFIC_INTERVAL);
                self.refresh_traffic().await;
            }
        }

        if let Some(at) = self.next_heartbeat {
            if now >= at {
                self.next_heartbeat = Some(now + HEARTBEAT_INTERVAL);
                if let Err(e) = self.heartbeat().await {
                    tracing::warn!(error = %e, "heartbeat thất bại");
                }
            }
        }

        if let Some(at) = self.next_nodes_refresh {
            if now >= at && self.persisted.is_activated() {
                self.next_nodes_refresh = Some(now + NODES_REFRESH_INTERVAL);
                if let Err(e) = self.fetch_nodes().await {
                    tracing::debug!(error = %e, "đồng bộ danh sách node định kỳ thất bại");
                }
            }
        }

        // Checked after the heartbeat so a heartbeat that just succeeded clears
        // the count in the same tick. Without this, an install that was
        // deactivated while offline keeps a working tunnel indefinitely: the
        // server has no way to reach it, so it has to expire itself.
        //
        // Guarded on `Blocked` because this runs twice a second: re-blocking
        // would stop the engine and emit a notice on every single tick. A
        // successful heartbeat does not clear `Blocked` on its own, but
        // `Connect` restarts the engine and returns to `Connected`, and by then
        // the grace clock has been reset — so recovery needs no extra state.
        if self.model.state != VpnState::Blocked && self.persisted.grace_expired(now_unix()) {
            tracing::warn!(
                last_ok = self.persisted.last_heartbeat_ok_unix,
                grace = self.persisted.grace_seconds,
                "quá thời gian ân hạn không liên lạc được máy chủ"
            );
            self.block(ErrorCode::GraceExpired).await;
        }

        // Adapter presence and WireGuard handshake age.
        if let Some(profile) = self.profile.clone() {
            match profile {
                Profile::WireGuard { node_id, .. } => {
                    // sing-box runs the `.conf` as an in-process endpoint, so no
                    // system adapter exists. Only the legacy MSI tunnel path has
                    // one, and only there is `wg show` meaningful.
                    let alias = vpn_singbox::wireguard::tunnel_name(&node_id);
                    let native_tunnel = vpn_winsys::netinfo::adapter_exists(&alias);
                    self.model.apply(
                        Transition::AdapterUp(native_tunnel || self.running.is_some()),
                        now_unix(),
                    );
                    if native_tunnel && self.model.state == VpnState::Connected {
                        // `wg.exe` is a process spawn. Sampling it every tick
                        // (twice a second) is pure churn: the staleness threshold
                        // is three minutes, so a 10 s sample misses nothing while
                        // costing 1/20 of the spawns. Armed on the first tick that
                        // sees a live tunnel, and left alone otherwise.
                        let due = self.next_wg_handshake.map(|at| now >= at).unwrap_or(true);
                        if due {
                            self.next_wg_handshake = Some(now + WG_HANDSHAKE_INTERVAL);
                            if let Some(age) = vpn_singbox::wireguard::handshake_age(&alias).await {
                                self.model
                                    .apply(Transition::HandshakeAge(Some(age)), now_unix());
                                if age > vpn_singbox::wireguard::HANDSHAKE_STALE_SECS {
                                    tracing::warn!(age, "WireGuard handshake quá cũ");
                                    self.schedule_retry("WireGuard không còn handshake").await;
                                }
                            }
                        }
                    } else {
                        // No native tunnel: stop the clock so a tunnel that
                        // appears later is sampled at once, not up to 10 s late.
                        self.next_wg_handshake = None;
                    }
                }
                Profile::Url { .. } => {
                    self.model
                        .apply(Transition::AdapterUp(self.running.is_some()), now_unix());
                }
            }
        }

        // WireGuard has no Clash API: `refresh_traffic` polls `wg show transfer`,
        // so it only needs the tick gate above.

        self.broadcast_snapshot_if_changed();
    }

    // ---- settings ---------------------------------------------------------

    async fn update_settings<F>(&mut self, f: F) -> Result<Reply, ErrorCode>
    where
        F: FnOnce(&mut Settings),
    {
        let mut settings = self.persisted.settings.clone();
        f(&mut settings);
        settings.sanitize();
        self.apply_settings(settings).await?;
        Ok(Reply::Unit)
    }

    async fn apply_settings(&mut self, settings: Settings) -> Result<(), ErrorCode> {
        let previous = self.persisted.settings.clone();
        let was_connected = self.model.state == VpnState::Connected;

        // Switching API host invalidates the token: never forward a bearer
        // token issued by one host to another.
        let api_changed = previous.api_base_url != settings.api_base_url;
        if api_changed {
            self.persisted.clear_credentials();
            self.nodes.clear();
            self.profile = None;
            self.base.license = self.persisted.license.clone();
            self.api = ApiClient::new(
                settings.api_base_url.clone(),
                format!("292VPN-Rust/{}", crate::SERVICE_VERSION),
            );
            self.api.set_token(None);
        }

        let route_changed = previous.mode != settings.mode
            || previous.apps != settings.apps
            || previous.tun != settings.tun
            || previous.local_port != settings.local_port;

        // Kill switch has been removed: never persist it as enabled even if an
        // older client sends those fields.
        let mut settings = settings;
        settings.killswitch_always = false;
        settings.killswitch_persistent = false;

        self.persisted.settings = settings;
        self.base.settings = self.persisted.settings.clone();
        self.save()?;

        // Autostart is a scheduled task side effect, not just a stored flag. Do it
        // after the state is saved so a failure to update Windows logon autostart
        // cannot leave the daemon believing a value the user never sees.
        if previous.auto_start != self.persisted.settings.auto_start {
            let enabled = self.persisted.settings.auto_start;
            #[cfg(windows)]
            let result = vpn_winsys::autostart::set_enabled(enabled, &vpn_winsys::paths::ui_exe());
            #[cfg(not(windows))]
            let result: Result<(), ErrorCode> = Ok(());

            if let Err(e) = result {
                // Roll the flag back to what is actually configured on the
                // machine, so the checkbox does not claim a state it is not in.
                self.persisted.settings.auto_start = previous.auto_start;
                self.base.settings = self.persisted.settings.clone();
                let _ = self.save();
                self.broadcast_snapshot();
                return Err(e);
            }
        }

        if was_connected && api_changed {
            self.disconnect().await;
        } else if was_connected && route_changed {
            self.disconnect().await;
            if let Err(e) = self.connect().await {
                tracing::warn!(error = %e, "áp dụng cài đặt mới thất bại");
                return Err(e);
            }
        }
        Ok(())
    }

    // ---- migration --------------------------------------------------------

    async fn migrate_v1(&mut self, legacy: vpn_proto::LegacyConfig) -> Result<(), ErrorCode> {
        let Some(installation_id) = legacy.managed_device_id.clone() else {
            return Err(ErrorCode::BadRequest(
                "config.json cũ thiếu managed_device_id".into(),
            ));
        };
        if installation_id.trim().is_empty() {
            return Err(ErrorCode::BadRequest("managed_device_id rỗng".into()));
        }

        // Keep the exact device id the server already approved.
        self.persisted.device.installation_id = installation_id.clone();
        self.persisted.device.device_uid = device::hash_installation_id(&installation_id);
        if self.persisted.device.device_name.is_empty() {
            self.persisted.device.device_name = device::hostname();
        }
        self.persisted.token = legacy
            .managed_access_token
            .clone()
            .filter(|t| !t.is_empty());
        let mut settings = self.persisted.settings.clone();
        if let Some(port) = legacy.local_port {
            settings.local_port = port;
        }
        if let Some(auto) = legacy.auto_reconnect {
            settings.auto_reconnect = auto;
        }
        if let Some(mode) = legacy
            .proxy_mode
            .as_deref()
            .and_then(vpn_proto::RouteMode::from_v1_str)
        {
            settings.mode = mode;
        }
        // v1's `start_on_boot` was a scheduled task. Carry the intent over; the
        // Run key is written below, after the state is saved, so a failure there
        // cannot abort the rest of the import.
        if let Some(start) = legacy.start_on_boot {
            settings.auto_start = start;
        }
        for raw in &legacy.allowed_processes {
            if let Some(entry) = vpn_proto::AppEntry::from_raw(raw) {
                settings.apps.push(entry);
            }
        }
        settings.sanitize();

        // v1 saved the active proxy separately from the list; carry the list
        // over as custom profiles so the user keeps their servers.
        let mut profiles = Vec::new();
        for proxy in &legacy.saved_proxies {
            if proxy.is_wireguard() {
                // WireGuard entries reference a `.conf` the v1 service wrote;
                // there is no share link to import, and the node list from the
                // API replaces them anyway.
                continue;
            }
            let link = proxy.share_link().trim();
            if link.is_empty() {
                continue;
            }
            if vpn_core::share_link::parse_share_link(link).is_err() {
                tracing::warn!(id = %proxy.id, "bỏ qua proxy cũ không phân tích được");
                continue;
            }
            profiles.push(Profile::Url {
                id: format!("v1:{}", proxy.id),
                name: proxy.name.clone().unwrap_or_else(|| proxy.id.clone()),
                url: link.to_string(),
            });
        }
        // v1 recorded the selection as either a saved profile id or, for a
        // server from the API, `managed-<node id>`. Matching only the custom
        // profiles dropped the choice for every managed node, so the user
        // upgraded and lost the server they were using.
        let selection = resolve_v1_selection(legacy.active_proxy_id.as_deref(), &profiles);
        if let Some(node_id) = selection.node_id {
            self.persisted.selected_node = Some(node_id);
        }
        settings.active_profile_id = selection.profile_id;
        settings.custom_profiles = profiles;

        self.persisted.settings = settings;
        self.base.settings = self.persisted.settings.clone();
        self.api.set_token(self.persisted.token.clone());
        // A token imported from v1 has no heartbeat history here, and its
        // `activated_at` may be years old. Starting the grace clock now means
        // the first tick after the import cannot expire a live account that
        // simply has not been heartbeated yet; the server still gets its say on
        // that heartbeat.
        if self.persisted.is_activated() {
            self.persisted
                .observe_heartbeat_ok(now_unix(), Some(self.persisted.grace_seconds));
        }
        self.save()?;
        tracing::info!("đã nhập cấu hình từ bản 1.x");

        // Autostart lives outside `state.json`, so it is applied here rather
        // than by `apply_settings`. A failure only costs the toggle: the import
        // itself already succeeded and must not be rolled back for it.
        #[cfg(windows)]
        if self.persisted.settings.auto_start {
            if let Err(e) = vpn_winsys::autostart::set_enabled(true, &vpn_winsys::paths::ui_exe()) {
                tracing::warn!(error = %e, "không chuyển được autostart 1.x sang khoá Run");
                self.persisted.settings.auto_start = false;
                self.base.settings = self.persisted.settings.clone();
                let _ = self.save();
            }
        }

        // A v1 install can have a licence key but no token: 1.x only wrote the
        // token after a successful activation, and some users cleared it while
        // keeping the key. Without this, the migration imports the device but
        // drops the user on the activation screen even though their key is
        // already decrypted and in hand. Activation runs *after* the state is
        // saved, so a rejected key leaves a usable, unactivated install instead
        // of aborting the whole import. It also fetches the node list, so a
        // migrated user lands on a populated dashboard.
        let key = legacy
            .vpn_license_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty() && !dpapi_still_protected(k));
        match (self.persisted.token.is_none(), key) {
            (true, Some(key)) => {
                if let Err(e) = self.activate(key).await {
                    tracing::warn!(error = %e, "kích hoạt lại bằng license key 1.x thất bại");
                }
            }
            _ => self.arm_heartbeat(),
        }
        Ok(())
    }

    // ---- update -----------------------------------------------------------

    /// Kick off a manifest check + download on a detached task.
    ///
    /// The result comes back as [`Message::UpdateFinished`]. Progress is
    /// intentionally *not* streamed: the download is one blocking `reqwest`
    /// call, and pumping a UI bar from it would mean an atomic per chunk for
    /// no user benefit — the status flips to `ready_to_install` once.
    fn start_update_check(&mut self) {
        if self.update_in_flight {
            tracing::info!("đã có một lần kiểm tra cập nhật đang chạy");
            return;
        }
        self.update_in_flight = true;

        let mut status = self.base.update.clone();
        status.current_version = crate::SERVICE_VERSION.to_string();
        status.error = None;
        status.downloading = true;
        self.base.update = status.clone();
        let snapshot = Box::new(self.make_snapshot());
        self.hub.broadcast(Event::Snapshot(snapshot));

        let tracker = self.update.clone();
        let tx = self.tx.clone();
        let sources = vpn_winsys::paths::update_sources_file();
        let cache = vpn_winsys::paths::cache_dir();

        tokio::spawn(async move {
            let _ = std::fs::create_dir_all(&cache);
            let mut result = tracker.check(&sources, &cache, &mut |_| {}).await;
            result.current_version = crate::SERVICE_VERSION.to_string();
            result.downloading = false;
            let _ = tx.send(Message::UpdateFinished(Box::new(result)));
        });
    }

    fn finish_update_check(&mut self, status: vpn_proto::UpdateStatus) {
        self.update_in_flight = false;
        self.base.update = status.clone();
        self.hub.broadcast(Event::Update(status));
        let snapshot = Box::new(self.make_snapshot());
        self.hub.broadcast(Event::Snapshot(snapshot));
    }

    // ---- diagnostics ------------------------------------------------------

    /// Bundle what support needs into a fresh folder the *user* can open.
    ///
    /// The export used to land under `%ProgramData%\292VPN\diagnostics`, whose
    /// DACL is SYSTEM + Administrators. The UI runs elevated and could read it,
    /// but Explorer could not, and nothing revealed the folder — so the button
    /// looked dead. Now the bundle is written into the interactive user's
    /// `%LOCALAPPDATA%\292VPN\diagnostics`, and `%ProgramData%` is only the
    /// fallback for the (rare) window before anyone logs on.
    fn export_diagnostics(&mut self) -> Result<std::path::PathBuf, ErrorCode> {
        let dir = diagnostics_export_dir();
        std::fs::create_dir_all(&dir)
            .map_err(|e| ErrorCode::Internal(format!("tạo thư mục diagnostics: {e}")))?;
        prune_diagnostics(&dir, DIAGNOSTICS_KEEP);

        let stamp = now_unix();
        let out = dir.join(format!("292vpn-{stamp}"));
        std::fs::create_dir_all(&out)
            .map_err(|e| ErrorCode::Internal(format!("tạo thư mục chẩn đoán: {e}")))?;

        let snapshot = self.make_snapshot();
        let json = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| ErrorCode::Internal(format!("mã hoá snapshot: {e}")))?;
        std::fs::write(out.join("snapshot.json"), json)
            .map_err(|e| ErrorCode::Internal(format!("ghi snapshot: {e}")))?;

        // Logs are copied, not moved: the running service keeps writing.
        let logs = vpn_winsys::paths::log_dir();
        if let Ok(entries) = std::fs::read_dir(&logs) {
            let dest = out.join("logs");
            let _ = std::fs::create_dir_all(&dest);
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let _ = std::fs::copy(&path, dest.join(entry.file_name()));
                }
            }
        }

        // The engine's own stderr is the only place sing-box explains a refused
        // dial or a broken handshake, and it lives in memory, not on disk.
        if let Some(running) = self.running.as_ref() {
            let tail = running.engine.stderr_tail(ENGINE_STDERR_LINES);
            if !tail.is_empty() {
                let _ = std::fs::write(out.join("sing-box-stderr.log"), tail);
            }
        }

        let _ = std::fs::write(
            out.join("README.txt"),
            format!(
                "Gói chẩn đoán 292VPN\nphiên bản: {}\nthời điểm: {}\n\n\
                 snapshot.json: trạng thái đầy đủ\n\
                 logs/: log của service\n\
                 sing-box-stderr.log: log engine gần nhất (nếu đang kết nối)\n",
                crate::SERVICE_VERSION,
                stamp
            ),
        );
        Ok(out)
    }

    // ---- snapshot ---------------------------------------------------------

    fn make_snapshot(&mut self) -> Snapshot {
        let active_node = self
            .persisted
            .selected_node
            .as_ref()
            .and_then(|id| self.nodes.iter().find(|n| &n.id == id).cloned());

        self.base.nodes = self.nodes.clone();
        self.base.active_node = active_node;
        self.base.active_profile_name = self.profile.as_ref().map(|p| p.name().to_string());
        self.base.protocol_label = self
            .profile
            .as_ref()
            .map(|p| p.protocol().label().to_string());
        self.base.settings = self.persisted.settings.clone();
        self.base.license = self.persisted.license.clone();
        self.base.activated = self.persisted.is_activated();
        self.model.project(self.base.clone())
    }

    fn broadcast_snapshot(&mut self) {
        self.broadcast_snapshot_delta(false);
    }

    /// Push the snapshot, but only when it differs from the last one sent.
    ///
    /// `on_tick` runs twice a second, and v1-era code pushed unconditionally,
    /// which wakes every client 2× per second forever even when nothing changed
    /// — 7 200 needless frames per hour per window, each a `WriteFile` to a web
    /// view that then re-renders. The snapshot is compared as JSON because it is
    /// cheap (a few hundred bytes), already the wire form, and needs no `PartialEq`
    /// on every field.
    fn broadcast_snapshot_if_changed(&mut self) {
        self.broadcast_snapshot_delta(true);
    }

    fn broadcast_snapshot_delta(&mut self, only_if_changed: bool) {
        if self.hub.clients.is_empty() {
            return;
        }
        let snapshot = self.make_snapshot();

        if only_if_changed {
            let encoded = serde_json::to_vec(&snapshot).unwrap_or_default();
            if self.last_broadcast.as_deref() == Some(encoded.as_slice()) {
                // Still sample stats: the traffic deltas change even when the
                // snapshot body does not.
                self.broadcast_stats_if_wanted();
                return;
            }
            self.last_broadcast = Some(encoded);
        } else {
            self.last_broadcast = serde_json::to_vec(&snapshot).ok();
        }

        self.hub.broadcast(Event::Snapshot(Box::new(snapshot)));
        self.broadcast_stats_if_wanted();
    }

    fn broadcast_stats_if_wanted(&mut self) {
        if !self.hub.stats_wanted() {
            return;
        }
        // The scheduler ticks twice a second, but the protocol promises at most
        // one stats frame per second. Without this guard the UI re-renders the
        // whole dashboard 2 Hz for a counter that only moves at 1 Hz.
        let now = Instant::now();
        if let Some(at) = self.stats_due {
            if now < at {
                return;
            }
        }
        self.stats_due = Some(now + Duration::from_secs(1));
        let stats = vpn_proto::event::Stats {
            rx_bytes: self.model.rx_bytes,
            tx_bytes: self.model.tx_bytes,
            rx_rate: self.model.rx_rate,
            tx_rate: self.model.tx_rate,
            latency_ms: self.model.latency_ms,
        };
        self.hub.broadcast(Event::Stats(stats));
    }

    fn save(&self) -> Result<(), ErrorCode> {
        self.store
            .save(&self.persisted)
            .map_err(|e| ErrorCode::Internal(format!("không ghi được state.json: {e}")))
    }
}

/// Turn a pasted link into the profile it should become, or say why it cannot.
///
/// A free function so the naming and parser rules are testable: everything here is a
/// string decision, and it used to live inside a `Manager` method that no unit test
/// could reach without a store, a device identity and an API client. That is exactly how
/// the second defect below survived — two link families, two parsers, and this code ran
/// every import through the *share-link* one, which refuses `mirage://` on purpose (a
/// MIRAGE-X node has no sing-box outbound to build). The profile that gets stored is the
/// raw link, and the daemon dials it directly, so the product's own link format was
/// unimportable: paste a node link, get an error.
fn profile_for_import(url: &str, existing: usize) -> Result<Profile, String> {
    let protocol = vpn_proto::Protocol::from_scheme(url);
    let label = if protocol == vpn_proto::Protocol::MirageX {
        let link = vpn_core::mirage::parse_mirage_link(url).map_err(|e| e.to_string())?;
        // Refuse a pin-less link at import rather than at connect. The dial gate
        // (`TunnelConfig::open`) will not shake hands without a pin — that is the point,
        // see `docs/mirage-x.md` — so this link could never start a tunnel. Saving it
        // anyway turns one missing query parameter into a node that retries forever with
        // a tunnel-layer error nobody reads.
        if link.pinned_cert.is_none() {
            return Err(format!(
                "liên kết MIRAGE-X thiếu cert=<base64 DER>: node {} không pin chứng chỉ thì \
                 không bật được đường hầm, hãy xin lại liên kết có cert=",
                link.endpoint()
            ));
        }
        // `parse_mirage_link` already settled which label the link carries (`?name=` over
        // `#fragment`, percent-decoded), so this does not re-read the URL: what a link
        // means belongs to the parser, and a second reader here would drift from it.
        // `?name=` itself is taken verbatim, so an empty one is still filtered here.
        link.name.filter(|n| !n.trim().is_empty())
    } else {
        let (_outbound, fragment) =
            vpn_core::share_link::parse_share_link(url).map_err(|e| e.to_string())?;
        fragment
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty())
    };
    // No label at all falls back to "VS 3" (protocol + count), which hides which server
    // the user actually imported, and the number changes as profiles come and go — but it
    // is still better than an empty row in the list, and a link that carries no name is a
    // publisher's omission the UI cannot invent its way out of.
    let name = label.unwrap_or_else(|| format!("{} {}", protocol.label(), existing + 1));
    Ok(Profile::Url {
        id: format!("custom:{}", short_hash(url)),
        name,
        url: url.to_string(),
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Generate a 256-bit cryptographically random secret for the local Clash API.
fn generate_clash_secret() -> String {
    let mut bytes = [0u8; 32];
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            return hex::encode(bytes);
        }
    }
    // Non-Windows or BCrypt fallback: mix high-resolution time + PID + stack address.
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update((&bytes as *const _ as usize).to_le_bytes());
    hex::encode(hasher.finalize())
}

fn short_hash(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(&hasher.finalize()[..6])
}

/// Result of mapping a v1 `active_proxy_id` onto v2 state.
#[derive(Debug, Default, PartialEq, Eq)]
struct V1Selection {
    /// Set for a node that comes from the API (`managed-<id>` in v1).
    node_id: Option<String>,
    /// Set for a custom share-link profile.
    profile_id: Option<String>,
}

/// Map v1's `active_proxy_id` to a node id or a custom profile id.
///
/// v1 used `managed-<node id>` for servers the API supplied and the raw proxy
/// id for a user-imported link. Treating both as custom profiles lost the
/// selection for every managed node, which is the common case.
fn resolve_v1_selection(active: Option<&str>, profiles: &[Profile]) -> V1Selection {
    let Some(active) = active.map(str::trim).filter(|a| !a.is_empty()) else {
        return V1Selection::default();
    };
    if let Some(node_id) = active.strip_prefix("managed-") {
        if !node_id.is_empty() {
            return V1Selection {
                node_id: Some(node_id.to_string()),
                profile_id: None,
            };
        }
    }
    let matched = profiles
        .iter()
        .find(|p| p.id() == active || p.id() == format!("v1:{active}"))
        .map(|p| p.id().to_string());
    V1Selection {
        node_id: None,
        profile_id: matched,
    }
}

/// `true` when the value is still a `dpapi:` blob.
///
/// The UI is supposed to unprotect a v1 licence key in the *user* scope before
/// sending it, because the LocalSystem daemon cannot. If it arrives still
/// wrapped, activating with it would send ciphertext to the server and burn an
/// attempt for nothing, so the daemon skips it and leaves the user on the
/// activation screen — where the key can be typed in.
fn dpapi_still_protected(value: &str) -> bool {
    value.trim_start().starts_with("dpapi:")
}

/// Snapshot of running processes, guarded per platform.
fn running_processes() -> Vec<RunningProcess> {
    #[cfg(windows)]
    {
        vpn_winsys::netinfo::running_processes()
            .into_iter()
            .map(|p| RunningProcess {
                name: p.name,
                path: p.path,
            })
            .collect()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

// ---- MIRAGE-X tunnel ------------------------------------------------------

/// The parsed `mirage://` address of a profile, `None` for anything sing-box dials itself.
///
/// Parsing happens here rather than inside [`singbox::build`] because the daemon has to
/// *dial* what it parsed. A link that fails to parse must be an error the user sees before
/// a sing-box process exists, not a config-build failure after one, and the same bytes are
/// needed twice: once as a socket address, once as the host to exclude from the TUN route.
fn mirage_link(profile: &Profile) -> Result<Option<MirageLink>, ErrorCode> {
    let Profile::Url { url, .. } = profile else {
        return Ok(None);
    };
    if !mirage::is_mirage(url) {
        return Ok(None);
    }
    mirage::parse_mirage_link(url)
        .map(Some)
        .map_err(|e| ErrorCode::EngineStartFailed(format!("link MIRAGE-X lỗi: {e}")))
}

/// A host address as the TUN's exclusion route wants it: one host, one CIDR.
fn host_cidr(addr: std::net::SocketAddr) -> String {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => format!("{v4}/32"),
        std::net::IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

/// Images that must reach the network without crossing the TUN, because they *are* the tunnel.
///
/// The daemon owns the carrier and the loopback SOCKS5 listener, so it is the process that
/// dials the node — on connect, and again on every failover. A routing exclusion by address
/// cannot cover the second kind: `Tunnel::open_standby` re-resolves the node name, and a
/// fresh answer has no entry in the list built from the connect-time snapshot. Matching the
/// image instead is stable for the whole session and needs no DNS.
///
/// Path, not name: `292vpn-svc.exe` somewhere else on disk is not the tunnel, and a rule
/// keyed on `process_name` would grant it a route out.
fn tunnel_process_paths() -> Vec<String> {
    let exe = std::env::current_exe().unwrap_or_else(|_| vpn_winsys::paths::service_exe());
    vec![exe.to_string_lossy().to_string()]
}

/// The dial plan for a `mirage://` node, in the shape the library wants.
///
/// `carriers()` has already expanded `Auto` into a QUIC pass and a TCP pass with their
/// own ports, so the daemon's only job here is to translate the carrier names; resolving,
/// ordering and retrying belongs to `mirage-client`. Keeping it in the daemon was how a
/// second, slightly different connection policy came to exist next to the first one.
/// Translate a parsed `mirage://` link into the client's dial plan.
///
/// Delegates rather than repeating the translation: `mirage-client` owns it now (see
/// [`TunnelConfig::from_link`]), and a second copy here is how the daemon and the bench tool
/// end up dialling different plans from the same link — the failure being a node whose TCP
/// fallback is on its own port, which one of them reaches and the other does not.
fn mirage_dial(link: &MirageLink) -> TunnelConfig {
    TunnelConfig::from_link(link)
}

/// Start the tunnel for `link` and describe it the way the config builder needs it.
///
/// The node's whole resolved address set goes into `exclude_addresses`, not just the one
/// that answered: a name with two A records that re-resolves mid-session must not have
/// its second address routed through the tunnel that is trying to reach it.
async fn start_tunnel(link: &MirageLink) -> Result<(MirageTunnel, MirageEndpoint), ErrorCode> {
    // `start_supervised` rather than `start`: the supervisor is the fourth piece of M4 — the one
    // that turns "the carrier died" into "the session moved" instead of "the user's download is
    // gone". It is started here, next to the tunnel, because both have exactly one lifetime, and
    // its handle is kept so the stop path can abort it before taking the tunnel back by value.
    let (tunnel, supervisor) = Tunnel::start_supervised(mirage_dial(link))
        .await
        .map_err(|e| ErrorCode::EngineStartFailed(format!("{e:#}")))?;
    let tunnel = MirageTunnel::new(tunnel, supervisor);
    tracing::info!(
        socks = tunnel.socks_port(),
        session = %format_args!("{:x}", tunnel.session_id()),
        excluded = tunnel.addresses().len(),
        pinned = link.pinned_cert.is_some(),
        failover = tunnel.supervisor.is_some(),
        "đường hầm MIRAGE-X đã mở"
    );
    let endpoint = MirageEndpoint {
        socks_port: tunnel.socks_port(),
        server: link.host.clone(),
        exclude_addresses: tunnel.addresses().iter().copied().map(host_cidr).collect(),
        // The daemon is the process that dials the node, so the TUN has to leave it alone.
        // Both halves are needed: the CIDR list above covers the addresses resolved at
        // connect time, and this covers every address a *later* dial resolves — which is
        // the failover path. A standby that re-resolves the node name to a record that was
        // not in the list would otherwise be handed to the TUN and swallowed by the tunnel
        // it is trying to replace.
        process_paths: tunnel_process_paths(),
    };
    Ok((tunnel, endpoint))
}

/// Stop a tunnel that has no engine behind it any more.
///
/// `Drop` is a safety net, not the teardown: it aborts both tasks, which closes the carrier
/// and frees the SOCKS5 port, but it cannot let the loop flush a last `Ack` or notice the
/// stop request. Every path that abandons a tunnel on purpose calls this instead, so the
/// loop gets its 500 ms. Without that explicit step the next connect binds a different
/// port and a machine that reconnects once a minute accumulates sockets until it runs out.
async fn discard_tunnel(tunnel: Option<MirageTunnel>) {
    if let Some(tunnel) = tunnel {
        tunnel.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_client::{Destination, Dial};

    #[test]
    fn an_engine_exit_prefers_the_fatal_line_over_the_last_probe() {
        // Everything sing-box prints goes to stderr, so the physical last line
        // is a routine INFO probe result. Reporting that as the failure reason
        // hides the real cause from the user.
        let tail = "+0700 2026-12-04 07:41:59 INFO health check ok\n\
                    +0700 2026-12-04 07:42:00 FATAL start service: bind: address already in use\n\
                    +0700 2026-12-04 07:42:00 INFO sing-box stopped\n";
        let reason = exit_reason(Some(1), tail);
        assert!(reason.starts_with("FATAL start service"), "{reason}");
        assert!(!reason.contains("INFO"), "{reason}");
    }

    #[test]
    fn a_killed_engine_still_explains_itself() {
        // Killed from the outside: no error line exists, so the generic
        // description with the exit code is the honest answer.
        let reason = exit_reason(Some(3), "+0700 INFO dns: lookup succeed for example.com\n");
        assert!(reason.contains("sing-box"), "{reason}");
        assert!(reason.contains('3'), "{reason}");
    }

    #[test]
    fn a_stalled_tunnel_is_not_reported_as_a_lost_connection() {
        // The tunnel's loop can end with every carrier still answering: a record
        // whose payload never parses is retransmitted byte-identical forever. The
        // user must not be sent to check the network for that, and the retry policy
        // should not treat it as a transient disconnect.
        let stalled = StopReason::Stalled { at: 41 };
        let reason = stopped_reason(true, Some(&stalled), None, "").expect("phải có lý do");
        assert!(reason.contains("record 41"), "{reason}");
        assert!(
            !reason.contains("mất kết nối"),
            "kẹt record không phải mất mạng: {reason}"
        );

        // A plain closed carrier keeps its own wording.
        let closed = StopReason::CarrierClosed;
        let plain = stopped_reason(true, Some(&closed), None, "").expect("phải có lý do");
        assert!(plain.contains("mất kết nối"), "{plain}");

        // A sing-box exit still prefers its log over either tunnel sentence, even
        // when the tunnel is what the user noticed first.
        let exited = stopped_reason(
            true,
            Some(&closed),
            Some(1),
            "+0700 FATAL start service: bind: address already in use\n",
        )
        .expect("phải có lý do");
        assert!(exited.starts_with("FATAL start service"), "{exited}");
    }

    #[test]
    fn a_silent_tunnel_blames_the_path_not_the_machine() {
        // The failure this sentence exists for: a NAT deleted the mapping, both
        // sockets are still open, every write succeeds, and nothing arrives. If this
        // falls through to the generic branch the user reads "mất kết nối" and waits
        // for a network event that already happened two minutes ago.
        let silent = StopReason::Silent { for_secs: 104 };
        let reason = stopped_reason(true, Some(&silent), None, "").expect("phải có lý do");
        assert!(reason.contains("104"), "{reason}");
        assert!(
            reason.contains("không nhận được gì"),
            "phải nói là bên kia im lặng, không phải mình đứt: {reason}"
        );

        // And it is still the loop's own verdict when sing-box died too: the child
        // exiting after a black-holed path is a consequence, not the cause.
        let both = stopped_reason(
            true,
            Some(&silent),
            Some(1),
            "+0700 FATAL connection timeout\n",
        )
        .expect("phải có lý do");
        assert!(both.contains("104"), "{both}");
    }

    #[test]
    fn a_tunnel_the_user_stopped_is_not_a_failure_to_retry() {
        // The daemon tears a tunnel down on every reconnect and on Stop, and the loop
        // now says so explicitly instead of reporting `CarrierClosed`. Treating that
        // as a failure would show an error to a user who just pressed Stop, and would
        // make the retry policy redial a VPN the user asked to disconnect.
        let stopped = StopReason::Shutdown;
        assert_eq!(
            stopped_reason(true, Some(&stopped), None, ""),
            None,
            "dừng theo yêu cầu không có gì để báo là lỗi"
        );
        // Even if sing-box also went away, the deliberate stop wins: that is exactly
        // what killing the child process on Stop looks like.
        assert_eq!(
            stopped_reason(true, Some(&stopped), Some(1), "+0700 FATAL killed\n"),
            None,
            "dừng theo yêu cầu vẫn không phải lỗi khi sing-box chết theo"
        );
    }

    #[test]
    fn proxy_is_needed_only_for_all_traffic_without_tun() {
        let mut settings = Settings::default();
        assert!(settings.tun, "TUN is the default");
        assert!(!needs_system_proxy(&settings));

        settings.tun = false;
        settings.mode = RouteMode::All;
        assert!(needs_system_proxy(&settings));

        // A split tunnel plus a machine-wide proxy would route exactly the apps
        // the user excluded, so the two settings are mutually exclusive.
        settings.mode = RouteMode::SelectedOnly;
        assert!(!needs_system_proxy(&settings));
        settings.mode = RouteMode::BypassSelected;
        assert!(!needs_system_proxy(&settings));

        settings.mode = RouteMode::All;
        settings.tun = true;
        assert!(!needs_system_proxy(&settings));
    }

    #[test]
    fn a_still_protected_licence_key_is_recognised() {
        // Sending ciphertext to the server would fail activation and burn an
        // attempt; the daemon must spot the wrapper and skip it.
        assert!(dpapi_still_protected("dpapi:AQAAANCMnd8BFdERjHoAwE"));
        assert!(dpapi_still_protected("  dpapi:xyz"));
        assert!(!dpapi_still_protected("ABCD-EFGH-IJKL-MNOP"));
        assert!(!dpapi_still_protected(""));
    }

    #[test]
    fn every_server_command_the_production_server_queues_is_understood() {
        // `queueCommand` in account-server/src/app.js is only ever called with
        // these two, and both used to fall through to "bỏ qua lệnh server
        // không rõ" — a locked account stayed online until the token expired.
        assert_eq!(CommandAction::of("lock"), CommandAction::Lock);
        assert_eq!(
            CommandAction::of("force_logout"),
            CommandAction::ForceLogout
        );
    }

    #[test]
    fn an_unknown_server_command_stays_unknown_rather_than_guessing() {
        // A future server action must not be mistaken for a disconnect.
        assert_eq!(
            CommandAction::of("reboot_everything"),
            CommandAction::Unknown
        );
        assert_eq!(CommandAction::of(""), CommandAction::Unknown);
        assert_ne!(CommandAction::of("LOCK"), CommandAction::Lock);
    }

    #[test]
    fn the_old_v1_command_names_still_work() {
        // 1.5.9-era servers used these; dropping them would leave a queued
        // command unacked on those deployments.
        assert_eq!(CommandAction::of("disconnect"), CommandAction::Disconnect);
        assert_eq!(CommandAction::of("logout"), CommandAction::Logout);
        assert_eq!(
            CommandAction::of("refresh_nodes"),
            CommandAction::RefreshNodes
        );
        assert_eq!(CommandAction::of("reconnect"), CommandAction::Reconnect);
    }

    /// The exact shape `POST /api/vpn/heartbeat` returns for a locked account.
    /// Copied from `heartbeat()` in account-server/src/app.js: `blocked` is
    /// true because a command is pending, and the account status is still
    /// `active`.
    fn locked_heartbeat_json() -> String {
        r#"{
            "leaseSeconds": 300,
            "graceSeconds": 86400,
            "generation": 4,
            "command": { "id": 71, "type": "lock", "generation": 4 },
            "blocked": true,
            "account": { "product": "292vpn", "plan": "Pro 30", "status": "active", "enabled": 1 },
            "device": { "status": "active", "pendingUntil": null }
        }"#
        .to_string()
    }

    fn heartbeat_response(json: &str) -> vpn_api::HeartbeatResponse {
        serde_json::from_str(json).expect("payload thật của máy chủ phải đọc được")
    }

    #[test]
    fn a_pending_command_outranks_the_blocked_flag() {
        // The regression: `blocked` was handled first, so the daemon stopped the
        // engine, returned before reading the command, and never acked it. The
        // server then re-delivered `lock` on every heartbeat forever.
        let resp = heartbeat_response(&locked_heartbeat_json());
        assert!(resp.blocked, "server sets blocked for a queued command");
        match HeartbeatDecision::of(&resp, 4) {
            HeartbeatDecision::Command { id, action, .. } => {
                assert_eq!(id, 71);
                assert_eq!(action, CommandAction::Lock);
            }
            other => panic!("lệnh đang chờ phải được thực thi, nhận {other:?}"),
        }
    }

    #[test]
    fn blocked_without_a_command_is_a_real_account_block() {
        let json = r#"{"blocked": true, "command": null, "generation": 4}"#;
        let resp = heartbeat_response(json);
        assert_eq!(
            HeartbeatDecision::of(&resp, 4),
            HeartbeatDecision::AccountBlocked
        );
    }

    #[test]
    fn a_command_from_an_older_generation_is_ignored() {
        // Admin pressed unlock: the account generation moved on, but the old
        // `lock` row is still in the table. Acting on it would re-lock a user
        // the server just released.
        let resp = heartbeat_response(&locked_heartbeat_json());
        match HeartbeatDecision::of(&resp, 5) {
            HeartbeatDecision::StaleCommand { kind, generation } => {
                assert_eq!(kind.to_string(), "lock");
                assert_eq!(generation, 4);
            }
            other => panic!("lệnh của thế hệ cũ phải bị bỏ qua, nhận {other:?}"),
        }
    }

    #[test]
    fn a_normal_heartbeat_asks_for_nothing() {
        let json = r#"{"blocked": false, "command": null, "generation": 4,
                       "account": {"status": "active"}, "device": {"status": "active"}}"#;
        let resp = heartbeat_response(json);
        assert_eq!(HeartbeatDecision::of(&resp, 4), HeartbeatDecision::None);
    }

    #[test]
    fn a_generation_zero_command_applies_to_any_session() {
        // The server writes 0 for "any generation"; treating it as stale would
        // silently drop a force logout.
        let json = r#"{"blocked": true, "generation": 9,
                       "command": {"id": 3, "type": "force_logout", "generation": 0}}"#;
        let resp = heartbeat_response(json);
        match HeartbeatDecision::of(&resp, 9) {
            HeartbeatDecision::Command { action, .. } => {
                assert_eq!(action, CommandAction::ForceLogout);
            }
            other => panic!("generation 0 phải áp dụng được, nhận {other:?}"),
        }
    }

    #[test]
    fn v1_managed_selection_becomes_a_node_id() {
        // The common case: v1 stored `managed-<node id>`, never a custom
        // profile. Matching only profiles lost the user's server on upgrade.
        let sel = resolve_v1_selection(Some("managed-vn-hanoi-3"), &[]);
        assert_eq!(sel.node_id.as_deref(), Some("vn-hanoi-3"));
        assert_eq!(sel.profile_id, None);
    }

    #[test]
    fn v1_custom_selection_matches_the_imported_profile() {
        let profiles = vec![Profile::Url {
            id: "v1:my-link".into(),
            name: "My link".into(),
            url: "vless://x@1.2.3.4:443".into(),
        }];
        let sel = resolve_v1_selection(Some("my-link"), &profiles);
        assert_eq!(sel.node_id, None);
        assert_eq!(sel.profile_id.as_deref(), Some("v1:my-link"));
    }

    #[test]
    fn a_selection_pointing_at_nothing_is_dropped() {
        // v1 could keep an id for a profile the user had deleted.
        let sel = resolve_v1_selection(Some("gone"), &[]);
        assert_eq!(sel, V1Selection::default());
        assert_eq!(
            resolve_v1_selection(Some("  "), &[]),
            V1Selection::default()
        );
        assert_eq!(resolve_v1_selection(None, &[]), V1Selection::default());
    }

    #[test]
    fn short_hash_is_stable_and_short() {
        let a = short_hash("vless://x@1.2.3.4:443");
        assert_eq!(a.len(), 12);
        assert_eq!(a, short_hash("vless://x@1.2.3.4:443"));
        assert_ne!(a, short_hash("vless://x@1.2.3.5:443"));
    }

    #[test]
    fn only_a_mirage_link_needs_the_tunnel() {
        // The tunnel exists for `mirage://` and for nothing else. A vless share-link is
        // still something sing-box dials by itself; routing it through the tunnel would
        // hand streams to a session that has no way to carry them.
        let link = mirage_link(&Profile::Url {
            id: "c1".into(),
            name: "n".into(),
            url: "mirage://vn-hanoi-3.example.com:443?tcp=8443".into(),
        })
        .expect("hợp lệ")
        .expect("có link");
        assert_eq!(link.host, "vn-hanoi-3.example.com");
        assert_eq!(
            link.carriers(),
            vec![
                (vpn_core::mirage::CarrierMode::Quic, 443),
                (vpn_core::mirage::CarrierMode::Tcp, 8443)
            ],
            "Auto phải thử QUIC trước, rồi TCP ở cổng riêng của nó"
        );

        for url in [
            "vless://uuid@1.2.3.4:443",
            "https://example.com/config.json",
        ] {
            let profile = Profile::Url {
                id: "c".into(),
                name: "n".into(),
                url: url.into(),
            };
            assert!(
                mirage_link(&profile).expect("hợp lệ").is_none(),
                "{url} không phải MIRAGE-X thì không được mở đường hầm"
            );
        }

        let wg = Profile::WireGuard {
            id: "w".into(),
            name: "n".into(),
            node_id: "vn-1".into(),
            config: "[Interface]".into(),
        };
        assert!(mirage_link(&wg).expect("hợp lệ").is_none());
    }

    #[test]
    fn a_link_without_a_port_is_an_error_not_a_default() {
        // `mirage://` is a non-special scheme, so `Url` has no default port to fall back
        // on. Inventing 443 here would connect the daemon to a port nobody published and
        // the failure would surface as an unexplained carrier timeout.
        let e = mirage_link(&Profile::Url {
            id: "c".into(),
            name: "n".into(),
            url: "mirage://only-host.example.com".into(),
        })
        .expect_err("phải báo lỗi");
        assert!(
            matches!(e, ErrorCode::EngineStartFailed(_)),
            "lỗi link phải là lỗi khởi động engine, không phải lỗi chung: {e:?}"
        );
    }

    #[test]
    fn an_exclusion_covers_one_host() {
        // The TUN exclusion is a /32 (or /128) per address: a whole /24 would leave the
        // node's neighbours reachable through the tunnel they are not part of, and a bare
        // IP is not what `route_exclude_address` documents.
        let v4: std::net::SocketAddr = "103.190.37.169:443".parse().expect("v4");
        assert_eq!(host_cidr(v4), "103.190.37.169/32");
        let v6: std::net::SocketAddr = "[2001:db8::1]:8443".parse().expect("v6");
        assert_eq!(host_cidr(v6), "2001:db8::1/128");
    }

    #[test]
    fn each_carrier_is_dialled_on_the_port_the_node_named() {
        // Translating `carriers()` into `Dial` is all the daemon still owns about dialing,
        // and its one live failure mode is pairing a transport with the other transport's
        // port. Nothing downstream can catch that: `Preference::QuicOnly` on 8443 is a
        // perfectly expressible attempt that just never answers, so it surfaces as a carrier
        // timeout weeks later on a user's network.
        let link = mirage::parse_mirage_link("mirage://node.example.com:443?tcp=8443")
            .expect("link hợp lệ");
        let cfg = mirage_dial(&link);
        let Destination::Node { host, dials } = &cfg.dest else {
            panic!("link có tên thì phải quay số theo tên, không theo địa chỉ đã phân giải");
        };
        assert_eq!(host, "node.example.com");
        assert_eq!(
            *dials,
            vec![
                Dial::new(mirage_client::Preference::QuicOnly, 443),
                Dial::new(mirage_client::Preference::TcpOnly, 8443),
            ],
            "đúng thứ tự, đúng cổng, không tự bịa thêm carrier"
        );
    }

    #[test]
    fn a_link_that_pins_tcp_never_opens_a_udp_socket() {
        // A pinned mode means the operator has a reason -- a network that shapes UDP, or a
        // node with no certificate on its UDP listener. Sending one QUIC probe "to be safe"
        // is exactly the traffic that reason excludes, and on a captive portal it is the
        // packet that gets the session logged.
        let link =
            mirage::parse_mirage_link("mirage://node.example.com:443?mode=tcp").expect("link");
        let Destination::Node { dials, .. } = &mirage_dial(&link).dest else {
            panic!("phải là destination theo tên");
        };
        assert_eq!(
            dials.as_slice(),
            &[mirage_client::Dial::new(
                mirage_client::Preference::TcpOnly,
                443
            )],
            "mode=tcp thì không được thử QUIC"
        );
    }

    #[test]
    fn the_pinned_certificate_reaches_the_library_without_being_rewritten() {
        use base64::Engine as _;

        // The daemon may translate the plan and nothing else. Dropping the pin would make the
        // tunnel trust any certificate, which is the one property that makes a self-signed
        // node safe to use; *altering* it - trimming, re-encoding - fails the handshake with a
        // mismatch nobody can see in a log. So this asserts identity, not just presence.
        let der: Vec<u8> = std::iter::once(0x30u8)
            .chain((1u32..64).map(|i| i as u8))
            .collect();
        let raw = format!(
            "mirage://node.example.com:443?cert={}",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        let link = mirage::parse_mirage_link(&raw).expect("link có cert");
        assert_eq!(mirage_dial(&link).pin.as_deref(), Some(der.as_slice()));

        let unpin = mirage::parse_mirage_link("mirage://node.example.com:443").expect("link");
        assert_eq!(
            mirage_dial(&unpin).pin,
            None,
            "link không cert thì không được bịa cert"
        );
    }

    #[test]
    fn a_links_key_reaches_the_tunnel_config_as_bytes_not_as_text() {
        // The daemon's job here is a translation, and the two ways to get it wrong are the
        // two this asserts: losing the key (the node then drops the carrier and the user
        // sees "connect failed" with no reason), and mangling it (a key that differs by one
        // nibble is not a weaker key, it is a different secret that verifies nowhere).
        let hex = "9f8e7d6c5b4a39281706f5e4d3c2b1a0".repeat(2);
        let link = mirage::parse_mirage_link(&format!("mirage://node.example.com:443?key={hex}"))
            .expect("link có key");
        let cfg = mirage_dial(&link);
        let key = cfg.node_key.expect("phải dịch được key= sang NodeKey");
        assert_eq!(key.to_hex(), hex, "đúng từng nibble");

        let keyless = mirage::parse_mirage_link("mirage://node.example.com:443").expect("link");
        assert_eq!(
            mirage_dial(&keyless).node_key,
            None,
            "link không key thì client phải im lặng, không tự sinh proof"
        );
    }

    #[test]
    fn a_key_the_parser_rejects_never_reaches_the_dialler() {
        // `profile_for_import` and `mirage_dial` both start from `parse_mirage_link`, so a
        // value the parser refused cannot show up as a tunnel config at all. This is the
        // one line that makes that a fact rather than an expectation: an all-zero key that
        // imported silently would be a shared secret every published link has.
        let zero = "0".repeat(64);
        let e = profile_for_import(&pinned_link("node.example.com", &format!("&key={zero}")), 0)
            .unwrap_err();
        assert!(e.contains("key"), "phải nói về key: {e}");
    }

    /// The half the sentence above exists for: a plan with no pin must not be dialled.
    /// The parser accepts a cert-less link on purpose (it is a description of an address,
    /// not a policy), the daemon passes it through unchanged, and the tunnel library is the
    /// one place left that can refuse. Before that refusal existed, a user who pasted
    /// `mirage://host:443` without `cert=` got a tunnel that completed a TLS handshake
    /// against *any* certificate — an on-path machine could terminate it and read the whole
    /// session, with one warning line in a log nobody opens.
    #[tokio::test]
    async fn a_node_without_a_pin_is_never_dialled() {
        let link = mirage::parse_mirage_link("mirage://node.example.com:443").expect("link");
        let err = Tunnel::start(mirage_dial(&link))
            .await
            .expect_err("không pin thì phải từ chối mở đường hầm");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("không có chứng chỉ pin"),
            "phải nêu lý do: {msg}"
        );
        assert!(
            msg.contains("node.example.com"),
            "và phải nêu node bị từ chối: {msg}"
        );

        // Same node with a certificate: the refusal has to move on to the pin's content.
        // `decode_cert` only checks the leading 0x30, so a blob that is not a parsable
        // certificate reaches the tunnel library, and rustls is the first thing that can
        // tell the difference. It must say so as an error: until `client_config_pinned`
        // returned `Result`, this exact link panicked inside the daemon's tunnel task.
        use base64::Engine as _;
        let der: Vec<u8> = std::iter::once(0x30u8)
            .chain((1u32..64).map(|i| i as u8))
            .collect();
        let pinned = format!(
            "mirage://127.0.0.1:1?mode=tcp&cert={}",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        let link = mirage::parse_mirage_link(&pinned).expect("link có cert");
        let err = Tunnel::start(mirage_dial(&link))
            .await
            .expect_err("chứng chỉ rác thì phải fail, không được panic");
        let msg = format!("{err:#}");
        assert!(
            !msg.contains("không có chứng chỉ pin"),
            "có cert rồi thì lỗi không còn là thiếu cert: {msg}"
        );
        assert!(
            msg.contains("chứng chỉ pin không hợp lệ"),
            "phải nói là cert không hợp lệ: {msg}"
        );
    }

    /// A link with everything the daemon needs to dial: `cert=` is mandatory since the
    /// dial gate refuses unpinned nodes. Base64 DER regularly contains `+`, which
    /// `query_pairs` turns into a space, so the test links carry the percent-encoded form
    /// - the same one a share page has to emit for the pin to survive the round trip.
    fn pinned_link(authority: &str, extra: &str) -> String {
        use base64::Engine as _;
        let der: Vec<u8> = std::iter::once(0x30u8)
            .chain((1u32..96).map(|i| i as u8))
            .collect();
        let cert = base64::engine::general_purpose::STANDARD
            .encode(&der)
            .replace('+', "%2B");
        format!("mirage://{authority}:443?cert={cert}{extra}")
    }

    /// The defect this exists for: `import_profile` ran *every* paste through
    /// `parse_share_link`, and that parser answers `mirage://` with
    /// `MirageNotOutbound` by design (a tunnel node has no sing-box outbound to build).
    /// The stored profile is the raw link and the daemon dials it directly, so the
    /// product's own link format could not be imported at all: paste a node link, get an
    /// error, no profile, nothing to connect to.
    #[test]
    fn a_mirage_link_imports_as_a_profile() {
        let url = pinned_link("103.190.37.169", "&tcp=8443&mode=tcp");
        let profile = profile_for_import(&url, 0).expect("link MIRAGE-X phải import được");
        assert_eq!(
            profile.protocol(),
            vpn_proto::Protocol::MirageX,
            "sai protocol là daemon đưa node cho sing-box thay vì tự quay số"
        );
        let Profile::Url { url: stored, .. } = &profile else {
            panic!("mirage:// chỉ được ra Profile::Url")
        };
        assert_eq!(
            stored, &url,
            "phải lưu nguyên link, không phải bản đã chuẩn hoá"
        );
        assert_eq!(profile.id(), format!("custom:{}", short_hash(&url)));

        // The alias spellings are the parser's business, not a second list somewhere.
        for scheme in ["mirage", "mirage-x", "mx"] {
            let aliased = url.replacen("mirage", scheme, 1);
            let p = profile_for_import(&aliased, 1).expect("{scheme} phải import được");
            assert_eq!(p.protocol(), vpn_proto::Protocol::MirageX);
        }
    }

    #[test]
    fn the_links_own_label_survives_import() {
        let with_fragment = format!("{}#HN-04", pinned_link("h.example.com", ""));
        assert_eq!(
            profile_for_import(&with_fragment, 7)
                .expect("import")
                .name(),
            "HN-04"
        );

        let named = pinned_link("h.example.com", "&name=VN%20Hanoi%203");
        assert_eq!(
            profile_for_import(&named, 0).expect("import").name(),
            "VN Hanoi 3",
            "name= phải được percent-decode"
        );

        // `?name=` with nothing in it is a publisher who left the field there by accident,
        // not a request to show an empty row.
        let blank = pinned_link("h.example.com", "&name=");
        assert_eq!(
            profile_for_import(&blank, 0).expect("import").name(),
            "MX 1",
            "label rỗng thì phải về fallback"
        );

        let bare = pinned_link("h.example.com", "");
        assert_eq!(
            profile_for_import(&bare, 2).expect("import").name(),
            "MX 3",
            "không tên thì nhắm vào label + số thứ tự"
        );
    }

    /// A pin-less link is not "a slower node": the dial gate will not shake hands, so the
    /// profile could never start. Importing it anyway turns one missing query parameter
    /// into a node that retries forever behind a tunnel-layer error nobody reads.
    #[test]
    fn a_link_without_a_pin_is_refused_at_import() {
        let err = profile_for_import("mirage://node.example.com:443", 0).expect_err("thiếu cert");
        assert!(err.contains("cert="), "phải chỉ ra thứ cần thêm: {err}");
        assert!(
            err.contains("node.example.com:443"),
            "và phải nêu node nào: {err}"
        );

        // Same host with a pin: the refusal must move on, not stay about the pin.
        assert!(profile_for_import(&pinned_link("node.example.com", ""), 0).is_ok());
    }

    /// The other half: the share-link path still goes through the share-link parser, so
    /// the fix did not become "accept anything that looks like a URL".
    #[test]
    fn a_share_link_still_imports_and_garbage_still_does_not() {        let vless = "vless://b860ca9a-1f9a-4b0b-9e2a-6f0f1f2f3f4a@example.com:443?security=tls#HN";
        let p = profile_for_import(vless, 3).expect("vless vẫn phải import được");
        assert_eq!(p.protocol(), vpn_proto::Protocol::Vless);
        assert_eq!(p.name(), "HN");

        let ss = "ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8443#SS%201";
        assert_eq!(
            profile_for_import(ss, 0).expect("ss import").name(),
            "SS 1",
            "fragment percent-encoded của share link phải được giải mã như trước"
        );

        for junk in ["", "khong phai link", "vless://thieu-port", "http://"] {
            assert!(
                profile_for_import(junk, 0).is_err(),
                "rác thì phải bị từ chối: {junk:?}"
            );
        }
    }

    #[test]
    fn an_export_leaves_only_the_newest_bundles() {
        // A user who presses the button repeatedly must not accumulate copies of
        // a multi-megabyte bundle forever.
        let dir = std::env::temp_dir().join(format!("292vpn-diag-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        for stamp in [100u64, 200, 300, 400] {
            std::fs::create_dir_all(dir.join(format!("292vpn-{stamp}"))).unwrap();
        }
        // Anything not matching `292vpn-<digits>` must survive: the guard is what
        // makes this safe to point at a directory the user also uses.
        std::fs::create_dir_all(dir.join("keep-me")).unwrap();
        std::fs::write(dir.join("notes.txt"), b"x").unwrap();

        prune_diagnostics(&dir, 2);

        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        left.sort();
        assert_eq!(left, vec!["292vpn-300", "292vpn-400", "keep-me", "notes.txt"]);

        // Asking to keep more than exist is a no-op, not a wipe.
        prune_diagnostics(&dir, 10);
        assert!(dir.join("292vpn-300").is_dir());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_diagnostics_dir_is_not_an_error() {
        // First run, or a user who deleted the folder: the export creates it, so
        // pruning must not panic before it exists.
        let dir = std::env::temp_dir().join(format!("292vpn-diag-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        prune_diagnostics(&dir, 2);
        assert!(!dir.exists());
    }
}
