//! Mapping between the protocol and the `.slint` properties.
//!
//! All formatting lives here rather than in the markup: `app.slint` must not
//! decide what "connected" means or how a rate becomes Mbps, because the daemon
//! already decided both. Any rule duplicated in the view is a rule that can
//! disagree with the engine.
//!
//! Three pieces of state genuinely live in the UI, because nothing else could
//! know them:
//!
//! * the uptime counter, which must keep moving between snapshots (the daemon
//!   only broadcasts when something changes);
//! * the throughput history, a rolling window the daemon does not keep;
//! * the last `Settings` document received, so a toggle can be sent back as a
//!   complete struct instead of a read-modify-write round trip.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};

use slint::{ComponentHandle, ModelRc, VecModel};
use vpn_proto::{Command, Event, LicenseInfo, RouteMode, Settings, Snapshot, Stats, VpnState};

use crate::link::{Link, ReportError};
use crate::{AppItem, AppWindow, Palette, RunningAppItem, ServerItem};

/// Samples kept for the throughput chart. V1 drew 18 points.
const HISTORY: usize = 18;

/// How long a reply message stays on screen before snapshots may clear it.
///
/// Long enough to read a refusal, short enough that a stale "đã xuất chẩn đoán"
/// does not sit under the dialer forever.
const NOTICE_TTL: Duration = Duration::from_secs(12);

/// Chart geometry, matching `viewbox-width/height` in `app.slint` (`300 × 56`).
const CHART_W: f32 = 300.0;
const CHART_H: f32 = 56.0;

/// Label carried by a pending `ApplyUpdate`. `apply_reply` matches on it to tell
/// a successful handoff (the installer is starting, the window will not see the
/// service again) from any other `Reply::Unit`, which has nothing to report.
const APPLY_UPDATE_LABEL: &str = "Cập nhật";

/// Label carried by a pending `MigrateV1`. `apply_reply` only marks the v1
/// migration done after the daemon accepts it (or refuses a duplicate), never
/// when the command is merely queued on the pipe.
const MIGRATE_V1_LABEL: &str = "Nhập cấu hình 1.x";

/// Why the window says what it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Busy,
    Protected,
    Fault,
}

/// UI-thread-only state that is not in any snapshot.
pub struct Follow {
    /// Downstream Mbps samples, oldest first.
    history: VecDeque<f32>,
    /// `Settings` as last pushed by the daemon.
    settings: Settings,
    /// Unix second the current session started, for the local uptime tick.
    since: Option<u64>,
    /// Every node the daemon last sent, unfiltered: the search box narrows this
    /// list instead of asking the daemon again.
    nodes: Vec<ServerItem>,
    /// Text currently in the search field.
    query: String,
    /// Snapshot of currently running Windows processes shown in the app picker.
    running_procs: Vec<RunningProc>,
    /// Filter query inside the app picker search bar.
    app_query: String,
    /// Absolute byte counters and the instant they were sampled.
    sample: Option<(u64, u64, Instant)>,
    /// When `Stats` last arrived, so the snapshot fallback knows whether the
    /// rate is already being measured.
    last_stats: Option<Instant>,
    /// A message produced by a command reply (refusal, diagnostics path) and
    /// when it was set. It has to outlive the next snapshot: the daemon
    /// broadcasts every 500 ms, and letting `apply_snapshot` clear the error
    /// slot unconditionally made every failure flash for half a second.
    notice: Option<(String, Instant)>,
    /// Commands still waiting for a reply, with a label for the error text.
    pending: Vec<(u64, String)>,
    /// In-flight `MigrateV1` tag and summary, so `migrate::mark_done()` only
    /// runs after the daemon confirms the import succeeded.
    pending_migration: Option<(u64, String)>,
    /// Floating toast animation + auto-dismiss state.
    pub toast: crate::fade::ToastState,
    /// Per-user UI preferences persisted in `%LOCALAPPDATA%\292VPN\ui_prefs.json`.
    pub prefs: crate::prefs::UiPrefs,
    /// `true` once the first daemon snapshot has reconciled settings.
    snapshot_seen: bool,
    /// When the user explicitly toggles the theme locally (or had a saved
    /// preference that differed from the daemon on startup), ignore incoming
    /// snapshots until the daemon's theme catches up or a short grace window
    /// expires, so periodic 500 ms snapshots cannot snap the theme back mid-flight.
    pending_theme: Option<(bool, Instant)>,
}

/// Deduplicated running Windows process for the split-tunnel app picker.
#[derive(Debug, Clone)]
struct RunningProc {
    name: String,
    detail: String,
}

impl Follow {
    pub fn new() -> Self {
        Self {
            history: VecDeque::from(vec![0.0; HISTORY]),
            settings: Settings::default(),
            since: None,
            nodes: Vec::new(),
            query: String::new(),
            running_procs: Vec::new(),
            app_query: String::new(),
            sample: None,
            last_stats: None,
            notice: None,
            pending: Vec::new(),
            pending_migration: None,
            toast: crate::fade::ToastState::default(),
            prefs: crate::prefs::UiPrefs::default(),
            snapshot_seen: false,
            pending_theme: None,
        }
    }

    /// Record an in-flight theme override so incoming snapshots cannot flip
    /// the UI back before the daemon persists `SetSettings`.
    pub fn hold_theme(&mut self, light: bool) {
        self.settings.theme = if light {
            vpn_proto::Theme::Light
        } else {
            vpn_proto::Theme::Dark
        };
        self.pending_theme = Some((light, Instant::now()));
    }

    /// Record an in-flight `MigrateV1` command until its reply lands.
    pub fn track_migration(&mut self, tag: u64, summary: String) {
        self.pending.push((tag, MIGRATE_V1_LABEL.to_string()));
        self.pending_migration = Some((tag, summary));
    }

    /// Consume a pending migration reply. Returns `(summary, should_mark_done)`:
    /// `should_mark_done` is `true` only when the daemon accepted the import.
    fn finish_migration(&mut self, tag: u64, ok: bool) -> Option<(String, bool)> {
        let matched = self
            .pending_migration
            .as_ref()
            .is_some_and(|(t, _)| *t == tag);
        if !matched {
            return None;
        }
        let (_, summary) = self.pending_migration.take()?;
        Some((summary, ok))
    }
}

impl Default for Follow {
    fn default() -> Self {
        Self::new()
    }
}

/// Apply one pushed event.
pub fn apply_event(ui: &AppWindow, follow: &mut Follow, event: &Event) {
    match event {
        Event::Snapshot(snapshot) => apply_snapshot(ui, follow, snapshot),
        Event::Stats(stats) => apply_stats(ui, follow, *stats),
        // The update card is the only place download progress is shown, and the
        // event is the only carrier that arrives *while* the download runs.
        Event::Update(status) => apply_update_status(ui, status),
        Event::Notice { level, message } => match level {
            vpn_proto::NoticeLevel::Error => {
                ui.set_error_text(message.as_str().into());
                follow.toast.show(ui, message, true);
            }
            vpn_proto::NoticeLevel::Warn => {
                follow.toast.show(ui, message, true);
            }
            vpn_proto::NoticeLevel::Info => {
                tracing::info!(%message, "service thông báo");
                follow.toast.show(ui, message, false);
            }
        },
        // `Processes` has no widget in this shell; the per-app table of V1 was
        // dropped with the WebView front end, and the routing decisions it
        // described are already visible through `Settings.apps`.
        Event::Processes(_) => {}
    }
}

/// Push the updater card's five properties from one `UpdateStatus`.
///
/// A snapshot carries the last status, but only an `Update` event carries one
/// while a check is running, so both paths call this.
pub fn apply_update_status(ui: &AppWindow, update: &vpn_proto::UpdateStatus) {
    let view = UpdateView::of(update);
    ui.set_update_kind(view.kind);
    ui.set_update_badge(view.badge.as_str().into());
    ui.set_update_copy(view.copy.as_str().into());
    ui.set_update_progress(view.progress);
    ui.set_update_busy(update.downloading);
}

/// What the update card should say.
///
/// Split from the setter so the precedence between the five states is testable:
/// the service can report an error *and* a stale `available_version`, and the
/// wrong order would show "Có bản mới" over a failed download.
pub struct UpdateView {
    /// 0 idle/neutral, 1 available, 2 downloading, 3 ready, 4 error.
    pub kind: i32,
    pub badge: String,
    pub copy: String,
    pub progress: f32,
}

impl UpdateView {
    pub fn of(update: &vpn_proto::UpdateStatus) -> Self {
        let (kind, badge, copy): (i32, String, String) = if let Some(e) = update.error.as_deref() {
            (4, "Lỗi".to_string(), e.to_string())
        } else if update.ready_to_install {
            (
                3,
                "Sẵn sàng".to_string(),
                format!(
                    "Bản {} đã tải xong.",
                    update.available_version.as_deref().unwrap_or("mới")
                ),
            )
        } else if update.downloading {
            // The service sets `downloading` for the whole check as well, so the
            // copy must not claim bytes are moving when it is still asking the
            // manifest which build exists.
            (
                2,
                "Đang tải".to_string(),
                "Đang kiểm tra và tải bản cập nhật…".to_string(),
            )
        } else if let Some(version) = update.available_version.as_deref() {
            (
                1,
                "Có bản mới".to_string(),
                format!("Bản {version} có sẵn."),
            )
        } else {
            (
                0,
                "Mới nhất".to_string(),
                "Kiểm tra bản mới từ máy chủ".to_string(),
            )
        };
        // A check has no byte total until the manifest answers, so an empty bar
        // is a real "downloading, unknown progress" state, not zero percent.
        let progress = match (update.total_bytes, update.downloading) {
            (Some(total), true) if total > 0 => {
                (update.downloaded_bytes as f32 / total as f32).clamp(0.0, 1.0)
            }
            (_, true) => 0.08,
            _ => 0.0,
        };
        Self {
            kind,
            badge,
            copy,
            progress,
        }
    }
}

/// Apply the answer to a command this window sent.
pub fn apply_reply(
    ui: &AppWindow,
    follow: &mut Follow,
    tag: u64,
    result: Result<vpn_proto::Reply, ReportError>,
) {
    let label = follow
        .pending
        .iter()
        .position(|(t, _)| *t == tag)
        .map(|i| follow.pending.remove(i).1)
        .unwrap_or_else(|| "thao tác".to_string());

    let migration = follow.finish_migration(tag, result.is_ok());

    match result {
        Ok(reply) => {
            if let Some((summary, true)) = migration {
                crate::migrate::mark_done();
                tracing::info!(%summary, "đã nhập cấu hình 1.x");
                set_notice(
                    ui,
                    follow,
                    format!("Đã nhập cấu hình 1.x: {summary}"),
                    false,
                );
                return;
            }
            match reply {
                // Diagnostics exports report where they wrote; the user has no
                // file manager open, so open it — a path printed under a folder
                // the user cannot browse was the whole bug.
                vpn_proto::Reply::Diagnostics { path } => {
                    let p = std::path::PathBuf::from(&path);
                    if crate::win::reveal_in_explorer(&p) {
                        set_notice(ui, follow, "Đã xuất chẩn đoán và mở thư mục".to_string(), false);
                    } else {
                        set_notice(ui, follow, format!("Đã xuất chẩn đoán: {path}"), false);
                    }
                }
                // `CheckUpdate` replies with the status it already knew; the
                // download continues and lands as an `Event::Update`.
                vpn_proto::Reply::Update(status) => apply_update_status(ui, &status),
                // `ApplyUpdate` replies `Unit` *before* the service stops for
                // the installer, so there is nothing to report but the fact.
                vpn_proto::Reply::Unit if label == APPLY_UPDATE_LABEL => {
                    set_notice(
                        ui,
                        follow,
                        "Đang khởi chạy trình cài đặt…".to_string(),
                        false,
                    );
                }
                _ => {}
            }
        }
        Err(e) => {
            if migration.is_some() {
                tracing::warn!(error = %e, "nhập cấu hình 1.x thất bại; giữ lại để thử lần sau");
            } else {
                tracing::warn!(%label, error = %e, "lệnh bị từ chối");
            }
            set_notice(ui, follow, format!("{label}: {e}"), true);
        }
    }
}

/// Show a message that survives the next few snapshots and pops a floating toast.
fn set_notice(ui: &AppWindow, follow: &mut Follow, text: String, warn: bool) {
    if warn {
        ui.set_error_text(text.as_str().into());
        follow.notice = Some((text.clone(), Instant::now()));
    }
    follow.toast.show(ui, &text, warn);
}

/// Push a whole snapshot into the view.
pub fn apply_snapshot(ui: &AppWindow, follow: &mut Follow, snapshot: &Snapshot) {
    let phase = phase(snapshot);
    ui.set_status_kind(match phase {
        Phase::Idle => 0,
        Phase::Busy => 1,
        Phase::Protected => 2,
        Phase::Fault => 3,
    });
    ui.set_status_text(status_text(snapshot, phase).into());

    let connected = snapshot.state == VpnState::Connected;
    ui.set_connected(connected);
    ui.set_busy(matches!(
        snapshot.state,
        VpnState::Connecting
            | VpnState::Reconnecting
            | VpnState::Disconnecting
            | VpnState::Activating
    ));

    follow.since = snapshot.connected_since_unix;
    ui.set_uptime(uptime(snapshot.connected_since_unix, now_unix()).into());

    // ---- selected node ----
    let node = snapshot.active_node.as_ref();
    let active_proto_short = node.and_then(node_protocol_short).or_else(|| {
        snapshot
            .protocol_label
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "—")
            .map(str::to_string)
    });
    ui.set_server_name(
        node.map(|n| n.name.as_str())
            .unwrap_or("Chưa chọn máy chủ")
            .into(),
    );
    ui.set_server_code(
        node.map(node_country_code)
            .unwrap_or_else(|| "--".to_string())
            .into(),
    );
    ui.set_server_sub(
        node.map(|n| node_subtitle(n, active_proto_short.as_deref()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Mở tab Máy chủ để chọn".to_string())
            .into(),
    );
    ui.set_protocol(active_proto_short.as_deref().unwrap_or("—").into());
    ui.set_ping(snapshot.latency_ms.map(|v| v as i32).unwrap_or(0));

    // ---- servers ----
    let selected_id = node.map(|n| n.id.as_str());
    let rows: Vec<ServerItem> = snapshot
        .nodes
        .iter()
        .map(|n| {
            let is_selected = selected_id == Some(n.id.as_str());
            let proto = node_protocol_short(n).or_else(|| {
                if is_selected {
                    active_proto_short.clone()
                } else {
                    None
                }
            });
            ServerItem {
                id: n.id.as_str().into(),
                code: node_country_code(n).into(),
                name: n.name.as_str().into(),
                sub: node_subtitle(n, proto.as_deref()).into(),
                protocol: proto.unwrap_or_default().into(),
                // The node list carries no latency per node; the active one is
                // the only measurement the daemon has, so the rest show 0 and
                // the view renders "--" instead of a fabricated number.
                ping: if is_selected {
                    snapshot.latency_ms.map(|v| v as i32).unwrap_or(0)
                } else {
                    0
                },
                recommended: n.recommended,
                selected: is_selected,
            }
        })
        .collect();
    follow.nodes = rows;
    render_servers(ui, follow);

    // ---- account ----
    let license: &LicenseInfo = &snapshot.license;
    ui.set_activated(snapshot.activated || license.plan.is_some());
    ui.set_plan(
        license
            .plan
            .as_deref()
            .or(license.product.as_deref())
            .unwrap_or("Chưa kích hoạt")
            .into(),
    );
    ui.set_account_id(key_hint(license).into());
    ui.set_expiry(format_timestamp(license.expires_at.as_deref()).into());
    ui.set_activated_at(format_timestamp(license.activated_at.as_deref()).into());
    if !snapshot.service_version.is_empty() {
        ui.set_service_version(crate::win::display_version(&snapshot.service_version).into());
    }
    ui.set_public_ip(snapshot.public_ip.as_deref().unwrap_or("").into());
    ui.set_session_traffic(
        format_bytes(snapshot.rx_bytes.saturating_add(snapshot.tx_bytes)).into(),
    );

    // ---- settings ----
    follow.settings = snapshot.settings.clone();
    let s = &snapshot.settings;
    ui.set_auto_reconnect(s.auto_reconnect);
    ui.set_auto_start(s.auto_start);
    ui.set_tun_mode(s.tun);
    // ---- split tunnel ----
    set_app_rows(ui, &s.apps);
    render_running_apps(ui, follow);

    // ---- updater ----
    apply_update_status(ui, &snapshot.update);
    ui.set_route_mode(match s.mode {
        RouteMode::All => 0,
        RouteMode::SelectedOnly => 1,
        RouteMode::BypassSelected => 2,
    });
    // Theme is a palette switch, not a per-widget colour: one flag on the
    // global repaints every token, so the view cannot half-apply a theme.
    // On the first snapshot, if the user already has a saved local theme
    // preference and the daemon hasn't been told yet (e.g. toggled while
    // offline), keep the local preference instead of flashing back.
    let daemon_light = s.theme == vpn_proto::Theme::Light;
    let light = if let Some((wanted, at)) = follow.pending_theme {
        if daemon_light == wanted || at.elapsed() > Duration::from_secs(3) {
            follow.pending_theme = None;
            daemon_light
        } else {
            wanted
        }
    } else if !follow.snapshot_seen {
        follow.snapshot_seen = true;
        match follow.prefs.light_theme {
            Some(saved) => saved,
            None => {
                follow.prefs.light_theme = Some(daemon_light);
                follow.prefs.save();
                daemon_light
            }
        }
    } else {
        if follow.prefs.light_theme != Some(daemon_light) {
            follow.prefs.light_theme = Some(daemon_light);
            follow.prefs.save();
        }
        daemon_light
    };
    follow.snapshot_seen = true;
    ui.set_light_theme(light);
    ui.global::<Palette>().set_light(light);

    // ---- error ----
    // A transient state has no error worth showing; a terminal one does. A
    // message produced by a reply outranks the snapshot for a few seconds, and
    // the snapshot's own `last_error` is not repeated once it is visible:
    // re-setting the same string 500 ms apart is pure redraw.
    let notice_alive = follow
        .notice
        .as_ref()
        .is_some_and(|(_, at)| at.elapsed() < NOTICE_TTL);
    if !notice_alive {
        follow.notice = None;
    }
    match (snapshot.last_error.as_deref(), phase) {
        _ if notice_alive => {}
        (Some(e), Phase::Fault) => set_if_changed(ui, e),
        (None, Phase::Fault) => set_if_changed(
            ui,
            match snapshot.state {
                VpnState::Blocked => "Bản quyền bị chặn hoặc đã hết hạn",
                _ => "Đường hầm dừng ngoài ý muốn",
            },
        ),
        _ => {
            if !ui.get_error_text().is_empty() {
                ui.set_error_text("".into());
            }
        }
    }

    // The snapshot's absolute counters are a fallback: if `Stats` never arrives
    // (a daemon that refused the subscription), the chart would otherwise stay
    // flat even though traffic is flowing.
    rate_from_snapshot(ui, follow, snapshot.rx_bytes, snapshot.tx_bytes);
}

/// Absolute counters to a rate.
///
/// `Stats.rx_rate` is the service's own smoothed figure; when it is zero (the
/// traffic pass does not always fill it) the delta between samples is used
/// instead of showing a fabricated `0.0 Mbps` on a live tunnel.
pub fn apply_stats(ui: &AppWindow, follow: &mut Follow, stats: Stats) {
    let (rx_bps, tx_bps) = match follow.sample {
        Some((prev_rx, prev_tx, at)) => {
            let elapsed = at.elapsed().as_secs_f64().max(0.001);
            let rx = stats.rx_bytes.saturating_sub(prev_rx) as f64 / elapsed;
            let tx = stats.tx_bytes.saturating_sub(prev_tx) as f64 / elapsed;
            (rx, tx)
        }
        None => (stats.rx_rate as f64, stats.tx_rate as f64),
    };
    follow.sample = Some((stats.rx_bytes, stats.tx_bytes, Instant::now()));

    // The service value wins when it is real; the delta only fills a gap.
    let rx_bps = if stats.rx_rate > 0 {
        stats.rx_rate as f64
    } else {
        rx_bps
    };
    let tx_bps = if stats.tx_rate > 0 {
        stats.tx_rate as f64
    } else {
        tx_bps
    };
    follow.last_stats = Some(Instant::now());

    render_rate(ui, follow, rx_bps, tx_bps);
    ui.set_session_traffic(format_bytes(stats.rx_bytes.saturating_add(stats.tx_bytes)).into());
    if let Some(ms) = stats.latency_ms {
        ui.set_ping(ms as i32);
    }
}

/// Update the rate from a snapshot when `Stats` is not flowing.
///
/// A subscribed daemon emits `Stats` once a second; the snapshot path exists for
/// the case where it does not (an older service, or a refused subscription), and
/// then the snapshot's absolute counters are the only traffic signal available.
fn rate_from_snapshot(ui: &AppWindow, follow: &mut Follow, rx: u64, tx: u64) {
    // `Stats` is the authority while it is arriving; keeping both would make the
    // two sources fight over the readout every 500 ms.
    if follow
        .last_stats
        .is_some_and(|at| at.elapsed() < Duration::from_millis(2500))
    {
        return;
    }

    let now = Instant::now();
    let Some((prev_rx, prev_tx, at)) = follow.sample else {
        follow.sample = Some((rx, tx, now));
        return;
    };
    let elapsed = at.elapsed();
    // Snapshots are broadcast every 500 ms; a shorter window is noise.
    if elapsed < Duration::from_millis(400) {
        return;
    }
    follow.sample = Some((rx, tx, now));

    let secs = elapsed.as_secs_f64().max(0.001);
    let rx_bps = rx.saturating_sub(prev_rx) as f64 / secs;
    let tx_bps = tx.saturating_sub(prev_tx) as f64 / secs;
    render_rate(ui, follow, rx_bps, tx_bps);
}

/// Publish a rate in Mbps and push a sample onto the chart.
fn render_rate(ui: &AppWindow, follow: &mut Follow, rx_bps: f64, tx_bps: f64) {
    let down_mbps = (rx_bps * 8.0 / 1_000_000.0) as f32;
    let up_mbps = (tx_bps * 8.0 / 1_000_000.0) as f32;

    ui.set_down_text(format!("{down_mbps:.1}").into());
    ui.set_up_text(format!("{up_mbps:.1}").into());

    if follow.history.len() >= HISTORY {
        follow.history.pop_front();
    }
    follow.history.push_back(down_mbps);
    render_chart(ui, follow);
}

/// Keep the uptime counter moving between snapshots.
///
/// Called once a second from the UI timer. The daemon only pushes when something
/// changes, so a stable connection would otherwise freeze at `00:00:01`.
pub fn tick_uptime(ui: &AppWindow, follow: &Follow) {
    if ui.get_connected() {
        ui.set_uptime(uptime(follow.since, now_unix()).into());
        ui.set_status_text(format!("Đã bảo vệ · {}", uptime(follow.since, now_unix())).into());
    }
}

/// Build the two `Path` command strings for the chart.
///
/// Slint has no array-of-points primitive usable from a property, so the polyline
/// is emitted as path commands in viewbox units (`0..300 × 0..64`), scaled by the
/// `Path` element itself.
fn render_chart(ui: &AppWindow, follow: &Follow) {
    let peak = follow.history.iter().copied().fold(1.0_f32, f32::max) * 1.15; // headroom so the line never touches the top edge

    let n = follow.history.len().max(2);
    let step = CHART_W / (n - 1) as f32;

    let mut line = String::with_capacity(HISTORY * 16);
    for (i, value) in follow.history.iter().enumerate() {
        let x = step * i as f32;
        let y = CHART_H - (value / peak).clamp(0.0, 1.0) * (CHART_H - 6.0) - 3.0;
        if i == 0 {
            line.push_str(&format!("M {x:.1} {y:.1}"));
        } else {
            line.push_str(&format!(" L {x:.1} {y:.1}"));
        }
    }

    // The area is the same polyline closed along the bottom.
    let area = format!("{line} L {CHART_W:.1} {CHART_H:.1} L 0 {CHART_H:.1} Z");

    ui.set_spark_line(line.into());
    ui.set_spark_area(area.into());
}

/// Publish the subset of `follow.nodes` matching the search box.
fn render_servers(ui: &AppWindow, follow: &Follow) {
    let q = follow.query.trim().to_lowercase();
    let rows: Vec<ServerItem> = if q.is_empty() {
        follow.nodes.clone()
    } else {
        follow
            .nodes
            .iter()
            .filter(|n| {
                n.name.to_lowercase().contains(&q)
                    || n.code.to_lowercase().contains(&q)
                    || n.sub.to_lowercase().contains(&q)
                    || n.protocol.to_lowercase().contains(&q)
            })
            .cloned()
            .collect()
    };
    ui.set_servers(ModelRc::from(Rc::new(VecModel::from(rows))));
}

/// Push the split-tunnel list and its compact summary line into the view.
fn set_app_rows(ui: &AppWindow, apps: &[vpn_proto::AppEntry]) {
    let rows: Vec<AppItem> = apps
        .iter()
        .map(|a| {
            let raw = a.as_raw();
            let path = matches!(a, vpn_proto::AppEntry::Path(_));
            let (label, detail) = if path {
                let name = std::path::Path::new(raw)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(raw);
                (name.to_string(), raw.to_string())
            } else {
                (raw.to_string(), String::new())
            };
            AppItem {
                value: raw.into(),
                label: label.into(),
                detail: detail.into(),
                path,
            }
        })
        .collect();
    ui.set_apps_summary(apps_summary_text(apps).into());
    ui.set_apps(ModelRc::from(Rc::new(VecModel::from(rows))));
}

/// One-line summary shown on the Settings launcher row before opening the app picker.
fn apps_summary_text(apps: &[vpn_proto::AppEntry]) -> String {
    if apps.is_empty() {
        return "Chưa chọn ứng dụng nào · Chạm để chọn".to_string();
    }
    let labels: Vec<&str> = apps
        .iter()
        .take(3)
        .map(|a| match a {
            vpn_proto::AppEntry::Name(n) => n.as_str(),
            vpn_proto::AppEntry::Path(p) => std::path::Path::new(p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(p.as_str()),
        })
        .collect();
    if apps.len() > 3 {
        format!("{} +{} app khác", labels.join(", "), apps.len() - 3)
    } else {
        labels.join(", ")
    }
}

/// System/background executables that clutter the split-tunnel picker without
/// ever being useful for a user to route individually.
fn is_noise_process(name_lower: &str, path_lower: &str) -> bool {
    const IGNORED: &[&str] = &[
        "292vpn-ui.exe",
        "292vpn-svc.exe",
        "292vpnctl.exe",
        "sing-box.exe",
        "svchost.exe",
        "conhost.exe",
        "csrss.exe",
        "smss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "taskhostw.exe",
        "ctfmon.exe",
        "dllhost.exe",
        "runtimebroker.exe",
        "searchhost.exe",
        "searchindexer.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "textinputhost.exe",
        "applicationframehost.exe",
        "systemsettings.exe",
        "smartscreen.exe",
        "backgroundtaskhost.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "wmiprvse.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "securityhealthservice.exe",
        "securityhealthsystray.exe",
        "crashpad_handler.exe",
        "msedgewebview2.exe",
        "widgets.exe",
        "widgetservice.exe",
        "lockapp.exe",
        "tabtip.exe",
        "explorer.exe",
    ];
    if IGNORED.contains(&name_lower) {
        return true;
    }
    path_lower.starts_with(r"c:\windows\system32\")
        || path_lower.starts_with(r"c:\windows\syswow64\")
        || path_lower.starts_with(r"c:\windows\systemapps\")
}

/// Scan running Windows processes, filter out OS background noise and keep one
/// clean entry per `.exe` name.
fn refresh_running_procs(follow: &mut Follow) {
    let mut seen = std::collections::BTreeMap::<String, RunningProc>::new();
    for raw in vpn_winsys::netinfo::running_processes() {
        let name = raw.name.trim();
        if name.is_empty() || !name.to_ascii_lowercase().ends_with(".exe") {
            continue;
        }
        let name_lower = name.to_ascii_lowercase();
        let path_lower = raw.path.to_ascii_lowercase();
        if is_noise_process(&name_lower, &path_lower) {
            continue;
        }
        let detail = std::path::Path::new(&raw.path)
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        seen.entry(name_lower).or_insert(RunningProc {
            name: name.to_string(),
            detail,
        });
    }
    follow.running_procs = seen.into_values().collect();
}

/// Render the filtered running-process list with live selection ticks.
fn render_running_apps(ui: &AppWindow, follow: &Follow) {
    let q = follow.app_query.trim().to_lowercase();
    let mut rows: Vec<RunningAppItem> = follow
        .running_procs
        .iter()
        .filter(|p| {
            q.is_empty()
                || p.name.to_lowercase().contains(&q)
                || p.detail.to_lowercase().contains(&q)
        })
        .map(|p| {
            let selected = follow.settings.apps.iter().any(|a| match a {
                vpn_proto::AppEntry::Name(n) => n.eq_ignore_ascii_case(&p.name),
                vpn_proto::AppEntry::Path(path) => std::path::Path::new(path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|f| f.eq_ignore_ascii_case(&p.name)),
            });
            RunningAppItem {
                name: p.name.clone().into(),
                detail: p.detail.clone().into(),
                selected,
            }
        })
        .collect();
    // Selected processes float to the top so the user sees active picks first.
    rows.sort_by(|a, b| {
        b.selected
            .cmp(&a.selected)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    ui.set_running_apps(ModelRc::from(Rc::new(VecModel::from(rows))));
}

/// Wire every callback to a `Command`.
///
/// Settings are sent as a whole document: `Command::SetSettings` replaces the
/// stored struct, so sending one field at a time would need a read-modify-write
/// round trip per click and could interleave with the daemon's own save.
pub fn install_handlers(
    ui: &AppWindow,
    link: Option<Link>,
    follow: Rc<RefCell<Follow>>,
    fade: Rc<crate::fade::Fade>,
) {
    let weak = ui.as_weak();

    // ---- navigation ----
    {
        let weak = weak.clone();
        let fade = fade.clone();
        let link = link.clone();
        let follow = follow.clone();
        ui.on_set_tab(move |tab| {
            if let Some(ui) = weak.upgrade() {
                if tab != 3 {
                    ui.set_app_picker_open(false);
                }
                ui.set_active_tab(tab);
                crate::fade::start(&ui, &fade);
                {
                    let mut follow = follow.borrow_mut();
                    if follow.prefs.active_tab != Some(tab) {
                        follow.prefs.active_tab = Some(tab);
                        follow.prefs.save();
                    }
                }
                // Opening the Servers tab triggers a silent background sync
                // so any node added/edited/removed on the VPS shows up right away.
                if tab == 1 {
                    if let Some(link) = &link {
                        let _ = link.send(Command::ListNodes);
                    }
                }
            }
        });
    }

    // ---- connection ----
    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_connect_toggle(move || {
            let Some(link) = &link else { return };
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_busy() {
                return;
            }
            let label = if ui.get_connected() {
                "Ngắt kết nối"
            } else {
                "Kết nối"
            };
            let tag = link.send(if ui.get_connected() {
                Command::Disconnect
            } else {
                Command::Connect
            });
            follow.borrow_mut().pending.push((tag, label.to_string()));
        });
    }

    // ---- servers ----
    {
        let link = link.clone();
        let follow = follow.clone();
        ui.on_refresh(move || {
            let Some(link) = &link else { return };
            let tag = link.send(Command::ListNodes);
            follow
                .borrow_mut()
                .pending
                .push((tag, "Làm mới".to_string()));
        });
    }

    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        let fade = fade.clone();
        ui.on_select_server(move |id| {
            let Some(link) = &link else { return };
            if let Some(ui) = weak.upgrade() {
                // Selecting a server is the "take me back to the dialer"
                // gesture in V1.
                ui.set_active_tab(0);
                crate::fade::start(&ui, &fade);
                let mut follow = follow.borrow_mut();
                if let Some(name) = follow
                    .nodes
                    .iter()
                    .find(|n| n.id == id)
                    .map(|n| n.name.to_string())
                {
                    follow
                        .toast
                        .show(&ui, &format!("Đã chọn máy chủ: {name}"), false);
                }
            }
            let tag = link.send(Command::SelectNode {
                node_id: id.to_string(),
            });
            follow
                .borrow_mut()
                .pending
                .push((tag, "Chọn máy chủ".to_string()));
        });
    }

    {
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_search_changed(move |text| {
            let Some(ui) = weak.upgrade() else { return };
            let mut follow = follow.borrow_mut();
            follow.query = text.to_string();
            render_servers(&ui, &follow);
        });
    }

    // ---- split tunnel ----
    // `SetApps` rather than `SetSettings`: the daemon owns de-duplication and
    // sanitising (`Settings::sanitize`), and sending only the list keeps this
    // from overwriting a concurrent toggle with a stale settings document.
    {
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_app_picker_toggle(move |open| {
            let Some(ui) = weak.upgrade() else { return };
            ui.set_app_picker_open(open);
            if open {
                let mut follow = follow.borrow_mut();
                refresh_running_procs(&mut follow);
                render_running_apps(&ui, &follow);
            }
        });
    }

    {
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_app_refresh(move || {
            let Some(ui) = weak.upgrade() else { return };
            let mut follow = follow.borrow_mut();
            refresh_running_procs(&mut follow);
            render_running_apps(&ui, &follow);
        });
    }

    {
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_app_search_changed(move |text| {
            let Some(ui) = weak.upgrade() else { return };
            let mut follow = follow.borrow_mut();
            follow.app_query = text.to_string();
            render_running_apps(&ui, &follow);
        });
    }

    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_app_toggle(move |name| {
            let Some(link) = &link else { return };
            let Some(ui) = weak.upgrade() else { return };
            let mut follow = follow.borrow_mut();
            let mut next = follow.settings.clone();
            let existed = next.apps.iter().any(|a| match a {
                vpn_proto::AppEntry::Name(n) => n.eq_ignore_ascii_case(name.as_str()),
                vpn_proto::AppEntry::Path(path) => std::path::Path::new(path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|f| f.eq_ignore_ascii_case(name.as_str())),
            });
            if existed {
                next.apps.retain(|a| match a {
                    vpn_proto::AppEntry::Name(n) => !n.eq_ignore_ascii_case(name.as_str()),
                    vpn_proto::AppEntry::Path(path) => !std::path::Path::new(path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|f| f.eq_ignore_ascii_case(name.as_str())),
                });
            } else if let Some(entry) = vpn_proto::AppEntry::from_raw(name.as_str()) {
                next.apps.push(entry);
            }
            follow.settings = next.clone();
            set_app_rows(&ui, &next.apps);
            render_running_apps(&ui, &follow);

            let tag = link.send(Command::SetApps { apps: next.apps });
            follow.pending.push((tag, "Danh sách ứng dụng".to_string()));
        });
    }

    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_app_add(move || {
            let Some(link) = &link else { return };
            let Some(ui) = weak.upgrade() else { return };
            let raw = ui.get_app_input().to_string();
            let Some(entry) = vpn_proto::AppEntry::from_raw(&raw) else {
                return;
            };

            let mut follow = follow.borrow_mut();
            let mut next = follow.settings.clone();
            // Local echo so the row appears before the daemon's snapshot. The
            // daemon's `sanitize()` drops a duplicate, and its next snapshot
            // then removes the row again — that is the correct feedback.
            if !next
                .apps
                .iter()
                .any(|a| a.as_raw().eq_ignore_ascii_case(entry.as_raw()))
            {
                next.apps.push(entry);
            }
            follow.settings = next.clone();
            set_app_rows(&ui, &next.apps);
            render_running_apps(&ui, &follow);
            ui.set_app_input("".into());

            let tag = link.send(Command::SetApps { apps: next.apps });
            follow.pending.push((tag, "Danh sách ứng dụng".to_string()));
        });
    }

    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_app_remove(move |value| {
            let Some(link) = &link else { return };
            let Some(ui) = weak.upgrade() else { return };
            let mut follow = follow.borrow_mut();
            let mut next = follow.settings.clone();
            next.apps.retain(|a| a.as_raw() != value.as_str());
            follow.settings = next.clone();
            set_app_rows(&ui, &next.apps);
            render_running_apps(&ui, &follow);

            let tag = link.send(Command::SetApps { apps: next.apps });
            follow.pending.push((tag, "Danh sách ứng dụng".to_string()));
        });
    }

    // ---- settings ----
    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_toggle_setting(move |name, value| {
            let Some(link) = &link else { return };
            let mut follow = follow.borrow_mut();
            let mut next = follow.settings.clone();
            match name.as_str() {
                "auto_reconnect" => next.auto_reconnect = value,
                "auto_start" => next.auto_start = value,
                "tun" => next.tun = value,
                other => {
                    tracing::warn!(setting = %other, "bỏ qua công tắc không nhận ra");
                    return;
                }
            }
            follow.settings = next.clone();
            // Optimistic update: the daemon echoes the value back in the next
            // snapshot, which corrects this if it refuses.
            if let Some(ui) = weak.upgrade() {
                apply_toggle_echo(&ui, name.as_str(), value);
                let label = match name.as_str() {
                    "auto_reconnect" => "Tự động kết nối lại",
                    "tun" => "Chế độ TUN",
                    "auto_start" => "Khởi động cùng Windows",
                    _ => "Cài đặt",
                };
                follow.toast.show(
                    &ui,
                    &format!("{label}: {}", if value { "Đã bật" } else { "Đã tắt" }),
                    false,
                );
            }
            let tag = link.send(Command::SetSettings { settings: next });
            follow.pending.push((tag, "Lưu cài đặt".to_string()));
        });
    }

    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_set_route_mode(move |mode| {
            let Some(link) = &link else { return };
            let mut follow = follow.borrow_mut();
            let mut next = follow.settings.clone();
            next.mode = match mode {
                1 => RouteMode::SelectedOnly,
                2 => RouteMode::BypassSelected,
                _ => RouteMode::All,
            };
            follow.settings = next.clone();
            if let Some(ui) = weak.upgrade() {
                ui.set_route_mode(mode);
                if mode == 0 {
                    ui.set_app_picker_open(false);
                }
                let label = match mode {
                    1 => "Chỉ app chọn",
                    2 => "Bỏ qua app",
                    _ => "Toàn bộ",
                };
                follow
                    .toast
                    .show(&ui, &format!("Chế độ định tuyến: {label}"), false);
            }
            let tag = link.send(Command::SetSettings { settings: next });
            follow.pending.push((tag, "Chế độ định tuyến".to_string()));
        });
    }

    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_set_theme(move |light| {
            let mut follow = follow.borrow_mut();
            follow.prefs.light_theme = Some(light);
            follow.prefs.save();
            follow.hold_theme(light);

            let mut next = follow.settings.clone();
            next.theme = if light {
                vpn_proto::Theme::Light
            } else {
                vpn_proto::Theme::Dark
            };
            follow.settings = next.clone();
            // Repaint immediately even when the service pipe is offline; when
            // connected, also persist into the service's Settings document.
            if let Some(ui) = weak.upgrade() {
                ui.set_light_theme(light);
                ui.global::<Palette>().set_light(light);
                follow.toast.show(
                    &ui,
                    if light {
                        "Đã chuyển sang chế độ Sáng (Minimalist)"
                    } else {
                        "Đã chuyển sang chế độ Tối (Obsidian Pulse)"
                    },
                    false,
                );
            }
            if let Some(link) = &link {
                let tag = link.send(Command::SetSettings { settings: next });
                follow.pending.push((tag, "Giao diện".to_string()));
            }
        });
    }

    // ---- account ----
    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_activate(move |key| {
            let Some(link) = &link else { return };
            let key = key.trim().to_string();
            if key.is_empty() {
                if let Some(ui) = weak.upgrade() {
                    ui.set_error_text("Key không được để trống".into());
                }
                return;
            }
            let tag = link.send(Command::Activate { key });
            follow
                .borrow_mut()
                .pending
                .push((tag, "Kích hoạt".to_string()));
        });
    }

    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_logout(move || {
            let Some(link) = &link else { return };
            if let Some(ui) = weak.upgrade() {
                ui.set_key_input("".into());
            }
            let tag = link.send(Command::Logout);
            follow
                .borrow_mut()
                .pending
                .push((tag, "Đăng xuất".to_string()));
        });
    }

    {
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_copy_account(move || {
            let Some(ui) = weak.upgrade() else { return };
            let text = ui.get_account_id().to_string();
            if text.is_empty() || text == "—" {
                return;
            }
            let ok = crate::win::copy_text(&ui, &text);
            let mut follow = follow.borrow_mut();
            if ok {
                follow
                    .toast
                    .show(&ui, &format!("Đã sao chép Mã tài khoản: {text}"), false);
            } else {
                follow
                    .toast
                    .show(&ui, "Không thể sao chép Mã tài khoản", true);
            }
        });
    }

    // ---- maintenance ----
    {
        let link = link.clone();
        let weak = weak.clone();
        let follow = follow.clone();
        ui.on_check_update(move || {
            let Some(link) = &link else { return };
            if let Some(ui) = weak.upgrade() {
                ui.set_update_busy(true);
            }
            let tag = link.send(Command::CheckUpdate);
            follow
                .borrow_mut()
                .pending
                .push((tag, "Kiểm tra cập nhật".to_string()));
        });
    }

    {
        let link = link.clone();
        let follow = follow.clone();
        ui.on_apply_update(move || {
            let Some(link) = &link else { return };
            let tag = link.send(Command::ApplyUpdate);
            follow
                .borrow_mut()
                .pending
                .push((tag, APPLY_UPDATE_LABEL.to_string()));
        });
    }

    {
        let link = link.clone();
        let follow = follow.clone();
        ui.on_export_diagnostics(move || {
            let Some(link) = &link else { return };
            let tag = link.send(Command::ExportDiagnostics);
            follow
                .borrow_mut()
                .pending
                .push((tag, "Xuất chẩn đoán".to_string()));
        });
    }
}

/// Fire connect or disconnect from outside the view (tray menu).
///
/// Explicit rather than a toggle: the tray says "Kết nối" and "Ngắt kết nối",
/// and a user who picks the same item twice must not get the opposite of what
/// they asked for.
pub fn send_connect(ui: &AppWindow, follow: &mut Follow, link: &Link, connect: bool) {
    if ui.get_busy() {
        return;
    }
    let label = if connect {
        "Kết nối"
    } else {
        "Ngắt kết nối"
    };
    let tag = link.send(if connect {
        Command::Connect
    } else {
        Command::Disconnect
    });
    follow.pending.push((tag, label.to_string()));
}

/// Mirror one toggle so the switch does not lag a round trip.
fn apply_toggle_echo(ui: &AppWindow, name: &str, value: bool) {
    match name {
        "auto_reconnect" => ui.set_auto_reconnect(value),
        "auto_start" => ui.set_auto_start(value),
        "tun" => ui.set_tun_mode(value),
        _ => {}
    }
}

/// Set the error line only when the text actually changes.
fn set_if_changed(ui: &AppWindow, text: &str) {
    if ui.get_error_text() != text {
        ui.set_error_text(text.into());
    }
}

fn phase(snapshot: &Snapshot) -> Phase {
    match snapshot.state {
        VpnState::Connected => Phase::Protected,
        VpnState::Connecting
        | VpnState::Reconnecting
        | VpnState::Disconnecting
        | VpnState::Activating => Phase::Busy,
        VpnState::Failed | VpnState::Blocked => Phase::Fault,
        VpnState::Idle => Phase::Idle,
    }
}

fn status_text(snapshot: &Snapshot, phase: Phase) -> String {
    match phase {
        Phase::Protected => format!(
            "Đã bảo vệ · {}",
            uptime(snapshot.connected_since_unix, now_unix())
        ),
        Phase::Busy => match snapshot.state {
            VpnState::Disconnecting => "Đang ngắt kết nối...".into(),
            VpnState::Activating => "Đang kích hoạt thiết bị...".into(),
            VpnState::Reconnecting => match snapshot.retry_in_secs {
                Some(s) => format!("Đang kết nối lại sau {s}s (lần {})", snapshot.retry_attempt),
                None => "Đang kết nối lại...".into(),
            },
            _ => "Đang mã hóa đường hầm...".into(),
        },
        Phase::Fault => match snapshot.state {
            VpnState::Blocked => "Bản quyền bị chặn".into(),
            _ => "Kết nối thất bại".into(),
        },
        Phase::Idle => "Chưa được bảo vệ".into(),
    }
}

fn uptime(since: Option<u64>, now: u64) -> String {
    let Some(since) = since else {
        return "00:00:00".to_string();
    };
    let secs = now.saturating_sub(since);
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn key_hint(license: &LicenseInfo) -> String {
    license
        .key_hint
        .as_deref()
        .filter(|k| !k.is_empty())
        .unwrap_or("—")
        .to_string()
}

/// Short protocol tag (`VS`, `HY`, `WG`, ...) for a managed node.
///
/// Server-driven first: prefers `node.protocol_tag`, then maps `node.protocol`
/// (including any future protocol name uppercased up to 5 chars), and only falls
/// back to node ID conventions when talking to an older server that omitted
/// protocol metadata.
fn node_protocol_short(node: &vpn_proto::Node) -> Option<String> {
    if let Some(tag) = node
        .protocol_tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(tag.to_ascii_uppercase());
    }
    if let Some(raw) = node
        .protocol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(match raw.to_ascii_lowercase().as_str() {
            "vless" | "vs" => "VS".to_string(),
            "hysteria2" | "hy2" | "hy" => "HY".to_string(),
            "wireguard" | "wg" => "WG".to_string(),
            "trojan" | "tr" => "TR".to_string(),
            "shadowsocks" | "ss" => "SS".to_string(),
            "http" | "https" => "HTTP".to_string(),
            "socks" | "socks5" => "SOCKS".to_string(),
            // The native tunnel. Spelled out rather than falling through to the generic
            // truncation below, which would render `MIRAG` from `mirage-x`.
            "mirage" | "mirage-x" | "mx" => "MX".to_string(),
            other => other
                .chars()
                .take(5)
                .collect::<String>()
                .to_ascii_uppercase(),
        });
    }
    match node.id.to_ascii_lowercase().as_str() {
        "vn-hanoi-1" => Some("VS".to_string()),
        "vn-hanoi-2" => Some("HY".to_string()),
        "vn-hanoi-3" | "vn-hcm-1" => Some("WG".to_string()),
        id if id.contains("-mx-") || id.ends_with("-mx") || id.contains("mirage") => {
            Some("MX".to_string())
        }
        id if id.contains("-wg-") || id.ends_with("-wg") => Some("WG".to_string()),
        id if id.contains("-hy-") || id.contains("hysteria") => Some("HY".to_string()),
        id if id.contains("-vs-") || id.contains("vless") => Some("VS".to_string()),
        _ => None,
    }
}

/// Concise, user-facing transport description paired with the protocol badge.
fn protocol_detail(short: &str) -> Option<&'static str> {
    match short {
        "VS" => Some("VLESS · Ổn định, vượt tường lửa"),
        "HY" => Some("Hysteria2 · Tốc độ cao"),
        "WG" => Some("WireGuard · Độ trễ thấp, VoIP"),
        "TR" => Some("Trojan · Mã hóa TLS"),
        "SS" => Some("Shadowsocks · Nhẹ, tối ưu"),
        "MX" => Some("MIRAGE-X · QUIC + TLS 1.3, tự đổi carrier"),
        _ => None,
    }
}

/// Pretty city label for the subtitle line (`HoChiMinh` → `TP.HCM`, `HongKong` → `Hong Kong`).
fn display_city(city: &str) -> &str {
    match city.trim() {
        "Hanoi" => "Hà Nội",
        "HoChiMinh" => "TP.HCM",
        "HongKong" => "Hong Kong",
        other => other,
    }
}

/// Subtitle under a server name. Uses the server-supplied `subtitle` verbatim
/// when present so the VPS can push custom labels without an app release.
fn node_subtitle(node: &vpn_proto::Node, proto_short: Option<&str>) -> String {
    if let Some(custom) = node
        .subtitle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return custom.to_string();
    }
    let city = node
        .city
        .as_deref()
        .map(display_city)
        .filter(|s| !s.is_empty());
    let detail = proto_short.and_then(protocol_detail).or_else(|| {
        node.protocol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });
    [city, detail]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Country badge for a node: prefers server-supplied `country_code`, then
/// derives from `country` or `name`.
fn node_country_code(node: &vpn_proto::Node) -> String {
    if let Some(code) = node
        .country_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return code
            .chars()
            .take(3)
            .collect::<String>()
            .to_ascii_uppercase();
    }
    country_code(node.country.as_deref().unwrap_or(&node.name))
}

/// Two-letter ISO chip text from a country name the server supplied.
///
/// Maps well-known regions (`Vietnam` → `VN`, `Hong Kong` → `HK`, ...) and
/// falls back to the first two alphanumeric characters for unknown names.
fn country_code(country: &str) -> String {
    match country.trim().to_ascii_lowercase().as_str() {
        "vietnam" | "viet nam" | "việt nam" => return "VN".to_string(),
        "hong kong" | "hongkong" => return "HK".to_string(),
        "singapore" => return "SG".to_string(),
        "japan" => return "JP".to_string(),
        "united states" | "usa" => return "US".to_string(),
        "germany" => return "DE".to_string(),
        _ => {}
    }
    country
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(2)
        .collect::<String>()
        .to_uppercase()
}

/// Human-readable byte counter for the session traffic row (`0 B`, `12.4 MB`, `1.28 GB`).
fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Format an ISO-8601 timestamp (e.g. `2034-10-28T08:00:00.000Z`) as local time
/// in `HH:mm:ss dd/MM/yyyy`. Returns `"—"` when absent/empty, and preserves the
/// raw string if it cannot be parsed.
fn format_timestamp(raw: Option<&str>) -> String {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "—".to_string();
    };
    let Some((y, m, d, hh, mm, ss, offset_secs)) = parse_iso8601(s) else {
        return s.to_string();
    };
    let utc_secs = civil_to_unix(y, m, d, hh, mm, ss) - offset_secs;
    let (ly, lm, ld, lhh, lmm, lss) = unix_to_local(utc_secs);
    format!("{lhh:02}:{lmm:02}:{lss:02} {ld:02}/{lm:02}/{ly:04}")
}

/// Parse `YYYY-MM-DD[T| ]HH:MM:SS[.fff][Z|+HH:MM|-HH:MM]` or date-only `YYYY-MM-DD`.
fn parse_iso8601(s: &str) -> Option<(i32, u32, u32, u32, u32, u32, i64)> {
    // ISO-8601 is ASCII. Refusing anything else up front is what makes the byte
    // slicing below safe: every index is checked to be in range, but a
    // multi-byte character on one of those indices would still panic on the
    // slice boundary, and this string comes straight from the server's JSON.
    if !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i32 = s[0..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    if b.len() == 10 {
        return Some((y, m, d, 0, 0, 0, 0));
    }
    if b.len() < 19
        || (b[10] != b'T' && b[10] != b't' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let hh: u32 = s[11..13].parse().ok()?;
    let mm: u32 = s[14..16].parse().ok()?;
    let ss: u32 = s[17..19].parse().ok()?;
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        rest = &after_dot[frac_len..];
    }
    let offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else if rest.len() >= 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let sign: i64 = if rest.starts_with('-') { -1 } else { 1 };
        let oh: i64 = rest[1..3].parse().ok()?;
        let om: i64 = rest[4..6].parse().ok()?;
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    Some((y, m, d, hh, mm, ss.min(59), offset_secs))
}

/// Howard Hinnant's civil-from-days / days-from-civil algorithm (exact across
/// all Gregorian dates, no external crates needed).
fn civil_to_unix(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(m) + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss)
}

fn unix_to_civil(unix: i64) -> (i32, u32, u32, u32, u32, u32) {
    let days = unix.div_euclid(86_400);
    let sod = unix.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + i64::from(m <= 2);
    (
        y as i32,
        m as u32,
        d as u32,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60,
    )
}

/// Convert a UTC Unix timestamp to local wall-clock time via Windows
/// `SystemTimeToTzSpecificLocalTime` (falls back to UTC on non-Windows).
fn unix_to_local(utc_secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    let (y, m, d, hh, mm, ss) = unix_to_civil(utc_secs);
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        use windows_sys::Win32::System::Time::SystemTimeToTzSpecificLocalTime;

        if (1601..=30827).contains(&y) {
            let utc_st = SYSTEMTIME {
                wYear: y as u16,
                wMonth: m as u16,
                wDayOfWeek: 0,
                wDay: d as u16,
                wHour: hh as u16,
                wMinute: mm as u16,
                wSecond: ss as u16,
                wMilliseconds: 0,
            };
            let mut local_st = SYSTEMTIME::default();
            // SAFETY: passing valid pointers to initialized/output `SYSTEMTIME`;
            // NULL timezone uses the machine's current local timezone.
            let ok = unsafe {
                SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc_st, &mut local_st)
            };
            if ok != 0 {
                return (
                    i32::from(local_st.wYear),
                    u32::from(local_st.wMonth),
                    u32::from(local_st.wDay),
                    u32::from(local_st.wHour),
                    u32::from(local_st.wMinute),
                    u32::from(local_st.wSecond),
                );
            }
        }
    }
    (y, m, d, hh, mm, ss)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpn_proto::UpdateStatus;

    fn status(available: Option<&str>) -> UpdateStatus {
        UpdateStatus {
            current_version: "2.0.0".into(),
            available_version: available.map(|v| v.to_string()),
            ..UpdateStatus::default()
        }
    }

    #[test]
    fn update_card_reports_newest_when_nothing_is_known() {
        let view = UpdateView::of(&status(None));
        assert_eq!(view.kind, 0);
        assert_eq!(view.badge, "Mới nhất");
        assert_eq!(view.progress, 0.0);
    }

    #[test]
    fn update_card_prefers_error_over_a_stale_available_version() {
        // The updater leaves `available_version` set after a failed download, so
        // ordering these two backwards shows "Có bản mới" over an error.
        let update = UpdateStatus {
            available_version: Some("2.0.1".into()),
            error: Some("chữ ký không hợp lệ".into()),
            ..status(None)
        };
        let view = UpdateView::of(&update);
        assert_eq!(view.kind, 4);
        assert_eq!(view.badge, "Lỗi");
        assert_eq!(view.copy, "chữ ký không hợp lệ");
    }

    #[test]
    fn update_card_offers_install_before_reporting_a_download() {
        // `ready_to_install` and `downloading` can both be set for one frame
        // while the tracker flips over; the installer is the useful action.
        let update = UpdateStatus {
            available_version: Some("2.0.1".into()),
            ready_to_install: true,
            downloading: true,
            ..status(None)
        };
        let view = UpdateView::of(&update);
        assert_eq!(view.kind, 3);
        assert!(view.copy.contains("2.0.1"));
    }

    #[test]
    fn download_progress_is_clamped_and_has_an_unknown_state() {
        let known = UpdateStatus {
            available_version: Some("2.0.1".into()),
            downloading: true,
            downloaded_bytes: 150,
            total_bytes: Some(100),
            ..status(None)
        };
        assert_eq!(UpdateView::of(&known).progress, 1.0);

        let unknown = UpdateStatus {
            downloading: true,
            total_bytes: None,
            ..status(None)
        };
        // A tiny non-zero bar, so the row does not look stalled at 0 %.
        assert_eq!(UpdateView::of(&unknown).progress, 0.08);
    }

    #[test]
    fn country_code_maps_known_regions_and_falls_back() {
        assert_eq!(country_code("Vietnam"), "VN");
        assert_eq!(country_code("Hong Kong"), "HK");
        assert_eq!(country_code("singapore"), "SG");
        assert_eq!(country_code("Atlantis"), "AT");
        assert_eq!(country_code(""), "");
    }

    #[test]
    fn node_protocol_and_subtitle_format_cleanly() {
        let vn1 = vpn_proto::Node {
            id: "vn-hanoi-1".into(),
            name: "VN - Hà Nội 1".into(),
            country: Some("Vietnam".into()),
            country_code: None,
            city: Some("Hanoi".into()),
            protocol: Some("vless".into()),
            protocol_tag: None,
            subtitle: None,
            recommended: true,
            priority: None,
        };
        assert_eq!(node_protocol_short(&vn1).as_deref(), Some("VS"));
        assert_eq!(
            node_subtitle(&vn1, Some("VS")),
            "Hà Nội · VLESS · Ổn định, vượt tường lửa"
        );

        let hcm = vpn_proto::Node {
            id: "vn-hcm-1".into(),
            name: "VN - HCM".into(),
            country: Some("Vietnam".into()),
            country_code: None,
            city: Some("HoChiMinh".into()),
            protocol: None,
            protocol_tag: None,
            subtitle: None,
            recommended: false,
            priority: None,
        };
        assert_eq!(node_protocol_short(&hcm).as_deref(), Some("WG"));
        assert_eq!(
            node_subtitle(&hcm, Some("WG")),
            "TP.HCM · WireGuard · Độ trễ thấp, VoIP"
        );

        // Server-supplied metadata overrides client defaults without an app update.
        let future = vpn_proto::Node {
            id: "jp-tokyo-9".into(),
            name: "JP - Tokyo 9".into(),
            country: Some("Japan".into()),
            country_code: Some("JP".into()),
            city: Some("Tokyo".into()),
            protocol: Some("tuic".into()),
            protocol_tag: Some("TUIC".into()),
            subtitle: Some("Tokyo · TUIC v5 · Băng thông cao".into()),
            recommended: false,
            priority: None,
        };
        assert_eq!(node_country_code(&future), "JP");
        assert_eq!(node_protocol_short(&future).as_deref(), Some("TUIC"));
        assert_eq!(
            node_subtitle(&future, Some("TUIC")),
            "Tokyo · TUIC v5 · Băng thông cao"
        );
    }

    #[test]
    fn a_mirage_node_is_badged_mx_whatever_field_it_arrives_in() {
        // The list comes from the server, and it may name the protocol, tag it, or say
        // nothing at all. All three must land on the same badge, because the detail line and
        // the VoIP behaviour hint both key off it.
        let by_protocol = vpn_proto::Node {
            id: "vn-hanoi-9".into(),
            name: "VN - Hà Nội 9 (MIRAGE-X)".into(),
            country: Some("Vietnam".into()),
            country_code: None,
            city: Some("Hanoi".into()),
            protocol: Some("mirage".into()),
            protocol_tag: None,
            subtitle: None,
            recommended: false,
            priority: None,
        };
        assert_eq!(node_protocol_short(&by_protocol).as_deref(), Some("MX"));
        assert_eq!(
            node_subtitle(&by_protocol, Some("MX")),
            "Hà Nội · MIRAGE-X · QUIC + TLS 1.3, tự đổi carrier"
        );

        let tagged = vpn_proto::Node {
            protocol_tag: Some("mx".into()),
            ..by_protocol.clone()
        };
        assert_eq!(node_protocol_short(&tagged).as_deref(), Some("MX"));

        let by_id = vpn_proto::Node {
            id: "vn-hanoi-3-mx".into(),
            protocol: None,
            protocol_tag: None,
            ..by_protocol
        };
        assert_eq!(node_protocol_short(&by_id).as_deref(), Some("MX"));

        // The daemon's side of the same fact, so the two cannot disagree about what "MX" is.
        assert_eq!(
            vpn_proto::Protocol::from_scheme("mirage://h:443").label(),
            "MX"
        );
        assert!(vpn_proto::Protocol::from_scheme("mirage://h:443").is_native());
        assert!(
            !vpn_proto::Protocol::from_scheme("vless://u@h:443").is_native(),
            "sing-box vẫn tự nối các link cũ"
        );
    }

    #[test]
    fn split_apps_keep_paths_and_names_apart() {
        // The badge in the view depends on this classification, and the daemon
        // matches a bare name by file name but a path exactly.
        assert!(matches!(
            vpn_proto::AppEntry::from_raw(r"C:\Program Files\App\app.exe"),
            Some(vpn_proto::AppEntry::Path(_))
        ));
        assert!(matches!(
            vpn_proto::AppEntry::from_raw("chrome.exe"),
            Some(vpn_proto::AppEntry::Name(_))
        ));
        assert!(vpn_proto::AppEntry::from_raw("   ").is_none());
    }

    #[test]
    fn timestamp_formats_as_hh_mm_ss_dd_mm_yyyy() {
        assert_eq!(format_timestamp(None), "—");
        assert_eq!(format_timestamp(Some("   ")), "—");
        assert_eq!(format_timestamp(Some("not-a-date")), "not-a-date");

        // Verify civil/unix round-trip and shape `HH:mm:ss dd/MM/yyyy` (19 chars).
        let formatted = format_timestamp(Some("2034-10-28T08:00:00.000Z"));
        assert_eq!(formatted.len(), 19, "got {formatted}");
        assert_eq!(&formatted[2..3], ":");
        assert_eq!(&formatted[5..6], ":");
        assert_eq!(&formatted[8..9], " ");
        assert_eq!(&formatted[11..12], "/");
        assert_eq!(&formatted[14..15], "/");
        assert!(formatted.ends_with("/2034"), "got {formatted}");

        // Exact UTC round-trip check independent of host timezone.
        let unix = civil_to_unix(2034, 10, 28, 8, 0, 0);
        assert_eq!(unix_to_civil(unix), (2034, 10, 28, 8, 0, 0));
    }

    #[test]
    fn a_timestamp_with_a_non_ascii_field_does_not_panic() {
        // `format_timestamp` feeds the expiry/activated-at card directly from
        // whatever the server put in the license JSON, and that value is also
        // persisted in state.json. The parser slices by byte index, so a
        // multi-byte character sitting on one of those indices used to abort the
        // UI thread while it was drawing the snapshot.
        for raw in [
            "2024-01-\u{20ac}024",
            "2024-01-0\u{20ac}",
            "2024-01-01T00:00:00+\u{20ac}\u{20ac}",
            "2024-01-01T00:00:00.000\u{20ac}",
        ] {
            let out = format_timestamp(Some(raw));
            assert_eq!(out, raw, "không parse được thì phải trả nguyên chuỗi");
        }
    }

    #[test]
    fn migration_only_marks_done_after_a_successful_reply() {
        let mut follow = Follow::new();
        follow.track_migration(7, "giữ thiết bị cũ, 1 hồ sơ, 0 ứng dụng định tuyến".into());
        // Unrelated command replies must leave the migration tracking intact.
        assert!(follow.finish_migration(99, true).is_none());
        // A daemon error clears tracking without requesting `mark_done`.
        let failed = follow.finish_migration(7, false);
        assert_eq!(
            failed,
            Some((
                "giữ thiết bị cũ, 1 hồ sơ, 0 ứng dụng định tuyến".into(),
                false
            ))
        );
        assert!(follow.finish_migration(7, true).is_none());

        follow.track_migration(8, "giữ thiết bị cũ".into());
        assert_eq!(
            follow.finish_migration(8, true),
            Some(("giữ thiết bị cũ".into(), true))
        );
    }
}
