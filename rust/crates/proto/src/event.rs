use serde::{Deserialize, Serialize};

use crate::profile::Node;
use crate::settings::Settings;
use crate::{LicenseInfo, UpdateStatus};

/// Service -> client. Pushed unsolicited.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// Emitted whenever any field of [`Snapshot`] changes.
    Snapshot(Box<Snapshot>),
    /// Emitted at most once per second while stats subscription is on.
    Stats(Stats),
    /// Emitted only while stats subscription is on.
    Processes(Vec<ProcessStat>),
    /// Download progress and the like.
    Update(UpdateStatus),
    /// One-off notification (toast).
    Notice { level: NoticeLevel, message: String },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NoticeLevel {
    Info,
    Warn,
    Error,
}

/// Complete, render-ready state. The UI never asks follow-up questions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub state: VpnState,
    /// `true` when a session token is stored.
    ///
    /// Separate from [`LicenseInfo::key_hint`] on purpose: a machine migrated
    /// from 1.x has a working token but no licence payload until the first
    /// heartbeat returns, and gating the UI on the licence alone would show the
    /// activation screen to a user who is already activated.
    pub activated: bool,
    pub engine: EngineState,
    /// Retained for wire compatibility with the shipped 2.0 UI.
    ///
    /// This build installs no WFP filters, so the daemon always reports
    /// [`KillSwitchState::Off`]. The field is not removed because `Snapshot` is
    /// deserialised whole: dropping it would make an installed UI fail to render
    /// the state screen at all, which is a worse outcome than one inert field.
    pub kill_switch: KillSwitchState,
    pub adapter_up: bool,
    pub handshake_age_secs: Option<u64>,
    pub probe_ok: bool,
    pub probe_failures: u32,
    pub latency_ms: Option<u32>,
    pub connected_since_unix: Option<u64>,
    pub retry_attempt: u32,
    pub retry_in_secs: Option<u32>,
    pub last_error: Option<String>,
    pub active_node: Option<Node>,
    pub nodes: Vec<Node>,
    pub active_profile_name: Option<String>,
    pub public_ip: Option<String>,
    pub protocol_label: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub settings: Settings,
    pub license: LicenseInfo,
    pub update: UpdateStatus,
    pub service_version: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnState {
    #[default]
    Idle,
    Activating,
    Connecting,
    Connected,
    Reconnecting,
    Disconnecting,
    Failed,
    /// License blocked/expired: engine stopped, kill switch may stay armed.
    Blocked,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    #[default]
    Stopped,
    Starting,
    Running,
    Exited,
}

/// Kill switch is fail-closed, so its states are explicit.
///
/// Deprecated in this build: MIRAGE-X carries traffic through a loopback SOCKS
/// boundary that sing-box already gates, so the daemon installs no WFP filters
/// and always reports [`KillSwitchState::Off`]. The enum is retained so the
/// shipped 2.0 UI deserialises a `Snapshot` unchanged; removing it would be a
/// breaking IPC change for a field that costs nothing to carry.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchState {
    /// No filters installed.
    #[default]
    Off,
    /// Filters installed, tunnel traffic allowed.
    Armed,
    /// Filters installed, everything but loopback/LAN/DHCP blocked.
    Blocking,
    /// Kill switch required but could not be installed (fail-open warning).
    Unavailable,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Stats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Bytes per second, already smoothed by the service.
    pub rx_rate: u64,
    pub tx_rate: u64,
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessStat {
    pub pid: u32,
    pub name: String,
    pub routed: Routed,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Routed {
    Proxy,
    Direct,
    Voip,
    WireGuard,
    Unknown,
}
