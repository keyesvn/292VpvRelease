use serde::{Deserialize, Serialize};

/// Split-tunnelling mode, matching v1 `proxy_mode`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    /// Everything through the tunnel.
    #[default]
    All,
    /// Only listed apps through the tunnel, rest direct.
    SelectedOnly,
    /// Listed apps direct, rest through the tunnel.
    BypassSelected,
}

impl RouteMode {
    pub fn as_v1_str(self) -> &'static str {
        match self {
            RouteMode::All => "all",
            RouteMode::SelectedOnly => "selected_only",
            RouteMode::BypassSelected => "bypass_selected",
        }
    }

    pub fn from_v1_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Some(RouteMode::All),
            "selected_only" => Some(RouteMode::SelectedOnly),
            "bypass_selected" => Some(RouteMode::BypassSelected),
            _ => None,
        }
    }
}

/// A split-tunnel entry. Bare names (`zalo.exe`) match by file name,
/// absolute paths match exactly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AppEntry {
    Name(String),
    Path(String),
}

impl AppEntry {
    /// v1 stored a flat string list; `\` or `/` means path.
    pub fn from_raw(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.contains('\\') || trimmed.contains('/') {
            Some(AppEntry::Path(trimmed.to_string()))
        } else {
            Some(AppEntry::Name(trimmed.to_string()))
        }
    }

    pub fn as_raw(&self) -> &str {
        match self {
            AppEntry::Name(v) | AppEntry::Path(v) => v,
        }
    }
}

/// Everything the user can change. Persisted in `%ProgramData%\292VPN\state.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub mode: RouteMode,
    pub apps: Vec<AppEntry>,
    pub local_port: u16,
    pub auto_reconnect: bool,
    pub auto_start: bool,
    /// Retained for wire compatibility; the daemon ignores it because there is
    /// no WFP filter set to keep armed. A UI that writes `true` here is not
    /// broken, it simply gets no additional protection.
    pub killswitch_always: bool,
    /// Retained for wire compatibility; see [`Settings::killswitch_always`].
    pub killswitch_persistent: bool,
    pub theme: Theme,
    pub tun: bool,
    pub active_profile_id: Option<String>,
    pub custom_profiles: Vec<crate::profile::Profile>,
    pub api_base_url: String,
}

/// Default API endpoint, decoded at runtime so the production host is not
/// stored in plaintext inside release `.rdata`.
pub fn default_api_base_url() -> String {
    crate::obf!("https://103-253-23-106.sslip.io")
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: RouteMode::All,
            apps: Vec::new(),
            local_port: 2080,
            // v1 defaulted to false without any UI, which silently turned a
            // sing-box crash into a dead session. Default on.
            auto_reconnect: true,
            auto_start: false,
            killswitch_always: false,
            killswitch_persistent: false,
            theme: Theme::Dark,
            tun: true,
            active_profile_id: None,
            custom_profiles: Vec::new(),
            api_base_url: default_api_base_url(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

impl Settings {
    /// Validate and clamp values coming from the UI.
    pub fn sanitize(&mut self) {
        if self.local_port == 0 {
            self.local_port = 2080;
        }
        if !self.api_base_url.starts_with("https://") {
            self.api_base_url = default_api_base_url();
        }
        self.api_base_url = self.api_base_url.trim_end_matches('/').to_string();
        // Dedupe app entries, case-insensitively.
        let mut seen = std::collections::HashSet::new();
        self.apps.retain(|a| {
            let k = a.as_raw().to_ascii_lowercase();
            !k.is_empty() && seen.insert(k)
        });
    }
}
