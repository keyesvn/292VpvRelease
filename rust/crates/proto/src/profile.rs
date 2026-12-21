use serde::{Deserialize, Serialize};

/// Node as returned by the account server (`GET /api/vpn/nodes`).
///
/// Server-driven metadata (`protocol_tag`, `subtitle`, `country_code`, ...)
/// lets the VPS add, rename, or annotate nodes without shipping an app update.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub protocol_tag: Option<String>,
    #[serde(default)]
    pub subtitle: Option<String>,
    #[serde(default)]
    pub recommended: bool,
    #[serde(default)]
    pub priority: Option<i64>,
}

/// What actually gets dialled. `Profile::url` covers every share link the
/// v1 client supported; `WireGuard` keeps the native path.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Profile {
    /// `vless://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`, `http(s)://`, `socks5://`
    Url {
        id: String,
        name: String,
        url: String,
    },
    /// Native WireGuard profile (from `POST /api/vpn/configs/issue`).
    WireGuard {
        id: String,
        name: String,
        node_id: String,
        config: String,
    },
}

impl Profile {
    pub fn id(&self) -> &str {
        match self {
            Profile::Url { id, .. } | Profile::WireGuard { id, .. } => id,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Profile::Url { name, .. } | Profile::WireGuard { name, .. } => name,
        }
    }

    pub fn protocol(&self) -> Protocol {
        match self {
            Profile::WireGuard { .. } => Protocol::WireGuard,
            Profile::Url { url, .. } => Protocol::from_scheme(url),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Vless,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Http,
    Socks,
    WireGuard,
    /// MIRAGE-X: the native tunnel of this build. It is not a share link in the
    /// `vless://` sense — a `mirage://` profile carries the node endpoint, the
    /// pinned certificate fingerprint and the attach identity, and is parsed by
    /// `mirage-session` rather than handed to sing-box as an outbound.
    MirageX,
    Unknown,
}

impl Protocol {
    pub fn from_scheme(url: &str) -> Self {
        let scheme = url
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or("")
            .to_ascii_lowercase();
        match scheme.as_str() {
            "vless" => Protocol::Vless,
            "trojan" => Protocol::Trojan,
            "ss" => Protocol::Shadowsocks,
            "hysteria2" | "hy2" => Protocol::Hysteria2,
            "http" | "https" => Protocol::Http,
            "socks" | "socks5" => Protocol::Socks,
            "wireguard" | "wg" => Protocol::WireGuard,
            "mirage" | "mirage-x" | "mx" => Protocol::MirageX,
            _ => Protocol::Unknown,
        }
    }

    /// Whether this protocol is carried by the native tunnel rather than by
    /// sing-box. The two paths have different health, stats and failover code,
    /// so the distinction is checked in one place instead of at every call site.
    pub fn is_native(self) -> bool {
        matches!(self, Protocol::MirageX)
    }

    /// Short label used by the dashboard ("VS", "HY", "WG", ...).
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Vless => "VS",
            Protocol::Trojan => "Trojan",
            Protocol::Shadowsocks => "SS",
            Protocol::Hysteria2 => "HY",
            Protocol::Http => "HTTP",
            Protocol::Socks => "SOCKS",
            Protocol::WireGuard => "WG",
            Protocol::MirageX => "MX",
            Protocol::Unknown => "?",
        }
    }
}
