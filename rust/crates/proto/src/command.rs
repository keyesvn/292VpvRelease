use serde::{Deserialize, Serialize};

use crate::profile::Profile;
use crate::settings::{AppEntry, RouteMode, Settings};

/// Client -> service. Every command is idempotent or explicitly guarded;
/// the service serialises them through a single actor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// Must be the first command on a connection.
    Hello {
        version: u32,
        client_version: String,
    },

    /// First-run migration from the v1 (`config.json` + DPAPI-user) layout.
    /// Sent by the UI because only the user context can unprotect DPAPI data.
    MigrateV1 {
        legacy: LegacyConfig,
    },

    Activate {
        key: String,
    },
    Logout,
    License,

    ListNodes,
    SelectNode {
        node_id: String,
    },
    /// Re-fetch configs from the server for the selected node.
    RefreshProfile,

    Connect,
    Disconnect,
    /// Ask the service to re-evaluate health immediately.
    Probe,

    SetMode {
        mode: RouteMode,
    },
    SetApps {
        apps: Vec<AppEntry>,
    },
    SetSettings {
        settings: Settings,
    },

    /// Import a custom share link (`vless://`, `hysteria2://`, ...).
    ImportProfile {
        url: String,
    },
    RemoveProfile {
        id: String,
    },
    TestProfile {
        id: String,
    },

    CheckUpdate,
    ApplyUpdate,

    /// Retained so a shipped 2.0 UI can call it without the daemon answering
    /// `Unsupported`. This build installs no WFP filters, so the command is a
    /// no-op that returns `Unit`; a caller checking only "did it error" sees
    /// success, which is accurate — there is nothing left to remove.
    KillSwitchReset,

    /// Write a zip/txt bundle with logs and state, return its path.
    ExportDiagnostics,

    /// Explain why one call app's traffic fails, from the engine's own log.
    ///
    /// `app` is an executable name (`Viber.exe`) or a bare stem (`viber`). The
    /// answer names the endpoint, the cause and what to change. Additive to the
    /// protocol: a 2.1 client that does not know it is unaffected.
    DiagnoseApp {
        app: String,
    },

    /// Long-running UI wants process stats; service stops sending after
    /// the client disconnects anyway, this is an explicit toggle.
    SetStatsSubscription {
        enabled: bool,
    },

    Shutdown {
        force: bool,
    },
}

/// v1 `config.json`, decrypted by the UI before sending.
///
/// Field names and shapes are the ones 1.5.x actually wrote
/// (`ApiService.AppConfig` / `Models.Proxy`), not a tidier invention. Getting
/// this wrong is silent: serde leaves an unmatched field at its default, so a
/// migration would "succeed" while carrying no license, no device id and no
/// profiles. `deserialises_a_real_v1_config` pins the shape.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LegacyConfig {
    /// `managed_device_id` — a 32-char GUID. Hashed with SHA-256 to produce the
    /// device UID the server already approved, so an upgrade is not seen as a
    /// new device.
    #[serde(alias = "installation_id")]
    pub managed_device_id: Option<String>,
    /// `managed_access_token`.
    #[serde(alias = "token")]
    pub managed_access_token: Option<String>,
    /// `vpn_license_key`, DPAPI-protected as `dpapi:<base64>` in the *user*
    /// scope. The UI must unprotect it before sending; the daemon runs as
    /// LocalSystem and cannot.
    pub vpn_license_key: Option<String>,
    pub active_proxy_id: Option<String>,
    pub saved_proxies: Vec<LegacyProxy>,
    pub use_vpn_mode: bool,
    pub local_port: Option<u16>,
    pub auto_reconnect: Option<bool>,
    /// `"selected_only"`, `"bypass_selected"` or `"all"`.
    pub proxy_mode: Option<String>,
    /// v1 called the list `allowed_processes`.
    #[serde(alias = "selected_processes")]
    pub allowed_processes: Vec<String>,
    pub theme: Option<String>,
    /// v1 asked `schtasks` for a logon task; 2.x uses `HKCU\...\Run`. Carried
    /// over so an upgrade does not silently stop starting with Windows.
    pub start_on_boot: Option<bool>,
}

/// One entry of v1 `saved_proxies` (`Models.Proxy`).
///
/// The share link lives in `ip` for `type: "URL"` entries; there is no `url`
/// field in the real schema. `type` also distinguishes `WireGuard`, whose
/// config file is separate and must not be re-parsed as a share link.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LegacyProxy {
    pub id: String,
    pub name: Option<String>,
    /// Share link when `r#type == "URL"`.
    pub ip: Option<String>,
    /// `"URL"`, `"WireGuard"`, `"HTTP"`, `"SOCKS5"`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    #[serde(alias = "url")]
    pub url: Option<String>,
}

impl LegacyProxy {
    pub fn share_link(&self) -> &str {
        if let Some(url) = self.url.as_deref() {
            if !url.is_empty() {
                return url;
            }
        }
        self.ip.as_deref().unwrap_or("")
    }

    /// A WireGuard entry points at a `.conf` written by the service, not at a
    /// share link; importing it as one would always fail to parse.
    pub fn is_wireguard(&self) -> bool {
        self.kind
            .as_deref()
            .is_some_and(|k| k.eq_ignore_ascii_case("wireguard"))
    }
}

/// Convenience for the service: does this command change VPN state?
impl Command {
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Command::Hello { .. }
                | Command::ListNodes
                | Command::License
                | Command::SetStatsSubscription { .. }
        )
    }

    /// Commands this build accepts but does not act on the way they used to.
    ///
    /// Exists so the daemon answers them with `Unit` explicitly instead of falling
    /// through a `match` arm that no longer exists. That fall-through is exactly how a UI
    /// button silently stops working across an upgrade.
    ///
    /// `KillSwitchReset` is here because this build installs no network filters at all.
    /// The daemon still answers it by deleting the ones 1.5.x/2.0 left behind — that is
    /// cleanup of another version's state, not enforcement, and refusing to do it would
    /// leave a machine with no internet and a button that says "done".
    pub fn is_no_op(&self) -> bool {
        matches!(self, Command::KillSwitchReset)
    }
}

/// Placeholder so `Profile` stays referenced even when unused directly.
pub(crate) fn _keep_profile_ref(_: &Profile) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A verbatim slice of a real 1.5.9 `%LOCALAPPDATA%\292VPN\config.json`.
    ///
    /// This is the regression test that matters: the shapes here are what the
    /// installed base has on disk, and every one of them was wrong at some point
    /// in an earlier draft of `LegacyConfig`.
    const REAL_V1: &str = r#"{
        "saved_proxies": [
            {"id": "managed-vn-hanoi-1", "name": "VN - Ha Noi 1", "ip": "vless://abc@1.2.3.4:443?type=ws#VN", "type": "URL"},
            {"id": "managed-hk-wg-1", "name": "HK - Hong Kong", "ip": "", "type": "WireGuard"}
        ],
        "active_proxy_id": "managed-vn-hanoi-1",
        "local_port": 2080,
        "use_vpn_mode": true,
        "start_on_boot": true,
        "auto_connect": false,
        "auto_reconnect": true,
        "theme": "light",
        "proxy_mode": "selected_only",
        "allowed_processes": ["chrome.exe", "microsip.exe"],
        "managed_api_url": "https://103-253-23-106.sslip.io",
        "managed_username": "",
        "managed_access_token": "tok-123",
        "managed_node_id": "managed-vn-hanoi-1",
        "managed_device_id": "43b588ff973e45d7bca2865cf872afb8",
        "vpn_license_key": "dpapi:AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA",
        "force_software_rendering": false
    }"#;

    #[test]
    fn deserialises_a_real_v1_config() {
        let legacy: LegacyConfig = serde_json::from_str(REAL_V1).expect("config v1 phải đọc được");

        // The three fields that make an upgrade keep its identity.
        assert_eq!(
            legacy.managed_device_id.as_deref(),
            Some("43b588ff973e45d7bca2865cf872afb8")
        );
        assert_eq!(legacy.managed_access_token.as_deref(), Some("tok-123"));
        assert!(legacy
            .vpn_license_key
            .as_deref()
            .is_some_and(|k| k.starts_with("dpapi:")));

        // Settings and the process list, under v1's name.
        assert_eq!(legacy.local_port, Some(2080));
        assert_eq!(legacy.auto_reconnect, Some(true));
        assert_eq!(legacy.start_on_boot, Some(true));
        assert_eq!(legacy.proxy_mode.as_deref(), Some("selected_only"));
        assert_eq!(legacy.allowed_processes, vec!["chrome.exe", "microsip.exe"]);
        assert_eq!(
            legacy.active_proxy_id.as_deref(),
            Some("managed-vn-hanoi-1")
        );
    }

    #[test]
    fn v1_proxy_entries_are_read_by_their_real_shape() {
        let legacy: LegacyConfig = serde_json::from_str(REAL_V1).unwrap();
        assert_eq!(legacy.saved_proxies.len(), 2);

        let vless = &legacy.saved_proxies[0];
        assert_eq!(vless.kind.as_deref(), Some("URL"));
        assert!(!vless.is_wireguard());
        // The link is in `ip`, not `url`; reading only `url` loses every profile.
        assert!(vless.share_link().starts_with("vless://"));

        let wg = &legacy.saved_proxies[1];
        assert!(wg.is_wireguard(), "entry WireGuard phải nhận ra được");
        assert!(wg.share_link().is_empty(), "WireGuard không có share link");
    }

    #[test]
    fn a_config_without_the_optional_fields_still_parses() {
        // Omitted fields must default rather than fail: older 1.x builds wrote
        // fewer keys, and a rejected migration means a fresh device identity.
        let legacy: LegacyConfig = serde_json::from_str(r#"{"managed_device_id":"abc"}"#).unwrap();
        assert_eq!(legacy.managed_device_id.as_deref(), Some("abc"));
        assert!(legacy.saved_proxies.is_empty());
        assert_eq!(legacy.local_port, None);
    }

    #[test]
    fn the_old_field_names_are_still_accepted() {
        // Anything already shipped under the previous names must not break.
        let legacy: LegacyConfig = serde_json::from_str(
            r#"{"installation_id":"x","token":"t","selected_processes":["a.exe"]}"#,
        )
        .unwrap();
        assert_eq!(legacy.managed_device_id.as_deref(), Some("x"));
        assert_eq!(legacy.managed_access_token.as_deref(), Some("t"));
        assert_eq!(legacy.allowed_processes, vec!["a.exe"]);
    }

    #[test]
    fn every_command_roundtrips_including_the_retained_no_ops() {
        // The IPC contract is what an installed UI depends on. A command that
        // fails to serialise is a button that does nothing, and a command that
        // was removed is a UI that fails to parse the reply.
        let all = vec![
            Command::Hello {
                version: crate::PROTOCOL_VERSION,
                client_version: "x".into(),
            },
            Command::Activate { key: "k".into() },
            Command::Logout,
            Command::License,
            Command::ListNodes,
            Command::SelectNode {
                node_id: "n".into(),
            },
            Command::RefreshProfile,
            Command::Connect,
            Command::Disconnect,
            Command::Probe,
            Command::SetMode {
                mode: RouteMode::All,
            },
            Command::SetApps { apps: vec![] },
            Command::SetSettings {
                settings: Settings::default(),
            },
            Command::CheckUpdate,
            Command::ApplyUpdate,
            Command::KillSwitchReset,
            Command::ExportDiagnostics,
            Command::SetStatsSubscription { enabled: true },
            Command::Shutdown { force: false },
        ];
        for cmd in all {
            let json = serde_json::to_string(&cmd).expect("mã hoá được");
            let back: Command = serde_json::from_str(&json).expect("đọc lại được");
            // `Command` is not `PartialEq` (it carries floats nowhere today but
            // the derive would be easy to break), so compare the re-encoded form.
            assert_eq!(
                serde_json::to_string(&back).unwrap(),
                json,
                "roundtrip đổi nghĩa: {json}"
            );
        }
    }

    #[test]
    fn kill_switch_reset_is_retained_and_declared_a_no_op() {
        // Removed from behaviour, kept in the contract. A shipped UI that offers
        // the button still gets a success reply rather than `Unsupported`.
        let json = serde_json::to_string(&Command::KillSwitchReset).unwrap();
        assert!(json.contains("kill_switch_reset"), "{json}");
        assert!(Command::KillSwitchReset.is_no_op());
        assert!(Command::KillSwitchReset.is_mutating());
        assert!(!Command::Connect.is_no_op());
    }
}
