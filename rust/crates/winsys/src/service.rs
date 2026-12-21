//! Windows service plumbing: SCM registration, running as a service, and the
//! tunnel-service names owned by the WireGuard driver.
//!
//! `windows-service` handles dispatch; this module keeps the type-level parts
//! (service name, tunnel naming, status mapping) so they can be tested and
//! reused by `xtask`.

use serde::{Deserialize, Serialize};
use vpn_proto::ErrorCode;

/// Service name. Kept identical to v1 so installer upgrades and existing
/// `sc config` entries keep working.
pub const SERVICE_NAME: &str = "292VPNService";
pub const SERVICE_DISPLAY: &str = "292VPN Service";
pub const SERVICE_DESCRIPTION: &str = "Quản lý kết nối VPN và cập nhật của 292VPN.";

/// Prefix shared with `vpn-core::engine::wireguard`.
pub const TUNNEL_SERVICE_PREFIX: &str = "WireGuardTunnel$";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    Service,
    Console,
}

/// Parse `--console`, `--purge-filters`, `--install`, `--uninstall`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliAction {
    RunService,
    RunConsole,
    /// Delete the WFP filters left behind by 1.5.x/2.0. This build installs none.
    PurgeFilters,
    Install,
    Uninstall,
    Help,
}

pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> CliAction {
    let mut action = CliAction::RunService;
    for arg in args.into_iter().skip(1) {
        match arg.trim() {
            "--console" => action = CliAction::RunConsole,
            // `--wfp-purge` is kept as an alias: an uninstaller script written for
            // 2.0 calls it, and a rescue path that exits with "unknown argument"
            // is worse than a stale flag name.
            "--purge-filters" | "--wfp-purge" => action = CliAction::PurgeFilters,
            "--install" => action = CliAction::Install,
            "--uninstall" => action = CliAction::Uninstall,
            "--help" | "-h" | "/?" => action = CliAction::Help,
            _ => {}
        }
    }
    action
}

pub const HELP_TEXT: &str = "\
292vpn-svc — dịch vụ 292VPN

  (không tham số)   chạy như Windows service
  --console         chạy ở foreground để gỡ lỗi
  --install         đăng ký service với SCM
  --uninstall       gỡ service khỏi SCM
  --purge-filters   xoá filter WFP bản cũ để lại (cứu mạng khẩn cấp)
  --help            hiện trợ giúp này
";

/// SCM tunnel service name for a WireGuard node id.
pub fn tunnel_service(node_id: &str) -> String {
    format!("{TUNNEL_SERVICE_PREFIX}{}", wg_tunnel_name(node_id))
}

/// Same naming rule as `vpn_singbox::wireguard::tunnel_name`. It is duplicated rather than
/// imported because `winsys` is the bottom layer and the sing-box supervisor is above it —
/// linking upward here would invert that as soon as the supervisor needs a pipe or an
/// adapter lookup. Both sides test the same string, which is what keeps the copy honest.
fn wg_tunnel_name(node_id: &str) -> String {
    let valid = !node_id.is_empty()
        && node_id.len() <= 18
        && node_id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !node_id.starts_with('-')
        && !node_id.ends_with('-');
    if valid {
        format!("292vpn-client-{node_id}")
    } else {
        "292vpn-client".to_string()
    }
}

/// Installation target for the service binary.
pub fn service_bin_path() -> std::path::PathBuf {
    crate::paths::service_exe()
}

/// Build the `sc create` argument list (used by `xtask` and the installer).
pub fn sc_create_args() -> Vec<String> {
    sc_create_args_for(&service_bin_path())
}

/// Same, for an explicit binary (e.g. a build-tree path during development).
pub fn sc_create_args_for(exe: &std::path::Path) -> Vec<String> {
    vec![
        "create".into(),
        SERVICE_NAME.into(),
        "binPath=".into(),
        format!("\"{}\"", exe.display()),
        "start=".into(),
        "auto".into(),
        "DisplayName=".into(),
        SERVICE_DISPLAY.into(),
    ]
}

pub fn sc_delete_args() -> Vec<String> {
    vec!["delete".into(), SERVICE_NAME.into()]
}

/// Map an SCM status to something a log line can read.
pub fn status_label(state: u32) -> &'static str {
    match state {
        1 => "stopped",
        2 => "start-pending",
        3 => "stop-pending",
        4 => "running",
        5 => "continue-pending",
        6 => "pause-pending",
        7 => "paused",
        _ => "unknown",
    }
}

/// A failure while starting the service is almost always a WFP or ACL problem,
/// so surface the reason rather than a generic exit code.
pub fn startup_error(reason: impl Into<String>) -> ErrorCode {
    ErrorCode::Internal(format!("service không khởi động được: {}", reason.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_console_flag() {
        let args = vec!["292vpn-svc.exe".to_string(), "--console".to_string()];
        assert_eq!(parse_args(args), CliAction::RunConsole);
    }

    #[test]
    fn parses_purge_flag() {
        let args = vec!["x".to_string(), "--purge-filters".to_string()];
        assert_eq!(parse_args(args), CliAction::PurgeFilters);
    }

    #[test]
    fn the_old_purge_flag_still_works() {
        // An uninstaller written for 2.0 passes this; the rescue path must not be
        // the thing that breaks on an upgrade.
        let args = vec!["x".to_string(), "--wfp-purge".to_string()];
        assert_eq!(parse_args(args), CliAction::PurgeFilters);
    }

    #[test]
    fn default_is_service() {
        assert_eq!(parse_args(vec!["x".to_string()]), CliAction::RunService);
    }

    #[test]
    fn tunnel_service_matches_wireguard_naming() {
        assert_eq!(
            tunnel_service("vn-hanoi-3"),
            "WireGuardTunnel$292vpn-client-vn-hanoi-3"
        );
    }

    #[test]
    fn bad_node_id_falls_back() {
        assert_eq!(tunnel_service("BAD"), "WireGuardTunnel$292vpn-client");
    }
}
