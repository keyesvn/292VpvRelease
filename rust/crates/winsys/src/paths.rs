//! Filesystem layout. Must match the v1 paths so migration can find the old
//! files and the WireGuard tunnel services keep pointing at the same configs.

use std::path::PathBuf;

/// `%ProgramData%\292VPN` — state owned by the service (SYSTEM + Admins only).
///
/// `292VPN_DATA_DIR` overrides it, which is how a `--console` run is tested
/// without Administrator rights: the real directory needs elevation, and a
/// developer machine otherwise logs "Access is denied" on every save. A service
/// inherits only its own environment, which an administrator controls, so this
/// cannot be used to redirect a running service.
pub fn data_dir() -> PathBuf {
    resolve_data_dir(
        std::env::var_os("292VPN_DATA_DIR"),
        std::env::var_os("ProgramData"),
    )
}

/// Pure part of [`data_dir`], so the precedence is testable without mutating the
/// process environment (which would race between parallel tests).
fn resolve_data_dir(
    override_dir: Option<std::ffi::OsString>,
    program_data: Option<std::ffi::OsString>,
) -> PathBuf {
    if let Some(dir) = override_dir {
        return PathBuf::from(dir);
    }
    program_data
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("292VPN")
}

/// `true` when `292VPN_DATA_DIR` is redirecting the state directory.
///
/// The ACL hardening in [`crate::acl`] is correct for `%ProgramData%` but
/// destructive for a developer's override: it strips the current user, after
/// which the very next write to the state file fails with "Access is denied".
pub fn data_dir_is_overridden() -> bool {
    std::env::var_os("292VPN_DATA_DIR").is_some()
}

pub fn state_file() -> PathBuf {
    data_dir().join("state.json")
}

pub fn secrets_file() -> PathBuf {
    data_dir().join("secrets.bin")
}

pub fn runtime_dir() -> PathBuf {
    data_dir().join("runtime")
}

pub fn log_dir() -> PathBuf {
    data_dir().join("logs")
}

pub fn cache_dir() -> PathBuf {
    data_dir().join("cache")
}

pub fn wireguard_dir() -> PathBuf {
    data_dir().join("WireGuard")
}

/// `%ProgramData%\292VPN\diagnostics` — one subfolder per export.
///
/// The service owns this tree (SYSTEM + Administrators, inherited from
/// [`data_dir`]), so the user cannot browse it from an unelevated Explorer.
/// The UI opens the exported folder itself instead of just printing the path.
pub fn diagnostics_dir() -> PathBuf {
    data_dir().join("diagnostics")
}

/// `%LOCALAPPDATA%\292VPN` — the v1 per-user layout, read once for migration.
pub fn legacy_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("292VPN"))
}

pub fn legacy_config_file() -> Option<PathBuf> {
    legacy_dir().map(|p| p.join("config.json"))
}

/// Directory holding the executables (installer target `{autopf}\292VPN`).
pub fn install_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\292VPN"))
}

pub fn singbox_exe() -> PathBuf {
    install_dir().join("sing-box.exe")
}

pub fn service_exe() -> PathBuf {
    install_dir().join("292vpn-svc.exe")
}

pub fn ui_exe() -> PathBuf {
    install_dir().join("292vpn-ui.exe")
}

/// Command-line client, used to drive the daemon without the UI (phase 2 exit
/// criterion) and to run IPC smoke tests.
pub fn cli_exe() -> PathBuf {
    install_dir().join("292vpnctl.exe")
}

/// Every process allowed to talk to the pipe.
///
/// Keep this in sync with `vpn_winsys::pipe::verify_client`: anything missing
/// here is refused by the daemon even when it is a legitimate binary.
pub fn trusted_clients() -> Vec<PathBuf> {
    vec![ui_exe(), cli_exe()]
}

pub fn update_sources_file() -> PathBuf {
    install_dir().join("update_sources.json")
}

/// Create every directory the service needs, with the right ACLs.
pub fn ensure_dirs() -> std::io::Result<()> {
    for dir in [
        data_dir(),
        runtime_dir(),
        log_dir(),
        cache_dir(),
        wireguard_dir(),
        diagnostics_dir(),
    ] {
        std::fs::create_dir_all(&dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_is_under_programdata() {
        let p = resolve_data_dir(None, Some(r"C:\ProgramData".into()));
        assert_eq!(p, PathBuf::from(r"C:\ProgramData\292VPN"));
    }

    #[test]
    fn a_missing_programdata_still_yields_a_usable_path() {
        let p = resolve_data_dir(None, None);
        assert!(p.ends_with("292VPN"));
    }

    #[test]
    fn the_data_dir_override_wins() {
        let p = resolve_data_dir(
            Some(r"C:\tmp\292vpn-test".into()),
            Some(r"C:\ProgramData".into()),
        );
        assert_eq!(p, PathBuf::from(r"C:\tmp\292vpn-test"));
    }

    #[test]
    fn singbox_exe_sits_next_to_service() {
        assert_eq!(singbox_exe().parent(), Some(install_dir().as_path()));
    }

    #[test]
    fn diagnostics_live_under_the_data_dir() {
        // The export bundle goes next to `state.json`, which is what the
        // service-only DACL already covers: no extra ACL work per export.
        let dir = diagnostics_dir();
        assert_eq!(dir.file_name().and_then(|s| s.to_str()), Some("diagnostics"));
        assert_eq!(dir.parent(), Some(data_dir().as_path()));
    }

    #[test]
    fn cli_is_a_trusted_client_next_to_the_ui() {
        let trusted = trusted_clients();
        assert_eq!(trusted.len(), 2, "UI và CLI");
        assert!(trusted.contains(&ui_exe()));
        assert!(trusted.contains(&cli_exe()));
        // Both must resolve into the install dir, which only Admins can write.
        for path in trusted {
            assert_eq!(path.parent(), Some(install_dir().as_path()));
        }
    }
}

/// Minimal process record used to expand split-tunnel entries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RunningProcessRaw {
    pub name: String,
    pub path: String,
}
