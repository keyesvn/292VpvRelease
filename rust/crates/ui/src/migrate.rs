//! First-run import of a v1 install.
//!
//! This is the only place in the whole product that *must* run as the
//! interactive user: v1 protected the license key with DPAPI in the
//! `CurrentUser` scope, and the LocalSystem service cannot unprotect that. So
//! the UI reads `%LOCALAPPDATA%\292VPN\config.json`, decrypts the secrets, and
//! hands the plaintext to the daemon over the pipe — which is already
//! restricted to SYSTEM + Administrators and to the two trusted client images.
//!
//! Everything the user would notice losing is transplanted: device identity (so
//! the server does not treat the machine as new and park it in `pending`), the
//! session token, routing settings, the split-tunnel app list, and the saved
//! custom profiles.

use std::path::PathBuf;

use vpn_proto::{LegacyConfig, LegacyProxy};
use vpn_winsys::dpapi::{self, Scope};

/// Written after a successful import so a later logout does not pull the old
/// account back. The daemon also refuses a replay, but a marker keeps the
/// *read* from happening, which is the part that touches a leftover token.
const MARKER: &str = "v2-migrated";

/// Read and decrypt the v1 config, if there is one.
///
/// Returns `Ok(None)` when there is nothing to import. A config that exists but
/// cannot be parsed is an error rather than `None`: silently starting fresh
/// would create a second device identity on the user's account.
pub fn read_legacy() -> Result<Option<LegacyConfig>, String> {
    let Some(path) = config_path() else {
        return Ok(None);
    };
    if !path.exists() || marker_path().is_some_and(|p| p.exists()) {
        return Ok(None);
    }

    let bytes =
        std::fs::read(&path).map_err(|e| format!("không đọc được {}: {e}", path.display()))?;
    let mut legacy: LegacyConfig = serde_json::from_slice(&bytes)
        .map_err(|e| format!("{} không phải config 1.x hợp lệ: {e}", path.display()))?;

    // v1 stored the license key as a DPAPI blob. A key that cannot be
    // unprotected is dropped rather than fatal: the token usually still works,
    // and failing the whole migration over one field would cost the user their
    // device identity.
    if let Some(key) = legacy.vpn_license_key.take() {
        match decrypt(&key) {
            Ok(plain) if !plain.trim().is_empty() => legacy.vpn_license_key = Some(plain),
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "bỏ qua license key 1.x không giải mã được")
            }
        }
    }

    if let Some(token) = legacy.managed_access_token.take() {
        match decrypt(&token) {
            Ok(plain) if !plain.trim().is_empty() => legacy.managed_access_token = Some(plain),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "bỏ qua token 1.x không giải mã được"),
        }
    }

    // Drop proxies that cannot be parsed before they reach the daemon, so the
    // import is not rejected wholesale by one bad entry.
    legacy
        .saved_proxies
        .retain(|p| !p.share_link().trim().is_empty());
    Ok(Some(legacy))
}

/// Record that the import ran, so it is not attempted again.
pub fn mark_done() {
    let Some(path) = marker_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(e) = std::fs::write(&path, b"1") {
        tracing::warn!(error = %e, "không ghi được marker nhập cấu hình 1.x");
    }
}

fn config_path() -> Option<PathBuf> {
    vpn_winsys::paths::legacy_config_file()
}

fn marker_path() -> Option<PathBuf> {
    vpn_winsys::paths::legacy_dir().map(|d| d.join(MARKER))
}

/// Decrypt a v1 value, tolerating the two shapes 1.x actually wrote: `dpapi:`
/// prefixed blobs and bare base64 blobs from the earliest releases.
fn decrypt(value: &str) -> Result<String, String> {
    if !dpapi::is_protected(value) {
        return Ok(value.to_string());
    }
    dpapi::unprotect(value, Scope::CurrentUser).map_err(|e| e.to_string())
}

/// `true` when there is anything to import. Used to decide whether the UI shows
/// the "đang nhập cấu hình cũ" step at all.
pub fn is_available() -> bool {
    config_path().is_some_and(|p| p.exists()) && marker_path().is_some_and(|p| !p.exists())
}

/// Count of entries worth showing in a summary line.
pub fn summary(legacy: &LegacyConfig) -> String {
    let profiles = legacy
        .saved_proxies
        .iter()
        .filter(|p: &&LegacyProxy| !p.is_wireguard() && !p.share_link().trim().is_empty())
        .count();
    format!(
        "{} thiết bị cũ, {} hồ sơ, {} ứng dụng định tuyến",
        if legacy.managed_device_id.is_some() {
            "giữ"
        } else {
            "không có"
        },
        profiles,
        legacy.allowed_processes.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_values_pass_through_undecrypted() {
        assert_eq!(decrypt("tok-123").unwrap(), "tok-123");
    }

    #[test]
    fn a_broken_dpapi_blob_is_an_error_not_a_panic() {
        // Truncated blob: must be reported, never abort the migration.
        assert!(decrypt("dpapi:AQAAANCMnd8BFdERjHoAwE").is_err());
    }

    #[test]
    fn summary_counts_only_importable_profiles() {
        let legacy = LegacyConfig {
            managed_device_id: Some("abc".into()),
            allowed_processes: vec!["chrome.exe".into()],
            saved_proxies: vec![
                LegacyProxy {
                    id: "a".into(),
                    ip: Some("vless://x@1.2.3.4:443".into()),
                    kind: Some("URL".into()),
                    ..LegacyProxy::default()
                },
                LegacyProxy {
                    id: "b".into(),
                    kind: Some("WireGuard".into()),
                    ..LegacyProxy::default()
                },
                LegacyProxy {
                    id: "c".into(),
                    kind: Some("URL".into()),
                    ..LegacyProxy::default()
                },
            ],
            ..LegacyConfig::default()
        };
        let text = summary(&legacy);
        assert!(
            text.contains("giữ thiết bị cũ, 1 hồ sơ, 1 ứng dụng định tuyến"),
            "một hồ sơ URL và một WireGuard bị bỏ, thực tế: {text}"
        );
    }
}
