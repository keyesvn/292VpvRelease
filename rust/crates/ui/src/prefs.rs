//! Per-user UI preferences persisted in `%LOCALAPPDATA%\292VPN\ui_prefs.json`.
//!
//! Stores strictly presentation-layer preferences owned by the interactive user
//! (theme, last window position, last active tab) so:
//! - The first painted frame already reflects the user's chosen theme before
//!   the daemon IPC snapshot arrives — or even when the service is offline.
//! - Toggling theme never silently drops when the service pipe is unavailable,
//!   and reconciles cleanly when the service reconnects.
//! - Window position is restored onto a visible monitor work area on launch.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

const PREFS_FILE: &str = "ui_prefs.json";

/// Persisted UI-only preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPrefs {
    /// `Some(true)` = Light theme, `Some(false)` = Dark theme, `None` = unset.
    pub light_theme: Option<bool>,
    /// Last top-left window position in physical screen pixels `(x, y)`.
    pub window_x: Option<i32>,
    pub window_y: Option<i32>,
    /// Last active tab (`0..=3`: Home, Servers, Account, Settings).
    pub active_tab: Option<i32>,
}

impl UiPrefs {
    /// Load persisted preferences from `%LOCALAPPDATA%\292VPN\ui_prefs.json`.
    /// Missing or unreadable files cleanly fall back to defaults.
    pub fn load() -> Self {
        let Some(path) = prefs_path() else {
            return Self::default();
        };
        Self::load_from(&path)
    }

    /// Persist preferences atomically (write temp file, then replace) so a
    /// crash mid-write never corrupts the file.
    pub fn save(&self) {
        let Some(path) = prefs_path() else {
            return;
        };
        if let Err(e) = self.save_to(&path) {
            tracing::warn!(error = %e, path = %path.display(), "không lưu được cài đặt giao diện");
        }
    }

    fn load_from(path: &std::path::Path) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::default();
        };
        let mut prefs: Self = match serde_json::from_slice(&bytes) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, path = %path.display(), "ui_prefs.json hỏng, dùng mặc định");
                return Self::default();
            }
        };
        prefs.sanitize();
        prefs
    }

    fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut clean = self.clone();
        clean.sanitize();
        let body = serde_json::to_vec_pretty(&clean)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &body)?;
        // Windows `rename` fails if destination exists on older filesystems; remove
        // fallback handles that cleanly.
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path)?;
        }
        Ok(())
    }

    fn sanitize(&mut self) {
        if let Some(tab) = self.active_tab {
            if !(0..=3).contains(&tab) {
                self.active_tab = None;
            }
        }
    }
}

fn prefs_path() -> Option<PathBuf> {
    vpn_winsys::paths::legacy_dir().map(|d| d.join(PREFS_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_sanitize() {
        let dir = std::env::temp_dir().join(format!("292vpn-prefs-test-{}", std::process::id()));
        let path = dir.join(PREFS_FILE);

        let prefs = UiPrefs {
            light_theme: Some(true),
            window_x: Some(320),
            window_y: Some(180),
            active_tab: Some(2),
        };
        prefs.save_to(&path).unwrap();
        assert_eq!(UiPrefs::load_from(&path), prefs);

        // Out-of-range tab gets sanitized back to None.
        let bad = UiPrefs {
            active_tab: Some(99),
            ..prefs
        };
        bad.save_to(&path).unwrap();
        assert_eq!(UiPrefs::load_from(&path).active_tab, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_json_returns_default() {
        let dir = std::env::temp_dir().join(format!("292vpn-prefs-bad-{}", std::process::id()));
        let path = dir.join(PREFS_FILE);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, b"{not json").unwrap();
        assert_eq!(UiPrefs::load_from(&path), UiPrefs::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
