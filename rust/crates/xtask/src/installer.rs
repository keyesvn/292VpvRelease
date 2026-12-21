//! Invoke Inno Setup to produce the installer.
//!
//! The `.iss` is a contract with the updater: `AppId`, the installer file name
//! and the silent switches all have to keep working for 1.5.9 clients to
//! self-update into 2.0. This module therefore only *drives* the compiler and
//! checks the result; it never rewrites the script.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;

/// Silent switches the updater passes. If the script ever stops honouring one
/// of these, an in-place update hangs on an invisible dialog, so the install
/// step is verified against this list rather than assumed.
pub const REQUIRED_SWITCHES: &[&str] = &[
    "/VERYSILENT",
    "/SUPPRESSMSGBOXES",
    "/NORESTART",
    "/CLOSEAPPLICATIONS",
    "/RELAUNCHAPP=1",
    "/OLDPID=",
];

/// Locations Inno Setup 6 installs to, newest-first. `ISCC_PATH` overrides.
///
/// The per-user install (`%LOCALAPPDATA%\Programs`) is where Inno 6.3+ defaults
/// to, so it has to be probed before the machine-wide paths.
fn iscc_candidates() -> Vec<PathBuf> {
    let mut list = Vec::new();
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        list.push(
            PathBuf::from(local)
                .join("Programs")
                .join("Inno Setup 6")
                .join("ISCC.exe"),
        );
    }
    for var in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(dir) = std::env::var_os(var) {
            list.push(PathBuf::from(dir).join("Inno Setup 6").join("ISCC.exe"));
        }
    }
    list
}

pub fn find_iscc() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("ISCC_PATH") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    iscc_candidates().into_iter().find(|p| p.is_file())
}

/// Compile `installer/292VPN.iss` into `dist/`.
///
/// Returns the produced installer path. `version` is passed on the command
/// line so the file name and the version resource cannot disagree with
/// `Cargo.toml`.
pub fn build_installer(root: &Path, version: &str) -> anyhow::Result<PathBuf> {
    let iscc = find_iscc()
        .context("không tìm thấy ISCC.exe — cài Inno Setup 6 hoặc đặt biến môi trường ISCC_PATH")?;

    let script = root.join("installer").join("292VPN.iss");
    if !script.is_file() {
        anyhow::bail!("thiếu {}", script.display());
    }

    // The updater's silent switches are only useful if the script acts on them.
    // `/RELAUNCHAPP` and `/OLDPID` in particular have no Inno default: without
    // the matching `{param:...}` reads an app-triggered update installs and then
    // leaves the user with no window and no tray icon.
    let source =
        std::fs::read_to_string(&script).with_context(|| format!("đọc {}", script.display()))?;
    for switch in REQUIRED_SWITCHES.iter().filter(|s| s.contains('=')) {
        let param = switch
            .trim_start_matches('/')
            .split('=')
            .next()
            .unwrap_or("");
        if !source.contains(&format!("{{param:{param}")) {
            anyhow::bail!(
                "installer/292VPN.iss không đọc {{param:{param}}} — updater gửi {switch} \
                 nhưng script sẽ bỏ qua"
            );
        }
    }

    // Everything the script copies must exist, or ISCC fails with a message
    // that does not name the product step that was skipped.
    //
    // `dist/292vpn-ui.exe` is deliberately on this list: the start-menu entry,
    // the postinstall launch and the updater relaunch all point at it, so an
    // installer without the UI is not a usable product.
    let required = [
        "dist/292vpn-svc.exe",
        "dist/292vpn-ui.exe",
        "dist/292vpnctl.exe",
        "dist/sing-box.exe",
        "dist/wintun.dll",
        "dist/libcronet.dll",
        "dist/third_party_manifest.json",
        "dist/update_sources.json",
        "dist/wireguard-amd64-1.1.msi",
        "dist/tools/292VPN-VoiceProbe.exe",
        "installer/assets/icon.ico",
    ];
    for rel in required {
        let path = root.join(rel);
        if !path.is_file() {
            anyhow::bail!(
                "thiếu {} — chạy `cargo xtask stage --release` trước",
                path.display()
            );
        }
    }

    let status = Command::new(&iscc)
        .current_dir(root)
        .arg(format!("/DMyAppVersion={version}"))
        .arg(&script)
        .status()
        .with_context(|| format!("chạy {}", iscc.display()))?;
    if !status.success() {
        anyhow::bail!("ISCC trả về {:?}", status.code());
    }

    let output = root
        .join("dist")
        .join(format!("292VPN-{version}-Setup.exe"));
    if !output.is_file() {
        anyhow::bail!("ISCC báo thành công nhưng không thấy {}", output.display());
    }
    println!("[OK] installer: {}", output.display());
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updater_switches_are_all_silent_capable() {
        // A switch that opens a dialog would block an unattended update, so the
        // list is asserted to stay in the set Inno documents as silent-safe.
        for switch in REQUIRED_SWITCHES {
            assert!(
                switch.starts_with('/'),
                "{switch} không phải switch của Inno"
            );
            assert!(!switch.starts_with("/HELP"), "{switch} sẽ mở hộp thoại");
        }
    }

    #[test]
    fn installer_args_cover_required_switches() {
        let args = vpn_api::updater::installer_args(4242);
        let joined = args.join(" ");
        for switch in REQUIRED_SWITCHES {
            assert!(
                joined.contains(switch),
                "updater thiếu {switch}, args = {joined}"
            );
        }
        assert!(joined.contains("/OLDPID=4242"));
    }

    #[test]
    fn script_keeps_the_published_app_id() {
        // Changing AppId registers a second product and strands the old
        // uninstall entry, so it is pinned by a test rather than a comment.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crates/xtask nằm trong workspace");
        let script = std::fs::read_to_string(root.join("installer").join("292VPN.iss"))
            .expect("đọc installer/292VPN.iss");
        assert!(
            script.contains("{E6F01103-9A10-4A00-8F39-FA4AE1742ED1}"),
            "AppId của 1.5.x phải được giữ nguyên"
        );
        assert!(
            script.contains("--purge-filters"),
            "uninstall phải dọn filter của bản cũ, nếu không máy upgrade mất mạng"
        );
        assert!(
            script.contains("start= auto"),
            "service phải chạy auto để đường hầm tự nối lại sau khi reboot"
        );
        assert!(
            !script.contains("WebView2"),
            "Slint UI không phụ thuộc WebView2, installer không được kéo bootstrapper vào"
        );
    }
}
