//! `cargo xtask` — one entry point for everything the Python scripts did.
//!
//! Replaces `build_all.py`, `build_installer.py`, `release_support.py`,
//! `generate_update_release.py`, `upload_github_release.py` and
//! `check_third_party_updates.py`.
//!
//! Commands are intentionally explicit rather than a single `dist`: the bad
//! failure mode in the old pipeline was a half-built release that looked
//! finished. Every step here re-verifies its own inputs.

mod installer;
mod manifest;
mod release;
mod sign;
mod stage;

use std::path::{Path, PathBuf};

use anyhow::Context;

const HELP: &str = "\
xtask — công cụ build của 292VPN

  version                      in phiên bản workspace
  third-party [--download]     kiểm tra (hoặc tải) redistributable đã pin
  build [--release]            build toàn bộ binary
  stage [--release]            gom binary + third-party vào dist/
  installer                    biên dịch installer/292VPN.iss bằng ISCC (cần `stage` trước)
  sign <file>                  ký Authenticode và xác minh thumbprint
  verify <file>                xác minh chữ ký của một file
  release-manifest             sinh release/292VPN-update-<ver>.json
  check-singbox                chạy `sing-box check` trên bộ golden fixture
  smoke-ipc                    chạy daemon --console và điều khiển bằng 292vpnctl
  soak [n] [--failover]        n vòng connect/disconnect, canh rò rỉ process (mặc định 100);
                               --failover chạy n vòng carrier chết thật + đổi sang carrier dự phòng (mặc định 50)
  purge-filters                gỡ filter mạng bản cũ để lại (cứu mạng); alias: wfp-purge

Biến môi trường cho release:
  RELEASE_BUILD=1              bắt buộc ký mọi artifact
  SIGN_CERT_THUMBPRINT         SHA-1 thumbprint của chứng chỉ ký
  SIGN_TIMESTAMP_SERVER        URL timestamp (bắt buộc khi RELEASE_BUILD=1)
  UPDATE_INSTALLER_URLS        danh sách URL cách nhau bởi dấu phẩy
  GITHUB_REPOSITORY            owner/repo, mặc định keyesvn/292VpvRelease
";

fn main() {
    if let Err(e) = run() {
        eprintln!("xtask: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "help".to_string());
    let rest: Vec<String> = args.collect();
    let root = workspace_root();

    match command.as_str() {
        "version" => {
            println!("{}", workspace_version(&root)?);
        }
        "third-party" => {
            let manifest = manifest::ThirdPartyManifest::load(&root)?;
            if rest.iter().any(|a| a == "--download") {
                manifest::ensure_all(&root, &manifest)?;
            }
            manifest::verify_all(&root, &manifest)?;
            println!(
                "[OK] {} gói third-party khớp pin",
                manifest.dependencies.len()
            );
        }
        "build" => {
            let release = rest.iter().any(|a| a == "--release");
            stage::cargo_build(&root, release)?;
        }
        "stage" => {
            let release = rest.iter().any(|a| a == "--release");
            stage::cargo_build(&root, release)?;
            let dir = stage::stage_dist(&root, release)?;
            println!("[OK] dist: {}", dir.display());
        }
        "installer" => {
            let version = workspace_version(&root)?;
            let package_version = release::numeric_version(&version)?;
            installer::build_installer(&root, &package_version)?;
        }
        "sign" => {
            let path = rest
                .first()
                .context("cần đường dẫn file: xtask sign <file>")?;
            sign::sign_file(Path::new(path))?;
        }
        "verify" => {
            let path = rest
                .first()
                .context("cần đường dẫn file: xtask verify <file>")?;
            sign::verify_file(Path::new(path))?;
        }
        "release-manifest" => {
            let path = release::generate(&root)?;
            println!("[OK] {}", path.display());
        }
        "check-singbox" => {
            stage::check_golden_configs(&root)?;
        }
        "smoke-ipc" => {
            stage::smoke_ipc(&root)?;
        }
        "soak" => {
            let failover = rest.iter().any(|a| a == "--failover");
            let cycles = rest
                .iter()
                .find_map(|s| s.parse::<u32>().ok())
                // The two kinks want different defaults: 100 process cycles are a few minutes,
                // while 100 failovers are a whole session each and would take a quarter of an hour.
                .unwrap_or(if failover { 50 } else { 100 });
            if failover {
                stage::soak_failover(&root, cycles)?;
            } else {
                stage::soak(&root, cycles)?;
            }
        }
        // Alias kept for the same reason the service accepts `--wfp-purge`: a script
        // written for 2.0 must still rescue the machine after an upgrade.
        "purge-filters" | "wfp-purge" => {
            stage::purge_filters(&root)?;
        }
        "help" | "--help" | "-h" => print!("{HELP}"),
        other => anyhow::bail!("lệnh không rõ: {other}\n\n{HELP}"),
    }
    Ok(())
}

/// `CARGO_MANIFEST_DIR` is `crates/xtask`; the workspace root is two levels up.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/xtask luôn nằm trong workspace")
        .to_path_buf()
}

/// Read `version` from `[workspace.package]` so there is one source of truth.
fn workspace_version(root: &Path) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(root.join("Cargo.toml"))?;
    let mut in_section = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_section = trimmed == "[workspace.package]";
            continue;
        }
        if in_section {
            if let Some(value) = trimmed.strip_prefix("version") {
                if let Some(value) = value.trim_start().strip_prefix('=') {
                    return Ok(value.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    anyhow::bail!("không tìm thấy version trong [workspace.package]")
}

#[cfg(test)]
mod testenv {
    //! Serialises tests that mutate process-wide environment variables: cargo
    //! runs the test threads in parallel, and `std::env::set_var` is global.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub struct Guard(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    pub fn lock() -> Guard {
        Guard(LOCK.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_root_is_the_repo_root() {
        let root = workspace_root();
        assert!(root.join("Cargo.toml").is_file(), "{}", root.display());
        assert!(root.join("crates").is_dir());
    }

    #[test]
    fn version_is_numeric() {
        let v = workspace_version(&workspace_root()).unwrap();
        assert!(v.split('.').count() >= 2, "version bất thường: {v}");
    }
}
