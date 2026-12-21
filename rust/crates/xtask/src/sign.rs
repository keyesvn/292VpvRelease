//! Authenticode signing and verification.
//!
//! v1 signed through a single PowerShell `Set-AuthenticodeSignature` call and
//! trusted its exit code. Here the signature is verified afterwards with
//! `WinVerifyTrust` **and** the leaf certificate thumbprint is read from the PE,
//! so a signing failure cannot reach a release manifest.
//!
//! `signtool.exe` is preferred when present (it is the documented tool and
//! handles SHA-256 + RFC 3161 timestamps correctly); PowerShell is the fallback
//! for machines that only have the certificate in the user store.

use std::path::Path;
use std::process::Command;

use anyhow::Context;

/// Read `SIGN_CERT_THUMBPRINT`, normalised to 40 uppercase hex chars.
pub fn expected_thumbprint() -> anyhow::Result<String> {
    let raw = std::env::var("SIGN_CERT_THUMBPRINT").unwrap_or_default();
    let thumbprint: String = raw.split_whitespace().collect::<String>().to_uppercase();
    if thumbprint.len() != 40 || !thumbprint.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!(
            "SIGN_CERT_THUMBPRINT phải là 40 ký tự hex (đang có {} ký tự)",
            thumbprint.len()
        );
    }
    Ok(thumbprint)
}

pub fn is_release_build() -> bool {
    std::env::var("RELEASE_BUILD")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

/// Sign `path`, then verify. A no-op outside release builds.
pub fn sign_file(path: &Path) -> anyhow::Result<()> {
    if !is_release_build() {
        println!("[*] bản dev: giữ nguyên {}", path.display());
        return Ok(());
    }
    if !path.is_file() {
        anyhow::bail!("không có file để ký: {}", path.display());
    }

    let thumbprint = expected_thumbprint()?;
    let timestamp = timestamp_server()?;

    if let Some(signtool) = find_signtool() {
        println!("[*] ký bằng {}", signtool.display());
        let status = Command::new(&signtool)
            .args(["sign", "/sha1"])
            .arg(&thumbprint)
            .args(["/fd", "sha256", "/tr", &timestamp, "/td", "sha256"])
            .arg(path)
            .status()
            .with_context(|| "chạy signtool sign".to_string())?;
        if !status.success() {
            anyhow::bail!("signtool sign trả về {:?}", status.code());
        }
    } else {
        println!("[*] ký bằng PowerShell Set-AuthenticodeSignature");
        sign_with_powershell(path, &thumbprint, &timestamp)?;
    }

    verify_file(path)?;
    let actual = read_thumbprint(path)?;
    if !actual.eq_ignore_ascii_case(&thumbprint) {
        anyhow::bail!("thumbprint sau khi ký không khớp: cần {thumbprint}, có {actual}");
    }
    println!("[OK] đã ký và xác minh {}", path.display());
    Ok(())
}

/// Verify that `path` carries a valid Authenticode signature, and report who signed it.
///
/// `SIGN_CERT_THUMBPRINT` is a constraint only when it is set. `xtask sign` always sets it,
/// and so does the release manifest, but a developer asking "did this build get signed at
/// all" used to get "SIGN_CERT_THUMBPRINT phải là 40 ký tự hex" instead of an answer.
pub fn verify_file(path: &Path) -> anyhow::Result<()> {
    if !path.is_file() {
        anyhow::bail!("không có file để kiểm tra: {}", path.display());
    }
    #[cfg(windows)]
    {
        vpn_winsys::signature::verify(path)
            .map_err(|e| anyhow::anyhow!("xác minh chữ ký {}: {e}", path.display()))?;
        let actual = read_thumbprint(path)?;
        match expected_thumbprint() {
            Ok(want) => {
                if !actual.eq_ignore_ascii_case(&want) {
                    anyhow::bail!(
                        "{} ký bởi {actual}, không phải chứng chỉ mong đợi {want}",
                        path.display()
                    );
                }
                println!(
                    "[OK] {} — chữ ký hợp lệ, đúng chứng chỉ {actual}",
                    path.display()
                );
            }
            Err(_) => println!(
                "[OK] {} — chữ ký hợp lệ, signer {actual} (không so sánh: chưa đặt \
                 SIGN_CERT_THUMBPRINT)",
                path.display()
            ),
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        anyhow::bail!("xác minh Authenticode chỉ chạy trên Windows")
    }
}

#[cfg(windows)]
fn read_thumbprint(path: &Path) -> anyhow::Result<String> {
    vpn_winsys::signature::read_thumbprint(path)
        .map_err(|e| anyhow::anyhow!("đọc thumbprint {}: {e}", path.display()))
}

#[cfg(not(windows))]
fn read_thumbprint(_path: &Path) -> anyhow::Result<String> {
    anyhow::bail!("đọc thumbprint chỉ chạy trên Windows")
}

fn timestamp_server() -> anyhow::Result<String> {
    let value = std::env::var("SIGN_TIMESTAMP_SERVER").unwrap_or_default();
    let value = value.trim().to_string();
    if !value.starts_with("http://") && !value.starts_with("https://") {
        anyhow::bail!("SIGN_TIMESTAMP_SERVER phải là URL http(s)");
    }
    Ok(value)
}

fn find_signtool() -> Option<std::path::PathBuf> {
    // signtool lives in the Windows SDK under a versioned directory; picking
    // the newest is what `where signtool` cannot do.
    let mut found: Option<std::path::PathBuf> = None;
    let roots = [
        r"C:\Program Files (x86)\Windows Kits\10\bin",
        r"C:\Program Files\Windows Kits\10\bin",
    ];
    for root in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut versions: Vec<_> = entries
            .filter_map(Result::ok)
            .filter(|e| e.path().is_dir())
            .map(|e| e.path())
            .collect();
        versions.sort();
        for version in versions.into_iter().rev() {
            for arch in ["x64", "x86"] {
                let candidate = version.join(arch).join("signtool.exe");
                if candidate.is_file() {
                    found = Some(candidate);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        if found.is_some() {
            break;
        }
    }
    if found.is_none() {
        found = which("signtool.exe");
    }
    found
}

fn which(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

#[cfg(windows)]
fn sign_with_powershell(path: &Path, thumbprint: &str, timestamp: &str) -> anyhow::Result<()> {
    let escaped_path = path.display().to_string().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference = 'Stop'; \
         $thumbprint = '{thumbprint}'; \
         $cert = Get-ChildItem Cert:\\CurrentUser\\My,Cert:\\LocalMachine\\My | \
           Where-Object {{ ($_.Thumbprint -replace '\\s','').ToUpperInvariant() -eq $thumbprint }} | \
           Select-Object -First 1; \
         if (-not $cert) {{ throw 'không tìm thấy chứng chỉ ký' }}; \
         if (-not $cert.HasPrivateKey) {{ throw 'chứng chỉ không có private key' }}; \
         $r = Set-AuthenticodeSignature -FilePath '{escaped_path}' -Certificate $cert \
              -HashAlgorithm SHA256 -TimestampServer '{timestamp}'; \
         if ($r.Status -ne 'Valid') {{ throw ('ký thất bại: ' + $r.Status + ' ' + $r.StatusMessage) }}"
    );
    let status = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .context("chạy powershell để ký")?;
    if !status.success() {
        anyhow::bail!("PowerShell ký thất bại (mã {:?})", status.code());
    }
    Ok(())
}

#[cfg(not(windows))]
fn sign_with_powershell(_path: &Path, _thumbprint: &str, _timestamp: &str) -> anyhow::Result<()> {
    anyhow::bail!("ký Authenticode chỉ chạy trên Windows")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testenv;

    #[test]
    fn thumbprint_must_be_forty_hex() {
        let _guard = testenv::lock();
        std::env::set_var(
            "SIGN_CERT_THUMBPRINT",
            "9c82ee2ca3b31ad41a57c584d391610cf0f369df",
        );
        let ok = expected_thumbprint().unwrap();
        assert_eq!(ok.len(), 40);
        assert!(ok.chars().all(|c| c.is_ascii_hexdigit()));

        std::env::set_var("SIGN_CERT_THUMBPRINT", "9c82ee2c a3b31ad4");
        assert!(expected_thumbprint().is_err());

        std::env::remove_var("SIGN_CERT_THUMBPRINT");
    }

    #[test]
    fn missing_timestamp_url_is_rejected() {
        let _guard = testenv::lock();
        std::env::remove_var("SIGN_TIMESTAMP_SERVER");
        assert!(timestamp_server().is_err());
        std::env::set_var("SIGN_TIMESTAMP_SERVER", "http://timestamp.digicert.com");
        assert!(timestamp_server().is_ok());
        std::env::remove_var("SIGN_TIMESTAMP_SERVER");
    }

    #[test]
    fn release_flag_is_explicit() {
        let _guard = testenv::lock();
        std::env::remove_var("RELEASE_BUILD");
        assert!(!is_release_build());
        std::env::set_var("RELEASE_BUILD", "1");
        assert!(is_release_build());
        std::env::set_var("RELEASE_BUILD", "true");
        assert!(!is_release_build(), "chỉ '1' mới bật release");
        std::env::remove_var("RELEASE_BUILD");
    }
}
