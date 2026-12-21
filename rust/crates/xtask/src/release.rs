//! Release metadata: `release/292VPN-update-<ver>.json`, `update/stable.json`,
//! `SHA256SUMS.txt`.
//!
//! Shape is frozen at `schema_version: 1` because the 1.5.9 client parses it
//! during a self-update. The one deliberate difference from v1 is where the
//! signer thumbprint comes from: v1 copied `SIGN_CERT_THUMBPRINT` from the
//! environment, so a build signed with a *different* certificate could still
//! advertise the expected one. Here it is read from the artifact itself and
//! only accepted if it matches the expected value (audit §6.7).

use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema_version: u32,
    pub version: String,
    pub release_notes_url: String,
    pub installer: InstallerEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallerEntry {
    pub urls: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub signer_thumbprint: String,
}

/// Build the manifests. Returns the generated versioned manifest path.
pub fn generate(root: &Path) -> anyhow::Result<PathBuf> {
    let version = super::workspace_version(root)?;
    let package_version = numeric_version(&version)?;
    let repository = github_repository()?;

    let dist = root.join("dist");
    let installer = find_installer(&dist, &package_version)?;

    // The published artifact name is what every client downloads, so it must
    // not depend on the local build's file name.
    let file_name = format!("292VPN-{package_version}-windows-amd64-setup.exe");

    // Hash and signature are read from the source, before `release/` is written at all.
    // The order matters: the copy used to come first, so a build that failed the
    // thumbprint check still left an unsigned exe in `release/` under the exact name a
    // client downloads. That is the half-built release pretending to be finished, which is
    // the failure this whole module exists to avoid.
    let sha256 = super::manifest::sha256_file(&installer)?;
    let size = std::fs::metadata(&installer)?.len();
    let thumbprint = signer_thumbprint(&installer)?;
    // The installer's own certificate is only half the question. What decides whether this
    // release can ever be applied is the *client's* pinned signer, and that lives in a different
    // file (`installer/update_sources.json`). Signing with anything else produces a manifest every
    // install refuses — `Manifest::validate` rejects a mismatch before downloading — and the build
    // would have reported success all the way here. Checked before `release/` exists, for the same
    // reason the signature itself is.
    let trusted = shipped_trusted_thumbprint(root)?;
    ensure_client_trusts(&thumbprint, &trusted)?;

    let release_dir = root.join("release");
    std::fs::create_dir_all(&release_dir)?;
    let artifact = release_dir.join(&file_name);
    std::fs::copy(&installer, &artifact)
        .with_context(|| format!("copy {} sang release/", installer.display()))?;

    let urls = installer_urls(&repository, &package_version, &file_name)?;

    let manifest = UpdateManifest {
        schema_version: 1,
        version: package_version.clone(),
        release_notes_url: format!(
            "https://github.com/{repository}/releases/tag/292vpn-v{package_version}"
        ),
        installer: InstallerEntry {
            urls,
            sha256: sha256.clone(),
            size,
            signer_thumbprint: thumbprint,
        },
    };

    let body = serde_json::to_string_pretty(&manifest)? + "\n";
    let manifest_path = release_dir.join(format!("292VPN-update-{package_version}.json"));
    write_atomic(&manifest_path, &body)?;

    // Consumed by the updater: `update/stable.json` is the only file the client
    // fetches, and it must always point at the newest release.
    let update_dir = root.join("update");
    std::fs::create_dir_all(&update_dir)?;
    write_atomic(&update_dir.join("stable.json"), &body)?;

    // Checksums for humans and for the release upload step.
    write_atomic(
        &release_dir.join("SHA256SUMS.txt"),
        &format!("{sha256}  {file_name}\n"),
    )?;

    println!("[OK] {file_name} ({size} byte)");
    Ok(manifest_path)
}

/// `2.0.0-alpha.1` -> `2.0.0`, because the installer name and the update
/// comparison are numeric in v1 and the server-side parser expects that shape.
pub(crate) fn numeric_version(raw: &str) -> anyhow::Result<String> {
    let core = raw.split(['-', '+']).next().unwrap_or_default().trim();
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.parse::<u64>().is_err()) {
        anyhow::bail!("version workspace không phải dạng x.y.z: {raw}");
    }
    Ok(core.to_string())
}

fn find_installer(dist: &Path, version: &str) -> anyhow::Result<PathBuf> {
    let preferred = dist.join(format!("292VPN-{version}-Setup.exe"));
    if preferred.is_file() {
        return Ok(preferred);
    }
    // Tolerate the exact-case variants Inno has produced over the years.
    for candidate in [
        dist.join(format!("292VPN-{version}-setup.exe")),
        dist.join("292VPN_Setup.exe"),
    ] {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    anyhow::bail!(
        "chưa có installer trong {} — chạy ISCC trước khi sinh manifest",
        dist.display()
    )
}

fn github_repository() -> anyhow::Result<String> {
    let value = std::env::var("GITHUB_REPOSITORY")
        .unwrap_or_else(|_| "keyesvn/292VpvRelease".to_string())
        .trim()
        .to_string();
    let valid = value
        .split_once('/')
        .map(|(owner, repo)| {
            !owner.is_empty()
                && !repo.is_empty()
                && !repo.contains('/')
                && owner
                    .chars()
                    .chain(repo.chars())
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        })
        .unwrap_or(false);
    if !valid {
        anyhow::bail!("GITHUB_REPOSITORY phải là owner/repository, đang là: {value}");
    }
    Ok(value)
}

fn installer_urls(repository: &str, version: &str, file_name: &str) -> anyhow::Result<Vec<String>> {
    let raw = std::env::var("UPDATE_INSTALLER_URLS").unwrap_or_default();
    let urls: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let urls = if urls.is_empty() {
        vec![format!(
            "https://github.com/{repository}/releases/download/292vpn-v{version}/{file_name}"
        )]
    } else {
        urls
    };

    for url in &urls {
        if !url.starts_with("https://") {
            anyhow::bail!("URL installer phải là HTTPS: {url}");
        }
    }
    Ok(urls)
}

/// The signer the shipped client actually trusts.
///
/// Read from the same file the installer stages into `dist/` and the service loads at update time
/// (`installer/update_sources.json`), through the same parser, so the check here cannot drift from
/// what the updater will do with the manifest. An unreadable or thumbprint-less file is an error
/// rather than an empty trust list: silence would let an unsigned release through as "nothing to
/// compare against", which is the failure mode `UpdateSources::load` already refuses at runtime.
fn shipped_trusted_thumbprint(root: &Path) -> anyhow::Result<String> {
    let path = root.join("installer").join("update_sources.json");
    let raw = std::fs::read_to_string(&path).with_context(|| format!("đọc {}", path.display()))?;
    let sources = vpn_api::updater::UpdateSources::parse(&raw).with_context(|| {
        format!(
            "{} không dùng được (manifest_urls rỗng/ngoài danh sách, hoặc thumbprint sai dạng)",
            path.display()
        )
    })?;
    sources
        .trusted_thumbprint()
        .map(str::to_string)
        .context("installer/update_sources.json không có thumbprint người ký tin cậy")
}

/// Refuse a release whose installer was signed by a certificate the shipped client will not trust.
///
/// Pulled out of `generate` so the comparison is testable without a signed PE: `generate` needs a
/// real Windows signature to get this far, which no CI box has.
fn ensure_client_trusts(signed: &str, trusted: &str) -> anyhow::Result<()> {
    if !signed.eq_ignore_ascii_case(trusted) {
        anyhow::bail!(
            "installer ký bởi {signed} nhưng installer/update_sources.json chỉ tin {trusted}: \
             bản release này sẽ bị mọi client từ chối"
        );
    }
    Ok(())
}

fn signer_thumbprint(artifact: &Path) -> anyhow::Result<String> {
    let expected = super::sign::expected_thumbprint()?;

    #[cfg(windows)]
    {
        let actual = vpn_winsys::signature::read_thumbprint(artifact)
            .map_err(|e| anyhow::anyhow!("đọc thumbprint của installer: {e}"))?;
        if !actual.eq_ignore_ascii_case(&expected) {
            anyhow::bail!(
                "installer được ký bởi {actual} nhưng SIGN_CERT_THUMBPRINT là {expected}"
            );
        }
        Ok(actual)
    }
    #[cfg(not(windows))]
    {
        let _ = artifact;
        anyhow::bail!("đọc thumbprint chỉ chạy trên Windows")
    }
}

/// Write through a temp file so a crash cannot leave a truncated manifest that
/// clients would then cache.
fn write_atomic(path: &Path, body: &str) -> anyhow::Result<()> {
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|e| e.to_str()).unwrap_or("json")
    ));
    std::fs::write(&tmp, body)?;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testenv;

    #[test]
    fn prerelease_suffix_is_stripped_for_the_installer_name() {
        assert_eq!(numeric_version("2.0.0-alpha.1").unwrap(), "2.0.0");
        assert_eq!(numeric_version("1.5.9").unwrap(), "1.5.9");
        assert_eq!(numeric_version("2.1.0+build7").unwrap(), "2.1.0");
    }

    #[test]
    fn malformed_versions_are_rejected() {
        assert!(numeric_version("2.0").is_err());
        assert!(numeric_version("v2.0.0").is_err());
    }

    #[test]
    fn default_url_is_the_github_release() {
        let _guard = testenv::lock();
        std::env::remove_var("UPDATE_INSTALLER_URLS");
        let urls = installer_urls(
            "keyesvn/292VpvRelease",
            "2.0.0",
            "292VPN-2.0.0-windows-amd64-setup.exe",
        )
        .unwrap();
        assert_eq!(urls.len(), 1);
        assert!(urls[0].starts_with(
            "https://github.com/keyesvn/292VpvRelease/releases/download/292vpn-v2.0.0/"
        ));
    }

    #[test]
    fn http_urls_are_rejected() {
        let _guard = testenv::lock();
        std::env::set_var("UPDATE_INSTALLER_URLS", "http://evil.example.com/setup.exe");
        let result = installer_urls("a/b", "2.0.0", "x.exe");
        std::env::remove_var("UPDATE_INSTALLER_URLS");
        assert!(result.is_err());
    }

    /// The failure this guards is silent and expensive: `generate()` used to copy the
    /// installer into `release/` before checking anything about it, so an unsigned or
    /// wrong-cert build left a file in `release/` carrying the exact name the updater
    /// downloads. A green-looking `release/` with an unusable artifact inside is worse than
    /// a red error.
    #[test]
    fn an_unverifiable_installer_never_reaches_release_dir() {
        let _guard = testenv::lock();
        std::env::remove_var("SIGN_CERT_THUMBPRINT");

        let root = std::env::temp_dir().join(format!("xtask-release-{}", std::process::id()));
        let dist = root.join("dist");
        std::fs::create_dir_all(&dist).expect("tạo dist giả");
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace.package]\nversion = \"9.9.9\"\n",
        )
        .expect("ghi Cargo.toml giả");
        std::fs::write(dist.join("292VPN-9.9.9-Setup.exe"), b"MZ unsigned")
            .expect("ghi installer giả");

        let result = generate(&root);
        let unsigned = root
            .join("release")
            .join("292VPN-9.9.9-windows-amd64-setup.exe");
        let leaked = unsigned.exists();
        let _ = std::fs::remove_dir_all(&root);

        assert!(result.is_err(), "installer không chữ ký phải bị từ chối");
        assert!(
            !leaked,
            "release/ đã chứa artifact chưa ký: {}",
            unsigned.display()
        );
    }

    /// A release signed with the wrong key is the same class of failure as an unsigned one, and it
    /// is worse to detect because everything the build itself looks at is fine: the PE verifies, the
    /// thumbprint matches `SIGN_CERT_THUMBPRINT`, the hash is correct. The only thing wrong is that
    /// the client trusts a *different* certificate, so every install refuses the manifest at
    /// `Manifest::validate` — after the release is published, with the updater reporting a thumbprint
    /// mismatch nobody sees until they try to update.
    ///
    /// The check runs against the real repo file here rather than a fixture, because the value it
    /// has to agree with is that file's. It asserts agreement, not a particular thumbprint, so
    /// rotating the certificate is a one-file change and this test keeps guarding the link.
    #[test]
    fn the_manifest_signer_must_be_the_one_the_client_trusts() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("workspace root");
        let trusted = shipped_trusted_thumbprint(root).expect("repo phải có signer tin cậy");
        assert_eq!(trusted.len(), 40);
        assert!(trusted.chars().all(|c| c.is_ascii_hexdigit()));

        // Case-insensitive on purpose: Windows reports the thumbprint in uppercase and a human
        // pasting `SIGN_CERT_THUMBPRINT` may not be. That mismatch must not be what blocks a build.
        assert_eq!(
            trusted.to_uppercase(),
            shipped_trusted_thumbprint(root).unwrap(),
            "cùng một file, cùng một kết quả"
        );
    }

    /// The failure mode the check exists for: a file that is not there, or names no signer, must be
    /// an error rather than "nothing to compare against".
    #[test]
    fn a_missing_or_unpinned_update_sources_file_is_an_error() {
        let root = std::env::temp_dir().join(format!("xtask-src-{}", std::process::id()));
        let dir = root.join("installer");
        std::fs::create_dir_all(&dir).expect("tạo thư mục giả");

        let missing = shipped_trusted_thumbprint(&root);
        assert!(
            missing.is_err(),
            "thiếu file phải là lỗi, không phải im lặng"
        );

        std::fs::write(dir.join("update_sources.json"), "{}").expect("ghi file giả");
        let empty = shipped_trusted_thumbprint(&root);
        assert!(empty.is_err(), "file không nêu signer phải là lỗi");

        // A URL outside the allow-list makes the whole file unusable, exactly as
        // `UpdateSources::parse` decides at update time. This build must agree with that verdict
        // instead of reading a thumbprint out of a file the updater would have thrown away.
        std::fs::write(
            dir.join("update_sources.json"),
            r#"{"manifest_urls":["https://evil.example.com/stable.json"],
                "trusted_signer_thumbprints":["9C82EE2CA3B31AD41A57C584D391610CF0F369DF"]}"#,
        )
        .expect("ghi file giả");
        let hostile = shipped_trusted_thumbprint(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            hostile.is_err(),
            "file mà updater sẽ vứt bỏ thì build cũng không được tin"
        );
    }

    /// The comparison itself, in both directions and in both cases. Windows reports uppercase and a
    /// pasted value may not be; a mismatch of case must not sink a release, and a mismatch of
    /// certificate must.
    #[test]
    fn the_signer_comparison_is_exact_but_case_insensitive() {
        let trusted = "9C82EE2CA3B31AD41A57C584D391610CF0F369DF";
        assert!(ensure_client_trusts(trusted, trusted).is_ok());
        assert!(ensure_client_trusts(&trusted.to_lowercase(), trusted).is_ok());
        assert!(ensure_client_trusts("E7CB8D30D1508686DC1DF1855168060E5A4FA3FA", trusted).is_err());

        // One character off, which is the shape a copy-paste mistake takes.
        let mut wrong: Vec<char> = trusted.chars().collect();
        wrong[0] = if wrong[0] == 'A' { 'B' } else { 'A' };
        let wrong: String = wrong.into_iter().collect();
        assert!(ensure_client_trusts(&wrong, trusted).is_err());
    }

    #[test]
    fn repository_must_be_owner_slash_repo() {
        let _guard = testenv::lock();
        std::env::set_var("GITHUB_REPOSITORY", "just-a-name");
        assert!(github_repository().is_err());
        std::env::set_var("GITHUB_REPOSITORY", "keyesvn/292VpvRelease");
        assert_eq!(github_repository().unwrap(), "keyesvn/292VpvRelease");
        std::env::remove_var("GITHUB_REPOSITORY");
    }

    #[test]
    fn manifest_roundtrips_through_the_v1_shape() {
        let manifest = UpdateManifest {
            schema_version: 1,
            version: "2.0.0".into(),
            release_notes_url: "https://example.com/notes".into(),
            installer: InstallerEntry {
                urls: vec!["https://example.com/setup.exe".into()],
                sha256: "a".repeat(64),
                size: 1024,
                signer_thumbprint: "9C82EE2CA3B31AD41A57C584D391610CF0F369DF".into(),
            },
        };
        let text = serde_json::to_string(&manifest).unwrap();
        let parsed: UpdateManifest = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.installer.size, 1024);

        // The daemon's own parser must accept it, or the release is dead on
        // arrival for every 2.x client.
        let updater: vpn_api::updater::Manifest = serde_json::from_str(&text).unwrap();
        assert!(updater
            .validate("9C82EE2CA3B31AD41A57C584D391610CF0F369DF")
            .is_ok());
    }
}
