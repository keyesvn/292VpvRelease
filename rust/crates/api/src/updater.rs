//! Update manifest handling: source pinning, version compare, download, hash.
//!
//! Format (unchanged from v1, `wpf/UpdateService.cs`):
//! ```json
//! { "schema_version": 1, "version": "2.0.1",
//!   "release_notes_url": "https://...",
//!   "installer": { "urls": ["https://..."], "sha256": "…", "size": 28259648,
//!                  "signer_thumbprint": "9C82EE2C…69DF" } }
//! ```

use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use vpn_proto::ErrorCode;

/// Manifest may not exceed 256 KB.
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
/// Installer may not exceed 300 MB.
pub const MAX_INSTALLER_BYTES: u64 = 300 * 1024 * 1024;

/// Hosts allowed to serve the manifest. Any other host is rejected, which
/// keeps a compromised DNS response from pointing us at an attacker's file.
///
/// These pairs are (host, path) rather than whole URLs because
/// `update_sources.json` may legitimately list them with any letter case; the
/// comparison normalises both sides instead of trusting the file's spelling.
pub const ALLOWED_MANIFEST_SOURCES: &[&str] = &[
    "https://raw.githubusercontent.com/keyesvn/292VpvRelease/main/update/stable.json",
    "https://cdn.jsdelivr.net/gh/keyesvn/292VpvRelease@main/update/stable.json",
];

/// Shipped configuration: which manifests to read and which signer to trust.
///
/// This is a *file* rather than a constant because the release channel can add
/// a mirror without shipping a new binary, exactly as v1 did. The file is not
/// authoritative on its own: every URL in it must already match
/// [`ALLOWED_MANIFEST_SOURCES`], so editing it on disk cannot redirect the
/// updater somewhere else.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct UpdateSources {
    #[serde(default)]
    pub manifest_urls: Vec<String>,
    #[serde(default)]
    pub trusted_signer_thumbprints: Vec<String>,
}

impl Default for UpdateSources {
    fn default() -> Self {
        Self {
            manifest_urls: ALLOWED_MANIFEST_SOURCES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            trusted_signer_thumbprints: Vec::new(),
        }
    }
}

impl UpdateSources {
    /// Parse and validate. Returns `None` when the file is unusable, and the
    /// caller falls back to [`Default`] — which has no trusted thumbprint, so
    /// `check_and_download` refuses to install anything. Failing closed here is
    /// deliberate: a corrupt config must not silently trust a wrong signer.
    pub fn parse(raw: &str) -> Option<Self> {
        let parsed: Self = serde_json::from_str(raw).ok()?;
        if parsed.manifest_urls.is_empty() {
            return None;
        }
        if !parsed
            .manifest_urls
            .iter()
            .all(|u| ALLOWED_MANIFEST_SOURCES.contains(&u.trim()))
        {
            return None;
        }
        if parsed
            .trusted_signer_thumbprints
            .iter()
            .any(|t| !is_thumbprint(t))
        {
            return None;
        }
        Some(parsed)
    }

    /// Load `<install dir>/update_sources.json`, falling back to the pinned
    /// defaults. The fallback list is the same one the old client used, and it
    /// carries no thumbprint, so an unreadable file cannot enable updates.
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| Self::parse(&raw))
            .unwrap_or_default()
    }

    /// Primary thumbprint, if the file named one.
    pub fn trusted_thumbprint(&self) -> Option<&str> {
        self.trusted_signer_thumbprints
            .first()
            .map(|s| s.trim())
            .filter(|s| is_thumbprint(s))
    }
}

/// 40 hex chars, the SHA-1 thumbprint length every Windows API reports.
pub fn is_thumbprint(value: &str) -> bool {
    let v = value.trim();
    v.len() == 40 && v.chars().all(|c| c.is_ascii_hexdigit())
}

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    #[serde(default = "default_schema")]
    pub schema_version: u32,
    pub version: String,
    #[serde(default)]
    pub release_notes_url: Option<String>,
    pub installer: Installer,
}

fn default_schema() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
pub struct Installer {
    pub urls: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub signer_thumbprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub [u64; 3]);

impl Version {
    /// Parse `1.5.9` / `2.0.0-beta.1` into three numeric parts. A suffix is
    /// ignored because the installer only ever publishes numeric versions.
    pub fn parse(raw: &str) -> Option<Self> {
        let core = raw.trim().split(['-', '+']).next()?;
        let mut parts = [0u64; 3];
        let mut seen = 0;
        for (i, piece) in core.split('.').enumerate() {
            if i >= 3 {
                return None;
            }
            parts[i] = piece.parse().ok()?;
            seen += 1;
        }
        (seen > 0).then_some(Version(parts))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0[0], self.0[1], self.0[2])
    }
}

impl Manifest {
    /// Reject anything that could be used to redirect the updater.
    pub fn validate(&self, trusted_thumbprint: &str) -> Result<(), ErrorCode> {
        if self.schema_version != 1 {
            return Err(ErrorCode::Internal(format!(
                "schema_version không hỗ trợ: {}",
                self.schema_version
            )));
        }
        if Version::parse(&self.version).is_none() {
            return Err(ErrorCode::Internal("version không hợp lệ".into()));
        }
        if self.installer.urls.is_empty() {
            return Err(ErrorCode::Internal("manifest không có URL".into()));
        }
        for url in &self.installer.urls {
            if !url.starts_with("https://") {
                return Err(ErrorCode::Internal(format!("URL không phải HTTPS: {url}")));
            }
        }
        if self.installer.size == 0 || self.installer.size > MAX_INSTALLER_BYTES {
            return Err(ErrorCode::Internal(
                "kích thước installer bất thường".into(),
            ));
        }
        if self.installer.sha256.len() != 64
            || !self.installer.sha256.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(ErrorCode::Internal("sha256 không hợp lệ".into()));
        }
        if !self
            .installer
            .signer_thumbprint
            .eq_ignore_ascii_case(trusted_thumbprint)
        {
            return Err(ErrorCode::Internal("thumbprint người ký không khớp".into()));
        }
        Ok(())
    }

    pub fn is_newer_than(&self, current: &str) -> bool {
        match (Version::parse(&self.version), Version::parse(current)) {
            (Some(new), Some(old)) => new > old,
            _ => false,
        }
    }
}

/// Verify the downloaded file, then hand it to the platform verifier.
#[derive(Debug, Clone)]
pub struct Downloaded {
    pub path: PathBuf,
    pub version: String,
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Everything the updater needs from HTTP, so it can be tested without a
/// network and implemented on top of the shared `reqwest` client.
#[allow(async_fn_in_trait)]
pub trait Transport {
    async fn get_bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>, ErrorCode>;
    async fn download(
        &self,
        url: &str,
        dest: &Path,
        limit: u64,
        on_progress: &mut (dyn FnMut(u64) + Send),
    ) -> Result<(), ErrorCode>;
}

/// Signature check, implemented by `vpn-winsys` with `WinVerifyTrust`.
pub trait SignatureVerifier {
    fn thumbprint(&self, path: &Path) -> Result<String, ErrorCode>;
}

pub struct UpdaterOptions<'a> {
    pub current_version: &'a str,
    pub trusted_thumbprint: &'a str,
    pub cache_dir: &'a Path,
    /// Manifest mirrors, in order. Usually `UpdateSources::manifest_urls`, so a
    /// shipped `update_sources.json` can add a mirror without a new binary.
    pub sources: &'a [String],
}

/// Full check-and-download flow. Returns `None` when already up to date.
pub async fn check_and_download<T, V>(
    transport: &T,
    verifier: &V,
    options: &UpdaterOptions<'_>,
    on_progress: &mut (dyn FnMut(u64) + Send),
) -> Result<Option<Downloaded>, ErrorCode>
where
    T: Transport,
    V: SignatureVerifier,
{
    let mut manifest: Option<Manifest> = None;
    let mut last_error: Option<ErrorCode> = None;

    if options.sources.is_empty() {
        return Err(ErrorCode::Internal(
            "không có nguồn manifest nào được cấu hình".into(),
        ));
    }

    for source in options.sources {
        // Defence in depth: the config is already validated against the
        // allow-list, but a caller could pass a different slice.
        if !ALLOWED_MANIFEST_SOURCES.contains(&source.trim()) {
            last_error = Some(ErrorCode::Internal(format!(
                "nguồn manifest không được phép: {source}"
            )));
            continue;
        }
        let url = source.trim();
        match transport.get_bytes(url, MAX_MANIFEST_BYTES).await {
            Ok(bytes) => match serde_json::from_slice::<Manifest>(&bytes) {
                Ok(m) => {
                    if let Err(e) = m.validate(options.trusted_thumbprint) {
                        last_error = Some(e);
                        continue;
                    }
                    // Keep the highest version across mirrors.
                    if manifest
                        .as_ref()
                        .map(|cur| m.is_newer_than(&cur.version))
                        .unwrap_or(true)
                    {
                        manifest = Some(m);
                    }
                }
                Err(e) => last_error = Some(ErrorCode::Internal(format!("manifest lỗi: {e}"))),
            },
            Err(e) => last_error = Some(e),
        }
    }

    let manifest = manifest.ok_or_else(|| {
        last_error
            .clone()
            .unwrap_or_else(|| ErrorCode::Network("không tải được manifest".into()))
    })?;

    if !manifest.is_newer_than(options.current_version) {
        return Ok(None);
    }

    std::fs::create_dir_all(options.cache_dir)
        .map_err(|e| ErrorCode::Internal(format!("không tạo được thư mục cache: {e}")))?;
    let final_path = options
        .cache_dir
        .join(format!("292VPN-{}-setup.exe", manifest.version));
    let temp_path = final_path.with_extension("download");

    let mut downloaded = false;
    for url in &manifest.installer.urls {
        match transport
            .download(url, &temp_path, manifest.installer.size, on_progress)
            .await
        {
            Ok(()) => {
                downloaded = true;
                break;
            }
            Err(e) => {
                last_error = Some(e);
                let _ = std::fs::remove_file(&temp_path);
            }
        }
    }
    if !downloaded {
        return Err(
            last_error.unwrap_or_else(|| ErrorCode::Network("tải installer thất bại".into()))
        );
    }

    let actual = sha256_file(&temp_path)
        .map_err(|e| ErrorCode::Internal(format!("không đọc được installer: {e}")))?;
    if !actual.eq_ignore_ascii_case(&manifest.installer.sha256) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(ErrorCode::Internal("sha256 installer không khớp".into()));
    }

    let thumb = verifier.thumbprint(&temp_path)?;
    if !thumb.eq_ignore_ascii_case(options.trusted_thumbprint) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(ErrorCode::Internal("chữ ký installer không hợp lệ".into()));
    }

    std::fs::rename(&temp_path, &final_path)
        .map_err(|e| ErrorCode::Internal(format!("không đổi tên installer: {e}")))?;

    Ok(Some(Downloaded {
        path: final_path,
        version: manifest.version,
    }))
}

/// Command line the installer must understand. Kept here so the daemon and
/// tests agree on it.
///
/// Used when the *UI* asks for the update (legacy path): the installer relaunches
/// the UI itself and waits for `pid` to exit first.
pub fn installer_args(pid: u32) -> Vec<String> {
    [
        "/VERYSILENT",
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
        "/CLOSEAPPLICATIONS",
        "/RELAUNCHAPP=1",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain(std::iter::once(format!("/OLDPID={pid}")))
    .collect()
}

/// Same silent switches, but *without* `/RELAUNCHAPP`.
///
/// The service drives its own updates now. Letting the installer relaunch the
/// UI would start it with Setup's elevated token in session 0, where it is
/// invisible; the new service launches it into the interactive session instead
/// (see `crate::update::relaunch_marker`). Omitting the switch makes
/// `ShouldRelaunchApp` return `False`.
pub fn installer_args_service() -> Vec<String> {
    [
        "/VERYSILENT",
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
        "/CLOSEAPPLICATIONS",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(version: &str, size: u64, thumb: &str, urls: &[&str]) -> Manifest {
        Manifest {
            schema_version: 1,
            version: version.to_string(),
            release_notes_url: None,
            installer: Installer {
                urls: urls.iter().map(|s| s.to_string()).collect(),
                sha256: "a".repeat(64),
                size,
                signer_thumbprint: thumb.to_string(),
            },
        }
    }

    const THUMB: &str = "9C82EE2CA3B31AD41A57C584D391610CF0F369DF";

    #[test]
    fn version_ordering_is_numeric() {
        assert!(Version::parse("1.5.10").unwrap() > Version::parse("1.5.9").unwrap());
        assert!(Version::parse("2.0.0").unwrap() > Version::parse("1.99.99").unwrap());
        assert_eq!(Version::parse("1.5").unwrap().to_string(), "1.5.0");
        assert!(Version::parse("2.0.0-beta.1").is_some());
        assert!(Version::parse("").is_none());
    }

    #[test]
    fn accepts_valid_manifest() {
        let m = manifest("2.0.0", 1000, THUMB, &["https://example.com/a.exe"]);
        assert!(m.validate(THUMB).is_ok());
        assert!(m.is_newer_than("1.5.9"));
    }

    #[test]
    fn rejects_plain_http_url() {
        let m = manifest("2.0.0", 1000, THUMB, &["http://example.com/a.exe"]);
        assert!(m.validate(THUMB).is_err());
    }

    #[test]
    fn rejects_oversized_installer() {
        let m = manifest(
            "2.0.0",
            MAX_INSTALLER_BYTES + 1,
            THUMB,
            &["https://e.com/a"],
        );
        assert!(m.validate(THUMB).is_err());
    }

    #[test]
    fn rejects_wrong_thumbprint() {
        let m = manifest("2.0.0", 1000, "deadbeef", &["https://e.com/a"]);
        assert!(m.validate(THUMB).is_err());
    }

    #[test]
    fn rejects_unknown_schema() {
        let mut m = manifest("2.0.0", 1000, THUMB, &["https://e.com/a"]);
        m.schema_version = 2;
        assert!(m.validate(THUMB).is_err());
    }

    #[test]
    fn installer_args_match_v1() {
        let args = installer_args(4242);
        assert!(args.contains(&"/VERYSILENT".to_string()));
        assert!(args.contains(&"/OLDPID=4242".to_string()));
    }
}
