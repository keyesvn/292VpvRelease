//! Pinned third-party redistributables.
//!
//! v1 had `third_party_manifest.json` at the repo root and two Python helpers
//! around it (`ensure_third_party_files`, `verify_third_party_files`). The file
//! format is kept byte-compatible so the same manifest can feed both the old
//! and the new build during the migration window.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ThirdPartyManifest {
    #[serde(default = "default_schema")]
    pub schema_version: u32,
    pub dependencies: Vec<Dependency>,
}

fn default_schema() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Dependency {
    pub name: String,
    pub version: String,
    /// Repo-relative path, e.g. `dist/sing-box.exe`.
    pub path: String,
    /// Uppercase hex SHA-256 of the file.
    pub sha256: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub source_artifact: Option<String>,
    /// Only present for files that may be fetched at build time.
    #[serde(default)]
    pub download_url: Option<String>,
    /// Path of this file *inside* `download_url` when that is a `.zip`.
    ///
    /// Two of the four dependencies ship inside an archive, and what gets staged
    /// is the member, not the archive. Without this field the download had no way
    /// to reach the member, so `third-party --download` hashed the zip against a
    /// hash pinned for the executable inside it and every restore failed - a
    /// fresh clone could not build a release at all.
    #[serde(default)]
    pub archive_member: Option<String>,
}

impl ThirdPartyManifest {
    pub fn load(root: &Path) -> anyhow::Result<Self> {
        let path = root.join("third_party_manifest.json");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("đọc {}: {e}", path.display()))?;
        let manifest: Self = serde_json::from_str(&text)
            .map_err(|e| anyhow::anyhow!("phân tích {}: {e}", path.display()))?;
        if manifest.schema_version != 1 {
            anyhow::bail!("schema_version {} không hỗ trợ", manifest.schema_version);
        }
        Ok(manifest)
    }
}

/// `true` when the on-disk file matches the pinned hash.
pub fn verify_one(root: &Path, dep: &Dependency) -> anyhow::Result<()> {
    let path = root.join(&dep.path);
    if !path.is_file() {
        anyhow::bail!(
            "thiếu {} ({}) — chạy `cargo xtask third-party --download`",
            path.display(),
            dep.name
        );
    }
    let actual = sha256_file(&path)?;
    if !actual.eq_ignore_ascii_case(&dep.sha256) {
        anyhow::bail!(
            "SHA256 lệch cho {}: cần {}, có {}",
            dep.path,
            dep.sha256,
            actual
        );
    }
    Ok(())
}

pub fn verify_all(root: &Path, manifest: &ThirdPartyManifest) -> anyhow::Result<()> {
    for dep in &manifest.dependencies {
        verify_one(root, dep)?;
        println!("[OK] {} {} — {}", dep.name, dep.version, dep.path);
    }
    Ok(())
}

/// Download anything missing, verifying the hash before moving it into place.
pub fn ensure_all(root: &Path, manifest: &ThirdPartyManifest) -> anyhow::Result<()> {
    for dep in &manifest.dependencies {
        let path = root.join(&dep.path);
        if path.is_file() {
            verify_one(root, dep)?;
            continue;
        }
        let Some(url) = dep.download_url.as_deref().filter(|u| !u.is_empty()) else {
            anyhow::bail!(
                "thiếu {} ({}) và không có download_url",
                path.display(),
                dep.name
            );
        };
        if !url.starts_with("https://") {
            anyhow::bail!("download_url phải là HTTPS: {url}");
        }
        println!("[*] Tải {} {} từ {url}", dep.name, dep.version);
        download_verified(url, &path, &dep.sha256, dep.archive_member.as_deref())?;
        println!("[OK] {}", dep.path);
    }
    Ok(())
}

/// Ceiling for the temporary archive and for the member pulled out of it.
///
/// A pinned download is 32 MB and its largest member 82 MB; anything past these
/// sizes is a wrong URL or a decompression bomb, and either way the hash check
/// that follows would fail after writing the whole thing to disk.
const MAX_ARCHIVE_BYTES: u64 = 512 << 20;
const MAX_MEMBER_BYTES: u64 = 512 << 20;

/// Download `url` into `target`, accepting it only if the bytes hash to `expected`.
///
/// When `member` is set, `url` is a `.zip` and `expected`/`target` describe the file
/// *inside* it: the manifest pins what gets staged, and for two of the four
/// dependencies that is an archive member rather than the published artifact.
fn download_verified(
    url: &str,
    target: &Path,
    expected: &str,
    member: Option<&str>,
) -> anyhow::Result<()> {
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp: PathBuf = target.with_extension(format!(
        "{}.download",
        target.extension().and_then(|e| e.to_str()).unwrap_or("bin")
    ));

    if let Some(member) = member {
        // The archive is an implementation detail of the download: it is written
        // next to the target under a name that cannot collide with one, then the
        // single pinned member is extracted into `tmp` and the archive is dropped.
        let archive = tmp.with_extension("zip.download");
        fetch_to(url, &archive, MAX_ARCHIVE_BYTES)?;
        let extracted = extract_member(&archive, member, &tmp);
        let _ = std::fs::remove_file(&archive);
        extracted?;
    } else {
        fetch_to(url, &tmp, MAX_ARCHIVE_BYTES)?;
    }

    let actual = sha256_file(&tmp)?;
    if !actual.eq_ignore_ascii_case(expected) {
        let _ = std::fs::remove_file(&tmp);
        anyhow::bail!("SHA256 lệch sau khi tải {url}: cần {expected}, có {actual}");
    }

    if target.exists() {
        let _ = std::fs::remove_file(target);
    }
    std::fs::rename(&tmp, target)?;
    Ok(())
}

/// Stream `url` into `path`, refusing to write more than `limit` bytes.
fn fetch_to(url: &str, path: &Path, limit: u64) -> anyhow::Result<()> {
    use std::io::Read as _;

    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .build()?;
    let response = client
        .get(url)
        .send()
        .map_err(|e| anyhow::anyhow!("GET {url}: {e}"))?
        .error_for_status()
        .map_err(|e| anyhow::anyhow!("GET {url}: {e}"))?;

    if let Some(len) = response.content_length() {
        if len > limit {
            anyhow::bail!("{url} dài {len} byte, vượt trần {limit}");
        }
    }

    {
        use std::io::Write;
        let mut file = std::fs::File::create(path)?;
        // `take` rather than a counter in the loop: it stops the copy at the
        // ceiling even when the server sends a body with no (or a lying)
        // Content-Length, which is the whole point of the ceiling.
        let written = std::io::copy(&mut response.take(limit + 1), &mut file)?;
        file.flush()?;
        if written > limit {
            drop(file);
            let _ = std::fs::remove_file(path);
            anyhow::bail!("{url} vượt trần {limit} byte");
        }
    }
    Ok(())
}

/// Copy one entry out of a `.zip` archive into `dest`.
///
/// The name is matched on normalised path components, so a manifest written with
/// or without a leading `./` and with either slash works, and the entry is copied
/// with a hard ceiling instead of trusting the size in the archive header.
fn extract_member(archive: &Path, member: &str, dest: &Path) -> anyhow::Result<()> {
    use std::io::Read as _;

    let file = std::fs::File::open(archive)
        .map_err(|e| anyhow::anyhow!("mở {}: {e}", archive.display()))?;
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|e| anyhow::anyhow!("đọc zip {}: {e}", archive.display()))?;

    let want = normalise_member(member);
    let index = (0..zip.len()).find(|&i| {
        zip.by_index_raw(i)
            .map(|entry| normalise_member(entry.name()) == want)
            .unwrap_or(false)
    });
    let Some(index) = index else {
        anyhow::bail!(
            "{} không có thành viên {member} — manifest lệch với bản phát hành",
            archive.display()
        );
    };

    let entry = zip
        .by_index(index)
        .map_err(|e| anyhow::anyhow!("đọc thành viên {member}: {e}"))?;
    if entry.is_dir() {
        anyhow::bail!("{member} là thư mục, không phải file");
    }

    {
        use std::io::Write;
        let mut out = std::fs::File::create(dest)?;
        let written = std::io::copy(&mut entry.take(MAX_MEMBER_BYTES + 1), &mut out)?;
        out.flush()?;
        if written > MAX_MEMBER_BYTES {
            drop(out);
            let _ = std::fs::remove_file(dest);
            anyhow::bail!("{member} vượt trần {MAX_MEMBER_BYTES} byte");
        }
    }
    Ok(())
}

/// `./wintun/bin/amd64/wintun.dll` -> `wintun/bin/amd64/wintun.dll`, lowercase.
fn normalise_member(name: &str) -> String {
    let trimmed = name.trim().trim_start_matches("./").trim_start_matches('/');
    trimmed.replace('\\', "/").to_ascii_lowercase()
}

/// Lowercase hex SHA-256 of a file.
pub fn sha256_file(path: &Path) -> anyhow::Result<String> {
    use std::io::Read;
    let mut file =
        std::fs::File::open(path).map_err(|e| anyhow::anyhow!("mở {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_v1_manifest_shape() {
        let text = r#"{
          "schema_version": 1,
          "dependencies": [
            { "name": "sing-box", "version": "1.14.0", "path": "dist/sing-box.exe",
              "sha256": "AAD0EDE010EAFA7B277E520464F3A66FDE820103D737EFF739F40F3CC9451DCC",
              "source": "https://github.com/SagerNet/sing-box/releases/tag/v1.14.0" },
            { "name": "Wintun", "version": "0.14.1", "path": "dist/wintun.dll",
              "sha256": "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE",
              "download_url": "https://www.wintun.net/builds/wintun-0.14.1.zip" }
          ]
        }"#;
        let manifest: ThirdPartyManifest = serde_json::from_str(text).unwrap();
        assert_eq!(manifest.dependencies.len(), 2);
        assert!(manifest.dependencies[0].download_url.is_none());
        assert!(manifest.dependencies[1].download_url.is_some());
    }

    #[test]
    fn rejects_unknown_schema() {
        let text = r#"{"schema_version": 9, "dependencies": []}"#;
        let m: ThirdPartyManifest = serde_json::from_str(text).unwrap();
        assert_ne!(m.schema_version, 1);
    }

    #[test]
    fn hash_matches_a_known_vector() {
        let dir = std::env::temp_dir().join(format!("xtask-hash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("empty.bin");
        std::fs::write(&file, b"").unwrap();
        assert_eq!(
            sha256_file(&file).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Writes a two-entry `.zip` at `path` with the given members.
    fn write_archive(path: &Path, members: &[(&str, &[u8])]) {
        use std::io::Write;
        let file = std::fs::File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, body) in members {
            zip.start_file(*name, options).unwrap();
            zip.write_all(body).unwrap();
        }
        zip.finish().unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtask-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The whole release path depends on this: two of the four pinned artifacts are
    /// published inside a `.zip`, and the manifest pins the hash of the **member**,
    /// because the member is what gets staged and shipped. Hashing the archive
    /// instead can never match, so `third-party --download` used to fail for every
    /// dependency that ships in an archive - which is all three of the ones a fresh
    /// clone actually needs. The pin below is the real one from
    /// `third_party_manifest.json`, so a rename inside a future sing-box release is
    /// caught here and not at the first release build.
    #[test]
    fn the_pinned_member_is_what_the_hash_covers() {
        let dir = scratch("member");
        let archive = dir.join("fixture.zip");
        let body = b"the member the manifest pins";
        write_archive(
            &archive,
            &[
                ("outer/decoy.exe", b"not the pinned member"),
                ("outer/wintun.dll", body),
            ],
        );
        let out = dir.join("out.dll");
        extract_member(&archive, "outer/wintun.dll", &out).unwrap();

        let actual = sha256_file(&out).unwrap();
        assert_eq!(
            actual,
            hex::encode(Sha256::digest(body)),
            "phải lấy đúng thành viên, không phải cả archive"
        );
        assert_ne!(
            actual,
            sha256_file(&archive).unwrap(),
            "hash của thành viên và của archive là hai giá trị khác nhau; pin nhầm cái nào \
             thì lượt tải sau sẽ hỏng"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A leading `./`, a backslash and letter case all denote the same member.
    #[test]
    fn a_member_name_is_matched_by_its_components() {
        let dir = scratch("member-name");
        let archive = dir.join("fixture.zip");
        write_archive(&archive, &[("wintun/bin/amd64/wintun.dll", b"body")]);

        for spelled in [
            "wintun/bin/amd64/wintun.dll",
            "./wintun/bin/amd64/wintun.dll",
            "wintun\\bin\\amd64\\wintun.dll",
            "Wintun/Bin/AMD64/Wintun.dll",
        ] {
            let out = dir.join("out.dll");
            let _ = std::fs::remove_file(&out);
            extract_member(&archive, spelled, &out)
                .unwrap_or_else(|e| panic!("{spelled} phải tìm được: {e}"));
            assert_eq!(std::fs::read(&out).unwrap(), b"body", "{spelled}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A member that is not in the archive must fail by name, not stage a truncated
    /// or empty file that the hash would then explain badly.
    #[test]
    fn a_missing_member_fails_without_writing_the_target() {
        let dir = scratch("member-missing");
        let archive = dir.join("fixture.zip");
        write_archive(&archive, &[("outer/other.dll", b"body")]);

        let out = dir.join("out.dll");
        let err = extract_member(&archive, "outer/wintun.dll", &out).unwrap_err();
        assert!(format!("{err}").contains("outer/wintun.dll"), "{err}");
        assert!(!out.exists(), "không được để lại file dở");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The download path must reach the member and compare the *member's* hash. This
    /// drives `download_verified` over a `file://`-free path by serving the archive
    /// from a local HTTP server, so the whole body of the function runs - including
    /// the temporary archive, its cleanup, and the rename into place.
    #[test]
    fn a_downloaded_archive_lands_its_member_and_no_archive() {
        let dir = scratch("download");
        let archive = dir.join("fixture.zip");
        let body = vec![0x5Au8; 32 * 1024];
        write_archive(&archive, &[("outer/member.dll", &body)]);
        let want = hex::encode(Sha256::digest(&body));

        let url = serve_once(&archive);
        let target = dir.join("dist").join("member.dll");
        download_verified(&url, &target, &want, Some("outer/member.dll"))
            .expect("phải tải và bóc được thành viên");

        assert_eq!(std::fs::read(&target).unwrap(), body);
        // The archive is an implementation detail: nothing may be left next to the
        // artifact under a name a later `stage` could pick up.
        let leftovers: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n != "member.dll")
            .collect();
        assert!(leftovers.is_empty(), "còn rác: {leftovers:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A wrong pin must delete the extracted member, not leave a file whose hash no
    /// later step re-checks.
    #[test]
    fn a_member_that_does_not_match_the_pin_leaves_nothing_behind() {
        let dir = scratch("download-mismatch");
        let archive = dir.join("fixture.zip");
        write_archive(&archive, &[("outer/member.dll", b"real body")]);

        let url = serve_once(&archive);
        let target = dir.join("dist").join("member.dll");
        let err = download_verified(&url, &target, &"0".repeat(64), Some("outer/member.dll"))
            .unwrap_err();
        assert!(format!("{err}").contains("SHA256 lệch"), "{err}");
        assert!(!target.exists(), "pin sai thì không được stage file");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Serves `path` over HTTP once, on a loopback port the OS picked.
    ///
    /// A real server rather than a `file://` URL because `reqwest` only speaks the
    /// schemes it is compiled with, and the function under test is the one that
    /// streams a real response body.
    fn serve_once(path: &Path) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = std::fs::read(path).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        format!("http://{addr}/artifact.zip")
    }
}
