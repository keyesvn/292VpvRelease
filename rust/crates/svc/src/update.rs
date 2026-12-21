//! Update orchestration for the daemon.
//!
//! The pure logic (manifest validation, hashing, source allow-list) lives in
//! `vpn_api::updater`; this module supplies the two platform pieces it needs —
//! HTTP and Authenticode — and turns the result into `proto::UpdateStatus`.
//!
//! The service, not the UI, drives updates: the installer runs elevated as
//! LocalSystem, the download cache is under `%ProgramData%`, and an update must
//! be able to proceed with no user logged in.

use std::path::Path;
use std::sync::Mutex;

use vpn_api::http::HttpTransport;
use vpn_api::updater::{self, Downloaded, SignatureVerifier, UpdateSources, UpdaterOptions};
use vpn_proto::{ErrorCode, UpdateStatus};

use crate::SERVICE_VERSION;

/// `WinVerifyTrust` + certificate-table read, behind the trait so the update
/// flow itself stays testable without a signed binary.
pub struct WinVerify;

impl SignatureVerifier for WinVerify {
    fn thumbprint(&self, path: &Path) -> Result<String, ErrorCode> {
        // `verify_thumbprint` needs the expected value, which we do not have at
        // this point; `verify` + `read_thumbprint` splits it the same way and
        // lets `check_and_download` do the comparison.
        vpn_winsys::signature::verify(path)?;
        vpn_winsys::signature::read_thumbprint(path)
    }
}

/// Everything the daemon remembers about an in-flight update.
///
/// Cheap to clone: the tracker is handed to the background download task while
/// the actor keeps its own handle, so `ApplyUpdate` can see the result.
#[derive(Debug, Default, Clone)]
pub struct UpdateTracker {
    /// Path of a verified installer waiting for `ApplyUpdate`.
    ready: std::sync::Arc<Mutex<Option<Downloaded>>>,
}

impl UpdateTracker {
    pub fn ready_path(&self) -> Option<Downloaded> {
        self.ready.lock().ok().and_then(|g| g.clone())
    }

    fn store(&self, downloaded: Option<Downloaded>) {
        if let Ok(mut guard) = self.ready.lock() {
            *guard = downloaded;
        }
    }

    /// Check the manifests and download the installer if a newer version
    /// exists. `progress` is called with the byte count as it grows.
    pub async fn check(
        &self,
        sources_path: &Path,
        cache_dir: &Path,
        progress: &mut (dyn FnMut(u64) + Send),
    ) -> UpdateStatus {
        let mut status = UpdateStatus {
            current_version: SERVICE_VERSION.to_string(),
            ..UpdateStatus::default()
        };

        let sources = UpdateSources::load(sources_path);
        let Some(thumbprint) = sources.trusted_thumbprint() else {
            // No pinned signer means we cannot tell a real installer from an
            // attacker's, so the only safe action is to refuse.
            status.error = Some("update_sources.json thiếu thumbprint người ký tin cậy".into());
            return status;
        };

        let transport = match HttpTransport::new() {
            Ok(t) => t,
            Err(e) => {
                status.error = Some(e.to_string());
                return status;
            }
        };

        let options = UpdaterOptions {
            current_version: SERVICE_VERSION,
            trusted_thumbprint: thumbprint,
            cache_dir,
            sources: &sources.manifest_urls,
        };

        match updater::check_and_download(&transport, &WinVerify, &options, progress).await {
            Ok(None) => {
                // Already current. Keep any previously downloaded installer:
                // it may be one the user has not applied yet.
            }
            Ok(Some(downloaded)) => {
                status.available_version = Some(downloaded.version.clone());
                status.ready_to_install = true;
                status.total_bytes = std::fs::metadata(&downloaded.path).ok().map(|m| m.len());
                self.store(Some(downloaded));
            }
            Err(e) => status.error = Some(e.to_string()),
        }

        status
    }
}

/// Handoff left for the *next* service process.
///
/// Serialised as JSON so the reconnect intent and the relaunch flag travel
/// together: a fresh process must be able to tell "the user wanted the tunnel
/// up" from "the user merely installed an update".
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Handoff {
    /// The UI was open when the update started, so reopen it.
    pub relaunch_ui: bool,
    /// The tunnel was connected; bring it back up after the restart.
    pub reconnect: bool,
}

impl Handoff {
    pub fn is_empty(&self) -> bool {
        !self.relaunch_ui && !self.reconnect
    }
}

/// Marker the daemon drops before it exits for an update.
///
/// The *old* service cannot relaunch the UI: it lives in session 0, and the
/// installer's `runascurrentuser` entry would run as SYSTEM there and stay
/// invisible. So the relaunch is deferred to the *new* service, which starts
/// inside the install and can launch into the interactive session properly.
///
/// The file is *deleted on read*, so it is a one-shot handoff rather than a
/// durable setting. That is why `connect_on_start` is not touched: that flag
/// means "reconnect after a reboot" and an update is not a reboot.
pub fn handoff_file() -> std::path::PathBuf {
    vpn_winsys::paths::runtime_dir().join("update-handoff.json")
}

/// Consume the handoff, if the previous process left one.
pub fn take_handoff() -> Option<Handoff> {
    take_handoff_at(&handoff_file())
}

/// Same, for an explicit path. Split out so the parsing and the one-shot
/// delete can be tested without writing into `%ProgramData%`.
pub fn take_handoff_at(path: &Path) -> Option<Handoff> {
    let raw = std::fs::read_to_string(path).ok()?;
    // Always remove, even when the contents are junk: a corrupt file must not
    // make the service retry the same broken transition on every start.
    let _ = std::fs::remove_file(path);
    match serde_json::from_str::<Handoff>(&raw) {
        Ok(handoff) if !handoff.is_empty() => Some(handoff),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(error = %e, "handoff cập nhật hỏng, bỏ qua");
            None
        }
    }
}

/// Installer must live in the download cache, exactly as v1 enforced.
///
/// Without this an admin who can write `state.json` could point the service at
/// an arbitrary signed executable and have it run as LocalSystem.
pub fn ensure_in_cache(installer: &Path, cache_dir: &Path) -> Result<(), ErrorCode> {
    let cache = std::fs::canonicalize(cache_dir)
        .map_err(|e| ErrorCode::Internal(format!("cache dir {}: {e}", cache_dir.display())))?;
    let target = std::fs::canonicalize(installer)
        .map_err(|e| ErrorCode::Internal(format!("installer {}: {e}", installer.display())))?;
    if target.parent() != Some(cache.as_path()) {
        return Err(ErrorCode::AccessDenied);
    }
    Ok(())
}

/// Spawn the verified installer and return its pid.
///
/// Never waits: the installer stops this very service in `PrepareToInstall`,
/// so blocking here would deadlock both processes.
pub fn spawn_installer(
    installer: &Path,
    cache_dir: &Path,
    handoff: &Handoff,
) -> Result<u32, ErrorCode> {
    ensure_in_cache(installer, cache_dir)?;

    // Record the intent *before* spawning: the new service only reads it after
    // this process is gone, and a crash between the two would otherwise leave
    // the user with no window after a successful update.
    let path = handoff_file();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ErrorCode::Internal(format!("tạo {}: {e}", parent.display())))?;
    }
    let body = serde_json::to_vec(handoff)
        .map_err(|e| ErrorCode::Internal(format!("mã hoá handoff: {e}")))?;
    std::fs::write(&path, body).map_err(|e| ErrorCode::Internal(format!("ghi handoff: {e}")))?;

    let child = std::process::Command::new(installer)
        .args(updater::installer_args_service())
        .current_dir(cache_dir)
        .spawn()
        .map_err(|e| {
            // The install never started, so no successor will read the file.
            let _ = std::fs::remove_file(&path);
            ErrorCode::Internal(format!("khởi chạy installer: {e}"))
        })?;
    Ok(child.id())
}

/// Relaunch the UI into the interactive session after an update.
///
/// Called once at startup by the *new* service. Returns `true` when a UI was
/// started. The caller has already consumed the handoff file, so this decides
/// only *whether it is safe* to launch, not whether the user asked.
#[cfg(windows)]
pub fn relaunch_ui() -> bool {
    let ui = vpn_winsys::paths::ui_exe();
    if !ui.is_file() {
        tracing::error!(path = %ui.display(), "không tìm thấy UI để mở lại sau cập nhật");
        return false;
    }

    // The user may have started it manually already; a second copy would only
    // fight over the single-instance mutex.
    let already_running = vpn_winsys::netinfo::running_processes()
        .iter()
        .any(|p| p.name.eq_ignore_ascii_case("292vpn-ui.exe"));
    if already_running {
        return false;
    }

    let Some(session) = vpn_winsys::session::active_session_id() else {
        tracing::warn!("không có phiên đăng nhập nào, bỏ qua việc mở lại UI");
        return false;
    };

    let workdir = vpn_winsys::paths::install_dir();
    match vpn_winsys::session::launch_in_session(
        session,
        &ui,
        &["--from-updater".to_string()],
        Some(&workdir),
    ) {
        Ok(pid) => {
            tracing::info!(pid, session, "đã mở lại UI sau cập nhật");
            true
        }
        Err(e) => {
            tracing::error!(error = %e, "không mở lại được UI sau cập nhật");
            false
        }
    }
}

#[cfg(not(windows))]
pub fn relaunch_ui() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_thumbprint_refuses_to_update() {
        let dir = std::env::temp_dir().join("292vpn-update-test-sources");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("update_sources.json");
        std::fs::write(
            &path,
            r#"{"manifest_urls":["https://raw.githubusercontent.com/keyesvn/292VpvRelease/main/update/stable.json"]}"#,
        )
        .unwrap();

        let tracker = UpdateTracker::default();
        let status = futures_block_on(tracker.check(&path, &dir, &mut |_| {}));
        assert!(status.error.is_some(), "phải từ chối khi thiếu thumbprint");
        assert!(!status.ready_to_install);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn installer_outside_the_cache_is_refused() {
        // An attacker who can write state.json must not be able to point the
        // service at C:\Windows\System32\something.exe and have it run as
        // LocalSystem.
        let root = unique_dir("cache-check");
        let cache = root.join("cache");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        let installer = elsewhere.join("292VPN-9.9.9-Setup.exe");
        std::fs::write(&installer, b"MZ").unwrap();

        let err = ensure_in_cache(&installer, &cache).unwrap_err();
        assert!(matches!(err, ErrorCode::AccessDenied), "got {err:?}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn installer_in_the_cache_is_accepted() {
        let root = unique_dir("cache-ok");
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        let installer = cache.join("292VPN-9.9.9-Setup.exe");
        std::fs::write(&installer, b"MZ").unwrap();

        assert!(ensure_in_cache(&installer, &cache).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn installer_in_a_cache_subdirectory_is_refused() {
        // `parent()` comparison, not `starts_with`: a nested directory could be
        // created by a standard user on some machines.
        let root = unique_dir("cache-nested");
        let cache = root.join("cache");
        let nested = cache.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let installer = nested.join("setup.exe");
        std::fs::write(&installer, b"MZ").unwrap();

        let err = ensure_in_cache(&installer, &cache).unwrap_err();
        assert!(matches!(err, ErrorCode::AccessDenied), "got {err:?}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn service_update_does_not_ask_the_installer_to_relaunch() {
        // `/RELAUNCHAPP` would start the UI inside Setup's session (0). The new
        // service launches it into the user session instead.
        let args = updater::installer_args_service();
        let joined = args.join(" ");
        assert!(!joined.contains("RELAUNCHAPP"), "args = {joined}");
        assert!(!joined.contains("OLDPID"), "args = {joined}");
        assert!(joined.contains("/VERYSILENT"));
        assert!(joined.contains("/SUPPRESSMSGBOXES"));
    }

    #[test]
    fn handoff_roundtrips_and_is_consumed_once() {
        let root = unique_dir("handoff");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("update-handoff.json");

        let handoff = Handoff {
            relaunch_ui: true,
            reconnect: true,
        };
        let body = serde_json::to_vec(&handoff).unwrap();
        std::fs::write(&path, body).unwrap();

        let first = take_handoff_at(&path).expect("lần đầu phải đọc được");
        assert!(first.relaunch_ui && first.reconnect);
        assert!(!path.exists(), "handoff phải bị xoá sau khi đọc");
        assert!(take_handoff_at(&path).is_none(), "chỉ dùng được một lần");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn empty_or_corrupt_handoff_is_ignored_and_deleted() {
        let root = unique_dir("handoff-bad");
        std::fs::create_dir_all(&root).unwrap();

        // All-false means "nothing to do": the update completed but there was
        // no tunnel and no UI, so the new service must stay quiet.
        let idle = root.join("idle.json");
        std::fs::write(&idle, br#"{"relaunch_ui":false,"reconnect":false}"#).unwrap();
        assert!(take_handoff_at(&idle).is_none());
        assert!(!idle.exists());

        // A truncated file must not make the service fail to start, and must
        // not be retried forever.
        let broken = root.join("broken.json");
        std::fs::write(&broken, b"{ not json").unwrap();
        assert!(take_handoff_at(&broken).is_none());
        assert!(!broken.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn absent_handoff_is_none() {
        let root = unique_dir("handoff-absent");
        assert!(take_handoff_at(&root.join("missing.json")).is_none());
    }

    fn unique_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "292vpn-update-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Minimal single-threaded executor: the crate's tests already depend on
    /// tokio, but a `current_thread` runtime keeps this test independent of the
    /// multi-thread feature set.
    fn futures_block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut)
    }
}
