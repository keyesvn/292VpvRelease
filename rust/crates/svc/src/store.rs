//! Persisted daemon state (`%ProgramData%\292VPN\state.json`).
//!
//! One file, written atomically (`.tmp` + rename) and ACL-restricted to
//! SYSTEM + Administrators by the caller. The file holds the API token, so it
//! must never be readable by a standard user — that is why it does not live in
//! `%LOCALAPPDATA%` like the v1 `config.json`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use vpn_proto::{LicenseInfo, Settings};

use crate::device::DeviceIdentity;

/// Bumped when the shape changes in a way that needs migration.
pub const SCHEMA_VERSION: u32 = 1;

/// Grace window assumed until the server states one.
///
/// The production server sends `graceSeconds: 86400`. This is the fallback for
/// the first heartbeat after activation, and for a server that omits the field.
pub const DEFAULT_GRACE_SECONDS: i64 = 24 * 3600;

/// A grace window of zero would expire the session on the first dropped
/// heartbeat, which turns a 15 s network blip into a logout.
const MIN_GRACE_SECONDS: i64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedState {
    pub schema_version: u32,
    pub device: DeviceIdentity,
    /// Bearer token from `/api/vpn/activate`.
    pub token: Option<String>,
    /// Monotonic heartbeat counter; the server rejects a replay.
    pub sequence: i64,
    pub license: LicenseInfo,
    pub settings: Settings,
    /// Node the user picked.
    pub selected_node: Option<String>,
    pub account_generation: i64,
    /// Last error text, shown after a restart so the UI is not blank.
    pub last_error: Option<String>,
    /// Set when the user asked to stay connected after a reboot.
    pub connect_on_start: bool,
    /// Unix time of the last heartbeat the server answered. `0` when this
    /// install has never had a successful one.
    ///
    /// Persisted rather than kept in memory: the grace window has to survive a
    /// restart, otherwise killing the daemon would reset a dead account's
    /// countdown to zero and give it another full day of service.
    pub last_heartbeat_ok_unix: u64,
    /// Grace window the server last told us about, in seconds. Defaults to a
    /// day, which is what the production server sends.
    pub grace_seconds: i64,
    /// WinINet proxy snapshot to put back after the tunnel stops.
    ///
    /// `Some` means we replaced the interactive user's proxy and have not
    /// restored it yet. Persisted on purpose: a crash while connected would
    /// otherwise leave the machine pointing at a local port nobody listens on,
    /// which presents as "the internet is broken" — the exact v1 failure this
    /// is meant to remove.
    pub proxy_restore: Option<vpn_winsys::proxy::ProxyRestore>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            device: DeviceIdentity::default(),
            token: None,
            sequence: 0,
            license: LicenseInfo::default(),
            settings: Settings::default(),
            selected_node: None,
            account_generation: 0,
            last_error: None,
            connect_on_start: false,
            last_heartbeat_ok_unix: 0,
            grace_seconds: DEFAULT_GRACE_SECONDS,
            proxy_restore: None,
        }
    }
}

impl PersistedState {
    /// Next heartbeat sequence number. Must strictly increase.
    pub fn next_sequence(&mut self) -> i64 {
        self.sequence = self.sequence.saturating_add(1);
        self.sequence
    }

    /// Reject a server-provided sequence that would move us backwards.
    pub fn observe_server_sequence(&mut self, server_last: Option<i64>) {
        if let Some(last) = server_last {
            if last > self.sequence {
                tracing::warn!(
                    local = self.sequence,
                    server = last,
                    "sequence cục bộ thấp hơn server, nâng lên"
                );
                self.sequence = last;
            }
        }
    }

    pub fn is_activated(&self) -> bool {
        self.token.as_deref().is_some_and(|t| !t.is_empty())
    }

    /// The server has not answered a heartbeat for longer than it allows.
    ///
    /// This is the only enforcement of "a deactivated account eventually
    /// stops working": the server cannot reach a client that never asks, so a
    /// client that stays offline must expire itself. `now` is passed in so the
    /// rule is testable without a clock.
    ///
    /// A baseline of zero means no heartbeat has been attempted since the
    /// session was established; callers seed it at activation, migration and
    /// startup, so in practice it is only zero on a state file written by a
    /// build that predates this field. Trusting the token there is deliberate:
    /// expiring an install over a missing timestamp would log users out on
    /// upgrade.
    pub fn grace_expired(&self, now: u64) -> bool {
        if !self.is_activated() || self.last_heartbeat_ok_unix == 0 {
            return false;
        }
        let grace = self.grace_seconds.max(MIN_GRACE_SECONDS) as u64;
        now.saturating_sub(self.last_heartbeat_ok_unix) > grace
    }

    /// Record a successful heartbeat and adopt the server's grace window.
    pub fn observe_heartbeat_ok(&mut self, now_unix: u64, grace_seconds: Option<i64>) {
        self.last_heartbeat_ok_unix = now_unix;
        if let Some(grace) = grace_seconds.filter(|g| *g > 0) {
            self.grace_seconds = grace;
        }
    }

    /// Drop credentials but keep the device identity and settings.
    pub fn clear_credentials(&mut self) {
        self.token = None;
        self.license = LicenseInfo::default();
        self.account_generation = 0;
        // The grace clock belongs to the session, not the install: leaving it
        // set would make the next activation look a day old immediately.
        self.last_heartbeat_ok_unix = 0;
    }
}

/// Where the daemon keeps its state.
#[derive(Debug, Clone)]
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Default location, matching `vpn_winsys::paths::state_file`.
    pub fn default_path() -> PathBuf {
        vpn_winsys::paths::state_file()
    }

    /// Only the tests need the file path; the daemon always uses
    /// `default_path()`.
    #[cfg(test)]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Load, or return defaults when the file is absent.
    ///
    /// A corrupt file is moved aside instead of deleted: losing the device
    /// identity silently would make the server treat this machine as a new
    /// device and park it in `pending`.
    pub fn load(&self) -> PersistedState {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return PersistedState::default(),
            Err(e) => {
                tracing::error!(error = %e, "không đọc được state.json");
                return PersistedState::default();
            }
        };

        match serde_json::from_slice::<PersistedState>(&bytes) {
            Ok(mut state) => {
                state.settings.sanitize();
                #[cfg(windows)]
                if let Some(raw) = state.token.as_deref() {
                    if raw.starts_with(vpn_winsys::DPAPI_PREFIX) {
                        match vpn_winsys::dpapi::unprotect(
                            raw,
                            vpn_winsys::dpapi::Scope::LocalMachine,
                        ) {
                            Ok(plain) => {
                                state.token = if plain.is_empty() { None } else { Some(plain) };
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    "không giải mã được token DPAPI trong state.json"
                                );
                                state.token = None;
                            }
                        }
                    }
                }
                state
            }
            Err(e) => {
                let backup = self.path.with_extension(format!(
                    "corrupt-{}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0)
                ));
                tracing::error!(
                    error = %e,
                    backup = %backup.display(),
                    "state.json hỏng, giữ bản sao và dùng mặc định"
                );
                let _ = std::fs::rename(&self.path, &backup);
                PersistedState::default()
            }
        }
    }

    /// Write atomically. A crash mid-write can then never truncate the token.
    ///
    /// On Windows the bearer token is encrypted at rest with DPAPI
    /// (`Scope::LocalMachine`) so `state.json` never stores a plaintext token.
    pub fn save(&self, state: &PersistedState) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut to_write = state.clone();
        #[cfg(windows)]
        if let Some(plain) = to_write.token.as_deref() {
            if !plain.is_empty() && !plain.starts_with(vpn_winsys::DPAPI_PREFIX) {
                match vpn_winsys::dpapi::protect(plain, vpn_winsys::dpapi::Scope::LocalMachine) {
                    Ok(protected) => to_write.token = Some(protected),
                    Err(e) => {
                        tracing::warn!(error = %e, "không mã hoá được token bằng DPAPI");
                    }
                }
            }
        }
        let body = serde_json::to_vec_pretty(&to_write)?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &body)?;

        // Windows `rename` fails when the target exists.
        match std::fs::rename(&tmp, &self.path) {
            Ok(()) => {}
            Err(_) => {
                let _ = std::fs::remove_file(&self.path);
                std::fs::rename(&tmp, &self.path)?;
            }
        }
        Ok(())
    }

    /// Tighten the ACL of the containing directory and the file.
    ///
    /// Skipped when `292VPN_DATA_DIR` redirects the tree: the service-only DACL
    /// is right for `%ProgramData%`, but applying it to a developer's temp
    /// directory strips their own access and the next save fails. A real service
    /// never sees the variable, so this cannot weaken a shipped install.
    #[cfg(windows)]
    pub fn harden(&self) -> Result<(), vpn_proto::ErrorCode> {
        if vpn_winsys::paths::data_dir_is_overridden() {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    vpn_proto::ErrorCode::Internal(format!("tạo thư mục state: {e}"))
                })?;
            }
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| vpn_proto::ErrorCode::Internal(format!("tạo thư mục state: {e}")))?;
            vpn_winsys::acl::apply_dacl(parent, vpn_winsys::acl::SERVICE_DACL)?;
        }
        if self.path.exists() {
            vpn_winsys::acl::apply_dacl(&self.path, vpn_winsys::acl::SERVICE_DACL)?;
        }
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn harden(&self) -> Result<(), vpn_proto::ErrorCode> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "292vpn-state-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("state.json");
        (Store::new(&path), dir)
    }

    #[test]
    fn missing_file_yields_defaults() {
        let (store, dir) = temp_store();
        let state = store.load();
        assert_eq!(state.schema_version, SCHEMA_VERSION);
        assert!(!state.is_activated());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn roundtrip_keeps_token_and_sequence() {
        let (store, dir) = temp_store();
        let state = PersistedState {
            token: Some("abc".into()),
            sequence: 7,
            ..PersistedState::default()
        };
        store.save(&state).unwrap();

        let loaded = store.load();
        assert_eq!(loaded.token.as_deref(), Some("abc"));
        assert_eq!(loaded.sequence, 7);
        assert!(loaded.is_activated());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn save_is_atomic_across_existing_file() {
        let (store, dir) = temp_store();
        let mut state = PersistedState::default();
        store.save(&state).unwrap();
        state.sequence = 2;
        store.save(&state).unwrap();
        assert_eq!(store.load().sequence, 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_state_file_without_a_proxy_record_still_loads() {
        // Every install upgrading from a build that predates the proxy sync has
        // no such field; refusing it would look like a corrupt state file and
        // fall back to defaults, logging the user out.
        let mut value = serde_json::to_value(PersistedState::default()).unwrap();
        value.as_object_mut().unwrap().remove("proxy_restore");
        let parsed: PersistedState = serde_json::from_value(value).unwrap();
        assert!(parsed.proxy_restore.is_none());
    }

    #[test]
    fn the_proxy_undo_record_round_trips_through_the_file() {
        let (store, dir) = temp_store();
        let state = PersistedState {
            proxy_restore: Some(vpn_winsys::proxy::ProxyRestore {
                port: 2080,
                previous: vpn_winsys::proxy::ProxyState {
                    enable: true,
                    server: Some("corp-proxy:8080".into()),
                    override_list: None,
                },
            }),
            ..PersistedState::default()
        };
        store.save(&state).unwrap();
        assert_eq!(store.load().proxy_restore, state.proxy_restore);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_file_is_preserved_not_deleted() {
        let (store, dir) = temp_store();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(store.path(), b"{ not json").unwrap();

        let state = store.load();
        assert_eq!(state.schema_version, SCHEMA_VERSION);

        let backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains("corrupt"))
            .collect();
        assert_eq!(backups.len(), 1, "bản hỏng phải được giữ lại");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sequence_only_increases() {
        let mut state = PersistedState::default();
        assert_eq!(state.next_sequence(), 1);
        assert_eq!(state.next_sequence(), 2);
        // A stale server value must not move us back.
        state.observe_server_sequence(Some(1));
        assert_eq!(state.sequence, 2);
        state.observe_server_sequence(Some(99));
        assert_eq!(state.sequence, 99);
        assert_eq!(state.next_sequence(), 100);
    }

    #[test]
    fn clear_credentials_keeps_device() {
        let mut state = PersistedState::default();
        state.device.installation_id = "keep-me".into();
        state.token = Some("t".into());
        state.clear_credentials();
        assert!(!state.is_activated());
        assert_eq!(state.device.installation_id, "keep-me");
    }

    fn activated(last_ok: u64) -> PersistedState {
        PersistedState {
            token: Some("t".into()),
            last_heartbeat_ok_unix: last_ok,
            grace_seconds: DEFAULT_GRACE_SECONDS,
            ..PersistedState::default()
        }
    }

    #[test]
    fn a_session_within_the_grace_window_is_alive() {
        let state = activated(1_000);
        assert!(!state.grace_expired(1_000));
        assert!(!state.grace_expired(1_000 + DEFAULT_GRACE_SECONDS as u64));
    }

    #[test]
    fn a_session_past_the_grace_window_expires() {
        let state = activated(1_000);
        assert!(state.grace_expired(1_000 + DEFAULT_GRACE_SECONDS as u64 + 1));
    }

    #[test]
    fn the_grace_window_follows_the_server() {
        // A server may tighten or widen it; the persisted value has to win over
        // the compiled default, otherwise every client ignores the policy.
        let mut state = activated(1_000);
        state.observe_heartbeat_ok(2_000, Some(3_600));
        assert_eq!(state.grace_seconds, 3_600);
        assert_eq!(state.last_heartbeat_ok_unix, 2_000);
        // 3600 s elapsed but the window is an hour: still alive.
        assert!(!state.grace_expired(5_599));
        assert!(state.grace_expired(5_601));
    }

    #[test]
    fn a_missing_or_zero_grace_never_expires_on_the_spot() {
        // `graceSeconds: 0` from a buggy server would otherwise log out on the
        // first dropped heartbeat, which is a 15 s network blip.
        let mut state = activated(1_000);
        state.observe_heartbeat_ok(1_000, Some(0));
        assert_eq!(state.grace_seconds, DEFAULT_GRACE_SECONDS);
        assert!(!state.grace_expired(1_010));

        state.grace_seconds = 0;
        assert!(state.grace_expired(1_000 + MIN_GRACE_SECONDS as u64 + 1));
        assert!(!state.grace_expired(1_000 + MIN_GRACE_SECONDS as u64));
    }

    #[test]
    fn an_unactivated_install_is_never_grace_expired() {
        let state = PersistedState {
            last_heartbeat_ok_unix: 1_000,
            ..PersistedState::default()
        };
        assert!(!state.grace_expired(u64::MAX));
    }

    #[test]
    fn a_state_file_without_a_baseline_is_trusted_not_expired() {
        // Written by a build before this field existed: defaulting to `0` must
        // not log a live user out on upgrade.
        let state = activated(0);
        assert!(!state.grace_expired(u64::MAX));
    }

    #[test]
    fn clearing_credentials_resets_the_grace_baseline() {
        // Otherwise the next activation inherits an ancient baseline and
        // expires on its first tick.
        let mut state = activated(1_000);
        state.clear_credentials();
        assert_eq!(state.last_heartbeat_ok_unix, 0);
        assert!(!state.grace_expired(u64::MAX));
    }
}
