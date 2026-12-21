//! Internet Options (WinINet) helpers for `system proxy` mode.
//!
//! v1 wrote `ProxyEnable`/`ProxyServer`/`ProxyOverride` and never saved the old
//! value, so Disconnect replaced the user's own proxy configuration with
//! nothing. Here the previous state is captured first and restored on disable.

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows_sys::Win32::Security::{ImpersonateLoggedOnUser, RevertToSelf};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SAM_FLAGS, REG_SZ,
};
use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

use vpn_proto::ErrorCode;

const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const REG_OPEN_STATUS_NOT_FOUND: u32 = 2;

/// Snapshot of the user's own proxy settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProxyState {
    pub enable: bool,
    pub server: Option<String>,
    pub override_list: Option<String>,
}

/// Undo record for one `enable_for_active_user`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProxyRestore {
    /// Address we installed. Lets a restart tell "still our proxy" from "the
    /// user has since pointed the machine somewhere else".
    pub port: u16,
    pub previous: ProxyState,
}

impl ProxyState {
    /// `true` when restoring our snapshot cannot overwrite a deliberate change.
    ///
    /// A missing `ProxyServer` means the value was never set (or we deleted it
    /// and have not finished), so it still belongs to us. A different server is
    /// the user's own choice and is left alone.
    pub fn ours_to_restore(&self, port: u16) -> bool {
        match &self.server {
            Some(server) => *server == format!("127.0.0.1:{port}"),
            None => true,
        }
    }
}

/// Read the current per-user proxy configuration.
pub fn read() -> Result<ProxyState, ErrorCode> {
    let key = open_key(KEY_QUERY_VALUE)?;
    let state = ProxyState {
        enable: read_dword(key, "ProxyEnable")?.unwrap_or(0) != 0,
        server: read_string(key, "ProxyServer")?,
        override_list: read_string(key, "ProxyOverride")?,
    };
    close(key);
    Ok(state)
}

/// Point the system proxy at `127.0.0.1:<port>`.
pub fn enable(port: u16) -> Result<(), ErrorCode> {
    let key = open_key(KEY_QUERY_VALUE | KEY_SET_VALUE)?;
    let server = format!("127.0.0.1:{port}");
    let result = (|| {
        write_string(key, "ProxyServer", &server)?;
        write_string(key, "ProxyOverride", "<local>")?;
        write_dword(key, "ProxyEnable", 1)
    })();
    close(key);
    notify();
    result
}

/// Turn the proxy off, restoring the previous settings when known.
pub fn restore(previous: Option<&ProxyState>) -> Result<(), ErrorCode> {
    let key = open_key(KEY_QUERY_VALUE | KEY_SET_VALUE)?;
    let result: Result<(), ErrorCode> = match previous {
        Some(prev) => {
            let step = || -> Result<(), ErrorCode> {
                write_dword(key, "ProxyEnable", u32::from(prev.enable))?;
                match &prev.server {
                    Some(s) => write_string(key, "ProxyServer", s)?,
                    None => delete_value(key, "ProxyServer")?,
                }
                match &prev.override_list {
                    Some(s) => write_string(key, "ProxyOverride", s)?,
                    None => delete_value(key, "ProxyOverride")?,
                }
                Ok(())
            };
            step()
        }
        None => write_dword(key, "ProxyEnable", 0),
    };
    close(key);
    notify();
    result
}

/// Read the proxy settings of the *interactive user*.
///
/// The daemon is LocalSystem, whose `HKEY_CURRENT_USER` is `S-1-5-18`. A proxy
/// written there changes nothing the user runs, so every production call has to
/// go through the logged-on user's token; only a `--console` run in the user's
/// own session can use `HKCU` directly.
pub fn read_for_active_user() -> Result<ProxyState, ErrorCode> {
    with_user_hive(read)
}

/// Point the interactive user's proxy at `127.0.0.1:<port>`.
///
/// Returns the snapshot needed to undo it. On a partial write the snapshot is
/// restored before the error is returned, so a failed enable cannot leave the
/// user with half of our settings and no way back.
pub fn enable_for_active_user(port: u16) -> Result<ProxyRestore, ErrorCode> {
    with_user_hive(|| {
        let previous = read()?;
        if let Err(e) = enable(port) {
            let _ = restore(Some(&previous));
            return Err(e);
        }
        Ok(ProxyRestore { port, previous })
    })
}

/// Put back what [`enable_for_active_user`] replaced.
pub fn restore_for_active_user(marker: &ProxyRestore) -> Result<(), ErrorCode> {
    with_user_hive(|| restore(Some(&marker.previous)))
}

/// Is this process running in the session the user is looking at?
fn current_session_is_active() -> bool {
    let Some(active) = crate::session::active_session_id() else {
        return false;
    };
    let mut session = 0u32;
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) != 0 && session == active }
}

/// Revert the thread impersonation even if the closure panics.
struct Impersonation(HANDLE);

impl Drop for Impersonation {
    fn drop(&mut self) {
        unsafe {
            RevertToSelf();
            CloseHandle(self.0);
        }
    }
}

/// Run `f` with `HKEY_CURRENT_USER` resolving to the interactive user's hive.
fn with_user_hive<T>(f: impl FnOnce() -> Result<T, ErrorCode>) -> Result<T, ErrorCode> {
    if current_session_is_active() {
        return f();
    }

    // `WTSQueryUserToken` requires SeTcbPrivilege, which LocalSystem holds but
    // does not necessarily have enabled. Idempotent.
    crate::session::enable_privilege("SeTcbPrivilege")?;
    let session = crate::session::active_session_id().ok_or_else(|| {
        ErrorCode::Internal("không có phiên người dùng nào đang hoạt động".into())
    })?;

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut token) == 0 {
            let err = GetLastError();
            return Err(ErrorCode::Internal(format!(
                "WTSQueryUserToken({session}): {}",
                std::io::Error::from_raw_os_error(err as i32)
            )));
        }
        if ImpersonateLoggedOnUser(token) == 0 {
            let err = GetLastError();
            CloseHandle(token);
            return Err(ErrorCode::Internal(format!(
                "ImpersonateLoggedOnUser: {}",
                std::io::Error::from_raw_os_error(err as i32)
            )));
        }
        let _guard = Impersonation(token);
        f()
    }
}

/// Notify running applications that the settings changed.
fn notify() {
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }
}

fn open_key(access: REG_SAM_FLAGS) -> Result<HKEY, ErrorCode> {
    let path = to_wide(INTERNET_SETTINGS);
    let mut key: HKEY = std::ptr::null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, access, &mut key) };
    if status != ERROR_SUCCESS {
        return Err(ErrorCode::Internal(format!("RegOpenKeyExW lỗi {status}")));
    }
    Ok(key)
}

fn close(key: HKEY) {
    unsafe {
        RegCloseKey(key);
    }
}

fn read_dword(key: HKEY, name: &str) -> Result<Option<u32>, ErrorCode> {
    let Some(bytes) = read_raw(key, name)? else {
        return Ok(None);
    };
    let mut buf = [0u8; 4];
    let n = bytes.len().min(4);
    buf[..n].copy_from_slice(&bytes[..n]);
    Ok(Some(u32::from_le_bytes(buf)))
}

fn read_string(key: HKEY, name: &str) -> Result<Option<String>, ErrorCode> {
    let Some(bytes) = read_raw(key, name)? else {
        return Ok(None);
    };
    Ok(Some(decode_utf16(&bytes)))
}

fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn read_raw(key: HKEY, name: &str) -> Result<Option<Vec<u8>>, ErrorCode> {
    let wide = to_wide(name);
    let mut kind = 0u32;
    let mut len = 0u32;
    let status = unsafe {
        RegQueryValueExW(
            key,
            wide.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut len,
        )
    };
    if status == REG_OPEN_STATUS_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(ErrorCode::Internal(format!(
            "RegQueryValueExW (size) lỗi {status}"
        )));
    }

    let mut buf = vec![0u8; len as usize];
    let status = unsafe {
        RegQueryValueExW(
            key,
            wide.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    if status != ERROR_SUCCESS {
        return Ok(None);
    }
    buf.truncate(len as usize);
    Ok(Some(buf))
}

fn write_dword(key: HKEY, name: &str, value: u32) -> Result<(), ErrorCode> {
    write_raw(key, name, REG_DWORD, &value.to_le_bytes())
}

fn write_string(key: HKEY, name: &str, value: &str) -> Result<(), ErrorCode> {
    let mut bytes: Vec<u8> = value.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    bytes.extend_from_slice(&[0, 0]);
    write_raw(key, name, REG_SZ, &bytes)
}

fn write_raw(key: HKEY, name: &str, kind: u32, data: &[u8]) -> Result<(), ErrorCode> {
    let wide = to_wide(name);
    let status = unsafe {
        RegSetValueExW(
            key,
            wide.as_ptr(),
            0,
            kind,
            data.as_ptr(),
            data.len() as u32,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(ErrorCode::Internal(format!("RegSetValueExW lỗi {status}")));
    }
    Ok(())
}

fn delete_value(key: HKEY, name: &str) -> Result<(), ErrorCode> {
    let wide = to_wide(name);
    unsafe {
        RegDeleteValueW(key, wide.as_ptr());
    }
    Ok(())
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_server_value_is_still_ours_to_restore() {
        let state = ProxyState {
            enable: false,
            server: None,
            override_list: None,
        };
        assert!(state.ours_to_restore(2080));
    }

    #[test]
    fn our_own_address_is_restorable() {
        let state = ProxyState {
            enable: true,
            server: Some("127.0.0.1:2080".into()),
            override_list: Some("<local>".into()),
        };
        assert!(state.ours_to_restore(2080));
    }

    #[test]
    fn a_proxy_the_user_changed_is_not_clobbered() {
        let state = ProxyState {
            enable: true,
            server: Some("corp-proxy:8080".into()),
            override_list: None,
        };
        assert!(!state.ours_to_restore(2080));
        // Same server string on another port could only be a user change.
        assert!(!state.ours_to_restore(2081));
    }

    #[test]
    fn the_undo_record_survives_a_state_file_roundtrip() {
        let marker = ProxyRestore {
            port: 2080,
            previous: ProxyState {
                enable: true,
                server: Some("corp-proxy:8080".into()),
                override_list: Some("*.internal".into()),
            },
        };
        let json = serde_json::to_string(&marker).expect("serialize");
        let parsed: ProxyRestore = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, marker);
    }

    #[test]
    fn utf16_decoding_stops_at_nul() {
        let mut bytes: Vec<u8> = "hello"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        bytes.extend_from_slice(&[0, 0, 65, 0]);
        assert_eq!(decode_utf16(&bytes), "hello");
    }
}
