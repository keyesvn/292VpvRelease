//! Named pipe security helpers.
//!
//! The DACL is applied by `CreateNamedPipeW` through `SECURITY_ATTRIBUTES`
//! (see `vpn-svc`), because a pipe is a kernel object with no filesystem path.
//! This module owns the two identity checks that matter:
//!
//! * the service must confirm the client image is our `292vpn-ui.exe`;
//! * the UI must confirm the server image is our `292vpn-svc.exe`.
//!
//! A DACL alone cannot do that: once interactive users may connect, any
//! process running as that user could talk to the daemon.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx,
    QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use vpn_proto::ErrorCode;

use crate::acl::to_wide;
use crate::service::SERVICE_NAME;

/// Image path of the process on the client end of `pipe`.
///
/// # Safety
/// `pipe` must be a handle owned by the caller that refers to a connected
/// named pipe instance and stays open for the duration of the call.
pub unsafe fn client_image_path(pipe: HANDLE) -> Result<PathBuf, ErrorCode> {
    let mut pid = 0u32;
    let ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) };
    if ok == 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "GetNamedPipeClientProcessId thất bại"
        );
        return Err(ErrorCode::AccessDenied);
    }
    process_image_path(pid)
}

/// PID of the process on the server end of `pipe`.
///
/// # Safety
/// `pipe` must be a handle owned by the caller that refers to a connected
/// named pipe instance and stays open for the duration of the call.
pub unsafe fn server_process_id(pipe: HANDLE) -> Result<u32, ErrorCode> {
    let mut pid = 0u32;
    let ok = unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) };
    if ok == 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "GetNamedPipeServerProcessId thất bại"
        );
        return Err(ErrorCode::AccessDenied);
    }
    Ok(pid)
}

/// Image path of the process on the server end of `pipe`.
///
/// # Safety
/// `pipe` must be a handle owned by the caller that refers to a connected
/// named pipe instance and stays open for the duration of the call.
pub unsafe fn server_image_path(pipe: HANDLE) -> Result<PathBuf, ErrorCode> {
    let pid = unsafe { server_process_id(pipe)? };
    process_image_path(pid)
}

/// Verify that the server end of `pipe` is our `292vpn-svc.exe`.
///
/// Checks the server process image directly first (covers `--console` runs
/// where the daemon is not registered with SCM). When the real Windows service
/// runs as `LocalSystem`, an unelevated client gets `ERROR_ACCESS_DENIED` from
/// `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` on that PID, so we fall
/// back to querying SCM (`SERVICE_QUERY_STATUS`, granted to `Authenticated
/// Users` by default): if `292VPNService` is `SERVICE_RUNNING` with that exact
/// PID, the pipe belongs to the installed service.
///
/// # Safety
/// `pipe` must be a handle owned by the caller that refers to a connected
/// named pipe instance and stays open for the duration of the call.
pub unsafe fn verify_server(pipe: HANDLE, expected: &Path) -> Result<(), String> {
    let pid = unsafe { server_process_id(pipe) }
        .map_err(|e| format!("không xác định được tiến trình service: {e}"))?;

    match process_image_path(pid) {
        Ok(actual) => {
            if same_image(expected, &actual) {
                Ok(())
            } else {
                Err(format!(
                    "kết nối tới tiến trình lạ ({}) thay vì service",
                    actual.display()
                ))
            }
        }
        Err(ErrorCode::AccessDenied) => {
            if let Some((svc_pid, bin_path)) = scm_service_identity(SERVICE_NAME) {
                if svc_pid == pid && same_image(expected, &bin_path) {
                    return Ok(());
                }
            }
            Err(format!(
                "không xác định được tiến trình service (PID {pid}): {}",
                ErrorCode::AccessDenied
            ))
        }
        Err(e) => Err(format!("không xác định được tiến trình service: {e}")),
    }
}

/// PID and configured executable path of a running Windows service from SCM.
///
/// `SC_MANAGER_CONNECT` + `SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG` succeed
/// for standard users on Windows, so an unelevated UI/CLI can verify a
/// `LocalSystem` service (both PID and binary path) without needing
/// `OpenProcess` on it.
pub fn scm_service_identity(service_name: &str) -> Option<(u32, PathBuf)> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let wide_name = to_wide(std::ffi::OsStr::new(service_name));
        let svc = OpenServiceW(
            scm,
            wide_name.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        );
        if svc.is_null() {
            CloseServiceHandle(scm);
            return None;
        }
        let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed = 0u32;
        let ok = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        let pid = if ok != 0 && status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId != 0
        {
            status.dwProcessId
        } else {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return None;
        };

        let mut cfg_needed = 0u32;
        QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut cfg_needed);
        if cfg_needed == 0 {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return None;
        }
        let mut buf = vec![0u8; cfg_needed as usize];
        let cfg_ok = QueryServiceConfigW(
            svc,
            buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
            cfg_needed,
            &mut cfg_needed,
        );
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if cfg_ok == 0 {
            return None;
        }
        let cfg = &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        if cfg.lpBinaryPathName.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *cfg.lpBinaryPathName.add(len) != 0 {
            len += 1;
        }
        let raw = String::from_utf16_lossy(std::slice::from_raw_parts(cfg.lpBinaryPathName, len));
        Some((pid, extract_service_exe(&raw)))
    }
}

/// Extract the executable path from a Windows service `lpBinaryPathName`
/// string, which may be quoted (`"C:\Program Files\...\svc.exe" --flag`) or
/// unquoted (`C:\Program Files\...\svc.exe`).
fn extract_service_exe(cmd: &str) -> PathBuf {
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return PathBuf::from(&rest[..end]);
        }
    }
    if let Some(idx) = trimmed.to_ascii_lowercase().find(".exe") {
        return PathBuf::from(trimmed[..idx + 4].trim());
    }
    PathBuf::from(trimmed)
}

/// `QueryFullProcessImageNameW` wrapper.
pub fn process_image_path(pid: u32) -> Result<PathBuf, ErrorCode> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            tracing::debug!(
                pid,
                error = %std::io::Error::last_os_error(),
                "OpenProcess thất bại"
            );
            return Err(ErrorCode::AccessDenied);
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 {
            tracing::debug!(
                pid,
                error = %std::io::Error::last_os_error(),
                "QueryFullProcessImageNameW thất bại"
            );
            return Err(ErrorCode::AccessDenied);
        }
        Ok(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
    }
}

/// Case-insensitive path comparison that normalises the `\\?\` prefix and
/// separators. Windows paths are case-insensitive, so this is the correct
/// comparison here.
pub fn same_image(a: &Path, b: &Path) -> bool {
    normalize(a) == normalize(b)
}

fn normalize(p: &Path) -> String {
    p.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_ascii_lowercase()
}

/// Reject a client whose image is not one of the trusted binaries.
///
/// A list rather than a single path because the CLI (`292vpnctl.exe`) is a
/// legitimate second client during phase 2, before the UI exists. Both live in
/// `install_dir()` and that directory is writable only by Administrators, so
/// accepting either does not widen the trust boundary: an unprivileged user
/// cannot drop a file there, and copying the trusted binary elsewhere does not
/// help because the check compares against the installed path.
pub fn verify_client(expected: &[PathBuf], actual: &Path) -> Result<(), ErrorCode> {
    if expected.iter().any(|e| same_image(e, actual)) {
        Ok(())
    } else {
        tracing::warn!(
            expected = ?expected,
            actual = %actual.display(),
            "từ chối kết nối IPC từ tiến trình lạ"
        );
        Err(ErrorCode::AccessDenied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_comparison_is_case_insensitive() {
        assert!(same_image(
            Path::new(r"C:\Program Files\292VPN\292vpn-ui.exe"),
            Path::new(r"\\?\c:\program files\292vpn\292VPN-UI.EXE")
        ));
    }

    #[test]
    fn different_binaries_do_not_match() {
        assert!(!same_image(
            Path::new(r"C:\a\292vpn-ui.exe"),
            Path::new(r"C:\a\evil.exe")
        ));
    }

    #[test]
    fn either_trusted_binary_is_accepted() {
        let trusted = [
            PathBuf::from(r"C:\Program Files\292VPN\292vpn-ui.exe"),
            PathBuf::from(r"C:\Program Files\292VPN\292vpnctl.exe"),
        ];
        // The CLI is legitimate during phase 2 and matches case-insensitively.
        assert!(verify_client(
            &trusted,
            Path::new(r"C:\PROGRAM FILES\292vpn\292VPNCTL.EXE")
        )
        .is_ok());
        assert!(verify_client(
            &trusted,
            Path::new(r"C:\Program Files\292VPN\292vpn-ui.exe")
        )
        .is_ok());
    }

    #[test]
    fn extracts_quoted_and_unquoted_service_paths() {
        assert_eq!(
            extract_service_exe(r#""C:\Program Files\292VPN\292vpn-svc.exe" --flag"#),
            PathBuf::from(r"C:\Program Files\292VPN\292vpn-svc.exe")
        );
        assert_eq!(
            extract_service_exe(r"C:\Program Files\292VPN\292vpn-svc.exe"),
            PathBuf::from(r"C:\Program Files\292VPN\292vpn-svc.exe")
        );
        assert_eq!(
            extract_service_exe(r"C:\Program Files\292VPN\292vpn-svc.exe --console"),
            PathBuf::from(r"C:\Program Files\292VPN\292vpn-svc.exe")
        );
    }

    #[test]
    fn a_copy_outside_the_install_dir_is_rejected() {
        // The check is on the full path: copying the real UI next to a malicious
        // launcher must not let that launcher in.
        let trusted = [PathBuf::from(r"C:\Program Files\292VPN\292vpn-ui.exe")];
        let err = verify_client(&trusted, Path::new(r"C:\Users\x\292vpn-ui.exe")).unwrap_err();
        assert!(matches!(err, vpn_proto::ErrorCode::AccessDenied));
    }
}
