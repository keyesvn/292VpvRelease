//! Launching a process in the *interactive user's* session from the service.
//!
//! The daemon runs as LocalSystem in session 0, which has no desktop: a process
//! it spawns there is invisible. Two flows need the user's session:
//!
//! * relaunching the UI after an update, because in-app updates are silent and
//!   the installer is started by the service rather than by the user;
//! * anything else that must show a window on behalf of the logged-on user.
//!
//! `CreateProcessAsUser` with a token obtained from `WTSQueryUserToken` is the
//! supported way to do this. The token is the user's *linked* (elevated) token,
//! so the child starts with the user's normal rights — which is what we want:
//! the UI must stay `asInvoker` even when we launch it.
//!
//! `WTSQueryUserToken` requires `SeTcbPrivilege`, which LocalSystem holds but
//! does not necessarily have enabled, so it is enabled explicitly.

use std::path::{Path, PathBuf};

use vpn_proto::ErrorCode;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, GetTokenInformation, LookupPrivilegeValueW,
    SecurityImpersonation, TokenLinkedToken, TokenPrimary, LUID_AND_ATTRIBUTES,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ALL_ACCESS, TOKEN_LINKED_TOKEN,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId,
    WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, CREATE_NO_WINDOW,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
};

use crate::acl::to_wide;

/// `WTSGetActiveConsoleSessionId` failure value.
const NO_SESSION: u32 = 0xFFFF_FFFF;

/// Enable a privilege on the current process token.
///
/// Idempotent: re-enabling an already-enabled privilege is a no-op. A missing
/// privilege is reported rather than ignored — the caller's next call
/// (`WTSQueryUserToken`) would otherwise fail with an error that does not name
/// the real cause.
pub fn enable_privilege(name: &str) -> Result<(), ErrorCode> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return Err(ErrorCode::AccessDenied);
        }

        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        let wide = to_wide(std::ffi::OsStr::new(name));
        if LookupPrivilegeValueW(std::ptr::null(), wide.as_ptr(), &mut luid) == 0 {
            CloseHandle(token);
            return Err(ErrorCode::AccessDenied);
        }

        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let ok = AdjustTokenPrivileges(
            token,
            0,
            &privileges,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        let err = GetLastError();
        CloseHandle(token);
        // `AdjustTokenPrivileges` returns TRUE even when it silently enabled
        // nothing, as long as the token can be adjusted at all; the real
        // outcome is in `GetLastError`. `ERROR_NOT_ALL_ASSIGNED` (1300) means
        // this account does not hold the privilege, which is worth reporting
        // here instead of letting `WTSQueryUserToken` fail with a generic error.
        if ok == 0 || err == ERROR_NOT_ALL_ASSIGNED {
            return Err(ErrorCode::Internal(format!(
                "không bật được quyền {name}: {}",
                std::io::Error::from_raw_os_error(err as i32)
            )));
        }
        Ok(())
    }
}

/// Session to launch into.
///
/// The physical console wins (that is the screen the user is looking at).
/// When the machine is driven over RDP the console is usually disconnected, so
/// the first `WTSActive` session is used instead.
pub fn active_session_id() -> Option<u32> {
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    if console != NO_SESSION && console != 0 {
        return Some(console);
    }
    enumerate_active_session()
}

fn enumerate_active_session() -> Option<u32> {
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count) == 0 {
            return None;
        }
        let mut found = None;
        for i in 0..count as usize {
            let session = &*info.add(i);
            if session.State == WTSActive && session.SessionId != 0 {
                found = Some(session.SessionId);
                break;
            }
        }
        WTSFreeMemory(info as *mut _);
        found
    }
}

/// Environment block of the interactive user, resolved from their own token.
///
/// `%LOCALAPPDATA%` differs per user and the service runs as `LocalSystem`, so
/// `std::env::var("LOCALAPPDATA")` is `C:\Windows\System32\config\systemprofile`,
/// a directory the logged-on user cannot open in Explorer. Reading the variable
/// out of the user's environment block is what lets the daemon write a file the
/// *user* can actually reach.
fn user_env_value(session: u32, name: &str) -> Option<String> {
    enable_privilege("SeTcbPrivilege").ok()?;
    unsafe {
        let mut user_token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut user_token) == 0 {
            return None;
        }
        let mut primary: HANDLE = std::ptr::null_mut();
        if DuplicateTokenEx(
            user_token,
            TOKEN_ALL_ACCESS,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        ) == 0
        {
            CloseHandle(user_token);
            return None;
        }
        CloseHandle(user_token);

        let mut env: *mut std::ffi::c_void = std::ptr::null_mut();
        let have_env = CreateEnvironmentBlock(&mut env, primary, 0) != 0;
        CloseHandle(primary);
        if !have_env || env.is_null() {
            return None;
        }

        let value = read_env_block(env, name);
        DestroyEnvironmentBlock(env);
        value
    }
}

/// Walk a `CREATE_UNICODE_ENVIRONMENT` block for `name=value`.
///
/// The block is a double-NUL terminated sequence of `KEY=VALUE` UTF-16 strings
/// and is *not* sorted, so a scan is the only correct read. `name` is matched
/// case-insensitively because Windows environment keys are.
#[cfg(windows)]
fn read_env_block(block: *const std::ffi::c_void, name: &str) -> Option<String> {
    let mut cursor = block.cast::<u16>();
    loop {
        let mut len = 0usize;
        while unsafe { *cursor.add(len) } != 0 {
            len += 1;
        }
        if len == 0 {
            return None;
        }
        let entry = unsafe { std::slice::from_raw_parts(cursor, len) };
        let entry = String::from_utf16_lossy(entry);
        if let Some((key, value)) = entry.split_once('=') {
            if key.eq_ignore_ascii_case(name) && !value.is_empty() {
                return Some(value.to_string());
            }
        }
        cursor = unsafe { cursor.add(len + 1) };
    }
}

/// `%LOCALAPPDATA%` of the interactively logged-on user.
///
/// `None` when nobody is logged on (boot before logon, or session 0 only),
/// which the caller must handle rather than inventing a path.
pub fn interactive_local_appdata() -> Option<PathBuf> {
    let session = active_session_id()?;
    user_env_value(session, "LOCALAPPDATA").map(PathBuf::from)
}

/// Launch `exe` with `args` in `session`, hidden.
///
/// Returns the new process id. `workdir` may be empty, in which case the child
/// inherits the service's working directory.
pub fn launch_in_session(
    session: u32,
    exe: &Path,
    args: &[String],
    workdir: Option<&Path>,
) -> Result<u32, ErrorCode> {
    // Required before `WTSQueryUserToken`, and idempotent.
    enable_privilege("SeTcbPrivilege")?;

    unsafe {
        let mut user_token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut user_token) == 0 {
            let err = GetLastError();
            return Err(ErrorCode::Internal(format!(
                "WTSQueryUserToken(session {session}): {}",
                std::io::Error::from_raw_os_error(err as i32)
            )));
        }

        // When UAC split-token is active, `WTSQueryUserToken` returns the
        // filtered (medium-integrity) token, which cannot spawn a binary whose
        // manifest declares `requireAdministrator` (`ERROR_ELEVATION_REQUIRED`).
        // Prefer the linked elevated token when present, falling back to the
        // original token for non-split sessions.
        let mut launch_token = user_token;
        let mut linked = TOKEN_LINKED_TOKEN {
            LinkedToken: std::ptr::null_mut(),
        };
        let mut returned = 0u32;
        if GetTokenInformation(
            user_token,
            TokenLinkedToken,
            (&mut linked as *mut TOKEN_LINKED_TOKEN).cast(),
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut returned,
        ) != 0
            && !linked.LinkedToken.is_null()
        {
            launch_token = linked.LinkedToken;
        }

        // `CreateProcessAsUser` needs a primary token; the WTS one is an
        // impersonation token.
        let mut primary: HANDLE = std::ptr::null_mut();
        if DuplicateTokenEx(
            launch_token,
            TOKEN_ALL_ACCESS,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        ) == 0
        {
            let err = GetLastError();
            if launch_token != user_token {
                let _ = CloseHandle(launch_token);
            }
            CloseHandle(user_token);
            return Err(ErrorCode::Internal(format!(
                "DuplicateTokenEx: {}",
                std::io::Error::from_raw_os_error(err as i32)
            )));
        }
        if launch_token != user_token {
            let _ = CloseHandle(launch_token);
        }
        let _ = CloseHandle(user_token);

        // The child needs the user's environment (LOCALAPPDATA, APPDATA, ...),
        // not the service's. `runascurrentuser` and DPAPI both depend on it.
        let mut env: *mut std::ffi::c_void = std::ptr::null_mut();
        let have_env = CreateEnvironmentBlock(&mut env, primary, 0) != 0;

        let mut cmdline = build_command_line(exe, args);
        // `winsta0\default` is the only window station a service may target.
        let mut desktop: Vec<u16> = to_wide(std::ffi::OsStr::new(r"winsta0\default"));

        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.lpDesktop = desktop.as_mut_ptr();
        startup.dwFlags = STARTF_USESHOWWINDOW;
        startup.wShowWindow = 0; // SW_HIDE

        let workdir_wide = workdir
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| to_wide(p.as_os_str()));
        let workdir_ptr = workdir_wide
            .as_ref()
            .map(|w| w.as_ptr())
            .unwrap_or(std::ptr::null());

        let mut process: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessAsUserW(
            primary,
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            if have_env { env } else { std::ptr::null() },
            workdir_ptr,
            &startup,
            &mut process,
        );
        let err = GetLastError();

        if have_env {
            DestroyEnvironmentBlock(env);
        }
        CloseHandle(primary);

        if ok == 0 {
            return Err(ErrorCode::Internal(format!(
                "CreateProcessAsUser({}): {}",
                exe.display(),
                std::io::Error::from_raw_os_error(err as i32)
            )));
        }

        let pid = process.dwProcessId;
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        Ok(pid)
    }
}

/// Quote a command line the way `CommandLineToArgvW` parses it.
///
/// Only the executable and the arguments we generate are quoted, and those
/// never contain embedded quotes; a quote or trailing backslash would still be
/// handled the documented way rather than silently producing a broken line.
fn build_command_line(exe: &Path, args: &[String]) -> Vec<u16> {
    let mut line = quote_arg(&exe.to_string_lossy());
    for arg in args {
        line.push(' ');
        line.push_str(&quote_arg(arg));
    }
    to_wide(std::ffi::OsStr::new(&line))
}

fn quote_arg(value: &str) -> String {
    if !value.is_empty() && !value.contains([' ', '\t', '"']) {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in value.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    // Backslashes before the closing quote must be doubled.
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_arguments_are_not_quoted() {
        assert_eq!(quote_arg("/VERYSILENT"), "/VERYSILENT");
    }

    #[test]
    fn paths_with_spaces_are_quoted() {
        assert_eq!(
            quote_arg(r"C:\Program Files\292VPN\292vpn-ui.exe"),
            r#""C:\Program Files\292VPN\292vpn-ui.exe""#
        );
    }

    #[test]
    fn embedded_quote_is_escaped() {
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
    }

    #[test]
    fn trailing_backslash_is_doubled_before_closing_quote() {
        // Otherwise `"C:\dir\"` would escape the closing quote and swallow the
        // next argument.
        assert_eq!(quote_arg(r"C:\some dir\"), r#""C:\some dir\\""#);
    }

    #[test]
    fn command_line_starts_with_the_executable() {
        let line = build_command_line(
            Path::new(r"C:\Program Files\292VPN\292vpn-ui.exe"),
            &["--from-updater".to_string()],
        );
        let text = String::from_utf16_lossy(&line[..line.len() - 1]);
        assert_eq!(
            text,
            r#""C:\Program Files\292VPN\292vpn-ui.exe" --from-updater"#
        );
    }

    #[test]
    fn empty_session_is_not_usable() {
        // Session 0 is the service session; launching a UI there would succeed
        // but stay invisible, so it must never be selected.
        assert_ne!(active_session_id(), Some(0));
    }

    #[test]
    fn environment_block_lookup_finds_the_user_path() {
        // `%LOCALAPPDATA%` is the one variable the diagnostics export depends on:
        // the service's own copy points at the system profile, so the export has
        // to read the user's block. Windows keys are case-insensitive and the
        // block is unordered, which is what this pins down.
        let block = "SystemRoot=C:\\Windows\0\
                     localappdata=C:\\Users\\An\\AppData\\Local\0\
                     TEMP=C:\\Temp\0\0";
        let wide: Vec<u16> = block.encode_utf16().collect();

        assert_eq!(
            read_env_block(wide.as_ptr().cast(), "LOCALAPPDATA").as_deref(),
            Some(r"C:\Users\An\AppData\Local")
        );
        assert_eq!(read_env_block(wide.as_ptr().cast(), "NOPE"), None);

        // An empty value is "absent", not an empty path: `join("")` would put the
        // bundle at the drive root.
        let empty = "LOCALAPPDATA=\0\0";
        let wide: Vec<u16> = empty.encode_utf16().collect();
        assert_eq!(read_env_block(wide.as_ptr().cast(), "LOCALAPPDATA"), None);
    }
}
