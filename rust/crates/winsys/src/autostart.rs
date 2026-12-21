//! Autostart the UI at user logon with administrator privileges, via Windows
//! Task Scheduler (`292VPN_Startup` with `RunLevel=HighestAvailable`).
//!
//! Why Task Scheduler instead of `HKCU\...\Run`:
//! Windows blocks or refuses elevated binaries from `HKCU\...\Run` at logon,
//! and a plain `Run` entry always launches non-elevated. Creating an interactive
//! logon task with `<RunLevel>HighestAvailable</RunLevel>` lets Windows start
//! `292vpn-ui.exe --autostart` elevated at user logon without a UAC prompt,
//! matching the 1.5.x behaviour.
//!
//! Any legacy `HKCU\...\Run\292VPN` value is cleaned up whenever autostart is
//! toggled so the user never gets two launches at logon.

use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use vpn_proto::ErrorCode;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_USER};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_USERS, KEY_SET_VALUE,
};
use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
};

use crate::acl::to_wide;

/// Passed to the UI when Windows starts it at logon, so it can stay in the tray
/// instead of popping a window over whatever the user is doing.
pub const AUTOSTART_ARG: &str = "--autostart";

/// Scheduled task name registered for elevated logon startup.
pub const TASK_NAME: &str = "292VPN_Startup";

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const LEGACY_VALUE_NAME: &str = "292VPN";
const ERROR_FILE_NOT_FOUND: u32 = 2;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The exact command line representation for diagnostics / comparison.
pub fn command_line(exe: &Path) -> String {
    format!("\"{}\" {AUTOSTART_ARG}", exe.to_string_lossy())
}

/// Build the Task Scheduler XML for an elevated interactive logon task.
///
/// Uses `UserId` = user SID (`S-1-5-21-...`) which Task Scheduler accepts
/// natively without locale/domain translation issues, works when created from
/// LocalSystem (Session 0), and runs at `HighestAvailable` with no UAC prompt
/// on logon.
pub fn build_task_xml(user_sid: &str, exe: &Path) -> String {
    let user = xml_escape(user_sid);
    let command = xml_escape(&exe.to_string_lossy());
    let workdir = exe
        .parent()
        .map(|p| xml_escape(&p.to_string_lossy()))
        .unwrap_or_default();

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
           <RegistrationInfo><Description>292VPN auto start (Administrator)</Description></RegistrationInfo>\r\n\
           <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId><Delay>PT5S</Delay></LogonTrigger></Triggers>\r\n\
           <Principals><Principal id=\"Author\"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n\
           <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><StartWhenAvailable>true</StartWhenAvailable><AllowHardTerminate>true</AllowHardTerminate><Enabled>true</Enabled><Priority>7</Priority></Settings>\r\n\
           <Actions Context=\"Author\"><Exec><Command>{command}</Command><Arguments>{AUTOSTART_ARG}</Arguments><WorkingDirectory>{workdir}</WorkingDirectory></Exec></Actions>\r\n\
         </Task>\r\n"
    )
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn current_session_id() -> u32 {
    let mut session = 0u32;
    unsafe {
        ProcessIdToSessionId(GetCurrentProcessId(), &mut session);
    }
    session
}

/// SID string of the target interactive user.
///
/// In Session 0 (the Windows service), queries the active console/RDP user's
/// token via `WTSQueryUserToken`. In interactive sessions (`--console` / tests),
/// reads the current process token directly.
fn target_user_sid() -> Option<String> {
    if current_session_id() == 0 {
        return active_user_sid();
    }
    current_process_user_sid()
}

fn current_process_user_sid() -> Option<String> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let sid = sid_of_token(token);
        let _ = CloseHandle(token);
        sid
    }
}

/// SID string of the user owning the active console/RDP session.
fn active_user_sid() -> Option<String> {
    let _ = crate::session::enable_privilege("SeTcbPrivilege");

    let session = crate::session::active_session_id()?;
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut token) == 0 {
            return None;
        }
        let sid = sid_of_token(token);
        let _ = CloseHandle(token);
        sid
    }
}

/// `S-1-5-21-...` for a token, or `None` when the token has no user SID.
fn sid_of_token(token: HANDLE) -> Option<String> {
    unsafe {
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return None;
        }

        let mut buffer = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            return None;
        }

        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        let mut string_sid: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut string_sid) == 0 {
            return None;
        }
        let sid = read_wide(string_sid);
        LocalFree(string_sid as *mut std::ffi::c_void);
        Some(sid)
    }
}

fn read_wide(ptr: *const u16) -> String {
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }
}

/// Decode `schtasks /Query /XML` output (UTF-16LE with/without BOM or UTF-8).
fn decode_schtasks_output(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 4 && bytes[1] == 0 && bytes[3] == 0 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn schtasks_cmd() -> Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new("schtasks.exe");
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Read the raw XML of the scheduled task if it exists, or `Ok(None)` if absent.
pub fn read_value() -> Result<Option<String>, ErrorCode> {
    read_task_xml(TASK_NAME)
}

fn read_task_xml(task_name: &str) -> Result<Option<String>, ErrorCode> {
    let output = schtasks_cmd()
        .args(["/Query", "/TN", task_name, "/XML"])
        .output()
        .map_err(|e| ErrorCode::Internal(format!("không chạy được schtasks /Query: {e}")))?;
    if !output.status.success() {
        return Ok(None);
    }
    let xml = decode_schtasks_output(&output.stdout);
    if xml.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(xml))
}

/// Is the scheduled task registered, pointing at `exe`, and set to `HighestAvailable`?
pub fn is_current(exe: &Path) -> Result<bool, ErrorCode> {
    let Some(xml) = read_task_xml(TASK_NAME)? else {
        return Ok(false);
    };
    Ok(task_xml_matches(&xml, exe))
}

fn task_xml_matches(xml: &str, exe: &Path) -> bool {
    let expected_cmd = format!("<Command>{}</Command>", xml_escape(&exe.to_string_lossy()));
    let expected_arg = format!("<Arguments>{AUTOSTART_ARG}</Arguments>");
    let xml_lower = xml.to_ascii_lowercase();
    xml_lower.contains(&expected_cmd.to_ascii_lowercase())
        && xml_lower.contains(&expected_arg.to_ascii_lowercase())
        && xml_lower.contains("<runlevel>highestavailable</runlevel>")
}

/// Create or delete the elevated Windows logon startup task (`292VPN_Startup`).
///
/// Also cleans up any legacy `HKCU\...\Run\292VPN` entry so the UI is never
/// launched twice on logon.
pub fn set_enabled(enabled: bool, exe: &Path) -> Result<(), ErrorCode> {
    set_task_enabled(TASK_NAME, enabled, exe)?;
    remove_legacy_run_value();
    Ok(())
}

fn set_task_enabled(task_name: &str, enabled: bool, exe: &Path) -> Result<(), ErrorCode> {
    if !enabled {
        let output = schtasks_cmd()
            .args(["/Delete", "/TN", task_name, "/F"])
            .output()
            .map_err(|e| ErrorCode::Internal(format!("không chạy được schtasks /Delete: {e}")))?;
        if !output.status.success() && read_task_xml(task_name)?.is_some() {
            return Err(ErrorCode::Internal(format!(
                "không xoá được tác vụ khởi động cùng Windows (mã {:?})",
                output.status.code()
            )));
        }
        return Ok(());
    }

    let sid = target_user_sid().ok_or_else(|| {
        ErrorCode::Internal(
            "không xác định được người dùng đang đăng nhập để bật khởi động cùng Windows".into(),
        )
    })?;
    let xml = build_task_xml(&sid, exe);

    // Encode as UTF-16LE with BOM, matching `schtasks /Create /XML`.
    let mut utf16_bytes = Vec::with_capacity(2 + xml.len() * 2);
    utf16_bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in xml.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }

    let tmp_dir = std::env::temp_dir();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let xml_path = tmp_dir.join(format!(
        "292vpn-autostart-{}-{stamp}.xml",
        std::process::id()
    ));
    std::fs::write(&xml_path, &utf16_bytes).map_err(|e| {
        ErrorCode::Internal(format!("không ghi được XML khởi động cùng Windows: {e}"))
    })?;

    let output = schtasks_cmd()
        .args(["/Create", "/TN", task_name, "/XML"])
        .arg(&xml_path)
        .arg("/F")
        .output();
    let _ = std::fs::remove_file(&xml_path);

    let output = output
        .map_err(|e| ErrorCode::Internal(format!("không chạy được schtasks /Create: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        return Err(ErrorCode::Internal(if detail.is_empty() {
            format!(
                "không tạo được tác vụ khởi động cùng Windows (mã {:?})",
                output.status.code()
            )
        } else {
            format!("không tạo được tác vụ khởi động cùng Windows: {detail}")
        }));
    }
    Ok(())
}

/// Best-effort cleanup of the old non-elevated `HKCU\...\Run\292VPN` value.
fn remove_legacy_run_value() {
    let target = if current_session_id() != 0 {
        Some((HKEY_CURRENT_USER, RUN_KEY.to_string()))
    } else {
        active_user_sid().map(|sid| (HKEY_USERS, format!(r"{sid}\{RUN_KEY}")))
    };
    let Some((root, path)) = target else {
        return;
    };
    let path = to_wide(OsStr::new(&path));
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, path.as_ptr(), 0, KEY_SET_VALUE, &mut key) != ERROR_SUCCESS {
            return;
        }
        let name = to_wide(OsStr::new(LEGACY_VALUE_NAME));
        let status = RegDeleteValueW(key, name.as_ptr());
        let _ = RegCloseKey(key);
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            tracing::debug!(status, "không xoá được khoá Run cũ của 292VPN");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_quoted_and_carries_the_flag() {
        let line = command_line(Path::new(r"C:\Program Files\292VPN\292vpn-ui.exe"));
        assert_eq!(
            line,
            r#""C:\Program Files\292VPN\292vpn-ui.exe" --autostart"#
        );
    }

    #[test]
    fn task_xml_requests_highest_available_and_matches_exe() {
        let exe = Path::new(r"C:\Program Files\292VPN\292vpn-ui.exe");
        let xml = build_task_xml("S-1-5-21-1000-2000-3000-1001", exe);
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml.contains("<Arguments>--autostart</Arguments>"));
        assert!(task_xml_matches(&xml, exe));
        assert!(!task_xml_matches(
            &xml,
            Path::new(r"C:\Other\292vpn-ui.exe")
        ));
    }

    #[test]
    fn xml_escape_handles_special_chars() {
        assert_eq!(
            xml_escape(r#"A&B<"C">'D'"#),
            "A&amp;B&lt;&quot;C&quot;&gt;&apos;D&apos;"
        );
    }
}
