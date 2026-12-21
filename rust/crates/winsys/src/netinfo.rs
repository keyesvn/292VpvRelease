//! Network information: physical IPv4, adapter LUID, process enumeration.
//!
//! Deliberately small. Anything that needed hand-parsed IP Helper tables in v1
//! (`GetExtendedTcpTable`) is replaced by data we already have:
//!
//! * process/traffic stats come from the sing-box Clash API;
//! * WireGuard mode reports tunnel totals from `wg show transfer`.
//!
//! Re-parsing `MIB_TCPROW_OWNER_PID` by hand is where a rewrite loses safety
//! for no benefit.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};

use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

use crate::paths::RunningProcessRaw;

/// Physical IPv4 used to reach the internet.
///
/// Computed by asking the routing table which source address would be used for
/// an off-link destination: no FFI, no allocator games.
pub fn physical_ipv4() -> Option<Ipv4Addr> {
    // Port 9 (discard) is never actually contacted: `connect` on a UDP socket
    // only resolves the route.
    for probe in ["1.1.1.1:9", "8.8.8.8:9", "9.9.9.9:9"] {
        let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        if socket.connect(probe).is_err() {
            continue;
        }
        if let Ok(local) = socket.local_addr() {
            if let IpAddr::V4(v4) = local.ip() {
                if !v4.is_loopback() && !v4.is_unspecified() {
                    return Some(v4);
                }
            }
        }
    }
    None
}

/// LUID for an adapter alias (`292vpn-client-vn-hanoi-3`), used to wait for the
/// WireGuard adapter to appear.
pub fn interface_luid(alias: &str) -> Option<u64> {
    let wide: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut luid = NET_LUID_LH { Value: 0 };
        let status = ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid);
        (status == 0).then_some(luid.Value)
    }
}

/// `true` when an adapter with this alias exists (used to wait for the
/// WireGuard adapter after installing the tunnel service).
pub fn adapter_exists(alias: &str) -> bool {
    interface_luid(alias).is_some()
}

/// Name of a process by PID, or `None` if it has exited.
pub fn process_name(pid: u32) -> Option<String> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = None;
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            if entry.th32ProcessID == pid {
                found = Some(exe_name(&entry));
                break;
            }
            ok = Process32NextW(snapshot, &mut entry);
        }
        windows_sys::Win32::Foundation::CloseHandle(snapshot);
        found
    }
}

/// All running processes with a resolvable image path. Used to expand
/// split-tunnel entries (`zalo.exe` → `C:\…\Zalo.exe`) at connect time.
pub fn running_processes() -> Vec<RunningProcessRaw> {
    let mut out = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            if let Ok(path) = crate::pipe::process_image_path(entry.th32ProcessID) {
                out.push(RunningProcessRaw {
                    name: exe_name(&entry),
                    path: path.to_string_lossy().to_string(),
                });
            }
            ok = Process32NextW(snapshot, &mut entry);
        }
        windows_sys::Win32::Foundation::CloseHandle(snapshot);
    }
    out
}

/// Terminate every process running exactly `exe`, returning how many were hit.
///
/// A hard kill of the daemon — `TerminateProcess`, a bugcheck, a power cut —
/// cannot run `Drop`, and the engine is spawned with `kill_on_drop(false)` on
/// purpose. The orphan that survives still owns the Clash API and the local
/// proxy port, so every later connect fails with "address in use" until the
/// machine reboots. Only processes whose image is the binary we ship are
/// touched, never the user's own `sing-box`.
pub fn kill_instances_of(exe: &std::path::Path) -> usize {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    let mut killed = 0;
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            let pid = entry.th32ProcessID;
            if let Ok(path) = crate::pipe::process_image_path(pid) {
                if crate::pipe::same_image(&path, exe) {
                    let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
                    if !handle.is_null() {
                        if TerminateProcess(handle, 1) != 0 {
                            // Wait, so the caller may bind the ports the old
                            // engine held the moment this returns.
                            const TIMEOUT_MS: u32 = 3000;
                            WaitForSingleObject(handle, TIMEOUT_MS);
                            killed += 1;
                        }
                        CloseHandle(handle);
                    }
                }
            }
            ok = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    killed
}

fn exe_name(entry: &PROCESSENTRY32W) -> String {
    let len = entry
        .szExeFile
        .iter()
        .position(|c| *c == 0)
        .unwrap_or(entry.szExeFile.len());
    String::from_utf16_lossy(&entry.szExeFile[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_ipv4_is_routable_or_absent() {
        // On a machine with no network this legitimately returns None.
        if let Some(ip) = physical_ipv4() {
            assert!(!ip.is_loopback());
            assert!(!ip.is_unspecified());
        }
    }

    #[test]
    fn unknown_alias_has_no_luid() {
        assert!(interface_luid("definitely-not-an-adapter-xyz").is_none());
    }

    #[test]
    fn current_process_has_a_name() {
        let pid = std::process::id();
        assert!(process_name(pid).is_some());
    }

    #[test]
    fn reaping_a_binary_nobody_runs_hits_nothing() {
        // Must never be pointed at the test binary itself: this terminates by
        // image path, so a matching argument would kill the process running the
        // assertion.
        let absent = std::path::Path::new(r"C:\definitely\not\here\sing-box.exe");
        assert_eq!(kill_instances_of(absent), 0);
    }
}
