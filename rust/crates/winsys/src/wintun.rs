//! Stale WinTun adapter cleanup.
//!
//! `sing-tun` derives a deterministic Windows device GUID from the TUN
//! `interface_name` as `MD5("wintun" || interface_name)` and hands it to
//! `WintunCreateAdapter`, which registers `SWD\Wintun\{GUID}` via
//! `SwDeviceCreate`.
//!
//! Because `sing-box` is terminated hard (or crashes, or dies mid-open), its
//! `NativeTun::Close` / `WintunCloseAdapter` never runs. Windows then leaves
//! `SWD\Wintun\{GUID}` behind as a disconnected phantom node in the PnP tree.
//! On the next connect, `WintunCreateAdapter` re-requests the exact same
//! `SWD\Wintun\{GUID}` and `WaitForInterface` blocks for 15+ seconds (causing
//! `sing-box` to warn `open interface take too much time to finish!` and fail
//! startup).
//!
//! Removing our own `SWD\Wintun\{GUID}` via `SetupDiCallClassInstaller(DIF_REMOVE)`
//! (and waiting briefly for PnP to finish tearing down the devnode) clears the
//! stale node without touching any other WinTun adapter on the machine.

use std::time::{Duration, Instant};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Locate_DevNodeW, SetupDiCallClassInstaller, SetupDiCreateDeviceInfoList,
    SetupDiDestroyDeviceInfoList, SetupDiOpenDeviceInfoW, CM_LOCATE_DEVNODE_PHANTOM,
    CR_NO_SUCH_DEVNODE, CR_SUCCESS, DIF_REMOVE, HDEVINFO, SP_DEVINFO_DATA,
};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

/// How long to wait for PnP to finish tearing down a removed devnode.
const REMOVAL_WAIT: Duration = Duration::from_secs(5);
const REMOVAL_POLL: Duration = Duration::from_millis(50);

/// Outcome of attempting to clean up our stale WinTun devnode before starting
/// `sing-box`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupOutcome {
    /// No `SWD\Wintun\{GUID}` node existed in PnP (clean machine).
    Absent,
    /// A stale node was present and removed cleanly.
    Removed,
    /// Removal was attempted but the node is still visible or an API failed;
    /// callers should log and still let `sing-box` try (it may succeed or
    /// surface a clearer error).
    Failed,
}

/// Deterministic `SWD\Wintun\{GUID}` device instance ID that `sing-tun`
/// derives for `interface_name`.
///
/// Mirrors `generateGUIDByDeviceName` in `SagerNet/sing-tun/tun_windows.go`:
/// ```go
/// hash := md5.New()
/// hash.Write([]byte("wintun"))
/// hash.Write([]byte(name))
/// sum := hash.Sum(nil)
/// return (*windows.GUID)(unsafe.Pointer(&sum[0]))
/// ```
/// `windows.GUID` has little-endian `Data1` (u32), `Data2` (u16), `Data3` (u16)
/// followed by 8 raw bytes `Data4`.
pub fn device_instance_id(interface_name: &str) -> String {
    let mut input = Vec::with_capacity(6 + interface_name.len());
    input.extend_from_slice(b"wintun");
    input.extend_from_slice(interface_name.as_bytes());
    let digest = md5_digest(&input);

    let d1 = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let d2 = u16::from_le_bytes([digest[4], digest[5]]);
    let d3 = u16::from_le_bytes([digest[6], digest[7]]);
    format!(
        "SWD\\Wintun\\{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        d1,
        d2,
        d3,
        digest[8],
        digest[9],
        digest[10],
        digest[11],
        digest[12],
        digest[13],
        digest[14],
        digest[15],
    )
}

/// Remove a stale `SWD\Wintun\{GUID}` devnode belonging to `interface_name`,
/// if one is present (live or phantom), and wait up to 5 seconds for PnP to
/// finish unregistering it.
///
/// Only the single instance ID computed from `interface_name` is touched, so
/// unrelated WinTun adapters owned by other software are never disturbed.
pub fn cleanup_stale_adapter(interface_name: &str) -> CleanupOutcome {
    let instance_id = device_instance_id(interface_name);
    let wide = to_wide(&instance_id);

    if !devnode_exists(&wide) {
        return CleanupOutcome::Absent;
    }

    tracing::info!(
        instance_id = %instance_id,
        interface_name,
        "phát hiện thiết bị WinTun cũ còn sót trong PnP, đang gỡ trước khi mở TUN"
    );

    if !remove_devnode(&wide) {
        tracing::warn!(
            instance_id = %instance_id,
            "không gỡ được thiết bị WinTun cũ qua SetupAPI"
        );
        return CleanupOutcome::Failed;
    }

    // Wait briefly for PnP to finish tearing down the devnode so the immediate
    // `WintunCreateAdapter` call does not race the asynchronous uninstall.
    let deadline = Instant::now() + REMOVAL_WAIT;
    while devnode_exists(&wide) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            tracing::warn!(
                instance_id = %instance_id,
                "thiết bị WinTun cũ vẫn chưa biến mất sau 5 giây"
            );
            return CleanupOutcome::Failed;
        }
        std::thread::sleep(REMOVAL_POLL.min(remaining));
    }

    tracing::info!(instance_id = %instance_id, "đã gỡ xong thiết bị WinTun cũ");
    CleanupOutcome::Removed
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn devnode_exists(wide_instance_id: &[u16]) -> bool {
    let mut dev_inst = 0u32;
    let cr = unsafe {
        CM_Locate_DevNodeW(
            &mut dev_inst,
            wide_instance_id.as_ptr(),
            CM_LOCATE_DEVNODE_PHANTOM,
        )
    };
    match cr {
        CR_SUCCESS => true,
        CR_NO_SUCH_DEVNODE => false,
        other => {
            tracing::debug!(configret = other, "CM_Locate_DevNodeW trả về mã lạ");
            false
        }
    }
}

fn remove_devnode(wide_instance_id: &[u16]) -> bool {
    unsafe {
        let dev_info = SetupDiCreateDeviceInfoList(std::ptr::null(), std::ptr::null_mut());
        if dev_info == INVALID_HANDLE_VALUE as HDEVINFO {
            tracing::debug!(
                err = %std::io::Error::last_os_error(),
                "SetupDiCreateDeviceInfoList thất bại"
            );
            return false;
        }

        let mut dev_data: SP_DEVINFO_DATA = std::mem::zeroed();
        dev_data.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;

        let opened = SetupDiOpenDeviceInfoW(
            dev_info,
            wide_instance_id.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut dev_data,
        );
        if opened == 0 {
            let err = std::io::Error::last_os_error();
            SetupDiDestroyDeviceInfoList(dev_info);
            // If the node disappeared between CM_Locate_DevNodeW and here,
            // treat that as already removed.
            if !devnode_exists(wide_instance_id) {
                return true;
            }
            tracing::debug!(%err, "SetupDiOpenDeviceInfoW thất bại");
            return false;
        }

        let removed = SetupDiCallClassInstaller(DIF_REMOVE, dev_info, &dev_data);
        let err = if removed == 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        SetupDiDestroyDeviceInfoList(dev_info);

        if let Some(err) = err {
            tracing::debug!(%err, "SetupDiCallClassInstaller(DIF_REMOVE) thất bại");
            return false;
        }
        true
    }
}

/// Pure RFC 1321 MD5 used solely to match `sing-tun`'s deterministic WinTun
/// GUID derivation — never for security or integrity.
fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(hex::encode(md5_digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            hex::encode(md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hex::encode(md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn device_instance_id_matches_sing_tun_guid() {
        // Cross-checked against both `sing-tun`'s `generateGUIDByDeviceName`
        // and the live PnP entry Windows created for `292vpn-tun`.
        assert_eq!(
            device_instance_id("292vpn-tun"),
            "SWD\\Wintun\\{81CE902E-6F27-FBBA-4DA9-7643248BDFF3}"
        );
    }

    #[test]
    fn cleanup_on_nonexistent_adapter_is_absent() {
        assert_eq!(
            cleanup_stale_adapter("292vpn-nonexistent-test-adapter-999999"),
            CleanupOutcome::Absent
        );
    }
}
