//! DACLs for directories, files and the pipe.

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};

use vpn_proto::ErrorCode;

/// SYSTEM + Administrators full control, inheritance from `ProgramData` cut
/// off. This is what protects the stored secrets.
pub const SERVICE_DACL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Pipe DACL: SYSTEM and Administrators full, interactive users read/write so
/// the non-elevated UI can connect. The service authenticates the client image
/// separately, because a DACL alone cannot tell our UI from any other process.
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

const SDDL_REVISION_1: u32 = 1;

/// Apply an SDDL DACL to a filesystem path.
pub fn apply_dacl(path: &std::path::Path, sddl: &str) -> Result<(), ErrorCode> {
    let mut wide_path = to_wide(path.as_os_str());
    let sd = SecurityDescriptor::parse(sddl)?;
    let dacl = sd.dacl();

    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(ErrorCode::Internal(format!(
            "SetNamedSecurityInfoW lỗi {status}"
        )));
    }
    Ok(())
}

/// Read the current DACL as SDDL, for verification and diagnostics.
pub fn read_dacl(path: &std::path::Path) -> Result<String, ErrorCode> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
    };

    let mut wide_path = to_wide(path.as_os_str());
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();

    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 {
        return Err(ErrorCode::Internal(format!(
            "GetNamedSecurityInfoW lỗi {status}"
        )));
    }

    let mut text: *mut u16 = std::ptr::null_mut();
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            std::ptr::null_mut(),
        )
    };
    let result = if ok != 0 && !text.is_null() {
        let s = unsafe { read_wide_string(text) };
        unsafe {
            LocalFree(text as *mut _);
        }
        s
    } else {
        String::new()
    };
    unsafe {
        LocalFree(sd as *mut _);
    }
    Ok(result)
}

/// Owned SDDL security descriptor.
pub struct SecurityDescriptor {
    raw: PSECURITY_DESCRIPTOR,
}

unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    pub fn parse(sddl: &str) -> Result<Self, ErrorCode> {
        let wide = to_wide(std::ffi::OsStr::new(sddl));
        let mut raw: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || raw.is_null() {
            return Err(ErrorCode::Internal(format!(
                "SDDL không hợp lệ: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { raw })
    }

    /// DACL pointer stored inside the descriptor (valid while `self` lives).
    pub fn dacl(&self) -> *const ACL {
        let mut present: i32 = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted: i32 = 0;
        let ok =
            unsafe { GetSecurityDescriptorDacl(self.raw, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 || present == 0 {
            std::ptr::null()
        } else {
            dacl
        }
    }

    pub fn raw(&self) -> PSECURITY_DESCRIPTOR {
        self.raw
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                LocalFree(self.raw as *mut _);
            }
        }
    }
}

/// UTF-16, NUL-terminated copy of a path.
pub fn to_wide(value: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    value.encode_wide().chain(std::iter::once(0)).collect()
}

/// Read a NUL-terminated wide string.
///
/// # Safety
/// `ptr` must point to a valid NUL-terminated UTF-16 string.
pub unsafe fn read_wide_string(ptr: *const u16) -> String {
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}
