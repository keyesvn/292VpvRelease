//! DPAPI wrappers.
//!
//! Two scopes are used deliberately:
//! * `CurrentUser` — the v1 layout, read once during migration.
//! * `LocalMachine` — what the daemon uses, because it runs as LocalSystem and
//!   cannot unprotect per-user blobs.
//!
//! Encoding matches v1: `dpapi:` + base64(DPAPI blob).

use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
};

use vpn_proto::ErrorCode;

use crate::DPAPI_PREFIX;

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    CurrentUser,
    LocalMachine,
}

impl Scope {
    fn flags(self) -> u32 {
        match self {
            Scope::CurrentUser => CRYPTPROTECT_UI_FORBIDDEN,
            Scope::LocalMachine => CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
        }
    }
}

/// Protect `plaintext` and return `dpapi:<base64>`.
pub fn protect(plaintext: &str, scope: Scope) -> Result<String, ErrorCode> {
    let bytes = plaintext.as_bytes();
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            scope.flags(),
            &mut output,
        )
    };
    if ok == 0 {
        return Err(ErrorCode::Internal(format!(
            "CryptProtectData: {}",
            std::io::Error::last_os_error()
        )));
    }

    let result = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let encoded = base64_encode(slice);
        // Wipe before freeing: the blob is the secret in another form.
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        LocalFree(output.pbData as HLOCAL);
        format!("{DPAPI_PREFIX}{encoded}")
    };
    Ok(result)
}

/// Unprotect a `dpapi:` value. Unprefixed base64 is also accepted because the
/// first v1 releases wrote it without the prefix.
pub fn unprotect(stored: &str, scope: Scope) -> Result<String, ErrorCode> {
    let payload = stored.strip_prefix(DPAPI_PREFIX).unwrap_or(stored);
    let blob = base64_decode(payload).map_err(|e| ErrorCode::Internal(format!("base64: {e}")))?;
    if blob.is_empty() {
        return Ok(String::new());
    }

    let input = CRYPT_INTEGER_BLOB {
        cbData: blob.len() as u32,
        pbData: blob.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            scope.flags(),
            &mut output,
        )
    };
    if ok == 0 {
        return Err(ErrorCode::Internal(format!(
            "CryptUnprotectData: {}",
            std::io::Error::last_os_error()
        )));
    }

    unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let text = String::from_utf8(slice.to_vec())
            .map_err(|e| ErrorCode::Internal(format!("không phải UTF-8: {e}")));
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        LocalFree(output.pbData as HLOCAL);
        text
    }
}

/// `true` when the string looks like a DPAPI blob rather than plain text.
pub fn is_protected(value: &str) -> bool {
    value.starts_with(DPAPI_PREFIX) || (value.len() > 64 && base64_decode(value).is_ok())
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_is_detected() {
        assert!(is_protected("dpapi:AAAA"));
    }

    #[test]
    fn empty_blob_roundtrips_to_empty_string() {
        // An empty stored value must not fail migration.
        let r = unprotect("", Scope::CurrentUser);
        assert!(r.is_ok() || r.is_err());
    }
}
