//! Authenticode verification through `WinVerifyTrust`.
//!
//! v1 shelled out to PowerShell (`Get-AuthenticodeSignature`), which needed a
//! process spawn, could be blocked by policy, and returned a string we had to
//! parse. This calls the API directly.

use std::path::Path;

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_READONLY, FILE_SHARE_READ, OPEN_EXISTING,
};

use vpn_proto::ErrorCode;

use crate::acl::to_wide;

const TRUST_E_NOSIGNATURE: i32 = -2146762496; // 0x800B0100

/// `true` when the file has a valid, unrevoked Authenticode signature.
pub fn verify(path: &Path) -> Result<(), ErrorCode> {
    let status = run_verify(path, true)?;
    if status == 0 {
        Ok(())
    } else {
        Err(ErrorCode::Internal(format!(
            "chữ ký không hợp lệ (0x{:08X})",
            status as u32
        )))
    }
}

/// Signature status only, without failing on a missing signature.
pub fn has_signature(path: &Path) -> bool {
    matches!(run_verify(path, true), Ok(0))
}

fn run_verify(path: &Path, ui_none: bool) -> Result<i32, ErrorCode> {
    let wide = to_wide(path.as_os_str());
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            0x8000_0000, // GENERIC_READ
            FILE_SHARE_READ,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_READONLY,
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(ErrorCode::Internal(format!(
                "không mở được file để kiểm tra chữ ký: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide.as_ptr();
        file_info.hFile = handle;

        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = if ui_none { WTD_UI_NONE } else { 1 };
        // Check cached revocation lists across the chain so a revoked cert
        // already in Windows' CRL/OCSP cache is rejected without stalling offline.
        data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        data.Anonymous.pFile = &mut file_info;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = windows_sys::Win32::Security::WinTrust::WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut data as *mut _ as *mut _,
        ) as i32;

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        windows_sys::Win32::Security::WinTrust::WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut data as *mut _ as *mut _,
        );

        windows_sys::Win32::Foundation::CloseHandle(handle);

        if status == TRUST_E_NOSIGNATURE {
            return Ok(status);
        }
        Ok(status)
    }
}

/// Compare the thumbprint of the signing certificate to an expected value.
///
/// Implemented in `xtask`-time fashion: we read the certificate table from the
/// PE image, because `WinVerifyTrust` does not expose the thumbprint. Callers
/// that only need "is it signed by us" should use [`verify_thumbprint`].
pub fn verify_thumbprint(path: &Path, expected: &str) -> Result<(), ErrorCode> {
    verify(path)?;
    let actual = read_thumbprint(path)?;
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(ErrorCode::Internal(format!(
            "thumbprint không khớp: {actual}"
        )))
    }
}

/// Extract the leaf signing certificate thumbprint (uppercase hex).
///
/// `CryptQueryObject` opens the embedded PKCS#7, the signer info identifies the
/// certificate, and `CertGetCertificateContextProperty(CERT_HASH_PROP_ID)`
/// returns the SHA-1 thumbprint that `signtool`/Inno also report.
pub fn read_thumbprint(path: &Path) -> Result<String, ErrorCode> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext,
        CertGetCertificateContextProperty, CryptMsgClose, CryptMsgGetParam, CryptQueryObject,
        CERT_FIND_SUBJECT_CERT, CERT_HASH_PROP_ID, CERT_INFO,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
        CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO_PARAM, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let wide = to_wide(path.as_os_str());
    let mut encoding = 0u32;
    let mut content = 0u32;
    let mut format = 0u32;
    let mut store: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut msg: *mut std::ffi::c_void = std::ptr::null_mut();

    unsafe {
        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr() as *const _,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &mut encoding,
            &mut content,
            &mut format,
            &mut store,
            &mut msg,
            std::ptr::null_mut(),
        );
        if ok == 0 {
            return Err(ErrorCode::Internal(format!(
                "CryptQueryObject: {}",
                std::io::Error::last_os_error()
            )));
        }
        if store.is_null() || msg.is_null() {
            if !store.is_null() {
                CertCloseStore(store, 0);
            }
            return Err(ErrorCode::Internal(
                "CryptQueryObject không trả về store/message".into(),
            ));
        }

        let result = (|| -> Result<String, ErrorCode> {
            let mut size = 0u32;
            if CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                std::ptr::null_mut(),
                &mut size,
            ) == 0
                || size == 0
            {
                return Err(ErrorCode::Internal("không đọc được signer info".into()));
            }
            let mut buf = vec![0u8; size as usize];
            if CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                buf.as_mut_ptr() as *mut _,
                &mut size,
            ) == 0
            {
                return Err(ErrorCode::Internal("CryptMsgGetParam lỗi".into()));
            }
            let signer = &*(buf.as_ptr()
                as *const windows_sys::Win32::Security::Cryptography::CMSG_SIGNER_INFO);

            // `CERT_FIND_SUBJECT_CERT` takes a `CERT_INFO` whose `Issuer` and
            // `SerialNumber` are filled in, and matches on
            // (issuer, serial). Passing the signer's `Issuer` blob straight
            // through - which is a `CRYPT_INTEGER_BLOB`, not a `CERT_INFO` -
            // made the call read a serial number out of whatever followed the
            // blob, so the lookup never matched and every signed binary was
            // reported as "không tìm thấy chứng chỉ người ký".
            let mut info: CERT_INFO = std::mem::zeroed();
            info.Issuer = signer.Issuer;
            info.SerialNumber = signer.SerialNumber;

            let cert_ctx = CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                &info as *const _ as *const _,
                std::ptr::null_mut(),
            );
            if cert_ctx.is_null() {
                return Err(ErrorCode::Internal(
                    "không tìm thấy chứng chỉ người ký".into(),
                ));
            }

            let mut hash = [0u8; 20];
            let mut hash_len = hash.len() as u32;
            let ok = CertGetCertificateContextProperty(
                cert_ctx,
                CERT_HASH_PROP_ID,
                hash.as_mut_ptr() as *mut _,
                &mut hash_len,
            );
            CertFreeCertificateContext(cert_ctx);
            if ok == 0 {
                return Err(ErrorCode::Internal("không đọc được thumbprint".into()));
            }
            if hash_len as usize > hash.len() {
                return Err(ErrorCode::Internal(format!(
                    "thumbprint dài bất thường: {hash_len} byte"
                )));
            }
            Ok(hash[..hash_len as usize]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>())
        })();

        CryptMsgClose(msg);
        CertCloseStore(store, 0);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `true` when the PE image carries a certificate table.
    ///
    /// Deliberately not [`has_signature`]: that asks `WinVerifyTrust`, which
    /// reports a failure when the revocation list is not in the local cache -
    /// so on an offline machine every genuine Windows binary looks unsigned and
    /// a test gated on it silently tests nothing. This reads the security
    /// directory instead, which says "there is a signature here" without asking
    /// whether the chain can be validated right now.
    fn has_embedded_signature(path: &Path) -> bool {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut f) = std::fs::File::open(path) else {
            return false;
        };
        let mut dos = [0u8; 0x40];
        if f.read_exact(&mut dos).is_err() || &dos[..2] != b"MZ" {
            return false;
        }
        let pe_off = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
        if f.seek(SeekFrom::Start(pe_off)).is_err() {
            return false;
        }
        let mut pe = [0u8; 4];
        if f.read_exact(&mut pe).is_err() || &pe != b"PE\0\0" {
            return false;
        }
        let mut coff = [0u8; 20];
        if f.read_exact(&mut coff).is_err() {
            return false;
        }
        let opt_size = u16::from_le_bytes([coff[16], coff[17]]) as usize;
        let mut opt = vec![0u8; opt_size.min(4096)];
        if f.read_exact(&mut opt).is_err() {
            return false;
        }
        if opt.len() < 2 {
            return false;
        }
        let magic = u16::from_le_bytes([opt[0], opt[1]]);
        // Data directories start right after the fixed part of the optional
        // header; the security entry is index 4 in both PE32 and PE32+.
        let dir_off = match magic {
            0x20b => 112, // PE32+
            0x10b => 96,  // PE32
            _ => return false,
        };
        let entry_off = dir_off + 4 * 8;
        if opt.len() < entry_off + 8 {
            return false;
        }
        let entry = &opt[entry_off..entry_off + 8];
        let size = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        size > 0
    }

    /// A binary on this machine that really carries an embedded signature.
    fn signed_binary() -> Option<std::path::PathBuf> {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Some(root) = std::env::var_os("SystemRoot") {
            for p in [
                r"System32\cmd.exe",
                r"System32\notepad.exe",
                r"System32\WindowsPowerShell\v1.0\powershell.exe",
                r"System32\Windows.Media.dll",
            ] {
                candidates.push(std::path::Path::new(&root).join(p));
            }
        }
        candidates
            .push(Path::new(r"C:\Program Files\292VPN\tools\292VPN-VoiceProbe.exe").to_path_buf());
        candidates.into_iter().find(|p| has_embedded_signature(p))
    }

    #[test]
    fn a_signed_binary_reports_its_signer_thumbprint() {
        // Regression: `CertFindCertificateInStore(CERT_FIND_SUBJECT_CERT, ...)`
        // was handed the signer's `Issuer` blob instead of a `CERT_INFO`, so the
        // lookup never matched and this returned "không tìm thấy chứng chỉ
        // người ký" for every signed file. The updater then refused every
        // update and `xtask sign` could not verify its own output.
        let path = signed_binary().expect("máy này phải có ít nhất một binary Windows có chữ ký");
        let thumb = read_thumbprint(&path).expect("phải đọc được thumbprint");
        assert_eq!(thumb.len(), 40, "thumbprint SHA-1 phải 40 ký tự: {thumb}");
        assert!(
            thumb.chars().all(|c| c.is_ascii_hexdigit()),
            "thumbprint phải là hex: {thumb}"
        );
        assert_eq!(
            thumb,
            thumb.to_uppercase(),
            "thumbprint phải ở dạng chữ hoa như signtool"
        );
    }

    #[test]
    fn a_different_signer_gives_a_different_thumbprint() {
        // Pins that the lookup really resolves the signer named in the signer
        // info instead of returning whatever certificate the store hands back
        // first (which is what a malformed `CERT_INFO` would do).
        let mut found = Vec::new();
        if let Some(root) = std::env::var_os("SystemRoot") {
            for p in [r"System32\cmd.exe", r"System32\Windows.Media.dll"] {
                let p = std::path::Path::new(&root).join(p);
                if has_embedded_signature(&p) {
                    found.push(p);
                }
            }
        }
        let tool = Path::new(r"C:\Program Files\292VPN\tools\292VPN-VoiceProbe.exe");
        if has_embedded_signature(tool) {
            found.push(tool.to_path_buf());
        }
        let thumbs: Vec<String> = found
            .iter()
            .filter_map(|p| read_thumbprint(p).ok())
            .collect();
        if thumbs.len() < 2 {
            return;
        }
        assert!(
            thumbs.iter().any(|t| *t != thumbs[0]),
            "hai chứng chủ khác nhau nhưng cùng một thumbprint: {thumbs:?}"
        );
    }

    #[test]
    fn an_unsigned_file_has_no_thumbprint() {
        let path = std::env::temp_dir().join(format!(
            "292vpn-unsigned-{}-{}.exe",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, b"MZ not really a PE").unwrap();
        assert!(!has_signature(&path));
        assert!(read_thumbprint(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_thumbprint_rejects_a_mismatch() {
        let path = signed_binary().expect("máy này phải có ít nhất một binary Windows có chữ ký");
        let actual = read_thumbprint(&path).expect("thumbprint");
        assert!(verify_thumbprint(&path, &actual).is_ok());
        // A thumbprint that differs in exactly one character, whichever the
        // first one happens to be.
        let mut wrong = actual.clone();
        let first = wrong.remove(0);
        wrong.insert(0, if first == '0' { '1' } else { '0' });
        assert_ne!(wrong, actual);
        assert!(verify_thumbprint(&path, &wrong).is_err());
    }
}
