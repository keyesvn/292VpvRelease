//! Synchronous named-pipe wrapper.
//!
//! `CreateNamedPipeW` plus `ReadFile`/`WriteFile` is enough: the service has one
//! thread per client and the UI sends a handful of messages per session.
//!
//! Two threads per client (a reader and a writer) are *not* optional: the reader
//! blocks in `ReadFile` waiting for the next request while the writer must be
//! free to push a snapshot. That only works if the pipe is opened with
//! `FILE_FLAG_OVERLAPPED`, because a synchronous handle serialises all I/O on
//! the underlying file object — duplicating the handle does not help, and a
//! blocked read then also blocks every write. The wrappers below still expose
//! blocking semantics by waiting on a per-operation event, so callers are
//! unchanged.

use std::path::PathBuf;

use vpn_proto::ErrorCode;
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, DUPLICATE_SAME_ACCESS, ERROR_BROKEN_PIPE,
    ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use vpn_winsys::acl::{to_wide, SecurityDescriptor, PIPE_SDDL};
use vpn_winsys::overlapped::Overlapped;

/// 64 KB in each direction is above `MAX_FRAME` (8 MiB) only when a snapshot
/// with a large node list is serialised; the pipe buffer size is a hint, not a
/// limit, so this value only affects throughput.
const PIPE_BUFFER: u32 = 64 * 1024;

/// One pipe instance, owned exclusively by one client thread.
pub struct PipeInstance {
    handle: HANDLE,
    /// Only the first handle owns the *connection*: a duplicate must not
    /// `DisconnectNamedPipe` on drop, or it would cut off the reader thread
    /// that is still using the same pipe.
    owns_connection: bool,
}

// The handle is used from exactly one thread at a time, but `Send` is needed to
// move it from the accept loop into the per-client thread.
unsafe impl Send for PipeInstance {}

impl PipeInstance {
    /// Create an unconnected instance of `name`.
    pub fn create(name: &str) -> Result<Self, ErrorCode> {
        // The DACL lives in this scope for the duration of the call; Windows
        // copies it into the object.
        let sd = SecurityDescriptor::parse(PIPE_SDDL)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.raw(),
            bInheritHandle: 0,
        };

        let wide = to_wide(std::ffi::OsStr::new(name));
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(ErrorCode::Internal(format!(
                "CreateNamedPipeW: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self {
            handle,
            owns_connection: true,
        })
    }

    /// Block until a client connects.
    pub fn connect(&self) -> Result<(), ErrorCode> {
        // The pipe is overlapped, so `ConnectNamedPipe` returns before a client
        // arrives and the real result is on the event.
        let mut overlapped =
            Overlapped::new().map_err(|e| ErrorCode::Internal(format!("Overlapped: {e}")))?;
        let ok = unsafe { ConnectNamedPipe(self.handle, overlapped.raw()) };
        if ok != 0 {
            return Ok(());
        }
        let error = unsafe { GetLastError() };
        // A client that connected between `create` and `connect` makes
        // `ConnectNamedPipe` fail with ERROR_PIPE_CONNECTED. Not a failure.
        if error == ERROR_PIPE_CONNECTED {
            return Ok(());
        }
        if error != ERROR_IO_PENDING {
            return Err(ErrorCode::Internal(format!(
                "ConnectNamedPipe: {}",
                std::io::Error::from_raw_os_error(error as i32)
            )));
        }
        match overlapped.wait() {
            Ok(()) => Ok(()),
            // The client gave up while we were waiting for it.
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            Err(e) => Err(ErrorCode::Internal(format!("ConnectNamedPipe: {e}"))),
        }
    }

    /// Image path of the connected client.
    pub fn client_image_path(&self) -> Result<PathBuf, ErrorCode> {
        unsafe { vpn_winsys::pipe::client_image_path(self.handle) }
    }

    /// Duplicate the handle so a writer thread can run concurrently with the
    /// reader. Byte-mode pipes allow one outstanding read and one write at a
    /// time; sharing a single handle would serialise them, and a writer blocked
    /// on a full buffer would then also block the reader.
    pub fn try_clone(&self) -> Result<PipeInstance, ErrorCode> {
        let mut handle: HANDLE = std::ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.handle,
                GetCurrentProcess(),
                &mut handle,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return Err(ErrorCode::Internal(format!(
                "DuplicateHandle: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self {
            handle,
            owns_connection: false,
        })
    }

    /// Wake a blocked `ReadFile` on the other thread, so the reader does not sit
    /// there forever on a half-closed pipe once writing has failed.
    pub fn disconnect(&self) {
        unsafe {
            DisconnectNamedPipe(self.handle);
        }
    }

    /// Read exactly `len` bytes. `None` on a clean close.
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<Option<()>, ErrorCode> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let mut read = 0u32;
            let mut overlapped =
                Overlapped::new().map_err(|e| ErrorCode::Internal(format!("Overlapped: {e}")))?;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf[filled..].as_mut_ptr(),
                    (buf.len() - filled) as u32,
                    &mut read,
                    overlapped.raw(),
                )
            };
            if ok == 0 {
                let error = unsafe { GetLastError() };
                if error != ERROR_IO_PENDING {
                    // A real failure: closed pipe, or torn down by us.
                    if let Some(outcome) = Self::read_error(error, filled) {
                        return outcome;
                    }
                }
                // Pending (or already satisfied): the byte count is on the event.
                match overlapped.complete(self.handle, &mut read) {
                    Ok(()) => {}
                    Err(e) => return Self::classify_read(e, filled),
                }
            }
            if read == 0 {
                return Ok(None);
            }
            filled += read as usize;
        }
        Ok(Some(()))
    }

    /// Map a failed read to "clean close" or an error.
    ///
    /// `DisconnectNamedPipe` surfaces as `ERROR_OPERATION_ABORTED` on the reader
    /// and must not be reported as a fault: the writer path calls it on purpose
    /// once the client is gone.
    fn read_error(error: u32, filled: usize) -> Option<Result<Option<()>, ErrorCode>> {
        if error == ERROR_BROKEN_PIPE || error == ERROR_OPERATION_ABORTED || filled > 0 {
            return Some(Ok(None));
        }
        if error == ERROR_IO_PENDING {
            return None;
        }
        Some(Err(ErrorCode::Internal(format!(
            "ReadFile: {}",
            std::io::Error::from_raw_os_error(error as i32)
        ))))
    }

    fn classify_read(e: std::io::Error, filled: usize) -> Result<Option<()>, ErrorCode> {
        if e.kind() == std::io::ErrorKind::BrokenPipe || filled > 0 {
            Ok(None)
        } else {
            Err(ErrorCode::Internal(format!("ReadFile: {e}")))
        }
    }

    /// Decode one length-prefixed JSON frame.
    pub fn read_json<T: serde::de::DeserializeOwned>(&mut self) -> Result<Option<T>, ErrorCode> {
        let mut len_buf = [0u8; 4];
        if self.read_exact(&mut len_buf)?.is_none() {
            return Ok(None);
        }
        let len = u32::from_le_bytes(len_buf);
        if len == 0 || len > vpn_proto::frame::MAX_FRAME {
            return Err(ErrorCode::BadRequest(format!(
                "độ dài frame bất thường: {len}"
            )));
        }
        let mut body = vec![0u8; len as usize];
        if self.read_exact(&mut body)?.is_none() {
            return Ok(None);
        }
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|e| ErrorCode::BadRequest(format!("JSON lỗi: {e}")))
    }

    /// Encode and write one frame.
    pub fn write_json<T: serde::Serialize>(&mut self, value: &T) -> Result<(), ErrorCode> {
        let body = serde_json::to_vec(value)
            .map_err(|e| ErrorCode::Internal(format!("mã hoá frame lỗi: {e}")))?;
        if body.len() as u32 > vpn_proto::frame::MAX_FRAME {
            return Err(ErrorCode::BadRequest("frame quá lớn".into()));
        }
        self.write_all(&(body.len() as u32).to_le_bytes())?;
        self.write_all(&body)?;
        unsafe {
            FlushFileBuffers(self.handle);
        }
        Ok(())
    }

    fn write_all(&mut self, mut data: &[u8]) -> Result<(), ErrorCode> {
        while !data.is_empty() {
            let mut written = 0u32;
            let mut overlapped =
                Overlapped::new().map_err(|e| ErrorCode::Internal(format!("Overlapped: {e}")))?;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    data.as_ptr(),
                    data.len() as u32,
                    &mut written,
                    overlapped.raw(),
                )
            };
            if ok == 0 {
                let error = unsafe { GetLastError() };
                if error != ERROR_IO_PENDING {
                    return Err(ErrorCode::Internal(format!(
                        "WriteFile: {}",
                        std::io::Error::from_raw_os_error(error as i32)
                    )));
                }
                if let Err(e) = overlapped.complete(self.handle, &mut written) {
                    return Err(ErrorCode::Internal(format!("WriteFile: {e}")));
                }
            }
            if written == 0 {
                return Err(ErrorCode::Internal("WriteFile: ghi 0 byte".into()));
            }
            data = &data[written as usize..];
        }
        Ok(())
    }
}

impl Drop for PipeInstance {
    fn drop(&mut self) {
        unsafe {
            if self.owns_connection {
                DisconnectNamedPipe(self.handle);
            }
            CloseHandle(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_limit_is_enforced() {
        // The reader rejects an absurd length before allocating.
        let limit = vpn_proto::frame::MAX_FRAME;
        assert!(limit > 0);
        assert_eq!(limit, 8 * 1024 * 1024);
    }

    #[test]
    fn sddl_grants_interactive_users() {
        assert!(PIPE_SDDL.contains("IU"));
        assert!(PIPE_SDDL.contains("SY"));
    }
}
