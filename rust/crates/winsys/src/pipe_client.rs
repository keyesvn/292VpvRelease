//! Synchronous named-pipe client.
//!
//! Mirrors `vpn-svc::winpipe` but from the connecting end. Both the UI and
//! `292vpnctl` use it, so framing and the trust expectations live in one place.
//!
//! The pipe is opened with `FILE_FLAG_OVERLAPPED` and every operation waits on
//! its own event, giving blocking semantics on top of an asynchronous handle.
//! That is not optional: the UI keeps one connection for the whole session and
//! must be able to *read* an event pushed by the daemon while a *write* of the
//! next command is in flight. On a synchronous handle those two serialise, and
//! a read parked waiting for the next event blocks the command being sent.
//!
//! Methods take `&self` so one handle can be shared: exactly one reader thread
//! and any number of writers. A duplex pipe allows one outstanding read and one
//! outstanding write at a time; each operation allocates its own `OVERLAPPED`,
//! so they never collide.

use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
    ERROR_PIPE_NOT_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

use vpn_proto::ErrorCode;

use crate::overlapped::Overlapped;

/// How long to wait for a free instance when every one is busy.
///
/// The daemon keeps `PIPE_UNLIMITED_INSTANCES` free instances, so this only
/// matters at startup, when the first `CreateNamedPipeW` may not have run yet.
const CONNECT_TIMEOUT_MS: u32 = 5_000;

/// `WaitForSingleObject` timeout meaning "wait forever".
const INFINITE: u32 = 0xFFFF_FFFF;

/// Connected client end of `\\.\pipe\292VPN.Service.v2`.
pub struct PipeClient {
    handle: HANDLE,
}

// One handle, shared by a single reader thread and any number of writers. All
// I/O is overlapped with a per-operation event, so no two calls share state.
unsafe impl Send for PipeClient {}
unsafe impl Sync for PipeClient {}

impl PipeClient {
    /// Connect, retrying while every instance is busy.
    pub fn connect(name: &str) -> Result<Self, ErrorCode> {
        let wide = crate::acl::to_wide(std::ffi::OsStr::new(name));
        let mut waited = false;

        loop {
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            };

            if handle != INVALID_HANDLE_VALUE {
                return Ok(Self { handle });
            }

            let error = unsafe { GetLastError() };
            // `ERROR_PIPE_BUSY` while an instance is momentarily taken. Retry
            // once with `WaitNamedPipeW`, then fail: a service that is not
            // running also returns this, and waiting forever looks like a hang.
            if error == ERROR_PIPE_BUSY && !waited {
                waited = true;
                if unsafe { WaitNamedPipeW(wide.as_ptr(), CONNECT_TIMEOUT_MS) } != 0 {
                    continue;
                }
            }
            if error == ERROR_PIPE_NOT_CONNECTED {
                return Err(ErrorCode::Network(
                    "service chưa sẵn sàng, thử lại sau".into(),
                ));
            }
            return Err(ErrorCode::Network(format!(
                "CreateFileW {name}: {}",
                std::io::Error::from_raw_os_error(error as i32)
            )));
        }
    }

    pub fn write_json<T: serde::Serialize>(&self, value: &T) -> Result<(), ErrorCode> {
        vpn_proto::frame::write_frame_sync(&mut FileHandle(self.handle), value)
    }

    pub fn read_json<T: serde::de::DeserializeOwned>(&self) -> Result<Option<T>, ErrorCode> {
        vpn_proto::frame::read_frame_sync(&mut FileHandle(self.handle))
    }

    /// [`read_json`](Self::read_json) that gives up after `timeout_ms`.
    ///
    /// Only the CLI needs this: it has to be able to say "the daemon did not
    /// answer" instead of hanging forever, and it has no reader thread to
    /// abandon. The UI keeps the untimed call, since a pushed event may
    /// legitimately arrive minutes later.
    pub fn read_json_timeout<T: serde::de::DeserializeOwned>(
        &self,
        timeout_ms: u32,
    ) -> Result<Option<T>, ErrorCode> {
        vpn_proto::frame::read_frame_sync_timeout(&mut FileHandle(self.handle), timeout_ms)
    }

    /// Image path of the process on the *server* end, so the client can verify
    /// it is talking to our service and not to an impostor pipe.
    pub fn server_image_path(&self) -> Result<PathBuf, ErrorCode> {
        unsafe { crate::pipe::server_image_path(self.handle) }
    }

    /// Confirm the server end of this pipe is our installed service binary
    /// (by image path or, for a `LocalSystem` service, by SCM PID match).
    pub fn verify_server(&self, expected: &std::path::Path) -> Result<(), String> {
        unsafe { crate::pipe::verify_server(self.handle, expected) }
    }

    pub fn flush(&self) -> Result<(), ErrorCode> {
        if unsafe { FlushFileBuffers(self.handle) } == 0 {
            return Err(ErrorCode::Internal(format!(
                "FlushFileBuffers: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// `Read`/`Write` over a Win32 handle, so the framing module stays platform
/// agnostic and both directions share one implementation.
///
/// A copy of the handle, not an owner: dropping it must not close the pipe that
/// the `PipeClient` still owns.
struct FileHandle(HANDLE);

impl FileHandle {
    /// `INFINITE` for the normal path, a millisecond budget for the CLI.
    fn read_with_timeout(&mut self, buf: &mut [u8], timeout_ms: u32) -> std::io::Result<usize> {
        let mut read = 0u32;
        let mut overlapped = Overlapped::new()?;
        let ok = unsafe {
            ReadFile(
                self.0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                overlapped.raw(),
            )
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if error == ERROR_BROKEN_PIPE {
                return Ok(0);
            }
            if error != ERROR_IO_PENDING {
                return Err(std::io::Error::from_raw_os_error(error as i32));
            }
            match overlapped.complete_timeout(self.0, &mut read, timeout_ms) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(0),
                Err(e) => return Err(e),
            }
        }
        Ok(read as usize)
    }
}

impl std::io::Read for FileHandle {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.read_with_timeout(buf, INFINITE)
    }
}

impl vpn_proto::frame::TimedRead for FileHandle {
    fn read_with_deadline(&mut self, buf: &mut [u8], timeout_ms: u32) -> std::io::Result<usize> {
        self.read_with_timeout(buf, timeout_ms)
    }
}

impl std::io::Write for FileHandle {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut written = 0u32;
        let mut overlapped = Overlapped::new()?;
        let ok = unsafe {
            WriteFile(
                self.0,
                buf.as_ptr(),
                buf.len() as u32,
                &mut written,
                overlapped.raw(),
            )
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if error != ERROR_IO_PENDING {
                return Err(std::io::Error::from_raw_os_error(error as i32));
            }
            overlapped.complete(self.0, &mut written)?;
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if unsafe { FlushFileBuffers(self.0) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn connects_to_a_missing_service_with_an_error() {
        // No daemon in the test environment: the call must fail promptly rather
        // than block, and must not panic on the invalid handle.
        let err = PipeClient::connect(r"\\.\pipe\292VPN.Service.test-does-not-exist");
        assert!(err.is_err());
    }

    #[test]
    fn the_client_can_be_shared_between_threads() {
        // Compile-time: the UI hands one `Arc<PipeClient>` to a reader thread and
        // uses it from Tauri command threads at the same time.
        fn assert_shared<T: Send + Sync>() {}
        assert_shared::<Arc<PipeClient>>();
    }

    #[test]
    fn wide_conversion_keeps_the_prefix() {
        let wide = crate::acl::to_wide(std::ffi::OsStr::new(r"\\.\pipe\292VPN.Service.v2"));
        let text = String::from_utf16(&wide[..wide.len() - 1]).unwrap();
        assert_eq!(text, r"\\.\pipe\292VPN.Service.v2");
    }
}
