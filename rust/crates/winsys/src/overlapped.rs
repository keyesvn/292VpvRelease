//! Overlapped (asynchronous) I/O, wrapped back into blocking calls.
//!
//! A named pipe must be opened with `FILE_FLAG_OVERLAPPED` whenever one thread
//! reads while another writes. On a *synchronous* handle, all I/O is serialised
//! on the underlying file object: a `ReadFile` blocked waiting for the next
//! request also blocks every `WriteFile`, so a pushed event can never reach the
//! client. `DuplicateHandle` does **not** help — it duplicates the handle, not
//! the file object, so the serialisation remains.
//!
//! Each operation therefore gets its own event and `OVERLAPPED`, which is waited
//! on immediately. Callers keep writing straightforward blocking code.

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

/// `WaitForSingleObject` timeout meaning "wait forever".
const INFINITE: u32 = 0xFFFF_FFFF;

/// Manual-reset event plus `OVERLAPPED`, allocated for one operation.
///
/// Windows requires the `OVERLAPPED` to stay alive and at a stable address until
/// the I/O completes, so it is boxed rather than kept on the stack and dropped
/// only after the wait finishes.
pub struct Overlapped {
    event: HANDLE,
    inner: Box<OVERLAPPED>,
}

impl Overlapped {
    pub fn new() -> io::Result<Self> {
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut inner: Box<OVERLAPPED> = Box::new(unsafe { std::mem::zeroed() });
        inner.hEvent = event;
        Ok(Self { event, inner })
    }

    /// Pointer for `ReadFile`/`WriteFile`/`ConnectNamedPipe`.
    pub fn raw(&mut self) -> *mut OVERLAPPED {
        &mut *self.inner
    }

    /// Wait for the operation to complete, discarding the byte count.
    ///
    /// Used by `ConnectNamedPipe`, whose result is "did it connect", not "how
    /// many bytes".
    pub fn wait(&self) -> io::Result<()> {
        let result = unsafe { WaitForSingleObject(self.event, INFINITE) };
        if result != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Block until the operation finishes and report how many bytes moved.
    ///
    /// The I/O result comes from `GetOverlappedResult`, not from the wait: a
    /// successful wait only means the kernel finished the request, which may
    /// still have failed with `ERROR_BROKEN_PIPE` or `ERROR_OPERATION_ABORTED`.
    /// Returning the wait's status instead would turn every disconnect into
    /// "success, 0 bytes".
    ///
    /// `handle` is only ever passed back to Windows, never dereferenced here, so
    /// the function stays safe for callers; the lint cannot see that.
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn complete(&mut self, handle: HANDLE, transferred: &mut u32) -> io::Result<()> {
        self.complete_timeout(handle, transferred, INFINITE)
    }

    /// [`complete`](Self::complete) with a deadline.
    ///
    /// On expiry the request is cancelled and `ErrorKind::TimedOut` is
    /// returned. A cancelled read may have consumed part of a frame, so the
    /// caller must treat the handle as unusable afterwards — every caller here
    /// is about to exit or reconnect anyway.
    ///
    /// `handle` is only ever passed back to Windows, never dereferenced here, so
    /// the function stays safe for callers; the lint cannot see that.
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn complete_timeout(
        &mut self,
        handle: HANDLE,
        transferred: &mut u32,
        timeout_ms: u32,
    ) -> io::Result<()> {
        let result = unsafe { WaitForSingleObject(self.event, timeout_ms) };
        if result == WAIT_TIMEOUT {
            unsafe { CancelIoEx(handle, self.raw()) };
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "hết thời gian chờ phản hồi",
            ));
        }
        if result != WAIT_OBJECT_0 {
            // Cancelling keeps the OVERLAPPED from being freed while the kernel
            // still owns it.
            unsafe { CancelIoEx(handle, self.raw()) };
            return Err(io::Error::last_os_error());
        }
        let ok = unsafe { GetOverlappedResult(handle, &*self.inner, transferred, 0) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Overlapped {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.event) };
    }
}
