//! One UI process per logged-on user.
//!
//! Two copies used to be possible: autostart fires at logon, and a user who
//! clicks the shortcut a second later got a second window over the first, two
//! tray icons, and two IPC connections fighting over the same daemon state. v1
//! held a named mutex to prevent exactly this.
//!
//! The mutex only says *that* another copy exists; the caller still needs a
//! window to raise. Both jobs are done with a named auto-reset event plus the
//! window lookup in `win`, which keeps the second copy's job obvious: signal,
//! then exit.

#[cfg(windows)]
use std::sync::atomic::{AtomicIsize, Ordering};

/// Name of the event the running copy waits on.
///
/// `Global\` is not used: the UI is per-session, and two users logged on at once
/// (the console plus RDP) are two real users who each want their own window.
#[cfg(windows)]
const EVENT_NAME: &str = "292VPN.Ui.BringToFront";

/// The first copy's own handle, kept for the life of the process.
///
/// Deliberately never closed: closing the last handle would destroy the event,
/// and the next launch would then believe it is the first one.
#[cfg(windows)]
static OWNED: AtomicIsize = AtomicIsize::new(0);

/// `true` when another copy already owns the event, in which case this process
/// has signalled it and must exit.
#[cfg(windows)]
pub fn already_running() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};

    unsafe {
        let name: Vec<u16> = EVENT_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // Auto-reset so one signal raises the window once and does not leave it
        // permanently signalled. `CreateEventW` opens the existing object when
        // the name is taken, which is exactly the case being tested.
        let handle = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
        if handle.is_null() {
            // Cannot tell either way; starting the window is better than not.
            return false;
        }

        if GetLastError() == ERROR_ALREADY_EXISTS {
            // The event is ours to signal only if we hold the modify right; the
            // create above asked for it, so this is a plain `SetEvent`.
            SetEvent(handle);
            CloseHandle(handle);
            return true;
        }

        OWNED.store(handle as isize, Ordering::Relaxed);
        false
    }
}

#[cfg(not(windows))]
pub fn already_running() -> bool {
    false
}

/// Has a later launch asked this copy to come forward?
///
/// Zero timeout: this runs on a 120 ms timer and must never block the event
/// loop. The event auto-resets, so one launch raises the window exactly once.
#[cfg(windows)]
pub fn take_signal() -> bool {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    let handle = OWNED.load(Ordering::Relaxed) as windows_sys::Win32::Foundation::HANDLE;
    if handle.is_null() {
        return false;
    }
    unsafe { WaitForSingleObject(handle, 0) == WAIT_OBJECT_0 }
}

#[cfg(not(windows))]
pub fn take_signal() -> bool {
    false
}
