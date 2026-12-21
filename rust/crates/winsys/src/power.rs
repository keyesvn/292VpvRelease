//! Suspend/resume notifications for a service.
//!
//! `PowerRegisterSuspendResumeNotification` is the service-safe form: it takes
//! a callback and works without a window or a message loop, unlike
//! `RegisterSuspendResumeNotification` (user32), which needs a `HWND` and
//! therefore a UI process. The callback runs on a system thread, so it must
//! only hand the event to another thread and return.
//!
//! Registering is best effort: a machine that refuses the notification still
//! works, it just loses the "probe at once after wake" behaviour.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::System::Power::{
    PowerRegisterSuspendResumeNotification, PowerUnregisterSuspendResumeNotification,
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
};

use vpn_proto::ErrorCode;

/// What the power manager told us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerEvent {
    /// The machine is going to sleep. Timers stop being meaningful.
    Suspend,
    /// The machine is awake again; network sockets may be dead.
    Resume,
}

/// Boxed callback context. Its address is handed to the power manager as the
/// callback context, and the `DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS` it owns is
/// the recipient the registration refers to, so neither may move while the
/// registration is live.
struct Context {
    params: DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
    sink: Box<dyn Fn(PowerEvent) + Send + Sync>,
}

/// A live registration. Drop unregisters and then frees the callback context.
pub struct PowerSubscription {
    handle: *mut c_void,
    /// Never read: it exists so the callback context and the recipient struct
    /// outlive the registration. Nothing else may move them.
    #[allow(dead_code)]
    context: Box<Context>,
}

// The power manager calls back on its own threads, but the subscription is
// only ever *moved* — the heap the raw pointers refer to stays put.
unsafe impl Send for PowerSubscription {}

impl Drop for PowerSubscription {
    fn drop(&mut self) {
        unsafe {
            // Returns only once no callback is running, which is what makes it
            // safe to free the context right after.
            PowerUnregisterSuspendResumeNotification(self.handle as isize);
        }
        // `context` is freed by the field drop, after the unregister above.
    }
}

unsafe extern "system" fn callback(
    context: *const c_void,
    kind: u32,
    _setting: *const c_void,
) -> u32 {
    if context.is_null() {
        return ERROR_SUCCESS;
    }
    let context = &*(context as *const Context);
    match kind {
        PBT_APMSUSPEND => (context.sink)(PowerEvent::Suspend),
        // `RESUMESUSPEND` only follows a prior `QUERYSUSPEND`; `RESUMEAUTOMATIC`
        // is the one that always arrives, including after a hibernate.
        PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => (context.sink)(PowerEvent::Resume),
        _ => {}
    }
    ERROR_SUCCESS
}

/// Ask the power manager to report suspend and resume to `sink`.
///
/// The sink must be cheap: it runs on a system thread.
pub fn subscribe_suspend_resume(
    sink: impl Fn(PowerEvent) + Send + Sync + 'static,
) -> Result<PowerSubscription, ErrorCode> {
    // `PowerRegisterSuspendResumeNotification` may keep the recipient struct
    // and the callback context alive for the whole registration, so both live
    // inside one heap allocation that is freed only after the unregister.
    let mut context = Box::new(Context {
        params: DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(callback),
            Context: std::ptr::null_mut(),
        },
        sink: Box::new(sink),
    });
    context.params.Context = (&mut *context as *mut Context).cast();
    let mut handle: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        PowerRegisterSuspendResumeNotification(
            DEVICE_NOTIFY_CALLBACK,
            (&context.params as *const DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS) as HANDLE,
            &mut handle,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(ErrorCode::Internal(format!(
            "PowerRegisterSuspendResumeNotification lỗi {status}"
        )));
    }
    Ok(PowerSubscription { handle, context })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    #[test]
    fn registration_is_accepted_on_a_normal_service_host() {
        let hits = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&hits);
        let subscription = subscribe_suspend_resume(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
        })
        .expect("the power manager accepts a callback registration");
        drop(subscription);
    }

    #[test]
    fn the_callback_maps_the_documented_codes() {
        // Calling the trampoline directly is the only way to test it without
        // actually suspending the machine.
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_seen = Arc::clone(&seen);
        let mut context = Box::new(Context {
            params: DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                Callback: Some(callback),
                Context: std::ptr::null_mut(),
            },
            sink: Box::new(move |event| sink_seen.lock().unwrap().push(event)),
        });
        context.params.Context = (&mut *context as *mut Context).cast();
        let raw = context.params.Context;
        unsafe {
            assert_eq!(callback(raw, PBT_APMSUSPEND, std::ptr::null()), 0);
            assert_eq!(callback(raw, PBT_APMRESUMEAUTOMATIC, std::ptr::null()), 0);
            // Query/standby chatter must not be mistaken for a resume.
            assert_eq!(callback(raw, 0, std::ptr::null()), 0);
        }
        assert_eq!(
            *seen.lock().unwrap(),
            vec![PowerEvent::Suspend, PowerEvent::Resume]
        );
    }
}
