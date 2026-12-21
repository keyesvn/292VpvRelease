//! System tray for the frameless shell.
//!
//! The window is hidden, not closed, when the user clicks its own ✕ — the
//! tunnel keeps running, so the tray is the only way back and the only way to
//! leave. v1 had the same behaviour through WPF's `NotifyIcon`; the Tauri build
//! used its own tray icon, which is not available here.
//!
//! `tray-icon` is the same crate Tauri's tray wraps. On Windows it creates a
//! hidden window and relies on the *caller* pumping `GetMessageW` on the thread
//! that created it — there is no internal loop. So the tray gets its own thread
//! with a real message pump, and every callback only forwards into a channel
//! (`TrayAction`). Slint properties are not `Send` and must stay on the UI
//! thread, which is why the tray never touches them directly.

use std::sync::mpsc::{self, Sender};
use std::sync::OnceLock;

/// What the user picked in the tray menu or on the icon itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    /// Show the window.
    Open,
    /// Connect using the current selection.
    Connect,
    /// Drop the tunnel but keep the service running.
    Disconnect,
    /// Exit the UI process. The service and the tunnel are untouched.
    Quit,
}

/// Queue a tray action for the UI thread.
///
/// The tray thread never touches Slint: it only pushes here, and `main`'s timer
/// drains the receiver on the UI thread, exactly like the IPC pump.
static ACTIONS: OnceLock<Sender<TrayAction>> = OnceLock::new();

/// Start the tray, returning the receiver the UI thread should poll.
///
/// Returns `None` when the icon could not be created. Losing the tray is
/// survivable — the window still opens — so it is reported and skipped rather
/// than aborting the process.
pub fn start() -> Option<mpsc::Receiver<TrayAction>> {
    let (tx, rx) = mpsc::channel();
    ACTIONS.set(tx).ok()?;

    let spawned = std::thread::Builder::new()
        .name("vpn-ui-tray".into())
        .spawn(run)
        .is_ok();

    if spawned {
        Some(rx)
    } else {
        tracing::warn!("không tạo được thread tray");
        None
    }
}

#[cfg(windows)]
fn run() {
    use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tray_icon::{TrayIconBuilder, TrayIconEvent};

    // The menu labels mirror the window's own actions. Everything is built on
    // this thread because `tray-icon`'s hidden window and `muda`'s HMENUs want a
    // single owning thread, and this is it. These constructors are infallible in
    // `muda` 0.22, so there is nothing to unwrap.
    let open = MenuItem::with_id("open", "Mở 292VPN", true, None);
    let connect = MenuItem::with_id("connect", "Kết nối", true, None);
    let disconnect = MenuItem::with_id("disconnect", "Ngắt kết nối", true, None);
    let quit = MenuItem::with_id("quit", "Thoát", true, None);

    let menu = Menu::new();
    let sep1 = PredefinedMenuItem::separator();
    let sep2 = PredefinedMenuItem::separator();
    // A failure to assemble the menu is not worth losing the icon over; an
    // icon with a partial menu still gets the user back to the window.
    if let Err(e) = menu.append_items(&[&open, &sep1, &connect, &disconnect, &sep2, &quit]) {
        tracing::warn!(error = %e, "không dựng được menu tray");
    }

    let Some(icon) = icon() else {
        tracing::warn!("không tạo được icon tray");
        return;
    };

    // The icon must outlive this function: dropping `TrayIcon` removes the
    // notification-area entry. It is therefore leaked deliberately — the thread
    // lives for the whole process, so there is nothing to reclaim.
    let tray = match TrayIconBuilder::new()
        .with_tooltip("292VPN")
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
    {
        Ok(tray) => Box::leak(Box::new(tray)),
        Err(e) => {
            tracing::warn!(error = %e, "không tạo được icon tray");
            return;
        }
    };
    let _ = &tray;

    // Both handlers run on this thread, from inside the message pump below.
    tray_icon::menu::MenuEvent::set_event_handler(Some(std::sync::Arc::new(
        |event: tray_icon::menu::MenuEvent| {
            let action = match event.id.0.as_str() {
                "open" => Some(TrayAction::Open),
                "connect" => Some(TrayAction::Connect),
                "disconnect" => Some(TrayAction::Disconnect),
                "quit" => Some(TrayAction::Quit),
                _ => None,
            };
            if let (Some(action), Some(tx)) = (action, ACTIONS.get()) {
                let _ = tx.send(action);
            }
        },
    )));

    TrayIconEvent::set_event_handler(Some(|event| {
        // Only a left click opens the window: the right button belongs to the
        // menu.
        if let TrayIconEvent::Click {
            button: tray_icon::MouseButton::Left,
            button_state: tray_icon::MouseButtonState::Up,
            ..
        } = event
        {
            if let Some(tx) = ACTIONS.get() {
                let _ = tx.send(TrayAction::Open);
            }
        }
    }));

    pump_messages();
}

/// `GetMessageW` loop for the hidden window `tray-icon` created.
///
/// Without this the notification icon appears but never reacts: `tray-icon`
/// only registers a window class and an HWND, and the shell delivers clicks as
/// messages to that HWND. `WM_QUIT` ends the loop, which only happens if the
/// process is being torn down anyway.
#[cfg(windows)]
fn pump_messages() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, TranslateMessage, MSG,
    };

    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        // `GetMessageW` returns -1 on error, 0 on WM_QUIT.
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Load the legacy 292VPN icon from the EXE's embedded Win32 resource (id 1),
/// falling back to `icon.ico` next to the executable if the resource was not
/// linked in.
#[cfg(windows)]
fn icon() -> Option<tray_icon::Icon> {
    if let Ok(ic) = tray_icon::Icon::from_resource(1, None) {
        return Some(ic);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let ico = dir.join("icon.ico");
            if ico.is_file() {
                if let Ok(ic) = tray_icon::Icon::from_path(&ico, None) {
                    return Some(ic);
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn icon() -> Option<()> {
    None
}
