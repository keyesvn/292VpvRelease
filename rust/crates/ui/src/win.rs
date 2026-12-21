//! Win32 helpers for the frameless desktop shell.
//!
//! `no-frame` removes the system title bar, so the window handles its own drag,
//! native rounded corners + shadow (DWM), clipboard copy, and visibility check.

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::ComponentHandle;

use crate::AppWindow;

#[cfg(windows)]
use windows_sys::Win32::Foundation::HWND;

/// Configure the Slint Winit/Skia backend before `AppWindow::new()`.
///
/// Uses an opaque non-layered window (`with_transparent(false)`) with native
/// Windows 11 DWM rounded corners (`CornerPreference::Round`) and drop shadow
/// (`with_undecorated_shadow(true)`).
///
/// Why opaque instead of per-pixel transparent:
/// Winit implements `with_transparent(true)` via `DwmEnableBlurBehindWindow`
/// over a GDI/software redirection surface, which forces DWM to recomposite
/// alpha every move step and introduces heavy drag latency. An opaque Skia
/// surface (Direct3D12 by default, automatically falling back to software if no
/// GPU is available) with native DWM rounding and shadow moves at full desktop
/// refresh rate with zero drag lag.
pub fn init_backend() {
    #[cfg(windows)]
    {
        use slint::winit_030::winit::platform::windows::{
            CornerPreference, IconExtWindows, WindowAttributesExtWindows,
        };
        use slint::winit_030::winit::window::Icon as WinitIcon;

        let selector = slint::BackendSelector::new().with_winit_window_attributes_hook(|attrs| {
            let mut attrs = attrs
                .with_transparent(false)
                .with_resizable(false)
                .with_undecorated_shadow(true)
                .with_border_color(None)
                .with_corner_preference(CornerPreference::Round);
            if let Ok(icon) = WinitIcon::from_resource(1, None) {
                attrs = attrs
                    .with_window_icon(Some(icon.clone()))
                    .with_taskbar_icon(Some(icon));
            }
            attrs
        });
        let _ = selector.select();
    }
}

/// Apply Windows 11 DWM rounded corners and suppress the default 1px accent
/// border so the native shadow frames the shell cleanly.
pub fn style_window(ui: &AppWindow) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Graphics::Dwm::{
            DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_COLOR_NONE,
            DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
        };
        if let Some(hwnd) = hwnd_of(ui) {
            let no_border: u32 = DWMWA_COLOR_NONE;
            let round: u32 = DWMWCP_ROUND as u32;
            // SAFETY: `hwnd` is this process's top-level window and both
            // attribute values are valid 32-bit DWM parameters.
            unsafe {
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_BORDER_COLOR as u32,
                    &no_border as *const u32 as *const core::ffi::c_void,
                    core::mem::size_of::<u32>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                    &round as *const u32 as *const core::ffi::c_void,
                    core::mem::size_of::<u32>() as u32,
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = ui;
    }
}

/// Read the window's top-left corner in physical screen coordinates.
/// Returns `None` while minimized (iconic coordinates are `-32000,-32000`).
#[allow(dead_code)]
pub fn window_position(ui: &AppWindow) -> Option<(i32, i32)> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::RECT;
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowRect, IsIconic};
        let hwnd = hwnd_of(ui)?;
        // SAFETY: `hwnd` is this process's top-level window.
        unsafe {
            if IsIconic(hwnd) != 0 {
                return None;
            }
            let mut rect = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd, &mut rect) == 0 {
                return None;
            }
            Some((rect.left, rect.top))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = ui;
        None
    }
}

/// Move the window to `(x, y)` in physical screen pixels, clamping onto the
/// nearest monitor's work area so unplugging a secondary display can never
/// strand the shell off-screen.
#[allow(dead_code)]
pub fn set_window_position(ui: &AppWindow, x: i32, y: i32) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{POINT, RECT};
        use windows_sys::Win32::Graphics::Gdi::{
            GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowRect, SetWindowPos, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER,
        };
        let Some(hwnd) = hwnd_of(ui) else { return };
        // SAFETY: `hwnd` is this process's top-level window; `MONITORINFO` has
        // `cbSize` initialised before passing to `GetMonitorInfoW`.
        unsafe {
            let mut rect = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd, &mut rect) == 0 {
                return;
            }
            let w = (rect.right - rect.left).max(1);
            let h = (rect.bottom - rect.top).max(1);

            let mut target_x = x;
            let mut target_y = y;

            let pt = POINT {
                x: x.saturating_add(w / 2),
                y: y.saturating_add(h / 2),
            };
            let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
            if !hmon.is_null() {
                let mut info = MONITORINFO {
                    cbSize: core::mem::size_of::<MONITORINFO>() as u32,
                    rcMonitor: RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    },
                    rcWork: RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    },
                    dwFlags: 0,
                };
                if GetMonitorInfoW(hmon, &mut info) != 0 {
                    let work = info.rcWork;
                    let max_x = (work.right - w).max(work.left);
                    let max_y = (work.bottom - h).max(work.top);
                    target_x = target_x.clamp(work.left, max_x);
                    target_y = target_y.clamp(work.top, max_y);
                }
            }

            let _ = SetWindowPos(
                hwnd,
                core::ptr::null_mut(),
                target_x,
                target_y,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (ui, x, y);
    }
}

/// Start the native OS window-move loop immediately on left-button press.
///
/// Uses `ReleaseCapture` + synchronous `SendMessageW(WM_NCLBUTTONDOWN, HTCAPTION,
/// MAKELPARAM(x, y))` with packed screen coordinates. Earlier code passed a
/// stack pointer as `lParam` to `PostMessageW` (corrupting the grab point) and
/// relied on a `DRAGGING` guard that never reset cleanly when Windows' modal
/// move loop swallowed `WM_LBUTTONUP`.
///
/// The move loop is entered from a zero-delay timer, not from inside the
/// `pointer-event` handler: Slint is still in the middle of dispatching the
/// press at that point, and the modal loop swallows the matching
/// `WM_LBUTTONUP`. Without the synthetic release below, the title-bar
/// `TouchArea` kept the pointer grab forever and every later click anywhere in
/// the window was routed to it (starting another drag) instead of the button
/// under the cursor.
///
/// `done` runs after the move loop returns (e.g. to persist the position).
pub fn drag(ui: &AppWindow, done: impl FnOnce(&AppWindow) + 'static) {
    let weak = ui.as_weak();
    slint::Timer::single_shot(std::time::Duration::ZERO, move || {
        let Some(ui) = weak.upgrade() else { return };
        run_move_loop(&ui);
        release_pointer_grab(&ui);
        done(&ui);
    });
}

fn run_move_loop(ui: &AppWindow) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{LPARAM, POINT};
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
            GetAsyncKeyState, ReleaseCapture, VK_LBUTTON,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetCursorPos, SendMessageW, HTCAPTION, WM_NCLBUTTONDOWN,
        };

        let Some(hwnd) = hwnd_of(ui) else { return };

        let mut pos = POINT { x: 0, y: 0 };
        // SAFETY: `hwnd` is this process's top-level window; `ReleaseCapture`
        // hands mouse capture to the OS before entering the modal move loop via
        // `WM_NCLBUTTONDOWN` with packed `(x, y)` screen coordinates.
        unsafe {
            // A quick click already released the button before the timer fired:
            // there is nothing to drag.
            if GetAsyncKeyState(VK_LBUTTON as i32) as u16 & 0x8000 == 0 {
                return;
            }
            if GetCursorPos(&mut pos) == 0 {
                return;
            }
            let lparam =
                (((pos.y as i16 as u16 as u32) << 16) | (pos.x as i16 as u16 as u32)) as LPARAM;
            ReleaseCapture();
            SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION as usize, lparam);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = ui;
    }
}

/// Tell Slint the left button went up, at the cursor's current position in
/// window coordinates, so the item that received the press drops its grab.
fn release_pointer_grab(ui: &AppWindow) {
    use slint::platform::{PointerEventButton, WindowEvent};

    let position = cursor_in_window(ui).unwrap_or_default();
    ui.window().dispatch_event(WindowEvent::PointerReleased {
        position,
        button: PointerEventButton::Left,
    });
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
}

fn cursor_in_window(ui: &AppWindow) -> Option<slint::LogicalPosition> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::POINT;
        use windows_sys::Win32::Graphics::Gdi::ScreenToClient;
        use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;

        let hwnd = hwnd_of(ui)?;
        let mut pt = POINT { x: 0, y: 0 };
        // SAFETY: `hwnd` is this process's top-level window.
        unsafe {
            if GetCursorPos(&mut pt) == 0 || ScreenToClient(hwnd, &mut pt) == 0 {
                return None;
            }
        }
        let scale = ui.window().scale_factor().max(0.1);
        Some(slint::LogicalPosition::new(
            pt.x as f32 / scale,
            pt.y as f32 / scale,
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = ui;
        None
    }
}

/// Format the workspace / service version for display in the title bar:
/// strips pre-release/build suffixes (`2.1.0-alpha.1` -> `2.1.0`) when clean
/// semver is available so the chrome stays compact.
pub fn display_version(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed).trim();
    if core.is_empty() {
        env!("CARGO_PKG_VERSION")
            .split(['-', '+'])
            .next()
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .to_string()
    } else {
        core.to_string()
    }
}

/// Minimise the shell to the task bar.
pub fn minimize(ui: &AppWindow) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_MINIMIZE};
        if let Some(hwnd) = hwnd_of(ui) {
            // SAFETY: `hwnd` is this process's top-level window.
            unsafe { ShowWindow(hwnd, SW_MINIMIZE) };
        }
    }
    #[cfg(not(windows))]
    {
        let _ = ui;
    }
}

/// Bring the shell to the front.
#[allow(dead_code)]
pub fn raise(ui: &AppWindow) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SetForegroundWindow, ShowWindow, SW_RESTORE,
        };
        if let Some(hwnd) = hwnd_of(ui) {
            // SAFETY: `hwnd` is this process's top-level window.
            unsafe {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
    }
    ui.window().request_redraw();
}

/// Close (hide to tray) the shell.
pub fn close(ui: &AppWindow) {
    let _ = ui.window().hide();
}

/// Returns `true` when the window is visible and not minimised, so the animation
/// timer can go completely idle while hidden in the tray or task bar.
#[allow(dead_code)]
pub fn is_visible(ui: &AppWindow) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{IsIconic, IsWindowVisible};
        if let Some(hwnd) = hwnd_of(ui) {
            // SAFETY: `hwnd` is this process's top-level window.
            unsafe { return IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 }
        }
        ui.window().is_visible()
    }
    #[cfg(not(windows))]
    {
        ui.window().is_visible()
    }
}

/// Open `path` in Explorer with the item itself selected.
///
/// The diagnostics bundle used to be reported as a path under
/// `%ProgramData%\292VPN`, which no unelevated Explorer can open — from the
/// user's side the button appeared to do nothing. Opening the folder is the
/// only honest confirmation that the export exists.
#[allow(dead_code)]
pub fn reveal_in_explorer(path: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let file = vpn_winsys::acl::to_wide(std::ffi::OsStr::new("explorer.exe"));
        let verb = vpn_winsys::acl::to_wide(std::ffi::OsStr::new("open"));
        // A folder is passed as-is; for a file `/select,` highlights it, which
        // is what the user expects after "export".
        let target = if path.is_dir() {
            path.to_string_lossy().to_string()
        } else {
            format!("/select,\"{}\"", path.display())
        };
        let params = vpn_winsys::acl::to_wide(std::ffi::OsStr::new(&target));

        // SAFETY: all four pointers are NUL-terminated wide strings that live
        // for the duration of the call, and the return value is only compared
        // against the shell's "success" threshold.
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        (result as isize) > 32
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Copy UTF-8 text to the Windows clipboard (`CF_UNICODETEXT`).
#[allow(dead_code)]
pub fn copy_text(ui: &AppWindow, text: &str) -> bool {    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows_sys::Win32::System::Memory::{
            GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
        };
        const CF_UNICODETEXT: u32 = 13;

        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = wide.len() * std::mem::size_of::<u16>();
        let owner = hwnd_of(ui).unwrap_or(core::ptr::null_mut());

        // SAFETY: standard Win32 clipboard sequence; `hmem` ownership transfers
        // to the OS on `SetClipboardData` success and is freed on failure.
        unsafe {
            if OpenClipboard(owner) == 0 {
                return false;
            }
            if EmptyClipboard() == 0 {
                CloseClipboard();
                return false;
            }
            let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if hmem.is_null() {
                CloseClipboard();
                return false;
            }
            let dst = GlobalLock(hmem) as *mut u16;
            if dst.is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return false;
            }
            core::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
            GlobalUnlock(hmem);

            let ok = !SetClipboardData(CF_UNICODETEXT, hmem).is_null();
            if !ok {
                GlobalFree(hmem);
            }
            CloseClipboard();
            ok
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (ui, text);
        false
    }
}

#[cfg(windows)]
fn hwnd_of(ui: &AppWindow) -> Option<HWND> {
    let window_handle = ui.window().window_handle();
    let handle = window_handle.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(w) => Some(w.hwnd.get() as HWND),
        _ => None,
    }
}
