//! 292VPN — V1 "Obsidian Pulse" front end (Slint).
//!
//! Thin view over the IPC v2 protocol, the same division of labour as the Tauri
//! front end: the UI owns no VPN state. It renders the `Snapshot` that
//! `292vpn-svc.exe` pushes and forwards user intent as `Command`s. Everything
//! that can go wrong — engine lifecycle, kill switch, updater, licence — lives
//! in the service, the only process with the privileges to do it.
//!
//! Threading model: the Slint event loop owns the UI and every `.slint`
//! property. Two worker threads own the pipe (one reads events, one writes
//! commands), and both hand their result to the UI thread through a channel that
//! a `Timer` drains. Slint properties are not `Send`, so nothing from the daemon
//! is ever applied off-thread.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod fade;
mod link;
mod migrate;
mod model;
mod prefs;
mod single;
mod tray;
mod win;

use std::cell::Cell;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::ComponentHandle;

use link::{Link, UiMessage};

slint::include_modules!();

/// How often the UI thread drains what the worker threads buffered.
///
/// 16 ms is one frame at 60 Hz: fast enough that a pushed `Snapshot` lands on
/// the frame the user would expect, cheap enough to be a no-op when the queue is
/// empty.
const DRAIN_INTERVAL: Duration = Duration::from_millis(16);

/// Shared animation tick: the breathing halo, the orbit sweep and the tab ramp.
///
/// 16 ms is one frame at 60 Hz. The ramp needs it: at 40 ms a 220 ms transition
/// is only six steps, which reads as a stutter rather than a fade.
const PULSE_INTERVAL: Duration = Duration::from_millis(16);

/// Resolution of the local uptime counter.
const UPTIME_INTERVAL: Duration = Duration::from_millis(1000);

fn main() -> Result<(), slint::PlatformError> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    // A second copy would draw a second window over the first, take a second
    // tray icon and open a second pair of IPC connections. Signal the running
    // copy to raise itself and leave: that is what the user meant by clicking
    // the shortcut again, especially after autostart left it in the tray.
    if single::already_running() {
        return Ok(());
    }

    // Windows started us from the `Run` key: the user asked for the VPN, not
    // for a window over whatever they are doing. Start hidden, like v1.
    let launched_at_logon = std::env::args().any(|a| a == vpn_winsys::autostart::AUTOSTART_ARG);

    win::init_backend();

    let ui = AppWindow::new()?;

    // ---- bridge from the daemon -------------------------------------------
    let (tx, rx) = mpsc::channel::<UiMessage>();
    // `Sender` is `Send` but not `Sync`; the pump is called from two threads, so
    // it is shared behind a mutex. The lock is held for one `send` only, and the
    // drain reads the *receiver*, so the two never contend for long.
    let tx = Arc::new(Mutex::new(tx));
    let link = Link::open(move |message| {
        let tx = tx.lock().unwrap_or_else(|e| e.into_inner());
        // A closed receiver means the window is gone; the process is exiting.
        let _ = tx.send(message);
    });

    let link = match link {
        Ok(link) => Some(link),
        Err(e) => {
            tracing::warn!(error = %e, "không kết nối được service");
            ui.set_error_text(e.as_str().into());
            ui.set_status_kind(3);
            ui.set_status_text("Không kết nối được service".into());
            None
        }
    };

    // Load per-user UI preferences (theme, window position, active tab) before
    // the first paint so there is no flash of default theme and preferences
    // still work when the service pipe is offline.
    let saved_prefs = prefs::UiPrefs::load();
    if let Some(light) = saved_prefs.light_theme {
        ui.set_light_theme(light);
        ui.global::<Palette>().set_light(light);
    }
    if let Some(tab) = saved_prefs.active_tab {
        ui.set_active_tab(tab);
    }

    // The daemon pushes the snapshot once on register, and it can land before
    // the window painted. Replay what the link captured so the first paint is
    // never blank.
    let follow = Rc::new(RefCell::new(model::Follow::new()));
    follow.borrow_mut().prefs = saved_prefs.clone();
    if let Some(snapshot) = link.as_ref().and_then(|l| l.snapshot()) {
        model::apply_snapshot(&ui, &mut follow.borrow_mut(), &snapshot);
        // If local prefs had a theme choice that differs from the daemon's
        // stored theme (e.g. toggled while the service was offline), push it
        // back to the daemon once so subsequent snapshots stay aligned.
        if let Some(saved_light) = saved_prefs.light_theme {
            let daemon_light = snapshot.settings.theme == vpn_proto::Theme::Light;
            if saved_light != daemon_light {
                if let Some(link) = link.as_ref() {
                    let mut next = snapshot.settings.clone();
                    next.theme = if saved_light {
                        vpn_proto::Theme::Light
                    } else {
                        vpn_proto::Theme::Dark
                    };
                    follow.borrow_mut().hold_theme(saved_light);
                    let _ = link.send(vpn_proto::Command::SetSettings { settings: next });
                }
            }
        }
    }
    let app_version = win::display_version(env!("CARGO_PKG_VERSION"));
    ui.set_app_version(app_version.clone().into());
    if ui.get_service_version().is_empty() {
        ui.set_service_version(app_version.into());
    }

    if let Some(link) = link.as_ref() {
        let svc_ver = link.service_version();
        if !svc_ver.is_empty() {
            ui.set_service_version(win::display_version(&svc_ver).into());
        }
    }

    // The `screen-in` ramp, driven by the animation timer below.
    let tab_fade = Rc::new(fade::Fade::default());

    model::install_handlers(&ui, link.clone(), follow.clone(), tab_fade.clone());

    // Frameless move: the .slint header asks the OS to start the drag loop.
    // Once the modal move loop finishes, save the new window position.
    {
        let weak = ui.as_weak();
        let follow = follow.clone();
        ui.on_window_drag_requested(move || {
            if let Some(ui) = weak.upgrade() {
                let follow = follow.clone();
                win::drag(&ui, move |ui| {
                    if let Some((x, y)) = win::window_position(ui) {
                        let mut f = follow.borrow_mut();
                        if f.prefs.window_x != Some(x) || f.prefs.window_y != Some(y) {
                            f.prefs.window_x = Some(x);
                            f.prefs.window_y = Some(y);
                            f.prefs.save();
                        }
                    }
                });
            }
        });
    }

    {
        let weak = ui.as_weak();
        ui.on_window_minimize(move || {
            if let Some(ui) = weak.upgrade() {
                win::minimize(&ui);
            }
        });
    }

    {
        let weak = ui.as_weak();
        let follow = follow.clone();
        ui.on_window_close(move || {
            if let Some(ui) = weak.upgrade() {
                if let Some((x, y)) = win::window_position(&ui) {
                    let mut f = follow.borrow_mut();
                    if f.prefs.window_x != Some(x) || f.prefs.window_y != Some(y) {
                        f.prefs.window_x = Some(x);
                        f.prefs.window_y = Some(y);
                        f.prefs.save();
                    }
                }
                win::close(&ui);
            }
        });
    }

    // ---- periodic pumps ----------------------------------------------------

    let drain_rx = Arc::new(Mutex::new(rx));
    let ui_weak = ui.as_weak();
    let link_dead = link.clone();
    let follow_drain = follow.clone();
    // One the link is dead there is nothing left to drain; the callback keeps
    // its own guard so the same loss is not reported once per frame.
    let dead = Rc::new(Cell::new(false));
    let drain_dead = dead.clone();
    let drain = slint::Timer::default();
    drain.start(slint::TimerMode::Repeated, DRAIN_INTERVAL, move || {
        if drain_dead.get() {
            return;
        }
        let Some(ui) = ui_weak.upgrade() else { return };
        let rx = drain_rx.lock().unwrap_or_else(|e| e.into_inner());
        // A `Lost` is terminal, so the loop records it and stops; draining a
        // second one would only repeat the same message.
        let mut lost: Option<String> = None;
        loop {
            match rx.try_recv() {
                Ok(UiMessage::Event(event)) => {
                    model::apply_event(&ui, &mut follow_drain.borrow_mut(), &event);
                }
                Ok(UiMessage::Reply { tag, result }) => {
                    model::apply_reply(&ui, &mut follow_drain.borrow_mut(), tag, result);
                }
                Ok(UiMessage::Lost(reason)) => {
                    lost = Some(reason);
                    break;
                }
                Err(TryRecvError::Empty) => break,
                // Every sender is gone: the workers ended.
                Err(TryRecvError::Disconnected) => {
                    lost = Some("Mất kết nối tới service".to_string());
                    break;
                }
            }
        }
        if let Some(reason) = lost {
            tracing::warn!(%reason, "mất kết nối service");
            ui.set_status_kind(3);
            ui.set_status_text("Mất kết nối tới service".into());
            ui.set_busy(false);
            drain_dead.set(true);
        }
        // A link that died between events is caught here rather than only on the
        // next user click.
        if link_dead.as_ref().is_some_and(|l| l.is_closed()) && ui.get_error_text().is_empty() {
            ui.set_status_kind(3);
            ui.set_status_text("Service đã dừng".into());
        }
    });

    // Uptime keeps counting between snapshots: the daemon only broadcasts when
    // something changes, so a stable tunnel would freeze at `00:00:01`.
    let uptime_ui = ui.as_weak();
    let follow_uptime = follow.clone();
    let uptime = slint::Timer::default();
    uptime.start(slint::TimerMode::Repeated, UPTIME_INTERVAL, move || {
        let Some(ui) = uptime_ui.upgrade() else {
            return;
        };
        model::tick_uptime(&ui, &follow_uptime.borrow());
    });

    // Shared animation timer: 60fps for tab ramp, Quantum Cipher Handshake and
    // toast entrance; 30fps for connected breathing glow; 0 work while hidden
    // in the tray or idle.
    let pulse_ui = ui.as_weak();
    let pulse_fade = tab_fade.clone();
    let pulse_follow = follow.clone();
    let pulse = slint::Timer::default();
    let mut anim_clock = fade::AnimClock::new();
    let dt_ms = PULSE_INTERVAL.as_secs_f32() * 1000.0;
    pulse.start(slint::TimerMode::Repeated, PULSE_INTERVAL, move || {
        let Some(ui) = pulse_ui.upgrade() else { return };
        let visible = win::is_visible(&ui);
        let mut follow = pulse_follow.borrow_mut();
        anim_clock.tick(&ui, &pulse_fade, &mut follow.toast, dt_ms, visible);
    });

    // ---- run --------------------------------------------------------------------------------------------------------------------------
    // `no-frame` means no title bar, so nothing needs the DWM dark-mode
    // attribute; the first paint already shows the full phone shell.

    // v1 left a config behind on upgrade. It has to be imported here, not by the
    // service: the licence key is a DPAPI `CurrentUser` blob that only this
    // process can decrypt. Marking it done waits for the daemon's `Ok` reply in
    // `model::apply_reply`, so a failed or interrupted IPC round-trip does not
    // permanently skip the import.
    migrate_first_run(&ui, &mut follow.borrow_mut(), link.as_ref());

    // Closing the window hides it: the tunnel keeps running, and "Thoát" in the
    // tray is what actually exits.
    {
        let weak = ui.as_weak();
        ui.window().on_close_requested(move || {
            if let Some(ui) = weak.upgrade() {
                let _ = ui.window().hide();
            }
            slint::CloseRequestResponse::KeepWindowShown
        });
    }

    let tray_rx = tray::start();

    // The tray is only useful when the window can be hidden. At logon nobody
    // asked for a window, so start in the tray; the state is already live, so
    // opening it paints immediately.
    if launched_at_logon {
        let _ = ui.window().hide();
    } else {
        ui.show()?;
        win::style_window(&ui);
        if let (Some(x), Some(y)) = (saved_prefs.window_x, saved_prefs.window_y) {
            win::set_window_position(&ui, x, y);
        }
    }

    // Drain tray clicks, and raise the window when a second copy asked us to.
    let tray_ui = ui.as_weak();
    let tray_timer = slint::Timer::default();
    let mut tray_rx = tray_rx;
    // The tray closure needs its own handle: `main` still owns `link` for the
    // cleanup at the end.
    let tray_link = link.clone();
    let tray_follow = follow.clone();
    let positioned = Rc::new(Cell::new(!launched_at_logon));
    tray_timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(120),
        move || {
            let Some(ui) = tray_ui.upgrade() else { return };

            // A later launch of the shortcut: bring this window forward.
            if single::take_signal() {
                let _ = ui.window().show();
                win::style_window(&ui);
                if !positioned.replace(true) {
                    let p = tray_follow.borrow().prefs.clone();
                    if let (Some(x), Some(y)) = (p.window_x, p.window_y) {
                        win::set_window_position(&ui, x, y);
                    }
                }
                win::raise(&ui);
            }

            let Some(rx) = tray_rx.as_mut() else { return };
            let mut quit = false;
            while let Ok(action) = rx.try_recv() {
                match action {
                    tray::TrayAction::Open => {
                        let _ = ui.window().show();
                        win::style_window(&ui);
                        if !positioned.replace(true) {
                            let p = tray_follow.borrow().prefs.clone();
                            if let (Some(x), Some(y)) = (p.window_x, p.window_y) {
                                win::set_window_position(&ui, x, y);
                            }
                        }
                        win::raise(&ui);
                    }
                    tray::TrayAction::Connect => {
                        if let Some(link) = tray_link.as_ref() {
                            model::send_connect(&ui, &mut tray_follow.borrow_mut(), link, true);
                        }
                    }
                    tray::TrayAction::Disconnect => {
                        if let Some(link) = tray_link.as_ref() {
                            model::send_connect(&ui, &mut tray_follow.borrow_mut(), link, false);
                        }
                    }
                    // Quitting leaves the tunnel alone: the service owns it, and
                    // dropping a connection because the window closed would be
                    // surprising. Disconnect is an explicit action.
                    tray::TrayAction::Quit => {
                        if let Some((x, y)) = win::window_position(&ui) {
                            let mut f = tray_follow.borrow_mut();
                            if f.prefs.window_x != Some(x) || f.prefs.window_y != Some(y) {
                                f.prefs.window_x = Some(x);
                                f.prefs.window_y = Some(y);
                                f.prefs.save();
                            }
                        }
                        quit = true;
                        break;
                    }
                }
            }
            if quit {
                slint::quit_event_loop().ok();
            }
        },
    );

    let result = run_event_loop();
    // Dropping these stops the worker threads, so the process does not linger
    // with a pipe handle open after the window closes.
    drop(link);
    drop(drain);
    drop(uptime);
    drop(pulse);
    drop(tray_timer);
    result
}

/// Keep the process alive while the window is hidden in the tray.
///
/// `ComponentHandle::run` returns as soon as the last window is hidden, which
/// would kill the process the moment the user clicks ✕. This variant only stops
/// on an explicit `quit_event_loop()`, which is what the tray's "Thoát" does.
fn run_event_loop() -> Result<(), slint::PlatformError> {
    slint::run_event_loop_until_quit()
}

/// Import a v1 install on first run, if one exists.
///
/// Queues `Command::MigrateV1` and hands the tag + summary to `Follow` so
/// `migrate::mark_done()` only runs after the daemon confirms success. A daemon
/// that rejects or drops the command leaves the marker unwritten so the next
/// launch retries cleanly.
fn migrate_first_run(ui: &AppWindow, follow: &mut model::Follow, link: Option<&Link>) {
    if !migrate::is_available() {
        return;
    }
    let Some(link) = link else {
        return;
    };

    let legacy = match migrate::read_legacy() {
        Ok(Some(legacy)) => legacy,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(error = %e, "không đọc được cấu hình 1.x");
            ui.set_error_text(e.as_str().into());
            return;
        }
    };

    let summary = migrate::summary(&legacy);
    let tag = link.send(vpn_proto::Command::MigrateV1 { legacy });
    follow.track_migration(tag, summary);
}
