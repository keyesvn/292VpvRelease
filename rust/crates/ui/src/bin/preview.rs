// Visual harness, not shipped: `xtask stage` only copies `292vpn-ui.exe`.
//
// Feeds the exact same `.slint` component (`AppWindow`) with sample data and
// drives the same `fade::AnimClock` (Quantum Cipher Handshake, breathing glow,
// toast entrance) so every state can be inspected without an activated daemon.
//
// Env knobs:
//   PREVIEW=idle | busy | on | on-light | busy-light | idle-light
//   AUTOTAB=0 | 1 | 2 | 3

#![windows_subsystem = "windows"]

use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::cell::RefCell;
use std::rc::Rc;

slint::include_modules!();

const ANIM_TICK: std::time::Duration = std::time::Duration::from_millis(16);

#[path = "../fade.rs"]
mod fade;
#[path = "../win.rs"]
mod win;

fn main() -> Result<(), slint::PlatformError> {
    win::init_backend();

    let ui = AppWindow::new()?;

    let rows: Vec<ServerItem> = [
        (
            "vn-hanoi-1",
            "VN",
            "VN - Hà Nội 1",
            "Hà Nội · VLESS · Ổn định, vượt tường lửa",
            "VS",
            14,
            true,
            true,
        ),
        (
            "vn-hanoi-2",
            "VN",
            "VN - Hà Nội 2",
            "Hà Nội · Hysteria2 · Tốc độ cao",
            "HY",
            18,
            false,
            false,
        ),
        (
            "vn-hanoi-3",
            "VN",
            "VN - Hà Nội 3",
            "Hà Nội · WireGuard · Độ trễ thấp, VoIP",
            "WG",
            12,
            false,
            false,
        ),
        (
            "vn-hcm-1",
            "VN",
            "VN - HCM",
            "TP.HCM · WireGuard · Độ trễ thấp, VoIP",
            "WG",
            28,
            false,
            false,
        ),
        (
            "hk-wg-1",
            "HK",
            "HK - Hong Kong",
            "Hong Kong · WireGuard · Độ trễ thấp, VoIP",
            "WG",
            42,
            false,
            false,
        ),
    ]
    .iter()
    .map(
        |(id, code, name, sub, protocol, ping, recommended, selected)| ServerItem {
            id: (*id).into(),
            code: (*code).into(),
            name: (*name).into(),
            sub: (*sub).into(),
            protocol: (*protocol).into(),
            ping: *ping,
            recommended: *recommended,
            selected: *selected,
        },
    )
    .collect();

    ui.set_servers(ModelRc::from(Rc::new(VecModel::from(rows))));

    let mode = std::env::var("PREVIEW").unwrap_or_default();
    let connected = !mode.contains("idle") && !mode.contains("busy");
    let busy = mode.contains("busy");
    if mode.contains("light") {
        ui.global::<Palette>().set_light(true);
        ui.set_light_theme(true);
    }
    ui.set_connected(connected);
    ui.set_busy(busy);
    ui.set_status_kind(if busy {
        1
    } else if connected {
        2
    } else {
        0
    });
    ui.set_status_text(
        if busy {
            "Đang bắt tay mã hóa..."
        } else if connected {
            "Đã bảo vệ · 00:42:17"
        } else {
            "Chưa được bảo vệ"
        }
        .into(),
    );
    ui.set_uptime("00:42:17".into());
    ui.set_server_name("VN - Hà Nội 1".into());
    ui.set_server_code("VN".into());
    ui.set_server_sub("Hà Nội · VLESS · Ổn định, vượt tường lửa".into());
    ui.set_ping(14);
    ui.set_protocol("VS".into());
    ui.set_down_text("428.5".into());
    ui.set_up_text("164.2".into());
    ui.set_pulse(0.7);

    // 18-point sparkline in 300x56 viewbox
    let samples: [f32; 18] = [
        310.0, 360.0, 415.0, 380.0, 445.0, 490.0, 460.0, 515.0, 540.0, 480.0, 420.0, 465.0, 510.0,
        495.0, 530.0, 485.0, 440.0, 428.5,
    ];
    let peak = samples.iter().copied().fold(1.0_f32, f32::max) * 1.15;
    let mut line = String::new();
    for (i, value) in samples.iter().enumerate() {
        let x = 300.0 / (samples.len() - 1) as f32 * i as f32;
        let y = 56.0 - (value / peak) * (56.0 - 6.0) - 3.0;
        line.push_str(&if i == 0 {
            format!("M {x:.1} {y:.1}")
        } else {
            format!(" L {x:.1} {y:.1}")
        });
    }
    ui.set_spark_area(format!("{line} L 300.0 56.0 L 0 56.0 Z").into());
    ui.set_spark_line(line.into());

    ui.set_activated(true);
    ui.set_plan("292 PRO DESKTOP".into());
    ui.set_account_id("292-DSK-8841".into());
    ui.set_expiry("15:00:00 28/10/2034".into());
    ui.set_activated_at("09:19:05 04/12/2026".into());
    ui.set_public_ip("103.214.29.18".into());
    ui.set_session_traffic("412.4 MB".into());
    let ver = win::display_version(env!("CARGO_PKG_VERSION"));
    ui.set_app_version(ver.clone().into());
    ui.set_service_version(ver.into());

    let apps: Vec<AppItem> = [
        ("chrome.exe", "chrome.exe", "", false),
        ("ZaloCall.exe", "ZaloCall.exe", "", false),
        (
            "C:\\Program Files\\MicroSIP\\microsip.exe",
            "microsip.exe",
            "C:\\Program Files\\MicroSIP\\microsip.exe",
            true,
        ),
    ]
    .iter()
    .map(|(value, label, detail, path)| AppItem {
        value: (*value).into(),
        label: (*label).into(),
        detail: (*detail).into(),
        path: *path,
    })
    .collect();
    ui.set_apps(ModelRc::from(Rc::new(VecModel::from(apps))));
    ui.set_apps_summary("chrome.exe, ZaloCall.exe, microsip.exe".into());

    let running: Vec<RunningAppItem> = [
        ("chrome.exe", "Application", true),
        ("ZaloCall.exe", "Zalo", true),
        ("Discord.exe", "app-1.0.9168", false),
        ("Telegram.exe", "Telegram Desktop", false),
    ]
    .iter()
    .map(|(name, detail, selected)| RunningAppItem {
        name: (*name).into(),
        detail: (*detail).into(),
        selected: *selected,
    })
    .collect();
    ui.set_running_apps(ModelRc::from(Rc::new(VecModel::from(running))));
    ui.set_route_mode(1);
    ui.set_auto_reconnect(true);
    ui.set_tun_mode(true);
    ui.set_update_kind(0);
    ui.set_update_badge("Mới nhất".into());

    if let Ok(tab) = std::env::var("AUTOTAB") {
        if let Ok(tab) = tab.parse::<i32>() {
            ui.set_active_tab(tab);
        }
    }

    let tab_fade = Rc::new(fade::Fade::default());
    let toast = Rc::new(RefCell::new(fade::ToastState::default()));

    let anim_ui = ui.as_weak();
    let anim_fade = tab_fade.clone();
    let anim_toast = toast.clone();
    let anim = slint::Timer::default();
    let mut clock = fade::AnimClock::new();
    let dt_ms = ANIM_TICK.as_secs_f32() * 1000.0;
    anim.start(slint::TimerMode::Repeated, ANIM_TICK, move || {
        let Some(ui) = anim_ui.upgrade() else { return };
        let visible = win::is_visible(&ui);
        clock.tick(
            &ui,
            &anim_fade,
            &mut anim_toast.borrow_mut(),
            dt_ms,
            visible,
        );
    });

    {
        let weak = ui.as_weak();
        let tab_fade = tab_fade.clone();
        ui.on_set_tab(move |tab| {
            if let Some(ui) = weak.upgrade() {
                if tab != 3 {
                    ui.set_app_picker_open(false);
                }
                ui.set_active_tab(tab);
                fade::start(&ui, &tab_fade);
            }
        });

        let weak = ui.as_weak();
        let toast_c = toast.clone();
        ui.on_set_theme(move |light| {
            if let Some(ui) = weak.upgrade() {
                ui.set_light_theme(light);
                ui.global::<Palette>().set_light(light);
                toast_c.borrow_mut().show(
                    &ui,
                    if light {
                        "Đã chuyển sang chế độ Sáng (Minimalist)"
                    } else {
                        "Đã chuyển sang chế độ Tối (Obsidian Pulse)"
                    },
                    false,
                );
            }
        });

        let weak = ui.as_weak();
        let toast_c = toast.clone();
        ui.on_connect_toggle(move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_busy() {
                ui.set_busy(false);
                ui.set_connected(true);
                ui.set_status_kind(2);
                ui.set_status_text("Đã bảo vệ · 00:00:01".into());
                toast_c
                    .borrow_mut()
                    .show(&ui, "Đã kết nối tới VN - Hà Nội 1 · Ping 14 ms", false);
            } else if ui.get_connected() {
                ui.set_connected(false);
                ui.set_status_kind(0);
                ui.set_status_text("Chưa được bảo vệ".into());
                toast_c
                    .borrow_mut()
                    .show(&ui, "Đã ngắt kết nối 292VPN", true);
            } else {
                ui.set_busy(true);
                ui.set_status_kind(1);
                ui.set_status_text("Đang bắt tay mã hóa...".into());
            }
        });

        let weak = ui.as_weak();
        ui.on_window_drag_requested(move || {
            if let Some(ui) = weak.upgrade() {
                win::drag(&ui, |_| {});
            }
        });
        let weak = ui.as_weak();
        ui.on_window_minimize(move || {
            if let Some(ui) = weak.upgrade() {
                win::minimize(&ui);
            }
        });
        let weak = ui.as_weak();
        ui.on_window_close(move || {
            if let Some(ui) = weak.upgrade() {
                win::close(&ui);
            }
        });

        let weak = ui.as_weak();
        ui.on_app_picker_toggle(move |open| {
            if let Some(ui) = weak.upgrade() {
                ui.set_app_picker_open(open);
            }
        });
        let weak = ui.as_weak();
        ui.on_set_route_mode(move |mode| {
            if let Some(ui) = weak.upgrade() {
                ui.set_route_mode(mode);
                if mode == 0 {
                    ui.set_app_picker_open(false);
                }
            }
        });
        let weak = ui.as_weak();
        ui.on_app_add(move || {
            let Some(ui) = weak.upgrade() else { return };
            let raw = ui.get_app_input().trim().to_string();
            if raw.is_empty() {
                return;
            }
            let apps = ui.get_apps();
            let mut rows: Vec<AppItem> = (0..apps.row_count())
                .filter_map(|i| apps.row_data(i))
                .collect();
            let path = raw.contains('\\') || raw.contains('/');
            let label = if path {
                std::path::Path::new(&raw)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&raw)
                    .to_string()
            } else {
                raw.clone()
            };
            let detail = if path { raw.clone() } else { String::new() };
            rows.push(AppItem {
                value: raw.into(),
                label: label.into(),
                detail: detail.into(),
                path,
            });
            ui.set_apps(ModelRc::from(Rc::new(VecModel::from(rows))));
            ui.set_app_input("".into());
        });
        let weak = ui.as_weak();
        ui.on_app_remove(move |value| {
            let Some(ui) = weak.upgrade() else { return };
            let apps = ui.get_apps();
            let rows: Vec<AppItem> = (0..apps.row_count())
                .filter_map(|i| apps.row_data(i))
                .filter(|a| a.value != value)
                .collect();
            ui.set_apps(ModelRc::from(Rc::new(VecModel::from(rows))));
        });
    }

    ui.show()?;
    win::style_window(&ui);
    ui.run()
}
