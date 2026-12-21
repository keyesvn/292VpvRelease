//! Animation pump shared between `292vpn-ui` and `292vpn-ui-preview`.
//!
//! Drives the CSS-equivalent keyframes from `292vpn (2).html`:
//! - Quantum Cipher Handshake (60fps while `busy`):
//!   - 2 outward squircle sonar rings (`1.4s`, phase-shifted `0.7s`, cubic-bezier(0.22,1,0.36,1))
//!   - 4 target-lock corner brackets (`0.85s` ease-in-out)
//!   - 5 cipher equalizer bars (`0.72s`, staggered by `0.13s`)
//!   - horizontal laser scanline (`0.95s` alternate)
//! - Connected breathing glow (30fps while `connected`):
//!   - `2.8s` ease-in-out cycle (`breatheDark` / `breatheLight`)
//! - Status pill dot (`animate-pulse` / `animate-ping`)
//! - Toast entrance / exit (`220ms` ease-out, auto-hide after `2.6s`)
//! - Tab transition (`220ms` ease-out)

use std::time::Instant;

use crate::AppWindow;

/// Length of the tab transition (`220 ms`).
pub const FADE_MS: f32 = 220.0;

/// Length of toast entrance and exit transitions.
const TOAST_IN_MS: f32 = 220.0;
const TOAST_HOLD_MS: f32 = 2600.0;
const TOAST_OUT_MS: f32 = 250.0;

/// Smooth ease-in-out sine wave in `0..1` for normalized phase `p` (`0..1`).
/// Matches CSS `ease-in-out` 0% -> 50% -> 100% oscillation (`0 -> 1 -> 0`).
#[inline]
fn sine_wave(p: f32) -> f32 {
    let p = p.rem_euclid(1.0);
    0.5 - 0.5 * (p * std::f32::consts::TAU).cos()
}

/// CSS `cubic-bezier(0.22, 1, 0.36, 1)` ease-out for squircle sonar rings.
#[inline]
fn sonar_ease(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

/// CSS `ease-out`, i.e. `cubic-bezier(0, 0, 0.58, 1)`.
fn ease_out(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    let mut lo = 0.0f32;
    let mut hi = 1.0f32;
    for _ in 0..12 {
        let mid = (lo + hi) * 0.5;
        if bezier_x(mid) < t {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    bezier_y((lo + hi) * 0.5)
}

fn bezier_x(u: f32) -> f32 {
    3.0 * (1.0 - u) * u * u * 0.58 + u * u * u
}

fn bezier_y(u: f32) -> f32 {
    3.0 * (1.0 - u) * u * u + u * u * u
}

/// `None` while idle, `Some(elapsed_ms)` while the tab ramp runs.
pub type Fade = std::cell::Cell<Option<f32>>;

/// Begin a tab transition: the incoming screen starts the ramp at zero.
pub fn start(ui: &AppWindow, fade: &Fade) {
    fade.set(Some(0.0));
    ui.set_tab_fade(0.0);
}

/// Advance the tab ramp by `dt_ms`.
pub fn advance(ui: &AppWindow, fade: &Fade, dt_ms: f32) -> bool {
    let Some(elapsed) = fade.get() else {
        return false;
    };
    let next = elapsed + dt_ms;
    if next >= FADE_MS {
        fade.set(None);
        ui.set_tab_fade(1.0);
        return false;
    }
    ui.set_tab_fade(ease_out(next / FADE_MS));
    fade.set(Some(next));
    true
}

/// Floating toast state (`toastIn` + auto-dismiss).
#[derive(Default)]
pub struct ToastState {
    elapsed_ms: Option<f32>,
}

impl ToastState {
    /// Show a floating toast (`warn = true` renders the amber accent).
    pub fn show(&mut self, ui: &AppWindow, message: &str, warn: bool) {
        ui.set_toast_text(message.into());
        ui.set_toast_warn(warn);
        ui.set_toast_visible(true);
        ui.set_toast_progress(0.0);
        self.elapsed_ms = Some(0.0);
    }

    /// Advance the toast lifecycle; returns `true` while animated.
    pub fn tick(&mut self, ui: &AppWindow, dt_ms: f32) -> bool {
        let Some(elapsed) = self.elapsed_ms else {
            return false;
        };
        let next = elapsed + dt_ms;
        if next < TOAST_IN_MS {
            ui.set_toast_progress(ease_out(next / TOAST_IN_MS));
            self.elapsed_ms = Some(next);
            true
        } else if next < TOAST_IN_MS + TOAST_HOLD_MS {
            if (ui.get_toast_progress() - 1.0).abs() > 0.001 {
                ui.set_toast_progress(1.0);
            }
            self.elapsed_ms = Some(next);
            false
        } else if next < TOAST_IN_MS + TOAST_HOLD_MS + TOAST_OUT_MS {
            let out_t = (next - TOAST_IN_MS - TOAST_HOLD_MS) / TOAST_OUT_MS;
            ui.set_toast_progress((1.0 - ease_out(out_t)).max(0.0));
            self.elapsed_ms = Some(next);
            true
        } else {
            ui.set_toast_visible(false);
            ui.set_toast_progress(0.0);
            self.elapsed_ms = None;
            false
        }
    }
}

/// Drives all 60fps / 30fps CSS keyframe equivalents cleanly.
pub struct AnimClock {
    origin: Instant,
    breathe_skip: bool,
    was_busy: bool,
    was_connected: bool,
}

impl AnimClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            breathe_skip: false,
            was_busy: false,
            was_connected: false,
        }
    }

    /// Run one 16 ms tick. Skips work completely when the window is hidden or
    /// idle so background CPU usage stays ~0%.
    pub fn tick(
        &mut self,
        ui: &AppWindow,
        fade: &Fade,
        toast: &mut ToastState,
        dt_ms: f32,
        visible: bool,
    ) {
        // Toast timer still advances while hidden so stale toasts expire cleanly.
        let _toast_anim = toast.tick(ui, dt_ms);

        if !visible {
            return;
        }

        let _fade_anim = advance(ui, fade, dt_ms);

        let busy = ui.get_busy();
        let connected = ui.get_connected();
        let t = self.origin.elapsed().as_secs_f32();

        if busy {
            // 60fps Quantum Cipher Handshake:
            // 1. 5 cipher equalizer bars: 0.72s period, 0.13s stagger, scaleY 0.28..1.0
            let bar = |delay: f32| -> f32 { 0.28 + 0.72 * sine_wave((t - delay) / 0.72) };
            ui.set_bar1(bar(0.00));
            ui.set_bar2(bar(0.13));
            ui.set_bar3(bar(0.26));
            ui.set_bar4(bar(0.39));
            ui.set_bar5(bar(0.52));

            // 2. Horizontal laser scanline: 0.95s alternate (full up+down = 1.90s), 8%..90%
            let laser = sine_wave(t / 1.90);
            ui.set_laser_pos(laser);

            // 3. Squircle sonar pulse: 2 layers, 1.4s period, 0.7s phase offset
            let s1 = sonar_ease((t / 1.4).fract());
            let s2 = sonar_ease(((t + 0.7) / 1.4).fract());
            ui.set_sonar1(s1);
            ui.set_sonar2(s2);

            // 4. Target-lock corner brackets: 0.85s ease-in-out
            ui.set_bracket_phase(sine_wave(t / 0.85));

            // Status pill dot ping: 1.0s
            ui.set_dot_pulse((t / 1.0).fract());

            if self.was_connected || ui.get_pulse() != 0.0 {
                ui.set_pulse(0.0);
            }
            self.was_busy = true;
            self.was_connected = false;
            return;
        }

        if self.was_busy {
            // Reset handshake properties once so idle state stays crisp.
            ui.set_sonar1(0.0);
            ui.set_sonar2(0.0);
            ui.set_bracket_phase(0.0);
            ui.set_laser_pos(0.0);
            self.was_busy = false;
        }

        if connected {
            // 30fps breathing glow (skip every other 16ms tick) to save CPU/GPU.
            self.breathe_skip = !self.breathe_skip;
            if self.breathe_skip && self.was_connected {
                return;
            }
            // 2.8s ease-in-out cycle matching `breatheDark` / `breatheLight`.
            let breathe = sine_wave(t / 2.8);
            ui.set_pulse(breathe);
            // Status dot `animate-pulse` (2.0s)
            ui.set_dot_pulse(sine_wave(t / 2.0));
            self.was_connected = true;
        } else if self.was_connected {
            ui.set_pulse(0.0);
            ui.set_dot_pulse(0.0);
            self.was_connected = false;
        }
    }
}

impl Default for AnimClock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ease_out_endpoints_and_monotonic() {
        assert!(ease_out(0.0).abs() < 1e-4);
        assert!((ease_out(1.0) - 1.0).abs() < 1e-3);
        let mut prev = -1.0;
        for i in 0..=20 {
            let v = ease_out(i as f32 / 20.0);
            assert!(v >= prev, "ease_out not monotonic at {i}");
            assert!((0.0..=1.001).contains(&v), "out of range: {v}");
            prev = v;
        }
    }

    #[test]
    fn sine_wave_bounds_and_peak() {
        assert!(sine_wave(0.0).abs() < 1e-5);
        assert!((sine_wave(0.5) - 1.0).abs() < 1e-5);
        assert!(sine_wave(1.0).abs() < 1e-5);
        assert!((sine_wave(-0.5) - 1.0).abs() < 1e-5);
    }

    #[test]
    fn sonar_ease_monotone() {
        assert_eq!(sonar_ease(0.0), 0.0);
        assert_eq!(sonar_ease(1.0), 1.0);
        assert!(sonar_ease(0.5) > 0.8);
    }
}
