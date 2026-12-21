//! VPN engine drivers.
//!
//! Two implementations behind one trait:
//! * [`singbox::SingBoxConfig`] spawns `sing-box.exe` with a generated config.
//! * [`wireguard`] delegates to the Windows service (phase 1-3) and later to
//!   `wireguard-nt`.
//!
//! The `ConnectionManager` in `vpn-svc` is the only owner; nothing else may
//! start or kill an engine.

pub mod clash;
pub mod health;
pub mod singbox;
pub mod wireguard;

use std::path::PathBuf;

use vpn_proto::ErrorCode;

/// Events an engine produces. The manager translates these into snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    /// Process is up and the adapter/tunnel exists.
    Ready,
    /// Process exited on its own.
    Exited {
        code: Option<i32>,
        stderr_tail: String,
    },
    /// Startup failed before reaching `Ready`.
    Failed { reason: String },
}

/// A running engine instance.
#[derive(Debug)]
pub struct EngineHandle {
    pub child: tokio::process::Child,
    pub runtime_config: PathBuf,
    pub generation: u64,
}

/// Try to stop the engine and always clean up its runtime config.
pub async fn shutdown(mut handle: EngineHandle, timeout: std::time::Duration) {
    let _ = handle.child.start_kill();
    let _ = tokio::time::timeout(timeout, handle.child.wait()).await;
    let _ = std::fs::remove_file(&handle.runtime_config);
}

/// Read the last `n` lines of a file, for crash diagnostics.
pub fn tail_lines(path: &std::path::Path, n: usize) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.lines().rev().take(n).collect();
    lines.reverse();
    lines.join("\n")
}

/// Exit-code to error message, matching v1 wording so UI text stays familiar.
pub fn describe_exit(code: Option<i32>) -> String {
    match code {
        Some(c) => format!("sing-box đã dừng (mã {c})."),
        None => "sing-box đã dừng.".to_string(),
    }
}

pub fn unavailable(reason: impl Into<String>) -> ErrorCode {
    ErrorCode::EngineStartFailed(reason.into())
}
