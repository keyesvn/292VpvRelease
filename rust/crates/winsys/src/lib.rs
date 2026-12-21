//! Windows-specific plumbing. Every module in here is behind `cfg(windows)`
//! except [`paths`], so the rest of the workspace keeps compiling on a machine
//! that only runs `cargo test -p vpn-core`.
//!
//! This is the only crate in the workspace allowed to write `unsafe`.

pub mod paths;

#[cfg(windows)]
pub mod acl;
#[cfg(windows)]
pub mod autostart;
#[cfg(windows)]
pub mod dpapi;
#[cfg(windows)]
pub mod netinfo;
#[cfg(windows)]
pub mod overlapped;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod pipe_client;
#[cfg(windows)]
pub mod power;
#[cfg(windows)]
pub mod proxy;
#[cfg(windows)]
pub mod purge;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod session;
#[cfg(windows)]
pub mod signature;
#[cfg(windows)]
pub mod wintun;

/// Encoding used when a config value is protected. Kept identical to v1 so a
/// migrated `config.json` is still readable.
pub const DPAPI_PREFIX: &str = "dpapi:";
