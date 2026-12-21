//! Device identity.
//!
//! The server identifies a machine by `sha256(installation_id)` where
//! `installation_id` is a 32-char GUID string (`Guid.NewGuid().ToString("N")`).
//! Changing it makes the server see a new device and park it as `pending`, so
//! this value is derived once and then never regenerated — not even when the
//! user logs out.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DeviceIdentity {
    /// 32 hex chars, v1-compatible shape. Empty means "not yet created".
    pub installation_id: String,
    /// Cached hash so we never recompute it differently.
    pub device_uid: String,
    /// Human-readable name sent to the server (`DESKTOP-ABC123`).
    pub device_name: String,
}

impl DeviceIdentity {
    /// Fill in anything missing. `seed` is only used to create a new id.
    pub fn ensure(&mut self, seed: u64, device_name: impl Into<String>) -> bool {
        let mut changed = false;
        if self.device_name.is_empty() {
            let name = device_name.into();
            if !name.is_empty() {
                self.device_name = name;
                changed = true;
            }
        }
        if self.installation_id.is_empty() {
            self.installation_id = generate_installation_id(seed);
            changed = true;
        }
        let expected = hash_installation_id(&self.installation_id);
        if self.device_uid != expected {
            self.device_uid = expected;
            changed = true;
        }
        changed
    }

    /// `true` when the identity is complete enough to talk to the server.
    pub fn is_complete(&self) -> bool {
        self.installation_id.len() == 32
            && self.installation_id.chars().all(|c| c.is_ascii_hexdigit())
            && self.device_uid.len() == 64
    }
}

/// The exact hash the server expects: lowercase hex SHA-256 of the raw GUID
/// string, no dashes.
pub fn hash_installation_id(installation_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(installation_id.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Deterministic 32-hex-char id, in the shape of `Guid.ToString("N")`.
///
/// `seed` comes from the OS RNG on first use; tests pass a fixed value.
pub fn generate_installation_id(seed: u64) -> String {
    let mut x = seed | 1;
    let mut out = String::with_capacity(32);
    for _ in 0..2 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push_str(&format!("{x:016x}"));
    }
    out
}

/// `COMPUTERNAME`, uppercased, as Windows reports it.
pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "windows-pc".to_string())
        .to_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_matches_sha256_of_raw_id() {
        // Fixed vector so a refactor cannot silently change the contract.
        let id = "e3b0c44298fc1c149afbf4c8996fb924";
        let expected = {
            let mut h = Sha256::new();
            h.update(id.as_bytes());
            hex::encode(h.finalize())
        };
        assert_eq!(hash_installation_id(id), expected);
        assert_eq!(hash_installation_id(id).len(), 64);
    }

    #[test]
    fn generated_id_has_guid_shape() {
        let id = generate_installation_id(42);
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn generated_id_is_deterministic_for_a_seed() {
        assert_eq!(generate_installation_id(7), generate_installation_id(7));
        assert_ne!(generate_installation_id(7), generate_installation_id(8));
    }

    #[test]
    fn ensure_fills_everything_once() {
        let mut dev = DeviceIdentity::default();
        assert!(dev.ensure(1, "PC-A"));
        assert!(dev.is_complete());
        assert_eq!(dev.device_name, "PC-A");

        // Second call must not churn the identity.
        assert!(!dev.ensure(999, "PC-B"));
        assert_eq!(dev.device_name, "PC-A");
    }

    #[test]
    fn incomplete_identity_is_detected() {
        let dev = DeviceIdentity {
            installation_id: "short".into(),
            device_uid: hash_installation_id("short"),
            ..DeviceIdentity::default()
        };
        assert!(!dev.is_complete());
    }

    #[test]
    fn existing_uid_is_repaired_not_trusted() {
        let mut dev = DeviceIdentity {
            installation_id: generate_installation_id(3),
            device_uid: "deadbeef".into(),
            ..DeviceIdentity::default()
        };
        assert!(dev.ensure(3, "x"));
        assert_eq!(dev.device_uid, hash_installation_id(&dev.installation_id));
    }
}
