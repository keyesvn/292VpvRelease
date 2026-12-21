//! WireGuard driver.
//!
//! Phase 1-3 keep the shipped approach: write the `.conf` and ask the WireGuard
//! Windows service to install a tunnel service
//! (`WireGuardTunnel$292vpn-client-<node>`). Phase 4 replaces this with
//! `wireguard-nt` so the tunnel lives inside our own process and the MSI
//! dependency disappears.
//!
//! The v1 wording "đã từ chối khởi động WireGuard không có kill switch" is kept:
//! starting WireGuard without the WFP kill switch silently leaks traffic, so it
//! must fail loudly instead.

use std::path::{Path, PathBuf};
use std::time::Duration;

use vpn_proto::ErrorCode;

pub const TUNNEL_PREFIX: &str = "292vpn-client";
pub const WG_EXE: &str = r"C:\Program Files\WireGuard\wireguard.exe";
pub const WG_CLI: &str = r"C:\Program Files\WireGuard\wg.exe";

/// Validate a node id before it is used in a service name.
pub fn is_valid_node_id(node_id: &str) -> bool {
    !node_id.is_empty()
        && node_id.len() <= 18
        && node_id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !node_id.starts_with('-')
        && !node_id.ends_with('-')
}

pub fn tunnel_name(node_id: &str) -> String {
    if is_valid_node_id(node_id) {
        format!("{TUNNEL_PREFIX}-{node_id}")
    } else {
        TUNNEL_PREFIX.to_string()
    }
}

pub fn config_path(dir: &Path, node_id: &str) -> PathBuf {
    dir.join(format!("{}.conf", tunnel_name(node_id)))
}

/// Reject configs that could run commands on the machine.
///
/// The provisioner only emits `[Interface]`/`[Peer]` keys; `PreUp`/`PostUp` are
/// script hooks executed as SYSTEM by the WireGuard service.
pub fn validate_config(conf: &str) -> Result<(), ErrorCode> {
    if conf.len() > 64 * 1024 {
        return Err(ErrorCode::BadRequest("cấu hình WireGuard quá lớn".into()));
    }
    let lower = conf.to_ascii_lowercase();
    for banned in ["preup", "postup", "predown", "postdown"] {
        if lower.contains(banned) {
            return Err(ErrorCode::BadRequest(format!(
                "cấu hình chứa chỉ thị bị cấm: {banned}"
            )));
        }
    }
    for required in ["privatekey", "publickey", "allowedips", "endpoint"] {
        if !lower.contains(required) {
            return Err(ErrorCode::BadRequest(format!("cấu hình thiếu {required}")));
        }
    }
    if !lower.contains("[interface]") || !lower.contains("[peer]") {
        return Err(ErrorCode::BadRequest(
            "cấu hình thiếu [Interface] hoặc [Peer]".into(),
        ));
    }

    // WireGuard keys are 32 raw bytes in padded standard base64 - always 44
    // characters ending in `=`. Checking the shape here turns a damaged config
    // into an error the user can act on instead of a tunnel that starts and
    // carries nothing.
    //
    // This is a guard, not a diagnosis: `peer(<32 bytes rendered as a string>)`
    // in a sing-box log is normal - that is how wireguard-go prints the public
    // key - and `handshakeZeroed` means a duplicate handshake response arrived
    // after the session was already established and zeroed, which the stack
    // discards. Neither proves corruption. What this rejects is the case that
    // cannot work at all: a key that is not decodable, which sing-box otherwise
    // accepts and then fails on at every handshake.
    for key in ["privatekey", "publickey", "presharedkey"] {
        if let Some(value) = config_value(conf, key) {
            if !is_wireguard_key(value) {
                return Err(ErrorCode::BadRequest(format!(
                    "khóa {key} không hợp lệ (phải là 44 ký tự base64); \
                     hãy tải lại cấu hình từ máy chủ"
                )));
            }
        }
    }

    Ok(())
}

/// The value of `key = value` anywhere in the config, matched case-insensitively.
///
/// WireGuard's own parser trims around `=`, so a config that reaches it as
/// `PublicKey =abc=` is valid and must not be rejected here for the spaces.
fn config_value<'a>(conf: &'a str, key: &str) -> Option<&'a str> {
    conf.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        if name.trim().eq_ignore_ascii_case(key) {
            Some(value.trim())
        } else {
            None
        }
    })
}

/// 32 bytes as padded standard base64, decoded to be sure.
///
/// Length alone is not enough: a `+` turned into a space still produces 44
/// characters, and that is exactly the corruption this is meant to catch.
fn is_wireguard_key(value: &str) -> bool {
    use base64::Engine as _;
    value.len() == 44
        && value.ends_with('=')
        && base64::engine::general_purpose::STANDARD
            .decode(value)
            .map(|raw| raw.len() == 32)
            .unwrap_or(false)
}

/// Parse `wg show <tunnel> latest-handshakes` output: `pubkey<TAB>epoch`.
pub fn newest_handshake_age(output: &str, now_epoch: u64) -> Option<u64> {
    output
        .lines()
        .filter_map(|line| line.split_whitespace().next_back())
        .filter_map(|ts| ts.parse::<u64>().ok())
        .filter(|ts| *ts > 0)
        .map(|ts| now_epoch.saturating_sub(ts))
        .min()
}

/// Parse `wg show <tunnel> transfer`: `pubkey<TAB>rx<TAB>tx`.
pub fn total_transfer(output: &str) -> (u64, u64) {
    let mut rx = 0;
    let mut tx = 0;
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            rx += parts[parts.len() - 2].parse::<u64>().unwrap_or(0);
            tx += parts[parts.len() - 1].parse::<u64>().unwrap_or(0);
        }
    }
    (rx, tx)
}

/// Command line to install the tunnel service.
pub fn install_args(conf: &Path) -> Vec<String> {
    vec![
        "/installtunnelservice".to_string(),
        conf.display().to_string(),
    ]
}

pub fn uninstall_args(node_id: &str) -> Vec<String> {
    vec!["/uninstalltunnelservice".to_string(), tunnel_name(node_id)]
}

pub const START_TIMEOUT: Duration = Duration::from_secs(15);
pub const ADAPTER_TIMEOUT: Duration = Duration::from_secs(5);
pub const HANDSHAKE_STALE_SECS: u64 = 180;

/// Deadline for one `wg.exe` invocation.
///
/// The command normally answers in milliseconds; this only exists so a wedged
/// process cannot hold the caller's task forever. See [`handshake_age`].
pub const WG_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Age of the newest handshake in seconds, read through `wg.exe`.
///
/// Returns `None` when the tunnel is not installed yet, `wg.exe` is missing, or
/// no handshake has happened: all three look identical to a caller that only
/// wants "is this tunnel alive right now".
///
/// Bounded by [`WG_PROBE_TIMEOUT`] on purpose. `Command::output()` has no deadline
/// of its own, and this runs on the daemon's actor: a `wg.exe` stuck on a hung
/// WireGuard service (or blocked on a console/AV hook) would otherwise park the
/// whole manager — pipe requests, ticks, engine reaping — behind it with no
/// recovery. A probe that cannot answer in time is indistinguishable from one that
/// says "unknown", so timing out to `None` is both safe and correct.
pub async fn handshake_age(tunnel: &str) -> Option<u64> {
    let child = tokio::process::Command::new(WG_CLI)
        .args(["show", tunnel, "latest-handshakes"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = match tokio::time::timeout(WG_PROBE_TIMEOUT, child).await {
        Ok(Ok(out)) => out,
        Ok(Err(_)) | Err(_) => return None,
    };
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    newest_handshake_age(&text, now_epoch())
}

/// Cumulative `(rx, tx)` bytes for a tunnel, read through `wg.exe`.
///
/// The WireGuard engine has no Clash API, so this is the only way its dashboard
/// traffic figures can move at all. `(0, 0)` when the tunnel is not installed.
///
/// Bounded by [`WG_PROBE_TIMEOUT`] for the same reason as [`handshake_age`]: this
/// is called on the daemon's actor, and an unbounded child process would freeze
/// every other job behind it.
pub async fn transfer(tunnel: &str) -> (u64, u64) {
    let child = tokio::process::Command::new(WG_CLI)
        .args(["show", tunnel, "transfer"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(WG_PROBE_TIMEOUT, child).await {
        Ok(Ok(out)) if out.status.success() => {
            total_transfer(&String::from_utf8_lossy(&out.stdout))
        }
        _ => (0, 0),
    }
}

/// Seconds since the Unix epoch.
fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_id_validation() {
        assert!(is_valid_node_id("vn-hanoi-3"));
        assert!(is_valid_node_id("sg-wg-1"));
        assert!(!is_valid_node_id(""));
        assert!(!is_valid_node_id("-bad"));
        assert!(!is_valid_node_id("bad-"));
        assert!(!is_valid_node_id("UPPER"));
        assert!(!is_valid_node_id("a".repeat(19).as_str()));
        assert!(!is_valid_node_id("Bad/../x"));
    }

    #[test]
    fn tunnel_name_falls_back_for_bad_id() {
        assert_eq!(tunnel_name("vn-hanoi-3"), "292vpn-client-vn-hanoi-3");
        assert_eq!(tunnel_name("BAD ID"), "292vpn-client");
    }

    /// A real 32-byte key in padded standard base64, the shape the provisioner
    /// emits. `abc=` in an earlier version of this test was not a key at all, and
    /// the point of `validate_config` is to refuse exactly that.
    fn key(seed: u8) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([seed; 32])
    }

    #[test]
    fn rejects_script_directives() {
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nPostUp = calc.exe\nAddress = 1.2.3.4/32\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n",
            key(1),
            key(2)
        );
        assert!(validate_config(&conf).is_err());
    }

    #[test]
    fn accepts_provisioner_output() {
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.203.71.5/32\nMTU = 1280\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 103.190.37.169:51820\nPersistentKeepalive = 25\n",
            key(1),
            key(2)
        );
        assert!(validate_config(&conf).is_ok());
    }

    #[test]
    fn an_undecodable_key_is_refused() {
        // A base64 `+` that arrived as a space still produces 44 characters, so
        // only a decode catches it. This is the shape that cannot work at all:
        // sing-box accepts the config, then fails the key exchange every time.
        let mut bad = key(2);
        bad.replace_range(10..11, " ");

        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.203.71.5/32\n[Peer]\nPublicKey = {bad}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n",
            key(1)
        );
        let err = validate_config(&conf).expect_err("khoá hỏng phải bị từ chối");
        let text = err.to_string();
        assert!(text.contains("publickey"), "phải nêu tên khoá: {text}");

        // Truncated keys are the other half: a config cut short in transit.
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.203.71.5/32\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n",
            key(1),
            &key(2)[..40]
        );
        assert!(validate_config(&conf).is_err(), "khoá cụt phải bị từ chối");
    }

    #[test]
    fn key_lookup_is_case_insensitive_and_trims() {
        // WireGuard's parser is case-insensitive and tolerates spaces around `=`,
        // so a config that reaches it that way is valid and must not be rejected
        // by the shape check.
        assert_eq!(config_value("privatekey =  abc ", "PrivateKey"), Some("abc"));
        assert_eq!(config_value("[Interface]", "PrivateKey"), None);
        assert!(!is_wireguard_key("abc="));
        assert!(!is_wireguard_key(""));
    }

    #[test]
    fn parses_handshakes() {
        let out = "pubkey1\t1700000000\npubkey2\t1700000900\n";
        assert_eq!(newest_handshake_age(out, 1_700_001_000), Some(100));
    }

    #[test]
    fn handshake_zero_is_ignored() {
        let out = "pubkey1\t0\n";
        assert_eq!(newest_handshake_age(out, 1_700_001_000), None);
    }

    #[test]
    fn the_probe_deadline_is_short_enough_to_not_stall_the_caller() {
        // `handshake_age`/`transfer` run on the daemon's actor, so this deadline
        // bounds how long a wedged `wg.exe` can freeze every other job. It also
        // has to be far shorter than the staleness threshold the probe feeds, or
        // a timed-out probe would look like staleness on a healthy tunnel.
        assert!(WG_PROBE_TIMEOUT >= Duration::from_millis(500));
        assert!(WG_PROBE_TIMEOUT < Duration::from_secs(HANDSHAKE_STALE_SECS));
    }

    #[test]
    fn parses_transfer() {
        let out = "pubkey\t100\t200\n";
        assert_eq!(total_transfer(out), (100, 200));
    }
}
