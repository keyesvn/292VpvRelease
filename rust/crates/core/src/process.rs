//! Split-tunnel process matching helpers.
//!
//! The v1 client resolved app names to full paths at connect time
//! (`FindRunningProcessPaths`) and then emitted four kinds of rule. The
//! resolution happens in the OS layer; this module only expands families and
//! produces the rule fragments.

use serde::{Deserialize, Serialize};

/// Snapshot of a running process, supplied by the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProcess {
    /// `zalo.exe`
    pub name: String,
    /// `C:\Program Files\Zalo\Zalo.exe`
    pub path: String,
}

/// Known multi-binary app families that must be tunnelled together.
pub const ZALO_FAMILY: &[&str] = &["ZaX.exe", "ZManager.exe", "Zalo.exe"];

pub const ZALO_CALL_FAMILY: &[&str] = &["ZaloCall.exe", "ZaloCap.exe", "ZaviMeet.exe"];

pub const WHATSAPP_FAMILY: &[&str] = &["WhatsApp.exe", "WhatsApp.Root.exe"];

pub const WHATSAPP_DOMAIN_SUFFIX: &[&str] = &["whatsapp.net", "whatsapp.com", "wa.me"];

/// Viber installs per-user (`%LOCALAPPDATA%\Viber`) and its call media runs on
/// ports it picks at runtime (`4244`, `5242` in the field log), not 5060. It is
/// absent from `VOIP_FAMILY` - that list is softphones, which Viber is not - so
/// without an entry here the only way to route it is to hand-pick the exe.
pub const VIBER_FAMILY: &[&str] = &["Viber.exe", "ViberPC.exe"];

/// Domains Viber dials for signalling and its web client. The field log shows
/// `core.viber.com`, `secure.viber.com`, `aloha46.viber.com` and `viberlab.com`
/// (the SOA), so the suffix list is exactly those two registrable domains - not
/// guesswork about `viber.co`.
pub const VIBER_DOMAIN_SUFFIX: &[&str] = &["viber.com", "viberlab.com"];

/// Apps whose voice/video media rides UDP - and, in current builds, QUIC on
/// UDP/443. The all-mode `protocol: quic -> reject` rule exists so browsers fall
/// back to TCP, but applying it to these makes real-time audio run over TCP:
/// retransmits and head-of-line blocking turn a call into gaps and drop-outs.
/// They are matched first and sent to the tunnel with their datagrams intact.
pub const VOICE_MEDIA_FAMILY: &[&str] = &[
    "Viber.exe",
    "ViberPC.exe",
    "WhatsApp.exe",
    "WhatsApp.Root.exe",
    "Zalo.exe",
    "ZaX.exe",
    "ZaloCall.exe",
    "ZaloCap.exe",
    "ZaviMeet.exe",
    "Telegram.exe",
];

/// Same five names, same order, as v1 `UltraViewerProcessFamily`. The order is
/// observable: it is the order rules and DNS matchers are emitted in, so
/// re-sorting it would change every generated config.
pub const ULTRAVIEWER_FAMILY: &[&str] = &[
    "UltraViewer_Desktop.exe",
    "UltraViewer_Service.exe",
    "UltraViewer.exe",
    "uv_x64.exe",
    "uv_x86.exe",
];

pub const VOIP_FAMILY: &[&str] = &[
    "MicroSIP.exe",
    "microsip.exe",
    "Zoiper.exe",
    "zoiper.exe",
    "linphone.exe",
    "3CXPhone.exe",
    "3CXWin8Phone.exe",
    "Bria.exe",
    "PhonerLite.exe",
    "Jitsi.exe",
];

/// Third-party VPN clients that must never be tunnelled (they would loop).
pub const OTHER_VPN_FAMILY: &[&str] = &[
    "ProtonVPN.Client.exe",
    "ProtonVPNService.exe",
    "ProtonVPN.WireGuardService.exe",
    "nordvpn-service.exe",
    "NordVPN.exe",
    "nordvpnwg.exe",
    "wireguard.exe",
    "openvpn.exe",
    "openvpn-gui.exe",
    "tunnel.exe",
];

pub const VOICE_PROBE_PROCESS: &str = "292VPN-VoiceProbe.exe";

pub const SIP_PORTS: &[u16] = &[5060, 5061];

/// Directories never expanded into "all exes in this folder" rules.
pub const NEVER_EXPAND_DIRS: &[&str] = &[
    "windows",
    "system32",
    "syswow64",
    "program files",
    "program files (x86)",
];

/// Regex-escape a Windows path fragment for sing-box `process_path_regex`.
///
/// Mirrors .NET `Regex.Escape`, which v1 used: the special set is
/// `\ * + ? | { [ ( ) ^ $ . #` plus whitespace. `]` and `}` are deliberately
/// *not* escaped — .NET leaves them alone, and an escaped one would differ from
/// the generated configs we are diffing against.
pub fn escape_regex(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for c in input.chars() {
        if c.is_whitespace()
            || matches!(
                c,
                '\\' | '*' | '+' | '?' | '|' | '{' | '[' | '(' | ')' | '^' | '$' | '.' | '#'
            )
        {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `(?i)^C:\\path\\app.exe$`
pub fn exact_path_regex(path: &str) -> String {
    format!("(?i)^{}$", escape_regex(path))
}

/// `(?i)^C:\\dir[\\/].+\.exe$`
pub fn directory_regex(dir: &str) -> String {
    format!("(?i)^{}[\\\\/].+\\.exe$", escape_regex(dir))
}

/// `(?i)[\\/]name$`
pub fn name_suffix_regex(name: &str) -> String {
    format!("(?i)[\\\\/]{}$", escape_regex(name))
}

/// Parent directory of a Windows path, without trailing separator.
pub fn parent_dir(path: &str) -> Option<&str> {
    let idx = path.rfind(['\\', '/'])?;
    (idx > 0).then(|| &path[..idx])
}

/// Final path component, i.e. the executable name.
pub fn file_name(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches(['\\', '/']);
    let name = trimmed.rsplit(['\\', '/']).next()?;
    (!name.is_empty()).then_some(name)
}

/// True if the directory is one we must not expand mass EXE rules into.
pub fn is_never_expand_dir(dir: &str) -> bool {
    let last = dir
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(dir)
        .to_ascii_lowercase();
    NEVER_EXPAND_DIRS.contains(&last.as_str())
}

/// Whether an app entry matches one of the family names (case-insensitive,
/// substring for the Zalo/UltraViewer/WhatsApp special cases).
pub fn entry_mentions(raw: &str, needle: &str) -> bool {
    raw.to_ascii_lowercase().contains(needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_backslashes_and_dots() {
        assert_eq!(exact_path_regex(r"C:\A\b.exe"), r"(?i)^C:\\A\\b\.exe$");
    }

    #[test]
    fn directory_regex_allows_both_separators() {
        assert_eq!(directory_regex(r"C:\Zalo"), r"(?i)^C:\\Zalo[\\/].+\.exe$");
    }

    #[test]
    fn parent_dir_handles_both_separators() {
        assert_eq!(parent_dir(r"C:\a\b.exe"), Some(r"C:\a"));
        assert_eq!(parent_dir("C:/a/b.exe"), Some("C:/a"));
        assert_eq!(parent_dir("b.exe"), None);
    }

    #[test]
    fn system_dirs_are_never_expanded() {
        assert!(is_never_expand_dir(r"C:\Windows\System32"));
        assert!(is_never_expand_dir(r"C:\Program Files"));
        assert!(!is_never_expand_dir(r"C:\Zalo"));
    }
}
