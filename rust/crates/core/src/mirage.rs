//! `mirage://` links: the address of a MIRAGE-X node, and nothing else.
//!
//! This is the one profile kind that does *not* become a sing-box outbound. sing-box
//! reaches the internet through a SOCKS5 listener that a tunnel inside this process
//! owns, so all a config needs from the link is *where the tunnel dials* and *what
//! certificate it may trust*. Parsing stays here (pure, testable on any host) while
//! the dialing lives in the daemon.
//!
//! # Shape
//!
//! ```text
//! mirage://vn-hanoi-3.example.com:443?tcp=8443&mode=auto&cert=<base64-der>&name=VN%20Hanoi%203
//! ```
//!
//! * host and port are required. The port is the UDP/QUIC one; `tcp=` overrides the
//!   TCP fallback port when the server publishes a different one.
//! * `mode` is `auto` (QUIC first, TLS/TCP on failure), `quic`, or `tcp`. `auto` is
//!   the default because a network that drops UDP is common enough that choosing
//!   manually per node is a support ticket generator.
//! * `cert` is the base64 of the server's leaf certificate in DER. Without it the
//!   client has no way to know it reached the right machine, so it is required for
//!   any tunnel that carries a paying user's traffic; a link with no `cert` is
//!   accepted here and refused when the tunnel is dialled (`mirage_client::TunnelConfig::open`),
//!   because a dial with nothing pinned trusts any certificate the network hands back.
//!   The development binary opts out with `trust_any_certificate()`; the daemon never does.
//! * `key` is the node's shared secret, 32 bytes as lowercase hex, and it is the
//!   permission to *use* the node rather than merely reach it. TLS says which machine
//!   the client is talking to and nothing about who the client is, so without this a
//!   node relays for anyone who can complete a handshake.
//!
//! # A link with `key=` is a credential
//!
//! Before this, a `mirage://` link was safe to paste in a chat: it named a host and a
//! certificate, both public. With `key=` it is closer to a proxy URL with a password in
//! it, and the product consequences are real: a link that is published to many users is
//! one shared secret, so revoking it revokes everyone. That is a deliberate trade - the
//! alternative is a per-account handshake, which is the license API's job and is not
//! needed to stop an open relay. The rules this crate follows:
//!
//! * [`MirageLink::redacted`] exists so a status line, a log entry or a UI row can show
//!   a link without showing the key. Anything that is not the user's own import or export
//!   path uses it.
//! * An empty `key=` is an error, the same way an empty `cert=` is: it means the
//!   publisher ran out of arguments, not that the node wants no key. A node that wants
//!   no key leaves the parameter out.

use base64::Engine as _;
use url::Url;
use vpn_proto::Protocol;

use crate::error::BuildError;

/// Which carrier to open first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CarrierMode {
    /// QUIC, falling back to TLS/TCP if the handshake fails.
    #[default]
    Auto,
    /// QUIC only. Used where a TCP fallback would look like a dead node.
    Quic,
    /// TLS/TCP only. For networks that drop UDP entirely.
    Tcp,
}

/// A parsed node address.
///
/// `Clone`, `PartialEq` and `Eq` come from the derive below, but `Debug` does not: see
/// the manual impl, because the derived one would print the node key and the derived
/// `Debug` is what every `unwrap()`, `expect()` and `tracing::debug!(?link)` in this
/// workspace reaches for.
#[derive(Clone, PartialEq, Eq)]
pub struct MirageLink {
    pub host: String,
    /// UDP/QUIC port.
    pub port: u16,
    /// TCP port, when it differs from `port`.
    pub tcp_port: Option<u16>,
    pub mode: CarrierMode,
    /// DER bytes of the certificate to pin.
    pub pinned_cert: Option<Vec<u8>>,
    /// Display name, if the link carries one: `?name=`, else the `#fragment`.
    pub name: Option<String>,
    /// The node's shared secret, normalised to 64 lowercase hex characters.
    ///
    /// Kept as text rather than bytes because this crate must not depend on the
    /// tunnel: `vpn-core` is what the UI and the license code read, and pulling
    /// `mirage-transport` (quinn, rustls) in here would drag a whole TLS stack into
    /// the config parser. [`crate::error::BuildError`] already refuses anything that
    /// is not 32 bytes of hex, so the conversion at the other end cannot fail on a
    /// link that was parsed here.
    ///
    /// `None` means the link does not ask: it is not "the node has no key", because
    /// nothing here knows what the node wants.
    pub node_key: Option<String>,
}

/// Whether `url` names a MIRAGE-X node rather than a sing-box outbound.
pub fn is_mirage(url: &str) -> bool {
    matches!(Protocol::from_scheme(url), Protocol::MirageX)
}

impl MirageLink {
    /// Ports to try, in the order the daemon should attempt them.
    ///
    /// `Auto` yields both carriers so a failure of the first is a retry rather than
    /// a dead node; `Quic`/`Tcp` yield one, because an operator who pinned the mode
    /// has a reason (a monitoring probe that must not silently change transport).
    pub fn carriers(&self) -> Vec<(CarrierMode, u16)> {
        match self.mode {
            CarrierMode::Auto => vec![
                (CarrierMode::Quic, self.port),
                (CarrierMode::Tcp, self.tcp_port.unwrap_or(self.port)),
            ],
            CarrierMode::Quic => vec![(CarrierMode::Quic, self.port)],
            CarrierMode::Tcp => vec![(CarrierMode::Tcp, self.tcp_port.unwrap_or(self.port))],
        }
    }

    /// `host:port` as the daemon logs it.
    pub fn endpoint(&self) -> String {
        // An IPv6 literal needs brackets to be a socket address; a name or IPv4 does
        // not, and adding them there breaks the string the cert is matched against.
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Short identity for the UI: hex SHA-256 of the pinned certificate.
    ///
    /// The full DER does not belong in a status line, and two nodes with the same
    /// host but different pins must be distinguishable when one is misconfigured.
    pub fn fingerprint(&self) -> Option<String> {
        use sha2::Digest as _;
        let der = self.pinned_cert.as_deref()?;
        let digest = sha2::Sha256::digest(der);
        Some(
            digest
                .iter()
                .take(8)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        )
    }

    /// The node key's short form: first and last four hex characters.
    ///
    /// Enough to answer "is this the link I meant" in a log, and useless to anyone who
    /// finds the log, which is the whole point of showing a credential at all.
    pub fn key_fingerprint(&self) -> Option<String> {
        let key = self.node_key.as_deref()?;
        Some(format!("{}…{}", &key[..4], &key[key.len() - 4..]))
    }

    /// Rebuild link text from the parsed parts.
    ///
    /// This exists so a node operator (or the importer, which normalises what the user
    /// pasted) can get a canonical string back out of a [`MirageLink`]. It round-trips
    /// through [`parse_mirage_link`] unchanged, and it *includes the key*: this is the
    /// user's own credential and the point of the function is to hand it back to them.
    /// Anything merely displaying a link wants [`redacted`](Self::redacted) instead.
    pub fn to_link(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut url = Url::parse(&format!("mirage://{host}:{}", self.port))
            .expect("một host và port đã parse thì dựng lại được");

        let mut pairs = Vec::new();
        if let Some(tcp) = self.tcp_port {
            pairs.push(("tcp", tcp.to_string()));
        }
        let mode = match self.mode {
            // `auto` is the default, and a link that repeats the default is a link
            // whose publisher was guessing rather than saying something.
            CarrierMode::Auto => None,
            CarrierMode::Quic => Some("quic"),
            CarrierMode::Tcp => Some("tcp"),
        };
        if let Some(mode) = mode {
            pairs.push(("mode", mode.to_string()));
        }
        if let Some(der) = &self.pinned_cert {
            pairs.push((
                "cert",
                base64::engine::general_purpose::STANDARD.encode(der),
            ));
        }
        if let Some(key) = &self.node_key {
            pairs.push(("key", key.clone()));
        }
        if let Some(name) = &self.name {
            pairs.push(("name", name.clone()));
        }
        if !pairs.is_empty() {
            let mut query = url.query_pairs_mut();
            for (key, value) in &pairs {
                query.append_pair(key, value);
            }
        }
        url.to_string()
    }

    /// This link as it may be shown: same text, key replaced by its fingerprint.
    ///
    /// Not parseable on purpose. A string that looks like a link and is not one invites
    /// a user to paste the log line back into the app and get a confusing error; a
    /// string that is obviously a display form (`key=1a2b…f9e8`) does not.
    pub fn redacted(&self) -> String {
        let full = self.to_link();
        match &self.node_key {
            Some(key) => full.replace(&format!("key={key}"), &format!("key={}", SELF_MASK)),
            None => full,
        }
    }
}

/// What [`MirageLink::redacted`] puts where the key was.
const SELF_MASK: &str = "<đã ẩn>";

impl std::fmt::Debug for MirageLink {
    /// Masked, because a link's `Debug` is what reaches a log line, a panic message,
    /// and an `assert_eq!` diff — and a node key in any of those three is a leaked
    /// credential that still works tomorrow. The certificate is not hidden (it is what
    /// the server presents to anyone) but it is a few hundred bytes, so only its length
    /// is shown; the useful identity is [`fingerprint`](Self::fingerprint).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MirageLink")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tcp_port", &self.tcp_port)
            .field("mode", &self.mode)
            .field("cert_len", &self.pinned_cert.as_ref().map(Vec::len))
            .field("node_key", &self.key_fingerprint())
            .field("name", &self.name)
            .finish()
    }
}

/// Parse a `mirage://` link.
pub fn parse_mirage_link(raw: &str) -> Result<MirageLink, BuildError> {
    let raw = raw.trim();
    if !is_mirage(raw) {
        let scheme = raw.split_once("://").map(|(s, _)| s).unwrap_or(raw);
        return Err(BuildError::UnsupportedScheme(scheme.to_string()));
    }
    let url = Url::parse(raw)?;

    let host = url
        .host_str()
        .filter(|h| !h.trim().is_empty())
        // `Url` keeps the brackets of an IPv6 literal. They are syntax, not part of
        // the address: `to_socket_addrs` and the certificate name both want the bare
        // form, and `endpoint()` puts them back when it matters.
        .map(|h| h.trim_matches(|c| c == '[' || c == ']').to_string())
        .ok_or(BuildError::MissingField("host"))?;

    // An explicit port is required: this is a non-special scheme, so `url` has no
    // default to fall back on, and silently choosing 443 would hide a node that was
    // published without one.
    let port = url.port().ok_or(BuildError::MissingField("port"))?;

    let mut tcp_port = None;
    let mut mode = CarrierMode::default();
    let mut pinned_cert = None;
    let mut node_key = None;
    let mut name = None;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "tcp" => {
                let p: u16 = value
                    .parse()
                    .map_err(|_| BuildError::InvalidPort(value.to_string()))?;
                tcp_port = Some(p);
            }
            "mode" => {
                mode = match value.to_ascii_lowercase().as_str() {
                    "auto" => CarrierMode::Auto,
                    "quic" | "udp" => CarrierMode::Quic,
                    "tcp" => CarrierMode::Tcp,
                    other => {
                        return Err(BuildError::InvalidLink(format!(
                            "mode không biết tới: {other}"
                        )))
                    }
                };
            }
            "cert" | "pin" | "ca" => pinned_cert = Some(decode_cert(&value)?),
            "key" => node_key = Some(decode_node_key(&value)?),
            "name" => name = Some(value.into_owned()),
            // Unknown keys are kept: a server adding `?mtu=1400` before the client
            // that reads it exists is normal, and rejecting it would take a working
            // node offline over a spelling.
            other => {
                tracing::debug!(key = other, "bỏ qua tham số mirage:// lạ");
            }
        }
    }

    if !url.path().trim_matches('/').is_empty() {
        return Err(BuildError::InvalidLink(format!(
            "mirage:// không có phần path: {}",
            url.path()
        )));
    }

    // `#label` is how every other share link names itself, so a `mirage://` link honours
    // it too when it has no `name=`: a publisher who shares a labelled link still gets a
    // readable node instead of "MX 3". `name=` wins because it is the structured field
    // and a fragment is decoration - but only when it says something, so an empty
    // `?name=` (a form field left in by accident) does not beat a real fragment.
    let name = name
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .or_else(|| {
            url.fragment()
                .map(|f| {
                    percent_encoding::percent_decode_str(f)
                        .decode_utf8_lossy()
                        .into_owned()
                })
                .map(|f| f.trim().to_string())
                .filter(|f| !f.is_empty())
        });

    Ok(MirageLink {
        host,
        port,
        tcp_port,
        mode,
        pinned_cert,
        node_key,
        name,
    })
}

/// 32 bytes of node key, as hex.
///
/// Hex rather than base64, and that choice is the reason this is a separate function
/// from [`decode_cert`]: a node key travels through a shell argument, a systemd unit,
/// a `.env` file and a link pasted in a chat, and base64 is the one encoding that
/// breaks in every one of those places — `+` becomes a space in a query string, `/`
/// needs escaping in a path, `=` ends an argument in a unit file. Hex survives all of
/// them unchanged, and 64 characters is not a cost worth caring about for a value a
/// user pastes once.
///
/// Separators are accepted and dropped because the same value is read off a server's
/// stdout, where it is printed in groups for a human to copy, and a copy that carried
/// them into a link would otherwise be a support ticket.
fn decode_node_key(value: &str) -> Result<String, BuildError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(BuildError::MissingField("key"));
    }
    let compact: String = value
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' ' | ':'))
        .collect();
    if compact.len() != 64 {
        return Err(BuildError::InvalidLink(format!(
            "key phải là 64 ký tự hex (32 byte), đang có {} ký tự",
            compact.len()
        )));
    }
    if !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BuildError::InvalidLink(
            "key không phải chuỗi hex".to_string(),
        ));
    }
    let lower = compact.to_ascii_lowercase();
    // All zero is what a truncated `head -c` or an unfilled template leaves behind.
    // It is a legal HMAC key, which is exactly the problem: the node would run with it
    // and look healthy while every link that copy-pasted it worked. A key that obvious
    // is not a key, so it is refused here rather than trusted.
    if lower.bytes().all(|b| b == b'0') {
        return Err(BuildError::InvalidLink(
            "key không được là toàn số 0 — đây là giá trị mẫu, không phải key".to_string(),
        ));
    }
    Ok(lower)
}

/// base64 (standard or URL-safe, padded or not) of a DER certificate.
fn decode_cert(value: &str) -> Result<Vec<u8>, BuildError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(BuildError::MissingField("cert"));
    }
    // A `+` inside a query value is a space by application/x-www-form-urlencoded
    // rules, and `query_pairs` applies them. A base64 DER that was not
    // percent-encoded therefore arrives with its `+` turned into ' ', which fails to
    // decode as base64 — or worse, decodes as a different certificate. Restoring the
    // space is safe here because a base64 alphabet has no space in it.
    let with_plus = value.replace(' ', "+");
    let alphabets: [&str; 2] = [value, with_plus.as_str()];
    let mut der = None;
    for candidate in alphabets {
        if let Ok(v) = base64::engine::general_purpose::STANDARD
            .decode(candidate)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(candidate))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(candidate))
        {
            der = Some(v);
            break;
        }
    }
    let der = der.ok_or_else(|| BuildError::InvalidLink("cert không phải base64".to_string()))?;
    // A DER certificate is an ASN.1 SEQUENCE, so the first byte is 0x30. Checking
    // it here turns "someone pasted a hex SHA-256" into an error at parse time
    // instead of a TLS handshake failure with no explanation.
    if der.len() < 64 || der[0] != 0x30 {
        return Err(BuildError::InvalidLink(
            "cert phải là chứng chỉ DER, không phải fingerprint".to_string(),
        ));
    }
    Ok(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 80 bytes of a plausible DER (SEQUENCE tag + long-form length), so the
    /// structural check is exercised without shipping a real certificate.
    fn fake_der() -> Vec<u8> {
        let mut v = vec![0x30, 0x82, 0x01, 0x22];
        v.extend((0..76u8).map(|i| i.wrapping_add(1)));
        v
    }

    fn encoded() -> String {
        base64::engine::general_purpose::STANDARD.encode(fake_der())
    }

    #[test]
    fn parses_the_minimum_link() {
        let link = parse_mirage_link("mirage://103.190.37.169:443").expect("hợp lệ");
        assert_eq!(link.host, "103.190.37.169");
        assert_eq!(link.port, 443);
        assert_eq!(link.tcp_port, None);
        assert_eq!(link.mode, CarrierMode::Auto);
        assert_eq!(link.pinned_cert, None);
        assert_eq!(link.name, None);
    }

    #[test]
    fn every_alias_scheme_is_mirage() {
        for url in [
            "mirage://h:443",
            "mirage-x://h:443",
            "mx://h:443",
            "MIRAGE://h:443",
        ] {
            assert!(is_mirage(url), "{url} phải là mirage");
        }
        for url in [
            "vless://h:443",
            "trojan://h:443",
            "https://h:443",
            "wg://h:443",
        ] {
            assert!(!is_mirage(url), "{url} không phải mirage");
        }
    }

    #[test]
    fn reads_every_field() {
        let url = format!(
            "mirage://vn-hanoi-3.example.com:443?tcp=8443&mode=tcp&cert={}&name=VN%20Hanoi%203",
            encoded()
        );
        let link = parse_mirage_link(&url).expect("hợp lệ");
        assert_eq!(link.host, "vn-hanoi-3.example.com");
        assert_eq!(link.port, 443);
        assert_eq!(link.tcp_port, Some(8443));
        assert_eq!(link.mode, CarrierMode::Tcp);
        assert_eq!(link.pinned_cert, Some(fake_der()));
        assert_eq!(link.name.as_deref(), Some("VN Hanoi 3"));
    }

    /// Every other share link carries its label in the fragment, and publishers paste the
    /// same habit here: `mirage://h:443?cert=..#HN-04`. Without this, the only thing the
    /// link said about itself is thrown away and the profile list shows "MX 3".
    #[test]
    fn a_fragment_labels_the_link_when_name_is_absent() {
        let url = format!("mirage://h.example.com:443?cert={}#HN-04", encoded());
        assert_eq!(
            parse_mirage_link(&url).expect("hợp lệ").name.as_deref(),
            Some("HN-04")
        );

        let spaced = format!("mirage://h.example.com:443?cert={}#Ha%20Noi%202", encoded());
        assert_eq!(
            parse_mirage_link(&spaced).expect("hợp lệ").name.as_deref(),
            Some("Ha Noi 2"),
            "fragment phải được percent-decode như `name=`"
        );

        // `name=` is the structured field, so it wins over the decoration.
        let both = format!(
            "mirage://h.example.com:443?cert={}&name=Ca%20Lam#HN-04",
            encoded()
        );
        assert_eq!(
            parse_mirage_link(&both).expect("hợp lệ").name.as_deref(),
            Some("Ca Lam")
        );

        // ...unless it is empty, which is a field left in by accident, not a name.
        let blank = format!("mirage://h.example.com:443?cert={}&name=#HN-04", encoded());
        assert_eq!(
            parse_mirage_link(&blank).expect("hợp lệ").name.as_deref(),
            Some("HN-04")
        );

        // An empty or whitespace fragment is no label at all.
        for tail in ["#", "#   "] {
            let url = format!("mirage://h.example.com:443?cert={}{tail}", encoded());
            assert_eq!(
                parse_mirage_link(&url).expect("hợp lệ").name,
                None,
                "fragment rỗng không được thành tên: {tail:?}"
            );
        }
    }

    #[test]
    fn mode_accepts_the_spelling_servers_use() {
        for (mode, want) in [
            ("auto", CarrierMode::Auto),
            ("quic", CarrierMode::Quic),
            ("udp", CarrierMode::Quic),
            ("QUIC", CarrierMode::Quic),
            ("tcp", CarrierMode::Tcp),
        ] {
            let url = format!("mirage://h:443?mode={mode}");
            let link = parse_mirage_link(&url).expect("hợp lệ");
            assert_eq!(link.mode, want, "mode={mode}");
        }
        let e = parse_mirage_link("mirage://h:443?mode=ss").unwrap_err();
        assert!(matches!(e, BuildError::InvalidLink(_)), "{e:?}");
    }

    #[test]
    fn port_is_required() {
        // No default: a node published without a port must fail loudly.
        let e = parse_mirage_link("mirage://h.example.com").unwrap_err();
        assert!(matches!(e, BuildError::MissingField("port")), "{e:?}");
    }

    #[test]
    fn host_is_required() {
        let e = parse_mirage_link("mirage://?cert=x").unwrap_err();
        assert!(matches!(e, BuildError::MissingField("host")), "{e:?}");
    }

    #[test]
    fn tcp_port_must_be_a_port() {
        let e = parse_mirage_link("mirage://h:443?tcp=99999").unwrap_err();
        assert!(matches!(e, BuildError::InvalidPort(_)), "{e:?}");
    }

    #[test]
    fn a_fingerprint_pasted_as_cert_is_refused() {
        // 64 hex chars is a SHA-256, which base64-decodes to 32 bytes starting with
        // a digit, not a DER SEQUENCE. The handshake would fail with no clue.
        let e = parse_mirage_link("mirage://h:443?cert=abcdef0123456789").unwrap_err();
        assert!(matches!(e, BuildError::InvalidLink(_)), "{e:?}");
    }

    #[test]
    fn an_empty_cert_is_missing_not_invalid() {
        let e = parse_mirage_link("mirage://h:443?cert=").unwrap_err();
        assert!(matches!(e, BuildError::MissingField("cert")), "{e:?}");
    }

    #[test]
    fn url_safe_base64_is_accepted() {
        // Servers that embed a cert in a link will URL-encode it; both alphabets
        // must read, or a copy-paste from a web page produces a broken node.
        let value = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(fake_der());
        let link = parse_mirage_link(&format!("mirage://h:443?cert={value}")).expect("đọc được");
        assert_eq!(link.pinned_cert, Some(fake_der()));
    }

    /// The certificate used by the tests below: its standard-alphabet base64 contains
    /// at least one `+`, which is the character a query string turns into a space.
    #[test]
    fn the_fake_cert_actually_exercises_the_plus_case() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(fake_der());
        assert!(b64.contains('+'), "fixture phải chứa '+': {b64}");
    }

    #[test]
    fn a_plus_in_the_query_is_read_as_a_plus() {
        // A server that forgets to percent-encode still has to produce the right
        // certificate: `query_pairs` maps '+' to ' ', and a cert that silently decodes
        // to different bytes fails the handshake with no clue in the log.
        let b64 = base64::engine::general_purpose::STANDARD.encode(fake_der());
        let link = parse_mirage_link(&format!("mirage://h:443?cert={b64}")).expect("đọc được");
        assert_eq!(link.pinned_cert, Some(fake_der()), "mất byte vì '+'");

        // And the correctly escaped form must agree with it.
        let escaped =
            percent_encoding::utf8_percent_encode(&b64, percent_encoding::NON_ALPHANUMERIC);
        let link = parse_mirage_link(&format!("mirage://h:443?cert={escaped}")).expect("đọc được");
        assert_eq!(link.pinned_cert, Some(fake_der()));
    }

    #[test]
    fn unknown_parameters_are_kept_not_fatal() {
        let link = parse_mirage_link("mirage://h:443?mtu=1400&future=1").expect("vẫn hợp lệ");
        assert_eq!(link.port, 443);
    }

    #[test]
    fn a_path_is_rejected() {
        // `mirage://h:443/vless` is someone pasting the wrong kind of link.
        let e = parse_mirage_link("mirage://h:443/x").unwrap_err();
        assert!(matches!(e, BuildError::InvalidLink(_)), "{e:?}");
    }

    #[test]
    fn a_foreign_scheme_is_not_our_business() {
        let e = parse_mirage_link("vless://uuid@h:443").unwrap_err();
        assert!(
            matches!(&e, BuildError::UnsupportedScheme(s) if s == "vless"),
            "{e:?}"
        );
    }

    #[test]
    fn ipv6_host_gets_brackets_in_the_endpoint() {
        let link = parse_mirage_link("mirage://[2001:db8::1]:8443").expect("hợp lệ");
        assert_eq!(link.host, "2001:db8::1");
        assert_eq!(link.endpoint(), "[2001:db8::1]:8443");
    }

    #[test]
    fn auto_lists_quic_first_then_tcp() {
        // Order matters: the daemon tries them in this sequence.
        let link = parse_mirage_link("mirage://h:443").expect("hợp lệ");
        assert_eq!(
            link.carriers(),
            vec![(CarrierMode::Quic, 443), (CarrierMode::Tcp, 443)]
        );
        let link = parse_mirage_link("mirage://h:443?tcp=8443").expect("hợp lệ");
        assert_eq!(
            link.carriers(),
            vec![(CarrierMode::Quic, 443), (CarrierMode::Tcp, 8443)]
        );
    }

    #[test]
    fn a_pinned_mode_gets_one_carrier() {
        let link = parse_mirage_link("mirage://h:443?tcp=8443&mode=quic").expect("hợp lệ");
        assert_eq!(link.carriers(), vec![(CarrierMode::Quic, 443)]);
        let link = parse_mirage_link("mirage://h:443?tcp=8443&mode=tcp").expect("hợp lệ");
        assert_eq!(link.carriers(), vec![(CarrierMode::Tcp, 8443)]);
    }

    #[test]
    fn fingerprint_is_stable_short_and_absent_without_a_cert() {
        let with = parse_mirage_link(&format!("mirage://h:443?cert={}", encoded())).expect("ok");
        let fp = with.fingerprint().expect("có fingerprint");
        assert_eq!(fp.len(), 8 * 3 - 1, "8 byte hex phân tách bằng ':': {fp}");
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit() || c == ':'));
        assert_eq!(
            fp,
            with.fingerprint().expect("ổn định"),
            "phải chạy lại ra vậy"
        );

        let without = parse_mirage_link("mirage://h:443").expect("ok");
        assert_eq!(without.fingerprint(), None);
    }

    #[test]
    fn different_certs_give_different_fingerprints() {
        // Two nodes on one host with different pins must not look identical in the UI.
        let mut other = fake_der();
        let last = other.len() - 1;
        other[last] ^= 0xff;
        let a = parse_mirage_link(&format!(
            "mirage://h:443?cert={}",
            base64::engine::general_purpose::STANDARD.encode(fake_der())
        ))
        .expect("ok");
        let b = parse_mirage_link(&format!(
            "mirage://h:443?cert={}",
            base64::engine::general_purpose::STANDARD.encode(&other)
        ))
        .expect("ok");
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn a_key_is_read_normalised_and_kept() {
        let hex = "0123456789abcdef".repeat(4);
        let link = parse_mirage_link(&format!("mirage://h:443?key={hex}")).expect("hợp lệ");
        assert_eq!(link.node_key.as_deref(), Some(hex.as_str()));

        // Uppercase and grouped forms are the same key: an operator copies the value out
        // of a terminal that printed it in groups, and a link that silently became a
        // different secret would authenticate against nothing.
        let upper = parse_mirage_link(&format!("mirage://h:443?key={}", hex.to_uppercase()))
            .expect("hex in hoa");
        assert_eq!(upper.node_key.as_deref(), Some(hex.as_str()));
        let grouped =
            parse_mirage_link(&format!("mirage://h:443?key={}-{}", &hex[..32], &hex[32..]))
                .expect("có gạch");
        assert_eq!(grouped.node_key, upper.node_key);
    }

    #[test]
    fn a_key_that_is_not_a_key_is_an_error() {
        // Each of these is a real mistake a publisher makes, and every one of them must
        // fail at import rather than produce a link that connects to nothing.
        for raw in [
            "mirage://h:443?key=",
            "mirage://h:443?key=abcd",
            "mirage://h:443?key=zz23456789abcdef0123456789abcdef0123456789abcdef0123456789ab",
            "mirage://h:443?key=0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            let e = parse_mirage_link(raw).unwrap_err();
            assert!(
                matches!(e, BuildError::InvalidLink(_) | BuildError::MissingField(_)),
                "{raw}: {e:?}"
            );
        }
    }

    #[test]
    fn the_debug_form_of_a_link_does_not_carry_the_key() {
        // `{:?}` is what a panic, an `assert_eq!` diff and every `?link` in a log
        // statement print, so this is the leak that matters.
        let hex = "ab".repeat(32);
        let link = parse_mirage_link(&format!("mirage://h:443?key={hex}")).expect("hợp lệ");
        let shown = format!("{link:?}");
        assert!(!shown.contains(&hex), "Debug để lộ key: {shown}");
        assert!(shown.contains("abab…abab"), "phải còn dấu vết: {shown}");
    }

    #[test]
    fn redacted_shows_a_link_without_the_secret() {
        let hex = "ab".repeat(32);
        let link = parse_mirage_link(&format!(
            "mirage://h:443?tcp=8443&mode=tcp&key={hex}&name=HN"
        ))
        .expect("hợp lệ");
        let full = link.to_link();
        assert!(full.contains(&hex), "to_link phải trả lại đúng liên kết");
        let redacted = link.redacted();
        assert!(!redacted.contains(&hex), "{redacted}");
        assert!(redacted.contains("key=<đã ẩn>"), "{redacted}");
        // Everything a support conversation needs stays.
        assert!(redacted.contains("mode=tcp") && redacted.contains("tcp=8443"));
    }

    #[test]
    fn to_link_round_trips_through_the_parser() {
        // `--print-link` and the profile editor both emit this text, so what it writes
        // has to be what it reads back — otherwise a node operator gets a link that fails
        // on the client machine and the bug is in the printer.
        let cases = [
            "mirage://103.190.37.169:443".to_string(),
            format!(
                "mirage://h:443?tcp=8443&mode=tcp&cert={}&name=VN",
                encoded()
            ),
            format!(
                "mirage://[2001:db8::1]:8443?key={}&mode=quic",
                "cd".repeat(32)
            ),
        ];
        for raw in cases {
            let link = parse_mirage_link(&raw).expect("hợp lệ");
            let written = link.to_link();
            let again = parse_mirage_link(&written)
                .unwrap_or_else(|e| panic!("không đọc lại được {written}: {e}"));
            assert_eq!(again, link, "round-trip của {raw}");
        }
    }

    #[test]
    fn a_link_without_a_key_says_so_rather_than_guessing() {
        // The distinction the whole node-key design rests on: "this link carries no key"
        // and "this node wants no key" are different statements, and only the first one is
        // something a parser can know.
        let link = parse_mirage_link("mirage://h:443").expect("hợp lệ");
        assert_eq!(link.node_key, None);
        assert_eq!(link.key_fingerprint(), None);
        assert_eq!(link.redacted(), link.to_link(), "không có gì để ẩn");
    }
}
