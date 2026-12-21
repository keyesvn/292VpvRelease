//! Client for the account server.
//!
//! Only the `/api/vpn/*` surface exists in production; the `/v1/*` routes the
//! v1 client still calls all return 404 (`docs/audit-2026-10-13.md:257`).
//!
//! Contract that must not drift:
//! * `POST /api/vpn/activate   {key, uid, device_name?}`
//! * `POST /api/vpn/heartbeat  {sequence}` -> `{command, blocked, account, device, leaseSeconds, graceSeconds}`
//! * `GET  /api/vpn/nodes`
//! * `POST /api/vpn/configs/issue {node_id}` -> `{node_id, name, protocol?, config_url, config_text?}`
//! * `POST /api/v1/commands/ack   {commandId, generation}`
//! * `POST /api/v1/logout`
//!
//! Errors are `{error: "<Vietnamese>"}` with status 403/409/426/502/503/504.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use vpn_proto::{ErrorCode, LicenseInfo, Node, Profile};

pub mod http;
pub mod updater;

/// Default request timeout. Config issue can be slow (SSH provisioning), so
/// that call uses [`ISSUE_TIMEOUT`].
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
pub const ISSUE_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base_url: String,
    user_agent: String,
    token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActivateResponse {
    pub token: String,
    #[serde(default)]
    pub generation: i64,
    #[serde(rename = "leaseSeconds", default)]
    pub lease_seconds: Option<i64>,
    #[serde(rename = "graceSeconds", default)]
    pub grace_seconds: Option<i64>,
    #[serde(default)]
    pub device: Option<DeviceInfo>,
    #[serde(default)]
    pub account: Option<AccountInfo>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DeviceInfo {
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(rename = "pendingUntil", default)]
    pub pending_until: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AccountInfo {
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    /// Parsed but unused: the production server's `accountProjection` does not
    /// send it (the account is already known to be enabled because it
    /// authenticated). Kept because `enabled: 1` appeared in an older payload
    /// and rejecting the whole heartbeat over it would log the user out.
    #[serde(rename = "enabled", default, deserialize_with = "bool_or_int")]
    pub enabled: Option<bool>,
    #[serde(rename = "activatedAt", default)]
    pub activated_at: Option<String>,
    #[serde(rename = "expiresAt", default)]
    pub expires_at: Option<String>,
    #[serde(rename = "keyHint", default)]
    pub key_hint: Option<String>,
}

impl AccountInfo {
    pub fn to_license(&self) -> LicenseInfo {
        LicenseInfo {
            key_hint: self.key_hint.clone(),
            activated_at: self.activated_at.clone(),
            expires_at: self.expires_at.clone(),
            product: self.product.clone(),
            plan: self.plan.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct HeartbeatResponse {
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub command: Option<ServerCommand>,
    #[serde(default)]
    pub account: Option<AccountInfo>,
    #[serde(default)]
    pub device: Option<DeviceInfo>,
    #[serde(rename = "leaseSeconds", default)]
    pub lease_seconds: Option<i64>,
    #[serde(rename = "graceSeconds", default)]
    pub grace_seconds: Option<i64>,
    #[serde(rename = "lastSequence", default)]
    pub last_sequence: Option<i64>,
    /// Server-side digest of the current VPN node catalog. When this changes,
    /// the daemon immediately refreshes `/api/vpn/nodes` so new/edited/removed
    /// nodes appear without waiting for a periodic refresh or app update.
    #[serde(rename = "nodesVersion", default)]
    pub nodes_version: Option<String>,
}

/// Command queued by the server for this generation.
#[derive(Debug, Clone, Deserialize)]
pub struct ServerCommand {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub generation: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NodesResponse {
    #[serde(default)]
    pub nodes: Vec<Node>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IssueResponse {
    pub node_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub config_url: Option<String>,
    #[serde(default)]
    pub config_text: Option<String>,
}

#[derive(Serialize)]
struct ActivateBody<'a> {
    key: &'a str,
    uid: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<&'a str>,
}

#[derive(Serialize)]
struct SequenceBody {
    sequence: i64,
}

#[derive(Serialize)]
struct NodeBody<'a> {
    node_id: &'a str,
}

#[derive(Serialize)]
struct AckBody {
    #[serde(rename = "commandId")]
    command_id: i64,
    generation: i64,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

impl ApiClient {
    pub fn new(base_url: impl Into<String>, user_agent: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            // A single pooled client: the v1 code built a new HttpClient per
            // request, which cost ~3.4k TLS handshakes per machine per day.
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .user_agent("")
            .build()
            .expect("reqwest client");
        Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            user_agent: user_agent.into(),
            token: None,
        }
    }

    pub fn set_token(&mut self, token: Option<String>) {
        self.token = token;
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut rb = self
            .http
            .request(method, self.url(path))
            .header(reqwest::header::USER_AGENT, &self.user_agent)
            .header("accept", "application/json");
        if let Some(token) = &self.token {
            rb = rb.bearer_auth(token);
        }
        rb
    }

    pub async fn activate(
        &mut self,
        key: &str,
        uid: &str,
        device_name: Option<&str>,
    ) -> Result<ActivateResponse, ErrorCode> {
        let body = ActivateBody {
            key,
            uid,
            device_name,
        };
        let resp = self
            .request(reqwest::Method::POST, &vpn_proto::obf!("/api/vpn/activate"))
            .json(&body)
            .send()
            .await
            .map_err(map_transport)?;
        let parsed: ActivateResponse = parse(resp).await?;
        self.token = Some(parsed.token.clone());
        Ok(parsed)
    }

    /// `sequence` must strictly increase; the server answers 409 with
    /// `lastSequence` if it does not (replay guard).
    pub async fn heartbeat(&self, sequence: i64) -> Result<HeartbeatResponse, ErrorCode> {
        let resp = self
            .request(
                reqwest::Method::POST,
                &vpn_proto::obf!("/api/vpn/heartbeat"),
            )
            .json(&SequenceBody { sequence })
            .send()
            .await
            .map_err(map_transport)?;
        parse_with(resp, true).await
    }

    pub async fn nodes(&self) -> Result<Vec<Node>, ErrorCode> {
        let resp = self
            .request(reqwest::Method::GET, &vpn_proto::obf!("/api/vpn/nodes"))
            .send()
            .await
            .map_err(map_transport)?;
        let parsed: NodesResponse = parse_with(resp, true).await?;
        Ok(parsed.nodes)
    }

    pub async fn issue_config(&self, node_id: &str) -> Result<Profile, ErrorCode> {
        let resp = self
            .request(
                reqwest::Method::POST,
                &vpn_proto::obf!("/api/vpn/configs/issue"),
            )
            .timeout(ISSUE_TIMEOUT)
            .json(&NodeBody { node_id })
            .send()
            .await
            .map_err(map_transport)?;
        let parsed: IssueResponse = parse_with(resp, true).await?;
        profile_from_issue(parsed)
    }

    pub async fn ack_command(&self, command_id: i64, generation: i64) -> Result<(), ErrorCode> {
        let resp = self
            .request(
                reqwest::Method::POST,
                &vpn_proto::obf!("/api/v1/commands/ack"),
            )
            .json(&AckBody {
                command_id,
                generation,
            })
            .send()
            .await
            .map_err(map_transport)?;
        let _ = parse_with::<serde_json::Value>(resp, true).await?;
        Ok(())
    }

    pub async fn logout(&self) -> Result<(), ErrorCode> {
        // v1 called `/api/vpn/logout`, which production never implemented.
        let resp = self
            .request(reqwest::Method::POST, "/api/v1/logout")
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(map_transport)?;
        let _ = parse_with::<serde_json::Value>(resp, true).await?;
        Ok(())
    }
}

/// Accept `true`/`false` and `1`/`0` for a boolean field.
///
/// The server sends `enabled: 1` from SQLite in some payloads; `Option<bool>`
/// without this rejected the entire heartbeat response, which the daemon would
/// then treat as a transport failure — a licence check that fails on a
/// well-formed answer is worse than ignoring the field.
fn bool_or_int<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrInt {
        Bool(bool),
        Int(i64),
    }

    match Option::<BoolOrInt>::deserialize(deserializer)? {
        None => Ok(None),
        Some(BoolOrInt::Bool(b)) => Ok(Some(b)),
        Some(BoolOrInt::Int(n)) => Ok(Some(n != 0)),
    }
}

fn parse_protocol_from_url(url: Option<&str>) -> String {
    // The native scheme is answered by the enum rather than by a prefix list here:
    // `Protocol::from_scheme` already owns the spelling (`mirage`, `mirage-x`,
    // `mx`), and two lists would drift the moment a third alias is added.
    if let Some(u) = url {
        if vpn_proto::Protocol::from_scheme(u).is_native() {
            return "mirage".to_string();
        }
    }
    match url {
        Some(u) if u.starts_with("wireguard://") => "wireguard".to_string(),
        Some(u) if u.starts_with("vless://") => "vless".to_string(),
        Some(u) if u.starts_with("hysteria2://") || u.starts_with("hy2://") => {
            "hysteria2".to_string()
        }
        _ => "vless".to_string(),
    }
}

/// Turn a `configs/issue` answer into the profile the daemon will dial.
///
/// Free function so the whole translation is testable without an HTTP server: the
/// choices here (which field wins, whether a link is usable at all) are the part
/// that gets an account wrong, not the request.
fn profile_from_issue(parsed: IssueResponse) -> Result<Profile, ErrorCode> {
    let name = parsed
        .name
        .clone()
        .unwrap_or_else(|| parsed.node_id.clone());
    let protocol = parsed
        .protocol
        .clone()
        .unwrap_or_else(|| parse_protocol_from_url(parsed.config_url.as_deref()));

    if protocol.eq_ignore_ascii_case("wireguard") || protocol.eq_ignore_ascii_case("wg") {
        let config = parsed.config_text.unwrap_or_default();
        if config.trim().is_empty() {
            return Err(ErrorCode::Server {
                status: 200,
                message: "máy chủ không trả cấu hình WireGuard".into(),
            });
        }
        return Ok(Profile::WireGuard {
            id: format!("node:{}", parsed.node_id),
            name,
            node_id: parsed.node_id,
            config,
        });
    }

    let url = parsed
        .config_url
        .or(parsed.config_text)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ErrorCode::Server {
            status: 200,
            message: "máy chủ không trả link cấu hình".into(),
        })?;

    // A `mirage://` link is the one shape this build can only use after parsing
    // it itself — the daemon rejects a malformed one at connect time, long after
    // the user pressed "kết nối" and blamed the network. Parse it here so a bad
    // link from the account server is a refusal to hand out a profile, not a
    // tunnel that never comes up.
    if vpn_proto::Protocol::from_scheme(&url).is_native() {
        vpn_core::mirage::parse_mirage_link(&url).map_err(|e| ErrorCode::Server {
            status: 200,
            message: format!("link MIRAGE-X không hợp lệ: {e}"),
        })?;
    }

    Ok(Profile::Url {
        id: format!("node:{}", parsed.node_id),
        name,
        url,
    })
}

fn map_transport(e: reqwest::Error) -> ErrorCode {
    if e.is_timeout() {
        ErrorCode::Timeout
    } else {
        ErrorCode::Network(e.to_string())
    }
}

async fn parse<T: for<'de> Deserialize<'de>>(resp: reqwest::Response) -> Result<T, ErrorCode> {
    parse_with(resp, false).await
}

/// `authed` distinguishes a rejected *session* from a rejected *request*.
///
/// A 401 (and an unclassified 403) on a call that carried a bearer token means
/// the server no longer knows this session — the database was reset, the lease
/// expired, or the key was revoked. Reporting that as a generic `Server` error
/// left the daemon thinking it was still activated and the UI stuck on an empty
/// dashboard, which is exactly the bug v1 had already fixed in
/// `HeartbeatVpnAsync`. A 403 that *does* carry a known message
/// ("tài khoản đã bị khoá", "đã hết hạn") keeps that message, because those
/// need a different remedy than re-activation.
async fn parse_with<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
    authed: bool,
) -> Result<T, ErrorCode> {
    let status = resp.status();
    let bytes = resp.bytes().await.map_err(map_transport)?;

    if status.is_success() {
        return serde_json::from_slice(&bytes).map_err(|e| ErrorCode::Server {
            status: status.as_u16(),
            message: format!("phản hồi không hợp lệ: {e}"),
        });
    }

    let message = serde_json::from_slice::<ErrorBody>(&bytes)
        .map(|b| b.error)
        .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).trim().to_string());

    Err(map_error(status.as_u16(), message, authed))
}

/// Pure half of [`parse_with`], so the status mapping is testable without an
/// HTTP server.
fn map_error(status: u16, message: String, authed: bool) -> ErrorCode {
    if authed && status == 401 {
        // No body on a 401 is meaningful: the token itself is unknown.
        return ErrorCode::SessionExpired;
    }

    if authed && status == 403 {
        // A 403 is ambiguous: it is either a dead session or a real account
        // state (locked / expired / device pending). Those have their own,
        // actionable messages and must keep them, so only an unclassified 403
        // is treated as a dead session.
        let code = ErrorCode::Server { status, message };
        return match classify_server_error(&code) {
            Some(_) => code,
            None => ErrorCode::SessionExpired,
        };
    }

    if status == 409 {
        // Kích hoạt fail vì máy đã gắn key khác trả về đúng chỗ này (request chưa
        // có token nên không đi qua nhánh 403). Chỉ đổi mã khi nhận diện được
        // `device_bound`; các 409 khác (chống replay heartbeat) giữ nguyên.
        let code = ErrorCode::Server { status, message };
        if classify_server_error(&code) == Some(ErrorCode::DeviceBound) {
            return ErrorCode::DeviceBound;
        }
        return code;
    }

    ErrorCode::Server {
        status,
        message: if message.is_empty() && status == 426 {
            "yêu cầu HTTPS".into()
        } else {
            message
        },
    }
}

/// Map a server error body onto a user-facing [`ErrorCode`] when the message
/// carries meaning we can act on. Kept separate so callers can decide.
pub fn classify_server_error(code: &ErrorCode) -> Option<ErrorCode> {
    let ErrorCode::Server { message, .. } = code else {
        return None;
    };
    let lower = message.to_ascii_lowercase();
    if lower.contains("device_bound") {
        Some(ErrorCode::DeviceBound)
    } else if lower.contains("invalid_key") || lower.contains("không hợp lệ") {
        Some(ErrorCode::InvalidKey)
    } else if lower.contains("pending") || lower.contains("chờ duyệt") {
        Some(ErrorCode::DevicePending)
    } else if lower.contains("locked") || lower.contains("khoá") {
        Some(ErrorCode::AccountLocked)
    } else if lower.contains("expired") || lower.contains("hết hạn") {
        Some(ErrorCode::Expired)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_payload_survives_enabled_as_a_number() {
        // SQLite hands `enabled` back as 1/0 in some payloads. Rejecting the
        // whole heartbeat over it turned a good answer into a transport error.
        let json = r#"{"product":"292vpn","plan":"Pro 30","status":"active","enabled":1}"#;
        let info: AccountInfo = serde_json::from_str(json).expect("phải đọc được enabled=1");
        assert_eq!(info.enabled, Some(true));

        let json = r#"{"product":"292vpn","enabled":0}"#;
        let info: AccountInfo = serde_json::from_str(json).expect("phải đọc được enabled=0");
        assert_eq!(info.enabled, Some(false));

        let json = r#"{"product":"292vpn","enabled":true}"#;
        let info: AccountInfo = serde_json::from_str(json).expect("phải đọc được enabled=true");
        assert_eq!(info.enabled, Some(true));

        // And absent entirely, which is what the server actually sends today.
        let json = r#"{"status":"active","plan":"Pro 30"}"#;
        let info: AccountInfo =
            serde_json::from_str(json).expect("phải đọc được khi thiếu enabled");
        assert_eq!(info.enabled, None);
    }

    #[test]
    fn classify_locked_message() {
        let code = ErrorCode::Server {
            status: 403,
            message: "tài khoản đã bị khoá".into(),
        };
        assert!(matches!(
            classify_server_error(&code),
            Some(ErrorCode::AccountLocked)
        ));
    }

    #[test]
    fn a_bound_device_is_not_reported_as_a_bad_key() {
        // Khách gõ lại key bao nhiêu lần cũng vậy, nên mã lỗi phải nói đúng
        // nguyên nhân: máy đã gắn key khác, cần admin mở binding.
        let message = "device_bound: Máy này đã gắn với một key khác.".to_string();
        assert!(matches!(
            classify_server_error(&ErrorCode::Server {
                status: 409,
                message: message.clone()
            }),
            Some(ErrorCode::DeviceBound)
        ));
        assert_eq!(map_error(409, message, false), ErrorCode::DeviceBound);
    }

    #[test]
    fn an_unrelated_409_stays_a_server_error() {
        // Heartbeat chống replay cũng trả 409; nó mang `lastSequence` riêng và
        // không được biến thành lỗi thiết bị.
        let code = map_error(409, "Heartbeat đã được xử lý.".into(), true);
        assert!(matches!(code, ErrorCode::Server { status: 409, .. }));
    }

    #[test]
    fn unknown_server_message_is_not_classified() {
        let code = ErrorCode::Server {
            status: 500,
            message: "boom".into(),
        };
        assert!(classify_server_error(&code).is_none());
    }

    #[test]
    fn unauthenticated_401_is_not_a_session_expiry() {
        // Activation itself returns 401 for a bad key; that must stay an
        // ordinary server error so the user sees "khoá không hợp lệ".
        let code = map_error(401, "invalid_key".into(), false);
        assert!(matches!(code, ErrorCode::Server { status: 401, .. }));
    }

    #[test]
    fn authenticated_401_drops_the_session() {
        assert_eq!(
            map_error(401, String::new(), true),
            ErrorCode::SessionExpired
        );
    }

    #[test]
    fn authenticated_403_with_a_known_reason_keeps_it() {
        let code = map_error(403, "tài khoản đã bị khoá".into(), true);
        assert!(matches!(
            classify_server_error(&code),
            Some(ErrorCode::AccountLocked)
        ));
    }

    #[test]
    fn authenticated_403_without_a_known_reason_drops_the_session() {
        assert_eq!(
            map_error(403, "forbidden".into(), true),
            ErrorCode::SessionExpired
        );
    }

    fn issue(url: &str, protocol: Option<&str>) -> IssueResponse {
        IssueResponse {
            node_id: "nl-1".into(),
            name: Some("Hà Lan".into()),
            protocol: protocol.map(str::to_string),
            config_url: Some(url.into()),
            config_text: None,
        }
    }

    #[test]
    fn a_mirage_link_from_the_server_becomes_a_native_profile() {
        let profile = profile_from_issue(issue(
            "mirage://node.example.com:443?tcp=8443&mode=quic",
            None,
        ))
        .expect("link hợp lệ");
        assert_eq!(profile.protocol(), vpn_proto::Protocol::MirageX);
        assert_eq!(profile.id(), "node:nl-1");
        assert_eq!(profile.name(), "Hà Lan");
    }

    #[test]
    fn a_mirage_link_is_not_miscategorised_when_the_server_omits_the_protocol() {
        // Without the scheme branch, `parse_protocol_from_url` falls through to
        // "vless" — the profile would claim to be a share link and be handed to
        // sing-box, which has no outbound for it.
        assert_eq!(
            parse_protocol_from_url(Some("mirage://h:443")),
            "mirage",
            "scheme phải nhận ra đường hầm native"
        );
        assert_eq!(parse_protocol_from_url(Some("mirage-x://h:443")), "mirage");
        assert_eq!(parse_protocol_from_url(Some("mx://h:443")), "mirage");
    }

    #[test]
    fn a_malformed_mirage_link_is_refused_at_issue_time() {
        // The daemon would reject this at connect time, after the UI already said
        // it was dialling. Refusing here turns it into one clear message.
        for bad in [
            "mirage://h.example.com",   // no port
            "mirage://h:443?mode=ss",   // unknown mode
            "mirage://h:443?tcp=99999", // port out of range
            "mirage://h:443/x",         // trailing path
        ] {
            let e = profile_from_issue(issue(bad, None))
                .err()
                .unwrap_or_else(|| panic!("{bad} phải bị từ chối"));
            match e {
                ErrorCode::Server { message, .. } => {
                    assert!(
                        message.contains("MIRAGE-X"),
                        "thông báo phải nói rõ là link MIRAGE-X: {message}"
                    );
                }
                other => panic!("{bad}: sai mã lỗi {other:?}"),
            }
        }
    }

    #[test]
    fn a_vless_link_is_still_passed_through_untouched() {
        // The native check must not become a general validator: sing-box is what
        // judges every other scheme, and its parsing is not ours to duplicate.
        let raw = "vless://uuid@h.example.com:443?security=tls#ten";
        let profile = profile_from_issue(issue(raw, None)).expect("profile");
        assert_eq!(profile.protocol(), vpn_proto::Protocol::Vless);
        match profile {
            Profile::Url { url, .. } => assert_eq!(url, raw),
            other => panic!("phải là profile Url, nhận {other:?}"),
        }
    }

    #[test]
    fn a_wireguard_answer_still_wins_over_a_url() {
        // WireGuard arrives as text, and the check that it is non-empty has to stay
        // ahead of the link branch or an empty config would silently become a Url.
        let parsed = IssueResponse {
            node_id: "wg-1".into(),
            name: None,
            protocol: Some("wireguard".into()),
            config_url: Some("wireguard://ignored".into()),
            config_text: Some("[Interface]\nPrivateKey = x\n".into()),
        };
        let profile = profile_from_issue(parsed).expect("profile");
        assert_eq!(profile.protocol(), vpn_proto::Protocol::WireGuard);
        assert_eq!(profile.name(), "wg-1", "thiếu name thì lấy node_id");

        let empty = IssueResponse {
            config_text: Some("   ".into()),
            ..issue("wireguard://h", Some("wg"))
        };
        assert!(
            profile_from_issue(empty).is_err(),
            "cấu hình WireGuard rỗng phải bị từ chối"
        );
    }
}
