//! Types shared between `292vpn-svc` (daemon) and `292vpn-ui`.
//!
//! Wire format: 4-byte little-endian length prefix, then UTF-8 JSON.
//! Version handshake: [`PROTOCOL_VERSION`] must match on both sides.

use serde::{Deserialize, Serialize};

/// Bumped on any breaking change to this crate.
///
/// Unchanged at 2: this generation keeps the same IPC contract, so an installed
/// 2.0 UI keeps talking to it. Only the *engine* behind the daemon is different.
pub const PROTOCOL_VERSION: u32 = 2;

/// Default pipe name (v1 used `\\.\pipe\292VPN.Service.v1`).
pub const PIPE_NAME: &str = r"\\.\pipe\292VPN.Service.v2";

/// Environment variable that moves the pipe to a separate name.
///
/// This exists for exactly one reason: an unelevated `--console` daemon cannot
/// bind [`PIPE_NAME`] while the installed `LocalSystem` service is running, and
/// the installed service denies `OpenProcess` to a standard user so the CLI
/// cannot talk to it either. Without an override, the daemon-side detection
/// code can only be exercised by an administrator installing the product - too
/// late to catch a regression.
///
/// It is not a security boundary: the pipe DACL and
/// [`crate::pipe`]'s server-image check still apply. It only renames the
/// rendezvous point, and a service inherits nobody's environment, so a customer
/// cannot be moved off the real pipe by setting it in their own shell.
pub const PIPE_NAME_ENV: &str = "292VPN_PIPE_NAME";

/// Pipe name actually in use, honouring [`PIPE_NAME_ENV`].
pub fn pipe_name() -> String {
    match std::env::var_os(PIPE_NAME_ENV) {
        Some(value) if !value.is_empty() => value.to_string_lossy().into_owned(),
        _ => PIPE_NAME.to_string(),
    }
}

pub mod command;
pub mod event;
pub mod frame;
pub mod obf;
pub mod profile;
pub mod settings;

pub use command::{Command, LegacyConfig, LegacyProxy};
pub use event::{EngineState, Event, KillSwitchState, NoticeLevel, Snapshot, Stats, VpnState};
pub use profile::{Node, Profile, Protocol};
pub use settings::{AppEntry, RouteMode, Settings, Theme};

/// Error returned to the client instead of a panic or a raw string.
///
/// Adjacently tagged (`{"kind": "...", "detail": ...}`), not internally
/// tagged: serde cannot serialise an *internally* tagged newtype variant that
/// contains a string, which would make almost every real error (`BadRequest`,
/// `Internal`, `Network`, `EngineStartFailed`, …) fail to encode. The reply
/// frame would then be dropped and the client would wait forever for an answer
/// that could never be written — only unit variants such as `NotActivated` were
/// deliverable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, thiserror::Error)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum ErrorCode {
    #[error("yêu cầu không hợp lệ: {0}")]
    BadRequest(String),
    #[error("phải kích hoạt thiết bị trước")]
    NotActivated,
    #[error("khoá không hợp lệ hoặc đã hết hạn")]
    InvalidKey,
    #[error("thiết bị đang chờ duyệt")]
    DevicePending,
    /// Máy này đã gắn với key khác. Chỉ admin mới mở được liên kết, nên khách
    /// gõ lại key bao nhiêu lần cũng vẫn lỗi; câu chữ phải dẫn thẳng tới hỗ trợ.
    #[error("máy này đã gắn với key khác, cần hỗ trợ gỡ binding")]
    DeviceBound,
    #[error("tài khoản đã bị khoá")]
    AccountLocked,
    #[error("đã hết hạn sử dụng")]
    Expired,
    /// The server no longer knows this session (401/403 on a token request):
    /// the database was reset, the lease expired, or the key was revoked. The
    /// only recovery is a fresh activation, so this is *not* retryable and the
    /// daemon must drop the dead token.
    #[error("phiên đăng nhập đã hết hạn hoặc bị thu hồi")]
    SessionExpired,
    /// Heartbeat failed longer than the server-provided grace window.
    #[error("mất kết nối máy chủ quá thời gian cho phép")]
    GraceExpired,
    #[error("không kết nối được máy chủ: {0}")]
    Network(String),
    #[error("máy chủ trả lỗi {status}: {message}")]
    Server { status: u16, message: String },
    #[error("không có node nào được chọn")]
    NoNodeSelected,
    #[error("engine chưa sẵn sàng")]
    EngineNotReady,
    #[error("engine khởi động thất bại: {0}")]
    EngineStartFailed(String),
    /// A tunnel operation failed in a way the caller can act on: the carrier
    /// refused a record, the session ran out of sequence numbers, or the
    /// backlog outgrew its ring. Distinct from [`ErrorCode::EngineStartFailed`] because
    /// retrying the same action will not help; something has to change (MTU,
    /// rekey, reconnect).
    #[error("lỗi đường hầm: {0}")]
    Tunnel(String),
    #[error("thao tác đang được thực hiện, thử lại sau")]
    Busy,
    #[error("hết thời gian chờ")]
    Timeout,
    #[error("không đủ quyền")]
    AccessDenied,
    #[error("không hỗ trợ: {0}")]
    Unsupported(String),
    #[error("lỗi nội bộ: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, ErrorCode>;

impl ErrorCode {
    /// Rewrite into a code an installed 2.0 client can parse.
    ///
    /// The contract this build ships is 2.0's, and the pipe accepts a 2.0 UI. A
    /// variant added here (`tunnel`) is a JSON object whose `"kind"` that UI's
    /// enum does not name, so deserialising the *reply* fails on the client and
    /// it treats the daemon as broken — an error would be reported by dropping
    /// the connection. Anything the older client cannot know about is therefore
    /// folded onto the nearest code it does, at the one place replies are built.
    pub fn for_ipc(self) -> ErrorCode {
        match self {
            ErrorCode::Tunnel(detail) => ErrorCode::EngineStartFailed(detail),
            // 2.0 không biết gì về binding bị chặn nên nó chỉ còn cách báo key lỗi;
            // DevicePending còn tệ hơn — khách sẽ ngồi chờ duyệt không bao giờ tới.
            ErrorCode::DeviceBound => ErrorCode::InvalidKey,
            other => other,
        }
    }
}

/// One request/response pair. `id` is chosen by the client and echoed back.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub command: Command,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    pub result: std::result::Result<Reply, ErrorCode>,
}

/// Successful payloads. `Unit` for commands that only produce events.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Unit,
    Pong {
        version: u32,
        service_version: String,
    },
    Nodes {
        nodes: Vec<Node>,
    },
    Snapshot(Box<Snapshot>),
    License(LicenseInfo),
    ProfileTest {
        ok: bool,
        latency_ms: Option<u32>,
        error: Option<String>,
    },
    Update(UpdateStatus),
    Diagnostics {
        path: String,
    },
    /// Result of [`Command::DiagnoseApp`].
    ///
    /// Carries the plain-language summary plus the machine-readable report, so
    /// the CLI can print the summary and a support engineer can read the detail
    /// without a second round trip.
    AppDiagnosis {
        /// The executable the report is about, e.g. `Viber.exe`.
        app: String,
        /// One-paragraph answer to "why does this app fail", already in
        /// Vietnamese: sing-box's own verdict, not a restatement of the log.
        summary: String,
        /// Every failed dial the engine logged, grouped by the process that
        /// caused it. Populated for the whole log, not only `app`, because a
        /// neighbouring process failing the same way is the evidence that the
        /// node is at fault rather than the app.
        report: AppDiagnosisReport,
    },
}

/// Machine-readable part of [`Reply::AppDiagnosis`].
///
/// Deliberately flat and string-typed at the leaves: this crosses the IPC
/// boundary into a report a support engineer reads, and a nested enum would
/// have to be re-explained by every consumer. The daemon already knows the
/// labels, so it sends them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppDiagnosisReport {
    /// `true` when sing-box named at least one process in its log. When false,
    /// the absence of failures for `app` proves nothing and the summary says so.
    pub attributed: bool,
    /// Total failed dials in the log, across every process.
    pub total_failures: u32,
    /// Machine-wide failed dials to public addresses.
    ///
    /// Distinct from the sum of [`Self::top_processes`], which is truncated:
    /// a summary that adds up the visible rows understates how much traffic
    /// actually failed.
    pub internet_failures: u32,
    /// Machine-wide failed dials that entered the tunnel.
    pub tunnel_failures: u32,
    /// Machine-wide failed dials that went `direct-out`.
    pub direct_failures: u32,
    /// Machine-wide tunnel failures caused by silence (timeout/reset) rather
    /// than a refusal: the number that can implicate the node.
    pub tunnel_blackhole_failures: u32,
    /// Failed dials that could not be attributed to a process.
    pub unattributed: u32,
    /// Log lines that looked like a dial failure but did not parse.
    ///
    /// Non-zero is a bug in the parser, not a user problem. Surfaced so it
    /// cannot hide: a parser that silently drops lines would make the report
    /// claim fewer failures than the engine logged, which is the false
    /// all-clear this tool exists to prevent.
    pub unparsed: u32,
    /// What `app` itself reached, in the order the engine logged it.
    pub app_endpoints: Vec<DiagnosedEndpoint>,
    /// TCP connections this app opened.
    ///
    /// Separated from [`Self::app_udp_flows`] because a TCP connect can be
    /// refused and a UDP datagram cannot: "no failures" over UDP means "nothing
    /// was there to fail", not "the media path worked".
    pub app_tcp_connections: u32,
    /// UDP flows this app opened, i.e. call media on a WireGuard node.
    pub app_udp_flows: u32,
    /// Streams that were established and then torn down.
    pub app_closed: Vec<DiagnosedClosure>,
    /// Failed dials to LAN or loopback peers.
    ///
    /// Reported as a count only. These are neighbours on the same network, so a
    /// failure is not the tunnel's fault; the number exists so the report can
    /// say "and N failures that have nothing to do with the VPN" rather than
    /// silently dropping them.
    pub local_failures: u32,
    /// Failures for `app`, worst target first.
    pub app_failures: Vec<DiagnosedFailure>,
    /// Other processes that failed against the same targets, which is what
    /// separates "this app is blocked" from "the node cannot reach anything".
    pub shared_targets: Vec<String>,
    /// Every process with at least one failed dial, worst first.
    ///
    /// Populated for the whole log regardless of `app`, so `why` with no
    /// argument can answer "what is failing on this machine" - the question a
    /// user who does not know which process owns their call app actually has.
    pub top_processes: Vec<DiagnosedProcess>,
}

/// One process in the worst-offender ranking.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosedProcess {
    pub process: String,
    /// Failed dials to public addresses. This is what the ranking sorts on.
    pub failures: u32,
    /// Failed dials through the tunnel specifically.
    ///
    /// The only number that can blame the node. `failures` includes
    /// `direct-out` traffic, which never touches the tunnel, so a timeout there
    /// is the user's own connection.
    pub tunnel_failures: u32,
    /// Failed dials that went `direct-out`, i.e. outside the tunnel.
    pub direct_failures: u32,
    /// Tunnel failures caused by silence (timeout/reset) rather than a refusal.
    ///
    /// The count that separates "the node is dropping traffic" from "the
    /// services are turning this exit IP away".
    pub tunnel_blackhole_failures: u32,
    /// Failed dials in total, including LAN and loopback peers.
    ///
    /// Sent as well because "0 internet failures but 343 LAN failures" is a
    /// different machine from "343 internet failures", and only the caller can
    /// tell whether the user cares about the local peer.
    pub total_failures_including_local: u32,
    /// Connections it opened, split by transport.
    pub tcp_connections: u32,
    pub udp_flows: u32,
    /// The public target it failed most often. Empty when it only failed
    /// locally, which is why such a process is not ranked at all.
    pub worst_target: String,
    pub worst_cause: String,
    pub worst_count: u32,
    /// Streams it closed after they were established, by cause label.
    pub closed: Vec<DiagnosedClosure>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosedEndpoint {
    pub target: String,
    pub outbound: String,
    pub outbound_type: String,
    pub attempts: u32,
    /// `true` for a UDP flow. Call media is UDP; signalling is TCP.
    pub udp: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosedFailure {
    pub target: String,
    /// Human label for the cause, already localised.
    pub cause: String,
    /// The action that would fix it, already localised.
    pub advice: String,
    pub count: u32,
    /// Outbound tag(s) the failing dials used.
    pub outbounds: Vec<String>,
    /// `true` when the same target failed with more than one cause.
    pub intermittent: bool,
    /// The engine's own wording, quoted so nothing is lost in translation.
    pub sample: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosedClosure {
    pub cause: String,
    pub count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LicenseInfo {
    pub key_hint: Option<String>,
    pub activated_at: Option<String>,
    pub expires_at: Option<String>,
    pub product: Option<String>,
    pub plan: Option<String>,
}

/// State of the in-app updater.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub available_version: Option<String>,
    pub release_notes_url: Option<String>,
    pub downloading: bool,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub ready_to_install: bool,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every variant, including the ones carrying a string.
    ///
    /// This exists because `ErrorCode` used to be internally tagged, which serde
    /// cannot *serialise* for newtype variants containing a string: the daemon
    /// silently dropped the reply frame and the client waited forever. A unit
    /// variant (`NotActivated`) worked, so the bug stayed invisible until a real
    /// error path was exercised.
    fn all_errors() -> Vec<ErrorCode> {
        vec![
            ErrorCode::BadRequest("x".into()),
            ErrorCode::NotActivated,
            ErrorCode::InvalidKey,
            ErrorCode::DevicePending,
            ErrorCode::DeviceBound,
            ErrorCode::AccountLocked,
            ErrorCode::Expired,
            ErrorCode::SessionExpired,
            ErrorCode::GraceExpired,
            ErrorCode::Network("y".into()),
            ErrorCode::Server {
                status: 500,
                message: "z".into(),
            },
            ErrorCode::NoNodeSelected,
            ErrorCode::EngineNotReady,
            ErrorCode::EngineStartFailed("w".into()),
            ErrorCode::Tunnel("v".into()),
            ErrorCode::Busy,
            ErrorCode::Timeout,
            ErrorCode::AccessDenied,
            ErrorCode::Unsupported("u".into()),
            ErrorCode::Internal("t".into()),
        ]
    }

    #[test]
    fn every_error_variant_roundtrips() {
        for error in all_errors() {
            let json = serde_json::to_string(&error)
                .unwrap_or_else(|e| panic!("không mã hoá được {error:?}: {e}"));
            let back: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, error);
        }
    }

    /// The `kind` strings an installed 2.0 client's enum accepts, copied from
    /// `292VPN-Rust/crates/proto/src/lib.rs` rather than derived from this crate.
    ///
    /// This is the whole reason the list is hardcoded: a test that computed it
    /// from `ErrorCode` would pass whenever a variant is added here, which is
    /// exactly the change that breaks an old client.
    const V2_KINDS: &[&str] = &[
        "bad_request",
        "not_activated",
        "invalid_key",
        "device_pending",
        "account_locked",
        "expired",
        "session_expired",
        "grace_expired",
        "network",
        "server",
        "no_node_selected",
        "engine_not_ready",
        "engine_start_failed",
        "kill_switch_unavailable",
        "busy",
        "timeout",
        "access_denied",
        "unsupported",
        "internal",
    ];

    #[test]
    fn every_reply_parses_as_a_2_0_client_would_read_it() {
        for error in all_errors() {
            let wire = error.for_ipc();
            let json = serde_json::to_value(&wire).expect("mã hoá được");
            let kind = json
                .get("kind")
                .and_then(|v| v.as_str())
                .expect("kind phải là chuỗi");
            assert!(
                V2_KINDS.contains(&kind),
                "{wire:?} phát kind \"{kind}\" mà client 2.0 không có trong enum \
                 — thêm variant thì phải map nó trong ErrorCode::for_ipc"
            );
        }
    }

    #[test]
    fn the_new_code_is_folded_before_it_reaches_the_wire() {
        let json = serde_json::to_value(ErrorCode::Tunnel("record vượt ngân sách".into()))
            .expect("mã hoá được");
        assert_eq!(json.get("kind").and_then(|v| v.as_str()), Some("tunnel"));
        let folded = ErrorCode::Tunnel("record vượt ngân sách".into()).for_ipc();
        assert_eq!(
            folded,
            ErrorCode::EngineStartFailed("record vượt ngân sách".into()),
            "phải đổi kind chứ không mất chi tiết"
        );
        let json = serde_json::to_value(&folded).expect("mã hoá được");
        assert_eq!(
            json.get("kind").and_then(|v| v.as_str()),
            Some("engine_start_failed")
        );
        assert_eq!(
            json.get("detail").and_then(|v| v.as_str()),
            Some("record vượt ngân sách")
        );
    }

    #[test]
    fn an_error_reply_survives_the_wire_frame() {
        // The failure mode was in `Response`, not in `ErrorCode` on its own: the
        // frame is written as a whole, and a serialisation error there produced
        // no bytes at all.
        let response = Response {
            id: 3,
            result: Err(ErrorCode::NotActivated),
        };
        let json = serde_json::to_string(&response).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        assert!(matches!(back.result, Err(ErrorCode::NotActivated)));

        let response = Response {
            id: 4,
            result: Err(ErrorCode::Internal("boom".into())),
        };
        let json = serde_json::to_string(&response).expect("lỗi có chuỗi phải mã hoá được");
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(back.result.unwrap_err(), ErrorCode::Internal("boom".into()));
    }
}
