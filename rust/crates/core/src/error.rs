/// Errors that can occur while turning a profile into a sing-box config.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// The URL scheme is not one we can parse.
    #[error("giao thức không hỗ trợ: {0}")]
    UnsupportedScheme(String),
    /// Structurally invalid link.
    #[error("link không hợp lệ: {0}")]
    InvalidLink(String),
    #[error("thiếu thành phần bắt buộc: {0}")]
    MissingField(&'static str),
    #[error("cổng không hợp lệ: {0}")]
    InvalidPort(String),
    /// `mport` and `ports` disagreed.
    #[error("mport và ports mâu thuẫn")]
    ConflictingPorts,
    #[error("hop_interval không hợp lệ: {0}")]
    InvalidDuration(String),
    #[error("hop_interval chỉ dùng được khi có server ports")]
    HopIntervalWithoutPorts,
    #[error("WireGuard config lỗi: {0}")]
    WireGuardConfig(String),
    #[error("không tìm thấy endpoint")]
    NoEndpoint,
    /// A MIRAGE-X tunnel endpoint was supplied for a profile that is not a
    /// `mirage://` node (or the reverse). The two cannot be mixed: the tunnel is the
    /// only thing that can carry the profile, and nothing else can use it.
    #[error("profile không phải mirage:// nhưng có endpoint MIRAGE-X")]
    MirageMismatch,
    /// A `mirage://` link reached the sing-box outbound parser.
    #[error("mirage:// không phải outbound sing-box, hãy dùng tunnel")]
    MirageNotOutbound,
}

impl From<url::ParseError> for BuildError {
    fn from(e: url::ParseError) -> Self {
        BuildError::InvalidLink(e.to_string())
    }
}
