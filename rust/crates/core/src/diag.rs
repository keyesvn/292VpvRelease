//! Why a call app's traffic fails: classify sing-box's own dial errors.
//!
//! # The problem this solves
//!
//! A user reports "Viber/WhatsApp báo kết nối yếu, không gọi được". From the
//! client there are at least four different failures that all look the same in
//! the UI, and they need opposite fixes:
//!
//! | Failure | Where it is | What fixes it |
//! |---|---|---|
//! | the tunnel refused the TCP connect | the peer, at the far end | a different node |
//! | the destination refused it | the remote service | wait, or the node's IP is blocked |
//! | nothing came back | a firewall between node and service | a different node |
//! | the rule sent it somewhere UDP cannot go | our own config | a config change |
//!
//! Asking the user which one it was is not possible, and guessing from a
//! screenshot is what produced three wrong conclusions once already. So the
//! daemon reads the one place that *does* distinguish them: sing-box's stderr,
//! where `connection: open connection to H:P using outbound/T[T]: <cause>` is
//! logged for every failed dial and the cause is Go's own error text.
//!
//! # Why stderr and not the SOCKS5 reply
//!
//! Measured against sing-box 1.14: a dial that is actively refused and a dial
//! that is blackholed both answer the SOCKS5 client with `0x01`
//! `general failure`. The reply code cannot tell "the peer said no" from "no
//! answer at all", which are exactly the two cases a support engineer needs to
//! separate. The Clash API is no better: a failed `.../delay` probe is an HTTP
//! 503 with an empty body. Only the stderr line carries the cause.
//!
//! # What this module deliberately does not do
//!
//! It does not decide whether the *node* is bad. It reports what each layer
//! said: which outbound was used, which rule matched, what the dial's cause
//! was. A verdict on the node belongs to a follow-up probe, not to a parser
//! reading a log it cannot re-run.

use std::collections::BTreeMap;
use std::fmt;

/// How an established stream ended, which is what "kết nối yếu" actually is.
///
/// A call that connects and then drops mid-conversation is a different bug from
/// one that never connects: the first is a stream torn down after the fact, the
/// second never had a stream. The field log had 114 `forcibly closed by the
/// remote host` and 132 `aborted by the software in your host machine` lines
/// that the first version of this module silently dropped, which would have
/// reported "no failures" for an app whose calls were dropping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClosedCause {
    /// `An existing connection was forcibly closed by the remote host` - the
    /// far end sent RST after the stream was up. A DPI middlebox, a load
    /// balancer draining a backend, or the service rate-limiting.
    ResetByPeer,
    /// `An established connection was aborted by the software in your host
    /// machine` - the local process closed it. Not a network fault, so a report
    /// that blamed the node for this would send the user the wrong way.
    LocalAbort,
    /// Anything else.
    Other,
}

impl ClosedCause {
    pub fn classify(text: &str) -> Self {
        let lower = text.to_ascii_lowercase();
        if lower.contains("forcibly closed") || lower.contains("reset by peer") {
            return ClosedCause::ResetByPeer;
        }
        if lower.contains("aborted by the software") {
            return ClosedCause::LocalAbort;
        }
        ClosedCause::Other
    }

    pub fn label(self) -> &'static str {
        match self {
            ClosedCause::ResetByPeer => "bị đích ngắt giữa luồng (RST)",
            ClosedCause::LocalAbort => "ứng dụng tự đóng (không phải lỗi mạng)",
            ClosedCause::Other => "đóng luồng không rõ lý do",
        }
    }
}

/// A single failed dial as sing-box logged it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialFailure {
    /// `host:port` exactly as sing-box printed it.
    pub target: String,
    /// Outbound tag the rule chose, e.g. `proxy-out`, `voip-out`, `direct-out`.
    pub outbound: String,
    /// Outbound type in brackets, e.g. `vless`, `wireguard`, `socks`, `direct`.
    pub outbound_type: String,
    /// Go's error text after the colon, untrimmed of detail.
    pub cause: DialCause,
}

/// The categories Go's dial errors collapse into, which is what a fix depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DialCause {
    /// `connectex: No connection could be made because the target machine
    /// actively refused it` / `connect: connection refused`.
    ///
    /// Something answered the SYN with RST. Either the service is down, or the
    /// address the node resolved is one the service does not serve. Before
    /// blaming the node, check that the *node* can reach it.
    Refused,
    /// `i/o timeout`, `context deadline exceeded`, `TLS handshake timeout`.
    ///
    /// The SYN went out and nothing came back. From a datacenter address this
    /// is usually an ingress firewall that drops, or the service geo-blocking
    /// the node's country/ASN.
    Timeout,
    /// `reset by peer`, `forcibly closed by the remote host`.
    ///
    /// The connection was established and then torn down. Distinct from a
    /// refusal: the service *did* accept and then changed its mind, which is
    /// what a DPI middlebox or a rate limiter looks like.
    Reset,
    /// `no such host`, `server misbehaving`, `DNS`.
    ///
    /// The name never became an address. A tunnel-side DNS failure, not a
    /// reachability one.
    Dns,
    /// `no route to host`, `network is unreachable`, `host is unreachable`.
    Routing, 
    /// Anything else, kept verbatim so an unrecognised failure still shows up
    /// instead of being silently counted as "unknown".
    Other,
}

impl DialCause {
    /// Classify Go's error text.
    ///
    /// Ordered, and the order is the point: `connectex: No connection could be
    /// made ... refused` also contains `connection`, and a TLS timeout message
    /// can contain the word `connect`, so the most specific marker has to win.
    pub fn classify(text: &str) -> Self {
        let lower = text.to_ascii_lowercase();
        // Refusal first: it is the only cause the *service* stated explicitly.
        // Three spellings, all real: Go's own `dial tcp ...: connection refused`,
        // its Windows form `connectex: No connection could be made ...`, and the
        // `connect tcp H:P: connection was refused` that sing-box's wireguard
        // outbound produced in the UAE field log. That last one is why a naive
        // `contains("connection refused")` misses the single most reported case.
        if lower.contains("refused") {
            return DialCause::Refused;
        }
        if lower.contains("reset by peer") || lower.contains("forcibly closed") {
            return DialCause::Reset;
        }
        if lower.contains("no such host")
            || lower.contains("server misbehaving")
            || lower.contains("lookup ")
            || lower.contains("dns")
        {
            return DialCause::Dns;
        }
        if lower.contains("no route to host")
            || lower.contains("network is unreachable")
            || lower.contains("host is unreachable")
        {
            return DialCause::Routing;
        }
        // Timeout last: "i/o timeout" is also what a refused-and-dropped
        // handshake reports, but if the specific strings above did not match
        // then nothing answered, and that is the honest reading.
        if lower.contains("timeout") || lower.contains("deadline exceeded") {
            return DialCause::Timeout;
        }
        DialCause::Other
    }

    /// Vietnamese label for the UI and the CLI, one line.
    pub fn label(self) -> &'static str {
        match self {
            DialCause::Refused => "bị đích từ chối (Connection refused)",
            DialCause::Timeout => "không có phản hồi (timeout)",
            DialCause::Reset => "bị ngắt giữa chừng (reset)",
            DialCause::Dns => "không phân giải được tên (DNS)",
            DialCause::Routing => "không có đường tới đích",
            DialCause::Other => "lỗi khác",
        }
    }

    /// What to do about it, in the terms a support engineer can act on.
    ///
    /// Kept next to the label so a new cause cannot be added without stating
    /// its remedy, which is the whole reason this type exists.
    pub fn advice(self) -> &'static str {
        match self {
            DialCause::Refused => {
                "Dịch vụ từ chối kết nối: hoặc máy chủ đích đang đóng cửa, hoặc IP thoát của node \
                 không được dịch vụ đó phục vụ. Thử node khác để phân biệt."
            }
            DialCause::Timeout => {
                "Không có phản hồi: gói tin đi nhưng không về. Thường là tường lửa của dịch vụ chặn \
                 dải IP datacenter, hoặc node bị chặn ở nước đích. Thử node khác."
            }
            DialCause::Reset => {
                "Kết nối được thiết lập rồi bị ngắt: giống DPI hoặc giới hạn tần suất ở phía dịch vụ. \
                 Thử node khác hoặc bật tunnelling toàn bộ."
            }
            DialCause::Dns => {
                "Phân giải DNS thất bại chứ không phải kết nối: kiểm tra DNS của node. Lỗi này không \
                 chứng minh dịch vụ bị chặn."
            }
            DialCause::Routing => {
                "Không có đường tới đích: định tuyến của node sai, không phải dịch vụ từ chối."
            }
            DialCause::Other => "Xem chi tiết gốc trong log của sing-box.",
        }
    }
}

impl fmt::Display for DialCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Extract a [`DialFailure`] from one sing-box stderr line, if it is one.
///
/// The line shape, measured against 1.14 with `--disable-color`:
///
/// ```text
/// ERROR[0003] [698992848 20ms] connection: open connection to dead.test:80 \
///   using outbound/socks[dead-out]: dial tcp 127.0.0.1:1: connectex: No \
///   connection could be made because the target machine actively refused it.
/// ```
///
/// With colour enabled the same line carries ANSI escapes around the logger id
/// and the elapsed time; those are stripped first so a log copied out of a
/// terminal parses the same as one from a file.
pub fn parse_dial_failure(line: &str) -> Option<DialFailure> {
    let clean = strip_ansi(line);
    let marker = "connection: open connection to ";
    let start = clean.find(marker)?;
    let rest = &clean[start + marker.len()..];

    // `H:P using outbound/T[T]: cause`. `host:port` cannot contain a space, so
    // splitting on the first ` using ` is unambiguous even for a bracketed
    // IPv6 literal - `[::1]:443 using ...`.
    let (target, rest) = rest.split_once(" using outbound/")?;
    let (head, cause) = rest.split_once("]: ")?;
    let (outbound_type, outbound) = head.split_once('[')?;

    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    Some(DialFailure {
        target: target.to_string(),
        outbound: outbound.trim().to_string(),
        outbound_type: outbound_type.trim().to_string(),
        cause: DialCause::classify(cause),
    })
}

/// Remove ANSI SGR escapes so a line from a terminal parses like one from a file.
///
/// Hand-rolled rather than a dependency: the sequences sing-box emits are
/// `ESC [ ... m`, and a regex or crate for one escape class is not worth the
/// supply-chain surface in a binary that runs as a service.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // Skip `[`, the parameter bytes, and the final letter.
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// One target host:port and every failure recorded against it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetFailures {
    pub failures: u32,
    /// Outbound tags seen for this target, with counts.
    pub outbounds: BTreeMap<String, u32>,
    /// Causes seen for this target, with counts. More than one cause for the
    /// same target is itself a finding: it means the failure is intermittent,
    /// not a permanent block.
    pub causes: BTreeMap<DialCause, u32>,
    /// One verbatim cause string, so the report can quote the original.
    pub sample: String,
}

impl TargetFailures {
    /// The cause seen most often, which is the one worth reporting first.
    pub fn dominant_cause(&self) -> Option<DialCause> {
        self.causes
            .iter()
            .max_by_key(|(cause, count)| (**count, std::cmp::Reverse(**cause)))
            .map(|(cause, _)| *cause)
    }

    /// The outbound most of this target's attempts used.
    pub fn dominant_outbound(&self) -> Option<&str> {
        self.outbounds
            .iter()
            .max_by_key(|(tag, count)| (**count, std::cmp::Reverse(*tag)))
            .map(|(tag, _)| tag.as_str())
    }

    /// `true` when the traffic was inside the tunnel.
    ///
    /// This is the difference between two timeouts that read identically. A
    /// timeout for `direct-out` is the user's own ISP or a service blocking their
    /// home IP; a timeout for `proxy-out` is the node. The field log has both -
    /// Telegram goes `direct-out`, WPS goes through the node - and a verdict that
    /// merged them would tell the user to change node when Telegram was failing
    /// on their own connection.
    pub fn went_through_tunnel(&self) -> bool {
        match self.dominant_outbound() {
            // No outbound recorded: a dial failure always names one, so this is
            // an unattributed line and must not be counted as node evidence.
            None | Some("") => false,
            Some("direct-out") => false,
            Some(_) => true,
        }
    }

    /// `true` when the same target failed with more than one distinct cause.
    ///
    /// This is the difference between "the service blocks this node" and "the
    /// link to the service is flaky", and a report that hides it would send the
    /// user to change nodes when the node was never the problem.
    pub fn is_intermittent(&self) -> bool {
        self.causes.len() > 1
    }
}

/// An endpoint the app actually reached, whether or not it failed.
///
/// This is the part that makes a report actionable: "Viber talked to
/// `52.0.252.79` on 4244 and 443, and every attempt was refused" names the
/// service. A count of failures alone cannot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Endpoint {
    pub target: String,
    /// Outbound tag the rule chose for this endpoint (`proxy-out`, `voip-out`,
    /// `direct-out`). Empty when the log line carried no outbound.
    pub outbound: String,
    /// Outbound type in brackets, e.g. `wireguard`, `vless`, `direct`.
    pub outbound_type: String,
    /// How many connections went to this endpoint.
    pub attempts: u32,
    /// `true` for a UDP flow.
    ///
    /// Call media is UDP while the signalling that rings the phone is TCP, and
    /// the two fail differently: a UDP flow cannot be refused (there is no
    /// handshake to answer RST), so "no dial failure" on a UDP-only app is not
    /// evidence that the call audio worked. Merging the two would let a report
    /// say "no errors" about the half that has no error to report.
    pub udp: bool,
}

/// What one process did, across the whole log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessTraffic {
    pub process: String,
    /// Every endpoint this process reached, ordered by attempts descending.
    pub endpoints: Vec<Endpoint>,
    /// Established streams torn down before they finished.
    pub closed: BTreeMap<ClosedCause, u32>,
}

impl ProcessTraffic {
    /// Total established connections seen for this process.
    pub fn attempts(&self) -> u32 {
        self.endpoints.iter().map(|e| e.attempts).sum()
    }

    /// Connections carried over TCP.
    pub fn tcp_attempts(&self) -> u32 {
        self.endpoints
            .iter()
            .filter(|e| !e.udp)
            .map(|e| e.attempts)
            .sum()
    }

    /// Flows carried over UDP.
    ///
    /// Non-zero matters for a call app: it means the media path was exercised,
    /// and it means the absence of a `connection was refused` line is expected
    /// rather than reassuring.
    pub fn udp_attempts(&self) -> u32 {
        self.endpoints
            .iter()
            .filter(|e| e.udp)
            .map(|e| e.attempts)
            .sum()
    }

    /// Mixed relationships between this process and each of its endpoints.
    ///
    /// Answers "is this app going through the tunnel" without the user needing
    /// to know what `proxy-out` means.
    pub fn split_by_route(&self) -> BTreeMap<String, u32> {
        let mut out: BTreeMap<String, u32> = BTreeMap::new();
        for endpoint in &self.endpoints {
            let key = if endpoint.outbound.is_empty() {
                "chưa gán outbound".to_string()
            } else {
                endpoint.outbound.clone()
            };
            *out.entry(key).or_insert(0) += endpoint.attempts;
        }
        out
    }
}

/// Where a failed target lives, which decides whether a failure says anything
/// about the VPN at all.
///
/// This is the difference between two reports that look similar and mean
/// opposite things. The field log has 345 `svchost.exe` failures to
/// `10.144.131.3:7680` - Windows Delivery Optimization talking to a peer on the
/// same LAN, correctly routed `direct-out`. Counting those as tunnel problems
/// made the node look broken when it was not, which is exactly the wrong
/// conclusion a diagnostic tool must not produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetScope {
    /// A public address: whatever happened here is about the path through the
    /// node or the service at the far end.
    Internet,
    /// RFC1918 / CGNAT / link-local: a LAN peer. The tunnel is not involved
    /// even when the rule is `proxy-out`, because the destination is local.
    Local,
    /// `127.0.0.0/8`, `::1`. A loopback failure is some local service being
    /// down, never a routing problem.
    Loopback,
    /// Not an address at all (a hostname the parser kept, or junk).
    Unknown,
}

impl TargetScope {
    /// `true` when a failure here is evidence about the VPN itself.
    pub fn is_internet(self) -> bool {
        matches!(self, TargetScope::Internet)
    }

    pub fn label(self) -> &'static str {
        match self {
            TargetScope::Internet => "internet",
            TargetScope::Local => "mạng nội bộ",
            TargetScope::Loopback => "máy cục bộ",
            TargetScope::Unknown => "không xác định",
        }
    }
}

/// Classify `H:P` / `H` by address range.
///
/// Hostnames return [`TargetScope::Unknown`]: resolving a name to decide its
/// scope would need DNS in a pure parser, and guessing from a suffix
/// (`.local`) would misclassify a public name.
pub fn target_scope(target: &str) -> TargetScope {
    // A bare address parses as-is. This must be tried first: `fe80::1` ends in
    // `:1`, which looks exactly like a port, and stripping it leaves `fe80:`
    // which is not an address - misreporting a link-local peer as unknown.
    if let Ok(addr) = target.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        return scope_of(addr);
    }
    let host = match target.rsplit_once(':') {
        // `[::1]:443` and `1.2.3.4:443`; only treat the tail as a port when it is
        // numeric, so a bare IPv6 literal is not cut in half.
        Some((head, port))
            if !port.is_empty()
                && port.len() <= 5
                && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            head.trim_matches(['[', ']'])
        }
        _ => target.trim_matches(['[', ']']),
    };

    match host.parse::<std::net::IpAddr>() {
        Ok(addr) => scope_of(addr),
        Err(_) => TargetScope::Unknown,
    }
}

fn scope_of(addr: std::net::IpAddr) -> TargetScope {
    match addr {
        std::net::IpAddr::V4(v4) => {
            if v4.is_loopback() {
                TargetScope::Loopback
            } else if v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                // 100.64.0.0/10 is CGNAT, which `is_private` does not cover and
                // `199.19.53.1` style carrier space is not private either. A
                // CGNAT peer is a local network in every way that matters here.
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
            {
                TargetScope::Local
            } else {
                TargetScope::Internet
            }
        }
        std::net::IpAddr::V6(v6) => {
            let octets = v6.octets();
            if v6.is_loopback() {
                TargetScope::Loopback
            } else if v6.is_unspecified()
                // fc00::/7
                || (octets[0] & 0xfe) == 0xfc
                // fe80::/10
                || (octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80)
            {
                TargetScope::Local
            } else if let Some(v4) = v6.to_ipv4_mapped() {
                // `::ffff:192.168.1.1` is a LAN peer wearing an IPv6 hat.
                scope_of(std::net::IpAddr::V4(v4))
            } else {
                TargetScope::Internet
            }
        }
    }
}

/// Failures grouped by the process that caused them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessFailures {
    /// Executable name only (`Viber.exe`), because the full path differs per
    /// install and is not what the user recognises.
    pub process: String,
    pub total: u32,
    pub targets: BTreeMap<String, TargetFailures>,
}

impl ProcessFailures {
    /// Failed dials whose target was a public address.
    ///
    /// The number a report should lead with. `total` includes LAN peers and
    /// loopback, which failing is normal and says nothing about the node.
    pub fn internet_failures(&self) -> u32 {
        self.targets
            .iter()
            .filter(|(target, _)| target_scope(target).is_internet())
            .map(|(_, detail)| detail.failures)
            .sum()
    }

    /// Failed dials through the tunnel, to public addresses only.
    ///
    /// The only count that can implicate the node. Traffic that went
    /// `direct-out` never entered the tunnel, so its failures belong to the
    /// user's own connection or the service.
    pub fn tunnel_failures(&self) -> u32 {
        self.targets
            .iter()
            .filter(|(target, detail)| {
                target_scope(target).is_internet() && detail.went_through_tunnel()
            })
            .map(|(_, detail)| detail.failures)
            .sum()
    }

    /// Failed dials that bypassed the tunnel.
    ///
    /// Content reached over `direct-out` is not the VPN's traffic, so its
    /// failures are reported separately instead of inflating the denominator.
    pub fn direct_failures(&self) -> u32 {
        self.internet_failures()
            .saturating_sub(self.tunnel_failures())
    }

    /// Causes of the failures that entered the tunnel, counted.
    ///
    /// The per-cause breakdown of [`Self::tunnel_failures`]. Reporting a verdict
    /// from a label string ("does this text say timeout?") breaks the moment the
    /// wording changes; counting the parsed cause does not.
    pub fn tunnel_causes(&self) -> BTreeMap<DialCause, u32> {
        let mut out: BTreeMap<DialCause, u32> = BTreeMap::new();
        for (target, detail) in &self.targets {
            if !target_scope(target).is_internet() || !detail.went_through_tunnel() {
                continue;
            }
            for (cause, count) in &detail.causes {
                *out.entry(*cause).or_insert(0) += count;
            }
        }
        out
    }

    /// Tunnel failures caused by silence rather than a refusal.
    ///
    /// Timeouts and resets are the causes that implicate the path: something
    /// dropped the packets or tore the stream down. A refusal is the far end
    /// answering "no", which is a service-side decision, not a broken tunnel.
    pub fn tunnel_blackholes(&self) -> u32 {
        self.tunnel_causes()
            .into_iter()
            .filter(|(cause, _)| matches!(cause, DialCause::Timeout | DialCause::Reset))
            .map(|(_, count)| count)
            .sum()
    }

    /// Public targets only, worst first.
    ///
    /// A LAN peer cannot be "fixed by changing node", so offering it as the
    /// worst target would send the user the wrong way.
    pub fn worst_internet_targets(&self, limit: usize) -> Vec<(&str, &TargetFailures)> {
        let mut all: Vec<(&str, &TargetFailures)> = self
            .targets
            .iter()
            .filter(|(target, _)| target_scope(target).is_internet())
            .map(|(target, failures)| (target.as_str(), failures))
            .collect();
        all.sort_by(|a, b| b.1.failures.cmp(&a.1.failures).then_with(|| a.0.cmp(b.0)));
        all.truncate(limit);
        all
    }

    /// Worst target first, by failure count.
    pub fn worst_targets(&self, limit: usize) -> Vec<(&str, &TargetFailures)> {
        let mut all: Vec<(&str, &TargetFailures)> = self
            .targets
            .iter()
            .map(|(target, failures)| (target.as_str(), failures))
            .collect();
        all.sort_by(|a, b| b.1.failures.cmp(&a.1.failures).then_with(|| a.0.cmp(b.0)));
        all.truncate(limit);
        all
    }
}

/// The full picture: every process, its targets, and what each layer said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FailureReport {
    /// Ordered by total failures, worst first, so a report never buries the
    /// process the user actually complained about.
    pub processes: Vec<ProcessFailures>,
    /// Dial failures whose process could not be determined, e.g. a line that
    /// arrived before the process attribution did.
    pub unattributed: u32,
    /// Lines that looked like a dial failure but did not parse.
    ///
    /// Non-zero is a bug in [`parse_dial_failure`], not a user problem, and it
    /// is reported rather than dropped so it cannot hide indefinitely.
    pub unparsed: u32,
}

impl FailureReport {
    pub fn is_empty(&self) -> bool {
        self.processes.is_empty() && self.unattributed == 0
    }

    /// Total failed dials across every process.
    pub fn total(&self) -> u32 {
        self.processes.iter().map(|p| p.total).sum::<u32>() + self.unattributed
    }

    /// Failed dials to public addresses, over every process.
    ///
    /// A machine-wide counterpart to [`ProcessFailures::internet_failures`].
    /// Summing only the ranked processes would undercount: the ranking is
    /// truncated, so "N failures went direct" has to be measured over `self`.
    pub fn internet_failures(&self) -> u32 {
        self.processes.iter().map(|p| p.internet_failures()).sum()
    }

    /// Failed dials that entered the tunnel, over every process.
    pub fn tunnel_failures(&self) -> u32 {
        self.processes.iter().map(|p| p.tunnel_failures()).sum()
    }

    /// Failed dials that bypassed the tunnel, over every process.
    pub fn direct_failures(&self) -> u32 {
        self.internet_failures()
            .saturating_sub(self.tunnel_failures())
    }

    /// The process to lead with.
    pub fn worst_process(&self) -> Option<&ProcessFailures> {
        self.processes.first()
    }
}

/// Everything the analyser extracts from one sing-box log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Analysis {
    /// Failed dials, grouped by process.
    pub failures: FailureReport,
    /// What each process reached and how its streams ended, ordered by
    /// connection count descending.
    pub traffic: Vec<ProcessTraffic>,
    /// `true` when the log has process attribution at all.
    ///
    /// A v1 log has it; a bare `sing-box run` without process-aware rules does
    /// not. Reporting "no failures for Viber" from a log that never named a
    /// process would be a false all-clear, so the report says so.
    pub attributed: bool,
}

/// Build both reports from sing-box stderr in one pass.
///
/// # Process attribution
///
/// sing-box logs `inbound connection to <dst>`, `found process path: <path>` and
/// `outbound connection to <dst>` on separate lines that share a connection id
/// (`LEVEL[line-counter] [conn-id elapsed] ...`). The attribution therefore has
/// to be joined on that id, which is why this takes the whole log rather than
/// one line at a time.
///
/// A dial failure is reported even when no process line was seen for it: "three
/// hundred refusals to one Viber NLB" answers "why does Viber not work" whether
/// or not the exe name was captured. It is counted in
/// [`FailureReport::unattributed`] rather than silently attributed to a guess.
pub fn analyse(stderr: &str) -> Analysis {
    /// Per-connection state.
    #[derive(Default)]
    struct Flow {
        /// Index into the interned process-name table.
        ///
        /// An index, not a `&'static str`: the earlier version leaked one
        /// string per `found process path` line - i.e. per connection, forever -
        /// which is fine for a one-shot CLI run and a growing heap for a daemon
        /// that is asked to diagnose after every call.
        process: Option<usize>,
        /// Latest `inbound ... to H:P` seen for this connection.
        target: Option<String>,
        /// `true` when the destination came from a UDP form of the line.
        udp: bool,
        outbound: Option<(String, String)>,
        closed: Option<ClosedCause>,
    }

    let mut flows: BTreeMap<String, Flow> = BTreeMap::new();
    // Collected before grouping because a dial line can precede or follow the
    // process line for the same flow, and both orders occur in the field.
    let mut pending: Vec<(Option<String>, DialFailure, String)> = Vec::new();
    let mut unparsed = 0u32;
    // Interned so a path repeated by every connection of one process is stored
    // once, in a table that dies with the analysis.
    let mut names: Vec<String> = Vec::new();
    let mut name_index: BTreeMap<String, usize> = BTreeMap::new();

    for line in stderr.lines() {
        let clean = strip_ansi(line);
        let key = connection_key(&clean);

        if let Some(path) = clean.split("found process path: ").nth(1) {
            if let Some(key) = key {
                if let Some(name) = executable_name(path) {
                    let idx = match name_index.get(&name) {
                        Some(&idx) => idx,
                        None => {
                            let idx = names.len();
                            names.push(name.clone());
                            name_index.insert(name, idx);
                            idx
                        }
                    };
                    flows.entry(key).or_default().process = Some(idx);
                }
            }
            continue;
        }

        if clean.contains("connection: open connection to ") {
            match parse_dial_failure(&clean) {
                Some(failure) => pending.push((key, failure, clean.clone())),
                None => unparsed += 1,
            }
            continue;
        }

        let Some(key) = key else { continue };
        let flow = flows.entry(key).or_default();

        // `inbound/tun[tun-in]: inbound connection to H:P` and the packet form
        // `router: pre-match: forward udp connection from SRC to H:P`.
        if flow.target.is_none() {
            if let Some((target, udp)) = inbound_target(&clean) {
                flow.target = Some(target);
                flow.udp = udp;
            }
        }
        // `outbound/wireguard[proxy-out]: outbound connection to H:P`
        if flow.outbound.is_none() {
            if let Some(pair) = outbound_tag(&clean) {
                flow.outbound = Some(pair);
            }
        }
        if clean.contains("connection upload closed") || clean.contains("connection download closed")
        {
            flow.closed = Some(ClosedCause::classify(&clean));
        }
    }

    // ---- failures ---------------------------------------------------------
    let mut by_process: BTreeMap<String, ProcessFailures> = BTreeMap::new();
    let mut unattributed = 0u32;
    for (key, failure, raw) in pending {
        let process = key
            .as_deref()
            .and_then(|k| flows.get(k))
            .and_then(|f| f.process)
            .and_then(|idx| names.get(idx))
            .cloned();
        let Some(process) = process else {
            unattributed += 1;
            continue;
        };
        let entry = by_process
            .entry(process.clone())
            .or_insert_with(|| ProcessFailures {
                process,
                ..Default::default()
            });
        entry.total += 1;
        let target = entry.targets.entry(failure.target.clone()).or_default();
        target.failures += 1;
        *target.outbounds.entry(failure.outbound.clone()).or_insert(0) += 1;
        *target.causes.entry(failure.cause).or_insert(0) += 1;
        if target.sample.is_empty() {
            target.sample = cause_sample(&raw);
        }
    }

    let mut processes: Vec<ProcessFailures> = by_process.into_values().collect();
    processes.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.process.cmp(&b.process)));

    // ---- traffic ----------------------------------------------------------
    //
    // Endpoints are counted once per (process, target, outbound, type) tuple, so
    // a process that opened 24 connections to one WhatsApp CDN address reads as
    // one endpoint with 24 attempts, not 24 endpoints with one each.
    let mut traffic: BTreeMap<String, ProcessTraffic> = BTreeMap::new();
    let mut attributed = false;
    let mut endpoint_index: BTreeMap<(String, String, String, String, bool), usize> =
        BTreeMap::new();

    for flow in flows.values() {
        let Some(idx) = flow.process else { continue };
        let Some(process) = names.get(idx) else { continue };
        attributed = true;
        let process = process.as_str();
        let entry = traffic
            .entry(process.to_string())
            .or_insert_with(|| ProcessTraffic {
                process: process.to_string(),
                ..Default::default()
            });
        if let Some(cause) = flow.closed {
            *entry.closed.entry(cause).or_insert(0) += 1;
        }
        let Some(target) = flow.target.as_ref() else {
            continue;
        };
        let (outbound, outbound_type) = flow
            .outbound
            .clone()
            .unwrap_or_else(|| (String::new(), String::new()));
        let key = (
            process.to_string(),
            target.clone(),
            outbound.clone(),
            outbound_type.clone(),
            flow.udp,
        );
        match endpoint_index.get(&key) {
            Some(&idx) => entry.endpoints[idx].attempts += 1,
            None => {
                endpoint_index.insert(key, entry.endpoints.len());
                entry.endpoints.push(Endpoint {
                    target: target.clone(),
                    outbound,
                    outbound_type,
                    attempts: 1,
                    udp: flow.udp,
                });
            }
        }
    }

    let mut traffic: Vec<ProcessTraffic> = traffic.into_values().collect();
    for process in &mut traffic {
        process
            .endpoints
            .sort_by(|a, b| b.attempts.cmp(&a.attempts).then_with(|| a.target.cmp(&b.target)));
    }
    traffic.sort_by(|a, b| {
        b.attempts()
            .cmp(&a.attempts())
            .then_with(|| a.process.cmp(&b.process))
    });

    Analysis {
        failures: FailureReport {
            processes,
            unattributed,
            unparsed,
        },
        traffic,
        attributed,
    }
}

/// A destination from an inbound line, with the transport it arrived on.
///
/// The `udp` flag is not cosmetic: it decides whether "no dial failure" can be
/// said at all, because a UDP flow has no refusal to log.
fn inbound_target(clean: &str) -> Option<(String, bool)> {
    // The `forward` forms are `... from SRC to DST via outbound/...`, and for a
    // UDP flow the destination often has no port (`57.144.45.54`), so a
    // host-with-port requirement would drop every UDP media flow.
    if let Some(rest) = clean.split("forward udp connection from ").nth(1) {
        let dst = rest.split(" to ").nth(1)?;
        let dst = dst.split(" via ").next()?.trim();
        return is_host(dst).then(|| (dst.to_string(), true));
    }
    if let Some(rest) = clean.split("forward tcp connection from ").nth(1) {
        let dst = rest.split(" to ").nth(1)?;
        let dst = dst.split(" via ").next()?.trim();
        return is_host(dst).then(|| (dst.to_string(), false));
    }
    // `inbound packet connection to H:P` is the UDP form the tun inbound prints
    // for a flow it hands straight to an outbound.
    if let Some(rest) = clean.split("inbound packet connection to ").nth(1) {
        let dst = rest.split_whitespace().next()?;
        return is_host(dst).then(|| (dst.to_string(), true));
    }
    if let Some(rest) = clean.split("inbound connection to ").nth(1) {
        let dst = rest.split_whitespace().next()?;
        return is_host(dst).then(|| (dst.to_string(), false));
    }
    None
}

/// `(tag, type)` from any line that names an outbound or an endpoint.
///
/// Two prefixes occur and both matter. A WireGuard profile is an **endpoint**
/// in sing-box 1.14, so its lines read `endpoint/wireguard[proxy-out]`; a VLESS
/// or SOCKS profile is an outbound and reads `outbound/vless[proxy-out]`. A
/// parser that only knows `outbound/` reports every WireGuard flow as having no
/// route at all, which is the exact node type the customer was using.
fn outbound_tag(clean: &str) -> Option<(String, String)> {
    let (kind, rest) = if let Some(idx) = clean.find("outbound/") {
        let after = &clean[idx + "outbound/".len()..];
        after.split_once('[')?
    } else {
        let idx = clean.find("endpoint/")?;
        let after = &clean[idx + "endpoint/".len()..];
        after.split_once('[')?
    };
    let tag = rest.split(']').next()?;
    if kind.is_empty() || tag.is_empty() || kind.contains(' ') || tag.contains(' ') {
        return None;
    }
    Some((tag.to_string(), kind.to_string()))
}

/// `true` for `H:P`, `[v6]:P`, or a bare IPv4/IPv6 literal.
///
/// The bare form is allowed because sing-box omits the port for UDP flows it
/// forwarded pre-match, and dropping those would hide every call media flow.
fn is_host(s: &str) -> bool {
    if let Some((_, port)) = s.rsplit_once(':') {
        // A bare IPv6 literal splits into more colons, so only treat the tail as
        // a port when it is numeric and short.
        if !port.is_empty() && port.len() <= 5 && port.chars().all(|c| c.is_ascii_digit()) {
            return s.len() > port.len() + 1;
        }
    }
    // No numeric port: accept only something that looks like an address, so a
    // stray word is not mistaken for a destination.
    s.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ':' || c == '[' || c == ']')
        && s.contains('.')
}

/// Connection id from a sing-box log prefix, i.e. the first token of the
/// *second* bracketed group.
///
/// The shape is `LEVEL[line-counter] [conn-id elapsed] message`. The first
/// bracket is a per-line counter: it differs on every line of the same
/// connection, so keying on it would make the join never match. The connection
/// id is stable across the `inbound`, `found process path`, `outbound` and
/// `open connection` lines of one flow, which is exactly what makes the
/// attribution possible.
///
/// The counter is not a timestamp or a millisecond value - computing a rate
/// from it is meaningless - so nothing here uses it as one.
fn connection_key(clean: &str) -> Option<String> {
    let first_open = clean.find('[')?;
    let first_close = clean[first_open..].find(']')? + first_open;

    let second_open = clean[first_close..].find('[')? + first_close;
    let second_close = clean[second_open..].find(']')? + second_open;
    let conn = clean[second_open + 1..second_close]
        .split_whitespace()
        .next()?;
    if conn.is_empty() || !conn.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(conn.to_string())
}

/// The cause part of a raw line, for quoting in a report.
fn cause_sample(raw: &str) -> String {
    raw.split("]: ")
        .nth(1)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| raw.trim().to_string())
}

/// Executable name from a Windows path in a `found process path` line.
///
/// Returns `None` for an empty name so the caller leaves the flow unattributed
/// instead of grouping it under `""`.
fn executable_name(path: &str) -> Option<String> {
    let name = path
        .trim()
        .trim_matches('"')
        .rsplit(['\\', '/'])
        .next()?
        .trim();
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Captured verbatim from sing-box 1.14 with a dead SOCKS outbound.
    fn refused_line() -> &'static str {
        "ERROR[0003] [698992848 20ms] connection: open connection to dead.test:80 using \
         outbound/socks[dead-out]: dial tcp 127.0.0.1:1: connectex: No connection could be \
         made because the target machine actively refused it."
    }

    #[test]
    fn parses_a_refused_dial() {
        let f = parse_dial_failure(refused_line()).expect("phải phân tích được");
        assert_eq!(f.target, "dead.test:80");
        assert_eq!(f.outbound, "dead-out");
        assert_eq!(f.outbound_type, "socks");
        assert_eq!(f.cause, DialCause::Refused);
    }

    /// Copied verbatim from the UAE customer's log, which is the case this module
    /// was written for. Its wording is neither Go's `connection refused` nor the
    /// Windows `connectex:` form, so a classifier that only knows those two
    /// reports the customer's actual failure as "unknown".
    #[test]
    fn parses_the_field_log_wording() {
        let line = "ERROR[16376] [1237663424 396ms] connection: open connection to \
                    52.0.252.79:4244 using outbound/wireguard[proxy-out]: connect tcp \
                    52.0.252.79:4244: connection was refused";
        let f = parse_dial_failure(line).expect("phải phân tích được dòng từ log thật");
        assert_eq!(f.target, "52.0.252.79:4244");
        assert_eq!(f.outbound, "proxy-out");
        assert_eq!(f.outbound_type, "wireguard");
        assert_eq!(f.cause, DialCause::Refused);
    }

    /// A blackholed address answers with the same SOCKS5 code as a refusal, so
    /// the *text* is the only place the two differ. If this ever classifies as
    /// `Refused` the report tells the user to change nodes when the service is
    /// merely slow, which is the failure this module exists to prevent.
    #[test]
    fn a_timeout_is_not_a_refusal() {
        let line = "ERROR[0008] [4038442988 5.0s] connection: open connection to 10.255.255.1:443 \
                    using outbound/direct[direct-out]: dial tcp 10.255.255.1:443: i/o timeout";
        let f = parse_dial_failure(line).unwrap();
        assert_eq!(f.cause, DialCause::Timeout);
        assert_ne!(f.cause, DialCause::Refused);
    }

    /// The marker order matters: a refusal message contains "connection", and a
    /// TLS timeout contains "handshake", so a naive substring check for
    /// "timeout" before "refused" would misclassify the common case.
    #[test]
    fn a_refusal_wins_over_a_generic_timeout_marker() {
        let text = "dial tcp 1.2.3.4:443: connectex: No connection could be made because the \
                    target machine actively refused it.";
        assert_eq!(DialCause::classify(text), DialCause::Refused);
    }

    #[test]
    fn ansi_colour_does_not_break_parsing() {
        // Exactly what a coloured terminal writes: ESC[31m around the level and
        // ESC[38;5;NNNm around the logger id.
        let line = "\u{1b}[31mERROR\u{1b}[0m[\u{1b}[38;5;224m698992848\u{1b}[0m 20ms] connection: \
                    open connection to dead.test:80 using outbound/socks[dead-out]: dial tcp \
                    127.0.0.1:1: connectex: No connection could be made because the target \
                    machine actively refused it.";
        let f = parse_dial_failure(line).expect("ANSI không được làm hỏng");
        assert_eq!(f.target, "dead.test:80");
        assert_eq!(f.cause, DialCause::Refused);
    }

    /// An IPv6 literal contains colons, so splitting the target on `:` would
    /// truncate it. The ` using ` delimiter is the only safe split.
    #[test]
    fn an_ipv6_target_keeps_its_port() {
        let line = "ERROR[0001] [1 2ms] connection: open connection to [2001:db8::1]:4244 using \
                    outbound/vless[proxy-out]: dial tcp [2001:db8::1]:4244: i/o timeout";
        let f = parse_dial_failure(line).unwrap();
        assert_eq!(f.target, "[2001:db8::1]:4244");
        assert_eq!(f.outbound, "proxy-out");
    }

    #[test]
    fn a_non_dial_line_is_ignored() {
        assert!(parse_dial_failure("INFO[0001] [1 2ms] inbound connection from 127.0.0.1:5000").is_none());
        assert!(parse_dial_failure("").is_none());
    }

    /// The join that makes the report name a process at all: the process line
    /// and the dial line share a prefix and no other line does.
    #[test]
    fn joins_a_dial_to_its_process_by_connection_id() {
        let log = "\
INFO[0001] [111 1ms] inbound connection from 127.0.0.1:5000\n\
INFO[0001] [111 2ms] found process path: C:\\\\Users\\\\x\\\\AppData\\\\Local\\\\Viber\\\\Viber.exe\n\
ERROR[0001] [111 3ms] connection: open connection to 52.0.252.79:4244 using \
outbound/vless[proxy-out]: dial tcp 52.0.252.79:4244: i/o timeout\n";
        let report = analyse(log);
        assert_eq!(report.failures.processes.len(), 1);
        let viber = &report.failures.processes[0];
        assert_eq!(viber.process, "Viber.exe");
        assert_eq!(viber.total, 1);
        let target = viber.targets.get("52.0.252.79:4244").unwrap();
        assert_eq!(target.failures, 1);
        assert_eq!(target.dominant_cause(), Some(DialCause::Timeout));
        assert!(!target.is_intermittent());
    }

    /// Two different causes for one target is the finding that separates a flaky
    /// link from a permanent block, so it must survive grouping. Two distinct
    /// targets with one cause each must *not* read as intermittent.
    #[test]
    fn two_causes_for_one_target_are_reported_as_intermittent() {
        let one_target = "\
INFO[0001] [111 1ms] found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[0001] [111 2ms] connection: open connection to 52.0.252.79:4244 using \
outbound/vless[proxy-out]: connectex: No connection could be made because the target \
machine actively refused it.\n\
INFO[0001] [112 2ms] found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[0001] [112 3ms] connection: open connection to 52.0.252.79:4244 using \
outbound/vless[proxy-out]: i/o timeout\n";
        let report = analyse(one_target);
        let viber = &report.failures.processes[0];
        assert_eq!(viber.targets.len(), 1, "cùng một target thì phải gộp");
        let target = viber.targets.get("52.0.252.79:4244").unwrap();
        assert_eq!(target.failures, 2);
        assert!(target.is_intermittent(), "hai nguyên nhân trên một target");
        assert_eq!(target.causes.len(), 2);

        // Same process, two targets, one cause each: per-target it is a plain
        // block, not an intermittent one.
        let two_targets = "\
INFO[0001] [111 1ms] found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[0001] [111 2ms] connection: open connection to 52.0.252.79:4244 using \
outbound/vless[proxy-out]: i/o timeout\n\
INFO[0001] [112 1ms] found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[0001] [112 2ms] connection: open connection to 52.0.252.79:443 using \
outbound/vless[proxy-out]: i/o timeout\n";
        let report = analyse(two_targets);
        let viber = &report.failures.processes[0];
        assert_eq!(viber.targets.len(), 2);
        assert!(viber.targets.values().all(|t| !t.is_intermittent()));
    }

    /// A dial with no process line is counted, not dropped: discarding it would
    /// make a log without attribution read as "no failures", which is a lie.
    #[test]
    fn an_unattributed_failure_is_counted_not_dropped() {
        let log = "ERROR[0001] [999 5ms] connection: open connection to 1.2.3.4:443 using \
                    outbound/direct[direct-out]: i/o timeout\n";
        let report = analyse(log);
        assert!(report.failures.processes.is_empty());
        assert_eq!(report.failures.unattributed, 1);
        assert_eq!(report.failures.total(), 1);
        assert!(!report.failures.is_empty());
    }

    /// Worst first, because the report leads with the process the user asked
    /// about and a stable order keeps two runs comparable.
    #[test]
    fn processes_are_ordered_by_failure_count() {
        let log = "\
INFO[0001] [1 1ms] found process path: C:\\\\A.exe\n\
ERROR[0001] [1 2ms] connection: open connection to 1.1.1.1:443 using \
outbound/direct[direct-out]: i/o timeout\n\
INFO[0001] [2 1ms] found process path: C:\\\\B.exe\n\
ERROR[0001] [2 2ms] connection: open connection to 2.2.2.2:443 using \
outbound/direct[direct-out]: i/o timeout\n\
INFO[0001] [3 1ms] found process path: C:\\\\B.exe\n\
ERROR[0001] [3 2ms] connection: open connection to 2.2.2.2:443 using \
outbound/direct[direct-out]: i/o timeout\n";
        let report = analyse(log);
        assert_eq!(report.failures.processes.len(), 2);
        assert_eq!(report.failures.processes[0].process, "B.exe");
        assert_eq!(report.failures.processes[0].total, 2);
        assert_eq!(report.failures.worst_process().unwrap().process, "B.exe");
    }

    #[test]
    fn blank_log_is_empty_not_an_error() {
        let report = analyse("");
        assert!(report.failures.is_empty());
        assert_eq!(report.failures.total(), 0);
        assert!(report.failures.worst_process().is_none());
        assert!(report.traffic.is_empty());
        assert!(!report.attributed, "log rỗng thì không có attribution");
    }

    /// The whole point of the traffic half: name the endpoints an app actually
    /// reached, so the report can say "Viber talked to this NLB and every
    /// attempt was refused" instead of only counting failures. These are the
    /// exact four lines from the customer's log, one flow.
    #[test]
    fn traffic_names_the_endpoint_and_the_outbound() {
        let log = "\
INFO[14703] [3183891582 0ms] inbound/tun[tun-in]: inbound connection from 172.19.0.1:58442\n\
INFO[14703] [3183891582 2ms] inbound/tun[tun-in]: inbound connection to 52.0.252.79:4244\n\
INFO[14703] [3183891582 3ms] router: found process path: C:\\\\Users\\\\Admin\\\\AppData\\\\Local\\\\Viber\\\\Viber.exe\n\
INFO[14703] [3183891582 36ms] endpoint/wireguard[proxy-out]: outbound connection to 52.0.252.79:4244\n";
        let report = analyse(log);
        assert!(report.attributed, "log này có attribution");
        assert_eq!(report.traffic.len(), 1);
        let viber = &report.traffic[0];
        assert_eq!(viber.process, "Viber.exe");
        assert_eq!(viber.attempts(), 1);
        assert_eq!(viber.endpoints.len(), 1);
        let endpoint = &viber.endpoints[0];
        assert_eq!(endpoint.target, "52.0.252.79:4244");
        assert_eq!(endpoint.outbound, "proxy-out");
        assert_eq!(endpoint.outbound_type, "wireguard");
        assert_eq!(viber.split_by_route().get("proxy-out"), Some(&1));
    }

    /// Several connections to the same address must fold into one endpoint with
    /// a count, not become N endpoints of one each - otherwise the report cannot
    /// show that an app retried the same NLB 179 times.
    #[test]
    fn repeated_connections_to_one_address_fold_into_one_endpoint() {
        let mut log = String::new();
        for id in 1..=3 {
            log.push_str(&format!(
                "INFO[1] [{id} 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
                 INFO[1] [{id} 2ms] inbound/tun[tun-in]: inbound connection to 52.0.252.79:4244\n\
                 INFO[1] [{id} 3ms] endpoint/wireguard[proxy-out]: outbound connection to 52.0.252.79:4244\n"
            ));
        }
        let report = analyse(&log);
        let viber = &report.traffic[0];
        assert_eq!(viber.endpoints.len(), 1);
        assert_eq!(viber.endpoints[0].attempts, 3);
        assert_eq!(viber.attempts(), 3);
    }

    /// A call that connects and then drops is not a dial failure, so the first
    /// version of this module reported nothing for it. The customer's log has
    /// 114 `forcibly closed by the remote host` lines; classifying one as a
    /// local abort would blame the node for the app's own choice to close.
    #[test]
    fn a_stream_closed_mid_call_is_recorded_and_classified() {
        let log = "\
INFO[1] [11 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [11 2ms] connection: connection upload closed: raw-read tcp 1.2.3.4->5.6.7.8: \
An existing connection was forcibly closed by the remote host.\n\
INFO[1] [12 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [12 2ms] connection: connection upload closed: raw read: An established connection \
was aborted by the software in your host machine.\n";
        let report = analyse(log);
        let viber = &report.traffic[0];
        assert_eq!(viber.closed.get(&ClosedCause::ResetByPeer), Some(&1));
        assert_eq!(viber.closed.get(&ClosedCause::LocalAbort), Some(&1));
    }

    /// A `udp` flow is attributed by its `pre-match: forward udp connection`
    /// line, which has no `inbound connection to` shape at all. Missing it would
    /// hide every UDP flow - i.e. all call media on a WireGuard node.
    #[test]
    fn a_udp_flow_is_attributed_from_its_forward_line() {
        let log = "INFO[2103] [2685768248 0ms] router: found process path: C:\\\\Program \
                    Files\\\\WindowsApps\\\\WhatsApp\\\\WhatsApp.Root.exe\n\
                    INFO[2103] [2685768248 0ms] router: pre-match: forward udp connection from \
                    172.19.0.1 to 57.144.45.54 via outbound/wireguard[proxy-out]\n";
        let report = analyse(log);
        let wa = &report.traffic[0];
        assert_eq!(wa.process, "WhatsApp.Root.exe");
        assert_eq!(wa.endpoints.len(), 1);
        assert_eq!(wa.endpoints[0].target, "57.144.45.54");
        assert_eq!(wa.endpoints[0].outbound, "proxy-out");
        assert!(wa.endpoints[0].udp, "dòng forward udp phải đánh dấu UDP");
        assert_eq!(wa.udp_attempts(), 1);
        assert_eq!(wa.tcp_attempts(), 0);
    }

    /// TCP and UDP to the same address are two endpoints, not one.
    ///
    /// The field log has WhatsApp at `57.144.149.32:443` over TCP and several
    /// `57.144.*` addresses over UDP for media. Folding them together would let
    /// a report claim the UDP media path was tested by a TCP connection that
    /// carried only signalling.
    #[test]
    fn tcp_and_udp_to_one_address_are_counted_apart() {
        let log = "INFO[1] [7 0ms] router: found process path: C:\\\\WhatsApp.Root.exe\n\
                   INFO[1] [7 1ms] inbound/tun[tun-in]: inbound connection to 57.144.149.32:443\n\
                   INFO[1] [7 2ms] endpoint/wireguard[proxy-out]: outbound connection to 57.144.149.32:443\n\
                   INFO[1] [8 0ms] router: found process path: C:\\\\WhatsApp.Root.exe\n\
                   INFO[1] [8 1ms] router: pre-match: forward udp connection from 172.19.0.1 to \
                   57.144.149.32 via outbound/wireguard[proxy-out]\n";
        let report = analyse(log);
        let wa = &report.traffic[0];
        assert_eq!(wa.endpoints.len(), 2, "{:?}", wa.endpoints);
        assert_eq!(wa.tcp_attempts(), 1);
        assert_eq!(wa.udp_attempts(), 1);
    }

    /// `inbound packet connection to H:P` is the third UDP shape, printed when
    /// the tun inbound hands a datagram straight to an outbound. In the field
    /// log it is the only line that names two of WhatsApp's media flows, so
    /// missing it loses UDP coverage that exists.
    #[test]
    fn an_inbound_packet_connection_is_udp() {
        let log = "INFO[1] [9 0ms] router: found process path: C:\\\\WhatsApp.Root.exe\n\
                   INFO[1] [9 1ms] inbound/tun[tun-in]: inbound packet connection to 157.240.13.51\n\
                   INFO[1] [9 2ms] outbound/direct[direct-out]: outbound packet connection\n";
        let report = analyse(log);
        let wa = &report.traffic[0];
        assert_eq!(wa.endpoints.len(), 1);
        assert_eq!(wa.endpoints[0].target, "157.240.13.51");
        assert!(wa.endpoints[0].udp);
    }

    #[test]
    fn is_host_rejects_a_bare_number() {
        assert!(is_host("1.2.3.4:443"));
        assert!(is_host("[2001:db8::1]:4244"));
        assert!(is_host("57.144.45.54"), "UDP flow không có cổng vẫn phải nhận");
        assert!(!is_host("0001"));
        assert!(!is_host("443"));
        assert!(!is_host("host:"));
    }

    /// The distinction that keeps the ranking honest: a LAN peer failing is not
    /// the tunnel failing. The field log's 345 `svchost.exe` failures are all to
    /// `10.144.131.3`, Windows Delivery Optimization to a peer inside the same
    /// office network - and counting them made the node look broken.
    #[test]
    fn a_lan_target_is_not_an_internet_failure() {
        assert_eq!(target_scope("10.144.131.3:7680"), TargetScope::Local);
        assert_eq!(target_scope("192.168.1.45:50665"), TargetScope::Local);
        assert_eq!(target_scope("172.19.0.1"), TargetScope::Local);
        assert_eq!(target_scope("100.64.1.1:443"), TargetScope::Local);
        assert_eq!(target_scope("169.254.1.1:443"), TargetScope::Local);
        assert_eq!(target_scope("127.0.0.1:19090"), TargetScope::Loopback);
        assert_eq!(target_scope("[::1]:443"), TargetScope::Loopback);
        assert_eq!(target_scope("fe80::1"), TargetScope::Local);
        assert_eq!(target_scope("fd00::1:443"), TargetScope::Local);
        assert_eq!(target_scope("52.0.252.79:4244"), TargetScope::Internet);
        assert_eq!(target_scope("91.108.56.102:443"), TargetScope::Internet);
        assert_eq!(target_scope("[2001:db8::1]:443"), TargetScope::Internet);
        assert_eq!(
            target_scope("::ffff:192.168.1.1"),
            TargetScope::Local,
            "IPv4-mapped LAN phải là LAN"
        );
        assert_eq!(target_scope("mmx-ds.cdn.whatsapp.net:443"), TargetScope::Unknown);
    }

    /// `internet_failures` must exclude the LAN, and `worst_internet_targets`
    /// must never offer a LAN peer as the thing to fix.
    #[test]
    fn internet_failures_skip_lan_but_total_keeps_them() {
        let log = "\
INFO[1] [1 1ms] router: found process path: C:\\\\Windows\\\\System32\\\\svchost.exe\n\
ERROR[1] [1 2ms] connection: open connection to 10.144.131.3:7680 using \
outbound/direct[direct-out]: dial tcp 10.144.131.3:7680: i/o timeout\n\
ERROR[1] [1 3ms] connection: open connection to 10.144.131.3:7680 using \
outbound/direct[direct-out]: dial tcp 10.144.131.3:7680: i/o timeout\n\
ERROR[1] [1 4ms] connection: open connection to 52.0.252.79:443 using \
outbound/wireguard[proxy-out]: connect tcp 52.0.252.79:443: connection was refused\n";
        let report = analyse(log);
        let p = &report.failures.processes[0];
        assert_eq!(p.total, 3, "tổng vẫn tính cả LAN");
        assert_eq!(p.internet_failures(), 1, "chỉ cái ra internet mới tính");
        let worst = p.worst_internet_targets(5);
        assert_eq!(worst.len(), 1);
        assert_eq!(worst[0].0, "52.0.252.79:443");
    }

    /// A refusal is the far end answering; a timeout is nothing coming back.
    /// Only the second is evidence about the node, and only for traffic that
    /// actually entered the tunnel.
    #[test]
    fn tunnel_blackholes_count_only_silence_inside_the_tunnel() {
        let log = "\
INFO[1] [1 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [1 2ms] connection: open connection to 52.0.252.79:4244 using \
outbound/wireguard[proxy-out]: connect tcp 52.0.252.79:4244: connection was refused\n\
INFO[1] [2 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [2 2ms] connection: open connection to 8.8.8.8:443 using \
outbound/wireguard[proxy-out]: dial tcp 8.8.8.8:443: i/o timeout\n\
INFO[1] [3 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [3 2ms] connection: open connection to 1.1.1.1:443 using \
outbound/direct[direct-out]: dial tcp 1.1.1.1:443: i/o timeout\n\
INFO[1] [4 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [4 2ms] connection: open connection to 192.168.1.45:50665 using \
outbound/direct[direct-out]: dial tcp 192.168.1.45:50665: i/o timeout\n";
        let report = analyse(log);
        let p = &report.failures.processes[0];
        assert_eq!(p.total, 4);
        assert_eq!(p.internet_failures(), 3, "LAN không tính");
        assert_eq!(p.tunnel_failures(), 2, "chỉ 2 vào tunnel");
        assert_eq!(p.direct_failures(), 1, "1.1.1.1 đi thẳng");
        assert_eq!(
            p.tunnel_blackholes(),
            1,
            "refusal không phải blackhole; timeout direct-out cũng không"
        );
        let causes = p.tunnel_causes();
        assert_eq!(causes.get(&DialCause::Refused), Some(&1));
        assert_eq!(causes.get(&DialCause::Timeout), Some(&1));
        assert_eq!(causes.len(), 2, "LAN và direct-out không được lọt vào");
    }

    /// `unparsed` is a bug counter, so it must move on a line the parser
    /// cannot read and stay at zero on a log it fully understands. A silently
    /// dropped failure line is the one failure mode that would make the report
    /// understate reality.
    #[test]
    fn an_unreadable_failure_line_is_counted_as_unparsed() {
        let good = "\
INFO[1] [1 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [1 2ms] connection: open connection to 52.0.252.79:4244 using \
outbound/wireguard[proxy-out]: connect tcp 52.0.252.79:4244: connection was refused\n";
        let report = analyse(good);
        assert_eq!(report.failures.unparsed, 0, "log hợp lệ không được tính");
        assert_eq!(report.failures.total(), 1);

        // Recognisable prefix, unreadable body: the dial never parsed, so the
        // failure would vanish from every count without this counter.
        let bad = "\
ERROR[1] [1 2ms] connection: open connection to 1.2.3.4:443 without any outbound tag\n";
        let report = analyse(bad);
        assert_eq!(report.failures.unparsed, 1);
        assert_eq!(report.failures.total(), 0, "không được bịa ra một lỗi");
    }

    /// Every cause must state a remedy; a cause with an empty advice string is
    /// a placeholder that would ship as an unhelpful line in a support report.
    #[test]
    fn every_cause_has_a_label_and_advice() {
        for cause in [
            DialCause::Refused,
            DialCause::Timeout,
            DialCause::Reset,
            DialCause::Dns,
            DialCause::Routing,
            DialCause::Other,
        ] {
            assert!(!cause.label().is_empty(), "{cause:?} thiếu nhãn");
            assert!(cause.advice().len() > 20, "{cause:?} thiếu lời khuyên");
        }
    }
}
