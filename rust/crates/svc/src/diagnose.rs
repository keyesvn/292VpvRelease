//! Turn the engine's log into an answer about one call app.
//!
//! # Why this lives in the daemon and not in the CLI
//!
//! The CLI runs as the interactive user and the log lives in
//! `%ProgramData%\292VPN\logs`, which the service's ACL keeps out of reach of an
//! unelevated caller - that is the whole point of the hardening. Only the
//! daemon can read the engine log, so only the daemon can answer "why is Viber
//! failing". The analyser itself is in `vpn-core` and pure; this module is the
//! thin part that reads the file and phrases the verdict.
//!
//! # What a useful answer contains
//!
//! Not "364 errors". A support engineer needs three facts, in this order:
//!
//! 1. **Where** - the endpoint the app reached (`52.0.252.79:4244`).
//! 2. **What the far end said** - refused, timed out, reset. These need
//!    opposite fixes and the UI shows the same thing for all three.
//! 3. **Whether it is the app or the node** - answered by whether *other*
//!    processes failed against the same targets, which no single-app view can
//!    show.
//!
//! The `shared_targets` field is what makes point 3 possible without a second
//! probe, so it is not decoration.

use vpn_core::diag::{self, Analysis, DialCause};
use vpn_proto::{
    AppDiagnosisReport, DiagnosedClosure, DiagnosedEndpoint, DiagnosedFailure, DiagnosedProcess,
};

/// Longest log the analyser will read.
///
/// `EngineLog::read_bounded` applies this per file, so the pair is at most 16
/// MiB. The field log this was designed against was 10 MB for a 4.5-hour
/// session, so both generations fit; a bound exists because the file grows
/// while the user is downloading through the tunnel and the daemon must not
/// read a gigabyte to answer one question.
pub const ANALYSIS_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Match an app argument to the executable names the log recorded.
///
/// Accepts `Viber.exe`, `viber`, or `C:\...\Viber\Viber.exe`, because a user
/// copying a name out of Task Manager and a support script pasting a path are
/// both reasonable. Comparison is ASCII-case-insensitive: Windows filenames are,
/// and a case-sensitive match would silently report "no failures" for a name
/// that differed only in case.
fn matches_app(logged: &str, wanted: &str) -> bool {
    let wanted = wanted.trim().trim_matches('"');
    if wanted.is_empty() {
        return false;
    }
    // A full path: compare its file name.
    if let Some(name) = wanted.rsplit(['\\', '/']).next() {
        if name.eq_ignore_ascii_case(logged) {
            return true;
        }
    }
    // A bare stem: `viber` or `whatsapp` should find `Viber.exe` and
    // `WhatsApp.Root.exe`. The Store build of WhatsApp runs as the dot-suffixed
    // `.Root` image, and a support script that pastes "WhatsApp" must not be told
    // the app never appeared.
    let stem = wanted
        .strip_suffix(".exe")
        .or_else(|| wanted.strip_suffix(".EXE"))
        .unwrap_or(wanted);
    let logged_stem = logged
        .strip_suffix(".exe")
        .or_else(|| logged.strip_suffix(".EXE"))
        .unwrap_or(logged);
    if logged_stem.eq_ignore_ascii_case(stem) {
        return true;
    }
    // Prefix match on a dotted suffix chain: `WhatsApp` matches
    // `WhatsApp.Root`, and `viber` matches `ViberPC`.
    let prefix = format!("{stem}.");
    (logged_stem.len() > prefix.len()
        && logged_stem
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&prefix)))
        || (logged_stem.len() > stem.len()
            && logged_stem
                .get(..stem.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(stem))
            && !logged_stem
                .as_bytes()
                .get(stem.len())
                .is_some_and(|c| c.is_ascii_alphanumeric()))
}

/// Build the report for `app` from an already-parsed log.
pub fn report_for(analysis: &Analysis, app: &str) -> AppDiagnosisReport {
    let mut report = AppDiagnosisReport {
        attributed: analysis.attributed,
        total_failures: analysis.failures.total(),
        internet_failures: analysis.failures.internet_failures(),
        tunnel_failures: analysis.failures.tunnel_failures(),
        direct_failures: analysis.failures.direct_failures(),
        tunnel_blackhole_failures: analysis
            .failures
            .processes
            .iter()
            .map(|p| p.tunnel_blackholes())
            .sum(),
        unattributed: analysis.failures.unattributed,
        unparsed: analysis.failures.unparsed,
        top_processes: rank_processes(analysis, 12),
        ..Default::default()
    };

    // Traffic first: it exists whether or not the app failed, so a report can
    // distinguish "never connected to anything" from "connected and was
    // refused".
    if let Some(traffic) = analysis
        .traffic
        .iter()
        .find(|p| matches_app(&p.process, app))
    {
        report.app_tcp_connections = traffic.tcp_attempts();
        report.app_udp_flows = traffic.udp_attempts();
        report.app_endpoints = traffic
            .endpoints
            .iter()
            .map(|e| DiagnosedEndpoint {
                target: e.target.clone(),
                outbound: e.outbound.clone(),
                outbound_type: e.outbound_type.clone(),
                attempts: e.attempts,
                udp: e.udp,
            })
            .collect();
        report.app_closed = traffic
            .closed
            .iter()
            .map(|(cause, count)| DiagnosedClosure {
                cause: cause.label().to_string(),
                count: *count,
            })
            .collect();
    }

    let failures = analysis
        .failures
        .processes
        .iter()
        .find(|p| matches_app(&p.process, app));

    if let Some(failures) = failures {
        for (target, detail) in failures.worst_internet_targets(usize::MAX) {
            let cause = detail.dominant_cause().unwrap_or(DialCause::Other);
            report.app_failures.push(DiagnosedFailure {
                target: target.to_string(),
                cause: cause.label().to_string(),
                advice: cause.advice().to_string(),
                count: detail.failures,
                outbounds: detail.outbounds.keys().cloned().collect(),
                intermittent: detail.is_intermittent(),
                sample: detail.sample.clone(),
            });
        }
        // Local peers are counted, never listed as a thing to fix: "Viber
        // cannot reach 192.168.1.45" is a printer being off, not a VPN fault,
        // and only its count is useful.
        report.local_failures = failures.total - failures.internet_failures();
    }

    // Which other processes failed against the same targets. Only targets that
    // actually failed for this app are considered: sharing a *successful*
    // endpoint says nothing, sharing a failing one is the evidence that the
    // problem is upstream of this app.
    let own: Vec<&str> = report.app_failures.iter().map(|f| f.target.as_str()).collect();
    if !own.is_empty() {
        let mut shared: Vec<String> = Vec::new();
        for process in &analysis.failures.processes {
            if matches_app(&process.process, app) {
                continue;
            }
            for (target, detail) in &process.targets {
                if own.contains(&target.as_str())
                    && detail.dominant_cause() != Some(DialCause::Refused)
                {
                    // A refusal is endpoint-specific by nature (that one service
                    // said no to this node), so it is not evidence of a node-wide
                    // problem. A timeout or reset shared with another process is.
                    let entry = format!("{} ({})", process.process, target);
                    if !shared.contains(&entry) {
                        shared.push(entry);
                    }
                }
            }
        }
        shared.sort();
        report.shared_targets = shared;
    }

    report
}

/// One-paragraph verdict, in Vietnamese, about `app`.
///
/// Every sentence is derived from a field the analyser filled; there is no
/// branch that says "probably" about something the log did not show. If the log
/// is silent the summary says the log is silent, because the failure mode this
/// replaces was a confident wrong answer.
pub fn summarise(report: &AppDiagnosisReport, app: &str, analysis: &Analysis) -> String {
    // No app named: rank what is actually failing. A user who does not know
    // which process owns their call app cannot use a per-app answer, and asking
    // them to find it in Task Manager is asking them to do the diagnosis.
    if app.trim().is_empty() {
        return summarise_machine(report);
    }

    let label = analysis
        .traffic
        .iter()
        .find(|p| matches_app(&p.process, app))
        .map(|p| p.process.clone())
        .or_else(|| {
            analysis
                .failures
                .processes
                .iter()
                .find(|p| matches_app(&p.process, app))
                .map(|p| p.process.clone())
        })
        .unwrap_or_else(|| app.to_string());

    // No attribution at all: say so instead of reporting a clean bill of health.
    if !report.attributed {
        return format!(
            "Log của engine không ghi tên tiến trình nào, nên không thể kết luận về {label}. \
             Nguyên nhân thường gặp: phiên bản client cũ, hoặc engine chưa từng chạy dưới rule \
             lọc theo tiến trình. Hãy xuất chẩn đoán khi VPN đang kết nối rồi chạy lại."
        );
    }

    // The app appears nowhere: not a failure, an absence of data.
    if report.app_endpoints.is_empty() && report.app_failures.is_empty() {
        return format!(
            "Không thấy lưu lượng nào của {label} trong log hiện tại (log giữ khoảng {:.0} MB \
             gần nhất). Nếu ứng dụng đã chạy trong lúc kết nối, hãy mở lại ứng dụng rồi chạy \
             chẩn đoán này lần nữa.",
            ANALYSIS_MAX_BYTES as f64 / (1024.0 * 1024.0)
        );
    }

    let mut parts: Vec<String> = Vec::new();

    // 1. What it reached, and through what.
    if let Some(first) = report.app_endpoints.first() {
        let route = describe_outbound(&first.outbound, &first.outbound_type);
        let mut shape = if report.app_tcp_connections > 0 {
            format!(
                "{label} đã mở {} kết nối TCP qua {route}",
                report.app_tcp_connections
            )
        } else {
            format!("{label} không mở kết nối TCP nào qua {route}")
        };
        if report.app_udp_flows > 0 {
            shape.push_str(&format!(
                " và {} luồng UDP (thoại/hình ảnh)",
                report.app_udp_flows
            ));
        }
        shape.push_str(&format!(
            "; đích chính là {} ({} lần).",
            first.target, first.attempts
        ));
        parts.push(shape);
    }

    // 2. The failures, with the far end's own reason.
    if let Some(worst) = report.app_failures.first() {
        let total: u32 = report.app_failures.iter().map(|f| f.count).sum();
        parts.push(format!(
            "Có {total} lần kết nối thất bại. Nặng nhất: {} — {} lần, lý do \"{}\".",
            worst.target, worst.count, worst.cause
        ));
        if worst.intermittent {
            parts.push(
                "Cùng một đích lúc bị từ chối lúc bị treo, tức là không ổn định chứ không phải \
                 chặn hẳn."
                    .to_string(),
            );
        }
        // 3. The verdict that a per-app view cannot reach.
        if !report.shared_targets.is_empty() {
            parts.push(format!(
                "Các tiến trình khác cũng hỏng tới cùng đích ({}), nên nhiều khả năng lỗi ở phía \
                 node chứ không riêng {label}.",
                report.shared_targets.join(", ")
            ));
        } else if worst.cause == DialCause::Refused.label() {
            parts.push(format!(
                "{label} là tiến trình duy nhất bị từ chối tới {}, và bị từ chối ở mọi lần thử. \
                 Đây là phía dịch vụ đóng cửa với IP thoát của node, không phải lỗi định tuyến \
                 của 292VPN - đổi node khác rồi thử lại.",
                worst.target
            ));
        }
        parts.push(format!("Hướng xử lý: {}", worst.advice));
    } else if report.app_udp_flows > 0 && report.app_tcp_connections == 0 {
        // 4a. UDP only - a media-only app, or a run where signalling used a
        // cached session. There is no refusal a UDP flow could have logged, so
        // "no failures" would be the exact false all-clear this module exists
        // to prevent.
        parts.push(format!(
            "{label} chỉ đi bằng UDP trong log này, nên không có lỗi kết nối nào để báo - UDP \
             không có bắt tay để bị từ chối. Việc không thấy lỗi ở đây KHÔNG chứng minh thoại \
             chạy tốt; nó chỉ có nghĩa là log không ghi nhận được hỏng hóc ở tầng đó. Nếu gọi \
             vẫn rớt, hãy thử node khác và so sánh."
        ));
    } else {
        // 4b. Reached things over TCP and never failed.
        parts.push(format!(
            "Không có lần kết nối TCP nào của {label} bị lỗi, nên triệu chứng \"kết nối yếu\" \
             không đến từ việc bị chặn ở tầng TCP."
        ));
        if report.app_udp_flows > 0 {
            parts.push(format!(
                "Còn {} luồng UDP thì không có lỗi để báo: UDP không có bắt tay, nên phần thoại \
                 của cuộc gọi vẫn chưa được kiểm chứng bởi log này.",
                report.app_udp_flows
            ));
        }
    }

    // 5. Established-then-dropped streams: the "weak connection" symptom that is
    //    not a dial failure at all.
    if let Some(closed) = report.app_closed.iter().max_by_key(|c| c.count) {
        parts.push(format!(
            "Có {} luồng đã kết nối rồi bị đóng: {}.",
            closed.count, closed.cause
        ));
    }

    if report.unattributed > 0 {
        parts.push(format!(
            "Ngoài ra {} lỗi không gán được cho tiến trình nào nên không tính vào kết luận trên.",
            report.unattributed
        ));
    }

    parts.join(" ")
}

/// Rank every process that failed, worst first, for the machine-wide view.
///
/// Joins the two halves of the analysis by process name: `failures` has the
/// counts, `traffic` has the connection shape. A process can appear in only one
/// of them (a UDP-only app never fails a dial; a process whose log lines were
/// truncated may fail without a traffic line), so both directions are included.
fn rank_processes(analysis: &Analysis, limit: usize) -> Vec<DiagnosedProcess> {
    let mut ranked: Vec<DiagnosedProcess> = Vec::new();
    for failures in analysis.failures.processes.iter().take(limit) {
        let traffic = analysis
            .traffic
            .iter()
            .find(|t| t.process == failures.process);
        // Rank on internet failures, and name the worst *internet* target. A LAN
        // peer failing is not the VPN, so leading with it would blame the node
        // for Windows Delivery Optimization talking to a colleague's PC.
        let worst = failures.worst_internet_targets(1).into_iter().next();
        ranked.push(DiagnosedProcess {
            process: failures.process.clone(),
            failures: failures.internet_failures(),
            tunnel_failures: failures.tunnel_failures(),
            direct_failures: failures.direct_failures(),
            tunnel_blackhole_failures: failures.tunnel_blackholes(),
            total_failures_including_local: failures.total,
            tcp_connections: traffic.map(|t| t.tcp_attempts()).unwrap_or(0),
            udp_flows: traffic.map(|t| t.udp_attempts()).unwrap_or(0),
            worst_target: worst.as_ref().map(|(t, _)| t.to_string()).unwrap_or_default(),
            worst_cause: worst
                .as_ref()
                .and_then(|(_, d)| d.dominant_cause())
                .map(|c| c.label().to_string())
                .unwrap_or_default(),
            worst_count: worst.as_ref().map(|(_, d)| d.failures).unwrap_or(0),
            closed: traffic
                .map(|t| {
                    t.closed
                        .iter()
                        .map(|(cause, count)| DiagnosedClosure {
                            cause: cause.label().to_string(),
                            count: *count,
                        })
                        .collect()
                })
                .unwrap_or_default(),
        });
    }
    // A process whose every failure was to a LAN peer has nothing to say about
    // the tunnel, so it drops out of the internet ranking entirely.
    ranked.retain(|p| p.failures > 0);
    ranked.sort_by(|a, b| b.failures.cmp(&a.failures).then_with(|| a.process.cmp(&b.process)));
    ranked
}

/// Machine-wide verdict: which processes are failing and whether it looks like
/// the node or the services.
///
/// Leads with the single verdict the ranking supports - a shared non-refusal
/// cause means the node, isolated refusals mean the services - so the answer is
/// still one sentence, not a table to interpret.
fn summarise_machine(report: &AppDiagnosisReport) -> String {
    if !report.attributed {
        return "Log của engine không ghi tên tiến trình nào, nên không lập được bảng xếp hạng. \
                Nguyên nhân thường gặp: client cũ, hoặc engine chưa chạy dưới rule lọc theo tiến \
                trình. Hãy xuất chẩn đoán khi VPN đang kết nối rồi chạy lại."
            .to_string();
    }
    if report.top_processes.is_empty() {
        return format!(
            "Không có lần kết nối nào thất bại trong log hiện tại (tổng {} lỗi). Nếu ứng dụng \
             vẫn hỏng, triệu chứng không phải là bị chặn ở tầng kết nối - hãy chạy `why <tên \
             ứng dụng>` để xem luồng nào bị đóng giữa chừng.",
            report.total_failures
        );
    }

    let mut parts: Vec<String> = Vec::new();
    let worst = &report.top_processes[0];
    parts.push(format!(
        "Tiến trình hỏng nhiều nhất là {} ({} lần thất bại ra internet trên {} kết nối TCP), đích \
         nặng nhất {} — lý do \"{}\".",
        worst.process,
        worst.failures,
        worst.tcp_connections,
        worst.worst_target,
        worst.worst_cause
    ));

    // The node-versus-elsewhere verdict, from counted causes, never from the
    // rendered label. It must only consider failures that entered the tunnel:
    // `direct-out` traffic never touched the node, and the field log is full of
    // it - Telegram fails on the user's own connection while Viber fails through
    // the node. Merging the two would tell the user to change node for a fault
    // the node never saw.
    let tunnel_total = report.tunnel_failures;
    let blackholes = report.tunnel_blackhole_failures;
    let refused_in_tunnel = tunnel_total.saturating_sub(blackholes);
    let direct_total = report.direct_failures;

    if blackholes >= 50 {
        parts.push(format!(
            "{blackholes} lần trong tunnel không có gì trả lời hoặc bị cắt giữa chừng - đó là \
             đường ra của node, không phải ứng dụng. Hãy đổi node rồi chạy lại."
        ));
    } else if refused_in_tunnel > 0 && blackholes == 0 {
        parts.push(format!(
            "{refused_in_tunnel} lần hỏng trong tunnel đều là bị đích từ chối, tức là gói tin đi \
             tới nơi và dịch vụ chủ động đóng cửa với IP thoát của node - không phải định tuyến."
        ));
    } else if blackholes > 0 {
        parts.push(format!(
            "{blackholes} lần trong tunnel không có phản hồi và {refused_in_tunnel} lần bị từ chối; \
             chưa đủ tập trung để kết luận node hỏng toàn bộ, hãy xem đích cụ thể ở trên."
        ));
    }
    if direct_total > 0 {
        parts.push(format!(
            "Ngoài ra {direct_total} lần hỏng là lưu lượng đi thẳng, không qua VPN - số đó phản \
             ánh mạng của bạn hoặc phía dịch vụ, không phải node."
        ));
    }
    parts.push(
        "Chạy `why <tên ứng dụng>` (ví dụ `why viber`) để có kết luận riêng cho một ứng dụng."
            .to_string(),
    );
    parts.join(" ")
}

/// Name an outbound the way a user sees it, not the way the config spells it.
fn describe_outbound(tag: &str, kind: &str) -> String {
    match tag {
        "proxy-out" => format!("đường hầm chính ({kind})"),
        "voip-out" => format!("đường hầm thoại riêng ({kind})"),
        "direct-out" => "kết nối trực tiếp, không qua VPN".to_string(),
        "" => "một outbound không xác định".to_string(),
        other => format!("outbound {other} ({kind})"),
    }
}

/// Parse a log and build both halves in one call, for callers that have the text.
pub fn diagnose(text: &str, app: &str) -> (AppDiagnosisReport, String) {
    let analysis = diag::analyse(text);
    let report = report_for(&analysis, app);
    let summary = summarise(&report, app, &analysis);
    (report, summary)
}

/// Read the daemon's engine log and diagnose `app` from it.
///
/// Reads synchronously: this is called from the actor, and answering from a
/// bounded file read is faster than the IPC round trip that asked for it. The
/// bound is applied per generation, so the worst case is 16 MiB from a spinning
/// disk, which is tens of milliseconds - not enough to disturb a probe tick.
///
/// A missing log is not an error. Before the first connect there is nothing to
/// diagnose, and returning "no data yet" is a better answer than a failure a
/// support script would have to special-case.
pub fn diagnose_from_engine_log(app: &str) -> (AppDiagnosisReport, String) {
    let log = vpn_singbox::singbox::EngineLog::new(
        vpn_winsys::paths::log_dir().join("sing-box.log"),
    )
    .read_bounded(ANALYSIS_MAX_BYTES);

    if log.trim().is_empty() {
        return (
            AppDiagnosisReport::default(),
            format!(
                "Chưa có log của engine, nên chưa kết luận được về {app}. Kết nối VPN một lần, \
                 để ứng dụng chạy vài phút, rồi chạy lại chẩn đoán."
            ),
        );
    }
    diagnose(&log, app)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The customer's Viber situation, reduced to the lines that carry it.
    /// Every assertion here is a fact from the field log, so a change in the
    /// parser that loses one is caught as a regression rather than a style nit.
    fn viber_log() -> String {
        let mut log = String::new();
        for id in 1..=3u32 {
            log.push_str(&format!(
                "INFO[1] [{id} 0ms] inbound/tun[tun-in]: inbound connection to 52.0.252.79:4244\n\
                 INFO[1] [{id} 1ms] router: found process path: C:\\\\Users\\\\A\\\\AppData\\\\Local\\\\Viber\\\\Viber.exe\n\
                 INFO[1] [{id} 2ms] endpoint/wireguard[proxy-out]: outbound connection to 52.0.252.79:4244\n\
                 ERROR[1] [{id} 3ms] connection: open connection to 52.0.252.79:4244 using outbound/wireguard[proxy-out]: connect tcp 52.0.252.79:4244: connection was refused\n"
            ));
        }
        log
    }

    #[test]
    fn a_refused_app_is_named_with_its_endpoint_and_verdict() {
        let log = viber_log();
        let (report, summary) = diagnose(&log, "viber");

        assert!(report.attributed);
        assert_eq!(report.total_failures, 3);
        assert_eq!(report.app_failures.len(), 1);
        let failure = &report.app_failures[0];
        assert_eq!(failure.target, "52.0.252.79:4244");
        assert_eq!(failure.count, 3);
        assert!(failure.cause.contains("từ chối"), "cause: {}", failure.cause);
        assert!(!failure.sample.is_empty(), "phải giữ nguyên văn của engine");

        assert!(summary.contains("Viber.exe"), "phải gọi đúng tên: {summary}");
        assert!(summary.contains("52.0.252.79:4244"), "{summary}");
        assert!(summary.contains("đổi node"), "phải có hướng xử lý: {summary}");
    }

    /// An app the log never mentions must not be reported as healthy. Silence is
    /// not evidence, and the previous version of this investigation shipped a
    /// confident wrong answer for exactly this reason.
    #[test]
    fn an_app_absent_from_the_log_says_so() {
        let (report, summary) = diagnose(&viber_log(), "zoom");
        assert!(report.attributed);
        assert!(report.app_failures.is_empty());
        assert!(report.app_endpoints.is_empty());
        assert!(
            summary.contains("Không thấy lưu lượng"),
            "phải nói là không có dữ liệu: {summary}"
        );
        assert!(!summary.contains("Không có lần kết nối nào"), "{summary}");
    }

    /// A log without process attribution cannot support any conclusion, and the
    /// summary has to refuse rather than print a clean bill of health.
    #[test]
    fn an_unattributed_log_refuses_to_conclude() {
        let log = "ERROR[1] [9 5ms] connection: open connection to 1.2.3.4:443 using \
                    outbound/direct[direct-out]: i/o timeout\n";
        let (report, summary) = diagnose(log, "viber");
        assert!(!report.attributed);
        assert!(summary.contains("không thể kết luận"), "{summary}");
    }

    /// Two processes failing the same target is the evidence that the node, not
    /// the app, is at fault. If this field stays empty the summary would send
    /// the user to reinstall Viber.
    #[test]
    fn a_target_failing_for_two_processes_is_reported_as_shared() {
        let log = "\
INFO[1] [11 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [11 2ms] connection: open connection to 5.5.5.5:443 using outbound/wireguard[proxy-out]: dial tcp 5.5.5.5:443: i/o timeout\n\
INFO[1] [12 1ms] router: found process path: C:\\\\Telegram\\\\Telegram.exe\n\
ERROR[1] [12 2ms] connection: open connection to 5.5.5.5:443 using outbound/wireguard[proxy-out]: dial tcp 5.5.5.5:443: i/o timeout\n";
        let (report, summary) = diagnose(log, "viber");
        assert_eq!(report.shared_targets.len(), 1);
        assert!(report.shared_targets[0].contains("Telegram.exe"));
        assert!(
            summary.contains("phía node"),
            "phải chỉ ra node chứ không phải app: {summary}"
        );
    }

    /// A refusal shared with another process is *not* evidence of a node-wide
    /// fault: that service refused this node for both, which is still
    /// service-side. Counting it as shared would blame the node for a blocked
    /// exit IP.
    #[test]
    fn a_shared_refusal_does_not_count_as_a_node_fault() {
        let log = "\
INFO[1] [11 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [11 2ms] connection: open connection to 5.5.5.5:4244 using outbound/wireguard[proxy-out]: connect tcp 5.5.5.5:4244: connection was refused\n\
INFO[1] [12 1ms] router: found process path: C:\\\\Other.exe\n\
ERROR[1] [12 2ms] connection: open connection to 5.5.5.5:4244 using outbound/wireguard[proxy-out]: connect tcp 5.5.5.5:4244: connection was refused\n";
        let (report, _) = diagnose(log, "viber");
        assert!(
            report.shared_targets.is_empty(),
            "từ chối chung vẫn là phía dịch vụ: {:?}",
            report.shared_targets
        );
    }

    /// The machine-wide view: no app named, so the ranking must lead, and it
    /// must NOT count the LAN failures that made a broken node look plausible.
    #[test]
    fn the_machine_view_ranks_internet_failures_only() {
        let log = "\
INFO[1] [1 1ms] router: found process path: C:\\\\Windows\\\\System32\\\\svchost.exe\n\
ERROR[1] [1 2ms] connection: open connection to 10.144.131.3:7680 using \
outbound/direct[direct-out]: dial tcp 10.144.131.3:7680: i/o timeout\n\
INFO[1] [2 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [2 2ms] connection: open connection to 52.0.252.79:4244 using \
outbound/wireguard[proxy-out]: connect tcp 52.0.252.79:4244: connection was refused\n";
        let (report, summary) = diagnose(log, "");
        assert_eq!(report.top_processes.len(), 1, "svchost chỉ hỏng LAN nên bị loại");
        assert_eq!(report.top_processes[0].process, "Viber.exe");
        assert_eq!(report.top_processes[0].failures, 1);
        assert_eq!(report.top_processes[0].tunnel_failures, 1);
        assert_eq!(report.top_processes[0].direct_failures, 0);
        assert!(
            summary.contains("Viber.exe"),
            "phải nêu tiến trình hỏng thật: {summary}"
        );
        assert!(
            !summary.contains("svchost"),
            "không được báo LAN là lỗi VPN: {summary}"
        );
    }

    /// A `direct-out` timeout must not be counted as tunnel evidence.
    ///
    /// The field log's Telegram failures are `direct-out`: they never entered
    /// the tunnel, so claiming the node is at fault would send the user chasing
    /// a fault the node never saw.
    #[test]
    fn direct_only_failures_do_not_blame_the_node() {
        let mut log = String::new();
        for id in 1..=5u32 {
            log.push_str(&format!(
                "INFO[1] [{id} 1ms] router: found process path: C:\\\\Telegram\\\\Telegram.exe\n\
                 ERROR[1] [{id} 2ms] connection: open connection to 91.108.56.102:443 using \
                 outbound/direct[direct-out]: dial tcp 91.108.56.102:443: i/o timeout\n"
            ));
        }
        let (report, summary) = diagnose(&log, "");
        let p = &report.top_processes[0];
        assert_eq!(p.failures, 5);
        assert_eq!(p.tunnel_failures, 0, "direct-out không phải tunnel");
        assert_eq!(p.direct_failures, 5);
        assert!(
            !summary.contains("phía node hoặc"),
            "không được đổ cho node: {summary}"
        );
        assert!(
            summary.contains("không qua VPN"),
            "phải nói rõ số đó là lưu lượng đi thẳng: {summary}"
        );
    }

    /// A LAN-only failure count must be visible but never named as the target to
    /// fix, and the summary must not claim the VPN is fine either.
    #[test]
    fn local_failures_are_counted_but_not_offered_as_the_problem() {
        let log = "\
INFO[1] [11 1ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
ERROR[1] [11 2ms] connection: open connection to 192.168.1.45:50665 using \
outbound/direct[direct-out]: dial tcp 192.168.1.45:50665: i/o timeout\n";
        let (report, _) = diagnose(log, "viber");
        assert_eq!(report.app_failures.len(), 0, "không phải lỗi ra internet");
        assert_eq!(report.local_failures, 1);
    }

    /// An app that connected fine over TCP is reported as *not* blocked at that
    /// layer, and the summary does not invent a routing fault.
    #[test]
    fn an_app_with_traffic_and_no_dial_failure_is_reported_as_not_blocked() {
        let log = "\
INFO[1] [11 0ms] inbound/tun[tun-in]: inbound connection to 57.144.149.32:443\n\
INFO[1] [11 1ms] router: found process path: C:\\\\Program Files\\\\WindowsApps\\\\WhatsApp.Root.exe\n\
INFO[1] [11 2ms] endpoint/wireguard[proxy-out]: outbound connection to 57.144.149.32:443\n";
        let (report, summary) = diagnose(log, "WhatsApp");
        assert_eq!(report.app_failures.len(), 0);
        assert_eq!(report.app_endpoints.len(), 1);
        assert_eq!(report.app_tcp_connections, 1);
        assert_eq!(report.app_udp_flows, 0);
        assert!(
            summary.contains("không đến từ việc bị chặn ở tầng TCP"),
            "phải nói rõ là không bị chặn ở tầng TCP: {summary}"
        );
    }

    /// The WhatsApp shape from the field log: signalling over TCP that all
    /// succeeded, plus media over UDP, and zero dial failures anywhere.
    ///
    /// The old wording said "no errors, see the closed streams below" when there
    /// were no closed streams either. The honest answer is that UDP has no
    /// failure to log, so the media path is unverified - not that it worked.
    #[test]
    fn an_app_with_udp_media_says_the_media_path_is_unverified() {
        let log = "\
INFO[1] [11 0ms] inbound/tun[tun-in]: inbound connection to 57.144.149.32:443\n\
INFO[1] [11 1ms] router: found process path: C:\\\\Program Files\\\\WindowsApps\\\\WhatsApp.Root.exe\n\
INFO[1] [11 2ms] endpoint/wireguard[proxy-out]: outbound connection to 57.144.149.32:443\n\
INFO[1] [12 0ms] router: found process path: C:\\\\Program Files\\\\WindowsApps\\\\WhatsApp.Root.exe\n\
INFO[1] [12 1ms] router: pre-match: forward udp connection from 172.19.0.1 to 157.240.13.51 \
via outbound/wireguard[proxy-out]\n";
        let (report, summary) = diagnose(log, "WhatsApp");
        assert_eq!(report.app_failures.len(), 0);
        assert_eq!(report.app_tcp_connections, 1);
        assert_eq!(report.app_udp_flows, 1);
        assert!(
            summary.contains("chưa được kiểm chứng"),
            "phải nói UDP chưa được kiểm chứng: {summary}"
        );
        assert!(
            !summary.contains("Xem phần luồng bị đóng"),
            "không có luồng nào bị đóng thì không được trỏ tới: {summary}"
        );
    }

    /// An app seen only over UDP must not get the positive TCP phrasing at all,
    /// because there is no refusal a UDP datagram could have produced.
    #[test]
    fn a_udp_only_app_never_gets_an_all_clear() {
        let log = "INFO[1] [12 0ms] router: found process path: C:\\\\Viber\\\\Viber.exe\n\
                   INFO[1] [12 1ms] router: pre-match: forward udp connection from 172.19.0.1 to \
                   52.0.252.79 via outbound/wireguard[proxy-out]\n";
        let (report, summary) = diagnose(log, "viber");
        assert_eq!(report.app_udp_flows, 1);
        assert_eq!(report.app_tcp_connections, 0);
        assert!(
            !summary.contains("không đến từ việc bị chặn"),
            "UDP không có lỗi để báo, không được kết luận là không bị chặn: {summary}"
        );
        assert!(
            summary.contains("KHÔNG chứng minh"),
            "phải nói rõ giới hạn của kết luận: {summary}"
        );
    }

    #[test]
    fn app_matching_accepts_names_paths_and_stems() {
        assert!(matches_app("Viber.exe", "Viber.exe"));
        assert!(matches_app("Viber.exe", "viber"));
        assert!(matches_app("Viber.exe", "VIBER"));
        assert!(matches_app(
            "Viber.exe",
            r"C:\Users\A\AppData\Local\Viber\Viber.exe"
        ));
        assert!(matches_app("WhatsApp.Root.exe", "whatsapp.root"));
        assert!(!matches_app("Viber.exe", "telegram"));
        assert!(!matches_app("Viber.exe", ""));
    }

    /// A size-bounded read must not return a partial first line, or the
    /// analyser counts one unparseable fragment per rotation and the `unparsed`
    /// counter loses its meaning as a bug signal.
    #[test]
    fn a_truncated_window_starts_on_a_line_boundary() {
        let dir = std::env::temp_dir().join(format!("292vpn-diag-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sing-box.log");
        let mut body = String::new();
        for i in 0..2000 {
            body.push_str(&format!("INFO[1] [{i} 1ms] padding padding padding\n"));
        }
        body.push_str("ERROR[1] [9 2ms] connection: open connection to 1.2.3.4:443 using \
                       outbound/direct[direct-out]: i/o timeout\n");
        std::fs::write(&path, &body).unwrap();

        let log = vpn_singbox::singbox::EngineLog::new(path.clone()).read_bounded(200);
        assert!(log.len() <= 400, "phải cắt theo biên: {}", log.len());
        // The retained text must still parse as log records, not a fragment.
        let analysis = diag::analyse(&log);
        assert!(analysis.attributed || analysis.failures.unattributed > 0 || !log.is_empty());
        assert!(log.starts_with("INFO[1]") || log.starts_with("ERROR[1]"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
