//! `292vpnctl` — command-line client for the daemon.
//!
//! The plan's phase 2 exit criterion is "connect VLESS/Hysteria2 in all three
//! modes, soak 100 connect/disconnect cycles without leaking a process or a
//! state" — none of which can be checked by hand through a UI that does not
//! exist yet. This binary is that harness, and it exercises the same IPC path
//! the UI will use, so a protocol bug shows up here first.
//!
//! It is a *trusted* client (`paths::trusted_clients`), which is why it must be
//! installed next to the service; the daemon refuses anything else.

use std::io::Write;
use std::process::ExitCode;

use vpn_proto::{Command, ErrorCode, Event, Reply, Request, Response, PROTOCOL_VERSION};

/// How long `update` waits for the daemon to finish checking and downloading.
///
/// Generous: the download is up to 300 MB and the CLI must not cut it off, but
/// a service that died mid-check has to be reported rather than hang a script.
#[cfg(windows)]
const UPDATE_TIMEOUT_MS: u32 = 15 * 60 * 1000;

const HELP: &str = "\
292vpnctl - điều khiển 292VPN service

  status            in snapshot hiện tại (JSON)
  watch             theo dõi event tới khi Ctrl-C
  connect           kết nối
  disconnect        ngắt
  nodes             liệt kê node
  select <id>       chọn node
  activate <key>    kích hoạt thiết bị
  license           thông tin bản quyền
  probe             kiểm tra sức khoẻ ngay
  mode <mode>       all | include | exclude
  apps [exe...]     đặt danh sách ứng dụng (rỗng = xoá hết)
  settings <khoá> <giá trị>
                    (khoá: mode, local-port, auto-reconnect, auto-start,
                     tun, theme)
  import <url>      thêm profile từ share link
  remove-profile <id>
  test-profile [id] kiểm tra kết nối tới profile
  logout            xoá phiên hiện tại
  update            kiểm tra và tải cập nhật (chờ kết quả)
  apply-update      cài bản đã tải
  diagnostics       xuất gói chẩn đoán
  why [app]         vì sao một ứng dụng không gọi được (bỏ trống: xếp hạng mọi tiến trình hỏng)
  shutdown          dừng service
  --version         in phiên bản giao thức
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    };
    if command == "--help" || command == "-h" || command == "help" {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if command == "--version" {
        println!(
            "292vpnctl {} (giao thức {})",
            env!("CARGO_PKG_VERSION"),
            PROTOCOL_VERSION
        );
        return ExitCode::SUCCESS;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_target(false)
        .init();

    match run(command, &args[1..]) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("lỗi: {e}");
            ExitCode::FAILURE
        }
    }
}

/// What the CLI should do with the connection once the command is sent.
enum Mode {
    /// Print one reply and exit.
    Once,
    /// Print events until the VPN reaches `expect`, then exit non-zero unless it
    /// got there.
    WaitTerminal { expect: vpn_proto::VpnState },
    /// Wait for the `Update` event the check produces.
    ///
    /// `CheckUpdate` replies with the status it held *before* the background
    /// task started, so printing that reply is guaranteed to be stale: it can
    /// only ever say "downloading, 0 bytes". The real answer arrives as an
    /// event, and waiting for it is what makes `update` usable from a script.
    WaitUpdate,
}

#[cfg(windows)]
fn run(command: &str, rest: &[String]) -> Result<ExitCode, String> {
    let mut conn = Connection::open()?;
    conn.handshake()?;

    // `status` and `watch` only need what the daemon pushes on connect, so they
    // must not send a command first: a mutating `Probe` as a side effect of
    // asking for the state would be a nasty surprise for a monitoring script.
    if command == "watch" {
        conn.stream(None)?;
        return Ok(ExitCode::SUCCESS);
    }
    if command == "status" {
        match conn.initial.take() {
            Some(snapshot) => print_json(&snapshot)?,
            None => conn.stream(Some(1))?,
        }
        return Ok(ExitCode::SUCCESS);
    }

    let (cmd, mode) = build_command(command, rest, conn.initial.as_ref())?;
    let reply = conn.request(cmd)?;

    if let Mode::WaitUpdate = mode {
        // The reply is deliberately discarded: `CheckUpdate` answers with the
        // status it held before the background task started, which is always
        // "downloading, 0 bytes". Printing it would report a stale answer as if
        // it were the result.
        let status = conn.wait_update()?;
        print_json(&status)?;
        return Ok(if status.error.is_some() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        });
    }

    let reply_ok = print_reply(&reply)?;
    if !reply_ok {
        return Ok(ExitCode::FAILURE);
    }
    if let Mode::WaitTerminal { expect } = mode {
        // Wait for the operation to reach a terminal state, then exit. This is
        // what makes `connect` usable from a script: without it the CLI would
        // block forever and every caller would need its own timeout.
        let snapshot = conn.wait_terminal(expect)?;
        print_json(&snapshot)?;
        if snapshot.state != expect {
            eprintln!(
                "kết thúc ở trạng thái {:?}, mong đợi {:?}{}",
                snapshot.state,
                expect,
                snapshot
                    .last_error
                    .as_deref()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default()
            );
            return Ok(ExitCode::FAILURE);
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(windows))]
fn run(_command: &str, _rest: &[String]) -> Result<ExitCode, String> {
    Err("292vpnctl chỉ chạy trên Windows".into())
}

fn build_command(
    command: &str,
    rest: &[String],
    initial: Option<&vpn_proto::Snapshot>,
) -> Result<(Command, Mode), String> {
    let arg = |i: usize| -> Result<&str, String> {
        rest.get(i)
            .map(|s| s.as_str())
            .ok_or_else(|| format!("thiếu tham số thứ {i} cho `{command}`"))
    };

    Ok(match command {
        "connect" => (
            Command::Connect,
            Mode::WaitTerminal {
                expect: vpn_proto::VpnState::Connected,
            },
        ),
        "disconnect" => (
            Command::Disconnect,
            Mode::WaitTerminal {
                expect: vpn_proto::VpnState::Idle,
            },
        ),
        "nodes" => (Command::ListNodes, Mode::Once),
        "select" => (
            Command::SelectNode {
                node_id: arg(0)?.to_string(),
            },
            Mode::Once,
        ),
        "activate" => (
            Command::Activate {
                key: arg(0)?.to_string(),
            },
            Mode::Once,
        ),
        "license" => (Command::License, Mode::Once),
        "probe" => (Command::Probe, Mode::Once),
        "mode" => {
            let mode = match arg(0)? {
                "all" => vpn_proto::RouteMode::All,
                "selected" | "include" => vpn_proto::RouteMode::SelectedOnly,
                "bypass" | "exclude" => vpn_proto::RouteMode::BypassSelected,
                other => return Err(format!("mode không hợp lệ: {other}")),
            };
            (Command::SetMode { mode }, Mode::Once)
        }
        "update" => (Command::CheckUpdate, Mode::WaitUpdate),
        "apply-update" => (Command::ApplyUpdate, Mode::Once),
        "diagnostics" => (Command::ExportDiagnostics, Mode::Once),
        "why" => (
            Command::DiagnoseApp {
                // No argument is valid and useful: it ranks every process that
                // failed, which is the answer for a user who does not know which
                // process owns their call app.
                app: rest.first().cloned().unwrap_or_default(),
            },
            Mode::Once,
        ),
        "logout" => (Command::Logout, Mode::Once),
        "import" => (
            Command::ImportProfile {
                url: arg(0)?.to_string(),
            },
            Mode::Once,
        ),
        "remove-profile" => (
            Command::RemoveProfile {
                id: arg(0)?.to_string(),
            },
            Mode::Once,
        ),
        "test-profile" => (
            Command::TestProfile {
                id: rest.first().cloned().unwrap_or_default(),
            },
            Mode::Once,
        ),
        "apps" => {
            // `apps` with no argument clears the list; each further argument
            // adds one entry. The daemon takes the whole list every time, so a
            // partial update is impossible — that is deliberate.
            let apps = rest
                .iter()
                .filter_map(|value| vpn_proto::AppEntry::from_raw(value))
                .collect();
            (Command::SetApps { apps }, Mode::Once)
        }
        "settings" => {
            // Settings is a whole struct, so the change has to be applied to a
            // copy of what the daemon currently holds. The snapshot pushed on
            // handshake is the only race-free source: asking again would let
            // another client's change slip in between read and write.
            let key = arg(0)?;
            let value = rest.get(1).map(|s| s.as_str()).unwrap_or("");
            let mut settings = initial
                .ok_or("chưa nhận được snapshot, không đọc được settings")?
                .settings
                .clone();
            match key {
                "mode" => {
                    settings.mode = match value {
                        "all" => vpn_proto::RouteMode::All,
                        "selected" | "include" => vpn_proto::RouteMode::SelectedOnly,
                        "bypass" | "exclude" => vpn_proto::RouteMode::BypassSelected,
                        other => return Err(format!("mode không hợp lệ: {other}")),
                    }
                }
                "local-port" => {
                    settings.local_port = value
                        .parse()
                        .map_err(|_| format!("cổng không hợp lệ: {value}"))?;
                }
                "auto-reconnect" => settings.auto_reconnect = parse_bool(value)?,
                "auto-start" => settings.auto_start = parse_bool(value)?,
                "tun" => settings.tun = parse_bool(value)?,
                "theme" => {
                    settings.theme = match value {
                        "light" => vpn_proto::Theme::Light,
                        "dark" => vpn_proto::Theme::Dark,
                        other => return Err(format!("theme không hợp lệ: {other}")),
                    }
                }
                other => return Err(format!("khoá settings không nhận ra: {other}")),
            }
            (Command::SetSettings { settings }, Mode::Once)
        }
        "shutdown" => (Command::Shutdown { force: false }, Mode::Once),
        other => return Err(format!("lệnh không nhận ra: {other}")),
    })
}

/// `true`/`false`/`1`/`0`/`on`/`off`, because a CLI flag that only accepts
/// `true` is a papercut.
fn parse_bool(value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Ok(true),
        "0" | "false" | "off" | "no" => Ok(false),
        other => Err(format!("giá trị đúng/sai không hợp lệ: {other}")),
    }
}

fn print_reply(reply: &Reply) -> Result<bool, String> {
    match reply {
        Reply::Unit => {
            println!("ok");
            Ok(true)
        }
        Reply::Pong {
            version,
            service_version,
        } => {
            println!("service {service_version}, giao thức {version}");
            Ok(true)
        }
        Reply::Nodes { nodes } => {
            let mut out = std::io::stdout();
            for node in nodes {
                writeln!(
                    out,
                    "{}\t{}\t{}",
                    node.id,
                    node.name,
                    node.country.as_deref().unwrap_or("-")
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(true)
        }
        Reply::Snapshot(snapshot) => print_json(snapshot.as_ref()).map(|_| true),
        Reply::License(info) => print_json(info).map(|_| true),
        Reply::ProfileTest {
            ok,
            latency_ms,
            error,
        } => {
            match (ok, latency_ms, error) {
                (true, Some(ms), _) => println!("ok, {ms} ms"),
                (true, None, _) => println!("ok"),
                (false, _, Some(e)) => println!("thất bại: {e}"),
                (false, _, None) => println!("thất bại"),
            }
            // A reachability test that failed is a failing command; exiting 0
            // would make `292vpnctl test-profile` useless from a script.
            Ok(*ok)
        }
        Reply::Update(status) => print_json(status).map(|_| true),
        Reply::AppDiagnosis {
            app,
            summary,
            report,
        } => {
            println!("{summary}");
            if app.trim().is_empty() {
                // Machine-wide: the ranking is the answer, and the per-app
                // sections below would be empty noise.
                if !report.top_processes.is_empty() {
                    println!();
                    println!("── xếp hạng tiến trình hỏng ──");
                    for p in &report.top_processes {
                        println!(
                            "  {:<30} {} lỗi  {} TCP / {} UDP",
                            p.process, p.failures, p.tcp_connections, p.udp_flows
                        );
                        println!("      {} ×{}  {}", p.worst_target, p.worst_count, p.worst_cause);
                        let local = p.total_failures_including_local.saturating_sub(p.failures);
                        if local > 0 {
                            println!("      (+{local} lần hỏng trong mạng nội bộ, không tính)");
                        }
                    }
                }
                println!();
                println!(
                    "tổng lỗi trong log: {} (không gán được: {})",
                    report.total_failures, report.unattributed
                );
                print_parse_warnings(report);
                return Ok(true);
            }
            // The machine-readable half goes to stderr so `why` can be piped or
            // parsed without splitting the prose. Detail is what a support
            // engineer greps; the summary is what the user reads.
            println!();
            println!("── {app} ──");
            println!(
                "tổng lỗi trong log: {} (không gán được: {})",
                report.total_failures, report.unattributed
            );
            if !report.app_endpoints.is_empty() {
                println!("đích đã kết nối:");
                for endpoint in &report.app_endpoints {
                    println!(
                        "  {}{} ×{} qua {}[{}]",
                        endpoint.target,
                        if endpoint.udp { " udp" } else { "" },
                        endpoint.attempts,
                        endpoint.outbound_type,
                        endpoint.outbound
                    );
                }
            }
            if !report.app_failures.is_empty() {
                println!("lỗi kết nối ra internet:");
                for failure in &report.app_failures {
                    println!(
                        "  {} ×{}  {}{}",
                        failure.target,
                        failure.count,
                        failure.cause,
                        if failure.intermittent {
                            "  (không ổn định)"
                        } else {
                            ""
                        }
                    );
                    if !failure.sample.is_empty() {
                        println!("     engine: {}", failure.sample);
                    }
                }
            }
            if report.local_failures > 0 {
                println!(
                    "  (thêm {} lần hỏng tới máy trong mạng nội bộ, không liên quan VPN)",
                    report.local_failures
                );
            }
            if !report.app_closed.is_empty() {
                println!("luồng đã kết nối rồi bị đóng:");
                for closed in &report.app_closed {
                    println!("  {} ×{}", closed.cause, closed.count);
                }
            }
            if !report.shared_targets.is_empty() {
                println!("đích hỏng chung với tiến trình khác:");
                for target in &report.shared_targets {
                    println!("  {target}");
                }
            }
            print_parse_warnings(report);
            Ok(true)
        }
        Reply::Diagnostics { path } => {
            println!("{path}");
            Ok(true)
        }
    }
}

/// Warn when the report is built on a log the parser could not read fully.
///
/// Two counters matter and neither is a user problem, so they are printed as a
/// footer rather than mixed into the summary: `unparsed` lines mean the analyser
/// under-reported failures (a bug worth fixing), and `unattributed` failures mean
/// the log had no process line for a connection, which weakens any per-app
/// conclusion. Silence here would let the report look complete when it is not.
fn print_parse_warnings(report: &vpn_proto::AppDiagnosisReport) {
    if report.unparsed > 0 {
        println!(
            "cảnh báo: {} dòng lỗi kết nối không đọc được, nên số liệu trên có thể thiếu. \
             Đây là lỗi của công cụ chẩn đoán, hãy xuất gói chẩn đoán để báo lại.",
            report.unparsed
        );
    }
    if report.unattributed > 0 {
        println!(
            "cảnh báo: {} lỗi kết nối không gán được cho tiến trình nào, nên kết luận theo \
             ứng dụng có thể thiếu.",
            report.unattributed
        );
    }
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

#[cfg(windows)]
struct Connection {
    pipe: vpn_winsys::pipe_client::PipeClient,
    next_id: u64,
    /// Snapshot pushed on connect.
    ///
    /// The daemon broadcasts the current state when a client registers, which
    /// happens *before* the `Hello` reply. A client that discarded it would
    /// wait forever for "the next" snapshot, because a stable daemon may not
    /// produce one.
    initial: Option<vpn_proto::Snapshot>,
    /// An `Update` event that arrived while a reply was still being awaited.
    ///
    /// The daemon broadcasts the update result as soon as the background task
    /// finishes, which can be before the `CheckUpdate` reply reaches us. The
    /// request loop already discards other events, so it has to keep this one
    /// or a fast check would look like "no answer arrived".
    pending_update: Option<vpn_proto::UpdateStatus>,
}

#[cfg(windows)]
impl Connection {
    fn open() -> Result<Self, String> {
        let pipe = vpn_winsys::pipe_client::PipeClient::connect(&vpn_proto::pipe_name())
            .map_err(|e| format!("không kết nối được service: {e}"))?;
        Ok(Self {
            pipe,
            next_id: 1,
            initial: None,
            pending_update: None,
        })
    }

    fn handshake(&mut self) -> Result<(), String> {
        // Identify the server too. The DACL lets any interactive user create a
        // pipe with this name *before* the real service starts, and an
        // unverified client would happily hand its activation key to it.
        let expected = vpn_winsys::paths::service_exe();
        self.pipe.verify_server(&expected)?;

        let reply = self.request(Command::Hello {
            version: PROTOCOL_VERSION,
            client_version: format!("292vpnctl/{}", env!("CARGO_PKG_VERSION")),
        })?;
        match reply {
            Reply::Pong { .. } => Ok(()),
            other => Err(format!("bắt tay trả về {other:?}")),
        }
    }

    /// Wait until the VPN reaches a state that will not change on its own.
    ///
    /// `Connecting`/`Reconnecting`/`Disconnecting` are transient; everything
    /// else is terminal. Anything but `Connected` means the attempt failed, and
    /// the caller turns that into a non-zero exit code.
    fn wait_terminal(
        &mut self,
        expect: vpn_proto::VpnState,
    ) -> Result<vpn_proto::Snapshot, String> {
        // `initial` is the snapshot pushed at handshake, i.e. *before* the
        // command on this connection. Returning it when it happens to be
        // terminal made `connect` print the previous failure verbatim while the
        // daemon was already connecting — a false negative in every script.
        // Only a state that already satisfies the request can be returned as is;
        // anything else must come from a frame pushed after the command.
        let initial = self.initial.take();
        if let Some(snapshot) = &initial {
            if snapshot.state == expect {
                return Ok(snapshot.clone());
            }
        }
        let mut latest = None;
        loop {
            match self.pipe.read_json::<Frame>() {
                Ok(Some(Frame::Event(Event::Snapshot(snapshot)))) => {
                    let snapshot = *snapshot;
                    if is_terminal(snapshot.state) {
                        return Ok(snapshot);
                    }
                    latest = Some(snapshot);
                }
                Ok(Some(_)) => continue,
                Ok(None) => {
                    return Err(match latest {
                        Some(s) => {
                            format!("service đóng kết nối khi còn ở trạng thái {:?}", s.state)
                        }
                        None => "service đóng kết nối".to_string(),
                    })
                }
                Err(e) => return Err(format!("đọc event: {e}")),
            }
        }
    }

    /// Wait for the `Update` event that a `CheckUpdate` produces.
    ///
    /// Bounded: a real download can take minutes, but a daemon that has stopped
    /// answering must not hang a script forever.
    fn wait_update(&mut self) -> Result<vpn_proto::UpdateStatus, String> {
        if let Some(status) = self.pending_update.take() {
            return Ok(status);
        }
        loop {
            match self
                .pipe
                .read_json_timeout::<Frame>(UPDATE_TIMEOUT_MS)
                .map_err(|e| format!("chờ kết quả cập nhật: {e}"))?
            {
                Some(Frame::Event(Event::Update(status))) => return Ok(status),
                Some(Frame::Event(_)) | Some(Frame::Response(_)) => continue,
                None => return Err("service đóng kết nối trước khi báo kết quả".into()),
            }
        }
    }

    fn request(&mut self, command: Command) -> Result<Reply, String> {
        let id = self.next_id;
        self.next_id += 1;

        let request = Request { id, command };
        self.pipe
            .write_json(&request)
            .map_err(|e| format!("gửi lệnh: {e}"))?;

        // Events may arrive before the reply (a snapshot broadcast, for
        // instance). Keeping the first snapshot here is what makes `status`
        // work: it is the only snapshot a stable daemon will send.
        loop {
            match self.pipe.read_json::<Frame>() {
                Ok(Some(Frame::Response(response))) if response.id == id => {
                    return response.result.map_err(display_error);
                }
                Ok(Some(Frame::Event(Event::Snapshot(snapshot)))) => {
                    if self.initial.is_none() {
                        self.initial = Some(*snapshot);
                    }
                }
                // A fast check can finish before its own reply is written, so
                // the result may overtake the response on this same queue.
                Ok(Some(Frame::Event(Event::Update(status)))) => {
                    self.pending_update = Some(status);
                }
                Ok(Some(_)) => continue,
                Ok(None) => return Err("service đóng kết nối".into()),
                Err(e) => return Err(format!("đọc phản hồi: {e}")),
            }
        }
    }

    /// Print events until the pipe closes, or until `limit` events were seen.
    ///
    /// `Some(1)` is what `status` uses: the register broadcast is the whole
    /// snapshot, so one event is enough and the CLI exits without waiting for a
    /// state change that may never come.
    fn stream(&mut self, limit: Option<usize>) -> Result<(), String> {
        let mut seen = 0usize;
        loop {
            match self.pipe.read_json::<Frame>() {
                Ok(Some(Frame::Event(event))) => {
                    print_event(&event);
                    seen += 1;
                    if limit.is_some_and(|n| seen >= n) {
                        return Ok(());
                    }
                }
                Ok(Some(Frame::Response(_))) => continue,
                Ok(None) => return Ok(()),
                Err(e) => return Err(format!("đọc event: {e}")),
            }
        }
    }
}

#[cfg(windows)]
fn print_event(event: &Event) {
    match event {
        Event::Snapshot(snapshot) => {
            // Scripts pipe this into `jq`; one compact object per line keeps a
            // soak run readable and machine-parsable.
            if let Ok(text) = serde_json::to_string(snapshot) {
                println!("{text}");
            }
        }
        other => {
            if let Ok(text) = serde_json::to_string(other) {
                println!("{text}");
            }
        }
    }
}

#[cfg(windows)]
fn display_error(e: ErrorCode) -> String {
    e.to_string()
}

/// States the VPN will not leave without a new command.
fn is_terminal(state: vpn_proto::VpnState) -> bool {
    !matches!(
        state,
        vpn_proto::VpnState::Connecting
            | vpn_proto::VpnState::Reconnecting
            | vpn_proto::VpnState::Disconnecting
            | vpn_proto::VpnState::Activating
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_documented_command_parses() {
        // A typo in the help text that is not a real command would be a silent
        // trap for whoever follows the docs at 3 a.m.
        for line in HELP.lines().map(str::trim) {
            let Some(name) = line.split_whitespace().next() else {
                continue;
            };
            if name.starts_with('-') || name.starts_with("292vpnctl") || name.is_empty() {
                continue;
            }
            // Continuation lines of a multi-line entry are indented and carry
            // prose (a leading parenthesis, a trailing comma), not a bare
            // command name.
            if !name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '-' || c == '_')
            {
                continue;
            }
            // `status` and `watch` are handled before `build_command`; they read
            // the register broadcast instead of sending a command.
            if name == "status" || name == "watch" {
                continue;
            }
            let args: Vec<String> = match name {
                "select" => vec!["id".into()],
                "activate" => vec!["KEY".into()],
                "mode" => vec!["all".into()],
                "import" => vec!["vless://x@1.2.3.4:443".into()],
                "remove-profile" => vec!["id".into()],
                "settings" => vec!["theme".into(), "dark".into()],
                // The help text writes it as `why <app>`, so the parser sees a
                // bare `why`; without an argument the test would be asserting
                // that an unusable invocation builds.
                "why" => vec!["viber".into()],
                _ => Vec::new(),
            };
            // `settings` needs the snapshot the CLI receives on handshake; a
            // default one stands in for it here.
            let initial = vpn_proto::Snapshot::default();
            assert!(
                build_command(name, &args, Some(&initial)).is_ok(),
                "`{name}` có trong help nhưng không dựng được lệnh"
            );
        }
    }

    #[test]
    fn connect_waits_for_a_terminal_state_instead_of_streaming_forever() {
        // A `connect` that never exits is unusable from a script, which is the
        // whole point of the CLI.
        let (_, mode) = build_command("connect", &[], None).unwrap();
        assert!(matches!(
            mode,
            Mode::WaitTerminal {
                expect: vpn_proto::VpnState::Connected
            }
        ));
        let (_, mode) = build_command("disconnect", &[], None).unwrap();
        assert!(matches!(
            mode,
            Mode::WaitTerminal {
                expect: vpn_proto::VpnState::Idle
            }
        ));
        // Everything else returns as soon as the daemon replies.
        let (_, mode) = build_command("probe", &[], None).unwrap();
        assert!(matches!(mode, Mode::Once));
    }

    #[test]
    fn update_waits_for_the_result_instead_of_printing_the_stale_reply() {
        // `CheckUpdate` replies with the status held *before* the background
        // task starts, so a `Mode::Once` here would print "downloading, 0
        // bytes" and exit 0 — reporting a check that has not run yet.
        let (_, mode) = build_command("update", &[], None).unwrap();
        assert!(matches!(mode, Mode::WaitUpdate));
        // `apply-update` installs what is already downloaded, so there is
        // nothing to wait for beyond the reply.
        let (_, mode) = build_command("apply-update", &[], None).unwrap();
        assert!(matches!(mode, Mode::Once));
    }

    #[test]
    fn terminal_states_are_the_stable_ones() {
        use vpn_proto::VpnState;
        for transient in [
            VpnState::Connecting,
            VpnState::Reconnecting,
            VpnState::Disconnecting,
            VpnState::Activating,
        ] {
            assert!(!is_terminal(transient), "{transient:?} phải là tạm thời");
        }
        for stable in [
            VpnState::Idle,
            VpnState::Connected,
            VpnState::Failed,
            VpnState::Blocked,
        ] {
            assert!(is_terminal(stable), "{stable:?} phải là kết thúc");
        }
    }

    #[test]
    fn mode_names_map_to_the_real_variants() {
        for (input, expected) in [
            ("all", vpn_proto::RouteMode::All),
            ("selected", vpn_proto::RouteMode::SelectedOnly),
            ("bypass", vpn_proto::RouteMode::BypassSelected),
        ] {
            let (cmd, _) = build_command("mode", &[input.to_string()], None).unwrap();
            match cmd {
                Command::SetMode { mode } => assert_eq!(mode, expected),
                other => panic!("expected SetMode, got {other:?}"),
            }
        }
        assert!(build_command("mode", &["nonsense".into()], None).is_err());
    }

    #[test]
    fn missing_arguments_are_reported_not_panicked() {
        assert!(build_command("select", &[], None).is_err());
        assert!(build_command("activate", &[], None).is_err());
        assert!(build_command("mode", &[], None).is_err());
    }
}

/// Either kind of frame that can arrive on the stream.
#[cfg(windows)]
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Frame {
    Response(Response),
    Event(Event),
}
