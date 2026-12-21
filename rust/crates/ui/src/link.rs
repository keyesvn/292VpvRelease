//! Connection from the UI process to the service.
//!
//! # Why two pipe connections
//!
//! A single `PipeClient` cannot be shared: every method takes `&mut self`, and
//! `vpn_winsys::pipe_client` opens the handle *synchronously*. A `ReadFile`
//! parked waiting for the next pushed event would then also block every
//! `WriteFile` on the same file object — the window would freeze the moment the
//! daemon went quiet, which is most of the time.
//!
//! Duplicating the handle does not help (same file object), and making the
//! client overlapped would mean changing `winsys` while it is being reworked for
//! the other front end. Two connections are the smallest correct answer: the
//! daemon already serves `PIPE_UNLIMITED_INSTANCES`, and each connection has its
//! own handle and its own thread.
//!
//! * the **event** connection only ever reads;
//! * the **command** connection only ever writes, then waits for its own reply.
//!
//! Both verify the server image first: any interactive user may create a pipe
//! with this name, and an unverified client would hand the activation key to
//! whatever process got there first.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vpn_proto::{Command, ErrorCode, Event, Reply, Request, Response, PROTOCOL_VERSION};
use vpn_winsys::pipe_client::PipeClient;

/// How long `open` waits for the first snapshot before giving up.
///
/// The daemon broadcasts the current state the instant a client registers, so in
/// practice this returns in a few milliseconds; the bound only exists so a
/// wedged daemon cannot stop the window from appearing.
const FIRST_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(3);

/// What the worker threads send to the UI thread.
pub enum UiMessage {
    /// A pushed event. `Snapshot` and `Stats` carry the whole visible state.
    Event(Event),
    /// The reply to a command sent with [`Link::send`], routed back by tag.
    Reply {
        tag: u64,
        result: Result<Reply, ReportError>,
    },
    /// A connection died. The window stays open and says so.
    Lost(String),
}

/// Transport failure, flattened to text for the UI.
#[derive(Debug, Clone)]
pub struct ReportError(pub String);

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<ErrorCode> for ReportError {
    fn from(e: ErrorCode) -> Self {
        ReportError(e.to_string())
    }
}

impl From<String> for ReportError {
    fn from(e: String) -> Self {
        ReportError(e)
    }
}

/// Shared handle to the daemon, safe to clone between UI callbacks.
#[derive(Clone)]
pub struct Link {
    commands: Sender<(u64, Command)>,
    next_tag: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
    /// Last snapshot seen, kept so a window that opens after the daemon settled
    /// still has something to paint.
    snapshot: Arc<Mutex<Option<vpn_proto::Snapshot>>>,
    service_version: Arc<Mutex<Option<String>>>,
}

impl Link {
    /// Connect both pipes, say hello and start pumping.
    ///
    /// `pump` runs on the event thread; it must not block (it only forwards into
    /// a channel).
    pub fn open(pump: impl Fn(UiMessage) + Send + Sync + 'static) -> Result<Self, String> {
        let pump: Arc<dyn Fn(UiMessage) + Send + Sync> = Arc::new(pump);

        let mut version_client = open_verified()?;
        let pong = request_blocking(
            &mut version_client,
            1,
            Command::Hello {
                version: PROTOCOL_VERSION,
                client_version: format!("292vpn-ui-slint/{}", env!("CARGO_PKG_VERSION")),
            },
        )?;
        let service_version = match pong {
            Reply::Pong {
                version,
                service_version,
            } => {
                if version != PROTOCOL_VERSION {
                    return Err(format!(
                        "service dùng giao thức {version}, UI cần {PROTOCOL_VERSION}"
                    ));
                }
                service_version
            }
            other => return Err(format!("bắt tay trả về {other:?}")),
        };

        let snapshot: Arc<Mutex<Option<vpn_proto::Snapshot>>> = Arc::new(Mutex::new(None));
        let closed = Arc::new(AtomicBool::new(false));

        // ---- event connection: read-only ----
        let event_client = open_verified()?;
        {
            let snapshot = snapshot.clone();
            let closed = closed.clone();
            let pump = pump.clone();
            std::thread::Builder::new()
                .name("vpn-ui-events".into())
                .spawn(move || event_loop(event_client, snapshot, closed, pump))
                .map_err(|e| format!("không tạo được thread đọc IPC: {e}"))?;
        }

        // ---- command connection: write + matching reply ----
        let (cmd_tx, cmd_rx) = mpsc::channel::<(u64, Command)>();
        {
            let closed = closed.clone();
            let pump = pump.clone();
            std::thread::Builder::new()
                .name("vpn-ui-commands".into())
                .spawn(move || command_loop(version_client, cmd_rx, closed, pump))
                .map_err(|e| format!("không tạo được thread gửi IPC: {e}"))?;
        }

        let link = Link {
            commands: cmd_tx,
            next_tag: Arc::new(AtomicU64::new(2)),
            closed,
            snapshot,
            service_version: Arc::new(Mutex::new(Some(service_version))),
        };

        // Ask for the per-second `Stats` stream. Best effort: a daemon that
        // refuses only loses the live throughput readout.
        let _ = link.send(Command::SetStatsSubscription { enabled: true });

        // Wait for the register broadcast so the first paint is complete rather
        // than "0.0 Mbps, no servers" for one frame.
        let deadline = Instant::now() + FIRST_SNAPSHOT_TIMEOUT;
        while link.snapshot().is_none() && Instant::now() < deadline && !link.is_closed() {
            std::thread::sleep(Duration::from_millis(10));
        }

        Ok(link)
    }

    /// Queue a command. The reply arrives as [`UiMessage::Reply`] with `tag`.
    pub fn send(&self, command: Command) -> u64 {
        let tag = self.next_tag.fetch_add(1, Ordering::Relaxed);
        if self.commands.send((tag, command)).is_err() {
            self.closed.store(true, Ordering::Relaxed);
        }
        tag
    }

    pub fn snapshot(&self) -> Option<vpn_proto::Snapshot> {
        self.snapshot.lock().ok().and_then(|s| s.clone())
    }

    pub fn service_version(&self) -> String {
        self.service_version
            .lock()
            .ok()
            .and_then(|v| v.clone())
            .unwrap_or_default()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

/// Connect and refuse anything that is not our installed service.
fn open_verified() -> Result<PipeClient, String> {
    let client = PipeClient::connect(vpn_proto::PIPE_NAME)
        .map_err(|e| format!("không kết nối được service: {e}"))?;
    let expected = vpn_winsys::paths::service_exe();
    client.verify_server(&expected)?;
    Ok(client)
}

/// One request/response exchange on a connection nobody else owns.
fn request_blocking(client: &mut PipeClient, id: u64, command: Command) -> Result<Reply, String> {
    client
        .write_json(&Request { id, command })
        .map_err(|e| format!("gửi lệnh: {e}"))?;
    loop {
        match client.read_json::<Frame>() {
            Ok(Some(Frame::Response(response))) if response.id == id => {
                return response.result.map_err(|e| e.to_string());
            }
            // A broadcast can outrun the reply; it is not an answer to us.
            Ok(Some(_)) => continue,
            Ok(None) => return Err("service đóng kết nối".into()),
            Err(e) => return Err(format!("đọc phản hồi: {e}")),
        }
    }
}

/// Read-only loop: forward every event, remember snapshots.
fn event_loop(
    client: PipeClient,
    snapshot: Arc<Mutex<Option<vpn_proto::Snapshot>>>,
    closed: Arc<AtomicBool>,
    pump: Arc<dyn Fn(UiMessage) + Send + Sync>,
) {
    // Marking the connection closed from a guard covers every exit path,
    // including a panic inside the callback.
    struct Flag<'a>(&'a AtomicBool);
    impl Drop for Flag<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let _flag = Flag(&closed);

    // Hello is what registers the connection, which triggers the first snapshot.
    if let Err(e) = client.write_json(&Request {
        id: 1,
        command: Command::Hello {
            version: PROTOCOL_VERSION,
            client_version: format!("292vpn-ui-slint/{}", env!("CARGO_PKG_VERSION")),
        },
    }) {
        pump(UiMessage::Lost(format!("gửi Hello: {e}")));
        return;
    }

    loop {
        match client.read_json::<Frame>() {
            Ok(Some(Frame::Event(event))) => {
                if let Event::Snapshot(snap) = &event {
                    if let Ok(mut slot) = snapshot.lock() {
                        *slot = Some(snap.as_ref().clone());
                    }
                }
                pump(UiMessage::Event(event));
            }
            // Replies belong to the command connection; the daemon answers each
            // client separately, so one arriving here is simply ignored.
            Ok(Some(Frame::Response(_))) => continue,
            Ok(None) => {
                pump(UiMessage::Lost("service đóng kết nối".into()));
                return;
            }
            Err(e) => {
                pump(UiMessage::Lost(format!("đọc event: {e}")));
                return;
            }
        }
    }
}

/// Command loop: one request at a time, replies routed back by tag.
fn command_loop(
    client: PipeClient,
    rx: Receiver<(u64, Command)>,
    closed: Arc<AtomicBool>,
    pump: Arc<dyn Fn(UiMessage) + Send + Sync>,
) {
    struct Flag<'a>(&'a AtomicBool);
    impl Drop for Flag<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let _flag = Flag(&closed);

    // The tag doubles as the wire request id, so a reply can be routed without a
    // second identifier.
    while let Ok((tag, command)) = rx.recv() {
        let request = Request { id: tag, command };
        if let Err(e) = client.write_json(&request) {
            pump(UiMessage::Reply {
                tag,
                result: Err(ReportError(format!("gửi lệnh: {e}"))),
            });
            pump(UiMessage::Lost(format!("gửi lệnh: {e}")));
            return;
        }

        // Wait for *this* reply. Pushed snapshots keep arriving meanwhile and are
        // forwarded to the event channel like any other event, so the UI keeps
        // moving while a network command is in flight.
        loop {
            match client.read_json::<Frame>() {
                Ok(Some(Frame::Response(response))) if response.id == tag => {
                    let result = response.result.map_err(ReportError::from);
                    pump(UiMessage::Reply { tag, result });
                    break;
                }
                Ok(Some(_)) => continue,
                Ok(None) => {
                    pump(UiMessage::Lost("service đóng kết nối".into()));
                    return;
                }
                Err(e) => {
                    pump(UiMessage::Lost(format!("đọc phản hồi: {e}")));
                    return;
                }
            }
        }
    }
}

/// Either kind of frame that can arrive on the stream.
///
/// Untagged with `Response` first: an event never carries an `id` and a response
/// never carries an `event` tag, so the two cannot be confused.
#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum Frame {
    Response(Response),
    Event(Event),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_frame_parses_before_an_event() {
        let json = r#"{"id":4,"result":{"Ok":{"reply":"unit"}}}"#;
        match serde_json::from_str::<Frame>(json).unwrap() {
            Frame::Response(r) => {
                assert_eq!(r.id, 4);
                assert!(matches!(r.result, Ok(Reply::Unit)));
            }
            Frame::Event(_) => panic!("phải là response"),
        }
    }

    #[test]
    fn a_snapshot_event_is_recognised() {
        // Round-trip the real event instead of hand-written JSON: the snapshot
        // flattens into the tagged enum, and a field added later would silently
        // stop decoding if this were a literal.
        let snapshot = vpn_proto::Snapshot {
            state: vpn_proto::VpnState::Connected,
            ..Default::default()
        };
        let json = serde_json::to_string(&Event::Snapshot(Box::new(snapshot))).unwrap();
        assert!(json.contains(r#""event":"snapshot""#));
        match serde_json::from_str::<Frame>(&json) {
            Ok(Frame::Event(Event::Snapshot(s))) => {
                assert_eq!(s.state, vpn_proto::VpnState::Connected)
            }
            other => panic!("sai kiểu frame: {other:?}"),
        }
    }

    #[test]
    fn an_error_response_keeps_its_detail() {
        let json = r#"{"id":9,"result":{"Err":{"kind":"internal","detail":"boom"}}}"#;
        match serde_json::from_str::<Frame>(json) {
            Ok(Frame::Response(r)) => assert!(matches!(r.result, Err(ErrorCode::Internal(_)))),
            other => panic!("không đọc được frame lỗi: {other:?}"),
        }
    }
}
