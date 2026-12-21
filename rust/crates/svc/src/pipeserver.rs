//! Named pipe server: one tokio task per client, one length-prefixed JSON
//! stream in each direction.
//!
//! Protocol:
//! * client connects, first frame must be `Command::Hello`
//! * the server verifies the client image is our `292vpn-ui.exe` **before**
//!   reading any command, so an unrelated process cannot even probe the daemon
//! * responses are matched by `Request::id`
//! * events are pushed on the same stream, interleaved with responses
//!
//! `CreateNamedPipeW` is blocking, so instance creation runs on a dedicated
//! thread that hands connected instances to Tokio.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc;
use vpn_proto::{Command, ErrorCode, Request, Response, PROTOCOL_VERSION};

use crate::manager::{ClientFrame, Incoming, Message};

static NEXT_CLIENT: AtomicU64 = AtomicU64::new(0);

/// Accept loop. One blocking thread creates instances, Tokio serves them.
///
/// `ready` fires after the *first* instance exists, so the daemon only reports
/// `SERVICE_RUNNING` (or launches the UI) once a client can actually connect.
/// Creating the instance is what binds the name; without this the first
/// `CreateFileW` races and fails with `ERROR_FILE_NOT_FOUND`.
pub async fn serve(
    tx: mpsc::UnboundedSender<Message>,
    ready: tokio::sync::oneshot::Sender<()>,
) -> Result<(), ErrorCode> {
    let mut ready = Some(ready);
    // Resolved once: the name cannot change while the daemon runs, and reading
    // the environment per iteration would let a race produce two names.
    let name = vpn_proto::pipe_name();

    loop {
        let pipe = match crate::winpipe::PipeInstance::create(&name) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(error = %e, "không tạo được pipe instance");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
        };

        if let Some(signal) = ready.take() {
            let _ = signal.send(());
        }

        // Blocking connect on the blocking pool keeps the async runtime free.
        let connected = tokio::task::spawn_blocking(move || {
            let result = pipe.connect();
            (pipe, result)
        })
        .await;

        let Ok((pipe, result)) = connected else {
            continue;
        };
        if let Err(e) = result {
            tracing::warn!(error = %e, "pipe connect thất bại");
            continue;
        }

        let tx = tx.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(e) = serve_client(pipe, tx) {
                tracing::debug!(error = %e, "client ngắt kết nối");
            }
        });
    }
}

/// Serve one connected instance.
///
/// Two threads per client, because a single thread cannot both wait for the
/// next request and deliver an event: `ReadFile` blocks, and the client is
/// entitled to sit idle waiting for a pushed `Snapshot`. The classic
/// single-loop bug is that a `CheckUpdate` reply only reaches the UI when the
/// UI happens to send another command, which looks like a hang.
fn serve_client(
    mut pipe: crate::winpipe::PipeInstance,
    tx: mpsc::UnboundedSender<Message>,
) -> Result<(), ErrorCode> {
    // Authenticate before reading anything.
    let trusted = vpn_winsys::paths::trusted_clients();
    let actual = pipe.client_image_path()?;
    vpn_winsys::pipe::verify_client(&trusted, &actual)?;

    let client_id = NEXT_CLIENT.fetch_add(1, Ordering::Relaxed) + 1;
    tracing::debug!(client_id, client = %actual.display(), "IPC client kết nối");

    // Handshake before registering or spawning the writer: a client that fails
    // it is answered once and dropped, and there is exactly one thread writing
    // to the pipe while this happens.
    let hello = match handshake(&mut pipe) {
        Ok(request) => request,
        Err(e) => {
            tracing::debug!(client_id, error = %e, "bắt tay thất bại");
            return Ok(());
        }
    };

    let (frame_tx, frame_rx) = mpsc::unbounded_channel::<ClientFrame>();

    // Writer owns the duplicated handle so it can flush while the reader is
    // blocked. The channel is unbounded, so the manager never blocks on a slow
    // client; a dead client is detected on the first failed write.
    let writer_pipe = pipe.try_clone()?;
    let reader_alive = Arc::new(AtomicBool::new(true));
    let writer_flag = reader_alive.clone();
    let writer = std::thread::Builder::new()
        .name(format!("292vpn-ipc-w{client_id}"))
        .spawn(move || write_loop(writer_pipe, frame_rx, writer_flag))
        .map_err(|e| ErrorCode::Internal(format!("tạo writer thread: {e}")))?;

    if tx
        .send(Message::Register {
            client_id,
            frames: frame_tx.clone(),
        })
        .is_err()
    {
        reader_alive.store(false, Ordering::Relaxed);
        drop(frame_tx);
        let _ = writer.join();
        return Ok(());
    }

    // The writer is running before the reader starts, but `read_loop` receives
    // the `Hello` explicitly so the ordering (register → Hello reply) holds.
    read_loop(&mut pipe, client_id, &tx, &frame_tx, Some(hello));

    // Stop the writer: wake it if it is parked on a full pipe buffer, and drop
    // our sender so a writer blocked in `blocking_recv` sees the channel close.
    reader_alive.store(false, Ordering::Relaxed);
    pipe.disconnect();
    let _ = tx.send(Message::Unregister { client_id });
    drop(frame_tx);
    let _ = writer.join();
    Ok(())
}

/// Pump frames until the pipe breaks or the reader says the client is gone.
fn write_loop(
    mut pipe: crate::winpipe::PipeInstance,
    mut frames: mpsc::UnboundedReceiver<ClientFrame>,
    alive: Arc<AtomicBool>,
) {
    tracing::debug!("writer thread bắt đầu");
    loop {
        // Drain whatever is already queued first: a burst of snapshots should
        // not wait for the next wake-up.
        let mut wrote_any = false;
        while let Ok(frame) = frames.try_recv() {
            if !write_frame(&mut pipe, frame) {
                return;
            }
            wrote_any = true;
        }

        if !alive.load(Ordering::Relaxed) {
            // Reader is done; flush anything left, then stop.
            while let Ok(frame) = frames.try_recv() {
                if !write_frame(&mut pipe, frame) {
                    return;
                }
            }
            return;
        }

        if wrote_any {
            continue;
        }

        // Nothing queued and the client is still there: block for the next
        // frame. `blocking_recv` is fine here, we are on a plain thread.
        tracing::debug!("writer chờ frame");
        match frames.blocking_recv() {
            Some(frame) => {
                if !write_frame(&mut pipe, frame) {
                    return;
                }
            }
            None => {
                tracing::debug!("kênh frame đóng");
                return;
            }
        }
    }
}

fn write_frame(pipe: &mut crate::winpipe::PipeInstance, frame: ClientFrame) -> bool {
    let result = match frame {
        ClientFrame::Response(response) => pipe.write_json(&response),
        ClientFrame::Event(event) => pipe.write_json(&event),
    };
    match result {
        Ok(()) => {
            tracing::debug!("đã ghi một frame");
            true
        }
        Err(e) => {
            tracing::debug!(error = %e, "ghi frame tới client thất bại");
            false
        }
    }
}

/// Read the mandatory first frame and check the protocol version.
///
/// Runs before the writer thread exists so the error reply cannot race a
/// broadcast, and so a client that never sends `Hello` never becomes visible
/// to the manager. The valid `Hello` is handed back to the caller, which
/// forwards it to the manager once the client is registered, so the normal
/// reply path answers it.
fn handshake(pipe: &mut crate::winpipe::PipeInstance) -> Result<Request, ErrorCode> {
    let Some(request) = pipe.read_json::<Request>()? else {
        return Err(ErrorCode::Busy);
    };
    match &request.command {
        Command::Hello { version, .. } if *version == PROTOCOL_VERSION => Ok(request),
        Command::Hello { version, .. } => {
            let _ = pipe.write_json(&Response {
                id: request.id,
                result: Err(ErrorCode::BadRequest(format!(
                    "giao thức {version} không hỗ trợ, cần {PROTOCOL_VERSION}"
                ))),
            });
            Err(ErrorCode::BadRequest("phiên bản giao thức lệch".into()))
        }
        _ => {
            let _ = pipe.write_json(&Response {
                id: request.id,
                result: Err(ErrorCode::BadRequest("lệnh đầu tiên phải là Hello".into())),
            });
            Err(ErrorCode::BadRequest("thiếu Hello".into()))
        }
    }
}

/// Decode requests and hand them to the manager until the peer disconnects.
fn read_loop(
    pipe: &mut crate::winpipe::PipeInstance,
    client_id: u64,
    tx: &mpsc::UnboundedSender<Message>,
    frames: &mpsc::UnboundedSender<ClientFrame>,
    hello: Option<Request>,
) {
    // The handshake already consumed the first frame; replay it so the manager
    // answers it through the normal path.
    let mut pending = hello;
    loop {
        let request: Request = match pending.take() {
            Some(request) => request,
            None => match pipe.read_json() {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!(client_id, error = %e, "frame lỗi");
                    break;
                }
            },
        };

        // `Hello` is idempotent: the client may re-send it after a reconnect on
        // the same pipe, and re-registering is harmless.
        if let Command::Hello { version, .. } = &request.command {
            if *version != PROTOCOL_VERSION {
                let _ = frames.send(ClientFrame::Response(Response {
                    id: request.id,
                    result: Err(ErrorCode::BadRequest(format!(
                        "giao thức {version} không hỗ trợ, cần {PROTOCOL_VERSION}"
                    ))),
                }));
                break;
            }
        }

        if tx
            .send(Message::Request(Incoming { client_id, request }))
            .is_err()
        {
            break;
        }
    }
}
