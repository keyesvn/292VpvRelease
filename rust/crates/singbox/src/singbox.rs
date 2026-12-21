//! `sing-box.exe` supervision.
//!
//! Behaviour that matters and is easy to lose in a rewrite:
//! * The config is written to a per-generation temp file next to the exe so a
//!   stale disconnect can never delete the new session's config.
//! * `stderr` is drained continuously and the last lines kept in memory; v1
//!   truncated the log file with `SetLength(0)` and lost the failure context.
//! * Nothing here retries. Retry policy lives in the connection manager.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use vpn_proto::ErrorCode;

use crate::{describe_exit, EngineEvent};

/// Lines of stderr kept for diagnostics.
///
/// The in-memory tail is for *startup* failure reports, where the last handful
/// of lines explains a refused config. It is deliberately short. Anything that
/// needs the failure history - "why does Viber fail" - reads
/// [`SingBoxConfig::log_path`] instead, because a customer session produces tens
/// of thousands of lines and a 200-line ring buffer would hold the last few
/// seconds of it and nothing else.
pub const STDERR_TAIL_LINES: usize = 200;

/// Cap on the on-disk sing-box log before it is rotated.
///
/// 8 MiB is about four hours of `info`-level traffic for the field log this was
/// sized against (10 MB for a 4.5-hour session), which covers the window in
/// which a user notices a problem and exports diagnostics. One previous file is
/// kept, so a diagnosis can read across the rotation boundary.
pub const ENGINE_LOG_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// `sing-box.log` and one `sing-box.log.1`.
pub struct EngineLog {
    pub path: PathBuf,
    pub previous: PathBuf,
}

impl EngineLog {
    pub fn new(path: PathBuf) -> Self {
        let mut previous = path.clone();
        previous.as_mut_os_string().push(".1");
        Self { path, previous }
    }

    /// Read both files, previous first, so the analyser sees one continuous log.
    ///
    /// Reads are bounded: a log the user can grow to gigabytes on a saturated
    /// link must not be loaded whole into a service that is also carrying their
    /// traffic.
    pub fn read_bounded(&self, max_bytes: u64) -> String {
        let mut out = String::new();
        for path in [&self.previous, &self.path] {
            let Ok(meta) = std::fs::metadata(path) else {
                continue;
            };
            if meta.len() > max_bytes {
                out.push_str(&read_tail(path, max_bytes));
            } else if let Ok(text) = std::fs::read_to_string(path) {
                out.push_str(&text);
            }
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out
    }
}

/// Last `max_bytes` of a file, aligned to the next line break.
fn read_tail(path: &Path, max_bytes: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return String::new();
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return String::new();
    };
    let skip = len.saturating_sub(max_bytes);
    if file.seek(SeekFrom::Start(skip)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    // The window can start mid-line; drop that partial line so the first record
    // is not a fragment that fails to parse and inflates `unparsed`.
    match text.find('\n') {
        Some(idx) if skip > 0 => text[idx + 1..].to_string(),
        _ => text,
    }
}

/// Rotate before opening for append, so one file never grows without bound.
fn rotate_if_needed(path: &Path, previous: &Path) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() >= ENGINE_LOG_MAX_BYTES {
        // Overwrite the old `.1` rather than adding a third generation: the
        // diagnosis window is "the last few hours", and an unbounded history is
        // how a support bundle becomes larger than the installer.
        let _ = std::fs::rename(path, previous);
    }
}

/// Move the live log aside and reopen a fresh one, returning the new handle.
///
/// Called from the stderr pump when the cap is reached. The caller keeps writing
/// through the old handle if this fails, so a permission error costs a rotation
/// rather than a line of diagnostics.
///
/// Rust opens files with `FILE_SHARE_DELETE`, so the rename succeeds while the
/// pump still holds the old handle. It copies instead when it does not - e.g. a
/// scanner holding the file without that share bit - because losing the window
/// is worse than a slightly slower rotation.
fn rotate_now(path: &Path) -> std::io::Result<std::fs::File> {
    let previous = EngineLog::new(path.to_path_buf()).previous;
    if std::fs::rename(path, &previous).is_err() {
        std::fs::copy(path, &previous)?;
        // Only truncate once the copy is on disk, so a failed copy leaves the
        // existing log intact rather than destroying the evidence.
        std::fs::OpenOptions::new().write(true).open(path)?.set_len(0)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

pub struct SingBoxConfig {
    pub exe: PathBuf,
    pub runtime_dir: PathBuf,
    pub json: serde_json::Value,
    /// Extra args, e.g. `--disable-color`.
    pub extra_args: Vec<String>,
    /// Where to tee sing-box's stderr for later diagnosis.
    ///
    /// `None` keeps the engine's output in memory only, which is right for
    /// tests and for a one-shot `sing-box check`. The daemon always sets it.
    pub log_path: Option<PathBuf>,
}

/// A spawned engine plus a live view of its stderr.
///
/// The stderr reader thread fills `tail` while the process runs, so the manager
/// can explain *why* a startup failed instead of only reporting a timeout. In
/// v1 the log was read after the fact from a file that had already been
/// truncated; here the last lines are always available in memory.
pub struct RunningSingBox {
    pub child: tokio::process::Child,
    pub config_path: PathBuf,
    pub tail: Arc<Mutex<VecDeque<String>>>,
}

impl RunningSingBox {
    /// Last stderr lines, oldest first.
    pub fn stderr_tail(&self, lines: usize) -> String {
        let guard = match self.tail.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let skip = guard.len().saturating_sub(lines);
        guard
            .iter()
            .skip(skip)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// `true` when the child has already exited.
    ///
    /// `try_wait` reaps the process, so this must only be called by the owner.
    pub fn has_exited(&mut self) -> Option<Option<i32>> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status.code()),
            _ => None,
        }
    }

    /// Kill the process and wait for it to be gone.
    ///
    /// Waiting is the point: returning while the old sing-box still holds the
    /// Clash port makes the *next* engine appear ready — its first health probe
    /// talks to the zombie — and then fail every probe afterwards. Every
    /// startup-failure path must go through this, not just drop the handle.
    pub async fn terminate(mut self) {
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), self.child.wait()).await;
        let _ = tokio::fs::remove_file(&self.config_path).await;
    }
}

impl Drop for RunningSingBox {
    /// Backstop for a handle dropped without [`RunningSingBox::terminate`].
    ///
    /// The child is spawned with `kill_on_drop(false)` so a crash of this
    /// process does not take a healthy tunnel down with it, but that also means
    /// an accidental `drop` leaks a live sing-box forever, squatting the Clash
    /// port. Killing here is the correct default; `terminate` is what waits.
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_file(&self.config_path);
    }
}

impl SingBoxConfig {
    /// Write the config and spawn the process.
    ///
    /// Returns the child, the path of the written file so the caller can remove
    /// exactly its own file on teardown, and a live stderr tail that keeps
    /// collecting while the process runs.
    pub async fn spawn(
        self,
        generation: u64,
        events: tokio::sync::mpsc::UnboundedSender<EngineEvent>,
    ) -> Result<RunningSingBox, ErrorCode> {
        tokio::fs::create_dir_all(&self.runtime_dir)
            .await
            .map_err(|e| {
                ErrorCode::EngineStartFailed(format!("không tạo được runtime dir: {e}"))
            })?;

        let config_path = self.runtime_dir.join(format!("sing-box-{generation}.json"));
        let body = serde_json::to_vec_pretty(&self.json)
            .map_err(|e| ErrorCode::EngineStartFailed(format!("config lỗi: {e}")))?;
        tokio::fs::write(&config_path, body)
            .await
            .map_err(|e| ErrorCode::EngineStartFailed(format!("không ghi được config: {e}")))?;

        // Fail fast on a config sing-box itself rejects, so the user sees a
        // clear message instead of a restart loop.
        if let Err(reason) = preflight_check(&self.exe, &config_path).await {
            let _ = tokio::fs::remove_file(&config_path).await;
            return Err(ErrorCode::EngineStartFailed(reason));
        }

        let mut cmd = Command::new(&self.exe);
        cmd.arg("run")
            .arg("-c")
            .arg(&config_path)
            .arg("--disable-color")
            .args(&self.extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false);
        #[cfg(windows)]
        {
            // No console window for the child.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| ErrorCode::EngineStartFailed(format!("không chạy được sing-box: {e}")))?;

        let tail: Arc<Mutex<VecDeque<String>>> =
            Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_TAIL_LINES)));
        // Tee to disk as well as to the ring buffer. The ring answers "what did
        // the engine say just before it died"; the file answers "what has been
        // failing for the last hour", which is the question a support report
        // about a call app actually asks.
        let mut log_file = self
            .log_path
            .as_ref()
            .and_then(|path| {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                rotate_if_needed(path, &EngineLog::new(path.clone()).previous);
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .ok()
            });
        if let Some(stderr) = child.stderr.take() {
            let tail_writer = Arc::clone(&tail);
            // Rotation has to happen while writing, not only at spawn: a call
            // session runs for hours, the cap is 8 MiB, and a file that only
            // rotates on restart is a file that silently stops rotating for the
            // one session the user needs diagnosed.
            let log_path = self.log_path.clone();
            tokio::spawn(async move {
                use std::io::Write;
                let mut written = match (&log_file, &log_path) {
                    (Some(_), Some(path)) => std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
                    _ => 0,
                };
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!(target: "singbox", "{line}");
                    // Write first: a line that cannot be persisted is still
                    // worth keeping in memory, and the reverse is not true.
                    if let Some(file) = log_file.as_mut() {
                        let bytes = line.len() as u64 + 1;
                        if written + bytes > ENGINE_LOG_MAX_BYTES {
                            // Flush and swap the handle *before* the cap is
                            // crossed, so neither generation grows past it.
                            let _ = file.flush();
                            if let Some(Ok(fresh)) = log_path.as_ref().map(|p| rotate_now(p)) {
                                *file = fresh;
                                written = 0;
                            }
                            // A failed rotation must not cost a line: the tail
                            // is still useful, and the old handle keeps
                            // appending to the file that is still there.
                        }
                        if writeln!(file, "{line}").is_ok() {
                            written += bytes;
                        }
                    }
                    let mut guard = match tail_writer.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    guard.push_back(line);
                    while guard.len() > STDERR_TAIL_LINES {
                        guard.pop_front();
                    }
                }
                if let Some(mut file) = log_file.take() {
                    let _ = file.flush();
                }
            });
        }
        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!(target: "singbox.out", "{line}");
                }
            });
        }

        // `events` is used by `Supervisor::wait` below, not by the reader tasks.
        let _ = events;

        Ok(RunningSingBox {
            child,
            config_path,
            tail,
        })
    }
}

/// Run `sing-box check -c <path>` and return the reason on failure.
async fn preflight_check(exe: &Path, config: &Path) -> Result<(), String> {
    let output = Command::new(exe)
        .arg("check")
        .arg("-c")
        .arg(config)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| format!("không chạy được `sing-box check`: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    Err(format!(
        "cấu hình sing-box bị từ chối: {}",
        stderr
            .lines()
            .chain(stdout.lines())
            .next()
            .unwrap_or("lỗi không rõ")
    ))
}

/// Wrapper that owns a running child and reports its exit through events.
pub struct Supervisor {
    pub child: tokio::process::Child,
    pub config_path: PathBuf,
    pub generation: u64,
}

impl Supervisor {
    /// Wait for exit and notify. Consumes self so only one waiter exists.
    pub async fn wait(mut self, events: tokio::sync::mpsc::UnboundedSender<EngineEvent>) {
        let status = self.child.wait().await;
        let code = status.ok().and_then(|s| s.code());
        let _ = tokio::fs::remove_file(&self.config_path).await;
        let _ = events.send(EngineEvent::Exited {
            code,
            stderr_tail: describe_exit(code),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_exit_mentions_code() {
        assert!(describe_exit(Some(1)).contains('1'));
        assert!(describe_exit(None).contains("sing-box"));
    }

    /// A live rotation must move the window aside and leave an empty file that
    /// keeps growing, without losing the generation the reader needs.
    ///
    /// Merge-on-read is the point: `read_bounded` reads `.1` then `.log`, so a
    /// report taken just after a rotation still sees the failure that caused the
    /// user to ask.
    #[test]
    fn rotation_keeps_the_previous_generation_readable() {
        let dir = std::env::temp_dir().join(format!("292vpn-rotate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sing-box.log");
        std::fs::write(&path, "old line\n").unwrap();

        let fresh = rotate_now(&path).expect("xoay được");
        drop(fresh);

        let log = EngineLog::new(path.clone());
        assert!(!log.path.exists() || std::fs::metadata(&log.path).unwrap().len() == 0);
        assert_eq!(
            std::fs::read_to_string(&log.previous).unwrap(),
            "old line\n",
            "thế hệ trước phải còn nguyên"
        );
        // And the merged read sees it.
        assert!(log.read_bounded(1 << 20).contains("old line"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A log above the cap is read from the tail on a line boundary, not whole
    /// and not as a broken first record.
    #[test]
    fn read_bounded_truncates_on_a_line_boundary() {
        let dir = std::env::temp_dir().join(format!("292vpn-bounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sing-box.log");
        let mut body = String::new();
        for i in 0..500 {
            body.push_str(&format!("INFO[1] [{i} 1ms] padding padding\n"));
        }
        std::fs::write(&path, &body).unwrap();

        let text = EngineLog::new(path.clone()).read_bounded(300);
        assert!(text.len() <= 400, "phải cắt: {}", text.len());
        assert!(
            text.starts_with("INFO[1] "),
            "dòng đầu bị cắt giữa chừng sẽ tính là lỗi parser: {text:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
