//! Length-prefixed JSON framing shared by daemon and UI.
//!
//! `[u32 LE length][JSON bytes]`, capped at [`MAX_FRAME`].

use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::Result;

/// 8 MiB is far above any snapshot (nodes + settings + stats) and still
/// bounds a malicious peer's memory use.
pub const MAX_FRAME: u32 = 8 * 1024 * 1024;

pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let body = serde_json::to_vec(value)
        .map_err(|e| crate::ErrorCode::Internal(format!("mã hoá frame lỗi: {e}")))?;
    if body.len() as u32 > MAX_FRAME {
        return Err(crate::ErrorCode::BadRequest("frame quá lớn".into()));
    }
    writer
        .write_all(&(body.len() as u32).to_le_bytes())
        .await
        .map_err(io_err)?;
    writer.write_all(&body).await.map_err(io_err)?;
    writer.flush().await.map_err(io_err)?;
    Ok(())
}

pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        // Clean close between frames.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(io_err(e)),
    }
    let len = u32::from_le_bytes(len_buf);
    if len == 0 || len > MAX_FRAME {
        return Err(crate::ErrorCode::BadRequest(format!(
            "độ dài frame bất thường: {len}"
        )));
    }
    let mut body = vec![0u8; len as usize];
    reader.read_exact(&mut body).await.map_err(io_err)?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| crate::ErrorCode::BadRequest(format!("JSON lỗi: {e}")))
}

fn io_err(e: std::io::Error) -> crate::ErrorCode {
    match e.kind() {
        std::io::ErrorKind::BrokenPipe => crate::ErrorCode::Busy,
        std::io::ErrorKind::TimedOut => crate::ErrorCode::Timeout,
        _ => crate::ErrorCode::Internal(e.to_string()),
    }
}

/// Blocking counterpart of [`write_frame`].
///
/// The daemon's pipe I/O is synchronous (one blocking thread per client) and so
/// is the CLI client, but the wire format must not be reimplemented twice: a
/// selector that drifted between the two would be a silent incompatibility.
pub fn write_frame_sync<W, T>(writer: &mut W, value: &T) -> crate::Result<()>
where
    W: std::io::Write,
    T: Serialize,
{
    let body = serde_json::to_vec(value)
        .map_err(|e| crate::ErrorCode::Internal(format!("mã hoá frame lỗi: {e}")))?;
    if body.len() as u32 > MAX_FRAME {
        return Err(crate::ErrorCode::BadRequest("frame quá lớn".into()));
    }
    writer
        .write_all(&(body.len() as u32).to_le_bytes())
        .map_err(io_err)?;
    writer.write_all(&body).map_err(io_err)?;
    writer.flush().map_err(io_err)?;
    Ok(())
}

/// Blocking counterpart of [`read_frame`].
///
/// `Ok(None)` means the peer closed cleanly *between* frames. A partial frame
/// is an error: silently treating it as EOF would let a truncated snapshot
/// deserialise as whatever happened to arrive.
pub fn read_frame_sync<R, T>(reader: &mut R) -> crate::Result<Option<T>>
where
    R: std::io::Read,
    T: DeserializeOwned,
{
    read_frame_with::<T, _>(|buf| reader.read(buf))
}

/// A reader whose `read` can be given a deadline.
///
/// `std::io::Read` has no way to express "give up", and the CLI is the only
/// caller that needs one: it cannot hang forever on a daemon that never answers.
pub trait TimedRead: std::io::Read {
    fn read_with_deadline(&mut self, buf: &mut [u8], timeout_ms: u32) -> std::io::Result<usize>;
}

/// Blocking read where every `Read` call is bounded by `timeout_ms`.
///
/// A timeout is reported as [`crate::ErrorCode::Timeout`] and leaves the stream
/// in an unknown position, so the caller must close the connection rather than
/// retry — a half-consumed frame would desynchronise the next read.
pub fn read_frame_sync_timeout<R, T>(reader: &mut R, timeout_ms: u32) -> crate::Result<Option<T>>
where
    R: TimedRead,
    T: DeserializeOwned,
{
    read_frame_with::<T, _>(|buf| reader.read_with_deadline(buf, timeout_ms))
}

fn read_frame_with<T, F>(mut read: F) -> crate::Result<Option<T>>
where
    T: DeserializeOwned,
    F: FnMut(&mut [u8]) -> std::io::Result<usize>,
{
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < len_buf.len() {
        match read(&mut len_buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(crate::ErrorCode::Internal("frame bị cắt ngang".into()));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err(e)),
        }
    }
    let len = u32::from_le_bytes(len_buf);
    if len == 0 || len > MAX_FRAME {
        return Err(crate::ErrorCode::BadRequest(format!(
            "độ dài frame bất thường: {len}"
        )));
    }
    let mut body = vec![0u8; len as usize];
    let mut filled = 0usize;
    while filled < body.len() {
        match read(&mut body[filled..]) {
            Ok(0) => return Err(crate::ErrorCode::Internal("frame bị cắt ngang".into())),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err(e)),
        }
    }
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| crate::ErrorCode::BadRequest(format!("JSON lỗi: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Command, Request};

    #[tokio::test]
    async fn roundtrip_command() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let req = Request {
            id: 7,
            command: Command::Connect,
        };
        write_frame(&mut a, &req).await.unwrap();
        let got: Option<Request> = read_frame(&mut b).await.unwrap();
        let got = got.expect("frame");
        assert_eq!(got.id, 7);
        assert!(matches!(got.command, Command::Connect));
    }

    #[tokio::test]
    async fn clean_eof_returns_none() {
        let (a, mut b) = tokio::io::duplex(64);
        drop(a);
        let got: Option<Request> = read_frame(&mut b).await.unwrap();
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn rejects_absurd_length() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&MAX_FRAME.saturating_add(1).to_le_bytes())
            .await
            .unwrap();
        let got: std::result::Result<Option<Request>, _> = read_frame(&mut b).await;
        assert!(got.is_err());
    }

    #[test]
    fn sync_roundtrip_matches_async_layout() {
        let req = Request {
            id: 42,
            command: Command::Disconnect,
        };
        let mut buf = Vec::new();
        write_frame_sync(&mut buf, &req).unwrap();

        // The prefix is the length in little-endian, exactly as the async side.
        let declared = u32::from_le_bytes(buf[..4].try_into().unwrap());
        assert_eq!(declared as usize, buf.len() - 4);

        let mut cursor = std::io::Cursor::new(buf);
        let got: Option<Request> = read_frame_sync(&mut cursor).unwrap();
        assert_eq!(got.unwrap().id, 42);
    }

    #[test]
    fn sync_eof_between_frames_is_none() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        let got: Option<Request> = read_frame_sync(&mut cursor).unwrap();
        assert!(got.is_none());
    }

    #[test]
    fn sync_truncated_body_is_an_error() {
        // A short body must not be mistaken for a clean close, which is what a
        // naive `read_to_end`-style implementation would do.
        let mut data = Vec::new();
        data.extend_from_slice(&10u32.to_le_bytes());
        data.extend_from_slice(b"{}");
        let mut cursor = std::io::Cursor::new(data);
        let got: std::result::Result<Option<Request>, _> = read_frame_sync(&mut cursor);
        assert!(got.is_err(), "thiếu byte phải là lỗi");
    }

    /// A reader that yields the bytes it is given, then reports a timeout.
    struct Lazy {
        data: Vec<u8>,
        position: usize,
        timeout: bool,
    }

    impl std::io::Read for Lazy {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let left = &self.data[self.position..];
            if left.is_empty() {
                return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
            }
            let n = left.len().min(buf.len());
            buf[..n].copy_from_slice(&left[..n]);
            self.position += n;
            Ok(n)
        }
    }

    impl TimedRead for Lazy {
        fn read_with_deadline(
            &mut self,
            buf: &mut [u8],
            _timeout_ms: u32,
        ) -> std::io::Result<usize> {
            self.timeout = true;
            <Self as std::io::Read>::read(self, buf)
        }
    }

    #[test]
    fn a_deadline_surfaces_as_timeout_and_not_as_a_bad_frame() {
        // The CLI has to distinguish "the daemon is slow" from "the daemon sent
        // garbage": one is retryable, the other means the pipe is desynced.
        let mut reader = Lazy {
            data: Vec::new(),
            position: 0,
            timeout: false,
        };
        let got = read_frame_sync_timeout::<_, Request>(&mut reader, 10);
        assert!(matches!(got, Err(crate::ErrorCode::Timeout)));
    }

    #[test]
    fn a_timed_read_that_completes_inside_the_deadline_still_parses() {
        let req = Request {
            id: 9,
            command: Command::CheckUpdate,
        };
        let mut wire = Vec::new();
        write_frame_sync(&mut wire, &req).unwrap();
        let mut reader = Lazy {
            data: wire,
            position: 0,
            timeout: false,
        };
        let got: Option<Request> = read_frame_sync_timeout(&mut reader, 1_000).unwrap();
        assert_eq!(got.unwrap().id, 9);
        assert!(reader.timeout);
    }
}
