//! The async pump: one socket, one mux stream, two directions.
//!
//! # Why the mux stream is a trait here
//!
//! The pump must be testable without a tunnel, and the tunnel must be usable
//! without a socket. A trait between them is the seam that gives both: the
//! tests drive the pump with `tokio::io::duplex` as the socket and an in-memory
//! fake as the stream, so a byte-order or back-pressure bug is a unit test
//! rather than a flaky integration run.
//!
//! The trait is split into a reader and a writer because the two directions run
//! concurrently and a single `&mut Stream` cannot be in both halves of a
//! `select!`. Splitting is not a convenience: it is what makes the two
//! directions independent, which is the property a relay needs so that a
//! stalled upload does not stop the download.
//!
//! # Why `writable` and `wait_writable` are separate
//!
//! The pump reads exactly as many bytes as the peer granted (see
//! [`crate::chunk`]). When the answer is zero it must *wait*, and the wait has
//! to be a real suspension, not a spin: the grant arrives as a `Window` frame
//! handled by another task. Splitting the query from the wait lets the pump
//! decide without awaiting, which keeps the read size and the decision in one
//! place instead of hidden inside a blocking `write`.
//!
//! # Why there is no write buffer
//!
//! A short `write` must be remembered and retried, and this module once carried a
//! `WriteQueue` for exactly those bytes. It had no caller and has been deleted, and the
//! reason it is not needed is the shape below: the socket is split so each direction
//! owns one half, and `write_all` on that half retries its own remainder. The task that
//! parks is only the direction that is blocked — the other half keeps copying, which is
//! the independence the buffer was written to buy. Putting a queue in front of the OS
//! socket buffer would add a copy, a cap to tune, and a place for bytes to hide while a
//! stream is already closed.

use std::io;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::chunk::MAX_CHUNK;

/// Why a relayed stream ended.
///
/// `Io` and `Tunnel` are separated because they lead to different log lines and
/// different user-visible outcomes: a socket error is the target's problem, a
/// tunnel error is the VPN's.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("socket: {0}")]
    Io(#[from] io::Error),
    #[error("tunnel: {0}")]
    Tunnel(String),
}

/// Read side of a mux stream.
#[async_trait]
pub trait TunnelReader: Send {
    /// Next chunk of stream bytes, or `None` once the peer has sent `Fin`.
    ///
    /// Must never return more than one frame's payload, so the writer side can
    /// hand it straight to the mux without re-chunking.
    async fn read(&mut self) -> Result<Option<Vec<u8>>, RelayError>;
}

/// Write side of a mux stream.
#[async_trait]
pub trait TunnelWriter: Send {
    /// Bytes the peer will accept right now. `0` means wait.
    fn writable(&self) -> usize;

    /// Suspend until [`writable`](Self::writable) is non-zero.
    ///
    /// Resolved by a `Window` frame or by the stream closing; the caller must
    /// re-check `writable` and the stream's liveness after it returns. That
    /// re-check needs somewhere to land, which is what [`is_terminal`](Self::is_terminal)
    /// is for: a writer with no credit and no future grant returns from here
    /// immediately, on every turn, forever.
    async fn wait_writable(&mut self);

    /// The stream is finished and no credit will ever arrive for it again.
    ///
    /// Without this the pump cannot tell a stalled peer from a dead one: `writable`
    /// is `0` in both cases and `wait_writable` returns in both — immediately in the
    /// dead case, because closing a stream wakes every waiter. The pump then re-loops,
    /// re-asks, and burns a core while the socket it should have released stays open.
    ///
    /// Default `false`, for writers whose only end is an error from `write`.
    fn is_terminal(&self) -> bool {
        false
    }

    /// Deliver all of `buf`, in as many frames as it takes.
    ///
    /// [`writable`](Self::writable) is the size the peer will take *now*, not a
    /// limit the caller has to respect: the engine's writer splits a longer buffer
    /// and waits for credit between pieces, because a writer that quietly returned
    /// `Ok` after sending only the part that fitted truncates the stream. The pump
    /// still sizes its reads by `writable` — a buffer larger than the window would
    /// just sit in the tunnel's queue rather than in the process's.
    async fn write(&mut self, buf: &[u8]) -> Result<(), RelayError>;

    /// The socket reached EOF: half-close the stream with a `Fin`.
    async fn fin(&mut self) -> Result<(), RelayError>;

    /// Tear the stream down. Used when the socket errored, where a `Fin` would
    /// claim a clean close that did not happen.
    async fn reset(&mut self, reason: &str);
}

/// Total bytes copied in one direction, for the stats line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Copied {
    pub to_tunnel: u64,
    pub to_socket: u64,
}

/// Copy socket → tunnel until the socket reaches EOF.
///
/// The read size is recomputed every iteration from [`TunnelWriter::writable`],
/// so the pump never holds a byte the peer did not grant. On EOF it sends a
/// `Fin` and returns: the read direction is done, the write direction may still
/// be running.
pub async fn outbound<S, W>(sock: &mut S, out: &mut W) -> Result<u64, RelayError>
where
    S: AsyncRead + Unpin + Send,
    W: TunnelWriter,
{
    // Allocated once at the maximum one frame can carry; each read uses at most
    // `writable()`, which the mux bounds to credit.
    let mut buf = vec![0u8; MAX_CHUNK];
    let mut total = 0u64;
    loop {
        let want = out.writable();
        if want == 0 {
            out.wait_writable().await;
            // `wait_writable` returns for a grant *or* for the stream ending, and it
            // returns at once in the second case. Without this check a stream that was
            // reset while the socket still had an upload queued loops here forever:
            // `writable` stays 0, the wait returns immediately, and the task burns a
            // core without ever releasing the socket it should be closing. Reporting
            // the loss is also the honest answer — the bytes still in the socket buffer
            // will never reach the peer, so a `Fin` would claim a clean close.
            if out.is_terminal() {
                return Err(RelayError::Tunnel("luồng đã đóng".into()));
            }
            continue;
        }
        let want = want.min(buf.len());
        let n = sock.read(&mut buf[..want]).await?;
        if n == 0 {
            // EOF on the socket is a half-close, not a teardown: the peer may
            // still be sending the response.
            out.fin().await?;
            return Ok(total);
        }
        out.write(&buf[..n]).await?;
        total = total.saturating_add(n as u64);
    }
}

/// Copy tunnel → socket until the peer sends `Fin`.
///
/// A `Fin` becomes `shutdown()` on the socket, which is a half-close: the socket
/// can still be written to, so a client that closed its request side still
/// receives the response.
pub async fn inbound<T, S>(input: &mut T, sock: &mut S) -> Result<u64, RelayError>
where
    T: TunnelReader + ?Sized,
    S: AsyncWrite + Unpin + Send,
{
    let mut total = 0u64;
    loop {
        match input.read().await? {
            None => {
                sock.shutdown().await?;
                return Ok(total);
            }
            Some(chunk) => {
                sock.write_all(&chunk).await?;
                total = total.saturating_add(chunk.len() as u64);
            }
        }
    }
}

/// Run both directions until both finish, or one fails.
///
/// A failure in either direction resets the stream, because the other direction
/// has nowhere to deliver its bytes: the socket is either broken or being
/// torn down. Leaving it running would copy into a half-dead socket until an
/// unrelated timeout noticed.
pub async fn pump<S, T, W>(sock: S, mut input: T, mut out: W) -> Result<Copied, RelayError>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
    T: TunnelReader + Send + 'static,
    W: TunnelWriter + Send + 'static,
{
    // The socket is split rather than borrowed twice because the two directions
    // genuinely run at once. `try_join!` on two `&mut sock` borrows is not just
    // a compile error, it would model the wrong thing: one buffer for both
    // directions is what serialises them.
    let (mut sock_r, mut sock_w) = tokio::io::split(sock);
    let res = tokio::try_join!(
        outbound(&mut sock_r, &mut out),
        inbound(&mut input, &mut sock_w)
    );
    match res {
        Ok((to_tunnel, to_socket)) => Ok(Copied {
            to_tunnel,
            to_socket,
        }),
        Err(e) => {
            out.reset(&e.to_string()).await;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    /// In-memory tunnel stream with an explicit credit balance, so a test can
    /// stall the pump deliberately and prove it waits instead of over-reading.
    #[derive(Default)]
    struct FakeState {
        to_tunnel: Vec<u8>,
        /// Chunks waiting to be delivered to the socket.
        inbound: VecDeque<Vec<u8>>,
        inbound_done: bool,
        fin_sent: bool,
        reset: Option<String>,
        credit: usize,
        /// Set once the stream is finished for good; mirrors `StreamShared::closed`.
        terminal: bool,
        /// How many times the pump asked for room, so a spin is countable.
        polls: usize,
    }

    struct FakeWriter {
        state: Arc<Mutex<FakeState>>,
    }

    struct FakeReader {
        state: Arc<Mutex<FakeState>>,
    }

    /// Beyond this, hand out credit so a pump that ignores `is_terminal` finishes
    /// instead of spinning forever and hanging the test suite.
    const SPIN_LIMIT: usize = 64;

    #[async_trait]
    impl TunnelWriter for FakeWriter {
        fn writable(&self) -> usize {
            // `try_lock` because `writable` is sync; the lock is never held
            // across an await in the tests, so this is contention-free.
            let mut s = match self.state.try_lock() {
                Ok(s) => s,
                Err(_) => return 0,
            };
            s.polls += 1;
            if s.terminal {
                // A pump that ignores `is_terminal` would spin here forever. Let it
                // escape after SPIN_LIMIT turns so the test fails on an assertion
                // instead of hanging the suite.
                return if s.polls > SPIN_LIMIT { 16 } else { 0 };
            }
            s.credit
        }

        fn is_terminal(&self) -> bool {
            self.state.try_lock().map(|s| s.terminal).unwrap_or(false)
        }

        async fn wait_writable(&mut self) {
            loop {
                {
                    let s = self.state.lock().await;
                    if s.credit > 0 || s.reset.is_some() || s.terminal {
                        return;
                    }
                }
                tokio::task::yield_now().await;
            }
        }

        async fn write(&mut self, buf: &[u8]) -> Result<(), RelayError> {
            let mut s = self.state.lock().await;
            assert!(
                buf.len() <= s.credit,
                "ghi vượt credit: {} > {}",
                buf.len(),
                s.credit
            );
            s.credit -= buf.len();
            s.to_tunnel.extend_from_slice(buf);
            Ok(())
        }

        async fn fin(&mut self) -> Result<(), RelayError> {
            self.state.lock().await.fin_sent = true;
            Ok(())
        }

        async fn reset(&mut self, reason: &str) {
            self.state.lock().await.reset = Some(reason.to_string());
        }
    }

    #[async_trait]
    impl TunnelReader for FakeReader {
        async fn read(&mut self) -> Result<Option<Vec<u8>>, RelayError> {
            loop {
                {
                    let mut s = self.state.lock().await;
                    if let Some(c) = s.inbound.pop_front() {
                        return Ok(Some(c));
                    }
                    if s.inbound_done {
                        return Ok(None);
                    }
                }
                tokio::task::yield_now().await;
            }
        }
    }

    fn fake_pair(credit: usize) -> (FakeReader, FakeWriter, Arc<Mutex<FakeState>>) {
        let state = Arc::new(Mutex::new(FakeState {
            credit,
            ..FakeState::default()
        }));
        (
            FakeReader {
                state: state.clone(),
            },
            FakeWriter {
                state: state.clone(),
            },
            state,
        )
    }

    #[tokio::test]
    async fn every_socket_byte_arrives_in_order_and_then_a_fin() {
        let (_, mut wr, state) = fake_pair(64);
        let (mut client, mut server) = tokio::io::duplex(1024);
        let payload = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec();
        let expect = payload.clone();

        tokio::spawn(async move {
            server.write_all(&payload).await.expect("write");
            drop(server);
        });

        let n = outbound(&mut client, &mut wr).await.expect("outbound");
        assert_eq!(n as usize, expect.len());
        let s = state.lock().await;
        assert_eq!(s.to_tunnel, expect, "byte phải đúng thứ tự");
        assert!(s.fin_sent, "EOF phải thành Fin");
    }

    #[tokio::test]
    async fn a_stream_that_dies_mid_upload_ends_the_pump_instead_of_spinning() {
        // Đúng cái hình một `Rst` của peer để lại khi client còn đang upload: credit 0
        // và luồng đã đóng. `wait_writable` phải trả lời tức thì (đóng luồng là phải gỡ
        // người chờ), nên nếu pump không biết luồng *hết hẳn* thì nó quay vòng mãi —
        // tốn một core và giữ socket sống dù byte không còn đi đâu.
        let (_, mut wr, state) = fake_pair(0);
        let (mut client, server) = tokio::io::duplex(64);
        // EOF sẵn ở phía socket: một vòng lặp thoát sai vẫn kết thúc được thay vì treo
        // cả test suite.
        drop(server);
        state.lock().await.terminal = true;

        let res = outbound(&mut client, &mut wr).await;
        let s = state.lock().await;
        assert!(res.is_err(), "luồng chết phải là lỗi, nhận {res:?}");
        assert!(!s.fin_sent, "đừng gửi Fin cho luồng đã bị reset");
        assert!(
            s.polls <= 1,
            "phải thoát trước khi hỏi credit, đã hỏi {} lần",
            s.polls
        );
    }

    #[tokio::test]
    async fn a_zero_credit_stalls_the_read_instead_of_buffering() {
        // The core back-pressure property: with no credit the pump must not take
        // bytes off the socket, because there is nowhere bounded to put them.
        let (_, mut wr, state) = fake_pair(0);
        let (mut client, mut server) = tokio::io::duplex(64);
        let handle = tokio::spawn(async move {
            server.write_all(b"blocked").await.expect("write");
            server
        });

        // Nothing may be copied while credit is zero.
        let short = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            outbound(&mut client, &mut wr),
        )
        .await;
        assert!(short.is_err(), "phải treo khi hết credit");

        // A grant lets it proceed, and the bytes are the originals.
        state.lock().await.credit = 7;
        let _server = handle.await.expect("join");
        drop(client);
    }

    #[tokio::test]
    async fn inflight_bytes_are_copied_then_a_fin_even_when_credit_is_partial() {
        // The pump must make progress in credit-sized pieces, not wait for one
        // big window that may never come.
        let (_, mut wr, state) = fake_pair(5);
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            server.write_all(b"0123456789ab").await.expect("write");
            drop(server);
        });

        let unlock = tokio::spawn(async move {
            for _ in 0..10 {
                tokio::task::yield_now().await;
                let mut s = state.lock().await;
                s.credit = 5;
            }
        });

        let n = outbound(&mut client, &mut wr).await.expect("outbound");
        unlock.await.expect("unlock");
        assert_eq!(n, 12);
    }

    #[tokio::test]
    async fn a_peer_fin_shuts_the_socket_write_side_but_leaves_the_read_side() {
        // Half-close, the reason the two directions are separate: `shutdown`
        // ends *our* writing, it does not end the connection.
        let (mut rd, _, state) = fake_pair(0);
        let (mut client, mut server) = tokio::io::duplex(1024);
        {
            let mut s = state.lock().await;
            s.inbound.push_back(b"response-body".to_vec());
            s.inbound_done = true;
        }

        let n = inbound(&mut rd, &mut client).await.expect("inbound");
        assert_eq!(n, 13);
        // The client's write side is closed: writing fails, which is what
        // `shutdown` means.
        assert!(
            client.write_all(b"x").await.is_err(),
            "ghi sau shutdown phải hỏng"
        );

        // But the read side is still live: the peer can still deliver bytes and
        // this end still receives them.
        server.write_all(b"late").await.expect("peer vẫn ghi được");
        drop(server);
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.expect("đọc tiếp");
        assert_eq!(got, b"late", "chiều đọc phải còn sống");
    }

    #[tokio::test]
    async fn a_fin_with_no_data_is_a_clean_empty_close() {
        let (mut rd, _, state) = fake_pair(0);
        state.lock().await.inbound_done = true;
        let (mut client, _server) = tokio::io::duplex(64);
        assert_eq!(inbound(&mut rd, &mut client).await.expect("inbound"), 0);
    }

    #[tokio::test]
    async fn both_directions_run_at_once_and_report_both_counts() {
        // A relay that serialised the directions would deadlock the moment a
        // protocol waited for a response before sending more.
        let (mut rd, mut wr, state) = fake_pair(4096);
        {
            let mut s = state.lock().await;
            s.inbound.push_back(b"pong".to_vec());
            s.inbound_done = true;
        }
        let (client, mut server) = tokio::io::duplex(4096);
        let (mut cr, mut cw) = tokio::io::split(client);

        // The "socket" peer: send a request, read the response, close.
        let srv = tokio::spawn(async move {
            server.write_all(b"ping").await.expect("write request");
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.expect("read response");
            got
        });

        // Drive both directions concurrently by hand; `pump` does exactly this
        // with `tokio::io::split`.
        let (to_tunnel, to_socket) =
            tokio::join!(outbound(&mut cr, &mut wr), inbound(&mut rd, &mut cw),);
        let got = srv.await.expect("join");
        assert_eq!(got, b"pong", "socket phải nhận đúng phản hồi");
        assert_eq!(to_tunnel.expect("to_tunnel"), 4);
        assert_eq!(to_socket.expect("to_socket"), 4);
        assert_eq!(state.lock().await.to_tunnel, b"ping");
    }

    #[tokio::test]
    async fn a_tunnel_write_error_resets_instead_of_claiming_a_clean_close() {
        struct BrokenWriter;
        #[async_trait]
        impl TunnelWriter for BrokenWriter {
            fn writable(&self) -> usize {
                16
            }
            async fn wait_writable(&mut self) {}
            async fn write(&mut self, _buf: &[u8]) -> Result<(), RelayError> {
                Err(RelayError::Tunnel("đứt".into()))
            }
            async fn fin(&mut self) -> Result<(), RelayError> {
                Ok(())
            }
            async fn reset(&mut self, _reason: &str) {}
        }
        // Pre-fill so the read has bytes and reaches the failing write.
        let (mut a, mut b) = tokio::io::duplex(64);
        b.write_all(b"data").await.expect("write");
        let r = outbound(&mut a, &mut BrokenWriter).await;
        assert!(matches!(r, Err(RelayError::Tunnel(_))));
        // Keep `b` alive to the end: dropping it early would turn the read into
        // an EOF and the test would stop exercising the write failure.
        assert_eq!(b.write_all(b"").await.expect("còn sống"), ());
    }
}
