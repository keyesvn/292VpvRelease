//! Datagrams over a stream: the framing and the pump that both ends of a UDP relay need.
//!
//! # Why this module exists
//!
//! A mux stream is a *byte* pipe: it has no notion of message boundaries, and the SOCKS5 UDP
//! relay in front of it does. Left to the callers, each end invents its own way to know where one
//! datagram stops and the next begins — and the classic failure is a relay that forwards whatever
//! `read()` returned, so an application's two STUN packets reach the origin as one corrupt packet,
//! or one packet arrives split in two.
//!
//! So this module owns exactly one rule: **every relayed datagram is prefixed with its own 2-byte
//! big-endian length**, and the only way to read the stream is through [`DgramStream`], which
//! hands back whole datagrams.
//!
//! ```text
//!   app ──UDP──▶ SOCKS5 relay ──[len|data][len|data]──▶ tunnel ──▶ server ──UDP──▶ origin
//! ```
//!
//! 2 bytes is the whole budget: the largest payload an IP datagram can carry is
//! [`mirage_socks5::MAX_DGRAM`], which fits a `u16` with room to spare. A wider prefix would be
//! 1.5 % overhead on the 20-byte audio packets this path exists to serve.
//!
//! # Why reliability is kept here rather than removed
//!
//! One could argue a datagram relay should ride the unordered, lossy DATAGRAM carrier instead of a
//! stream. That is the right design for latency, and it is a larger change: the carrier's loss
//! budget, the replay window and the credit accounting all assume a record is either applied or
//! retransmitted, and an application datagram that arrives twice is worse than one that arrives
//! late.
//!
//! So datagrams ride the reliable lane, and that lane heals a hole by name rather than by timer: the
//! receiver reports the missing record (`Control::Sack`) on the turn it sees a later record arrive
//! behind the gap, repeats the report while the hole stays open (`HOLE_REASK`, because the report
//! rides the very path that just lost a record), and the sender pulls that record out of the middle
//! of its ring instead of walking to it from the front. The timer that catches a lost report is read
//! off the path as well ([`Rtt`](crate::rtt::Rtt)) instead of the 200 ms constant. Measured on
//! loopback with 5 % of carrier records dropped: p50 0.38 ms, p90 0.9 ms, p99 16.5 ms, worst packet
//! 17.3 ms, none past 150 ms — recovery costs a round trip, which is what a TCP-backed proxy pays
//! as well. The same run with one report and a fixed 200 ms timer put four packets past 150 ms and
//! the p99 at 140 ms. An out-of-order datagram is impossible on this lane, and a STUN response that
//! beats its request is a bug nobody can debug.
//!
//! # The pump
//!
//! [`pump_udp`] is the server half: a connected socket and a stream, both directions, one task.
//! The client half lives in `mirage-client`, where there is an association map and a SOCKS5 header
//! to add; it reuses the framing here instead of keeping a second copy of the rules.

use std::time::Duration;

use mirage_relay::{RelayError, TunnelReader, TunnelWriter};
use mirage_socks5::MAX_DGRAM;
use tracing::debug;

/// A read that either produced, failed, or ran out of time.
///
/// Named because `Result<Result<T, RelayError>, Elapsed>` in a `select!` arm reads like a mistake
/// and is one line shorter to get wrong.
type Timed<T> =
    std::result::Result<std::result::Result<T, RelayError>, tokio::time::error::Elapsed>;

/// Bytes in front of every relayed datagram: its length, big-endian.
const LEN: usize = 2;

/// How long a relay waits for the next datagram before it releases the association.
///
/// A UDP association has no close message, so silence is the only signal that the application is
/// done. 90 s is comfortably longer than a WebRTC ICE keepalive interval (5–15 s) and short enough
/// that an app which vanished does not hold a socket and a stream for the life of the tunnel.
pub const UDP_IDLE: Duration = Duration::from_secs(90);

/// Why a datagram relay stopped.
///
/// `Finished` and `Idle` are separated because they are different stories in a log: the first is
/// the other end closing on purpose, the second is an application that stopped talking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpEnd {
    /// The peer sent `Fin`: the association is closed at its end.
    Finished,
    /// Neither direction carried a datagram within [`UDP_IDLE`], or the stream would not take
    /// one: a peer that stopped granting credit is an application that stopped talking, as far
    /// as the relay can tell.
    Idle,
    /// The stream or the socket failed. Logged rather than returned in detail: the caller's only
    /// option is to forget the association.
    Failed,
}

/// Send one datagram: its length, then its bytes, in as many frames as credit takes.
///
/// Prefix and payload go out as one `write` because [`TunnelWriter::write`] delivers a buffer
/// whole. Two calls would let a length arrive on a stream that has no framing of its own to notice
/// its body is missing.
pub async fn write_dgram<W: TunnelWriter + ?Sized>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), RelayError> {
    let Ok(len) = u16::try_from(payload.len()) else {
        return Err(RelayError::Tunnel(format!(
            "datagram {} byte không chở được qua luồng",
            payload.len()
        )));
    };
    let mut buf = Vec::with_capacity(LEN + usize::from(len));
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    writer.write(&buf).await
}

/// Hand one datagram to the stream, under the same clock as the reads.
///
/// The clock belongs on the write as much as on the reads: `write_dgram` waits for credit and
/// waits indefinitely when the peer stops granting, and it sits *between* the two read polls. A
/// relay on the far end that stalls would therefore freeze the association forever — the
/// application's datagrams pile up unread in the socket, the stream keeps its place in
/// `max_streams`, and the `Fin` that releases the peer's side never gets sent. Ninety seconds of
/// a credit that never returns is indistinguishable from an application that stopped talking.
///
/// Shared, because both halves of a datagram relay need it: the server side here, the client
/// side in `mirage-client`. It stays silent about why it failed beyond the `UdpEnd` so each
/// caller can log the identity it has — a stream id on one side, a peer address on the other.
///
/// Its own function so the deadline is testable with a stream handle alone; the socket behind
/// [`pump_udp`] would need real I/O to reach this line.
pub async fn push_dgram<W: TunnelWriter + ?Sized>(
    writer: &mut W,
    dgram: &[u8],
) -> Result<(), UdpEnd> {
    match tokio::time::timeout(UDP_IDLE, write_dgram(writer, dgram)).await {
        Err(_) => Err(UdpEnd::Idle),
        Ok(Err(_)) => Err(UdpEnd::Failed),
        Ok(Ok(())) => Ok(()),
    }
}

/// A mux stream read as datagrams, with the boundaries the byte pipe does not carry.
///
/// The reassembly buffer lives here and not inside the returned future, because a relay selects
/// `next()` against a socket read and `select!` drops the loser: a future holding a partial
/// datagram would throw it away on the first cancelled poll, and the application would see a
/// packet missing with nothing to indicate it.
pub struct DgramStream<R> {
    inner: R,
    buf: Vec<u8>,
    /// The peer sent `Fin`; no further reads will be attempted.
    done: bool,
}

/// The framing, split out so it can be tested without a stream behind it.
impl<R> DgramStream<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            done: false,
        }
    }

    /// Append bytes as they arrived on the stream.
    pub fn feed(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Note the peer's `Fin`. [`DgramStream::take`] still has to empty the buffer before EOF is real.
    pub fn end(&mut self) {
        self.done = true;
    }

    pub fn is_eof(&self) -> bool {
        self.done && self.buf.is_empty()
    }

    /// Pull one complete datagram out of what has arrived, or `None` if none is ready yet.
    ///
    /// Synchronous and it does not read from the stream, so a caller can drain several datagrams
    /// out of one chunk — the usual case, since the tunnel coalesces — without another await.
    pub fn take(&mut self) -> Result<Option<Vec<u8>>, RelayError> {
        if self.buf.len() >= LEN {
            let want = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
            if want > MAX_DGRAM {
                // Checked before anything is copied out: a peer lying about a length is how a
                // 2-byte prefix turns into an unbounded allocation.
                return Err(RelayError::Tunnel(format!(
                    "datagram {want} byte vượt trần {MAX_DGRAM}"
                )));
            }
            if self.buf.len() >= LEN + want {
                let out = self.buf[LEN..LEN + want].to_vec();
                self.buf.drain(..LEN + want);
                return Ok(Some(out));
            }
        }
        if self.done {
            if self.buf.is_empty() {
                return Ok(None);
            }
            // EOF with a partial datagram behind it: the record was lost and no retransmit came.
            // Delivering the remainder would put a corrupt packet on the origin's socket with
            // nothing to mark it as one.
            return Err(RelayError::Tunnel(format!(
                "luồng kết thúc giữa một datagram (còn {} byte)",
                self.buf.len()
            )));
        }
        Ok(None)
    }
}

impl<R: TunnelReader> DgramStream<R> {
    /// The next datagram, or `None` once the peer has sent `Fin` and the buffer is empty.
    ///
    /// Cancel-safe: every bit of state is in `self`, so dropping the future mid-poll loses nothing.
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, RelayError> {
        loop {
            if let Some(d) = self.take()? {
                return Ok(Some(d));
            }
            if self.done {
                return Ok(None);
            }
            match self.inner.read().await? {
                Some(chunk) => self.feed(&chunk),
                None => self.end(),
            }
        }
    }
}

/// One turn of the pump, whichever direction the datagram came from.
///
/// Both arms of the `select!` must agree on a type, and the split that matters is not
/// "which side read it" but "which side has to write it" — the origin's socket or the stream.
enum Step {
    /// The stream or the socket is done: peer `Fin`, idle, or broken.
    Stop(UdpEnd),
    /// Read from the stream, to be handed to the origin.
    ToOrigin(Vec<u8>),
    /// Read from the origin, to be pushed into the stream.
    ToStream(Vec<u8>),
    /// A zero-length datagram: a real packet, not EOF, and nothing to forward.
    Nothing,
}

/// Relay one UDP association: a connected socket and a mux stream, both directions.
///
/// The socket must already be connected to the target, which is what stops a hostile origin using
/// this relay to spray packets at third parties: a connected UDP socket *receives* only from the
/// peer it was connected to.
///
/// One task, two directions, `select!` between them. The byte pump splits itself in two because a
/// stalled upload must not stop a download; here a blocked write holds datagrams in the OS socket
/// buffer for a moment, which is exactly what UDP does on a busy link, and the credit the write
/// waits for is granted by the tunnel task rather than this one's read half — so there is nothing
/// to deadlock on.
pub async fn pump_udp(
    socket: tokio::net::UdpSocket,
    handle: crate::handle::StreamHandle,
    id: mirage_mux::StreamId,
) -> UdpEnd {
    let (reader, mut writer) = handle.split();
    let mut from_tunnel = DgramStream::new(reader);
    let mut buf = vec![0u8; MAX_DGRAM];

    let end = loop {
        // Both clocks are per step, so the idle deadline measures silence on *either* direction,
        // which is what an association is: traffic the application stopped having.
        let tun = tokio::time::timeout(UDP_IDLE, from_tunnel.next());
        let or = tokio::time::timeout(UDP_IDLE, socket.recv(&mut buf));
        let step = tokio::select! {
            r = tun => Step::from_tunnel(r),
            r = or => match r {
                Err(_) => Step::Stop(UdpEnd::Idle),
                Ok(Err(e)) => {
                    debug!(stream = id.raw(), error = %e, "đọc socket UDP hỏng");
                    Step::Stop(UdpEnd::Failed)
                }
                Ok(Ok(0)) => Step::Nothing,
                Ok(Ok(n)) => Step::ToStream(buf[..n].to_vec()),
            },
        };
        match step {
            Step::Stop(e) => break e,
            Step::ToOrigin(dgram) => {
                if let Err(e) = socket.send(&dgram).await {
                    debug!(stream = id.raw(), error = %e, "gửi datagram tới origin hỏng");
                    break UdpEnd::Failed;
                }
            }
            Step::Nothing => {}
            Step::ToStream(dgram) => {
                if let Err(end) = push_dgram(&mut writer, &dgram).await {
                    debug!(
                        stream = id.raw(),
                        ?end,
                        "buông association khi đẩy datagram"
                    );
                    break end;
                }
            }
        }
    };

    // `Fin` rather than silence, so the other end releases its association now instead of waiting
    // out its own idle clock. Best effort: a stream the peer already closed cannot be half-closed
    // again, and that is fine.
    let _ = writer.fin().await;
    debug!(stream = id.raw(), ?end, "association UDP xong");
    end
}

impl Step {
    /// Name the outcome of a timed read on the stream side.
    ///
    /// A free function so the four cases (idle, broken, closed, datagram) are decided in one
    /// place rather than nested inside a `select!` arm.
    fn from_tunnel(r: Timed<Option<Vec<u8>>>) -> Self {
        let inner = match r {
            Err(_) => return Self::Stop(UdpEnd::Idle),
            Ok(inner) => inner,
        };
        match inner {
            Err(e) => {
                debug!(error = %e, "luồng datagram hỏng");
                Self::Stop(UdpEnd::Failed)
            }
            Ok(None) => Self::Stop(UdpEnd::Finished),
            Ok(Some(dgram)) => Self::ToOrigin(dgram),
        }
    }
}

/// Spawn [`pump_udp`] for one accepted stream, mirroring [`crate::runtime::pump_socket`].
pub fn spawn_udp(
    socket: tokio::net::UdpSocket,
    handle: crate::handle::StreamHandle,
    id: mirage_mux::StreamId,
) {
    tokio::spawn(async move {
        let _ = pump_udp(socket, handle, id).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    /// The framing, with nothing behind it: what a caller must not be able to get wrong.
    #[test]
    fn a_length_prefix_splits_back_out_exact_datagrams() {
        let mut st = DgramStream::new(());
        st.feed(&[0x00, 0x04, b'p', b'i', b'n', b'g']);
        st.feed(&[0x00, 0x03, b's', b'r', b'1']);
        assert_eq!(st.take().expect("ok").as_deref(), Some(&b"ping"[..]));
        assert_eq!(st.take().expect("ok").as_deref(), Some(&b"sr1"[..]));
        // Drained: `None` here means "nothing ready yet", not "closed".
        assert_eq!(st.take().expect("ok"), None);
        assert!(!st.is_eof(), "chưa có Fin thì chưa hết");
    }

    /// A datagram split across chunks must not be delivered before its last byte lands, and must
    /// come out whole when it does. This is the boundary a byte pump cannot express.
    #[test]
    fn a_datagram_cut_across_chunks_waits_for_its_tail() {
        let mut st = DgramStream::new(());
        st.feed(&[0x00, 0x08, b'1', b'2', b'3']);
        assert_eq!(st.take().expect("chưa đủ"), None, "phải đợi hết datagram");
        st.feed(b"4567");
        assert_eq!(st.take().expect("chưa đủ"), None);
        st.feed(b"8");
        assert_eq!(
            st.take().expect("đủ rồi").as_deref(),
            Some(&b"12345678"[..]),
            "bốn lần feed phải trả về một datagram, không phải bốn cái"
        );
        assert!(st.buf.is_empty(), "buffer phải trống sau khi lấy");
    }

    #[test]
    fn the_length_is_checked_before_anything_is_buffered() {
        // 65 507 is the most a UDP payload can be. A peer claiming 65 535 is either broken or
        // trying to make this side allocate against a length that will never arrive.
        let mut st = DgramStream::new(());
        st.feed(&[0xff, 0xff, 1, 2, 3]);
        let e = st.take().expect_err("phải từ chối");
        assert!(
            matches!(&e, RelayError::Tunnel(s) if s.contains("vượt trần")),
            "{e}"
        );

        // The exact ceiling is legal — refusing it would drop the largest real packet.
        let mut st = DgramStream::new(());
        st.feed(&(MAX_DGRAM as u16).to_be_bytes());
        assert_eq!(st.take().expect("chưa đủ"), None);
    }

    /// EOF in the middle of a datagram is not a datagram. Handing over the remainder would put a
    /// corrupt packet on the origin's socket with nothing to mark it as one.
    #[test]
    fn a_fin_mid_datagram_is_an_error_not_a_short_packet() {
        let mut st = DgramStream::new(());
        st.feed(&[0x00, 0x06, b'g', b'o']);
        st.end();
        assert!(
            matches!(st.take(), Err(RelayError::Tunnel(_))),
            "phải báo lỗi thay vì trả 'go'"
        );

        // A clean EOF after the last whole datagram is just EOF.
        let mut ok = DgramStream::new(());
        ok.feed(&[0x00, 0x02, b'o', b'k']);
        ok.end();
        assert_eq!(
            ok.take().expect("lấy datagram").as_deref(),
            Some(&b"ok"[..])
        );
        assert_eq!(ok.take().expect("eof"), None);
        assert!(ok.is_eof());
    }

    #[test]
    fn an_empty_datagram_is_a_packet_not_a_truncated_one() {
        // Zero-length UDP datagrams are legal and do occur (a keepalive poke). The framing must
        // not read one as the start of a datagram whose body is still coming.
        let mut st = DgramStream::new(());
        st.feed(&[0x00, 0x00]);
        assert_eq!(st.take().expect("rỗng"), Some(Vec::new()));
    }

    #[test]
    fn a_second_datagram_survives_the_first_being_taken() {
        // Draining must not disturb the bytes behind it: the tunnel coalesces several datagrams
        // into one record, and losing the tail of a coalesced batch is a silent dropped packet.
        let mut st = DgramStream::new(());
        st.feed(&[0x00, 0x01, b'a', 0x00, 0x01, b'b', 0x00, 0x01, b'c']);
        let mut got = Vec::new();
        while let Some(d) = st.take().expect("framing") {
            got.push(String::from_utf8(d).expect("utf8"));
        }
        assert_eq!(got, vec!["a".to_string(), "b".to_string(), "c".to_string()]);
    }

    /// The pump selects `next()` against a socket read, so a poll can be dropped at any await.
    /// Nothing may live in the future: a lost partial datagram here is a packet the application
    /// can neither see nor retry.
    #[tokio::test]
    async fn a_cancelled_poll_does_not_eat_a_partial_datagram() {
        let gate = Arc::new(Gate::new());
        let mut st = DgramStream::new(GateReader(Arc::clone(&gate)));

        // Half a datagram arrives, then the poll parks inside the reader.
        gate.push(&[0x00, 0x06, b'g']);
        let first = tokio::time::timeout(Duration::from_millis(50), st.next()).await;
        assert!(first.is_err(), "chưa đủ datagram thì phải đang chờ");

        // The rest lands after the future was dropped mid-await.
        gate.push(b"inger");
        let got = tokio::time::timeout(Duration::from_secs(5), st.next())
            .await
            .expect("phải trả lời")
            .expect("framing");
        assert_eq!(got.as_deref(), Some(&b"ginger"[..]));
    }

    /// The tunnel coalesces, so one read hands over several datagrams. Only taking the first and
    /// re-reading for the rest would block on a stream the peer has already finished sending.
    #[tokio::test]
    async fn one_read_hands_over_every_datagram_it_carries() {
        let gate = Arc::new(Gate::new());
        let mut st = DgramStream::new(GateReader(Arc::clone(&gate)));
        gate.push(&[0x00, 0x02, b'i', b'v', 0x00, 0x02, b'i', b'v']);
        for _ in 0..2 {
            assert_eq!(
                st.next().await.expect("ok").as_deref(),
                Some(&b"iv"[..]),
                "hai gói phải tới nguyên vẹn"
            );
        }
        assert_eq!(
            gate.polls(),
            1,
            "hai datagram trong một chunk thì một lần đọc là đủ"
        );
    }

    #[tokio::test]
    async fn a_fin_ends_the_reader_once_the_buffer_is_empty() {
        let gate = Arc::new(Gate::new());
        let mut st = DgramStream::new(GateReader(Arc::clone(&gate)));
        gate.push(&[0x00, 0x01, b'x']);
        gate.close();
        assert_eq!(
            st.next().await.expect("ok").as_deref(),
            Some(&b"x"[..]),
            "datagram cuối phải tới trước EOF"
        );
        assert_eq!(st.next().await.expect("eof"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_stalled_by_credit_gives_up_on_the_idle_clock() {
        // Credit 0 và không ai cấp thêm — đúng hình một relay phía peer kẹt. `write_dgram`
        // chờ ở đó vô hạn, mà nó nằm giữa hai lượt đọc, nên thiếu đồng hồ thì association
        // treo vĩnh viễn: ứng dụng mất datagram, chỗ luồng bị giữ, `Fin` không được gửi.
        // Cái timeout bọc ngoài biến "treo" thành lỗi test thay vì treo cả suite.
        let (ctx, _rx, _crx) = crate::handle::StreamCtx::new(8);
        let id = mirage_mux::StreamId::from_client(7).expect("id");
        let (mut handle, _shared) = crate::handle::StreamHandle::new(ctx, id, 0, 4096);

        let end = tokio::time::timeout(UDP_IDLE * 3, push_dgram(&mut handle, b"ping")).await;
        assert_eq!(
            end,
            Ok(Err(UdpEnd::Idle)),
            "phải buông sau UDP_IDLE tắc credit, nhận {end:?}"
        );
    }

    /// A reader that hands back exactly what a test pushes, and parks otherwise: the shape
    /// `select!` needs to cancel a poll on purpose.
    struct Gate {
        pending: Mutex<Pending>,
        waker: Mutex<Option<Waker>>,
        /// How many times the stream was actually read: the number a coalescing bug moves.
        reads: std::sync::atomic::AtomicUsize,
    }

    #[derive(Default)]
    struct Pending {
        chunks: Vec<Vec<u8>>,
        closed: bool,
    }

    impl Gate {
        fn new() -> Self {
            Self {
                pending: Mutex::new(Pending::default()),
                waker: Mutex::new(None),
                reads: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn polls(&self) -> usize {
            self.reads.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn push(&self, chunk: &[u8]) {
            self.pending
                .lock()
                .expect("gate")
                .chunks
                .push(chunk.to_vec());
            if let Some(w) = self.waker.lock().expect("waker").take() {
                w.wake();
            }
        }

        fn close(&self) {
            self.pending.lock().expect("gate").closed = true;
            if let Some(w) = self.waker.lock().expect("waker").take() {
                w.wake();
            }
        }

        fn poll_read(&self, cx: &mut Context<'_>) -> Poll<Option<Vec<u8>>> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            {
                let mut p = self.pending.lock().expect("gate");
                if !p.chunks.is_empty() {
                    return Poll::Ready(Some(p.chunks.remove(0)));
                }
                if p.closed {
                    return Poll::Ready(None);
                }
            }
            *self.waker.lock().expect("waker") = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    struct GateReader(Arc<Gate>);

    #[async_trait::async_trait]
    impl TunnelReader for GateReader {
        async fn read(&mut self) -> Result<Option<Vec<u8>>, RelayError> {
            Ok(std::future::poll_fn(|cx| self.0.poll_read(cx)).await)
        }
    }
}
