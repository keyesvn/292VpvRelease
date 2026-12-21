//! The stream table: id allocation, dispatch, and packing frames into a record.
//!
//! # Two responsibilities, one type
//!
//! [`Mux`] owns the set of live streams and decides which frame goes in which
//! record. It does no I/O — the caller hands it the record budget of its `Link` and gets back
//! bytes — so the entire behaviour, including the packing decision that is the
//! only thing here with a real trade-off, is testable without a socket.
//!
//! # Packing
//!
//! A tunnel record is up to ~1400 bytes on QUIC and much larger on TCP. Two
//! control frames of 8 bytes each inside two records would spend 48 bytes of
//! tunnel header on 16 bytes of frame, and pay a datagram's worth of
//! congestion response for 8 bytes of `Fin`. So the mux appends frames to one
//! buffer until it would exceed the budget, then emits.
//!
//! The rule for *what* may be packed together is the one that matters:
//!
//! * **Control frames pack with control frames.** They are all-or-nothing per
//!   record, and a record either arrives or does not.
//! * **`Data` never packs with another stream's `Data`.** Losing one record
//!   would then cost two streams a retransmission each, and on a lossy path the
//!   loss amplification is what makes a mux feel worse than N connections.
//!
//! # Id allocation
//!
//! The client allocates even ids, the server odd (see [`crate::frame`]). Each
//! side therefore has its own counter and never consults the peer. A retired id
//! is not reused in the same session: a duplicate frame for id 4 arriving after
//! 4 was closed must not land on a new stream that happens to be id 4.

use std::collections::BTreeMap;

use crate::frame::{Frame, FrameError, Kind, StreamId, HEADER_LEN, MAX_FRAME_PAYLOAD};
use crate::stream::{State, Stream, StreamConfig, StreamError};

/// Which side this mux is. Decides the parity of allocated ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Side {
    fn allocate(self, n: u32) -> Option<StreamId> {
        match self {
            Side::Client => StreamId::from_client(n),
            Side::Server => StreamId::from_server(n),
        }
    }

    /// Whether an id belongs to the peer, and so may be opened by it.
    fn peer_owns(self, id: StreamId) -> bool {
        match self {
            Side::Client => id.initiated_by_server(),
            Side::Server => !id.initiated_by_server(),
        }
    }

    /// Whether an id belongs to this side.
    ///
    /// Not used by the dispatch path — `peer_owns` is enough there — but kept
    /// because it is the exact complement of `peer_owns`, and a test asserts
    /// that. Two predicates that are supposed to partition the id space are
    /// the kind of pair that silently stops being complementary after an edit.
    #[allow(dead_code)]
    fn self_owns(self, id: StreamId) -> bool {
        !self.peer_owns(id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxError {
    /// A frame arrived for an id that is not open and that this side may not
    /// accept. Almost always a peer bug or a duplicate after close.
    UnknownStream(StreamId),
    /// The peer tried to open a stream with an id parity it does not own. This
    /// is not a bug to tolerate: accepting it would let the peer consume the
    /// local allocator's id space and collide with a stream this side is about
    /// to open.
    WrongInitiator(StreamId),
    /// A stream-level rule was broken (credit, state).
    Stream(StreamError),
    /// Too many live streams. The ceiling exists so a peer cannot exhaust local
    /// memory by opening a million connections.
    TooManyStreams { limit: usize },
    /// The frame does not fit the budget it was given.
    FrameTooLarge { len: usize, max: usize },
    /// The frame's payload is not legal for its kind, so it can never be encoded —
    /// an `OpenErr` with no reply byte, a `Data` with no bytes, an `Open` with an
    /// empty target. Only reachable from a bug on this side: nothing the peer sends
    /// is re-encoded. It is a different failure from [`FrameTooLarge`](Self::FrameTooLarge)
    /// because no smaller record would help; the frame is wrong, not the path.
    Unencodable { kind: Kind, len: usize },
    /// The local allocator ran out of ids (2^31 streams in one session).
    IdExhausted,
    /// A local caller tried to open on a terminal mux.
    Closed,
}

impl std::fmt::Display for MuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MuxError::UnknownStream(id) => write!(f, "luồng không tồn tại: {id:?}"),
            MuxError::WrongInitiator(id) => write!(f, "peer mở luồng bằng id của ta: {id:?}"),
            MuxError::Stream(e) => write!(f, "{e}"),
            MuxError::TooManyStreams { limit } => write!(f, "quá nhiều luồng: trần {limit}"),
            MuxError::FrameTooLarge { len, max } => {
                write!(f, "frame {len} byte vượt ngân sách {max}")
            }
            MuxError::Unencodable { kind, len } => {
                write!(f, "payload {len} byte không hợp lệ cho {kind:?}")
            }
            MuxError::IdExhausted => write!(f, "đã cạn stream id"),
            MuxError::Closed => write!(f, "mux đã đóng"),
        }
    }
}

impl std::error::Error for MuxError {}

impl From<StreamError> for MuxError {
    fn from(e: StreamError) -> Self {
        MuxError::Stream(e)
    }
}

/// Mux limits, checked once so a bad config is refused at construction rather
/// than by a panicking invariant later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxConfig {
    pub stream: StreamConfig,
    /// Live streams per session.
    ///
    /// Chosen against the memory the credit system already implies: 64 MiB if
    /// every stream used its whole initial window, which is the worst case this
    /// daemon will ever commit to a peer's honesty.
    pub max_streams: usize,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            stream: StreamConfig::default(),
            max_streams: 256,
        }
    }
}

impl MuxConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.stream.validate()?;
        if self.max_streams == 0 {
            return Err("max_streams phải > 0");
        }
        Ok(())
    }
}

/// A frame the local side wants to send, before it is encoded.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub stream: StreamId,
    pub kind: Kind,
    /// Owned because the caller's buffer (a socket read) is reused before the
    /// record is sent.
    pub payload: Vec<u8>,
}

impl Outgoing {
    pub fn new(stream: StreamId, kind: Kind, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            stream,
            kind,
            payload: payload.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Mux {
    side: Side,
    config: MuxConfig,
    streams: BTreeMap<StreamId, Stream>,
    /// Next local id index.
    next_id: u32,
    /// Highest index the peer has opened, so an id it reopens after closing is
    /// caught as a desync instead of becoming a reborn stream.
    highest_peer_index: Option<u32>,
    /// Set once the whole mux is torn down (session closing).
    closed: bool,
}

impl Mux {
    pub fn new(side: Side, config: MuxConfig) -> Result<Self, &'static str> {
        config.validate()?;
        Ok(Self {
            side,
            config,
            streams: BTreeMap::new(),
            next_id: 0,
            highest_peer_index: None,
            closed: false,
        })
    }

    pub fn side(&self) -> Side {
        self.side
    }

    pub fn config(&self) -> &MuxConfig {
        &self.config
    }

    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    pub fn get(&self, id: StreamId) -> Option<&Stream> {
        self.streams.get(&id)
    }

    pub fn get_mut(&mut self, id: StreamId) -> Option<&mut Stream> {
        self.streams.get_mut(&id)
    }

    /// Local streams in id order, for stats and for the shutdown path that has
    /// to reset them all.
    pub fn ids(&self) -> impl Iterator<Item = StreamId> + '_ {
        self.streams.keys().copied()
    }

    /// Open a stream addressed to the peer. Returns the id to send in `Open`.
    pub fn open(&mut self) -> Result<StreamId, MuxError> {
        if self.closed {
            return Err(MuxError::Closed);
        }
        if self.streams.len() >= self.config.max_streams {
            return Err(MuxError::TooManyStreams {
                limit: self.config.max_streams,
            });
        }
        let id = self
            .side
            .allocate(self.next_id)
            .ok_or(MuxError::IdExhausted)?;
        self.next_id = self.next_id.saturating_add(1);
        self.streams
            .insert(id, Stream::new(id, State::Open, self.config.stream));
        Ok(id)
    }

    /// Register a stream the peer opened.
    ///
    /// Separate from [`open`](Self::open) because the state differs: a locally
    /// opened stream is waiting for `OpenOk`, a remotely opened one is already
    /// usable — the peer opened it to send, and delaying its bytes until an
    /// `OpenOk` round trip would add a handshake to every connection.
    fn accept_remote(&mut self, id: StreamId) -> Result<&mut Stream, MuxError> {
        if !self.side.peer_owns(id) {
            return Err(MuxError::WrongInitiator(id));
        }
        // A duplicate `Open` for an id already open is not an error: it is a
        // retransmit, and the right answer is to treat it as idempotent. This runs
        // *before* the ceiling check on purpose: a stream that is already in the
        // table is not asking for a new place, and refusing it under load would
        // make the peer's retransmit abort a connection that is working fine.
        if !self.streams.contains_key(&id) {
            if self.streams.len() >= self.config.max_streams {
                return Err(MuxError::TooManyStreams {
                    limit: self.config.max_streams,
                });
            }
            // Ids are never reused, so a peer reopening one it already retired
            // is desynchronised. The test is on the peer's own counter, not on
            // `raw`: comparing a client id with a server id would be comparing
            // two different numbering spaces that merely share a byte layout.
            if let Some(seen) = self.highest_peer_index {
                if id.index() <= seen {
                    return Err(MuxError::WrongInitiator(id));
                }
            }
            self.streams
                .insert(id, Stream::new(id, State::Open, self.config.stream));
        }
        self.highest_peer_index = Some(
            self.highest_peer_index
                .map_or(id.index(), |seen| seen.max(id.index())),
        );
        self.streams.get_mut(&id).ok_or(MuxError::UnknownStream(id))
    }

    /// Retire a stream that has reached a terminal state.
    ///
    /// Called after the caller has flushed whatever it needed from the stream; keeping it a
    /// moment longer would leak the id's memory for the life of the session. Returns `false` —
    /// and changes nothing — for a stream still in a live state, because forgetting a stream the
    /// peer may still be sending to would silently truncate it. A caller that means "kill this
    /// stream" must call [`Stream::reset`](crate::Stream::reset) first; that is what
    /// `TunnelCore::reset_stream` does.
    ///
    /// Late frames for a retired id are not a problem to solve here: ids are never reused, and
    /// `TunnelCore::on_frame` treats `UnknownStream` as "drop it" for every kind that can arrive
    /// after a teardown.
    pub fn forget(&mut self, id: StreamId) -> bool {
        match self.streams.get(&id) {
            Some(s) if s.should_forget() => {
                self.streams.remove(&id);
                true
            }
            _ => false,
        }
    }

    /// Handle a frame that arrived from the peer.
    ///
    /// Returns the stream the caller should act on, plus the payload. The caller
    /// owns the socket that consumes the payload, so this crate never copies
    /// bytes just to return them.
    pub fn on_frame<'a>(&mut self, frame: Frame<'a>) -> Result<OnFrame<'a>, MuxError> {
        match frame.kind {
            Kind::Open | Kind::OpenUdp => {
                let stream = self.accept_remote(frame.stream)?;
                Ok(OnFrame::Opened {
                    stream: frame.stream,
                    target: frame.payload,
                    udp: frame.kind == Kind::OpenUdp,
                    _state: stream.state(),
                })
            }
            Kind::OpenOk => Ok(OnFrame::OpenOk {
                stream: frame.stream,
            }),
            Kind::OpenErr => Ok(OnFrame::OpenFailed {
                stream: frame.stream,
                reason: frame.payload,
            }),
            Kind::Data => {
                let stream = self
                    .streams
                    .get_mut(&frame.stream)
                    .ok_or(MuxError::UnknownStream(frame.stream))?;
                stream.note_received(frame.payload.len())?;
                Ok(OnFrame::Data {
                    stream: frame.stream,
                    payload: frame.payload,
                })
            }
            Kind::Fin => {
                let stream = self
                    .streams
                    .get_mut(&frame.stream)
                    .ok_or(MuxError::UnknownStream(frame.stream))?;
                stream.remote_fin()?;
                Ok(OnFrame::Finished {
                    stream: frame.stream,
                })
            }
            Kind::Rst => {
                if let Some(stream) = self.streams.get_mut(&frame.stream) {
                    stream.reset();
                }
                Ok(OnFrame::Reset {
                    stream: frame.stream,
                    reason: frame.payload,
                })
            }
            Kind::Window => {
                let amount = u32::from_le_bytes(frame.payload.try_into().map_err(|_| {
                    MuxError::Stream(StreamError::WrongState {
                        state: State::Open,
                        kind: Kind::Window,
                    })
                })?);
                let stream = self
                    .streams
                    .get_mut(&frame.stream)
                    .ok_or(MuxError::UnknownStream(frame.stream))?;
                let room = stream.grant(amount);
                Ok(OnFrame::Writable {
                    stream: frame.stream,
                    amount: room,
                })
            }
        }
    }

    /// Encode as many of `frames` as fit in `budget` bytes into one record.
    ///
    /// Returns the bytes and how many frames were consumed, so the caller keeps
    /// the rest. A single frame that exceeds the budget is an error rather than
    /// a split: this layer does not fragment, and a `Data` frame bigger than the
    /// carrier's record is a signal that the read size is wrong.
    ///
    /// The error is only ever about the *first* frame. A later frame that will not
    /// fit, or that cannot be encoded at all, ends the record early and stays in the
    /// caller's queue: throwing away bytes that already fit to report one bad frame
    /// would turn that frame's stream into the whole outbox's problem.
    ///
    /// # Why `frames` is a slice and not a queue
    ///
    /// The caller decides the priority order (control before data, voice before
    /// bulk) and the mux respects it. Sorting here would put a policy in a data
    /// structure.
    pub fn pack(&self, frames: &[Outgoing], budget: usize) -> Result<Packed, MuxError> {
        let mut out = Vec::with_capacity(budget.min(16 * 1024));
        let mut consumed = 0;
        let limit = budget.min(MAX_FRAME_PAYLOAD + HEADER_LEN);
        let mut carried_data: Option<StreamId> = None;

        for f in frames {
            let len = HEADER_LEN + f.payload.len();
            if len > limit {
                if consumed == 0 {
                    return Err(MuxError::FrameTooLarge { len, max: limit });
                }
                break;
            }
            if out.len() + len > limit {
                break;
            }
            // The packing rule: data frames are alone with their own stream.
            if f.kind == Kind::Data {
                if consumed > 0 {
                    break;
                }
                carried_data = Some(f.stream);
            } else if carried_data.is_some() {
                // Once a data frame is in, nothing else joins it.
                break;
            }
            // `try_encode_into` can fail for a second reason: the payload breaks the per-kind
            // rules (`OpenErr` with no reply byte, `Data` with no bytes, `Open` with an empty
            // target). That is a bug in what this side queued, not a budget problem, and it must
            // not destroy the frames already packed — those are other streams' traffic. Stopping
            // here instead leaves the bad frame at the head of the caller's queue, where the next
            // call reports it with `consumed == 0` and the caller can act on *that* stream.
            // Returning Err here instead would reset the innocent stream at index 0, leave the bad
            // frame queued, and kill one more live stream on every later turn.
            if let Err(e) = Frame::new(f.stream, f.kind, &f.payload).try_encode_into(&mut out) {
                if consumed == 0 {
                    return Err(match e {
                        FrameError::PayloadTooLarge(_) => {
                            MuxError::FrameTooLarge { len, max: limit }
                        }
                        _ => MuxError::Unencodable {
                            kind: f.kind,
                            len: f.payload.len(),
                        },
                    });
                }
                break;
            }
            consumed += 1;
        }

        Ok(Packed {
            bytes: out,
            consumed,
        })
    }

    /// The stream that should get the next send slot, if any.
    ///
    /// Deliberately dumb: lowest id with credit, which keeps behaviour
    /// predictable and starves nobody because every stream with credit is
    /// eventually reached. A fair-share scheduler belongs in the caller that
    /// knows which stream is voice.
    pub fn next_writable(&self) -> Option<StreamId> {
        self.streams
            .values()
            .find(|s| s.writable() > 0)
            .map(|s| s.id())
    }

    pub fn reset_all(&mut self) {
        self.closed = true;
        for s in self.streams.values_mut() {
            s.reset();
        }
    }

    pub fn closed(&self) -> bool {
        self.closed
    }
}

/// What the caller must do with a received frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFrame<'a> {
    /// The peer opened a stream addressed to `target`, in SOCKS5 request form.
    /// Connect to it and answer `OpenOk` or `OpenErr`.
    ///
    /// `udp` says the target is to be reached with datagrams (`Kind::OpenUdp`), which
    /// changes what the caller dials and how it pumps the stream.
    Opened {
        stream: StreamId,
        target: &'a [u8],
        udp: bool,
        _state: State,
    },
    /// The peer connected to our target. The stream is now usable.
    OpenOk { stream: StreamId },
    /// The peer could not connect. The stream is dead; forget it.
    OpenFailed { stream: StreamId, reason: &'a [u8] },
    /// Bytes for the local consumer.
    Data { stream: StreamId, payload: &'a [u8] },
    /// The peer will send no more. The consumer should see EOF.
    Finished { stream: StreamId },
    /// Aborted.
    Reset { stream: StreamId, reason: &'a [u8] },
    /// The peer granted credit; the sender may resume.
    ///
    /// `amount` is how much the grant actually added after the ceiling was
    /// applied, not the raw frame value. The relay needs the *applied* figure:
    /// its counter must move by exactly as much as the mux's, or the two drift
    /// and one of them overruns.
    Writable { stream: StreamId, amount: u32 },
}

/// Result of [`Mux::pack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packed {
    pub bytes: Vec<u8>,
    /// How many of the input frames went into `bytes`.
    pub consumed: usize,
}

impl Packed {
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mux_client() -> Mux {
        Mux::new(Side::Client, MuxConfig::default()).expect("mux")
    }

    fn mux_server() -> Mux {
        Mux::new(Side::Server, MuxConfig::default()).expect("mux")
    }

    #[test]
    fn ids_are_parity_separated_between_the_two_sides() {
        let mut c = mux_client();
        let mut s = mux_server();
        let cid = c.open().expect("open");
        let sid = s.open().expect("open");
        assert!(!cid.initiated_by_server());
        assert!(sid.initiated_by_server());
        assert_ne!(cid, sid);
    }

    #[test]
    fn the_two_ownership_predicates_partition_every_id() {
        // `peer_owns` and `self_owns` are supposed to be exact complements. If
        // an edit ever makes them both true or both false for one id, the
        // dispatch path accepts a stream it should refuse (or the reverse).
        for raw in [0u32, 1, 2, 3, 1000, 1001, u32::MAX] {
            let id = StreamId::from_raw(raw).expect("id");
            for side in [Side::Client, Side::Server] {
                assert_ne!(
                    side.peer_owns(id),
                    side.self_owns(id),
                    "raw {raw} side {side:?}"
                );
            }
            assert_ne!(Side::Client.peer_owns(id), Side::Server.peer_owns(id));
        }
    }

    #[test]
    fn opening_consumes_ids_monotonically_and_never_reuses() {
        let mut m = mux_client();
        let a = m.open().expect("open");
        let b = m.open().expect("open");
        assert!(b.raw() > a.raw());
        m.get_mut(a).unwrap().reset();
        m.forget(a);
        let c = m.open().expect("open");
        assert_ne!(c, a, "id đã nghỉ hưu không được cấp lại");
    }

    #[test]
    fn the_stream_ceiling_is_enforced_at_open() {
        let mut m = Mux::new(
            Side::Client,
            MuxConfig {
                max_streams: 2,
                ..MuxConfig::default()
            },
        )
        .expect("mux");
        m.open().expect("1");
        m.open().expect("2");
        assert_eq!(m.open(), Err(MuxError::TooManyStreams { limit: 2 }));
        assert_eq!(m.len(), 2, "không được vượt trần dù chỉ một");
    }

    #[test]
    fn an_aborted_stream_frees_its_place_in_the_table() {
        // Cái chặn ở đây là thang đo: `open` đếm *mọi* entry, mà luồng chết yểu là trường hợp phổ
        // biến (tab đóng, target từ chối, client biến mất trước OpenOk). Giữ lại entry Reset "để
        // frame muộn được nhận ra" biến max_streams thành hạn mức *tổng số lượt mở* thay vì số
        // lượt mở cùng lúc: sau 256 lượt, tunnel không mở thêm được gì cho tới khi reconnect.
        let mut m = Mux::new(
            Side::Client,
            MuxConfig {
                max_streams: 2,
                ..MuxConfig::default()
            },
        )
        .expect("mux");
        let a = m.open().expect("a");
        assert!(
            !m.forget(a),
            "luồng còn sống thì chưa được retire, phải reset trước"
        );
        m.get_mut(a).expect("a").reset();
        assert!(m.forget(a), "Reset là trạng thái cuối");
        assert_eq!(m.len(), 0, "phải nhả chỗ");
        m.open().expect("1");
        let b = m.open().expect("2");
        assert_eq!(m.open(), Err(MuxError::TooManyStreams { limit: 2 }));
        assert_eq!(m.get(b).expect("b").state(), State::Open);
    }

    #[test]
    fn a_window_for_a_retired_stream_is_unknown_not_a_corruption() {
        // Sau khi retire, peer vẫn có thể còn một `Window` trên đường tới (nó gửi trước khi nhận
        // `Rst`). Không có entry để cộng credit vào là đúng, và mux phải *nói ra* điều đó thay vì
        // âm thầm cấp credit cho một id đã chết. `TunnelCore::on_frame` có nhiệm vụ coi đó là
        // "bỏ đi", không phải lỗi.
        let mut m = mux_client();
        let a = m.open().expect("open");
        m.get_mut(a).expect("stream").reset();
        assert!(m.forget(a));
        assert_eq!(
            m.on_frame(Frame::new(a, Kind::Window, &1024u32.to_le_bytes())),
            Err(MuxError::UnknownStream(a))
        );
        assert!(m.get(a).is_none(), "không được dựng lại entry");
    }

    #[test]
    fn a_remote_open_creates_a_usable_stream_without_a_round_trip() {
        // Waiting for `OpenOk` before accepting bytes would add a handshake to
        // every connection; the peer opened this stream to send on it.
        let mut m = mux_server();
        let peer_id = StreamId::from_client(0).expect("id");
        let frame = Frame::new(peer_id, Kind::Open, b"\x01example.test\x00\x50");
        match m.on_frame(frame).expect("on_frame") {
            OnFrame::Opened { stream, target, .. } => {
                assert_eq!(stream, peer_id);
                assert_eq!(target, b"\x01example.test\x00\x50");
            }
            other => panic!("phải là Opened, nhận {other:?}"),
        }
        assert!(m.get(peer_id).is_some());
        // And the peer may send bytes immediately.
        assert!(m
            .on_frame(Frame::new(peer_id, Kind::Data, b"GET / HTTP/1.0\r\n\r\n"))
            .is_ok());
    }

    /// The one bit the relay branches on. A UDP open that arrives as a plain open would be
    /// dialled as TCP, and the app's STUN packet would sit on a connection to port 3478/tcp.
    #[test]
    fn a_udp_open_says_so_and_a_tcp_open_does_not() {
        let target = b"\x01\x7f\x00\x00\x01\x0d\xbb";
        for (kind, udp) in [(Kind::Open, false), (Kind::OpenUdp, true)] {
            let mut m = mux_server();
            let peer_id = StreamId::from_client(4).expect("id");
            match m
                .on_frame(Frame::new(peer_id, kind, target))
                .expect("on_frame")
            {
                OnFrame::Opened {
                    stream,
                    target: t,
                    udp: got_udp,
                    ..
                } => {
                    assert_eq!(stream, peer_id);
                    assert_eq!(t, &target[..], "{kind:?} phải nguyên payload");
                    assert_eq!(got_udp, udp, "{kind:?}");
                }
                other => panic!("phải là Opened, nhận {other:?}"),
            }
        }
    }

    #[test]
    fn a_peer_cannot_open_a_stream_with_an_id_this_side_owns() {
        // Accepting it would let the peer eat the local allocator's id space.
        let mut m = mux_server();
        let local_id = m.open().expect("open");
        let frame = Frame::new(local_id, Kind::Open, b"\x01x\x00\x01");
        assert_eq!(m.on_frame(frame), Err(MuxError::WrongInitiator(local_id)));
    }

    #[test]
    fn a_duplicate_open_is_idempotent_not_an_error() {
        // Retransmits happen. Closing the stream on the second `Open` would
        // break a connection whose only problem was one lost ack.
        let mut m = mux_server();
        let id = StreamId::from_client(0).expect("id");
        let f = Frame::new(id, Kind::Open, b"\x01x\x00\x01");
        assert!(m.on_frame(f).is_ok());
        assert!(m.on_frame(f).is_ok(), "lần hai phải chấp nhận");
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn data_for_an_unopened_stream_is_refused() {
        let mut m = mux_server();
        let id = StreamId::from_client(3).expect("id");
        assert_eq!(
            m.on_frame(Frame::new(id, Kind::Data, b"x")),
            Err(MuxError::UnknownStream(id))
        );
    }

    #[test]
    fn the_peer_cannot_send_more_than_its_credit_even_across_streams() {
        // Credit is per stream, so one Windows Update download cannot starve a
        // voice call that happens to be on another stream.
        let mut m = mux_server();
        let id = StreamId::from_client(0).expect("id");
        m.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("open");
        let credit = m.config().stream.initial_credit as usize;
        let full = vec![0u8; credit];
        m.on_frame(Frame::new(id, Kind::Data, &full))
            .expect("vừa đủ");
        assert!(matches!(
            m.on_frame(Frame::new(id, Kind::Data, b"x")),
            Err(MuxError::Stream(StreamError::CreditExceeded { .. }))
        ));
    }

    #[test]
    fn consuming_returns_credit_through_a_window_frame() {
        let mut m = mux_server();
        let id = StreamId::from_client(0).expect("id");
        m.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("open");
        let half = (m.config().stream.initial_credit / 2) as usize;
        let bulk = vec![0u8; half];
        m.on_frame(Frame::new(id, Kind::Data, &bulk)).expect("data");
        let grant = m.get_mut(id).unwrap().consumed(half).expect("grant");
        assert_eq!(grant as usize, half);
        // The peer can now send the same amount again.
        assert!(m.on_frame(Frame::new(id, Kind::Data, &bulk)).is_ok());
    }

    #[test]
    fn a_window_frame_refills_the_sender_but_not_past_the_ceiling() {
        let mut m = mux_client();
        let id = m.open().expect("open");
        let initial = m.config().stream.initial_credit;
        m.get_mut(id)
            .unwrap()
            .reserve(initial as usize)
            .expect("dùng hết");
        let window = u32::MAX.to_le_bytes();
        let f = Frame::new(id, Kind::Window, &window);
        assert!(m.on_frame(f).is_ok());
        assert_eq!(
            m.get(id).unwrap().send_credit(),
            m.config().stream.max_credit
        );
    }

    #[test]
    fn fin_from_the_peer_stops_its_data_but_not_ours() {
        let mut m = mux_server();
        let id = StreamId::from_client(0).expect("id");
        m.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("open");
        assert!(matches!(
            m.on_frame(Frame::new(id, Kind::Fin, b"")),
            Ok(OnFrame::Finished { .. })
        ));
        assert!(m.get(id).unwrap().writable() > 0, "ta vẫn gửi được");
    }

    #[test]
    fn a_reset_is_idempotent_and_releases_buffered_bytes() {
        let mut m = mux_server();
        let id = StreamId::from_client(0).expect("id");
        m.on_frame(Frame::new(id, Kind::Open, b"\x01x\x00\x01"))
            .expect("open");
        m.on_frame(Frame::new(id, Kind::Data, b"buffered"))
            .expect("data");
        assert!(m.get(id).unwrap().buffered() > 0);
        for _ in 0..3 {
            assert!(m.on_frame(Frame::new(id, Kind::Rst, b"gone")).is_ok());
        }
        assert_eq!(m.get(id).unwrap().state(), State::Reset);
        assert_eq!(m.get(id).unwrap().buffered(), 0);
    }

    #[test]
    fn a_retransmitted_open_does_not_need_a_new_place_in_the_table() {
        // Bảng đầy mà peer gửi lại `Open` cho một stream *đang sống*: đó là bản phát lại, không
        // phải lời xin chỗ mới. Kiểm trần trước kiểm trùng sẽ trả `TooManyStreams`, và vì engine
        // giờ đáp lại lời từ chối bằng `OpenErr`, kết quả là một kết nối đang chạy bình thường bị
        // cắt đôi chỉ vì áp lực ở chỗ khác của bảng.
        let mut m = Mux::new(
            Side::Server,
            MuxConfig {
                max_streams: 1,
                ..MuxConfig::default()
            },
        )
        .expect("mux");
        let id = StreamId::from_client(0).expect("id");
        let f = Frame::new(id, Kind::Open, b"\x01x\x00\x01");
        assert!(matches!(m.on_frame(f), Ok(OnFrame::Opened { .. })));
        match m.on_frame(f) {
            Ok(OnFrame::Opened { stream, .. }) => assert_eq!(stream, id),
            other => panic!("phát lại phải là Opened idempotent, nhận {other:?}"),
        }
        assert_eq!(m.len(), 1);
        // Không phải nới trần: id *mới* khi bảng đã đầy vẫn bị từ chối.
        assert_eq!(
            m.on_frame(Frame::new(
                StreamId::from_client(1).expect("id"),
                Kind::Open,
                b"\x01x\x00\x01"
            )),
            Err(MuxError::TooManyStreams { limit: 1 })
        );
    }

    #[test]
    fn a_frame_that_cannot_be_encoded_stops_the_record_without_losing_the_rest() {
        // `OpenErr` đòi một byte mã trả lời, nên payload rỗng bị `validate` từ chối. Nếu lỗi đó
        // đánh sập cả record, đường xử lý lỗi của người gọi sẽ reset *stream đầu tiên* trong hàng
        // đợi và để nguyên frame hỏng ở đầu — mỗi lượt giết oan một stream đang sống, và record
        // thật thì không bao giờ đi. Dừng ở frame hỏng là hội tụ: lượt sau nó là đầu danh sách,
        // người gọi xử lý đúng stream đó rồi đi tiếp.
        let m = mux_client();
        let a = StreamId::from_client(0).expect("id");
        let b = StreamId::from_client(1).expect("id");
        let frames = vec![
            Outgoing::new(a, Kind::Window, 64u32.to_le_bytes().to_vec()),
            Outgoing::new(b, Kind::OpenErr, Vec::new()),
        ];
        let packed = m.pack(&frames, 1400).expect("phải gói được frame đầu");
        assert_eq!(
            packed.consumed, 1,
            "frame hỏng nằm sau thì dừng lại, không bỏ cả record"
        );
        let got = crate::decode_all(&packed.bytes).expect("decode");
        assert_eq!(
            got.iter().map(|f| (f.stream, f.kind)).collect::<Vec<_>>(),
            vec![(a, Kind::Window)]
        );
        // Còn khi nó là frame đầu tiên thì phải nói rõ lỗi của *chính nó*, khác với vượt ngân
        // sách: đổi record nhỏ hơn cũng không gói nổi.
        let only_bad = vec![Outgoing::new(b, Kind::OpenErr, Vec::new())];
        assert_eq!(
            m.pack(&only_bad, 1400),
            Err(MuxError::Unencodable {
                kind: Kind::OpenErr,
                len: 0
            })
        );
    }

    #[test]
    fn control_frames_pack_into_one_record() {
        // 8-byte frames in their own records would spend 24 bytes of tunnel
        // header each; packing is the reason a burst of opens is not a burst of
        // datagrams.
        let m = mux_client();
        let a = StreamId::from_client(0).expect("id");
        let b = StreamId::from_client(1).expect("id");
        let frames = vec![
            Outgoing::new(a, Kind::OpenOk, vec![]),
            Outgoing::new(b, Kind::OpenOk, vec![]),
            Outgoing::new(a, Kind::Fin, vec![]),
        ];
        let packed = m.pack(&frames, 1400).expect("pack");
        assert_eq!(packed.consumed, 3);
        assert_eq!(packed.bytes.len(), HEADER_LEN * 3);
    }

    #[test]
    fn data_never_packs_with_another_stream_and_never_with_control() {
        // Loss amplification: one lost record must cost one stream, not two.
        let m = mux_client();
        let a = StreamId::from_client(0).expect("id");
        let b = StreamId::from_client(1).expect("id");
        let frames = vec![
            Outgoing::new(a, Kind::Data, vec![0u8; 100]),
            Outgoing::new(b, Kind::Data, vec![0u8; 100]),
        ];
        let packed = m.pack(&frames, 1400).expect("pack");
        assert_eq!(packed.consumed, 1, "chỉ một frame Data vào record");
        assert_eq!(packed.bytes.len(), HEADER_LEN + 100);

        let frames = vec![
            Outgoing::new(a, Kind::Fin, vec![]),
            Outgoing::new(a, Kind::Data, vec![0u8; 10]),
        ];
        let packed = m.pack(&frames, 1400).expect("pack");
        assert_eq!(packed.consumed, 1);
    }

    #[test]
    fn the_packer_stops_at_the_budget_and_leaves_the_rest() {
        let m = mux_client();
        let a = StreamId::from_client(0).expect("id");
        let frames: Vec<Outgoing> = (0..10)
            .map(|_| Outgoing::new(a, Kind::OpenOk, vec![]))
            .collect();
        let packed = m.pack(&frames, HEADER_LEN * 4).expect("pack");
        assert_eq!(packed.consumed, 4);
        assert_eq!(packed.bytes.len(), HEADER_LEN * 4);
    }

    #[test]
    fn a_single_frame_too_large_for_the_budget_is_an_error_not_a_split() {
        // This layer does not fragment. A data frame bigger than the carrier's
        // record means the read size upstream is wrong, and silently splitting
        // would hide that.
        let m = mux_client();
        let a = StreamId::from_client(0).expect("id");
        let frames = vec![Outgoing::new(a, Kind::Data, vec![0u8; 2000])];
        assert!(matches!(
            m.pack(&frames, 1400),
            Err(MuxError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn packing_nothing_after_data_needs_no_second_call_to_get_it() {
        // The remaining frames must still be in the caller's queue, so `pack`
        // going through all of them and dropping the tail would be a silent
        // data loss. `consumed` is what makes the remainder addressable.
        let m = mux_client();
        let a = StreamId::from_client(0).expect("id");
        let frames = vec![
            Outgoing::new(a, Kind::Data, vec![0u8; 10]),
            Outgoing::new(a, Kind::Data, vec![0u8; 10]),
        ];
        let packed = m.pack(&frames, 1400).expect("pack");
        assert_eq!(packed.consumed, 1);
        assert_eq!(&frames[packed.consumed..].len(), &1);
    }

    #[test]
    fn the_next_writable_stream_is_skipped_once_out_of_credit() {
        let mut m = mux_client();
        let a = m.open().expect("open");
        let b = m.open().expect("open");
        let credit = m.config().stream.initial_credit;
        m.get_mut(a)
            .unwrap()
            .reserve(credit as usize)
            .expect("dùng hết");
        assert_eq!(m.next_writable(), Some(b));
    }

    #[test]
    fn resetting_everything_marks_the_mux_closed_and_frees_streams() {
        let mut m = mux_client();
        m.open().expect("open");
        m.reset_all();
        assert!(m.closed());
        assert_eq!(m.open(), Err(MuxError::Closed));
        assert!(m.get(m.ids().next().unwrap()).unwrap().writable() == 0);
    }

    #[test]
    fn a_bad_config_is_refused_at_construction() {
        assert!(Mux::new(
            Side::Client,
            MuxConfig {
                max_streams: 0,
                ..MuxConfig::default()
            }
        )
        .is_err());
    }
}
