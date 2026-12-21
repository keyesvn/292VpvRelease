//! Tests for the tunnel loop: what a record does, what the loop sends back, and
//! when it decides the carrier is gone.
//!
//! The loop is driven one turn at a time rather than through [`Connection::run`],
//! because every interesting failure here is about *ordering* — which record
//! arrived in which slot, what was held, what got acknowledged. A running loop
//! hides that behind a `select!`.
//!
//! # Why the peer is a real `Session` and not a stub
//!
//! Records are authenticated and sequenced. A hand-written byte string would be
//! rejected before it reached the code under test, so the peer here is the same
//! session state machine the real server runs, on the same default config — which
//! is also what the loopback integration test relies on.
//!
//! # Why the carrier is a queue
//!
//! [`MemLink`] hands back records in whatever order the test asked for. The
//! datagram carrier makes no such promise, and every reorder bug pinned here
//! needed a way to make records arrive out of order *on purpose*.
use super::*;
use crate::policy::RelayPolicy;
use crate::resume::open_attach;
use crate::rtt::{RTO_INITIAL, SPARSE_MIN};
use bytes::Bytes;
use mirage_mux::{decode_all, Frame, Kind as MuxKind, MuxConfig, Side};
use mirage_relay::TunnelReader;
use mirage_session::{Session, SessionConfig};
use mirage_transport::node::NodeKey;
use mirage_wire::{Attach, AttachCarrier, AttachKind, Kind as WireKind};
use std::sync::{Arc, Mutex};

/// Carrier backed by two queues: the records it was told to deliver, and the
/// records the loop has sent.
struct MemLink {
    inbox: std::vec::IntoIter<Bytes>,
    sent: Arc<Mutex<Vec<Bytes>>>,
    max_record: usize,
    carrier: Carrier,
    /// Block instead of reporting the carrier closed once the inbox empties.
    ///
    /// `Closed` is what ends a loop at the top of a turn, which would hide the
    /// question a stall test asks: what the loop does when the carrier is healthy
    /// but the *record flow* is stuck.
    block_when_empty: bool,
}

impl MemLink {
    fn new(inbox: Vec<Bytes>) -> Self {
        Self {
            inbox: inbox.into_iter(),
            sent: Arc::new(Mutex::new(Vec::new())),
            max_record: RECORD_BUDGET + mirage_wire::HEADER_LEN,
            carrier: Carrier::Udp,
            block_when_empty: false,
        }
    }

    /// The same thing, reporting as the carrier a swap would move *to*.
    fn tcp() -> Self {
        Self {
            carrier: Carrier::Tcp,
            ..Self::new(Vec::new())
        }
    }

    /// A carrier that stays open and silent: the loop must decide on its own that
    /// the tunnel is useless, rather than being told by a closed socket.
    fn silent() -> Self {
        Self {
            block_when_empty: true,
            ..Self::new(Vec::new())
        }
    }
}

#[async_trait::async_trait]
impl Link for MemLink {
    fn carrier(&self) -> Carrier {
        self.carrier
    }

    async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
        if record.len() > self.max_record {
            return Err(LinkError::TooLarge {
                len: record.len(),
                max: self.max_record,
            });
        }
        self.sent.lock().unwrap().push(record);
        Ok(())
    }

    async fn recv(&mut self) -> Result<Bytes, LinkError> {
        let next = self.inbox.next();
        match next {
            Some(record) => Ok(record),
            None if self.block_when_empty => std::future::pending().await,
            None => Err(LinkError::Closed {
                reason: "hết record".into(),
            }),
        }
    }

    fn max_record(&self) -> usize {
        self.max_record
    }

    fn export_keying_material(&self, _label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
        out.fill(b't');
        Ok(())
    }
}

/// A carrier whose TLS exporter differs from [`MemLink`]'s.
///
/// A node-key proof is bound to the attach key of the carrier the session started on,
/// so a test about what happens when that carrier changes needs two links that produce
/// two different keys. `MemLink` fills the exporter with a constant, and this fills it
/// with another one: the only difference either test needs.
struct OtherExporter(MemLink);

#[async_trait::async_trait]
impl Link for OtherExporter {
    fn carrier(&self) -> Carrier {
        self.0.carrier()
    }

    async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
        self.0.send(record).await
    }

    async fn recv(&mut self) -> Result<Bytes, LinkError> {
        self.0.recv().await
    }

    fn max_record(&self) -> usize {
        self.0.max_record()
    }

    fn export_keying_material(&self, _label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
        out.fill(b'z');
        Ok(())
    }
}

/// Pack mux frames the way a peer would and put them in one `Kind::Data` record.
///
/// Mux frames always ride in a `Data` record — `Kind::Control` is the session
/// layer's own space (`Ack`/`Resume`) — so a test that puts frames anywhere else
/// is testing a packet the loop is right to refuse.
fn peer_record(peer: &mut Session, frames: &[Frame<'_>]) -> Bytes {
    let mut payload = Vec::new();
    for frame in frames {
        frame.encode_into(&mut payload);
    }
    Bytes::from(
        peer.issue(WireKind::Data, &payload)
            .expect("peer phát record")
            .bytes,
    )
}

/// Loop under test plus the peer that talks to it, with a client stream already
/// requested.
struct Rig {
    conn: Connection,
    peer: Session,
    sent: Arc<Mutex<Vec<Bytes>>>,
    id: mirage_mux::StreamId,
    pending: Option<crate::tunnel::OpenPending>,
    /// The caller's handles, kept so a test can act like an owner walking away.
    senders: crate::runtime::LoopSenders,
}

impl Rig {
    fn new() -> Self {
        Self::with_link(MemLink::new(Vec::new()))
    }

    fn with_link(link: MemLink) -> Self {
        let sent = link.sent.clone();
        let stream = MuxConfig::default().stream;
        let (_ctx, chans, senders, mut core) =
            channels(Side::Client, MuxConfig::default()).expect("kênh");
        let target = mirage_socks5::Target::Ip("93.184.216.34".parse().expect("ip")).encode(443);
        let (id, pending) = core
            .open(&target, stream.initial_credit, stream.max_credit)
            .expect("mở luồng");
        let conn = Connection::new(
            Box::new(link),
            Session::new(SessionConfig::default()).expect("phiên"),
            core,
            chans,
            &senders,
            stream.initial_credit,
            stream.max_credit,
        );
        Self {
            conn,
            peer: Session::new(SessionConfig::default()).expect("phiên peer"),
            sent,
            id,
            pending: Some(pending),
            senders,
        }
    }

    fn sent_count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }

    fn nth_sent(&self, n: usize) -> Bytes {
        self.sent.lock().unwrap()[n].clone()
    }

    /// Push whatever the loop has queued out to the carrier.
    async fn flush(&mut self) {
        self.conn.flush().await.expect("flush");
    }

    /// Hand the loop one record, as the carrier would have delivered it.
    fn give(&mut self, record: Bytes) {
        self.conn.on_record(Ok(record));
    }

    /// Hand the loop a carrier error, as the carrier would have reported it.
    fn give_err(&mut self, error: LinkError) {
        self.conn.on_record(Err(error));
    }

    /// Make the peer acknowledge everything the loop has sent.
    ///
    /// A rig that never answers leaves the retransmit ring full forever, so every tick
    /// sweeps it — which is fine until the test is about a record the sweep makes
    /// ambiguous (an RTT sample). One call here puts the tunnel in the state a live peer
    /// would have left it in: empty ring, no timer armed.
    fn ack_outbound(&mut self) {
        let (base, len) = (
            self.conn.session().ring_base(),
            self.conn.session().ring_len(),
        );
        if len == 0 {
            return;
        }
        let through = base + len as u64 - 1;
        let ack = Bytes::from(
            self.peer
                .issue(
                    WireKind::Control,
                    &mirage_wire::Control::Ack { through }.encode(),
                )
                .expect("peer phát ack")
                .bytes,
        );
        self.give(ack);
        assert!(
            self.conn.session().ring_is_empty(),
            "ack covering cả ring mà ring vẫn còn {len} record"
        );
    }

    /// Answer the loop's `Open` and return the relay's stream handle.
    ///
    /// Also the easiest way to spend the peer's sequence 0, so later records in a
    /// test start from a known place.
    async fn accept_stream(&mut self) -> crate::handle::StreamHandle {
        let pending = self.pending.take().expect("chỉ accept một lần");
        let ok = peer_record(
            &mut self.peer,
            std::slice::from_ref(&Frame::new(self.id, MuxKind::OpenOk, &[])),
        );
        self.give(ok);
        pending
            .await
            .expect("kênh quyết định")
            .expect("peer chấp nhận")
    }
}

#[tokio::test]
async fn a_data_record_from_the_peer_lands_on_its_stream() {
    let mut rig = Rig::new();
    rig.flush().await;
    assert_eq!(rig.sent_count(), 1, "record Open phải đi ra");

    let handle = rig.accept_stream().await;
    let body = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"ping")),
    );
    rig.give(body);

    let (mut reader, _writer) = handle.split();
    let got = tokio::time::timeout(Duration::from_millis(200), reader.read())
        .await
        .expect("phải có dữ liệu")
        .expect("đọc");
    assert_eq!(got.as_deref(), Some(&b"ping"[..]));
}

#[tokio::test]
async fn a_fin_that_arrives_before_its_data_is_still_delivered_after_it() {
    // DATAGRAM ordering is not stream ordering. Applying a `Fin` the moment it
    // lands drops the peer's last bytes and tells the relay a truncated body was
    // a clean end of stream.
    let mut rig = Rig::new();
    rig.flush().await;
    let handle = rig.accept_stream().await;

    let body = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"tail")),
    );
    let fin = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Fin, &[])),
    );
    // `body` is sequence 1, `fin` is 2: deliver the later one first.
    rig.give(fin);
    assert_eq!(rig.conn.held.len(), 1, "Fin phải bị giữ lại");

    let (mut reader, _writer) = handle.split();
    let early = tokio::time::timeout(Duration::from_millis(50), reader.read()).await;
    assert!(early.is_err(), "lỗ chưa lấp thì chưa giao gì");

    rig.give(body);
    assert!(
        rig.conn.held.is_empty(),
        "lấp lỗ xong thì cả hai record phải được áp"
    );
    let got = tokio::time::timeout(Duration::from_millis(200), reader.read())
        .await
        .expect("phải có dữ liệu")
        .expect("đọc");
    assert_eq!(got.as_deref(), Some(&b"tail"[..]));
    let end = tokio::time::timeout(Duration::from_millis(200), reader.read())
        .await
        .expect("phải thấy FIN")
        .expect("đọc fin");
    assert_eq!(end, None, "FIN là hết luồng, không phải lỗi");
}

#[tokio::test]
async fn the_loop_does_not_acknowledge_past_a_hole() {
    // Acknowledging the highest sequence seen, instead of the contiguous point,
    // tells the sender it may discard records the application never received —
    // and the sender does discard them.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    // The ack for sequence 0 goes out first, so the count below measures only what
    // the hole does: an ack that is genuinely worth sending has already been sent.
    rig.conn.on_tick();
    rig.flush().await;

    // Sequence 1 is the hole: issue it, keep it, then deliver sequence 2.
    let withheld = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"one")),
    );
    let beyond = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"two")),
    );
    assert!(!withheld.is_empty(), "record mồi phải có thật");
    rig.give(beyond);

    let before = rig.sent_count();
    rig.conn.on_tick();
    rig.flush().await;
    assert_eq!(rig.conn.held.len(), 1, "record sau lỗ phải bị giữ");

    // What went out must not be an ack past the hole — and it must not be *nothing*
    // either. Silence here is the 200 ms recovery this exists to remove: the sender's
    // only other cue is its timeout, which walks the ring from the front.
    let mut reported = None;
    for i in before..rig.sent_count() {
        let record = rig.nth_sent(i);
        let (header, payload, _) =
            mirage_wire::frame::decode_one(&record, None).expect("đọc record đã gửi");
        if header.kind != WireKind::Control {
            continue;
        }
        let msg = mirage_wire::Control::decode(payload).expect("giải mã control");
        match msg {
            mirage_wire::Control::Ack { through } => {
                panic!("ack vượt lỗ là ack nói dối: through={through}");
            }
            other => reported = other.sack(),
        }
    }
    let sack = reported.expect("phải có báo lỗ, nếu không bên kia chỉ chờ timeout");
    assert_eq!(
        sack.through, 0,
        "floor chỉ được tới record liền mạch cuối cùng, đang là {:?}",
        sack.through
    );
    assert_eq!(
        sack.holes().collect::<Vec<_>>(),
        vec![1],
        "báo lỗ phải gọi đúng sequence đang thiếu"
    );
}

#[tokio::test]
async fn a_stale_epoch_record_below_the_apply_point_does_not_arm_the_hole_deadline() {
    // A record from a previous epoch comes back as `Applied::Hole` for exactly the
    // reason a damaged payload does (`receive` refuses it before it can look at the
    // sequence), and an earlier version of `note_hole` recorded it as the current
    // hole. After a rekey that is *routine* traffic: the peer's old-epoch records
    // are still in flight. The deadline then counted down on a sequence the apply
    // point had already passed, and six seconds later a healthy tunnel was reported
    // as stalled. A hole is only a hole at `apply_next`.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    // Apply sequence 1 so the point sits at 2.
    let first = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"one")),
    );
    rig.give(first);
    assert_eq!(rig.conn.apply_next, 2);

    // An old-epoch copy of sequence 1. `epoch` sits at offset 4; bumping it past
    // the session's current epoch is what a record left over from before a rekey
    // looks like.
    let mut stale = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"two")),
    )
    .to_vec();
    stale[16..24].copy_from_slice(&1u64.to_le_bytes());
    stale[4..6].copy_from_slice(&1u16.to_le_bytes());
    rig.give(Bytes::from(stale));

    assert_eq!(
        rig.conn.holed_at, None,
        "record đã qua không được là lỗ đang chờ"
    );
    assert!(!rig.conn.hole_expired(), "không có lỗ thì không có hạn");
    assert_eq!(
        rig.conn.ack_floor(),
        Some(1),
        "mốc ack không được lùi vì một record cũ"
    );
}

#[tokio::test]
async fn a_stream_carrier_that_loses_framing_ends_the_tunnel() {
    // `Malformed` means different things on the two carriers, and treating it the same on both
    // is the difference between dropping a packet and never recovering. On TCP the length prefix
    // is the only thing that says where a record ends: once it lies, every later record is read
    // out of the wrong offset, so the stream stays broken until the connection is replaced.
    // Skipping the error instead leaves a loop that reads garbage forever — it still reports the
    // carrier healthy, still sends keepalives, and the only thing that ends it is the 100 s
    // silence timer, which never fires because the socket is fine and the peer keeps answering.
    let mut rig = Rig::with_link(MemLink::tcp());
    rig.flush().await;

    rig.give_err(LinkError::Malformed {
        reason: "test: độ dài không khớp".into(),
    });

    assert!(
        rig.conn.closed,
        "stream mất định vị là hết đường dùng, phải dừng chứ không bỏ qua"
    );
    assert_eq!(
        rig.conn.stats().bad_records,
        0,
        "lỗi định vị không được tính như một record hỏng rồi đi tiếp"
    );
}

#[tokio::test]
async fn a_peer_outside_the_replay_window_ends_the_tunnel() {
    // Cùng họ hỏng với mất định vị nhưng ở tầng dưới: sequence nhảy quá cả cửa sổ replay
    // không thể là mất gói (sender phát số liên tục, ring của nó không lớn hơn cửa sổ), nên
    // đó là hai bên không còn chung không gian số. Nhận bừa thì cửa sổ dời theo, bitfield bị
    // dọn sạch, và mọi record đang bay thật thành TooOld — rơi dữ liệu sống, dấu hiệu duy
    // nhất là một bộ đếm.
    //
    // Phải gọi `apply_one` thẳng: `admit` giữ record xa mốc áp dụng trong `held` nên đường
    // này không đi qua đó. Đây là phòng tuyến thứ hai, và nó vẫn cần đứng được một mình vì
    // `Session::receive` là API dùng chung, không chỉ cho loop này.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    let mut header = mirage_wire::Header::new(WireKind::Data, 0, 0, 20_000, 3);
    header.flags = header.flags.with(mirage_wire::Flags::REQUEUEABLE);
    let mut bytes = Vec::new();
    header.encode_into(&mut bytes);
    bytes.extend_from_slice(b"far");

    let applied = rig.conn.apply_one(&bytes, 20_000);
    assert!(
        matches!(applied, crate::runtime::Applied::Consumed),
        "không được để nó thành một lỗ chờ lấp"
    );
    assert!(
        rig.conn.closed,
        "lệch không gian số thì đường hầm hết dùng được, không treo chờ lỗ"
    );
    assert_eq!(rig.conn.stats().bad_records, 1, "phải được đếm");
}

#[tokio::test]
async fn a_damaged_datagram_record_only_costs_itself() {
    // The mirror image: on a datagram carrier each record is its own packet, so nothing about
    // one bad record says where the next one begins, and there is no position to have lost. The
    // loop must count it and keep serving the stream it is on.
    let mut rig = Rig::new();
    rig.flush().await;
    let handle = rig.accept_stream().await;

    rig.give_err(LinkError::Malformed {
        reason: "test: record quá dài".into(),
    });
    assert!(
        !rig.conn.closed,
        "một record datagram hỏng không có nghĩa là carrier chết"
    );
    assert_eq!(rig.conn.stats().bad_records, 1, "nhưng phải được đếm");

    let body = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"after")),
    );
    rig.give(body);
    let (mut reader, _writer) = handle.split();
    let got = tokio::time::timeout(Duration::from_millis(200), reader.read())
        .await
        .expect("record sau vẫn phải tới ứng dụng")
        .expect("đọc");
    assert_eq!(got.as_deref(), Some(&b"after"[..]));
}

#[tokio::test]
async fn a_record_whose_payload_does_not_parse_stops_the_ack_instead_of_passing_it() {
    // The difference that makes the ack honest. `Session::receive` can only say
    // "an authentic record with this sequence arrived" — it never looks inside the
    // payload, because the mux frames are the loop's business. If an ack were
    // built from that point, a record whose payload does not parse would be
    // acknowledged, the peer would drop it from its ring, and the stream above
    // would be one record short with no error anywhere.
    //
    // So the loop keeps its own floor, and this test is what separates the two.
    let mut rig = Rig::new();
    rig.flush().await;
    let handle = rig.accept_stream().await;

    let good = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"one")),
    );
    // The wire header stays intact so the loop can read the sequence; the mux
    // frame inside declares more payload than the record carries, which is what a
    // truncated record looks like to the layer above.
    let mut damaged = good.to_vec();
    let mux_len = mirage_wire::HEADER_LEN + 6;
    damaged[mux_len] = 0xff;
    damaged[mux_len + 1] = 0xff;
    let beyond = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"two")),
    );

    rig.give(Bytes::from(damaged.clone()));
    rig.give(beyond);

    assert_eq!(
        rig.conn.held.len(),
        1,
        "record phía sau không được áp khi lỗ chưa lấp"
    );
    assert_eq!(
        rig.conn.session().delivered_through(),
        Some(1),
        "session chỉ biết record đã tới, kể cả khi payload hỏng"
    );
    assert_eq!(
        rig.conn.ack_floor(),
        Some(0),
        "ack phải đứng ở sequence cuối thực sự giao được"
    );
    assert_eq!(
        rig.conn.stats().integrity_holds,
        1,
        "chỗ đứng phải nhìn thấy được trong stats"
    );
    assert_eq!(rig.conn.stats().bad_records, 1, "record hỏng phải được đếm");

    // Nothing reaches the stream: "two" is held, "one" never parsed.
    let (mut reader, _writer) = handle.split();
    let early = tokio::time::timeout(Duration::from_millis(50), reader.read()).await;
    assert!(early.is_err(), "chưa có 'one' thì chưa giao gì");

    // The peer's retransmit replays the same bytes it retained, so this sequence
    // never resolves — the tunnel fails loudly instead of silently truncating.
    rig.give(Bytes::from(damaged));
    assert_eq!(
        rig.conn.ack_floor(),
        Some(0),
        "bản sao byte y nguyên không thể chữa một payload không parse được"
    );
    assert_eq!(
        rig.conn.stats().integrity_holds,
        2,
        "mỗi lần gặp lại lỗ hỏng vẫn phải đếm"
    );
    let still = tokio::time::timeout(Duration::from_millis(50), reader.read()).await;
    assert!(still.is_err(), "không được giao 'two' vượt qua lỗ");
}

#[tokio::test(start_paused = true)]
async fn a_hole_that_never_clears_ends_the_loop_instead_of_parking_it() {
    // The claim `note_hole` makes: a payload that does not parse cannot be healed
    // by a retransmit, because the carrier's AEAD means the retransmit is the same
    // bytes. The loop must therefore stop and say so. Without the deadline it does
    // not: `flush` paces on `send_capacity`, so the send ring never overruns, and
    // the tunnel sits on a perfectly healthy carrier while the stream behind the
    // hole never moves. The daemon's health probe notices ~18 s later and calls it a
    // generic disconnect; the engine knows the real cause, so it should report it.
    let mut rig = Rig::with_link(MemLink::silent());
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    // Sequence 1 must not parse. Its wire header stays intact so the loop can read
    // the sequence, which is exactly the state that parks the apply point.
    let good = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"one")),
    );
    let mut damaged = good.to_vec();
    let mux_len = mirage_wire::HEADER_LEN + 6;
    damaged[mux_len] = 0xff;
    damaged[mux_len + 1] = 0xff;
    let beyond = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"two")),
    );
    rig.give(Bytes::from(damaged));
    rig.give(beyond);
    assert_eq!(rig.conn.holed_at, Some(1), "phải đứng đúng ở sequence hỏng");

    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let started = tokio::time::Instant::now();
    let reason = tokio::time::timeout(Duration::from_secs(60), rig.conn.run(tick))
        .await
        .expect("loop phải tự dừng thay vì treo");
    assert!(
        matches!(reason, StopReason::Stalled { at: 1 }),
        "lỗ không lấp được phải là Stalled ở sequence 1, nhận {reason:?}"
    );
    assert!(
        started.elapsed() >= HOLE_TIMEOUT,
        "không được bỏ cuộc trước khi hết hạn chờ: mới {}ms",
        started.elapsed().as_millis()
    );
}

#[tokio::test]
async fn an_ack_we_send_leaves_our_own_retransmit_ring_alone() {
    // The regression this pins: the loop called `session.ack()` with the point it
    // had *received*, which deleted the records it had *sent* and that the peer
    // had never acknowledged. The tunnel looked healthy while silently discarding
    // outbound data.
    let mut rig = Rig::new();
    rig.flush().await;
    assert_eq!(
        rig.conn.session().ring_len(),
        1,
        "Open vẫn chưa được ack nên phải còn trong ring"
    );

    let _handle = rig.accept_stream().await;
    rig.conn.on_tick();
    rig.flush().await;

    assert_eq!(rig.sent_count(), 2, "phải có đúng một record ack đi ra");
    assert_eq!(
        rig.conn.session().ring_len(),
        1,
        "ack của ta không được xoá Open trong ring, và cũng không chiếm slot ring của ta, ring={}",
        rig.conn.session().ring_len()
    );

    // And the ack must reach the peer as an unretained control record naming the
    // contiguous point, or it is worthless to them.
    let ack = rig.nth_sent(1);
    let (header, payload, _) =
        mirage_wire::frame::decode_one(&ack, None).expect("đọc header record ack");
    assert_eq!(header.kind, WireKind::Control);
    assert!(
        !header.flags.contains(mirage_wire::Flags::REQUEUEABLE),
        "ack ngoài luồng không mang cờ REQUEUEABLE"
    );
    assert_eq!(
        mirage_wire::Control::decode(payload).expect("giải mã control"),
        mirage_wire::Control::Ack { through: 0 }
    );
}

#[tokio::test]
async fn retransmit_walks_the_backlog_instead_of_replaying_its_front() {
    // The livelock, measured on loopback with a 1 MiB stream: both ends spent
    // thirty seconds re-sending the same 64 sequences. The acknowledgements that
    // would have moved each ring's floor were themselves records, stuck behind a
    // hole in the other direction, so the front of the backlog was records the
    // peer already had while the one it waited for sat deeper than one batch and
    // never went out again.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    // The backlog is built through the session rather than a stream writer: the
    // writer needs a running loop to grant credit, and this test is only about
    // which unacknowledged records a timeout picks.
    let goal = RETRANSMIT_BATCH * 2;
    for i in 0..goal {
        rig.conn
            .session
            .issue(WireKind::Data, &[i as u8; 64])
            .expect("phat record");
    }
    let unacked = rig.conn.session().ring_len();
    assert!(
        unacked > goal,
        "ring phải sâu hơn một lô truyền lại, đang có {unacked}"
    );

    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..unacked.div_ceil(RETRANSMIT_BATCH) + 2 {
        let before = rig.sent_count();
        // Force the timeout due rather than sleep 200 ms per pass.
        rig.conn.retransmit_at = Some(tokio::time::Instant::now());
        rig.conn.on_tick();
        rig.flush().await;
        for i in before..rig.sent_count() {
            let record = rig.nth_sent(i);
            if let Ok((header, _, _)) = mirage_wire::frame::decode_one(&record, None) {
                seen.insert(header.sequence);
            }
        }
    }
    assert!(
        seen.len() > goal,
        "sau {} lô mới chỉ truyền lại {}/{} record: phần sâu hơn front của ring \
         không bao giờ đi lại, tức lỗ thật thì không bao giờ được lấp",
        unacked.div_ceil(RETRANSMIT_BATCH) + 2,
        seen.len(),
        unacked
    );
}
#[tokio::test]
async fn a_hole_report_moves_a_record_without_waiting_for_the_timeout() {
    // The difference this whole message exists for. A named sequence goes out on the turn
    // it is named; the timeout path would first sit out `RETRANSMIT_TIMEOUT` and only then
    // start walking to that record from the front of the ring, one batch per pass.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    // Deep enough that "the front of the backlog" is nowhere near the hole, and a timer
    // pushed a minute out so nothing but the report can produce a retransmit.
    for i in 0..200u8 {
        rig.conn
            .session
            .issue(WireKind::Data, &[i])
            .expect("phat record");
    }
    let ring_before = rig.conn.session().ring_len();
    rig.conn.retransmit_at = Some(tokio::time::Instant::now() + Duration::from_secs(60));
    rig.flush().await;

    let hole = 150u64;
    let before = rig.sent_count();
    let report = Bytes::from(
        rig.peer
            .issue(
                WireKind::Control,
                &mirage_wire::Control::Sack {
                    through: hole - 1,
                    base: hole,
                    mask: 0b11,
                }
                .encode(),
            )
            .expect("peer báo lỗ")
            .bytes,
    );
    rig.give(report);
    rig.conn.on_tick();
    rig.flush().await;

    let mut resent = Vec::new();
    for i in before..rig.sent_count() {
        let record = rig.nth_sent(i);
        let (header, _, _) =
            mirage_wire::frame::decode_one(&record, None).expect("đọc record đã gửi");
        if header.kind == WireKind::Data {
            resent.push(header.sequence);
        }
    }
    assert_eq!(
        resent,
        vec![hole, hole + 1],
        "đúng hai record được gọi tên đi lại, không lan man sang record khác"
    );
    assert_eq!(rig.conn.stats().fast_retransmits, 2);
    assert_eq!(rig.conn.stats().retransmits, 0, "không phải đường timeout");
    assert!(
        rig.conn.session().ring_len() < ring_before,
        "floor trong báo lỗ cũng phải thả ring: {} -> {}",
        ring_before,
        rig.conn.session().ring_len()
    );
}

#[tokio::test]
async fn a_hole_report_for_a_record_we_no_longer_hold_is_ignored() {
    // A peer whose view of the floor is one record behind will name something already
    // acknowledged. The answer is silence about that record, not a panic and not a
    // re-issued sequence the peer has passed — which would deliver the bytes twice.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;
    rig.conn.retransmit_at = Some(tokio::time::Instant::now() + Duration::from_secs(60));

    let report = Bytes::from(
        rig.peer
            .issue(
                WireKind::Control,
                &mirage_wire::Control::Sack {
                    through: 5,
                    base: 6,
                    mask: 0xFFFF,
                }
                .encode(),
            )
            .expect("peer báo lỗ")
            .bytes,
    );
    let before = rig.sent_count();
    rig.give(report);
    rig.conn.on_tick();
    rig.flush().await;

    let mut resent = Vec::new();
    for i in before..rig.sent_count() {
        let record = rig.nth_sent(i);
        let (header, _, _) =
            mirage_wire::frame::decode_one(&record, None).expect("đọc record đã gửi");
        if header.kind == WireKind::Data {
            resent.push(header.sequence);
        }
    }
    assert!(
        resent.is_empty(),
        "chưa gửi record 6 thì không có gì để gửi lại: {resent:?}"
    );
    assert_eq!(rig.conn.stats().fast_retransmits, 0);
}

#[tokio::test]
async fn a_backlog_that_fills_a_batch_exactly_does_not_stop_the_timer() {
    // `retransmit_cursor` walks the unacked backlog and wraps to zero when a pass
    // returns fewer than `RETRANSMIT_BATCH` records. When the backlog is an exact
    // multiple of the batch, a full pass leaves the cursor *equal to the backlog
    // length*; the next pass reads past the end, gets an empty batch, and used to take
    // the "nothing outstanding" branch: clear `retransmit_at` and return.
    //
    // The timer then stays disarmed while every one of those records is still
    // unacknowledged. Only a *new* record re-arms it (`note_issued`), and a sender
    // blocked on credit issues nothing - so a stalled path with no acknowledgement
    // never retransmits again, which is the livelock the cursor was added to fix
    // arriving from the other side.
    let mut rig = Rig::new();
    rig.flush().await;

    // Pad the backlog to an exact multiple of the batch. The `Open` from `Rig::new`
    // is already in the ring, so the count is measured rather than assumed. `issue` is
    // called directly and no stream is accepted: this is about the pass arithmetic,
    // and accepting a stream would emit a grant in the middle of it.
    let start = rig.conn.session().ring_len();
    let pad = RETRANSMIT_BATCH - (start % RETRANSMIT_BATCH);
    for i in 0..pad {
        rig.conn
            .session
            .issue(WireKind::Data, &[i as u8; 64])
            .expect("phát record");
    }
    let unacked = rig.conn.session().ring_len();
    assert_eq!(
        unacked % RETRANSMIT_BATCH,
        0,
        "kịch bản này chỉ có nghĩa khi backlog là bội số đúng của lô, đang có {unacked}"
    );

    // First timeout: one full pass, which leaves the cursor at the end of the backlog.
    rig.conn.retransmit_at = Some(tokio::time::Instant::now());
    rig.conn.on_tick();
    rig.flush().await;
    assert_eq!(
        rig.conn.retransmit_cursor, unacked,
        "một lô đầy phải đẩy con trỏ tới đúng cuối backlog"
    );

    // Second timeout: the cursor is past the end, but the records are still unacked,
    // so the pass must wrap to the front instead of concluding nothing is pending.
    let before = rig.sent_count();
    rig.conn.retransmit_at = Some(tokio::time::Instant::now());
    rig.conn.on_tick();
    rig.flush().await;
    assert!(
        rig.sent_count() > before,
        "backlog còn {unacked} record chưa ack mà lần quá hạn này không gửi lại gì"
    );
    assert!(
        rig.conn.retransmit_at.is_some(),
        "timer bị tắt trong khi ring vẫn còn record chưa ack: sẽ không bao giờ truyền lại nữa"
    );
}

#[tokio::test]
async fn a_replay_that_covers_the_whole_backlog_does_not_queue_it_a_second_time() {
    // `adopt` replays the unacked backlog onto the new carrier and then hands the rest
    // to the retransmit timer, starting the cursor where the replay stopped. When the
    // replay covered *everything* there is no rest, so leaving the cursor at the count
    // points it one past the end: the first timer pass finds an empty batch, wraps to
    // the front, and sends every one of those records again for no reason. On a 3-second
    // dwell with a small backlog that is most of what the new carrier carries.
    let mut rig = Rig::new();
    rig.flush().await;

    // A backlog smaller than one replay batch, so the replay is the whole thing.
    for i in 0..8u8 {
        rig.conn
            .session
            .issue(WireKind::Data, &[i; 64])
            .expect("phát record");
    }
    let unacked = rig.conn.session().ring_len();
    assert!(
        unacked > 0 && unacked <= SWITCH_REPLAY_BATCH,
        "có {unacked}"
    );

    rig.conn.adopt(
        Box::new(MemLink::tcp()),
        Carrier::Tcp,
        {
            let (tx, _rx) = oneshot::channel();
            tx
        },
        0,
    );
    assert_eq!(
        rig.conn.retransmit_cursor, 0,
        "replay đã phủ hết backlog thì con trỏ phải ở đầu, không phải ở cuối"
    );

    // One pass must therefore resume at the front, not wrap and re-send everything.
    rig.conn.retransmit_at = Some(tokio::time::Instant::now());
    rig.conn.on_tick();
    assert_eq!(
        rig.conn.retransmit_cursor, 0,
        "lô đầu tiên phải trả về ít hơn một lô đầy và quấn về đầu, không phải gửi lại cả backlog"
    );
    assert!(
        rig.conn.retransmit_cursor < unacked,
        "con trỏ không bao giờ được vượt quá backlog đã replay xong"
    );
}
#[tokio::test]
async fn a_resume_advertises_the_delivered_point_not_the_received_one() {
    // A switch hands the peer `last_rx` and the peer is entitled to drop every
    // record at or below it. Advertising the session's contiguous point would let a
    // peer that already sent an unparsable record believe that record is home, when
    // the loop is still waiting for it — the same silent truncation the ack floor
    // exists to prevent, just arriving through the resume path.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    let good = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"one")),
    );
    let mut damaged = good.to_vec();
    let mux_len = mirage_wire::HEADER_LEN + 6;
    damaged[mux_len] = 0xff;
    damaged[mux_len + 1] = 0xff;
    rig.give(Bytes::from(damaged));

    let (last_rx, window) = rig.conn.attach_position();
    assert_eq!(
        last_rx,
        rig.conn.ack_floor().unwrap_or(0),
        "last_rx của attach phải trùng mốc ack"
    );
    assert_eq!(
        last_rx, 0,
        "record hỏng chưa giao thì không được khai là đã nhận"
    );
    assert!(window > 0, "cửa sổ phải luôn ít nhất là 1");
}

#[tokio::test]
async fn a_padding_record_in_the_middle_does_not_freeze_our_acks() {
    // Sequence 1 is keepalive padding: it owns a number and delivers nothing. If
    // the receive point refuses to pass it, every acknowledgement names sequence 0,
    // the peer's ring floor never moves, and 512 records later the session dies of
    // `Overrun` on a path that lost nothing at all.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    let pad = Bytes::from(
        rig.peer
            .issue_padded(WireKind::Padding, b"", mirage_wire::TrafficClass::Idle, 1)
            .expect("padding")
            .bytes,
    );
    let data = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"tail")),
    );
    rig.give(pad);
    rig.give(data);
    assert_eq!(rig.conn.apply_next, 3, "ca hai sequence đều đã xong");

    // Below the ack threshold, so it is the tick that owes the acknowledgement.
    rig.conn.on_tick();
    rig.flush().await;
    let last = rig.nth_sent(rig.sent_count() - 1);
    let (_, payload, _) = mirage_wire::frame::decode_one(&last, None).expect("doc record");
    assert_eq!(
        mirage_wire::Control::decode(payload).expect("giải mã control"),
        mirage_wire::Control::Ack { through: 2 },
        "ack phải đi tới record sau padding"
    );
}

#[tokio::test]
async fn a_record_far_past_the_apply_point_is_dropped_not_queued_forever() {
    // A peer that ignores credit can push sequence numbers arbitrarily far ahead.
    // Keeping them is a memory leak; dropping them is recoverable, because the
    // tunnel's own retransmit refills the hole.
    let mut rig = Rig::new();
    rig.flush().await;
    // Spend the peer's sequence 0 without delivering it: that is the hole the
    // rest pile up behind.
    let _withheld = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"gone")),
    );
    let mut ahead = Vec::new();
    for i in 0..(REORDER_LIMIT + 4) {
        ahead.push(peer_record(
            &mut rig.peer,
            std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"x")),
        ));
        if i % 64 == 63 {
            // The peer's own retransmit ring is 512 records; without clearing it
            // this test would be about `Overrun` instead of the loop's hold.
            rig.peer.ack(i as u64);
        }
    }
    for record in ahead {
        rig.give(record);
    }
    assert_eq!(rig.conn.held.len(), REORDER_LIMIT, "giữ đúng cửa sổ");
    assert!(
        rig.conn.stats.reordered_dropped >= 4,
        "phải đếm được record bỏ vì quá xa, đếm={}",
        rig.conn.stats.reordered_dropped
    );
    assert_eq!(
        rig.conn.session().delivered_through(),
        None,
        "không có gì liên tục thì không có điểm ack"
    );
}

#[tokio::test]
async fn a_record_from_another_session_cannot_evict_ours_from_the_hold() {
    // A carrier can hand over a record left from before a reconnect, or a stranger
    // can try its luck. Either way the record is not this stream's sequence space:
    // if it were allowed to occupy the reorder hold, sending sequence numbers high
    // enough would push our own out-of-order records past `REORDER_LIMIT` and that
    // *is* real data loss — the one thing this module exists to prevent.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    let our_peer = rig.peer.clone();
    // Sequence 1 is issued and withheld, so the record that follows (sequence 2)
    // arrives ahead of a hole and is the one that would be held.
    let _withheld = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"one")),
    );
    let ours = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"two")),
    );

    // A peer whose session id differs sends an authentic-looking record ahead.
    let mut impostor = Session::new(SessionConfig {
        session_id: rig.conn.session().session_id() ^ 0xFFFF,
        ..SessionConfig::default()
    })
    .expect("phiên lạ");
    let foreign = peer_record(
        &mut impostor,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"x")),
    );

    // The impostor claims sequence 0, which this session already applied: if the
    // loop let it through, it would be harmless. The interesting claim is that it
    // cannot resolve the hole at sequence 1 or take a slot in the hold.
    let before = rig.conn.ack_floor();
    rig.give(foreign);
    assert!(rig.conn.held.is_empty(), "record lạ không được vào cửa sổ");
    assert_eq!(
        rig.conn.ack_floor(),
        before,
        "record lạ không được nhích mốc ack"
    );

    rig.give(ours);
    assert_eq!(
        rig.conn.held.len(),
        1,
        "record thật của ta vẫn phải được giữ"
    );
    let _ = our_peer;
}

#[tokio::test]
async fn the_loop_stops_when_its_owner_lets_go() {
    // The bug this pins: `Connection` keeps its own clones of `LoopSenders` (the
    // connector channel and the handshake channel), so dropping the owner's copies
    // closes nothing the loop watches. A `Tunnel::shutdown` built on "drop the
    // senders and wait" therefore returned while the carrier socket stayed open,
    // and the loop went on serving a tunnel nobody owned. The dedicated stop channel
    // is held only by the owner, so this is the one signal that really means "nobody
    // is left".
    let rig = Rig::with_link(MemLink::silent());
    let Rig {
        conn,
        senders,
        peer: _,
        sent: _,
        id: _,
        pending: _,
    } = rig;
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let loop_task = tokio::spawn(conn.run(tick));

    // Let the loop reach its select before asking, so the test is about the signal
    // rather than about a task that had not started yet.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !loop_task.is_finished(),
        "loop phải còn chạy trước khi dừng"
    );

    drop(senders);
    let reason = tokio::time::timeout(Duration::from_secs(2), loop_task)
        .await
        .expect("chủ bỏ đi thì loop phải tự dừng, không được sống tiếp")
        .expect("loop không panic");
    assert!(
        matches!(reason, StopReason::Shutdown),
        "dừng vì hết chủ phải là Shutdown, nhận {reason:?}"
    );
}

#[tokio::test]
async fn the_loop_stops_when_the_carrier_stops_answering() {
    let rig = Rig::new();
    let Rig {
        conn,
        peer: _,
        sent: _,
        id: _,
        pending: _,
        senders: _,
    } = rig;
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let reason = tokio::time::timeout(Duration::from_secs(2), conn.run(tick))
        .await
        .expect("loop phải tự dừng");
    assert!(
        matches!(reason, StopReason::CarrierClosed),
        "carrier im lặng phải là CarrierClosed, nhận {reason:?}"
    );
}

#[tokio::test]
async fn a_record_too_large_for_the_carrier_is_reported_not_swallowed() {
    // Silently dropping an over-budget record is how a truncated download looks:
    // nothing fails, the bytes just stop. The carrier must say so.
    let mut link = MemLink::new(Vec::new());
    // Small enough that the loop cannot even shrink its budget to fit (the floor
    // exists so an unmeasured path does not strangle the tunnel), and the Open
    // frame plus its header is larger than this.
    link.max_record = 32;
    let mut rig = Rig::with_link(link);
    let err = rig.conn.flush().await.expect_err("phải báo lỗi");
    assert!(
        matches!(err, SendError::TooLarge { .. }),
        "vượt kích thước phải ra TooLarge, nhận {err}"
    );
}

#[test]
fn the_record_budget_and_the_chunk_only_ever_shrink() {
    // A retransmit replays the bytes it issued. If the budget could grow back, a
    // record built while the path looked wide becomes unsendable once it narrows
    // — and chunks larger than the budget make `pack` fail, which the core
    // reports by resetting the stream. That is the "frame too large" truncation.
    let mut rig = Rig::new();
    assert!(rig.conn.core().record_budget() <= RECORD_BUDGET);
    let first = rig.conn.core().record_budget();
    rig.conn.core_mut().set_record_budget(first / 2);
    let half = rig.conn.core().record_budget();
    assert_eq!(half, first / 2, "phải nhận ngân sách nhỏ hơn");
    rig.conn.core_mut().set_record_budget(RECORD_BUDGET);
    assert_eq!(
        rig.conn.core().record_budget(),
        half,
        "ngân sách không được phình lại"
    );

    let ctx = rig.conn.core().ctx().clone();
    ctx.set_max_chunk(300);
    ctx.set_max_chunk(4000);
    assert_eq!(
        ctx.max_chunk(),
        300,
        "chunk to hơn ngân sách là nguồn gốc reset 'frame too large'"
    );
}

#[test]
fn a_carrier_that_has_not_measured_yet_does_not_shrink_the_tunnel_to_zero() {
    // A QUIC connection whose handshake has not finished reports no datagram
    // budget at all. Reading that as "this path carries nothing" makes every
    // frame unpackable and looks like a broken protocol rather than a missing
    // measurement.
    let mut rig = Rig::new();
    let before = rig.conn.core().record_budget();
    rig.conn.core_mut().set_record_budget(0);
    assert_eq!(
        rig.conn.core().record_budget(),
        before,
        "chưa đo được gì thì giữ nguyên"
    );
    rig.conn.core_mut().set_record_budget(8);
    assert_eq!(
        rig.conn.core().record_budget(),
        before,
        "ngân sách dưới mức tối thiểu cũng phải bị bỏ qua"
    );
}

#[test]
fn a_wide_carrier_still_builds_records_the_narrower_one_could_carry() {
    // The retransmit ring holds *complete records*: bytes built for whichever
    // carrier was current at issue time. A session that starts on a carrier happy
    // to take 64 KiB and then moves onto QUIC would be left holding records the new
    // carrier refuses outright, and nothing in the session layer can shrink them
    // after the fact — re-chunking means re-encoding mux frames the session does
    // not own. The ceiling in the loop is what makes that state unreachable.
    let wide = MemLink {
        max_record: 64 * 1024,
        ..MemLink::new(Vec::new())
    };
    let rig = Rig::with_link(wide);
    let budget = rig.conn.core().record_budget();
    assert!(
        budget + mirage_wire::HEADER_LEN <= mirage_transport::MIN_PATH_RECORD,
        "record {budget}+{} byte vượt trần {}",
        mirage_wire::HEADER_LEN,
        mirage_transport::MIN_PATH_RECORD
    );
    // Not a trivially small figure either: the point is a *safe* ceiling, not the
    // minimum one, and a tunnel that packed 100-byte records would pass this test
    // while being unusable.
    assert!(
        budget >= mirage_transport::MIN_PATH_RECORD / 2,
        "ngân sách {budget} byte nhỏ bất thường"
    );
}

#[tokio::test]
async fn connect_target_refuses_port_zero_before_touching_the_network() {
    // Port 0 is not a destination, and answering without dialling also keeps a
    // hostile peer from making the daemon connect to anything it asks.
    let encoded = mirage_socks5::Target::Ip("127.0.0.1".parse().expect("ip")).encode(0);
    let (reply, reason) = connect_target(&encoded, RelayPolicy::permissive())
        .await
        .expect_err("cổng 0 phải bị từ chối");
    assert_eq!(
        reply,
        mirage_socks5::Reply::GeneralFailure.as_u8(),
        "reason: {reason}"
    );
    assert!(reason.contains('0'), "reason phải nói rõ vì sao: {reason}");
}

#[tokio::test]
async fn connect_target_answers_host_unreachable_for_a_port_nobody_listens_on() {
    // Bind, then drop: the address is real and nothing listens, which is the
    // common case and must not be reported as a generic failure.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let encoded = mirage_socks5::Target::Ip(addr.ip()).encode(addr.port());
    let (reply, _) = connect_target(&encoded, RelayPolicy::permissive())
        .await
        .expect_err("không ai nghe thì phải lỗi");
    assert_eq!(reply, mirage_socks5::Reply::HostUnreachable.as_u8());
}

#[tokio::test]
async fn a_node_without_a_policy_dials_nothing_a_peer_asks_for() {
    // The default is the locked one, so a node binary that never calls
    // `set_relay_policy` refuses loopback instead of relaying to itself. This is the
    // configuration mistake the whole module exists to make impossible.
    for target in ["127.0.0.1", "169.254.169.254", "10.0.0.5", "::1"] {
        let encoded = mirage_socks5::Target::Ip(target.parse().expect("ip")).encode(80);
        let (reply, reason) = connect_target(&encoded, RelayPolicy::public())
            .await
            .expect_err("{target} phải bị từ chối");
        assert_eq!(
            reply,
            mirage_socks5::Reply::NotAllowed.as_u8(),
            "{target}: {reason}"
        );
        assert!(
            reason.contains("relay"),
            "reason phải nói là do policy: {reason}"
        );
    }
}

#[tokio::test]
async fn udp_follows_the_same_policy_as_tcp() {
    // One choke point for both families is the point: a policy that covered TCP and
    // left the datagram path open would be a policy an attacker reads as a menu.
    let encoded = mirage_socks5::Target::Ip("169.254.169.254".parse().expect("ip")).encode(53);
    let (reply, reason) = connect_udp_target(&encoded, RelayPolicy::permissive())
        .await
        .expect_err("link-local không có cờ nào mở được");
    assert_eq!(reply, mirage_socks5::Reply::NotAllowed.as_u8(), "{reason}");
}

#[tokio::test(start_paused = true)]
async fn a_policy_refusal_is_answered_and_counted() {
    // The counter is the only way an operator can tell "the target is down" from
    // "the node would not dial it", because the client sees one OpenErr either way.
    let mut rig = Rig::new();
    rig.flush().await;
    let id = rig.id;
    rig.conn.on_connect(Some(ConnectResult::Err {
        id,
        reply: mirage_socks5::Reply::NotAllowed.as_u8(),
        reason: "node không relay tới đích loopback".into(),
    }));
    assert_eq!(rig.conn.stats().policy_refusals, 1);
    rig.flush().await;

    let record = rig.nth_sent(1);
    let payload = match rig.peer.receive(&record).expect("peer đọc được record") {
        Inbound::Data { payload, .. } => payload.to_vec(),
        other => panic!("mux frame phải đi trong record Data, nhận {other:?}"),
    };
    let frames = decode_all(&payload).expect("giải mã frame");
    assert_eq!(frames[0].kind, MuxKind::OpenErr);
    assert_eq!(
        frames[0].payload.first().copied(),
        Some(mirage_socks5::Reply::NotAllowed.as_u8()),
        "client phải nhận đúng mã 'not allowed'"
    );
}

#[tokio::test]
async fn a_proof_nobody_asked_for_is_ignored() {
    // A node that requires no key must not be disturbed by a client that sends one
    // anyway: the profile can be stale, and killing a working tunnel over a record
    // nobody requested turns a configuration mistake into an outage.
    let mut rig = Rig::new();
    let proof = [0u8; mirage_wire::PROOF_LEN];
    let session_id = rig.conn.session().session_id();
    let record = Bytes::from(
        rig.peer
            .issue(
                WireKind::Control,
                &Control::Hello { session_id, proof }.encode(),
            )
            .expect("peer phát record")
            .bytes,
    );
    rig.give(record);
    assert!(
        !rig.conn.rejected && rig.conn.authorized,
        "Hello thừa phải bị bỏ qua"
    );
}

/// A loop on the accepting side — the only side a node key is ever checked on —
/// with the peer session and attach key a keyed client would need.
///
/// `conn` is an `Option` because [`Connection::run`] consumes it, and a test that
/// wants the verdict *and* the state the loop stopped in has to move it out and put
/// it back.
struct NodeRig {
    conn: Option<Connection>,
    peer: Session,
    sent: Arc<Mutex<Vec<Bytes>>>,
    attach: [u8; 32],
    session_id: u64,
}

impl NodeRig {
    /// `keyed` installs the node's expectation; `None` is a node that asks for
    /// nothing, which is what every node was before this existed.
    fn new(keyed: Option<NodeKey>) -> Self {
        let stream = MuxConfig::default().stream;
        let (_ctx, chans, senders, core) =
            channels(Side::Server, MuxConfig::default()).expect("kênh");
        let link = MemLink::silent();
        let sent = link.sent.clone();
        let attach = link.attach_key().expect("attach key");
        let peer = Session::new(SessionConfig::default()).expect("phiên peer");
        let session_id = peer.session_id();
        let mut conn = Connection::new(
            Box::new(link),
            Session::new(SessionConfig::default()).expect("phiên"),
            core,
            chans,
            &senders,
            stream.initial_credit,
            stream.max_credit,
        );
        if let Some(key) = keyed {
            conn.require_node_key(key);
        }
        Self {
            conn: Some(conn),
            peer,
            sent,
            attach,
            session_id,
        }
    }

    /// The first record a keyed client sends, built the way its own loop builds it.
    fn hello(&mut self, key: &NodeKey) -> Bytes {
        let proof = key.hello_proof(self.session_id, AttachCarrier::Udp, &self.attach);
        self.control(Control::Hello {
            session_id: self.session_id,
            proof,
        })
    }

    fn control(&mut self, msg: Control) -> Bytes {
        Bytes::from(
            self.peer
                .issue(WireKind::Control, &msg.encode())
                .expect("peer phát record")
                .bytes,
        )
    }

    /// An `Open` the peer asks for, on a peer-allocated id.
    fn open(&mut self) -> Bytes {
        let target = mirage_socks5::Target::Ip("93.184.216.34".parse().expect("ip")).encode(443);
        let id = mirage_mux::StreamId::from_client(0).expect("id peer cấp");
        peer_record(&mut self.peer, &[Frame::new(id, MuxKind::Open, &target)])
    }

    fn give(&mut self, record: Bytes) {
        self.conn.as_mut().expect("loop còn").push_inbound(record);
    }

    /// Feed a record and make the loop read it *now*, without running it.
    ///
    /// [`give`](Self::give) is the honest delivery path — a peeked record waits in
    /// the prefetch until the loop's first turn — but a test that only wants the
    /// verdict on one record should not have to drive a whole loop to get it.
    fn judge(&mut self, record: Bytes) {
        let conn = self.conn.as_mut().expect("loop còn");
        conn.on_record(Ok(record));
    }

    /// The node's destination rules. Public by default, so a test that means to let
    /// an `Open` through a policy says so — the point is that the key gate is
    /// checked before the policy ever is.
    fn set_policy(&mut self, policy: RelayPolicy) {
        self.conn
            .as_mut()
            .expect("loop còn")
            .set_relay_policy(policy);
    }

    /// Run the loop to its verdict and let it go.
    ///
    /// The connection is dropped here, which is safe to test against: `sent` is a
    /// second handle to the link's log, so what the loop did *not* write is still
    /// readable after it ends — and that is the interesting property on this path.
    async fn stop(&mut self) -> StopReason {
        let conn = self.conn.take().expect("loop chưa chạy lần nào");
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::time::timeout(Duration::from_secs(5), conn.run(tick))
            .await
            .expect("loop phải tự dừng, không treo")
    }

    fn nothing_sent(&self) -> bool {
        self.sent.lock().unwrap().is_empty()
    }

    fn authorized(&self) -> bool {
        self.conn.as_ref().expect("loop còn").authorized
    }

    fn rejected(&self) -> bool {
        self.conn.as_ref().expect("loop còn").rejected
    }
}

#[tokio::test]
async fn a_wrong_proof_closes_the_carrier_without_answering() {
    // The silence is the contract. An `OpenErr`, an `Ack` or any other byte on this
    // path tells a scanner that the port is a keyed node, which is worth more to an
    // attacker than the relay itself.
    let mut rig = NodeRig::new(Some(NodeKey::from_bytes([0x11; 32])));
    let forged = NodeKey::from_bytes([0x22; 32]);
    let record = rig.hello(&forged);
    rig.give(record);
    let reason = rig.stop().await;
    assert!(
        matches!(reason, StopReason::Unauthorized),
        "proof sai: {reason:?}"
    );
    assert!(
        rig.nothing_sent(),
        "bị từ chối mà vẫn trả lời thì node thành oracle"
    );
}

#[tokio::test]
async fn a_proof_for_another_session_does_not_count() {
    // The header already authenticated the record under this session's keys, so a
    // body naming a different id cannot be forgery — it is a client that copied the
    // wrong value. Accepting it anyway would make one proof usable across sessions,
    // which is exactly what binding it to the id was for.
    let key = NodeKey::random().expect("rng");
    let mut rig = NodeRig::new(Some(key.clone()));
    let foreign = rig.session_id ^ 0x5A5A;
    let proof = key.hello_proof(foreign, AttachCarrier::Udp, &rig.attach);
    let record = rig.control(Control::Hello {
        session_id: foreign,
        proof,
    });
    rig.give(record);
    let reason = rig.stop().await;
    assert!(
        matches!(reason, StopReason::Unauthorized),
        "id lạ: {reason:?}"
    );
    assert!(rig.nothing_sent(), "vẫn phải im lặng");
}

#[tokio::test]
async fn a_stream_asked_for_before_the_proof_closes_the_carrier() {
    // The other half of the rule: not knowing about the key is the same as not
    // having it, because the request arrived before anything proved who sent it.
    // Dialling first and refusing after would put the node's socket on the target
    // before the node knew who asked.
    let mut rig = NodeRig::new(Some(NodeKey::random().expect("rng")));
    rig.set_policy(RelayPolicy::permissive());
    let record = rig.open();
    rig.give(record);
    let reason = rig.stop().await;
    assert!(
        matches!(reason, StopReason::Unauthorized),
        "mở stream trước proof: {reason:?}"
    );
    assert!(rig.nothing_sent(), "không OpenErr, không gì cả");
}

#[tokio::test]
async fn a_valid_proof_authorises_the_session() {
    let key = NodeKey::random().expect("rng");
    let mut rig = NodeRig::new(Some(key.clone()));
    let record = rig.hello(&key);
    rig.judge(record);
    assert!(rig.authorized(), "proof đúng phải mở được phiên");

    // And the stream that follows is not refused: the point of the proof is that it
    // is paid once per session, not once per request.
    rig.set_policy(RelayPolicy::permissive());
    let record = rig.open();
    rig.judge(record);
    assert!(!rig.rejected(), "sai một record thì cả phiên chết");
    assert!(rig.authorized());
}

#[tokio::test]
async fn a_replayed_proof_still_authorises_after_the_carrier_changes() {
    // The case a proof has to survive: the client's Hello is lost, the carrier dies
    // before the answer arrives, and the switch replays that same proof onto a new
    // socket. The proof names the carrier the session *started* on, so checking it
    // against the link it happens to land on would reject a client this node had
    // already admitted, and one lost datagram would cost the tunnel.
    let key = NodeKey::random().expect("rng");
    let mut rig = NodeRig::new(Some(key.clone()));
    let original = rig.attach;

    let replacement = OtherExporter(MemLink::tcp());
    let swapped = replacement.attach_key().expect("attach key carrier mới");
    assert_ne!(original, swapped, "hai carrier phải khác key");
    let (reply, _rx) = tokio::sync::oneshot::channel();
    rig.conn
        .as_mut()
        .expect("loop còn")
        .adopt(Box::new(replacement), Carrier::Tcp, reply, 0);

    let proof = key.hello_proof(rig.session_id, AttachCarrier::Udp, &original);
    let record = rig.control(Control::Hello {
        session_id: rig.session_id,
        proof,
    });
    rig.judge(record);
    assert!(
        rig.authorized(),
        "proof buộc vào carrier đầu phải còn giá trị sau khi switch"
    );

    // And the mirror of that rule: a proof made for the *new* carrier's key is not the
    // session's proof, however legitimately that carrier is now in use.
    let key2 = NodeKey::random().expect("rng");
    let mut rig2 = NodeRig::new(Some(key2.clone()));
    let replacement = OtherExporter(MemLink::tcp());
    let swapped = replacement.attach_key().expect("attach key");
    let (reply, _rx) = tokio::sync::oneshot::channel();
    rig2.conn
        .as_mut()
        .expect("loop còn")
        .adopt(Box::new(replacement), Carrier::Tcp, reply, 0);
    let proof = key2.hello_proof(rig2.session_id, AttachCarrier::Tcp, &swapped);
    let record = rig2.control(Control::Hello {
        session_id: rig2.session_id,
        proof,
    });
    rig2.judge(record);
    assert!(
        rig2.rejected(),
        "proof của carrier khác không được tính cho phiên"
    );
}

#[tokio::test]
async fn a_node_that_asks_for_nothing_admits_an_unkeyed_client() {
    // Backward compatibility, stated as a test: an old client with no `key=` keeps
    // working against a node that never set a key, because there is nothing there to
    // fail. The node opts in; the protocol does not change.
    let mut rig = NodeRig::new(None);
    rig.set_policy(RelayPolicy::permissive());
    let record = rig.open();
    rig.judge(record);
    assert!(!rig.rejected(), "node mở thì không được từ chối");
    assert!(rig.authorized(), "không đòi hỏi thì mặc nhiên đã xong");
}

#[test]
fn announcing_without_an_exporter_says_so_instead_of_sending_an_unverifiable_proof() {
    // A carrier with no exporter has nothing for the proof to bind to. Returning
    // false is the whole behaviour: the caller decides whether to connect anyway,
    // and a node that requires a key never sees a Hello and closes the carrier.
    struct NoExporter(MemLink);

    #[async_trait::async_trait]
    impl Link for NoExporter {
        fn carrier(&self) -> Carrier {
            self.0.carrier()
        }

        async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
            self.0.send(record).await
        }

        async fn recv(&mut self) -> Result<Bytes, LinkError> {
            self.0.recv().await
        }

        fn max_record(&self) -> usize {
            self.0.max_record()
        }

        fn export_keying_material(&self, _label: &[u8], _out: &mut [u8]) -> Result<(), LinkError> {
            Err(LinkError::Closed {
                reason: "không có exporter".into(),
            })
        }
    }

    let stream = MuxConfig::default().stream;
    let (_ctx, chans, senders, core) = channels(Side::Client, MuxConfig::default()).expect("kênh");
    let mut conn = Connection::new(
        Box::new(NoExporter(MemLink::new(Vec::new()))),
        Session::new(SessionConfig::default()).expect("phiên"),
        core,
        chans,
        &senders,
        stream.initial_credit,
        stream.max_credit,
    );
    let key = NodeKey::random().expect("rng");
    assert!(
        !conn.announce_node_key(&key),
        "carrier không exporter thì không chứng minh được"
    );
    assert!(conn.prebuilt.is_empty(), "không được gửi record proof rỗng");
}

#[tokio::test(start_paused = true)]
async fn a_proof_is_the_first_record_out() {
    // The ordering is the security property: a node must never see an `Open` it has
    // not yet decided to accept. `prebuilt` is what the flush writes before any mux
    // frame, so the proof has to land there rather than in the core's outbox.
    let mut rig = Rig::new();
    let key = NodeKey::random().expect("rng");
    assert!(rig.conn.announce_node_key(&key), "MemLink có exporter");
    assert_eq!(rig.conn.prebuilt.len(), 1, "proof là record đầu");
    rig.flush().await;
    let record = rig.nth_sent(0);
    let (header, _, _) = mirage_wire::frame::decode_one(&record, None).expect("header");
    assert_eq!(header.kind, WireKind::Control, "proof đi làm control");
    assert!(
        rig.conn.prebuilt.is_empty(),
        "flush xong thì hàng phải được gửi đi"
    );
    // The rig already has a stream queued, so this is the ordering the mechanism
    // exists for, stated as bytes on the wire: proof first, the `Open` behind it.
    assert_eq!(
        rig.sent_count(),
        2,
        "một record proof và một record mang Open"
    );
    let second = rig.nth_sent(1);
    let (header, _, _) = mirage_wire::frame::decode_one(&second, None).expect("header");
    assert_eq!(header.kind, WireKind::Data, "Open đi trong record Data");
    let payload = match rig.peer.receive(&second).expect("peer đọc được record") {
        Inbound::Data { payload, .. } => payload.to_vec(),
        other => panic!("mong record Data, nhận {other:?}"),
    };
    let frames = decode_all(&payload).expect("giải mã frame");
    assert_eq!(frames[0].kind, MuxKind::Open, "đúng là cái Open");
}

#[tokio::test]
async fn a_refused_target_answers_the_stream_that_asked() {
    // The reply code has to travel on the opening stream's id. Answering a
    // different stream would leave this one waiting for a verdict that never
    // comes, and the SOCKS5 client holds a socket until it does.
    let mut rig = Rig::new();
    rig.flush().await;
    let id = rig.id;
    rig.conn.on_connect(Some(ConnectResult::Err {
        id,
        reply: mirage_socks5::Reply::HostUnreachable.as_u8(),
        reason: "không tới được".into(),
    }));
    rig.flush().await;
    assert_eq!(rig.sent_count(), 2, "OpenErr phải đi ra");

    let record = rig.nth_sent(1);
    // The peer shares the session keys, so it can read what the loop sent.
    let payload = match rig.peer.receive(&record).expect("peer đọc được record") {
        Inbound::Data { payload, .. } => payload.to_vec(),
        other => panic!("mux frame phải đi trong record Data, nhận {other:?}"),
    };
    let frames = decode_all(&payload).expect("giải mã frame");
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].stream, id, "sai luồng được trả lời");
    assert_eq!(frames[0].kind, MuxKind::OpenErr);
    assert_eq!(
        frames[0].payload.first().copied(),
        Some(mirage_socks5::Reply::HostUnreachable.as_u8())
    );
}

#[tokio::test]
async fn consumption_on_a_stream_turns_into_a_window_frame() {
    // Grant-on-consume: the peer's window grows only as the local socket drains.
    // A `Window` that is never sent is a stall the peer cannot recover from.
    let mut rig = Rig::new();
    rig.flush().await;
    // Bound, not dropped: the handle keeps the stream registered in the core, and
    // dropping it would reset the stream and turn this into a different test.
    let _handle = rig.accept_stream().await;

    let body = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"payload")),
    );
    rig.give(body);
    let before = rig.sent_count();
    rig.conn.on_consumed(Some((rig.id, 7)));
    rig.conn.on_tick();
    rig.flush().await;
    assert!(
        rig.sent_count() > before,
        "tiêu thụ phải sinh ra record Window"
    );

    let record = rig.nth_sent(rig.sent_count() - 1);
    let payload = match rig.peer.receive(&record).expect("peer đọc được window") {
        Inbound::Data { payload, .. } => payload.to_vec(),
        other => panic!("Window là mux frame, phải đi trong record Data, nhận {other:?}"),
    };
    let frames = decode_all(&payload).expect("giải mã window");
    assert!(
        frames
            .iter()
            .any(|f| f.kind == MuxKind::Window && f.stream == rig.id),
        "phải có Window cho đúng luồng"
    );
}

/// The carrier a handshake task would talk to: it checks the attach request it is
/// given and answers with a real response, the way the server's registry does.
///
/// Building the reply from the *received* request rather than a canned byte
/// string is the point: it proves the loop's request is well formed (right
/// session, right kind, verifiable tag) instead of merely self-consistent.
struct AnswerLink {
    mac: Arc<AttachMac>,
    session_id: u64,
    /// The attach request has been seen and the answer is ready to be read.
    reply: Option<Vec<u8>>,
    /// Only the *first* record on this carrier is an attach request; everything
    /// after the switch is ordinary tunnel traffic.
    asked: bool,
    sent: Arc<Mutex<Vec<Bytes>>>,
}

#[async_trait::async_trait]
impl Link for AnswerLink {
    fn carrier(&self) -> Carrier {
        Carrier::Tcp
    }

    async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
        if !self.asked {
            self.asked = true;
            let req = open_attach(
                &self.mac,
                &record,
                self.session_id,
                AttachKind::Request,
                None,
            )
            .expect("loop phải gửi attach request mà peer mở được");
            self.reply = Some(seal_attach(
                &self.mac,
                &Attach::response_to(&req, 4096, 2048),
                self.session_id,
                req.epoch,
                u64::from(req.attach_seq),
            ));
        }
        self.sent.lock().unwrap().push(record);
        Ok(())
    }

    async fn recv(&mut self) -> Result<Bytes, LinkError> {
        self.reply
            .take()
            .map(Bytes::from)
            .ok_or_else(|| LinkError::Closed {
                reason: "không còn câu trả lời".into(),
            })
    }

    fn max_record(&self) -> usize {
        RECORD_BUDGET + mirage_wire::HEADER_LEN
    }

    fn export_keying_material(&self, _label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
        out.fill(b'a');
        Ok(())
    }
}

fn attach_mac() -> AttachMac {
    AttachMac::new(&[0x5A; 32])
}

#[tokio::test]
async fn a_swap_without_an_attach_key_is_refused_not_ignored() {
    // Silent failure here looks like "the network is bad" to the policy, and the
    // policy's answer to that is to reconnect - which drops every stream. The
    // loop has to say "this session cannot resume" instead.
    let mut rig = Rig::new();
    rig.flush().await;
    let (reply_tx, reply_rx) = oneshot::channel();
    rig.conn.on_swap(Some(SwapRequest {
        link: Box::new(MemLink::tcp()),
        verified: None,
        reply: reply_tx,
    }));
    assert_eq!(
        reply_rx.await.expect("loop phải trả lời"),
        Err(SwapError::NotConfigured)
    );
    assert_eq!(
        rig.conn.carrier(),
        Carrier::Udp,
        "bị từ chối thì carrier vẫn là cái cũ"
    );
}

#[tokio::test]
async fn a_verified_swap_answers_on_the_new_carrier_before_moving_onto_it() {
    let mut rig = Rig::new();
    rig.conn.enable_resume(Arc::new(attach_mac()));
    rig.flush().await;
    let open = rig.nth_sent(0);
    assert_eq!(rig.sent_count(), 1, "chỉ record Open đi ra");

    let next = MemLink::tcp();
    let sent = next.sent.clone();
    let req = Attach::request(
        AttachCarrier::Tcp,
        1,
        rig.conn.session().epoch(),
        0,
        mirage_wire::attach::MAX_RECV_WINDOW,
    );
    let nonce = req.nonce;
    let (reply_tx, reply_rx) = oneshot::channel();
    rig.conn.on_swap(Some(SwapRequest {
        link: Box::new(next),
        verified: Some(req),
        reply: reply_tx,
    }));
    assert_eq!(
        rig.conn.carrier(),
        Carrier::Udp,
        "chưa trả lời thì chưa được đổi carrier"
    );

    rig.conn.flush_answer().await;
    assert_eq!(rig.conn.carrier(), Carrier::Tcp);
    assert_eq!(
        reply_rx.await.expect("loop phải trả lời"),
        Ok(Carrier::Tcp),
        "caller chỉ nhận Ok khi carrier đã thật sự đổi"
    );

    // The first thing on the new carrier is the attach answer, and it must be
    // verifiable by the peer's copy of the key. Feeding it to the peer's
    // `Session` would be wrong: an attach record carries the *attach* counter in
    // its sequence field, and letting the session count it would make the peer
    // acknowledge bytes the sender never issued.
    let answer = sent
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("có câu trả lời");
    let attach = open_attach(
        &attach_mac(),
        &answer,
        rig.conn.session().session_id(),
        AttachKind::Response,
        Some(nonce),
    )
    .expect("peer phải mở được câu trả lời");
    assert_eq!(attach.kind, AttachKind::Response);

    // Then the ring: the Open record was never acknowledged, so it must come out
    // again on the new carrier, byte for byte.
    rig.flush().await;
    let replayed = sent.lock().unwrap()[1].clone();
    assert_eq!(
        replayed, open,
        "record dự phòng phải là đúng từng byte, không phải bản phát hành lại"
    );

    // And the peer must deliver it once and reject the duplicate. This is the
    // "no byte twice" half of the claim, at the loop's level rather than the
    // session's.
    let first = match rig.peer.receive(&open).expect("peer đọc record đầu") {
        Inbound::Data { payload, .. } => payload.to_vec(),
        other => panic!("phải là Data, nhận {other:?}"),
    };
    match rig.peer.receive(&replayed) {
        Ok(Inbound::Ignored { .. }) => {}
        Ok(other) => panic!("bản dự phòng bị nhận thành {other:?}"),
        Err(e) => panic!("bản dự phòng phải bị lọc trùng, lỗi {e}"),
    }
    assert_eq!(
        decode_all(&first).expect("giải mã").first().map(|f| f.kind),
        Some(MuxKind::Open),
        "và nội dung vẫn là đúng record Open ban đầu"
    );
    assert_eq!(rig.conn.stats().carrier_switches, 1);
    assert_eq!(rig.conn.stats().switch_replays, 1);
}

#[tokio::test]
async fn a_second_swap_while_one_is_queued_is_refused() {
    // Two handshakes in flight make the attach sequence non-monotonic, which the
    // peer must be able to read as an attack rather than as bad luck.
    let mut rig = Rig::new();
    rig.conn.enable_resume(Arc::new(attach_mac()));
    rig.flush().await;

    let epoch = rig.conn.session().epoch();
    let (tx1, _rx1) = oneshot::channel();
    rig.conn.on_swap(Some(SwapRequest {
        link: Box::new(MemLink::tcp()),
        verified: Some(Attach::request(
            AttachCarrier::Tcp,
            1,
            epoch,
            0,
            mirage_wire::attach::MAX_RECV_WINDOW,
        )),
        reply: tx1,
    }));
    let (tx2, rx2) = oneshot::channel();
    rig.conn.on_swap(Some(SwapRequest {
        link: Box::new(MemLink::tcp()),
        verified: Some(Attach::request(
            AttachCarrier::Tcp,
            2,
            epoch,
            0,
            mirage_wire::attach::MAX_RECV_WINDOW,
        )),
        reply: tx2,
    }));
    assert_eq!(
        rx2.await.expect("loop phải trả lời"),
        Err(SwapError::InProgress)
    );
    assert_eq!(
        rig.conn.carrier(),
        Carrier::Udp,
        "lời từ chối không được đụng vào carrier đang chạy"
    );
}

#[tokio::test]
async fn an_initiator_handshake_that_verifies_moves_the_tunnel() {
    let mac = Arc::new(attach_mac());
    let mut rig = Rig::new();
    rig.conn.enable_resume(Arc::clone(&mac));
    rig.flush().await;
    let open = rig.nth_sent(0);

    let session_id = rig.conn.session().session_id();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let link = AnswerLink {
        mac: Arc::clone(&mac),
        session_id,
        reply: None,
        asked: false,
        sent: Arc::clone(&sent),
    };
    let (reply_tx, reply_rx) = oneshot::channel();
    rig.conn.on_swap(Some(SwapRequest {
        link: Box::new(link),
        verified: None,
        reply: reply_tx,
    }));
    // The task owns the carrier, so the loop keeps the old one until the answer
    // arrives - that is what lets the tunnel run normally through the wait.
    assert_eq!(rig.conn.carrier(), Carrier::Udp);
    assert_eq!(
        rig.conn.attach_seq(),
        FIRST_ATTACH_SEQ + 1,
        "attach_seq phải tiến dù handshake còn đang chạy"
    );

    let outcome = tokio::time::timeout(Duration::from_secs(5), rig.conn.channels.handshakes.recv())
        .await
        .expect("handshake phải báo về")
        .expect("kênh còn mở");
    rig.conn.on_handshake(Some(outcome));
    assert_eq!(rig.conn.carrier(), Carrier::Tcp);
    assert_eq!(
        reply_rx.await.expect("loop trả lời caller"),
        Ok(Carrier::Tcp)
    );
    assert!(rig.conn.can_resume(), "swap xong vẫn phải resume tiếp được");

    // The backlog follows onto the new carrier.
    rig.flush().await;
    let after = sent.lock().unwrap().clone();
    assert_eq!(after.len(), 2, "một attach request rồi một record dự phòng");
    assert_eq!(
        after[1], open,
        "carrier mới phải nhận đúng record chưa được xác nhận"
    );
}

#[tokio::test]
async fn an_attach_from_another_epoch_is_refused_by_the_loop() {
    // The epoch is a key-derivation input. Accepting a request that names another
    // one would let a session from before a rekey (M3) keep being attached with
    // keys that are meant to be dead.
    let mac = Arc::new(attach_mac());
    let mut rig = Rig::new();
    rig.conn.enable_resume(Arc::clone(&mac));
    let epoch = rig.conn.session().epoch();
    let (reply_tx, reply_rx) = oneshot::channel();
    rig.conn.on_swap(Some(SwapRequest {
        link: Box::new(MemLink::tcp()),
        verified: Some(Attach::request(
            AttachCarrier::Tcp,
            FIRST_ATTACH_SEQ,
            epoch.wrapping_add(1),
            0,
            mirage_wire::attach::MAX_RECV_WINDOW,
        )),
        reply: reply_tx,
    }));
    let verdict = reply_rx.await.expect("loop phải trả lời");
    assert!(
        matches!(verdict, Err(SwapError::Refused(_))),
        "epoch lệch phải bị từ chối, nhận {verdict:?}"
    );
    assert_eq!(
        rig.conn.carrier(),
        Carrier::Udp,
        "từ chối thì không đụng vào carrier đang chạy"
    );
    assert!(!rig.conn.closed, "một attach sai không được giết cả phiên");
}

#[tokio::test]
async fn a_carrier_that_dies_mid_handshake_waits_for_the_switch() {
    // The peer adopts the new carrier and drops the old one, so this side normally
    // sees its own carrier die *before* the handshake result arrives. Treating that
    // as fatal would make failover a race against the scheduler: the tunnel would
    // survive on an idle machine and die on a loaded one, which is the kind of bug
    // that only ever shows up for somebody else.
    let mac = Arc::new(attach_mac());
    let mut rig = Rig::new();
    rig.conn.enable_resume(Arc::clone(&mac));
    let session_id = rig.conn.session().session_id();
    // Park the apply point on a hole *before* the swap, so the test can check what
    // the swap does to the deadline. A real hole and a swap overlap whenever a
    // carrier dies mid-transfer, which is the case failover exists for.
    rig.conn.holed_at = Some(1);
    rig.conn.hole_since = Some(tokio::time::Instant::now() - HOLE_TIMEOUT);
    assert!(
        rig.conn.hole_expired(),
        "dựng cảnh: lỗ đã quá hạn trước khi swap"
    );
    let sent = Arc::new(Mutex::new(Vec::new()));
    let link = AnswerLink {
        mac: Arc::clone(&mac),
        session_id,
        reply: None,
        asked: false,
        sent: Arc::clone(&sent),
    };
    let (reply_tx, reply_rx) = oneshot::channel();
    rig.conn.on_swap(Some(SwapRequest {
        link: Box::new(link),
        verified: None,
        reply: reply_tx,
    }));

    rig.conn.on_record(Err(LinkError::Closed {
        reason: "peer đã chuyển carrier".into(),
    }));
    assert!(
        !rig.conn.closed,
        "carrier chết khi đang resume thì phải chờ kết quả, không dừng"
    );
    assert!(
        rig.conn.carrier_dead,
        "loop phải biết là mình không còn đường để gửi"
    );
    assert!(
        rig.conn.health.needs_carrier(),
        "đang chờ carrier dự phòng thì phải báo ra ngoài"
    );

    let outcome = tokio::time::timeout(Duration::from_secs(5), rig.conn.channels.handshakes.recv())
        .await
        .expect("handshake phải báo về")
        .expect("kênh còn mở");
    rig.conn.on_handshake(Some(outcome));
    assert_eq!(rig.conn.carrier(), Carrier::Tcp);
    assert!(!rig.conn.carrier_dead, "carrier mới thì không còn chết");
    assert!(
        !rig.conn.health.needs_carrier(),
        "có đường rồi thì không được để supervisor dial thêm cái nữa"
    );
    assert!(
        rig.conn.death.is_none() && rig.conn.swap_due.is_none(),
        "swap xong là khoản nợ carrier phải được tất toán, nếu không cái chết kế tiếp sẽ báo lý do cũ"
    );
    assert!(!rig.conn.closed, "switch thành công thì phiên còn sống");
    assert_eq!(
        reply_rx.await.expect("loop trả lời caller"),
        Ok(Carrier::Tcp)
    );
    // The hole survives (the apply point never moved), but the time spent proving
    // the new carrier must not count against it: no retransmit could arrive while
    // there was no path, so the clock restarts. Without this, a failover landing on
    // a tunnel that was already behind a gap would be declared stalled immediately.
    assert_eq!(rig.conn.holed_at, Some(1), "lỗ vẫn còn sau khi đổi carrier");
    assert!(
        !rig.conn.hole_expired(),
        "thời gian chứng minh carrier mới không được tính vào hạn của lỗ"
    );
}

#[tokio::test]
async fn a_dead_carrier_with_an_attach_key_parks_and_asks_for_a_standby() {
    // The signal a supervisor needs. Before this, "the carrier is gone and I am waiting" existed
    // only inside the loop, and the loop's only way to say it was to *stop* — which is the wrong
    // answer, because a swap handed to a finished loop does nothing while the same swap during the
    // wait keeps every stream in flight alive.
    let mac = Arc::new(attach_mac());
    let mut rig = Rig::new();
    rig.conn.enable_resume(Arc::clone(&mac));
    let health = rig.conn.health();
    assert!(
        !health.needs_carrier(),
        "vừa mở carrier thì chưa thiếu đường nào"
    );

    rig.conn.on_record(Err(LinkError::Closed {
        reason: "peer đóng".into(),
    }));
    assert!(
        !rig.conn.closed,
        "phiên có attach key thì còn đường sống, không được chấm dứt tại đây"
    );
    assert!(rig.conn.carrier_dead, "loop phải ngừng đụng carrier cũ");
    assert!(
        health.needs_carrier(),
        "owner phải được báo là cần carrier dự phòng"
    );
    assert!(
        rig.conn.swap_due.is_some(),
        "khoản chờ phải có hạn, không được chờ tới bao giờ"
    );
    assert!(
        matches!(rig.conn.death, Some(StopReason::CarrierClosed)),
        "phải nhớ lý do chết thật để báo lại nếu không ai dial"
    );
}

#[tokio::test(start_paused = true)]
async fn a_parked_carrier_gives_up_on_a_deadline_rather_than_forever() {
    // The bound, and it is the part that makes parking legal at all. A tunnel that waits on a
    // supervisor that crashed, or that is dialling into a dead DNS, is worse than one that failed
    // immediately: `is_up` keeps reporting true over a path that carries nothing, and the daemon's
    // reconnect never starts. So the wait is bounded, and when it expires the loop reports the
    // reason it first died rather than the vaguer one the deadline would invent.
    let mac = Arc::new(attach_mac());
    let rig = Rig::with_link(MemLink::silent());
    let Rig {
        conn,
        peer: _,
        sent: _,
        id: _,
        pending: _,
        senders,
    } = rig;
    let mut conn = conn;
    conn.enable_resume(Arc::clone(&mac));
    let health = conn.health();
    conn.on_record(Err(LinkError::Closed {
        reason: "peer đóng".into(),
    }));
    assert!(
        health.needs_carrier(),
        "dựng cảnh: loop đang park chờ carrier"
    );

    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let task = tokio::spawn(conn.run(tick));

    // One ms short: a loop that ended early would be the old behaviour dressed up as the new one.
    tokio::time::advance(crate::runtime::SWAP_GRACE - Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert!(
        !task.is_finished(),
        "chưa tới hạn mà đã dừng là cắt mất cửa failover"
    );

    tokio::time::advance(Duration::from_millis(2)).await;
    let reason = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("loop phải tự dừng khi hết hạn chờ, không đợi ai đánh thức")
        .expect("task không panic");
    assert!(
        matches!(reason, StopReason::CarrierClosed),
        "nhận {reason:?}"
    );
    assert!(
        !health.needs_carrier(),
        "dừng rồi thì không được để tín hiệu treo, supervisor sẽ dial vô ích"
    );
    drop(senders);
}

#[tokio::test]
async fn a_carrier_that_dies_with_nothing_in_flight_ends_the_session() {
    // The other half of the rule: waiting for a rescue is only right when a rescue
    // was actually asked for. Without this the loop would sit on a dead socket
    // forever and the supervisor would never learn the tunnel ended.
    let mut rig = Rig::new();
    rig.conn.on_record(Err(LinkError::Closed {
        reason: "hết record".into(),
    }));
    assert!(
        rig.conn.closed,
        "không có gì đang chạy thì carrier chết là hết"
    );
    assert!(!rig.conn.carrier_dead);
}
/// A burst of records must buy an ack without waiting for the tick.
///
/// The peers send ring holds `ring_capacity` records and it cannot issue another until one
/// of ours is acknowledged, so an ack that waits for the 50 ms tick makes the *timer* the
/// tunnels bandwidth ceiling: 512 records x 1224 bytes per 50 ms is ~12 MB/s however fast
/// the path is. Measured 7.7 MB/s before the threshold existed, 19 MB/s after.
#[tokio::test]
async fn a_burst_of_records_buys_an_ack_before_the_tick() {
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    for _ in 0..ACK_RECORDS {
        let body = peer_record(
            &mut rig.peer,
            std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"x")),
        );
        rig.give(body);
    }
    let before = rig.sent_count();

    // No `on_tick()` anywhere in this test: the threshold alone has to act.
    rig.flush().await;
    assert!(
        rig.sent_count() > before,
        "{ACK_RECORDS} record vào không sinh ra ack nào: loop vẫn chờ tick"
    );

    let mut acked = None;
    for n in before..rig.sent_count() {
        let record = rig.nth_sent(n);
        if let Ok(Inbound::Control { payload, .. }) = rig.peer.receive(&record) {
            if let Ok(Control::Ack { through }) = Control::decode(payload) {
                acked = Some(through);
            }
        }
    }
    let through = acked.expect("record Control phải mang Ack");
    // Exactly the last record applied when the threshold fired, and no more: an ack
    // built before `admit` moved the apply point would name one sequence too few,
    // and then clear the counter without that record ever being acknowledged.
    assert_eq!(
        through,
        ACK_RECORDS - 1,
        "ack theo lô phải đi cùng record vừa áp, không lùi một sequence"
    );
    assert!(
        rig.conn.ack_pending < ACK_RECORDS,
        "bộ đếm chưa được trả về 0 khi ngưỡng ack kích hoạt"
    );
}

/// The QUIC send queue must be able to hold everything the session can owe.
///
/// This is the licence for `QuicLink::send` using the discarding `send_datagram` instead
/// of parking the loop: a datagram sits in the carriers queue only while it is
/// untransmitted, and every untransmitted record is one the ring still holds, so
/// `ring_capacity` records of the tunnels own budget is the most that queue can ever be
/// asked to carry.
///
/// If this fails, a bulk transfer starts losing records at its own sender and each loss
/// costs a retransmit timeout - the worst kind of regression, because it reads as a bad
/// path rather than as a configuration mistake.
#[test]
fn the_carrier_queue_holds_every_record_the_ring_can_issue() {
    let ring = SessionConfig::default().ring_capacity as usize;
    let worst = ring * (RECORD_BUDGET + mirage_wire::HEADER_LEN);
    assert!(
        mirage_transport::quic::DATAGRAM_BUFFER >= worst,
        "queue {} byte nhỏ hơn {} record x {}: tăng DATAGRAM_BUFFER hoặc giảm ring_capacity",
        mirage_transport::quic::DATAGRAM_BUFFER,
        ring,
        RECORD_BUDGET + mirage_wire::HEADER_LEN,
    );
}

/// The loop's reorder hold must never be deeper than the session's delivery tracker.
///
/// Both bound the same set — sequences received above a hole — but they are decided
/// in two places. If the hold accepted one more than the tracker remembers, that
/// record is delivered to the application, the session's contiguous point stays
/// behind it forever, and the peer keeps its ring slot: the floor stops, the ring
/// fills, and the tunnel dies of `Overrun` on a path that lost nothing.
#[test]
fn the_reorder_hold_fits_inside_the_delivery_tracker() {
    let cfg = SessionConfig::default();
    assert!(
        REORDER_LIMIT <= cfg.max_ahead,
        "hold {} record lớn hơn tracker {} record: record sâu nhất sẽ được giao mà không \
         bao giờ được ack",
        REORDER_LIMIT,
        cfg.max_ahead
    );
}

// ---- keepalive và xử án "im lặng" -----------------------------------------

/// Find the first padding record the loop sent since `from`, returning its payload
/// length. `None` means the loop never poked.
fn first_padding(rig: &Rig, from: usize) -> Option<usize> {
    for index in from..rig.sent_count() {
        let record = rig.nth_sent(index);
        let (header, payload, _) =
            mirage_wire::frame::decode_one(&record, None).expect("đọc record");
        if header.kind == WireKind::Padding {
            return Some(payload.len());
        }
    }
    None
}

#[tokio::test(start_paused = true)]
async fn a_quiet_tunnel_pokes_the_path_with_a_padding_record() {
    // Đường truyền giữa hai đầu tunnel luôn đi qua ít nhất một thiết bị có trạng
    // thái, và thiết bị đó xoá bản ghi khi thấy im lặng. Không có gì trong loop
    // báo việc đó: `send` vẫn trả `Ok`, không lỗ, không lỗi carrier. Nên loop phải
    // tự chọc đường truyền khi nó im.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;
    let before = rig.sent_count();

    tokio::time::advance(KEEPALIVE_AFTER + Duration::from_secs(1)).await;
    rig.conn.on_tick();
    rig.flush().await;

    assert_eq!(rig.conn.stats.keepalives, 1, "phải đúng một poke");
    let padded = first_padding(&rig, before).expect("im lặng quá kỳ thì phải có record padding");
    assert!(
        padded >= mirage_wire::pad::BUCKETS[0],
        "poke phải được độn lên cỡ một record data, nhận {padded} byte payload"
    );
}

#[tokio::test(start_paused = true)]
async fn keepalive_periods_are_not_a_fixed_beacon() {
    // Chu kỳ cố định cộng cỡ cố định là chữ ký: một kẻ quan sát thụ động phân biệt
    // được tunnel này với mọi tunnel khác trên cùng đường truyền. Cả kỳ lẫn cỡ đều
    // phải dao động.
    let mut rig = Rig::new();
    rig.flush().await;

    let mut periods = Vec::new();
    let mut sizes = Vec::new();
    for _ in 0..6 {
        let due = rig.conn.next_keepalive;
        let wait = (due - tokio::time::Instant::now()) + Duration::from_millis(1);
        tokio::time::advance(wait).await;
        let fired = tokio::time::Instant::now();
        let before = rig.sent_count();
        rig.conn.on_tick();
        rig.flush().await;
        periods.push(rig.conn.next_keepalive - fired);
        sizes.push(first_padding(&rig, before).expect("mỗi vòng phải có một poke"));

        // Peer trả lời. Vừa giữ đúng kịch bản (tunnel sống, chỉ idle), vừa để sáu
        // vòng không vô tình tích đủ im lặng mà `KEEPALIVE_SILENCE` xử chết.
        let ack = Bytes::from(
            rig.peer
                .issue(
                    WireKind::Control,
                    &mirage_wire::Control::Ack { through: 0 }.encode(),
                )
                .expect("peer phát ack")
                .bytes,
        );
        rig.give(ack);
    }
    assert!(rig.conn.silent_for.is_none());

    for period in &periods {
        assert!(
            *period >= KEEPALIVE_AFTER && *period <= KEEPALIVE_AFTER + KEEPALIVE_JITTER,
            "kỳ {period:?} ngoài khoảng cho phép"
        );
    }
    let distinct_periods: std::collections::HashSet<Duration> = periods.into_iter().collect();
    assert!(
        distinct_periods.len() > 1,
        "mọi kỳ đều bằng nhau — đây là đèn hiệu chu kỳ cố định"
    );
    let distinct_sizes: std::collections::HashSet<usize> = sizes.into_iter().collect();
    assert!(
        distinct_sizes.len() > 1,
        "mọi poke cùng cỡ — đây là đèn hiệu cỡ cố định"
    );
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_that_hears_from_the_peer_is_never_declared_dead() {
    // Xử án chỉ được dựa trên *không nhận gì cả*. Một tunnel ngồi không nhưng còn
    // sống nhận lại đúng một ack cho mỗi poke, và đồng hồ im lặng phải reset theo
    // đó — nếu không, mọi tunnel đang idle đều bị cắt sau 100 s.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    for round in 0..20 {
        let due = rig.conn.next_keepalive;
        let wait = (due - tokio::time::Instant::now()) + Duration::from_millis(1);
        tokio::time::advance(wait).await;
        rig.conn.on_tick();
        rig.flush().await;

        let ack = Bytes::from(
            rig.peer
                .issue(
                    WireKind::Control,
                    &mirage_wire::Control::Ack { through: 0 }.encode(),
                )
                .expect("peer phát ack")
                .bytes,
        );
        rig.give(ack);
        assert!(
            rig.conn.silent_for.is_none(),
            "peer còn trả lời thì không được xử chết, sau {round} vòng"
        );
    }

    assert!(
        KEEPALIVE_AFTER * 20 > KEEPALIVE_SILENCE,
        "kịch bản phải vượt ngưỡng im lặng mới có giá trị"
    );
    assert!(
        rig.conn.stats.keepalives >= 20,
        "mỗi vòng phải một poke, nhận {}",
        rig.conn.stats.keepalives
    );
}

#[tokio::test(start_paused = true)]
async fn a_carrier_that_stops_answering_ends_the_tunnel_as_silent() {
    // Đây là lỗi người dùng gặp thật: NAT hết hạn, hai đầu vẫn tưởng đang nối.
    // Mọi kiểm tra khác của loop đều nhìn thấy một carrier khoẻ mạnh, nên không ai
    // phát hiện ra — cho tới khi poke không được trả lời.
    let rig = Rig::with_link(MemLink::silent());
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let started = tokio::time::Instant::now();
    let reason = tokio::time::timeout(Duration::from_secs(3_600), rig.conn.run(tick))
        .await
        .expect("loop phải tự dừng thay vì treo mãi mãi");

    match reason {
        StopReason::Silent { for_secs } => assert!(
            for_secs >= KEEPALIVE_SILENCE.as_secs(),
            "xử chết sớm hơn ngưỡng: {for_secs} s"
        ),
        other => panic!("phải là Silent, nhận {other:?}"),
    }
    assert!(
        started.elapsed() >= KEEPALIVE_SILENCE,
        "không được bỏ cuộc trước ngưỡng im lặng: mới {} s",
        started.elapsed().as_secs()
    );
}

#[tokio::test(start_paused = true)]
async fn a_sweep_wakes_on_its_own_deadline_not_on_the_next_tick() {
    // `SPARSE_MIN` (20 ms) nhỏ hơn `TICK` (50 ms), và hạn truyền lại thì chẳng chia hết
    // cho nhịp tick. Trước khi loop có arm riêng, hạn chỉ được *xét* lúc tick nổ, nên
    // lịch sớm nhất có thể là tick kế tiếp: chế độ sparse không bao giờ chạy được, và mỗi
    // lần truyền lại trễ thêm tới một nửa chu kỳ tick. Tick ở đây để thô (3 x 50 ms) có
    // chủ đích: cần một khoảng rộng nhìn thấy được giữa "tick gần nhất" và "hạn".
    let rig = Rig::with_link(MemLink::silent());
    let Rig {
        conn,
        peer: _,
        sent,
        id: _,
        pending: _,
        senders,
    } = rig;
    let mut conn = conn;
    let period = TICK * 3;
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    conn.flush().await.expect("flush");
    let armed = conn
        .retransmit_at
        .expect("ring còn record chưa ack thì đồng hồ phải được arm");
    let lead = armed - tokio::time::Instant::now();
    // Hạn phải rơi *giữa* hai tick (tick đầu nổ ngay tại 0). Trùng nhau thì select chọn
    // ngẫu nhiên giữa hai arm và test xanh mà không chứng minh được gì.
    assert!(
        lead > period && lead < period * 2,
        "cần hạn rơi giữa {:?} và {:?} kể từ tick đầu, nhận {:?}",
        period,
        period * 2,
        lead
    );

    let task = tokio::spawn(conn.run(tick));
    let seen = || sent.lock().unwrap().len();
    let before = seen();
    assert!(before >= 1, "flush phải để lại record trên carrier");

    // Một ms trước hạn, sau khi đã qua hai tick: chưa được phép truyền lại.
    tokio::time::advance(lead - Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(seen(), before, "chưa tới hạn mà đã truyền lại");

    // Qua hạn: loop phải tự dậy, không chờ tới tick kế tiếp.
    tokio::time::advance(Duration::from_millis(2)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        seen() > before,
        "tới hạn mà carrier không thêm record: loop chỉ xét đồng hồ lúc tick"
    );

    drop(senders);
    let reason = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("loop phải dừng khi hết chủ")
        .expect("loop không panic");
    assert!(matches!(reason, StopReason::Shutdown), "nhận {reason:?}");
}

#[tokio::test(start_paused = true)]
async fn a_carrier_switch_restarts_the_silence_clock() {
    // Carrier mới chưa có cơ hội chứng minh mình, nên chỗ im lặng trên carrier cũ
    // không được tính sang nó. Thiếu dòng này thì một tunnel vừa failover sau một
    // phút ngồi không bị xử chết ngay tick đầu tiên.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;
    tokio::time::advance(KEEPALIVE_SILENCE).await;
    rig.conn.on_tick();
    assert!(
        rig.conn.silent_for.is_some(),
        "điều kiện tiền đề: phải đang ở ngưỡng xử chết"
    );

    // Hai phép đo đang dở, để chứng minh đổi đường thì chúng bị bỏ chứ không thành
    // số liệu trộn hai carrier.
    rig.conn.probe_sample = Some((7, tokio::time::Instant::now()));
    rig.conn.hole_sample = Some((3, tokio::time::Instant::now()));

    let (reply, _rx) = tokio::sync::oneshot::channel();
    let link: Box<dyn Link> = Box::new(MemLink::tcp());
    rig.conn.adopt(link, Carrier::Tcp, reply, 0);

    assert!(
        rig.conn.silent_for.is_none(),
        "đổi carrier xong thì đồng hồ im lặng phải chạy lại"
    );
    assert!(
        rig.conn.probe_sample.is_none() && rig.conn.hole_sample.is_none(),
        "đổi đường giữa chừng thì phép đo đang dở phải bị bỏ, không thành số liệu trộn hai đường"
    );
    rig.conn.on_tick();
    assert_eq!(
        rig.conn.stats.keepalives, 0,
        "vừa đổi xong thì chưa đến kỳ poke"
    );

    // Đồng hồ phải chạy tiếp chứ không bị tắt hẳn: thêm một kỳ im lặng nữa là lại
    // poke. Record không đếm được qua `rig.sent` — hàng đợi gửi thuộc về carrier cũ
    // — nên số lần poke là thứ duy nhất kiểm tra được ở đây.
    tokio::time::advance(KEEPALIVE_AFTER + Duration::from_secs(1)).await;
    rig.conn.on_tick();
    rig.flush().await;
    assert_eq!(
        rig.conn.stats.keepalives, 1,
        "carrier mới cũng phải được chọc khi im"
    );
}

#[test]
fn the_silence_verdict_leaves_the_peer_room_to_answer() {
    // Ngưỡng phải rộng hơn ít nhất ba kỳ poke đầy đủ: một lần lạc trên carrier
    // datagram là bình thường, và ring còn truyền lại mỗi RTO.
    assert!(
        KEEPALIVE_SILENCE >= 3 * (KEEPALIVE_AFTER + KEEPALIVE_JITTER),
        "ngưỡng {KEEPALIVE_SILENCE:?} cho dưới ba kỳ poke"
    );
    // Xử lỗ phải đến trước: nó cụ thể hơn và nhanh hơn nhiều. Nếu ngược lại, một
    // tunnel nghẽn record bị gọi là "đường truyền chết" và người dùng nhận chẩn
    // đoán sai.
    assert!(
        HOLE_TIMEOUT < KEEPALIVE_SILENCE,
        "lỗ {} s phải được phát hiện trước khi im lặng {} s bị quy chết",
        HOLE_TIMEOUT.as_secs(),
        KEEPALIVE_SILENCE.as_secs()
    );
    // Và kỳ poke không được dày vô nghĩa: NAT thương thải TCP ở 30-120 s nên 20 s
    // là thừa đủ, ngắn hơn nữa thì tunnel biến thành đèn hiệu.
    assert!(KEEPALIVE_AFTER >= Duration::from_secs(15));
}

#[tokio::test(start_paused = true)]
async fn an_idle_poke_that_gets_an_answer_is_a_round_trip() {
    // Poke đi ra rồi được ack là một vòng đường truyền đúng nghĩa, không cần thêm
    // loại traffic nào mới. Bỏ mất nó thì timer luôn ngồi ở con số phát hành, tức
    // 200 ms trên một đường 0,4 ms, và chậm hơn nữa thì nó fires khi record còn
    // đang bay.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;
    rig.ack_outbound();

    tokio::time::advance(KEEPALIVE_AFTER + Duration::from_secs(1)).await;
    rig.conn.on_tick();
    rig.flush().await;
    let (seq, _) = rig.conn.probe_sample.expect("poke phải mở một phép đo");
    assert_eq!(
        rig.conn.stats().rtt_samples,
        0,
        "chưa trả lời thì chưa có mẫu"
    );

    tokio::time::advance(Duration::from_millis(8)).await;
    let ack = Bytes::from(
        rig.peer
            .issue(
                WireKind::Control,
                &mirage_wire::Control::Ack { through: seq }.encode(),
            )
            .expect("peer phát ack")
            .bytes,
    );
    rig.give(ack);

    assert!(
        rig.conn.probe_sample.is_none(),
        "ack đã tới thì phép đo phải đóng lại"
    );
    assert_eq!(rig.conn.stats().rtt_samples, 1);
    assert_eq!(rig.conn.stats().rtt_rejected, 0);
    let s = rig.conn.stats();
    assert!(
        s.rtt_ms >= 8 && s.rtt_ms <= 20,
        "đo 8 ms ra {} ms thì hoặc quên trừ hoặc tính thêm chỗ khác",
        s.rtt_ms
    );
    // Backlog thưa nên interval đang áp dụng là con số sparse, không phải sàn 200 ms:
    // srtt 8 ms + 4 × rttvar 4 ms = 24 ms, đúng ngay trên sàn SPARSE_MIN.
    assert_eq!(s.rto_ms, 24, "rtt = {} ms", s.rtt_ms);
    assert!(s.rto_ms >= SPARSE_MIN.as_millis() as u32);
}

#[tokio::test(start_paused = true)]
async fn a_hole_that_comes_back_is_a_round_trip() {
    // Mẫu quan trọng nhất lấy trên đường đang mất record, đúng chỗ timer cần đúng
    // nhất. Khoảng từ lúc báo lỗ tới lúc record được truyền lại về tới nơi là một
    // vòng, và nó không liên quan gì tới kỳ poke 20 s.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    let lost = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"lost")),
    );
    let wanted = {
        let (header, _, _) = mirage_wire::frame::decode_one(&lost, None).expect("đọc header peer");
        header.sequence
    };
    let behind = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"behind")),
    );
    // Record ở giữa mất, bản sau nó tới trước: lỗ, và lỗ phải được báo.
    rig.give(behind);
    let (seq, _) = rig.conn.hole_sample.expect("báo lỗ phải mở một phép đo");
    assert_eq!(
        seq, wanted,
        "phải đo cái hole đã gọi tên, không phải bản sau nó"
    );

    tokio::time::advance(Duration::from_millis(12)).await;
    rig.give(lost);

    assert!(rig.conn.hole_sample.is_none(), "hole đã lấp thì đo xong");
    assert_eq!(rig.conn.stats().rtt_samples, 1);
    assert!(
        rig.conn.stats().rtt_ms >= 12,
        "rtt = {} ms",
        rig.conn.stats().rtt_ms
    );
}

#[tokio::test(start_paused = true)]
async fn a_retransmitted_record_voids_the_measurement_in_flight() {
    // Karn: một ack cho record đã truyền lại không nói gì về đường truyền, vì không
    // phân biệt được nó trả lời bản nào. Tính cả nó thì timer bị kéo lên đúng bằng
    // RTO trên một đường nhanh, tức là chỗ bắt đầu hỏng.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;
    rig.ack_outbound();

    tokio::time::advance(KEEPALIVE_AFTER + Duration::from_secs(1)).await;
    rig.conn.on_tick();
    rig.flush().await;
    let (seq, _) = rig.conn.probe_sample.expect("poke phải mở một phép đo");
    assert!(
        rig.conn.retransmit_at.is_some(),
        "poke chưa ack thì timer phải được vũ khí hoá"
    );

    // Không ai trả lời, timer chạy hết hạn và ring tự truyền lại.
    let rto = rig.conn.rtt.rto();
    tokio::time::advance(rto + Duration::from_millis(1)).await;
    rig.conn.on_tick();
    rig.flush().await;
    assert!(
        rig.conn.stats().retransmits >= 1,
        "điều kiện tiền đề: phải có một lô truyền lại"
    );
    assert!(
        rig.conn.probe_sample.is_none(),
        "đã truyền lại thì mẫu cũ mất nghĩa"
    );

    // Và cái ack đến sau đó, dù covering đúng sequence, cũng không được thành mẫu.
    tokio::time::advance(Duration::from_millis(3)).await;
    let ack = Bytes::from(
        rig.peer
            .issue(
                WireKind::Control,
                &mirage_wire::Control::Ack { through: seq }.encode(),
            )
            .expect("peer phát ack")
            .bytes,
    );
    rig.give(ack);
    assert_eq!(
        rig.conn.stats().rtt_samples,
        0,
        "ack mơ hồ không được thành mẫu"
    );
    assert_eq!(rig.conn.stats().rtt_ms, 0);
}

#[tokio::test(start_paused = true)]
async fn a_path_that_never_answers_keeps_the_shipped_timer() {
    // Laptop mở nắp sau 30 s im lặng: poke gửi từ đời nào vừa được trả lời. Đó không
    // phải một RTT 30 s, và tunnel không được phép tin như vậy — nếu estimate bị kéo
    // lên thì nó truyền lại chậm cả phiên vì một cái lid switch.
    //
    // Ở đây mẫu chết vì đường mạnh hơn "bị SAMPLE_MAX loại": đúng một nhịp sweep đã
    // truyền lại record trước khi cái ack ấy về, nên nó mơ hồ theo nghĩa Karn. Kiểm
    // tra được cả hai: estimate vẫn trắng, timer vẫn là con số phát hành.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;
    rig.ack_outbound();

    tokio::time::advance(KEEPALIVE_AFTER + Duration::from_secs(1)).await;
    rig.conn.on_tick();
    rig.flush().await;
    let (seq, _) = rig.conn.probe_sample.expect("poke phải mở một phép đo");

    tokio::time::advance(Duration::from_secs(30)).await;
    rig.conn.on_tick();
    rig.flush().await;
    assert!(
        rig.conn.probe_sample.is_none(),
        "record đã bị sweep truyền lại thì không còn gì để đo"
    );
    assert!(rig.conn.stats().retransmits >= 1, "sweep phải đã chạy");

    let ack = Bytes::from(
        rig.peer
            .issue(
                WireKind::Control,
                &mirage_wire::Control::Ack { through: seq }.encode(),
            )
            .expect("peer phát ack")
            .bytes,
    );
    rig.give(ack);

    assert_eq!(
        rig.conn.stats().rtt_samples,
        0,
        "ack 30 s không được thành mẫu"
    );
    assert_eq!(
        rig.conn.stats().rto_ms,
        RTO_INITIAL.as_millis() as u32,
        "đường đo không được thì timer giữ con số phát hành"
    );
}

#[tokio::test(start_paused = true)]
async fn a_hole_that_stays_open_is_asked_about_again() {
    // Báo lỗ đi trên chính cái đường vừa làm mất record, nên có phần trăm nó mất theo, và
    // khi đó hole quay về chờ sweep 200 ms — đúng cái độ trễ mà message này sinh ra để bỏ.
    // Mask được tính lại từ những gì đang giữ, nên gửi lại là vô hại: peer transmit lại
    // đúng record đó, và cửa sổ replay bên nhận vứt bản trùng.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    let lost = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"lost")),
    );
    let behind = peer_record(
        &mut rig.peer,
        std::slice::from_ref(&Frame::new(rig.id, MuxKind::Data, b"behind")),
    );
    rig.give(behind);
    assert_eq!(rig.conn.stats().sacks_sent, 1, "lỗ mới phải được báo ngay");

    // Trong cửa sổ thì không lặp lại vô tội vạ.
    for _ in 0..3 {
        tokio::time::advance(Duration::from_millis(20)).await;
        rig.conn.on_tick();
    }
    assert_eq!(
        rig.conn.stats().sacks_sent,
        1,
        "chưa tới HOLE_REASK mà báo lại là spam"
    );

    tokio::time::advance(HOLE_REASK).await;
    rig.conn.on_tick();
    assert_eq!(
        rig.conn.stats().sacks_sent,
        2,
        "hole vẫn mở sau một cửa sổ phải được gọi tên lại"
    );
    assert_eq!(rig.conn.stats().sack_repeats, 1);

    // Và có chừng mực: lỗ mà peer không lấp được thì sweep với HOLE_TIMEOUT đã lo, không
    // được hỏi mãi mãi.
    for _ in 0..10 {
        tokio::time::advance(HOLE_REASK + Duration::from_millis(1)).await;
        rig.conn.on_tick();
    }
    assert_eq!(
        rig.conn.stats().sacks_sent,
        1 + u64::from(HOLE_REASK_MAX),
        "số lần hỏi lại phải dừng ở cap"
    );
    assert_eq!(rig.conn.stats().sack_repeats, u64::from(HOLE_REASK_MAX));

    // Lấp lỗ: hết báo, và bộ đếm quay về 0 cho lần sau.
    rig.give(lost);
    assert!(rig.conn.held.is_empty(), "hole đã lấp");
    tokio::time::advance(HOLE_REASK + Duration::from_millis(1)).await;
    rig.conn.on_tick();
    assert_eq!(
        rig.conn.stats().sacks_sent,
        1 + u64::from(HOLE_REASK_MAX),
        "không còn lỗ thì không còn gì để báo"
    );
}

#[tokio::test(start_paused = true)]
async fn a_slow_path_does_not_resend_bytes_that_are_still_in_flight() {
    // Cái mà RTO_MIN mua, theo chiều ngược lại với phép đo loopback: trên đường
    // SEA↔EU 250 ms thì mốc 200 ms phát hành *nổ trước khi record kịp về*, tức tunnel
    // phát lại byte chưa mất và trả thêm băng thông cho đúng cái đường đang chậm.
    // Estimate phải kéo timer lên theo đường, không chỉ xuống.
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;
    for _ in 0..20 {
        rig.conn.rtt.on_sample(Duration::from_millis(250));
    }

    // Record vào ring bằng con đường sẵn có nhất: một poke lúc nghỉ.
    tokio::time::advance(KEEPALIVE_AFTER + Duration::from_secs(1)).await;
    rig.conn.on_tick();
    rig.flush().await;
    assert_eq!(rig.conn.stats().keepalives, 1, "poke phải đã gửi");
    let rto = rig.conn.stats().rto_ms;
    assert!(
        rto > 250 && rto < 290,
        "đường thưa RTT lớn phải theo RTT + variance, được {rto} ms"
    );
    assert!(
        rto > RTO_INITIAL.as_millis() as u32,
        "đây chính là cái defect: 200 ms nổ trước khi record 250 ms kịp về"
    );
    let before = rig.conn.stats().retransmits;

    // 200 ms: đúng cái mốc cũ. Lúc này record vẫn đang bay.
    tokio::time::advance(Duration::from_millis(200)).await;
    rig.conn.on_tick();
    rig.flush().await;
    assert_eq!(
        rig.conn.stats().retransmits,
        before,
        "200 ms trên đường 250 ms là phát lại byte chưa mất"
    );

    // Qua RTO thì quét, không chờ thêm một mốc cố định nào nữa.
    tokio::time::advance(Duration::from_millis(60)).await;
    rig.conn.on_tick();
    rig.flush().await;
    assert!(
        rig.conn.stats().retransmits > before,
        "hết RTO đo được thì sweep phải chạy"
    );

    // Chiều đối chứng: đường chưa đo thì con số phát hành vẫn là mốc, để hành vi
    // cũ không đổi trên máy chưa có sample nào.
    let mut cold = Rig::new();
    cold.flush().await;
    let _handle = cold.accept_stream().await;
    tokio::time::advance(KEEPALIVE_AFTER + Duration::from_secs(1)).await;
    cold.conn.on_tick();
    cold.flush().await;
    let before = cold.conn.stats().retransmits;
    tokio::time::advance(RTO_INITIAL).await;
    cold.conn.on_tick();
    cold.flush().await;
    assert!(
        cold.conn.stats().retransmits > before,
        "đường trắng vẫn quét đúng RETRANSMIT_TIMEOUT như trước"
    );
}

/// The death counter must count deaths, not calls to `park`.
///
/// It exists for one question a supervisor asks after a rescue failed: "is the death I just handled
/// still the current one?" The bit cannot answer it — a tunnel that fails over and loses the new
/// carrier inside a poll interval never clears the bit — so the count is compared against a snapshot
/// taken before the rescue. That only works if a re-park while already parked is *not* a second
/// death: the loop calls `park` on every receive error it sees, and a stream carrier reports the same
/// closed socket on every turn until the grace expires.
#[tokio::test]
async fn the_death_count_moves_on_a_new_death_only() {
    let health = CarrierHealth::new();
    assert_eq!(health.deaths(), 0, "chưa chết lần nào thì đếm bằng không");
    assert!(!health.needs_carrier());

    health.park();
    assert_eq!(health.deaths(), 1, "lần park đầu là cái chết đầu tiên");
    assert!(health.needs_carrier());

    // A loop that keeps seeing the same dead carrier. If this counted, every receive error would
    // look like a new death and the supervisor would re-dial on each one.
    health.park();
    health.park();
    assert_eq!(
        health.deaths(),
        1,
        "park lại trên cùng cái chết không phải chết mới"
    );

    health.settle();
    assert!(!health.needs_carrier());
    assert_eq!(
        health.deaths(),
        1,
        "hạ bit không phải là chết, cũng không xoá lịch sử"
    );

    // Settling twice is what the loop's expiry path can do; it must not manufacture a death.
    health.settle();
    assert_eq!(health.deaths(), 1);

    health.park();
    assert_eq!(
        health.deaths(),
        2,
        "một cái chết sau khi đã có carrier là cái chết thứ hai, và supervisor phải thấy nó"
    );
}

/// Two full `Connection` loops linked together must go completely silent once their
/// exchange settles — even when `sparse_rto` (20 ms) is shorter than `TICK` (50 ms).
///
/// The regression this pins, caught on the live HK node: `send_ack_if_pending` used to
/// issue `Control::Ack` through `session.issue()`, which put the ack into the send ring
/// and spent a sequence the peer then owed an ack for. Once `sparse_rto` dropped below
/// `TICK`, each side retransmitted its own unacked ack before the peer's 50 ms tick could
/// answer it, turning an idle tunnel into a permanent ~15/s ack-of-ack storm that also
/// kept resetting `last_in` so keepalives never fired.
#[tokio::test(start_paused = true)]
async fn two_idle_loops_do_not_ping_pong_acks_or_retransmit() {
    struct PipeLink {
        tx: tokio::sync::mpsc::UnboundedSender<Bytes>,
        rx: tokio::sync::mpsc::UnboundedReceiver<Bytes>,
    }

    #[async_trait::async_trait]
    impl Link for PipeLink {
        fn carrier(&self) -> Carrier {
            Carrier::Udp
        }

        async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
            self.tx.send(record).map_err(|_| LinkError::Closed {
                reason: "đầu kia đóng".into(),
            })
        }

        async fn recv(&mut self) -> Result<Bytes, LinkError> {
            self.rx.recv().await.ok_or_else(|| LinkError::Closed {
                reason: "đầu kia đóng".into(),
            })
        }

        fn max_record(&self) -> usize {
            RECORD_BUDGET + mirage_wire::HEADER_LEN
        }

        fn export_keying_material(&self, _label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
            out.fill(b'p');
            Ok(())
        }
    }

    let (a_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
    let link_a = PipeLink { tx: a_tx, rx: a_rx };
    let link_b = PipeLink { tx: b_tx, rx: b_rx };

    let stream = MuxConfig::default().stream;
    let (_ctx_a, chans_a, senders_a, core_a) =
        channels(Side::Client, MuxConfig::default()).expect("kênh A");
    let (_ctx_b, chans_b, senders_b, core_b) =
        channels(Side::Server, MuxConfig::default()).expect("kênh B");

    let mut conn_a = Connection::new(
        Box::new(link_a),
        Session::new(SessionConfig::default()).expect("phiên A"),
        core_a,
        chans_a,
        &senders_a,
        stream.initial_credit,
        stream.max_credit,
    );
    let mut conn_b = Connection::new(
        Box::new(link_b),
        Session::new(SessionConfig::default()).expect("phiên B"),
        core_b,
        chans_b,
        &senders_b,
        stream.initial_credit,
        stream.max_credit,
    );

    // Put both ends in the exact regime observed in production: a measured fast path
    // where `sparse_rto` (20 ms) is strictly below `TICK` (50 ms).
    for _ in 0..8 {
        conn_a.rtt.on_sample(Duration::from_millis(2));
        conn_b.rtt.on_sample(Duration::from_millis(2));
    }
    assert_eq!(conn_a.rtt.sparse_rto(), SPARSE_MIN);
    assert!(SPARSE_MIN < TICK);

    let stats_a = crate::runtime::StatsCell::default();
    let stats_b = crate::runtime::StatsCell::default();
    conn_a.publish_stats(stats_a.clone());
    conn_b.publish_stats(stats_b.clone());

    // Exchange one real record (a keepalive poke on A) so both rings/acks are exercised.
    let poke = conn_a
        .session
        .issue_padded(WireKind::Padding, b"", mirage_wire::TrafficClass::Idle, 1)
        .expect("poke");
    conn_a.prebuilt.push(poke.bytes);
    conn_a.note_issued();

    let mut tick_a = tokio::time::interval(TICK);
    tick_a.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut tick_b = tokio::time::interval(TICK);
    tick_b.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let task_a = tokio::spawn(conn_a.run(tick_a));
    let task_b = tokio::spawn(conn_b.run(tick_b));

    // Wait a couple of ticks so B receives the poke and sends its ack back to A.
    for _ in 0..5 {
        tokio::time::advance(TICK).await;
        tokio::task::yield_now().await;
    }

    let settled_a = stats_a.get();
    let settled_b = stats_b.get();
    assert_eq!(
        settled_b.acks_sent, 1,
        "B phải gửi đúng một ack cho poke, nhận {}",
        settled_b.acks_sent
    );

    // Stay idle for 5 seconds (100 ticks, 250 sparse-RTO intervals), well below KEEPALIVE_AFTER.
    for _ in 0..100 {
        tokio::time::advance(TICK).await;
        tokio::task::yield_now().await;
    }

    let after_a = stats_a.get();
    let after_b = stats_b.get();
    assert_eq!(
        after_a.records_in, settled_a.records_in,
        "tunnel idle không được nhận thêm record: {} -> {}",
        settled_a.records_in, after_a.records_in
    );
    assert_eq!(
        after_b.records_in, settled_b.records_in,
        "peer idle không được nhận thêm record: {} -> {}",
        settled_b.records_in, after_b.records_in
    );
    assert_eq!(
        after_a.acks_sent, settled_a.acks_sent,
        "A không được ack lại ack của B: {} -> {}",
        settled_a.acks_sent, after_a.acks_sent
    );
    assert_eq!(
        after_b.acks_sent, settled_b.acks_sent,
        "B không được tiếp tục gửi ack lúc idle: {} -> {}",
        settled_b.acks_sent, after_b.acks_sent
    );
    assert_eq!(
        after_a.retransmits, settled_a.retransmits,
        "A không được truyền lại lúc idle: {} -> {}",
        settled_a.retransmits, after_a.retransmits
    );
    assert_eq!(
        after_b.retransmits, settled_b.retransmits,
        "B không được truyền lại lúc idle: {} -> {}",
        settled_b.retransmits, after_b.retransmits
    );

    drop(senders_a);
    drop(senders_b);
    let _ = task_a.await;
    let _ = task_b.await;
}

/// An unretained `Ack`/`Sack` carries sequence 0 in its header; it must neither satisfy
/// a pending `hole_sample` for sequence 0 nor bump `apply_next` or `ack_pending`.
#[tokio::test(start_paused = true)]
async fn an_unretained_ack_does_not_touch_apply_next_or_ack_pending() {
    let mut rig = Rig::new();
    rig.flush().await;
    let _handle = rig.accept_stream().await;

    // Drain any ack owed for `OpenOk`.
    rig.conn.on_tick();
    rig.flush().await;
    let apply_before = rig.conn.apply_next;
    assert_eq!(rig.conn.ack_pending, 0);

    // Feed an unretained Ack built the exact way `send_ack_if_pending` builds one.
    let ack = Bytes::from(
        rig.conn
            .encode_unretained_control(&Control::Ack { through: 0 }),
    );
    rig.give(ack);

    assert_eq!(
        rig.conn.apply_next, apply_before,
        "ack ngoài luồng không được đẩy apply_next"
    );
    assert_eq!(
        rig.conn.ack_pending, 0,
        "ack ngoài luồng không được sinh ack_pending"
    );
    assert!(
        rig.conn.session().ring_is_empty(),
        "ack ngoài luồng phải thả ring như thường"
    );
}

/// When an ACK advances `ring_base` while newer records remain in flight, the retransmit
/// timer must be re-armed from now (RFC 6298 §5.3). Keeping the old deadline belonging to
/// the already-acked record causes a freshly issued record to expire immediately during
/// sparse/one-way bulk traffic.
#[tokio::test(start_paused = true)]
async fn partial_ack_rearms_retransmit_deadline_for_remaining_records() {
    let mut rig = Rig::new();
    let _handle = rig.accept_stream().await;
    rig.flush().await;

    // Issue record #1 (seq 0 is OpenOk, now send a Window/Data or padding so we have 2 records
    // separated in time).
    let r0 = rig
        .conn
        .session
        .issue_padded(WireKind::Padding, b"", mirage_wire::TrafficClass::Idle, 1)
        .expect("r0");
    let seq0 = r0.seq;
    rig.conn.prebuilt.push(r0.bytes);
    rig.conn.note_issued();
    rig.flush().await;

    // Advance almost a full RTO (180 ms of 200 ms), then issue a second record.
    tokio::time::advance(Duration::from_millis(180)).await;
    let r1 = rig
        .conn
        .session
        .issue_padded(WireKind::Padding, b"", mirage_wire::TrafficClass::Idle, 2)
        .expect("r1");
    rig.conn.prebuilt.push(r1.bytes);
    rig.conn.note_issued();
    rig.flush().await;

    // Peer ACKs seq0 right before the old deadline (at t=185 ms). seq1 is only 5 ms old,
    // so it must NOT be retransmitted 15 ms later.
    tokio::time::advance(Duration::from_millis(5)).await;
    let ack = Bytes::from(
        rig.conn
            .encode_unretained_control(&Control::Ack { through: seq0 }),
    );
    rig.give(ack);
    assert_eq!(rig.conn.session().ring_len(), 1);

    // Advance 30 ms (past the old t=200 ms deadline, still well below seq1's own 200 ms RTO).
    tokio::time::advance(Duration::from_millis(30)).await;
    rig.conn.on_tick();
    assert_eq!(
        rig.conn.stats().retransmits,
        0,
        "record vừa phát sau khi ack đẩy ring_base không được hết hạn theo hạn cũ"
    );

    // Advancing past the re-armed deadline (total > 200 ms since ACK) DOES retransmit seq1.
    tokio::time::advance(Duration::from_millis(200)).await;
    rig.conn.on_tick();
    assert_eq!(
        rig.conn.stats().retransmits,
        1,
        "record còn lại vẫn phải được truyền lại khi thực sự quá hạn"
    );
}
