//! MIRAGE-X session layer: the state that makes a carrier switch survivable.
//!
//! # What this crate is for
//!
//! [`mirage_wire`] defines the bytes. This crate defines the *lifecycle* around
//! them, and it is where the central claim of the design is either true or not:
//!
//! > switching from QUIC/UDP to TLS/TCP mid-session loses no application byte
//! > and delivers no byte twice.
//!
//! That claim is not an aspiration here; it is `switching_carriers_delivers_
//! every_byte_exactly_once`, a test that runs two sessions against each other,
//! kills the link partway, replays the unacknowledged ring onto the other link,
//! and compares what the receiver delivered with what the sender was given.
//!
//! # The three pieces that make it work
//!
//! 1. **A send ring.** Every record stays in memory until the peer acknowledges
//!    it cumulatively. When the carrier dies, the ring still holds whatever the
//!    peer did not confirm, so it can be re-sent verbatim — same sequence
//!    numbers, same bytes — on the new carrier.
//! 2. **A replay window on the receiver.** The copies that *did* arrive on the
//!    old carrier are recognised and dropped, so the IP packet is delivered
//!    once even though the sender sent it twice.
//! 3. **A sequence that never restarts.** The new carrier is a new TLS
//!    connection, but it is the *same* tunnel session, so the counters keep
//!    going. Restarting them would look exactly like a replay attack to the
//!    receiver — and would be indistinguishable from one.
//!
//! # Where the guarantee stops
//!
//! If the backlog outgrows the ring, [`SendRing`] reports [`Overrun`] and this
//! layer returns [`SessionError::Overrun`]. It does **not** silently drop the
//! oldest record to make room: that would turn "we lose nothing" into "we lose
//! the start of a TCP segment and nobody finds out". The number that matters is
//! `ring_capacity * record_size / bitrate` seconds of outage — about 0.1 s at the
//! shipped 512 records and 1200-byte budget — and it is a configuration value the
//! caller chooses with its eyes open.
//!
//! This crate performs no I/O and has no dependency beyond `mirage-wire`, so the
//! whole state machine is testable without a socket, a clock, or a peer.

use mirage_wire::{
    Adopted, AttachError, Carrier, Contiguous, Direction, EpochLedger, FrameError, Header, Kind,
    Overrun, PadPolicy, Padder, ReplayVerdict, ReplayWindow, SendRing, TrafficClass, HEADER_LEN,
    MAX_PAYLOAD_LEN,
};

/// Session parameters chosen once at setup.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Identifies the tunnel session across carriers.
    pub session_id: u64,
    /// Starting epoch. A resume keeps it; a rekey advances it by one.
    pub epoch: u16,
    /// Records the retransmit ring holds. `capacity * mtu / bitrate` is the
    /// outage it covers.
    pub ring_capacity: u64,
    /// Bits in the duplicate filter. Must be at least `ring_capacity`, because
    /// the sender may replay anything from its oldest unacknowledged record.
    pub replay_window: u64,
    /// Cap on out-of-order sequences held for the contiguous-delivery counter.
    pub max_ahead: usize,
    pub pad: PadPolicy,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            session_id: 0,
            epoch: 0,
            // 512 records. At a 1400-byte MTU that is 700 KiB and covers
            // 0.7 s at 8 Mbps — longer than this design ever intends to wait,
            // because the standby is opened before the active carrier dies.
            ring_capacity: 512,
            replay_window: 4096,
            max_ahead: 1024,
            pad: PadPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// The sequence counter hit its 62-bit ceiling; the session must rekey.
    Exhausted,
    /// The retransmit ring is full. See the module docs: this is a hard error.
    Overrun(Overrun),
    /// Payload plus padding exceeds what the length field can express.
    PayloadTooLarge { len: usize, max: usize },
    /// Padding was requested for a `Data` record.
    ///
    /// This layer does not parse IP headers, so it cannot tell the receiver
    /// where the real packet ends and the zero-fill begins. Bulk-record padding
    /// belongs to the transport layer, which has the inner IP total-length
    /// field in hand. Refusing here is better than emitting a record the peer
    /// would deliver with trailing zero bytes glued on.
    CannotPadData,
    /// A record with no payload, for a kind whose payload cannot be empty.
    ///
    /// The peer's frame decoder refuses these (`Kind::allows_empty`), and a record it
    /// refuses still owns a sequence number: the apply point stops there, the
    /// retransmit ring never lowers its floor, and a tunnel on a path that lost
    /// nothing reports a stall. Emitting one is therefore worse than failing here,
    /// where the caller can see the reason.
    EmptyPayload(Kind),
    /// The configuration cannot work.
    BadConfig(&'static str),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Exhausted => write!(f, "sequence đã cạn; cần rekey"),
            SessionError::Overrun(o) => write!(f, "ring tràn: {o}"),
            SessionError::PayloadTooLarge { len, max } => {
                write!(f, "payload {len} byte vượt {max}")
            }
            SessionError::CannotPadData => {
                write!(f, "không đệm record Data ở tầng này (cần header IP)")
            }
            SessionError::EmptyPayload(kind) => {
                write!(f, "record {kind:?} không được phép rỗng payload")
            }
            SessionError::BadConfig(s) => write!(f, "cấu hình sai: {s}"),
        }
    }
}

impl std::error::Error for SessionError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveError {
    Frame(FrameError),
    /// A different session. Not an attack necessarily — a stale connection from
    /// before a reconnect — but it must not be delivered.
    WrongSession {
        expected: u64,
        got: u64,
    },
    /// An epoch other than the current one. Its keys are gone (old) or have not
    /// been installed yet (new), so the bytes cannot be trusted either way.
    WrongEpoch {
        current: u16,
        got: u16,
    },
    /// A sequence so far ahead of everything seen that it cannot be loss.
    ///
    /// The sender issues sequences strictly in order and its retransmit ring is bounded,
    /// so the largest honest jump is one replay window. Past that the two sides are
    /// describing different sequence spaces. Nothing was remembered from the record: the
    /// window stays where it was, because moving it would classify every record still in
    /// flight as too old and drop live data. Treat it like
    /// [`WrongSession`](Self::WrongSession) — a carrier whose framing cannot be trusted.
    Desynchronised {
        /// Highest sequence accepted so far.
        high: u64,
        /// The sequence that claimed to be far beyond it.
        got: u64,
    },
}

impl std::fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReceiveError::Frame(e) => write!(f, "{e}"),
            ReceiveError::WrongSession { expected, got } => {
                write!(f, "record của session khác: cần {expected}, nhận {got}")
            }
            ReceiveError::WrongEpoch { current, got } => {
                write!(f, "epoch lệch: hiện tại {current}, nhận {got}")
            }
            ReceiveError::Desynchronised { high, got } => write!(
                f,
                "sequence vọt trước cả cửa sổ replay: cao nhất {high}, nhận {got}"
            ),
        }
    }
}

impl std::error::Error for ReceiveError {}

impl From<FrameError> for ReceiveError {
    fn from(e: FrameError) -> Self {
        ReceiveError::Frame(e)
    }
}

/// What the caller should do with a record it just sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    pub seq: u64,
    pub bytes: Vec<u8>,
}

/// What the receiver got out of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inbound<'a> {
    /// An application packet, in order of arrival. Deliver it to the TUN/stack.
    Data { seq: u64, payload: &'a [u8] },
    /// A control record: resume, carrier hint, rekey notice.
    Control { seq: u64, payload: &'a [u8] },
    /// Answer it so the peer can measure the path. Rate limited by the caller.
    Probe { seq: u64 },
    /// Nothing to deliver. Either a keepalive that carried no information, or a
    /// record already delivered.
    Ignored { seq: u64, reason: Ignored },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    /// The sender replayed it after a switch and the original arrived too.
    Duplicate,
    /// Padding below the window; the sender's ring cannot legitimately reach
    /// this far, so the peer is desynchronised or hostile.
    TooOld,
    /// Explicit keepalive padding.
    Padding,
}

/// Counters for diagnostics. Deliberately separate from the delivery path so a
/// metrics scrape cannot change behaviour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub records_sent: u64,
    pub records_received: u64,
    pub records_delivered: u64,
    pub duplicates_dropped: u64,
    pub too_old_dropped: u64,
    pub gaps_observed: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub replayed_on_switch: u64,
}

#[derive(Debug, Clone)]
pub struct Session {
    config: SessionConfig,
    ledger: EpochLedger,
    ring: SendRing,
    replay: ReplayWindow,
    contiguous: Contiguous,
    padder: Padder,
    active: Carrier,
    stats: Stats,
}

impl Session {
    pub fn new(config: SessionConfig) -> Result<Self, SessionError> {
        if config.ring_capacity == 0 {
            return Err(SessionError::BadConfig("ring_capacity phải > 0"));
        }
        if config.replay_window < config.ring_capacity {
            // A window smaller than the ring would reject legitimate replays
            // from the sender's oldest unacknowledged record as `TooOld`.
            return Err(SessionError::BadConfig(
                "replay_window phải >= ring_capacity",
            ));
        }
        config.pad.validate().map_err(SessionError::BadConfig)?;
        Ok(Self {
            ledger: EpochLedger::first(config.epoch),
            ring: SendRing::new(config.ring_capacity),
            replay: ReplayWindow::new(config.replay_window),
            contiguous: Contiguous::new(config.max_ahead),
            padder: Padder::new(config.pad),
            active: Carrier::Udp,
            stats: Stats::default(),
            config,
        })
    }

    pub fn session_id(&self) -> u64 {
        self.config.session_id
    }

    pub fn epoch(&self) -> u16 {
        self.ledger.current()
    }

    pub fn active_carrier(&self) -> Carrier {
        self.active
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn ring_len(&self) -> usize {
        self.ring.len()
    }

    /// Oldest sequence still held, i.e. the next one a retransmit would send.
    pub fn ring_base(&self) -> u64 {
        self.ring.base()
    }

    pub fn ring_bytes(&self) -> usize {
        self.ring.bytes()
    }

    /// How many records below the delivery point this session still accepts as
    /// new, i.e. the size of its duplicate filter.
    ///
    /// Advertised in an attach message so the peer knows how far back a replay
    /// may reach. Claiming more than the window actually holds would let the peer
    /// resend records this side then delivers a second time.
    pub fn replay_window(&self) -> u64 {
        self.config.replay_window
    }

    /// How many sequences ahead of the contiguous point this session is willing to
    /// remember as delivered. The caller's own reorder hold must stay inside it:
    /// see the engine's `the_reorder_hold_fits_inside_the_delivery_tracker`.
    pub fn max_ahead(&self) -> usize {
        self.config.max_ahead
    }

    /// Records that may still be issued before the ring fills.
    ///
    /// The ring is the bound on how much unacknowledged data the session keeps,
    /// and `issue` past its capacity is a hard error by design. This is the
    /// number the driver uses to pace itself: a loop that ignored it would fill
    /// the ring on a fast carrier and fail with `Overrun` — losing the tunnel,
    /// not just a record.
    pub fn send_capacity(&self) -> usize {
        self.ring.capacity().saturating_sub(self.ring.len() as u64) as usize
    }

    /// Highest sequence such that everything at or below it is finished with.
    ///
    /// "Finished with", not "delivered bytes to the application": a probe or a
    /// padding record owns a sequence and carries nothing, and this number is what
    /// the engine turns into an `Ack`, so it has to move past them or the peer's
    /// ring never does. `stats().records_delivered` is the counter for the other
    /// question.
    pub fn delivered_through(&self) -> Option<u64> {
        self.contiguous.delivered()
    }

    /// Build the next record for the current carrier.
    ///
    /// The record is retained in the ring until [`ack`](Self::ack) confirms it,
    /// so the caller may send the returned bytes, fail, and replay them from
    /// [`backlog`](Self::backlog) without asking this layer to rebuild anything.
    pub fn issue(&mut self, kind: Kind, payload: &[u8]) -> Result<Outbound, SessionError> {
        self.issue_inner(kind, payload, None)
    }

    /// Build a record whose *length* is chosen by the padding policy.
    ///
    /// See [`SessionError::CannotPadData`] for why `Data` is refused. `jitter`
    /// is supplied by the caller so this stays deterministic: a record replayed
    /// after a carrier switch must have the same size it had the first time, or
    /// the size becomes an observable signal that a switch happened.
    pub fn issue_padded(
        &mut self,
        kind: Kind,
        payload: &[u8],
        class: TrafficClass,
        jitter: u8,
    ) -> Result<Outbound, SessionError> {
        if kind == Kind::Data {
            return Err(SessionError::CannotPadData);
        }
        let target = self.padder.padded_len(class, payload.len(), jitter);
        // A policy that says "do not pad this class" answers with the real length, and
        // for an empty payload that answer is zero - which the peer's frame decoder
        // rejects for every kind except `Control` and `Probe`. Rejecting the record
        // here would be a keepalive that never goes out; growing it by one byte keeps
        // it legal and is invisible in the size distribution, because every other
        // record of that class is padded to a bucket anyway.
        let target = if payload.is_empty() && !kind.allows_empty() {
            target.max(1)
        } else {
            target
        };
        self.issue_inner(kind, payload, Some(target))
    }

    fn issue_inner(
        &mut self,
        kind: Kind,
        payload: &[u8],
        padded_to: Option<usize>,
    ) -> Result<Outbound, SessionError> {
        let padding = padded_to.unwrap_or(payload.len());
        let total = padding.max(payload.len());
        if total == 0 && !kind.allows_empty() {
            return Err(SessionError::EmptyPayload(kind));
        }
        if total > MAX_PAYLOAD_LEN {
            return Err(SessionError::PayloadTooLarge {
                len: total,
                max: MAX_PAYLOAD_LEN,
            });
        }
        // Room is asked for *before* the sequence is spent. A record that took a
        // sequence and then failed to be retained leaves the ring's `next` behind
        // the ledger, so the next `push` trips its own "sequence phải liên tục"
        // assertion: every debug build would panic at the moment the ring fills,
        // where the contract says it reports `Overrun` and keeps running.
        if self.ring.len() as u64 >= self.ring.capacity() {
            return Err(SessionError::Overrun(Overrun {
                seq: self.ring.next(),
                base: self.ring.base(),
                capacity: self.ring.capacity(),
            }));
        }
        let seq = self
            .ledger
            .take(Direction::Upstream)
            .map_err(|_| SessionError::Exhausted)?;

        let mut header = Header::new(
            kind,
            self.ledger.current(),
            self.config.session_id,
            seq,
            total,
        );
        if total > payload.len() {
            header.flags = header.flags.with(mirage_wire::Flags::PADDED);
        }
        // The sender still holds this record, so a duplicate of it is legal and
        // the receiver must be prepared to drop it. Telling the receiver that
        // is cheaper than making it infer.
        header.flags = header.flags.with(mirage_wire::Flags::REQUEUEABLE);

        let mut bytes = Vec::with_capacity(HEADER_LEN + total);
        header.encode_into(&mut bytes);
        bytes.extend_from_slice(payload);
        bytes.resize(HEADER_LEN + total, 0);

        self.ring.push(seq, &bytes).map_err(SessionError::Overrun)?;
        self.stats.records_sent = self.stats.records_sent.saturating_add(1);
        self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(bytes.len() as u64);
        Ok(Outbound { seq, bytes })
    }

    /// Confirm that the peer has received everything up to and including `seq`.
    pub fn ack(&mut self, seq: u64) {
        self.ring.ack_through(seq);
    }

    /// Move the session to `carrier` and return the records to re-send there.
    ///
    /// The returned records are byte-identical to what was sent before, which is
    /// what makes the replay safe: the receiver recognises the sequence numbers
    /// and drops the copies that already arrived.
    pub fn switch_to(&mut self, carrier: Carrier) -> Vec<(u64, Vec<u8>)> {
        self.active = carrier;
        let backlog = self.ring.drain_backlog();
        self.stats.replayed_on_switch = self
            .stats
            .replayed_on_switch
            .saturating_add(backlog.len() as u64);
        backlog
    }

    /// Whether the send ring holds nothing at all.
    pub fn ring_is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    /// The unacknowledged backlog, without changing the active carrier.
    pub fn backlog(&self) -> Vec<(u64, Vec<u8>)> {
        self.ring.drain_backlog()
    }

    /// The `limit` unacknowledged records starting at offset `skip`, for a
    /// retransmit.
    ///
    /// Byte-identical to what was sent the first time, with the original
    /// sequence numbers, because that is what makes the retransmit safe: the
    /// receiver's [`ReplayWindow`] recognises the
    /// sequence and drops the copy it already delivered. Rebuilding the records
    /// would produce new sequence numbers and deliver the bytes twice.
    ///
    /// Bounded by `limit` so one timeout cannot dump a whole ring onto a
    /// congested path; the caller retries on the next attempt.
    ///
    /// `skip` is what makes that retry able to finish. The acknowledgements that
    /// would move the ring's floor are themselves records, and they travel in the
    /// peer's *send* sequence — the direction that has its own hole. So a sender
    /// can sit on a backlog whose first hundred records the peer already delivered,
    /// while the one record the peer is actually waiting for is deeper in the ring.
    /// Always replaying the oldest `limit` then re-sends records that come back as
    /// duplicates and never reaches the hole: a permanent livelock, measured on
    /// loopback as both ends retransmitting the same 64 sequences for thirty
    /// seconds. Rotating `skip` covers the whole ring in
    /// `ceil(unacked / limit)` timeouts instead.
    pub fn retransmit_batch(&self, limit: usize, skip: usize) -> Vec<Vec<u8>> {
        self.ring
            .unacked()
            .skip(skip)
            .take(limit)
            .map(|(_, bytes)| bytes.to_vec())
            .collect()
    }

    /// The records with exactly these sequence numbers, for a retransmit the peer asked
    /// for by name.
    ///
    /// This is what turns a hole report ([`Control::Sack`](mirage_wire::Control::Sack))
    /// into one round trip instead of one timeout: the peer says which sequence it is
    /// missing and the answer is taken from anywhere in the ring, rather than walking to
    /// it from the front the way [`Self::retransmit_batch`] must.
    ///
    /// A sequence the ring no longer holds is simply absent from the result, which is the
    /// only honest answer: a record below the ack floor was released because it *was*
    /// delivered, and re-issuing it would spend a sequence the peer has already passed.
    ///
    /// `seqs` should be ascending — that is the order
    /// [`Sack::holes`](mirage_wire::ctrl::Sack::holes) yields — which lets one pass over the
    /// backlog answer the whole list. Out-of-order names still resolve, just not in one
    /// pass; a name repeated in one request is answered once, because the ring holds the
    /// record once and the peer needs it once.
    pub fn replay(&self, seqs: &[u64]) -> Vec<Vec<u8>> {
        let mut want = seqs.iter().copied().peekable();
        let mut out = Vec::with_capacity(seqs.len());
        for (seq, bytes) in self.ring.unacked() {
            loop {
                match want.peek().copied() {
                    None => return out,
                    // Already acknowledged, or never sent: nothing to give back.
                    Some(w) if w < seq => {
                        want.next();
                    }
                    Some(w) if w == seq => {
                        out.push(bytes.to_vec());
                        while want.peek().copied() == Some(seq) {
                            want.next();
                        }
                    }
                    Some(_) => break,
                }
            }
        }
        out
    }

    /// Adopt an epoch the peer announced.
    ///
    /// Continuing the current epoch is a resume and keeps the counters.
    /// Advancing by one is a rekey and resets them. Anything else is refused:
    /// the epoch is a key-derivation input, so letting the peer move it further
    /// than one step would let the peer choose key material.
    pub fn adopt_epoch(&mut self, epoch: u16) -> Result<Adopted, mirage_wire::EpochError> {
        let adopted = self.ledger.adopt(epoch)?;
        if adopted == Adopted::Advanced {
            // Records from the previous epoch can never be acknowledged now.
            self.ring.clear();
            // A rekey restarts both counters at zero, on both sides. The three
            // pieces of per-sequence state below are indexed by the *old*
            // epoch's numbers, so leaving them alone makes the new epoch
            // unusable: the sender's ring reports the fresh record 0 as already
            // acknowledged (and does not retain it for retransmit), while the
            // receiver classifies it as a duplicate and never advances delivery.
            // A rekey that silently wedges the tunnel is worse than no rekey at
            // all, so the reset is part of adopting the new epoch, not a caller
            // chore.
            self.ring.reset();
            self.replay.reset();
            self.contiguous.reset();
        }
        Ok(adopted)
    }

    /// Feed a record received from any carrier.
    pub fn receive<'a>(&mut self, record: &'a [u8]) -> Result<Inbound<'a>, ReceiveError> {
        // Decode without the session filter so a record from another session
        // produces `ReceiveError::WrongSession` (which says what is wrong)
        // rather than a generic frame error buried in `Frame`.
        let (header, payload, _used) = mirage_wire::frame::decode_one(record, None)?;

        if header.session_id != self.config.session_id {
            return Err(ReceiveError::WrongSession {
                expected: self.config.session_id,
                got: header.session_id,
            });
        }
        if header.epoch != self.ledger.current() {
            return Err(ReceiveError::WrongEpoch {
                current: self.ledger.current(),
                got: header.epoch,
            });
        }

        self.stats.records_received = self.stats.records_received.saturating_add(1);
        self.stats.bytes_received = self
            .stats
            .bytes_received
            .saturating_add(record.len() as u64);

        match self.replay.check(header.sequence) {
            ReplayVerdict::Duplicate => {
                self.stats.duplicates_dropped = self.stats.duplicates_dropped.saturating_add(1);
                return Ok(Inbound::Ignored {
                    seq: header.sequence,
                    reason: Ignored::Duplicate,
                });
            }
            ReplayVerdict::TooOld => {
                self.stats.too_old_dropped = self.stats.too_old_dropped.saturating_add(1);
                return Ok(Inbound::Ignored {
                    seq: header.sequence,
                    reason: Ignored::TooOld,
                });
            }
            ReplayVerdict::Gap { .. } => {
                self.stats.gaps_observed = self.stats.gaps_observed.saturating_add(1);
            }
            ReplayVerdict::Desynchronised { high, got } => {
                // Deliberately not counted as a drop and not remembered: the window is
                // left exactly where it was, so the records that are really still in
                // flight stay acceptable.
                return Err(ReceiveError::Desynchronised { high, got });
            }
            ReplayVerdict::First => {}
        }

        // Only a record that actually reached the application counts as
        // *delivered* in the stats. The contiguous point answers a different
        // question — "is this side done with the sequence" — and a probe or a
        // padding record is done with: it carries nothing, it will never carry
        // anything, and the receiver's reorder hold has already consumed the
        // sequence. Refusing to move the point past it freezes the acknowledgement,
        // which is what `delivered_through` becomes the moment the engine spends it
        // as an `Ack`: the peer keeps the record in its ring forever, the ring
        // fills, and the tunnel dies of `Overrun` on a path that lost nothing.
        // A padded record's payload is the message followed by zero-fill, and only the
        // message's own framing says where the real bytes end. Control messages do
        // say: a tag plus a body whose size the tag fixes. Stripping here is what
        // makes `pad_control` mean "harder to fingerprint" instead of "acknowledgements
        // stop arriving" — passing the filler through would make `Control::decode`
        // report trailing bytes, and a lost ack stalls the peer's ring.
        let payload =
            if header.kind == Kind::Control && header.flags.contains(mirage_wire::Flags::PADDED) {
                mirage_wire::Control::message_len(payload).map_or(payload, |len| &payload[..len])
            } else {
                payload
            };

        match header.kind {
            Kind::Data => {
                self.contiguous.accept(header.sequence);
                self.stats.records_delivered = self.stats.records_delivered.saturating_add(1);
                Ok(Inbound::Data {
                    seq: header.sequence,
                    payload,
                })
            }
            Kind::Control => {
                self.contiguous.accept(header.sequence);
                Ok(Inbound::Control {
                    seq: header.sequence,
                    payload,
                })
            }
            Kind::Probe => {
                self.contiguous.accept(header.sequence);
                Ok(Inbound::Probe {
                    seq: header.sequence,
                })
            }
            Kind::Padding => {
                self.contiguous.accept(header.sequence);
                Ok(Inbound::Ignored {
                    seq: header.sequence,
                    reason: Ignored::Padding,
                })
            }
        }
    }

    /// Turn an [`AttachError`] into something the caller can log. Exists so the
    /// session crate is the one obvious place that answers "is this attach
    /// acceptable", rather than each carrier re-deciding.
    pub fn attach_rejection(err: &AttachError) -> &'static str {
        match err {
            AttachError::BadTag => "attach tag sai",
            AttachError::NonceMismatch => "attach nonce không khớp",
            AttachError::StaleAttachSequence { .. } => "attach phát lại",
            AttachError::SequenceRegressed { .. } => "last_rx_seq lùi",
            _ => "attach không hợp lệ",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_wire::{Flags, WIRE_VERSION};

    fn cfg(id: u64) -> SessionConfig {
        SessionConfig {
            session_id: id,
            ..SessionConfig::default()
        }
    }

    fn pair(id: u64) -> (Session, Session) {
        (
            Session::new(cfg(id)).expect("sender"),
            Session::new(cfg(id)).expect("receiver"),
        )
    }

    #[test]
    fn a_record_roundtrips_and_delivers_once() {
        let (mut tx, mut rx) = pair(0xABCD);
        let out = tx.issue(Kind::Data, b"hello").expect("issue");
        match rx.receive(&out.bytes).expect("receive") {
            Inbound::Data { seq, payload } => {
                assert_eq!(seq, 0);
                assert_eq!(payload, b"hello");
            }
            other => panic!("phải là Data, nhận {other:?}"),
        }
        assert_eq!(rx.stats().records_delivered, 1);
        assert_eq!(rx.delivered_through(), Some(0));
    }

    #[test]
    fn switching_carriers_delivers_every_byte_exactly_once() {
        // The test the whole design exists for.
        //
        // 1. The sender emits 100 records. The receiver sees the first 40.
        // 2. The carrier dies before any ack arrives, so the sender still holds
        //    all 100 — it genuinely does not know which of them landed.
        // 3. It replays the whole ring on the other carrier.
        // 4. The receiver sees each of the first 40 twice and the other 60 once.
        //
        // Every payload must be delivered exactly once, in order, with no loss.
        let (mut tx, mut rx) = pair(7);

        let payloads: Vec<Vec<u8>> = (0..100u32)
            .map(|i| format!("packet-{i}").into_bytes())
            .collect();
        let mut sent = Vec::new();
        for p in &payloads {
            sent.push(tx.issue(Kind::Data, p).expect("issue"));
        }

        // The receiver gets the first 40 before the link dies.
        let mut delivered: Vec<Vec<u8>> = Vec::new();
        for out in sent.iter().take(40) {
            if let Inbound::Data { payload, .. } = rx.receive(&out.bytes).expect("recv") {
                delivered.push(payload.to_vec());
            }
        }
        assert_eq!(delivered.len(), 40);

        // No ack reached the sender, so its ring still holds everything.
        let backlog = tx.switch_to(Carrier::Tcp);
        assert_eq!(backlog.len(), 100, "không có ack thì ring phải giữ tất cả");

        let mut duplicates = 0;
        for (_seq, bytes) in backlog {
            match rx.receive(&bytes).expect("recv") {
                Inbound::Data { payload, .. } => delivered.push(payload.to_vec()),
                Inbound::Ignored {
                    reason: Ignored::Duplicate,
                    ..
                } => duplicates += 1,
                other => panic!("nhận {other:?}"),
            }
        }

        assert_eq!(duplicates, 40, "40 bản gửi lại phải bị lọc");
        assert_eq!(
            delivered.len(),
            100,
            "phải giao đúng 100 gói, nhận {}",
            delivered.len()
        );
        assert_eq!(delivered, payloads, "thứ tự và nội dung phải nguyên vẹn");
        assert_eq!(rx.stats().duplicates_dropped, 40);
    }

    #[test]
    fn a_partial_ack_means_only_the_unacked_tail_replays() {
        // The other ordering: an ack for the first 40 did arrive before the
        // switch. Then those 40 must *not* be re-sent, and the receiver must see
        // only the 60 it is missing.
        let (mut tx, mut rx) = pair(8);
        let mut sent = Vec::new();
        for i in 0..100u8 {
            sent.push(tx.issue(Kind::Data, &[i]).expect("issue"));
        }
        for out in sent.iter().take(40) {
            rx.receive(&out.bytes).expect("recv");
        }
        tx.ack(39);

        let backlog = tx.switch_to(Carrier::Tcp);
        assert_eq!(backlog.len(), 60);
        assert_eq!(backlog[0].0, 40, "bản ghi lại phải bắt đầu từ 40");

        let mut got = Vec::new();
        for (_seq, bytes) in backlog {
            match rx.receive(&bytes).expect("recv") {
                Inbound::Data { payload, .. } => got.push(payload[0]),
                other => panic!("phần chưa ack không được là trùng: {other:?}"),
            }
        }
        assert_eq!(got, (40..100u8).collect::<Vec<_>>());
        assert_eq!(rx.delivered_through(), Some(99));
    }

    #[test]
    fn a_replay_that_arrives_after_the_ack_is_still_one_packet() {
        // The nastier ordering: the ack and the duplicate cross each other. The
        // sender has already forgotten the record, but the copy it sent before
        // the ack is still in the network and arrives late.
        let (mut tx, mut rx) = pair(11);
        let out = tx.issue(Kind::Data, b"once").expect("issue");
        let stale_copy = out.bytes.clone();

        // Delivered, acknowledged, forgotten.
        assert!(matches!(
            rx.receive(&out.bytes).expect("recv"),
            Inbound::Data { .. }
        ));
        tx.ack(0);
        assert_eq!(tx.ring_len(), 0);

        // The duplicate still shows up.
        match rx.receive(&stale_copy).expect("recv") {
            Inbound::Ignored {
                reason: Ignored::Duplicate,
                ..
            } => {}
            other => panic!("phải bị lọc là Duplicate, nhận {other:?}"),
        }
        assert_eq!(rx.stats().records_delivered, 1);
    }

    #[test]
    fn the_ring_refuses_to_evict_and_says_so() {
        let mut cfg = cfg(1);
        cfg.ring_capacity = 4;
        cfg.replay_window = 64;
        let mut s = Session::new(cfg).expect("session");
        for i in 0..4 {
            s.issue(Kind::Data, &[i as u8; 8]).expect("issue");
        }
        match s.issue(Kind::Data, b"overflow") {
            Err(SessionError::Overrun(Overrun {
                seq,
                base,
                capacity,
            })) => {
                assert_eq!(seq, 4);
                assert_eq!(base, 0);
                assert_eq!(capacity, 4);
            }
            other => panic!("phải là Overrun, nhận {other:?}"),
        }
        // Nothing was silently discarded to make room.
        assert_eq!(s.ring_len(), 4);
    }

    #[test]
    fn a_refused_record_costs_no_sequence() {
        // The half of `Overrun` that the test above cannot see: what happens on
        // the *next* issue. Spending a sequence and then failing to retain the
        // record put the ring's `next` one behind the ledger, and `push` asserts
        // the two agree — so a debug build panicked exactly when the ring filled,
        // which is every test run and every developer's local node.
        let mut cfg = cfg(1);
        cfg.ring_capacity = 2;
        cfg.replay_window = 64;
        let mut s = Session::new(cfg).expect("session");
        s.issue(Kind::Data, b"a").expect("first");
        s.issue(Kind::Data, b"b").expect("second");
        assert!(matches!(
            s.issue(Kind::Data, b"c"),
            Err(SessionError::Overrun(_))
        ));
        assert!(matches!(
            s.issue(Kind::Data, b"d"),
            Err(SessionError::Overrun(_))
        ));
        s.ack(0);
        let out = s
            .issue(Kind::Data, b"e")
            .expect("phải issue được sau khi có chỗ");
        assert_eq!(out.seq, 2, "hai lần từ chối không được đốt hai sequence");
        assert_eq!(s.ring_len(), 2);
    }

    #[test]
    fn a_window_smaller_than_the_ring_is_refused_at_construction() {
        // Otherwise the sender's oldest unacknowledged record would replay into
        // a receiver window that already classified it as TooOld, and the
        // "lossless" claim would quietly become false.
        let cfg = SessionConfig {
            ring_capacity: 512,
            replay_window: 128,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(cfg), Err(SessionError::BadConfig(_))));
    }

    #[test]
    fn a_record_beyond_the_window_costs_the_window_nothing() {
        // Nhận một bước nhảy lớn hơn chính cửa sổ buộc window dọn sạch bitfield, và mọi
        // record *đang thực sự bay* bị xếp loại TooOld — rơi dữ liệu sống, với triệu chứng
        // duy nhất là một bộ đếm tăng lên. Trả lỗi thì cửa sổ ở nguyên chỗ cũ và loop nhận
        // được một cái tên để báo.
        let (mut tx, mut rx) = (
            Session::new(cfg(7)).expect("sender"),
            Session::new(SessionConfig {
                ring_capacity: 64,
                replay_window: 128,
                ..cfg(7)
            })
            .expect("receiver"),
        );
        let first = tx.issue(Kind::Data, b"zero").expect("issue").bytes;
        rx.receive(&first).expect("record đầu tiên");

        let far = raw_record(Kind::Data, 7, 10_000, b"far");
        assert!(
            matches!(
                rx.receive(&far),
                Err(ReceiveError::Desynchronised {
                    high: 0,
                    got: 10_000
                })
            ),
            "phải là Desynchronised"
        );
        assert_eq!(
            rx.stats().records_delivered,
            1,
            "record bị từ chối không được tính là đã giao"
        );
        // Cửa sổ còn nguyên, nên phần đang bay thật vẫn vào được.
        let second = tx.issue(Kind::Data, b"one").expect("issue").bytes;
        match rx.receive(&second).expect("seq 1 phải còn nhận được") {
            Inbound::Data { seq, payload } => {
                assert_eq!(seq, 1);
                assert_eq!(payload, b"one");
            }
            other => panic!("phải là Data, nhận {other:?}"),
        }
    }

    /// A record built by hand, with a sequence the sender's own ledger would never issue.
    fn raw_record(kind: Kind, session_id: u64, seq: u64, payload: &[u8]) -> Vec<u8> {
        let header = Header::new(kind, 0, session_id, seq, payload.len());
        let mut bytes = Vec::with_capacity(HEADER_LEN + payload.len());
        header.encode_into(&mut bytes);
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn a_record_from_another_session_is_not_delivered() {
        let (mut tx, mut rx) = pair(1);
        let mut other = Session::new(cfg(2)).expect("other");
        let out = other.issue(Kind::Data, b"not yours").expect("issue");
        assert!(matches!(
            rx.receive(&out.bytes),
            Err(ReceiveError::WrongSession { .. })
        ));
        assert_eq!(rx.stats().records_delivered, 0);
        let _ = tx.issue(Kind::Data, b"mine");
    }

    #[test]
    fn a_record_from_a_stale_epoch_is_not_delivered() {
        let (mut tx, mut rx) = pair(1);
        let old = tx.issue(Kind::Data, b"pre-rekey").expect("issue");
        // The sender rekeys; the receiver follows.
        tx.adopt_epoch(1).expect("rekey");
        rx.adopt_epoch(1).expect("rekey");
        assert!(matches!(
            rx.receive(&old.bytes),
            Err(ReceiveError::WrongEpoch { current: 1, got: 0 })
        ));
        assert_eq!(rx.stats().records_delivered, 0);
    }

    #[test]
    fn a_rekey_clears_the_ring_because_old_acks_cannot_arrive() {
        let (mut tx, _rx) = pair(1);
        tx.issue(Kind::Data, b"a").expect("issue");
        assert_eq!(tx.ring_len(), 1);
        tx.adopt_epoch(1).expect("rekey");
        assert_eq!(
            tx.ring_len(),
            0,
            "record của epoch cũ không thể được ack nữa"
        );
    }

    #[test]
    fn a_rekey_restarts_the_receiver_not_only_the_sender() {
        // A rekey restarts both sequence counters at zero. The receiver keeps a
        // replay window high-water mark and a contiguous point indexed by the
        // *old* epoch's numbers, so without a reset the new epoch's record 0 is
        // classified as a duplicate (or too old) and delivery never advances
        // again - the tunnel carries nothing after a rekey.
        let (mut tx, mut rx) = pair(1);
        for i in 0..5u8 {
            let out = tx.issue(Kind::Data, &[i]).expect("issue");
            rx.receive(&out.bytes).expect("recv");
        }
        tx.adopt_epoch(1).expect("rekey tx");
        rx.adopt_epoch(1).expect("rekey rx");

        let out = tx.issue(Kind::Data, b"after").expect("issue sau rekey");
        assert_eq!(out.seq, 0, "counter phải khởi động lại sau rekey");
        match rx.receive(&out.bytes).expect("recv") {
            Inbound::Data { seq: 0, payload } => assert_eq!(payload, b"after"),
            other => panic!("record của epoch mới bị chặn: {other:?}"),
        }
        assert_eq!(rx.delivered_through(), Some(0));
    }

    #[test]
    fn a_record_issued_after_a_rekey_is_retained_for_retransmit() {
        // The ring is indexed by sequence too: after `clear` it still points at
        // the old epoch's high-water mark, so the new epoch's record 0 looks
        // "already acknowledged" and is returned to the caller but never kept.
        // It then cannot be replayed when the carrier switches.
        let (mut tx, _rx) = pair(1);
        tx.issue(Kind::Data, b"old").expect("issue");
        tx.adopt_epoch(1).expect("rekey");
        tx.issue(Kind::Data, b"new").expect("issue");
        assert_eq!(tx.ring_len(), 1, "record epoch mới phải nằm trong ring");
        assert_eq!(tx.retransmit_batch(8, 0).len(), 1);
    }

    #[test]
    fn a_named_hole_is_answered_from_anywhere_in_the_ring() {
        // The timeout path can only walk the backlog from its front, so a hole behind a
        // hundred unacknowledged records waits for the passes in front of it. A hole named
        // by the peer must be answered by direct lookup instead, and that is what turns
        // recovery from one timeout into one round trip.
        let (mut tx, _rx) = pair(1);
        for i in 0..8u8 {
            tx.issue(Kind::Data, &[b'r', i]).expect("issue");
        }
        tx.ack(2);
        assert_eq!(tx.ring_len(), 5, "ring còn lại 3..=7");

        let got = tx.replay(&[5, 7]);
        assert_eq!(got.len(), 2, "đúng hai record được gọi tên");
        let mut found = Vec::new();
        for bytes in &got {
            let (h, _, _) = mirage_wire::frame::decode_one(bytes, None).expect("decode");
            found.push(h.sequence);
        }
        assert_eq!(found, vec![5, 7], "sai sequence là phát lại nhầm record");

        // Below the floor the record was released *because it arrived*, so there is nothing
        // to send back; past the ring the peer is naming a record that was never issued.
        assert!(tx.replay(&[0, 1, 2]).is_empty(), "ack rồi thì không còn gì");
        assert!(tx.replay(&[8, 99]).is_empty(), "không có record đó để phát");
        assert!(tx.replay(&[]).is_empty(), "không hỏi thì không trả");
        assert_eq!(
            tx.replay(&[4, 4, 6]).len(),
            2,
            "một lỗ lặp lại chỉ xin về một lần"
        );
    }

    #[test]
    fn an_epoch_jump_is_refused_because_it_chooses_keys() {
        let (mut tx, _rx) = pair(1);
        assert!(tx.adopt_epoch(5).is_err(), "nhảy 5 epoch phải bị từ chối");
        assert_eq!(tx.epoch(), 0);
        assert!(tx.adopt_epoch(1).is_ok());
    }

    #[test]
    fn a_resume_keeps_the_sequence_running() {
        // The peer already accepted 0 and 1. Restarting at 0 after a switch
        // would be indistinguishable from a replay attack.
        let (mut tx, mut rx) = pair(1);
        let a = tx.issue(Kind::Data, b"a").expect("issue");
        let b = tx.issue(Kind::Data, b"b").expect("issue");
        assert_eq!(a.seq, 0);
        assert_eq!(b.seq, 1);
        rx.receive(&a.bytes).expect("recv");
        rx.receive(&b.bytes).expect("recv");

        tx.switch_to(Carrier::Tcp);
        let c = tx.issue(Kind::Data, b"c").expect("issue");
        assert_eq!(c.seq, 2, "sequence không được khởi động lại");
        assert!(matches!(
            rx.receive(&c.bytes).expect("recv"),
            Inbound::Data { seq: 2, .. }
        ));
    }

    #[test]
    fn padding_makes_a_control_record_a_non_constant_size() {
        let (_tx, _rx) = pair(1);
        let mut s = Session::new(cfg(1)).expect("session");
        let mut sizes = std::collections::BTreeSet::new();
        for jitter in 0..8u8 {
            let out = s
                .issue_padded(Kind::Control, b"resume", TrafficClass::Control, jitter)
                .expect("issue");
            sizes.insert(out.bytes.len());
        }
        assert!(
            sizes.len() > 1,
            "control record vẫn cố định kích thước: {sizes:?}"
        );
        assert!(sizes.iter().all(|n| n > &HEADER_LEN));
    }

    #[test]
    fn padding_a_data_record_is_refused_rather_than_guessed() {
        // This layer cannot know where the IP packet ends, so it refuses
        // instead of emitting a record the peer would deliver with trailing
        // zeros appended to a packet.
        let mut s = Session::new(cfg(1)).expect("session");
        assert_eq!(
            s.issue_padded(Kind::Data, b"ip", TrafficClass::Bulk, 0),
            Err(SessionError::CannotPadData)
        );
        assert_eq!(s.stats().records_sent, 0, "không được tiêu sequence");
    }

    #[test]
    fn a_padded_record_is_marked_and_zero_filled() {
        let mut s = Session::new(cfg(1)).expect("session");
        let out = s
            .issue_padded(Kind::Control, b"x", TrafficClass::Control, 1)
            .expect("issue");
        let (h, payload, _) = mirage_wire::frame::decode_one(&out.bytes, None).expect("decode");
        assert!(h.flags.contains(Flags::PADDED));
        assert!(h.flags.contains(Flags::REQUEUEABLE));
        assert!(payload.len() > 1);
        assert_eq!(payload[0], b'x');
        assert!(payload[1..].iter().all(|b| *b == 0), "phần đệm phải là 0");
    }

    #[test]
    fn every_record_carries_the_session_id_and_current_epoch() {
        let mut s = Session::new(SessionConfig {
            session_id: 0xDEAD_BEEF_CAFE,
            epoch: 3,
            ..SessionConfig::default()
        })
        .expect("session");
        let out = s.issue(Kind::Data, b"x").expect("issue");
        let (h, _, _) = mirage_wire::frame::decode_one(&out.bytes, None).expect("decode");
        assert_eq!(h.session_id, 0xDEAD_BEEF_CAFE);
        assert_eq!(h.epoch, 3);
        assert_eq!(h.version_display(), WIRE_VERSION);
    }

    #[test]
    fn a_probe_is_answered_separately_from_data() {
        let (mut tx, mut rx) = pair(1);
        let probe = tx.issue(Kind::Probe, b"").expect("probe");
        assert!(matches!(
            rx.receive(&probe.bytes).expect("recv"),
            Inbound::Probe { seq: 0 }
        ));
        // A probe delivers no packet, so it must not claim delivery in the stats —
        // but it does own sequence 0 and the receiver is done with it, so the point
        // the engine acks with has to move. Otherwise a probe wedges the tunnel.
        assert_eq!(rx.stats().records_delivered, 0);
        assert_eq!(rx.delivered_through(), Some(0));
    }

    #[test]
    fn a_record_that_carries_nothing_does_not_freeze_the_ack_point() {
        // The trap: sequence 1 is keepalive padding, so the application never sees
        // it. If the contiguous point refused to pass it, every later acknowledgement
        // would name sequence 0, the peer's ring floor would never move, and 512
        // records later the session dies of `Overrun` with nothing lost.
        let (mut tx, mut rx) = pair(1);
        let first = tx.issue(Kind::Data, b"a").expect("data");
        let pad = tx
            .issue_padded(Kind::Padding, b"", TrafficClass::Idle, 1)
            .expect("padding");
        let last = tx.issue(Kind::Data, b"b").expect("data");
        rx.receive(&first.bytes).expect("recv");
        assert_eq!(
            rx.receive(&pad.bytes).expect("recv"),
            Inbound::Ignored {
                seq: 1,
                reason: Ignored::Padding
            }
        );
        rx.receive(&last.bytes).expect("recv");
        assert_eq!(rx.delivered_through(), Some(2), "phải ack tới record cuối");
        assert_eq!(
            rx.stats().records_delivered,
            2,
            "padding không phải dữ liệu"
        );
    }

    #[test]
    fn a_keepalive_padding_record_is_ignored() {
        let mut s = Session::new(cfg(1)).expect("session");
        let out = s
            .issue_padded(Kind::Padding, b"", TrafficClass::Idle, 2)
            .expect("issue");
        assert_eq!(
            s.receive(&out.bytes).expect("recv"),
            Inbound::Ignored {
                seq: 0,
                reason: Ignored::Padding
            }
        );
    }

    #[test]
    fn an_oversized_payload_is_refused_before_allocating_it() {
        let mut s = Session::new(cfg(1)).expect("session");
        let big = vec![0u8; MAX_PAYLOAD_LEN + 1];
        match s.issue(Kind::Data, &big) {
            Err(SessionError::PayloadTooLarge { len, max }) => {
                assert_eq!(len, MAX_PAYLOAD_LEN + 1);
                assert_eq!(max, MAX_PAYLOAD_LEN);
            }
            other => panic!("phải là PayloadTooLarge, nhận {other:?}"),
        }
    }

    #[test]
    fn a_gap_is_counted_and_the_later_packet_is_still_delivered() {
        // Out-of-order arrival on a datagram carrier is normal, not corruption.
        // The tunnel delivers it and records that a hole existed; it does not
        // hold the packet waiting for the hole, because for voice that wait
        // *is* the failure.
        let (mut tx, mut rx) = pair(1);
        let a = tx.issue(Kind::Data, b"a").expect("issue");
        let b = tx.issue(Kind::Data, b"b").expect("issue");
        let c = tx.issue(Kind::Data, b"c").expect("issue");

        rx.receive(&a.bytes).expect("recv");
        // b is lost; c arrives.
        assert!(matches!(
            rx.receive(&c.bytes).expect("recv"),
            Inbound::Data { payload, .. } if payload == b"c"
        ));
        assert_eq!(rx.stats().gaps_observed, 1);
        // Delivery is stuck at a until b shows up — that is what the counter is
        // for: diagnostics must not report 3 delivered when 1 hole exists.
        assert_eq!(rx.delivered_through(), Some(0));

        rx.receive(&b.bytes).expect("recv");
        assert_eq!(rx.delivered_through(), Some(2));
    }

    #[test]
    fn a_record_below_the_window_is_reported_as_too_old() {
        let mut cfg = cfg(1);
        cfg.replay_window = 64;
        cfg.ring_capacity = 64;
        let mut rx = Session::new(cfg.clone()).expect("rx");
        let mut tx = Session::new(cfg).expect("tx");

        let first = tx.issue(Kind::Data, b"ancient").expect("issue");
        // Push the receiver's window far past it. The sender is acked as it goes
        // (a healthy carrier), so its ring never overflows — the point of this
        // test is the receiver's window, not the sender's memory.
        for _ in 0..200 {
            let out = tx.issue(Kind::Data, b"filler").expect("issue");
            let _ = rx.receive(&out.bytes);
            tx.ack(out.seq);
        }
        match rx.receive(&first.bytes).expect("recv") {
            Inbound::Ignored {
                reason: Ignored::TooOld,
                ..
            } => {}
            other => panic!("phải là TooOld, nhận {other:?}"),
        }
        assert_eq!(rx.stats().too_old_dropped, 1);
    }

    #[test]
    fn the_documented_83_percent_case_is_actually_lossless() {
        // A/B against the naive design: if the session reset its sequence after
        // a switch, the receiver would see seq 0 again with an old window and
        // drop the new records as duplicates. That is the "83% delivered" bug.
        let (mut tx, mut rx) = pair(9);
        let mut delivered = Vec::new();
        for i in 0..10u8 {
            let out = tx.issue(Kind::Data, &[i]).expect("issue");
            if let Inbound::Data { payload, .. } = rx.receive(&out.bytes).expect("recv") {
                delivered.push(payload[0]);
            }
        }
        // Switch and keep sending fresh (never-sent) records.
        tx.switch_to(Carrier::Tcp);
        for i in 10..20u8 {
            let out = tx.issue(Kind::Data, &[i]).expect("issue");
            match rx.receive(&out.bytes).expect("recv") {
                Inbound::Data { payload, .. } => delivered.push(payload[0]),
                other => panic!("record mới bị coi là trùng: {other:?}"),
            }
        }
        assert_eq!(delivered, (0..20u8).collect::<Vec<_>>());
    }

    #[test]
    fn stats_add_up() {
        let (mut tx, mut rx) = pair(1);
        let a = tx.issue(Kind::Data, b"a").expect("issue");
        let _ = tx.issue(Kind::Data, b"b").expect("issue");
        rx.receive(&a.bytes).expect("recv");
        rx.receive(&a.bytes).expect("recv");

        let s = rx.stats();
        assert_eq!(s.records_received, 2);
        assert_eq!(s.records_delivered, 1);
        assert_eq!(s.duplicates_dropped, 1);
        assert_eq!(s.bytes_received, (a.bytes.len() * 2) as u64);
        assert_eq!(tx.stats().records_sent, 2);
    }

    #[test]
    fn a_zero_capacity_ring_is_a_configuration_error() {
        assert!(matches!(
            Session::new(SessionConfig {
                ring_capacity: 0,
                ..SessionConfig::default()
            }),
            Err(SessionError::BadConfig(_))
        ));
    }

    /// Padding a control record is only safe if the receiver can find the end of the
    /// message inside it. It can — a control message is a tag plus a body whose length
    /// the tag fixes — but only because `Session::receive` cuts the payload there.
    /// Without that cut the filler reaches `Control::decode`, every ack is "malformed",
    /// the sender's ring floor never moves, and `pad_control = true` (the default) turns
    /// a privacy knob into an outage.
    #[test]
    fn a_padded_control_record_still_delivers_its_message() {
        let (mut tx, mut rx) = pair(1);
        let ack = mirage_wire::Control::Ack { through: 7 }.encode();
        let out = tx
            .issue_padded(Kind::Control, &ack, TrafficClass::Control, 3)
            .expect("issue");
        assert!(out.bytes.len() > HEADER_LEN + ack.len(), "phải có đệm");

        let inbound = rx.receive(&out.bytes).expect("receive");
        let seq = match inbound {
            Inbound::Control { seq, payload } => {
                assert_eq!(
                    mirage_wire::Control::decode(payload),
                    Ok(mirage_wire::Control::Ack { through: 7 }),
                    "đệm phải bị cắt trước khi giao payload"
                );
                seq
            }
            other => panic!("phải là Control, nhận {other:?}"),
        };
        assert_eq!(rx.delivered_through(), Some(seq));
    }

    /// A `Padding` record with no payload is rejected by the peer's frame decoder, so
    /// issuing one costs a sequence number that can never be applied: the apply point
    /// stops, acks stop advancing, and the tunnel stalls on a path that lost nothing.
    /// The keepalive is exactly that record, so the session has to make it legal rather
    /// than emit it illegal.
    #[test]
    fn a_keepalive_is_still_a_legal_record_when_its_class_is_not_padded() {
        let mut tx = Session::new(SessionConfig {
            session_id: 1,
            pad: PadPolicy {
                pad_idle: false,
                ..PadPolicy::default()
            },
            ..SessionConfig::default()
        })
        .expect("session");
        let mut rx = Session::new(cfg(1)).expect("peer");

        let out = tx
            .issue_padded(Kind::Padding, b"", TrafficClass::Idle, 0)
            .expect("issue");
        let data = tx.issue(Kind::Data, b"after").expect("issue");
        rx.receive(&out.bytes).expect("padding phải giải mã được");
        match rx.receive(&data.bytes).expect("recv") {
            Inbound::Data { payload, .. } => assert_eq!(payload, b"after"),
            other => panic!("phải là Data, nhận {other:?}"),
        }
        assert_eq!(
            rx.delivered_through(),
            Some(1),
            "record đệm rỗng không được chặn điểm ack"
        );
    }

    /// The same illegal record reached a different way: a caller asking for an empty
    /// payload of a kind that cannot be empty. Refusing without spending a sequence is
    /// the only answer that leaves the session usable.
    #[test]
    fn an_empty_record_is_refused_without_consuming_a_sequence() {
        let mut s = Session::new(cfg(1)).expect("session");
        assert_eq!(
            s.issue(Kind::Data, b""),
            Err(SessionError::EmptyPayload(Kind::Data))
        );
        assert_eq!(
            s.issue(Kind::Padding, b""),
            Err(SessionError::EmptyPayload(Kind::Padding))
        );
        assert_eq!(s.stats().records_sent, 0, "không được tiêu sequence");
        // And the kinds that are legitimately empty still work.
        assert!(s.issue(Kind::Probe, b"").is_ok());
        assert!(s
            .issue(
                Kind::Control,
                &mirage_wire::Control::Ack { through: 1 }.encode()
            )
            .is_ok());
    }

    // Helper used only by one test above; keeps the assertion about the wire
    // version honest without importing `mirage_wire` at module scope twice.
    trait VersionDisplay {
        fn version_display(&self) -> u8;
    }

    impl VersionDisplay for Header {
        fn version_display(&self) -> u8 {
            let encoded = self.encode();
            encoded[0]
        }
    }
}
