//! Resume: moving a live tunnel onto a different carrier without losing bytes.
//!
//! # The claim this module has to keep
//!
//! > a switch from QUIC/UDP to TLS/TCP in the middle of a download loses no
//! > application byte and delivers no byte twice.
//!
//! [`mirage_session`] provides the state that makes that possible (a retransmit
//! ring, a replay window, a sequence that never restarts). What it cannot
//! provide is *authority*: a second carrier is a second TLS connection, and TLS
//! only says which server is on the other end, not which tunnel that connection
//! wants to join. Without a proof, the server would have to treat the new
//! connection as a brand-new session, which is the outcome the design exists to
//! avoid.
//!
//! # The proof
//!
//! Both peers derive an attach key from the *first* carrier's TLS exporter
//! ([`Link::attach_key`]) and keep it. The
//! new carrier sends a 70-byte [`Attach`] message MACed with that key, and the
//! peer answers with the same message, echoing a nonce the initiator chose. That
//! is the whole exchange: two records, no new handshake, no second key schedule.
//!
//! # Why the two records are out of band
//!
//! They are *not* issued through the shared [`Session`], and their sequence
//! numbers come from the attach counter rather than the session's ledger.
//!
//! A record issued through the session consumes a sequence, and the sender is
//! then obliged to have it accounted for on the receiving side: the receiver's
//! contiguous-delivery point stops at the first sequence it never saw, its acks
//! stop advancing, and the sender's ring fills and dies of `Overrun`. The attach
//! records are handled by code outside the session — a registry lookup on the
//! responder, a nonce check on the initiator — so they must not consume session
//! sequences at all. Getting this backwards does not fail the resume; it fails
//! the tunnel a few hundred records *after* a resume that looked successful.
//!
//! The same reasoning is why `Kind::Control`'s `Resume`/`ResumeOk` pair is not
//! used here: those messages describe a resume, they do not authorise one. The
//! MAC is the authorisation, so the MAC has to be the message that decides.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mirage_session::Session;
use mirage_transport::{attach::AttachMac, Link};
use mirage_wire::attach::{AttachGuard, NONCE_LEN};
use mirage_wire::{
    Attach, AttachCarrier, AttachError, AttachKind, Carrier, Control, Header, Kind, HEADER_LEN,
};
use tokio::sync::{mpsc, oneshot};

/// How long the initiator waits for the peer's attach response.
///
/// Matched to the carrier policy's switch deadline: opening the standby takes a
/// round trip, so a response that arrives after this is too late to be useful —
/// the policy has already moved on, and a link handed over late would be a link
/// nobody is reading.
pub const RESUME_TIMEOUT: Duration = Duration::from_millis(2500);

/// First `attach_seq` value.
///
/// Zero is skipped so "no attach yet" and "the first attach" are different
/// numbers, and a peer that has never seen an attach can say so without the two
/// cases colliding.
pub const FIRST_ATTACH_SEQ: u32 = 1;

/// What was wrong with a requested carrier swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwapError {
    /// A swap is already in flight. The caller must wait for the first answer:
    /// two concurrent handshakes on one session make the attach sequence
    /// non-monotonic, which the peer is entitled to read as an attack.
    InProgress,
    /// The tunnel was never given an attach key, so it cannot prove anything to
    /// the peer. Reporting that is better than silently reconnecting, because
    /// "reconnected" would mean the application's streams were gone.
    NotConfigured,
    /// The peer answered with something that did not verify, or answered with a
    /// message this side had no reason to accept.
    Refused(String),
    /// The new carrier died during the exchange.
    Link(String),
    /// No answer inside [`RESUME_TIMEOUT`].
    Timeout,
    /// The loop is stopping, so nobody will adopt the carrier.
    Closing,
}

impl std::fmt::Display for SwapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SwapError::InProgress => write!(f, "một carrier swap đang chạy"),
            SwapError::NotConfigured => write!(f, "phiên không có attach key"),
            SwapError::Refused(s) => write!(f, "peer từ chối attach: {s}"),
            SwapError::Link(s) => write!(f, "carrier mới hỏng: {s}"),
            SwapError::Timeout => write!(f, "hết thời gian chờ attach response"),
            SwapError::Closing => write!(f, "loop đang dừng"),
        }
    }
}

impl std::error::Error for SwapError {}

impl From<AttachError> for SwapError {
    fn from(e: AttachError) -> Self {
        SwapError::Refused(e.to_string())
    }
}

/// A carrier handed to a running loop, to be adopted after the attach exchange.
pub struct SwapRequest {
    /// The new carrier, already connected.
    pub link: Box<dyn Link>,
    /// The peer's verified attach request, when *this* side is the responder.
    /// `None` means this side initiates: send a request, wait for the answer.
    pub verified: Option<Attach>,
    /// Where the outcome goes. A dropped receiver means the caller gave up,
    /// which does not change what the loop should do.
    pub reply: oneshot::Sender<Result<Carrier, SwapError>>,
}

/// A carrier that passed the attach exchange and can be adopted.
pub struct Adopted {
    pub link: Box<dyn Link>,
    pub carrier: Carrier,
    /// The highest sequence the peer said it had received. Logged, not acted on:
    /// the session's counters never restart, which is the whole point of the
    /// ring, so a hint from the peer cannot move them.
    pub peer_last_rx: u64,
    /// The original caller's channel, carried along so the loop answers it once
    /// the swap is real rather than when the handshake merely looked good.
    pub reply: oneshot::Sender<Result<Carrier, SwapError>>,
}

/// Outcome of the initiator's handshake task.
pub enum Handshake {
    Ready(Adopted),
    Failed(SwapError),
}

/// `Carrier` as its wire number, for the attach message.
pub fn attach_carrier(carrier: Carrier) -> AttachCarrier {
    match carrier {
        Carrier::Udp => AttachCarrier::Udp,
        Carrier::Tcp => AttachCarrier::Tcp,
    }
}

/// Build a control record carrying one attach message, outside the session.
///
/// `sequence` is the attach counter, deliberately not a session sequence — see
/// the module's note on out-of-band records. `flags` stays zero: the sender does
/// not hold this record anywhere, so a receiver must not expect a duplicate of
/// it, and the `REQUEUEABLE` bit would claim otherwise.
pub fn seal_attach(
    mac: &AttachMac,
    msg: &Attach,
    session_id: u64,
    epoch: u16,
    sequence: u64,
) -> Vec<u8> {
    let payload = Control::Attach { msg: mac.seal(msg) }.encode();
    let header = Header::new(Kind::Control, epoch, session_id, sequence, payload.len());
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    header.encode_into(&mut out);
    out.extend_from_slice(&payload);
    out
}

/// Parse a record as an attach message and check its tag.
///
/// `expect_session` is what the record's header must name. `expect_kind` decides
/// whether this side is waiting for a request (responder) or a response
/// (initiator): accepting the other would let a captured answer from someone
/// else's resume be read as a request here. `nonce`, when given, must match —
/// it is the initiator's only hold on the answer it asked for.
pub fn open_attach(
    mac: &AttachMac,
    record: &[u8],
    expect_session: u64,
    expect_kind: AttachKind,
    nonce: Option<[u8; NONCE_LEN]>,
) -> Result<Attach, SwapError> {
    let (header, payload, used) = match mirage_wire::frame::decode_one(record, Some(expect_session))
    {
        Ok(v) => v,
        Err(e) => return Err(SwapError::Refused(e.to_string())),
    };
    if used != record.len() {
        // The tag covers exactly the message's bytes. Anything after them is a
        // disagreement about the layout, and silently ignoring a suffix is how
        // two implementations drift apart without either noticing.
        return Err(SwapError::Refused(format!(
            "record thừa {} byte sau attach",
            record.len() - used
        )));
    }
    if header.kind != Kind::Control {
        return Err(SwapError::Refused(format!(
            "attach phải đi trong record control, nhận {:?}",
            header.kind
        )));
    }
    let msg = match Control::decode(payload).map_err(|e| SwapError::Refused(e.to_string()))? {
        Control::Attach { msg } => msg,
        other => {
            return Err(SwapError::Refused(format!(
                "control không phải attach: {other:?}"
            )))
        }
    };
    let attach = mac.open(&msg)?;
    if attach.kind != expect_kind {
        return Err(SwapError::Refused(format!(
            "mong {:?}, nhận {:?}",
            expect_kind, attach.kind
        )));
    }
    if let Some(nonce) = nonce {
        if attach.nonce != nonce {
            return Err(SwapError::Refused("nonce không khớp".into()));
        }
    }
    Ok(attach)
}

/// Everything one initiator handshake needs, in one place.
///
/// Grouped rather than spread across eight arguments: the task that runs it owns a
/// carrier and a reply channel, and a signature that long makes it too easy to pass
/// `nonce` where `session_id` belongs.
pub struct Initiate {
    pub link: Box<dyn Link>,
    /// Where the *caller* of the swap learns the outcome. The loop answers this
    /// itself once the switch is real; the task only reports failures.
    pub reply: oneshot::Sender<Result<Carrier, SwapError>>,
    /// The attach request, already sealed as a whole record.
    pub record: Vec<u8>,
    /// The nonce inside `record`, kept aside because the answer must echo it.
    pub nonce: [u8; NONCE_LEN],
    pub session_id: u64,
    pub epoch: u16,
    pub mac: Arc<AttachMac>,
    /// Where the result goes: back to the loop, which is the only thing allowed to
    /// change the tunnel's carrier.
    pub tx: mpsc::Sender<Handshake>,
}

/// Drive one initiator-side handshake on a fresh carrier.
///
/// Run as a task rather than inside the loop: the loop must keep reading the
/// carrier it is on, and waiting two seconds for an answer while a live path is
/// delivering records is how a voluntary switch turns into a stall.
///
/// The task owns the link while it waits, because ownership is what keeps the
/// loop from writing to a carrier the peer has not accepted yet. The link comes
/// back through `tx` only if the exchange succeeded; on failure it is dropped,
/// which is also what makes the timeouts inside `exchange` safe to cancel
/// mid-read.
pub async fn handshake(job: Initiate) {
    let Initiate {
        mut link,
        reply,
        record,
        nonce,
        session_id,
        epoch,
        mac,
        tx,
    } = job;
    let carrier = link.carrier();
    match exchange(&mut *link, &record, nonce, session_id, epoch, &mac).await {
        // The loop answers the caller itself, once the swap is real.
        Ok(peer_last_rx) => {
            let adopted = Adopted {
                link,
                carrier,
                peer_last_rx,
                reply,
            };
            let _ = tx.send(Handshake::Ready(adopted)).await;
        }
        Err(e) => {
            let _ = reply.send(Err(e.clone()));
            let _ = tx.send(Handshake::Failed(e)).await;
        }
    }
}

/// Request, answer, verify. Returns the peer's `last_rx_seq`.
async fn exchange(
    link: &mut dyn Link,
    record: &[u8],
    nonce: [u8; NONCE_LEN],
    session_id: u64,
    epoch: u16,
    mac: &AttachMac,
) -> Result<u64, SwapError> {
    match tokio::time::timeout(RESUME_TIMEOUT, link.send(record.to_vec().into())).await {
        Err(_) => return Err(SwapError::Timeout),
        Ok(Err(e)) => return Err(SwapError::Link(e.to_string())),
        Ok(Ok(())) => {}
    }
    let record = match tokio::time::timeout(RESUME_TIMEOUT, link.recv()).await {
        Err(_) => return Err(SwapError::Timeout),
        Ok(Err(e)) => return Err(SwapError::Link(e.to_string())),
        Ok(Ok(r)) => r,
    };
    let attach = open_attach(mac, &record, session_id, AttachKind::Response, Some(nonce))?;
    if attach.epoch != epoch {
        // The epoch is a key-derivation input. A peer answering with a different
        // one has either rekeyed under us or is describing another session;
        // adopting either would put this tunnel's data under the wrong keys.
        return Err(SwapError::Refused(format!(
            "epoch lệch: ta {}, peer {}",
            epoch, attach.epoch
        )));
    }
    Ok(attach.last_rx_seq)
}

/// Sessions a second carrier may attach to.
///
/// # Why a registry rather than a lookup on the loop
///
/// The proof of ownership lives with the session's loop, but a resume arrives on
/// a *different* connection, in a task that has no loop to ask. The registry is
/// what that task needs: the attach key and the monotonicity state for a session
/// whose loop is busy elsewhere. It holds no session traffic state at all — the
/// sequences, the ring and the streams stay with the loop — so there is nothing
/// here to race with it beyond an id map.
///
/// # Why it is keyed by the client's chosen id
///
/// The client picks its session id at random, and the server learns it by peeking
/// the first record's header. Nothing authenticates that id by itself: a stranger
/// can name any session id they have observed. What makes the resume safe is the
/// tag, which only a party holding the first carrier's TLS exporter can produce.
/// The registry's job is to find the right key fast, not to be the authority.
#[derive(Default)]
pub struct Registry {
    slots: Mutex<HashMap<u64, Arc<Slot>>>,
    /// Which registration owns the entry for a session id.
    ///
    /// Separate from the slot because the id is chosen by the client and a reconnect can
    /// legitimately reuse one while the previous loop is still unwinding. Without an
    /// owner token, whichever loop exits first would `remove` the *other* loop's entry:
    /// `add` replaces the slot, so the old loop's `remove(session_id)` deletes the new
    /// session, and the new client silently loses resume for the rest of its life.
    owners: Mutex<HashMap<u64, u64>>,
    next_owner: std::sync::atomic::AtomicU64,
}

/// One resumable session.
struct Slot {
    senders: crate::runtime::LoopSenders,
    mac: Arc<AttachMac>,
    guard: Mutex<AttachGuard>,
    /// The epoch the session is on. Rejected mismatches stop a carrier that
    /// attached before a rekey from being read as one that attached after it.
    epoch: u16,
}

/// A registration: which entry this loop owns.
///
/// Handed back by [`Registry::add`] and consumed by [`Registry::remove`], so a loop can
/// only forget the entry it created. Holding the token is harmless; the identity it
/// carries is what matters.
#[derive(Debug, Clone, Copy)]
pub struct Registered {
    session_id: u64,
    owner: u64,
    /// Whether this registration took the id from an earlier loop.
    ///
    /// Not an error and not a refusal: it is the normal shape of a client that
    /// reconnected before the old loop finished unwinding. Reported so the caller can
    /// say so in a log line instead of claiming the session is unresumable.
    pub replaced: bool,
}

/// What a first record on a fresh carrier is asking for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    /// A resume for the named session.
    Attach { session_id: u64 },
    /// A brand new session under the named id.
    New { session_id: u64 },
}

/// Why a resume was not accepted, phrased for a log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for Refusal {}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.slots.lock().expect("registry không bị poison").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Admit a session, returning the token that owns its registry entry.
    ///
    /// A later registration for the same id *replaces* the earlier one, and that is on
    /// purpose: the id belongs to the client, and a reconnect that reused it must be
    /// resumable under the id it is using. What must not happen is the replaced loop's
    /// teardown removing the replacement's entry - so ownership is explicit, and only
    /// the token that owns the entry can remove it.
    pub fn add(
        &self,
        session_id: u64,
        senders: crate::runtime::LoopSenders,
        mac: Arc<AttachMac>,
        epoch: u16,
    ) -> Registered {
        let owner = self
            .next_owner
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // `owners` is held across the slot insert, and that is load-bearing twice over.
        // It makes the pair atomic against `remove`: between inserting the new slot and
        // recording the new owner, the replaced loop's `remove` would otherwise still see
        // *its* owner in `owners`, match, and delete the slot that was just installed —
        // leaving an owner record for an entry that no longer exists. And taking the two
        // locks in one fixed order means `add` and `remove` can never deadlock, which a
        // lock order that depends on which function got there first eventually will.
        let mut owners = self.owners.lock().expect("registry không bị poison");
        let replaced = self
            .slots
            .lock()
            .expect("registry không bị poison")
            .insert(
                session_id,
                Arc::new(Slot {
                    senders,
                    mac,
                    guard: Mutex::new(AttachGuard::new()),
                    epoch,
                }),
            )
            .is_some();
        owners.insert(session_id, owner);
        drop(owners);
        Registered {
            session_id,
            owner,
            replaced,
        }
    }

    /// Forget a session, if `registration` is still the one that owns the id.
    ///
    /// `false` means the entry already belongs to a newer loop for the same id, which is
    /// the ordinary outcome of a fast reconnect and not an error.
    pub fn remove(&self, registration: &Registered) -> bool {
        let mut owners = self.owners.lock().expect("registry không bị poison");
        if owners.get(&registration.session_id) != Some(&registration.owner) {
            return false;
        }
        owners.remove(&registration.session_id);
        self.slots
            .lock()
            .expect("registry không bị poison")
            .remove(&registration.session_id)
            .is_some()
    }

    /// Read a record's header and decide what it wants, without touching a key.
    ///
    /// Only structural facts are used: the kind, and whether the control payload
    /// is an attach. A record that does not parse is `None`, and the caller should
    /// drop the carrier rather than guess.
    ///
    /// # Why the payload is trimmed first
    ///
    /// Control records are padded by default, and the padding only says where a
    /// message ends via [`Control::message_len`] — the same two lines
    /// [`Session::receive`] uses. Peeking without that trim is a real bug rather
    /// than a theoretical one: a client that announces a node key sends a padded
    /// `Hello` as its very first record, `decode` would see trailing bytes, and this
    /// function would answer `None` — which the accept path reads as "garbage" and
    /// closes the carrier on. A keyed node would then refuse exactly the clients it
    /// is configured for, and every unpinned link would keep working.
    pub fn classify(record: &[u8]) -> Option<Classification> {
        let (header, payload, used) = mirage_wire::frame::decode_one(record, None).ok()?;
        if used != record.len() {
            return None;
        }
        if header.kind != Kind::Control {
            return Some(Classification::New {
                session_id: header.session_id,
            });
        }
        let payload = if header.flags.contains(mirage_wire::Flags::PADDED) {
            mirage_wire::Control::message_len(payload).map_or(payload, |len| &payload[..len])
        } else {
            payload
        };
        match Control::decode(payload).ok()? {
            Control::Attach { .. } => Some(Classification::Attach {
                session_id: header.session_id,
            }),
            // Any other control record is a session message: an `Ack` as the
            // first thing ever seen is odd but harmless, and treating it as a new
            // session lets the loop report the real problem. A `Hello` is the
            // ordinary first record of a keyed client, so it belongs here too.
            _ => Some(Classification::New {
                session_id: header.session_id,
            }),
        }
    }

    /// Verify an attach request and hand its carrier to the session's loop.
    ///
    /// Split in two because the verification holds a lock and the hand-over holds
    /// an await: a `MutexGuard` live across an await point makes the future
    /// non-`Send`, which is a compile error rather than a deadlock only by luck.
    pub async fn resume(
        &self,
        session_id: u64,
        record: &[u8],
        link: Box<dyn Link>,
    ) -> Result<Carrier, Refusal> {
        let (slot, attach) = self.admit(session_id, record, &*link)?;
        slot.senders
            .adopt_carrier(link, attach)
            .await
            .map_err(|e| Refusal(e.to_string()))
    }

    /// Everything a resume must survive before its carrier is accepted: the key,
    /// the epoch, the carrier it claims to be on, and the monotonicity rules.
    ///
    /// The order is the point. Answering before the tag is checked would let an
    /// attacker ask which session ids exist, and answering a replayed request would
    /// let someone who captured one attach packet keep moving a session he no
    /// longer holds a key for.
    fn admit(
        &self,
        session_id: u64,
        record: &[u8],
        link: &dyn Link,
    ) -> Result<(Arc<Slot>, Attach), Refusal> {
        let slot = {
            let slots = self.slots.lock().expect("registry không bị poison");
            slots.get(&session_id).cloned()
        };
        let Some(slot) = slot else {
            return Err(Refusal(format!("không có phiên {session_id:x} để resume")));
        };
        let attach = open_attach(&slot.mac, record, session_id, AttachKind::Request, None)
            .map_err(|e| Refusal(e.to_string()))?;
        if attach.epoch != slot.epoch {
            return Err(Refusal(format!(
                "epoch lệch: phiên {}, peer {}",
                slot.epoch, attach.epoch
            )));
        }
        if attach.carrier != attach_carrier(link.carrier()) {
            // The message names the carrier it is travelling on. A mismatch means
            // the peer is describing a connection it does not have — or the caller
            // gave us the wrong socket — and either way the switch would be
            // recorded as something it was not.
            return Err(Refusal(format!(
                "attach nói {:?}, carrier thật {:?}",
                attach.carrier,
                link.carrier()
            )));
        }
        // The guard is deliberately confined to a block: the caller awaits after
        // this returns, and a lock guard live across an await makes the whole
        // future non-`Send` — a task that cannot be spawned, for a reason nothing
        // in the file would explain.
        let checked: Result<(), Refusal> = {
            let mut guard = slot.guard.lock().expect("guard không bị poison");
            guard
                .accept_request(&attach)
                // The peer's resume point may not move backwards: a client that
                // claims a lower `last_rx_seq` than it already proved is either
                // buggy or replaying an older attach.
                .and_then(|()| guard.note_peer_seq(attach.last_rx_seq))
                .map_err(|e| Refusal(Session::attach_rejection(&e).to_string()))
        };
        checked?;
        Ok((slot, attach))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use mirage_transport::LinkError;
    use mirage_wire::attach::TAG_LEN;
    use std::sync::Mutex;

    fn mac(seed: u8) -> AttachMac {
        AttachMac::new(&[seed; 32])
    }

    fn request(seq: u32, nonce: u8) -> Attach {
        let mut req = Attach::request(
            AttachCarrier::Tcp,
            seq,
            4,
            0,
            mirage_wire::attach::MAX_RECV_WINDOW,
        );
        req.nonce = [nonce; NONCE_LEN];
        req.last_rx_seq = 9000 + u64::from(seq);
        req.recv_window = 4096;
        req
    }

    /// Build the channel set a registration needs, without a live carrier.
    ///
    /// The registry only stores the senders, so nothing here has to be driven: what is
    /// being tested is who owns the entry, not what the loop does with it.
    fn registration_parts() -> (crate::runtime::LoopSenders, Arc<AttachMac>) {
        let (_ctx, _chans, senders, _core) =
            crate::runtime::channels(mirage_mux::Side::Server, mirage_mux::MuxConfig::default())
                .expect("kênh");
        (senders, Arc::new(mac(0x5A)))
    }

    #[test]
    fn a_fast_reconnect_takes_over_the_id_instead_of_being_refused() {
        // The id belongs to the client, so a reconnect that reuses it must be resumable
        // under the id it is using. Reporting "already taken" was false - `add` had just
        // replaced the slot - and the only thing it achieved was a log line telling the
        // operator a working session could not be resumed.
        let registry = Registry::new();
        let (s1, m1) = registration_parts();
        let first = registry.add(0x77, s1, m1, 1);
        assert!(!first.replaced, "lần đầu thì không tiếp quản của ai");

        let (s2, m2) = registration_parts();
        let second = registry.add(0x77, s2, m2, 2);
        assert!(second.replaced, "lần hai phải nói là đã tiếp quản");
        assert_eq!(registry.len(), 1, "một id thì một entry");
    }

    #[test]
    fn an_old_loop_teardown_does_not_delete_the_new_session() {
        // The real bug: `add` replaces the slot, then the *old* loop's `remove` ran
        // unconditionally and deleted the *new* session's entry. The new client lost
        // resume for the rest of its life, and nothing in the log said so.
        let registry = Registry::new();
        let (s1, m1) = registration_parts();
        let first = registry.add(0x88, s1, m1, 1);
        let (s2, m2) = registration_parts();
        let _second = registry.add(0x88, s2, m2, 2);

        assert!(
            !registry.remove(&first),
            "loop cũ không còn giữ id nên không được xoá entry"
        );
        assert_eq!(registry.len(), 1, "entry của phiên mới phải còn nguyên");
    }

    #[test]
    fn the_owner_can_still_remove_its_own_entry() {
        // The other half: the token must not be so strict that nothing can ever be
        // cleaned up, or every finished session leaks a slot in the registry.
        let registry = Registry::new();
        let (s, m) = registration_parts();
        let only = registry.add(0x99, s, m, 1);
        assert!(registry.remove(&only), "chủ của entry phải xoá được");
        assert!(registry.is_empty(), "registry phải rỗng sau khi xoá");
        assert!(
            !registry.remove(&only),
            "xoá hai lần thì lần hai không có gì để xoá"
        );
    }

    #[test]
    fn an_attach_record_is_a_control_record_with_the_message_inside() {
        let m = mac(0xA1);
        let req = request(1, 7);
        let record = seal_attach(&m, &req, 0x1234, 4, 1);
        let (header, payload, used) =
            mirage_wire::frame::decode_one(&record, Some(0x1234)).expect("decode record");
        assert_eq!(used, record.len(), "phải tiêu thụ đúng một record");
        assert_eq!(header.kind, Kind::Control);
        assert_eq!(header.session_id, 0x1234);
        assert_eq!(
            header.sequence, 1,
            "sequence là attach_seq, không phải của session"
        );
        assert_eq!(
            header.payload_len as usize,
            payload.len(),
            "header phải khai báo đúng độ dài payload"
        );
        assert_eq!(
            record.len(),
            HEADER_LEN + 1 + mirage_wire::attach::ATTACH_LEN
        );
        match Control::decode(payload).expect("decode control") {
            Control::Attach { msg } => assert_eq!(m.open(&msg).expect("verify"), req),
            other => panic!("sai kiểu: {other:?}"),
        }
    }

    #[test]
    fn a_record_for_another_session_is_refused_before_the_tag_is_looked_at() {
        // The registry is keyed by session id. If the check came after the MAC, a
        // peer with a legitimately attached session could probe whether some
        // *other* session id exists by watching which error comes back.
        let m = mac(0xB2);
        let record = seal_attach(&m, &request(1, 1), 0x1111, 4, 1);
        let e = open_attach(&m, &record, 0x2222, AttachKind::Request, None)
            .expect_err("sai session phải bị từ chối");
        assert!(matches!(e, SwapError::Refused(_)), "{e}");
    }

    #[test]
    fn a_wrong_key_does_not_produce_a_request() {
        let record = seal_attach(&mac(0xC3), &request(1, 2), 5, 4, 1);
        assert!(matches!(
            open_attach(&mac(0xD4), &record, 5, AttachKind::Request, None),
            Err(SwapError::Refused(_))
        ));
    }

    #[test]
    fn a_response_is_not_accepted_where_a_request_was_expected() {
        let m = mac(0xE5);
        let req = request(3, 3);
        let resp = Attach::response_to(&req, 100, 2048);
        let record = seal_attach(&m, &resp, 9, 4, 3);
        assert!(matches!(
            open_attach(&m, &record, 9, AttachKind::Request, None),
            Err(SwapError::Refused(_))
        ));
        // ... and the other way round, which is the check the initiator relies on.
        let record = seal_attach(&m, &req, 9, 4, 3);
        assert!(matches!(
            open_attach(&m, &record, 9, AttachKind::Response, Some(req.nonce)),
            Err(SwapError::Refused(_))
        ));
    }

    #[test]
    fn an_answer_with_another_nonce_is_refused() {
        let m = mac(0xF6);
        let req = request(4, 4);
        let mut other = Attach::response_to(&req, 100, 2048);
        other.nonce = [9u8; NONCE_LEN];
        let record = seal_attach(&m, &other, 9, 4, 4);
        assert!(matches!(
            open_attach(&m, &record, 9, AttachKind::Response, Some(req.nonce)),
            Err(SwapError::Refused(_))
        ));
    }

    #[test]
    fn trailing_bytes_after_the_record_are_refused() {
        let m = mac(0x07);
        let mut record = seal_attach(&m, &request(5, 5), 9, 4, 5);
        record.extend_from_slice(&[1, 2, 3]);
        assert!(matches!(
            open_attach(&m, &record, 9, AttachKind::Request, None),
            Err(SwapError::Refused(_))
        ));
    }

    #[test]
    fn the_message_is_the_only_thing_the_tag_covers() {
        // Pins the size claim the module doc relies on: 24 + 1 + 70 = 95 bytes,
        // which is what has to fit the standby carrier's record budget.
        let m = mac(0x18);
        let record = seal_attach(&m, &request(6, 6), 9, 4, 6);
        assert_eq!(record.len(), 95);
        assert!(record.len() > TAG_LEN + HEADER_LEN);
    }

    /// Link that answers the handshake with whatever the test wants.
    struct EchoLink {
        carrier: Carrier,
        reply: Result<Vec<u8>, LinkError>,
        sent: Arc<Mutex<Vec<Bytes>>>,
    }

    #[async_trait::async_trait]
    impl Link for EchoLink {
        fn carrier(&self) -> Carrier {
            self.carrier
        }
        async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
            self.sent.lock().unwrap().push(record);
            Ok(())
        }
        async fn recv(&mut self) -> Result<Bytes, LinkError> {
            match &self.reply {
                Ok(bytes) => Ok(Bytes::copy_from_slice(bytes)),
                Err(e) => Err(LinkError::Closed {
                    reason: e.to_string(),
                }),
            }
        }
        fn max_record(&self) -> usize {
            1200
        }
        fn export_keying_material(&self, _label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
            out.fill(b'e');
            Ok(())
        }
    }

    fn echo(reply: Result<Vec<u8>, LinkError>) -> EchoLink {
        EchoLink {
            carrier: Carrier::Tcp,
            reply,
            sent: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[tokio::test]
    async fn the_handshake_returns_the_link_only_when_the_answer_verifies() {
        let m = Arc::new(mac(0x29));
        let req = request(1, 0x44);
        let record = seal_attach(&m, &req, 77, 4, 1);
        let answer = seal_attach(&m, &Attach::response_to(&req, 1234, 4096), 77, 4, 1);
        let (tx, mut rx) = mpsc::channel(1);
        let (reply_tx, reply_rx) = oneshot::channel();
        let link = Box::new(echo(Ok(answer)));
        tokio::spawn(handshake(Initiate {
            link,
            reply: reply_tx,
            record,
            nonce: req.nonce,
            session_id: 77,
            epoch: 4,
            mac: m.clone(),
            tx,
        }));
        match rx.recv().await.expect("phải có kết quả") {
            Handshake::Ready(adopted) => {
                assert_eq!(adopted.carrier, Carrier::Tcp);
                assert_eq!(adopted.peer_last_rx, 1234);
                assert!(
                    adopted.reply.send(Ok(Carrier::Tcp)).is_ok(),
                    "loop chưa trả lời"
                );
            }
            Handshake::Failed(e) => panic!("handshake thất bại: {e}"),
        }
        assert_eq!(reply_rx.await.expect("loop trả lời"), Ok(Carrier::Tcp));
    }

    #[tokio::test]
    async fn a_forged_answer_fails_the_handshake_and_answers_the_caller() {
        let m = Arc::new(mac(0x3A));
        let req = request(2, 0x55);
        let record = seal_attach(&m, &req, 77, 4, 2);
        // A response from a peer that does not hold the attach key: it cannot
        // produce a tag, so this side must not adopt its link.
        let forged = seal_attach(&mac(0x4B), &Attach::response_to(&req, 1, 1), 77, 4, 2);
        let (tx, mut rx) = mpsc::channel(1);
        let (reply_tx, reply_rx) = oneshot::channel();
        tokio::spawn(handshake(Initiate {
            link: Box::new(echo(Ok(forged))),
            reply: reply_tx,
            record,
            nonce: req.nonce,
            session_id: 77,
            epoch: 4,
            mac: m.clone(),
            tx,
        }));
        let failed = match rx.recv().await.expect("phải có kết quả") {
            Handshake::Failed(e) => e,
            Handshake::Ready(_) => panic!("tag sai mà vẫn accept"),
        };
        assert!(matches!(failed, SwapError::Refused(_)), "{failed}");
        assert_eq!(reply_rx.await.expect("loop trả lời"), Err(failed));
    }

    #[tokio::test]
    async fn a_carrier_that_never_answers_times_out_instead_of_hanging() {
        let m = Arc::new(mac(0x5C));
        let req = request(3, 0x66);
        let record = seal_attach(&m, &req, 77, 4, 3);
        let (tx, mut rx) = mpsc::channel(1);
        let (reply_tx, reply_rx) = oneshot::channel();
        // `recv` on a link with no room is not reachable here, so the closed
        // variant stands in for "the standby never speaks": either way the caller
        // must get an answer rather than wait forever.
        let dead = echo(Err(LinkError::Timeout));
        tokio::spawn(handshake(Initiate {
            link: Box::new(dead),
            reply: reply_tx,
            record,
            nonce: req.nonce,
            session_id: 77,
            epoch: 4,
            mac: m.clone(),
            tx,
        }));
        let e = match tokio::time::timeout(RESUME_TIMEOUT * 3, rx.recv())
            .await
            .expect("handshake phải tự kết thúc")
        {
            Some(Handshake::Failed(e)) => e,
            Some(Handshake::Ready(_)) => panic!("carrier chết mà vẫn adopt"),
            None => panic!("kênh đóng mà không có kết quả"),
        };
        assert!(matches!(e, SwapError::Link(_)), "{e}");
        assert!(reply_rx.await.expect("loop trả lời").is_err());
    }
}
