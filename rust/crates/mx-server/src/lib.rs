//! The MIRAGE-X server side, as a library.
//!
//! Split from `main.rs` so the accept-and-serve path is testable without
//! spawning a process: an integration test can build a real QUIC or TLS carrier,
//! hand it to [`serve`], and assert the tunnel carried a real socket's bytes.
//!
//! # What the server does
//!
//! One `Session`, one `Mux`, one `Connection` loop per *session*. Carriers are
//! not sessions: a session starts on one carrier and may move to another, and the
//! loop that owns it does not care which socket it is reading.
//!
//! # The first record decides
//!
//! There is no handshake message that says "resume", because the resume *is* a
//! record: the first one on the new carrier carries an attach message MACed with
//! the key derived from the carrier the session started on. So the accept path
//! peeks that record, classifies it ([`Registry::classify`]) and branches:
//!
//! * `New` — create the session under the id the client chose, register it, and
//!   hand the peeked record back to the loop ([`Connection::push_inbound`]) so the
//!   `Open` inside it is not lost.
//! * `Attach` — look the session up by id, verify the tag and the monotonicity
//!   rules with *its* key, and hand the carrier to its running loop. This task
//!   then finishes; the loop's task adopts the link.
//!
//! # Why the registry is not the authority
//!
//! Session ids are chosen by the client and are visible in every header, so
//! naming one proves nothing. The tag is what proves it, and the tag is checked
//! before anything is answered. A resume for an unknown id is refused with no
//! reply at all, which is the only way "guess a session id" stays unproductive.
//!
//! # Why there is no kill-switch, TUN or firewall state here
//!
//! It relays TCP streams and nothing else. A server that touched its own routing
//! table would be a server that can lock its own operator out.
//!
//! # What decides whether a connection may use this node
//!
//! [`NodePolicy`] — the node key it demands and the destinations it will dial. Both
//! are the node's decision and nobody else's: a rule on the client is a rule the
//! client can delete, and a rule in this accept loop would be one refactor away from
//! being skipped, because the code that actually calls `connect()` lives in the
//! engine. So the policy is built here and *installed* there, once per session,
//! before that session's loop runs.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use mirage_engine::runtime::{channels, Connection, TICK};
use mirage_engine::{Classification, Registry, RelayPolicy};
use mirage_mux::{MuxConfig, Side};
use mirage_session::{Session, SessionConfig};
use mirage_transport::{attach::AttachMac, Link};
use mirage_wire::Carrier;
use tracing::{debug, info, warn};

/// How long a new carrier gets to produce its first record.
///
/// A connection that is accepted and says nothing is a task and a socket held for
/// nobody. Long enough for a client behind a slow network to complete a TLS
/// handshake and send one record, short enough that a port scan does not accumulate.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(15);

/// What this node requires of a client, and what it will do for one.
///
/// Two independent switches, deliberately in one type so a node binary cannot install
/// half of them: the key decides *who* may open a tunnel, the relay policy decides
/// *where* that tunnel may end. A node with a key and no policy still dials its own
/// metadata service; a node with a policy and no key still dials for strangers.
///
/// The default is the shape an operator gets for forgetting both flags: no key, and
/// public destinations only.
#[derive(Debug, Clone, Default)]
pub struct NodePolicy {
    /// The secret a client must prove it knows, or `None` for an open node.
    pub node_key: Option<mirage_transport::node::NodeKey>,
    /// Which destinations this node will dial.
    pub relay: RelayPolicy,
}

impl NodePolicy {
    /// No key, public destinations: what a node that says nothing about either runs
    /// with.
    pub fn open() -> Self {
        Self::default()
    }

    /// A node that admits a keyless client and dials anything on the host — the shape
    /// an in-process test needs, since its "server" is an echo socket on 127.0.0.1.
    ///
    /// Named for what it gives away. Production code that reaches for it should say why
    /// in a comment, because a node run this way can be pointed at itself.
    pub fn permissive() -> Self {
        Self {
            node_key: None,
            relay: RelayPolicy::permissive(),
        }
    }

    /// Demand this key, keep the destination rules the node was given.
    pub fn with_key(mut self, key: mirage_transport::node::NodeKey) -> Self {
        self.node_key = Some(key);
        self
    }

    pub fn with_relay(mut self, relay: RelayPolicy) -> Self {
        self.relay = relay;
        self
    }

    /// A one-line summary for the startup log.
    ///
    /// Say the key's *fingerprint*, never the key: this line ends up in a journal that
    /// support asks for, and an operator who can see their own node key in a log will
    /// paste it into a ticket.
    pub fn describe(&self) -> String {
        let key = match &self.node_key {
            Some(k) => {
                let hex = k.to_hex();
                format!("key {}…{}", &hex[..4], &hex[hex.len() - 4..])
            }
            None => "không đòi key".to_string(),
        };
        let relay = if self.relay.allow_private {
            "public + riêng"
        } else {
            "chỉ public"
        };
        let loopback = if self.relay.allow_loopback {
            " + loopback"
        } else {
            ""
        };
        format!("{key}, đích: {relay}{loopback}")
    }

    /// The link a client would use to reach a node running this policy.
    ///
    /// Built with `vpn_core::mirage::MirageLink` rather than by formatting a string, so
    /// the text this prints is guaranteed to be the text the client parses — a node that
    /// hands out a link its own product rejects is the worst possible first-run
    /// experience, and it is the kind of bug that hides in an `&` versus a `?`.
    ///
    /// `cert_der` is the leaf the node actually presented, not the one the operator hopes
    /// it presents: the link is useless if the pin does not match the handshake.
    ///
    /// This returns a *credential*. Nothing here logs it; `--print-link` prints it to
    /// stdout because an operator asked for it and stdout is where they expect to find it.
    pub fn client_link(
        &self,
        host: &str,
        udp_port: u16,
        tcp_port: u16,
        cert_der: &[u8],
    ) -> vpn_core::mirage::MirageLink {
        vpn_core::mirage::MirageLink {
            host: host.to_string(),
            port: udp_port,
            // One port is the common deployment, and a link that repeats it as `tcp=`
            // suggests the operator meant something by it.
            tcp_port: (tcp_port != udp_port).then_some(tcp_port),
            mode: vpn_core::mirage::CarrierMode::Auto,
            pinned_cert: Some(cert_der.to_vec()),
            node_key: self.node_key.as_ref().map(|k| k.to_hex()),
            name: None,
        }
    }
}

/// Build the session config for one accepted connection.
///
/// The id comes from the client, because a resume has to name the session it is
/// joining and the only thing either side knows at that moment is the id in the
/// header of the record that started it.
pub fn session(session_id: u64) -> Result<Session> {
    Session::new(SessionConfig {
        session_id,
        ..SessionConfig::default()
    })
    .context("cấu hình phiên")
}

/// Run one accepted carrier: as a new session, or as a new carrier for a session
/// that is already running.
///
/// `registry` is what makes resume possible; a server that passes a registry it
/// never shares will simply refuse every attach. The error is reported to the
/// caller rather than logged here, because a test wants to see it and the accept
/// loop wants to log it against the peer address.
///
/// `policy` is this node's answer to "who may use me, and to reach what". It is
/// installed on the new session's loop rather than checked here, because the loop is
/// what owns the streams. The resume branch needs no check of its own: an attach hands
/// its carrier to an *existing* loop, and a session that never proved its key has a
/// loop that is still unauthorised — resuming into it inherits the refusal, not a
/// grant. The registry entry that briefly exists for an unproven session is therefore
/// worth nothing to its owner: it buys a path into a loop that will not dial.
pub async fn serve(
    mut link: Box<dyn Link>,
    registry: &Registry,
    policy: &NodePolicy,
) -> Result<()> {
    let carrier = link.carrier();
    let first = tokio::time::timeout(HELLO_TIMEOUT, link.recv())
        .await
        .map_err(|_| anyhow::anyhow!("carrier im lặng quá {HELLO_TIMEOUT:?}"))?
        .map_err(|e| anyhow::anyhow!("carrier: {e}"))?;

    match Registry::classify(&first).ok_or_else(|| anyhow::anyhow!("record đầu hỏng"))? {
        Classification::Attach { session_id } => {
            match registry.resume(session_id, &first, link).await {
                Ok(adopted) => {
                    info!(%session_id, ?adopted, "carrier mới đã gắn vào phiên");
                    Ok(())
                }
                Err(e) => {
                    // No answer is sent on refusal: the peer's own timeout will
                    // close this carrier, and a reply here would be a way to ask
                    // the server which session ids exist.
                    anyhow::bail!("resume {session_id:x} bị từ chối: {e}");
                }
            }
        }
        Classification::New { session_id } => {
            new_session(link, registry, session_id, first, carrier, policy).await
        }
    }
}

/// One session's whole life: build the loop, run it, forget the id when it ends.
async fn new_session(
    link: Box<dyn Link>,
    registry: &Registry,
    session_id: u64,
    first: Bytes,
    carrier: Carrier,
    policy: &NodePolicy,
) -> Result<()> {
    let (_ctx, chans, senders, core) =
        channels(Side::Server, MuxConfig::default()).map_err(|e| anyhow::anyhow!("kênh: {e}"))?;
    let stream = MuxConfig::default().stream;
    let session = session(session_id)?;
    let epoch = session.epoch();

    // The key is taken from the carrier the session *started* on, before it is
    // moved into the loop: a later carrier has a different TLS session and
    // therefore a different exporter, and deriving from it would produce a key
    // that proves nothing about the original.
    let mac =
        Arc::new(AttachMac::from_link(&*link).map_err(|e| anyhow::anyhow!("attach key: {e}"))?);

    let mut conn = Connection::new(
        link,
        session,
        core,
        chans,
        &senders,
        // The server accepts peer-opened streams, so these are the credit it
        // grants the client's streams, not a budget it spends itself.
        stream.initial_credit,
        stream.max_credit,
    );
    conn.enable_resume(Arc::clone(&mac));
    // The node's rules go on before the loop can see a single record: the proof has to
    // be owed from the first turn, and a stream requested before it is paid is refused
    // without an answer.
    conn.set_relay_policy(policy.relay);
    if let Some(key) = &policy.node_key {
        conn.require_node_key(key.clone());
    }
    // The peeked record belongs to the loop, not to this function. Dropping it
    // would lose the client's first `Open`.
    conn.push_inbound(first);
    let registered = registry.add(session_id, senders, mac, epoch);
    if registered.replaced {
        // A client that reconnects before the old loop has unwound reclaims its own id.
        // That is the ordinary shape of a fast reconnect, not a collision: saying it
        // "cannot be resumed" would be false, because this registration just took over.
        warn!(%session_id, "id đã có phiên cũ đang đóng, phiên mới tiếp quản");
    }

    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let reason = conn.run(tick).await;
    if !registry.remove(&registered) {
        // A newer loop for the same id already owns the entry, which is what a fast
        // reconnect looks like. Removing unconditionally here is the bug this token
        // exists to prevent: it would delete the *new* session's resume ticket.
        debug!(%session_id, "phiên này không còn giữ id, để phiên mới tiếp quản");
    }
    info!(?carrier, ?reason, "kết nối xong");
    debug!(?reason, "loop dừng");
    Ok(())
}
