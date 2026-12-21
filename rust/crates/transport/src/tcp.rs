//! TCP carrier via `tokio-rustls`.
//!
//! # What this carrier is for, and what it is not
//!
//! It exists so the tunnel survives a network that filters UDP. That is its
//! entire justification. It is not faster, and it is not more private: TCP
//! retransmission and TLS record boundaries make it *more* distinguishable than
//! QUIC, and head-of-line blocking means one lost segment stalls every voice
//! packet behind it.
//!
//! Which is exactly why the carrier policy never waits for UDP to fail before
//! opening this one.
//!
//! # Framing
//!
//! A TCP carrier is a byte stream with no record boundaries, so this layer has
//! to supply them: a 4-byte big-endian length prefix on every tunnel record.
//!
//! Big-endian, unlike the tunnel record header's little-endian fields, on
//! purpose: it matches every TLS-adjacent length framing in existence and makes
//! a hex dump of the stream readable. The tunnel header is ours; this is not.
//!
//! A length prefix above [`MAX_FRAMED`] is rejected before allocating, because
//! otherwise a peer could make the daemon allocate 4 GiB with four bytes.

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::client::TlsStream as ClientTls;
use tokio_rustls::server::TlsStream as ServerTls;

use crate::{Link, LinkError};

/// Upper bound on a framed record.
///
/// One byte more than the tunnel's own maximum payload plus its header. A peer
/// that declares more than this is either desynchronised or trying to make us
/// allocate, and both answers are "close the connection", not "allocate and
/// hope".
pub const MAX_FRAMED: usize = mirage_wire::MAX_PAYLOAD_LEN + mirage_wire::HEADER_LEN;

/// The two directions a TLS stream can be, kept in one type so the rest of the
/// crate does not care whether it is the client or the server end.
pub enum TlsIo {
    Client(Box<ClientTls<tokio::net::TcpStream>>),
    Server(Box<ServerTls<tokio::net::TcpStream>>),
}

impl TlsIo {
    async fn read_exact_or_eof(&mut self, buf: &mut [u8]) -> Result<(), LinkError> {
        let r = match self {
            TlsIo::Client(s) => s.read_exact(buf).await,
            TlsIo::Server(s) => s.read_exact(buf).await,
        };
        match r {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(LinkError::Closed {
                reason: "peer đóng stream".into(),
            }),
            Err(e) => Err(LinkError::Closed {
                reason: format!("đọc TLS: {e}"),
            }),
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), LinkError> {
        let r = match self {
            TlsIo::Client(s) => s.write_all(buf).await,
            TlsIo::Server(s) => s.write_all(buf).await,
        };
        r.map_err(|e| LinkError::Closed {
            reason: format!("ghi TLS: {e}"),
        })
    }

    async fn flush(&mut self) -> Result<(), LinkError> {
        let r = match self {
            TlsIo::Client(s) => s.flush().await,
            TlsIo::Server(s) => s.flush().await,
        };
        r.map_err(|e| LinkError::Closed {
            reason: format!("flush TLS: {e}"),
        })
    }

    fn exporter(&self, label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
        // `quinn` forwards its `context: &[u8]` to `rustls` as `Some(context)`,
        // so the TCP side must pass `Some(b"")` to produce the *same* bytes for
        // the same label. Passing `None` would derive a different key and the
        // attach would fail even though both sides "used the same label".
        let conn = match self {
            TlsIo::Client(s) => s.get_ref().1.export_keying_material(out, label, Some(b"")),
            TlsIo::Server(s) => s.get_ref().1.export_keying_material(out, label, Some(b"")),
        };
        conn.map(|_| ()).map_err(|e| LinkError::Closed {
            reason: format!("exporter: {e}"),
        })
    }
}

/// A live TLS/TCP carrier.
pub struct TcpLink {
    io: TlsIo,
}

impl TcpLink {
    pub fn client(stream: ClientTls<tokio::net::TcpStream>) -> Self {
        Self::new(TlsIo::Client(Box::new(stream)))
    }

    pub fn server(stream: ServerTls<tokio::net::TcpStream>) -> Self {
        Self::new(TlsIo::Server(Box::new(stream)))
    }

    /// Wrap a negotiated stream and take Nagle off the table.
    ///
    /// This carrier writes one small record per turn and the tunnel's latency budget is
    /// a voice packet, not a bulk transfer. With Nagle enabled, a write that follows data
    /// still unacknowledged waits for that ack, and the peer's delayed ack waits for data:
    /// the pair costs 40-200 ms per exchange on Windows, which measures as a tunnel that
    /// runs at a few hundred kB/s. Ignoring the error is correct - on a socket that
    /// refuses the option the tunnel still works, merely later.
    fn new(io: TlsIo) -> Self {
        match &io {
            TlsIo::Client(s) => {
                let _ = s.get_ref().0.set_nodelay(true);
            }
            TlsIo::Server(s) => {
                let _ = s.get_ref().0.set_nodelay(true);
            }
        }
        Self { io }
    }
}

#[async_trait::async_trait]
impl Link for TcpLink {
    fn carrier(&self) -> mirage_wire::Carrier {
        mirage_wire::Carrier::Tcp
    }

    async fn send(&mut self, record: Bytes) -> Result<(), LinkError> {
        if record.len() > MAX_FRAMED {
            return Err(LinkError::TooLarge {
                len: record.len(),
                max: MAX_FRAMED,
            });
        }
        // Prefix and body in one write. Two writes means two opportunities for the stack
        // to put the 4-byte prefix in a segment of its own, and a peer that reads with
        // `read_exact` then waits on a segment that Nagle is holding back; it also costs
        // a TLS record each time. The copy is ~1.4 kB and buys a round trip.
        let mut framed = Vec::with_capacity(4 + record.len());
        framed.extend_from_slice(&(record.len() as u32).to_be_bytes());
        framed.extend_from_slice(&record);
        self.io.write_all(&framed).await?;
        self.io.flush().await
    }

    async fn recv(&mut self) -> Result<Bytes, LinkError> {
        let mut len = [0u8; 4];
        self.io.read_exact_or_eof(&mut len).await?;
        let n = u32::from_be_bytes(len) as usize;
        if n > MAX_FRAMED {
            // Reject before allocating. This is the difference between a peer
            // wasting 4 bytes and making the daemon allocate 4 GiB.
            return Err(LinkError::Malformed {
                reason: format!("độ dài {n} vượt {MAX_FRAMED}"),
            });
        }
        if n < mirage_wire::HEADER_LEN {
            // Nothing this tunnel can produce is shorter than its header — even an empty
            // probe is a full 24 bytes — so a frame this small is not a record that will
            // fail to parse, it is a peer that has lost the framing. Reading the bytes and
            // handing them up would spend an allocation and produce a `bad_records` counter
            // that says "damaged payload" when the truth is "wrong protocol". The stream
            // stays aligned either way: the prefix was exact, so nothing after it is
            // misread.
            return Err(LinkError::Malformed {
                reason: format!("độ dài {n} nhỏ hơn một record"),
            });
        }
        let mut buf = vec![0u8; n];
        self.io.read_exact_or_eof(&mut buf).await?;
        Ok(Bytes::from(buf))
    }

    fn max_record(&self) -> usize {
        // A stream has no MTU: the limit is the length prefix and the tunnel's
        // own maximum, not the path.
        MAX_FRAMED
    }

    fn export_keying_material(&self, label: &[u8], out: &mut [u8]) -> Result<(), LinkError> {
        self.io.exporter(label, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_frame_limit_is_one_record_not_the_whole_length_field() {
        // A u32 length could express 4 GiB. Nothing in this tunnel can usefully
        // carry that, and allocating it on demand is how a 4-byte packet becomes
        // an out-of-memory kill.
        assert_eq!(
            MAX_FRAMED,
            mirage_wire::MAX_PAYLOAD_LEN + mirage_wire::HEADER_LEN
        );
        assert!(MAX_FRAMED < u32::MAX as usize / 1000);
    }

    #[test]
    fn the_prefix_is_big_endian_while_the_tunnel_header_is_little_endian() {
        // Pinned because it is a deliberate inconsistency: the length prefix is
        // not part of the tunnel format and should look like every other
        // TLS-adjacent framing.
        let n: u32 = 0x0102_0304;
        let bytes = n.to_be_bytes();
        assert_eq!(bytes, [0x01, 0x02, 0x03, 0x04]);
        assert_ne!(bytes, n.to_le_bytes());
    }
}
