//! SOCKS5 encoding: the wire format, and nothing else.
//!
//! # Why this crate exists rather than a `socks5` dependency
//!
//! Because the interesting part is not RFC 1928, it is the failure policy. The
//! shape of a declining reply, whether an unresolvable name is a `HostUnreach`
//! or a `ConnRefused`, and how a half-open tunnel is reported are decisions this
//! product depends on and that a general library gets to make differently. What
//! is genuinely borrowed — the byte layout — is 60 lines.
//!
//! # What is deliberately strict
//!
//! * **No authentication method except `NO AUTH`.** This listener is bound to
//!   `127.0.0.1` and reachable only by sing-box on the same machine. Offering
//!   username/password would be a password to protect a loopback port, and
//!   accepting a method the other side did not offer would be a downgrade bug.
//! * **No BIND, no UDP ASSOCIATE.** Both are in the RFC and neither is needed:
//!   the tunnel already carries UDP as data records, and a BIND command on a
//!   loopback port is an open relay waiting to be found. Answering
//!   `CommandNotSupported` is honest and closes the hole.
//! * **Exact lengths.** A version byte that is not 5 is refused instead of
//!   tolerated, because tolerating it is how a SOCKS4 request gets interpreted
//!   as a truncated SOCKS5 greeting.
//!
//! # What is *not* strict
//!
//! The reply's `BND.ADDR` field. RFC 1928 says the server fills in the address
//! it bound to, and sing-box ignores it. Filling in `0.0.0.0:0` is what every
//! proxy does and it saves the server from inventing an address when the
//! outbound connection was made by the tunnel rather than by a local socket.

use std::fmt;

pub const VERSION: u8 = 5;
pub const AUTH_NO_AUTH: u8 = 0x00;
pub const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

/// Reply codes. Zero is success; the rest are RFC 1928 §6 and a client may show
/// them verbatim, so the mapping from the tunnel's own errors matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    NotAllowed = 0x02,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    TtlExpired = 0x06,
    CommandNotSupported = 0x07,
    AddressNotSupported = 0x08,
}

impl Reply {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Map a local connection failure onto a reply code.
    ///
    /// The distinction that matters to the user is "the site is down" versus
    /// "the tunnel could not reach anything": the first is normal web, the
    /// second is a broken VPN and should look different in diagnostics.
    pub fn from_io(kind: std::io::ErrorKind) -> Self {
        use std::io::ErrorKind;
        match kind {
            ErrorKind::ConnectionRefused => Reply::ConnectionRefused,
            ErrorKind::AddrNotAvailable | ErrorKind::AddrInUse => Reply::AddressNotSupported,
            ErrorKind::PermissionDenied => Reply::NotAllowed,
            // A DNS failure is `Uncategorized` with a message like "failed to
            // lookup address"; the tunnel reports it as unreachable because that
            // is what the user experiences.
            ErrorKind::NotFound => Reply::HostUnreachable,
            ErrorKind::TimedOut => Reply::HostUnreachable,
            ErrorKind::NetworkUnreachable => Reply::NetworkUnreachable,
            ErrorKind::HostUnreachable => Reply::HostUnreachable,
            _ => Reply::GeneralFailure,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksError {
    /// The greeting or request ended before it was complete. `needed` is the
    /// total length expected so a stream reader can wait for exactly that.
    Incomplete {
        needed: usize,
        have: usize,
    },
    /// A well-formed message with an unacceptable value.
    BadVersion(u8),
    BadCommand(u8),
    BadAtyp(u8),
    /// A zero-length domain is not a name.
    EmptyDomain,
    /// No method in the client's list is acceptable.
    NoAcceptableMethod,
    /// A UDP datagram that is one fragment of a larger one (`FRAG != 0`).
    Fragmented(u8),
}

impl fmt::Display for SocksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SocksError::Incomplete { needed, have } => {
                write!(f, "SOCKS5 cần {needed} byte, mới có {have}")
            }
            SocksError::BadVersion(v) => write!(f, "SOCKS5 version {v}, cần 5"),
            SocksError::BadCommand(c) => write!(f, "SOCKS5 command {c} không hỗ trợ"),
            SocksError::BadAtyp(a) => write!(f, "SOCKS5 ATYP {a} không hợp lệ"),
            SocksError::EmptyDomain => write!(f, "SOCKS5 domain rỗng"),
            SocksError::NoAcceptableMethod => write!(f, "client không chào method nào ta nhận"),
            SocksError::Fragmented(v) => write!(f, "mảnh UDP (FRAG = {v}) không chở được"),
        }
    }
}

impl std::error::Error for SocksError {}

/// The target of a `CONNECT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(std::net::IpAddr),
    Domain(String),
}

impl Target {
    /// Encode for the mux `Open` payload: ATYP + address + 2-byte port.
    ///
    /// This is deliberately the SOCKS5 request form rather than a private
    /// encoding, so the server side of the tunnel hands it straight to its own
    /// connector without a conversion step and a test can compare against a
    /// captured SOCKS5 request.
    pub fn encode(&self, port: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(7 + 256);
        match self {
            Target::Ip(std::net::IpAddr::V4(v4)) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&v4.octets());
            }
            Target::Ip(std::net::IpAddr::V6(v6)) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&v6.octets());
            }
            Target::Domain(d) => {
                out.push(ATYP_DOMAIN);
                // Truncating here would silently connect to a different host, so
                // the caller must have refused the name earlier. The assert is
                // the backstop for a caller that did not.
                debug_assert!(d.len() <= 255, "domain quá 255 byte phải bị chặn trước");
                out.push(d.len().min(255) as u8);
                out.extend_from_slice(&d.as_bytes()[..d.len().min(255)]);
            }
        }
        out.extend_from_slice(&port.to_be_bytes());
        out
    }

    /// Decode a mux `Open` payload, discarding the encoded length.
    pub fn decode(buf: &[u8]) -> Result<(Self, u16), SocksError> {
        let (target, port, _) = Self::decode_with_len(buf)?;
        Ok((target, port))
    }

    /// Decode and report how many bytes the address occupied.
    ///
    /// The length matters because `Request::parse` must tell a stream reader
    /// exactly how far to read. Computing it separately is how the two drift:
    /// the first version of this returned `needed` relative to a sub-slice, and
    /// the reader would have blocked three bytes short of the port.
    pub fn decode_with_len(buf: &[u8]) -> Result<(Self, u16, usize), SocksError> {
        if buf.is_empty() {
            return Err(SocksError::Incomplete { needed: 1, have: 0 });
        }
        match buf[0] {
            ATYP_IPV4 => {
                if buf.len() < 7 {
                    return Err(SocksError::Incomplete {
                        needed: 7,
                        have: buf.len(),
                    });
                }
                let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Target::Ip(ip.into()), port, 7))
            }
            ATYP_IPV6 => {
                if buf.len() < 19 {
                    return Err(SocksError::Incomplete {
                        needed: 19,
                        have: buf.len(),
                    });
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((
                    Target::Ip(std::net::Ipv6Addr::from(octets).into()),
                    port,
                    19,
                ))
            }
            ATYP_DOMAIN => {
                if buf.len() < 2 {
                    return Err(SocksError::Incomplete { needed: 2, have: 1 });
                }
                let n = buf[1] as usize;
                if n == 0 {
                    return Err(SocksError::EmptyDomain);
                }
                let need = 2 + n + 2;
                if buf.len() < need {
                    return Err(SocksError::Incomplete {
                        needed: need,
                        have: buf.len(),
                    });
                }
                let name = std::str::from_utf8(&buf[2..2 + n])
                    .map_err(|_| SocksError::EmptyDomain)?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + n], buf[2 + n + 1]]);
                Ok((Target::Domain(name), port, need))
            }
            other => Err(SocksError::BadAtyp(other)),
        }
    }
}

/// Re-express an `Incomplete` error raised against a sub-slice in terms of the
/// whole buffer, so the number a reader acts on is the number of bytes to read
/// from *its* buffer, not from a temporary.
fn offset_incomplete(e: SocksError, offset: usize) -> SocksError {
    match e {
        SocksError::Incomplete { needed, have } => SocksError::Incomplete {
            needed: needed + offset,
            have: have + offset,
        },
        other => other,
    }
}

/// What the client asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub command: u8,
    pub target: Target,
    pub port: u16,
}

impl Request {
    /// Parse a request, returning how many bytes it consumed.
    ///
    /// Returns `Incomplete` with the exact length needed, so a stream reader can
    /// `read_exact` the rest instead of guessing a buffer size — which is how
    /// SOCKS parsers end up accepting half a domain name.
    pub fn parse(buf: &[u8]) -> Result<(Self, usize), SocksError> {
        if buf.is_empty() {
            return Err(SocksError::Incomplete { needed: 1, have: 0 });
        }
        if buf[0] != VERSION {
            return Err(SocksError::BadVersion(buf[0]));
        }
        if buf.len() < 2 {
            return Err(SocksError::Incomplete { needed: 2, have: 1 });
        }
        let command = buf[1];
        // Validate the command before the address: a BIND request with a valid
        // address must be refused as "command not supported", not accepted far
        // enough to open a socket.
        if !matches!(command, CMD_CONNECT | CMD_BIND | CMD_UDP_ASSOCIATE) {
            return Err(SocksError::BadCommand(command));
        }
        if buf.len() < 3 {
            return Err(SocksError::Incomplete { needed: 3, have: 2 });
        }
        if buf[2] != 0 {
            // RSV must be zero; a nonzero value means the client is not speaking
            // the protocol this parser implements.
            return Err(SocksError::BadVersion(buf[2]));
        }
        let (target, port, used) =
            Target::decode_with_len(&buf[3..]).map_err(|e| offset_incomplete(e, 3))?;
        let used = 3 + used;
        Ok((
            Self {
                command,
                target,
                port,
            },
            used,
        ))
    }

    /// Whether this is the only command the tunnel implements.
    pub fn is_connect(&self) -> bool {
        self.command == CMD_CONNECT
    }

    /// Whether this asks for a UDP relay.
    ///
    /// A separate question rather than `!is_connect()`, because BIND is refused and UDP is
    /// served: collapsing the two is how a relay gets handed a BIND request.
    pub fn is_udp_associate(&self) -> bool {
        self.command == CMD_UDP_ASSOCIATE
    }

    /// The reply to send for a request the tunnel will not serve.
    pub fn refusal(&self) -> Reply {
        match self.command {
            CMD_CONNECT => Reply::GeneralFailure,
            _ => Reply::CommandNotSupported,
        }
    }
}

/// The server's greeting answer: which method was chosen.
pub fn greeting_reply(method: u8) -> [u8; 2] {
    [VERSION, method]
}

/// Read a client greeting (`VER NMETHODS METHODS…`) and pick a method.
///
/// Returns the number of bytes consumed and the selected method, so a stream
/// reader can hand this the buffer it already read and then read the remainder.
pub fn parse_greeting(buf: &[u8]) -> Result<(usize, u8), SocksError> {
    if buf.is_empty() {
        return Err(SocksError::Incomplete { needed: 2, have: 0 });
    }
    if buf[0] != VERSION {
        return Err(SocksError::BadVersion(buf[0]));
    }
    if buf.len() < 2 {
        return Err(SocksError::Incomplete { needed: 2, have: 1 });
    }
    let n = buf[1] as usize;
    if buf.len() < 2 + n {
        return Err(SocksError::Incomplete {
            needed: 2 + n,
            have: buf.len(),
        });
    }
    let methods = &buf[2..2 + n];
    if methods.contains(&AUTH_NO_AUTH) {
        Ok((2 + n, AUTH_NO_AUTH))
    } else {
        // The caller must still send `05 FF` and close: silence looks to the
        // client like a hung proxy.
        Err(SocksError::NoAcceptableMethod)
    }
}

/// Encode a reply with `BND.ADDR = 0.0.0.0:0`.
///
/// The bound address is meaningless here: the connection is not a local socket
/// but a stream in the tunnel, and sing-box ignores the field. Sending
/// `0.0.0.0:0` is what every proxy does and is the honest answer — the tunnel
/// has no local address to report.
pub fn reply_bytes(rep: Reply) -> [u8; 10] {
    [
        VERSION,
        rep.as_u8(),
        0x00, // RSV
        ATYP_IPV4,
        0,
        0,
        0,
        0, // BND.ADDR
        0,
        0, // BND.PORT
    ]
}

/// Largest UDP payload a relay can be asked to carry.
///
/// The 65 535 is the IP datagram limit, 20 the smallest IPv4 header, 8 the UDP header.
/// Anything bigger cannot have come from a socket, so a reader that accepted it would be
/// trusting a corrupt header rather than carrying a jumbo datagram.
pub const MAX_DGRAM: usize = 65_507;

/// Encode a reply that names a real local socket as `BND.ADDR`/`BND.PORT`.
///
/// `UDP ASSOCIATE` is the one command where the field is load-bearing: the client sends
/// its datagrams to *this* address, so answering `0.0.0.0:0` the way `reply_bytes` does
/// would leave it with nowhere to send them.
pub fn reply_to(rep: Reply, bound: std::net::SocketAddr) -> Vec<u8> {
    let mut out = vec![VERSION, rep.as_u8(), 0x00];
    out.extend_from_slice(&Target::Ip(bound.ip()).encode(bound.port()));
    out
}

/// Parse the UDP header in front of a relayed datagram.
///
/// Returns the destination and the length of the header, so the caller hands only the
/// payload to the tunnel. This is a separate function from [`Request::parse`] rather than
/// a call to it for two reasons: the version field of a UDP header is `0x00` and not
/// `0x05` (RFC 1928 §7 — the value that trips implementations up), and the address here
/// names where to *send* a packet, not a stream to open.
pub fn parse_datagram(buf: &[u8]) -> Result<(Target, u16, usize), SocksError> {
    if buf.len() < 4 {
        return Err(SocksError::Incomplete {
            needed: 4,
            have: buf.len(),
        });
    }
    if buf[0] != 0 || buf[1] != 0 {
        return Err(SocksError::BadVersion(buf[0]));
    }
    if buf[2] != 0 {
        // There is no reassembly state, and the tunnel carries one datagram per frame:
        // relaying a fragment hands the origin a corrupt packet instead of one of two
        // pieces, which is worse than dropping it.
        return Err(SocksError::Fragmented(buf[2]));
    }
    let (target, port, used) =
        Target::decode_with_len(&buf[3..]).map_err(|e| offset_incomplete(e, 3))?;
    Ok((target, port, 3 + used))
}

/// Wrap a payload in the UDP header that names the peer it came from.
pub fn datagram_bytes(target: &Target, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + payload.len() + 21);
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    out.extend_from_slice(&target.encode(port));
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn a_greeting_offering_no_auth_is_accepted() {
        let (used, method) = parse_greeting(&[5, 1, 0]).expect("greeting");
        assert_eq!(used, 3);
        assert_eq!(method, AUTH_NO_AUTH);
    }

    #[test]
    fn a_greeting_offering_only_userpass_is_refused() {
        // Refusing is the correct answer: the loopback listener has no password
        // and must not accept a method it cannot perform.
        assert_eq!(
            parse_greeting(&[5, 2, 1, 2]),
            Err(SocksError::NoAcceptableMethod)
        );
    }

    #[test]
    fn a_greeting_that_offers_no_auth_among_others_picks_it() {
        let (used, method) = parse_greeting(&[5, 3, 1, 0, 2]).expect("greeting");
        assert_eq!(used, 5);
        assert_eq!(method, AUTH_NO_AUTH);
    }

    #[test]
    fn a_short_greeting_reports_the_exact_length_needed() {
        // So a reader can `read_exact` the rest instead of guessing.
        assert_eq!(
            parse_greeting(&[5, 3, 0]),
            Err(SocksError::Incomplete { needed: 5, have: 3 })
        );
    }

    #[test]
    fn socks4_is_refused_by_version_not_misparsed() {
        // Tolerating version 4 is how a SOCKS4 request gets read as a truncated
        // GREETING and a connect goes to the wrong place.
        assert_eq!(parse_greeting(&[4, 1, 0]), Err(SocksError::BadVersion(4)));
    }

    #[test]
    fn an_ipv4_connect_request_parses_with_its_exact_length() {
        let mut buf = vec![5, CMD_CONNECT, 0, ATYP_IPV4, 93, 184, 216, 34];
        buf.extend_from_slice(&443u16.to_be_bytes());
        let (req, used) = Request::parse(&buf).expect("request");
        assert_eq!(used, buf.len());
        assert_eq!(req.command, CMD_CONNECT);
        assert_eq!(req.port, 443);
        assert_eq!(
            req.target,
            Target::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
        assert!(req.is_connect());
    }

    #[test]
    fn a_domain_connect_request_parses_and_roundtrips_into_a_mux_open() {
        // The mux `Open` payload is the request itself, so this round trip is
        // the actual data path, not a convenience.
        let host = "example.test";
        let mut buf = vec![5, CMD_CONNECT, 0, ATYP_DOMAIN, host.len() as u8];
        buf.extend_from_slice(host.as_bytes());
        buf.extend_from_slice(&8080u16.to_be_bytes());
        let (req, used) = Request::parse(&buf).expect("request");
        assert_eq!(used, buf.len());
        assert_eq!(req.target, Target::Domain(host.into()));

        let encoded = req.target.encode(req.port);
        assert_eq!(encoded, buf[3..], "payload mux phải là request nguyên bản");

        let (back, port) = Target::decode(&encoded).expect("decode");
        assert_eq!(back, req.target);
        assert_eq!(port, 8080);
    }

    #[test]
    fn an_ipv6_connect_request_uses_nineteen_bytes() {
        let ip = Ipv6Addr::LOCALHOST;
        let mut buf = vec![5, CMD_CONNECT, 0, ATYP_IPV6];
        buf.extend_from_slice(&ip.octets());
        buf.extend_from_slice(&53u16.to_be_bytes());
        let (req, used) = Request::parse(&buf).expect("request");
        assert_eq!(used, 3 + 19);
        assert_eq!(req.target, Target::Ip(IpAddr::V6(ip)));
    }

    #[test]
    fn bind_and_udp_associate_are_refused_by_command_not_by_crash() {
        // Both are real commands; both are deliberately unimplemented. The
        // reply must say "command not supported", which is what tells a client
        // to fall back instead of retrying.
        for cmd in [CMD_BIND, CMD_UDP_ASSOCIATE] {
            let mut buf = vec![5, cmd, 0, ATYP_IPV4, 1, 2, 3, 4];
            buf.extend_from_slice(&80u16.to_be_bytes());
            let (req, _) = Request::parse(&buf).expect("parse");
            assert!(!req.is_connect());
            assert_eq!(req.refusal(), Reply::CommandNotSupported);
        }
    }

    #[test]
    fn an_unknown_command_is_refused_before_the_address_is_read() {
        // Otherwise a crafted request reaches the connector with a command the
        // tunnel does not implement.
        let buf = [5u8, 0x09, 0, ATYP_IPV4];
        assert_eq!(Request::parse(&buf), Err(SocksError::BadCommand(0x09)));
    }

    #[test]
    fn a_nonexistent_reserved_byte_is_refused() {
        let buf = [5u8, CMD_CONNECT, 1, ATYP_IPV4, 1, 1, 1, 1, 0, 80];
        assert!(Request::parse(&buf).is_err());
    }

    #[test]
    fn a_zero_length_domain_is_not_a_hostname() {
        let buf = [5u8, CMD_CONNECT, 0, ATYP_DOMAIN, 0, 0, 80];
        assert_eq!(Request::parse(&buf), Err(SocksError::EmptyDomain));
    }

    #[test]
    fn a_domain_at_the_maximum_length_is_encoded_without_truncation() {
        // Truncation would silently connect to a different host: the worst
        // possible failure, because it succeeds.
        let name = "a".repeat(255);
        let t = Target::Domain(name.clone());
        let encoded = t.encode(443);
        let (back, port) = Target::decode(&encoded).expect("decode");
        assert_eq!(port, 443);
        assert_eq!(back, Target::Domain(name));
    }

    #[test]
    fn a_truncated_domain_request_reports_what_is_missing() {
        let host = "verylonghostname.test";
        let mut buf = vec![5, CMD_CONNECT, 0, ATYP_DOMAIN, host.len() as u8];
        buf.extend_from_slice(&host.as_bytes()[..4]);
        match Request::parse(&buf) {
            Err(SocksError::Incomplete { needed, have }) => {
                // `needed` is measured from the start of the caller's buffer,
                // which is the number a reader acts on. Reporting it relative
                // to the address sub-slice made the reader stop three bytes
                // short of the port.
                assert_eq!(needed, 3 + 2 + host.len() + 2);
                assert_eq!(have, buf.len());
            }
            other => panic!("phải là Incomplete, nhận {other:?}"),
        }
    }

    #[test]
    fn a_reply_is_ten_bytes_and_says_ipv4_zero() {
        // Fixed shape regardless of the target: sing-box ignores BND.ADDR, and
        // inventing an address would be a lie the protocol does not require.
        let bytes = reply_bytes(Reply::Succeeded);
        assert_eq!(bytes.len(), 10);
        assert_eq!(&bytes[..2], &[VERSION, 0x00]);
        assert_eq!(bytes[3], ATYP_IPV4);
        assert_eq!(&bytes[4..], &[0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn every_reply_code_maps_to_its_rfc_number() {
        // The client displays these; a shifted table would report "host
        // unreachable" for "permission denied".
        for (rep, n) in [
            (Reply::Succeeded, 0x00),
            (Reply::GeneralFailure, 0x01),
            (Reply::NotAllowed, 0x02),
            (Reply::NetworkUnreachable, 0x03),
            (Reply::HostUnreachable, 0x04),
            (Reply::ConnectionRefused, 0x05),
            (Reply::TtlExpired, 0x06),
            (Reply::CommandNotSupported, 0x07),
            (Reply::AddressNotSupported, 0x08),
        ] {
            assert_eq!(rep.as_u8(), n, "{rep:?}");
        }
    }

    #[test]
    fn an_io_error_becomes_the_reply_the_user_should_see() {
        use std::io::ErrorKind;
        assert_eq!(
            Reply::from_io(ErrorKind::ConnectionRefused),
            Reply::ConnectionRefused
        );
        assert_eq!(Reply::from_io(ErrorKind::NotFound), Reply::HostUnreachable);
        assert_eq!(
            Reply::from_io(ErrorKind::PermissionDenied),
            Reply::NotAllowed
        );
        // Anything unrecognised is a general failure, not a success.
        assert_eq!(Reply::from_io(ErrorKind::Other), Reply::GeneralFailure);
    }

    #[test]
    fn a_refused_connect_is_general_failure_not_command_not_supported() {
        // The distinction drives what the client does next: a general failure
        // on CONNECT means the target is down, not that the proxy is broken.
        let mut buf = vec![5, CMD_CONNECT, 0, ATYP_IPV4, 1, 2, 3, 4];
        buf.extend_from_slice(&9u16.to_be_bytes());
        let (req, _) = Request::parse(&buf).expect("parse");
        assert_eq!(req.refusal(), Reply::GeneralFailure);
    }

    #[test]
    fn a_mux_open_payload_never_exceeds_the_cap_the_mux_allows() {
        // The two crates share an encoding; if the mux cap ever drops below the
        // SOCKS5 maximum, this fails at the source instead of on the wire.
        let name = "a".repeat(255);
        let encoded = Target::Domain(name).encode(65535);
        assert!(
            encoded.len() <= mirage_mux::frame::MAX_OPEN_PAYLOAD,
            "Open payload {} vượt {}",
            encoded.len(),
            mirage_mux::frame::MAX_OPEN_PAYLOAD
        );
    }

    #[test]
    fn a_datagram_header_round_trips_for_every_address_form() {
        for (target, port) in [
            (Target::Ip("93.184.216.34".parse().expect("v4")), 53),
            (Target::Ip("2001:db8::1".parse().expect("v6")), 3478),
            (Target::Domain("turn.example.org".into()), 443),
        ] {
            let bytes = datagram_bytes(&target, port, b"stun-binding");
            let (back, back_port, used) = parse_datagram(&bytes).expect("parse");
            assert_eq!(back, target, "địa chỉ phải nguyên vẹn");
            assert_eq!(back_port, port);
            assert_eq!(
                &bytes[used..],
                b"stun-binding",
                "used phải là độ dài header, payload tính từ đó"
            );
        }
    }

    /// The field that breaks SOCKS5 UDP implementations: RFC 1928 §7 says the version byte
    /// of a *datagram* header is X'00' ("reserved for future use"), while the *request*
    /// header's is 0x05. Reading either format with the other's parser is a silent refusal
    /// to relay anything, so both directions are pinned here.
    #[test]
    fn a_datagram_header_is_version_zero_and_a_request_is_five() {
        let mut good = datagram_bytes(&Target::Ip("1.2.3.4".parse().expect("v4")), 53, b"x");
        assert_eq!(good[0], 0, "UDP header phải mở đầu bằng 0");
        assert_eq!(
            parse_datagram(&good).expect("parse").2,
            3 + 7,
            "ATYP_IPV4 + addr + port"
        );

        good[0] = VERSION;
        assert_eq!(
            parse_datagram(&good),
            Err(SocksError::BadVersion(VERSION)),
            "05 ở đây là client hiểu nhầm thành request"
        );

        // And the other way: Request::parse must not accept the datagram form.
        let bytes = datagram_bytes(&Target::Ip("1.2.3.4".parse().expect("v4")), 53, b"x");
        assert_eq!(
            Request::parse(&bytes),
            Err(SocksError::BadVersion(0)),
            "request vẫn phải cần version 5"
        );
    }

    /// Fragmented UDP cannot be relayed without reassembly state, and the tunnel has none:
    /// forwarding a fragment hands the origin a corrupt packet and no way to tell.
    #[test]
    fn a_fragment_is_refused_rather_than_forwarded() {
        for frag in [1u8, 2, 127, 255] {
            let mut bytes = datagram_bytes(&Target::Ip("1.2.3.4".parse().expect("v4")), 53, b"x");
            bytes[2] = frag;
            assert_eq!(
                parse_datagram(&bytes),
                Err(SocksError::Fragmented(frag)),
                "FRAG = {frag} phải bị chặn"
            );
        }
    }

    #[test]
    fn a_short_datagram_header_asks_for_exactly_the_missing_bytes() {
        // A caller holding a 3-byte read must know it needs the first address byte, and a
        // caller holding half a domain must know how long the *header* is in its own buffer
        // — the offset trap `Request::parse` already documents for the same reason.
        assert_eq!(
            parse_datagram(&[0, 0, 0]),
            Err(SocksError::Incomplete { needed: 4, have: 3 })
        );
        let payload = b"ping";
        let name = "stun.l.google.com";
        let bytes = datagram_bytes(&Target::Domain(name.into()), 19302, payload);
        // VER RSV FRAG + ATYP + len + name + 2 port bytes.
        let header = 3 + 1 + 1 + name.len() + 2;
        assert_eq!(bytes.len(), header + payload.len(), "self check");
        let cut = &bytes[..header - 2];
        assert_eq!(
            parse_datagram(cut),
            Err(SocksError::Incomplete {
                needed: header,
                have: cut.len()
            }),
            "Incomplete phải tính trên buffer của người gọi"
        );
    }

    /// `reply_bytes` answers `0.0.0.0:0`, which is right for CONNECT and useless for
    /// UDP ASSOCIATE: the client needs the relay's address or it has nowhere to send.
    #[test]
    fn a_reply_can_name_the_relay_socket() {
        let v4 = reply_to(Reply::Succeeded, "127.0.0.1:41000".parse().expect("addr"));
        assert_eq!(v4.len(), 10, "IPv4 reply là 10 byte");
        assert_eq!(&v4[..4], &[VERSION, 0, 0, ATYP_IPV4]);
        assert_eq!(&v4[4..8], &[127, 0, 0, 1]);
        assert_eq!(&v4[8..], &41000u16.to_be_bytes());

        let v6 = reply_to(Reply::Succeeded, "[::1]:8080".parse().expect("addr"));
        assert_eq!(v6.len(), 22, "IPv6 reply là 22 byte");
        assert_eq!(v6[3], ATYP_IPV6);
        assert_eq!(&v6[20..], &8080u16.to_be_bytes());

        // A refusal names the same socket: the reply's shape is set by the address family,
        // not by the command, because a client reads these fields positionally.
        let refused = reply_to(
            Reply::CommandNotSupported,
            "127.0.0.1:41000".parse().expect("addr"),
        );
        assert_eq!(refused.len(), v4.len(), "cùng họ địa chỉ thì cùng độ dài");
        assert_eq!(refused[1], Reply::CommandNotSupported.as_u8());
    }

    #[test]
    fn udp_associate_is_a_command_this_tunnel_serves() {
        let mut buf = vec![5, CMD_UDP_ASSOCIATE, 0, ATYP_IPV4, 0, 0, 0, 0];
        buf.extend_from_slice(&0u16.to_be_bytes());
        let (req, _) = Request::parse(&buf).expect("parse");
        assert!(req.is_udp_associate());
        assert!(!req.is_connect(), "CONNECT và UDP là hai đường khác nhau");
        // BIND is still refused, and `refusal` must not have become "everything but
        // CONNECT is fine" on the way to adding UDP.
        let mut bind = buf.clone();
        bind[1] = CMD_BIND;
        let (bind, _) = Request::parse(&bind).expect("parse");
        assert_eq!(bind.refusal(), Reply::CommandNotSupported);
        assert!(!bind.is_udp_associate());
    }
}
