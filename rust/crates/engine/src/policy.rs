//! Which destinations a node is willing to dial on somebody else's behalf.
//!
//! # Why this is not the client's problem
//!
//! The client's routing table decides what enters the tunnel; once a stream is
//! inside, the *node* is the one holding the socket, and only the node can decide
//! what it connects to. A policy that lived on the client would be a policy any
//! client could delete. The client side of this pair has no policy at all — its
//! `Side::Client` mux refuses peer-initiated streams by id parity
//! ([`mirage_mux::Side`]), so this code only ever runs where it was installed.
//!
//! # The refusal set, and why part of it has no flag
//!
//! Two knobs: [`allow_private`](RelayPolicy::allow_private) for the ranges an
//! operator behind a NAT genuinely needs, and
//! [`allow_loopback`](RelayPolicy::allow_loopback) for a node that is also a test
//! rig. Everything else on the deny list is refused with **no way to allow it**:
//!
//! * **link-local** (`169.254.0.0/16`, `fe80::/10`) — every cloud's instance
//!   metadata service lives here, and on EC2, GCP and Azure an unauthenticated
//!   `GET /latest/meta-data/iam/` from the node hands out the node's own IAM
//!   credentials. A flag that a tired operator can add at 2 a.m. to "make the
//!   proxy work" is a flag that will be added.
//! * **unspecified** (`0.0.0.0`, `::`) — routes to "this host" on some stacks and
//!   is a loopback that survives a naive `is_loopback()` check.
//! * **multicast** (`224.0.0.0/4`, `ff00::/12`) — a relay that can join a
//!   multicast group is an amplifier.
//! * **`0.0.0.0/8`, benchmark (`198.18.0.0/15`), and the IETF reserved tail** — no
//!   legitimate VPN destination, and `0/8` is "this network" in the same sense as
//!   the unspecified address.
//!
//! # The check runs on answers, not on names
//!
//! A domain is resolved by the node, so the policy is applied to **every address
//! the name resolves to**: one refused record refuses the whole open. That is the
//! shape that survives DNS rebinding, where `evil.example` answers `203.0.113.7`
//! to a reputation check and `169.254.169.254` to the node's resolver seconds
//! later. A name denylist would not: it inspects the request, and the request is
//! the part the attacker controls least honestly.
//!
//! There is also no re-resolution between the check and the connect — the socket
//! is aimed at the exact `SocketAddr` that was vetted — so the check cannot be
//! raced by a second, different answer.

use mirage_socks5::Target;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// A destination this node will not dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// 127.0.0.0/8 or ::1.
    Loopback,
    /// RFC1918, IPv6 ULA (fc00::/7) or CGNAT (100.64.0.0/10).
    Private,
    /// 169.254.0.0/16 or fe80::/10 — the metadata-service range.
    LinkLocal,
    /// 224.0.0.0/4 or ff00::/12.
    Multicast,
    /// 0.0.0.0 or ::, and everything in 0.0.0.0/8.
    Unspecified,
    /// Ranges IETF holds back: benchmark, documentation, and the reserved tail.
    Reserved,
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Denied::Loopback => "đích loopback",
            Denied::Private => "đích mạng riêng",
            Denied::LinkLocal => "đích link-local (metadata của node)",
            Denied::Multicast => "đích multicast",
            Denied::Unspecified => "đích not-set",
            Denied::Reserved => "đích trong dải reserved",
        };
        write!(f, "{text}")
    }
}

impl std::error::Error for Denied {}

/// What a node will relay to.
///
/// The default is the locked configuration: public destinations only. A node that
/// means to serve a private network says so twice (two flags), and a node that
/// forgets to say anything still cannot be pointed at its own metadata service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RelayPolicy {
    /// RFC1918 / ULA / CGNAT may be dialled.
    pub allow_private: bool,
    /// Loopback may be dialled. Off by default, and a node that needs it on is a
    /// node being used as a test rig — say so in the deployment.
    pub allow_loopback: bool,
}

impl RelayPolicy {
    /// Public destinations only. What every node starts with.
    pub fn public() -> Self {
        Self::default()
    }

    /// Loopback and private ranges included.
    ///
    /// Named so it cannot be mistaken for a default: this is the policy of a node
    /// that is *also* its own client, which is what an in-process test is. No
    /// command-line flag produces it — an operator sets the two knobs separately —
    /// and even here link-local, multicast and the reserved ranges stay refused, so
    /// a test rig cannot be pointed at a metadata service by accident.
    pub fn permissive() -> Self {
        Self {
            allow_private: true,
            allow_loopback: true,
        }
    }

    /// Whether a resolved address may be dialled.
    pub fn check_addr(&self, addr: SocketAddr) -> Result<(), Denied> {
        match classify(addr.ip()) {
            Class::Loopback if !self.allow_loopback => Err(Denied::Loopback),
            Class::Private if !self.allow_private => Err(Denied::Private),
            Class::LinkLocal => Err(Denied::LinkLocal),
            Class::Multicast => Err(Denied::Multicast),
            Class::Unspecified => Err(Denied::Unspecified),
            Class::Reserved => Err(Denied::Reserved),
            _ => Ok(()),
        }
    }

    /// Whether the *request* may be attempted at all, before the node spends a
    /// resolver round trip on it. Only catches IP literals; a domain is checked
    /// after it resolves, which is the only point at which its addresses exist.
    pub fn check_target(&self, target: &Target, port: u16) -> Result<(), Denied> {
        match target {
            Target::Ip(ip) => self.check_addr(SocketAddr::new(*ip, port)),
            Target::Domain(_) => Ok(()),
        }
    }
}

/// Coarse classes of an address, for the policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Loopback,
    Private,
    LinkLocal,
    Multicast,
    Unspecified,
    Reserved,
    Public,
}

/// Which class an address belongs to.
///
/// Two IPv6 spellings of an IPv4 address have to be unwrapped, and they are handled
/// differently on purpose:
///
/// * `::ffff:a.b.c.d` (mapped) *is* the v4 address on every current stack, so it gets
///   exactly the v4 verdict. Folding it is not tidiness: `Ipv6Addr::is_loopback()` is
///   true only for `::1` and `is_link_local()` only reads v6 ranges, so
///   `::ffff:169.254.169.254` walks past a naive check and reaches the metadata
///   service, and the family the socket is built with is decided from this same value.
/// * `::a.b.c.d` (IPv4-compatible, RFC 4291 — deprecated and never implemented by
///   Linux) is refused outright rather than folded. Nothing legitimate is dialled
///   with it, and unwrapping it would be wrong in the other direction: `::1` has the
///   same shape, and reading the loopback address as `0.0.0.1` would break v6
///   loopback on a node that has no business being broken.
fn classify(ip: IpAddr) -> Class {
    if let IpAddr::V6(v6) = ip {
        if v6.is_loopback() {
            return Class::Loopback;
        }
        if let Some(v4) = v6.to_ipv4_mapped() {
            return classify_v4(v4);
        }
        if is_v4_compatible(v6) {
            return Class::Unspecified;
        }
    }
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// `::a.b.c.d`: ninety-six leading zero bits and something in the low thirty-two.
fn is_v4_compatible(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] | s[1] | s[2] | s[3] | s[4] | s[5]) == 0 && (s[6] | s[7]) != 0
}

fn classify_v4(ip: Ipv4Addr) -> Class {
    if ip.is_loopback() {
        return Class::Loopback;
    }
    if ip.is_link_local() {
        return Class::LinkLocal;
    }
    if ip.is_private() || is_cgnat(ip) {
        // 100.64.0.0/10 is carrier-grade NAT (RFC 6598): private in every way an
        // operator cares about, and *not* covered by `is_private()`. A node inside
        // a CGNAT'd network reaching a neighbour behind the same one is a normal
        // thing to want, so it moves with the `allow_private` knob.
        return Class::Private;
    }
    if ip.is_multicast() {
        return Class::Multicast;
    }
    if ip.is_unspecified() || ip.octets()[0] == 0 {
        // `0.0.0.0/8` is "this host on this network" (RFC 1122 §3.2.1.3). Only
        // `0.0.0.0` itself is `is_unspecified()`.
        return Class::Unspecified;
    }
    if is_v4_reserved(ip) {
        return Class::Reserved;
    }
    Class::Public
}

fn is_cgnat(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn classify_v6(ip: Ipv6Addr) -> Class {
    let first = ip.segments()[0];
    if ip.is_loopback() {
        return Class::Loopback;
    }
    if first & 0xffc0 == 0xfe80 {
        return Class::LinkLocal; // fe80::/10
    }
    if first & 0xfe00 == 0xfc00 {
        return Class::Private; // fc00::/7, unique local
    }
    if ip.is_multicast() {
        return Class::Multicast;
    }
    if ip.is_unspecified() {
        return Class::Unspecified;
    }
    if is_v6_reserved(ip) {
        return Class::Reserved;
    }
    Class::Public
}

/// IPv4 ranges with no plausible VPN destination.
fn is_v4_reserved(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    match a {
        // 192.0.0.0/24 IETF protocol assignments, 192.0.1.0/24 IPP, 192.0.2.0/24
        // documentation.
        192 if b == 0 && c <= 2 => true,
        // 198.18.0.0/15 benchmarking.
        198 if b == 18 || b == 19 => true,
        // 240.0.0.0/4 reserved for future use, and it swallows the limited
        // broadcast address 255.255.255.255 as well.
        240..=255 => true,
        _ => false,
    }
}

/// IPv6 ranges with no plausible VPN destination, from the leading 16 bits.
fn is_v6_reserved(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // 2002::/16 is 6to4: the embedded IPv4 is reached through *some* relay's
    // choice, so the node's traffic leaves toward an address it never vetted.
    s[0] == 0x2002
    // 2001:db8::/32 documentation. Only the /32, because 2001::/16 is full of real
    // global space (Google's 2001:4860::/32 lives there).
        || (s[0] == 0x2001 && s[1] == 0x0db8)
    // e000::/3 was site-local and is now held back. The v6 ranges above it that
    // this also catches (fc00, fe80, ff00) were classified before we got here.
        || (s[0] & 0xe000 == 0xe000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn v4(text: &str) -> IpAddr {
        text.parse().expect("ipv4")
    }

    fn v6(text: &str) -> IpAddr {
        text.parse().expect("ipv6")
    }

    #[test]
    fn a_public_destination_needs_no_flag() {
        let p = RelayPolicy::public();
        for ip in [v4("8.8.8.8"), v4("1.1.1.1"), v6("2606:4700:4700::1111")] {
            assert_eq!(p.check_addr(SocketAddr::new(ip, 443)), Ok(()), "{ip}");
        }
    }

    #[test]
    fn private_needs_its_flag_and_loopback_needs_its_own() {
        let mut p = RelayPolicy::public();
        assert_eq!(
            p.check_addr("10.0.0.5:80".parse().expect("addr")),
            Err(Denied::Private)
        );
        assert_eq!(
            p.check_addr("127.0.0.1:80".parse().expect("addr")),
            Err(Denied::Loopback)
        );
        p.allow_private = true;
        assert_eq!(p.check_addr("10.0.0.5:80".parse().expect("addr")), Ok(()));
        assert_eq!(
            p.check_addr("127.0.0.1:80".parse().expect("addr")),
            Err(Denied::Loopback),
            "mở mạng riêng không đương nhiên mở luôn loopback"
        );
        p.allow_loopback = true;
        assert_eq!(p.check_addr("127.0.0.1:80".parse().expect("addr")), Ok(()));
    }

    #[test]
    fn metadata_range_has_no_flag() {
        // The one that matters most: no combination of the two knobs opens it.
        let all = RelayPolicy::permissive();
        for ip in [
            v4("169.254.169.254"),
            v4("169.254.0.1"),
            v6("fe80::1"),
            v6("febf::dead:beef"),
        ] {
            assert_eq!(
                all.check_addr(SocketAddr::new(ip, 80)),
                Err(Denied::LinkLocal),
                "{ip} vẫn phải bị từ chối khi bật cả hai cờ"
            );
        }
    }

    #[test]
    fn a_v6_spelling_of_a_v4_address_gets_the_v4_verdict() {
        // `::ffff:a.b.c.d` is the v4 address on any current stack. Property worth
        // more than any single case: two spellings of one destination must never get
        // two verdicts, because the policy is read by a human from the log and the
        // socket is built from the bytes.
        let pairs = [
            ("::ffff:127.0.0.1", "127.0.0.1"),
            ("::ffff:169.254.169.254", "169.254.169.254"),
            ("::ffff:10.0.0.1", "10.0.0.1"),
            ("::ffff:8.8.8.8", "8.8.8.8"),
            ("::ffff:100.64.0.1", "100.64.0.1"),
            ("::ffff:0.0.0.0", "0.0.0.0"),
        ];
        for (six, four) in pairs {
            for policy in [RelayPolicy::public(), RelayPolicy::permissive()] {
                let as_v6 = SocketAddr::new(v6(six), 80);
                let as_v4 = SocketAddr::new(v4(four), 80);
                assert_eq!(
                    policy.check_addr(as_v6),
                    policy.check_addr(as_v4),
                    "{six} phải xử lý như {four}"
                );
            }
        }
        assert_eq!(
            RelayPolicy::permissive().check_addr(SocketAddr::new(v6("::ffff:169.254.169.254"), 80)),
            Err(Denied::LinkLocal),
            "bật cả hai cờ vẫn không đọc được metadata qua vỏ v6"
        );
    }

    #[test]
    fn the_deprecated_v4_compatible_form_is_refused_instead_of_guessed() {
        // `::169.254.169.254` has ninety-six leading zero bits like `::1` does. Folding
        // it would therefore have to special-case loopback to avoid breaking v6
        // loopback — and unwrapping a prefix no current stack routes is a rule written
        // for an attack, not for a user. Refusing is the answer that is correct on
        // every stack.
        for text in ["::169.254.169.254", "::10.0.0.1", "::8.8.8.8", "::1.2.3.4"] {
            assert_eq!(
                RelayPolicy::permissive().check_addr(SocketAddr::new(v6(text), 80)),
                Err(Denied::Unspecified),
                "{text}"
            );
        }
        // The address that shares their shape stays what it is.
        assert_eq!(
            RelayPolicy::public().check_addr(SocketAddr::new(v6("::1"), 80)),
            Err(Denied::Loopback)
        );
        assert_eq!(
            RelayPolicy::permissive().check_addr(SocketAddr::new(v6("::1"), 80)),
            Ok(())
        );
        // And all-zero stays "not set", not `0.0.0.1` through a fold.
        assert_eq!(
            RelayPolicy::permissive().check_addr(SocketAddr::new(v6("::"), 80)),
            Err(Denied::Unspecified)
        );
    }

    #[test]
    fn an_ipv4_mapped_v6_target_does_not_slip_past_the_checks() {
        // The bypass this module exists to close: the socket family is v6, so the
        // naive `is_loopback()`/`is_link_local()` pair reads `::ffff:...` as neither,
        // and the node connects to its own metadata service through an address that
        // looks like a v6 literal in the log.
        let all = RelayPolicy {
            allow_private: true,
            allow_loopback: true,
        };
        let mapped = |last: &str| v6(&format!("::ffff:{last}"));
        assert_eq!(
            RelayPolicy::public().check_addr(SocketAddr::new(mapped("127.0.0.1"), 80)),
            Err(Denied::Loopback)
        );
        assert_eq!(
            all.check_addr(SocketAddr::new(mapped("169.254.169.254"), 80)),
            Err(Denied::LinkLocal)
        );
        assert_eq!(
            RelayPolicy::public().check_addr(SocketAddr::new(mapped("10.1.2.3"), 80)),
            Err(Denied::Private)
        );
        assert_eq!(
            RelayPolicy::public().check_addr(SocketAddr::new(mapped("8.8.8.8"), 80)),
            Ok(())
        );
    }

    #[test]
    fn multicast_unspecified_and_reserved_are_always_refused() {
        for (ip, want) in [
            (v4("224.0.0.1"), Denied::Multicast),
            (v4("239.255.255.255"), Denied::Multicast),
            (v6("ff02::1"), Denied::Multicast),
            (v4("0.0.0.0"), Denied::Unspecified),
            (v4("0.1.2.3"), Denied::Unspecified),
            (v6("::"), Denied::Unspecified),
            (v4("198.18.0.1"), Denied::Reserved),
            (v4("240.0.0.1"), Denied::Reserved),
            (v4("255.255.255.255"), Denied::Reserved),
            (v4("100.64.0.1"), Denied::Private),
            (v6("fd12::1"), Denied::Private),
            (v6("2002:0102:0304::1"), Denied::Reserved),
            (v6("2001:db8::1"), Denied::Reserved),
        ] {
            let all = RelayPolicy {
                allow_private: true,
                allow_loopback: true,
            };
            // The two flags may relax private/loopback, never the rest.
            let got = if matches!(want, Denied::Private) {
                RelayPolicy::public()
                    .check_addr(SocketAddr::new(ip, 80))
                    .err()
            } else {
                all.check_addr(SocketAddr::new(ip, 80)).err()
            };
            assert_eq!(got, Some(want), "{ip} phải là {want}");
        }
    }

    #[test]
    fn an_ip_literal_is_refused_before_the_node_resolves_anything() {
        let p = RelayPolicy::public();
        assert_eq!(
            p.check_target(&Target::Ip(v4("127.0.0.1")), 80),
            Err(Denied::Loopback)
        );
        assert_eq!(p.check_target(&Target::Ip(v4("8.8.8.8")), 53), Ok(()));
        // A name is not a refusal candidate until it has answers; the node is not
        // in the business of guessing what a hostname resolves to.
        assert_eq!(
            p.check_target(&Target::Domain("internal.example".into()), 80),
            Ok(())
        );
    }

    #[test]
    fn every_denied_class_names_the_address_in_its_message() {
        // The string goes back to an authorised client as the OpenErr reason, and
        // "not allowed" alone makes every support thread start with a screenshot.
        for d in [
            Denied::Loopback,
            Denied::Private,
            Denied::LinkLocal,
            Denied::Multicast,
            Denied::Unspecified,
            Denied::Reserved,
        ] {
            let text = d.to_string();
            assert!(!text.is_empty(), "{d:?}");
            assert!(text.chars().count() > 8, "lý do quá ngắn để dùng: {text}");
        }
    }

    #[test]
    fn the_classifier_does_not_contradict_the_standard_library() {
        // `classify` reimplements range arithmetic, so pin it against std's own
        // predicates on the addresses where both have an opinion.
        for last in [1u8, 99, 126] {
            let ip = Ipv4Addr::new(127, 0, 0, last);
            assert_eq!(classify(IpAddr::V4(ip)), Class::Loopback);
            assert!(ip.is_loopback());
        }
        for ip in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 9, 9),
        ] {
            assert_eq!(classify(IpAddr::V4(ip)), Class::Private, "{ip}");
            assert!(ip.is_private());
        }
        let ip = Ipv4Addr::new(169, 254, 1, 1);
        assert_eq!(classify(IpAddr::V4(ip)), Class::LinkLocal);
        assert!(ip.is_link_local());
        assert_eq!(classify(IpAddr::V6(Ipv6Addr::LOCALHOST)), Class::Loopback);
        assert_eq!(
            classify(IpAddr::V6("ff02::2".parse().expect("ipv6"))),
            Class::Multicast
        );
    }
}
