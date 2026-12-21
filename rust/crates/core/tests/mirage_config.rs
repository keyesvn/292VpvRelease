//! The MIRAGE-X config shape.
//!
//! These cases have no 1.5.9 counterpart — the tunnel did not exist then — so they
//! cannot go through `golden.rs`, which compares against the old builder's output.
//! Instead each mode is pinned to a recorded fixture *and* checked for the properties
//! that make the design work. The fixture catches accidental drift; the assertions
//! catch drift that would still be internally consistent.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use vpn_core::singbox::{self, BuildInput, MirageEndpoint, TunOptions};
use vpn_core::BuildError;
use vpn_proto::{AppEntry, Profile, RouteMode};

const SOCKS_PORT: u16 = 1271;
const NODE_HOST: &str = "vn-hanoi-3.example.com";
const NODE_IP: &str = "103.190.37.169";
const MODES: [RouteMode; 3] = [
    RouteMode::All,
    RouteMode::SelectedOnly,
    RouteMode::BypassSelected,
];

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn mirage_profile() -> Profile {
    Profile::Url {
        id: "p1".into(),
        name: "VN Hanoi 3".into(),
        url: format!("mirage://{NODE_HOST}:443?tcp=8443"),
    }
}

/// The input a connect produces today: sing-box owns the TUN, the tunnel owns the
/// session, and the node's address is excluded from the auto route.
fn input(profile: &Profile, mode: RouteMode) -> BuildInput<'_> {
    BuildInput {
        profile,
        mode,
        apps: &[],
        running: &[],
        tun: Some(TunOptions::default()),
        local_port: 2080,
        clash_secret: "s3cret",
        cache_path: "C:\\cache.db",
        physical_ipv4: None,
        mirage: Some(MirageEndpoint {
            socks_port: SOCKS_PORT,
            server: NODE_HOST.into(),
            exclude_addresses: vec![format!("{NODE_IP}/32")],
            process_paths: vec![r"C:\Program Files\292VPN\292vpn-svc.exe".into()],
        }),
    }
}

fn fixture_name(mode: RouteMode) -> &'static str {
    match mode {
        RouteMode::All => "mirage-all",
        RouteMode::SelectedOnly => "mirage-selected-only",
        RouteMode::BypassSelected => "mirage-bypass-selected",
    }
}

fn build(mode: RouteMode) -> Value {
    let profile = mirage_profile();
    singbox::build(&input(&profile, mode)).expect("build MIRAGE-X")
}

/// Write the MIRAGE-X fixtures after a deliberate, reviewed change.
/// `cargo test -p vpn-core --test mirage_config -- --ignored write_mirage_fixtures`
#[test]
#[ignore]
fn write_mirage_fixtures() {
    for mode in MODES {
        let doc = build(mode);
        let text = serde_json::to_string_pretty(&doc).expect("serialise");
        let path = golden_dir().join(format!("{}.json", fixture_name(mode)));
        std::fs::write(&path, format!("{text}\n")).expect("ghi fixture");
    }
}

#[test]
fn every_mode_matches_its_recorded_config() {
    for mode in MODES {
        let path = golden_dir().join(format!("{}.json", fixture_name(mode)));
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("thiếu {}: {e}", path.display()));
        let expected: Value = serde_json::from_str(&text).expect("fixture hợp lệ JSON");
        let actual = build(mode);
        assert_eq!(
            expected,
            actual,
            "{} lệch so với fixture — nếu thay đổi là chủ ý, chạy write_mirage_fixtures \
             rồi xem lại diff",
            fixture_name(mode)
        );
    }
}

#[test]
fn fixtures_are_complete_documents() {
    // A truncated write would otherwise pass the comparison while proving nothing.
    for mode in MODES {
        let path = golden_dir().join(format!("{}.json", fixture_name(mode)));
        let text = std::fs::read_to_string(&path).expect("fixture");
        let doc: Value = serde_json::from_str(&text).expect("JSON");
        for section in [
            "log",
            "dns",
            "inbounds",
            "outbounds",
            "route",
            "experimental",
        ] {
            assert!(
                doc.get(section).is_some(),
                "{}: thiếu {section}",
                fixture_name(mode)
            );
        }
    }
}

fn outbound<'a>(doc: &'a Value, tag: &str) -> &'a Value {
    doc["outbounds"]
        .as_array()
        .expect("outbounds")
        .iter()
        .find(|o| o["tag"] == tag)
        .unwrap_or_else(|| panic!("không có outbound {tag}"))
}

fn inbound<'a>(doc: &'a Value, kind: &str) -> Option<&'a Value> {
    doc["inbounds"]
        .as_array()
        .expect("inbounds")
        .iter()
        .find(|i| i["type"] == kind)
}

#[test]
fn the_proxy_outbound_is_the_local_tunnel_not_the_node() {
    // This is the whole adapter: sing-box must never learn the node's address as a
    // server it dials itself, or the session, credit and certificate handling would
    // have to be duplicated inside sing-box.
    for mode in MODES {
        let doc = build(mode);
        let proxy = outbound(&doc, "proxy-out");
        assert_eq!(proxy["type"], "socks");
        assert_eq!(proxy["version"], "5");
        assert_eq!(proxy["server"], "127.0.0.1");
        assert_eq!(proxy["server_port"], json!(SOCKS_PORT));
        let text = serde_json::to_string(&doc).expect("serialise");
        assert!(
            !text.contains(&format!("\"server\": \"{NODE_HOST}\"")),
            "tên node không được xuất hiện như server của outbound: {text}"
        );
    }
}

#[test]
fn voip_gets_its_own_outbound_so_voice_and_bulk_use_separate_streams() {
    // Two tags on one listener is what makes the split real: sing-box keeps a
    // separate connection pool per outbound, and each pool becomes its own mux stream
    // with its own credit window. Under the old protocols this cost a second TLS
    // session, a second set of RTTs and a second thing to fail.
    let doc = build(RouteMode::All);
    let voip = outbound(&doc, "voip-out");
    assert_eq!(voip["type"], "socks");
    assert_eq!(voip["server_port"], json!(SOCKS_PORT));
    assert_ne!(
        voip["tag"], "proxy-out",
        "hai outbound cùng tag sẽ bị sing-box từ chối"
    );

    let rules = doc["route"]["rules"].as_array().expect("rules");
    let sip = rules
        .iter()
        .find(|r| r["outbound"] == "voip-out" && r.get("port").is_some())
        .expect("phải có rule cổng SIP đi voip-out");
    assert!(
        serde_json::to_string(sip)
            .expect("serialise")
            .contains("5060"),
        "rule SIP phải chỉ ra cổng: {sip}"
    );
}

#[test]
fn the_tun_is_kept_and_excludes_the_node_address() {
    // sing-box still owns the interface — per-app split tunnelling needs process
    // attribution, and a proxy cannot get it. What changed is who dials the node:
    // this process does, so its packets must be kept off the interface sing-box made.
    let doc = build(RouteMode::All);
    let tun = inbound(&doc, "tun").expect("MIRAGE-X vẫn chạy với tun-in của sing-box");
    assert_eq!(tun["tag"], "tun-in");
    assert_eq!(tun["auto_route"], json!(true));
    assert_eq!(tun["stack"], "system");
    assert_eq!(
        tun["route_exclude_address"],
        json!([format!("{NODE_IP}/32")]),
        "thiếu route_exclude_address là tunnel tự chở chính nó"
    );
}

#[test]
fn proxy_only_mode_still_has_the_mixed_inbound() {
    // `local-in` is what the user points a single application at, and it is also the
    // inbound the old configs referenced by tag in a rule. Both must survive the
    // adapter unchanged.
    let with_tun = build(RouteMode::All);
    assert!(inbound(&with_tun, "mixed").is_some());
    assert_eq!(with_tun["inbounds"][1]["tag"], "local-in");

    let profile = mirage_profile();
    let mut without = input(&profile, RouteMode::All);
    without.tun = None;
    let doc = singbox::build(&without).expect("build không TUN");
    assert!(
        inbound(&doc, "tun").is_none(),
        "tun phải biến mất khi người dùng tắt VPN mode"
    );
    assert!(inbound(&doc, "mixed").is_some());
}

#[test]
fn the_node_is_routed_direct_so_the_tunnel_does_not_carry_itself() {
    // Two mechanisms, one goal: the name (or address) in the link is matched by a
    // route rule so the tunnel's own connections leave through `direct-out`, and the
    // address is excluded from the auto route so those connections do not come back
    // through the TUN. Dropping either one produces a tunnel that works until the
    // first rekey.
    let doc = build(RouteMode::All);
    let rules = doc["route"]["rules"].as_array().expect("rules");
    let permit = rules
        .iter()
        .find(|r| {
            r["outbound"] == "direct-out"
                && r["domain"]
                    .as_array()
                    .is_some_and(|d| d.iter().any(|v| v == NODE_HOST))
        })
        .expect("phải có rule direct cho tên node");
    assert_eq!(permit["domain"].as_array().expect("domain").len(), 1);
}

#[test]
fn an_ipv6_node_is_permitted_at_host_scope() {
    // A `/32` is only "this host" for IPv4. On an IPv6 literal the same suffix is a
    // /32 *prefix* - 2^96 addresses - so the rule that exists to keep the tunnel's own
    // packets out of the tunnel would instead send that whole prefix direct. In
    // "tunnel everything" mode that is a silent bypass, not a cosmetic detail.
    let profile = Profile::Url {
        id: "p6".into(),
        name: "VN Hanoi 6".into(),
        url: "mirage://[2001:db8::1]:443".into(),
    };
    let mut i = input(&profile, RouteMode::All);
    i.mirage = Some(MirageEndpoint {
        socks_port: SOCKS_PORT,
        server: "2001:db8::1".into(),
        exclude_addresses: vec!["2001:db8::1/128".into()],
        process_paths: Vec::new(),
    });
    let doc = singbox::build(&i).expect("build");
    let permit = doc["route"]["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|r| r["outbound"] == "direct-out" && r["ip_cidr"].is_array())
        .expect("phải có rule direct cho node");
    assert_eq!(
        permit["ip_cidr"],
        json!(["2001:db8::1/128"]),
        "node IPv6 phải được miễn ở mức /128: {permit}"
    );
}

#[test]
fn no_excluded_address_omits_the_field() {
    // sing-box accepts an empty list, but an empty `route_exclude_address` in a
    // reviewed config reads like someone forgot to fill it in.
    let profile = Profile::Url {
        id: "p1".into(),
        name: "VN Hanoi 3".into(),
        url: format!("mirage://{NODE_HOST}:443"),
    };
    let mut i = input(&profile, RouteMode::All);
    i.mirage = Some(MirageEndpoint {
        socks_port: SOCKS_PORT,
        server: NODE_HOST.into(),
        exclude_addresses: vec![],
        process_paths: Vec::new(),
    });
    let doc = singbox::build(&i).expect("build");
    let tun = inbound(&doc, "tun").expect("tun-in");
    assert!(
        tun.get("route_exclude_address").is_none(),
        "danh sách rỗng thì không phát field: {tun}"
    );
}

#[test]
fn the_tunnel_port_comes_from_the_endpoint() {
    // Nothing may hardcode 1080: the daemon binds an ephemeral port and reads it back,
    // and two users running a test tunnel on one machine must not collide.
    let profile = mirage_profile();
    let mut i = input(&profile, RouteMode::All);
    i.mirage = Some(MirageEndpoint {
        socks_port: 1881,
        server: NODE_HOST.into(),
        exclude_addresses: vec![],
        process_paths: Vec::new(),
    });
    let doc = singbox::build(&i).expect("build");
    assert_eq!(outbound(&doc, "proxy-out")["server_port"], json!(1881));
    assert_eq!(outbound(&doc, "voip-out")["server_port"], json!(1881));
}

#[test]
fn the_final_outbound_follows_the_mode() {
    assert_eq!(build(RouteMode::All)["route"]["final"], "proxy-out");
    assert_eq!(
        build(RouteMode::SelectedOnly)["route"]["final"],
        "direct-out",
        "selected-only phải mặc định ra thẳng internet"
    );
    assert_eq!(
        build(RouteMode::BypassSelected)["route"]["final"],
        "proxy-out"
    );
}

/// The daemon's own traffic must not be claimed by `hijack-dns` or by `quic → reject`.
///
/// The rule is emitted first on purpose, and this test is what holds it there. Placed after
/// `sniff`/`hijack-dns` it still *looks* right in a diff and still lets the carrier's TCP or
/// UDP socket out, but the `lookup_host` in front of every reconnect is answered by
/// `dns-remote` — through the tunnel that is down. A failover would then be unable to
/// resolve the node it is failing over to, and ordinary operation would silently depend on
/// the tunnel staying up to find the tunnel.
#[test]
fn the_daemons_own_traffic_is_claimed_before_dns_is_hijacked() {
    for mode in MODES {
        let doc = build(mode);
        let rules = doc["route"]["rules"].as_array().expect("rules");
        let own = rules
            .iter()
            .position(|r| {
                r["process_path_regex"].as_array().is_some_and(|p| {
                    p.iter()
                        .any(|v| v.as_str().is_some_and(|s| s.contains("292vpn-svc")))
                })
            })
            .unwrap_or_else(|| panic!("{mode:?}: thiếu rule direct cho tiến trình daemon"));
        let hijack = rules
            .iter()
            .position(|r| r["action"] == "hijack-dns")
            .expect("hijack-dns");
        let sniff = rules
            .iter()
            .position(|r| r["action"] == "sniff")
            .expect("sniff");
        let quic_reject = rules.iter().position(|r| r["action"] == "reject");

        assert!(
            own < sniff && own < hijack,
            "{mode:?}: rule của daemon phải đứng trước sniff/hijack-dns (own={own}, \
             sniff={sniff}, hijack={hijack}), nếu không DNS để phân giải node bị nuốt vào \
             tunnel đang chết"
        );
        if let Some(reject) = quic_reject {
            assert!(
                own < reject,
                "{mode:?}: carrier QUIC của daemon bị chính rule quic→reject chặn \
                 (own={own}, reject={reject})"
            );
        }
        assert_eq!(
            rules[own]["outbound"], "direct-out",
            "{mode:?}: rule của daemon phải ra direct-out"
        );
    }
}

#[test]
fn dns_still_detours_through_the_tunnel() {
    // The DoH resolver's `detour` names `proxy-out`, so DNS leaves through the tunnel
    // exactly like the old protocols. If this ever loses its detour in all-mode, the
    // ISP sees every lookup the user makes.
    let doc = build(RouteMode::All);
    let servers = doc["dns"]["servers"].as_array().expect("servers");
    let remote = servers
        .iter()
        .find(|s| s["tag"] == "dns-remote")
        .expect("dns-remote");
    assert_eq!(remote["detour"], "proxy-out");
    assert_eq!(doc["dns"]["final"], "dns-remote");

    // Split mode must not depend on the tunnel for resolution.
    let split = build(RouteMode::SelectedOnly);
    let remote = split["dns"]["servers"]
        .as_array()
        .expect("servers")
        .iter()
        .find(|s| s["tag"] == "dns-remote")
        .expect("dns-remote");
    assert!(
        remote.get("detour").is_none(),
        "selected-only mà detour qua tunnel thì apps không chọn sẽ chết DNS: {remote}"
    );
}

#[test]
fn a_mirage_endpoint_with_a_share_link_profile_is_refused() {
    // The reverse mix is the dangerous one: it would produce a config that looks right
    // and silently proxies to a tunnel that has nothing to do with the node the user
    // picked.
    let profile = Profile::Url {
        id: "p1".into(),
        name: "vless".into(),
        url: "vless://uuid@example.com:443?security=tls".into(),
    };
    let e = singbox::build(&input(&profile, RouteMode::All)).unwrap_err();
    assert!(matches!(e, BuildError::MirageMismatch), "{e:?}");
}

#[test]
fn a_mirage_profile_without_a_tunnel_endpoint_is_refused() {
    // No `mirage` field means the builder falls through to the share-link parser,
    // which answers `mirage://` with a clear error rather than inventing an outbound it
    // cannot build.
    let profile = mirage_profile();
    let mut i = input(&profile, RouteMode::All);
    i.mirage = None;
    let e = singbox::build(&i).unwrap_err();
    assert!(matches!(e, BuildError::MirageNotOutbound), "{e:?}");
}

#[test]
fn split_apps_still_work_over_the_tunnel() {
    // The point of keeping the rule machinery intact: selected-only has to resolve the
    // app families the same way it did before, only the outbound differs.
    let profile = mirage_profile();
    let apps = [AppEntry::Name("zalo.exe".into())];
    let mut i = input(&profile, RouteMode::SelectedOnly);
    i.apps = &apps;
    let doc = singbox::build(&i).expect("build");
    let text = serde_json::to_string(&doc).expect("serialise");
    assert!(text.contains("ZaloCall.exe"), "{text}");
    assert_eq!(doc["route"]["final"], "direct-out");
    assert_eq!(outbound(&doc, "voip-out")["server_port"], json!(SOCKS_PORT));
}
