//! sing-box config generation.
//!
//! Port of `ApiService.GenerateSingBoxConfig` (v1 `wpf/ApiService.cs:3497-3952`).
//! Rule order matters: sing-box uses the first matching rule, so every rule is
//! appended in a deliberate order and the order is covered by tests.

use serde_json::{json, Map, Value};
use vpn_proto::{AppEntry, Profile, Protocol, RouteMode};

use crate::error::BuildError;
use crate::process::{
    self, directory_regex, exact_path_regex, name_suffix_regex, RunningProcess, OTHER_VPN_FAMILY,
    SIP_PORTS, ULTRAVIEWER_FAMILY, VIBER_DOMAIN_SUFFIX, VIBER_FAMILY, VOICE_MEDIA_FAMILY,
    VOICE_PROBE_PROCESS, VOIP_FAMILY, WHATSAPP_DOMAIN_SUFFIX, WHATSAPP_FAMILY, ZALO_CALL_FAMILY,
    ZALO_FAMILY,
};
use crate::share_link;

pub use crate::process::RunningProcess as Running;

/// TUN inbound options. `None` means "proxy mode only" (no TUN device).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunOptions {
    pub interface_name: String,
    /// e.g. `172.19.0.1/30`
    pub address: String,
    pub mtu: u32,
    /// `strict_route`: prevents leaks when the tunnel drops.
    pub strict_route: bool,
}

impl Default for TunOptions {
    fn default() -> Self {
        Self {
            // v1 used a random `292vpn-NNNN`, which makes Windows create a new
            // network profile on every connect. Fixed name avoids that.
            interface_name: "292vpn-tun".to_string(),
            address: "172.19.0.1/30".to_string(),
            mtu: 1400,
            strict_route: false,
        }
    }
}

/// Everything the builder needs. All I/O (running process list, physical IP)
/// is passed in so the function stays pure.
pub struct BuildInput<'a> {
    pub profile: &'a Profile,
    pub mode: RouteMode,
    pub apps: &'a [AppEntry],
    pub running: &'a [RunningProcess],
    pub tun: Option<TunOptions>,
    pub local_port: u16,
    pub clash_secret: &'a str,
    pub cache_path: &'a str,
    /// IPv4 of the physical NIC, used as `inet4_bind_address` for WireGuard.
    pub physical_ipv4: Option<String>,
    /// Set when the profile is a `mirage://` node: the loopback SOCKS5 port of the
    /// tunnel that is already running, and what the TUN must leave alone.
    ///
    /// This replaces the share-link branch. sing-box never dials a MIRAGE-X node —
    /// it hands streams to the tunnel, which is the only thing that knows the
    /// session, the credit windows and the certificate.
    pub mirage: Option<MirageEndpoint>,
}

/// Where a running MIRAGE-X tunnel can be reached from the local machine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MirageEndpoint {
    /// SOCKS5 port bound to loopback.
    pub socks_port: u16,
    /// Node host from the link, for the rule that keeps the tunnel's own traffic out
    /// of the tunnel.
    pub server: String,
    /// CIDRs of the resolved node addresses, excluded from the TUN's auto route.
    ///
    /// The carrier is dialled by this process, not by sing-box, so sing-box has no
    /// internal reason to keep those packets off the tunnel interface. With a default
    /// route on the TUN and no exclusion, the tunnel's own packets are handed to
    /// sing-box, which proxies them to the tunnel, which needs a route to the node:
    /// the loop closes in the routing table and nothing about the config says so.
    /// `route_exclude_address` installs the more-specific /32 routes that break it.
    ///
    /// **A snapshot, not a guarantee.** These are the addresses the dial resolved at
    /// connect time. A failover re-resolves the node name (`Tunnel::open_standby`), and
    /// the record it gets back can be one that was not in this list — a round-robin
    /// name, a short TTL, a resolver that rotates. That address has no /32, so the
    /// standby's handshake is handed to the TUN and swallowed by the tunnel that is
    /// trying to come back up: a failover that cannot fail over, on exactly the networks
    /// where it matters. [`process_paths`](Self::process_paths) covers that case and is
    /// the one that holds for the whole session.
    pub exclude_addresses: Vec<String>,
    /// Image paths allowed to bypass the TUN because they are the tunnel.
    ///
    /// The complement to `exclude_addresses`, and the reason both exist. A destination
    /// address is stable only until the next DNS answer; the *process* that dials it is
    /// not, so a rule here covers a standby dialled to an address nobody knew at connect
    /// time. It also covers the SOCKS5 dial to `127.0.0.1` and anything else the daemon
    /// does on the tunnel's behalf, without the config having to enumerate it.
    ///
    /// Matching is by path, not by name: `292vpn-svc.exe` is the image the installer
    /// put there, and a same-named binary somewhere else is not the tunnel.
    pub process_paths: Vec<String>,
}

const TAG_PROXY: &str = "proxy-out";
const TAG_VOIP: &str = "voip-out";
const TAG_DIRECT: &str = "direct-out";
const TAG_DNS_BOOTSTRAP: &str = "dns-bootstrap";
const TAG_DNS_REMOTE: &str = "dns-remote";
const TAG_DNS_SELECTED: &str = "dns-selected";

/// Build the full sing-box configuration document.
pub fn build(input: &BuildInput<'_>) -> Result<Value, BuildError> {
    let mut doc = Map::new();

    doc.insert("log".into(), json!({ "level": "info", "timestamp": true }));

    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let direct = json!({ "type": "direct", "tag": TAG_DIRECT });
    let is_wireguard = matches!(input.profile, Profile::WireGuard { .. });
    let is_mirage = matches!(input.profile.protocol(), Protocol::MirageX);

    // ---- outbounds / endpoints -------------------------------------------
    // `has_voip` mirrors v1 `outboundVoip != null`: a second, independent
    // session is only worth opening for protocols that carry voice media over
    // their own transport. A SOCKS5/HTTP proxy has no such benefit, and v1
    // never created one either (`proxyType == "URL"` was the only branch).
    let mut has_voip = false;
    let proxy_server: Option<String> = if let Some(mirage) = &input.mirage {
        if !is_mirage {
            return Err(BuildError::MirageMismatch);
        }

        // Two outbounds on one listener is the point: sing-box keeps a separate
        // connection pool per outbound, so voice and bulk traffic arrive as separate
        // mux streams with their own credit. The old protocols needed two sessions to
        // get this; here it is one tunnel, two streams.
        let dial = |tag: &str| {
            json!({
                "type": "socks",
                "tag": tag,
                "version": "5",
                "server": "127.0.0.1",
                "server_port": mirage.socks_port,
            })
        };
        outbounds.push(dial(TAG_PROXY));
        outbounds.push(dial(TAG_VOIP));
        has_voip = true;
        outbounds.push(direct.clone());
        Some(mirage.server.clone())
    } else if is_wireguard {
        let Profile::WireGuard { config, .. } = input.profile else {
            unreachable!()
        };
        let wg = parse_wireguard(config, input.physical_ipv4.clone())?;
        endpoints.push(wg.endpoint);
        // The tunnel itself is the proxy; no sing-box outbound needed.
        outbounds.push(direct.clone());
        None
    } else {
        let Profile::Url { url, .. } = input.profile else {
            unreachable!()
        };
        let (parsed, _name) = share_link::parse_share_link(url)?;
        has_voip = matches!(
            parsed,
            share_link::Outbound::Vless(_)
                | share_link::Outbound::Trojan(_)
                | share_link::Outbound::Hysteria2(_)
                | share_link::Outbound::Shadowsocks(_)
        );
        outbounds.push(parsed.to_json(TAG_PROXY));
        if has_voip {
            outbounds.push(parsed.to_json(TAG_VOIP));
        }
        outbounds.push(direct.clone());
        Some(parsed.server().to_string())
    };

    if input.mode == RouteMode::SelectedOnly {
        // Direct-first ordering, matching v1: unmatched traffic resolves to the
        // first outbound without walking the list.
        outbounds.rotate_right(1);
    }

    // ---- inbounds ---------------------------------------------------------
    let mut inbounds: Vec<Value> = Vec::new();
    if let Some(tun) = &input.tun {
        let mut device = Map::new();
        device.insert("type".into(), json!("tun"));
        device.insert("tag".into(), json!("tun-in"));
        device.insert("interface_name".into(), json!(tun.interface_name));
        device.insert("address".into(), json!([tun.address]));
        device.insert("mtu".into(), json!(tun.mtu));
        device.insert("auto_route".into(), json!(true));
        device.insert("strict_route".into(), json!(tun.strict_route));
        device.insert("endpoint_independent_nat".into(), json!(true));
        device.insert("stack".into(), json!("system"));
        // Only a MIRAGE-X tunnel needs the exclusion: with the old protocols it is
        // sing-box itself that dials the node, and its own sockets already bypass the
        // interface it created.
        if let Some(mirage) = &input.mirage {
            if !mirage.exclude_addresses.is_empty() {
                device.insert(
                    "route_exclude_address".into(),
                    json!(mirage.exclude_addresses),
                );
            }
        }
        inbounds.push(Value::Object(device));
    }
    inbounds.push(json!({
        "type": "mixed",
        "tag": "local-in",
        "listen": "127.0.0.1",
        "listen_port": input.local_port,
    }));

    // ---- route rules ------------------------------------------------------
    let split = split_plan(input);
    let rules = build_rules(
        input,
        proxy_server.as_deref(),
        is_wireguard,
        has_voip,
        &split,
    );

    let mut route = Map::new();
    route.insert("rules".into(), Value::Array(rules));
    route.insert(
        "final".into(),
        json!(if input.mode == RouteMode::SelectedOnly {
            TAG_DIRECT
        } else {
            TAG_PROXY
        }),
    );
    route.insert("auto_detect_interface".into(), json!(true));
    route.insert("find_process".into(), json!(true));
    route.insert("default_domain_resolver".into(), json!(TAG_DNS_BOOTSTRAP));

    doc.insert("inbounds".into(), Value::Array(inbounds));
    doc.insert("outbounds".into(), Value::Array(outbounds));
    if !endpoints.is_empty() {
        doc.insert("endpoints".into(), Value::Array(endpoints));
    }
    doc.insert("route".into(), Value::Object(route));
    doc.insert("dns".into(), build_dns(input, &split));

    doc.insert(
        "experimental".into(),
        json!({
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "secret": input.clash_secret,
            },
            "cache_file": {
                "enabled": true,
                "path": input.cache_path,
            },
        }),
    );

    Ok(Value::Object(doc))
}

fn build_rules(
    input: &BuildInput<'_>,
    proxy_server: Option<&str>,
    is_wireguard: bool,
    has_voip: bool,
    split: &SplitPlan,
) -> Vec<Value> {
    let mut rules: Vec<Value> = Vec::new();

    // v1 order, verbatim, with two deliberate changes marked CHANGE.
    let voip_tag = if has_voip { TAG_VOIP } else { TAG_PROXY };

    // 1. The tunnel's own process never goes through the tunnel.
    //
    // First, ahead of `sniff` and `hijack-dns`, and that placement is the whole point.
    // A rule that only covered the carrier's TCP/UDP socket would still lose the DNS
    // query in front of it: the daemon calls `lookup_host` on every reconnect, the
    // query lands in the TUN, `hijack-dns` claims it before any later rule can, and
    // sing-box answers it through `dns-remote` — i.e. through the tunnel that is
    // currently down. The standby would then fail to resolve the node it is trying to
    // dial back, which is a failover that cannot fail over.
    //
    // It also has to beat the `protocol: quic → reject` rule in all-mode: the daemon's
    // QUIC carrier *is* QUIC, and a standby dialled mid-session would be rejected by
    // the very config that exists to protect it.
    //
    // This is the half `route_exclude_address` cannot do. That field lists addresses
    // resolved at connect time; a failover re-resolves the node name, and a fresh
    // record has no /32 in the list. Matching the process is stable across every
    // answer, so the standby's handshake leaves through the physical NIC no matter
    // which address the resolver hands back.
    if input.tun.is_some() {
        if let Some(mirage) = &input.mirage {
            if !mirage.process_paths.is_empty() {
                rules.push(json!({
                    "process_path_regex": mirage
                        .process_paths
                        .iter()
                        .map(|p| exact_path_regex(p))
                        .collect::<Vec<_>>(),
                    "outbound": TAG_DIRECT,
                }));
            }
        }
    }

    // 2. sniff, then hijack DNS so every other lookup follows the tunnel policy.
    rules.push(json!({ "action": "sniff" }));
    rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));

    // 3. VoiceProbe must be measured over the call path or its numbers lie.
    rules.push(json!({
        "process_name": [VOICE_PROBE_PROCESS],
        "outbound": voip_tag,
    }));
    rules.push(json!({
        "process_path_regex": [name_suffix_regex(VOICE_PROBE_PROCESS)],
        "outbound": voip_tag,
    }));

    // CHANGE: v1 put `ip_is_private → direct` here, *before* the VoIP rules, so
    // a PBX or softphone on the LAN silently bypassed the tunnel. The VoIP block
    // now comes first. Relative order of everything else is unchanged.
    rules.push(json!({ "ip_is_private": true, "outbound": TAG_DIRECT }));

    // 4. Native WireGuard: the tunnel is the proxy, so the local proxy port has
    //    to be pointed at it explicitly.
    if is_wireguard {
        rules.push(json!({ "inbound": ["local-in"], "outbound": TAG_PROXY }));
    }

    // 5. Health probe, fixed IPs so readiness never depends on DNS.
    rules.push(json!({
        "ip_cidr": ["1.1.1.1/32", "1.0.0.1/32"],
        "network": ["tcp"],
        "port": [80],
        "outbound": TAG_PROXY,
    }));

    // 5b. Call media keeps its datagrams.
    //
    // The `protocol: quic -> reject` rule below exists so a browser falls back to
    // TCP and still loads the page through the tunnel. That trade is wrong for
    // real-time media: a Viber/WhatsApp/Telegram/Zalo call is UDP, and a reject
    // forces it onto TCP where retransmits turn it into drop-outs. These processes
    // therefore match *before* the reject and go to the tunnel with their
    // datagrams intact. Placed after `ip_is_private`, so a call to a device on the
    // same LAN still stays local instead of being dragged through the node.
    //
    // Only for a carrier that can actually forward UDP. VMess/VLESS/Trojan/
    // Hysteria2/Shadowsocks/MIRAGE and the native WireGuard endpoint all can; a
    // plain HTTP proxy cannot, and sending its UDP there would fail with no
    // fallback - strictly worse than the reject it replaces. For those the reject
    // stays and the app falls back to TCP, which does work through them.
    if input.mode == RouteMode::All && (has_voip || is_wireguard) {
        let mut media: Vec<String> = VOICE_MEDIA_FAMILY.iter().map(|s| s.to_string()).collect();
        dedupe_ordinal(&mut media);
        rules.push(json!({
            "process_name": media,
            "outbound": voip_tag,
        }));
        rules.push(json!({
            "process_path_regex": media.iter().map(|n| name_suffix_regex(n)).collect::<Vec<_>>(),
            "outbound": voip_tag,
        }));
    }

    // 6. "Tunnel everything" escape hatches.
    //
    // v1 gated these on `proxy_mode == "all"` alone, so proxy-only mode
    // (`use_vpn_mode = false`) still emitted them. They are harmless there, but
    // the fixture diff needs the same shape, so keep v1's condition.
    if input.mode == RouteMode::All {
        rules.push(json!({
            "process_path_regex": OTHER_VPN_FAMILY
                .iter()
                .map(|n| name_suffix_regex(n))
                .collect::<Vec<_>>(),
            "outbound": TAG_DIRECT,
        }));
        rules.push(json!({
            "protocol": ["quic"],
            "action": "reject",
            "method": "default",
        }));
    }

    // 7. Never loop the proxy connection back into itself.
    if let Some(server) = proxy_server {
        if let Ok(ip) = server.parse::<std::net::IpAddr>() {
            // The suffix is a host mask, and its width depends on the family: `/32` on
            // an IPv6 literal is a prefix covering 2^96 addresses, which would send that
            // entire prefix direct instead of just the node.
            rules.push(json!({
                "ip_cidr": [format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })],
                "outbound": TAG_DIRECT,
            }));
        } else {
            rules.push(json!({
                "domain": [server],
                "outbound": TAG_DIRECT,
            }));
        }
    }

    // 8. VoIP block. v1 only emitted it in selected_only, or in all mode when a
    //    dedicated voip outbound existed.
    let voip_block =
        input.mode == RouteMode::SelectedOnly || (input.mode == RouteMode::All && has_voip);
    if voip_block {
        // Ordinal de-duplication, not case-insensitive: `MicroSIP.exe` and
        // `microsip.exe` are both kept because sing-box matches names exactly
        // and Windows ships both spellings.
        let mut names: Vec<String> = VOIP_FAMILY.iter().map(|s| s.to_string()).collect();
        dedupe_ordinal(&mut names);
        rules.push(json!({
            "network": ["tcp", "udp"],
            "port": SIP_PORTS,
            "outbound": voip_tag,
        }));
        rules.push(json!({ "process_name": names, "outbound": voip_tag }));
        rules.push(json!({
            "process_path_regex": names.iter().map(|n| name_suffix_regex(n)).collect::<Vec<_>>(),
            "outbound": voip_tag,
        }));
    }

    // 9. Split tunnelling. `build_split_rules` needs to know whether the VoIP
    //    block already claimed the softphones, because then their DNS has to be
    //    tunnelled as well.
    rules.extend(build_split_rules(input, split));

    // 10. selected_only needs a terminal catch-all so unmatched traffic is direct.
    if input.mode == RouteMode::SelectedOnly {
        rules.push(json!({ "network": ["tcp", "udp"], "outbound": TAG_DIRECT }));
    }

    rules
}

/// Everything split tunnelling resolves once, so route rules and DNS rules are
/// derived from the same computation. v1 built two independent lists and they
/// disagreed; this keeps the two *shapes* identical while deriving both.
#[derive(Debug, Default)]
struct SplitPlan {
    /// Absolute paths the user picked, after running-process resolution and the
    /// Zalo extraction. Rule order: exact paths, then folders.
    paths: Vec<String>,
    /// Bare process names that key the `process_name` rule.
    names: Vec<String>,
    /// The v1 `matchedProcessNames` list: basenames of selected paths plus the
    /// expanded families, minus the Zalo binaries pulled out in selected_only.
    matched: Vec<String>,
    /// `(?i)^dir[\\/].+\.exe$` for each selected app's install folder.
    dirs: Vec<String>,
    /// Zalo mentioned anywhere in the app list.
    zalo: bool,
    /// Zalo + selected_only: the narrow call-only rules apply.
    zalo_selected: bool,
    /// Install-folder regexes of the Zalo binaries that were pulled out.
    zalo_dirs: Vec<String>,
    /// WhatsApp mentioned anywhere in the app list.
    whatsapp: bool,
    /// Viber mentioned anywhere in the app list.
    viber: bool,
    /// DNS `process_name` matchers, in v1 emission order.
    dns_names: Vec<String>,
    /// DNS `process_path_regex` matchers, in v1 emission order.
    dns_regexes: Vec<String>,
    /// v1 emitted `dns-selected` whenever `selectedProcessRules` was non-empty,
    /// which is true in selected_only even with an empty app list because the
    /// softphone matchers are always part of it.
    dns_selected: bool,
}

impl SplitPlan {
    fn dns_has_matchers(&self) -> bool {
        !self.dns_names.is_empty() || !self.dns_regexes.is_empty()
    }
}

/// Resolve the user's app list into the concrete rule fragments v1 produced.
fn split_plan(input: &BuildInput<'_>) -> SplitPlan {
    let mut plan = SplitPlan::default();
    if input.mode == RouteMode::All {
        return plan;
    }

    // ---- 1. partition the entries, exactly like v1 -----------------------
    // `ProcessNameRegexes`/`Distinct(StringComparer.Ordinal)` keep case
    // variants ("MicroSIP.exe" and "microsip.exe" both survive), while the DNS
    // lists use OrdinalIgnoreCase. That difference is observable in the
    // generated config, so both are reproduced.
    let mut paths: Vec<String> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for app in input.apps {
        match app {
            AppEntry::Path(p) => paths.push(p.clone()),
            AppEntry::Name(n) => names.push(n.clone()),
        }
    }
    dedupe_ordinal(&mut paths);
    dedupe_ordinal(&mut names);

    // ---- 2. resolve bare names to running processes ----------------------
    for proc in input.running {
        if names.iter().any(|n| {
            n.trim_end_matches(".exe")
                .eq_ignore_ascii_case(proc.name.trim_end_matches(".exe"))
        }) {
            paths.push(proc.path.clone());
        }
    }
    dedupe_ordinal(&mut paths);

    let mut matched: Vec<String> = names.clone();
    matched.extend(
        paths
            .iter()
            .filter_map(|p| process::file_name(p).map(str::to_string)),
    );
    dedupe_ci(&mut matched);

    // ---- 3. family expansion --------------------------------------------
    let mentions = |needle: &str| {
        input
            .apps
            .iter()
            .any(|a| a.as_raw().to_ascii_lowercase().contains(needle))
    };
    plan.zalo = mentions("zalo");
    plan.whatsapp = mentions("whatsapp");
    plan.viber = mentions("viber");

    if plan.zalo {
        names.extend(ZALO_FAMILY.iter().map(|s| s.to_string()));
        matched.extend(ZALO_FAMILY.iter().map(|s| s.to_string()));
    }
    let touches_ultraviewer = paths
        .iter()
        .chain(names.iter())
        .filter_map(|p| process::file_name(p))
        .any(|n| ULTRAVIEWER_FAMILY.iter().any(|u| u.eq_ignore_ascii_case(n)));
    if touches_ultraviewer {
        names.extend(ULTRAVIEWER_FAMILY.iter().map(|s| s.to_string()));
        matched.extend(ULTRAVIEWER_FAMILY.iter().map(|s| s.to_string()));
    }
    if plan.whatsapp {
        names.extend(WHATSAPP_FAMILY.iter().map(|s| s.to_string()));
        matched.extend(WHATSAPP_FAMILY.iter().map(|s| s.to_string()));
    }
    if plan.viber {
        names.extend(VIBER_FAMILY.iter().map(|s| s.to_string()));
        matched.extend(VIBER_FAMILY.iter().map(|s| s.to_string()));
    }
    dedupe_ci(&mut matched);

    // ---- 4. the DNS name list starts as the softphone family ------------
    // v1 seeded `selectedProcessNames` from the VoIP block, which only runs in
    // selected_only, before appending the user's picks.
    let voip_in_dns = input.mode == RouteMode::SelectedOnly;
    let mut selected_names: Vec<String> = Vec::new();
    if voip_in_dns {
        selected_names.extend(VOIP_FAMILY.iter().map(|s| s.to_string()));
    }
    selected_names.extend(matched.iter().cloned());
    dedupe_ci(&mut selected_names);

    let mut dns_regexes: Vec<String> = Vec::new();
    if voip_in_dns {
        dns_regexes.extend(VOIP_FAMILY.iter().map(|n| name_suffix_regex(n)));
    }

    // ---- 5. Zalo: only the call path may use the tunnel ------------------
    if plan.zalo && input.mode == RouteMode::SelectedOnly {
        plan.zalo_selected = true;
        let is_zalo_app = |p: &str| {
            process::file_name(p)
                .map(|n| {
                    let stem = n.strip_suffix(".exe").unwrap_or(n);
                    ZALO_FAMILY
                        .iter()
                        .any(|z| z.eq_ignore_ascii_case(stem) || z.eq_ignore_ascii_case(n))
                })
                .unwrap_or(false)
        };
        let zalo_paths: Vec<String> = paths.iter().filter(|p| is_zalo_app(p)).cloned().collect();
        paths.retain(|p| !is_zalo_app(p));
        names.retain(|n| !ZALO_FAMILY.iter().any(|z| z.eq_ignore_ascii_case(n)));
        matched.retain(|n| !ZALO_FAMILY.iter().any(|z| z.eq_ignore_ascii_case(n)));
        plan.zalo_dirs = directory_regexes(&zalo_paths);

        selected_names.extend(ZALO_FAMILY.iter().map(|s| s.to_string()));
        selected_names.extend(ZALO_CALL_FAMILY.iter().map(|s| s.to_string()));
        dedupe_ci(&mut selected_names);

        dns_regexes.extend(ZALO_FAMILY.iter().map(|n| name_suffix_regex(n)));
        dns_regexes.extend(ZALO_CALL_FAMILY.iter().map(|n| name_suffix_regex(n)));
        dns_regexes.extend(plan.zalo_dirs.iter().cloned());
    }

    // ---- 6. remaining per-app fragments ---------------------------------
    plan.paths = paths;
    plan.names = names;
    plan.dirs = directory_regexes(&plan.paths);

    dns_regexes.extend(plan.names.iter().map(|n| name_suffix_regex(n)));
    dns_regexes.extend(
        plan.paths
            .iter()
            .filter_map(|p| process::file_name(p))
            .map(name_suffix_regex),
    );
    dns_regexes.extend(plan.dirs.iter().cloned());
    dedupe_ordinal(&mut dns_regexes);

    plan.matched = matched;
    plan.dns_names = selected_names;
    plan.dns_regexes = dns_regexes;
    // v1 gated the DNS rule block on `selectedProcessRules.Count > 0`, and that
    // list always contains the softphone matchers in selected_only.
    plan.dns_selected = input.mode == RouteMode::SelectedOnly;
    plan
}

fn build_split_rules(input: &BuildInput<'_>, plan: &SplitPlan) -> Vec<Value> {
    let target = match input.mode {
        RouteMode::All => return Vec::new(),
        RouteMode::SelectedOnly => TAG_PROXY,
        RouteMode::BypassSelected => TAG_DIRECT,
    };

    let mut rules: Vec<Value> = Vec::new();

    // 1. Zalo call binaries first: sing-box uses the first match, and their TCP
    //    must beat the generic proxy-out rules below.
    if plan.zalo_selected {
        rules.push(json!({
            "process_name": ZALO_CALL_FAMILY,
            "outbound": TAG_PROXY,
        }));
        rules.push(json!({
            "process_path_regex": ZALO_CALL_FAMILY.iter().map(|n| name_suffix_regex(n)).collect::<Vec<_>>(),
            "outbound": TAG_PROXY,
        }));
        // Helpers inside the Zalo tree own media sockets in some builds, so
        // only their UDP is tunnelled while their TCP stays on the proxy.
        if !plan.zalo_dirs.is_empty() {
            rules.push(json!({
                "network": ["udp"],
                "process_path_regex": plan.zalo_dirs,
                "outbound": TAG_PROXY,
            }));
        }
    }

    // 2. Exact paths, then the install-folder expansion.
    if !plan.paths.is_empty() {
        rules.push(json!({
            "process_path_regex": plan.paths.iter().map(|p| exact_path_regex(p)).collect::<Vec<_>>(),
            "outbound": target,
        }));
    }
    if !plan.dirs.is_empty() {
        rules.push(json!({
            "process_path_regex": plan.dirs,
            "outbound": target,
        }));
    }

    // 4. Bare names and the family expansions, exactly the v1 list which is
    //    `matchedProcessNames`: basenames of selected paths first, then the
    //    expanded families.
    if !plan.matched.is_empty() {
        rules.push(json!({ "process_name": plan.matched, "outbound": target }));
    }
    if !plan.names.is_empty() {
        rules.push(json!({
            "process_path_regex": plan.names.iter().map(|n| name_suffix_regex(n)).collect::<Vec<_>>(),
            "outbound": target,
        }));
    }

    // 5. Zalo UDP fallback, for builds whose media sockets come from the chat
    //    app rather than the capture plugin. v1 emitted this unconditionally in
    //    selected_only, even with no apps, so it is kept that way.
    if input.mode == RouteMode::SelectedOnly {
        rules.push(json!({
            "process_name": ZALO_FAMILY,
            "network": ["udp"],
            "outbound": TAG_PROXY,
        }));
        rules.push(json!({
            "process_path_regex": ZALO_FAMILY.iter().map(|n| name_suffix_regex(n)).collect::<Vec<_>>(),
            "network": ["udp"],
            "outbound": TAG_PROXY,
        }));
    }

    // 6. WhatsApp renders inside the shared WebView2 process, so route its
    //    domains instead of the binary.
    if plan.whatsapp && input.mode == RouteMode::SelectedOnly {
        rules.push(json!({
            "domain_suffix": WHATSAPP_DOMAIN_SUFFIX,
            "outbound": TAG_PROXY,
        }));
    }

    // 7. Viber's call signalling resolves through its own AWS/CloudFront names
    //    and its media relay is a different host from the one the peer announced.
    //    Matching the domains keeps a call working when the user picked Viber by
    //    name and a helper process owns the socket.
    if plan.viber && input.mode == RouteMode::SelectedOnly {
        rules.push(json!({
            "domain_suffix": VIBER_DOMAIN_SUFFIX,
            "outbound": TAG_PROXY,
        }));
    }

    rules
}

/// `(?i)^dir[\\/].+\.exe$` for each distinct install folder, skipping shared
/// system trees and folders we are told never to expand.
fn directory_regexes(paths: &[String]) -> Vec<String> {
    let mut dirs: Vec<String> = paths
        .iter()
        .filter_map(|p| process::parent_dir(p).map(str::to_string))
        .filter(|d| !process::is_never_expand_dir(d))
        .collect();
    dedupe_ci(&mut dirs);
    dirs.iter().map(|d| directory_regex(d)).collect()
}

fn build_dns(input: &BuildInput<'_>, plan: &SplitPlan) -> Value {
    // v1 emitted `dns-remote` + the unreferenced `dns-fallback`, then the local
    // bootstrap, then `dns-selected`. The fallback is dropped because no rule
    // ever referenced it and sing-box does not fail over between servers.
    let through_tunnel = input.mode != RouteMode::SelectedOnly;
    let detour = |base: Value| -> Value {
        if through_tunnel {
            base
        } else {
            // In split mode the resolver must not depend on the tunnel,
            // otherwise unselected apps lose DNS resolution.
            let mut m = base.as_object().cloned().unwrap_or_default();
            m.remove("detour");
            Value::Object(m)
        }
    };

    let mut servers = vec![
        detour(json!({
            "tag": TAG_DNS_REMOTE,
            "type": "https",
            "server": "1.1.1.1",
            "detour": TAG_PROXY,
        })),
        json!({ "tag": TAG_DNS_BOOTSTRAP, "type": "local" }),
    ];

    // v1 gated this on `selectedProcessRules.Count > 0`, which is always true in
    // selected_only because the softphone matchers are seeded into it. Using
    // `apps.is_empty()` here would drop the resolver in exactly the case where
    // the softphones still need it.
    let tunnel_selected = plan.dns_selected;
    let bypass_selected = input.mode == RouteMode::BypassSelected && plan.dns_has_matchers();

    if tunnel_selected {
        // Always through the tunnel: this resolver exists precisely so that
        // tunnelled apps do not fall back to a filtered local resolver.
        servers.push(json!({
            "tag": TAG_DNS_SELECTED,
            "type": "https",
            "server": "1.1.1.1",
            "detour": TAG_PROXY,
        }));
    }

    let mut dns_rules: Vec<Value> = Vec::new();
    let server = if tunnel_selected {
        TAG_DNS_SELECTED
    } else {
        // In split-tunnel mode the TUN hijacks every app's DNS, including apps
        // we route direct. Answering those from a public DoH endpoint makes them
        // depend on 1.1.1.1:443 being reachable, so direct apps resolve nothing
        // in filtered networks. Send them to the local resolver instead.
        TAG_DNS_BOOTSTRAP
    };
    if tunnel_selected || bypass_selected {
        if !plan.dns_names.is_empty() {
            dns_rules.push(json!({
                "process_name": plan.dns_names,
                "server": server,
            }));
        }
        if !plan.dns_regexes.is_empty() {
            dns_rules.push(json!({
                "process_path_regex": plan.dns_regexes,
                "server": server,
            }));
        }
    }

    let mut dns = Map::new();
    dns.insert("servers".into(), Value::Array(servers));
    dns.insert(
        "final".into(),
        json!(if input.mode == RouteMode::SelectedOnly {
            TAG_DNS_BOOTSTRAP
        } else {
            TAG_DNS_REMOTE
        }),
    );
    dns.insert("strategy".into(), json!("ipv4_only"));
    if !dns_rules.is_empty() {
        dns.insert("rules".into(), Value::Array(dns_rules));
    }
    Value::Object(dns)
}

/// Stable de-duplication that keeps the first occurrence, case-insensitively.
fn dedupe_ci(items: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    items.retain(|i| seen.insert(i.to_ascii_lowercase()));
}

/// Stable de-duplication that keeps the first occurrence and treats case as
/// significant, mirroring C# `Distinct(StringComparer.Ordinal)`.
fn dedupe_ordinal(items: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    items.retain(|i| seen.insert(i.clone()));
}

// ---------------------------------------------------------------------------
// WireGuard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardEndpoint {
    pub endpoint: Value,
    pub tunnel_name: String,
}

/// Parse a WireGuard `.conf` into a sing-box `wireguard` endpoint.
///
/// Only one peer is supported, matching the server's provisioner output.
pub fn parse_wireguard(
    conf: &str,
    physical_ipv4: Option<String>,
) -> Result<WireGuardEndpoint, BuildError> {
    let mut interface: Vec<(String, String)> = Vec::new();
    let mut peer: Vec<(String, String)> = Vec::new();
    let mut in_peer = false;

    for line in conf.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            in_peer = false;
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            in_peer = true;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let pair = (k.trim().to_ascii_lowercase(), v.trim().to_string());
        if in_peer {
            peer.push(pair);
        } else {
            interface.push(pair);
        }
    }

    let get = |list: &[(String, String)], key: &str| -> Option<String> {
        list.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };

    let private_key =
        get(&interface, "privatekey").ok_or(BuildError::MissingField("PrivateKey"))?;
    let addresses: Vec<String> = get(&interface, "address")
        .ok_or(BuildError::MissingField("Address"))?
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if addresses.is_empty() {
        return Err(BuildError::MissingField("Address"));
    }
    let mtu: u32 = get(&interface, "mtu")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1280)
        .clamp(576, 65535);
    let listen_port: Option<u16> = get(&interface, "listenport").and_then(|v| v.parse().ok());

    let public_key = get(&peer, "publickey").ok_or(BuildError::MissingField("PublicKey"))?;
    let allowed_ips: Vec<String> = get(&peer, "allowedips")
        .unwrap_or_else(|| "0.0.0.0/0".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let endpoint = get(&peer, "endpoint").ok_or(BuildError::MissingField("Endpoint"))?;
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| BuildError::InvalidPort(endpoint.clone()))?;
    let port: u16 = port
        .parse()
        .map_err(|_| BuildError::InvalidPort(port.to_string()))?;
    let keepalive: Option<u32> = get(&peer, "persistentkeepalive").and_then(|v| v.parse().ok());
    let preshared = get(&peer, "presharedkey");

    let mut peer_obj = Map::new();
    peer_obj.insert("address".into(), json!(host));
    peer_obj.insert("port".into(), json!(port));
    peer_obj.insert("public_key".into(), json!(public_key));
    peer_obj.insert("allowed_ips".into(), json!(allowed_ips));
    if let Some(k) = keepalive {
        peer_obj.insert("persistent_keepalive_interval".into(), json!(k));
    }
    if let Some(psk) = preshared {
        if !psk.is_empty() {
            peer_obj.insert("pre_shared_key".into(), json!(psk));
        }
    }

    let mut ep = Map::new();
    ep.insert("type".into(), json!("wireguard"));
    ep.insert("tag".into(), json!(TAG_PROXY));
    ep.insert("system".into(), json!(false));
    ep.insert("mtu".into(), json!(mtu));
    ep.insert("address".into(), json!(addresses));
    ep.insert("private_key".into(), json!(private_key));
    ep.insert("peers".into(), Value::Array(vec![Value::Object(peer_obj)]));
    if let Some(ip) = physical_ipv4 {
        ep.insert("inet4_bind_address".into(), json!(ip));
    }
    if let Some(lp) = listen_port {
        ep.insert("listen_port".into(), json!(lp));
    }

    Ok(WireGuardEndpoint {
        endpoint: Value::Object(ep),
        tunnel_name: format!("292vpn-client-{port}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url_profile(url: &str) -> Profile {
        Profile::Url {
            id: "p1".into(),
            name: "test".into(),
            url: url.to_string(),
        }
    }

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
            mirage: None,
        }
    }

    /// The same input a MIRAGE-X connect produces: TUN on, tunnel endpoint set.
    fn mirage_input(profile: &Profile, mode: RouteMode) -> BuildInput<'_> {
        BuildInput {
            mirage: Some(MirageEndpoint {
                socks_port: 1271,
                server: "vn-hanoi-3.example.com".into(),
                exclude_addresses: vec!["103.190.37.169/32".into()],
                process_paths: Vec::new(),
            }),
            ..input(profile, mode)
        }
    }

    #[test]
    fn mirage_keeps_the_tun_and_excludes_the_node_address() {
        // The tunnel is carried by sing-box's TUN exactly as the old protocols were;
        // what changed is who dials the node. Without the excluded /32 the daemon's own
        // packets to the node arrive at sing-box, which proxies them to the tunnel.
        let p = url_profile("mirage://vn-hanoi-3.example.com:443");
        let cfg = build(&mirage_input(&p, RouteMode::All)).unwrap();
        let tun = &cfg["inbounds"][0];
        assert_eq!(tun["type"], "tun");
        assert_eq!(tun["route_exclude_address"][0], "103.190.37.169/32");
        assert_eq!(cfg["outbounds"][0]["type"], "socks");
        assert_eq!(cfg["outbounds"][0]["server"], "127.0.0.1");
        assert_eq!(cfg["outbounds"][0]["server_port"], 1271);
    }

    #[test]
    fn a_share_link_profile_refuses_a_tunnel_endpoint() {
        // Mixing the two would proxy to the tunnel while the user believes they are on
        // the node in the link.
        let p = url_profile("vless://uuid@example.com:443?security=tls");
        let e = build(&mirage_input(&p, RouteMode::All)).unwrap_err();
        assert!(matches!(e, BuildError::MirageMismatch), "{e:?}");
    }

    #[test]
    fn vless_all_mode_is_valid_json() {
        let p = url_profile("vless://uuid@example.com:443?security=tls&sni=example.com#HN");
        let cfg = build(&input(&p, RouteMode::All)).unwrap();
        assert_eq!(cfg["route"]["final"], "proxy-out");
        assert_eq!(cfg["inbounds"][0]["interface_name"], "292vpn-tun");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["action"], "hijack-dns");
    }

    #[test]
    fn voip_rules_come_before_private_ip() {
        let p = url_profile("hysteria2://pw@example.com:8443?sni=example.com");
        let cfg = build(&input(&p, RouteMode::All)).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let voip_idx = rules
            .iter()
            .position(|r| r["outbound"] == TAG_VOIP)
            .expect("voip rule");
        let private_idx = rules
            .iter()
            .position(|r| r["ip_is_private"] == true)
            .expect("private rule");
        assert!(voip_idx < private_idx, "VoIP must precede ip_is_private");
    }

    #[test]
    fn selected_only_mode_is_direct_first() {
        let p = url_profile("vless://uuid@example.com:443?security=tls");
        let cfg = build(&input(&p, RouteMode::SelectedOnly)).unwrap();
        assert_eq!(cfg["route"]["final"], "direct-out");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap()["outbound"], TAG_DIRECT);
    }

    #[test]
    fn wireguard_conf_becomes_endpoint() {
        let conf = "[Interface]\nPrivateKey = abc=\nAddress = 10.203.71.5/32\nMTU = 1280\n[Peer]\nPublicKey = pub=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n";
        let p = Profile::WireGuard {
            id: "wg".into(),
            name: "wg".into(),
            node_id: "vn-hanoi-3".into(),
            config: conf.into(),
        };
        let cfg = build(&input(&p, RouteMode::All)).unwrap();
        assert_eq!(cfg["endpoints"][0]["type"], "wireguard");
        assert_eq!(cfg["endpoints"][0]["peers"][0]["port"], 51820);
        assert_eq!(cfg["outbounds"][0]["type"], "direct");
    }

    #[test]
    fn split_apps_produce_rules() {
        let p = url_profile("vless://uuid@example.com:443?security=tls");
        let apps = vec![AppEntry::Name("zalo.exe".into())];
        let mut i = input(&p, RouteMode::SelectedOnly);
        i.apps = &apps;
        let cfg = build(&i).unwrap();
        let text = serde_json::to_string(&cfg).unwrap();
        assert!(text.contains("ZaloCall.exe"));
        assert!(!text.contains("whatsapp"));
    }

    /// All-mode rejects sniffed QUIC so Chrome falls back to TCP and still loads
    /// the page. A call app must never be caught by that: its media is UDP (on
    /// 4244/5242 for Viber in the field log) and a reject turns live audio into
    /// TCP retransmits - the "kết nối yếu / không gọi được" report. Order is the
    /// whole fix, so assert positions.
    #[test]
    fn voice_media_precedes_the_quic_reject() {
        let p = url_profile("vless://uuid@example.com:443?security=tls");
        let cfg = build(&input(&p, RouteMode::All)).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();

        let reject = rules
            .iter()
            .position(|r| r["action"] == "reject")
            .expect("all-mode phải có rule reject QUIC");
        let by_name = rules
            .iter()
            .position(|r| {
                r["process_name"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "Viber.exe"))
            })
            .expect("Viber phải được định tuyến trước rule reject");
        let by_path = rules
            .iter()
            .position(|r| {
                r["process_path_regex"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|s| s.contains("Viber"))))
            })
            .expect("Viber phải có cả matcher theo đường dẫn");

        assert!(by_name < reject, "matcher tên phải đứng trước reject QUIC");
        assert!(by_path < reject, "matcher đường dẫn phải đứng trước reject QUIC");

        // WhatsApp on this machine lives under WindowsApps and its sockets are
        // owned by WhatsApp.Root.exe, which is in the same family.
        let text = serde_json::to_string(&rules[by_name]).unwrap();
        assert!(text.contains("WhatsApp.Root.exe"), "thiếu WhatsApp.Root.exe: {text}");
    }

    /// The media block is all-mode only: in split mode the app list decides, and
    /// a user who did not pick Viber must not have it tunnelled anyway.
    #[test]
    fn voice_media_rules_do_not_leak_into_split_mode() {
        let p = url_profile("vless://uuid@example.com:443?security=tls");
        let cfg = build(&input(&p, RouteMode::SelectedOnly)).unwrap();
        let text = serde_json::to_string(&cfg).unwrap();
        assert!(!text.contains("Viber.exe"), "split mode không được tự thêm Viber");
    }

    /// A plain HTTP proxy cannot forward UDP. Sending the media family to it
    /// would fail with no fallback - strictly worse than the QUIC reject it
    /// replaces, which at least lets the app fall back to TCP - so the block must
    /// stay absent for carriers that cannot carry datagrams.
    #[test]
    fn an_http_proxy_keeps_the_quic_reject_instead_of_the_media_block() {
        let p = url_profile("http://user:pass@example.com:8080");
        let cfg = build(&input(&p, RouteMode::All)).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let text = serde_json::to_string(&cfg).unwrap();

        assert!(!text.contains("Viber.exe"), "HTTP proxy không mang được UDP: {text}");
        assert!(
            rules.iter().any(|r| r["action"] == "reject"),
            "phải giữ reject QUIC để app fallback TCP"
        );
    }

    /// VMess/VLESS/Trojan/Hysteria2/Shadowsocks all forward UDP, so the media
    /// family takes the tunnel instead of being rejected.
    #[test]
    fn a_udp_capable_carrier_gets_the_media_block() {
        for url in [
            "vless://uuid@example.com:443?security=tls",
            "trojan://pass@example.com:443?security=tls",
            "hy2://pass@example.com:443",
            "ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388",
        ] {
            let p = url_profile(url);
            let cfg = build(&input(&p, RouteMode::All)).unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            let media = rules
                .iter()
                .position(|r| {
                    r["process_name"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == "Viber.exe"))
                })
                .unwrap_or_else(|| panic!("{url}: thiếu rule media"));
            let reject = rules
                .iter()
                .position(|r| r["action"] == "reject")
                .unwrap_or_else(|| panic!("{url}: thiếu reject QUIC"));
            assert!(media < reject, "{url}: media phải đứng trước reject");
        }
    }

    /// Viber's signalling resolves through AWS ELB names that are not under
    /// `viber.com`, so picking the app has to tunnel the domains too or the call
    /// setup races against the direct catch-all.
    #[test]
    fn selecting_viber_tunnels_its_domains() {
        let p = url_profile("vless://uuid@example.com:443?security=tls");
        let apps = vec![AppEntry::Name("Viber.exe".into())];
        let mut i = input(&p, RouteMode::SelectedOnly);
        i.apps = &apps;
        let cfg = build(&i).unwrap();
        let text = serde_json::to_string(&cfg).unwrap();
        assert!(text.contains("viber.com"), "phải có domain_suffix của Viber");
        assert!(text.contains("ViberPC.exe"), "family phải bao cả ViberPC.exe");
    }

    /// A user who picked an app with no call path must not have the media family
    /// added: split mode follows the pick list, and the all-mode media block must
    /// not leak into it.
    #[test]
    fn split_mode_without_a_call_app_adds_no_media_block() {
        let p = url_profile("vless://uuid@example.com:443?security=tls");
        let apps = vec![AppEntry::Name("notepad.exe".into())];
        let mut i = input(&p, RouteMode::SelectedOnly);
        i.apps = &apps;
        let cfg = build(&i).unwrap();
        let text = serde_json::to_string(&cfg).unwrap();
        assert!(!text.contains("Viber.exe"), "không được tự thêm media block");
    }
}
