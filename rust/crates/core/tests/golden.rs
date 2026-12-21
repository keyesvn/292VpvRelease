//! Golden comparison against the shipped 1.5.9 builder.
//!
//! `tools/golden/` dumps one JSON per case from the real C#
//! `ApiService.GenerateSingBoxConfig`, so these tests compare against behaviour
//! users actually had rather than against a re-reading of the source.
//!
//! Deviations are *deliberate* and each one is listed in `NORMALISE`. Anything
//! that differs outside that list is a porting bug.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Map, Value};
use vpn_core::singbox::{self, BuildInput, TunOptions};
use vpn_proto::{AppEntry, Profile, RouteMode};

#[derive(Debug, Deserialize)]
struct CaseIndex {
    cases: Vec<Case>,
}

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    ip: String,
    port: u16,
    #[allow(dead_code)]
    user: String,
    #[allow(dead_code)]
    pass: String,
    mode: String,
    local_port: u16,
    use_vpn_mode: bool,
    tun_name: String,
    processes: Vec<String>,
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn load_cases() -> Vec<Case> {
    let path = golden_dir().join("cases.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "thiếu {}: {e}. Chạy tools\\golden\\dump.ps1",
            path.display()
        )
    });
    serde_json::from_str::<CaseIndex>(&text)
        .expect("cases.json hỏng")
        .cases
}

fn mode_of(raw: &str) -> RouteMode {
    match raw {
        "all" => RouteMode::All,
        "selected_only" => RouteMode::SelectedOnly,
        "bypass_selected" => RouteMode::BypassSelected,
        other => panic!("mode lạ: {other}"),
    }
}

/// Build the Rust config for one golden case.
///
/// The `physical_ipv4` value is fixed so the fixture's machine-specific
/// `inet4_bind_address` can be normalised away.
fn build_case(case: &Case) -> Value {
    let profile = if case.kind.eq_ignore_ascii_case("wireguard") {
        let conf =
            std::fs::read_to_string(golden_dir().join(".wireguard").join("292vpn-client.conf"))
                .expect("thiếu .wireguard/292vpn-client.conf");
        Profile::WireGuard {
            id: "p1".into(),
            name: "golden".into(),
            node_id: "golden".into(),
            config: conf,
        }
    } else if case.kind.eq_ignore_ascii_case("url") {
        Profile::Url {
            id: "p1".into(),
            name: "golden".into(),
            url: case.ip.clone(),
        }
    } else {
        // Classic type/ip/port proxies are rewritten into a share link, which is
        // what the v2 UI does too.
        Profile::Url {
            id: "p1".into(),
            name: "golden".into(),
            url: classic_to_link(&case.kind, &case.ip, case.port, &case.user, &case.pass),
        }
    };

    let apps: Vec<AppEntry> = case
        .processes
        .iter()
        .map(|p| AppEntry::from_raw(p).expect("app entry"))
        .collect();

    let input = BuildInput {
        profile: &profile,
        mode: mode_of(&case.mode),
        apps: &apps,
        running: &[],
        tun: case.use_vpn_mode.then(TunOptions::default),
        local_port: case.local_port,
        clash_secret: "",
        cache_path: "C:\\cache.db",
        physical_ipv4: Some("10.0.0.9".to_string()),
        // No 1.5.9 case had a MIRAGE-X tunnel; those configs are covered by
        // `tests/mirage_config.rs`, which has no v1 counterpart to compare against.
        mirage: None,
    };

    singbox::build(&input).expect("build")
}

fn classic_to_link(kind: &str, ip: &str, port: u16, user: &str, pass: &str) -> String {
    match kind.to_ascii_uppercase().as_str() {
        "SOCKS5" | "SOCKS" => format!("socks5://{user}:{pass}@{ip}:{port}#golden"),
        "HTTP" => {
            if user.is_empty() {
                format!("http://{ip}:{port}#golden")
            } else {
                format!("http://{user}:{pass}@{ip}:{port}#golden")
            }
        }
        "HTTPS" => format!("https://{ip}:{port}#golden"),
        other => panic!("loại proxy lạ: {other}"),
    }
}

/// Rewrite both documents into a canonical form so only meaningful differences
/// remain. Every transformation here corresponds to a documented deviation.
fn normalise(mut doc: Value, tun_name: &str, mode: &RouteMode) -> Value {
    let obj = doc.as_object_mut().expect("config phải là object");

    // `log.timestamp` is a v2 addition; the level is what matters.
    if let Some(log) = obj.get_mut("log").and_then(Value::as_object_mut) {
        log.remove("timestamp");
    }

    // The TUN name is fixed in v2 (`292vpn-tun`) so Windows stops creating a
    // new network profile per connect.
    if let Some(inbounds) = obj.get_mut("inbounds").and_then(Value::as_array_mut) {
        for inbound in inbounds {
            if inbound["type"] == "tun" {
                inbound["interface_name"] = Value::String("<tun>".into());
            }
        }
    }
    let _ = tun_name;

    // `dns-fallback` was never referenced by any rule, so it was pure dead
    // weight; v2 drops it.
    if let Some(servers) = obj
        .get_mut("dns")
        .and_then(|d| d.get_mut("servers"))
        .and_then(Value::as_array_mut)
    {
        servers.retain(|s| s["tag"] != "dns-fallback");
    }

    // Cache path is per-install.
    if let Some(cache) = obj
        .get_mut("experimental")
        .and_then(|e| e.get_mut("cache_file"))
        .and_then(Value::as_object_mut)
    {
        cache.insert("path".into(), Value::String("<cache>".into()));
    }

    // `inet4_bind_address` depends on the machine's NIC.
    if let Some(endpoints) = obj.get_mut("endpoints").and_then(Value::as_array_mut) {
        for ep in endpoints {
            if let Some(map) = ep.as_object_mut() {
                if map.contains_key("inet4_bind_address") {
                    map.insert("inet4_bind_address".into(), Value::String("<bind>".into()));
                }
            }
        }
    }

    // Two v1 share-link parser bugs are fixed rather than reproduced. Their
    // correct behaviour is asserted by dedicated tests in `vpn_core::share_link`,
    // so dropping the fields here cannot hide a regression:
    //
    //  * `ss://` in the standard SIP002 form (base64 userinfo) was not decoded
    //    at all, so v1 emitted a shadowsocks outbound with no method or
    //    password — a config sing-box rejects. Such a profile never worked.
    //  * `hysteria2` read `obfs` (the obfuscation *mode*, e.g. "salamander") as
    //    the obfuscation password, so every obfuscated node used the literal
    //    string "salamander" as its key and could not connect.
    if let Some(outbounds) = obj.get_mut("outbounds").and_then(Value::as_array_mut) {
        for outbound in outbounds {
            let Some(map) = outbound.as_object_mut() else {
                continue;
            };
            match map.get("type").and_then(Value::as_str) {
                Some("shadowsocks") => {
                    map.remove("method");
                    map.remove("password");
                }
                Some("hysteria2") => {
                    map.remove("obfs");
                }
                _ => {}
            }
        }
    }

    if let Some(route) = obj.get_mut("route").and_then(Value::as_object_mut) {
        if let Some(rules) = route.get_mut("rules").and_then(Value::as_array_mut) {
            // v2 adds two rules in all-mode: the voice/media process family goes
            // to the tunnel *before* `protocol: quic -> reject`. v1 rejected
            // QUIC unconditionally, which was correct for browsers and wrong for
            // calls - Viber/WhatsApp media is QUIC on UDP/443, so a reject turned
            // live audio into TCP retransmits. Their absence in the v1 fixture is
            // the point of the fix, and `voice_media_precedes_the_quic_reject`
            // asserts the intended shape.
            //
            // Removed before the VoIP block below, which would otherwise claim
            // them: they share the `voip-out` tag once a VoIP outbound exists.
            rules.retain(|r| !is_voice_media_rule(r));

            // v1 puts the VoIP block after the probe/private/permit rules; v2
            // moves it before `ip_is_private` because a PBX on the LAN was
            // silently bypassing the tunnel. Sort the VoIP block to a stable
            // position so ordering inside it is still compared.
            let voip: Vec<Value> = rules.iter().filter(|r| is_voip_rule(r)).cloned().collect();
            rules.retain(|r| !is_voip_rule(r));
            let insert_at = rules
                .iter()
                .position(|r| r["ip_is_private"] == true)
                .unwrap_or(0);
            for (offset, rule) in voip.into_iter().enumerate() {
                rules.insert(insert_at + offset, rule);
            }

            // v2 adds no extra rules for the WireGuard endpoint: the endpoint
            // transport is owned by sing-box, which excludes it from the TUN
            // route itself, and v1 reached the same outcome by omitting it.
        }
        let _ = mode;
    }

    doc
}

fn is_voip_rule(rule: &Value) -> bool {
    rule["outbound"] == "voip-out"
        && (rule.get("port").is_some()
            || rule.get("process_name").is_some()
            || rule.get("process_path_regex").is_some())
}

/// The v2-only `VOICE_MEDIA_FAMILY` rules: a `voip-out` matcher whose set is a
/// non-empty subset of the media family.
///
/// Subset rather than equality because `plan.matched` is narrower than the whole
/// family when the user picked one app (`vless-selected-whatsapp` selects only
/// `WhatsApp.exe`), while the softphone block uses `VOIP_FAMILY`, which shares no
/// member with the media family - so this cannot mistake one for the other.
fn is_voice_media_rule(rule: &Value) -> bool {
    // `voip-out` when the protocol carries a second session, `proxy-out` when it
    // does not (SOCKS5/HTTP/WireGuard) - the family is routed either way, only
    // the tag differs. The leaf check below is what keeps this from matching an
    // unrelated process rule.
    if !matches!(rule["outbound"].as_str(), Some("voip-out" | "proxy-out")) {
        return false;
    }
    // The v1 Zalo UDP fallback also names Zalo binaries and shares a tag with
    // the media block; it carries a `network` key and the media block never
    // does, so that is what tells them apart. Without this guard the fallback
    // would be dropped from both sides of the comparison and a regression in it
    // would go unnoticed.
    if rule.get("network").is_some() {
        return false;
    }
    let family: std::collections::BTreeSet<String> = vpn_core::process::VOICE_MEDIA_FAMILY
        .iter()
        .map(|s| s.to_string())
        .collect();

    let leaves: std::collections::BTreeSet<String> = if let Some(values) =
        rule.get("process_name").and_then(Value::as_array)
    {
        values
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    } else if let Some(values) = rule.get("process_path_regex").and_then(Value::as_array) {
        // The builder emits `(?i)[\\/]Name\.exe$`; peel that shell back off so
        // the leaves can be compared as plain names.
        values
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|s| s.strip_prefix(r"(?i)[\\/]"))
            .filter_map(|s| s.strip_suffix('$'))
            .map(|s| s.replace(r"\.", "."))
            .collect()
    } else {
        return false;
    };

    !leaves.is_empty() && leaves.iter().all(|leaf| family.contains(leaf))
}

/// Set-valued keys: sing-box treats these arrays as unordered matcher sets, so
/// only their membership matters, not their order.
fn is_set_key(path: &str) -> bool {
    const KEYS: &[&str] = &[
        "process_name",
        "process_path_regex",
        "ip_cidr",
        "domain",
        "domain_suffix",
        "port",
        "network",
        "protocol",
        "inbound",
    ];
    let leaf = path.rsplit('.').next().unwrap_or(path);
    // Strip an array index if the caller passed `key[0]`.
    let leaf = leaf.split('[').next().unwrap_or(leaf);
    KEYS.contains(&leaf)
}

/// Deep diff that reports the first divergence with a path, so a failure says
/// *where* the port drifted instead of dumping two documents.
fn diff(expected: &Value, actual: &Value, path: &str) -> Option<String> {
    match (expected, actual) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, value) in a {
                match b.get(key) {
                    Some(other) => {
                        if let Some(d) = diff(value, other, &format!("{path}.{key}")) {
                            return Some(d);
                        }
                    }
                    None => return Some(format!("{path}.{key}: thiếu ở bản Rust")),
                }
            }
            for key in b.keys() {
                if !a.contains_key(key) {
                    return Some(format!("{path}.{key}: thừa ở bản Rust"));
                }
            }
            None
        }
        (Value::Array(a), Value::Array(b)) => {
            // Matcher arrays are sets; a reordering is not a behaviour change.
            if is_set_key(path) {
                let left: std::collections::BTreeSet<String> =
                    a.iter().map(|v| v.to_string()).collect();
                let right: std::collections::BTreeSet<String> =
                    b.iter().map(|v| v.to_string()).collect();
                if left == right {
                    return None;
                }
                let only_v1: Vec<&String> = left.difference(&right).collect();
                let only_rust: Vec<&String> = right.difference(&left).collect();
                return Some(format!(
                    "{path}: matcher khác nhau\n  chỉ có ở v1:   {only_v1:?}\n  chỉ có ở Rust: {only_rust:?}"
                ));
            }
            if a.len() != b.len() {
                return Some(format!(
                    "{path}: số phần tử {} (v1) != {} (Rust)\n  v1:   {}\n  rust: {}",
                    a.len(),
                    b.len(),
                    compact(a),
                    compact(b)
                ));
            }
            for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                if let Some(d) = diff(x, y, &format!("{path}[{i}]")) {
                    return Some(d);
                }
            }
            None
        }
        _ => {
            if expected == actual {
                None
            } else {
                Some(format!("{path}: {expected} (v1) != {actual} (Rust)"))
            }
        }
    }
}

fn compact(values: &[Value]) -> String {
    values
        .iter()
        .map(|v| serde_json::to_string(v).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" | ")
}

fn check_one(case: &Case) {
    let fixture_path = golden_dir().join(format!("{}.json", case.name));
    let fixture_text = std::fs::read_to_string(&fixture_path)
        .unwrap_or_else(|e| panic!("thiếu {}: {e}", fixture_path.display()));
    let expected: Value = serde_json::from_str(&fixture_text).expect("fixture hỏng");

    let mode = mode_of(&case.mode);
    let actual = build_case(case);

    let expected = normalise(expected, &case.tun_name, &mode);
    let actual = normalise(actual, "<tun>", &mode);

    if let Some(divergence) = diff(&expected, &actual, case.name.as_str()) {
        panic!("\n{divergence}\n");
    }
}

/// Debug helper: write the Rust output for every case so a failing diff can be
/// inspected with a JSON diff tool instead of guesswork.
/// `cargo test -p vpn-core --test golden -- --ignored dump_rust_configs`
#[test]
#[ignore]
fn dump_rust_configs() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/golden-rust");
    std::fs::create_dir_all(&dir).unwrap();
    for case in load_cases() {
        let doc = build_case(&case);
        std::fs::write(
            dir.join(format!("{}.json", case.name)),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn every_golden_case_matches_v1() {
    let cases = load_cases();
    assert!(
        cases.len() >= 17,
        "chỉ có {} fixture, chạy lại tools\\golden\\dump.ps1",
        cases.len()
    );

    let mut failures = Vec::new();
    for case in &cases {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check_one(case)));
        if let Err(e) = result {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "panic không rõ".into());
            failures.push(msg);
        }
    }

    if !failures.is_empty() {
        panic!(
            "\n{} / {} fixture lệch so với bản 1.5.9:\n\n{}\n",
            failures.len(),
            cases.len(),
            failures.join("\n")
        );
    }
}

/// The fixture set must cover every mode and every protocol family, otherwise a
/// green run means less than it looks.
#[test]
fn fixture_set_covers_every_mode_and_protocol() {
    let cases = load_cases();
    let modes: std::collections::BTreeSet<_> = cases.iter().map(|c| c.mode.as_str()).collect();
    for mode in ["all", "selected_only", "bypass_selected"] {
        assert!(modes.contains(mode), "thiếu fixture cho mode {mode}");
    }

    let names: std::collections::BTreeSet<_> = cases.iter().map(|c| c.name.as_str()).collect();
    for required in [
        "vless-all",
        "trojan-all",
        "hy2-all",
        "ss-all",
        "socks5-all",
        "http-all",
        "wireguard-all",
        "vless-selected-zalo",
        "vless-selected-whatsapp",
        "vless-selected-ultraviewer",
    ] {
        assert!(names.contains(required), "thiếu fixture {required}");
    }
}

/// Guards the normaliser itself: a change there must not quietly swallow a real
/// difference. `dns-fallback` and the TUN name are the only structural ones.
#[test]
fn normaliser_removes_only_documented_deviations() {
    let fixture = golden_dir().join("vless-all.json");
    let text = std::fs::read_to_string(&fixture).expect("fixture");
    let original: Value = serde_json::from_str(&text).unwrap();
    let normalised = normalise(original.clone(), "292vpn-1234", &RouteMode::All);

    assert_eq!(normalised["inbounds"][0]["interface_name"], "<tun>");
    assert!(!normalised["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["tag"] == "dns-fallback"));
    assert_eq!(normalised["experimental"]["cache_file"]["path"], "<cache>");
    // Rule count must be unchanged: only ordering moved.
    assert_eq!(
        normalised["route"]["rules"].as_array().unwrap().len(),
        original["route"]["rules"].as_array().unwrap().len()
    );
}

/// Sanity check on the fixture format itself: every file must be a JSON object
/// with the four sing-box sections, so a truncated dump is caught here rather
/// than as a confusing diff.
#[test]
fn every_fixture_is_a_complete_document() {
    for case in load_cases() {
        let text = std::fs::read_to_string(golden_dir().join(format!("{}.json", case.name)))
            .expect("fixture");
        let doc: Value = serde_json::from_str(&text).expect("JSON");
        let map: &Map<String, Value> = doc.as_object().expect("object");
        for section in [
            "log",
            "dns",
            "inbounds",
            "outbounds",
            "route",
            "experimental",
        ] {
            assert!(map.contains_key(section), "{}: thiếu {section}", case.name);
        }
        let _: BTreeMap<String, Value> = map.clone().into_iter().collect();
    }
}
