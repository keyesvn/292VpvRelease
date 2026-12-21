//! Share-link → sing-box outbound translation.
//!
//! Mirrors `ApiService.ParseProxyUrlToOutbound` (v1 `wpf/ApiService.cs:3069-3420`)
//! but is typed and I/O free, so it can be tested on any OS.

use crate::error::BuildError;
use serde_json::{json, Map, Value};

/// A parsed outbound, before it becomes a sing-box JSON object.
#[derive(Debug, Clone, PartialEq)]
pub enum Outbound {
    Vless(Vless),
    Trojan(Trojan),
    Shadowsocks(Shadowsocks),
    Hysteria2(Hysteria2),
    Http(HttpLike),
    Socks(HttpLike),
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Tls {
    pub server_name: String,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub reality: Option<Reality>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Reality {
    pub public_key: String,
    pub short_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Transport {
    Ws { path: String, host: Option<String> },
    Grpc { service_name: String },
    Http { path: String, host: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Vless {
    pub server: String,
    pub server_port: u16,
    pub uuid: String,
    pub flow: Option<String>,
    pub packet_encoding: Option<String>,
    pub tls: Option<Tls>,
    pub transport: Option<Transport>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Trojan {
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub tls: Tls,
    pub transport: Option<Transport>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Shadowsocks {
    pub server: String,
    pub server_port: u16,
    pub method: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hysteria2 {
    pub server: String,
    pub server_port: Option<u16>,
    pub server_ports: Vec<String>,
    pub hop_interval: Option<String>,
    pub password: String,
    pub obfs_password: Option<String>,
    pub sni: String,
    pub insecure: bool,
    pub up_mbps: Option<u64>,
    pub down_mbps: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HttpLike {
    pub server: String,
    pub server_port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Entry point: parse any supported share link.
pub fn parse_share_link(raw: &str) -> Result<(Outbound, Option<String>), BuildError> {
    let trimmed = raw.trim();
    let scheme = trimmed
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .ok_or_else(|| BuildError::InvalidLink("thiếu scheme".into()))?;

    match scheme.as_str() {
        "vless" => parse_vless(trimmed).map(|v| (Outbound::Vless(v.0), v.1)),
        "trojan" => parse_trojan(trimmed).map(|v| (Outbound::Trojan(v.0), v.1)),
        "ss" => parse_ss(trimmed).map(|v| (Outbound::Shadowsocks(v.0), v.1)),
        "hysteria2" | "hy2" => parse_hysteria2(trimmed).map(|v| (Outbound::Hysteria2(v.0), v.1)),
        "http" | "https" => parse_http_like(trimmed, false).map(|v| (Outbound::Http(v.0), v.1)),
        "socks" | "socks5" => parse_http_like(trimmed, true).map(|v| (Outbound::Socks(v.0), v.1)),
        // Not an oversight: a MIRAGE-X node has no sing-box outbound form. It becomes
        // a `socks` outbound pointing at the local tunnel, built in `singbox::build`
        // once the tunnel is actually up. Falling through to `UnsupportedScheme`
        // would tell the user their link's scheme is unknown.
        "mirage" | "mirage-x" | "mx" => Err(BuildError::MirageNotOutbound),
        other => Err(BuildError::UnsupportedScheme(other.to_string())),
    }
}

impl Outbound {
    pub fn protocol_type(&self) -> &'static str {
        match self {
            Outbound::Vless(_) => "vless",
            Outbound::Trojan(_) => "trojan",
            Outbound::Shadowsocks(_) => "shadowsocks",
            Outbound::Hysteria2(_) => "hysteria2",
            Outbound::Http(_) => "http",
            Outbound::Socks(_) => "socks",
        }
    }

    /// Server host, used for the "proxy server goes direct" route rule.
    pub fn server(&self) -> &str {
        match self {
            Outbound::Vless(v) => &v.server,
            Outbound::Trojan(v) => &v.server,
            Outbound::Shadowsocks(v) => &v.server,
            Outbound::Hysteria2(v) => &v.server,
            Outbound::Http(v) | Outbound::Socks(v) => &v.server,
        }
    }

    /// Server port. The kill switch needs it to permit exactly one destination
    /// instead of the whole host.
    pub fn port(&self) -> Option<u16> {
        match self {
            Outbound::Vless(v) => Some(v.server_port),
            Outbound::Trojan(v) => Some(v.server_port),
            Outbound::Shadowsocks(v) => Some(v.server_port),
            Outbound::Hysteria2(v) => Some(v.server_port.unwrap_or(443)),
            Outbound::Http(v) | Outbound::Socks(v) => Some(v.server_port),
        }
    }

    /// Render as a sing-box outbound object with the given tag.
    pub fn to_json(&self, tag: &str) -> Value {
        match self {
            Outbound::Vless(v) => {
                let mut m = base_outbound("vless", tag, &v.server, v.server_port);
                m.insert("uuid".into(), json!(v.uuid));
                if let Some(flow) = &v.flow {
                    m.insert("flow".into(), json!(flow));
                }
                if let Some(pe) = &v.packet_encoding {
                    m.insert("packet_encoding".into(), json!(pe));
                }
                if let Some(tls) = &v.tls {
                    m.insert("tls".into(), tls.to_json());
                }
                if let Some(t) = &v.transport {
                    m.insert("transport".into(), t.to_json());
                }
                Value::Object(m)
            }
            Outbound::Trojan(v) => {
                let mut m = base_outbound("trojan", tag, &v.server, v.server_port);
                m.insert("password".into(), json!(v.password));
                m.insert("tls".into(), v.tls.to_json());
                if let Some(t) = &v.transport {
                    m.insert("transport".into(), t.to_json());
                }
                Value::Object(m)
            }
            Outbound::Shadowsocks(v) => {
                let mut m = base_outbound("shadowsocks", tag, &v.server, v.server_port);
                m.insert("method".into(), json!(v.method));
                m.insert("password".into(), json!(v.password));
                Value::Object(m)
            }
            Outbound::Hysteria2(v) => {
                let mut m = Map::new();
                m.insert("type".into(), json!("hysteria2"));
                m.insert("tag".into(), json!(tag));
                m.insert("server".into(), json!(v.server));
                if let Some(p) = v.server_port {
                    m.insert("server_port".into(), json!(p));
                }
                if !v.server_ports.is_empty() {
                    m.insert("server_ports".into(), json!(v.server_ports));
                    m.insert(
                        "hop_interval".into(),
                        json!(v.hop_interval.clone().unwrap_or_else(|| "30s".into())),
                    );
                }
                m.insert("password".into(), json!(v.password));
                m.insert(
                    "tls".into(),
                    json!({
                        "enabled": true,
                        "server_name": v.sni,
                        "insecure": v.insecure,
                    }),
                );
                if let Some(obfs) = &v.obfs_password {
                    m.insert(
                        "obfs".into(),
                        json!({ "type": "salamander", "password": obfs }),
                    );
                }
                if let Some(up) = v.up_mbps {
                    m.insert("up_mbps".into(), json!(up));
                }
                if let Some(down) = v.down_mbps {
                    m.insert("down_mbps".into(), json!(down));
                }
                Value::Object(m)
            }
            Outbound::Http(v) => {
                let mut m = base_outbound("http", tag, &v.server, v.server_port);
                if let (Some(u), Some(p)) = (&v.username, &v.password) {
                    m.insert("username".into(), json!(u));
                    m.insert("password".into(), json!(p));
                }
                Value::Object(m)
            }
            Outbound::Socks(v) => {
                let mut m = base_outbound("socks", tag, &v.server, v.server_port);
                m.insert("version".into(), json!("5"));
                if let (Some(u), Some(p)) = (&v.username, &v.password) {
                    m.insert("username".into(), json!(u));
                    m.insert("password".into(), json!(p));
                }
                Value::Object(m)
            }
        }
    }
}

fn base_outbound(kind: &str, tag: &str, server: &str, port: u16) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("type".into(), json!(kind));
    m.insert("tag".into(), json!(tag));
    m.insert("server".into(), json!(server));
    m.insert("server_port".into(), json!(port));
    m
}

impl Tls {
    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("enabled".into(), json!(true));
        m.insert("server_name".into(), json!(self.server_name));
        if self.insecure {
            m.insert("insecure".into(), json!(true));
        }
        if !self.alpn.is_empty() {
            m.insert("alpn".into(), json!(self.alpn));
        }
        if let Some(fp) = &self.fingerprint {
            m.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
        }
        if let Some(r) = &self.reality {
            let mut reality = Map::new();
            reality.insert("enabled".into(), json!(true));
            reality.insert("public_key".into(), json!(r.public_key));
            if let Some(sid) = &r.short_id {
                reality.insert("short_id".into(), json!(sid));
            }
            m.insert("reality".into(), Value::Object(reality));
        }
        Value::Object(m)
    }
}

impl Transport {
    fn to_json(&self) -> Value {
        match self {
            Transport::Ws { path, host } => {
                let mut m = Map::new();
                m.insert("type".into(), json!("ws"));
                m.insert("path".into(), json!(path));
                if let Some(h) = host {
                    m.insert("headers".into(), json!({ "Host": h }));
                }
                Value::Object(m)
            }
            Transport::Grpc { service_name } => json!({
                "type": "grpc",
                "service_name": service_name,
            }),
            Transport::Http { path, host } => {
                let mut m = Map::new();
                m.insert("type".into(), json!("http"));
                m.insert("path".into(), json!(path));
                if let Some(h) = host {
                    m.insert("host".into(), json!([h]));
                }
                Value::Object(m)
            }
        }
    }
}

/// Query string lookup, case-insensitive, first value wins (v1 behaviour).
#[derive(Debug, Default, Clone)]
struct Query {
    pairs: Vec<(String, String)>,
}

impl Query {
    fn parse(raw: &str) -> Self {
        let pairs = raw
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (pct_decode(k).to_ascii_lowercase(), pct_decode(v))
            })
            .collect();
        Query { pairs }
    }

    fn get(&self, key: &str) -> Option<&str> {
        let key = key.to_ascii_lowercase();
        self.pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }

    fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
}

fn pct_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

/// Split `scheme://userinfo@host:port/path?query#fragment`.
struct Parts {
    userinfo: Option<String>,
    host: String,
    port: u16,
    #[allow(dead_code)] // kept for parity with v1; transports read `path` from the query
    path: String,
    query: Query,
    fragment: Option<String>,
}

fn split_url(raw: &str, default_port: Option<u16>) -> Result<Parts, BuildError> {
    let after_scheme = raw
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| BuildError::InvalidLink("thiếu scheme".into()))?;

    // Fragment first, so `#` never leaks into the query.
    let (body, fragment) = match after_scheme.split_once('#') {
        Some((b, f)) => (b, Some(pct_decode(f))),
        None => (after_scheme, None),
    };
    let (body, raw_query) = match body.split_once('?') {
        Some((b, q)) => (b, q),
        None => (body, ""),
    };
    let (authority, path) = match body.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (body, String::new()),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(pct_decode(u)), h),
        None => (None, authority),
    };

    // IPv6 literal: [::1]:443
    let (host, port_str) = if let Some(rest) = hostport.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| BuildError::InvalidLink("IPv6 không đóng ngoặc".into()))?;
        let p = tail.strip_prefix(':').unwrap_or("");
        (h.to_string(), p.to_string())
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.to_string()),
            None => (hostport.to_string(), String::new()),
        }
    };

    if host.is_empty() {
        return Err(BuildError::MissingField("host"));
    }

    let port = if port_str.is_empty() {
        default_port.ok_or(BuildError::MissingField("port"))?
    } else {
        port_str
            .parse::<u16>()
            .map_err(|_| BuildError::InvalidPort(port_str.clone()))?
    };

    Ok(Parts {
        userinfo,
        host,
        port,
        path,
        query: Query::parse(raw_query),
        fragment,
    })
}

fn parse_vless(raw: &str) -> Result<(Vless, Option<String>), BuildError> {
    let p = split_url(raw, Some(443))?;
    let uuid = p
        .userinfo
        .clone()
        .filter(|u| !u.is_empty())
        .ok_or(BuildError::MissingField("uuid"))?;

    let packet_encoding = p
        .query
        .get("packetEncoding")
        .or_else(|| p.query.get("packet_encoding"))
        .map(|v| v.to_ascii_lowercase())
        .filter(|v| v == "packetaddr" || v == "xudp");

    let security = p.query.get("security").unwrap_or("").to_ascii_lowercase();
    let reality_key = p
        .query
        .get("pbk")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let sni = p
        .query
        .get("sni")
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let tls =
        if security == "tls" || security == "reality" || reality_key.is_some() || sni.is_some() {
            let is_reality = security == "reality" || reality_key.is_some();
            let fingerprint = p
                .query
                .get("fp")
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| is_reality.then(|| "chrome".to_string()));
            let alpn = if is_reality {
                Vec::new()
            } else {
                p.query
                    .get("alpn")
                    .map(|v| {
                        v.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            Some(Tls {
                server_name: sni.unwrap_or_else(|| p.host.clone()),
                insecure: matches!(p.query.get("allowInsecure"), Some("1") | Some("true")),
                alpn,
                fingerprint,
                reality: reality_key.map(|k| Reality {
                    public_key: k,
                    short_id: p
                        .query
                        .get("sid")
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                }),
            })
        } else {
            None
        };

    let transport = parse_transport(&p);
    Ok((
        Vless {
            server: p.host,
            server_port: p.port,
            uuid,
            flow: p
                .query
                .get("flow")
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            packet_encoding,
            tls,
            transport,
        },
        p.fragment,
    ))
}

fn parse_trojan(raw: &str) -> Result<(Trojan, Option<String>), BuildError> {
    let p = split_url(raw, Some(443))?;
    let password = p
        .userinfo
        .clone()
        .filter(|u| !u.is_empty())
        .ok_or(BuildError::MissingField("password"))?;
    let sni = p
        .query
        .get("sni")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let tls = Tls {
        server_name: sni.unwrap_or_else(|| p.host.clone()),
        insecure: matches!(p.query.get("allowInsecure"), Some("1") | Some("true")),
        alpn: p
            .query
            .get("alpn")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        fingerprint: p
            .query
            .get("fp")
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        reality: None,
    };
    let transport = parse_transport(&p);
    Ok((
        Trojan {
            server: p.host,
            server_port: p.port,
            password,
            tls,
            transport,
        },
        p.fragment,
    ))
}

fn parse_transport(p: &Parts) -> Option<Transport> {
    let kind = p.query.get("type")?.to_ascii_lowercase();
    let path = p.query.get("path").unwrap_or("/").to_string();
    let host = p
        .query
        .get("host")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    match kind.as_str() {
        "ws" | "websocket" => Some(Transport::Ws { path, host }),
        "grpc" => Some(Transport::Grpc {
            service_name: p
                .query
                .get("serviceName")
                .or_else(|| p.query.get("servicename"))
                .unwrap_or("")
                .to_string(),
        }),
        "http" | "h2" => Some(Transport::Http { path, host }),
        _ => None,
    }
}

fn parse_ss(raw: &str) -> Result<(Shadowsocks, Option<String>), BuildError> {
    // Three forms:
    //   ss://base64(method:password)@host:port
    //   ss://method:password@host:port        (SIP002, percent-encoded)
    //   ss://base64(method:password@host:port) (legacy, whole thing encoded)
    let after = raw
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| BuildError::InvalidLink("thiếu scheme".into()))?;

    if !after.contains('@') {
        let decoded = decode_base64ish(after.split('#').next().unwrap_or(""))
            .ok_or_else(|| BuildError::InvalidLink("không giải mã được base64".into()))?;
        let fragment = after.split_once('#').map(|(_, f)| pct_decode(f));
        let p = split_url(&format!("ss://{decoded}"), Some(8388))?;
        return ss_from_parts(&p, fragment);
    }

    let (head, tail) = after.split_once('@').expect("checked above");
    let (userinfo, fragment) = if head.contains(':') {
        // SIP002 plain: method:password
        (head.to_string(), None)
    } else {
        let decoded = decode_base64ish(head)
            .ok_or_else(|| BuildError::InvalidLink("userinfo base64 lỗi".into()))?;
        (decoded, None)
    };
    let fragment = fragment.or_else(|| after.split_once('#').map(|(_, f)| pct_decode(f)));
    let p = split_url(
        &format!("ss://x@{}", tail.split('#').next().unwrap_or(tail)),
        Some(8388),
    )?;
    let (method, password) = userinfo
        .split_once(':')
        .ok_or_else(|| BuildError::InvalidLink("thiếu method:password".into()))?;
    Ok((
        Shadowsocks {
            server: p.host,
            server_port: p.port,
            method: pct_decode(method),
            password: pct_decode(password),
        },
        fragment,
    ))
}

fn ss_from_parts(
    p: &Parts,
    fragment: Option<String>,
) -> Result<(Shadowsocks, Option<String>), BuildError> {
    let userinfo = p
        .userinfo
        .clone()
        .ok_or_else(|| BuildError::InvalidLink("thiếu method:password".into()))?;
    let (method, password) = userinfo
        .split_once(':')
        .ok_or_else(|| BuildError::InvalidLink("thiếu method:password".into()))?;
    Ok((
        Shadowsocks {
            server: p.host.clone(),
            server_port: p.port,
            method: pct_decode(method),
            password: pct_decode(password),
        },
        fragment,
    ))
}

fn parse_hysteria2(raw: &str) -> Result<(Hysteria2, Option<String>), BuildError> {
    let p = split_url(raw, Some(443))?;
    let password = p
        .userinfo
        .clone()
        .filter(|u| !u.is_empty())
        .ok_or(BuildError::MissingField("password"))?;

    let mport = p.query.get("mport").filter(|s| !s.is_empty());
    let ports = p.query.get("ports").filter(|s| !s.is_empty());
    let (server_ports, hop_interval) = match (mport, ports) {
        (Some(a), Some(b)) if a != b => return Err(BuildError::ConflictingPorts),
        (Some(spec), _) | (None, Some(spec)) => {
            let parsed = parse_port_spec(spec)?;
            let hop = match p
                .query
                .get("hop_interval")
                .or_else(|| p.query.get("hopInterval"))
            {
                Some(raw) if !raw.is_empty() => {
                    validate_go_duration(raw)?;
                    Some(raw.to_string())
                }
                _ => None,
            };
            (parsed, hop)
        }
        (None, None) => {
            if p.query.has("hop_interval") || p.query.has("hopInterval") {
                return Err(BuildError::HopIntervalWithoutPorts);
            }
            (Vec::new(), None)
        }
    };

    let has_ports = !server_ports.is_empty();
    Ok((
        Hysteria2 {
            server: p.host.clone(),
            server_port: (!has_ports).then_some(p.port),
            server_ports,
            hop_interval,
            password,
            obfs_password: p
                .query
                .get("obfs-password")
                .or_else(|| p.query.get("obfs_password"))
                .or_else(|| p.query.get("obfspassword"))
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            sni: p
                .query
                .get("sni")
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| p.host.clone()),
            insecure: matches!(
                p.query
                    .get("insecure")
                    .or_else(|| p.query.get("allowInsecure")),
                Some("1") | Some("true")
            ),
            up_mbps: p.query.get("up").and_then(|v| v.parse().ok()),
            down_mbps: p.query.get("down").and_then(|v| v.parse().ok()),
        },
        p.fragment,
    ))
}

fn parse_http_like(raw: &str, socks: bool) -> Result<(HttpLike, Option<String>), BuildError> {
    let default = if socks { 1080 } else { 8080 };
    let p = split_url(raw, Some(default))?;
    let (username, password) = match p.userinfo.as_deref() {
        Some(u) if !u.is_empty() => match u.split_once(':') {
            Some((a, b)) => (Some(pct_decode(a)), Some(pct_decode(b))),
            None => (Some(pct_decode(u)), None),
        },
        _ => (None, None),
    };
    Ok((
        HttpLike {
            server: p.host,
            server_port: p.port,
            username,
            password,
        },
        p.fragment,
    ))
}

/// `20000:50000`, `20000-50000`, or a comma list. Singles become `"p:p"`
/// because sing-box expects `start:end` pairs.
pub fn parse_port_spec(spec: &str) -> Result<Vec<String>, BuildError> {
    let mut out = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (a, b) = if let Some((a, b)) = item.split_once(':').or_else(|| item.split_once('-')) {
            (a.trim(), b.trim())
        } else {
            (item, item)
        };
        let start: u16 = a
            .parse()
            .map_err(|_| BuildError::InvalidPort(item.to_string()))?;
        let end: u16 = b
            .parse()
            .map_err(|_| BuildError::InvalidPort(item.to_string()))?;
        if start == 0 || end == 0 || start > end {
            return Err(BuildError::InvalidPort(item.to_string()));
        }
        out.push(format!("{start}:{end}"));
    }
    if out.is_empty() {
        return Err(BuildError::InvalidPort(spec.to_string()));
    }
    Ok(out)
}

/// Accept the subset of Go durations that appears in share links: `30s`,
/// `1m30s`, `500ms`, `1h`. Rejects everything else.
pub fn validate_go_duration(raw: &str) -> Result<(), BuildError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(BuildError::InvalidDuration(raw.to_string()));
    }
    let mut rest = s;
    let mut segments = 0;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or_else(|| BuildError::InvalidDuration(raw.to_string()))?;
        if num_end == 0 {
            return Err(BuildError::InvalidDuration(raw.to_string()));
        }
        let unit_rest = &rest[num_end..];
        let unit_len = if unit_rest.starts_with("ms") {
            2
        } else if unit_rest.starts_with('s')
            || unit_rest.starts_with('m')
            || unit_rest.starts_with('h')
        {
            1
        } else {
            return Err(BuildError::InvalidDuration(raw.to_string()));
        };
        if unit_len == 1 && unit_rest.starts_with("ms") {
            unreachable!()
        }
        rest = &unit_rest[unit_len..];
        segments += 1;
    }
    if segments == 0 {
        return Err(BuildError::InvalidDuration(raw.to_string()));
    }
    Ok(())
}

fn decode_base64ish(input: &str) -> Option<String> {
    use base64::Engine as _;
    let cleaned: String = input
        .trim()
        .replace('-', "+")
        .replace('_', "/")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    // Restore padding.
    let pad = (4 - cleaned.len() % 4) % 4;
    let padded = format!("{cleaned}{}", "=".repeat(pad));
    let engine = base64::engine::general_purpose::STANDARD;
    engine
        .decode(padded.as_bytes())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v1 never decoded SIP002 userinfo for `ss://`, so a standard
    /// `ss://<base64(method:password)>@host:port` link produced an outbound with
    /// no cipher at all and sing-box refused to start. The golden fixtures
    /// normalise those fields away; this is the test that proves the Rust
    /// parser actually fills them in.
    #[test]
    fn shadowsocks_sip002_userinfo_is_decoded() {
        let url = "ss://YWVzLTI1Ni1nY206c2VjcmV0@103.190.37.172:8388#VN-SS";
        let (outbound, _name) = parse_share_link(url).expect("parse");
        let Outbound::Shadowsocks(ss) = &outbound else {
            panic!("phai la shadowsocks");
        };
        assert_eq!(ss.method, "aes-256-gcm");
        assert_eq!(ss.password, "secret");
        assert_eq!(ss.server, "103.190.37.172");
        assert_eq!(ss.server_port, 8388);
    }

    /// v1 read `obfs` (the *mode*, e.g. `salamander`) as the obfuscation
    /// password, so every obfuscated Hysteria2 node shipped the literal string
    /// "salamander" as its key and could not connect.
    #[test]
    fn hysteria2_obfs_password_comes_from_obfs_password_not_obfs() {
        let url = concat!(
            "hysteria2://pw@1.2.3.4:8443?sni=h.example.com&insecure=1",
            "&obfs=salamander&obfs-password=obfspass#HY2"
        );
        let (outbound, _name) = parse_share_link(url).expect("parse");
        let Outbound::Hysteria2(h) = &outbound else {
            panic!("phai la hysteria2");
        };
        assert_eq!(h.obfs_password.as_deref(), Some("obfspass"));

        let rendered = outbound.to_json("proxy-out");
        assert_eq!(rendered["obfs"]["type"], "salamander");
        assert_eq!(rendered["obfs"]["password"], "obfspass");
    }
}
