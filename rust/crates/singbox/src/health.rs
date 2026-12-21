//! Health checks through the Clash API that sing-box exposes on 9090.
//!
//! The v1 client probed `http://1.1.1.1/` over the whole process and killed
//! sing-box after three failures. That tore down a healthy `voip-out` while a
//! call was in progress. Here each outbound is probed separately and the
//! decision to restart lives in the manager.

use std::time::Duration;

use serde::Deserialize;
use vpn_proto::ErrorCode;

#[derive(Clone)]
pub struct ClashClient {
    base: String,
    secret: String,
    http: reqwest::Client,
}

/// Clash API payload. The field names are camelCase on the wire (`downloadTotal`)
/// because they mirror the Clash REST schema; reading them as snake_case would
/// leave every counter at its `Default` of 0, which looks exactly like "no
/// traffic yet" and hides the bug indefinitely.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Connections {
    #[serde(default)]
    pub download_total: u64,
    #[serde(default)]
    pub upload_total: u64,
    #[serde(default)]
    pub connections: Vec<Connection>,
}

impl Connections {
    /// `true` when at least one active connection is routed through `voip-out`.
    ///
    /// Used by the health monitor so a failing `proxy-out` never restarts
    /// sing-box while a call is in progress, while still restarting promptly
    /// when `voip-out` is healthy only because nothing is using it.
    pub fn has_active_voip(&self) -> bool {
        let voip = Outbound::Voip.tag();
        self.connections
            .iter()
            .any(|c| c.chains.iter().any(|tag| tag == voip))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub metadata: Metadata,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub upload: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub host: String,
    /// The wire name is `destinationIP`, not the `destinationIp` that
    /// `camelCase` produces for an acronym.
    #[serde(default, rename = "destinationIP", alias = "destinationIp")]
    pub destination_ip: String,
    #[serde(default)]
    pub destination_port: String,
    #[serde(default)]
    pub process_path: String,
    #[serde(default)]
    pub process: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outbound {
    Proxy,
    Voip,
}

impl Outbound {
    pub fn tag(self) -> &'static str {
        match self {
            Outbound::Proxy => "proxy-out",
            Outbound::Voip => "voip-out",
        }
    }
}

impl ClashClient {
    pub fn new(port: u16, secret: impl Into<String>) -> Self {
        Self {
            base: format!("http://127.0.0.1:{port}"),
            secret: secret.into(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(6))
                .build()
                .expect("clash client"),
        }
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.secret)
    }

    /// Measure one outbound. `None` means the probe failed.
    pub async fn delay(&self, outbound: Outbound, url: &str) -> Option<u32> {
        #[derive(Deserialize)]
        struct Delay {
            delay: u32,
        }
        let resp = self
            .get(&format!(
                "/proxies/{}/delay?timeout=5000&url={}",
                outbound.tag(),
                urlencoding(url)
            ))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<Delay>().await.ok().map(|d| d.delay)
    }

    pub async fn connections(&self) -> Result<Connections, ErrorCode> {
        self.get("/connections")
            .send()
            .await
            .map_err(|e| ErrorCode::Network(e.to_string()))?
            .json::<Connections>()
            .await
            .map_err(|e| ErrorCode::Internal(format!("clash /connections lỗi: {e}")))
    }
}

/// Minimal query escaping for the probe URL.
fn urlencoding(raw: &str) -> String {
    percent_encoding::utf8_percent_encode(raw, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// Probe URLs, tried in order. HTTPS first so a transparent proxy cannot
/// answer for us; the plain-IP fallback exists because UDP/TCP 443 to
/// Cloudflare is blocked in some networks (UAE).
pub const PROBE_URLS: &[&str] = &[
    "https://cp.cloudflare.com/generate_204",
    "http://1.1.1.1/",
    "http://1.0.0.1/",
];

/// Health state per outbound, with the v1 policy but per-path.
#[derive(Debug, Clone, Default)]
pub struct HealthState {
    pub proxy_ok: bool,
    pub voip_ok: bool,
    pub proxy_failures: u32,
    pub voip_failures: u32,
    pub latency_ms: Option<u32>,
}

impl HealthState {
    /// Decide what a sample means.
    ///
    /// Returns `true` when the process should be restarted. The rule:
    /// restart only when the *proxy* path is broken AND either the VoIP path
    /// is also broken or nothing is using it. A failing proxy path alone must
    /// never kill an active call.
    pub fn ingest(
        &mut self,
        proxy: Option<u32>,
        voip: Option<u32>,
        voip_in_use: bool,
        threshold: u32,
    ) -> bool {
        match proxy {
            Some(ms) => {
                self.proxy_ok = true;
                self.proxy_failures = 0;
                self.latency_ms = Some(ms);
            }
            None => {
                self.proxy_ok = false;
                self.proxy_failures += 1;
            }
        }
        match voip {
            Some(_) => {
                self.voip_ok = true;
                self.voip_failures = 0;
            }
            None => {
                self.voip_ok = false;
                self.voip_failures += 1;
            }
        }

        let proxy_dead = self.proxy_failures >= threshold;
        let voip_dead = self.voip_failures >= threshold;
        proxy_dead && (voip_dead || !voip_in_use)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failing_proxy_keeps_active_call_alive() {
        let mut h = HealthState::default();
        for _ in 0..3 {
            assert!(!h.ingest(None, Some(40), true, 3));
        }
        assert!(!h.proxy_ok);
        assert!(h.voip_ok);
    }

    #[test]
    fn restarts_when_nothing_uses_voip() {
        let mut h = HealthState::default();
        let mut restart = false;
        for _ in 0..3 {
            restart = h.ingest(None, Some(40), false, 3);
        }
        assert!(restart);
    }

    #[test]
    fn restarts_when_both_paths_dead() {
        let mut h = HealthState::default();
        let mut restart = false;
        for _ in 0..3 {
            restart = h.ingest(None, None, true, 3);
        }
        assert!(restart);
    }

    #[test]
    fn success_resets_counters() {
        let mut h = HealthState::default();
        h.ingest(None, None, false, 3);
        assert_eq!(h.proxy_failures, 1);
        h.ingest(Some(12), Some(13), false, 3);
        assert_eq!(h.proxy_failures, 0);
        assert_eq!(h.latency_ms, Some(12));
    }

    #[test]
    fn the_clash_payload_is_camel_case() {
        // Captured from a live sing-box 1.14 `GET /connections`. Deserialising
        // this as snake_case compiles and yields all-zero counters, so the
        // dashboard silently shows 0 bps forever.
        let json = r#"{
            "downloadTotal": 3588,
            "uploadTotal": 716,
            "connections": [{
                "id": "abc",
                "chains": ["proxy-out"],
                "download": 10,
                "upload": 20,
                "metadata": {
                    "network": "tcp",
                    "host": "www.gstatic.com",
                    "destinationIP": "142.250.0.1",
                    "destinationPort": "443",
                    "processPath": "C:\\Program Files\\browser.exe",
                    "process": "browser.exe"
                }
            }]
        }"#;
        let parsed: Connections =
            serde_json::from_str(json).expect("payload của sing-box phải đọc được");
        assert_eq!(parsed.download_total, 3588);
        assert_eq!(parsed.upload_total, 716);
        let conn = &parsed.connections[0];
        assert_eq!(conn.metadata.host, "www.gstatic.com");
        assert_eq!(conn.metadata.destination_ip, "142.250.0.1");
        assert_eq!(conn.metadata.process_path, r"C:\Program Files\browser.exe");
        assert!(!parsed.has_active_voip());
    }

    #[test]
    fn active_voip_detection_checks_connection_chains() {
        let idle = Connections {
            download_total: 0,
            upload_total: 0,
            connections: vec![Connection {
                id: "1".into(),
                chains: vec!["proxy-out".into()],
                metadata: Metadata::default(),
                download: 0,
                upload: 0,
            }],
        };
        assert!(!idle.has_active_voip());

        let in_call = Connections {
            download_total: 0,
            upload_total: 0,
            connections: vec![
                Connection {
                    id: "1".into(),
                    chains: vec!["proxy-out".into()],
                    metadata: Metadata::default(),
                    download: 0,
                    upload: 0,
                },
                Connection {
                    id: "2".into(),
                    chains: vec!["voip-out".into()],
                    metadata: Metadata::default(),
                    download: 120,
                    upload: 80,
                },
            ],
        };
        assert!(in_call.has_active_voip());
    }
}
