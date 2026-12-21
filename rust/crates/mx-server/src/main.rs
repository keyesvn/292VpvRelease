//! `mx-server`: terminates MIRAGE-X on both carriers and dials the targets the
//! client asks for.
//!
//! The relay logic lives in [`mx_server::serve`]; this file is the process
//! around it: argument parsing, certificate loading or generation, two listeners
//! and a shutdown signal.
//!
//! # What this binary deliberately does not do
//!
//! No kill-switch, no TUN device, no firewall rules. It relays TCP streams and
//! nothing else. A server that touched its own routing table would be a server
//! that can lock its own operator out.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use mirage_transport::{quic, tcp, tls};
use tracing::{debug, error, info, warn};

/// How long to wait before re-arming `accept()` after it failed.
///
/// A failed accept is not always transient: `WSAEMFILE` and `WSAENOBUFS` persist
/// until file descriptors or non-paged pool come back, and on Windows a listener
/// whose backlog was overrun reports `WSAECONNRESET` and then works again. Retrying
/// with no delay is a spin that burns a whole core and writes one warn line per
/// iteration — the log becomes unreadable at exactly the moment an operator needs
/// it. Escalating from a short delay to a second keeps a one-off error cheap while
/// a stuck listener stays quiet.
fn accept_backoff(consecutive: u32) -> Duration {
    const BASE_MS: u64 = 20;
    const MAX_MS: u64 = 1_000;
    // Shift is bounded by the clamp, so this cannot overflow; 6 shifts of 20 ms
    // reaches 1.28 s, which is where the ceiling cuts in.
    let shift = consecutive.min(6);
    Duration::from_millis((BASE_MS << shift).min(MAX_MS))
}

/// One endpoint's fixed bind address, resolved once at startup.
struct Config {
    udp: SocketAddr,
    tcp: SocketAddr,
    /// PEM certificate and key, if the operator supplied them.
    tls: Option<(Vec<u8>, Vec<u8>)>,
    /// Who may use this node and where it will dial for them.
    policy: mx_server::NodePolicy,
    /// Host name to write in `--print-link`. Nothing else needs it: the certificate's
    /// SAN is what the client checks, and that comes from the PEM.
    public_host: Option<String>,
    /// Print a client link on startup and keep serving.
    print_link: bool,
}

fn parse_args() -> Result<Config> {
    let mut udp: SocketAddr = "0.0.0.0:443".parse().expect("địa chỉ mặc định hợp lệ");
    let mut tcp: SocketAddr = "0.0.0.0:443".parse().expect("địa chỉ mặc định hợp lệ");
    let mut cert: Option<std::path::PathBuf> = None;
    let mut key: Option<std::path::PathBuf> = None;
    let mut node_key: Option<mirage_transport::node::NodeKey> = None;
    let mut allow_private = false;
    let mut allow_loopback = false;
    let mut public_host: Option<String> = None;
    let mut print_link = false;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--udp" => {
                udp = args
                    .next()
                    .context("--udp cần một địa chỉ")?
                    .parse()
                    .context("--udp không phải SocketAddr")?;
            }
            "--tcp" => {
                tcp = args
                    .next()
                    .context("--tcp cần một địa chỉ")?
                    .parse()
                    .context("--tcp không phải SocketAddr")?;
            }
            "--cert" => cert = Some(args.next().context("--cert cần đường dẫn")?.into()),
            "--key" => key = Some(args.next().context("--key cần đường dẫn")?.into()),
            "--node-key" => {
                let raw = args.next().context("--node-key cần một chuỗi hex")?;
                node_key = Some(
                    raw.parse::<mirage_transport::node::NodeKey>()
                        .map_err(|e| anyhow::anyhow!("--node-key: {e}"))?,
                );
            }
            "--allow-private" => allow_private = true,
            "--allow-loopback" => allow_loopback = true,
            "--public-host" => {
                public_host = Some(args.next().context("--public-host cần một tên")?)
            }
            "--print-link" => print_link = true,
            "--help" | "-h" => {
                println!(
                    "mx-server [--udp ADDR] [--tcp ADDR] [--cert FILE --key FILE]\n\
                     \x20           [--node-key HEX] [--allow-private] [--allow-loopback]\n\
                     \x20           [--public-host NAME] [--print-link]\n\
                     Mặc định: 0.0.0.0:443 cho cả hai carrier, chứng chỉ tự ký.\n\n\
                     --node-key      32 byte hex mà client phải chứng minh; không có thì node mở.\n\
                     --allow-private cho phép đích ở dải riêng (mặc định chỉ public).\n\
                     --allow-loopback cho phép đích là chính máy này (chỉ để tự kiểm tra).\n\
                     --public-host   tên ghi vào liên kết in ra bởi --print-link.\n\
                     --print-link    in liên kết mirage:// ra stdout sau khi bind."
                );
                std::process::exit(0);
            }
            other => anyhow::bail!("tham số lạ: {other}"),
        }
    }

    let tls = match (cert, key) {
        (Some(c), Some(k)) => Some((
            std::fs::read(&c).with_context(|| format!("đọc {}", c.display()))?,
            std::fs::read(&k).with_context(|| format!("đọc {}", k.display()))?,
        )),
        (None, None) => None,
        _ => anyhow::bail!("--cert và --key phải đi cùng nhau"),
    };

    let relay = mirage_engine::RelayPolicy {
        allow_private,
        allow_loopback,
    };

    Ok(Config {
        udp,
        tcp,
        tls,
        policy: mx_server::NodePolicy { node_key, relay },
        public_host,
        print_link,
    })
}

/// A certificate and key, loaded from PEM or generated.
fn identity(
    cfg: &Config,
) -> Result<(
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
)> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    if let Some((cert_pem, key_pem)) = &cfg.tls {
        let mut cursor = std::io::Cursor::new(cert_pem);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cursor)
            .collect::<std::result::Result<_, _>>()
            .context("PEM chứng chỉ không đọc được")?;
        if certs.is_empty() {
            anyhow::bail!("PEM chứng chỉ rỗng");
        }
        let mut cursor = std::io::Cursor::new(key_pem);
        let key = rustls_pemfile::private_key(&mut cursor)
            .context("PEM khoá không đọc được")?
            .context("PEM không có khoá riêng")?;
        return Ok((certs, key));
    }

    // Generated: the same shape the transport tests use. `rcgen` produces a
    // certificate for the SAN the client is configured to expect.
    let generated = rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()])
        .context("rcgen")?;
    let der = generated.cert.der().clone();
    let key = PrivateKeyDer::try_from(generated.signing_key.serialize_der())
        .map_err(|e| anyhow::anyhow!("khoá: {e}"))?;
    Ok((vec![der], key))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mx_server=info,mirage_engine=info".into()),
        )
        .init();

    let cfg = parse_args()?;
    let (certs, key) = identity(&cfg)?;

    // What this node will and will not do, said once at startup: an operator who reads
    // "không đòi key" on a box sitting on a public IP has the information they need
    // before someone else finds it for them.
    info!(policy = %cfg.policy.describe(), "chính sách node");

    // One registry for the whole process: a session that started on QUIC has to
    // be findable from the TCP accept path, and the other way round. This is the
    // only state shared between connections, and it holds keys and channels, not
    // traffic — the traffic state stays inside one loop task.
    let registry = Arc::new(mirage_engine::Registry::new());
    let policy = Arc::new(cfg.policy.clone());

    // --- UDP / QUIC ---
    let quic_ep = quic::server_endpoint(cfg.udp, certs.clone(), key.clone_key())
        .map_err(|e| anyhow::anyhow!("QUIC endpoint: {e}"))?;
    let udp_addr = quic_ep.local_addr().context("địa chỉ UDP")?;
    info!(%udp_addr, "QUIC đang nghe");

    if cfg.print_link {
        // stdout, not the log: this line is a credential, and a journal gets copied into
        // tickets. The log says only that a link was printed.
        let host = cfg.public_host.clone().unwrap_or_else(|| {
            // A wildcard bind has no address to name itself by, and an IPv6 unspecified
            // address in a link is a link that resolves to nothing.
            if cfg.udp.ip().is_unspecified() {
                "THAY-TEN-MAY-NAY".to_string()
            } else {
                cfg.udp.ip().to_string()
            }
        });
        let leaf = certs
            .first()
            .map(|c| c.as_ref().to_vec())
            .context("không có chứng chỉ để in liên kết")?;
        let link = policy.client_link(&host, udp_addr.port(), cfg.tcp.port(), &leaf);
        println!("{}", link.to_link());
        info!("đã in liên kết mirage:// ra stdout (coi như mật khẩu)");
    }

    let udp_task = tokio::spawn({
        let registry = Arc::clone(&registry);
        let policy = Arc::clone(&policy);
        async move {
            while let Some(incoming) = quic_ep.accept().await {
                let registry = Arc::clone(&registry);
                let policy = Arc::clone(&policy);
                tokio::spawn(async move {
                    match incoming.await {
                        Ok(conn) => {
                            let link: Box<dyn mirage_transport::Link> =
                                Box::new(quic::QuicLink::new(conn));
                            if let Err(e) = mx_server::serve(link, &registry, &policy).await {
                                debug!(error = %e, "phiên QUIC hỏng");
                            }
                        }
                        Err(e) => debug!(error = %e, "bắt tay QUIC hỏng"),
                    }
                });
            }
        }
    });

    // --- TCP / TLS ---
    let tls_cfg = Arc::new(tls::server_config(certs, key));
    let listener = tokio::net::TcpListener::bind(cfg.tcp)
        .await
        .with_context(|| format!("bind TCP {}", cfg.tcp))?;
    let tcp_addr = listener.local_addr().context("địa chỉ TCP")?;
    info!(%tcp_addr, "TLS/TCP đang nghe");

    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
    let tcp_task = tokio::spawn({
        let registry = Arc::clone(&registry);
        let policy = Arc::clone(&policy);
        async move {
            let mut consecutive_errors: u32 = 0;
            loop {
                let (socket, peer) = match listener.accept().await {
                    Ok(v) => {
                        consecutive_errors = 0;
                        v
                    }
                    Err(e) => {
                        let delay = accept_backoff(consecutive_errors);
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        warn!(error = %e, ?delay, "accept TCP hỏng, thử lại sau");
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let registry = Arc::clone(&registry);
                let policy = Arc::clone(&policy);
                tokio::spawn(async move {
                    // A handshake that never finishes must not hold a task forever;
                    // the deadline is per connection, and a failure is not fatal to
                    // the listener.
                    match tokio::time::timeout(Duration::from_secs(15), acceptor.accept(socket))
                        .await
                    {
                        Ok(Ok(stream)) => {
                            let link: Box<dyn mirage_transport::Link> =
                                Box::new(tcp::TcpLink::server(stream));
                            if let Err(e) = mx_server::serve(link, &registry, &policy).await {
                                debug!(%peer, error = %e, "phiên TCP hỏng");
                            }
                        }
                        Ok(Err(e)) => debug!(%peer, error = %e, "bắt tay TLS hỏng"),
                        Err(_) => debug!(%peer, "bắt tay TLS quá hạn"),
                    }
                });
            }
        }
    });

    // A server runs until it is killed; both loops are infinite by design.
    tokio::select! {
        r = udp_task => warn!(?r, "vòng QUIC dừng"),
        r = tcp_task => warn!(?r, "vòng TCP dừng"),
        _ = tokio::signal::ctrl_c() => info!("nhận Ctrl-C, thoát"),
    }
    error!("mx-server dừng");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_one_off_accept_error_does_not_stall_the_listener() {
        // The common case on Windows: one failed accept, then everything is fine
        // again. A second of backoff here would cost a second of inbound connects.
        assert_eq!(accept_backoff(0), Duration::from_millis(20));
    }

    #[test]
    fn a_persistent_accept_error_backs_off_instead_of_spinning() {
        // `WSAEMFILE` stays until descriptors are freed. Without a growing delay
        // the loop runs at millions of iterations per second, each one a warn.
        let first = accept_backoff(1);
        let later = accept_backoff(4);
        assert!(later > first, "{later:?} phải lớn hơn {first:?}");
        assert_eq!(
            accept_backoff(6),
            Duration::from_millis(1_000),
            "phải chạm trần"
        );
        // Saturated input must not overflow the shift.
        assert_eq!(accept_backoff(u32::MAX), Duration::from_millis(1_000));
        assert!(accept_backoff(u32::MAX) <= Duration::from_millis(1_000));
    }
}
