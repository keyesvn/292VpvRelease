//! `mirage-client`: a loopback SOCKS5 proxy over one MIRAGE-X session.
//!
//! All of the logic lives in [`mirage_client`]; this file is the process around it:
//! argument parsing, starting a [`mirage_client::Tunnel`], and waiting for Ctrl+C.
//!
//! # Two ways to name a node, and why both exist
//!
//! `--server`/`--pin`/`--node-key` build the plan by hand, which is what a bench run wants
//! when the node is on this machine and has just generated a certificate. A `mirage://`
//! link is what the account server actually hands a user, and it is not the same thing:
//! the link carries **one port per carrier** (`?tcp=8443`), the node key, and the pin. A
//! tool that could only build the first shape could not test the plan the daemon ships —
//! and the difference is exactly the kind of bug that only appears on a node whose TCP
//! fallback is on a port the QUIC listener does not own.
//!
//! # Why the supervisor is on by default here
//!
//! `--failover off` exists, but the default is the daemon's shape. A bench tool without the
//! supervisor cannot measure the one thing M4 is: a `curl` that survives the carrier dying.
//! Leaving it off by default would make "mirage-client shows no failover" a fact about the
//! tool rather than about the tunnel.
//!
//! # `--node-key` and why a file option was not worth it
//!
//! A secret on a command line lands in shell history and in the process list. That is
//! acceptable *here* because this binary is a bench tool pointed at a bench node, and the
//! production path is the daemon reading a stored profile — where the key never crosses a
//! shell. Making the dev tool carry a `--key-file` too would add a second loading rule to
//! keep in sync for no change in who is protected.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tracing::info;

struct Config {
    listen: SocketAddr,
    /// Either a hand-built plan, or a link that already names one.
    dest: Dest,
    /// Run the standby supervisor. On by default; see the module docs.
    failover: bool,
    /// Print the loop's counters every interval. Off by default: a bench run that wants
    /// them is a bench run that will redirect the log.
    stats: Option<Duration>,
}

enum Dest {
    Addr {
        server: SocketAddr,
        pin: Option<std::path::PathBuf>,
        tcp_only: bool,
        node_key: Option<mirage_client::NodeKey>,
    },
    Link(mirage_client::TunnelConfig),
}

const USAGE: &str = "\
mirage-client --server ADDR [--listen ADDR] [--pin FILE] [--tcp]
              [--node-key HEX64] [--failover on|off] [--stats SECS]
mirage-client --link 'mirage://host:443?tcp=8443&cert=..&key=..' [--listen ADDR]

Mặc định: SOCKS5 ở 127.0.0.1:1080, QUIC tới server, supervisor failover bật.

  --link      liên kết y như server tài khoản phát hành; mang theo pin, key
              và cổng riêng cho từng carrier.
  --tcp       chỉ đường TLS/TCP, không mở socket UDP nào.
  --failover  off để tắt supervisor (đo một carrier, không đo M4).
  --stats N   in bộ đếm của loop mỗi N giây.";

fn parse_args() -> Result<Config> {
    let mut listen: SocketAddr = "127.0.0.1:1080".parse().expect("mặc định hợp lệ");
    let mut server: Option<SocketAddr> = None;
    let mut link: Option<String> = None;
    let mut pin = None;
    let mut tcp_only = false;
    let mut node_key: Option<mirage_client::NodeKey> = None;
    let mut failover = true;
    let mut stats: Option<Duration> = None;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" => {
                listen = args
                    .next()
                    .context("--listen cần địa chỉ")?
                    .parse()
                    .context("--listen không phải SocketAddr")?;
            }
            "--server" => {
                server = Some(
                    args.next()
                        .context("--server cần địa chỉ")?
                        .parse()
                        .context("--server không phải SocketAddr")?,
                );
            }
            "--link" => link = Some(args.next().context("--link cần một mirage:// URL")?),
            "--pin" => pin = Some(args.next().context("--pin cần đường dẫn")?.into()),
            "--tcp" => tcp_only = true,
            // Parsed here, not at the dial, so a typo is a message on the terminal rather
            // than a node that hangs up and a session that looks like a dead network.
            "--node-key" => {
                let text = args.next().context("--node-key cần 64 ký tự hex")?;
                node_key = Some(
                    text.parse()
                        .with_context(|| format!("--node-key không hợp lệ: {text}"))?,
                );
            }
            "--failover" => {
                let v = args.next().context("--failover cần on hoặc off")?;
                failover = match v.as_str() {
                    "on" => true,
                    "off" => false,
                    other => anyhow::bail!("--failover nhận on/off, không phải {other}"),
                };
            }
            "--stats" => {
                let v = args.next().context("--stats cần số giây")?;
                let secs: f64 = v.parse().context("--stats không phải số")?;
                if secs <= 0.0 {
                    anyhow::bail!("--stats phải lớn hơn 0");
                }
                stats = Some(Duration::from_secs_f64(secs));
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => anyhow::bail!("tham số lạ: {other}"),
        }
    }

    let dest = match (link, server) {
        // Both is not "the link wins": a user who passed `--server` expected it to be used,
        // and silently ignoring half the command line is how a bench run measures the wrong
        // node.
        (Some(_), Some(_)) => anyhow::bail!("--link và --server loại trừ nhau"),
        (Some(raw), None) => {
            let parsed = vpn_core::mirage::parse_mirage_link(&raw)
                .with_context(|| format!("--link không đọc được: {raw}"))?;
            if pin.is_some() || tcp_only || node_key.is_some() {
                // The link already carries all three, and only one of them can win. Saying so
                // beats silently preferring one: a user who added `--pin` to override a link
                // would otherwise believe they had.
                anyhow::bail!(
                    "--link đã mang pin/key/transport; bỏ --pin/--tcp/--node-key khi dùng nó"
                );
            }
            Dest::Link(mirage_client::TunnelConfig::from_link(&parsed))
        }
        (None, Some(server)) => Dest::Addr {
            server,
            pin,
            tcp_only,
            node_key,
        },
        (None, None) => anyhow::bail!("cần --server hoặc --link\n\n{USAGE}"),
    };

    Ok(Config {
        listen,
        dest,
        failover,
        stats,
    })
}

/// Print what the loop knows, once per interval.
///
/// The counters are the only way to answer "is the estimate right on this path" from outside
/// the engine: `rtt_ms` is the smoothed figure the schedule is actually built on, `rto_ms` is
/// the retransmit interval currently in force, and `rtt_rejected` is non-zero only when samples
/// were discarded as impossible, which names the sample window rather than the algorithm. The
/// remaining fields are there because a support dump with `retransmits` but no `sacks_sent`
/// cannot tell "the fast path is broken" from "the fast path was never asked".
fn log_stats(tunnel: &mirage_client::Tunnel) {
    let s = tunnel.stats();
    info!(
        carrier = ?tunnel.carrier(),
        rtt_ms = s.rtt_ms,
        rto_ms = s.rto_ms,
        rtt_samples = s.rtt_samples,
        rtt_rejected = s.rtt_rejected,
        records_in = s.records_in,
        records_out = s.records_out,
        retransmits = s.retransmits,
        fast_retransmits = s.fast_retransmits,
        sacks_sent = s.sacks_sent,
        keepalives = s.keepalives,
        carrier_switches = s.carrier_switches,
        "bộ đếm loop"
    );
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mirage_client=info,mirage_engine=info".into()),
        )
        .init();

    let args = parse_args()?;
    let mut config = match args.dest {
        Dest::Link(cfg) => cfg,
        Dest::Addr {
            server,
            pin,
            tcp_only,
            node_key,
        } => {
            let mut config = mirage_client::TunnelConfig::new(server);
            match mirage_client::read_pin(pin.as_deref())? {
                Some(der) => config = config.pinned(der),
                // This binary is a bench tool, and a bench node regenerates its certificate on
                // every run. The flag exists so the choice is written down here instead of being
                // the default. The daemon never sets it, so a `mirage://` link without `cert=`
                // fails there with a message about the missing pin.
                None => config = config.trust_any_certificate(),
            }
            // `--tcp` is the only transport switch: "QUIC only" is a thing an operator would
            // want on a network where a TCP fallback hides a broken node, and it is expressed
            // in the node's link, not on the command line of a development tool.
            if tcp_only {
                config = config.tcp_only();
            }
            if let Some(key) = node_key {
                config = config.with_node_key(key);
            }
            config
        }
    };
    config = config.socks_bind(args.listen);

    // `start_supervised` returns the supervisor's handle, which must be dropped last: it holds
    // only a `Weak` of the tunnel, so dropping this handle detaches a task that will notice the
    // tunnel is gone on its next look. Aborting it first would be tidier but is not required,
    // and the ordering that *is* required — supervisor before `Arc::try_unwrap` — lives in the
    // daemon's own teardown, not here.
    let (tunnel, supervisor) = if args.failover {
        let (tunnel, supervisor) = mirage_client::Tunnel::start_supervised(config).await?;
        if supervisor.is_none() {
            // Not an error: an unpinned config is dialable but not rescuable, and the library
            // says which. Worth one line, because "failover did nothing" should not be a
            // mystery when the reason is that this tunnel never had a pin to rebuild a dial
            // from.
            info!("tunnel không đủ điều kiện failover (thiếu pin hoặc attach key)");
        }
        (tunnel, supervisor)
    } else {
        (Arc::new(mirage_client::Tunnel::start(config).await?), None)
    };
    info!(
        socks = %tunnel.socks_addr(),
        session = %format!("{:x}", tunnel.session_id()),
        failover = args.failover,
        "SOCKS5 qua MIRAGE-X"
    );

    // A stats line is a second `select!` arm rather than a task, so the two cannot disagree
    // about when the run ended: Ctrl+C ends the loop and the timer with it.
    let mut ticker = args.stats.map(|every| {
        let mut t = tokio::time::interval(every);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t
    });

    // Ctrl+C used to kill the process mid-record. With a tunnel that carries a
    // session the server can resume, stopping on the signal means the next start
    // attaches to the same session instead of opening a second one.
    tokio::select! {
        r = tokio::signal::ctrl_c() => r.context("chờ Ctrl+C")?,
        _ = async {
            let Some(t) = ticker.as_mut() else {
                return std::future::pending().await;
            };
            loop {
                t.tick().await;
                log_stats(&tunnel);
            }
        } => {}
    }

    info!("nhận Ctrl+C, đóng tunnel");
    // Supervisor first, for the same reason the daemon does it: it must not be holding a
    // strong reference when the tunnel goes back by value. Here the reference is already
    // an `Arc`, so the abort only makes the end deterministic — but a supervisor left
    // attached while the socket closes would log a rescue against a tunnel it cannot reach.
    if let Some(supervisor) = supervisor {
        supervisor.abort();
    }
    match Arc::try_unwrap(tunnel) {
        Ok(tunnel) => tunnel.shutdown().await,
        // Only possible if a clone outlived this scope, which nothing here does. Logged
        // rather than panicked because a leaked clone is a bug, not a crash-worthy state.
        Err(tunnel) => {
            tracing::warn!("tunnel còn được giữ ở nơi khác, dừng không êm");
            tunnel.senders().stop();
        }
    }
    Ok(())
}
