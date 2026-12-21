//! Daemon entry point.
//!
//! One binary, three lives: Windows service, `--console` for debugging, and
//! one-shot `--purge-filters` for the "my machine has no internet" rescue path.

mod backoff;
mod device;
mod diagnose;
mod manager;
mod state;
mod store;
mod update;

#[cfg(windows)]
mod pipeserver;
#[cfg(windows)]
mod winpipe;
#[cfg(windows)]
mod winservice;

use vpn_winsys::service::{self, CliAction};

pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let action = service::parse_args(std::env::args());

    if action == CliAction::Help {
        print!("{}", service::HELP_TEXT);
        return;
    }

    // `--purge-filters` must work before logging, tracing or anything else is set
    // up: it is the path a stranded user runs. This build installs no kill-switch
    // filters, so the call only cleans up what 1.5.x/2.0 left behind.
    if action == CliAction::PurgeFilters {
        match vpn_winsys::purge::purge_all() {
            Ok(n) => println!("Đã xoá {n} filter kill-switch cũ của 292VPN."),
            Err(e) => {
                eprintln!("Không xoá được filter: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let console = action == CliAction::RunConsole;
    init_tracing(console);

    match action {
        CliAction::RunConsole => {
            tracing::info!(
                version = SERVICE_VERSION,
                "292vpn-svc chạy ở chế độ console"
            );
            if let Err(e) = run_blocking() {
                tracing::error!(error = %e, "daemon dừng do lỗi");
                std::process::exit(1);
            }
        }
        CliAction::RunService => {
            #[cfg(windows)]
            {
                if let Err(e) = winservice::run_as_service() {
                    tracing::error!(error = %e, "service không chạy được");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                tracing::error!("Windows service chỉ chạy trên Windows");
                std::process::exit(1);
            }
        }
        CliAction::Install => {
            #[cfg(windows)]
            {
                if let Err(e) = winservice::install() {
                    eprintln!("Cài service thất bại: {e}");
                    std::process::exit(1);
                }
                println!("Đã cài service {}.", service::SERVICE_NAME);
            }
        }
        CliAction::Uninstall => {
            #[cfg(windows)]
            {
                if let Err(e) = winservice::uninstall() {
                    eprintln!("Gỡ service thất bại: {e}");
                    std::process::exit(1);
                }
                println!("Đã gỡ service {}.", service::SERVICE_NAME);
            }
        }
        CliAction::PurgeFilters | CliAction::Help => unreachable!("handled above"),
    }
}

fn init_tracing(console: bool) {
    use tracing_subscriber::{fmt, EnvFilter};

    let filter = EnvFilter::try_from_env("292VPN_LOG")
        .unwrap_or_else(|_| EnvFilter::new(if console { "debug" } else { "info" }));

    if console {
        fmt().with_env_filter(filter).with_target(false).init();
    } else {
        // A service has no console; write to the rotating file the tray can
        // open. Guard keeps the file from growing without bound.
        let dir = vpn_winsys::paths::log_dir();
        let _ = std::fs::create_dir_all(&dir);
        let appender = tracing_appender::rolling::daily(dir, "292vpn-svc.log");
        fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(false)
            .with_writer(appender)
            .init();
    }
}

/// Build a Tokio runtime and run the daemon until it is told to stop.
fn run_blocking() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("292vpn")
        .build()?;
    let stop = std::sync::Arc::new(tokio::sync::Notify::new());

    // Ctrl-C is the only stop signal in console mode; the service path uses
    // the SCM control handler in `winservice`.
    let ctrl_c_stop = stop.clone();
    runtime.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("nhận Ctrl-C");
            ctrl_c_stop.notify_waiters();
        }
    });

    // Nobody waits on the readiness signal in console mode; the log line is
    // what a developer reads.
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    runtime.spawn(async move {
        if started_rx.await.is_ok() {
            tracing::info!("pipe đã sẵn sàng");
        }
    });

    runtime.block_on(manager::run(stop, started_tx))
}
