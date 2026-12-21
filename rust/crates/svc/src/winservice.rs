//! Windows service registration and dispatch.
//!
//! `windows-service` owns the SCM handshake. The important detail is that the
//! daemon must report `SERVICE_RUNNING` only after the pipe server accepts
//! connections, otherwise the installer's first UI launch races a service that
//! is not listening yet.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use vpn_proto::ErrorCode;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::SERVICE_VERSION;

define_windows_service!(ffi_service_main, service_main);

pub fn run_as_service() -> Result<(), ErrorCode> {
    service_dispatcher::start(vpn_winsys::service::SERVICE_NAME, ffi_service_main)
        .map_err(|e| ErrorCode::Internal(format!("ServiceDispatcher: {e}")))
}

/// Registers with SCM and runs the daemon until a stop control arrives.
fn service_main(_args: Vec<std::ffi::OsString>) {
    if let Err(e) = run_inner() {
        tracing::error!(error = %e, "service dừng do lỗi");
    }
}

fn run_inner() -> Result<(), ErrorCode> {
    let stop = Arc::new(Notify::new());
    let stop_handler = stop.clone();

    let status_handle =
        service_control_handler::register(vpn_winsys::service::SERVICE_NAME, move |control| {
            match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    stop_handler.notify_waiters();
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        })
        .map_err(|e| ErrorCode::Internal(format!("đăng ký control handler: {e}")))?;

    // Start-pending first: the SCM expects progress reports.
    report(&status_handle, ServiceState::StartPending, 0, 3_000)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("292vpn-svc")
        .build()
        .map_err(|e| ErrorCode::Internal(format!("tạo runtime: {e}")))?;

    // Run the daemon on the runtime; report Running once it is up.
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let daemon = runtime.spawn(async move { crate::manager::run(stop, started_tx).await });

    // `run` signals after the pipe name is bound, so a UI launched by the
    // desktop shortcut finds a listening server instead of racing it.
    match runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), started_rx).await })
    {
        Ok(Ok(())) => {}
        Ok(Err(_)) => tracing::error!("daemon dừng trước khi sẵn sàng"),
        Err(_) => tracing::warn!("daemon chưa sẵn sàng sau 10 giây, vẫn báo Running"),
    }

    report(&status_handle, ServiceState::Running, 0, 0)?;
    tracing::info!(version = SERVICE_VERSION, "service đang chạy");

    let result = runtime.block_on(daemon);

    report(&status_handle, ServiceState::StopPending, 0, 5_000)?;
    if let Err(e) = result {
        tracing::error!(error = %e, "daemon kết thúc với lỗi");
    }
    report(&status_handle, ServiceState::Stopped, 0, 0)?;
    Ok(())
}

fn report(
    handle: &windows_service::service_control_handler::ServiceStatusHandle,
    state: ServiceState,
    exit_code: u32,
    wait_hint_ms: u32,
) -> Result<(), ErrorCode> {
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: if exit_code == 0 {
                ServiceExitCode::Win32(0)
            } else {
                ServiceExitCode::ServiceSpecific(exit_code)
            },
            checkpoint: 0,
            wait_hint: Duration::from_millis(wait_hint_ms as u64),
            process_id: None,
        })
        .map_err(|e| ErrorCode::Internal(format!("set_service_status({state:?}): {e}")))
}

/// `292vpn-svc.exe --install`, used by the installer and by `xtask`.
pub fn install() -> Result<(), ErrorCode> {
    let exe = vpn_winsys::paths::service_exe();
    if !exe.exists() {
        // `--install` is also run from the build tree during development.
        let current = std::env::current_exe().unwrap_or(exe);
        return run_sc(&vpn_winsys::service::sc_create_args_for(&current));
    }
    run_sc(&vpn_winsys::service::sc_create_args())
}

pub fn uninstall() -> Result<(), ErrorCode> {
    let status = std::process::Command::new("sc.exe")
        .args(vpn_winsys::service::sc_delete_args())
        .status()
        .map_err(|e| ErrorCode::Internal(format!("chạy sc delete: {e}")))?;
    if !status.success() {
        return Err(ErrorCode::Internal(format!(
            "sc delete trả về {}",
            status.code().unwrap_or(-1)
        )));
    }
    Ok(())
}

fn run_sc(args: &[String]) -> Result<(), ErrorCode> {
    let status = std::process::Command::new("sc.exe")
        .args(args)
        .status()
        .map_err(|e| ErrorCode::Internal(format!("chạy sc create: {e}")))?;
    if !status.success() {
        return Err(ErrorCode::Internal(format!(
            "sc create trả về {}",
            status.code().unwrap_or(-1)
        )));
    }
    Ok(())
}
