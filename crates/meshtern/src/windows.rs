use crate::{Command, Options};
use anyhow::Result;
use clap::Parser;
use std::{ffi::OsString, time::Duration};
use tokio::{runtime::Builder, sync::watch};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const SERVICE: &str = "MeshTern";
define_windows_service!(entry, service_main);

pub fn dispatch() -> Result<()> {
    Ok(service_dispatcher::start(SERVICE, entry)?)
}

fn service_main(_: Vec<OsString>) {
    if let Err(err) = serve() {
        eprintln!("MeshTern service: {err:#}")
    }
}

fn serve() -> Result<()> {
    let Options { home, command } = Options::parse();
    let Command::Desktop(options) = command else {
        unreachable!()
    };
    let (notify, mut stop) = watch::channel(false);
    let handle = service_control_handler::register(SERVICE, move |event| {
        match event {
            ServiceControl::Stop | ServiceControl::Shutdown => notify.send_replace(true),
            ServiceControl::Interrogate => return ServiceControlHandlerResult::NoError,
            _ => return ServiceControlHandlerResult::NotImplemented,
        };
        ServiceControlHandlerResult::NoError
    })?;
    let mut status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(30),
        process_id: None,
    };
    handle.set_service_status(status.clone())?;
    let ready = || {
        status.current_state = ServiceState::Running;
        status.controls_accepted = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
        status.checkpoint = 0;
        status.wait_hint = Duration::ZERO;
        handle.set_service_status(status.clone())?;
        Ok(())
    };
    let result = Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|runtime| {
            runtime.block_on(options.run(home, ready, async move {
                let _ = stop.changed().await;
            }))
        });
    status.current_state = ServiceState::Stopped;
    status.checkpoint = 0;
    status.wait_hint = Duration::ZERO;
    status.controls_accepted = ServiceControlAccept::empty();
    status.exit_code = ServiceExitCode::Win32(u32::from(result.is_err()));
    handle.set_service_status(status)?;
    result
}
