pub mod gateway;
pub mod monitor;
pub mod tray;

use crate::gateway::{start_gateway_server, AppState};
use crate::monitor::controls::SingleInstanceLock;
use crate::monitor::errors::AppError;
use crate::monitor::{ChainHopAction, MonitorSnapshot, UpsertProviderInput};
use std::sync::Arc;
use tauri::{Emitter, Manager, RunEvent, State};
use tokio::sync::broadcast;

#[tauri::command]
fn get_monitor_snapshot(state: State<'_, Arc<AppState>>) -> MonitorSnapshot {
    state.snapshot()
}

#[tauri::command]
fn upsert_provider(
    state: State<'_, Arc<AppState>>,
    input: UpsertProviderInput,
) -> Result<MonitorSnapshot, AppError> {
    state
        .providers
        .upsert(input)
        .map_err(|err| AppError::from_provider_error(&err))?;
    Ok(state.broadcast_now())
}

#[tauri::command]
fn delete_provider(state: State<'_, Arc<AppState>>, slug: String) -> MonitorSnapshot {
    state.providers.delete(&slug);
    state.broadcast_now()
}

#[tauri::command]
fn set_default_provider(state: State<'_, Arc<AppState>>, slug: String) -> MonitorSnapshot {
    state.providers.set_default(&slug);
    state.broadcast_now()
}

#[tauri::command]
fn set_process_stopped(
    state: State<'_, Arc<AppState>>,
    pid: u32,
    stopped: bool,
) -> Result<MonitorSnapshot, AppError> {
    state
        .os_probe
        .set_process_stopped(pid, stopped)
        .map_err(|err| AppError::from_proc_error(stopped, &err))?;
    if !stopped {
        state.clear_auto_frozen_for_pid(pid);
    }
    Ok(state.broadcast_now())
}

#[tauri::command]
fn clear_traffic_records(state: State<'_, Arc<AppState>>) -> MonitorSnapshot {
    state.traffic.clear();
    state.broadcast_now()
}

#[tauri::command]
fn control_chain_hop(
    state: State<'_, Arc<AppState>>,
    action: ChainHopAction,
) -> Result<MonitorSnapshot, AppError> {
    state.control_chain_hop(action)
}

#[tauri::command]
fn set_burst_fuse_config(
    state: State<'_, Arc<AppState>>,
    threshold_mb: u64,
    auto_freeze: bool,
    auto_resume_secs: Option<u64>,
) -> MonitorSnapshot {
    state.set_burst_fuse_config(threshold_mb, auto_freeze, auto_resume_secs)
}

#[tauri::command]
async fn probe_docker_connections(
    state: State<'_, Arc<AppState>>,
    container_ids: Option<Vec<String>>,
) -> Result<MonitorSnapshot, AppError> {
    let app_state = state.inner().clone();
    tokio::task::spawn_blocking(move || app_state.probe_docker_connections(container_ids))
        .await
        .map_err(|err| {
            AppError::internal(
                "探测容器连接任务意外中断。",
                "Docker container probe task was interrupted unexpectedly.",
                err.to_string(),
            )
        })?
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sighup {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("lucent=info,info")
        .try_init();

    let app_state = Arc::new(AppState::new());

    // Install panic hook:
    // - In release builds (`panic = "abort"`), every panic is fatal -> perform lock-free/try_lock emergency restore
    //   without deleting the WAL file so next startup still verifies & finishes recovery.
    // - In debug/unwind builds, Tokio catches background task panics while the app keeps running -> only restore on
    //   fatal main-thread panics so caught background panics never silently unfreeze active controls.
    let panic_state = app_state.clone();
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let is_fatal_panic = cfg!(panic = "abort")
            || std::thread::current().name() == Some("main");
        if is_fatal_panic {
            panic_state.try_restore_all_controls_nonblocking();
        } else {
            tracing::error!(
                "Caught non-fatal background thread panic; preserving active controls: {}",
                info
            );
        }
        prev_hook(info);
    }));

    let setup_state = app_state.clone();
    let exit_state = app_state.clone();

    let mut builder = tauri::Builder::default();

    // Register official single-instance plugin FIRST on desktop so a second launch (e.g. Finder double-click)
    // brings the existing window to the foreground instead of silently exiting.
    #[cfg(desktop)]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
            }
        }));
    }

    let app = match builder
        .manage(app_state)
        .setup(move |app| {
            // Defense-in-depth OS file lock (~/.lucent/lucent.lock) acquired ONLY in the winning primary instance
            // before touching ~/.lucent/active_controls.json.
            let instance_lock = SingleInstanceLock::acquire_default().map_err(|err| {
                tracing::error!("{}", err);
                eprintln!("Lucent: {}", err);
                std::io::Error::new(std::io::ErrorKind::AlreadyExists, err)
            })?;
            app.manage(instance_lock);

            // Recover any stale frozen processes or paused/disconnected Docker containers left by a dead prior instance
            setup_state.recover_stale_controls();

            let bg_state = setup_state.clone();
            let gateway_state = setup_state.clone();
            let signal_state = setup_state.clone();
            let emitter_handle = app.handle().clone();
            let mut rx = setup_state.subscribe_snapshots();

            // 1. Start persistent macOS nettop rate collector + 1s non-blocking OS probe loop
            tauri::async_runtime::spawn(async move {
                bg_state.start_background_monitor();
            });

            // 2. Forward every live snapshot broadcast to Tauri frontend via `monitor://snapshot`
            tauri::async_runtime::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(snapshot) => {
                            let _ = emitter_handle.emit("monitor://snapshot", &snapshot);
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            // 3. Start loopback-only HTTP/SSE router
            tauri::async_runtime::spawn(async move {
                if let Err(err) = start_gateway_server(gateway_state).await {
                    tracing::error!("Lucent local router exited with error: {}", err);
                }
            });

            // 4. Listen for termination signals (SIGINT / SIGTERM / SIGHUP) and restore all controls before exit
            tauri::async_runtime::spawn(async move {
                wait_for_termination_signal().await;
                tracing::info!("Lucent received termination signal; restoring active controls");
                signal_state.shutdown();
                std::process::exit(0);
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_monitor_snapshot,
            upsert_provider,
            delete_provider,
            set_default_provider,
            set_process_stopped,
            clear_traffic_records,
            control_chain_hop,
            set_burst_fuse_config,
            probe_docker_connections,
        ])
        .build(tauri::generate_context!())
    {
        Ok(app) => app,
        Err(err) => {
            tracing::error!("Failed to initialize Lucent desktop application: {}", err);
            eprintln!("Lucent failed to start: {}", err);
            std::process::exit(1);
        }
    };

    app.run(move |_app_handle, event| {
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            exit_state.shutdown();
        }
    });
}
