pub mod gateway;
pub mod monitor;

use crate::gateway::{start_gateway_server, AppState};
use crate::monitor::controls::SingleInstanceLock;
use crate::monitor::{ChainHopAction, MonitorSnapshot, UpsertProviderInput};
use std::sync::Arc;
use tauri::{Emitter, RunEvent, State};
use tokio::sync::broadcast;

#[tauri::command]
fn get_monitor_snapshot(state: State<'_, Arc<AppState>>) -> MonitorSnapshot {
    state.snapshot()
}

#[tauri::command]
fn upsert_provider(
    state: State<'_, Arc<AppState>>,
    input: UpsertProviderInput,
) -> Result<MonitorSnapshot, String> {
    state.providers.upsert(input)?;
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
) -> Result<MonitorSnapshot, String> {
    state.os_probe.set_process_stopped(pid, stopped)?;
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
) -> Result<MonitorSnapshot, String> {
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
) -> Result<MonitorSnapshot, String> {
    let app_state = state.inner().clone();
    tokio::task::spawn_blocking(move || app_state.probe_docker_connections(container_ids))
        .await
        .map_err(|err| format!("Docker probe task failed: {}", err))?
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

    // Enforce single running instance before touching `~/.lucent/active_controls.json` so a second instance
    // (e.g. installed app + `npm run tauri dev`) cannot undo the first instance's active freezes.
    let instance_lock = match SingleInstanceLock::acquire_default() {
        Ok(lock) => lock,
        Err(err) => {
            tracing::error!("{}", err);
            eprintln!("Lucent: {}", err);
            return;
        }
    };

    let app_state = Arc::new(AppState::new());

    // Recover any stale frozen processes or paused/disconnected Docker containers left by a dead prior instance
    app_state.recover_stale_controls();

    // Install panic hook:
    // - In release builds (`panic = "abort"`), every panic is fatal -> perform lock-free/try_lock emergency restore.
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

    let app = tauri::Builder::default()
        .manage(app_state)
        .setup(move |app| {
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
        .expect("error while building Lucent Tauri application");

    app.run(move |_app_handle, event| {
        let _keep_lock_alive = &instance_lock;
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            exit_state.shutdown();
        }
    });
}
