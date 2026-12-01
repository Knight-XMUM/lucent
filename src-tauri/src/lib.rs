pub mod gateway;
pub mod monitor;

use crate::gateway::{start_gateway_server, AppState};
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
) -> MonitorSnapshot {
    state.set_burst_fuse_config(threshold_mb, auto_freeze)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("lucent=info,info")
        .try_init();

    let app_state = Arc::new(AppState::new());
    let setup_state = app_state.clone();
    let exit_state = app_state.clone();

    let app = tauri::Builder::default()
        .manage(app_state)
        .setup(move |app| {
            let bg_state = setup_state.clone();
            let gateway_state = setup_state.clone();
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
                    tracing::error!("AI Monitor local router exited with error: {}", err);
                }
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
        ])
        .build(tauri::generate_context!())
        .expect("error while building AI Monitor Tauri application");

    app.run(move |_app_handle, event| {
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            exit_state.shutdown();
        }
    });
}
