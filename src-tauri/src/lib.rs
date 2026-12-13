pub mod gateway;
pub mod monitor;
pub mod tray;

use crate::gateway::{start_gateway_server, AppState};
use crate::monitor::audit::{AuditFinding, AuditReport, AuditSeverity};
use crate::monitor::controls::SingleInstanceLock;
use crate::monitor::errors::AppError;
use crate::monitor::{ChainHopAction, MonitorSnapshot, UpsertProviderInput};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tokio::sync::broadcast;

fn refresh_tray_health(app: &AppHandle, state: &AppState, snap_opt: Option<&MonitorSnapshot>) {
    let audit_report = state.audit.latest_report();
    let (has_high_audit, has_medium_audit, high_count, medium_count) = audit_report
        .as_ref()
        .map(|r| {
            (
                r.summary.high_count > 0,
                r.summary.medium_count > 0,
                r.summary.high_count,
                r.summary.medium_count,
            )
        })
        .unwrap_or((false, false, 0, 0));

    let owned_snap;
    let snap = match snap_opt {
        Some(s) => s,
        None => {
            owned_snap = state.snapshot();
            &owned_snap
        }
    };

    let burst_count = snap.app_groups.iter().filter(|g| g.burst_alert).count();
    let blocked_count = snap.blocked_targets.len();
    let level = tray::compute_tray_health(
        has_high_audit,
        has_medium_audit,
        burst_count > 0,
        blocked_count > 0,
    );

    let mut details: Vec<String> = Vec::new();
    if burst_count > 0 {
        details.push(format!("{} burst alert(s)", burst_count));
    }
    if high_count > 0 {
        details.push(format!("{} high audit finding(s)", high_count));
    }
    if medium_count > 0 {
        details.push(format!("{} medium audit finding(s)", medium_count));
    }
    if blocked_count > 0 {
        details.push(format!("{} blocked target(s)", blocked_count));
    }

    let tooltip = if details.is_empty() {
        level.default_tooltip().to_string()
    } else {
        format!("{} ({})", level.default_tooltip(), details.join(", "))
    };

    tray::update_tray_state(app, level, &tooltip);
}

/// Run blocking command work (full process-table refresh + signals, `docker` CLI calls,
/// fsync'd state files) on Tokio's blocking pool. Synchronous `#[tauri::command]`s execute
/// on the main (UI) thread, so a slow Docker daemon would otherwise freeze the whole window
/// exactly when the user presses an emergency pause.
async fn run_blocking<T, F>(state: &Arc<AppState>, work: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce(&AppState) -> Result<T, AppError> + Send + 'static,
{
    let app_state = Arc::clone(state);
    tokio::task::spawn_blocking(move || work(&app_state))
        .await
        .map_err(|err| {
            AppError::internal(
                "后台任务意外中断。",
                "Background task was interrupted unexpectedly.",
                err.to_string(),
            )
        })?
}

#[tauri::command]
fn get_monitor_snapshot(state: State<'_, Arc<AppState>>) -> MonitorSnapshot {
    state.snapshot()
}

#[tauri::command]
async fn upsert_provider(
    state: State<'_, Arc<AppState>>,
    input: UpsertProviderInput,
) -> Result<MonitorSnapshot, AppError> {
    run_blocking(state.inner(), move |state| {
        state
            .providers
            .upsert(input)
            .map_err(|err| AppError::from_provider_error(&err))?;
        Ok(state.broadcast_now())
    })
    .await
}

#[tauri::command]
async fn delete_provider(
    state: State<'_, Arc<AppState>>,
    slug: String,
) -> Result<MonitorSnapshot, AppError> {
    run_blocking(state.inner(), move |state| {
        state.providers.delete(&slug);
        Ok(state.broadcast_now())
    })
    .await
}

#[tauri::command]
async fn set_default_provider(
    state: State<'_, Arc<AppState>>,
    slug: String,
) -> Result<MonitorSnapshot, AppError> {
    run_blocking(state.inner(), move |state| {
        state.providers.set_default(&slug);
        Ok(state.broadcast_now())
    })
    .await
}

#[tauri::command]
async fn set_process_stopped(
    state: State<'_, Arc<AppState>>,
    pid: u32,
    stopped: bool,
) -> Result<MonitorSnapshot, AppError> {
    run_blocking(state.inner(), move |state| {
        state.set_process_stopped_by_user(pid, stopped)?;
        Ok(state.broadcast_now())
    })
    .await
}

#[tauri::command]
fn clear_traffic_records(state: State<'_, Arc<AppState>>) -> MonitorSnapshot {
    state.traffic.clear();
    state.broadcast_now()
}

#[tauri::command]
async fn control_chain_hop(
    state: State<'_, Arc<AppState>>,
    action: ChainHopAction,
) -> Result<MonitorSnapshot, AppError> {
    run_blocking(state.inner(), move |state| state.control_chain_hop(action)).await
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

#[tauri::command]
async fn run_initial_audit(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    days: Option<u32>,
    workspace_paths: Option<Vec<String>>,
) -> Result<AuditReport, AppError> {
    let app_state = state.inner().clone();
    let report = tokio::task::spawn_blocking(move || app_state.audit.run_audit(days, workspace_paths))
        .await
        .map_err(|err| {
            AppError::internal(
                "执行本机安全审计任务意外中断。",
                "Local security audit task was interrupted unexpectedly.",
                err.to_string(),
            )
        })?;

    refresh_tray_health(&app, state.inner(), None);

    let high_findings: Vec<&AuditFinding> = report
        .findings
        .iter()
        .filter(|f| !f.dismissed && f.severity == AuditSeverity::High)
        .collect();
    if !high_findings.is_empty() {
        let should_notify = state
            .notification_limiter
            .lock()
            .map(|mut limiter| {
                let mut any_new = false;
                for finding in &high_findings {
                    let key = format!("audit:high:{}", finding.id);
                    if limiter.should_notify_now(&key) {
                        any_new = true;
                    }
                }
                any_new
            })
            .unwrap_or(false);
        if should_notify {
            let title = "Lucent Security Audit Alert";
            let body = format!(
                "Detected {} high-severity finding(s) in local AI sessions or MCP configs.",
                high_findings.len()
            );
            tray::send_desktop_notification(&app, title, &body);
        }
    }

    Ok(report)
}

#[tauri::command]
fn get_latest_audit_report(state: State<'_, Arc<AppState>>) -> Option<AuditReport> {
    state.audit.latest_report()
}

#[tauri::command]
async fn dismiss_audit_finding(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    finding_id: String,
) -> Result<Option<AuditReport>, AppError> {
    let updated = run_blocking(state.inner(), move |state| {
        Ok(state.audit.dismiss_finding(&finding_id))
    })
    .await?;
    refresh_tray_health(&app, state.inner(), None);
    Ok(updated)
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
            if let Some(state) = app.try_state::<Arc<AppState>>() {
                state.set_window_visible(true);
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

            // Initialize menu bar / system tray icon (non-fatal warning in headless/CI environments)
            if let Err(err) = tray::setup_tray(app.handle()) {
                tracing::warn!(
                    "System tray initialization failed (continuing without tray): {}",
                    err
                );
            } else {
                refresh_tray_health(app.handle(), &setup_state, None);
            }

            // Keep Lucent resident in the menu bar when the main window is closed, and track foreground/background state
            if let Some(main_win) = app.get_webview_window("main") {
                let win_handle = main_win.clone();
                let win_state = setup_state.clone();
                main_win.on_window_event(move |event| match event {
                    WindowEvent::CloseRequested { api, .. } if !win_state.is_shutting_down() => {
                        api.prevent_close();
                        let _ = win_handle.hide();
                        win_state.set_window_visible(false);
                    }
                    WindowEvent::Focused(true) => {
                        win_state.set_window_visible(true);
                    }
                    _ => {}
                });
            }

            let bg_state = setup_state.clone();
            let forwarder_state = setup_state.clone();
            let gateway_state = setup_state.clone();
            let signal_state = setup_state.clone();
            let emitter_handle = app.handle().clone();
            let mut rx = setup_state.subscribe_snapshots();

            // 1. Start persistent macOS nettop rate collector + adaptive non-blocking OS probe loop
            tauri::async_runtime::spawn(async move {
                bg_state.start_background_monitor();
            });

            // 2. Forward every live snapshot broadcast to Tauri frontend via `monitor://snapshot`,
            //    sync tray health indicator, and emit deduplicated desktop alerts on upload bursts
            tauri::async_runtime::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(snapshot) => {
                            let _ = emitter_handle.emit("monitor://snapshot", &snapshot);
                            refresh_tray_health(&emitter_handle, &forwarder_state, Some(&snapshot));

                            for group in &snapshot.app_groups {
                                if group.burst_alert {
                                    let key = format!("burst:{}", group.id);
                                    let should_notify = forwarder_state
                                        .notification_limiter
                                        .lock()
                                        .map(|mut limiter| limiter.should_notify_now(&key))
                                        .unwrap_or(false);
                                    if should_notify {
                                        let mb = (group.burst_tx_bytes_10s as f64)
                                            / (1024.0 * 1024.0);
                                        let title =
                                            format!("Lucent Burst Upload Alert: {}", group.name);
                                        let body = format!(
                                            "{} uploaded {:.1} MB in the last 10s (threshold: {} MB).",
                                            group.name, mb, snapshot.burst_threshold_mb
                                        );
                                        tray::send_desktop_notification(
                                            &emitter_handle,
                                            &title,
                                            &body,
                                        );
                                    }
                                }
                            }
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
            run_initial_audit,
            get_latest_audit_report,
            dismiss_audit_finding,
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

    app.run(move |app_handle, event| match event {
        RunEvent::ExitRequested { .. } | RunEvent::Exit => {
            exit_state.shutdown();
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows,
            ..
        } => {
            if !has_visible_windows {
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.unminimize();
                    let _ = win.show();
                    let _ = win.set_focus();
                }
                exit_state.set_window_visible(true);
            }
        }
        _ => {
            let _ = app_handle;
        }
    });
}
