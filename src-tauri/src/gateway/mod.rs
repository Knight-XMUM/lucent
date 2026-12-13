use crate::monitor::audit::{AuditManager, AuditReport};
use crate::monitor::controls::{
    ControlJournal, DisconnectedNetworkRecord, PausedContainerRecord,
};
use crate::monitor::docker_probe::DockerProbe;
use crate::monitor::errors::{AppError, ProcControlError};
use crate::monitor::net_rates::NetRateCollector;
use crate::monitor::os_probe::{extract_port_from_addr, OsProbe};
use crate::monitor::providers::{extract_host_from_url, is_self_loop_url, ProviderRegistry};
use crate::monitor::{
    has_secret_flag, inspect_payload_all, now_ms, ApiTrafficRecord, AppGroupNode,
    AutoFrozenTarget, BurstTracker, ChainHopAction, ChainHopActionKind, ConnectionEdge,
    EndpointNode, HopKind, MonitorSnapshot, NetworkInterfaceStat, PeerRouteInfo, PipelineBlock,
    PlatformCapabilities, ProcessNode, ProtocolKind, SelfMetrics, TrafficStore, TransportVia,
    UpsertProviderInput, DEFAULT_AUTO_RESUME_SECS, LISTEN_ADDR,
};
use crate::tray::NotificationLimiter;
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::StreamExt;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, Notify};
use tokio_stream::wrappers::ReceiverStream;
use tower_http::cors::{AllowOrigin, CorsLayer};

/// Strictly loopback-only bind host & port range (127.0.0.1:3425, fallback 3426..=3435 on AddrInUse).
pub const GATEWAY_LISTEN_HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub const GATEWAY_LISTEN_PORT: u16 = 3425;
pub const GATEWAY_FALLBACK_MAX_PORT: u16 = 3435;

pub const FOREGROUND_POLL_INTERVAL_MS: u64 = 1000;
pub const BACKGROUND_POLL_INTERVAL_MS: u64 = 5000;

pub const DEFAULT_MAX_PROXY_BODY_MB: usize = 64;
const MIN_MAX_PROXY_BODY_MB: usize = 1;
const MAX_MAX_PROXY_BODY_MB: usize = 256;
const ADMIN_MAX_BODY_BYTES: usize = 256 * 1024;

const STREAM_BROADCAST_THROTTLE: Duration = Duration::from_millis(150);
const PEER_ROUTE_TTL: Duration = Duration::from_secs(300);
const DOCKER_RECOVERY_BASE_BACKOFF: Duration = Duration::from_secs(10);
const DOCKER_RECOVERY_MAX_BACKOFF: Duration = Duration::from_secs(300);
const DOCKER_RECOVERY_MAX_ATTEMPTS: u32 = 5;
const SSE_EVENT_CHANNEL_CAPACITY: usize = 32;
const PROXY_STREAM_CHANNEL_CAPACITY: usize = 64;

#[derive(Debug, Default)]
struct PendingDockerRecovery {
    paused: Vec<PausedContainerRecord>,
    disconnected: Vec<DisconnectedNetworkRecord>,
    attempts: u32,
    next_retry_at: Option<Instant>,
    exhausted_logged: bool,
}

pub fn gateway_socket_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(GATEWAY_LISTEN_HOST), GATEWAY_LISTEN_PORT)
}

/// Read max proxy request body limit from `LUCENT_MAX_BODY_MB` clamped to `1..=256` MiB (default 64 MiB).
pub fn max_proxy_body_bytes() -> usize {
    let mb = std::env::var("LUCENT_MAX_BODY_MB")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(MIN_MAX_PROXY_BODY_MB, MAX_MAX_PROXY_BODY_MB))
        .unwrap_or(DEFAULT_MAX_PROXY_BODY_MB);
    mb * 1024 * 1024
}

/// Select the highest-TX non-stopped PID in `group_id` for burst auto-freeze.
/// Maximizes `(tx_bytes_per_sec, active_conn_count, total_tx_bytes)` and requires `tx_bytes_per_sec > 0`.
pub fn select_auto_freeze_pid(group_id: &str, processes: &[ProcessNode]) -> Option<u32> {
    processes
        .iter()
        .filter(|p| p.app_group_id == group_id && !p.stopped && p.tx_bytes_per_sec > 0)
        .max_by_key(|p| (p.tx_bytes_per_sec, p.active_conn_count, p.total_tx_bytes))
        .map(|p| p.pid)
}

fn generate_random_hex(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    getrandom::getrandom(&mut buf).expect("OS CSPRNG unavailable");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(byte_len * 2);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn resolve_monitor_token(http_admin_enabled: bool) -> String {
    if let Ok(raw) = std::env::var("LUCENT_ADMIN_TOKEN") {
        let trimmed = raw.trim();
        if trimmed.len() >= 32 {
            return trimmed.to_string();
        }
        tracing::warn!(
            "Ignoring LUCENT_ADMIN_TOKEN: must be at least 32 characters (got {}); generating a random 64-char session token instead",
            trimmed.len()
        );
        if http_admin_enabled {
            eprintln!(
                "[Lucent] WARNING: Ignoring LUCENT_ADMIN_TOKEN (must be >= 32 characters, got {}); using a generated per-session token instead.",
                trimmed.len()
            );
        }
    }
    generate_random_hex(32)
}

fn constant_time_token_eq(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() {
        let _ = b.ct_eq(b);
        return false;
    }
    bool::from(a.ct_eq(b))
}

fn is_local_target_url(raw_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Some(url::Host::Ipv6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback() || v4.is_unspecified())
                    .unwrap_or(false)
        }
        Some(url::Host::Domain(domain)) => {
            let d = domain.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost"
                || d.ends_with(".localhost")
                || d == "host.docker.internal"
                || d == "host.containers.internal"
        }
        None => false,
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StopProcessPayload {
    pub pid: u32,
    pub stopped: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BurstFuseConfigPayload {
    pub threshold_mb: u64,
    pub auto_freeze: bool,
    #[serde(default)]
    pub auto_resume_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerProbePayload {
    #[serde(default)]
    pub container_ids: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunAuditPayload {
    #[serde(default)]
    pub days: Option<u32>,
    #[serde(default)]
    pub workspace_paths: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DismissAuditPayload {
    pub finding_id: String,
}

#[derive(Debug, Clone, Default)]
struct CachedOsData {
    docker_available: bool,
    active_container_count: usize,
    socket_probe_backend: String,
    self_cpu_usage_pct: f32,
    self_memory_mb: f64,
    app_groups: Vec<AppGroupNode>,
    interface_stats: Vec<NetworkInterfaceStat>,
    processes: Vec<ProcessNode>,
    connections: Vec<ConnectionEdge>,
    endpoints: Vec<EndpointNode>,
    initialized: bool,
}

/// Optional peer socket address extractor: reads `ConnectInfo<SocketAddr>` from request extensions
/// when served over TCP, and yields `None` for in-process `oneshot` tests without `ConnectInfo`.
pub struct OptionalPeerAddr(pub Option<SocketAddr>);

#[axum::async_trait]
impl<S> FromRequestParts<S> for OptionalPeerAddr
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0);
        Ok(OptionalPeerAddr(addr))
    }
}

/// Shared application state for both Tauri commands and the loopback HTTP/SSE router.
pub struct AppState {
    pub providers: ProviderRegistry,
    pub os_probe: OsProbe,
    pub docker_probe: DockerProbe,
    pub net_rates: NetRateCollector,
    pub traffic: TrafficStore,
    pub audit: AuditManager,
    pub notification_limiter: Mutex<NotificationLimiter>,
    pub http_client: reqwest::Client,
    journal: Arc<ControlJournal>,
    http_admin_enabled: bool,
    monitor_token: String,
    instance_id: String,
    blocked_targets: RwLock<HashSet<String>>,
    burst_tracker: RwLock<BurstTracker>,
    peer_routes: RwLock<HashMap<String, (PeerRouteInfo, Instant)>>,
    pending_docker_recovery: RwLock<PendingDockerRecovery>,
    listen_addr: RwLock<String>,
    cached_os: RwLock<CachedOsData>,
    snapshot_tx: broadcast::Sender<MonitorSnapshot>,
    window_visible: AtomicBool,
    window_wake: Notify,
    monitor_shutdown: AtomicBool,
    shutdown_once: AtomicBool,
    /// Serializes state-changing control actions with each other and with `shutdown()`
    /// (see [`AppState::begin_control`]).
    control_lock: Mutex<()>,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    pub fn new() -> Self {
        let http_admin_enabled = std::env::var("LUCENT_ENABLE_HTTP_ADMIN")
            .ok()
            .as_deref()
            == Some("1");
        let journal = Arc::new(ControlJournal::default_disk());
        Self::with_config(
            ProviderRegistry::new(),
            journal,
            AuditManager::new(),
            http_admin_enabled,
        )
    }

    #[cfg(any(test, debug_assertions))]
    pub fn for_test() -> Self {
        let journal = Arc::new(ControlJournal::in_memory());
        Self::with_config(
            ProviderRegistry::in_memory(),
            journal,
            AuditManager::in_memory(),
            true,
        )
    }

    #[cfg(any(test, debug_assertions))]
    pub fn for_test_with_journal(journal: ControlJournal) -> Self {
        Self::with_config(
            ProviderRegistry::in_memory(),
            Arc::new(journal),
            AuditManager::in_memory(),
            true,
        )
    }

    #[cfg(any(test, debug_assertions))]
    pub fn for_test_with_http_admin(enable_http_admin: bool) -> Self {
        let journal = Arc::new(ControlJournal::in_memory());
        Self::with_config(
            ProviderRegistry::in_memory(),
            journal,
            AuditManager::in_memory(),
            enable_http_admin,
        )
    }

    #[cfg(any(test, debug_assertions))]
    pub fn for_test_with_audit(audit: AuditManager) -> Self {
        let journal = Arc::new(ControlJournal::in_memory());
        Self::with_config(ProviderRegistry::in_memory(), journal, audit, true)
    }

    fn with_config(
        providers: ProviderRegistry,
        journal: Arc<ControlJournal>,
        audit: AuditManager,
        http_admin_enabled: bool,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let (snapshot_tx, _) = broadcast::channel(64);
        let os_probe = OsProbe::with_journal(Some(journal.clone()));
        let docker_probe = DockerProbe::with_journal(Some(journal.clone()));
        Self {
            providers,
            os_probe,
            docker_probe,
            net_rates: NetRateCollector::new(),
            traffic: TrafficStore::new(),
            audit,
            notification_limiter: Mutex::new(NotificationLimiter::default()),
            http_client,
            journal,
            http_admin_enabled,
            monitor_token: resolve_monitor_token(http_admin_enabled),
            instance_id: generate_random_hex(16),
            blocked_targets: RwLock::new(HashSet::new()),
            burst_tracker: RwLock::new(BurstTracker::new()),
            peer_routes: RwLock::new(HashMap::new()),
            pending_docker_recovery: RwLock::new(PendingDockerRecovery::default()),
            listen_addr: RwLock::new(LISTEN_ADDR.to_string()),
            cached_os: RwLock::new(CachedOsData::default()),
            snapshot_tx,
            window_visible: AtomicBool::new(true),
            window_wake: Notify::new(),
            monitor_shutdown: AtomicBool::new(false),
            shutdown_once: AtomicBool::new(false),
            control_lock: Mutex::new(()),
        }
    }

    pub fn is_window_visible(&self) -> bool {
        self.window_visible.load(Ordering::Relaxed)
    }

    /// Update main window visibility state. Switching from hidden (`false`) to visible (`true`)
    /// immediately wakes the background monitor loop so foreground refresh happens without delay.
    pub fn set_window_visible(&self, visible: bool) {
        let prev = self.window_visible.swap(visible, Ordering::SeqCst);
        if visible && !prev {
            self.window_wake.notify_one();
        }
    }

    /// Adaptive background poll interval: 1000ms when main window is visible, 5000ms when hidden.
    pub fn current_poll_interval_ms(&self) -> u64 {
        if self.window_visible.load(Ordering::Relaxed) {
            FOREGROUND_POLL_INTERVAL_MS
        } else {
            BACKGROUND_POLL_INTERVAL_MS
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.monitor_shutdown.load(Ordering::Relaxed)
    }

    pub fn is_http_admin_enabled(&self) -> bool {
        self.http_admin_enabled
    }

    pub fn monitor_token(&self) -> &str {
        &self.monitor_token
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Inject synthetic `AppGroupNode`s and `ProcessNode`s into the cached OS snapshot
    /// for deterministic testing of `BlockWholePipeline` and burst-control paths without `lsof`.
    /// Excluded from release binaries.
    #[cfg(any(test, debug_assertions))]
    pub fn inject_cached_os_for_test(
        &self,
        app_groups: Vec<AppGroupNode>,
        processes: Vec<ProcessNode>,
    ) {
        if let Ok(mut guard) = self.cached_os.write() {
            guard.app_groups = app_groups;
            guard.processes = processes;
            guard.initialized = true;
        }
    }

    pub fn blocked_targets_list(&self) -> Vec<String> {
        let mut list: Vec<String> = self
            .blocked_targets
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        list.sort();
        list
    }

    pub fn set_target_blocked(&self, target: &str, block: bool) {
        let key = target.trim().to_lowercase();
        if key.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.blocked_targets.write() {
            if block {
                guard.insert(key);
            } else {
                guard.remove(&key);
            }
        }
    }

    pub fn is_target_blocked(&self, slug: &str, upstream_url: &str) -> bool {
        let host = extract_host_from_url(upstream_url).to_lowercase();
        let host_no_port = host.split(':').next().unwrap_or(&host);
        let slug_lower = slug.to_lowercase();
        self.blocked_targets
            .read()
            .map(|g| g.contains(&slug_lower) || g.contains(&host) || g.contains(host_no_port))
            .unwrap_or(false)
    }

    pub fn set_burst_fuse_config(
        &self,
        threshold_mb: u64,
        auto_freeze: bool,
        auto_resume_secs: Option<u64>,
    ) -> MonitorSnapshot {
        if let Ok(mut guard) = self.burst_tracker.write() {
            guard.set_config(threshold_mb, auto_freeze);
            if let Some(secs) = auto_resume_secs {
                guard.set_auto_resume_secs(secs);
            }
        }
        self.broadcast_now()
    }

    pub fn clear_auto_frozen_for_pid(&self, pid: u32) {
        let group_id = self.cached_os.read().ok().and_then(|g| {
            g.processes
                .iter()
                .find(|p| p.pid == pid)
                .map(|p| p.app_group_id.clone())
        });
        if let Some(gid) = group_id {
            if let Ok(mut b) = self.burst_tracker.write() {
                b.clear_auto_frozen(&gid);
            }
        }
    }

    fn record_peer_route(&self, peer_addr: SocketAddr, info: PeerRouteInfo) {
        let now = Instant::now();
        if let Ok(mut guard) = self.peer_routes.write() {
            if guard.len() > 256 {
                guard.retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= PEER_ROUTE_TTL);
            }
            guard.insert(peer_addr.to_string(), (info, now));
        }
    }

    fn snapshot_peer_routes(&self, now: Instant) -> HashMap<String, PeerRouteInfo> {
        if let Ok(mut guard) = self.peer_routes.write() {
            guard.retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= PEER_ROUTE_TTL);
            guard
                .iter()
                .map(|(k, (info, _))| (k.clone(), info.clone()))
                .collect()
        } else {
            HashMap::new()
        }
    }

    /// Serialize a state-changing control action (manual or burst auto-freeze) with every other
    /// one and with `shutdown()`. Sync Tauri commands used to run on the main thread, which
    /// serialized them implicitly; on the blocking pool a freeze still in flight when the user
    /// quits could otherwise land after the restore pass and outlive Lucent. Once shutdown has
    /// begun, new freeze/pause/block actions (`enable = true`) are refused; resumes still run.
    /// Hold the guard only around the OS/Docker work, never across `broadcast_now()`.
    fn begin_control(&self, enable: bool) -> Result<std::sync::MutexGuard<'_, ()>, AppError> {
        let guard = self.control_lock.lock().unwrap_or_else(|e| e.into_inner());
        if enable && self.is_shutting_down() {
            return Err(AppError::shutting_down());
        }
        Ok(guard)
    }

    /// Freeze or resume one process on behalf of the user (Tauri command and HTTP admin).
    pub fn set_process_stopped_by_user(&self, pid: u32, stopped: bool) -> Result<(), AppError> {
        let _control = self.begin_control(stopped)?;
        self.os_probe
            .set_process_stopped(pid, stopped)
            .map_err(|err| AppError::from_proc_error(stopped, &err))?;
        if !stopped {
            self.clear_auto_frozen_for_pid(pid);
        }
        Ok(())
    }

    /// Execute a single-hop or whole-pipeline control action (`processStop`, `dockerPause`, `dockerNetDisconnect`,
    /// `routerBlockTarget`, `blockWholePipeline`).
    pub fn control_chain_hop(&self, action: ChainHopAction) -> Result<MonitorSnapshot, AppError> {
        {
            let _control = self.begin_control(action.enable)?;
            self.apply_chain_hop_action(action)?;
        }
        Ok(self.broadcast_now())
    }

    fn apply_chain_hop_action(&self, action: ChainHopAction) -> Result<(), AppError> {
        match action.kind {
            ChainHopActionKind::ProcessStop => {
                let raw = action
                    .target_id
                    .strip_prefix("pid:")
                    .unwrap_or(&action.target_id);
                let pid: u32 = raw.parse().map_err(|_| {
                    AppError::from_proc_error(
                        action.enable,
                        &ProcControlError::InvalidPid {
                            detail: action.target_id.clone(),
                        },
                    )
                })?;
                self.os_probe
                    .set_process_stopped(pid, action.enable)
                    .map_err(|err| AppError::from_proc_error(action.enable, &err))?;
                if !action.enable {
                    if let Some(ref gid) = action.app_group_id {
                        if let Ok(mut b) = self.burst_tracker.write() {
                            b.clear_auto_frozen(gid);
                        }
                    } else {
                        self.clear_auto_frozen_for_pid(pid);
                    }
                }
            }
            ChainHopActionKind::DockerPause => {
                let (label_zh, label_en) = if action.enable {
                    ("暂停容器", "pause container")
                } else {
                    ("恢复容器", "unpause container")
                };
                self.docker_probe
                    .pause_container(&action.target_id, action.enable)
                    .map_err(|err| AppError::from_docker_error(label_zh, label_en, &err))?;
                if !action.enable {
                    if let Some(ref gid) = action.app_group_id {
                        if let Ok(mut b) = self.burst_tracker.write() {
                            b.clear_auto_frozen(gid);
                        }
                    }
                }
            }
            ChainHopActionKind::DockerNetDisconnect => {
                let (label_zh, label_en) = if action.enable {
                    ("断开容器网络", "disconnect container network")
                } else {
                    ("恢复容器网络", "reconnect container network")
                };
                self.docker_probe
                    .set_network_disconnected(&action.target_id, action.enable)
                    .map_err(|err| AppError::from_docker_error(label_zh, label_en, &err))?;
            }
            ChainHopActionKind::RouterBlockTarget => {
                self.set_target_blocked(&action.target_id, action.enable);
            }
            ChainHopActionKind::ResumeAutoFrozen => {
                // "Resume Now" for an app without a pipeline (or whose frozen PID is missing
                // from the snapshot the UI acted on).
                let group_id = action
                    .app_group_id
                    .clone()
                    .unwrap_or_else(|| action.target_id.clone());
                self.resume_auto_frozen_target(&group_id)?;
                if let Ok(mut b) = self.burst_tracker.write() {
                    b.clear_auto_frozen(&group_id);
                }
            }
            ChainHopActionKind::BlockWholePipeline => {
                let target_id_trimmed = action.target_id.trim();
                let target_block = self.cached_os.read().ok().and_then(|g| {
                    if !target_id_trimmed.is_empty() {
                        g.app_groups
                            .iter()
                            .flat_map(|ag| ag.pipeline_blocks.iter())
                            .find(|b| b.id == target_id_trimmed)
                            .cloned()
                    } else {
                        action.app_group_id.as_deref().and_then(|gid| {
                            g.app_groups
                                .iter()
                                .flat_map(|ag| ag.pipeline_blocks.iter())
                                .find(|b| b.app_group_id == gid)
                                .cloned()
                        })
                    }
                });

                let Some(block) = target_block else {
                    return Err(AppError::pipeline_not_found(&action.target_id));
                };

                // Blocking picks ONE control hop, in priority order:
                // 1. DockerContainer (container_id.is_some())
                // 2. LocalRouter / RemoteEndpoint with explicit actual router_target (NEVER guess default_provider)
                // 3. LocalRelay (pid.is_some())
                // 4. HostProcess (pid.is_some())
                // Restoring undoes every control that is actually active on the block instead.
                if !action.enable {
                    let group_id = action
                        .app_group_id
                        .clone()
                        .unwrap_or_else(|| block.app_group_id.clone());
                    let block_res = self.restore_pipeline_block(&block);
                    // Also undo the group's burst auto-freeze itself (its PID need not be a hop
                    // of this block, and the UI may have acted on a snapshot taken just before
                    // the freeze), and clear the countdown exactly when that target is no
                    // longer frozen — even if another control on the block failed.
                    let auto_res = self.resume_auto_frozen_target(&group_id);
                    if auto_res.is_ok() {
                        if let Ok(mut b) = self.burst_tracker.write() {
                            b.clear_auto_frozen(&group_id);
                        }
                    }
                    block_res.and(auto_res)?;
                } else if let Some(cid) = block.hops.iter().find_map(|h| {
                    if h.kind == HopKind::DockerContainer {
                        h.container_id.as_deref()
                    } else {
                        None
                    }
                }) {
                    let (label_zh, label_en) = if action.enable {
                        ("暂停容器", "pause container")
                    } else {
                        ("恢复容器", "unpause container")
                    };
                    self.docker_probe
                        .pause_container(cid, action.enable)
                        .map_err(|err| AppError::from_docker_error(label_zh, label_en, &err))?;
                } else if let Some(target) = block
                    .hops
                    .iter()
                    .find_map(|h| {
                        if h.kind == HopKind::LocalRouter {
                            h.router_target.as_deref().filter(|s| !s.trim().is_empty())
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        block.hops.iter().find_map(|h| {
                            if h.kind == HopKind::RemoteEndpoint {
                                h.router_target.as_deref().filter(|s| !s.trim().is_empty())
                            } else {
                                None
                            }
                        })
                    })
                {
                    self.set_target_blocked(target, action.enable);
                } else if let Some(pid) = block.hops.iter().find_map(|h| {
                    if h.kind == HopKind::LocalRelay {
                        h.pid
                    } else {
                        None
                    }
                }) {
                    self.os_probe
                        .set_process_stopped(pid, action.enable)
                        .map_err(|err| AppError::from_proc_error(action.enable, &err))?;
                } else if let Some(pid) = block.hops.iter().find_map(|h| {
                    if h.kind == HopKind::HostProcess {
                        h.pid
                    } else {
                        None
                    }
                }) {
                    self.os_probe
                        .set_process_stopped(pid, action.enable)
                        .map_err(|err| AppError::from_proc_error(action.enable, &err))?;
                } else {
                    return Err(AppError::pipeline_no_controllable_hop(&block.id));
                }
            }
        }

        Ok(())
    }

    /// SIGCONT a PID that Lucent froze ("already running" counts as success) and clear the
    /// auto-resume countdown of the PID's own group, which can differ from the app being
    /// restored (e.g. a shared relay process).
    fn resume_lucent_frozen_pid(&self, pid: u32) -> Result<(), AppError> {
        match self.os_probe.set_process_stopped(pid, false) {
            Ok(()) | Err(ProcControlError::NotStopped { .. }) => {
                self.clear_auto_frozen_for_pid(pid);
                Ok(())
            }
            Err(err) => Err(AppError::from_proc_error(false, &err)),
        }
    }

    /// Undo the burst auto-freeze registered for `group_id` while it is still in effect.
    fn resume_auto_frozen_target(&self, group_id: &str) -> Result<(), AppError> {
        let target = self
            .burst_tracker
            .read()
            .ok()
            .and_then(|b| b.auto_frozen_target(group_id));
        match target {
            Some(AutoFrozenTarget::Process(pid)) if self.os_probe.is_stopped_by_lucent(pid) => {
                self.resume_lucent_frozen_pid(pid)
            }
            Some(AutoFrozenTarget::Container(cid)) if !cid.is_empty() => {
                let still_paused = self
                    .docker_probe
                    .paused_set()
                    .iter()
                    .any(|p| {
                        !p.is_empty() && (p.starts_with(cid.as_str()) || cid.starts_with(p.as_str()))
                    });
                if still_paused {
                    self.docker_probe.pause_container(&cid, false).map_err(|err| {
                        AppError::from_docker_error("恢复容器", "unpause container", &err)
                    })
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }

    /// Undo every control currently active on `block`. A pipeline reads as blocked when ANY hop
    /// is paused — including a SIGSTOPped host process from a manual pause or a burst
    /// auto-freeze — so undoing only the hop the blocking path would pick (e.g. a router target
    /// that was never blocked) used to leave the process frozen while still reporting success.
    /// Every control is attempted; the first failure is returned after the others ran.
    fn restore_pipeline_block(&self, block: &PipelineBlock) -> Result<(), AppError> {
        fn keep_first(slot: &mut Option<AppError>, res: Result<(), AppError>) {
            if let Err(err) = res {
                slot.get_or_insert(err);
            }
        }

        let mut first_err: Option<AppError> = None;
        let mut seen_containers: HashSet<&str> = HashSet::new();
        let mut seen_targets: HashSet<String> = HashSet::new();
        let mut seen_pids: HashSet<u32> = HashSet::new();

        for hop in &block.hops {
            match hop.kind {
                HopKind::DockerContainer => {
                    let Some(cid) = hop.container_id.as_deref() else {
                        continue;
                    };
                    if !seen_containers.insert(cid) {
                        continue;
                    }
                    if hop.blocked_or_paused {
                        keep_first(
                            &mut first_err,
                            self.docker_probe.pause_container(cid, false).map_err(|err| {
                                AppError::from_docker_error("恢复容器", "unpause container", &err)
                            }),
                        );
                    }
                    if hop.network_disconnected {
                        keep_first(
                            &mut first_err,
                            self.docker_probe
                                .set_network_disconnected(cid, false)
                                .map_err(|err| {
                                    AppError::from_docker_error(
                                        "恢复容器网络",
                                        "reconnect container network",
                                        &err,
                                    )
                                }),
                        );
                    }
                }
                HopKind::LocalRouter | HopKind::RemoteEndpoint => {
                    let Some(target) = hop
                        .router_target
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let key = target.to_lowercase();
                    let is_blocked = self
                        .blocked_targets
                        .read()
                        .map(|g| g.contains(&key))
                        .unwrap_or(false);
                    if seen_targets.insert(key) && is_blocked {
                        self.set_target_blocked(target, false);
                    }
                }
                HopKind::LocalRelay | HopKind::HostProcess => {
                    let Some(pid) = hop.pid else {
                        continue;
                    };
                    if !seen_pids.insert(pid) {
                        continue;
                    }
                    // Only undo Lucent's own freezes: `blocked_or_paused` is also true for a
                    // process stopped outside Lucent (Ctrl+Z, a debugger), which must stay
                    // stopped. (Relay hops never report `blocked_or_paused` at all.)
                    if self.os_probe.is_stopped_by_lucent(pid) {
                        keep_first(&mut first_err, self.resume_lucent_frozen_pid(pid));
                    }
                }
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn actual_listen_addr(&self) -> String {
        self.listen_addr
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| LISTEN_ADDR.to_string())
    }

    pub fn set_listen_addr(&self, addr: String) {
        if let Ok(mut guard) = self.listen_addr.write() {
            *guard = addr.clone();
        }
        self.providers.reconcile_for_listen_addr(&addr);
    }

    pub fn on_listen_addr_bound(&self, bound_addr: SocketAddr) {
        self.set_listen_addr(bound_addr.to_string());
    }

    pub fn subscribe_snapshots(&self) -> broadcast::Receiver<MonitorSnapshot> {
        self.snapshot_tx.subscribe()
    }

    /// Startup crash recovery: restore any stale frozen processes or paused/disconnected containers
    /// recorded in a dead previous Lucent instance's WAL journal.
    /// ONLY confirmed-resolved records are removed; failed/unavailable Docker records remain persisted
    /// in the WAL and are queued for automatic retry once Docker becomes available.
    pub fn recover_stale_controls(&self) {
        if let Some(stale) = self.journal.load_stale_for_recovery() {
            tracing::warn!(
                "Recovering stale controls from previous Lucent PID {} ({} processes, {} paused containers, {} disconnected networks)",
                stale.owner_pid,
                stale.stopped_processes.len(),
                stale.paused_containers.len(),
                stale.disconnected_networks.len()
            );
            let rem_procs = self.os_probe.recover_from_records(&stale.stopped_processes);
            let (rem_paused, rem_disconn) = self.docker_probe.recover_from_records(
                &stale.paused_containers,
                &stale.disconnected_networks,
            );
            self.journal
                .replace_all(rem_procs, rem_paused.clone(), rem_disconn.clone());

            if !rem_paused.is_empty() || !rem_disconn.is_empty() {
                tracing::warn!(
                    "Retaining unresolved Docker WAL records for deferred retry ({} paused, {} disconnected)",
                    rem_paused.len(),
                    rem_disconn.len()
                );
                if let Ok(mut pending) = self.pending_docker_recovery.write() {
                    pending.paused = rem_paused;
                    pending.disconnected = rem_disconn;
                    pending.attempts = 1;
                    pending.next_retry_at = Some(Instant::now() + DOCKER_RECOVERY_BASE_BACKOFF);
                    pending.exhausted_logged = false;
                }
            }
        }
    }

    /// Retry any deferred Docker WAL recovery items with exponential backoff and a max attempt cap.
    pub fn retry_pending_docker_recovery(&self, force: bool) {
        let (paused, disconnected) = {
            let Ok(mut pending) = self.pending_docker_recovery.write() else {
                return;
            };
            if pending.paused.is_empty() && pending.disconnected.is_empty() {
                return;
            }
            if !force {
                if pending.attempts >= DOCKER_RECOVERY_MAX_ATTEMPTS {
                    if !pending.exhausted_logged {
                        tracing::warn!(
                            "Stopping automatic Docker WAL recovery after {} failed attempts ({} paused, {} disconnected); records remain preserved in WAL for next restart",
                            pending.attempts,
                            pending.paused.len(),
                            pending.disconnected.len()
                        );
                        pending.exhausted_logged = true;
                    }
                    return;
                }
                if let Some(next_at) = pending.next_retry_at {
                    if Instant::now() < next_at {
                        return;
                    }
                }
            }
            (pending.paused.clone(), pending.disconnected.clone())
        };

        let (rem_paused, rem_disconn) = self
            .docker_probe
            .recover_from_records(&paused, &disconnected);

        let rem_paused_ids: HashSet<&str> = rem_paused
            .iter()
            .map(|r| r.container_id.as_str())
            .collect();
        let rem_disconn_ids: HashSet<&str> = rem_disconn
            .iter()
            .map(|r| r.container_id.as_str())
            .collect();

        for rec in &paused {
            if !rem_paused_ids.contains(rec.container_id.as_str()) {
                self.journal.remove_paused_container(&rec.container_id);
            }
        }
        for rec in &disconnected {
            if !rem_disconn_ids.contains(rec.container_id.as_str()) {
                self.journal.remove_disconnected_network(&rec.container_id);
            }
        }

        if let Ok(mut pending) = self.pending_docker_recovery.write() {
            pending.paused = rem_paused;
            pending.disconnected = rem_disconn;
            if pending.paused.is_empty() && pending.disconnected.is_empty() {
                pending.attempts = 0;
                pending.next_retry_at = None;
                pending.exhausted_logged = false;
            } else {
                pending.attempts = pending.attempts.saturating_add(1);
                let shift = pending.attempts.saturating_sub(1).min(5);
                let delay = DOCKER_RECOVERY_BASE_BACKOFF
                    .saturating_mul(1u32 << shift)
                    .min(DOCKER_RECOVERY_MAX_BACKOFF);
                pending.next_retry_at = Some(Instant::now() + delay);
            }
        }
    }

    /// Restore all host processes and Docker containers controlled by this Lucent instance.
    /// Only entries confirmed restored (or already exited/resolved) are removed from the WAL;
    /// any failed/timed-out entries remain persisted on disk for next-startup recovery.
    pub fn restore_all_controls(&self) {
        self.os_probe.restore_all_stopped_processes();
        self.docker_probe.restore_all_controls();
        self.retry_pending_docker_recovery(true);
    }

    /// Deadlock-free emergency restore for fatal panic hooks (uses `try_lock` + disk WAL fallback only).
    /// Intentionally does NOT delete the WAL file on disk so next startup always verifies and finishes recovery.
    pub fn try_restore_all_controls_nonblocking(&self) {
        self.os_probe.try_restore_stopped_processes_nonblocking();
        self.docker_probe.try_restore_controls_nonblocking();
    }

    /// Trigger on-demand Docker `/proc/net/tcp` probing for selected (or all AI-related) containers
    /// and immediately refresh & broadcast the updated `MonitorSnapshot`.
    pub fn probe_docker_connections(
        &self,
        container_ids: Option<Vec<String>>,
    ) -> Result<MonitorSnapshot, AppError> {
        self.docker_probe
            .probe_container_tcp_on_demand(container_ids.as_deref())
            .map_err(|err| AppError::from_docker_error("探测容器连接", "probe container connections", &err))?;
        Ok(self.refresh_os_sync())
    }

    /// Instant non-blocking snapshot combining the latest 1s OS probe cache with live traffic & providers.
    pub fn snapshot(&self) -> MonitorSnapshot {
        let listen_addr = self.actual_listen_addr();
        let mut providers = self.providers.list();
        for p in &mut providers {
            p.local_base_url = format!("http://{}/p/{}", listen_addr, p.slug);
        }

        let (recent_traffic, traffic_stats) = self.traffic.snapshot();
        let in_flight_count = recent_traffic.iter().filter(|r| r.in_flight).count();

        let (
            docker_available,
            active_container_count,
            socket_probe_backend,
            self_cpu_usage_pct,
            self_memory_mb,
            mut app_groups,
            interface_stats,
            processes,
            connections,
            cached_endpoints,
        ) = self
            .cached_os
            .read()
            .map(|g| {
                (
                    g.docker_available,
                    g.active_container_count,
                    g.socket_probe_backend.clone(),
                    g.self_cpu_usage_pct,
                    g.self_memory_mb,
                    g.app_groups.clone(),
                    g.interface_stats.clone(),
                    g.processes.clone(),
                    g.connections.clone(),
                    g.endpoints.clone(),
                )
            })
            .unwrap_or_default();

        let now = Instant::now();
        let (burst_threshold_mb, auto_freeze_on_burst, auto_resume_secs) = self
            .burst_tracker
            .read()
            .map(|b| {
                for g in &mut app_groups {
                    g.auto_resume_remaining_secs = b.remaining_auto_resume_secs(&g.id, now);
                }
                (b.threshold_mb, b.auto_freeze, b.auto_resume_secs)
            })
            .unwrap_or((10, false, DEFAULT_AUTO_RESUME_SECS));
        let blocked_targets = self.blocked_targets_list();

        let total_tx_bytes_per_sec = processes
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.tx_bytes_per_sec));
        let total_rx_bytes_per_sec = processes
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.rx_bytes_per_sec));

        // Merge live traffic stats onto active endpoints only (zero unused 0-conn/0-req presets)
        let mut endpoint_map: HashMap<String, EndpointNode> = HashMap::new();
        for ep in cached_endpoints {
            if ep.active_conn_count > 0 || ep.routed_req_count > 0 {
                endpoint_map.insert(ep.id.clone(), ep);
            }
        }
        for prov in providers.iter().filter(|p| p.enabled) {
            let stats = traffic_stats.get(&prov.slug).cloned().unwrap_or_default();
            let host = extract_host_from_url(&prov.upstream_url);
            if let Some(entry) = endpoint_map.get_mut(&prov.id) {
                entry.label = prov.name.clone();
                entry.subtitle = format!("{} · /p/{}", host, prov.slug);
                entry.routed_req_count = stats.routed_req_count;
                entry.total_tx_bytes = stats.total_tx_bytes;
                entry.total_rx_bytes = stats.total_rx_bytes;
            } else if stats.routed_req_count > 0 {
                endpoint_map.insert(
                    prov.id.clone(),
                    EndpointNode {
                        id: prov.id.clone(),
                        label: prov.name.clone(),
                        subtitle: format!("{} · /p/{}", host, prov.slug),
                        via: TransportVia::Router,
                        is_configured_provider: true,
                        provider_slug: Some(prov.slug.clone()),
                        resolved_host: None,
                        is_tun_fake_ip: false,
                        active_conn_count: 0,
                        routed_req_count: stats.routed_req_count,
                        total_tx_bytes: stats.total_tx_bytes,
                        total_rx_bytes: stats.total_rx_bytes,
                    },
                );
            }
        }

        let mut endpoints: Vec<EndpointNode> = endpoint_map
            .into_values()
            .filter(|ep| ep.active_conn_count > 0 || ep.routed_req_count > 0)
            .collect();
        endpoints.sort_by(|a, b| {
            b.active_conn_count
                .cmp(&a.active_conn_count)
                .then_with(|| b.routed_req_count.cmp(&a.routed_req_count))
                .then_with(|| b.is_configured_provider.cmp(&a.is_configured_provider))
                .then_with(|| a.label.cmp(&b.label))
        });

        let window_visible = self.is_window_visible();
        let poll_interval_ms = self.current_poll_interval_ms();
        let self_metrics = SelfMetrics {
            cpu_usage_pct: self_cpu_usage_pct,
            memory_mb: self_memory_mb,
            poll_interval_ms,
            socket_probe_backend: if socket_probe_backend.is_empty() {
                SelfMetrics::default().socket_probe_backend
            } else {
                socket_probe_backend
            },
            window_visible,
        };

        MonitorSnapshot {
            listen_addr,
            updated_at_ms: now_ms(),
            total_tx_bytes_per_sec,
            total_rx_bytes_per_sec,
            in_flight_count,
            docker_available,
            active_container_count,
            blocked_targets,
            burst_threshold_mb,
            auto_freeze_on_burst,
            auto_resume_secs,
            capabilities: PlatformCapabilities::current(),
            self_metrics,
            app_groups,
            interface_stats,
            processes,
            endpoints,
            connections,
            recent_traffic,
            providers,
        }
    }

    /// Build an immediate snapshot and broadcast it to all SSE & Tauri subscribers (0ms).
    pub fn broadcast_now(&self) -> MonitorSnapshot {
        let snap = self.snapshot();
        let _ = self.snapshot_tx.send(snap.clone());
        snap
    }

    /// Run `OsProbe::collect_with_context` synchronously, process due auto-resumes,
    /// evaluate 10s rolling burst alerts (+ optional top-TX auto-freeze), and update cache.
    pub fn refresh_os_sync(&self) -> MonitorSnapshot {
        // 1. Process any due auto-resumes before collecting so resumed targets reflect immediately
        let tick_start = Instant::now();
        let due_resumes = self
            .burst_tracker
            .write()
            .map(|mut tracker| tracker.take_due_auto_resumes(tick_start))
            .unwrap_or_default();

        for (gid, target) in due_resumes {
            let _control = self.begin_control(false).ok();
            match target {
                AutoFrozenTarget::Process(pid) => {
                    if let Err(err) = self.os_probe.set_process_stopped(pid, false) {
                        tracing::warn!(
                            "Auto-resume SIGCONT failed for PID {} ({}): {}",
                            pid,
                            gid,
                            err
                        );
                    } else {
                        tracing::info!("Auto-resumed PID {} ({}) after burst-fuse TTL", pid, gid);
                    }
                }
                AutoFrozenTarget::Container(cid) => {
                    if let Err(err) = self.docker_probe.pause_container(&cid, false) {
                        tracing::warn!(
                            "Auto-resume docker unpause failed for {} ({}): {}",
                            cid,
                            gid,
                            err
                        );
                    } else {
                        tracing::info!(
                            "Auto-resumed Docker container {} ({}) after burst-fuse TTL",
                            cid,
                            gid
                        );
                    }
                }
            }
        }

        // 2. Collect OS / Docker topology using live peer_routes and self child PID exclusion
        let listen_addr = self.actual_listen_addr();
        let mut providers = self.providers.list();
        for p in &mut providers {
            p.local_base_url = format!("http://{}/p/{}", listen_addr, p.slug);
        }
        let (_, traffic_stats) = self.traffic.snapshot();
        let net_rates = self.net_rates.snapshot();
        let blocked_set = self
            .blocked_targets
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let peer_routes = self.snapshot_peer_routes(tick_start);
        let extra_self_pids: Vec<u32> = self.net_rates.child_pid().into_iter().collect();

        let mut collected = self.os_probe.collect_with_context(
            &providers,
            &traffic_stats,
            &net_rates,
            &self.docker_probe,
            &blocked_set,
            &listen_addr,
            &peer_routes,
            &extra_self_pids,
        );

        // Retry any deferred Docker WAL recovery items once Docker daemon becomes reachable
        if collected.docker_available {
            self.retry_pending_docker_recovery(false);
        }

        // 3. Update 10s rolling TX burst window per AppGroupNode and pick top-TX target on auto-freeze
        let now = Instant::now();
        let mut freeze_candidates: Vec<(String, AutoFrozenTarget)> = Vec::new();
        let mut unfreezable_groups: Vec<String> = Vec::new();

        if let Ok(mut tracker) = self.burst_tracker.write() {
            for group in &mut collected.app_groups {
                let (rolling_10s, alert, should_freeze) =
                    tracker.record_tx_delta(&group.id, group.tx_bytes_per_sec, now);
                group.burst_tx_bytes_10s = rolling_10s;
                group.burst_alert = alert;
                if should_freeze {
                    if group.is_docker_stack {
                        let cid_opt = group
                            .pipeline_blocks
                            .iter()
                            .flat_map(|b| b.hops.iter())
                            .find_map(|h| {
                                if h.kind == HopKind::DockerContainer && !h.blocked_or_paused {
                                    h.container_id.clone()
                                } else {
                                    None
                                }
                            });
                        if let Some(cid) = cid_opt {
                            freeze_candidates
                                .push((group.id.clone(), AutoFrozenTarget::Container(cid)));
                        } else {
                            unfreezable_groups.push(group.id.clone());
                        }
                    } else if let Some(pid) =
                        select_auto_freeze_pid(&group.id, &collected.processes)
                    {
                        freeze_candidates.push((group.id.clone(), AutoFrozenTarget::Process(pid)));
                    } else {
                        unfreezable_groups.push(group.id.clone());
                    }
                }
            }
        }

        // Execute freeze syscalls outside the burst_tracker lock
        let mut frozen_ok: Vec<(String, AutoFrozenTarget)> = Vec::new();
        let mut frozen_failed: Vec<String> = unfreezable_groups;

        for (gid, target) in freeze_candidates {
            // Serialized like user actions, so an auto-freeze can never land after shutdown's
            // restore pass (it is refused once shutdown has begun).
            let _control = match self.begin_control(true) {
                Ok(guard) => guard,
                Err(_) => {
                    frozen_failed.push(gid);
                    continue;
                }
            };
            let res: Result<(), String> = match &target {
                AutoFrozenTarget::Process(pid) => self
                    .os_probe
                    .set_process_stopped_auto(*pid)
                    .map_err(|e| e.to_string()),
                AutoFrozenTarget::Container(cid) => self
                    .docker_probe
                    .pause_container_auto(cid)
                    .map_err(|e| e.to_string()),
            };
            match res {
                Ok(()) => frozen_ok.push((gid, target)),
                Err(err) => {
                    tracing::warn!(
                        "Burst auto-freeze failed for {} ({:?}): {}",
                        gid,
                        target,
                        err
                    );
                    frozen_failed.push(gid);
                }
            }
        }

        // Register successful auto-frozen targets for TTL countdown & auto-resume
        let post_freeze_now = Instant::now();
        if let Ok(mut tracker) = self.burst_tracker.write() {
            for gid in frozen_failed {
                tracker.clear_auto_frozen(&gid);
            }
            for (gid, target) in frozen_ok {
                tracker.register_auto_frozen_target(&gid, target, post_freeze_now);
            }
            for group in &mut collected.app_groups {
                group.auto_resume_remaining_secs =
                    tracker.remaining_auto_resume_secs(&group.id, post_freeze_now);
            }
        }

        if let Ok(mut guard) = self.cached_os.write() {
            guard.docker_available = collected.docker_available;
            guard.active_container_count = collected.active_container_count;
            guard.socket_probe_backend = collected.socket_probe_backend;
            guard.self_cpu_usage_pct = collected.self_cpu_usage_pct;
            guard.self_memory_mb = collected.self_memory_mb;
            guard.app_groups = collected.app_groups;
            guard.interface_stats = collected.interface_stats;
            guard.processes = collected.processes;
            guard.connections = collected.connections;
            guard.endpoints = collected.endpoints;
            guard.initialized = true;
        }
        self.broadcast_now()
    }

    /// Start the persistent macOS `nettop` rate collector + adaptive non-blocking OS probe loop
    /// (1000ms foreground / 5000ms background, waking immediately when the main window returns to foreground).
    pub fn start_background_monitor(self: Arc<Self>) {
        self.net_rates.start();
        let state = self.clone();
        tokio::spawn(async move {
            loop {
                if state.monitor_shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let s = state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    s.refresh_os_sync();
                })
                .await;

                if state.monitor_shutdown.load(Ordering::Relaxed) {
                    break;
                }

                let sleep_ms = state.current_poll_interval_ms();
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(sleep_ms)) => {}
                    _ = state.window_wake.notified() => {}
                }
            }
        });
    }

    /// Idempotent graceful shutdown: stops monitor loop, restores all frozen processes & Docker controls,
    /// clears WAL, and stops `nettop`.
    pub fn shutdown(&self) {
        if self.shutdown_once.swap(true, Ordering::SeqCst) {
            return;
        }
        self.monitor_shutdown.store(true, Ordering::Relaxed);
        self.window_wake.notify_one();
        {
            // Wait for a control action that is still in flight (e.g. a slow `docker pause`) so
            // its effect is recorded before the restore pass; actions that start later see the
            // flag above and refuse to freeze anything.
            let _controls = self.control_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.restore_all_controls();
        }
        self.net_rates.stop();
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn admin_error_response(status: StatusCode, err: AppError) -> Response {
    let mut resp = (status, Json(&err)).into_response();
    if let Ok(val) = HeaderValue::from_str(&err.code) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-lucent-error-code"), val);
    }
    resp
}

/// Format a Lucent-generated proxy error according to the provider's wire protocol
/// (OpenAI / Anthropic / Ollama / Custom) and attach `x-lucent-error-code`.
/// Upstream 4xx/5xx responses are never passed through this function and remain verbatim.
pub fn protocol_error_response(
    protocol: ProtocolKind,
    status: StatusCode,
    err: &AppError,
) -> Response {
    let client_msg = err.client_summary();
    let payload = match protocol {
        ProtocolKind::Anthropic => serde_json::json!({
            "type": "error",
            "error": {
                "type": "lucent_error",
                "message": client_msg,
            }
        }),
        ProtocolKind::Ollama => serde_json::json!({
            "error": client_msg,
        }),
        ProtocolKind::Openai | ProtocolKind::Custom => serde_json::json!({
            "error": {
                "message": client_msg,
                "type": "lucent_error",
                "code": err.code,
            }
        }),
    };
    let mut resp = (status, Json(payload)).into_response();
    if let Ok(val) = HeaderValue::from_str(&err.code) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-lucent-error-code"), val);
    }
    resp
}

fn infer_protocol_from_request(uri: &Uri, headers: &HeaderMap) -> ProtocolKind {
    let path = uri.path();
    if headers.contains_key("anthropic-version")
        || headers.contains_key("x-api-key")
        || path.contains("/messages")
    {
        ProtocolKind::Anthropic
    } else if path.starts_with("/api/") {
        ProtocolKind::Ollama
    } else {
        ProtocolKind::Openai
    }
}

/// Strict authentication, Host, and Origin guard for `/_monitor/*` HTTP admin endpoints.
async fn monitor_admin_guard(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let listen_addr = state.actual_listen_addr();
    let Some(port) = extract_port_from_addr(&listen_addr) else {
        return admin_error_response(StatusCode::FORBIDDEN, AppError::admin_host_forbidden());
    };

    // 1. Strict Host header check (DNS-rebinding defense)
    let allowed_hosts = [
        format!("127.0.0.1:{}", port),
        format!("localhost:{}", port),
        format!("[::1]:{}", port),
    ];
    let host_ok = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            let lower = s.trim().to_ascii_lowercase();
            allowed_hosts.contains(&lower)
        })
        .unwrap_or(false);

    if !host_ok {
        return admin_error_response(StatusCode::FORBIDDEN, AppError::admin_host_forbidden());
    }

    // 2. Strict Origin check when Origin header is present (CSRF defense)
    if let Some(origin_hdr) = req.headers().get(axum::http::header::ORIGIN) {
        let allowed_origins = [
            "http://localhost:1420".to_string(),
            "http://127.0.0.1:1420".to_string(),
            "tauri://localhost".to_string(),
            "http://tauri.localhost".to_string(),
            format!("http://127.0.0.1:{}", port),
            format!("http://localhost:{}", port),
        ];
        let origin_ok = origin_hdr
            .to_str()
            .ok()
            .map(|s| {
                let lower = s.trim().to_ascii_lowercase();
                allowed_origins.contains(&lower)
            })
            .unwrap_or(false);
        if !origin_ok {
            return admin_error_response(StatusCode::FORBIDDEN, AppError::admin_origin_forbidden());
        }
    }

    // 3. Constant-time Bearer or X-Lucent-Token check (NEVER query params)
    let provided_token = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            let trimmed = raw.trim();
            let (scheme, rest) = trimmed.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(rest.trim())
            } else {
                None
            }
        })
        .or_else(|| {
            req.headers()
                .get("x-lucent-token")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim())
        });

    let authorized = provided_token
        .map(|tok| constant_time_token_eq(tok, state.monitor_token()))
        .unwrap_or(false);

    if !authorized {
        let mut resp = admin_error_response(StatusCode::UNAUTHORIZED, AppError::admin_unauthorized());
        resp.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"lucent-monitor\""),
        );
        return resp;
    }

    next.run(req).await
}

/// Defense-in-depth Host validation for proxy routes (`/p/*`, `/v1/*`, `/api/*`):
/// rejects external/DNS-rebinding `Host` headers while permitting loopback and Docker host-gateway aliases.
async fn proxy_host_guard(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let protocol = infer_protocol_from_request(req.uri(), req.headers());
    let listen_addr = state.actual_listen_addr();
    let Some(port) = extract_port_from_addr(&listen_addr) else {
        return protocol_error_response(
            protocol,
            StatusCode::FORBIDDEN,
            &AppError::proxy_host_forbidden(),
        );
    };

    let has_connect_info = req.extensions().get::<ConnectInfo<SocketAddr>>().is_some();
    match req.headers().get(axum::http::header::HOST) {
        Some(host_val) => {
            let allowed_hosts = [
                format!("127.0.0.1:{}", port),
                format!("localhost:{}", port),
                format!("[::1]:{}", port),
                format!("host.docker.internal:{}", port),
                format!("host.containers.internal:{}", port),
                "127.0.0.1".to_string(),
                "localhost".to_string(),
                "[::1]".to_string(),
                "host.docker.internal".to_string(),
                "host.containers.internal".to_string(),
            ];
            let host_ok = host_val
                .to_str()
                .ok()
                .map(|s| allowed_hosts.contains(&s.trim().to_ascii_lowercase()))
                .unwrap_or(false);
            if !host_ok {
                return protocol_error_response(
                    protocol,
                    StatusCode::FORBIDDEN,
                    &AppError::proxy_host_forbidden(),
                );
            }
        }
        None if has_connect_info => {
            return protocol_error_response(
                protocol,
                StatusCode::FORBIDDEN,
                &AppError::proxy_host_forbidden(),
            );
        }
        None => {
            // In-process `oneshot` test without ConnectInfo/Host header.
        }
    }

    next.run(req).await
}

/// Build the Axum router:
/// - Management endpoints strictly under `/_monitor/*` (mounted ONLY when `state.is_http_admin_enabled()`,
///   guarded by strict Host/Origin/Bearer auth and 256 KiB body limit)
/// - Transparent pass-through proxy routes under `/p/:slug`, `/p/:slug/*rest`, `/v1/*rest`, `/api/*rest`
///   with configurable `DefaultBodyLimit::max(max_proxy_body_bytes())` (64 MiB default)
pub fn build_router(state: Arc<AppState>) -> Router {
    let port = extract_port_from_addr(&state.actual_listen_addr()).unwrap_or(GATEWAY_LISTEN_PORT);
    let mut allowed_origins = vec![
        HeaderValue::from_static("http://localhost:1420"),
        HeaderValue::from_static("http://127.0.0.1:1420"),
        HeaderValue::from_static("tauri://localhost"),
        HeaderValue::from_static("http://tauri.localhost"),
    ];
    if let Ok(v) = HeaderValue::from_str(&format!("http://127.0.0.1:{}", port)) {
        allowed_origins.push(v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("http://localhost:{}", port)) {
        allowed_origins.push(v);
    }

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed_origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
            axum::http::header::ACCEPT,
            HeaderName::from_static("x-lucent-token"),
            HeaderName::from_static("x-api-key"),
            HeaderName::from_static("anthropic-version"),
            HeaderName::from_static("anthropic-beta"),
            HeaderName::from_static("x-provider"),
            HeaderName::from_static("http-referer"),
            HeaderName::from_static("x-title"),
        ]);

    let proxy_router = Router::new()
        .route("/p/:slug", any(proxy_by_slug_root))
        .route("/p/:slug/*rest", any(proxy_by_slug))
        .route("/v1/*rest", any(proxy_default_v1))
        .route("/api/*rest", any(proxy_default_api))
        .layer(DefaultBodyLimit::max(max_proxy_body_bytes()))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            proxy_host_guard,
        ));

    let mut router = proxy_router;

    if state.is_http_admin_enabled() {
        let admin_router = Router::new()
            .route("/_monitor/snapshot", get(monitor_snapshot))
            .route("/_monitor/events", get(monitor_events_sse))
            .route("/_monitor/providers", post(monitor_upsert_provider))
            .route("/_monitor/providers/:slug", delete(monitor_delete_provider))
            .route(
                "/_monitor/providers/:slug/default",
                post(monitor_set_default_provider),
            )
            .route("/_monitor/process/stop", post(monitor_stop_process))
            .route("/_monitor/traffic/clear", post(monitor_clear_traffic))
            .route("/_monitor/hop/control", post(monitor_control_chain_hop))
            .route("/_monitor/fuse/config", post(monitor_set_burst_fuse))
            .route("/_monitor/docker/probe", post(monitor_probe_docker))
            .route("/_monitor/audit/run", post(monitor_audit_run))
            .route("/_monitor/audit/latest", get(monitor_audit_latest))
            .route("/_monitor/audit/dismiss", post(monitor_audit_dismiss))
            .layer(DefaultBodyLimit::max(ADMIN_MAX_BODY_BYTES))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                monitor_admin_guard,
            ));

        router = router.merge(admin_router);
    }

    router.layer(cors).with_state(state)
}

/// Bind strictly on loopback `127.0.0.1`, trying `start_port..=max_port` on `AddrInUse`.
pub async fn bind_loopback_with_fallback(
    start_port: u16,
    max_port: u16,
) -> std::io::Result<(TcpListener, SocketAddr)> {
    let mut last_err = None;
    for port in start_port..=max_port {
        let addr = SocketAddr::new(IpAddr::V4(GATEWAY_LISTEN_HOST), port);
        assert!(
            addr.ip().is_loopback(),
            "Lucent router MUST bind strictly to loopback 127.0.0.1"
        );
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                let bound = listener.local_addr()?;
                assert!(bound.ip().is_loopback());
                return Ok((listener, bound));
            }
            Err(err) if err.kind() == ErrorKind::AddrInUse => {
                tracing::warn!("Loopback port {} already in use, trying next port", port);
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            ErrorKind::AddrInUse,
            format!(
                "No available loopback port in range {}..={}",
                start_port, max_port
            ),
        )
    }))
}

/// Start the loopback-only HTTP/SSE router on `127.0.0.1:3425` (falling back to `3426..=3435` if occupied).
pub async fn start_gateway_server(state: Arc<AppState>) -> std::io::Result<()> {
    let (listener, bound_addr) =
        bind_loopback_with_fallback(GATEWAY_LISTEN_PORT, GATEWAY_FALLBACK_MAX_PORT).await?;
    state.on_listen_addr_bound(bound_addr);
    tracing::info!(
        "Lucent local router listening on http://{} (http_admin={})",
        bound_addr,
        state.is_http_admin_enabled()
    );
    if state.is_http_admin_enabled() {
        eprintln!(
            "[Lucent] HTTP admin API enabled on http://{}/_monitor/*\n[Lucent] Admin Bearer token: {}",
            bound_addr,
            state.monitor_token()
        );
    }

    let app = build_router(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

// ---------------- /_monitor/* Management & SSE Handlers ----------------

async fn monitor_snapshot(State(state): State<Arc<AppState>>) -> Json<MonitorSnapshot> {
    Json(state.snapshot())
}

/// Real-time SSE stream (`GET /_monitor/events`): emits initial `event: snapshot` immediately on connect
/// and forwards every live broadcast snapshot with 15s keep-alive.
async fn monitor_events_sse(
    State(state): State<Arc<AppState>>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(SSE_EVENT_CHANNEL_CAPACITY);

    // Subscribe BEFORE taking initial snapshot so no event is missed between connect and subscribe
    let mut bcast_rx = state.subscribe_snapshots();
    let initial = state.snapshot();
    if let Ok(json) = serde_json::to_string(&initial) {
        let _ = tx.try_send(Ok(Event::default().event("snapshot").data(json)));
    }

    tokio::spawn(async move {
        loop {
            match bcast_rx.recv().await {
                Ok(snap) => {
                    if let Ok(json) = serde_json::to_string(&snap) {
                        match tx.try_send(Ok(Event::default().event("snapshot").data(json))) {
                            Ok(()) => {}
                            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                // Drop stale snapshot frame for slow SSE consumer to bound memory.
                                continue;
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    Sse::new(ReceiverStream::new(rx)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

// Provider writes are fsync'd (atomic 0600 files), so they run on the blocking pool too.
async fn monitor_upsert_provider(
    State(state): State<Arc<AppState>>,
    Json(input): Json<UpsertProviderInput>,
) -> Response {
    admin_snapshot_response(
        admin_blocking(&state, move |state| {
            state
                .providers
                .upsert(input)
                .map_err(|err| AppError::from_provider_error(&err))?;
            Ok(state.broadcast_now())
        })
        .await,
    )
}

async fn monitor_delete_provider(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Response {
    admin_snapshot_response(
        admin_blocking(&state, move |state| {
            state.providers.delete(&slug);
            Ok(state.broadcast_now())
        })
        .await,
    )
}

async fn monitor_set_default_provider(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Response {
    admin_snapshot_response(
        admin_blocking(&state, move |state| {
            state.providers.set_default(&slug);
            Ok(state.broadcast_now())
        })
        .await,
    )
}

/// HTTP status for an admin error: an internal failure (e.g. a background task that died)
/// is a 500; everything else is a problem with the request or its target (400).
fn admin_error_status(err: &AppError) -> StatusCode {
    if &*err.code == "INTERNAL_ERROR" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::BAD_REQUEST
    }
}

fn admin_snapshot_response(res: Result<MonitorSnapshot, AppError>) -> Response {
    match res {
        Ok(snap) => Json(snap).into_response(),
        Err(err) => admin_error_response(admin_error_status(&err), err),
    }
}

/// Run blocking admin work (process-table refresh + signals, `docker` CLI, fsync'd files)
/// off the async workers that also stream proxied model responses.
async fn admin_blocking<T, F>(state: &Arc<AppState>, work: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce(&AppState) -> Result<T, AppError> + Send + 'static,
{
    let state_clone = Arc::clone(state);
    tokio::task::spawn_blocking(move || work(&state_clone))
        .await
        .map_err(|err| {
            AppError::internal(
                "后台任务意外中断。",
                "Background task was interrupted unexpectedly.",
                err.to_string(),
            )
        })?
}

async fn monitor_stop_process(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<StopProcessPayload>,
) -> Response {
    admin_snapshot_response(
        admin_blocking(&state, move |state| {
            state.set_process_stopped_by_user(payload.pid, payload.stopped)?;
            Ok(state.broadcast_now())
        })
        .await,
    )
}

async fn monitor_clear_traffic(State(state): State<Arc<AppState>>) -> Json<MonitorSnapshot> {
    state.traffic.clear();
    Json(state.broadcast_now())
}

async fn monitor_control_chain_hop(
    State(state): State<Arc<AppState>>,
    Json(action): Json<ChainHopAction>,
) -> Response {
    admin_snapshot_response(
        admin_blocking(&state, move |state| state.control_chain_hop(action)).await,
    )
}

async fn monitor_set_burst_fuse(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<BurstFuseConfigPayload>,
) -> Json<MonitorSnapshot> {
    Json(state.set_burst_fuse_config(
        payload.threshold_mb,
        payload.auto_freeze,
        payload.auto_resume_secs,
    ))
}

async fn monitor_probe_docker(
    State(state): State<Arc<AppState>>,
    payload: Option<Json<DockerProbePayload>>,
) -> Response {
    let container_ids = payload.and_then(|Json(p)| p.container_ids);
    let state_clone = state.clone();
    let res = tokio::task::spawn_blocking(move || state_clone.probe_docker_connections(container_ids))
        .await;

    match res {
        Ok(Ok(snap)) => Json(snap).into_response(),
        Ok(Err(err)) => admin_error_response(StatusCode::BAD_REQUEST, err),
        Err(err) => admin_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            AppError::internal(
                "探测容器连接任务意外中断。",
                "Docker container probe task was interrupted unexpectedly.",
                err.to_string(),
            ),
        ),
    }
}

async fn monitor_audit_run(
    State(state): State<Arc<AppState>>,
    payload: Option<Json<RunAuditPayload>>,
) -> Response {
    let (days, workspace_paths) = match payload {
        Some(Json(p)) => (p.days, p.workspace_paths),
        None => (None, None),
    };
    let state_clone = state.clone();
    let res =
        tokio::task::spawn_blocking(move || state_clone.audit.run_audit(days, workspace_paths))
            .await;

    match res {
        Ok(report) => Json(report).into_response(),
        Err(err) => admin_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            AppError::internal(
                "执行本机安全审计任务意外中断。",
                "Local security audit task was interrupted unexpectedly.",
                err.to_string(),
            ),
        ),
    }
}

async fn monitor_audit_latest(
    State(state): State<Arc<AppState>>,
) -> Json<Option<AuditReport>> {
    Json(state.audit.latest_report())
}

async fn monitor_audit_dismiss(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<DismissAuditPayload>,
) -> Response {
    match admin_blocking(&state, move |state| {
        Ok(state.audit.dismiss_finding(&payload.finding_id))
    })
    .await
    {
        Ok(updated) => Json(updated).into_response(),
        Err(err) => admin_error_response(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

// ---------------- Transparent Pass-Through Proxy Handlers ----------------

async fn proxy_by_slug_root(
    State(state): State<Arc<AppState>>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    Path(slug): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_slug_inner(state, peer_addr, &slug, "", method, uri, headers, body).await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_by_slug(
    State(state): State<Arc<AppState>>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    Path((slug, rest)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_slug_inner(state, peer_addr, &slug, &rest, method, uri, headers, body).await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_slug_inner(
    state: Arc<AppState>,
    peer_addr: Option<SocketAddr>,
    slug: &str,
    rest: &str,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(provider) = state.providers.find_by_slug(slug) else {
        let inferred = infer_protocol_from_request(&uri, &headers);
        return protocol_error_response(
            inferred,
            StatusCode::NOT_FOUND,
            &AppError::provider_not_found(slug),
        );
    };

    let clean_rest = rest.trim_start_matches('/');
    let display_path = if clean_rest.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", clean_rest)
    };
    let target_url = build_target_url(&provider.upstream_url, clean_rest, uri.query());

    forward_transparent(
        state,
        peer_addr,
        provider.protocol,
        &provider.slug,
        &provider.name,
        provider.block_on_secret,
        &target_url,
        &display_path,
        method,
        headers,
        body,
    )
    .await
}

async fn proxy_default_v1(
    State(state): State<Arc<AppState>>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    Path(rest): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let full_rest = format!("v1/{}", rest.trim_start_matches('/'));
    proxy_default_inner(state, peer_addr, &full_rest, method, uri, headers, body).await
}

async fn proxy_default_api(
    State(state): State<Arc<AppState>>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    Path(rest): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let full_rest = format!("api/{}", rest.trim_start_matches('/'));
    proxy_default_inner(state, peer_addr, &full_rest, method, uri, headers, body).await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_default_inner(
    state: Arc<AppState>,
    peer_addr: Option<SocketAddr>,
    full_rest: &str,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let display_path = format!("/{}", full_rest);
    let inferred = infer_protocol_from_request(&uri, &headers);

    // Reject arbitrary upstream forwarding header (SSRF / open-relay defense)
    if headers.contains_key("x-target-upstream") {
        return protocol_error_response(
            inferred,
            StatusCode::FORBIDDEN,
            &AppError::proxy_header_disabled(),
        );
    }

    // Strict x-provider resolution: never fall back silently when x-provider is explicitly supplied
    let provider = if let Some(raw_slug) = headers.get("x-provider") {
        let slug = raw_slug.to_str().unwrap_or("").trim();
        match state.providers.find_by_slug(slug) {
            Some(p) => p,
            None => {
                return protocol_error_response(
                    inferred,
                    StatusCode::NOT_FOUND,
                    &AppError::provider_not_found(slug),
                );
            }
        }
    } else {
        match state.providers.default_provider() {
            Some(p) => p,
            None => {
                // Permanent configuration error: return 4xx (not 5xx) so AI SDKs do not retry fruitlessly
                return protocol_error_response(
                    inferred,
                    StatusCode::BAD_REQUEST,
                    &AppError::no_default_provider(),
                );
            }
        }
    };

    let target_url = build_target_url(&provider.upstream_url, full_rest, uri.query());
    forward_transparent(
        state,
        peer_addr,
        provider.protocol,
        &provider.slug,
        &provider.name,
        provider.block_on_secret,
        &target_url,
        &display_path,
        method,
        headers,
        body,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn forward_transparent(
    state: Arc<AppState>,
    peer_addr: Option<SocketAddr>,
    protocol: ProtocolKind,
    provider_slug: &str,
    provider_name: &str,
    block_on_secret: bool,
    target_url: &str,
    display_path: &str,
    method: Method,
    incoming_headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Self-loop protection: permanent misconfiguration -> return 400 Bad Request (non-retriable by AI SDKs)
    let current_listen = state.actual_listen_addr();
    if is_self_loop_url(target_url, &current_listen) {
        return protocol_error_response(
            protocol,
            StatusCode::BAD_REQUEST,
            &AppError::proxy_self_loop(provider_slug, &current_listen),
        );
    }

    if let Some(guard_val) = incoming_headers
        .get("x-lucent-loop-guard")
        .and_then(|v| v.to_str().ok())
    {
        if guard_val.trim() == state.instance_id {
            return protocol_error_response(
                protocol,
                StatusCode::BAD_REQUEST,
                &AppError::proxy_self_loop(provider_slug, &current_listen),
            );
        }
    }

    let target_host = extract_host_from_url(target_url);

    if let Some(peer) = peer_addr {
        state.record_peer_route(
            peer,
            PeerRouteInfo {
                provider_slug: provider_slug.to_string(),
                provider_name: provider_name.to_string(),
                upstream_host: target_host.clone(),
            },
        );
    }

    let started = Instant::now();
    let req_bytes = body.len() as u64;
    let (model, flags) = if body.len() > 1024 * 1024 {
        let body_clone = body.clone();
        tokio::task::spawn_blocking(move || inspect_payload_all(&body_clone))
            .await
            .unwrap_or_else(|_| (None, Vec::new()))
    } else {
        inspect_payload_all(&body)
    };
    let record_id = state.traffic.next_id();

    // Dynamic router target/host 403 block (from control_chain_hop `routerBlockTarget` / `blockWholePipeline`)
    if state.is_target_blocked(provider_slug, target_url) {
        let latency_ms = started.elapsed().as_millis() as u64;
        let mut block_flags = flags.clone();
        block_flags.push("router_target_blocked".to_string());
        state.traffic.record(ApiTrafficRecord {
            id: record_id,
            timestamp_ms: now_ms(),
            provider_slug: provider_slug.to_string(),
            provider_name: provider_name.to_string(),
            method: method.as_str().to_string(),
            path: display_path.to_string(),
            model,
            req_bytes,
            resp_bytes: 0,
            status: StatusCode::FORBIDDEN.as_u16(),
            latency_ms,
            blocked: true,
            in_flight: false,
            flags: block_flags,
        });
        state.broadcast_now();
        return protocol_error_response(
            protocol,
            StatusCode::FORBIDDEN,
            &AppError::proxy_target_blocked(provider_slug, &target_host),
        );
    }

    // Optional per-provider blockOnSecret guard (default false: transparent pass-through)
    if block_on_secret && has_secret_flag(&flags) {
        let latency_ms = started.elapsed().as_millis() as u64;
        state.traffic.record(ApiTrafficRecord {
            id: record_id,
            timestamp_ms: now_ms(),
            provider_slug: provider_slug.to_string(),
            provider_name: provider_name.to_string(),
            method: method.as_str().to_string(),
            path: display_path.to_string(),
            model,
            req_bytes,
            resp_bytes: 0,
            status: StatusCode::FORBIDDEN.as_u16(),
            latency_ms,
            blocked: true,
            in_flight: false,
            flags: flags.clone(),
        });
        state.broadcast_now();
        return protocol_error_response(
            protocol,
            StatusCode::FORBIDDEN,
            &AppError::proxy_secret_blocked(provider_slug, &flags),
        );
    }

    // Immediately record & broadcast `inFlight: true` at 0ms so UI shows live request start
    state.traffic.record(ApiTrafficRecord {
        id: record_id.clone(),
        timestamp_ms: now_ms(),
        provider_slug: provider_slug.to_string(),
        provider_name: provider_name.to_string(),
        method: method.as_str().to_string(),
        path: display_path.to_string(),
        model,
        req_bytes,
        resp_bytes: 0,
        status: 0,
        latency_ms: 0,
        blocked: false,
        in_flight: true,
        flags,
    });
    state.broadcast_now();

    let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::POST);
    let mut builder = state.http_client.request(req_method, target_url);

    for (name, value) in &incoming_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "x-provider"
                | "x-target-upstream"
                | "x-lucent-loop-guard"
        ) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_bytes());
    }

    // Attach loop-guard header ONLY for loopback/local upstreams (never leak to public internet)
    if is_local_target_url(target_url) {
        builder = builder.header("x-lucent-loop-guard", &state.instance_id);
    }

    if !body.is_empty() {
        builder = builder.body(body);
    }

    let upstream_resp = match builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            state.traffic.finish_in_flight(
                &record_id,
                provider_slug,
                StatusCode::BAD_GATEWAY.as_u16(),
                0,
                latency_ms,
            );
            state.broadcast_now();
            return protocol_error_response(
                protocol,
                StatusCode::BAD_GATEWAY,
                &AppError::from_reqwest_error(&target_host, &err),
            );
        }
    };

    let status_u16 = upstream_resp.status().as_u16();
    let status = StatusCode::from_u16(status_u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    let mut resp_builder = Response::builder().status(status);
    for (name, value) in upstream_resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(lower.as_str(), "transfer-encoding" | "connection") {
            continue;
        }
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            resp_builder = resp_builder.header(hname, hval);
        }
    }

    // Update HTTP status as soon as upstream headers arrive
    state.traffic.update_streaming_progress(
        &record_id,
        provider_slug,
        Some(status_u16),
        0,
        started.elapsed().as_millis() as u64,
    );

    let (tx, rx) =
        tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(PROXY_STREAM_CHANNEL_CAPACITY);
    let mut byte_stream = upstream_resp.bytes_stream();
    let traffic_state = state.clone();
    let slug_owned = provider_slug.to_string();

    tokio::spawn(async move {
        let mut pending_delta: u64 = 0;
        let mut last_broadcast = Instant::now();

        while let Some(chunk_res) = byte_stream.next().await {
            match chunk_res {
                Ok(chunk) => {
                    pending_delta = pending_delta.saturating_add(chunk.len() as u64);
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                    if pending_delta > 0 && last_broadcast.elapsed() >= STREAM_BROADCAST_THROTTLE {
                        traffic_state.traffic.update_streaming_progress(
                            &record_id,
                            &slug_owned,
                            None,
                            pending_delta,
                            started.elapsed().as_millis() as u64,
                        );
                        pending_delta = 0;
                        last_broadcast = Instant::now();
                        traffic_state.broadcast_now();
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(std::io::Error::other(err.to_string()))).await;
                    break;
                }
            }
        }

        let total_latency = started.elapsed().as_millis() as u64;
        traffic_state.traffic.finish_in_flight(
            &record_id,
            &slug_owned,
            status_u16,
            pending_delta,
            total_latency,
        );
        traffic_state.broadcast_now();
    });

    resp_builder
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn build_target_url(base: &str, rest: &str, query: Option<&str>) -> String {
    let trimmed_base = base.trim_end_matches('/');
    let trimmed_rest = rest.trim_start_matches('/');
    let mut url = if trimmed_rest.is_empty() {
        trimmed_base.to_string()
    } else {
        format!("{}/{}", trimmed_base, trimmed_rest)
    };
    if let Some(q) = query {
        if !q.is_empty() {
            url.push('?');
            url.push_str(q);
        }
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::{ChainHop, PipelineBlock};
    use tower::ServiceExt;

    #[tokio::test]
    async fn test_http_admin_disabled_returns_404_and_auth_guards_enforce_host_origin_bearer() {
        // 1. Disabled by default when http_admin = false -> 404
        let disabled_state = Arc::new(AppState::for_test_with_http_admin(false));
        let disabled_app = build_router(disabled_state.clone());
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/_monitor/snapshot")
            .header("host", LISTEN_ADDR)
            .header(
                "authorization",
                format!("Bearer {}", disabled_state.monitor_token()),
            )
            .body(Body::empty())
            .unwrap();
        let resp = disabled_app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // 2. Enabled -> checks Host, Origin, and Bearer / X-Lucent-Token (never query params)
        let state = Arc::new(AppState::for_test_with_http_admin(true));
        let app = build_router(state.clone());
        let token = state.monitor_token().to_string();

        // Missing Host -> 403
        let r_no_host = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/_monitor/snapshot")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_no_host.status(), StatusCode::FORBIDDEN);

        // Evil Host (DNS rebinding) -> 403
        let r_bad_host = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/_monitor/snapshot")
                    .header("host", "evil.example:3425")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad_host.status(), StatusCode::FORBIDDEN);

        // Evil Origin -> 403
        let r_bad_origin = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/_monitor/snapshot")
                    .header("host", LISTEN_ADDR)
                    .header("origin", "https://evil.example")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad_origin.status(), StatusCode::FORBIDDEN);

        // Query param token only -> 401 + WWW-Authenticate
        let r_query = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/_monitor/snapshot?token={}", token))
                    .header("host", LISTEN_ADDR)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_query.status(), StatusCode::UNAUTHORIZED);
        assert!(r_query.headers().contains_key("www-authenticate"));

        // Valid Host + Origin + Bearer -> 200
        let r_ok = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/_monitor/snapshot")
                    .header("host", LISTEN_ADDR)
                    .header("origin", "http://localhost:1420")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);

        // Valid Host + X-Lucent-Token -> 200
        let r_hdr = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/_monitor/snapshot")
                    .header("host", "localhost:3425")
                    .header("x-lucent-token", token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_hdr.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_x_target_upstream_forbidden_strict_x_provider_and_loop_guard_400() {
        let state = Arc::new(AppState::for_test());
        let app = build_router(state.clone());

        // x-target-upstream -> 403
        let r_ssrf = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::POST)
                    .uri("/v1/chat/completions")
                    .header("x-target-upstream", "http://169.254.169.254")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ssrf.status(), StatusCode::FORBIDDEN);

        // Unknown x-provider -> 404 (no fallback to default)
        let r_unknown = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::POST)
                    .uri("/v1/chat/completions")
                    .header("x-provider", "nonexistent-slug")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_unknown.status(), StatusCode::NOT_FOUND);

        // Matching x-lucent-loop-guard -> 400 Bad Request (permanent config error, non-retriable by AI SDKs)
        let r_loop = app
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::POST)
                    .uri("/p/openai/v1/chat/completions")
                    .header("x-lucent-loop-guard", state.instance_id())
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_loop.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            r_loop
                .headers()
                .get("x-lucent-error-code")
                .and_then(|v| v.to_str().ok()),
            Some("PROVIDER_SELF_LOOP")
        );
    }

    #[test]
    fn test_select_auto_freeze_pid_picks_highest_tx_non_stopped() {
        let make_proc = |pid, gid: &str, stopped, tx, conns, total_tx| ProcessNode {
            pid,
            ppid: 1,
            app_group_id: gid.to_string(),
            name: format!("proc-{}", pid),
            cmd_summary: String::new(),
            active_conn_count: conns,
            routed_conn_count: 0,
            direct_conn_count: conns,
            stopped,
            stopped_by_lucent: stopped,
            tx_bytes_per_sec: tx,
            rx_bytes_per_sec: 0,
            total_tx_bytes: total_tx,
            total_rx_bytes: 0,
            cpu_usage_pct: 0.0,
            memory_mb: 10.0,
        };

        let procs = vec![
            make_proc(10, "app:cursor", false, 0, 5, 9999),
            make_proc(11, "app:cursor", true, 50_000, 5, 9999),
            make_proc(12, "app:cursor", false, 2_000, 1, 5_000),
            make_proc(13, "app:cursor", false, 8_000, 2, 10_000),
            make_proc(14, "app:other", false, 99_000, 3, 99_000),
        ];

        assert_eq!(select_auto_freeze_pid("app:cursor", &procs), Some(13));
        assert_eq!(select_auto_freeze_pid("app:idle", &procs), None);
    }

    #[test]
    fn test_block_whole_pipeline_uses_actual_router_target_not_default_provider() {
        let state = AppState::for_test();
        let group = AppGroupNode {
            id: "app:claude".to_string(),
            name: "Claude".to_string(),
            pids: vec![1234],
            primary_via: TransportVia::Router,
            primary_target: "OpenRouter".to_string(),
            extra_target_count: 0,
            active_conn_count: 1,
            routed_req_count: 1,
            tx_bytes_per_sec: 0,
            rx_bytes_per_sec: 0,
            total_tx_bytes: 0,
            total_rx_bytes: 0,
            cpu_usage_pct: 0.0,
            memory_mb: 0.0,
            any_stopped: false,
            is_docker_stack: false,
            chain_summary: vec!["Router :3425".to_string()],
            has_chained_block: true,
            pipeline_blocks: vec![PipelineBlock {
                id: "pipe:app:claude:1234:1".to_string(),
                app_group_id: "app:claude".to_string(),
                summary_chain: vec!["Router :3425".to_string()],
                has_docker_hop: false,
                hop_count: 2,
                final_target: "OpenRouter".to_string(),
                active_conn_count: 1,
                blocked: false,
                hops: vec![
                    ChainHop {
                        id: "pid:1234".to_string(),
                        kind: HopKind::HostProcess,
                        label: "claude".to_string(),
                        detail: "PID 1234".to_string(),
                        pid: Some(1234),
                        container_id: None,
                        container_network: None,
                        listen_port: None,
                        tx_bytes_per_sec: 0,
                        rx_bytes_per_sec: 0,
                        blocked_or_paused: false,
                        network_disconnected: false,
                        probe_env_hint: None,
                        router_target: None,
                    },
                    ChainHop {
                        id: "router:3425".to_string(),
                        kind: HopKind::LocalRouter,
                        label: "Local Router (:3425)".to_string(),
                        detail: "127.0.0.1:3425 · /p/openrouter".to_string(),
                        pid: None,
                        container_id: None,
                        container_network: None,
                        listen_port: Some(3425),
                        tx_bytes_per_sec: 0,
                        rx_bytes_per_sec: 0,
                        blocked_or_paused: false,
                        network_disconnected: false,
                        probe_env_hint: None,
                        router_target: Some("openrouter".to_string()),
                    },
                ],
            }],
            burst_tx_bytes_10s: 0,
            burst_alert: false,
            auto_resume_remaining_secs: None,
        };
        state.inject_cached_os_for_test(vec![group], vec![]);

        let snap = state
            .control_chain_hop(ChainHopAction {
                kind: ChainHopActionKind::BlockWholePipeline,
                target_id: "pipe:app:claude:1234:1".to_string(),
                app_group_id: Some("app:claude".to_string()),
                enable: true,
            })
            .expect("block whole pipeline should block actual router_target");
        assert!(snap.blocked_targets.contains(&"openrouter".to_string()));
        assert!(!snap.blocked_targets.contains(&"anthropic".to_string()));
    }

    /// `[HostProcess pid] -> [LocalRouter router_target=openrouter]` for the restore tests.
    fn routed_group_for_restore_test(pid: u32, host_paused: bool) -> AppGroupNode {
        let hop = |id: &str, kind: HopKind, pid: Option<u32>, paused: bool, target: Option<&str>| ChainHop {
            id: id.to_string(),
            kind,
            label: id.to_string(),
            detail: String::new(),
            pid,
            container_id: None,
            container_network: None,
            listen_port: None,
            tx_bytes_per_sec: 0,
            rx_bytes_per_sec: 0,
            blocked_or_paused: paused,
            network_disconnected: false,
            probe_env_hint: None,
            router_target: target.map(str::to_string),
        };
        AppGroupNode {
            id: "app:claude".to_string(),
            name: "Claude".to_string(),
            pids: vec![pid],
            primary_via: TransportVia::Router,
            primary_target: "OpenRouter".to_string(),
            extra_target_count: 0,
            active_conn_count: 1,
            routed_req_count: 1,
            tx_bytes_per_sec: 0,
            rx_bytes_per_sec: 0,
            total_tx_bytes: 0,
            total_rx_bytes: 0,
            cpu_usage_pct: 0.0,
            memory_mb: 0.0,
            any_stopped: host_paused,
            is_docker_stack: false,
            chain_summary: vec!["Router :3425".to_string()],
            has_chained_block: true,
            pipeline_blocks: vec![PipelineBlock {
                id: "pipe:restore".to_string(),
                app_group_id: "app:claude".to_string(),
                summary_chain: vec!["Router :3425".to_string()],
                has_docker_hop: false,
                hop_count: 2,
                final_target: "OpenRouter".to_string(),
                active_conn_count: 1,
                blocked: true,
                hops: vec![
                    hop(&format!("pid:{pid}"), HopKind::HostProcess, Some(pid), host_paused, None),
                    hop("router:3425", HopKind::LocalRouter, None, !host_paused, Some("openrouter")),
                ],
            }],
            burst_tx_bytes_10s: 0,
            burst_alert: false,
            auto_resume_remaining_secs: None,
        }
    }

    fn restore_action() -> ChainHopAction {
        ChainHopAction {
            kind: ChainHopActionKind::BlockWholePipeline,
            target_id: "pipe:restore".to_string(),
            app_group_id: Some("app:claude".to_string()),
            enable: false,
        }
    }

    #[test]
    fn test_control_actions_refuse_to_freeze_after_shutdown_but_still_resume() {
        let state = AppState::for_test();
        state.set_target_blocked("openrouter", true);
        state.shutdown();

        let block = |enable| ChainHopAction {
            kind: ChainHopActionKind::RouterBlockTarget,
            target_id: "anthropic".to_string(),
            app_group_id: None,
            enable,
        };
        let err = state
            .control_chain_hop(block(true))
            .expect_err("a new block must be refused once shutdown began");
        assert_eq!(&*err.code, "APP_SHUTTING_DOWN");
        assert!(!state.blocked_targets_list().contains(&"anthropic".to_string()));

        let err = state
            .set_process_stopped_by_user(99_999_999, true)
            .expect_err("a new freeze must be refused once shutdown began");
        assert_eq!(&*err.code, "APP_SHUTTING_DOWN");

        // Undoing a control is still allowed while shutting down.
        let unblock = ChainHopAction {
            target_id: "openrouter".to_string(),
            ..block(false)
        };
        let snap = state
            .control_chain_hop(unblock)
            .expect("unblocking stays allowed during shutdown");
        assert!(!snap.blocked_targets.contains(&"openrouter".to_string()));
    }

    #[test]
    fn test_restore_pipeline_unblocks_router_target() {
        let state = AppState::for_test();
        state.set_target_blocked("openrouter", true);
        state.inject_cached_os_for_test(vec![routed_group_for_restore_test(4321, false)], vec![]);

        let snap = state
            .control_chain_hop(restore_action())
            .expect("restoring a router-blocked pipeline should succeed");
        assert!(!snap.blocked_targets.contains(&"openrouter".to_string()));
    }

    // Far above any real PID on macOS (99_999) and Linux (2^22): resuming it touches no real
    // process (a Lucent record for a vanished PID is simply dropped).
    const MISSING_PID: u32 = 99_999_999;

    #[test]
    fn test_restore_pipeline_resumes_lucent_frozen_host_hop_instead_of_noop_router_unblock() {
        let state = AppState::for_test();
        state.os_probe.mark_stopped_by_lucent_for_test(MISSING_PID);
        state.inject_cached_os_for_test(
            vec![routed_group_for_restore_test(MISSING_PID, true)],
            vec![],
        );

        // Before the fix the restore only "unblocked" the never-blocked router target, so the
        // frozen host process was never resumed. Now its Lucent record is consumed.
        state
            .control_chain_hop(restore_action())
            .expect("restore of a Lucent-frozen host hop should succeed");
        assert!(!state.os_probe.is_stopped_by_lucent(MISSING_PID));
    }

    #[test]
    fn test_resume_auto_frozen_without_a_pipeline_resumes_target_and_clears_countdown() {
        let state = AppState::for_test();
        let frozen = MISSING_PID - 2;
        state.os_probe.mark_stopped_by_lucent_for_test(frozen);
        state.burst_tracker.write().unwrap().register_auto_frozen_target(
            "app:direct",
            AutoFrozenTarget::Process(frozen),
            Instant::now(),
        );

        state
            .control_chain_hop(ChainHopAction {
                kind: ChainHopActionKind::ResumeAutoFrozen,
                target_id: "app:direct".to_string(),
                app_group_id: Some("app:direct".to_string()),
                enable: false,
            })
            .expect("resuming needs no pipeline block");
        assert!(!state.os_probe.is_stopped_by_lucent(frozen));
        assert!(state
            .burst_tracker
            .read()
            .unwrap()
            .auto_frozen_target("app:direct")
            .is_none());
    }

    #[test]
    fn test_admin_errors_report_internal_failures_as_500() {
        let internal = AppError::internal("后台任务意外中断。", "Background task died.", "JoinError");
        assert_eq!(admin_error_status(&internal), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            admin_error_status(&AppError::pipeline_not_found("pipe:x")),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn test_restore_pipeline_leaves_processes_stopped_outside_lucent_alone() {
        let state = AppState::for_test();
        // The hop reads as paused (e.g. Ctrl+Z) but Lucent never froze it: no SIGCONT may be
        // attempted (it would fail with NotFound for this PID and turn the restore into an error).
        state.inject_cached_os_for_test(
            vec![routed_group_for_restore_test(MISSING_PID, true)],
            vec![],
        );
        state
            .control_chain_hop(restore_action())
            .expect("nothing Lucent-controlled to undo");
    }

    #[test]
    fn test_restore_pipeline_also_resumes_the_groups_auto_frozen_target() {
        let state = AppState::for_test();
        let frozen_helper = MISSING_PID - 1;
        state.os_probe.mark_stopped_by_lucent_for_test(frozen_helper);
        {
            let mut tracker = state.burst_tracker.write().unwrap();
            tracker.register_auto_frozen_target(
                "app:claude",
                AutoFrozenTarget::Process(frozen_helper),
                Instant::now(),
            );
            assert!(tracker.auto_frozen_target("app:claude").is_some());
        }
        // The auto-frozen helper is not a hop of the restored pipeline.
        state.inject_cached_os_for_test(vec![routed_group_for_restore_test(4321, false)], vec![]);

        state
            .control_chain_hop(restore_action())
            .expect("restore should succeed");
        assert!(!state.os_probe.is_stopped_by_lucent(frozen_helper));
        assert!(state
            .burst_tracker
            .read()
            .unwrap()
            .auto_frozen_target("app:claude")
            .is_none());
    }

    #[test]
    fn test_monitor_snapshot_serializes_self_metrics_camel_case_and_adaptive_poll_interval() {
        let state = AppState::for_test();

        // Visible by default -> 1000ms foreground poll interval
        assert!(state.is_window_visible());
        assert_eq!(state.current_poll_interval_ms(), FOREGROUND_POLL_INTERVAL_MS);

        let snap_visible = state.snapshot();
        let val = serde_json::to_value(&snap_visible).expect("serialize MonitorSnapshot");
        let self_metrics = val
            .get("selfMetrics")
            .and_then(|v| v.as_object())
            .expect("MonitorSnapshot must serialize selfMetrics object");
        assert!(self_metrics.contains_key("cpuUsagePct"));
        assert!(self_metrics.contains_key("memoryMb"));
        assert_eq!(
            self_metrics.get("pollIntervalMs").and_then(|v| v.as_u64()),
            Some(1000)
        );
        assert!(self_metrics.contains_key("socketProbeBackend"));
        assert_eq!(
            self_metrics.get("windowVisible").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(self_metrics.len(), 5);

        // Hidden -> 5000ms background poll interval
        state.set_window_visible(false);
        assert!(!state.is_window_visible());
        assert_eq!(state.current_poll_interval_ms(), BACKGROUND_POLL_INTERVAL_MS);

        let snap_hidden = state.snapshot();
        assert_eq!(snap_hidden.self_metrics.poll_interval_ms, 5000);
        assert!(!snap_hidden.self_metrics.window_visible);

        // Returning to foreground -> 1000ms again
        state.set_window_visible(true);
        assert!(state.is_window_visible());
        assert_eq!(state.current_poll_interval_ms(), FOREGROUND_POLL_INTERVAL_MS);
    }

    #[tokio::test]
    async fn test_http_admin_audit_endpoints_run_latest_and_dismiss() {
        use crate::monitor::audit::mcp_audit::McpAuditTargets;
        use crate::monitor::audit::session_scan::SessionScanRoots;
        use axum::body::to_bytes;

        let tmp_dir = std::env::temp_dir().join(format!(
            "lucent-gateway-audit-test-{}",
            std::process::id()
        ));
        let claude_proj = tmp_dir.join("claude_projects").join("demo");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&claude_proj).expect("create temp claude projects dir");

        let synthetic_key = format!("sk-proj-{}Tail99", "SyntheticGatewayAuditTestSecret123456");
        let line = serde_json::json!({
            "type": "user",
            "message": {
                "role": "user",
                "content": format!("OPENAI_API_KEY={}", synthetic_key)
            }
        });
        std::fs::write(claude_proj.join("session.jsonl"), format!("{}\n", line))
            .expect("write temp session file");

        let audit_mgr = AuditManager::with_custom_config(
            None,
            SessionScanRoots {
                claude_projects_dir: Some(tmp_dir.join("claude_projects")),
                codex_sessions_dir: None,
            },
            McpAuditTargets::default(),
        );
        let state = Arc::new(AppState::for_test_with_audit(audit_mgr));
        let app = build_router(state.clone());
        let token = state.monitor_token().to_string();

        // 0. Unauthenticated request must be rejected by monitor_admin_guard
        let unauth_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::GET)
                    .uri("/_monitor/audit/latest")
                    .header("host", LISTEN_ADDR)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        // 1. GET /_monitor/audit/latest before any scan -> null
        let latest_before = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::GET)
                    .uri("/_monitor/audit/latest")
                    .header("host", LISTEN_ADDR)
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(latest_before.status(), StatusCode::OK);
        let body_before = to_bytes(latest_before.into_body(), 64 * 1024).await.unwrap();
        let parsed_before: Option<AuditReport> = serde_json::from_slice(&body_before).unwrap();
        assert!(parsed_before.is_none());

        // 2. POST /_monitor/audit/run -> returns AuditReport with finding (and zero plaintext secret)
        let run_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::POST)
                    .uri("/_monitor/audit/run")
                    .header("host", LISTEN_ADDR)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::from(r#"{"days":30}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        let run_bytes = to_bytes(run_resp.into_body(), 256 * 1024).await.unwrap();
        let run_text = String::from_utf8_lossy(&run_bytes);
        assert!(
            !run_text.contains(&synthetic_key),
            "audit HTTP response must never leak raw secret"
        );
        let report: AuditReport = serde_json::from_slice(&run_bytes).unwrap();
        assert_eq!(report.lookback_days, 30);
        assert!(report.summary.total_findings >= 1);
        assert!(report.summary.high_count >= 1);
        let finding_id = report.findings[0].id.clone();

        // 3. GET /_monitor/audit/latest now returns the latest AuditReport
        let latest_after = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::GET)
                    .uri("/_monitor/audit/latest")
                    .header("host", LISTEN_ADDR)
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(latest_after.status(), StatusCode::OK);
        let latest_bytes = to_bytes(latest_after.into_body(), 256 * 1024)
            .await
            .unwrap();
        let latest_report: Option<AuditReport> = serde_json::from_slice(&latest_bytes).unwrap();
        assert_eq!(
            latest_report.as_ref().map(|r| r.summary.total_findings),
            Some(report.summary.total_findings)
        );

        // 4. POST /_monitor/audit/dismiss marks the finding dismissed and decrements counts
        let dismiss_body = serde_json::json!({ "findingId": finding_id }).to_string();
        let dismiss_resp = app
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::POST)
                    .uri("/_monitor/audit/dismiss")
                    .header("host", LISTEN_ADDR)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::from(dismiss_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dismiss_resp.status(), StatusCode::OK);
        let dismiss_bytes = to_bytes(dismiss_resp.into_body(), 256 * 1024)
            .await
            .unwrap();
        let dismissed_report: Option<AuditReport> =
            serde_json::from_slice(&dismiss_bytes).unwrap();
        let dismissed_report = dismissed_report.expect("updated report after dismiss");
        assert!(
            dismissed_report
                .findings
                .iter()
                .any(|f| f.id == finding_id && f.dismissed)
        );
        assert_eq!(
            dismissed_report.summary.total_findings,
            report.summary.total_findings - 1
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
