use crate::monitor::docker_probe::DockerProbe;
use crate::monitor::net_rates::NetRateCollector;
use crate::monitor::os_probe::OsProbe;
use crate::monitor::providers::{extract_host_from_url, ProviderRegistry};
use crate::monitor::{
    extract_model_name, has_secret_flag, inspect_payload_flags, now_ms, ApiTrafficRecord,
    AppGroupNode, BurstTracker, ChainHopAction, ChainHopActionKind, ConnectionEdge, EndpointNode,
    HopKind, MonitorSnapshot, NetworkInterfaceStat, ProcessNode, TrafficStore, TransportVia,
    UpsertProviderInput, LISTEN_ADDR,
};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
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
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tower_http::cors::CorsLayer;

/// Strictly loopback-only bind host & port range (127.0.0.1:3425, fallback 3426..=3435 on AddrInUse).
pub const GATEWAY_LISTEN_HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub const GATEWAY_LISTEN_PORT: u16 = 3425;
pub const GATEWAY_FALLBACK_MAX_PORT: u16 = 3435;

const STREAM_BROADCAST_THROTTLE: Duration = Duration::from_millis(150);

pub fn gateway_socket_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(GATEWAY_LISTEN_HOST), GATEWAY_LISTEN_PORT)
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
}

#[derive(Debug, Clone, Default)]
struct CachedOsData {
    docker_available: bool,
    active_container_count: usize,
    app_groups: Vec<AppGroupNode>,
    interface_stats: Vec<NetworkInterfaceStat>,
    processes: Vec<ProcessNode>,
    connections: Vec<ConnectionEdge>,
    endpoints: Vec<EndpointNode>,
    initialized: bool,
}

/// Shared application state for both Tauri commands and the loopback HTTP/SSE router.
pub struct AppState {
    pub providers: ProviderRegistry,
    pub os_probe: OsProbe,
    pub docker_probe: DockerProbe,
    pub net_rates: NetRateCollector,
    pub traffic: TrafficStore,
    pub http_client: reqwest::Client,
    blocked_targets: RwLock<HashSet<String>>,
    burst_tracker: RwLock<BurstTracker>,
    listen_addr: RwLock<String>,
    cached_os: RwLock<CachedOsData>,
    snapshot_tx: broadcast::Sender<MonitorSnapshot>,
    monitor_shutdown: AtomicBool,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    pub fn new() -> Self {
        Self::with_providers(ProviderRegistry::new())
    }

    pub fn for_test() -> Self {
        Self::with_providers(ProviderRegistry::in_memory())
    }

    fn with_providers(providers: ProviderRegistry) -> Self {
        let http_client = reqwest::Client::builder()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let (snapshot_tx, _) = broadcast::channel(64);
        Self {
            providers,
            os_probe: OsProbe::new(),
            docker_probe: DockerProbe::new(),
            net_rates: NetRateCollector::new(),
            traffic: TrafficStore::new(),
            http_client,
            blocked_targets: RwLock::new(HashSet::new()),
            burst_tracker: RwLock::new(BurstTracker::new()),
            listen_addr: RwLock::new(LISTEN_ADDR.to_string()),
            cached_os: RwLock::new(CachedOsData::default()),
            snapshot_tx,
            monitor_shutdown: AtomicBool::new(false),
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

    pub fn set_burst_fuse_config(&self, threshold_mb: u64, auto_freeze: bool) -> MonitorSnapshot {
        if let Ok(mut guard) = self.burst_tracker.write() {
            guard.set_config(threshold_mb, auto_freeze);
        }
        self.broadcast_now()
    }

    /// Execute a single-hop or whole-pipeline control action (`processStop`, `dockerPause`, `dockerNetDisconnect`,
    /// `routerBlockTarget`, `blockWholePipeline`).
    pub fn control_chain_hop(&self, action: ChainHopAction) -> Result<MonitorSnapshot, String> {
        match action.kind {
            ChainHopActionKind::ProcessStop => {
                let raw = action
                    .target_id
                    .strip_prefix("pid:")
                    .unwrap_or(&action.target_id);
                let pid: u32 = raw
                    .parse()
                    .map_err(|_| format!("Invalid PID target: {}", action.target_id))?;
                self.os_probe.set_process_stopped(pid, action.enable)?;
                if !action.enable {
                    if let Some(ref gid) = action.app_group_id {
                        if let Ok(mut b) = self.burst_tracker.write() {
                            b.clear_auto_frozen(gid);
                        }
                    }
                }
            }
            ChainHopActionKind::DockerPause => {
                self.docker_probe
                    .pause_container(&action.target_id, action.enable)?;
                if !action.enable {
                    if let Some(ref gid) = action.app_group_id {
                        if let Ok(mut b) = self.burst_tracker.write() {
                            b.clear_auto_frozen(gid);
                        }
                    }
                }
            }
            ChainHopActionKind::DockerNetDisconnect => {
                self.docker_probe
                    .set_network_disconnected(&action.target_id, action.enable)?;
            }
            ChainHopActionKind::RouterBlockTarget => {
                self.set_target_blocked(&action.target_id, action.enable);
            }
            ChainHopActionKind::BlockWholePipeline => {
                let target_block = self.cached_os.read().ok().and_then(|g| {
                    g.app_groups
                        .iter()
                        .flat_map(|ag| ag.pipeline_blocks.iter())
                        .find(|b| {
                            b.id == action.target_id
                                || action
                                    .app_group_id
                                    .as_deref()
                                    .map(|gid| b.app_group_id == gid)
                                    .unwrap_or(false)
                        })
                        .cloned()
                });

                if let Some(block) = target_block {
                    // Pick the highest-precision reversible control point: Docker -> LocalRouter -> LocalRelay -> HostProcess
                    if let Some(docker_hop) = block
                        .hops
                        .iter()
                        .find(|h| h.kind == HopKind::DockerContainer && h.container_id.is_some())
                    {
                        if let Some(ref cid) = docker_hop.container_id {
                            self.docker_probe.pause_container(cid, action.enable)?;
                        }
                    } else if block.hops.iter().any(|h| h.kind == HopKind::LocalRouter) {
                        let default_slug = self
                            .providers
                            .default_provider()
                            .map(|p| p.slug)
                            .unwrap_or_else(|| "deepseek".to_string());
                        self.set_target_blocked(&default_slug, action.enable);
                    } else if let Some(relay_hop) = block
                        .hops
                        .iter()
                        .find(|h| h.kind == HopKind::LocalRelay && h.pid.is_some())
                    {
                        if let Some(pid) = relay_hop.pid {
                            self.os_probe.set_process_stopped(pid, action.enable)?;
                        }
                    } else if let Some(proc_hop) = block
                        .hops
                        .iter()
                        .find(|h| h.kind == HopKind::HostProcess && h.pid.is_some())
                    {
                        if let Some(pid) = proc_hop.pid {
                            self.os_probe.set_process_stopped(pid, action.enable)?;
                        }
                    }
                } else {
                    // Fallback: treat target_id as a router target slug/host
                    self.set_target_blocked(&action.target_id, action.enable);
                }

                if !action.enable {
                    if let Some(ref gid) = action.app_group_id {
                        if let Ok(mut b) = self.burst_tracker.write() {
                            b.clear_auto_frozen(gid);
                        }
                    }
                }
            }
        }

        Ok(self.broadcast_now())
    }

    pub fn actual_listen_addr(&self) -> String {
        self.listen_addr
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| LISTEN_ADDR.to_string())
    }

    pub fn set_listen_addr(&self, addr: String) {
        if let Ok(mut guard) = self.listen_addr.write() {
            *guard = addr;
        }
    }

    pub fn subscribe_snapshots(&self) -> broadcast::Receiver<MonitorSnapshot> {
        self.snapshot_tx.subscribe()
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
            app_groups,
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
                    g.app_groups.clone(),
                    g.interface_stats.clone(),
                    g.processes.clone(),
                    g.connections.clone(),
                    g.endpoints.clone(),
                )
            })
            .unwrap_or_default();

        let (burst_threshold_mb, auto_freeze_on_burst) = self
            .burst_tracker
            .read()
            .map(|b| (b.threshold_mb, b.auto_freeze))
            .unwrap_or((10, false));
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

    /// Run `OsProbe::collect` synchronously, evaluate 10s rolling burst alerts (+ optional auto-freeze), and update cache.
    pub fn refresh_os_sync(&self) -> MonitorSnapshot {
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
        let mut collected = self.os_probe.collect(
            &providers,
            &traffic_stats,
            &net_rates,
            &self.docker_probe,
            &blocked_set,
            &listen_addr,
        );

        // Update 10s rolling TX burst window per AppGroupNode and optionally auto-freeze once
        let now = Instant::now();
        let mut auto_freeze_pids: Vec<u32> = Vec::new();
        let mut auto_freeze_containers: Vec<String> = Vec::new();
        if let Ok(mut tracker) = self.burst_tracker.write() {
            for group in &mut collected.app_groups {
                let (rolling_10s, alert, should_freeze) =
                    tracker.record_tx_delta(&group.id, group.tx_bytes_per_sec, now);
                group.burst_tx_bytes_10s = rolling_10s;
                group.burst_alert = alert;
                if should_freeze {
                    if group.is_docker_stack {
                        if let Some(cid) = group
                            .pipeline_blocks
                            .iter()
                            .flat_map(|b| b.hops.iter())
                            .find_map(|h| h.container_id.clone())
                        {
                            auto_freeze_containers.push(cid);
                        }
                    } else if let Some(&first_pid) = group.pids.first() {
                        auto_freeze_pids.push(first_pid);
                    }
                }
            }
        }
        for pid in auto_freeze_pids {
            let _ = self.os_probe.set_process_stopped(pid, true);
        }
        for cid in auto_freeze_containers {
            let _ = self.docker_probe.pause_container(&cid, true);
        }

        if let Ok(mut guard) = self.cached_os.write() {
            guard.docker_available = collected.docker_available;
            guard.active_container_count = collected.active_container_count;
            guard.app_groups = collected.app_groups;
            guard.interface_stats = collected.interface_stats;
            guard.processes = collected.processes;
            guard.connections = collected.connections;
            guard.endpoints = collected.endpoints;
            guard.initialized = true;
        }
        self.broadcast_now()
    }

    /// Start the persistent macOS `nettop` rate collector + 1s non-blocking OS probe loop.
    pub fn start_background_monitor(self: Arc<Self>) {
        self.net_rates.start();
        let state = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if state.monitor_shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let s = state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    s.refresh_os_sync();
                })
                .await;
            }
        });
    }

    pub fn shutdown(&self) {
        self.monitor_shutdown.store(true, Ordering::Relaxed);
        self.net_rates.stop();
    }
}

/// Build the Axum router:
/// - Management endpoints strictly under `/_monitor/*` (including SSE `GET /_monitor/events`)
/// - Transparent pass-through proxy routes under `/p/:slug/*rest`, `/v1/*rest`, `/api/*rest`
pub fn build_router(state: Arc<AppState>) -> Router {
    let allowed_origins = [
        HeaderValue::from_static("http://localhost:1420"),
        HeaderValue::from_static("http://127.0.0.1:1420"),
        HeaderValue::from_static("http://localhost:3425"),
        HeaderValue::from_static("http://127.0.0.1:3425"),
        HeaderValue::from_static("tauri://localhost"),
        HeaderValue::from_static("http://tauri.localhost"),
    ];

    let cors = CorsLayer::new()
        .allow_origin(allowed_origins)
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
            HeaderName::from_static("x-api-key"),
            HeaderName::from_static("anthropic-version"),
            HeaderName::from_static("anthropic-beta"),
            HeaderName::from_static("x-provider"),
            HeaderName::from_static("x-target-upstream"),
            HeaderName::from_static("http-referer"),
            HeaderName::from_static("x-title"),
        ]);

    Router::new()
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
        .route("/p/:slug", any(proxy_by_slug_root))
        .route("/p/:slug/*rest", any(proxy_by_slug))
        .route("/v1/*rest", any(proxy_default_v1))
        .route("/api/*rest", any(proxy_default_api))
        .layer(cors)
        .with_state(state)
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
            "AI Monitor router MUST bind strictly to loopback 127.0.0.1"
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
    state.set_listen_addr(bound_addr.to_string());
    tracing::info!("AI Monitor local router listening on http://{}", bound_addr);

    let app = build_router(state);
    axum::serve(listener, app).await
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
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<Event, Infallible>>();

    // Subscribe BEFORE taking initial snapshot so no event is missed between connect and subscribe
    let mut bcast_rx = state.subscribe_snapshots();
    let initial = state.snapshot();
    if let Ok(json) = serde_json::to_string(&initial) {
        let _ = tx.send(Ok(Event::default().event("snapshot").data(json)));
    }

    tokio::spawn(async move {
        loop {
            match bcast_rx.recv().await {
                Ok(snap) => {
                    if let Ok(json) = serde_json::to_string(&snap) {
                        if tx
                            .send(Ok(Event::default().event("snapshot").data(json)))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    Sse::new(UnboundedReceiverStream::new(rx)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

async fn monitor_upsert_provider(
    State(state): State<Arc<AppState>>,
    Json(input): Json<UpsertProviderInput>,
) -> Result<Json<MonitorSnapshot>, (StatusCode, Json<serde_json::Value>)> {
    match state.providers.upsert(input) {
        Ok(_) => Ok(Json(state.broadcast_now())),
        Err(err) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err })),
        )),
    }
}

async fn monitor_delete_provider(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Json<MonitorSnapshot> {
    state.providers.delete(&slug);
    Json(state.broadcast_now())
}

async fn monitor_set_default_provider(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Json<MonitorSnapshot> {
    state.providers.set_default(&slug);
    Json(state.broadcast_now())
}

async fn monitor_stop_process(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<StopProcessPayload>,
) -> Result<Json<MonitorSnapshot>, (StatusCode, Json<serde_json::Value>)> {
    match state
        .os_probe
        .set_process_stopped(payload.pid, payload.stopped)
    {
        Ok(()) => Ok(Json(state.broadcast_now())),
        Err(err) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err })),
        )),
    }
}

async fn monitor_clear_traffic(State(state): State<Arc<AppState>>) -> Json<MonitorSnapshot> {
    state.traffic.clear();
    Json(state.broadcast_now())
}

async fn monitor_control_chain_hop(
    State(state): State<Arc<AppState>>,
    Json(action): Json<ChainHopAction>,
) -> Result<Json<MonitorSnapshot>, (StatusCode, Json<serde_json::Value>)> {
    match state.control_chain_hop(action) {
        Ok(snap) => Ok(Json(snap)),
        Err(err) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err })),
        )),
    }
}

async fn monitor_set_burst_fuse(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<BurstFuseConfigPayload>,
) -> Json<MonitorSnapshot> {
    Json(state.set_burst_fuse_config(payload.threshold_mb, payload.auto_freeze))
}

// ---------------- Transparent Pass-Through Proxy Handlers ----------------

async fn proxy_by_slug_root(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_slug_inner(state, &slug, "", method, uri, headers, body).await
}

async fn proxy_by_slug(
    State(state): State<Arc<AppState>>,
    Path((slug, rest)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_slug_inner(state, &slug, &rest, method, uri, headers, body).await
}

async fn proxy_slug_inner(
    state: Arc<AppState>,
    slug: &str,
    rest: &str,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(provider) = state.providers.find_by_slug(slug) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("Unknown or disabled provider slug: {}", slug)
            })),
        )
            .into_response();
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
    Path(rest): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let full_rest = format!("v1/{}", rest.trim_start_matches('/'));
    proxy_default_inner(state, &full_rest, method, uri, headers, body).await
}

async fn proxy_default_api(
    State(state): State<Arc<AppState>>,
    Path(rest): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let full_rest = format!("api/{}", rest.trim_start_matches('/'));
    proxy_default_inner(state, &full_rest, method, uri, headers, body).await
}

async fn proxy_default_inner(
    state: Arc<AppState>,
    full_rest: &str,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let display_path = format!("/{}", full_rest);

    if let Some(target_override) = headers
        .get("x-target-upstream")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
    {
        let target_url = build_target_url(target_override, full_rest, uri.query());
        return forward_transparent(
            state,
            "custom-header",
            "Custom Upstream",
            false,
            &target_url,
            &display_path,
            method,
            headers,
            body,
        )
        .await;
    }

    let provider = headers
        .get("x-provider")
        .and_then(|v| v.to_str().ok())
        .and_then(|slug| state.providers.find_by_slug(slug))
        .or_else(|| state.providers.default_provider());

    let Some(provider) = provider else {
        return (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "error": "No enabled default provider configured"
            })),
        )
            .into_response();
    };

    let target_url = build_target_url(&provider.upstream_url, full_rest, uri.query());
    forward_transparent(
        state,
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
    provider_slug: &str,
    provider_name: &str,
    block_on_secret: bool,
    target_url: &str,
    display_path: &str,
    method: Method,
    incoming_headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let req_bytes = body.len() as u64;
    let model = extract_model_name(&body);
    let flags = inspect_payload_flags(&body);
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
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Blocked by Lucent",
                "provider": provider_slug,
                "target": extract_host_from_url(target_url)
            })),
        )
            .into_response();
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
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Blocked by provider blockOnSecret policy",
                "provider": provider_slug,
                "flags": flags
            })),
        )
            .into_response();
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
        ) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_bytes());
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
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({
                    "error": format!("Upstream request failed: {}", err)
                })),
            )
                .into_response();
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

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<Bytes, std::io::Error>>();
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
                    if tx.send(Ok(chunk)).is_err() {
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
                    let _ = tx.send(Err(std::io::Error::other(err.to_string())));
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
        .body(Body::from_stream(UnboundedReceiverStream::new(rx)))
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
