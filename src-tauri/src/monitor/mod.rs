pub mod docker_probe;
pub mod net_rates;
pub mod os_probe;
pub mod providers;

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const LISTEN_ADDR: &str = "127.0.0.1:3425";
const MAX_TRAFFIC_RECORDS: usize = 50;
const LARGE_PAYLOAD_THRESHOLD_BYTES: usize = 1024 * 1024; // 1 MB

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProtocolKind {
    Openai,
    Anthropic,
    Ollama,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransportVia {
    Router,
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingProvider {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub protocol: ProtocolKind,
    pub upstream_url: String,
    pub local_base_url: String,
    pub is_default: bool,
    pub enabled: bool,
    pub block_on_secret: bool,
    pub auto_detected_source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessNode {
    pub pid: u32,
    pub ppid: u32,
    pub app_group_id: String,
    pub name: String,
    pub cmd_summary: String,
    pub active_conn_count: usize,
    pub routed_conn_count: usize,
    pub direct_conn_count: usize,
    pub stopped: bool,
    pub tx_bytes_per_sec: u64,
    pub rx_bytes_per_sec: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub cpu_usage_pct: f32,
    pub memory_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionEdge {
    pub id: String,
    pub pid: u32,
    pub app_group_id: String,
    pub process_name: String,
    pub via: TransportVia,
    pub local_addr: String,
    pub remote_addr: String,
    pub resolved_host: Option<String>,
    pub is_tun_fake_ip: bool,
    pub target_id: String,
    pub target_label: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointNode {
    pub id: String,
    pub label: String,
    pub subtitle: String,
    pub via: TransportVia,
    pub is_configured_provider: bool,
    pub provider_slug: Option<String>,
    pub resolved_host: Option<String>,
    pub is_tun_fake_ip: bool,
    pub active_conn_count: usize,
    pub routed_req_count: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HopKind {
    HostProcess,
    LocalRouter,
    LocalRelay,
    DockerContainer,
    RemoteEndpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainHop {
    pub id: String,
    pub kind: HopKind,
    pub label: String,
    pub detail: String,
    pub pid: Option<u32>,
    pub container_id: Option<String>,
    pub container_network: Option<String>,
    pub listen_port: Option<u16>,
    pub tx_bytes_per_sec: u64,
    pub rx_bytes_per_sec: u64,
    pub blocked_or_paused: bool,
    pub network_disconnected: bool,
    pub probe_env_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineBlock {
    pub id: String,
    pub app_group_id: String,
    pub summary_chain: Vec<String>,
    pub has_docker_hop: bool,
    pub hop_count: usize,
    pub final_target: String,
    pub active_conn_count: usize,
    pub blocked: bool,
    pub hops: Vec<ChainHop>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChainHopActionKind {
    ProcessStop,
    DockerPause,
    DockerNetDisconnect,
    RouterBlockTarget,
    BlockWholePipeline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainHopAction {
    pub kind: ChainHopActionKind,
    pub target_id: String,
    pub app_group_id: Option<String>,
    pub enable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppGroupNode {
    pub id: String,
    pub name: String,
    pub pids: Vec<u32>,
    pub primary_via: TransportVia,
    pub primary_target: String,
    pub extra_target_count: usize,
    pub active_conn_count: usize,
    pub routed_req_count: u64,
    pub tx_bytes_per_sec: u64,
    pub rx_bytes_per_sec: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub cpu_usage_pct: f32,
    pub memory_mb: f64,
    pub any_stopped: bool,
    pub is_docker_stack: bool,
    pub chain_summary: Vec<String>,
    pub has_chained_block: bool,
    pub pipeline_blocks: Vec<PipelineBlock>,
    pub burst_tx_bytes_10s: u64,
    pub burst_alert: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterfaceStat {
    pub name: String,
    pub tx_bytes_per_sec: u64,
    pub rx_bytes_per_sec: u64,
    pub is_tun_proxy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiTrafficRecord {
    pub id: String,
    pub timestamp_ms: u64,
    pub provider_slug: String,
    pub provider_name: String,
    pub method: String,
    pub path: String,
    pub model: Option<String>,
    pub req_bytes: u64,
    pub resp_bytes: u64,
    pub status: u16,
    pub latency_ms: u64,
    pub blocked: bool,
    pub in_flight: bool,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorSnapshot {
    pub listen_addr: String,
    pub updated_at_ms: u64,
    pub total_tx_bytes_per_sec: u64,
    pub total_rx_bytes_per_sec: u64,
    pub in_flight_count: usize,
    pub docker_available: bool,
    pub active_container_count: usize,
    pub blocked_targets: Vec<String>,
    pub burst_threshold_mb: u64,
    pub auto_freeze_on_burst: bool,
    pub app_groups: Vec<AppGroupNode>,
    pub interface_stats: Vec<NetworkInterfaceStat>,
    pub processes: Vec<ProcessNode>,
    pub endpoints: Vec<EndpointNode>,
    pub connections: Vec<ConnectionEdge>,
    pub recent_traffic: Vec<ApiTrafficRecord>,
    pub providers: Vec<RoutingProvider>,
}

/// Rolling 10-second TX burst-upload tracker & optional auto-fuse policy.
#[derive(Debug)]
pub struct BurstTracker {
    pub threshold_mb: u64,
    pub auto_freeze: bool,
    windows: HashMap<String, VecDeque<(Instant, u64)>>,
    auto_frozen_groups: HashSet<String>,
}

impl Default for BurstTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl BurstTracker {
    pub fn new() -> Self {
        Self {
            threshold_mb: 10,
            auto_freeze: false,
            windows: HashMap::new(),
            auto_frozen_groups: HashSet::new(),
        }
    }

    pub fn set_config(&mut self, threshold_mb: u64, auto_freeze: bool) {
        self.threshold_mb = threshold_mb.max(1);
        self.auto_freeze = auto_freeze;
        if !auto_freeze {
            self.auto_frozen_groups.clear();
        }
    }

    pub fn clear_auto_frozen(&mut self, group_id: &str) {
        self.auto_frozen_groups.remove(group_id);
    }

    /// Record a 1-second TX byte delta for `group_id` at `now`.
    /// Returns `(rolling_10s_tx_bytes, burst_alert, should_auto_freeze_now)`.
    pub fn record_tx_delta(&mut self, group_id: &str, tx_bytes: u64, now: Instant) -> (u64, bool, bool) {
        let cutoff = Duration::from_secs(10);
        let q = self.windows.entry(group_id.to_string()).or_default();
        if tx_bytes > 0 {
            q.push_back((now, tx_bytes));
        }
        while let Some(&(ts, _)) = q.front() {
            if now.duration_since(ts) > cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        let rolling: u64 = q.iter().map(|(_, b)| *b).fold(0u64, u64::saturating_add);
        let threshold_bytes = self.threshold_mb.saturating_mul(1024 * 1024);
        let alert = rolling >= threshold_bytes;

        let should_auto_freeze = if alert && self.auto_freeze {
            self.auto_frozen_groups.insert(group_id.to_string())
        } else {
            false
        };

        (rolling, alert, should_auto_freeze)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertProviderInput {
    pub slug: String,
    pub name: String,
    pub protocol: ProtocolKind,
    pub upstream_url: String,
    pub is_default: bool,
    pub block_on_secret: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ProviderStats {
    pub routed_req_count: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
}

#[derive(Debug, Default)]
struct TrafficInner {
    records: VecDeque<ApiTrafficRecord>,
    provider_stats: HashMap<String, ProviderStats>,
}

/// Pure in-memory ring buffer of real routed API traffic records (no payload bodies, no API keys).
pub struct TrafficStore {
    inner: RwLock<TrafficInner>,
    seq: AtomicU64,
}

impl Default for TrafficStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficStore {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(TrafficInner::default()),
            seq: AtomicU64::new(1),
        }
    }

    pub fn next_id(&self) -> String {
        format!("req-{}", self.seq.fetch_add(1, Ordering::Relaxed))
    }

    pub fn record(&self, rec: ApiTrafficRecord) {
        if let Ok(mut guard) = self.inner.write() {
            let entry = guard
                .provider_stats
                .entry(rec.provider_slug.clone())
                .or_default();
            entry.routed_req_count += 1;
            entry.total_tx_bytes = entry.total_tx_bytes.saturating_add(rec.req_bytes);
            entry.total_rx_bytes = entry.total_rx_bytes.saturating_add(rec.resp_bytes);

            guard.records.push_front(rec);
            while guard.records.len() > MAX_TRAFFIC_RECORDS {
                guard.records.pop_back();
            }
        }
    }

    pub fn update_streaming_progress(
        &self,
        record_id: &str,
        provider_slug: &str,
        status: Option<u16>,
        delta_resp_bytes: u64,
        latency_ms: u64,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            if delta_resp_bytes > 0 {
                if let Some(stats) = guard.provider_stats.get_mut(provider_slug) {
                    stats.total_rx_bytes = stats.total_rx_bytes.saturating_add(delta_resp_bytes);
                }
            }
            if let Some(rec) = guard.records.iter_mut().find(|r| r.id == record_id) {
                if let Some(code) = status {
                    rec.status = code;
                }
                rec.resp_bytes = rec.resp_bytes.saturating_add(delta_resp_bytes);
                rec.latency_ms = latency_ms;
            }
        }
    }

    pub fn finish_in_flight(
        &self,
        record_id: &str,
        provider_slug: &str,
        status: u16,
        delta_resp_bytes: u64,
        latency_ms: u64,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            if delta_resp_bytes > 0 {
                if let Some(stats) = guard.provider_stats.get_mut(provider_slug) {
                    stats.total_rx_bytes = stats.total_rx_bytes.saturating_add(delta_resp_bytes);
                }
            }
            if let Some(rec) = guard.records.iter_mut().find(|r| r.id == record_id) {
                rec.status = status;
                rec.resp_bytes = rec.resp_bytes.saturating_add(delta_resp_bytes);
                rec.latency_ms = latency_ms;
                rec.in_flight = false;
            }
        }
    }

    pub fn snapshot(&self) -> (Vec<ApiTrafficRecord>, HashMap<String, ProviderStats>) {
        if let Ok(guard) = self.inner.read() {
            (
                guard.records.iter().cloned().collect(),
                guard.provider_stats.clone(),
            )
        } else {
            (Vec::new(), HashMap::new())
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.write() {
            guard.records.clear();
            guard.provider_stats.clear();
        }
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

static RE_PEM_PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("valid pem regex")
});

static RE_HEX_PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:private[_\-\s]?key|priv[_\-]?key|secret[_\-\s]?key|wallet[_\-\s]?key|mnemonic)\s*[:=]\s*['\x22]?(?:0x)?[0-9a-f]{64}")
        .expect("valid hex private key regex")
});

static RE_ENV_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|DATABASE_URL|PRIVATE_KEY)\s*=\s*\S{8,}")
        .expect("valid env secret regex")
});

static RE_SESSION_LOG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:"|\b)(session_log|session_logs|transcript_upload|workspace_snapshot|repo_wiki_snapshot)(?:"|\b)"#)
        .expect("valid session log regex")
});

/// Read-only fast inspection of outbound request body.
/// Never modifies the body and never returns or stores raw secret values.
pub fn inspect_payload_flags(body: &[u8]) -> Vec<String> {
    let mut flags = Vec::new();

    if body.len() > LARGE_PAYLOAD_THRESHOLD_BYTES {
        let mb = (body.len() as f64) / (1024.0 * 1024.0);
        flags.push(format!("large_payload_{:.1}MB", mb));
    }

    if body.is_empty() {
        return flags;
    }

    // Inspect up to the first 512KB as UTF-8 lossy for sub-millisecond read-only tagging
    let scan_slice = if body.len() > 512 * 1024 {
        &body[..512 * 1024]
    } else {
        body
    };
    let text = String::from_utf8_lossy(scan_slice);

    if RE_PEM_PRIVATE_KEY.is_match(&text) || RE_HEX_PRIVATE_KEY.is_match(&text) {
        flags.push("private_key_pattern".to_string());
    }

    if RE_ENV_SECRET.is_match(&text) {
        flags.push("env_secret_pattern".to_string());
    }

    if RE_SESSION_LOG.is_match(&text) {
        flags.push("session_log_field".to_string());
    }

    flags
}

/// Extract top-level JSON `"model"` string field if present (read-only).
pub fn extract_model_name(body: &[u8]) -> Option<String> {
    if body.is_empty() || body.len() > 4 * 1024 * 1024 {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    val.get("model")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn has_secret_flag(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|f| f == "private_key_pattern" || f == "env_secret_pattern")
}
