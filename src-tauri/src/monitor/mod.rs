pub mod ai_destinations;
pub mod app_signatures;
pub mod audit;
pub mod cmd_timeout;
pub mod controls;
pub mod docker_probe;
pub mod errors;
pub mod libproc_probe;
pub mod net_rates;
pub mod os_probe;
pub mod providers;
pub mod secure_fs;

use regex::bytes::Regex as BytesRegex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const LISTEN_ADDR: &str = "127.0.0.1:3425";
pub const DEFAULT_AUTO_RESUME_SECS: u64 = 30;
const MAX_TRAFFIC_RECORDS: usize = 50;
const LARGE_PAYLOAD_THRESHOLD_BYTES: usize = 1024 * 1024; // 1 MB

fn default_auto_resume_secs() -> u64 {
    DEFAULT_AUTO_RESUME_SECS
}

#[derive(Debug, Clone)]
pub struct PeerRouteInfo {
    pub provider_slug: String,
    pub provider_name: String,
    pub upstream_host: String,
}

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
    /// Frozen by Lucent itself (manual pause or burst auto-freeze), as opposed to merely stopped
    /// at the OS level (e.g. Ctrl+Z in a terminal). App-level "Resume" only targets these.
    #[serde(default)]
    pub stopped_by_lucent: bool,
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
    #[serde(default)]
    pub router_target: Option<String>,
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
    /// Resume whatever the burst auto-freeze stopped for `app_group_id` (falls back to
    /// `target_id`) and clear its countdown; `enable` is ignored.
    ResumeAutoFrozen,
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
    #[serde(default)]
    pub auto_resume_remaining_secs: Option<u64>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformCapabilities {
    pub process_freeze_supported: bool,
    pub per_pid_net_rates_supported: bool,
    pub platform: String,
}

impl PlatformCapabilities {
    pub fn current() -> Self {
        Self {
            process_freeze_supported: cfg!(unix),
            per_pid_net_rates_supported: cfg!(target_os = "macos"),
            platform: std::env::consts::OS.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfMetrics {
    pub cpu_usage_pct: f32,
    pub memory_mb: f64,
    pub poll_interval_ms: u64,
    pub socket_probe_backend: String,
    pub window_visible: bool,
}

impl Default for SelfMetrics {
    fn default() -> Self {
        Self {
            cpu_usage_pct: 0.0,
            memory_mb: 0.0,
            poll_interval_ms: 1000,
            socket_probe_backend: if cfg!(target_os = "macos") {
                "libproc".to_string()
            } else if cfg!(target_os = "windows") {
                "netstat".to_string()
            } else {
                "lsof".to_string()
            },
            window_visible: true,
        }
    }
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
    #[serde(default = "default_auto_resume_secs")]
    pub auto_resume_secs: u64,
    #[serde(default = "PlatformCapabilities::current")]
    pub capabilities: PlatformCapabilities,
    #[serde(default)]
    pub self_metrics: SelfMetrics,
    pub app_groups: Vec<AppGroupNode>,
    pub interface_stats: Vec<NetworkInterfaceStat>,
    pub processes: Vec<ProcessNode>,
    pub endpoints: Vec<EndpointNode>,
    pub connections: Vec<ConnectionEdge>,
    pub recent_traffic: Vec<ApiTrafficRecord>,
    pub providers: Vec<RoutingProvider>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoFrozenTarget {
    Process(u32),
    Container(String),
}

/// Rolling 10-second TX burst-upload tracker & optional auto-fuse policy.
#[derive(Debug)]
pub struct BurstTracker {
    pub threshold_mb: u64,
    pub auto_freeze: bool,
    pub auto_resume_secs: u64,
    windows: HashMap<String, VecDeque<(Instant, u64)>>,
    auto_frozen_groups: HashSet<String>,
    auto_frozen_deadlines: HashMap<String, (AutoFrozenTarget, Instant)>,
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
            auto_resume_secs: DEFAULT_AUTO_RESUME_SECS,
            windows: HashMap::new(),
            auto_frozen_groups: HashSet::new(),
            auto_frozen_deadlines: HashMap::new(),
        }
    }

    pub fn set_config(&mut self, threshold_mb: u64, auto_freeze: bool) {
        self.threshold_mb = threshold_mb.max(1);
        self.auto_freeze = auto_freeze;
        if !auto_freeze {
            self.auto_frozen_groups.clear();
        }
    }

    pub fn set_auto_resume_secs(&mut self, secs: u64) {
        self.auto_resume_secs = secs;
        if secs == 0 {
            self.auto_frozen_deadlines.clear();
        }
    }

    pub fn register_auto_frozen_target(
        &mut self,
        group_id: &str,
        target: AutoFrozenTarget,
        now: Instant,
    ) {
        self.auto_frozen_groups.insert(group_id.to_string());
        if self.auto_resume_secs > 0 {
            let deadline = now + Duration::from_secs(self.auto_resume_secs);
            self.auto_frozen_deadlines
                .insert(group_id.to_string(), (target, deadline));
        } else {
            self.auto_frozen_deadlines.remove(group_id);
        }
    }

    pub fn take_due_auto_resumes(&mut self, now: Instant) -> Vec<(String, AutoFrozenTarget)> {
        let mut due_keys: Vec<String> = self
            .auto_frozen_deadlines
            .iter()
            .filter_map(|(gid, (_, deadline))| {
                if now >= *deadline {
                    Some(gid.clone())
                } else {
                    None
                }
            })
            .collect();
        due_keys.sort();

        let mut due = Vec::with_capacity(due_keys.len());
        for gid in due_keys {
            if let Some((target, _)) = self.auto_frozen_deadlines.remove(&gid) {
                self.windows.remove(&gid);
                self.auto_frozen_groups.remove(&gid);
                due.push((gid, target));
            }
        }
        due
    }

    pub fn remaining_auto_resume_secs(&self, group_id: &str, now: Instant) -> Option<u64> {
        let (_, deadline) = self.auto_frozen_deadlines.get(group_id)?;
        if now >= *deadline {
            Some(0)
        } else {
            let rem_ms = deadline.duration_since(now).as_millis() as u64;
            Some(rem_ms.div_ceil(1000))
        }
    }

    pub fn clear_auto_frozen(&mut self, group_id: &str) {
        self.auto_frozen_groups.remove(group_id);
        self.auto_frozen_deadlines.remove(group_id);
    }

    /// The process or container a burst auto-freeze stopped for `group_id` while its
    /// auto-resume countdown is pending.
    pub fn auto_frozen_target(&self, group_id: &str) -> Option<AutoFrozenTarget> {
        self.auto_frozen_deadlines
            .get(group_id)
            .map(|(target, _)| target.clone())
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

static RE_PEM_PRIVATE_KEY: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(r"(?-u)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("valid pem regex")
});

static RE_HEX_PRIVATE_KEY: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(r"(?i-u)(?:private[_\-\s]?key|priv[_\-]?key|secret[_\-\s]?key|wallet[_\-\s]?key)\s*[:=]\s*['\x22]?(?:0x)?[0-9a-f]{64}")
        .expect("valid hex private key regex")
});

static RE_ENV_SECRET: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(r"(?m-u)(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|DATABASE_URL|PRIVATE_KEY)\s*=\s*\S{8,}")
        .expect("valid env secret regex")
});

const SESSION_LOG_KEY_PATTERNS: &[&str] = &[
    "session_log",
    "session_logs",
    "transcript_upload",
    "workspace_snapshot",
    "repo_wiki_snapshot",
];

fn is_session_log_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SESSION_LOG_KEY_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopLevelJsonInfo {
    pub model: Option<String>,
    pub has_session_log_field: bool,
}

struct CowKey<'de>(Cow<'de, str>);

impl<'de> Deserialize<'de> for CowKey<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct CowKeyVisitor;
        impl<'de> serde::de::Visitor<'de> for CowKeyVisitor {
            type Value = CowKey<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object key string")
            }

            fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(CowKey(Cow::Borrowed(v)))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(CowKey(Cow::Owned(v.to_string())))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(CowKey(Cow::Owned(v)))
            }
        }
        deserializer.deserialize_str(CowKeyVisitor)
    }
}

/// Zero-DOM deserializer for `"model"`: captures trimmed non-empty strings and skips any other JSON value in O(1) heap.
struct MaybeModelString(Option<String>);

impl<'de> Deserialize<'de> for MaybeModelString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct MaybeModelVisitor;
        impl<'de> serde::de::Visitor<'de> for MaybeModelVisitor {
            type Value = MaybeModelString;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("any JSON value")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    Ok(MaybeModelString(None))
                } else {
                    Ok(MaybeModelString(Some(trimmed.to_string())))
                }
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                self.visit_str(&v)
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(MaybeModelString(None))
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(MaybeModelString(None))
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(MaybeModelString(None))
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(MaybeModelString(None))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(MaybeModelString(None))
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(MaybeModelString(None))
            }

            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<Self::Value, D2::Error> {
                let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
                Ok(MaybeModelString(None))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(MaybeModelString(None))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(MaybeModelString(None))
            }
        }
        deserializer.deserialize_any(MaybeModelVisitor)
    }
}

/// Streaming zero-DOM top-level JSON inspector (O(1) heap memory even on 64 MiB payloads).
/// Visits only root object keys and skips all nested values via `serde::de::IgnoredAny`.
pub fn inspect_top_level_json(body: &[u8]) -> TopLevelJsonInfo {
    let first_non_ws = body
        .iter()
        .copied()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    if first_non_ws != Some(b'{') {
        return TopLevelJsonInfo::default();
    }

    struct TopLevelVisitor;
    impl<'de> serde::de::Visitor<'de> for TopLevelVisitor {
        type Value = TopLevelJsonInfo;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a top-level JSON object")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut info = TopLevelJsonInfo::default();
            while let Some(key) = map.next_key::<CowKey<'de>>()? {
                let k = key.0.as_ref();
                if is_session_log_key(k) {
                    info.has_session_log_field = true;
                }
                if k == "model" {
                    let val = map.next_value::<MaybeModelString>()?;
                    if let Some(m) = val.0 {
                        info.model = Some(m);
                    }
                } else {
                    let _ = map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
            Ok(info)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(body);
    serde::Deserializer::deserialize_map(&mut de, TopLevelVisitor).unwrap_or_default()
}

/// Single-pass read-only inspection of outbound request body (full-body zero-copy regex + streaming top-level JSON).
/// Never modifies the body and never returns or stores raw secret values.
pub fn inspect_payload_all(body: &[u8]) -> (Option<String>, Vec<String>) {
    let mut flags = Vec::new();

    if body.len() > LARGE_PAYLOAD_THRESHOLD_BYTES {
        let mb = (body.len() as f64) / (1024.0 * 1024.0);
        flags.push(format!("large_payload_{:.1}MB", mb));
    }

    if body.is_empty() {
        return (None, flags);
    }

    if RE_PEM_PRIVATE_KEY.is_match(body) || RE_HEX_PRIVATE_KEY.is_match(body) {
        flags.push("private_key_pattern".to_string());
    }

    if RE_ENV_SECRET.is_match(body) {
        flags.push("env_secret_pattern".to_string());
    }

    let json_info = inspect_top_level_json(body);
    if json_info.has_session_log_field {
        flags.push("session_log_field".to_string());
    }

    (json_info.model, flags)
}

/// Read-only fast inspection of outbound request body.
/// Never modifies the body and never returns or stores raw secret values.
pub fn inspect_payload_flags(body: &[u8]) -> Vec<String> {
    inspect_payload_all(body).1
}

/// Extract top-level JSON `"model"` string field if present (read-only, streaming zero-DOM, no size cap).
pub fn extract_model_name(body: &[u8]) -> Option<String> {
    inspect_top_level_json(body).model
}

pub fn has_secret_flag(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|f| f == "private_key_pattern" || f == "env_secret_pattern")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_full_body_secret_scan_past_512kb_and_streaming_json_model() {
        // Place a PEM secret past 600 KiB and a model field at the end of a >4 MiB JSON body
        let padding = "a".repeat(600 * 1024);
        let body = format!(
            r#"{{"messages":[{{"role":"user","content":"{}-----BEGIN OPENSSH PRIVATE KEY----- session_log workspace_snapshot"}}],"model":"claude-sonnet-4"}}"#,
            padding
        );
        let (model, flags) = inspect_payload_all(body.as_bytes());
        assert_eq!(model.as_deref(), Some("claude-sonnet-4"));
        assert!(flags.contains(&"private_key_pattern".to_string()));
        // Mentions of session_log / workspace_snapshot inside messages must NOT trigger session_log_field
        assert!(!flags.contains(&"session_log_field".to_string()));
    }

    #[test]
    fn test_top_level_json_session_log_and_non_string_model() {
        let body = br#"{"model":{"id":"nested"},"dsh_session_log":[{"k":"v"}]}"#;
        let info = inspect_top_level_json(body);
        assert_eq!(info.model, None);
        assert!(info.has_session_log_field);

        let body2 = br#"{"model":123,"workspace_snapshot":true}"#;
        let (model2, flags2) = inspect_payload_all(body2);
        assert_eq!(model2, None);
        assert!(flags2.contains(&"session_log_field".to_string()));
    }

    #[test]
    fn test_burst_tracker_auto_resume_lifecycle() {
        let mut tracker = BurstTracker::new();
        assert_eq!(tracker.auto_resume_secs, DEFAULT_AUTO_RESUME_SECS);
        tracker.set_config(5, true);
        tracker.set_auto_resume_secs(30);

        let t0 = Instant::now();
        let (_, alert, should_freeze) =
            tracker.record_tx_delta("app:demo", 6 * 1024 * 1024, t0);
        assert!(alert);
        assert!(should_freeze);

        tracker.register_auto_frozen_target("app:demo", AutoFrozenTarget::Process(777), t0);
        assert_eq!(tracker.remaining_auto_resume_secs("app:demo", t0), Some(30));
        assert_eq!(
            tracker.remaining_auto_resume_secs("app:demo", t0 + Duration::from_secs(10)),
            Some(20)
        );
        assert!(tracker
            .take_due_auto_resumes(t0 + Duration::from_secs(29))
            .is_empty());

        let due = tracker.take_due_auto_resumes(t0 + Duration::from_secs(30));
        assert_eq!(
            due,
            vec![("app:demo".to_string(), AutoFrozenTarget::Process(777))]
        );
        assert_eq!(
            tracker.remaining_auto_resume_secs("app:demo", t0 + Duration::from_secs(30)),
            None
        );

        // Stale bytes were cleared on auto-resume so a small delta must not immediately re-trigger
        let (rolling, alert2, freeze2) =
            tracker.record_tx_delta("app:demo", 1024, t0 + Duration::from_secs(31));
        assert_eq!(rolling, 1024);
        assert!(!alert2);
        assert!(!freeze2);
    }
}
