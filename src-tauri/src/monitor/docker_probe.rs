use crate::monitor::cmd_timeout::run_command_with_timeout;
use crate::monitor::controls::{
    ControlJournal, DisconnectedNetworkRecord, PausedContainerRecord,
};
use crate::monitor::errors::DockerControlError;
use crate::monitor::now_ms;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const AI_CONTAINER_KEYWORDS: &[&str] = &[
    "one-api",
    "new-api",
    "litellm",
    "dify",
    "n8n",
    "ollama",
    "vllm",
    "open-webui",
    "openhands",
    "fastgpt",
    "searxng",
    "mcp",
    "qdrant",
    "milvus",
    "deepseek",
    "claude",
    "cursor",
];

const COMPANION_INFRA_KEYWORDS: &[&str] = &["redis", "postgres", "postgresql", "weaviate"];

const DOCKER_CACHE_TTL: Duration = Duration::from_secs(10);
const DOCKER_ERROR_BACKOFF: Duration = Duration::from_secs(15);
const DOCKER_TCP_CACHE_TTL: Duration = Duration::from_secs(60);

const DOCKER_PS_TIMEOUT: Duration = Duration::from_secs(2);
const DOCKER_INSPECT_TIMEOUT: Duration = Duration::from_secs(3);
const DOCKER_EXEC_TIMEOUT: Duration = Duration::from_secs(2);
const DOCKER_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerTcpConn {
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
}

#[derive(Debug, Clone)]
pub struct ContainerInfo {
    pub id: String,
    pub short_id: String,
    pub name: String,
    pub image: String,
    pub paused: bool,
    pub compose_project: Option<String>,
    /// host_port -> container_port
    pub host_ports: HashMap<u16, u16>,
    /// network_name -> ip_address
    pub networks: HashMap<String, String>,
    pub primary_network: Option<String>,
    pub primary_ip: Option<String>,
    pub is_ai_related: bool,
    pub active_tcp_conns: Vec<ContainerTcpConn>,
}

#[derive(Debug, Clone, Default)]
pub struct DockerSnapshot {
    pub available: bool,
    pub containers: Vec<ContainerInfo>,
    /// host_port -> container short_id
    pub host_port_to_container: HashMap<u16, String>,
    /// bridge_ip -> container short_id
    pub ip_to_container: HashMap<String, String>,
    /// container short_id -> index in `containers`
    pub by_id: HashMap<String, usize>,
}

struct DockerCache {
    last_refresh: Option<Instant>,
    backoff_until: Option<Instant>,
    snapshot: DockerSnapshot,
}

/// Validate and normalize a Docker container ID (stripping an optional `"docker:"` prefix).
/// Rejects empty strings, leading `-`, non-hex characters, or lengths outside `12..=64`.
pub fn validate_container_id(container_id: &str) -> Result<String, String> {
    let clean = container_id
        .strip_prefix("docker:")
        .unwrap_or(container_id)
        .trim();
    if clean.is_empty() {
        return Err("Invalid container ID: empty".to_string());
    }
    if clean.starts_with('-') {
        return Err(format!(
            "Invalid container ID '{}': must not start with '-'",
            clean
        ));
    }
    if clean.len() < 12 || clean.len() > 64 {
        return Err(format!(
            "Invalid container ID '{}': length must be between 12 and 64 hex characters",
            clean
        ));
    }
    if !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "Invalid container ID '{}': must contain only ASCII hex digits",
            clean
        ));
    }
    Ok(clean.to_ascii_lowercase())
}

/// Validate a Docker network name: must be non-empty, must not start with `-`,
/// and must only contain standard Docker identifier characters (`[A-Za-z0-9_.-]`).
pub fn validate_network_name(network_name: &str) -> Result<String, String> {
    let clean = network_name.trim();
    if clean.is_empty() {
        return Err("Invalid Docker network name: empty".to_string());
    }
    if clean.starts_with('-') {
        return Err(format!(
            "Invalid Docker network name '{}': must not start with '-'",
            clean
        ));
    }
    if !clean
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(format!(
            "Invalid Docker network name '{}': contains invalid characters",
            clean
        ));
    }
    Ok(clean.to_string())
}

fn container_matches_id(container: &ContainerInfo, clean_lower_id: &str) -> bool {
    container.short_id.eq_ignore_ascii_case(clean_lower_id)
        || container.id.eq_ignore_ascii_case(clean_lower_id)
        || container.id.to_ascii_lowercase().starts_with(clean_lower_id)
}

fn is_exec_unsupported(exit_code: Option<i32>, stderr: &str) -> bool {
    if matches!(exit_code, Some(126) | Some(127)) {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    lower.contains("not found")
        || lower.contains("no such file")
        || lower.contains("executable file not found")
}

/// Cross-platform Docker / OrbStack container & on-demand `/proc/net/tcp` probe.
/// Enforces hard timeouts on every CLI invocation, backs off on daemon stalls,
/// and journals pause/disconnect controls for crash recovery.
pub struct DockerProbe {
    docker_bin: Option<PathBuf>,
    cache: RwLock<DockerCache>,
    journal: Option<Arc<ControlJournal>>,
    /// Containers paused via Lucent (canonical 12-char lowercase short_id)
    paused_containers: RwLock<HashSet<String>>,
    /// container short_id -> original network name saved before disconnect so reconnect restores it cleanly
    disconnected_networks: RwLock<HashMap<String, String>>,
    /// On-demand `/proc/net/tcp` cache: container short_id -> (connections, fetched_at)
    tcp_cache: RwLock<HashMap<String, (Vec<ContainerTcpConn>, Instant)>>,
    /// Negative cache for distroless/scratch containers where `docker exec ... sh` is unsupported
    exec_unsupported: RwLock<HashSet<String>>,
}

impl Default for DockerProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl DockerProbe {
    pub fn new() -> Self {
        Self::with_journal(None)
    }

    pub fn with_journal(journal: Option<Arc<ControlJournal>>) -> Self {
        Self::with_binary_and_journal(find_docker_binary(), journal)
    }

    fn with_binary_and_journal(
        docker_bin: Option<PathBuf>,
        journal: Option<Arc<ControlJournal>>,
    ) -> Self {
        Self {
            docker_bin,
            cache: RwLock::new(DockerCache {
                last_refresh: None,
                backoff_until: None,
                snapshot: DockerSnapshot::default(),
            }),
            journal,
            paused_containers: RwLock::new(HashSet::new()),
            disconnected_networks: RwLock::new(HashMap::new()),
            tcp_cache: RwLock::new(HashMap::new()),
            exec_unsupported: RwLock::new(HashSet::new()),
        }
    }

    pub fn paused_set(&self) -> HashSet<String> {
        self.paused_containers
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn disconnected_set(&self) -> HashSet<String> {
        self.disconnected_networks
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Return cached Docker snapshot (refreshing at most every 10 seconds, or backing off 15 seconds on error/timeout).
    pub fn collect(&self, host_referenced_ports: &HashSet<u16>) -> DockerSnapshot {
        let Some(ref bin) = self.docker_bin else {
            return DockerSnapshot::default();
        };

        let now = Instant::now();
        if let Ok(guard) = self.cache.read() {
            if let Some(until) = guard.backoff_until {
                if now < until {
                    return guard.snapshot.clone();
                }
            }
            if let Some(ts) = guard.last_refresh {
                if now.saturating_duration_since(ts) < DOCKER_CACHE_TTL {
                    return guard.snapshot.clone();
                }
            }
        }

        let (fresh, failed) = self.refresh_now(bin, host_referenced_ports);
        let finished_at = Instant::now();
        if let Ok(mut guard) = self.cache.write() {
            guard.last_refresh = Some(finished_at);
            guard.backoff_until = if failed {
                Some(finished_at + DOCKER_ERROR_BACKOFF)
            } else {
                None
            };
            guard.snapshot = fresh.clone();
        }
        fresh
    }

    /// Force-invalidate cache (used after pause/unpause or network disconnect/connect).
    pub fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.cache.write() {
            guard.last_refresh = None;
            guard.backoff_until = None;
        }
    }

    fn ensure_snapshot_populated(&self) {
        let needs_init = self
            .cache
            .read()
            .map(|g| g.last_refresh.is_none())
            .unwrap_or(true);
        if needs_init {
            let _ = self.collect(&HashSet::new());
        }
    }

    fn resolve_in_snapshot(&self, clean_lower_id: &str) -> Option<ContainerInfo> {
        self.cache.read().ok().and_then(|g| {
            g.snapshot
                .containers
                .iter()
                .find(|c| container_matches_id(c, clean_lower_id))
                .cloned()
        })
    }

    /// Strictly on-demand `/proc/net/tcp` & `/proc/net/tcp6` probe via `docker exec` (2s timeout per container).
    /// Updates `tcp_cache` (60s TTL) and patches the cached `DockerSnapshot` in-place so `collect()`
    /// immediately reflects the fresh connections without forcing another `docker ps` / `inspect`.
    pub fn probe_container_tcp_on_demand(
        &self,
        container_ids: Option<&[String]>,
    ) -> Result<usize, DockerControlError> {
        let bin = self
            .docker_bin
            .as_ref()
            .ok_or(DockerControlError::NotInstalled)?;

        let need_refresh = self
            .cache
            .read()
            .map(|g| {
                g.last_refresh
                    .map(|ts| ts.elapsed() >= DOCKER_CACHE_TTL)
                    .unwrap_or(true)
            })
            .unwrap_or(true);

        let snapshot = if need_refresh {
            self.collect(&HashSet::new())
        } else {
            self.cache
                .read()
                .map(|g| g.snapshot.clone())
                .unwrap_or_default()
        };

        let mut targets: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        if let Some(ids) = container_ids.filter(|ids| !ids.is_empty()) {
            for raw_id in ids {
                let clean_id = validate_container_id(raw_id)
                    .map_err(|detail| DockerControlError::InvalidTarget { detail })?;
                let matched = snapshot
                    .containers
                    .iter()
                    .find(|c| container_matches_id(c, &clean_id))
                    .ok_or_else(|| DockerControlError::ContainerNotFound {
                        id: clean_id.clone(),
                    })?;
                if !matched.paused && seen.insert(matched.short_id.clone()) {
                    targets.push(matched.short_id.clone());
                }
            }
        } else {
            for c in &snapshot.containers {
                if c.is_ai_related && !c.paused && seen.insert(c.short_id.clone()) {
                    targets.push(c.short_id.clone());
                }
            }
        }

        let unsupported_snapshot: HashSet<String> = self
            .exec_unsupported
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        let mut probed_count = 0usize;
        let mut freshly_probed: Vec<(String, Vec<ContainerTcpConn>)> = Vec::new();

        for short_id in targets {
            if unsupported_snapshot.contains(&short_id) {
                continue;
            }
            match run_command_with_timeout(
                bin.as_os_str(),
                &[
                    "exec",
                    &short_id,
                    "sh",
                    "-c",
                    "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null || true",
                ],
                DOCKER_EXEC_TIMEOUT,
            ) {
                Ok(out) if out.status.success() => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    let conns = parse_proc_net_tcp(&text);
                    if let Ok(mut tcp_guard) = self.tcp_cache.write() {
                        tcp_guard.insert(short_id.clone(), (conns.clone(), Instant::now()));
                    }
                    freshly_probed.push((short_id, conns));
                    probed_count += 1;
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if is_exec_unsupported(out.status.code(), &stderr) {
                        tracing::debug!(
                            "Marking container {} as exec_unsupported (code={:?}): {}",
                            short_id,
                            out.status.code(),
                            stderr.trim()
                        );
                        if let Ok(mut guard) = self.exec_unsupported.write() {
                            guard.insert(short_id);
                        }
                    } else {
                        tracing::debug!(
                            "On-demand docker exec failed for {} (code={:?}): {}",
                            short_id,
                            out.status.code(),
                            stderr.trim()
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        "On-demand docker exec timed out/failed for {}: {}",
                        short_id,
                        err
                    );
                }
            }
        }

        if !freshly_probed.is_empty() {
            if let Ok(mut cache_guard) = self.cache.write() {
                for (short_id, conns) in freshly_probed {
                    if let Some(&idx) = cache_guard.snapshot.by_id.get(&short_id) {
                        if let Some(c) = cache_guard.snapshot.containers.get_mut(idx) {
                            c.active_tcp_conns = conns;
                        }
                    }
                }
            }
        }

        Ok(probed_count)
    }

    /// Pause or unpause a Docker container (`docker pause` / `docker unpause`) with strict ID validation,
    /// 5s timeout, and WAL write-ahead journaling.
    pub fn pause_container(
        &self,
        container_id: &str,
        pause: bool,
    ) -> Result<(), DockerControlError> {
        self.pause_container_inner(container_id, pause, false)
    }

    /// Pause a Docker container as an automatic burst-fuse action (`auto_frozen: true` in WAL).
    pub fn pause_container_auto(&self, container_id: &str) -> Result<(), DockerControlError> {
        self.pause_container_inner(container_id, true, true)
    }

    fn pause_container_inner(
        &self,
        container_id: &str,
        pause: bool,
        auto_frozen: bool,
    ) -> Result<(), DockerControlError> {
        let clean_id = validate_container_id(container_id)
            .map_err(|detail| DockerControlError::InvalidTarget { detail })?;
        let bin = self
            .docker_bin
            .as_ref()
            .ok_or(DockerControlError::NotInstalled)?;

        self.ensure_snapshot_populated();
        let matched = self.resolve_in_snapshot(&clean_id);
        let canonical_id = matched
            .as_ref()
            .map(|c| c.short_id.to_ascii_lowercase())
            .unwrap_or_else(|| clean_id[..12].to_string());

        if pause {
            if matched.is_none() {
                return Err(DockerControlError::ContainerNotFound { id: clean_id });
            }

            if let Some(ref journal) = self.journal {
                journal.record_paused_container(PausedContainerRecord {
                    container_id: canonical_id.clone(),
                    auto_frozen,
                    paused_at_ms: now_ms(),
                });
            }

            let output = match run_command_with_timeout(
                bin.as_os_str(),
                &["pause", &canonical_id],
                DOCKER_CONTROL_TIMEOUT,
            ) {
                Ok(out) => out,
                Err(err) => {
                    if let Some(ref journal) = self.journal {
                        journal.remove_paused_container(&canonical_id);
                    }
                    return Err(DockerControlError::from_spawn_or_timeout(
                        "docker pause",
                        err,
                    ));
                }
            };

            if !output.status.success() {
                if let Some(ref journal) = self.journal {
                    journal.remove_paused_container(&canonical_id);
                }
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                return Err(DockerControlError::from_cli_stderr("docker pause", &stderr));
            }

            if let Ok(mut guard) = self.paused_containers.write() {
                guard.insert(canonical_id);
            }
        } else {
            let is_tracked = self
                .paused_containers
                .read()
                .map(|g| g.contains(&canonical_id))
                .unwrap_or(false);
            if matched.is_none() && !is_tracked {
                return Err(DockerControlError::ContainerNotFound { id: clean_id });
            }

            let output = run_command_with_timeout(
                bin.as_os_str(),
                &["unpause", &canonical_id],
                DOCKER_CONTROL_TIMEOUT,
            )
            .map_err(|e| DockerControlError::from_spawn_or_timeout("docker unpause", e))?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                return Err(DockerControlError::from_cli_stderr(
                    "docker unpause",
                    &stderr,
                ));
            }

            if let Ok(mut guard) = self.paused_containers.write() {
                guard.remove(&canonical_id);
            }
            if let Some(ref journal) = self.journal {
                journal.remove_paused_container(&canonical_id);
            }
        }

        self.invalidate_cache();
        Ok(())
    }

    /// Disconnect or reconnect a Docker container's primary network (`docker network disconnect/connect`)
    /// with strict ID & network validation, 5s timeout, and WAL write-ahead journaling.
    pub fn set_network_disconnected(
        &self,
        container_id: &str,
        disconnect: bool,
    ) -> Result<(), DockerControlError> {
        let clean_id = validate_container_id(container_id)
            .map_err(|detail| DockerControlError::InvalidTarget { detail })?;
        let bin = self
            .docker_bin
            .as_ref()
            .ok_or(DockerControlError::NotInstalled)?;

        self.ensure_snapshot_populated();
        let matched = self.resolve_in_snapshot(&clean_id);
        let canonical_id = matched
            .as_ref()
            .map(|c| c.short_id.to_ascii_lowercase())
            .unwrap_or_else(|| clean_id[..12].to_string());

        if disconnect {
            let Some(info) = matched else {
                return Err(DockerControlError::ContainerNotFound { id: clean_id });
            };

            let raw_net_name = info
                .primary_network
                .unwrap_or_else(|| "bridge".to_string());
            let net_name = validate_network_name(&raw_net_name)
                .map_err(|detail| DockerControlError::InvalidTarget { detail })?;

            if let Some(ref journal) = self.journal {
                journal.record_disconnected_network(DisconnectedNetworkRecord {
                    container_id: canonical_id.clone(),
                    network_name: net_name.clone(),
                    disconnected_at_ms: now_ms(),
                });
            }

            let output = match run_command_with_timeout(
                bin.as_os_str(),
                &["network", "disconnect", &net_name, &canonical_id],
                DOCKER_CONTROL_TIMEOUT,
            ) {
                Ok(out) => out,
                Err(err) => {
                    if let Some(ref journal) = self.journal {
                        journal.remove_disconnected_network(&canonical_id);
                    }
                    return Err(DockerControlError::from_spawn_or_timeout(
                        "docker network disconnect",
                        err,
                    ));
                }
            };

            if !output.status.success() {
                if let Some(ref journal) = self.journal {
                    journal.remove_disconnected_network(&canonical_id);
                }
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                return Err(DockerControlError::from_cli_stderr(
                    "docker network disconnect",
                    &stderr,
                ));
            }

            if let Ok(mut guard) = self.disconnected_networks.write() {
                guard.insert(canonical_id, net_name);
            }
        } else {
            let tracked_net = self
                .disconnected_networks
                .read()
                .ok()
                .and_then(|g| g.get(&canonical_id).cloned());
            if matched.is_none() && tracked_net.is_none() {
                return Err(DockerControlError::ContainerNotFound { id: clean_id });
            }

            let raw_net_name = tracked_net.unwrap_or_else(|| "bridge".to_string());
            let net_name = validate_network_name(&raw_net_name)
                .map_err(|detail| DockerControlError::InvalidTarget { detail })?;

            let output = run_command_with_timeout(
                bin.as_os_str(),
                &["network", "connect", &net_name, &canonical_id],
                DOCKER_CONTROL_TIMEOUT,
            )
            .map_err(|e| {
                DockerControlError::from_spawn_or_timeout("docker network connect", e)
            })?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                return Err(DockerControlError::from_cli_stderr(
                    "docker network connect",
                    &stderr,
                ));
            }

            if let Ok(mut guard) = self.disconnected_networks.write() {
                guard.remove(&canonical_id);
            }
            if let Some(ref journal) = self.journal {
                journal.remove_disconnected_network(&canonical_id);
            }
        }

        self.invalidate_cache();
        Ok(())
    }

    /// Restore all containers paused or disconnected by this Lucent instance (e.g. on graceful shutdown).
    /// Removes a record from the WAL journal ONLY when restoration succeeds or is confirmed already resolved;
    /// failed/timed-out restorations remain persisted on disk so the next startup can recover them.
    pub fn restore_all_controls(&self) {
        let paused_ids: Vec<String> = self
            .paused_containers
            .write()
            .map(|mut g| g.drain().collect())
            .unwrap_or_default();
        let disconnected: Vec<(String, String)> = self
            .disconnected_networks
            .write()
            .map(|mut g| g.drain().collect())
            .unwrap_or_default();

        if paused_ids.is_empty() && disconnected.is_empty() {
            return;
        }

        let Some(ref bin) = self.docker_bin else {
            tracing::warn!(
                "Cannot restore {} paused containers and {} disconnected networks: Docker binary not found; preserving WAL records",
                paused_ids.len(),
                disconnected.len()
            );
            if let Ok(mut guard) = self.paused_containers.write() {
                for cid in paused_ids {
                    guard.insert(cid);
                }
            }
            if let Ok(mut guard) = self.disconnected_networks.write() {
                for (cid, net) in disconnected {
                    guard.insert(cid, net);
                }
            }
            return;
        };

        let mut failed_paused: Vec<String> = Vec::new();
        for cid in paused_ids {
            let mut resolved = false;
            match validate_container_id(&cid) {
                Ok(clean_id) => {
                    match run_command_with_timeout(
                        bin.as_os_str(),
                        &["unpause", &clean_id],
                        DOCKER_CONTROL_TIMEOUT,
                    ) {
                        Ok(out) if out.status.success() => {
                            resolved = true;
                            tracing::info!("Restored paused Docker container {}", clean_id);
                        }
                        Ok(out) => {
                            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                            if is_docker_unpause_already_resolved(&stderr) {
                                resolved = true;
                                tracing::info!(
                                    "Docker container {} already unpaused or removed ({})",
                                    clean_id,
                                    stderr
                                );
                            } else {
                                tracing::warn!(
                                    "Failed to unpause Docker container {} during restore (retaining WAL): {}",
                                    clean_id,
                                    stderr
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Timed out/failed unpausing Docker container {} during restore (retaining WAL): {}",
                                clean_id,
                                err
                            );
                        }
                    }
                }
                Err(err) => {
                    resolved = true;
                    tracing::warn!("Skipping invalid paused container ID '{}': {}", cid, err);
                }
            }
            if resolved {
                if let Some(ref journal) = self.journal {
                    journal.remove_paused_container(&cid);
                }
            } else {
                failed_paused.push(cid);
            }
        }

        let mut failed_disconnected: Vec<(String, String)> = Vec::new();
        for (cid, net_name) in disconnected {
            let mut resolved = false;
            match (validate_container_id(&cid), validate_network_name(&net_name)) {
                (Ok(clean_id), Ok(clean_net)) => {
                    match run_command_with_timeout(
                        bin.as_os_str(),
                        &["network", "connect", &clean_net, &clean_id],
                        DOCKER_CONTROL_TIMEOUT,
                    ) {
                        Ok(out) if out.status.success() => {
                            resolved = true;
                            tracing::info!(
                                "Reconnected Docker container {} to network {}",
                                clean_id,
                                clean_net
                            );
                        }
                        Ok(out) => {
                            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                            if is_docker_connect_already_resolved(&stderr) {
                                resolved = true;
                                tracing::info!(
                                    "Docker container {} already connected to {} or removed ({})",
                                    clean_id,
                                    clean_net,
                                    stderr
                                );
                            } else {
                                tracing::warn!(
                                    "Failed to reconnect Docker container {} to {} during restore (retaining WAL): {}",
                                    clean_id,
                                    clean_net,
                                    stderr
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Timed out/failed reconnecting Docker container {} to {} during restore (retaining WAL): {}",
                                clean_id,
                                clean_net,
                                err
                            );
                        }
                    }
                }
                (id_res, net_res) => {
                    resolved = true;
                    tracing::warn!(
                        "Skipping invalid disconnected network record during restore ({:?}, {:?})",
                        id_res,
                        net_res
                    );
                }
            }
            if resolved {
                if let Some(ref journal) = self.journal {
                    journal.remove_disconnected_network(&cid);
                }
            } else {
                failed_disconnected.push((cid, net_name));
            }
        }

        if !failed_paused.is_empty() {
            if let Ok(mut guard) = self.paused_containers.write() {
                for cid in failed_paused {
                    guard.insert(cid);
                }
            }
        }
        if !failed_disconnected.is_empty() {
            if let Ok(mut guard) = self.disconnected_networks.write() {
                for (cid, net) in failed_disconnected {
                    guard.insert(cid, net);
                }
            }
        }

        self.invalidate_cache();
    }

    /// Deadlock-free emergency restore for fatal panic hooks.
    /// Independently falls back to the disk WAL for whichever in-memory lock is contended (`WouldBlock`),
    /// uses a bounded 2s timeout per command, and intentionally leaves the WAL file intact for next-startup verification.
    pub fn try_restore_controls_nonblocking(&self) {
        let mut disk_cache: Option<Option<crate::monitor::controls::PersistedControls>> = None;

        let paused_ids: Vec<String> = match self.paused_containers.try_write() {
            Ok(mut g) => g.drain().collect(),
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner().drain().collect(),
            Err(std::sync::TryLockError::WouldBlock) => disk_cache
                .get_or_insert_with(|| {
                    self.journal
                        .as_ref()
                        .and_then(|j| j.read_disk_for_emergency())
                })
                .as_ref()
                .map(|disk| {
                    disk.paused_containers
                        .iter()
                        .map(|r| r.container_id.clone())
                        .collect()
                })
                .unwrap_or_default(),
        };

        let disconnected: Vec<(String, String)> = match self.disconnected_networks.try_write() {
            Ok(mut g) => g.drain().collect(),
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner().drain().collect(),
            Err(std::sync::TryLockError::WouldBlock) => disk_cache
                .get_or_insert_with(|| {
                    self.journal
                        .as_ref()
                        .and_then(|j| j.read_disk_for_emergency())
                })
                .as_ref()
                .map(|disk| {
                    disk.disconnected_networks
                        .iter()
                        .map(|r| (r.container_id.clone(), r.network_name.clone()))
                        .collect()
                })
                .unwrap_or_default(),
        };

        if paused_ids.is_empty() && disconnected.is_empty() {
            return;
        }

        let Some(ref bin) = self.docker_bin else {
            return;
        };

        let emergency_timeout = Duration::from_secs(2);
        for cid in paused_ids {
            if let Ok(clean_id) = validate_container_id(&cid) {
                let _ = run_command_with_timeout(
                    bin.as_os_str(),
                    &["unpause", &clean_id],
                    emergency_timeout,
                );
            }
        }
        for (cid, net_name) in disconnected {
            if let (Ok(clean_id), Ok(clean_net)) =
                (validate_container_id(&cid), validate_network_name(&net_name))
            {
                let _ = run_command_with_timeout(
                    bin.as_os_str(),
                    &["network", "connect", &clean_net, &clean_id],
                    emergency_timeout,
                );
            }
        }
    }

    /// Startup/deferred crash recovery: unpause and reconnect containers recorded in a stale `ControlJournal` WAL.
    /// Returns `(remaining_paused, remaining_disconnected)` containing ONLY records that failed (e.g. Docker daemon
    /// not yet running or command timed out) so callers preserve them in the WAL and retry when Docker becomes available.
    pub fn recover_from_records(
        &self,
        paused: &[PausedContainerRecord],
        disconnected: &[DisconnectedNetworkRecord],
    ) -> (Vec<PausedContainerRecord>, Vec<DisconnectedNetworkRecord>) {
        if paused.is_empty() && disconnected.is_empty() {
            return (Vec::new(), Vec::new());
        }

        let Some(ref bin) = self.docker_bin else {
            tracing::warn!(
                "Deferring Docker WAL recovery ({} paused, {} disconnected): Docker binary not found",
                paused.len(),
                disconnected.len()
            );
            return (paused.to_vec(), disconnected.to_vec());
        };

        let mut remaining_paused = Vec::new();
        for rec in paused {
            match validate_container_id(&rec.container_id) {
                Ok(clean_id) => {
                    match run_command_with_timeout(
                        bin.as_os_str(),
                        &["unpause", &clean_id],
                        DOCKER_CONTROL_TIMEOUT,
                    ) {
                        Ok(out) if out.status.success() => {
                            tracing::info!(
                                "Recovered stale paused Docker container {} (auto_frozen={})",
                                clean_id,
                                rec.auto_frozen
                            );
                        }
                        Ok(out) => {
                            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                            if is_docker_unpause_already_resolved(&stderr) {
                                tracing::info!(
                                    "Stale paused container {} already unpaused or removed ({})",
                                    clean_id,
                                    stderr
                                );
                            } else {
                                tracing::warn!(
                                    "Docker WAL recovery unpause failed for {} (retaining for retry): {}",
                                    clean_id,
                                    stderr
                                );
                                remaining_paused.push(rec.clone());
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Docker WAL recovery unpause timed out/failed for {} (retaining for retry): {}",
                                clean_id,
                                err
                            );
                            remaining_paused.push(rec.clone());
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        "Skipping invalid paused container record '{}' in WAL recovery: {}",
                        rec.container_id,
                        err
                    );
                }
            }
        }

        let mut remaining_disconnected = Vec::new();
        for rec in disconnected {
            match (
                validate_container_id(&rec.container_id),
                validate_network_name(&rec.network_name),
            ) {
                (Ok(clean_id), Ok(clean_net)) => {
                    match run_command_with_timeout(
                        bin.as_os_str(),
                        &["network", "connect", &clean_net, &clean_id],
                        DOCKER_CONTROL_TIMEOUT,
                    ) {
                        Ok(out) if out.status.success() => {
                            tracing::info!(
                                "Recovered stale disconnected Docker container {} on network {}",
                                clean_id,
                                clean_net
                            );
                        }
                        Ok(out) => {
                            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                            if is_docker_connect_already_resolved(&stderr) {
                                tracing::info!(
                                    "Stale disconnected container {} already connected to {} or removed ({})",
                                    clean_id,
                                    clean_net,
                                    stderr
                                );
                            } else {
                                tracing::warn!(
                                    "Docker WAL recovery network connect failed for {} on {} (retaining for retry): {}",
                                    clean_id,
                                    clean_net,
                                    stderr
                                );
                                remaining_disconnected.push(rec.clone());
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Docker WAL recovery network connect timed out/failed for {} on {} (retaining for retry): {}",
                                clean_id,
                                clean_net,
                                err
                            );
                            remaining_disconnected.push(rec.clone());
                        }
                    }
                }
                (id_res, net_res) => {
                    tracing::warn!(
                        "Skipping invalid disconnected network record in WAL recovery ({:?}, {:?})",
                        id_res,
                        net_res
                    );
                }
            }
        }

        self.invalidate_cache();
        (remaining_paused, remaining_disconnected)
    }

    /// Background refresh: ONLY runs `docker ps -q --no-trunc` (2s timeout) + batched `docker inspect` (3s timeout).
    /// Never runs `docker exec`; merges fresh (< 60s) on-demand `tcp_cache` entries and prunes dead containers.
    /// Returns `(snapshot, failed)` where `failed == true` triggers `DOCKER_ERROR_BACKOFF`.
    fn refresh_now(
        &self,
        bin: &Path,
        host_referenced_ports: &HashSet<u16>,
    ) -> (DockerSnapshot, bool) {
        // 1. Single fast `docker ps -q --no-trunc` call with strict 2s timeout
        let ps_out = match run_command_with_timeout(
            bin.as_os_str(),
            &["ps", "-q", "--no-trunc"],
            DOCKER_PS_TIMEOUT,
        ) {
            Ok(out) if out.status.success() => out,
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                tracing::debug!("docker ps exited non-zero (entering backoff): {}", stderr);
                return (DockerSnapshot::default(), true);
            }
            Err(err) => {
                tracing::warn!("docker ps failed/timed out (entering backoff): {}", err);
                return (DockerSnapshot::default(), true);
            }
        };

        let ids: Vec<String> = String::from_utf8_lossy(&ps_out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();

        if ids.is_empty() {
            if let Ok(mut tcp_guard) = self.tcp_cache.write() {
                tcp_guard.clear();
            }
            if let Ok(mut exec_guard) = self.exec_unsupported.write() {
                exec_guard.clear();
            }
            return (
                DockerSnapshot {
                    available: true,
                    ..Default::default()
                },
                false,
            );
        }

        // 2. Single batched `docker inspect` for all active containers with strict 3s timeout
        let mut inspect_args: Vec<&str> = Vec::with_capacity(ids.len() + 1);
        inspect_args.push("inspect");
        inspect_args.extend(ids.iter().map(String::as_str));

        let inspect_out = match run_command_with_timeout(
            bin.as_os_str(),
            &inspect_args,
            DOCKER_INSPECT_TIMEOUT,
        ) {
            Ok(out) if out.status.success() => out,
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                tracing::warn!(
                    "docker inspect exited non-zero (entering backoff): {}",
                    stderr
                );
                return (DockerSnapshot::default(), true);
            }
            Err(err) => {
                tracing::warn!(
                    "docker inspect failed/timed out (entering backoff): {}",
                    err
                );
                return (DockerSnapshot::default(), true);
            }
        };

        let raw_list: Vec<DockerInspectEntry> =
            serde_json::from_slice(&inspect_out.stdout).unwrap_or_default();

        let mut containers = Vec::with_capacity(raw_list.len());
        let mut ai_compose_projects: HashSet<String> = HashSet::new();

        for entry in raw_list {
            let short_id = entry
                .id
                .chars()
                .take(12)
                .collect::<String>()
                .to_ascii_lowercase();
            let name = entry.name.trim_start_matches('/').to_string();
            let image = entry.config.image.clone();
            let compose_project = entry
                .config
                .labels
                .get("com.docker.compose.project")
                .cloned();

            let mut host_ports = HashMap::new();
            for (cport_key, bindings_opt) in &entry.network_settings.ports {
                let container_port = cport_key
                    .split('/')
                    .next()
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
                if let Some(bindings) = bindings_opt {
                    for b in bindings {
                        if let Ok(hp) = b.host_port.parse::<u16>() {
                            host_ports.insert(hp, container_port);
                        }
                    }
                }
            }

            let mut networks = HashMap::new();
            let mut primary_network = None;
            let mut primary_ip = None;
            for (net_name, net_cfg) in &entry.network_settings.networks {
                if !net_cfg.ip_address.is_empty() {
                    if primary_network.is_none() {
                        primary_network = Some(net_name.clone());
                        primary_ip = Some(net_cfg.ip_address.clone());
                    }
                    networks.insert(net_name.clone(), net_cfg.ip_address.clone());
                } else if primary_network.is_none() {
                    primary_network = Some(net_name.clone());
                }
            }

            let is_direct_ai = matches_ai_container(&name, &image)
                || host_ports
                    .keys()
                    .any(|p| host_referenced_ports.contains(p));
            if is_direct_ai {
                if let Some(ref proj) = compose_project {
                    ai_compose_projects.insert(proj.clone());
                }
            }

            containers.push(ContainerInfo {
                id: entry.id,
                short_id,
                name,
                image,
                paused: entry.state.paused,
                compose_project,
                host_ports,
                networks,
                primary_network,
                primary_ip,
                is_ai_related: is_direct_ai,
                active_tcp_conns: Vec::new(),
            });
        }

        // Promote companion containers (redis/postgres/etc.) in the same Compose project as an AI container
        for c in &mut containers {
            if !c.is_ai_related {
                if let Some(ref proj) = c.compose_project {
                    if ai_compose_projects.contains(proj)
                        || is_companion_infra(&c.name, &c.image)
                            && ai_compose_projects.contains(proj)
                    {
                        c.is_ai_related = true;
                    }
                }
            }
        }

        // Merge fresh (< 60s) on-demand TCP cache entries & prune dead container IDs (NO background docker exec)
        let now = Instant::now();
        let live_short_ids: HashSet<String> =
            containers.iter().map(|c| c.short_id.clone()).collect();

        if let Ok(mut exec_guard) = self.exec_unsupported.write() {
            exec_guard.retain(|cid| live_short_ids.contains(cid));
        }
        if let Ok(mut tcp_guard) = self.tcp_cache.write() {
            tcp_guard.retain(|cid, (_, ts)| {
                live_short_ids.contains(cid)
                    && now.saturating_duration_since(*ts) < DOCKER_TCP_CACHE_TTL
            });
            for c in &mut containers {
                if let Some((conns, _)) = tcp_guard.get(&c.short_id) {
                    c.active_tcp_conns = conns.clone();
                }
            }
        }

        let mut host_port_to_container = HashMap::new();
        let mut ip_to_container = HashMap::new();
        let mut by_id = HashMap::new();

        for (idx, c) in containers.iter().enumerate() {
            by_id.insert(c.short_id.clone(), idx);
            for &hp in c.host_ports.keys() {
                host_port_to_container.insert(hp, c.short_id.clone());
            }
            for ip in c.networks.values() {
                ip_to_container.insert(ip.clone(), c.short_id.clone());
            }
        }

        (
            DockerSnapshot {
                available: true,
                containers,
                host_port_to_container,
                ip_to_container,
                by_id,
            },
            false,
        )
    }
}

fn find_docker_binary() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("/opt/homebrew/bin/docker"),
        PathBuf::from("/usr/local/bin/docker"),
        PathBuf::from("/usr/bin/docker"),
    ];
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".orbstack/xbin/docker"));
        candidates.push(home.join(".rd/bin/docker"));
    }
    for path in candidates {
        if path.is_file() {
            return Some(path);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        return find_docker_in_path_var(&path_var);
    }
    None
}

fn find_docker_in_path_var(path_var: &OsStr) -> Option<PathBuf> {
    #[cfg(windows)]
    let names: &[&str] = &["docker.exe", "docker"];
    #[cfg(not(windows))]
    let names: &[&str] = &["docker"];

    for dir in std::env::split_paths(path_var) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn matches_ai_container(name: &str, image: &str) -> bool {
    let ln = name.to_lowercase();
    let li = image.to_lowercase();
    AI_CONTAINER_KEYWORDS
        .iter()
        .any(|kw| ln.contains(kw) || li.contains(kw))
}

fn is_companion_infra(name: &str, image: &str) -> bool {
    let ln = name.to_lowercase();
    let li = image.to_lowercase();
    COMPANION_INFRA_KEYWORDS
        .iter()
        .any(|kw| ln.contains(kw) || li.contains(kw))
}

/// Pure deterministic Linux `/proc/net/tcp` & `/proc/net/tcp6` parser.
/// Parses little-endian hexadecimal IPv4 (`030012AC:1389` -> `172.18.0.3:5001`) and IPv6 addresses,
/// retaining strictly `st == 01` (`ESTABLISHED`) outbound/peer sockets.
pub fn parse_proc_net_tcp(content: &str) -> Vec<ContainerTcpConn> {
    let mut conns = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[0] == "sl" {
            continue;
        }
        let state = cols[3];
        // 01 = TCP_ESTABLISHED
        if state != "01" {
            continue;
        }
        let Some((local_ip, local_port)) = parse_hex_ip_port(cols[1]) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_hex_ip_port(cols[2]) else {
            continue;
        };
        if remote_ip
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback() || ip.is_unspecified())
            .unwrap_or(false)
        {
            continue;
        }
        conns.push(ContainerTcpConn {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
        });
    }
    conns
}

fn is_docker_unpause_already_resolved(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such container")
        || lower.contains("is not paused")
        || lower.contains("is not running")
}

fn is_docker_connect_already_resolved(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such container")
        || lower.contains("no such network")
        || (lower.contains("network") && lower.contains("not found"))
        || (lower.contains("container") && lower.contains("not found"))
        || lower.contains("already exists in network")
        || lower.contains("already attached")
}

fn parse_hex_ip_port(hex_pair: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex_pair.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if ip_hex.len() == 8 && ip_hex.is_ascii() {
        // IPv4 little-endian 32-bit hex (e.g. 030012AC -> 172.18.0.3)
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let bytes = raw.to_le_bytes();
        let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
        return Some((ip.to_string(), port));
    }

    if ip_hex.len() == 32 && ip_hex.is_ascii() {
        // IPv6: four 32-bit little-endian words (strictly ASCII-checked to prevent UTF-8 slice panics)
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            let le = word.to_le_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&le);
        }
        let v6 = Ipv6Addr::from(bytes);
        if let Some(mapped_v4) = v6.to_ipv4_mapped() {
            return Some((mapped_v4.to_string(), port));
        }
        return Some((v6.to_string(), port));
    }

    None
}

// ---------------- `docker inspect` JSON Deserialization ----------------

#[derive(Debug, Deserialize)]
struct DockerInspectEntry {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "State")]
    state: DockerState,
    #[serde(rename = "Config")]
    config: DockerConfig,
    #[serde(rename = "NetworkSettings")]
    network_settings: DockerNetworkSettings,
}

#[derive(Debug, Deserialize, Default)]
struct DockerState {
    #[serde(rename = "Paused", default)]
    paused: bool,
}

#[derive(Debug, Deserialize, Default)]
struct DockerConfig {
    #[serde(rename = "Image", default)]
    image: String,
    #[serde(rename = "Labels", default)]
    labels: HashMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
struct DockerNetworkSettings {
    #[serde(rename = "Ports", default)]
    ports: HashMap<String, Option<Vec<DockerPortBinding>>>,
    #[serde(rename = "Networks", default)]
    networks: HashMap<String, DockerNetworkEndpoint>,
}

#[derive(Debug, Deserialize, Default)]
struct DockerPortBinding {
    #[serde(rename = "HostPort", default)]
    host_port: String,
}

#[derive(Debug, Deserialize, Default)]
struct DockerNetworkEndpoint {
    #[serde(rename = "IPAddress", default)]
    ip_address: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "lucent-docker-probe-{}-{}-{}",
            prefix,
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[cfg(unix)]
    fn write_mock_docker_script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("mock-docker.sh");
        let full = format!("#!/bin/sh\n{}\n", body);
        fs::write(&path, full).expect("write mock docker script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
            .expect("chmod mock docker script");
        path
    }

    #[test]
    fn test_validate_container_id_and_network_name() {
        assert_eq!(
            validate_container_id("docker:AABBCCDDEEFF").unwrap(),
            "aabbccddeeff"
        );
        assert_eq!(
            validate_container_id("0123456789abcdef0123456789abcdef").unwrap(),
            "0123456789abcdef0123456789abcdef"
        );

        assert!(validate_container_id("").is_err());
        assert!(validate_container_id("docker:").is_err());
        assert!(validate_container_id("--all").is_err());
        assert!(validate_container_id("-aabbccddeeff").is_err());
        assert!(validate_container_id("aabbccddeef").is_err()); // 11 chars (< 12)
        assert!(validate_container_id(&"a".repeat(65)).is_err()); // 65 chars (> 64)
        assert!(validate_container_id("aabbccddeefg").is_err()); // non-hex 'g'
        assert!(validate_container_id("aabbccddeeff;id").is_err());

        assert_eq!(validate_network_name("llm-net_1.0").unwrap(), "llm-net_1.0");
        assert!(validate_network_name("").is_err());
        assert!(validate_network_name("--force").is_err());
        assert!(validate_network_name("bad net").is_err());
        assert!(validate_network_name("net;rm").is_err());
    }

    #[test]
    fn test_find_docker_in_path_var() {
        let dir = unique_temp_dir("path-fallback");
        let bin_name = if cfg!(windows) {
            "docker.exe"
        } else {
            "docker"
        };
        let fake_docker = dir.join(bin_name);
        fs::write(&fake_docker, b"").expect("create fake docker binary");

        let joined = std::env::join_paths([dir.as_path()]).expect("join PATH");
        assert_eq!(find_docker_in_path_var(&joined), Some(fake_docker));

        let empty_dir = unique_temp_dir("path-empty");
        let empty_joined = std::env::join_paths([empty_dir.as_path()]).expect("join PATH");
        assert_eq!(find_docker_in_path_var(&empty_joined), None);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn test_parse_proc_net_tcp_filters_established_and_non_loopback() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 030012AC:1389 08080808:01BB 01 00000000:00000000 00:00000000 00000000     0        0 12345
   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 12346
   2: 030012AC:1389 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347
";
        let conns = parse_proc_net_tcp(sample);
        assert_eq!(conns.len(), 1);
        assert_eq!(
            conns[0],
            ContainerTcpConn {
                local_ip: "172.18.0.3".to_string(),
                local_port: 5001,
                remote_ip: "8.8.8.8".to_string(),
                remote_port: 443,
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_background_refresh_skips_exec_and_on_demand_probe_updates_cache_and_neg_cache() {
        let dir = unique_temp_dir("on-demand");
        let log_file = dir.join("calls.log");
        let c1_full = "1111111111112222222222223333333333334444444444445555555555556666";
        let c1_short = "111111111111";
        let c2_full = "aaaaaaaaaaaabbbbbbbbbbbbccccccccccccddddddddddddeeeeeeeeeeeeffff";
        let c2_short = "aaaaaaaaaaaa";

        let script = format!(
            r#"
echo "$@" >> "{log}"
case "$1" in
  ps)
    printf '%s\n%s\n' "{c1_full}" "{c2_full}"
    ;;
  inspect)
    cat <<'EOF'
[
  {{
    "Id": "{c1_full}",
    "Name": "/litellm-proxy",
    "State": {{ "Paused": false }},
    "Config": {{ "Image": "ghcr.io/berriai/litellm:latest", "Labels": {{}} }},
    "NetworkSettings": {{
      "Ports": {{ "4000/tcp": [{{ "HostPort": "4000" }}] }},
      "Networks": {{ "llm-net": {{ "IPAddress": "172.18.0.3" }} }}
    }}
  }},
  {{
    "Id": "{c2_full}",
    "Name": "/ollama-distroless",
    "State": {{ "Paused": false }},
    "Config": {{ "Image": "ollama/ollama:latest", "Labels": {{}} }},
    "NetworkSettings": {{
      "Ports": {{}},
      "Networks": {{ "llm-net": {{ "IPAddress": "172.18.0.4" }} }}
    }}
  }}
]
EOF
    ;;
  exec)
    if [ "$2" = "{c1_short}" ]; then
      printf '  sl  local_address rem_address   st\n   0: 030012AC:1389 08080808:01BB 01\n'
      exit 0
    else
      printf 'OCI runtime exec failed: executable file not found in $PATH\n' >&2
      exit 127
    fi
    ;;
  *)
    exit 1
    ;;
esac
"#,
            log = log_file.display(),
            c1_full = c1_full,
            c2_full = c2_full,
            c1_short = c1_short,
        );

        let bin = write_mock_docker_script(&dir, &script);
        let probe = DockerProbe::with_binary_and_journal(Some(bin), None);

        // 1. Background collect must NOT run `docker exec`
        let snap1 = probe.collect(&HashSet::new());
        assert!(snap1.available);
        assert_eq!(snap1.containers.len(), 2);
        assert!(snap1.containers.iter().all(|c| c.active_tcp_conns.is_empty()));
        let log_after_collect = fs::read_to_string(&log_file).unwrap();
        assert!(!log_after_collect.contains("exec "));

        // 2. On-demand probe runs exec for both AI containers:
        //    c1 succeeds (probed_count == 1), c2 fails with 127 -> negative-cached
        let count = probe.probe_container_tcp_on_demand(None).unwrap();
        assert_eq!(count, 1);

        // 3. Immediate collect() reflects fresh connections in-place WITHOUT another ps/inspect
        let snap2 = probe.collect(&HashSet::new());
        let c1_idx = snap2.by_id[c1_short];
        assert_eq!(snap2.containers[c1_idx].active_tcp_conns.len(), 1);
        assert_eq!(snap2.containers[c1_idx].active_tcp_conns[0].remote_ip, "8.8.8.8");

        let log_after_first_probe = fs::read_to_string(&log_file).unwrap();
        assert_eq!(
            log_after_first_probe.lines().filter(|l| l.starts_with("ps ")).count(),
            1
        );
        assert_eq!(
            log_after_first_probe
                .lines()
                .filter(|l| l.starts_with(&format!("exec {}", c2_short)))
                .count(),
            1
        );

        // 4. Second on-demand probe skips c2 due to `exec_unsupported` negative cache
        let count2 = probe.probe_container_tcp_on_demand(None).unwrap();
        assert_eq!(count2, 1);
        let log_after_second_probe = fs::read_to_string(&log_file).unwrap();
        assert_eq!(
            log_after_second_probe
                .lines()
                .filter(|l| l.starts_with(&format!("exec {}", c2_short)))
                .count(),
            1
        );

        // 5. Explicit unknown or invalid container ID is rejected
        assert!(probe
            .probe_container_tcp_on_demand(Some(&["--bad".to_string()]))
            .is_err());
        assert!(probe
            .probe_container_tcp_on_demand(Some(&["deadbeef1234".to_string()]))
            .is_err());

        // 6. After cache invalidation, refresh_now merges fresh tcp_cache without running exec
        probe.invalidate_cache();
        let snap3 = probe.collect(&HashSet::new());
        let c1_idx3 = snap3.by_id[c1_short];
        assert_eq!(snap3.containers[c1_idx3].active_tcp_conns.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_pause_disconnect_wal_rollback_restore_and_recovery() {
        let dir = unique_temp_dir("wal-controls");
        let log_file = dir.join("calls.log");
        let fail_flag = dir.join("fail_pause");
        let wal_path = dir.join("active_controls.json");
        let c1_full = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let c1_short = "abcdef012345";

        let script = format!(
            r#"
echo "$@" >> "{log}"
case "$1" in
  ps)
    printf '%s\n' "{c1_full}"
    ;;
  inspect)
    cat <<'EOF'
[
  {{
    "Id": "{c1_full}",
    "Name": "/dify-api",
    "State": {{ "Paused": false }},
    "Config": {{ "Image": "langgenius/dify-api:latest", "Labels": {{}} }},
    "NetworkSettings": {{
      "Ports": {{}},
      "Networks": {{ "dify-net": {{ "IPAddress": "172.19.0.2" }} }}
    }}
  }}
]
EOF
    ;;
  pause)
    if [ -f "{fail_flag}" ]; then
      printf 'daemon busy\n' >&2
      exit 1
    fi
    exit 0
    ;;
  unpause)
    exit 0
    ;;
  network)
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
"#,
            log = log_file.display(),
            fail_flag = fail_flag.display(),
            c1_full = c1_full,
        );

        let bin = write_mock_docker_script(&dir, &script);
        let journal = Arc::new(ControlJournal::with_path(Some(wal_path.clone())));
        let probe = DockerProbe::with_binary_and_journal(Some(bin.clone()), Some(journal.clone()));

        // Reject invalid / unknown container IDs before running any docker command
        assert!(probe.pause_container("--all", true).is_err());
        assert!(probe.pause_container("000000000000", true).is_err());

        // Simulate docker pause failure -> WAL must roll back cleanly
        fs::write(&fail_flag, b"1").unwrap();
        assert!(probe.pause_container(&format!("docker:{}", c1_short), true).is_err());
        assert!(journal.snapshot_controls().paused_containers.is_empty());
        assert!(probe.paused_set().is_empty());
        fs::remove_file(&fail_flag).unwrap();

        // Auto-pause succeeds -> recorded in paused_containers and WAL with auto_frozen=true
        probe.pause_container_auto(c1_short).unwrap();
        assert!(probe.paused_set().contains(c1_short));
        let wal_snap = journal.snapshot_controls();
        assert_eq!(wal_snap.paused_containers.len(), 1);
        assert_eq!(wal_snap.paused_containers[0].container_id, c1_short);
        assert!(wal_snap.paused_containers[0].auto_frozen);

        // Network disconnect succeeds -> recorded in disconnected_networks and WAL
        probe.set_network_disconnected(c1_short, true).unwrap();
        assert!(probe.disconnected_set().contains(c1_short));
        let wal_snap2 = journal.snapshot_controls();
        assert_eq!(wal_snap2.disconnected_networks.len(), 1);
        assert_eq!(wal_snap2.disconnected_networks[0].network_name, "dify-net");

        // restore_all_controls unpauses, reconnects, and removes WAL records
        probe.restore_all_controls();
        assert!(probe.paused_set().is_empty());
        assert!(probe.disconnected_set().is_empty());
        assert!(journal.snapshot_controls().is_empty());

        // recover_from_records skips invalid entries and restores valid entries
        probe.recover_from_records(
            &[
                PausedContainerRecord {
                    container_id: "--evil".to_string(),
                    auto_frozen: false,
                    paused_at_ms: 1,
                },
                PausedContainerRecord {
                    container_id: c1_short.to_string(),
                    auto_frozen: true,
                    paused_at_ms: 2,
                },
            ],
            &[
                DisconnectedNetworkRecord {
                    container_id: c1_short.to_string(),
                    network_name: "--bad-net".to_string(),
                    disconnected_at_ms: 3,
                },
                DisconnectedNetworkRecord {
                    container_id: c1_short.to_string(),
                    network_name: "dify-net".to_string(),
                    disconnected_at_ms: 4,
                },
            ],
        );

        let log_contents = fs::read_to_string(&log_file).unwrap();
        assert!(!log_contents.contains("--evil"));
        assert!(!log_contents.contains("--bad-net"));
        assert!(log_contents.contains(&format!("unpause {}", c1_short)));
        assert!(log_contents.contains(&format!("network connect dify-net {}", c1_short)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_error_backoff_prevents_hammering_failed_daemon() {
        let dir = unique_temp_dir("backoff");
        let log_file = dir.join("calls.log");
        let script = format!(
            r#"
echo "$@" >> "{log}"
exit 1
"#,
            log = log_file.display()
        );
        let bin = write_mock_docker_script(&dir, &script);
        let probe = DockerProbe::with_binary_and_journal(Some(bin), None);

        let snap1 = probe.collect(&HashSet::new());
        assert!(!snap1.available);
        let snap2 = probe.collect(&HashSet::new());
        assert!(!snap2.available);

        // Second collect() must be served from 15s backoff without calling `docker ps` again
        let calls = fs::read_to_string(&log_file).unwrap();
        assert_eq!(calls.lines().count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_inspect_failure_triggers_backoff_and_dead_containers_pruned_from_caches() {
        let dir = unique_temp_dir("prune-and-inspect-backoff");
        let log_file = dir.join("calls.log");
        let mode_file = dir.join("mode");
        let c1_full = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let c1_short = "1234567890ab";
        let c2_full = "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321";
        let c2_short = "fedcba098765";

        let script = format!(
            r#"
echo "$@" >> "{log}"
MODE=$(cat "{mode}" 2>/dev/null || echo "normal")
case "$1" in
  ps)
    if [ "$MODE" = "empty" ]; then
      exit 0
    fi
    printf '%s\n%s\n' "{c1_full}" "{c2_full}"
    ;;
  inspect)
    if [ "$MODE" = "fail_inspect" ]; then
      printf 'inspect timeout or error\n' >&2
      exit 1
    fi
    cat <<'EOF'
[
  {{
    "Id": "{c1_full}",
    "Name": "/litellm-a",
    "State": {{ "Paused": false }},
    "Config": {{ "Image": "litellm:latest", "Labels": {{}} }},
    "NetworkSettings": {{ "Ports": {{}}, "Networks": {{ "llm-net": {{ "IPAddress": "172.20.0.2" }} }} }}
  }},
  {{
    "Id": "{c2_full}",
    "Name": "/ollama-b",
    "State": {{ "Paused": false }},
    "Config": {{ "Image": "ollama:latest", "Labels": {{}} }},
    "NetworkSettings": {{ "Ports": {{}}, "Networks": {{ "llm-net": {{ "IPAddress": "172.20.0.3" }} }} }}
  }}
]
EOF
    ;;
  exec)
    if [ "$2" = "{c1_short}" ]; then
      printf '  sl  local_address rem_address   st\n   0: 020014AC:1389 01010101:01BB 01\n'
      exit 0
    fi
    printf 'sh: not found\n' >&2
    exit 127
    ;;
  *)
    exit 1
    ;;
esac
"#,
            log = log_file.display(),
            mode = mode_file.display(),
            c1_full = c1_full,
            c2_full = c2_full,
            c1_short = c1_short,
        );

        let bin = write_mock_docker_script(&dir, &script);
        let probe = DockerProbe::with_binary_and_journal(Some(bin), None);

        // Populate snapshot + tcp_cache (c1) + exec_unsupported (c2)
        let _ = probe.collect(&HashSet::new());
        assert_eq!(probe.probe_container_tcp_on_demand(None).unwrap(), 1);
        assert!(probe.tcp_cache.read().unwrap().contains_key(c1_short));
        assert!(probe.exec_unsupported.read().unwrap().contains(c2_short));

        // When no containers remain, refresh prunes both tcp_cache and exec_unsupported
        fs::write(&mode_file, "empty").unwrap();
        probe.invalidate_cache();
        let empty_snap = probe.collect(&HashSet::new());
        assert!(empty_snap.available);
        assert!(empty_snap.containers.is_empty());
        assert!(probe.tcp_cache.read().unwrap().is_empty());
        assert!(probe.exec_unsupported.read().unwrap().is_empty());

        // When `docker inspect` fails, probe enters backoff so immediate retry does not re-run docker
        fs::write(&mode_file, "fail_inspect").unwrap();
        probe.invalidate_cache();
        let fail_snap1 = probe.collect(&HashSet::new());
        assert!(!fail_snap1.available);
        let calls_after_fail = fs::read_to_string(&log_file).unwrap().lines().count();
        let fail_snap2 = probe.collect(&HashSet::new());
        assert!(!fail_snap2.available);
        let calls_after_backoff = fs::read_to_string(&log_file).unwrap().lines().count();
        assert_eq!(calls_after_fail, calls_after_backoff);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_failed_restore_and_recovery_preserve_wal_and_nonblocking_checks_locks_independently() {
        let dir = unique_temp_dir("wal-preserve-nonblock");
        let log_file = dir.join("docker.log");
        let mode_file = dir.join("mode.txt");
        let wal_path = dir.join("active_controls.json");
        fs::write(&mode_file, "fail_daemon").unwrap();

        let cid_paused = "a1b2c3d4e5f6";
        let cid_disconn = "112233445566";
        let script = format!(
            r#"#!/bin/sh
echo "$@" >> "{log}"
MODE=$(cat "{mode}")
if [ "$MODE" = "fail_daemon" ]; then
  echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock" >&2
  exit 1
fi
exit 0
"#,
            log = log_file.display(),
            mode = mode_file.display(),
        );
        let bin = write_mock_docker_script(&dir, &script);
        let journal = Arc::new(ControlJournal::with_path(Some(wal_path.clone())));

        // 1. No Docker binary -> recover_from_records MUST return all records intact
        let probe_no_bin = DockerProbe::with_binary_and_journal(None, Some(journal.clone()));
        let paused_in = vec![PausedContainerRecord {
            container_id: cid_paused.to_string(),
            auto_frozen: false,
            paused_at_ms: 1,
        }];
        let disconn_in = vec![DisconnectedNetworkRecord {
            container_id: cid_disconn.to_string(),
            network_name: "llm-net".to_string(),
            disconnected_at_ms: 2,
        }];
        let (rem_p, rem_d) = probe_no_bin.recover_from_records(&paused_in, &disconn_in);
        assert_eq!(rem_p.len(), 1);
        assert_eq!(rem_d.len(), 1);

        // 2. Daemon unreachable -> recover_from_records retains both records; once daemon comes up, both resolve
        let probe = DockerProbe::with_binary_and_journal(Some(bin), Some(journal.clone()));
        let (rem_p2, rem_d2) = probe.recover_from_records(&paused_in, &disconn_in);
        assert_eq!(rem_p2.len(), 1, "failed unpause must stay in remaining list");
        assert_eq!(rem_d2.len(), 1, "failed network connect must stay in remaining list");

        // 3. Failed restore_all_controls during shutdown MUST NOT delete WAL records
        journal.record_paused_container(paused_in[0].clone());
        journal.record_disconnected_network(disconn_in[0].clone());
        probe
            .paused_containers
            .write()
            .unwrap()
            .insert(cid_paused.to_string());
        probe
            .disconnected_networks
            .write()
            .unwrap()
            .insert(cid_disconn.to_string(), "llm-net".to_string());
        probe.restore_all_controls();
        let after_failed_restore = journal.snapshot_controls();
        assert_eq!(
            after_failed_restore.paused_containers.len(),
            1,
            "failed shutdown unpause must retain WAL record"
        );
        assert_eq!(
            after_failed_restore.disconnected_networks.len(),
            1,
            "failed shutdown network connect must retain WAL record"
        );
        assert!(wal_path.is_file());

        // 4. Independent lock fallback in try_restore_controls_nonblocking:
        // Hold `paused_containers.write()` while `disconnected_networks` is non-empty -> BOTH must still be restored!
        fs::write(&mode_file, "ok").unwrap();
        let _ = fs::write(&log_file, "");
        {
            let _contended_paused = probe.paused_containers.write().unwrap();
            probe.try_restore_controls_nonblocking();
        }
        let logged = fs::read_to_string(&log_file).unwrap();
        assert!(
            logged.contains(&format!("unpause {}", cid_paused)),
            "contended paused_containers lock must independently fall back to disk WAL; log:\n{}",
            logged
        );
        assert!(
            logged.contains(&format!("network connect llm-net {}", cid_disconn)),
            "disconnected_networks must also be restored; log:\n{}",
            logged
        );
        assert!(
            wal_path.is_file(),
            "emergency non-blocking restore must NOT delete the WAL file"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_docker_connect_network_not_found_treated_as_resolved() {
        assert!(is_docker_connect_already_resolved(
            "Error response from daemon: network my-old-net not found"
        ));
        assert!(is_docker_connect_already_resolved(
            "Error response from daemon: No such network: old-net"
        ));
        assert!(is_docker_connect_already_resolved(
            "Error response from daemon: container 1234567890ab not found"
        ));
        assert!(!is_docker_connect_already_resolved(
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"
        ));
    }
}
