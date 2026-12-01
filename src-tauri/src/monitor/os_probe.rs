use crate::monitor::docker_probe::{ContainerInfo, DockerProbe, DockerSnapshot};
use crate::monitor::net_rates::PidNetRate;
use crate::monitor::providers::{extract_host_from_url, normalize_slug};
use crate::monitor::{
    AppGroupNode, ChainHop, ConnectionEdge, EndpointNode, HopKind, NetworkInterfaceStat,
    PipelineBlock, ProcessNode, ProviderStats, RoutingProvider, TransportVia,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use sysinfo::{Networks, ProcessesToUpdate, System};

const AI_PROCESS_KEYWORDS: &[&str] = &[
    "claude",
    "cursor",
    "windsurf",
    "antigravity",
    "gemini",
    "deepseek",
    "magpie",
    "doubao",
    "kimi",
    "qwen",
    "trae",
    "kiro",
    "zed",
    "codex",
    "dsh",
    "ollama",
    "lmstudio",
    "cherry",
    "chatbox",
    "aider",
    "cline",
    "jan",
    "open-webui",
    "vllm",
    "litellm",
];

#[derive(Debug, Clone)]
pub struct RawTcpConn {
    pub pid: u32,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
}

#[derive(Debug, Clone)]
struct ProcInfo {
    ppid: u32,
    name: String,
    cmd_summary: String,
    is_stopped_os: bool,
    cpu_usage_pct: f32,
    memory_mb: f64,
}

#[derive(Debug, Clone)]
pub struct ListenerOwner {
    pub pid: u32,
    pub proc_name: String,
    pub bind_addr: String,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub struct OsCollectResult {
    pub docker_available: bool,
    pub active_container_count: usize,
    pub app_groups: Vec<AppGroupNode>,
    pub interface_stats: Vec<NetworkInterfaceStat>,
    pub processes: Vec<ProcessNode>,
    pub connections: Vec<ConnectionEdge>,
    pub endpoints: Vec<EndpointNode>,
}

/// Non-blocking reverse-DNS cache for public routable IP addresses.
#[derive(Default)]
struct DnsCacheInner {
    resolved: HashMap<IpAddr, Option<String>>,
    in_flight: HashSet<IpAddr>,
}

#[derive(Clone, Default)]
struct DnsCache {
    inner: Arc<RwLock<DnsCacheInner>>,
}

impl DnsCache {
    fn lookup_non_blocking(&self, remote_addr: &str) -> Option<String> {
        let ip = extract_ip_from_addr(remote_addr)?;
        if !is_public_routable_ip(ip) {
            return None;
        }

        if let Ok(guard) = self.inner.read() {
            if let Some(cached) = guard.resolved.get(&ip) {
                return cached.clone();
            }
            if guard.in_flight.contains(&ip) || guard.in_flight.len() >= 16 {
                return None;
            }
        }

        let should_spawn = if let Ok(mut guard) = self.inner.write() {
            if guard.resolved.contains_key(&ip) || guard.in_flight.contains(&ip) {
                false
            } else {
                guard.in_flight.insert(ip);
                true
            }
        } else {
            false
        };

        if should_spawn {
            let cache = self.inner.clone();
            std::thread::Builder::new()
                .name("aegis-rdns".to_string())
                .spawn(move || {
                    let host = reverse_dns_blocking(ip);
                    if let Ok(mut guard) = cache.write() {
                        guard.in_flight.remove(&ip);
                        guard.resolved.insert(ip, host);
                    }
                })
                .ok();
        }

        None
    }
}

/// Real-time OS process, TCP socket, and hardware NIC probe (100% ground-truth).
pub struct OsProbe {
    system: RwLock<System>,
    networks: RwLock<(Networks, Instant)>,
    stopped_pids: RwLock<HashSet<u32>>,
    dns_cache: DnsCache,
}

impl Default for OsProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl OsProbe {
    pub fn new() -> Self {
        Self {
            system: RwLock::new(System::new()),
            networks: RwLock::new((Networks::new_with_refreshed_list(), Instant::now())),
            stopped_pids: RwLock::new(HashSet::new()),
            dns_cache: DnsCache::default(),
        }
    }

    /// Collect real AI processes, software groups, multi-hop pipeline blocks, active TCP connections, endpoints, and NIC stats.
    pub fn collect(
        &self,
        providers: &[RoutingProvider],
        traffic_stats: &HashMap<String, ProviderStats>,
        net_rates: &HashMap<u32, PidNetRate>,
        docker_probe: &DockerProbe,
        blocked_targets: &HashSet<String>,
        listen_addr: &str,
    ) -> OsCollectResult {
        let self_pid = std::process::id();
        let proc_map = self.read_os_processes(self_pid);
        let (raw_conns, listeners) = read_active_tcp_and_listeners(self_pid);
        let interface_stats = self.collect_interface_stats();

        // Collect all loopback destination ports referenced by any host process so Docker probe can link them
        let host_referenced_ports: HashSet<u16> = raw_conns
            .iter()
            .filter(|c| is_loopback_addr(&c.remote_addr))
            .filter_map(|c| extract_port_from_addr(&c.remote_addr))
            .collect();
        let docker_snap = docker_probe.collect(&host_referenced_ports);
        let disconnected_containers = docker_probe.disconnected_set();

        // 1. Identify primary AI processes by name or cmdline keywords
        let mut tracked_pids: HashSet<u32> = HashSet::new();
        for (pid, info) in &proc_map {
            if matches_ai_keyword(&info.name, &info.cmd_summary) {
                tracked_pids.insert(*pid);
            }
        }

        // 2. Include child processes (e.g. node / python / uv / npx MCP servers) whose PPID is an AI process
        let mut child_pids = Vec::new();
        for (pid, info) in &proc_map {
            if tracked_pids.contains(&info.ppid) && !tracked_pids.contains(pid) {
                child_pids.push(*pid);
            }
        }
        for pid in child_pids {
            tracked_pids.insert(pid);
        }

        // 3. Include any process actively connected to our local router, a Docker mapped port, or a registered provider host/port
        let provider_hosts: Vec<(String, &RoutingProvider)> = providers
            .iter()
            .filter(|p| p.enabled)
            .map(|p| (extract_host_from_url(&p.upstream_url).to_lowercase(), p))
            .collect();

        for conn in &raw_conns {
            let docker_hit = is_loopback_addr(&conn.remote_addr)
                && extract_port_from_addr(&conn.remote_addr)
                    .map(|p| docker_snap.host_port_to_container.contains_key(&p))
                    .unwrap_or(false);
            if is_router_addr(&conn.remote_addr, listen_addr)
                || is_known_local_model_port(&conn.remote_addr)
                || docker_hit
                || match_provider_for_remote(&conn.remote_addr, &provider_hosts).is_some()
            {
                if proc_map.contains_key(&conn.pid) {
                    tracked_pids.insert(conn.pid);
                }
            }
        }

        // 3a. Multi-hop loopback relay discovery: if tracked PID_A connects to loopback PORT_X owned by PID_B != PID_A,
        // automatically include PID_B in tracked_pids (up to 3 hops).
        for _ in 0..3 {
            let mut newly_tracked = Vec::new();
            for conn in &raw_conns {
                if !tracked_pids.contains(&conn.pid) || !is_loopback_addr(&conn.remote_addr) {
                    continue;
                }
                if let Some(port) = extract_port_from_addr(&conn.remote_addr) {
                    if let Some(owner) = listeners.get(&port) {
                        if owner.pid != conn.pid
                            && !tracked_pids.contains(&owner.pid)
                            && proc_map.contains_key(&owner.pid)
                        {
                            newly_tracked.push(owner.pid);
                        }
                    }
                }
            }
            if newly_tracked.is_empty() {
                break;
            }
            for pid in newly_tracked {
                tracked_pids.insert(pid);
            }
        }

        // 3b. Resolve canonical (app_group_id, app_group_name) for every tracked PID (with parent inheritance)
        let mut pid_groups: HashMap<u32, (String, String)> = HashMap::new();
        for &pid in &tracked_pids {
            if let Some(info) = proc_map.get(&pid) {
                if let Some(group) = classify_canonical_app(&info.name, &info.cmd_summary) {
                    pid_groups.insert(pid, group);
                }
            }
        }
        for &pid in &tracked_pids {
            if pid_groups.contains_key(&pid) {
                continue;
            }
            // Walk up parent chain to inherit software group
            let mut cur = pid;
            let mut inherited = None;
            for _ in 0..4 {
                let Some(info) = proc_map.get(&cur) else {
                    break;
                };
                if let Some(parent_group) = pid_groups.get(&info.ppid) {
                    inherited = Some(parent_group.clone());
                    break;
                }
                if info.ppid == 0 || info.ppid == cur {
                    break;
                }
                cur = info.ppid;
            }
            if let Some(g) = inherited {
                pid_groups.insert(pid, g);
            } else if let Some(info) = proc_map.get(&pid) {
                let slug = normalize_slug(&info.name);
                let id = format!(
                    "app:{}",
                    if slug.is_empty() {
                        format!("pid-{}", pid)
                    } else {
                        slug
                    }
                );
                pid_groups.insert(pid, (id, info.name.clone()));
            }
        }

        let stopped_set = self
            .stopped_pids
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        // 4. Build ConnectionEdges and EndpointNodes strictly from real active connections + active routed providers
        let default_prov = providers
            .iter()
            .find(|p| p.enabled && p.is_default)
            .or_else(|| providers.iter().find(|p| p.enabled));

        let mut connections: Vec<ConnectionEdge> = Vec::new();
        let mut proc_conn_counts: HashMap<u32, (usize, usize, usize)> = HashMap::new(); // (total, routed, direct)
        let mut endpoint_map: HashMap<String, EndpointNode> = HashMap::new();

        for prov in providers.iter().filter(|p| p.enabled) {
            let stats = traffic_stats.get(&prov.slug).cloned().unwrap_or_default();
            if stats.routed_req_count > 0 {
                let host = extract_host_from_url(&prov.upstream_url);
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

        for (idx, conn) in raw_conns.iter().enumerate() {
            if !tracked_pids.contains(&conn.pid) {
                continue;
            }
            if is_internal_ephemeral_loopback(&conn.local_addr, &conn.remote_addr, listen_addr) {
                continue;
            }
            let Some(pinfo) = proc_map.get(&conn.pid) else {
                continue;
            };
            let app_group_id = pid_groups
                .get(&conn.pid)
                .map(|(id, _)| id.clone())
                .unwrap_or_else(|| format!("app:pid-{}", conn.pid));

            let tun_fake = is_tun_fake_ip(&conn.remote_addr);
            let resolved_host = if tun_fake || is_router_addr(&conn.remote_addr, listen_addr) {
                None
            } else {
                self.dns_cache.lookup_non_blocking(&conn.remote_addr)
            };

            let (via, target_id, target_label, matched_prov_opt) =
                if is_router_addr(&conn.remote_addr, listen_addr) {
                    let (tid, tlabel) = match default_prov {
                        Some(p) => (p.id.clone(), p.name.clone()),
                        None => (
                            "router:local".to_string(),
                            format!("Local Router ({})", listen_addr),
                        ),
                    };
                    (TransportVia::Router, tid, tlabel, default_prov)
                } else if let Some(matched_prov) =
                    match_provider_for_remote(&conn.remote_addr, &provider_hosts)
                {
                    (
                        TransportVia::Direct,
                        matched_prov.id.clone(),
                        matched_prov.name.clone(),
                        Some(matched_prov),
                    )
                } else {
                    let tid = format!("host:{}", conn.remote_addr);
                    let tlabel = resolved_host
                        .clone()
                        .unwrap_or_else(|| conn.remote_addr.clone());
                    (TransportVia::Direct, tid, tlabel, None)
                };

            let counts = proc_conn_counts.entry(conn.pid).or_insert((0, 0, 0));
            counts.0 += 1;
            match via {
                TransportVia::Router => counts.1 += 1,
                TransportVia::Direct => counts.2 += 1,
            }

            let ep = endpoint_map.entry(target_id.clone()).or_insert_with(|| {
                if let Some(prov) = matched_prov_opt {
                    let stats = traffic_stats.get(&prov.slug).cloned().unwrap_or_default();
                    let host = extract_host_from_url(&prov.upstream_url);
                    EndpointNode {
                        id: prov.id.clone(),
                        label: prov.name.clone(),
                        subtitle: format!("{} · /p/{}", host, prov.slug),
                        via,
                        is_configured_provider: true,
                        provider_slug: Some(prov.slug.clone()),
                        resolved_host: None,
                        is_tun_fake_ip: false,
                        active_conn_count: 0,
                        routed_req_count: stats.routed_req_count,
                        total_tx_bytes: stats.total_tx_bytes,
                        total_rx_bytes: stats.total_rx_bytes,
                    }
                } else {
                    let subtitle = if tun_fake {
                        "TUN Fake-IP · Direct TCP".to_string()
                    } else if resolved_host.is_some() {
                        conn.remote_addr.clone()
                    } else {
                        "Direct TCP".to_string()
                    };
                    EndpointNode {
                        id: target_id.clone(),
                        label: target_label.clone(),
                        subtitle,
                        via,
                        is_configured_provider: false,
                        provider_slug: None,
                        resolved_host: resolved_host.clone(),
                        is_tun_fake_ip: tun_fake,
                        active_conn_count: 0,
                        routed_req_count: 0,
                        total_tx_bytes: 0,
                        total_rx_bytes: 0,
                    }
                }
            });
            ep.active_conn_count += 1;

            connections.push(ConnectionEdge {
                id: format!("conn-{}-{}", conn.pid, idx),
                pid: conn.pid,
                app_group_id,
                process_name: pinfo.name.clone(),
                via,
                local_addr: conn.local_addr.clone(),
                remote_addr: conn.remote_addr.clone(),
                resolved_host,
                is_tun_fake_ip: tun_fake,
                target_id,
                target_label,
                state: conn.state.clone(),
            });
        }

        // 5. Build ProcessNode list from real tracked PIDs (hide idle 0-connection child shells)
        let mut processes: Vec<ProcessNode> = tracked_pids
            .into_iter()
            .filter_map(|pid| {
                let info = proc_map.get(&pid)?;
                let (total, routed, direct) =
                    proc_conn_counts.get(&pid).copied().unwrap_or((0, 0, 0));
                if is_shell_process(&info.name) && total == 0 {
                    return None;
                }
                let app_group_id = pid_groups
                    .get(&pid)
                    .map(|(id, _)| id.clone())
                    .unwrap_or_else(|| format!("app:pid-{}", pid));
                let rate = net_rates.get(&pid).copied().unwrap_or_default();
                Some(ProcessNode {
                    pid,
                    ppid: info.ppid,
                    app_group_id,
                    name: info.name.clone(),
                    cmd_summary: info.cmd_summary.clone(),
                    active_conn_count: total,
                    routed_conn_count: routed,
                    direct_conn_count: direct,
                    stopped: info.is_stopped_os || stopped_set.contains(&pid),
                    tx_bytes_per_sec: rate.tx_bytes_per_sec,
                    rx_bytes_per_sec: rate.rx_bytes_per_sec,
                    total_tx_bytes: rate.total_tx_bytes,
                    total_rx_bytes: rate.total_rx_bytes,
                    cpu_usage_pct: info.cpu_usage_pct,
                    memory_mb: info.memory_mb,
                })
            })
            .collect();

        processes.sort_by(|a, b| {
            b.active_conn_count
                .cmp(&a.active_conn_count)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.pid.cmp(&b.pid))
        });

        // 6. Strictly keep ONLY active endpoints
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

        // 7. Aggregate canonical AppGroupNodes from real processes & connections
        let mut app_groups =
            build_app_groups(&processes, &connections, &pid_groups, traffic_stats);

        // 8. Stitch multi-hop host + Docker PipelineBlocks onto each AppGroupNode
        let default_slug = default_prov
            .map(|p| p.slug.as_str())
            .unwrap_or("deepseek");
        let attached_containers = attach_pipeline_blocks_to_groups(
            &mut app_groups,
            &processes,
            &raw_conns,
            &listeners,
            &docker_snap,
            &disconnected_containers,
            blocked_targets,
            net_rates,
            listen_addr,
            default_slug,
        );

        // 9. Add standalone Docker Stack AppGroupNodes for AI containers/Compose stacks not attached to any host app
        let standalone_docker_groups = build_standalone_docker_groups(
            &docker_snap,
            &attached_containers,
            &disconnected_containers,
            blocked_targets,
            listen_addr,
            default_slug,
        );
        app_groups.extend(standalone_docker_groups);

        app_groups.sort_by(|a, b| {
            let a_rate = a.tx_bytes_per_sec.saturating_add(a.rx_bytes_per_sec);
            let b_rate = b.tx_bytes_per_sec.saturating_add(b.rx_bytes_per_sec);
            b_rate
                .cmp(&a_rate)
                .then_with(|| b.has_chained_block.cmp(&a.has_chained_block))
                .then_with(|| b.active_conn_count.cmp(&a.active_conn_count))
                .then_with(|| a.name.cmp(&b.name))
        });

        let active_container_count = docker_snap.containers.len();

        OsCollectResult {
            docker_available: docker_snap.available,
            active_container_count,
            app_groups,
            interface_stats,
            processes,
            connections,
            endpoints,
        }
    }

    fn collect_interface_stats(&self) -> Vec<NetworkInterfaceStat> {
        let Ok(mut guard) = self.networks.write() else {
            return Vec::new();
        };
        let (ref mut networks, ref mut last_ts) = *guard;
        let now = Instant::now();
        let elapsed = now.duration_since(*last_ts).as_secs_f64();
        networks.refresh();
        *last_ts = now;

        let mut stats = Vec::new();
        for (name, data) in networks.iter() {
            if name == "lo0" || name == "lo" {
                continue;
            }
            let tx_delta = data.transmitted();
            let rx_delta = data.received();
            let (tx_rate, rx_rate) = if elapsed >= 0.2 {
                (
                    ((tx_delta as f64) / elapsed).round() as u64,
                    ((rx_delta as f64) / elapsed).round() as u64,
                )
            } else {
                (tx_delta, rx_delta)
            };

            let is_tun_proxy =
                name.starts_with("utun") || name.starts_with("tun") || name.starts_with("wg");
            let is_primary_nic = name == "en0" || name == "en1";

            if tx_rate > 0 || rx_rate > 0 || is_primary_nic || (is_tun_proxy && (tx_delta > 0 || rx_delta > 0)) {
                stats.push(NetworkInterfaceStat {
                    name: name.clone(),
                    tx_bytes_per_sec: tx_rate,
                    rx_bytes_per_sec: rx_rate,
                    is_tun_proxy,
                });
            }
        }

        stats.sort_by(|a, b| {
            let a_total = a.tx_bytes_per_sec.saturating_add(a.rx_bytes_per_sec);
            let b_total = b.tx_bytes_per_sec.saturating_add(b.rx_bytes_per_sec);
            b_total
                .cmp(&a_total)
                .then_with(|| (b.name == "en0").cmp(&(a.name == "en0")))
                .then_with(|| a.name.cmp(&b.name))
        });
        stats.truncate(6);
        stats
    }

    /// Send real SIGSTOP / SIGCONT to a target OS PID (macOS/Unix).
    pub fn set_process_stopped(&self, pid: u32, stopped: bool) -> Result<(), String> {
        if pid == std::process::id() || pid <= 1 {
            return Err("Refusing to signal self or system init PID".to_string());
        }

        #[cfg(unix)]
        {
            let sig = if stopped { libc::SIGSTOP } else { libc::SIGCONT };
            // SAFETY: Standard POSIX job-control signal sent to user-selected target PID.
            let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!("Failed to signal PID {}: {}", pid, err));
            }
            if let Ok(mut guard) = self.stopped_pids.write() {
                if stopped {
                    guard.insert(pid);
                } else {
                    guard.remove(&pid);
                }
            }
            Ok(())
        }

        #[cfg(not(unix))]
        {
            let _ = (pid, stopped);
            Err("OS process SIGSTOP/SIGCONT is not supported on Windows".to_string())
        }
    }

    fn read_os_processes(&self, self_pid: u32) -> HashMap<u32, ProcInfo> {
        let mut map = HashMap::new();
        let Ok(mut sys) = self.system.write() else {
            return map;
        };
        sys.refresh_processes(ProcessesToUpdate::All);

        for (pid, proc_entry) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if pid_u32 == self_pid {
                continue;
            }
            let name = proc_entry.name().to_string_lossy().to_string();
            let lower_name = name.to_lowercase();
            if lower_name == "lsof"
                || lower_name == "netstat"
                || lower_name == "cursoruiviewservice"
                || lower_name.contains("lucent")
                || lower_name.contains("crashpad")
                || lower_name.contains("crash_handler")
                || lower_name.contains("launcher")
            {
                continue;
            }

            let exe_path = proc_entry
                .exe()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            if exe_path.starts_with("/System/Library/") {
                continue;
            }

            let ppid = proc_entry.parent().map(|p| p.as_u32()).unwrap_or(0);
            let cmd_joined = proc_entry
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            if cmd_joined.starts_with("/System/Library/") {
                continue;
            }
            let cmd_summary = if cmd_joined.is_empty() {
                if exe_path.is_empty() {
                    name.clone()
                } else {
                    exe_path
                }
            } else {
                truncate_str(&cmd_joined, 120)
            };

            let is_stopped_os = matches!(proc_entry.status(), sysinfo::ProcessStatus::Stop);
            let cpu_usage_pct = (proc_entry.cpu_usage() * 10.0).round() / 10.0;
            let memory_mb =
                ((proc_entry.memory() as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0;

            map.insert(
                pid_u32,
                ProcInfo {
                    ppid,
                    name,
                    cmd_summary,
                    is_stopped_os,
                    cpu_usage_pct,
                    memory_mb,
                },
            );
        }

        map
    }
}

/// Map a process name / cmdline to its canonical software group `(id, display_name)`.
pub fn classify_canonical_app(name: &str, cmd: &str) -> Option<(String, String)> {
    let ln = name.to_lowercase();
    let lc = cmd.to_lowercase();

    if ln.contains("deepseek") || lc.contains("deepseek") {
        return Some((
            "app:deepseek-harness".to_string(),
            "DeepSeek Harness".to_string(),
        ));
    }
    if ln.contains("gemini") || ln == "agy" || ln.contains("antigravity") || lc.contains("gemini.app") {
        return Some((
            "app:gemini".to_string(),
            "Gemini (Antigravity)".to_string(),
        ));
    }
    if ln.contains("magpie") || lc.contains("magpie") {
        return Some(("app:magpie".to_string(), "Magpie".to_string()));
    }
    if ln.contains("doubao") || lc.contains("doubao") {
        return Some(("app:doubao".to_string(), "Doubao".to_string()));
    }
    if ln.contains("cursor") || lc.contains("cursor.app") {
        return Some(("app:cursor".to_string(), "Cursor".to_string()));
    }
    if ln.contains("claude") || lc.contains("claude") {
        return Some(("app:claude".to_string(), "Claude".to_string()));
    }
    if ln.contains("ollama") || lc.contains("ollama") {
        return Some(("app:ollama".to_string(), "Ollama".to_string()));
    }
    if ln.contains("windsurf") {
        return Some(("app:windsurf".to_string(), "Windsurf".to_string()));
    }
    if ln.contains("codex") {
        return Some(("app:codex".to_string(), "Codex".to_string()));
    }
    if ln.contains("lmstudio") {
        return Some(("app:lmstudio".to_string(), "LM Studio".to_string()));
    }
    if ln.contains("kimi") {
        return Some(("app:kimi".to_string(), "Kimi".to_string()));
    }
    if ln.contains("qwen") {
        return Some(("app:qwen".to_string(), "Qwen".to_string()));
    }
    if ln.contains("trae") {
        return Some(("app:trae".to_string(), "Trae".to_string()));
    }
    if ln.contains("kiro") {
        return Some(("app:kiro".to_string(), "Kiro".to_string()));
    }
    if ln.contains("zed") {
        return Some(("app:zed".to_string(), "Zed".to_string()));
    }
    None
}

fn build_app_groups(
    processes: &[ProcessNode],
    connections: &[ConnectionEdge],
    pid_groups: &HashMap<u32, (String, String)>,
    traffic_stats: &HashMap<String, ProviderStats>,
) -> Vec<AppGroupNode> {
    struct Acc {
        name: String,
        pids: Vec<u32>,
        routed_conns: usize,
        active_conns: usize,
        tx_rate: u64,
        rx_rate: u64,
        total_tx: u64,
        total_rx: u64,
        cpu_pct: f32,
        mem_mb: f64,
        any_stopped: bool,
        targets: HashMap<String, usize>,
    }

    let mut map: HashMap<String, Acc> = HashMap::new();
    for p in processes {
        let name = pid_groups
            .get(&p.pid)
            .map(|(_, n)| n.clone())
            .unwrap_or_else(|| p.name.clone());
        let entry = map.entry(p.app_group_id.clone()).or_insert_with(|| Acc {
            name,
            pids: Vec::new(),
            routed_conns: 0,
            active_conns: 0,
            tx_rate: 0,
            rx_rate: 0,
            total_tx: 0,
            total_rx: 0,
            cpu_pct: 0.0,
            mem_mb: 0.0,
            any_stopped: false,
            targets: HashMap::new(),
        });
        entry.pids.push(p.pid);
        entry.routed_conns += p.routed_conn_count;
        entry.active_conns += p.active_conn_count;
        entry.tx_rate = entry.tx_rate.saturating_add(p.tx_bytes_per_sec);
        entry.rx_rate = entry.rx_rate.saturating_add(p.rx_bytes_per_sec);
        entry.total_tx = entry.total_tx.saturating_add(p.total_tx_bytes);
        entry.total_rx = entry.total_rx.saturating_add(p.total_rx_bytes);
        entry.cpu_pct += p.cpu_usage_pct;
        entry.mem_mb += p.memory_mb;
        if p.stopped {
            entry.any_stopped = true;
        }
    }

    for c in connections {
        if let Some(entry) = map.get_mut(&c.app_group_id) {
            *entry.targets.entry(c.target_label.clone()).or_insert(0) += 1;
        }
    }

    let total_routed_reqs: u64 = traffic_stats.values().map(|s| s.routed_req_count).sum();

    let mut groups: Vec<AppGroupNode> = map
        .into_iter()
        .map(|(id, mut acc)| {
            acc.pids.sort_unstable();
            let primary_via = if acc.routed_conns > 0 {
                TransportVia::Router
            } else {
                TransportVia::Direct
            };
            let (primary_target, extra_target_count) = if acc.targets.is_empty() {
                ("Idle".to_string(), 0)
            } else {
                let mut pairs: Vec<(String, usize)> = acc.targets.into_iter().collect();
                pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let extra = pairs.len().saturating_sub(1);
                (pairs[0].0.clone(), extra)
            };

            AppGroupNode {
                id,
                name: acc.name,
                pids: acc.pids,
                primary_via,
                primary_target,
                extra_target_count,
                active_conn_count: acc.active_conns,
                routed_req_count: if acc.routed_conns > 0 {
                    total_routed_reqs
                } else {
                    0
                },
                tx_bytes_per_sec: acc.tx_rate,
                rx_bytes_per_sec: acc.rx_rate,
                total_tx_bytes: acc.total_tx,
                total_rx_bytes: acc.total_rx,
                cpu_usage_pct: (acc.cpu_pct * 10.0).round() / 10.0,
                memory_mb: (acc.mem_mb * 10.0).round() / 10.0,
                any_stopped: acc.any_stopped,
                is_docker_stack: false,
                chain_summary: Vec::new(),
                has_chained_block: false,
                pipeline_blocks: Vec::new(),
                burst_tx_bytes_10s: 0,
                burst_alert: false,
            }
        })
        .collect();

    groups.sort_by(|a, b| {
        let a_rate = a.tx_bytes_per_sec.saturating_add(a.rx_bytes_per_sec);
        let b_rate = b.tx_bytes_per_sec.saturating_add(b.rx_bytes_per_sec);
        b_rate
            .cmp(&a_rate)
            .then_with(|| b.active_conn_count.cmp(&a.active_conn_count))
            .then_with(|| a.name.cmp(&b.name))
    });
    groups
}

/// Check if an address (`ip:port` or `[ipv6]:port`) falls in RFC 2544 `198.18.0.0/15` TUN Fake-IP space.
pub fn is_tun_fake_ip(addr: &str) -> bool {
    match extract_ip_from_addr(addr) {
        Some(IpAddr::V4(v4)) => {
            let octets = v4.octets();
            octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
        }
        _ => false,
    }
}

pub fn extract_ip_from_addr(addr: &str) -> Option<IpAddr> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (ip_str, _) = rest.split_once("]:")?;
        return ip_str.parse::<IpAddr>().ok();
    }
    let (ip_str, _) = addr.rsplit_once(':')?;
    ip_str.parse::<IpAddr>().ok()
}

fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_tun_fake = o[0] == 198 && (o[1] == 18 || o[1] == 19);
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_tun_fake)
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast())
                && (v6.segments()[0] & 0xfe00 != 0xfc00)
                && (v6.segments()[0] & 0xffc0 != 0xfe80)
        }
    }
}

#[cfg(unix)]
fn reverse_dns_blocking(ip: IpAddr) -> Option<String> {
    let IpAddr::V4(v4) = ip else {
        return None;
    };
    let ip_str = v4.to_string();
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(v4.octets()),
    };
    let mut host_buf = [0 as libc::c_char; 256];
    // SAFETY: Standard POSIX getnameinfo lookup into stack buffer.
    let rc = unsafe {
        libc::getnameinfo(
            (&sa as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host_buf.as_mut_ptr(),
            host_buf.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if rc != 0 {
        return None;
    }
    let cstr = unsafe { std::ffi::CStr::from_ptr(host_buf.as_ptr()) };
    let resolved = cstr.to_string_lossy().trim().to_string();
    if resolved.is_empty() || resolved == ip_str {
        None
    } else {
        Some(resolved)
    }
}

#[cfg(not(unix))]
fn reverse_dns_blocking(_ip: IpAddr) -> Option<String> {
    None
}

fn matches_ai_keyword(name: &str, cmd: &str) -> bool {
    let lower_name = name.to_lowercase();
    if lower_name == "agy" {
        return true;
    }
    let lower_cmd = cmd.to_lowercase();
    AI_PROCESS_KEYWORDS
        .iter()
        .any(|kw| lower_name.contains(kw) || lower_cmd.contains(kw))
}

fn is_router_addr(remote_addr: &str, listen_addr: &str) -> bool {
    if remote_addr == listen_addr {
        return true;
    }
    if let Some((_, port)) = listen_addr.rsplit_once(':') {
        let ipv6_loopback = format!("[::1]:{}", port);
        if remote_addr == ipv6_loopback {
            return true;
        }
    }
    false
}

fn is_shell_process(name: &str) -> bool {
    matches!(name.to_lowercase().as_str(), "bash" | "zsh" | "sh" | "fish")
}

fn is_loopback_addr(addr: &str) -> bool {
    addr.starts_with("127.0.0.1:") || addr.starts_with("[::1]:")
}

fn is_internal_ephemeral_loopback(local_addr: &str, remote_addr: &str, listen_addr: &str) -> bool {
    if !(is_loopback_addr(local_addr) && is_loopback_addr(remote_addr)) {
        return false;
    }
    if is_router_addr(remote_addr, listen_addr)
        || remote_addr.ends_with(":3425")
        || is_known_local_model_port(remote_addr)
    {
        return false;
    }
    true
}

fn is_known_local_model_port(remote_addr: &str) -> bool {
    remote_addr.ends_with(":11434") || remote_addr.ends_with(":1234")
}

fn match_provider_for_remote<'a>(
    remote_addr: &str,
    provider_hosts: &[(String, &'a RoutingProvider)],
) -> Option<&'a RoutingProvider> {
    let lower = remote_addr.to_lowercase();
    for (host, prov) in provider_hosts {
        if host.is_empty() {
            continue;
        }
        if lower == *host || lower.starts_with(&format!("{}:", host)) {
            return Some(*prov);
        }
        if host.contains("11434") && lower.ends_with(":11434") {
            return Some(*prov);
        }
    }
    None
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

/// Extract trailing `:PORT` from `ip:port` or `[ipv6]:port`.
pub fn extract_port_from_addr(addr: &str) -> Option<u16> {
    let (_, port_str) = addr.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

/// Pure deterministic multi-hop host + Docker pipeline stitcher (unit-testable).
/// Stitches `HostProcess -> LocalRelay / LocalRouter / DockerContainer (incl. inter-container) -> RemoteEndpoint`,
/// strictly excluding same-PID internal loopback IPC (`owner.pid == cur_pid`).
#[allow(clippy::too_many_arguments)]
pub fn stitch_pipeline_from_pid(
    app_group_id: &str,
    start_pid: u32,
    start_name: &str,
    start_stopped: bool,
    raw_conns: &[RawTcpConn],
    listeners: &HashMap<u16, ListenerOwner>,
    docker_snap: &DockerSnapshot,
    disconnected_containers: &HashSet<String>,
    blocked_targets: &HashSet<String>,
    net_rates: &HashMap<u32, PidNetRate>,
    listen_addr: &str,
    default_slug: &str,
    attached_containers_out: &mut HashSet<String>,
) -> Vec<PipelineBlock> {
    let listen_port = extract_port_from_addr(listen_addr).unwrap_or(3425);
    let mut blocks = Vec::new();
    let mut block_seq = 0usize;

    let start_rate = net_rates.get(&start_pid).copied().unwrap_or_default();
    let start_hop = ChainHop {
        id: format!("pid:{}", start_pid),
        kind: HopKind::HostProcess,
        label: start_name.to_string(),
        detail: format!("PID {}", start_pid),
        pid: Some(start_pid),
        container_id: None,
        container_network: None,
        listen_port: None,
        tx_bytes_per_sec: start_rate.tx_bytes_per_sec,
        rx_bytes_per_sec: start_rate.rx_bytes_per_sec,
        blocked_or_paused: start_stopped,
        network_disconnected: false,
        probe_env_hint: None,
    };

    // Inspect outbound loopback connections from start_pid that hit LocalRouter, Docker port, or cross-PID LocalRelay
    for conn in raw_conns.iter().filter(|c| c.pid == start_pid) {
        if !is_loopback_addr(&conn.remote_addr) {
            continue;
        }
        let Some(dest_port) = extract_port_from_addr(&conn.remote_addr) else {
            continue;
        };

        let mut hops = vec![start_hop.clone()];
        let mut summary_chain: Vec<String> = Vec::new();
        let mut has_docker_hop = false;
        let mut final_target = conn.remote_addr.clone();
        let mut visited_pids: HashSet<u32> = HashSet::from([start_pid]);
        let mut visited_containers: HashSet<String> = HashSet::new();

        if is_router_addr(&conn.remote_addr, listen_addr) {
            let is_blocked = blocked_targets.contains(default_slug);
            hops.push(ChainHop {
                id: format!("router:{}", listen_port),
                kind: HopKind::LocalRouter,
                label: format!("Local Router (:{}", listen_port) + ")",
                detail: format!("{} · /p/{}", listen_addr, default_slug),
                pid: None,
                container_id: None,
                container_network: None,
                listen_port: Some(listen_port),
                tx_bytes_per_sec: start_rate.tx_bytes_per_sec,
                rx_bytes_per_sec: start_rate.rx_bytes_per_sec,
                blocked_or_paused: is_blocked,
                network_disconnected: false,
                probe_env_hint: None,
            });
            summary_chain.push(format!("Router :{}", listen_port));
            final_target = format!("Provider: {}", default_slug);
        } else if let Some(cid) = docker_snap.host_port_to_container.get(&dest_port) {
            has_docker_hop = true;
            append_docker_hops(
                cid,
                Some(dest_port),
                docker_snap,
                disconnected_containers,
                blocked_targets,
                listen_port,
                default_slug,
                &mut visited_containers,
                attached_containers_out,
                &mut hops,
                &mut summary_chain,
                &mut final_target,
            );
        } else if let Some(owner) = listeners.get(&dest_port) {
            // Strictly exclude same-PID internal loopback IPC!
            if owner.pid == start_pid {
                continue;
            }
            walk_host_relay_hops(
                owner,
                raw_conns,
                listeners,
                docker_snap,
                disconnected_containers,
                blocked_targets,
                net_rates,
                listen_addr,
                listen_port,
                default_slug,
                &mut visited_pids,
                &mut visited_containers,
                attached_containers_out,
                &mut hops,
                &mut summary_chain,
                &mut has_docker_hop,
                &mut final_target,
                0,
            );
        } else {
            continue;
        }

        if hops.len() >= 2 {
            block_seq += 1;
            let blocked = hops
                .iter()
                .any(|h| h.blocked_or_paused || h.network_disconnected);
            blocks.push(PipelineBlock {
                id: format!("pipe:{}:{}:{}", app_group_id, start_pid, block_seq),
                app_group_id: app_group_id.to_string(),
                summary_chain,
                has_docker_hop,
                hop_count: hops.len(),
                final_target,
                active_conn_count: 1,
                blocked,
                hops,
            });
        }
    }

    blocks
}

#[allow(clippy::too_many_arguments)]
fn walk_host_relay_hops(
    owner: &ListenerOwner,
    raw_conns: &[RawTcpConn],
    listeners: &HashMap<u16, ListenerOwner>,
    docker_snap: &DockerSnapshot,
    disconnected_containers: &HashSet<String>,
    blocked_targets: &HashSet<String>,
    net_rates: &HashMap<u32, PidNetRate>,
    listen_addr: &str,
    listen_port: u16,
    default_slug: &str,
    visited_pids: &mut HashSet<u32>,
    visited_containers: &mut HashSet<String>,
    attached_containers_out: &mut HashSet<String>,
    hops: &mut Vec<ChainHop>,
    summary_chain: &mut Vec<String>,
    has_docker_hop: &mut bool,
    final_target: &mut String,
    depth: usize,
) {
    if depth >= 4 || !visited_pids.insert(owner.pid) {
        return;
    }

    let rate = net_rates.get(&owner.pid).copied().unwrap_or_default();
    hops.push(ChainHop {
        id: format!("relay:{}:{}", owner.pid, owner.port),
        kind: HopKind::LocalRelay,
        label: format!("{} (:{}", owner.proc_name, owner.port) + ")",
        detail: format!("PID {} · {}", owner.pid, owner.bind_addr),
        pid: Some(owner.pid),
        container_id: None,
        container_network: None,
        listen_port: Some(owner.port),
        tx_bytes_per_sec: rate.tx_bytes_per_sec,
        rx_bytes_per_sec: rate.rx_bytes_per_sec,
        blocked_or_paused: false,
        network_disconnected: false,
        probe_env_hint: Some(format!(
            "export OPENAI_BASE_URL=http://{}/p/{}/v1",
            listen_addr, default_slug
        )),
    });
    summary_chain.push(format!("{} :{}", owner.proc_name, owner.port));
    *final_target = format!("{} :{}", owner.proc_name, owner.port);

    // Follow outbound connections from this relay PID
    let mut followed_any = false;
    for down in raw_conns.iter().filter(|c| c.pid == owner.pid) {
        if is_loopback_addr(&down.remote_addr) {
            if let Some(next_port) = extract_port_from_addr(&down.remote_addr) {
                if let Some(cid) = docker_snap.host_port_to_container.get(&next_port) {
                    *has_docker_hop = true;
                    append_docker_hops(
                        cid,
                        Some(next_port),
                        docker_snap,
                        disconnected_containers,
                        blocked_targets,
                        listen_port,
                        default_slug,
                        visited_containers,
                        attached_containers_out,
                        hops,
                        summary_chain,
                        final_target,
                    );
                    followed_any = true;
                    break;
                } else if let Some(next_owner) = listeners.get(&next_port) {
                    if next_owner.pid != owner.pid {
                        walk_host_relay_hops(
                            next_owner,
                            raw_conns,
                            listeners,
                            docker_snap,
                            disconnected_containers,
                            blocked_targets,
                            net_rates,
                            listen_addr,
                            listen_port,
                            default_slug,
                            visited_pids,
                            visited_containers,
                            attached_containers_out,
                            hops,
                            summary_chain,
                            has_docker_hop,
                            final_target,
                            depth + 1,
                        );
                        followed_any = true;
                        break;
                    }
                }
            }
        }
    }

    if !followed_any {
        // Check first non-loopback external outbound connection from this relay PID
        if let Some(ext) = raw_conns
            .iter()
            .find(|c| c.pid == owner.pid && !is_loopback_addr(&c.remote_addr))
        {
            let host_only = ext
                .remote_addr
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(&ext.remote_addr);
            let is_blocked = blocked_targets.contains(&ext.remote_addr.to_lowercase())
                || blocked_targets.contains(&host_only.to_lowercase());
            hops.push(ChainHop {
                id: format!("ep:{}", ext.remote_addr),
                kind: HopKind::RemoteEndpoint,
                label: ext.remote_addr.clone(),
                detail: if is_tun_fake_ip(&ext.remote_addr) {
                    "TUN Fake-IP · External".to_string()
                } else {
                    "External TCP".to_string()
                },
                pid: None,
                container_id: None,
                container_network: None,
                listen_port: extract_port_from_addr(&ext.remote_addr),
                tx_bytes_per_sec: 0,
                rx_bytes_per_sec: 0,
                blocked_or_paused: is_blocked,
                network_disconnected: false,
                probe_env_hint: None,
            });
            *final_target = ext.remote_addr.clone();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn append_docker_hops(
    short_id: &str,
    mapped_host_port: Option<u16>,
    docker_snap: &DockerSnapshot,
    disconnected_containers: &HashSet<String>,
    blocked_targets: &HashSet<String>,
    listen_port: u16,
    default_slug: &str,
    visited_containers: &mut HashSet<String>,
    attached_containers_out: &mut HashSet<String>,
    hops: &mut Vec<ChainHop>,
    summary_chain: &mut Vec<String>,
    final_target: &mut String,
) {
    if visited_containers.len() >= 4 || !visited_containers.insert(short_id.to_string()) {
        return;
    }
    let Some(&idx) = docker_snap.by_id.get(short_id) else {
        return;
    };
    let c: &ContainerInfo = &docker_snap.containers[idx];
    attached_containers_out.insert(c.short_id.clone());

    let net_disc = disconnected_containers.contains(&c.short_id);
    let port_label = mapped_host_port
        .or_else(|| c.host_ports.keys().next().copied())
        .map(|p| format!(" :{}", p))
        .unwrap_or_default();
    let detail = format!(
        "{} · {}",
        c.image,
        c.primary_ip.as_deref().unwrap_or("no-ip")
    );

    hops.push(ChainHop {
        id: format!("docker:{}", c.short_id),
        kind: HopKind::DockerContainer,
        label: format!("{} (Docker{})", c.name, port_label),
        detail,
        pid: None,
        container_id: Some(c.short_id.clone()),
        container_network: c.primary_network.clone(),
        listen_port: mapped_host_port.or_else(|| c.host_ports.keys().next().copied()),
        tx_bytes_per_sec: 0,
        rx_bytes_per_sec: 0,
        blocked_or_paused: c.paused,
        network_disconnected: net_disc,
        probe_env_hint: Some(format!(
            "-e OPENAI_BASE_URL=http://host.docker.internal:{}/p/{}/v1",
            listen_port, default_slug
        )),
    });
    summary_chain.push(format!("Docker: {}", c.name));
    *final_target = format!("Docker: {}", c.name);

    // Follow container-to-container bridge IP hop first, then external TCP hop
    let mut followed_peer = false;
    for tcp in &c.active_tcp_conns {
        if let Some(peer_cid) = docker_snap.ip_to_container.get(&tcp.remote_ip) {
            if peer_cid != &c.short_id && !visited_containers.contains(peer_cid) {
                append_docker_hops(
                    peer_cid,
                    Some(tcp.remote_port),
                    docker_snap,
                    disconnected_containers,
                    blocked_targets,
                    listen_port,
                    default_slug,
                    visited_containers,
                    attached_containers_out,
                    hops,
                    summary_chain,
                    final_target,
                );
                followed_peer = true;
                break;
            }
        }
    }

    if !followed_peer {
        if let Some(ext) = c
            .active_tcp_conns
            .iter()
            .find(|t| !docker_snap.ip_to_container.contains_key(&t.remote_ip))
        {
            let remote_addr = format!("{}:{}", ext.remote_ip, ext.remote_port);
            let is_blocked = blocked_targets.contains(&remote_addr.to_lowercase())
                || blocked_targets.contains(&ext.remote_ip.to_lowercase());
            hops.push(ChainHop {
                id: format!("ep:{}", remote_addr),
                kind: HopKind::RemoteEndpoint,
                label: remote_addr.clone(),
                detail: "Container External TCP".to_string(),
                pid: None,
                container_id: None,
                container_network: None,
                listen_port: Some(ext.remote_port),
                tx_bytes_per_sec: 0,
                rx_bytes_per_sec: 0,
                blocked_or_paused: is_blocked,
                network_disconnected: false,
                probe_env_hint: None,
            });
            *final_target = remote_addr;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn attach_pipeline_blocks_to_groups(
    app_groups: &mut [AppGroupNode],
    processes: &[ProcessNode],
    raw_conns: &[RawTcpConn],
    listeners: &HashMap<u16, ListenerOwner>,
    docker_snap: &DockerSnapshot,
    disconnected_containers: &HashSet<String>,
    blocked_targets: &HashSet<String>,
    net_rates: &HashMap<u32, PidNetRate>,
    listen_addr: &str,
    default_slug: &str,
) -> HashSet<String> {
    let proc_by_pid: HashMap<u32, &ProcessNode> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut attached_containers = HashSet::new();

    for group in app_groups.iter_mut() {
        let mut group_blocks = Vec::new();
        for &pid in &group.pids {
            let Some(pnode) = proc_by_pid.get(&pid) else {
                continue;
            };
            let stitched = stitch_pipeline_from_pid(
                &group.id,
                pid,
                &pnode.name,
                pnode.stopped,
                raw_conns,
                listeners,
                docker_snap,
                disconnected_containers,
                blocked_targets,
                net_rates,
                listen_addr,
                default_slug,
                &mut attached_containers,
            );
            group_blocks.extend(stitched);
        }

        // Deduplicate pipelines with identical summary_chain + final_target
        let mut deduped: Vec<PipelineBlock> = Vec::new();
        for blk in group_blocks {
            if let Some(existing) = deduped
                .iter_mut()
                .find(|e| e.summary_chain == blk.summary_chain && e.final_target == blk.final_target)
            {
                existing.active_conn_count += 1;
            } else {
                deduped.push(blk);
            }
        }

        if let Some(primary) = deduped.first() {
            group.has_chained_block = primary.hop_count >= 2 && !primary.summary_chain.is_empty();
            group.chain_summary = primary.summary_chain.clone();
            if primary.has_docker_hop && group.primary_target == "Idle" {
                group.primary_target = primary.final_target.clone();
            }
        }
        group.pipeline_blocks = deduped;
    }

    attached_containers
}

/// Build standalone `AppGroupNode`s (`isDockerStack: true`) for AI containers/Compose stacks not attached under a host app.
pub fn build_standalone_docker_groups(
    docker_snap: &DockerSnapshot,
    attached_containers: &HashSet<String>,
    disconnected_containers: &HashSet<String>,
    blocked_targets: &HashSet<String>,
    listen_addr: &str,
    default_slug: &str,
) -> Vec<AppGroupNode> {
    if !docker_snap.available {
        return Vec::new();
    }
    let listen_port = extract_port_from_addr(listen_addr).unwrap_or(3425);
    let mut stack_map: HashMap<String, Vec<&ContainerInfo>> = HashMap::new();

    for c in &docker_snap.containers {
        if !c.is_ai_related || attached_containers.contains(&c.short_id) {
            continue;
        }
        let stack_key = c
            .compose_project
            .clone()
            .unwrap_or_else(|| c.name.clone());
        stack_map.entry(stack_key).or_default().push(c);
    }

    let mut groups = Vec::new();
    for (stack_key, members) in stack_map {
        let group_id = format!("docker-stack:{}", normalize_slug(&stack_key));
        let mut blocks = Vec::new();
        let mut visited_global = HashSet::new();
        let mut total_conns = 0usize;
        let mut any_paused = false;

        for (i, c) in members.iter().enumerate() {
            if visited_global.contains(&c.short_id) {
                continue;
            }
            if c.paused {
                any_paused = true;
            }
            total_conns += c.active_tcp_conns.len();

            let mut hops = Vec::new();
            let mut summary_chain = Vec::new();
            let mut final_target = c.name.clone();
            let mut visited_local = HashSet::new();
            let mut dummy_attached = HashSet::new();

            append_docker_hops(
                &c.short_id,
                None,
                docker_snap,
                disconnected_containers,
                blocked_targets,
                listen_port,
                default_slug,
                &mut visited_local,
                &mut dummy_attached,
                &mut hops,
                &mut summary_chain,
                &mut final_target,
            );
            visited_global.extend(visited_local);

            let blocked = hops
                .iter()
                .any(|h| h.blocked_or_paused || h.network_disconnected);
            blocks.push(PipelineBlock {
                id: format!("pipe:{}:{}", group_id, i + 1),
                app_group_id: group_id.clone(),
                summary_chain,
                has_docker_hop: true,
                hop_count: hops.len(),
                final_target,
                active_conn_count: c.active_tcp_conns.len().max(1),
                blocked,
                hops,
            });
        }

        let primary_summary = blocks
            .first()
            .map(|b| b.summary_chain.clone())
            .unwrap_or_default();
        let primary_target = blocks
            .first()
            .map(|b| b.final_target.clone())
            .unwrap_or_else(|| "Idle".to_string());

        groups.push(AppGroupNode {
            id: group_id,
            name: format!("Docker · {}", stack_key),
            pids: Vec::new(),
            primary_via: TransportVia::Direct,
            primary_target,
            extra_target_count: blocks.len().saturating_sub(1),
            active_conn_count: total_conns,
            routed_req_count: 0,
            tx_bytes_per_sec: 0,
            rx_bytes_per_sec: 0,
            total_tx_bytes: 0,
            total_rx_bytes: 0,
            cpu_usage_pct: 0.0,
            memory_mb: 0.0,
            any_stopped: any_paused,
            is_docker_stack: true,
            chain_summary: primary_summary,
            has_chained_block: !blocks.is_empty(),
            pipeline_blocks: blocks,
            burst_tx_bytes_10s: 0,
            burst_alert: false,
        });
    }

    groups
}

#[cfg(target_os = "macos")]
fn read_active_tcp_and_listeners(self_pid: u32) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>) {
    let output = match Command::new("lsof")
        .args(["-iTCP", "-n", "-P", "+c", "0"])
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => return (Vec::new(), HashMap::new()),
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_lsof_tcp_with_listeners(&stdout, self_pid)
}

#[cfg(target_os = "windows")]
fn read_active_tcp_and_listeners(self_pid: u32) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>) {
    let output = match Command::new("netstat").args(["-ano", "-p", "tcp"]).output() {
        Ok(out) if out.status.success() => out,
        _ => return (Vec::new(), HashMap::new()),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_netstat_tcp_with_listeners(&stdout, self_pid)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn read_active_tcp_and_listeners(self_pid: u32) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>) {
    let output = match Command::new("lsof")
        .args(["-iTCP", "-n", "-P", "+c", "0"])
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => return (Vec::new(), HashMap::new()),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_lsof_tcp_with_listeners(&stdout, self_pid)
}

/// Parse `lsof -iTCP -n -P +c 0` into `(active_conns, listen_port_owners)` safely even when COMMAND contains spaces.
pub fn parse_lsof_tcp_with_listeners(
    stdout: &str,
    self_pid: u32,
) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>) {
    let mut conns = Vec::new();
    let mut listeners: HashMap<u16, ListenerOwner> = HashMap::new();

    for line in stdout.lines().skip(1) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(tcp_idx) = tokens.iter().position(|t| *t == "TCP") else {
            continue;
        };
        if tcp_idx < 6 || tcp_idx + 1 >= tokens.len() {
            continue;
        }

        let pid_idx_opt = (1..tcp_idx)
            .rev()
            .find(|&i| tokens[i] == "IPv4" || tokens[i] == "IPv6")
            .and_then(|type_idx| type_idx.checked_sub(3));

        let Some(pid_idx) = pid_idx_opt else {
            continue;
        };
        let Ok(pid) = tokens[pid_idx].parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }

        let proc_name = tokens[..pid_idx].join(" ");
        let name_field = tokens[tcp_idx + 1];
        let state = tokens
            .get(tcp_idx + 2)
            .map(|s| s.trim_matches(|c| c == '(' || c == ')').to_string())
            .unwrap_or_else(|| "UNKNOWN".to_string());

        if state == "LISTEN" {
            if let Some(port) = extract_port_from_addr(name_field) {
                listeners.entry(port).or_insert(ListenerOwner {
                    pid,
                    proc_name,
                    bind_addr: name_field.to_string(),
                    port,
                });
            }
            continue;
        }

        if matches!(state.as_str(), "CLOSED" | "CLOSE_WAIT" | "TIME_WAIT")
            || !name_field.contains("->")
        {
            continue;
        }

        if let Some((local_addr, remote_addr)) = name_field.split_once("->") {
            conns.push(RawTcpConn {
                pid,
                local_addr: local_addr.to_string(),
                remote_addr: remote_addr.to_string(),
                state,
            });
        }
    }
    (conns, listeners)
}

/// Backward-compatible wrapper returning only active TCP connections.
pub fn parse_lsof_tcp_output(stdout: &str, self_pid: u32) -> Vec<RawTcpConn> {
    parse_lsof_tcp_with_listeners(stdout, self_pid).0
}

#[allow(dead_code)]
fn parse_netstat_tcp_with_listeners(
    stdout: &str,
    self_pid: u32,
) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>) {
    let mut conns = Vec::new();
    let mut listeners: HashMap<u16, ListenerOwner> = HashMap::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 5 || !tokens[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        let local_addr = tokens[1];
        let remote_addr = tokens[2];
        let state = tokens[3];
        let Ok(pid) = tokens[4].parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        if state.eq_ignore_ascii_case("LISTENING") {
            if let Some(port) = extract_port_from_addr(local_addr) {
                listeners.entry(port).or_insert(ListenerOwner {
                    pid,
                    proc_name: format!("pid-{}", pid),
                    bind_addr: local_addr.to_string(),
                    port,
                });
            }
            continue;
        }
        if state.eq_ignore_ascii_case("CLOSE_WAIT")
            || state.eq_ignore_ascii_case("TIME_WAIT")
            || remote_addr.ends_with(":0")
        {
            continue;
        }
        conns.push(RawTcpConn {
            pid,
            local_addr: local_addr.to_string(),
            remote_addr: remote_addr.to_string(),
            state: state.to_string(),
        });
    }
    (conns, listeners)
}

// Keep unused import warning clean on non-unix targets
#[allow(dead_code)]
const _IPV4_CHECK: Ipv4Addr = Ipv4Addr::LOCALHOST;
