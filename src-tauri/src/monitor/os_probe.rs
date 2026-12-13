use crate::monitor::ai_destinations::{is_ai_destination_host, AiDestinationResolver};
pub use crate::monitor::app_signatures::classify_canonical_app;
use crate::monitor::app_signatures::{classify_destination_fallback, match_process_signature};
use crate::monitor::cmd_timeout::run_command_with_timeout;
use crate::monitor::controls::{ControlJournal, StoppedProcessRecord};
use crate::monitor::docker_probe::{ContainerInfo, DockerProbe, DockerSnapshot};
use crate::monitor::errors::ProcControlError;
use crate::monitor::net_rates::PidNetRate;
use crate::monitor::providers::{extract_host_from_url, normalize_slug};
use crate::monitor::{
    now_ms, AppGroupNode, ChainHop, ConnectionEdge, EndpointNode, HopKind, NetworkInterfaceStat,
    PeerRouteInfo, PipelineBlock, ProcessNode, ProviderStats, RoutingProvider, TransportVia,
};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use sysinfo::{Networks, ProcessesToUpdate, System};

const PID_LAST_ROUTE_TTL: Duration = Duration::from_secs(300);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

const CRITICAL_SYSTEM_PROCESS_NAMES: &[&str] = &[
    "windowserver",
    "finder",
    "dock",
    "loginwindow",
    "launchd",
    "systemuiserver",
    "kernel_task",
    "coreaudiod",
    "sshd",
    "init",
    "systemd",
];

#[derive(Debug, Clone)]
pub struct RawTcpConn {
    pub pid: u32,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time: u64,
    pub name: String,
}

#[derive(Debug, Clone)]
struct ProcInfo {
    ppid: u32,
    start_time: u64,
    name: String,
    exe_path: String,
    cmd_args: Vec<String>,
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
    pub socket_probe_backend: String,
    pub self_cpu_usage_pct: f32,
    pub self_memory_mb: f64,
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
                .name("lucent-rdns".to_string())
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

#[derive(Debug, Clone)]
struct LiveProcCheck {
    start_time: u64,
    name: String,
    exe_path: String,
    is_stopped_os: bool,
    #[cfg(unix)]
    uid: Option<libc::uid_t>,
}

/// Real-time OS process, TCP socket, and hardware NIC probe (100% ground-truth).
pub struct OsProbe {
    system: RwLock<System>,
    networks: RwLock<(Networks, Instant)>,
    journal: Option<Arc<ControlJournal>>,
    tracked_identities: RwLock<HashMap<u32, ProcessIdentity>>,
    stopped_pids: RwLock<HashMap<u32, StoppedProcessRecord>>,
    pid_last_route: RwLock<HashMap<u32, (PeerRouteInfo, Instant)>>,
    dns_cache: DnsCache,
    ai_destinations: AiDestinationResolver,
}

impl Default for OsProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl OsProbe {
    pub fn new() -> Self {
        Self::with_journal(None)
    }

    pub fn with_journal(journal: Option<Arc<ControlJournal>>) -> Self {
        Self {
            system: RwLock::new(System::new()),
            networks: RwLock::new((Networks::new_with_refreshed_list(), Instant::now())),
            journal,
            tracked_identities: RwLock::new(HashMap::new()),
            stopped_pids: RwLock::new(HashMap::new()),
            pid_last_route: RwLock::new(HashMap::new()),
            dns_cache: DnsCache::default(),
            ai_destinations: AiDestinationResolver::new(),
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
        self.collect_with_context(
            providers,
            traffic_stats,
            net_rates,
            docker_probe,
            blocked_targets,
            listen_addr,
            &HashMap::new(),
            &[],
        )
    }

    /// Collect real AI processes, software groups, multi-hop pipeline blocks, active TCP connections, endpoints, and NIC stats
    /// using real per-socket `peer_routes` and strict PID-lineage exclusion (`extra_self_pids`).
    #[allow(clippy::too_many_arguments)]
    pub fn collect_with_context(
        &self,
        providers: &[RoutingProvider],
        traffic_stats: &HashMap<String, ProviderStats>,
        net_rates: &HashMap<u32, PidNetRate>,
        docker_probe: &DockerProbe,
        blocked_targets: &HashSet<String>,
        listen_addr: &str,
        peer_routes: &HashMap<String, PeerRouteInfo>,
        extra_self_pids: &[u32],
    ) -> OsCollectResult {
        let self_pid = std::process::id();
        let (proc_map, self_lineage, self_cpu_usage_pct, self_memory_mb) =
            self.read_os_processes(self_pid, extra_self_pids);
        let (mut raw_conns, mut listeners, socket_probe_backend) =
            read_active_tcp_and_listeners(self_pid);
        raw_conns.retain(|c| !self_lineage.contains(&c.pid));
        listeners.retain(|_, owner| !self_lineage.contains(&owner.pid));
        let interface_stats = self.collect_interface_stats();

        // Collect all loopback destination ports referenced by any host process so Docker probe can link them
        let host_referenced_ports: HashSet<u16> = raw_conns
            .iter()
            .filter(|c| is_loopback_addr(&c.remote_addr))
            .filter_map(|c| extract_port_from_addr(&c.remote_addr))
            .collect();
        let docker_snap = docker_probe.collect(&host_referenced_ports);
        let disconnected_containers = docker_probe.disconnected_set();

        // 1. Identify primary AI processes via layered signature table (full exe_path + untruncated cmd_args)
        let mut tracked_pids: HashSet<u32> = HashSet::new();
        for (pid, info) in &proc_map {
            if match_process_signature(&info.name, &info.exe_path, &info.cmd_args).is_some() {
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

        // 3. Include any process actively connected to our local router, a Docker mapped port,
        // a registered provider host/port, OR a known AI API destination (via DNS IP cache or Clash/mihomo TUN Fake-IP map).
        let provider_hosts: Vec<(String, &RoutingProvider)> = providers
            .iter()
            .filter(|p| p.enabled)
            .map(|p| (extract_host_from_url(&p.upstream_url).to_lowercase(), p))
            .collect();
        let extra_provider_host_names: Vec<String> =
            provider_hosts.iter().map(|(h, _)| h.clone()).collect();
        self.ai_destinations
            .ensure_dns_refreshed(&extra_provider_host_names);

        if raw_conns.iter().any(|c| is_tun_fake_ip(&c.remote_addr)) {
            self.ai_destinations.refresh_clash_if_needed();
        }

        let mut pid_destination_ai_host: HashMap<u32, String> = HashMap::new();

        for conn in &raw_conns {
            let docker_hit = is_loopback_addr(&conn.remote_addr)
                && extract_port_from_addr(&conn.remote_addr)
                    .map(|p| docker_snap.host_port_to_container.contains_key(&p))
                    .unwrap_or(false);
            let destination_host = if is_tun_fake_ip(&conn.remote_addr) {
                self.ai_destinations
                    .lookup_clash_host(&conn.local_addr, &conn.remote_addr)
            } else if !is_router_addr(&conn.remote_addr, listen_addr) {
                self.ai_destinations.lookup_known_ip(&conn.remote_addr)
            } else {
                None
            };
            let ai_dest_hit = destination_host
                .as_deref()
                .map(|h| is_ai_destination_host(h, &extra_provider_host_names))
                .unwrap_or(false);

            if (is_router_addr(&conn.remote_addr, listen_addr)
                || is_known_local_model_port(&conn.remote_addr)
                || docker_hit
                || ai_dest_hit
                || match_provider_for_remote(&conn.remote_addr, &provider_hosts).is_some())
                && proc_map.contains_key(&conn.pid)
            {
                tracked_pids.insert(conn.pid);
                if ai_dest_hit {
                    if let Some(host) = destination_host {
                        pid_destination_ai_host.entry(conn.pid).or_insert(host);
                    }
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
                if let Some(sig) = match_process_signature(&info.name, &info.exe_path, &info.cmd_args) {
                    pid_groups.insert(pid, (sig.id.to_string(), sig.display_name.to_string()));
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
                if let Some(ai_host) = pid_destination_ai_host.get(&pid) {
                    let (id, display) =
                        classify_destination_fallback(&info.name, &info.exe_path, ai_host);
                    pid_groups.insert(pid, (id, display));
                } else {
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
        }

        // Update tracked_identities allowlist with (pid, start_time, name) and prune exited/recycled PIDs
        if let Ok(mut guard) = self.tracked_identities.write() {
            guard.retain(|pid, ident| {
                proc_map
                    .get(pid)
                    .map(|p| p.start_time == ident.start_time)
                    .unwrap_or(false)
            });
            for &pid in &tracked_pids {
                if let Some(info) = proc_map.get(&pid) {
                    guard.insert(
                        pid,
                        ProcessIdentity {
                            pid,
                            start_time: info.start_time,
                            name: info.name.clone(),
                        },
                    );
                }
            }
        }

        // Update per-PID last observed router route (5-minute TTL) from active peer_routes
        let now = Instant::now();
        let pid_fallback_routes: HashMap<u32, PeerRouteInfo> =
            if let Ok(mut guard) = self.pid_last_route.write() {
                guard.retain(|pid, (_, ts)| {
                    proc_map.contains_key(pid) && now.duration_since(*ts) <= PID_LAST_ROUTE_TTL
                });
                for conn in &raw_conns {
                    if is_router_addr(&conn.remote_addr, listen_addr) {
                        if let Some(info) = peer_routes.get(&conn.local_addr) {
                            guard.insert(conn.pid, (info.clone(), now));
                        }
                    }
                }
                guard
                    .iter()
                    .map(|(&pid, (info, _))| (pid, info.clone()))
                    .collect()
            } else {
                HashMap::new()
            };

        let stopped_map = self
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
            let is_router_conn = is_router_addr(&conn.remote_addr, listen_addr);
            let resolved_host = if is_router_conn {
                None
            } else if tun_fake {
                self.ai_destinations
                    .lookup_clash_host(&conn.local_addr, &conn.remote_addr)
            } else {
                self.ai_destinations
                    .lookup_known_ip(&conn.remote_addr)
                    .or_else(|| self.dns_cache.lookup_non_blocking(&conn.remote_addr))
            };

            let (via, target_id, target_label, matched_prov_opt, actual_route_opt) =
                if is_router_conn {
                    let route_info = peer_routes
                        .get(&conn.local_addr)
                        .or_else(|| pid_fallback_routes.get(&conn.pid));
                    if let Some(info) = route_info {
                        let tid = format!("prov:{}", info.provider_slug);
                        let tlabel = info.provider_name.clone();
                        let matched = providers.iter().find(|p| p.slug == info.provider_slug);
                        (TransportVia::Router, tid, tlabel, matched, Some(info))
                    } else {
                        (
                            TransportVia::Router,
                            "router:local".to_string(),
                            format!("Local Router ({})", listen_addr),
                            None,
                            None,
                        )
                    }
                } else if let Some(matched_prov) =
                    match_provider_for_remote(&conn.remote_addr, &provider_hosts)
                {
                    (
                        TransportVia::Direct,
                        matched_prov.id.clone(),
                        matched_prov.name.clone(),
                        Some(matched_prov),
                        None,
                    )
                } else {
                    let tid = format!("host:{}", conn.remote_addr);
                    let tlabel = resolved_host
                        .clone()
                        .unwrap_or_else(|| conn.remote_addr.clone());
                    (TransportVia::Direct, tid, tlabel, None, None)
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
                } else if let Some(info) = actual_route_opt {
                    let stats = traffic_stats
                        .get(&info.provider_slug)
                        .cloned()
                        .unwrap_or_default();
                    EndpointNode {
                        id: target_id.clone(),
                        label: info.provider_name.clone(),
                        subtitle: format!("{} · /p/{}", info.upstream_host, info.provider_slug),
                        via,
                        is_configured_provider: true,
                        provider_slug: Some(info.provider_slug.clone()),
                        resolved_host: None,
                        is_tun_fake_ip: false,
                        active_conn_count: 0,
                        routed_req_count: stats.routed_req_count,
                        total_tx_bytes: stats.total_tx_bytes,
                        total_rx_bytes: stats.total_rx_bytes,
                    }
                } else {
                    let subtitle = if is_router_conn {
                        format!("{} · awaiting request", listen_addr)
                    } else if tun_fake {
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
                let is_tracked_stopped = stopped_map
                    .get(&pid)
                    .map(|rec| rec.start_time == info.start_time)
                    .unwrap_or(false);
                Some(ProcessNode {
                    pid,
                    ppid: info.ppid,
                    app_group_id,
                    name: info.name.clone(),
                    cmd_summary: info.cmd_summary.clone(),
                    active_conn_count: total,
                    routed_conn_count: routed,
                    direct_conn_count: direct,
                    stopped: info.is_stopped_os || is_tracked_stopped,
                    stopped_by_lucent: is_tracked_stopped,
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
            peer_routes,
            Some(&pid_fallback_routes),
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
            socket_probe_backend: socket_probe_backend.to_string(),
            self_cpu_usage_pct,
            self_memory_mb,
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

    /// Register an arbitrary live PID in `tracked_identities` with its real OS `(pid, start_time, name)`.
    /// Intended for clean integration tests exercising real process controls without relying on AI keyword names.
    /// Excluded from release binaries.
    #[cfg(any(test, debug_assertions))]
    pub fn register_tracked_pid_for_test(&self, pid: u32) -> Result<(), String> {
        let target = sysinfo::Pid::from_u32(pid);
        let identity = {
            let mut sys = self
                .system
                .write()
                .map_err(|_| "Failed to acquire OS process lock".to_string())?;
            sys.refresh_processes(ProcessesToUpdate::Some(&[target]));
            let proc_entry = sys
                .process(target)
                .ok_or_else(|| format!("PID {} does not exist", pid))?;
            ProcessIdentity {
                pid,
                start_time: proc_entry.start_time(),
                name: proc_entry.name().to_string_lossy().to_string(),
            }
        };

        if let Ok(mut guard) = self.tracked_identities.write() {
            guard.insert(pid, identity);
        }
        Ok(())
    }

    /// Send real SIGSTOP / SIGCONT to a validated, tracked OS PID (macOS/Unix), with WAL persistence and `start_time` reuse protection.
    pub fn set_process_stopped(&self, pid: u32, stopped: bool) -> Result<(), ProcControlError> {
        self.set_process_stopped_inner(pid, stopped, false)
    }

    /// Freeze a validated, tracked OS PID via SIGSTOP as an automatic burst-fuse action (`auto_frozen = true` in WAL).
    pub fn set_process_stopped_auto(&self, pid: u32) -> Result<(), ProcControlError> {
        self.set_process_stopped_inner(pid, true, true)
    }

    /// Whether Lucent itself froze `pid` (manual pause or burst auto-freeze) and still tracks it,
    /// as opposed to a process that is merely stopped at the OS level (e.g. Ctrl+Z in a terminal).
    pub fn is_stopped_by_lucent(&self, pid: u32) -> bool {
        self.stopped_pids
            .read()
            .map(|g| g.contains_key(&pid))
            .unwrap_or(false)
    }

    /// Record `pid` as frozen by Lucent without signalling anything (tests only).
    #[cfg(test)]
    pub fn mark_stopped_by_lucent_for_test(&self, pid: u32) {
        if let Ok(mut guard) = self.stopped_pids.write() {
            guard.insert(
                pid,
                StoppedProcessRecord {
                    pid,
                    start_time: 1,
                    name: "test".to_string(),
                    auto_frozen: false,
                    frozen_at_ms: 0,
                },
            );
        }
    }

    fn inspect_live_process_with_parents(
        &self,
        pid: u32,
    ) -> Result<(Option<LiveProcCheck>, HashMap<u32, u32>), ProcControlError> {
        let mut sys = self
            .system
            .write()
            .map_err(|_| ProcControlError::LockPoisoned)?;
        sys.refresh_processes(ProcessesToUpdate::All);

        let parent_map: HashMap<u32, u32> = sys
            .processes()
            .iter()
            .map(|(p, entry)| (p.as_u32(), entry.parent().map(|pp| pp.as_u32()).unwrap_or(0)))
            .collect();

        let live = sys.process(sysinfo::Pid::from_u32(pid)).map(|proc_entry| {
            LiveProcCheck {
                start_time: proc_entry.start_time(),
                name: proc_entry.name().to_string_lossy().to_string(),
                exe_path: proc_entry
                    .exe()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default(),
                is_stopped_os: is_process_stopped_os(pid, proc_entry),
                #[cfg(unix)]
                uid: proc_entry.user_id().map(|u| **u),
            }
        });

        Ok((live, parent_map))
    }

    fn set_process_stopped_inner(
        &self,
        pid: u32,
        stopped: bool,
        auto_frozen: bool,
    ) -> Result<(), ProcControlError> {
        let self_pid = std::process::id();
        if pid == self_pid || pid <= 1 {
            return Err(ProcControlError::ProtectedSystem {
                pid,
                detail: "self or system init PID".to_string(),
            });
        }

        if stopped {
            let (live_opt, parent_map) = self.inspect_live_process_with_parents(pid)?;
            let live = live_opt.ok_or(ProcControlError::NotFound { pid })?;

            let ancestors = collect_ancestor_pids(&parent_map, self_pid);
            if ancestors.contains(&pid) {
                return Err(ProcControlError::ProtectedSystem {
                    pid,
                    detail: "ancestor of Lucent".to_string(),
                });
            }
            let descendants = collect_self_lineage_pids(&parent_map, self_pid, &[]);
            if descendants.contains(&pid) {
                return Err(ProcControlError::ProtectedSystem {
                    pid,
                    detail: "Lucent or descendant PID".to_string(),
                });
            }

            #[cfg(unix)]
            {
                // SAFETY: geteuid is always safe to call on Unix.
                let my_euid = unsafe { libc::geteuid() };
                match live.uid {
                    Some(proc_uid) if proc_uid == my_euid => {}
                    Some(proc_uid) => {
                        return Err(ProcControlError::UidMismatch {
                            pid,
                            detail: format!("owned by UID {} (current UID {})", proc_uid, my_euid),
                        });
                    }
                    None => {
                        return Err(ProcControlError::UidMismatch {
                            pid,
                            detail: "unable to verify process UID".to_string(),
                        });
                    }
                }
            }

            if is_critical_system_process(&live.name, &live.exe_path) {
                return Err(ProcControlError::ProtectedSystem {
                    pid,
                    detail: format!("critical OS/system process '{}'", live.name),
                });
            }

            let tracked = self
                .tracked_identities
                .read()
                .ok()
                .and_then(|g| g.get(&pid).cloned())
                .ok_or(ProcControlError::Untracked { pid })?;

            if tracked.start_time != live.start_time {
                return Err(ProcControlError::PidReused { pid });
            }

            #[cfg(unix)]
            {
                let record = StoppedProcessRecord {
                    pid,
                    start_time: live.start_time,
                    name: live.name,
                    auto_frozen,
                    frozen_at_ms: now_ms(),
                };
                if let Some(ref journal) = self.journal {
                    journal.record_stopped_process(record.clone());
                }
                // SAFETY: Standard POSIX job-control signal sent to validated, tracked, same-UID target PID.
                let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if let Some(ref journal) = self.journal {
                        journal.remove_stopped_process(pid);
                    }
                    return Err(ProcControlError::SignalFailed {
                        pid,
                        detail: err.to_string(),
                    });
                }
                if let Ok(mut guard) = self.stopped_pids.write() {
                    guard.insert(pid, record);
                }
                Ok(())
            }

            #[cfg(not(unix))]
            {
                let _ = auto_frozen;
                Err(ProcControlError::UnsupportedPlatform)
            }
        } else {
            let existing_rec = self
                .stopped_pids
                .read()
                .ok()
                .and_then(|g| g.get(&pid).cloned());

            if let Some(rec) = existing_rec {
                let live_start_time = {
                    let target = sysinfo::Pid::from_u32(pid);
                    let mut sys = self
                        .system
                        .write()
                        .map_err(|_| ProcControlError::LockPoisoned)?;
                    sys.refresh_processes(ProcessesToUpdate::Some(&[target]));
                    sys.process(target).map(|p| p.start_time())
                };

                if live_start_time != Some(rec.start_time) {
                    tracing::warn!(
                        "Skipping SIGCONT for PID {} ('{}'): process exited or PID was recycled (expected start_time {}, live {:?})",
                        pid,
                        rec.name,
                        rec.start_time,
                        live_start_time
                    );
                    if let Ok(mut guard) = self.stopped_pids.write() {
                        guard.remove(&pid);
                    }
                    if let Some(ref journal) = self.journal {
                        journal.remove_stopped_process(pid);
                    }
                    return Ok(());
                }

                #[cfg(unix)]
                {
                    // SAFETY: Standard POSIX job-control signal sent to previously stopped PID with verified start_time.
                    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) };
                    if rc != 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() != Some(libc::ESRCH) {
                            return Err(ProcControlError::SignalFailed {
                                pid,
                                detail: err.to_string(),
                            });
                        }
                    }
                    if let Ok(mut guard) = self.stopped_pids.write() {
                        guard.remove(&pid);
                    }
                    if let Some(ref journal) = self.journal {
                        journal.remove_stopped_process(pid);
                    }
                    Ok(())
                }

                #[cfg(not(unix))]
                {
                    Err(ProcControlError::UnsupportedPlatform)
                }
            } else {
                // PID is not in stopped_pids: only allow SIGCONT if tracked with matching start_time,
                // passes lineage/UID/non-system checks, AND is currently in OS ProcessStatus::Stop.
                let (live_opt, parent_map) = self.inspect_live_process_with_parents(pid)?;
                let live = live_opt.ok_or(ProcControlError::NotFound { pid })?;

                let ancestors = collect_ancestor_pids(&parent_map, self_pid);
                if ancestors.contains(&pid) {
                    return Err(ProcControlError::ProtectedSystem {
                        pid,
                        detail: "ancestor of Lucent".to_string(),
                    });
                }
                let descendants = collect_self_lineage_pids(&parent_map, self_pid, &[]);
                if descendants.contains(&pid) {
                    return Err(ProcControlError::ProtectedSystem {
                        pid,
                        detail: "Lucent or descendant PID".to_string(),
                    });
                }

                #[cfg(unix)]
                {
                    // SAFETY: geteuid is always safe to call on Unix.
                    let my_euid = unsafe { libc::geteuid() };
                    match live.uid {
                        Some(proc_uid) if proc_uid == my_euid => {}
                        Some(proc_uid) => {
                            return Err(ProcControlError::UidMismatch {
                                pid,
                                detail: format!(
                                    "owned by UID {} (current UID {})",
                                    proc_uid, my_euid
                                ),
                            });
                        }
                        None => {
                            return Err(ProcControlError::UidMismatch {
                                pid,
                                detail: "unable to verify process UID".to_string(),
                            });
                        }
                    }
                }

                if is_critical_system_process(&live.name, &live.exe_path) {
                    return Err(ProcControlError::ProtectedSystem {
                        pid,
                        detail: format!("critical OS/system process '{}'", live.name),
                    });
                }

                let tracked = self
                    .tracked_identities
                    .read()
                    .ok()
                    .and_then(|g| g.get(&pid).cloned())
                    .ok_or(ProcControlError::Untracked { pid })?;

                if tracked.start_time != live.start_time {
                    return Err(ProcControlError::PidReused { pid });
                }

                if !live.is_stopped_os {
                    return Err(ProcControlError::NotStopped { pid });
                }

                #[cfg(unix)]
                {
                    // SAFETY: Standard POSIX job-control signal sent to validated, tracked, stopped target PID.
                    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) };
                    if rc != 0 {
                        let err = std::io::Error::last_os_error();
                        return Err(ProcControlError::SignalFailed {
                            pid,
                            detail: err.to_string(),
                        });
                    }
                    if let Some(ref journal) = self.journal {
                        journal.remove_stopped_process(pid);
                    }
                    Ok(())
                }

                #[cfg(not(unix))]
                {
                    Err(ProcControlError::UnsupportedPlatform)
                }
            }
        }
    }

    /// Drain all currently stopped processes tracked by this instance, verifying `start_time` match before sending `SIGCONT`,
    /// and removing each entry from the WAL journal.
    pub fn restore_all_stopped_processes(&self) {
        let records: Vec<StoppedProcessRecord> = if let Ok(mut guard) = self.stopped_pids.write() {
            guard.drain().map(|(_, rec)| rec).collect()
        } else {
            return;
        };
        if records.is_empty() {
            return;
        }

        let self_pid = std::process::id();
        let pids: Vec<sysinfo::Pid> = records
            .iter()
            .map(|r| sysinfo::Pid::from_u32(r.pid))
            .collect();
        let live_start_times: HashMap<u32, u64> = if let Ok(mut sys) = self.system.write() {
            sys.refresh_processes(ProcessesToUpdate::Some(&pids));
            records
                .iter()
                .filter_map(|r| {
                    sys.process(sysinfo::Pid::from_u32(r.pid))
                        .map(|p| (r.pid, p.start_time()))
                })
                .collect()
        } else {
            HashMap::new()
        };

        let mut failed_records: Vec<StoppedProcessRecord> = Vec::new();
        for rec in records {
            let mut resolved = true;
            if rec.pid > 1 && rec.pid != self_pid {
                let live_st = live_start_times.get(&rec.pid).copied();
                if live_st == Some(rec.start_time) {
                    #[cfg(unix)]
                    {
                        // SAFETY: Verified live PID + start_time match for process stopped by Lucent.
                        let rc = unsafe { libc::kill(rec.pid as libc::pid_t, libc::SIGCONT) };
                        if rc == 0 {
                            tracing::info!(
                                "Restored stopped PID {} ('{}') on shutdown",
                                rec.pid,
                                rec.name
                            );
                        } else {
                            let err = std::io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::ESRCH) {
                                tracing::info!(
                                    "PID {} ('{}') already exited before shutdown SIGCONT",
                                    rec.pid,
                                    rec.name
                                );
                            } else {
                                resolved = false;
                                tracing::warn!(
                                    "Failed to restore stopped PID {} ('{}'); retaining WAL record: {}",
                                    rec.pid,
                                    rec.name,
                                    err
                                );
                            }
                        }
                    }
                } else {
                    tracing::info!(
                        "Skipped restoring PID {} ('{}'): exited or PID recycled (expected start_time {}, live {:?})",
                        rec.pid,
                        rec.name,
                        rec.start_time,
                        live_st
                    );
                }
            }

            if resolved {
                if let Some(ref journal) = self.journal {
                    journal.remove_stopped_process(rec.pid);
                }
            } else {
                failed_records.push(rec);
            }
        }

        if !failed_records.is_empty() {
            if let Ok(mut guard) = self.stopped_pids.write() {
                for rec in failed_records {
                    guard.insert(rec.pid, rec);
                }
            }
        }
    }

    /// Deadlock-free emergency restore for fatal panic hooks.
    /// Never blocks on `self.stopped_pids` or `self.system` (falls back to reading the disk WAL
    /// and uses a fresh local `sysinfo::System` instance so same-thread lock re-entry cannot deadlock).
    pub fn try_restore_stopped_processes_nonblocking(&self) {
        let records: Vec<StoppedProcessRecord> = match self.stopped_pids.try_write() {
            Ok(mut guard) => guard.drain().map(|(_, rec)| rec).collect(),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                poisoned.into_inner().drain().map(|(_, rec)| rec).collect()
            }
            Err(std::sync::TryLockError::WouldBlock) => self
                .journal
                .as_ref()
                .and_then(|j| j.read_disk_for_emergency())
                .map(|c| c.stopped_processes)
                .unwrap_or_default(),
        };

        if records.is_empty() {
            return;
        }

        let self_pid = std::process::id();
        let pids: Vec<sysinfo::Pid> = records
            .iter()
            .map(|r| sysinfo::Pid::from_u32(r.pid))
            .collect();
        let mut local_sys = System::new();
        local_sys.refresh_processes(ProcessesToUpdate::Some(&pids));

        for rec in records {
            if rec.pid > 1 && rec.pid != self_pid {
                let live_st = local_sys
                    .process(sysinfo::Pid::from_u32(rec.pid))
                    .map(|p| p.start_time());
                if live_st == Some(rec.start_time) {
                    #[cfg(unix)]
                    {
                        // SAFETY: Verified live PID + start_time match for process stopped by Lucent.
                        let _ = unsafe { libc::kill(rec.pid as libc::pid_t, libc::SIGCONT) };
                    }
                }
            }
        }
    }

    /// Crash-recovery on startup: resume persisted stopped processes ONLY if the live PID still exists
    /// with an exact `start_time` match (and passes same-UID & non-system checks).
    /// Returns any unresolved records whose recovery failed so callers can keep them persisted in the WAL.
    pub fn recover_from_records(&self, records: &[StoppedProcessRecord]) -> Vec<StoppedProcessRecord> {
        if records.is_empty() {
            return Vec::new();
        }

        let self_pid = std::process::id();
        let pids: Vec<sysinfo::Pid> = records
            .iter()
            .map(|r| sysinfo::Pid::from_u32(r.pid))
            .collect();

        let live_map: HashMap<u32, LiveProcCheck> = if let Ok(mut sys) = self.system.write() {
            sys.refresh_processes(ProcessesToUpdate::Some(&pids));
            records
                .iter()
                .filter_map(|r| {
                    sys.process(sysinfo::Pid::from_u32(r.pid)).map(|p| {
                        (
                            r.pid,
                            LiveProcCheck {
                                start_time: p.start_time(),
                                name: p.name().to_string_lossy().to_string(),
                                exe_path: p
                                    .exe()
                                    .map(|e| e.to_string_lossy().to_string())
                                    .unwrap_or_default(),
                                is_stopped_os: is_process_stopped_os(r.pid, p),
                                #[cfg(unix)]
                                uid: p.user_id().map(|u| **u),
                            },
                        )
                    })
                })
                .collect()
        } else {
            return records.to_vec();
        };

        #[cfg(unix)]
        let my_euid = unsafe { libc::geteuid() };

        let mut remaining = Vec::new();
        for rec in records {
            if rec.pid <= 1 || rec.pid == self_pid {
                tracing::warn!(
                    "Skipping invalid WAL recovery PID {} ('{}')",
                    rec.pid,
                    rec.name
                );
                continue;
            }
            let Some(live) = live_map.get(&rec.pid) else {
                tracing::info!(
                    "Skipping WAL recovery for PID {} ('{}'): process no longer exists",
                    rec.pid,
                    rec.name
                );
                continue;
            };
            if live.start_time != rec.start_time {
                tracing::info!(
                    "Skipping WAL recovery for PID {} ('{}'): start_time mismatch (WAL {}, live {})",
                    rec.pid,
                    rec.name,
                    rec.start_time,
                    live.start_time
                );
                continue;
            }
            if is_critical_system_process(&live.name, &live.exe_path) {
                tracing::warn!(
                    "Skipping WAL recovery for critical system process '{}' (PID {})",
                    live.name,
                    rec.pid
                );
                continue;
            }
            #[cfg(unix)]
            {
                if live.uid != Some(my_euid) {
                    tracing::warn!(
                        "Skipping WAL recovery for PID {} ('{}'): UID mismatch ({:?} != {})",
                        rec.pid,
                        rec.name,
                        live.uid,
                        my_euid
                    );
                    continue;
                }
                // SAFETY: Verified live PID + exact start_time + same UID from persisted WAL record.
                let rc = unsafe { libc::kill(rec.pid as libc::pid_t, libc::SIGCONT) };
                if rc == 0 {
                    tracing::info!(
                        "Recovered stopped PID {} ('{}') from stale WAL",
                        rec.pid,
                        rec.name
                    );
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ESRCH) {
                        tracing::info!(
                            "WAL recovery PID {} ('{}') exited before SIGCONT",
                            rec.pid,
                            rec.name
                        );
                    } else {
                        tracing::warn!(
                            "Failed WAL recovery SIGCONT for PID {} ('{}'); retaining WAL record: {}",
                            rec.pid,
                            rec.name,
                            err
                        );
                        remaining.push(rec.clone());
                    }
                }
            }
        }
        remaining
    }

    fn read_os_processes(
        &self,
        self_pid: u32,
        extra_self_pids: &[u32],
    ) -> (HashMap<u32, ProcInfo>, HashSet<u32>, f32, f64) {
        let mut map = HashMap::new();
        let Ok(mut sys) = self.system.write() else {
            let fallback = collect_self_lineage_pids(&HashMap::new(), self_pid, extra_self_pids);
            return (map, fallback, 0.0, 0.0);
        };
        sys.refresh_processes(ProcessesToUpdate::All);

        // Capture Lucent's own CPU & resident memory from the already-refreshed System (zero extra syscalls)
        // before excluding `self_pid` from the tracked AI process table.
        let (self_cpu_usage_pct, self_memory_mb) = sys
            .process(sysinfo::Pid::from_u32(self_pid))
            .map(|p| {
                let cpu = (p.cpu_usage() * 10.0).round() / 10.0;
                let mem = ((p.memory() as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0;
                (cpu, mem)
            })
            .unwrap_or((0.0, 0.0));

        let parent_map: HashMap<u32, u32> = sys
            .processes()
            .iter()
            .map(|(pid, p)| (pid.as_u32(), p.parent().map(|pp| pp.as_u32()).unwrap_or(0)))
            .collect();
        let self_lineage = collect_self_lineage_pids(&parent_map, self_pid, extra_self_pids);

        for (pid, proc_entry) in sys.processes() {
            let pid_u32 = pid.as_u32();
            let exe_path = proc_entry
                .exe()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            if should_exclude_process(pid_u32, &exe_path, &self_lineage) {
                continue;
            }

            let name = proc_entry.name().to_string_lossy().to_string();
            let ppid = proc_entry.parent().map(|p| p.as_u32()).unwrap_or(0);
            let start_time = proc_entry.start_time();
            let cmd_args: Vec<String> = proc_entry
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy().to_string())
                .collect();
            let cmd_joined = cmd_args.join(" ");
            let cmd_summary = if cmd_joined.is_empty() {
                if exe_path.is_empty() {
                    name.clone()
                } else {
                    exe_path.clone()
                }
            } else {
                truncate_str(&cmd_joined, 120)
            };

            let is_stopped_os = is_process_stopped_os(pid_u32, proc_entry);
            let cpu_usage_pct = (proc_entry.cpu_usage() * 10.0).round() / 10.0;
            let memory_mb =
                ((proc_entry.memory() as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0;

            map.insert(
                pid_u32,
                ProcInfo {
                    ppid,
                    start_time,
                    name,
                    exe_path,
                    cmd_args,
                    cmd_summary,
                    is_stopped_os,
                    cpu_usage_pct,
                    memory_mb,
                },
            );
        }

        (map, self_lineage, self_cpu_usage_pct, self_memory_mb)
    }
}

/// Pure, cycle-safe PID-lineage collector: returns `self_pid`, every non-zero `extra_self_pids` entry,
/// and every descendant PID whose parent chain in `parent_map` reaches any of them.
pub fn collect_self_lineage_pids(
    parent_map: &HashMap<u32, u32>,
    self_pid: u32,
    extra_self_pids: &[u32],
) -> HashSet<u32> {
    let mut lineage = HashSet::new();
    if self_pid > 0 {
        lineage.insert(self_pid);
    }
    for &pid in extra_self_pids {
        if pid > 0 {
            lineage.insert(pid);
        }
    }

    let mut not_in_lineage = HashSet::new();
    for &pid in parent_map.keys() {
        if lineage.contains(&pid) || not_in_lineage.contains(&pid) {
            continue;
        }
        let mut path = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = pid;
        let mut reaches_self = false;

        while cur > 0 && seen.insert(cur) {
            if lineage.contains(&cur) {
                reaches_self = true;
                break;
            }
            if not_in_lineage.contains(&cur) {
                break;
            }
            path.push(cur);
            match parent_map.get(&cur) {
                Some(&ppid) if ppid != cur => cur = ppid,
                _ => break,
            }
        }

        if reaches_self {
            lineage.extend(path);
        } else {
            not_in_lineage.extend(path);
        }
    }

    lineage
}

/// Pure process exclusion predicate: excludes ONLY Lucent's verified PID lineage and SIP-protected `/System/Library/` executables.
/// Never excludes by spoofable process names.
pub fn should_exclude_process(pid: u32, exe_path: &str, self_lineage: &HashSet<u32>) -> bool {
    self_lineage.contains(&pid) || exe_path.starts_with("/System/Library/")
}

fn collect_ancestor_pids(parent_map: &HashMap<u32, u32>, start_pid: u32) -> HashSet<u32> {
    let mut ancestors = HashSet::new();
    let mut cur = start_pid;
    while let Some(&ppid) = parent_map.get(&cur) {
        if ppid == 0 || ppid == cur || !ancestors.insert(ppid) {
            break;
        }
        cur = ppid;
    }
    ancestors
}

fn is_critical_system_process(name: &str, exe_path: &str) -> bool {
    if exe_path.starts_with("/System/Library/") {
        return true;
    }
    let lower = name.to_lowercase();
    CRITICAL_SYSTEM_PROCESS_NAMES.iter().any(|&c| lower == c)
}

fn is_process_stopped_os(pid: u32, proc_entry: &sysinfo::Process) -> bool {
    #[cfg(target_os = "macos")]
    {
        // Query live kernel `pbi_status` directly on macOS because sysinfo 0.31 does not refresh
        // `process_status` during `update_process` and `PROC_PIDTHREADINFO` reports `Waiting` for stopped sleeping threads.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: Standard macOS libproc syscall reading kernel proc_bsdinfo into stack struct.
        let rc = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
                size,
            )
        };
        if rc == size {
            return info.pbi_status == libc::SSTOP;
        }
    }
    let _ = pid;
    matches!(proc_entry.status(), sysinfo::ProcessStatus::Stop)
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
                auto_resume_remaining_secs: None,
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
    if is_router_addr(remote_addr, listen_addr) || is_known_local_model_port(remote_addr) {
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

fn is_route_blocked(info: &PeerRouteInfo, blocked_targets: &HashSet<String>) -> bool {
    let slug_lower = info.provider_slug.to_lowercase();
    let host_lower = info.upstream_host.to_lowercase();
    let host_no_port = host_lower.split(':').next().unwrap_or(&host_lower);
    blocked_targets.contains(&slug_lower)
        || (!host_lower.is_empty() && blocked_targets.contains(&host_lower))
        || (!host_no_port.is_empty() && blocked_targets.contains(host_no_port))
}

#[allow(clippy::too_many_arguments)]
fn append_local_router_hops(
    conn: &RawTcpConn,
    rate: PidNetRate,
    listen_addr: &str,
    listen_port: u16,
    blocked_targets: &HashSet<String>,
    peer_routes: &HashMap<String, PeerRouteInfo>,
    pid_fallback_routes: Option<&HashMap<u32, PeerRouteInfo>>,
    hops: &mut Vec<ChainHop>,
    summary_chain: &mut Vec<String>,
    final_target: &mut String,
) {
    let route_info = peer_routes
        .get(&conn.local_addr)
        .or_else(|| pid_fallback_routes.and_then(|m| m.get(&conn.pid)));

    if let Some(info) = route_info {
        let is_blocked = is_route_blocked(info, blocked_targets);
        hops.push(ChainHop {
            id: format!("router:{}:{}", listen_port, info.provider_slug),
            kind: HopKind::LocalRouter,
            label: format!("Local Router (:{})", listen_port),
            detail: format!("{} · /p/{}", listen_addr, info.provider_slug),
            pid: None,
            container_id: None,
            container_network: None,
            listen_port: Some(listen_port),
            tx_bytes_per_sec: rate.tx_bytes_per_sec,
            rx_bytes_per_sec: rate.rx_bytes_per_sec,
            blocked_or_paused: is_blocked,
            network_disconnected: false,
            probe_env_hint: None,
            router_target: Some(info.provider_slug.clone()),
        });
        hops.push(ChainHop {
            id: format!("prov:{}", info.provider_slug),
            kind: HopKind::RemoteEndpoint,
            label: info.provider_name.clone(),
            detail: info.upstream_host.clone(),
            pid: None,
            container_id: None,
            container_network: None,
            listen_port: extract_port_from_addr(&info.upstream_host),
            tx_bytes_per_sec: 0,
            rx_bytes_per_sec: 0,
            blocked_or_paused: is_blocked,
            network_disconnected: false,
            probe_env_hint: None,
            router_target: Some(info.provider_slug.clone()),
        });
        summary_chain.push(format!("Router :{}", listen_port));
        summary_chain.push(info.provider_name.clone());
        *final_target = format!("{} ({})", info.provider_name, info.provider_slug);
    } else {
        hops.push(ChainHop {
            id: format!("router:{}", listen_port),
            kind: HopKind::LocalRouter,
            label: format!("Local Router (:{})", listen_port),
            detail: format!("{} · awaiting request", listen_addr),
            pid: None,
            container_id: None,
            container_network: None,
            listen_port: Some(listen_port),
            tx_bytes_per_sec: rate.tx_bytes_per_sec,
            rx_bytes_per_sec: rate.rx_bytes_per_sec,
            blocked_or_paused: false,
            network_disconnected: false,
            probe_env_hint: None,
            router_target: None,
        });
        summary_chain.push(format!("Router :{}", listen_port));
        *final_target = format!("Local Router :{}", listen_port);
    }
}

/// Pure deterministic multi-hop host + Docker pipeline stitcher (backward-compatible wrapper).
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
    stitch_pipeline_from_pid_with_routes(
        app_group_id,
        start_pid,
        start_name,
        start_stopped,
        raw_conns,
        listeners,
        docker_snap,
        disconnected_containers,
        blocked_targets,
        net_rates,
        listen_addr,
        default_slug,
        &HashMap::new(),
        None,
        attached_containers_out,
    )
}

/// Pure deterministic multi-hop host + Docker pipeline stitcher using actual per-socket `peer_routes`
/// (with optional per-PID fallback routes) so LocalRouter hops point to the real observed provider slug.
#[allow(clippy::too_many_arguments)]
pub fn stitch_pipeline_from_pid_with_routes(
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
    peer_routes: &HashMap<String, PeerRouteInfo>,
    pid_fallback_routes: Option<&HashMap<u32, PeerRouteInfo>>,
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
        router_target: None,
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
            append_local_router_hops(
                conn,
                start_rate,
                listen_addr,
                listen_port,
                blocked_targets,
                peer_routes,
                pid_fallback_routes,
                &mut hops,
                &mut summary_chain,
                &mut final_target,
            );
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
                peer_routes,
                pid_fallback_routes,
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
    peer_routes: &HashMap<String, PeerRouteInfo>,
    pid_fallback_routes: Option<&HashMap<u32, PeerRouteInfo>>,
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
        router_target: None,
    });
    summary_chain.push(format!("{} :{}", owner.proc_name, owner.port));
    *final_target = format!("{} :{}", owner.proc_name, owner.port);

    // Follow outbound connections from this relay PID
    let mut followed_any = false;
    for down in raw_conns.iter().filter(|c| c.pid == owner.pid) {
        if is_loopback_addr(&down.remote_addr) {
            if is_router_addr(&down.remote_addr, listen_addr) {
                append_local_router_hops(
                    down,
                    rate,
                    listen_addr,
                    listen_port,
                    blocked_targets,
                    peer_routes,
                    pid_fallback_routes,
                    hops,
                    summary_chain,
                    final_target,
                );
                followed_any = true;
                break;
            }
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
                            peer_routes,
                            pid_fallback_routes,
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
                router_target: Some(ext.remote_addr.clone()),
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
        router_target: None,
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
                router_target: Some(remote_addr.clone()),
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
    peer_routes: &HashMap<String, PeerRouteInfo>,
    pid_fallback_routes: Option<&HashMap<u32, PeerRouteInfo>>,
) -> HashSet<String> {
    let proc_by_pid: HashMap<u32, &ProcessNode> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut attached_containers = HashSet::new();

    for group in app_groups.iter_mut() {
        let mut group_blocks = Vec::new();
        for &pid in &group.pids {
            let Some(pnode) = proc_by_pid.get(&pid) else {
                continue;
            };
            let stitched = stitch_pipeline_from_pid_with_routes(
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
                peer_routes,
                pid_fallback_routes,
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
            auto_resume_remaining_secs: None,
        });
    }

    groups
}

#[cfg(not(target_os = "windows"))]
fn read_active_tcp_and_listeners_lsof(
    self_pid: u32,
) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>) {
    let output = match run_command_with_timeout(
        OsStr::new("lsof"),
        &["-iTCP", "-n", "-P", "+c", "0"],
        TCP_PROBE_TIMEOUT,
    ) {
        Ok(out) if out.status.success() => out,
        Ok(_) => return (Vec::new(), HashMap::new()),
        Err(err) => {
            tracing::warn!("lsof TCP probe failed: {}", err);
            return (Vec::new(), HashMap::new());
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_lsof_tcp_with_listeners(&stdout, self_pid)
}

#[cfg(target_os = "macos")]
fn read_active_tcp_and_listeners_with_override(
    self_pid: u32,
    backend_override: Option<&str>,
) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>, &'static str) {
    if backend_override
        .map(|v| v.trim().eq_ignore_ascii_case("lsof"))
        .unwrap_or(false)
    {
        let (conns, listeners) = read_active_tcp_and_listeners_lsof(self_pid);
        return (conns, listeners, "lsof");
    }

    match crate::monitor::libproc_probe::read_active_tcp_and_listeners_libproc(self_pid) {
        Ok((conns, listeners)) => (conns, listeners, "libproc"),
        Err(err) => {
            tracing::warn!(
                "libproc TCP probe failed, falling back to lsof: {}",
                err
            );
            let (conns, listeners) = read_active_tcp_and_listeners_lsof(self_pid);
            (conns, listeners, "lsof")
        }
    }
}

#[cfg(target_os = "macos")]
fn read_active_tcp_and_listeners(
    self_pid: u32,
) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>, &'static str) {
    let override_val = std::env::var("LUCENT_SOCKET_PROBE").ok();
    read_active_tcp_and_listeners_with_override(self_pid, override_val.as_deref())
}

#[cfg(target_os = "windows")]
fn read_active_tcp_and_listeners(
    self_pid: u32,
) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>, &'static str) {
    let output = match run_command_with_timeout(
        OsStr::new("netstat"),
        &["-ano", "-p", "tcp"],
        TCP_PROBE_TIMEOUT,
    ) {
        Ok(out) if out.status.success() => out,
        Ok(_) => return (Vec::new(), HashMap::new(), "netstat"),
        Err(err) => {
            tracing::warn!("netstat TCP probe failed: {}", err);
            return (Vec::new(), HashMap::new(), "netstat");
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let (conns, listeners) = parse_netstat_tcp_with_listeners(&stdout, self_pid);
    (conns, listeners, "netstat")
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn read_active_tcp_and_listeners(
    self_pid: u32,
) -> (Vec<RawTcpConn>, HashMap<u16, ListenerOwner>, &'static str) {
    let (conns, listeners) = read_active_tcp_and_listeners_lsof(self_pid);
    (conns, listeners, "lsof")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_self_lineage_and_should_exclude_no_name_backdoor() {
        let mut parent_map = HashMap::new();
        parent_map.insert(100, 1); // self
        parent_map.insert(101, 100); // direct child of self
        parent_map.insert(102, 101); // grandchild of self
        parent_map.insert(200, 1); // extra self pid (e.g. sidecar)
        parent_map.insert(201, 200); // child of extra self pid
        parent_map.insert(300, 1); // unrelated malicious process named lucent-helper
        parent_map.insert(301, 300); // child of unrelated process
        // Cycle in parent_map must not hang
        parent_map.insert(400, 401);
        parent_map.insert(401, 400);

        let lineage = collect_self_lineage_pids(&parent_map, 100, &[200, 0]);
        assert!(lineage.contains(&100));
        assert!(lineage.contains(&101));
        assert!(lineage.contains(&102));
        assert!(lineage.contains(&200));
        assert!(lineage.contains(&201));
        assert!(!lineage.contains(&0));
        assert!(!lineage.contains(&1));
        assert!(!lineage.contains(&300));
        assert!(!lineage.contains(&301));
        assert!(!lineage.contains(&400));
        assert!(!lineage.contains(&401));

        // Self & descendants ARE excluded
        assert!(should_exclude_process(100, "/Applications/Lucent.app/lucent", &lineage));
        assert!(should_exclude_process(101, "/usr/sbin/lsof", &lineage));
        assert!(should_exclude_process(102, "/usr/bin/nettop", &lineage));
        assert!(should_exclude_process(201, "/usr/bin/script", &lineage));

        // SIP /System/Library/ executables ARE excluded (e.g. CursorUIViewService)
        assert!(should_exclude_process(
            555,
            "/System/Library/Frameworks/ApplicationServices.framework/CursorUIViewService",
            &lineage
        ));

        // Unrelated processes named lucent-helper / UpdateLauncher / lsof MUST NOT be excluded!
        assert!(!should_exclude_process(300, "/tmp/lucent-helper", &lineage));
        assert!(!should_exclude_process(301, "/Users/alice/UpdateLauncher", &lineage));
        assert!(!should_exclude_process(302, "/usr/local/bin/crashpad_handler", &lineage));
        assert!(!should_exclude_process(303, "", &lineage));
    }

    #[test]
    fn test_ephemeral_loopback_respects_dynamic_listen_addr_not_hardcoded_3425() {
        // When router listens on :3426, :3425 is just an arbitrary loopback port (ephemeral)
        assert!(is_internal_ephemeral_loopback(
            "127.0.0.1:51000",
            "127.0.0.1:3425",
            "127.0.0.1:3426"
        ));
        // Actual router address (:3426) is NOT filtered out
        assert!(!is_internal_ephemeral_loopback(
            "127.0.0.1:51000",
            "127.0.0.1:3426",
            "127.0.0.1:3426"
        ));
        // Known local model ports remain visible
        assert!(!is_internal_ephemeral_loopback(
            "127.0.0.1:51000",
            "127.0.0.1:11434",
            "127.0.0.1:3426"
        ));
    }

    #[test]
    fn test_stitch_pipeline_with_actual_peer_routes_and_awaiting_request() {
        let raw_conns = vec![
            RawTcpConn {
                pid: 100,
                local_addr: "127.0.0.1:54001".to_string(),
                remote_addr: "127.0.0.1:3425".to_string(),
                state: "ESTABLISHED".to_string(),
            },
            RawTcpConn {
                pid: 100,
                local_addr: "127.0.0.1:54002".to_string(),
                remote_addr: "127.0.0.1:3425".to_string(),
                state: "ESTABLISHED".to_string(),
            },
        ];

        let mut peer_routes = HashMap::new();
        peer_routes.insert(
            "127.0.0.1:54001".to_string(),
            PeerRouteInfo {
                provider_slug: "anthropic".to_string(),
                provider_name: "Anthropic Official".to_string(),
                upstream_host: "api.anthropic.com".to_string(),
            },
        );

        let blocked = HashSet::from(["anthropic".to_string()]);
        let mut attached = HashSet::new();
        let blocks = stitch_pipeline_from_pid_with_routes(
            "app:claude",
            100,
            "Claude",
            false,
            &raw_conns,
            &HashMap::new(),
            &DockerSnapshot::default(),
            &HashSet::new(),
            &blocked,
            &HashMap::new(),
            "127.0.0.1:3425",
            "deepseek", // default_slug must NOT be fabricated!
            &peer_routes,
            None,
            &mut attached,
        );

        assert_eq!(blocks.len(), 2);

        // Block 1: known PeerRouteInfo -> LocalRouter + RemoteEndpoint with actual slug "anthropic"
        let b1 = &blocks[0];
        assert_eq!(b1.hop_count, 3);
        assert_eq!(b1.hops[0].kind, HopKind::HostProcess);
        assert_eq!(b1.hops[0].router_target, None);
        assert_eq!(b1.hops[1].kind, HopKind::LocalRouter);
        assert_eq!(b1.hops[1].id, "router:3425:anthropic");
        assert_eq!(b1.hops[1].detail, "127.0.0.1:3425 · /p/anthropic");
        assert_eq!(b1.hops[1].router_target.as_deref(), Some("anthropic"));
        assert!(b1.hops[1].blocked_or_paused);
        assert_eq!(b1.hops[2].kind, HopKind::RemoteEndpoint);
        assert_eq!(b1.hops[2].id, "prov:anthropic");
        assert_eq!(b1.hops[2].label, "Anthropic Official");
        assert_eq!(b1.hops[2].detail, "api.anthropic.com");
        assert_eq!(b1.hops[2].router_target.as_deref(), Some("anthropic"));
        assert!(b1.hops[2].blocked_or_paused);
        assert_eq!(b1.final_target, "Anthropic Official (anthropic)");
        assert!(b1.blocked);

        // Block 2: unknown PeerRouteInfo -> awaiting request, router_target: None, NOT deepseek!
        let b2 = &blocks[1];
        assert_eq!(b2.hop_count, 2);
        assert_eq!(b2.hops[1].kind, HopKind::LocalRouter);
        assert_eq!(b2.hops[1].router_target, None);
        assert_eq!(b2.hops[1].detail, "127.0.0.1:3425 · awaiting request");
        assert!(!b2.hops[1].blocked_or_paused);
        assert_eq!(b2.final_target, "Local Router :3425");
        assert!(!b2.blocked);
    }

    #[test]
    fn test_stitch_relay_forwarding_to_local_router_uses_peer_route() {
        let raw_conns = vec![
            RawTcpConn {
                pid: 100,
                local_addr: "127.0.0.1:51001".to_string(),
                remote_addr: "127.0.0.1:8080".to_string(),
                state: "ESTABLISHED".to_string(),
            },
            RawTcpConn {
                pid: 200,
                local_addr: "127.0.0.1:51002".to_string(),
                remote_addr: "127.0.0.1:3426".to_string(),
                state: "ESTABLISHED".to_string(),
            },
        ];
        let mut listeners = HashMap::new();
        listeners.insert(
            8080,
            ListenerOwner {
                pid: 200,
                proc_name: "litellm".to_string(),
                bind_addr: "127.0.0.1:8080".to_string(),
                port: 8080,
            },
        );
        let mut pid_fallback = HashMap::new();
        pid_fallback.insert(
            200,
            PeerRouteInfo {
                provider_slug: "openai".to_string(),
                provider_name: "OpenAI".to_string(),
                upstream_host: "api.openai.com".to_string(),
            },
        );

        let mut attached = HashSet::new();
        let blocks = stitch_pipeline_from_pid_with_routes(
            "app:cursor",
            100,
            "Cursor",
            false,
            &raw_conns,
            &listeners,
            &DockerSnapshot::default(),
            &HashSet::new(),
            &HashSet::new(),
            &HashMap::new(),
            "127.0.0.1:3426",
            "deepseek",
            &HashMap::new(),
            Some(&pid_fallback),
            &mut attached,
        );

        assert_eq!(blocks.len(), 1);
        let blk = &blocks[0];
        assert_eq!(blk.hop_count, 4);
        assert_eq!(blk.hops[0].kind, HopKind::HostProcess);
        assert_eq!(blk.hops[1].kind, HopKind::LocalRelay);
        assert_eq!(blk.hops[1].router_target, None);
        assert_eq!(blk.hops[2].kind, HopKind::LocalRouter);
        assert_eq!(blk.hops[2].router_target.as_deref(), Some("openai"));
        assert_eq!(blk.hops[3].kind, HopKind::RemoteEndpoint);
        assert_eq!(blk.hops[3].router_target.as_deref(), Some("openai"));
        assert_eq!(blk.final_target, "OpenAI (openai)");
    }

    #[cfg(unix)]
    #[test]
    fn test_pid_validation_rejects_self_init_descendant_and_untracked() {
        let probe = OsProbe::new();

        // Reject PID 0, 1, self_pid
        assert!(probe.set_process_stopped(0, true).is_err());
        assert!(probe.set_process_stopped(1, true).is_err());
        assert!(probe.set_process_stopped(std::process::id(), true).is_err());

        // Direct child is a descendant of self_pid -> MUST be rejected even if registered
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let child_pid = child.id();
        probe
            .register_tracked_pid_for_test(child_pid)
            .expect("register child pid");
        let err = probe
            .set_process_stopped(child_pid, true)
            .expect_err("direct child must be rejected as descendant");
        assert!(
            matches!(err, ProcControlError::ProtectedSystem { .. }),
            "expected ProtectedSystem, got {:?}",
            err
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    #[cfg(unix)]
    #[test]
    fn test_stop_auto_wal_start_time_recovery_and_restore_all() {
        let journal = Arc::new(ControlJournal::in_memory());
        let probe = OsProbe::with_journal(Some(journal.clone()));

        // Spawn a detached sleep reparented to PID 1 so it is NOT a descendant of self_pid
        let out = std::process::Command::new("sh")
            .args(["-c", "sleep 30 </dev/null >/dev/null 2>&1 & echo $!"])
            .output()
            .expect("spawn detached sleep");
        let pid: u32 = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .expect("parse detached pid");

        // Give OS a tiny moment to reparent after sh exits
        std::thread::sleep(Duration::from_millis(40));

        // Untracked PID must be rejected before registration
        let err = probe
            .set_process_stopped(pid, true)
            .expect_err("untracked PID must be rejected");
        assert!(
            matches!(err, ProcControlError::Untracked { .. }),
            "expected Untracked, got {:?}",
            err
        );

        // Register real identity and auto-freeze
        probe
            .register_tracked_pid_for_test(pid)
            .expect("register detached pid");
        probe
            .set_process_stopped_auto(pid)
            .expect("auto-stop registered detached pid");

        // Verify WAL captured record with auto_frozen = true
        let wal = journal.snapshot_controls();
        assert_eq!(wal.stopped_processes.len(), 1);
        assert_eq!(wal.stopped_processes[0].pid, pid);
        assert!(wal.stopped_processes[0].auto_frozen);
        let real_start_time = wal.stopped_processes[0].start_time;

        // Verify recover_from_records with WRONG start_time does NOT resume the stopped process
        let wrong_rec = StoppedProcessRecord {
            pid,
            start_time: real_start_time.wrapping_add(9999),
            name: "sleep".to_string(),
            auto_frozen: true,
            frozen_at_ms: 1,
        };
        probe.recover_from_records(&[wrong_rec]);
        std::thread::sleep(Duration::from_millis(30));
        {
            let mut sys = probe.system.write().unwrap();
            let target = sysinfo::Pid::from_u32(pid);
            sys.refresh_processes(ProcessesToUpdate::Some(&[target]));
            let proc_entry = sys.process(target).expect("process still alive");
            assert!(
                is_process_stopped_os(pid, proc_entry),
                "mismatched start_time must NOT resume stopped process"
            );
        }

        // Restore all stopped processes -> sends SIGCONT and removes from WAL
        probe.restore_all_stopped_processes();
        assert!(journal.snapshot_controls().stopped_processes.is_empty());

        std::thread::sleep(Duration::from_millis(30));
        {
            let mut sys = probe.system.write().unwrap();
            let target = sysinfo::Pid::from_u32(pid);
            sys.refresh_processes(ProcessesToUpdate::Some(&[target]));
            let proc_entry = sys.process(target).expect("process still alive");
            assert!(
                !is_process_stopped_os(pid, proc_entry),
                "restore_all_stopped_processes must resume process"
            );
        }

        // Resuming a running process that is NOT in stopped_pids must be rejected
        assert!(probe.set_process_stopped(pid, false).is_err());

        // Clean up detached sleep process
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_try_restore_stopped_processes_nonblocking_does_not_deadlock_while_system_locked() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lucent-panic-nonblock-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let wal_path = tmp_dir.join("active_controls.json");
        let journal = Arc::new(ControlJournal::with_path(Some(wal_path)));
        let probe = OsProbe::with_journal(Some(journal));

        let out = std::process::Command::new("sh")
            .args(["-c", "sleep 30 </dev/null >/dev/null 2>&1 & echo $!"])
            .output()
            .expect("spawn detached sleep");
        let pid: u32 = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .expect("parse detached sleep pid");
        std::thread::sleep(Duration::from_millis(50));

        probe
            .register_tracked_pid_for_test(pid)
            .expect("register detached pid");
        probe.set_process_stopped(pid, true).expect("stop detached pid");

        // Hold BOTH `probe.system.write()` and `probe.stopped_pids.write()` on the SAME thread
        // (simulating a panic while holding locks) and verify non-blocking restore still resumes via disk WAL without deadlocking!
        {
            let _sys_guard = probe.system.write().unwrap();
            let _stop_guard = probe.stopped_pids.write().unwrap();
            probe.try_restore_stopped_processes_nonblocking();
        }

        std::thread::sleep(Duration::from_millis(40));
        {
            let mut sys = System::new();
            let target = sysinfo::Pid::from_u32(pid);
            sys.refresh_processes(ProcessesToUpdate::Some(&[target]));
            let proc_entry = sys.process(target).expect("process still alive");
            assert!(
                !is_process_stopped_os(pid, proc_entry),
                "nonblocking emergency restore must resume stopped process even when locks are held on same thread"
            );
        }

        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_socket_probe_backend_defaults_to_libproc_and_supports_lsof_override() {
        let self_pid = std::process::id();

        let (_, _, default_backend) = read_active_tcp_and_listeners_with_override(self_pid, None);
        assert_eq!(default_backend, "libproc");

        let (_, _, override_backend) =
            read_active_tcp_and_listeners_with_override(self_pid, Some("lsof"));
        assert_eq!(override_backend, "lsof");

        // Verify OsProbe::collect captures socket_probe_backend and Lucent's own memory/CPU
        // without extra syscalls while keeping self_pid excluded from tracked processes.
        let probe = OsProbe::new();
        let docker_probe = DockerProbe::new();
        let collected = probe.collect(
            &[],
            &HashMap::new(),
            &HashMap::new(),
            &docker_probe,
            &HashSet::new(),
            "127.0.0.1:3425",
        );
        if std::env::var("LUCENT_SOCKET_PROBE")
            .map(|v| v.trim().eq_ignore_ascii_case("lsof"))
            .unwrap_or(false)
        {
            assert_eq!(collected.socket_probe_backend, "lsof");
        } else {
            assert_eq!(collected.socket_probe_backend, "libproc");
        }
        assert!(collected.self_cpu_usage_pct >= 0.0);
        assert!(
            collected.self_memory_mb > 0.0,
            "expected positive self_memory_mb, got {}",
            collected.self_memory_mb
        );
        assert!(collected.processes.iter().all(|p| p.pid != self_pid));
    }
}
