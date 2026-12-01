use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::RwLock;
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

const DOCKER_CACHE_TTL: Duration = Duration::from_secs(3);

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
    snapshot: DockerSnapshot,
}

/// Cross-platform Docker / OrbStack container & `/proc/net/tcp` probe.
/// Silently returns `available: false` in milliseconds when Docker is not installed or stopped.
pub struct DockerProbe {
    docker_bin: Option<PathBuf>,
    cache: RwLock<DockerCache>,
    /// container_id -> original network name saved before disconnect so reconnect restores it cleanly
    disconnected_networks: RwLock<HashMap<String, String>>,
}

impl Default for DockerProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl DockerProbe {
    pub fn new() -> Self {
        Self {
            docker_bin: find_docker_binary(),
            cache: RwLock::new(DockerCache {
                last_refresh: None,
                snapshot: DockerSnapshot::default(),
            }),
            disconnected_networks: RwLock::new(HashMap::new()),
        }
    }

    pub fn disconnected_set(&self) -> HashSet<String> {
        self.disconnected_networks
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Return cached Docker snapshot (refreshing at most every 3 seconds).
    pub fn collect(&self, host_referenced_ports: &HashSet<u16>) -> DockerSnapshot {
        let Some(ref bin) = self.docker_bin else {
            return DockerSnapshot::default();
        };

        if let Ok(guard) = self.cache.read() {
            if let Some(ts) = guard.last_refresh {
                if ts.elapsed() < DOCKER_CACHE_TTL {
                    return guard.snapshot.clone();
                }
            }
        }

        let fresh = self.refresh_now(bin, host_referenced_ports);
        if let Ok(mut guard) = self.cache.write() {
            guard.last_refresh = Some(Instant::now());
            guard.snapshot = fresh.clone();
        }
        fresh
    }

    /// Force-invalidate cache (used after pause/unpause or network disconnect/connect).
    pub fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.cache.write() {
            guard.last_refresh = None;
        }
    }

    /// Pause or unpause a Docker container (`docker pause` / `docker unpause`).
    pub fn pause_container(&self, container_id: &str, pause: bool) -> Result<(), String> {
        let bin = self
            .docker_bin
            .as_ref()
            .ok_or_else(|| "Docker binary not found on this host".to_string())?;
        let clean_id = container_id.strip_prefix("docker:").unwrap_or(container_id);
        let subcmd = if pause { "pause" } else { "unpause" };
        let output = Command::new(bin)
            .args([subcmd, clean_id])
            .output()
            .map_err(|e| format!("Failed to run docker {}: {}", subcmd, e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(format!("docker {} failed: {}", subcmd, stderr));
        }
        self.invalidate_cache();
        Ok(())
    }

    /// Disconnect or reconnect a Docker container's primary network (`docker network disconnect/connect`).
    pub fn set_network_disconnected(
        &self,
        container_id: &str,
        disconnect: bool,
    ) -> Result<(), String> {
        let bin = self
            .docker_bin
            .as_ref()
            .ok_or_else(|| "Docker binary not found on this host".to_string())?;
        let clean_id = container_id.strip_prefix("docker:").unwrap_or(container_id);

        if disconnect {
            // Find container's primary network from cache or inspect
            let net_name = self
                .cache
                .read()
                .ok()
                .and_then(|g| {
                    g.snapshot
                        .containers
                        .iter()
                        .find(|c| c.short_id == clean_id || c.id.starts_with(clean_id))
                        .and_then(|c| c.primary_network.clone())
                })
                .unwrap_or_else(|| "bridge".to_string());

            let output = Command::new(bin)
                .args(["network", "disconnect", &net_name, clean_id])
                .output()
                .map_err(|e| format!("Failed to run docker network disconnect: {}", e))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                return Err(format!("docker network disconnect failed: {}", stderr));
            }
            if let Ok(mut guard) = self.disconnected_networks.write() {
                guard.insert(clean_id.to_string(), net_name);
            }
        } else {
            let net_name = self
                .disconnected_networks
                .write()
                .ok()
                .and_then(|mut g| g.remove(clean_id))
                .unwrap_or_else(|| "bridge".to_string());

            let output = Command::new(bin)
                .args(["network", "connect", &net_name, clean_id])
                .output()
                .map_err(|e| format!("Failed to run docker network connect: {}", e))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                return Err(format!("docker network connect failed: {}", stderr));
            }
        }

        self.invalidate_cache();
        Ok(())
    }

    fn refresh_now(
        &self,
        bin: &PathBuf,
        host_referenced_ports: &HashSet<u16>,
    ) -> DockerSnapshot {
        // 1. Single fast `docker ps -q` call to check daemon availability and running/paused container IDs
        let ps_out = match Command::new(bin).args(["ps", "-q", "--no-trunc"]).output() {
            Ok(out) if out.status.success() => out,
            _ => return DockerSnapshot::default(),
        };

        let ids: Vec<String> = String::from_utf8_lossy(&ps_out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();

        if ids.is_empty() {
            return DockerSnapshot {
                available: true,
                ..Default::default()
            };
        }

        // 2. Batch `docker inspect` for all active containers in a single CLI call
        let mut inspect_args = vec!["inspect".to_string()];
        inspect_args.extend(ids.iter().cloned());
        let inspect_out = match Command::new(bin).args(&inspect_args).output() {
            Ok(out) if out.status.success() => out,
            _ => {
                return DockerSnapshot {
                    available: true,
                    ..Default::default()
                };
            }
        };

        let raw_list: Vec<DockerInspectEntry> =
            serde_json::from_slice(&inspect_out.stdout).unwrap_or_default();

        let mut containers = Vec::with_capacity(raw_list.len());
        let mut ai_compose_projects: HashSet<String> = HashSet::new();

        for entry in raw_list {
            let short_id = entry.id.chars().take(12).collect::<String>();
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
                        || is_companion_infra(&c.name, &c.image) && ai_compose_projects.contains(proj)
                    {
                        c.is_ai_related = true;
                    }
                }
            }
        }

        // Read `/proc/net/tcp` and `/proc/net/tcp6` ONLY for AI-related / host-linked non-paused containers
        for c in &mut containers {
            if c.is_ai_related && !c.paused {
                c.active_tcp_conns = read_container_proc_tcp(bin, &c.short_id);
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

        DockerSnapshot {
            available: true,
            containers,
            host_port_to_container,
            ip_to_container,
            by_id,
        }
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

fn read_container_proc_tcp(bin: &PathBuf, short_id: &str) -> Vec<ContainerTcpConn> {
    let output = Command::new(bin)
        .args([
            "exec",
            short_id,
            "sh",
            "-c",
            "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null || true",
        ])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_proc_net_tcp(&text)
        }
        _ => Vec::new(),
    }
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

fn parse_hex_ip_port(hex_pair: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex_pair.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if ip_hex.len() == 8 {
        // IPv4 little-endian 32-bit hex (e.g. 030012AC -> 172.18.0.3)
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let bytes = raw.to_le_bytes();
        let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
        return Some((ip.to_string(), port));
    }

    if ip_hex.len() == 32 {
        // IPv6: four 32-bit little-endian words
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
